mod common;

use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use common::*;
use luwe_audiod::adapters::{FixtureBackend, GraphSnapshot, SharedBackend};
use luwe_audiod::audio::AdmissionOutcome;
use luwe_audiod::daemon::{self, DaemonConfig};
use luwe_audiod::identity::{
    current_process_ref, ClosedRoleIssuer, ManualClock, PeerIdentity, StaticDirectory,
    TrustedUidRoleIssuer,
};
use luwe_audiod::ipc;
use luwe_audiod::model::{BindingMode, StreamCategory, StreamState};
use luwe_audiod::protocol::{
    AcquireParams, ExecuteParams, Meta, ProtocolError, ERR_AUTHORITY_UNAVAILABLE, ERR_CONFLICT,
    ERR_INVALID_ARGUMENT, ERR_NOT_AUTHORIZED, ERR_NOT_AVAILABLE, ERR_REVOKED, ERR_STALE_GENERATION,
    ERR_UNAUTHENTICATED,
};
use luwe_audiod::supervisor::{
    monotonic_now_ns, read_boot_id, CloseTiming, StopBudget, StopReason, SupervisorClient,
    SupervisorConfig, SUPERVISOR_STOP_BUDGET,
};
use serde_json::{json, Value as Json};

const GROUP: &str = "22222222222222222222222222222222";
const PREV_GROUP: &str = "11111111111111111111111111111111";
const SUP_ID: &str = "abcdef0123456789abcdef0123456789";
const OTHER_SUP_ID: &str = "fedcba9876543210fedcba9876543210";
const AUDIO_INVOCATION: &str = "0123456789abcdef0123456789abcdef";

static NEXT_ROOT: AtomicUsize = AtomicUsize::new(0);

/// `restart_service` escalates failed fault-group restarts through the
/// process-global supervisor disposition, and the daemon test installs one.
/// Serialize the two so parallel tests cannot stop each other's supervisor.
static GLOBAL_DISPOSITION_LOCK: Mutex<()> = Mutex::new(());

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(label: &str) -> Self {
        let index = NEXT_ROOT.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "luwe-audiod-{label}-{}-{index}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create temp root");
        Self(root)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}

fn supervisor_config(path: &Path, group: &str) -> SupervisorConfig {
    SupervisorConfig {
        socket_path: path.to_path_buf(),
        boot_id: read_boot_id().expect("kernel boot id"),
        group: group.to_string(),
        process: current_process_ref().expect("current process ref"),
        uid: current_uid(),
        invocation_id: Some(AUDIO_INVOCATION.to_string()),
        expected_supervisor_uid: Some(current_uid()),
        expected_supervisor_invocation: Some(SUP_ID.to_string()),
        call_timeout: Duration::from_millis(200),
    }
}

fn set_nonblocking_fd(fd: RawFd) {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    assert!(flags >= 0, "fcntl F_GETFL failed");
    let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    assert_eq!(rc, 0, "fcntl F_SETFL failed");
}

fn send_with_credentials(fd: RawFd, payload: &[u8]) {
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr().cast::<libc::c_void>().cast_mut(),
        iov_len: payload.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    let mut control = [0u64; 16];
    msg.msg_control = control.as_mut_ptr().cast();
    // SAFETY: CMSG_SPACE for one ucred fits well inside the control buffer.
    msg.msg_controllen =
        unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::ucred>() as u32) } as usize;
    // SAFETY: msg points to a valid iovec and control buffer for one cmsg.
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&msg);
        assert!(!header.is_null(), "control header");
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_CREDENTIALS;
        (*header).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::ucred>() as u32) as _;
        let data = libc::CMSG_DATA(header);
        let credentials = libc::ucred {
            pid: std::process::id() as i32,
            uid: libc::geteuid(),
            gid: libc::getegid(),
        };
        std::ptr::write_unaligned(data.cast::<libc::ucred>(), credentials);
    }
    let sent = unsafe { libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL) };
    assert_eq!(
        sent as usize,
        payload.len(),
        "fixture supervisor response send failed"
    );
}

type Responder = Box<dyn FnMut(&Json) -> Option<Json> + Send>;

type EvidenceMutation = Box<dyn Fn(&Json) -> Json + Send>;

struct FixtureSupervisor {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<Json>>>,
    handle: Option<JoinHandle<()>>,
}

impl FixtureSupervisor {
    fn start(path: &Path, responder: Responder) -> Self {
        let _ = fs::remove_file(path);
        // SAFETY: fixed AF_UNIX / SOCK_SEQPACKET constants.
        let raw =
            unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
        assert!(raw >= 0, "fixture socket creation failed");
        let listener = unsafe { OwnedFd::from_raw_fd(raw) };
        let bytes = path.as_os_str().as_bytes();
        let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        address.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (slot, byte) in address.sun_path.iter_mut().zip(bytes) {
            *slot = *byte as libc::c_char;
        }
        let address_len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1)
            as libc::socklen_t;
        // SAFETY: address contains the NUL-terminated path and matching length.
        let rc = unsafe {
            libc::bind(
                listener.as_raw_fd(),
                (&address as *const libc::sockaddr_un).cast(),
                address_len,
            )
        };
        assert_eq!(
            rc,
            0,
            "fixture bind failed: {}",
            std::io::Error::last_os_error()
        );
        assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 16) }, 0);
        set_nonblocking_fd(listener.as_raw_fd());
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let thread_stop = stop.clone();
        let thread_requests = requests.clone();
        let handle = std::thread::spawn(move || {
            let mut responder = responder;
            while !thread_stop.load(Ordering::SeqCst) {
                let mut pollfd = libc::pollfd {
                    fd: listener.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                let ready = unsafe { libc::poll(&mut pollfd, 1, 25) };
                if ready <= 0 {
                    continue;
                }
                let conn = unsafe {
                    libc::accept(
                        listener.as_raw_fd(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                };
                if conn < 0 {
                    continue;
                }
                let conn_fd = unsafe { OwnedFd::from_raw_fd(conn) };
                if let Ok(datagram) =
                    ipc::recv_datagram(conn_fd.as_raw_fd(), Duration::from_millis(150))
                {
                    if !datagram.closed {
                        if let Ok(request) = serde_json::from_slice::<Json>(&datagram.body) {
                            thread_requests.lock().unwrap().push(request.clone());
                            if let Some(response) = responder(&request) {
                                let bytes = serde_json::to_vec(&response).expect("response json");
                                send_with_credentials(conn_fd.as_raw_fd(), &bytes);
                            }
                        }
                    }
                }
            }
        });
        Self {
            path: path.to_path_buf(),
            stop,
            requests,
            handle: Some(handle),
        }
    }

    fn requests(&self) -> Vec<Json> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for FixtureSupervisor {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.path);
    }
}

fn accepted_stop(request: &Json) -> Json {
    json!({
        "v": 1,
        "op": "StopGroup",
        "id": request["id"],
        "status": "accepted",
        "boot": request["boot"],
        "group": request["group"],
        "supervisor": SUP_ID
    })
}

fn verified_admission(request: &Json) -> Json {
    json!({
        "v": 1,
        "op": "ReadAdmission",
        "id": request["id"],
        "status": "verified",
        "boot": request["boot"],
        "group": request["group"],
        "supervisor": SUP_ID,
        "evidence": {
            "previous_group": PREV_GROUP,
            "members": "diag:members:first",
            "devices": "diag:devices:first",
            "connections": "diag:connections:first",
            "observed_at_ns": 7u64
        }
    })
}

fn blocked_admission(request: &Json, code: &str) -> Json {
    json!({
        "v": 1,
        "op": "ReadAdmission",
        "id": request["id"],
        "status": "blocked",
        "boot": request["boot"],
        "group": request["group"],
        "supervisor": SUP_ID,
        "code": code
    })
}

fn default_responder(request: &Json) -> Option<Json> {
    match request["op"].as_str() {
        Some("StopGroup") => Some(accepted_stop(request)),
        Some("ReadAdmission") => Some(verified_admission(request)),
        _ => None,
    }
}

fn stop_group_request_id(request: &Json) -> String {
    request["id"].as_str().unwrap_or_default().to_string()
}

fn fd_eof_now(raw: RawFd) -> bool {
    let mut byte = [0u8; 1];
    let count = unsafe { libc::recv(raw, byte.as_mut_ptr().cast(), 1, libc::MSG_DONTWAIT) };
    count == 0
}

fn wait_until(label: &str, timeout: Duration, condition: impl Fn() -> bool) {
    let deadline = Instant::now() + timeout;
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for {label}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[derive(Default)]
struct RequestTimeProbe {
    authority: Option<Arc<luwe_audiod::audio::AudioAuthority>>,
    capture_stream: Option<String>,
    playback_stream: Option<String>,
    capture_fd: Option<RawFd>,
    playback_fd: Option<RawFd>,
    seal_started: Option<Instant>,
    call_started: Option<Instant>,
}

#[derive(Debug, Clone, PartialEq)]
struct StopTimeObservation {
    admission_open: bool,
    effects_sealed: bool,
    capture_live: bool,
    playback_live: bool,
    capture_closed: bool,
    playback_closed: bool,
    since_seal: Option<Duration>,
    since_call: Option<Duration>,
}

fn observe_seal_at_stop_group(
    probe: Arc<Mutex<RequestTimeProbe>>,
    observed: Arc<Mutex<Option<StopTimeObservation>>>,
) -> Responder {
    Box::new(move |request| {
        if request["op"] != "StopGroup" {
            return default_responder(request);
        }
        let probe = probe.lock().unwrap();
        let authority = probe
            .authority
            .as_ref()
            .expect("probe must install the authority before the stop request");
        let capture_stream = probe.capture_stream.as_deref().expect("capture stream");
        let playback_stream = probe.playback_stream.as_deref().expect("playback stream");
        let capture_fd = probe.capture_fd.expect("capture fd");
        let playback_fd = probe.playback_fd.expect("playback fd");
        *observed.lock().unwrap() = Some(StopTimeObservation {
            admission_open: authority.admission_open(),
            effects_sealed: authority.effects_sealed(),
            capture_live: authority.media_fd_live(capture_stream),
            playback_live: authority.media_fd_live(playback_stream),
            capture_closed: fd_eof_now(capture_fd),
            playback_closed: fd_eof_now(playback_fd),
            since_seal: probe.seal_started.map(|started| started.elapsed()),
            since_call: probe.call_started.map(|started| started.elapsed()),
        });
        Some(accepted_stop(request))
    })
}

#[test]
fn stop_group_accepts_and_replays_cached_receipt_without_second_request() {
    let temp = TempRoot::new("sup-replay");
    let path = temp.path().join("supervisor.sock");
    let fixture = FixtureSupervisor::start(&path, Box::new(default_responder));
    let client = SupervisorClient::new(supervisor_config(&path, GROUP));

    let first = client
        .stop_group(StopReason::GraphFailed)
        .expect("first StopGroup accepted");
    let second = client
        .stop_group(StopReason::GraphFailed)
        .expect("replayed StopGroup returns the original receipt");
    assert_eq!(
        second, first,
        "same request id must read the original receipt"
    );
    assert_eq!(first.group, GROUP);
    assert_eq!(first.boot, read_boot_id().unwrap());
    assert_eq!(first.supervisor, SUP_ID);
    let stop_requests = fixture
        .requests()
        .into_iter()
        .filter(|request| request["op"] == "StopGroup")
        .collect::<Vec<_>>();
    assert_eq!(
        stop_requests.len(),
        1,
        "cached receipt replay must not open a second StopGroup request"
    );
    assert_eq!(stop_requests[0]["v"], 1);
    assert_eq!(stop_requests[0]["reason"], "graph_failed");
    assert_eq!(stop_requests[0]["group"], GROUP);
    let timing = &stop_requests[0]["close_timing"];
    let issued_at_ns = timing["issued_at_ns"]
        .as_u64()
        .expect("StopGroup must carry close_timing.issued_at_ns");
    let deadline_ns = timing["deadline_ns"]
        .as_u64()
        .expect("StopGroup must carry close_timing.deadline_ns");
    assert!(deadline_ns >= issued_at_ns);
    assert!(
        deadline_ns - issued_at_ns <= 500_000_000,
        "close timing must not exceed the frozen C-R5 500 ms window"
    );
    let conflict = client
        .stop_group(StopReason::AuthorityLost)
        .expect_err("a changed reason on the bound request is a conflict");
    assert_eq!(
        conflict.code, ERR_CONFLICT,
        "a same-request parameter change must be a conflict, not a silent replay"
    );
    assert_eq!(
        client.stop_request_id().as_deref(),
        Some(first.request_id.as_str()),
        "the conflict must not rebind the stop handshake to a new reason"
    );
}

#[test]
fn stop_group_preserves_the_close_timing_captured_at_issue() {
    let temp = TempRoot::new("sup-close-timing");
    let path = temp.path().join("supervisor.sock");
    let fixture = FixtureSupervisor::start(&path, Box::new(default_responder));
    let client = SupervisorClient::new(supervisor_config(&path, GROUP));
    let budget = StopBudget::for_window(SUPERVISOR_STOP_BUDGET);
    let timing = CloseTiming {
        issued_at_ns: 123_456_789,
        deadline_ns: 123_456_789 + 450_000_000,
    };
    client
        .prepare_stop_with_timing(StopReason::GraphFailed, &budget, Some(timing))
        .expect("prepare stop with close timing");
    client.send_prepared_stop().expect("send prepared stop");
    let stop_requests = fixture
        .requests()
        .into_iter()
        .filter(|request| request["op"] == "StopGroup")
        .collect::<Vec<_>>();
    assert_eq!(stop_requests.len(), 1);
    assert_eq!(
        stop_requests[0]["close_timing"]["issued_at_ns"],
        timing.issued_at_ns
    );
    assert_eq!(
        stop_requests[0]["close_timing"]["deadline_ns"],
        timing.deadline_ns
    );
}

#[test]
fn stop_group_maps_required_supervisor_error_codes() {
    for (code, expected) in [
        ("invalid_argument", ERR_INVALID_ARGUMENT),
        ("unauthenticated", ERR_UNAUTHENTICATED),
        ("not_authorized", ERR_NOT_AUTHORIZED),
        ("stale_generation", ERR_STALE_GENERATION),
        ("conflict", ERR_CONFLICT),
    ] {
        let temp = TempRoot::new(&format!("sup-error-{code}"));
        let path = temp.path().join("supervisor.sock");
        let code_owned = code.to_string();
        let fixture = FixtureSupervisor::start(
            &path,
            Box::new(move |request| {
                Some(json!({
                    "v": 1,
                    "op": request["op"],
                    "id": request["id"],
                    "status": "error",
                    "code": code_owned
                }))
            }),
        );
        let client = SupervisorClient::new(supervisor_config(&path, GROUP));
        let error = client
            .stop_group(StopReason::GraphFailed)
            .expect_err("supervisor error must fail closed");
        assert_eq!(
            error.code, expected,
            "unexpected mapping for {code}: {error:?}"
        );
        let admission = client.read_admission();
        let failure = admission
            .outcome
            .expect_err("ReadAdmission error must fail closed");
        assert_eq!(
            failure.code, expected,
            "unexpected ReadAdmission mapping for {code}: {failure:?}"
        );
        drop(fixture);
    }
}

#[test]
fn lost_stop_receipt_retries_same_request_without_redirecting_generation() {
    let temp = TempRoot::new("sup-lost-receipt");
    let path = temp.path().join("supervisor.sock");
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_for_fixture = attempts.clone();
    let fixture = FixtureSupervisor::start(
        &path,
        Box::new(move |request| {
            if request["op"] != "StopGroup" {
                return default_responder(request);
            }
            let attempt = attempts_for_fixture.fetch_add(1, Ordering::SeqCst);
            if attempt == 0 {
                return None;
            }
            Some(accepted_stop(request))
        }),
    );
    let client = SupervisorClient::new(supervisor_config(&path, GROUP));
    let receipt = client
        .stop_group(StopReason::CloseUnproven)
        .expect("retry must recover the original receipt");
    let stop_requests = fixture
        .requests()
        .into_iter()
        .filter(|request| request["op"] == "StopGroup")
        .collect::<Vec<_>>();
    assert_eq!(
        stop_requests.len(),
        2,
        "a lost receipt must be retried exactly once"
    );
    assert_eq!(
        stop_requests[0], stop_requests[1],
        "retry must reuse the original request id, boot, group and reason without redirecting to a new generation"
    );
    assert_eq!(receipt.request_id, stop_group_request_id(&stop_requests[0]));
    assert_eq!(receipt.group, GROUP);
    assert_eq!(receipt.boot, stop_requests[0]["boot"]);
    assert_eq!(receipt.supervisor, SUP_ID);
    assert_eq!(
        client.stop_request_id().as_deref(),
        Some(receipt.request_id.as_str()),
        "accepted stop request id must stay pinned after a lost receipt"
    );
}

#[test]
fn verified_admission_with_complete_evidence_opens_graph() {
    let temp = TempRoot::new("sup-verified");
    let path = temp.path().join("supervisor.sock");
    let _fixture = FixtureSupervisor::start(&path, Box::new(default_responder));
    let harness = setup();
    let client = Arc::new(SupervisorClient::new(supervisor_config(&path, GROUP)));
    harness.authority.set_supervisor(client);
    let outcome = harness.authority.refresh_admission();
    assert!(
        outcome.is_verified(),
        "verified admission with complete evidence must open the graph: {outcome:?}"
    );
    let evidence_fields = match &outcome {
        AdmissionOutcome::Verified {
            request_id,
            group,
            evidence_fields,
            ..
        } => {
            assert_eq!(group, GROUP);
            assert_eq!(request_id.len(), 32);
            evidence_fields.clone()
        }
        other => panic!("expected verified admission, got {other:?}"),
    };
    assert!(
        evidence_fields.contains("members=diag:members:first")
            && evidence_fields.contains("devices=diag:devices:first")
            && evidence_fields.contains("connections=diag:connections:first")
            && evidence_fields.contains("observed_at_ns=7"),
        "diagnostic fields must retain evidence references: {evidence_fields}"
    );
    assert!(
        harness.authority.load_admitted_graph(harness.graph.clone()),
        "graph must load once admission is verified"
    );
    assert!(harness.authority.admission_quarantine().is_none());
}

#[test]
fn blocked_admission_keeps_authority_quarantined_and_refuses_graph() {
    let temp = TempRoot::new("sup-blocked");
    let path = temp.path().join("supervisor.sock");
    let _fixture = FixtureSupervisor::start(
        &path,
        Box::new(|request| {
            if request["op"] == "ReadAdmission" {
                Some(blocked_admission(request, "stale_generation"))
            } else {
                default_responder(request)
            }
        }),
    );
    let harness = setup();
    let client = Arc::new(SupervisorClient::new(supervisor_config(&path, GROUP)));
    harness.authority.set_supervisor(client);
    let outcome = harness.authority.refresh_admission();
    assert!(!outcome.is_verified(), "blocked admission must not open");
    assert!(!harness.authority.admission_open());
    assert!(
        !harness.authority.load_admitted_graph(harness.graph.clone()),
        "blocked admission must refuse to load a new graph"
    );
    let quarantine = harness
        .authority
        .admission_quarantine()
        .expect("blocked admission records quarantine");
    assert_eq!(quarantine.group, GROUP);
    assert_eq!(quarantine.request_id.len(), 32);
    assert!(
        quarantine.detail.contains("stale_generation"),
        "{quarantine:?}"
    );
    assert_eq!(
        quarantine.code.as_deref(),
        Some(ERR_STALE_GENERATION),
        "stale_generation block must map to stale_generation: {quarantine:?}"
    );
    let read = harness.authority.read(0, None);
    assert!(
        read.is_err(),
        "quarantined authority must not serve graph reads: {read:?}"
    );
}

#[test]
fn admission_rejects_defective_evidence_and_records_diagnostics() {
    let cases: Vec<(&str, EvidenceMutation)> = vec![
        (
            "missing members",
            Box::new(|request| {
                let mut response = verified_admission(request);
                response["evidence"]
                    .as_object_mut()
                    .unwrap()
                    .remove("members");
                response
            }),
        ),
        (
            "previous group equals candidate",
            Box::new(|request| {
                let mut response = verified_admission(request);
                response["evidence"]["previous_group"] = json!(GROUP);
                response
            }),
        ),
        (
            "wrong boot",
            Box::new(|request| {
                let mut response = verified_admission(request);
                response["boot"] = json!("33333333333333333333333333333333");
                response
            }),
        ),
        (
            "wrong group",
            Box::new(|request| {
                let mut response = verified_admission(request);
                response["group"] = json!("44444444444444444444444444444444");
                response
            }),
        ),
        (
            "late old receipt",
            Box::new(|request| {
                let mut response = verified_admission(request);
                response["id"] = json!("55555555555555555555555555555555");
                response
            }),
        ),
        (
            "wrong supervisor instance",
            Box::new(|request| {
                let mut response = verified_admission(request);
                response["supervisor"] = json!(OTHER_SUP_ID);
                response
            }),
        ),
        (
            "missing observed_at_ns",
            Box::new(|request| {
                let mut response = verified_admission(request);
                response["evidence"]
                    .as_object_mut()
                    .unwrap()
                    .remove("observed_at_ns");
                response
            }),
        ),
    ];
    for (label, mutate) in cases {
        let temp = TempRoot::new("sup-defect");
        let path = temp.path().join("supervisor.sock");
        let _fixture = FixtureSupervisor::start(
            &path,
            Box::new(move |request| {
                if request["op"] == "ReadAdmission" {
                    Some(mutate(request))
                } else {
                    default_responder(request)
                }
            }),
        );
        let harness = setup();
        let mut config = supervisor_config(&path, GROUP);
        if label == "wrong supervisor instance" {
            config.expected_supervisor_invocation = Some(SUP_ID.to_string());
        }
        let client = Arc::new(SupervisorClient::new(config));
        harness.authority.set_supervisor(client);
        let outcome = harness.authority.refresh_admission();
        assert!(
            !outcome.is_verified(),
            "{label}: defective admission must stay quarantined: {outcome:?}"
        );
        assert!(
            !harness.authority.admission_open(),
            "{label}: admission closed"
        );
        let quarantine = harness
            .authority
            .admission_quarantine()
            .unwrap_or_else(|| panic!("{label}: quarantine record missing"));
        assert_eq!(quarantine.group, GROUP, "{label}: group retained");
        assert_eq!(
            quarantine.request_id.len(),
            32,
            "{label}: original request id retained"
        );
        if label == "missing members" || label == "missing observed_at_ns" {
            assert!(
                quarantine.evidence_fields.contains("<missing>"),
                "{label}: evidence fields must expose the missing item: {}",
                quarantine.evidence_fields
            );
        }
        if let AdmissionOutcome::Quarantined {
            request_id,
            group,
            evidence_fields,
            ..
        } = harness.authority.admission_outcome()
        {
            assert_eq!(
                request_id, quarantine.request_id,
                "{label}: outcome/record agree"
            );
            assert_eq!(group, GROUP, "{label}: outcome group");
            assert_eq!(
                evidence_fields, quarantine.evidence_fields,
                "{label}: outcome evidence fields"
            );
        } else {
            panic!("{label}: expected quarantined outcome");
        }
        assert!(
            !harness.authority.load_admitted_graph(harness.graph.clone()),
            "{label}: defective evidence must not load graph"
        );
    }
}

#[test]
fn admission_does_not_authorize_from_cached_success() {
    let temp = TempRoot::new("sup-cache");
    let path = temp.path().join("supervisor.sock");
    let gate = Arc::new(AtomicBool::new(false));
    let gate_for_fixture = gate.clone();
    let _fixture = FixtureSupervisor::start(
        &path,
        Box::new(move |request| {
            if request["op"] == "ReadAdmission" && gate_for_fixture.load(Ordering::SeqCst) {
                Some(blocked_admission(request, "not_authorized"))
            } else {
                default_responder(request)
            }
        }),
    );
    let harness = setup();
    let client = Arc::new(SupervisorClient::new(supervisor_config(&path, GROUP)));
    harness.authority.set_supervisor(client);
    assert!(harness.authority.refresh_admission().is_verified());
    let first_request_id = match harness.authority.admission_outcome() {
        AdmissionOutcome::Verified { request_id, .. } => request_id,
        other => panic!("expected verified: {other:?}"),
    };
    gate.store(true, Ordering::SeqCst);
    let second = harness.authority.refresh_admission();
    assert!(
        !second.is_verified(),
        "a previous verified result must not authorize after the supervisor blocks: {second:?}"
    );
    assert!(!harness.authority.admission_open());
    let quarantine = harness
        .authority
        .admission_quarantine()
        .expect("quarantine");
    assert_ne!(
        quarantine.request_id, first_request_id,
        "quarantine must name the fresh rejected request id, not the cached success"
    );
    assert_eq!(quarantine.code.as_deref(), Some(ERR_NOT_AUTHORIZED));
}

#[test]
fn lost_supervisor_keeps_authority_quarantined() {
    let _disposition_guard = GLOBAL_DISPOSITION_LOCK.lock().unwrap();
    let temp = TempRoot::new("sup-lost");
    let path = temp.path().join("supervisor.sock");
    let fixture = FixtureSupervisor::start(&path, Box::new(default_responder));
    let harness = setup();
    let client = Arc::new(SupervisorClient::new(supervisor_config(&path, GROUP)));
    harness.authority.set_supervisor(client);
    assert!(harness.authority.refresh_admission().is_verified());
    let supervisor = Arc::new(daemon::SystemSupervisor::new());
    luwe_audiod::adapters::install_supervisor_disposition(supervisor.clone());
    drop(fixture);
    let probed_at = Instant::now();
    assert!(
        !harness.authority.probe_supervisor(),
        "missing supervisor must fail the identity probe"
    );
    assert!(!harness.authority.admission_open());
    assert!(harness.authority.effects_sealed());
    let deadline = supervisor
        .stop_deadline()
        .expect("lost supervision must publish the stop deadline");
    assert!(deadline >= probed_at);
    assert!(
        deadline <= probed_at + Duration::from_millis(600),
        "the stop deadline must be created at the first loss observation: {deadline:?} vs {probed_at:?}"
    );
    let outcome = harness.authority.admission_outcome();
    assert!(!outcome.is_verified());
    let next = harness.authority.refresh_admission();
    assert!(
        !next.is_verified(),
        "lost supervisor must not reuse the earlier verified result"
    );
}

fn bind(
    harness: &Harness,
    seat: &luwe_audiod::protocol::Ref,
    resource: &luwe_audiod::protocol::Ref,
    mode: BindingMode,
) -> luwe_audiod::protocol::Ref {
    harness
        .authority
        .install_binding(seat.clone(), resource.clone(), mode)
        .expect("install binding")
        .reference
}

fn grant_consent(
    harness: &Harness,
    actor: &PeerIdentity,
    category: StreamCategory,
    endpoint: &luwe_audiod::protocol::Ref,
) {
    harness.authority.grant_consent(
        actor.uid,
        actor.process(),
        category,
        endpoint.clone(),
        120_000_000_000,
    );
}

fn supervised_harness(
    label: &str,
    graph: GraphSnapshot,
) -> (TempRoot, FixtureSupervisor, Harness, daemon::DaemonServers) {
    let temp = TempRoot::new(label);
    let supervisor_path = temp.path().join("supervisor.sock");
    let control_path = temp.path().join("control.sock");
    let role_path = temp.path().join("role.sock");
    let fixture = FixtureSupervisor::start(&supervisor_path, Box::new(default_responder));
    let backend = Arc::new(FixtureBackend::new(graph.clone()));
    let clock = Arc::new(ManualClock::new(1_000_000_000));
    let liveness = Arc::new(TestLiveness::default());
    let directory = StaticDirectory::new();
    directory.insert(peer_a(), context_a());
    let config = DaemonConfig {
        socket_path: control_path,
        role_socket: role_path,
        session_directory: Arc::new(directory),
        role_issuer: Arc::new(TrustedUidRoleIssuer::new([0])),
        authorization: None,
        lifecycle: Arc::new(daemon::EmptyLifecycleSource),
        driver_interval: Duration::from_millis(10),
        supervisor: Some(supervisor_config(&supervisor_path, GROUP)),
    };
    let servers = daemon::spawn_with(
        config,
        backend.clone() as SharedBackend,
        clock.clone(),
        liveness.clone(),
    )
    .expect("production daemon servers");
    let harness = Harness {
        authority: servers.authority.clone(),
        backend,
        clock,
        liveness,
        graph,
        trusted_role_uids: std::collections::BTreeSet::new(),
    };
    assert!(
        harness.authority.admission_open(),
        "the supervised daemon must open admission before refreshing the graph"
    );
    (temp, fixture, harness, servers)
}

fn set_card_provenance(
    graph: &mut GraphSnapshot,
    card_id: &str,
    card_serial: u64,
    endpoint_serial: u64,
    profile_confirmed: bool,
) {
    let mut refs = Vec::new();
    if let Some(card) = graph.cards.iter().find(|item| item.reference.id == card_id) {
        refs.push((card.reference.clone(), card_serial));
    }
    for profile in &graph.profiles {
        if profile.card.id == card_id {
            refs.push((profile.reference.clone(), card_serial));
        }
    }
    for port in &graph.ports {
        if port.card.id == card_id {
            refs.push((port.reference.clone(), endpoint_serial));
        }
    }
    let mut endpoint_refs = Vec::new();
    for endpoint in &graph.playback_endpoints {
        if endpoint.card.as_ref().map(|card| card.id.as_str()) == Some(card_id) {
            endpoint_refs.push(endpoint.reference.clone());
            refs.push((endpoint.reference.clone(), endpoint_serial));
            if let Some(control) = &endpoint.control_ref {
                if graph
                    .hardware_controls
                    .iter()
                    .any(|item| item.reference == *control)
                {
                    refs.push((control.clone(), endpoint_serial));
                }
            }
        }
    }
    for endpoint in &graph.capture_endpoints {
        if endpoint.card.as_ref().map(|card| card.id.as_str()) == Some(card_id) {
            endpoint_refs.push(endpoint.reference.clone());
            refs.push((endpoint.reference.clone(), endpoint_serial));
            if let Some(control) = &endpoint.control_ref {
                if graph
                    .hardware_controls
                    .iter()
                    .any(|item| item.reference == *control)
                {
                    refs.push((control.clone(), endpoint_serial));
                }
            }
        }
    }
    for monitor in &graph.monitor_endpoints {
        if endpoint_refs.contains(&monitor.playback_endpoint) {
            refs.push((monitor.reference.clone(), endpoint_serial));
        }
    }
    for (reference, serial) in refs {
        graph.set_provenance(&reference, Some(serial), profile_confirmed);
    }
}

fn rekey_card_graph(graph: &mut GraphSnapshot, card_id: &str, suffix: &str) {
    let mut map: std::collections::HashMap<luwe_audiod::protocol::Ref, luwe_audiod::protocol::Ref> =
        std::collections::HashMap::new();
    let next = |reference: &luwe_audiod::protocol::Ref| {
        luwe_audiod::protocol::Ref::new(
            &reference.kind,
            &reference.id,
            &format!("{}-{suffix}", reference.generation),
        )
    };
    for card in &graph.cards {
        if card.reference.id == card_id {
            map.insert(card.reference.clone(), next(&card.reference));
        }
    }
    for profile in &graph.profiles {
        if profile.card.id == card_id {
            map.insert(profile.reference.clone(), next(&profile.reference));
        }
    }
    for port in &graph.ports {
        if port.card.id == card_id {
            map.insert(port.reference.clone(), next(&port.reference));
        }
    }
    let mut playback_refs = Vec::new();
    for endpoint in &graph.playback_endpoints {
        if endpoint.card.as_ref().map(|card| card.id.as_str()) == Some(card_id) {
            playback_refs.push(endpoint.reference.clone());
            map.insert(endpoint.reference.clone(), next(&endpoint.reference));
            if let Some(control) = &endpoint.control_ref {
                map.entry(control.clone()).or_insert_with(|| next(control));
            }
        }
    }
    for endpoint in &graph.capture_endpoints {
        if endpoint.card.as_ref().map(|card| card.id.as_str()) == Some(card_id) {
            map.insert(endpoint.reference.clone(), next(&endpoint.reference));
            if let Some(control) = &endpoint.control_ref {
                map.entry(control.clone()).or_insert_with(|| next(control));
            }
        }
    }
    for monitor in &graph.monitor_endpoints {
        if playback_refs.contains(&monitor.playback_endpoint) {
            map.insert(monitor.reference.clone(), next(&monitor.reference));
        }
    }
    let remap = |reference: &luwe_audiod::protocol::Ref| {
        map.get(reference)
            .cloned()
            .unwrap_or_else(|| reference.clone())
    };
    for card in &mut graph.cards {
        if let Some(new_ref) = map.get(&card.reference).cloned() {
            card.hardware_generation = new_ref.generation.clone();
            card.reference = new_ref;
        }
        if let Some(active) = &mut card.active_profile {
            *active = remap(active);
        }
    }
    for profile in &mut graph.profiles {
        profile.reference = remap(&profile.reference);
        profile.card = remap(&profile.card);
        for port in &mut profile.ports {
            *port = remap(port);
        }
        for endpoint in &mut profile.endpoints {
            *endpoint = remap(endpoint);
        }
    }
    for port in &mut graph.ports {
        port.reference = remap(&port.reference);
        port.card = remap(&port.card);
        for profile in &mut port.profiles {
            *profile = remap(profile);
        }
    }
    for endpoint in &mut graph.playback_endpoints {
        endpoint.reference = remap(&endpoint.reference);
        if let Some(card) = &mut endpoint.card {
            *card = remap(card);
        }
        if let Some(profile) = &mut endpoint.profile {
            *profile = remap(profile);
        }
        if let Some(port) = &mut endpoint.port {
            *port = remap(port);
        }
        if let Some(control) = &mut endpoint.control_ref {
            *control = remap(control);
        }
    }
    for endpoint in &mut graph.capture_endpoints {
        endpoint.reference = remap(&endpoint.reference);
        if let Some(card) = &mut endpoint.card {
            *card = remap(card);
        }
        if let Some(profile) = &mut endpoint.profile {
            *profile = remap(profile);
        }
        if let Some(port) = &mut endpoint.port {
            *port = remap(port);
        }
        if let Some(control) = &mut endpoint.control_ref {
            *control = remap(control);
        }
    }
    for monitor in &mut graph.monitor_endpoints {
        monitor.reference = remap(&monitor.reference);
        monitor.playback_endpoint = remap(&monitor.playback_endpoint);
    }
    for control in &mut graph.hardware_controls {
        control.reference = remap(&control.reference);
    }
    for (old_ref, new_ref) in map {
        graph.rekey_provenance(&old_ref, &new_ref);
    }
}

#[test]
fn restart_seals_two_live_streams_before_stop_group_request() {
    let _disposition_guard = GLOBAL_DISPOSITION_LOCK.lock().unwrap();
    let temp = TempRoot::new("sup-seal");
    let path = temp.path().join("supervisor.sock");
    let authority = setup();
    let probe_authority = authority.authority.clone();
    let admission_open_at_stop = Arc::new(Mutex::new(None::<bool>));
    let recorded = admission_open_at_stop.clone();
    let _fixture = FixtureSupervisor::start(
        &path,
        Box::new(move |request| {
            if request["op"] == "StopGroup" {
                *recorded.lock().unwrap() = Some(probe_authority.admission_open());
                return Some(accepted_stop(request));
            }
            default_responder(request)
        }),
    );
    let client = Arc::new(SupervisorClient::new(supervisor_config(&path, GROUP)));
    authority.authority.set_supervisor(client);
    assert!(authority.authority.refresh_admission().is_verified());
    assert!(authority
        .authority
        .load_admitted_graph(authority.graph.clone()));
    let conn = authority
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let cap = capture_ref(&authority, "cap-a1");
    let play = play_ref(&authority, "play-a1");
    let cap_binding = bind(
        &authority,
        &context_a().seat.unwrap(),
        &cap,
        BindingMode::StreamRoute,
    );
    let play_binding = bind(
        &authority,
        &context_a().seat.unwrap(),
        &play,
        BindingMode::StreamRoute,
    );
    grant_consent(&authority, &peer_a(), StreamCategory::Capture, &cap);
    let (capture_stream, _, _, capture_fd) = active_stream(
        &authority,
        conn,
        &context_a(),
        StreamCategory::Capture,
        &cap_binding,
        &cap,
    );
    let (playback_stream, _, _, playback_fd) = active_stream(
        &authority,
        conn,
        &context_a(),
        StreamCategory::Playback,
        &play_binding,
        &play,
    );
    set_nonblocking(&capture_fd);
    set_nonblocking(&playback_fd);
    assert_eq!(read_available(&capture_fd), b"media");
    assert_eq!(read_available(&playback_fd), b"media");
    authority
        .backend
        .set_restart_failure(Some("graph final readback lag"));

    let started = Instant::now();
    let before_close_ns = monotonic_now_ns();
    let records = authority.authority.restart_service();
    let elapsed = started.elapsed();
    let after_restart_ns = monotonic_now_ns();
    assert!(
        elapsed < Duration::from_millis(800),
        "restart with two live streams and supervisor must stay bounded, took {elapsed:?}"
    );
    let stop_requests = _fixture
        .requests()
        .into_iter()
        .filter(|request| request["op"] == "StopGroup")
        .collect::<Vec<_>>();
    assert_eq!(
        stop_requests.len(),
        1,
        "failed restart must send exactly one StopGroup request"
    );
    let stop_id = stop_group_request_id(&stop_requests[0]);
    assert_eq!(stop_requests[0]["reason"], "graph_failed");
    assert_eq!(stop_requests[0]["group"], GROUP);
    let issued_at_ns = stop_requests[0]["close_timing"]["issued_at_ns"]
        .as_u64()
        .expect("fault-group StopGroup must carry close_timing.issued_at_ns");
    let deadline_ns = stop_requests[0]["close_timing"]["deadline_ns"]
        .as_u64()
        .expect("fault-group StopGroup must carry close_timing.deadline_ns");
    assert_eq!(
        deadline_ns - issued_at_ns,
        500_000_000,
        "audiod must report issued_at + 500 ms without recalculating on send"
    );
    if let (Some(before), Some(after)) = (before_close_ns, after_restart_ns) {
        assert!(
            issued_at_ns >= before && issued_at_ns <= after,
            "close timing must be captured when the close was issued"
        );
    }
    assert_eq!(
        *admission_open_at_stop.lock().unwrap(),
        Some(false),
        "local admission must already be sealed when StopGroup reaches the supervisor"
    );
    assert!(
        wait_fd_closed(&capture_fd, Duration::from_millis(200))
            && wait_fd_closed(&playback_fd, Duration::from_millis(200)),
        "both live media deliveries must be shut down by the local seal"
    );
    for stream in [&capture_stream, &playback_stream] {
        let record = records
            .iter()
            .find(|record| {
                record
                    .stream
                    .as_ref()
                    .map(|item| item.id == stream.id)
                    .unwrap_or(false)
            })
            .unwrap_or_else(|| panic!("missing restart revocation for stream {stream:?}"));
        assert_eq!(record.result, "quarantined");
        assert!(
            record.evidence.contains("local seal before StopGroup")
                && record.evidence.contains("sealed_streams=2"),
            "record must carry the local seal evidence naming both sealed streams: {}",
            record.evidence
        );
        assert!(
            record
                .evidence
                .contains(&format!("StopGroup request={stop_id}"))
                && record.evidence.contains(&format!("group={GROUP}")),
            "record must name the original stop request and group generation: {}",
            record.evidence
        );
    }
    let history = authority.authority.revocations();
    for record in &records {
        let matching = history
            .iter()
            .filter(|entry| entry.revocation_id == record.revocation_id)
            .collect::<Vec<_>>();
        assert_eq!(
            matching.len(),
            1,
            "returned record must be in audit history once"
        );
        assert_eq!(matching[0].result, "quarantined");
        assert_eq!(matching[0].evidence, record.evidence);
    }
}

fn wait_fd_closed(fd: &OwnedFd, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        let mut pollfd = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pollfd, 1, 5) };
        if rc > 0 {
            let mut byte = [0u8; 1];
            let count = unsafe { libc::read(fd.as_raw_fd(), byte.as_mut_ptr().cast(), 1) };
            if count == 0 {
                return true;
            }
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
// The serialization lock is intentionally held across the awaited daemon run:
// the restart test escalates stop requests through the same process-global
// supervisor disposition, so the two tests must not overlap at all.
#[allow(clippy::await_holding_lock)]
async fn supervisor_stop_seals_listeners_before_stop_group_request() {
    let _disposition_guard = GLOBAL_DISPOSITION_LOCK.lock().unwrap();
    let temp = TempRoot::new("sup-daemon-order");
    let control = temp.path().join("control.sock");
    let role = temp.path().join("role.sock");
    let supervisor_path = temp.path().join("supervisor.sock");
    let control_probe = control.clone();
    let role_probe = role.clone();
    let listeners_sealed_at_stop = Arc::new(Mutex::new(None::<(bool, bool, Instant)>));
    let recorded = listeners_sealed_at_stop.clone();
    let _fixture = FixtureSupervisor::start(
        &supervisor_path,
        Box::new(move |request| {
            if request["op"] == "StopGroup" {
                let control_open = UnixStream::connect(&control_probe).is_ok();
                let role_open = UnixStream::connect(&role_probe).is_ok();
                *recorded.lock().unwrap() = Some((control_open, role_open, Instant::now()));
                return Some(accepted_stop(request));
            }
            default_responder(request)
        }),
    );
    let config = DaemonConfig {
        socket_path: control.clone(),
        role_socket: role.clone(),
        session_directory: Arc::new(luwe_audiod::identity::EmptyDirectory),
        role_issuer: Arc::new(luwe_audiod::identity::ClosedRoleIssuer),
        authorization: None,
        lifecycle: Arc::new(daemon::EmptyLifecycleSource),
        driver_interval: Duration::from_millis(10),
        supervisor: Some(supervisor_config(&supervisor_path, GROUP)),
    };
    let supervisor = Arc::new(daemon::SystemSupervisor::new());
    let handle = tokio::spawn(daemon::run_with_supervisor(config, supervisor.clone()));
    let ready_deadline = Instant::now() + Duration::from_secs(5);
    while !control.exists() || !role.exists() {
        if handle.is_finished() {
            let result = handle.await.expect("daemon task must not panic");
            panic!("daemon task finished before binding sockets: {result:?}");
        }
        assert!(
            Instant::now() < ready_deadline,
            "daemon must bind control and role sockets before stop"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let started = Instant::now();
    supervisor.request_stop("supervisor ordering test");
    let result = tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("supervisor stop must return inside the bounded window")
        .expect("daemon task must not panic");
    let exit_at = Instant::now();
    let elapsed = started.elapsed();
    let deadline = supervisor
        .stop_deadline()
        .expect("the external stop must publish one absolute deadline");
    let error = result.expect_err("supervisor stop must exit non-zero");
    assert!(
        error.contains("system supervisor stop requested"),
        "{error}"
    );
    assert!(error.contains("supervisor ordering test"), "{error}");
    let (control_open, role_open, arrived_at) = listeners_sealed_at_stop
        .lock()
        .unwrap()
        .expect("fixture must receive the StopGroup request");
    assert!(
        !control_open && !role_open,
        "control and role listeners must already be sealed when StopGroup is sent"
    );
    assert!(
        arrived_at < deadline,
        "StopGroup must reach the supervisor before the one deadline: arrived={arrived_at:?} deadline={deadline:?}"
    );
    let stop_requests = _fixture
        .requests()
        .into_iter()
        .filter(|request| request["op"] == "StopGroup")
        .collect::<Vec<_>>();
    assert_eq!(stop_requests.len(), 1);
    assert_eq!(stop_requests[0]["reason"], "authority_lost");
    assert_eq!(stop_requests[0]["group"], GROUP);
    assert_eq!(stop_requests[0]["boot"], read_boot_id().unwrap());
    assert!(
        deadline <= started + SUPERVISOR_STOP_BUDGET + Duration::from_millis(50),
        "the stop deadline must be created at the request observation: {deadline:?} vs {started:?}"
    );
    assert!(
        exit_at <= deadline + Duration::from_millis(150),
        "bounded StopGroup + driver stop must stay inside the one deadline: exit={exit_at:?} deadline={deadline:?} elapsed={elapsed:?}"
    );
}

#[test]
fn stop_group_observes_media_and_admission_sealed_at_request_time() {
    let _disposition_guard = GLOBAL_DISPOSITION_LOCK.lock().unwrap();
    let temp = TempRoot::new("sup-seal-at-request");
    let path = temp.path().join("supervisor.sock");
    let authority = setup();
    let probe = Arc::new(Mutex::new(RequestTimeProbe::default()));
    let observed = Arc::new(Mutex::new(None::<StopTimeObservation>));
    let _fixture = FixtureSupervisor::start(
        &path,
        observe_seal_at_stop_group(probe.clone(), observed.clone()),
    );
    let client = Arc::new(SupervisorClient::new(supervisor_config(&path, GROUP)));
    authority.authority.set_supervisor(client.clone());
    assert!(authority.authority.refresh_admission().is_verified());
    assert!(authority
        .authority
        .load_admitted_graph(authority.graph.clone()));
    let conn = authority
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let cap = capture_ref(&authority, "cap-a1");
    let play = play_ref(&authority, "play-a1");
    let cap_binding = bind(
        &authority,
        &context_a().seat.unwrap(),
        &cap,
        BindingMode::StreamRoute,
    );
    let play_binding = bind(
        &authority,
        &context_a().seat.unwrap(),
        &play,
        BindingMode::StreamRoute,
    );
    grant_consent(&authority, &peer_a(), StreamCategory::Capture, &cap);
    let (cap_stream, _, _, capture_fd) = active_stream(
        &authority,
        conn,
        &context_a(),
        StreamCategory::Capture,
        &cap_binding,
        &cap,
    );
    let (play_stream, _, _, playback_fd) = active_stream(
        &authority,
        conn,
        &context_a(),
        StreamCategory::Playback,
        &play_binding,
        &play,
    );
    set_nonblocking(&capture_fd);
    set_nonblocking(&playback_fd);
    assert_eq!(read_available(&capture_fd), b"media");
    assert_eq!(read_available(&playback_fd), b"media");

    // The daemon stop path seals local effects and then sends `StopGroup`
    // without waiting for driver, authority or graph I/O. The supervisor
    // observes, inside its receive callback at the moment `StopGroup` arrives,
    // that admission, the existing connection effect gate and both live media
    // deliveries are already sealed.
    {
        let mut probe = probe.lock().unwrap();
        probe.authority = Some(authority.authority.clone());
        probe.capture_stream = Some(cap_stream.id.clone());
        probe.playback_stream = Some(play_stream.id.clone());
        probe.capture_fd = Some(capture_fd.as_raw_fd());
        probe.playback_fd = Some(playback_fd.as_raw_fd());
        probe.call_started = Some(Instant::now());
    }
    let seal = authority.authority.seal_local_effects("supervisor stop");
    {
        let mut probe = probe.lock().unwrap();
        probe.seal_started = Some(Instant::now());
    }
    assert_eq!(seal.shutdown_media_fds, 2, "seal must shut both media fds");
    client
        .stop_group(StopReason::AuthorityLost)
        .expect("StopGroup must be sent right after the local seal");
    let observation = observed
        .lock()
        .unwrap()
        .clone()
        .expect("the supervisor must observe StopGroup");
    assert!(
        !observation.admission_open && observation.effects_sealed,
        "control admission and the existing connection effect gate must be sealed at StopGroup time: {observation:?}"
    );
    assert!(
        !observation.capture_live && !observation.playback_live,
        "both media records must already be shut at StopGroup time: {observation:?}"
    );
    assert!(
        observation.capture_closed && observation.playback_closed,
        "both media client fds must already see EOF at StopGroup time: {observation:?}"
    );
    assert!(
        observation
            .since_call
            .map(|elapsed| elapsed < Duration::from_millis(300))
            .unwrap_or(false),
        "seal and StopGroup must stay bounded: {observation:?}"
    );
    assert!(
        observation
            .since_seal
            .map(|elapsed| elapsed < Duration::from_millis(200))
            .unwrap_or(false),
        "StopGroup must be sent immediately after the local seal: {observation:?}"
    );
}

#[test]
fn seal_local_effects_stays_bounded_while_state_lock_is_held() {
    let _disposition_guard = GLOBAL_DISPOSITION_LOCK.lock().unwrap();
    let temp = TempRoot::new("sup-bounded-seal");
    let path = temp.path().join("supervisor.sock");
    let authority = setup();
    let probe = Arc::new(Mutex::new(RequestTimeProbe::default()));
    let observed = Arc::new(Mutex::new(None::<StopTimeObservation>));
    let _fixture = FixtureSupervisor::start(
        &path,
        observe_seal_at_stop_group(probe.clone(), observed.clone()),
    );
    let client = Arc::new(SupervisorClient::new(supervisor_config(&path, GROUP)));
    authority.authority.set_supervisor(client.clone());
    assert!(authority.authority.refresh_admission().is_verified());
    assert!(authority
        .authority
        .load_admitted_graph(authority.graph.clone()));
    let conn = authority
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let cap = capture_ref(&authority, "cap-a1");
    let play = play_ref(&authority, "play-a1");
    let cap_binding = bind(
        &authority,
        &context_a().seat.unwrap(),
        &cap,
        BindingMode::StreamRoute,
    );
    let play_binding = bind(
        &authority,
        &context_a().seat.unwrap(),
        &play,
        BindingMode::StreamRoute,
    );
    grant_consent(&authority, &peer_a(), StreamCategory::Capture, &cap);
    let (capture_stream, _, _, capture_fd) = active_stream(
        &authority,
        conn,
        &context_a(),
        StreamCategory::Capture,
        &cap_binding,
        &cap,
    );
    let (playback_stream, _, _, playback_fd) = active_stream(
        &authority,
        conn,
        &context_a(),
        StreamCategory::Playback,
        &play_binding,
        &play,
    );
    set_nonblocking(&capture_fd);
    set_nonblocking(&playback_fd);
    assert_eq!(read_available(&capture_fd), b"media");
    assert_eq!(read_available(&playback_fd), b"media");
    // A media open in flight holds the shared `State` lock for longer than the
    // seal window without sealing anything itself.
    let extra = create_stream(&authority, conn, &context_a(), StreamCategory::Playback);
    let extra_lease = authorize_endpoint(&authority, conn, &context_a(), &play, &play_binding);
    route_stream(
        &authority,
        conn,
        &context_a(),
        &extra,
        &play_binding,
        &play,
        &extra_lease,
        None,
    )
    .expect("route the state-holder stream");
    let extra_open = open_media(
        &authority,
        conn,
        &context_a(),
        "open_playback",
        &extra,
        &play_binding,
    )
    .expect("open the state-holder stream");
    let extra_offer = extra_open["media_offer"]
        .as_str()
        .expect("media offer")
        .to_string();
    authority
        .backend
        .set_open_stream_delay(Some(Duration::from_millis(500)));
    let before_open = authority.backend.open_stream_calls();
    let holder_authority = authority.authority.clone();
    let holder = std::thread::spawn(move || holder_authority.take_media_handle(conn, &extra_offer));
    wait_until(
        "the media open to hold the State lock",
        Duration::from_secs(2),
        || authority.backend.open_stream_calls() > before_open,
    );
    {
        let mut probe = probe.lock().unwrap();
        probe.authority = Some(authority.authority.clone());
        probe.capture_stream = Some(capture_stream.id.clone());
        probe.playback_stream = Some(playback_stream.id.clone());
        probe.capture_fd = Some(capture_fd.as_raw_fd());
        probe.playback_fd = Some(playback_fd.as_raw_fd());
        probe.call_started = Some(Instant::now());
    }
    let started = Instant::now();
    let seal = authority.authority.seal_local_effects("supervisor stop");
    let seal_elapsed = started.elapsed();
    assert!(
        seal_elapsed < Duration::from_millis(250),
        "sealing must not wait on a `State` lock holder: {seal_elapsed:?}"
    );
    {
        let mut probe = probe.lock().unwrap();
        probe.seal_started = Some(Instant::now());
    }
    assert!(!authority.authority.admission_open());
    assert!(
        seal.evidence.contains(&format!("group={GROUP}"))
            && seal.evidence.contains("state_seal=deferred"),
        "seal evidence must name the group generation and the deferred state seal: {}",
        seal.evidence
    );
    assert_eq!(seal.shutdown_media_fds, 2, "seal must shut both media fds");
    let receipt = client
        .stop_group(StopReason::AuthorityLost)
        .expect("StopGroup must still be sent while `State` is held");
    assert_eq!(receipt.group, GROUP);
    let observation = observed
        .lock()
        .unwrap()
        .clone()
        .expect("the supervisor must observe StopGroup while State is held");
    assert!(
        !observation.admission_open && observation.effects_sealed,
        "control admission and the existing connection effect gate must be sealed at StopGroup time: {observation:?}"
    );
    assert!(
        !observation.capture_live && !observation.playback_live,
        "both media records must already be shut while the State holder is active: {observation:?}"
    );
    assert!(
        observation.capture_closed && observation.playback_closed,
        "both media client fds must already see EOF while the State holder is active: {observation:?}"
    );
    assert!(
        observation
            .since_call
            .map(|elapsed| elapsed < Duration::from_millis(300))
            .unwrap_or(false),
        "seal and StopGroup must stay bounded while State is held: {observation:?}"
    );
    assert!(
        observation
            .since_seal
            .map(|elapsed| elapsed < Duration::from_millis(200))
            .unwrap_or(false),
        "StopGroup must be sent immediately after the local seal while State is held: {observation:?}"
    );
    let held_open = holder.join().expect("state holder thread must not panic");
    let error = held_open.expect_err("the in-flight media open must be refused after the seal");
    assert_eq!(error.code, ERR_AUTHORITY_UNAVAILABLE);
    assert_eq!(
        authority.backend.open_stream_count(),
        2,
        "only the two pre-existing active streams remain; the in-flight open was closed"
    );
    authority.authority.expire_due();
}

#[test]
fn verified_receipt_issued_before_seal_cannot_reopen_admission() {
    let temp = TempRoot::new("sup-pre-seal-verified");
    let path = temp.path().join("supervisor.sock");
    let harness = setup();
    let _fixture = FixtureSupervisor::start(&path, Box::new(default_responder));
    let client = Arc::new(SupervisorClient::new(supervisor_config(&path, GROUP)));
    harness.authority.set_supervisor(client);
    assert!(harness.authority.refresh_admission().is_verified());
    let prior_request_id = match harness.authority.admission_outcome() {
        AdmissionOutcome::Verified { request_id, .. } => request_id,
        other => panic!("expected verified: {other:?}"),
    };
    harness.authority.seal_local_effects("stop");
    // The supervisor keeps answering `verified` for the same generation; the
    // seal is irreversible and a late receipt must not reopen admission.
    let outcome = harness.authority.refresh_admission();
    assert!(
        !outcome.is_verified(),
        "a verified receipt for a sealed generation must not reopen: {outcome:?}"
    );
    assert!(!harness.authority.admission_open());
    let quarantine = harness
        .authority
        .admission_quarantine()
        .expect("sealed generation keeps a quarantine record");
    assert!(
        quarantine.detail.contains("sealed for this generation"),
        "{}",
        quarantine.detail
    );
    assert_ne!(
        quarantine.request_id, prior_request_id,
        "the late receipt must name its own request, not reuse the pre-seal one"
    );
    let first_late_request_id = quarantine.request_id.clone();
    let first_late_detail = quarantine.detail.clone();
    // A second late receipt must not rewrite the sealed generation's
    // diagnostics or reopen the gate.
    let second = harness.authority.refresh_admission();
    assert!(
        !second.is_verified(),
        "a second late verified receipt must not reopen admission: {second:?}"
    );
    assert!(harness.authority.effects_sealed());
    let after = harness
        .authority
        .admission_quarantine()
        .expect("the sealed generation keeps its first quarantine record");
    assert_eq!(
        after.request_id, first_late_request_id,
        "a later receipt must not rewrite the existing quarantine request id"
    );
    assert_eq!(
        after.detail, first_late_detail,
        "a later receipt must not rewrite the existing quarantine detail"
    );
    assert!(
        !harness.authority.load_admitted_graph(harness.graph.clone()),
        "a sealed generation must not load a graph"
    );
}

#[test]
fn lease_commit_after_seal_is_refused() {
    let temp = TempRoot::new("sup-commit-seal");
    let path = temp.path().join("supervisor.sock");
    let harness = setup();
    let _fixture = FixtureSupervisor::start(&path, Box::new(default_responder));
    let client = Arc::new(SupervisorClient::new(supervisor_config(&path, GROUP)));
    harness.authority.set_supervisor(client);
    assert!(harness.authority.refresh_admission().is_verified());
    assert!(harness.authority.load_admitted_graph(harness.graph.clone()));
    let conn = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    harness.authority.seal_local_effects("stop");
    let result = perform(
        &harness,
        conn,
        &context_a(),
        "create_stream",
        &context_a().domain,
        None,
        None,
        json!({"category": "capture"}),
    );
    let error = result.expect_err("a lease committed after a seal must be refused");
    assert_eq!(
        error.code, ERR_AUTHORITY_UNAVAILABLE,
        "sealed generation must refuse a new lease: {error:?}"
    );
}

#[test]
fn lost_supervisor_seals_active_media_and_publishes_stop_event() {
    let _disposition_guard = GLOBAL_DISPOSITION_LOCK.lock().unwrap();
    let temp = TempRoot::new("sup-lost-seal");
    let path = temp.path().join("supervisor.sock");
    let harness = setup();
    let fixture = FixtureSupervisor::start(&path, Box::new(default_responder));
    let client = Arc::new(SupervisorClient::new(supervisor_config(&path, GROUP)));
    harness.authority.set_supervisor(client);
    assert!(harness.authority.refresh_admission().is_verified());
    assert!(harness.authority.load_admitted_graph(harness.graph.clone()));
    let conn = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let cap = capture_ref(&harness, "cap-a1");
    let binding = bind(
        &harness,
        &context_a().seat.unwrap(),
        &cap,
        BindingMode::StreamRoute,
    );
    grant_consent(&harness, &peer_a(), StreamCategory::Capture, &cap);
    let (_stream, _, _, capture_fd) = active_stream(
        &harness,
        conn,
        &context_a(),
        StreamCategory::Capture,
        &binding,
        &cap,
    );
    set_nonblocking(&capture_fd);
    assert_eq!(read_available(&capture_fd), b"media");
    let supervisor = Arc::new(daemon::SystemSupervisor::new());
    luwe_audiod::adapters::install_supervisor_disposition(supervisor.clone());
    drop(fixture);
    let started = Instant::now();
    assert!(
        !harness.authority.probe_supervisor(),
        "a lost supervisor must fail the identity probe"
    );
    assert!(!harness.authority.admission_open());
    assert!(harness.authority.effects_sealed());
    assert!(
        wait_fd_closed(&capture_fd, Duration::from_millis(200)),
        "losing supervision must seal the active media delivery"
    );
    assert!(
        supervisor.stop_requested(),
        "lost supervision must publish a stop event for the daemon"
    );
    let reason = supervisor.stop_reason().expect("stop reason");
    assert!(
        reason.contains("supervisor lost"),
        "stop reason must name lost supervision: {reason}"
    );
    let deadline = supervisor.stop_deadline().expect("stop deadline");
    assert!(
        deadline >= started && deadline <= started + Duration::from_millis(600),
        "lost supervision must publish one deadline from the first loss observation: {deadline:?}"
    );
    // The driver owns only the local seal and the stop event. Evidence and
    // quarantine are written by the daemon, and a repeated probe must neither
    // re-seal nor publish a new event.
    assert!(
        harness.authority.stop_evidence().is_empty(),
        "the driver must not write supervisor stop evidence itself"
    );
    assert!(
        harness.authority.deferred_admission_quarantine().is_none(),
        "the driver must not write quarantine diagnostics itself"
    );
    assert!(!harness.authority.probe_supervisor());
    assert_eq!(
        supervisor.stop_deadline(),
        Some(deadline),
        "a repeated probe must not replace the first stop event deadline"
    );
    let first_seal = harness.authority.seal_local_effects("repeat seal");
    assert_eq!(
        first_seal.shutdown_media_fds, 1,
        "a repeated seal must preserve the first media shutdown count"
    );
    assert!(
        first_seal.evidence.contains("state_seal=applied"),
        "the repeated seal must complete the state half once: {}",
        first_seal.evidence
    );
    let second_seal = harness.authority.seal_local_effects("third seal");
    assert_eq!(
        second_seal.revocation_id, first_seal.revocation_id,
        "an idempotent seal must return the same local seal report"
    );
    assert_eq!(
        second_seal.shutdown_media_fds, 1,
        "an idempotent seal must not reset the media shutdown count"
    );
    assert_eq!(second_seal.evidence, first_seal.evidence);
}

#[test]
fn stop_event_published_before_handler_install_runs_handler_immediately() {
    let _disposition_guard = GLOBAL_DISPOSITION_LOCK.lock().unwrap();
    let supervisor = daemon::SystemSupervisor::new();
    let started = Instant::now();
    supervisor.request_stop("early supervisor stop");
    let deadline = supervisor
        .stop_deadline()
        .expect("the early stop must publish one deadline");
    assert!(
        deadline >= started && deadline <= started + Duration::from_millis(600),
        "the early stop deadline must come from its own observation: {deadline:?}"
    );
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(Mutex::new(None::<String>));
    let handler_calls = calls.clone();
    let handler_seen = seen.clone();
    supervisor.install_stop_handler(Arc::new(move |reason| {
        handler_calls.fetch_add(1, Ordering::SeqCst);
        *handler_seen.lock().unwrap() = Some(reason.to_string());
    }));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "installing a handler after the event must seal immediately"
    );
    assert_eq!(
        seen.lock().unwrap().as_deref(),
        Some("early supervisor stop"),
        "the immediate handler must receive the first event reason"
    );
    supervisor.request_stop("later supervisor stop");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "a later stop must not run the handler a second time"
    );
    assert_eq!(
        supervisor.stop_deadline(),
        Some(deadline),
        "a later stop must not replace the one-shot event deadline"
    );
    assert_eq!(
        supervisor.stop_reason().as_deref(),
        Some("early supervisor stop"),
        "a later stop must not replace the one-shot event reason"
    );
}

#[test]
fn connected_complete_evidence_with_wrong_supervisor_invocation_is_not_admitted() {
    let temp = TempRoot::new("sup-binding-mismatch");
    let path = temp.path().join("supervisor.sock");
    let harness = setup();
    let _fixture = FixtureSupervisor::start(&path, Box::new(default_responder));
    let mut config = supervisor_config(&path, GROUP);
    config.expected_supervisor_invocation = Some(OTHER_SUP_ID.to_string());
    let client = Arc::new(SupervisorClient::new(config));
    harness.authority.set_supervisor(client);
    let outcome = harness.authority.refresh_admission();
    assert!(
        !outcome.is_verified(),
        "connected candidate with complete evidence but a mismatched supervisor invocation must not be admitted: {outcome:?}"
    );
    assert!(!harness.authority.admission_open());
    let quarantine = harness
        .authority
        .admission_quarantine()
        .expect("binding mismatch keeps a quarantine record");
    assert!(
        quarantine.detail.contains("supervisor instance mismatch"),
        "{}",
        quarantine.detail
    );
}

#[test]
fn connected_candidate_without_supervisor_binding_is_not_admitted() {
    let temp = TempRoot::new("sup-binding-missing");
    let path = temp.path().join("supervisor.sock");
    let harness = setup();
    let _fixture = FixtureSupervisor::start(&path, Box::new(default_responder));
    let mut config = supervisor_config(&path, GROUP);
    config.expected_supervisor_invocation = None;
    let client = Arc::new(SupervisorClient::new(config));
    harness.authority.set_supervisor(client);
    let outcome = harness.authority.refresh_admission();
    assert!(
        !outcome.is_verified(),
        "a candidate without a supervisor startup binding must not be admitted: {outcome:?}"
    );
    assert!(!harness.authority.admission_open());
    let quarantine = harness
        .authority
        .admission_quarantine()
        .expect("missing binding keeps a quarantine record");
    assert!(
        quarantine
            .detail
            .contains("startup invocation binding is not configured"),
        "{}",
        quarantine.detail
    );
}

#[test]
fn stop_group_ledger_tracks_one_takeover_replay_and_conflict() {
    let temp = TempRoot::new("sup-ledger");
    let path = temp.path().join("supervisor.sock");
    let ledger = Arc::new(Mutex::new(std::collections::HashMap::<String, Json>::new()));
    let ledger_for_fixture = ledger.clone();
    let fixture = FixtureSupervisor::start(
        &path,
        Box::new(move |request| {
            if request["op"] != "StopGroup" {
                return default_responder(request);
            }
            let id = stop_group_request_id(request);
            if let Some(cached) = ledger_for_fixture.lock().unwrap().get(&id).cloned() {
                return Some(cached);
            }
            let receipt = accepted_stop(request);
            ledger_for_fixture
                .lock()
                .unwrap()
                .insert(id, receipt.clone());
            Some(receipt)
        }),
    );
    let client = SupervisorClient::new(supervisor_config(&path, GROUP));
    let first = client
        .stop_group(StopReason::GraphFailed)
        .expect("first takeover accepted");
    assert_eq!(first.group, GROUP);
    let replay = client
        .stop_group(StopReason::GraphFailed)
        .expect("same-reason replay reads the original receipt");
    assert_eq!(replay, first);
    let conflict = client
        .stop_group(StopReason::AuthorityLost)
        .expect_err("a changed reason on the bound request is a conflict");
    assert_eq!(conflict.code, ERR_CONFLICT);
    let stop_requests = fixture
        .requests()
        .into_iter()
        .filter(|request| request["op"] == "StopGroup")
        .collect::<Vec<_>>();
    assert_eq!(
        stop_requests.len(),
        1,
        "only the original takeover reaches the supervisor; replay and conflict are local"
    );
    assert_eq!(
        ledger.lock().unwrap().len(),
        1,
        "one takeover in the ledger"
    );
    assert_eq!(
        client.stop_request_id().as_deref(),
        Some(first.request_id.as_str()),
        "the conflict must not rebind the stop handshake"
    );
}

#[test]
fn stop_group_error_packet_without_v1_is_rejected() {
    let temp = TempRoot::new("sup-no-v");
    let path = temp.path().join("supervisor.sock");
    let _fixture = FixtureSupervisor::start(
        &path,
        Box::new(|request| {
            Some(json!({
                "op": "StopGroup",
                "id": request["id"],
                "status": "error",
                "code": "not_authorized"
            }))
        }),
    );
    let client = SupervisorClient::new(supervisor_config(&path, GROUP));
    let error = client
        .stop_group(StopReason::GraphFailed)
        .expect_err("a v1 error packet without v must be rejected");
    assert_eq!(error.code, ERR_AUTHORITY_UNAVAILABLE);
    assert!(
        error
            .detail
            .clone()
            .unwrap_or_default()
            .contains("missing protocol version"),
        "{}",
        error.detail.unwrap_or_default()
    );
}

#[test]
fn stop_group_error_packet_without_group_or_evidence_maps_code() {
    let temp = TempRoot::new("sup-error-no-group");
    let path = temp.path().join("supervisor.sock");
    let _fixture = FixtureSupervisor::start(
        &path,
        Box::new(|request| {
            Some(json!({
                "v": 1,
                "op": "StopGroup",
                "id": request["id"],
                "status": "error",
                "code": "stale_generation"
            }))
        }),
    );
    let client = SupervisorClient::new(supervisor_config(&path, GROUP));
    let error = client
        .stop_group(StopReason::GraphFailed)
        .expect_err("a v1 error packet without group or evidence must still map its code");
    assert_eq!(error.code, ERR_STALE_GENERATION);
    assert_eq!(
        client.last_stop_error().map(|item| item.code),
        Some(ERR_STALE_GENERATION.to_string())
    );
}

#[test]
fn supervisor_stop_deadlines_include_client_lock_wait() {
    let temp = TempRoot::new("sup-client-lock-deadline");
    let path = temp.path().join("supervisor.sock");
    let entered = Arc::new(AtomicBool::new(false));
    let entered_fixture = entered.clone();
    let _fixture = FixtureSupervisor::start(
        &path,
        Box::new(move |request| {
            if request["op"] == "ReadAdmission" {
                entered_fixture.store(true, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(300));
            }
            default_responder(request)
        }),
    );
    let client = Arc::new(SupervisorClient::new(supervisor_config(&path, GROUP)));
    client
        .prepare_stop(StopReason::CloseUnproven)
        .expect("prepare the stop handshake before the lock is held");
    let read_client = client.clone();
    let reader = std::thread::spawn(move || read_client.read_admission());
    wait_until(
        "the slow ReadAdmission to hold the supervisor client lock",
        Duration::from_secs(2),
        || entered.load(Ordering::SeqCst),
    );
    std::thread::sleep(Duration::from_millis(20));

    let started = Instant::now();
    let send_error = client
        .send_prepared_stop_until(started + Duration::from_millis(40))
        .expect_err("sending a prepared StopGroup must respect its client lock deadline");
    let elapsed = started.elapsed();
    assert_eq!(send_error.code, ERR_AUTHORITY_UNAVAILABLE);
    assert!(
        elapsed < Duration::from_millis(150),
        "StopGroup send must be bounded by its deadline, not the client lock holder: {elapsed:?}"
    );
    assert!(
        send_error
            .detail
            .clone()
            .unwrap_or_default()
            .contains("client lock deadline expired before StopGroup"),
        "{}",
        send_error.detail.unwrap_or_default()
    );

    let started = Instant::now();
    let error = client
        .prepare_stop_until(
            StopReason::CloseUnproven,
            started + Duration::from_millis(40),
        )
        .expect_err("a stop request waiting on the client lock must respect its deadline");
    let elapsed = started.elapsed();
    assert_eq!(error.code, ERR_AUTHORITY_UNAVAILABLE);
    assert!(
        elapsed < Duration::from_millis(150),
        "stop wait must be bounded by its deadline, not by the client lock holder: {elapsed:?}"
    );
    assert!(
        error
            .detail
            .clone()
            .unwrap_or_default()
            .contains("client lock deadline expired"),
        "{}",
        error.detail.unwrap_or_default()
    );

    let started = Instant::now();
    let id = client.stop_request_id_until(started + Duration::from_millis(30));
    let elapsed = started.elapsed();
    assert!(id.is_none());
    assert!(
        elapsed < Duration::from_millis(150),
        "request id read must respect its deadline while the lock is held: {elapsed:?}"
    );

    let harness = setup();
    harness.authority.set_supervisor(client.clone());
    let started = Instant::now();
    let seal = harness.authority.seal_local_effects("supervisor stop");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(250),
        "local seal including the client lock wait must stay bounded: {elapsed:?}"
    );
    assert!(seal.evidence.contains(&format!("group={GROUP}")));
    assert!(!harness.authority.admission_open());
    let _ = reader.join().expect("slow ReadAdmission thread");
}

#[test]
fn acquire_with_verified_receipt_arriving_after_seal_issues_no_lease() {
    let temp = TempRoot::new("sup-acquire-seal");
    let path = temp.path().join("supervisor.sock");
    let gate = Arc::new((Mutex::new((false, false)), std::sync::Condvar::new()));
    let gate_fixture = gate.clone();
    let _fixture = FixtureSupervisor::start(
        &path,
        Box::new(move |request| {
            if request["op"] == "ReadAdmission" {
                let (lock, cv) = &*gate_fixture;
                let mut state = lock.lock().unwrap();
                state.0 = true;
                cv.notify_all();
                while !state.1 {
                    state = cv.wait(state).unwrap();
                }
                return Some(verified_admission(request));
            }
            default_responder(request)
        }),
    );
    let harness = setup();
    let client = Arc::new(SupervisorClient::new(supervisor_config(&path, GROUP)));
    harness.authority.set_supervisor(client);
    let conn = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let authority = harness.authority.clone();
    let context = context_a();
    let target = context.domain.clone();
    let acquire_thread = std::thread::spawn(move || {
        authority.acquire(
            conn,
            AcquireParams {
                target,
                binding: None,
                action: "create_stream".to_string(),
                context,
                ttl_ms: None,
                intent: None,
            },
        )
    });
    wait_until(
        "the acquire ReadAdmission to reach the supervisor",
        Duration::from_secs(2),
        || gate.0.lock().unwrap().0,
    );
    let seal = harness
        .authority
        .seal_local_effects("stop before lease commit");
    assert!(seal.evidence.contains(&format!("group={GROUP}")));
    {
        let (lock, cv) = &*gate;
        let mut state = lock.lock().unwrap();
        state.1 = true;
        cv.notify_all();
    }
    let error = acquire_thread
        .join()
        .expect("acquire thread must not panic")
        .expect_err("a verified receipt arriving after the seal must not issue a lease");
    assert_eq!(error.code, ERR_AUTHORITY_UNAVAILABLE);
    assert!(!harness.authority.admission_open());
    assert!(harness.authority.effects_sealed());
    let quarantine = harness
        .authority
        .admission_quarantine()
        .expect("the late verified receipt keeps the startup quarantine record");
    assert!(
        quarantine
            .detail
            .contains("has not been verified for this startup"),
        "a late verified receipt must not rewrite the existing diagnostic: {}",
        quarantine.detail
    );
}

#[test]
fn lease_commit_after_initial_admission_check_is_refused_when_sealed() {
    let temp = TempRoot::new("sup-lease-commit-gate");
    let path = temp.path().join("supervisor.sock");
    let harness = setup();
    let _fixture = FixtureSupervisor::start(&path, Box::new(default_responder));
    let client = Arc::new(SupervisorClient::new(supervisor_config(&path, GROUP)));
    harness.authority.set_supervisor(client);
    assert!(harness.authority.refresh_admission().is_verified());
    assert!(harness.authority.load_admitted_graph(harness.graph.clone()));
    let conn = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let gate = Arc::new((Mutex::new((false, false)), std::sync::Condvar::new()));
    harness.liveness.block_alive(gate.clone());
    let authority = harness.authority.clone();
    let context = context_a();
    let target = context.domain.clone();
    let acquire_thread = std::thread::spawn(move || {
        authority.acquire(
            conn,
            AcquireParams {
                target,
                binding: None,
                action: "create_stream".to_string(),
                context,
                ttl_ms: None,
                intent: None,
            },
        )
    });
    wait_until(
        "the acquire to pass admission and hold State in its liveness check",
        Duration::from_secs(2),
        || gate.0.lock().unwrap().0,
    );
    // The acquire has already passed its admission check and holds State;
    // sealing now must reject the lease at its commit point.
    let seal = harness
        .authority
        .seal_local_effects("seal after admission before lease commit");
    assert!(
        seal.evidence.contains("state_seal=deferred"),
        "the acquire holds State, so the state seal is deferred: {}",
        seal.evidence
    );
    {
        let (lock, cv) = &*gate;
        let mut state = lock.lock().unwrap();
        state.1 = true;
        cv.notify_all();
    }
    let error = acquire_thread
        .join()
        .expect("acquire thread must not panic")
        .expect_err(
            "an operation past its initial admission check must not issue a lease after the seal",
        );
    assert_eq!(error.code, ERR_AUTHORITY_UNAVAILABLE);
    assert!(
        error
            .detail
            .clone()
            .unwrap_or_default()
            .contains("no new lease"),
        "{}",
        error.detail.unwrap_or_default()
    );
    assert!(!harness.authority.admission_open());
    assert!(harness.authority.effects_sealed());
    harness.authority.expire_due();
}

#[test]
fn in_flight_media_handle_interleaved_with_seal_issues_no_fd() {
    let temp = TempRoot::new("sup-inflight-fd");
    let path = temp.path().join("supervisor.sock");
    let harness = setup();
    let _fixture = FixtureSupervisor::start(&path, Box::new(default_responder));
    let client = Arc::new(SupervisorClient::new(supervisor_config(&path, GROUP)));
    harness.authority.set_supervisor(client);
    assert!(harness.authority.refresh_admission().is_verified());
    assert!(harness.authority.load_admitted_graph(harness.graph.clone()));
    let conn = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let cap = capture_ref(&harness, "cap-a1");
    let binding = bind(
        &harness,
        &context_a().seat.unwrap(),
        &cap,
        BindingMode::StreamRoute,
    );
    grant_consent(&harness, &peer_a(), StreamCategory::Capture, &cap);
    let stream = create_stream(&harness, conn, &context_a(), StreamCategory::Capture);
    let endpoint_lease = authorize_endpoint(&harness, conn, &context_a(), &cap, &binding);
    route_stream(
        &harness,
        conn,
        &context_a(),
        &stream,
        &binding,
        &cap,
        &endpoint_lease,
        None,
    )
    .expect("route stream");
    let open = open_media(
        &harness,
        conn,
        &context_a(),
        "open_capture",
        &stream,
        &binding,
    )
    .expect("open media");
    let offer = open["media_offer"]
        .as_str()
        .expect("media offer")
        .to_string();
    harness
        .backend
        .set_open_stream_delay(Some(Duration::from_millis(250)));
    let before = harness.backend.open_stream_calls();
    let authority = harness.authority.clone();
    let offer_thread = offer.clone();
    let handle =
        std::thread::spawn(move || authority.take_media_handle(conn, &offer_thread).map(|_| ()));
    wait_until(
        "take_media_handle to enter the graph open",
        Duration::from_secs(2),
        || harness.backend.open_stream_calls() > before,
    );
    let seal = harness
        .authority
        .seal_local_effects("seal during media open");
    assert!(
        seal.evidence.contains("state_seal=deferred"),
        "the open holds State, so the state seal is deferred while the effect gate seals: {}",
        seal.evidence
    );
    let error = handle
        .join()
        .expect("media handle thread must not panic")
        .expect_err(
            "an operation past its initial check must not receive a media fd after the seal",
        );
    assert_eq!(error.code, ERR_AUTHORITY_UNAVAILABLE);
    assert!(
        error
            .detail
            .clone()
            .unwrap_or_default()
            .contains("sealed for this generation"),
        "{}",
        error.detail.unwrap_or_default()
    );
    assert!(!harness.authority.media_fd_live(&stream.id));
    assert_eq!(
        harness.backend.open_stream_count(),
        0,
        "the in-flight graph open must be closed instead of delivered"
    );
    assert_eq!(harness.backend.committed_stream_count(), 0);
}

#[test]
fn in_flight_media_confirmation_interleaved_with_seal_commits_no_media() {
    let temp = TempRoot::new("sup-inflight-confirm");
    let path = temp.path().join("supervisor.sock");
    let harness = setup();
    let _fixture = FixtureSupervisor::start(&path, Box::new(default_responder));
    let client = Arc::new(SupervisorClient::new(supervisor_config(&path, GROUP)));
    harness.authority.set_supervisor(client);
    assert!(harness.authority.refresh_admission().is_verified());
    assert!(harness.authority.load_admitted_graph(harness.graph.clone()));
    let conn = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let cap = capture_ref(&harness, "cap-a1");
    let binding = bind(
        &harness,
        &context_a().seat.unwrap(),
        &cap,
        BindingMode::StreamRoute,
    );
    grant_consent(&harness, &peer_a(), StreamCategory::Capture, &cap);
    let stream = create_stream(&harness, conn, &context_a(), StreamCategory::Capture);
    let endpoint_lease = authorize_endpoint(&harness, conn, &context_a(), &cap, &binding);
    route_stream(
        &harness,
        conn,
        &context_a(),
        &stream,
        &binding,
        &cap,
        &endpoint_lease,
        None,
    )
    .expect("route stream");
    let open = open_media(
        &harness,
        conn,
        &context_a(),
        "open_capture",
        &stream,
        &binding,
    )
    .expect("open media");
    let offer = open["media_offer"]
        .as_str()
        .expect("media offer")
        .to_string();
    let (_, fd) = take_media(&harness, conn, &offer).expect("take media handle");
    send_confirm_frame(&fd, &offer, "capture").expect("send confirmation frame");
    harness
        .backend
        .set_commit_stream_delay(Some(Duration::from_millis(250)));
    let before = harness.backend.commit_stream_calls();
    let authority = harness.authority.clone();
    let offer_thread = offer.clone();
    let handle = std::thread::spawn(move || authority.confirm_media(conn, &offer_thread));
    wait_until(
        "confirm_media to enter the graph commit",
        Duration::from_secs(2),
        || harness.backend.commit_stream_calls() > before,
    );
    let seal = harness
        .authority
        .seal_local_effects("seal during media commit");
    assert_eq!(
        seal.shutdown_media_fds, 1,
        "seal must shut the live media fd"
    );
    let error = handle
        .join()
        .expect("confirmation thread must not panic")
        .expect_err("a media commit in flight during a seal must not become active");
    assert_eq!(error.code, ERR_AUTHORITY_UNAVAILABLE);
    assert!(!harness.authority.media_fd_live(&stream.id));
    assert!(fd_eof_now(fd.as_raw_fd()));
    assert_eq!(
        harness.backend.open_stream_count(),
        0,
        "the graph stream committed during the seal must be closed again"
    );
    assert_eq!(harness.backend.committed_stream_count(), 0);
    let streams = harness.authority.streams();
    let current = streams
        .iter()
        .find(|item| item.reference.id == stream.id)
        .expect("stream record");
    assert_ne!(
        current.state,
        StreamState::Active,
        "the stream must not be published active after the seal"
    );
}

#[test]
fn lost_supervisor_while_state_lock_is_held_seals_media_and_publishes_event() {
    let _disposition_guard = GLOBAL_DISPOSITION_LOCK.lock().unwrap();
    let temp = TempRoot::new("sup-lost-state-held");
    let path = temp.path().join("supervisor.sock");
    let harness = setup();
    let fixture = FixtureSupervisor::start(&path, Box::new(default_responder));
    let client = Arc::new(SupervisorClient::new(supervisor_config(&path, GROUP)));
    harness.authority.set_supervisor(client);
    assert!(harness.authority.refresh_admission().is_verified());
    assert!(harness.authority.load_admitted_graph(harness.graph.clone()));
    let conn = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let cap = capture_ref(&harness, "cap-a1");
    let play = play_ref(&harness, "play-a1");
    let cap_binding = bind(
        &harness,
        &context_a().seat.unwrap(),
        &cap,
        BindingMode::StreamRoute,
    );
    let play_binding = bind(
        &harness,
        &context_a().seat.unwrap(),
        &play,
        BindingMode::StreamRoute,
    );
    grant_consent(&harness, &peer_a(), StreamCategory::Capture, &cap);
    let (capture_stream, _, _, capture_fd) = active_stream(
        &harness,
        conn,
        &context_a(),
        StreamCategory::Capture,
        &cap_binding,
        &cap,
    );
    let (playback_stream, _, _, playback_fd) = active_stream(
        &harness,
        conn,
        &context_a(),
        StreamCategory::Playback,
        &play_binding,
        &play,
    );
    set_nonblocking(&capture_fd);
    set_nonblocking(&playback_fd);
    assert_eq!(read_available(&capture_fd), b"media");
    assert_eq!(read_available(&playback_fd), b"media");
    let extra = create_stream(&harness, conn, &context_a(), StreamCategory::Playback);
    let extra_lease = authorize_endpoint(&harness, conn, &context_a(), &play, &play_binding);
    route_stream(
        &harness,
        conn,
        &context_a(),
        &extra,
        &play_binding,
        &play,
        &extra_lease,
        None,
    )
    .expect("route the state-holder stream");
    let extra_open = open_media(
        &harness,
        conn,
        &context_a(),
        "open_playback",
        &extra,
        &play_binding,
    )
    .expect("open the state-holder stream");
    let extra_offer = extra_open["media_offer"]
        .as_str()
        .expect("media offer")
        .to_string();
    harness
        .backend
        .set_open_stream_delay(Some(Duration::from_millis(700)));
    let before_open = harness.backend.open_stream_calls();
    let holder_authority = harness.authority.clone();
    let holder = std::thread::spawn(move || holder_authority.take_media_handle(conn, &extra_offer));
    wait_until(
        "the media open to hold the State lock",
        Duration::from_secs(2),
        || harness.backend.open_stream_calls() > before_open,
    );
    drop(fixture);
    let supervisor = Arc::new(daemon::SystemSupervisor::new());
    luwe_audiod::adapters::install_supervisor_disposition(supervisor.clone());
    let started = Instant::now();
    let alive = harness.authority.probe_supervisor();
    let elapsed = started.elapsed();
    assert!(!alive, "a lost supervisor must fail the identity probe");
    assert!(
        elapsed < Duration::from_millis(500),
        "the driver's seal and event publish must not wait on the State holder: {elapsed:?}"
    );
    assert!(
        supervisor.stop_requested(),
        "lost supervision must request the bounded failure exit through the installed disposition"
    );
    assert!(
        supervisor
            .stop_reason()
            .unwrap_or_default()
            .contains("supervisor lost"),
        "the failure exit reason must name the lost supervisor: {:?}",
        supervisor.stop_reason()
    );
    let deadline = supervisor
        .stop_deadline()
        .expect("lost supervision must publish the stop deadline");
    assert!(deadline >= started);
    assert!(
        deadline <= started + Duration::from_millis(600),
        "the stop deadline must be created at the first loss observation: {deadline:?}"
    );
    assert!(!harness.authority.admission_open());
    assert!(harness.authority.effects_sealed());
    assert!(!harness.authority.media_fd_live(&capture_stream.id));
    assert!(!harness.authority.media_fd_live(&playback_stream.id));
    assert!(
        fd_eof_now(capture_fd.as_raw_fd()) && fd_eof_now(playback_fd.as_raw_fd()),
        "both live media deliveries must be sealed while the State holder is still active"
    );
    // Evidence and quarantine belong to the daemon; the driver must not write
    // them. The production path test asserts the deferred diagnostics.
    assert!(
        harness.authority.stop_evidence().is_empty(),
        "the driver must not write supervisor stop evidence itself"
    );
    assert!(
        harness.authority.deferred_admission_quarantine().is_none(),
        "the driver must not write quarantine diagnostics itself"
    );
    let held_open = holder.join().expect("state holder thread must not panic");
    let error =
        held_open.expect_err("the in-flight media open must fail after the lost-supervisor seal");
    assert_eq!(error.code, ERR_AUTHORITY_UNAVAILABLE);
    harness.authority.expire_due();
    assert_eq!(
        harness
            .authority
            .reservation_owner(StreamCategory::Capture, "cap-a1"),
        Some(capture_stream.id.clone()),
        "missing close evidence must retain the capture endpoint reservation"
    );
}

#[test]
fn connected_candidate_without_audiod_invocation_is_not_admitted() {
    let temp = TempRoot::new("sup-audiod-invocation-missing");
    let path = temp.path().join("supervisor.sock");
    let fixture = FixtureSupervisor::start(&path, Box::new(default_responder));
    let bound = setup();
    let bound_client = Arc::new(SupervisorClient::new(supervisor_config(&path, GROUP)));
    bound.authority.set_supervisor(bound_client);
    assert!(
        bound.authority.refresh_admission().is_verified(),
        "the connected fixture with a full binding must admit"
    );
    let unbound = setup();
    let mut unbound_config = supervisor_config(&path, GROUP);
    unbound_config.invocation_id = None;
    let unbound_client = Arc::new(SupervisorClient::new(unbound_config));
    unbound.authority.set_supervisor(unbound_client);
    let outcome = unbound.authority.refresh_admission();
    assert!(
        !outcome.is_verified(),
        "the same connected fixture without audiod invocation_id must not be admitted: {outcome:?}"
    );
    assert!(!unbound.authority.admission_open());
    let quarantine = unbound
        .authority
        .admission_quarantine()
        .expect("missing audiod invocation binding keeps a quarantine record");
    assert!(
        quarantine
            .detail
            .contains("invocation binding is not configured"),
        "the rejection must name the missing audiod invocation binding, not a connect error: {}",
        quarantine.detail
    );
    let admissions = fixture
        .requests()
        .into_iter()
        .filter(|request| request["op"] == "ReadAdmission")
        .collect::<Vec<_>>();
    assert_eq!(
        admissions.len(),
        1,
        "only the bound candidate reaches the connected supervisor"
    );
    let request = &admissions[0];
    assert_eq!(request["v"], 1);
    assert_eq!(request["op"], "ReadAdmission");
    assert_eq!(request["boot"], read_boot_id().unwrap());
    assert_eq!(request["group"], GROUP);
    assert!(
        request.get("invocation").is_none(),
        "the frozen v1 ReadAdmission request carries no invocation field: {request}"
    );
    let request_id = request["id"].as_str().expect("request id");
    assert_eq!(request_id.len(), 32);
    assert!(request_id
        .chars()
        .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)));
}

#[test]
fn frozen_v1_admission_response_without_invocation_is_accepted_and_echo_is_required() {
    let temp = TempRoot::new("sup-frozen-admission");
    let path = temp.path().join("supervisor.sock");
    let fixture = FixtureSupervisor::start(&path, Box::new(default_responder));
    let harness = setup();
    let client = Arc::new(SupervisorClient::new(supervisor_config(&path, GROUP)));
    harness.authority.set_supervisor(client);
    let outcome = harness.authority.refresh_admission();
    assert!(
        outcome.is_verified(),
        "the frozen v1 verified response has no invocation field and must be admitted: {outcome:?}"
    );
    let requests = fixture.requests();
    let admission = requests
        .iter()
        .find(|request| request["op"] == "ReadAdmission")
        .expect("ReadAdmission request");
    assert_eq!(admission["v"], 1);
    assert_eq!(admission["boot"], read_boot_id().unwrap());
    assert_eq!(admission["group"], GROUP);
    assert!(
        admission.get("invocation").is_none(),
        "the frozen v1 request carries no invocation field: {admission}"
    );

    for (field, expected_detail) in [
        ("v", "protocol version mismatch"),
        ("op", "missing op"),
        ("id", "missing id"),
        ("boot", "missing boot"),
        ("group", "missing group"),
        ("supervisor", "missing supervisor"),
    ] {
        let temp = TempRoot::new(&format!("sup-echo-{field}"));
        let path = temp.path().join("supervisor.sock");
        let field_owned = field.to_string();
        let _fixture = FixtureSupervisor::start(
            &path,
            Box::new(move |request| {
                if request["op"] == "ReadAdmission" {
                    let mut response = verified_admission(request);
                    response.as_object_mut().unwrap().remove(&field_owned);
                    return Some(response);
                }
                default_responder(request)
            }),
        );
        let harness = setup();
        let client = Arc::new(SupervisorClient::new(supervisor_config(&path, GROUP)));
        harness.authority.set_supervisor(client);
        let outcome = harness.authority.refresh_admission();
        assert!(
            !outcome.is_verified(),
            "{field}: a frozen v1 response missing its echo field must not be admitted: {outcome:?}"
        );
        assert!(!harness.authority.admission_open());
        let quarantine = harness
            .authority
            .admission_quarantine()
            .expect("missing echo field keeps a quarantine record");
        assert!(
            quarantine.detail.contains(expected_detail),
            "{field}: {}",
            quarantine.detail
        );
    }
}

#[test]
fn frozen_v1_stop_response_without_invocation_is_accepted_and_echo_is_required() {
    let temp = TempRoot::new("sup-frozen-stop");
    let path = temp.path().join("supervisor.sock");
    let fixture = FixtureSupervisor::start(&path, Box::new(default_responder));
    let client = SupervisorClient::new(supervisor_config(&path, GROUP));
    let receipt = client
        .stop_group(StopReason::CloseUnproven)
        .expect("the frozen v1 accepted response has no invocation field and must be accepted");
    assert_eq!(receipt.boot, read_boot_id().unwrap());
    assert_eq!(receipt.group, GROUP);
    assert_eq!(receipt.supervisor, SUP_ID);
    let requests = fixture.requests();
    let stop_request = requests
        .iter()
        .find(|request| request["op"] == "StopGroup")
        .expect("StopGroup request");
    assert_eq!(stop_request["v"], 1);
    assert_eq!(stop_request["reason"], "close_unproven");
    assert!(
        stop_request.get("invocation").is_none(),
        "the frozen v1 StopGroup request carries no invocation field: {stop_request}"
    );

    for (field, expected_detail) in [
        ("v", "protocol version mismatch"),
        ("op", "missing op"),
        ("id", "missing id"),
        ("boot", "missing string boot"),
        ("group", "missing string group"),
        ("supervisor", "missing string supervisor"),
    ] {
        let temp = TempRoot::new(&format!("sup-stop-echo-{field}"));
        let path = temp.path().join("supervisor.sock");
        let field_owned = field.to_string();
        let _fixture = FixtureSupervisor::start(
            &path,
            Box::new(move |request| {
                if request["op"] == "StopGroup" {
                    let mut response = accepted_stop(request);
                    response.as_object_mut().unwrap().remove(&field_owned);
                    return Some(response);
                }
                default_responder(request)
            }),
        );
        let client = SupervisorClient::new(supervisor_config(&path, GROUP));
        let error = client
            .stop_group(StopReason::CloseUnproven)
            .expect_err("an accepted StopGroup missing its v1 echo field must be rejected");
        assert_eq!(error.code, ERR_AUTHORITY_UNAVAILABLE);
        assert!(
            error
                .detail
                .clone()
                .unwrap_or_default()
                .contains(expected_detail),
            "{field}: {}",
            error.detail.unwrap_or_default()
        );
    }
}

fn rejected_stop_error_packet(build: impl Fn(&Json) -> Json + Send + 'static) -> ProtocolError {
    let temp = TempRoot::new("sup-strict-error");
    let path = temp.path().join("supervisor.sock");
    let _fixture = FixtureSupervisor::start(&path, Box::new(move |request| Some(build(request))));
    let client = SupervisorClient::new(supervisor_config(&path, GROUP));
    client
        .stop_group(StopReason::CloseUnproven)
        .expect_err("an invalid v1 error packet must be rejected")
}

#[test]
fn stop_group_error_packet_missing_op_or_id_is_rejected() {
    let missing_op = rejected_stop_error_packet(|_| {
        json!({
            "v": 1,
            "status": "error",
            "code": "not_authorized"
        })
    });
    assert_eq!(missing_op.code, ERR_AUTHORITY_UNAVAILABLE);
    assert!(
        missing_op
            .detail
            .clone()
            .unwrap_or_default()
            .contains("missing op"),
        "{}",
        missing_op.detail.unwrap_or_default()
    );
    let missing_id = rejected_stop_error_packet(|_| {
        json!({
            "v": 1,
            "op": "StopGroup",
            "status": "error",
            "code": "not_authorized"
        })
    });
    assert_eq!(missing_id.code, ERR_AUTHORITY_UNAVAILABLE);
    assert!(
        missing_id
            .detail
            .clone()
            .unwrap_or_default()
            .contains("missing id"),
        "{}",
        missing_id.detail.unwrap_or_default()
    );
    let mismatched_op = rejected_stop_error_packet(|request| {
        json!({
            "v": 1,
            "op": "ReadAdmission",
            "id": request["id"],
            "status": "error",
            "code": "not_authorized"
        })
    });
    assert!(
        mismatched_op
            .detail
            .clone()
            .unwrap_or_default()
            .contains("mismatched operation"),
        "{}",
        mismatched_op.detail.unwrap_or_default()
    );
    let wrong_id = rejected_stop_error_packet(|_| {
        json!({
            "v": 1,
            "op": "StopGroup",
            "id": "00000000000000000000000000000000",
            "status": "error",
            "code": "not_authorized"
        })
    });
    assert!(
        wrong_id
            .detail
            .clone()
            .unwrap_or_default()
            .contains("different request id"),
        "{}",
        wrong_id.detail.unwrap_or_default()
    );
}

#[test]
fn stop_group_lost_first_receipt_reads_original_from_registered_ledger() {
    let temp = TempRoot::new("sup-ledger-lost-first");
    let path = temp.path().join("supervisor.sock");
    let ledger = Arc::new(Mutex::new(std::collections::HashMap::<String, Json>::new()));
    let takeovers = Arc::new(AtomicUsize::new(0));
    let ledger_fixture = ledger.clone();
    let takeovers_fixture = takeovers.clone();
    let fixture = FixtureSupervisor::start(
        &path,
        Box::new(move |request| {
            if request["op"] != "StopGroup" {
                return default_responder(request);
            }
            let id = stop_group_request_id(request);
            if let Some(cached) = ledger_fixture.lock().unwrap().get(&id).cloned() {
                return Some(cached);
            }
            let receipt = accepted_stop(request);
            ledger_fixture.lock().unwrap().insert(id, receipt);
            takeovers_fixture.fetch_add(1, Ordering::SeqCst);
            // Drop the first receipt after registering the takeover so the
            // retry must read the original receipt from the same ledger.
            None
        }),
    );
    let client = SupervisorClient::new(supervisor_config(&path, GROUP));
    let receipt = client
        .stop_group(StopReason::CloseUnproven)
        .expect("the retry must read the original receipt registered by the first takeover");
    let stop_requests = fixture
        .requests()
        .into_iter()
        .filter(|request| request["op"] == "StopGroup")
        .collect::<Vec<_>>();
    assert_eq!(stop_requests.len(), 2, "one takeover plus one retry");
    assert_eq!(
        stop_requests[0], stop_requests[1],
        "the retry must resend the exact same v1 request without redirecting generation"
    );
    assert_eq!(
        takeovers.load(Ordering::SeqCst),
        1,
        "the retry must read the cached receipt instead of taking over again"
    );
    let ledger_guard = ledger.lock().unwrap();
    assert_eq!(
        ledger_guard.len(),
        1,
        "one takeover registered in the ledger"
    );
    let original = ledger_guard.values().next().expect("registered receipt");
    assert_eq!(receipt.request_id, stop_group_request_id(&stop_requests[0]));
    assert_eq!(
        receipt.request_id,
        original["id"].as_str().unwrap_or_default()
    );
    assert_eq!(
        receipt.group,
        original["group"].as_str().unwrap_or_default()
    );
    assert_eq!(receipt.boot, original["boot"].as_str().unwrap_or_default());
    assert_eq!(
        receipt.supervisor,
        original["supervisor"].as_str().unwrap_or_default()
    );
    assert_eq!(
        client.stop_request_id().as_deref(),
        Some(receipt.request_id.as_str())
    );
}

#[derive(Default)]
struct ProductionStopProbe {
    authority: Option<Arc<luwe_audiod::audio::AudioAuthority>>,
    capture_stream: Option<String>,
    playback_stream: Option<String>,
    capture_fd: Option<RawFd>,
    playback_fd: Option<RawFd>,
    control_socket: Option<PathBuf>,
    role_socket: Option<PathBuf>,
    supervisor: Option<Arc<daemon::SystemSupervisor>>,
    requested_at: Option<Instant>,
}

#[derive(Debug, Clone)]
struct ProductionStopObservation {
    admission_open: bool,
    effects_sealed: bool,
    capture_live: bool,
    playback_live: bool,
    capture_closed: bool,
    playback_closed: bool,
    control_socket_sealed: bool,
    role_socket_sealed: bool,
    stop_before_deadline: bool,
    arrived_at: Instant,
    since_request: Option<Duration>,
}

fn observe_production_stop(
    probe: Arc<Mutex<ProductionStopProbe>>,
    observed: Arc<Mutex<Option<ProductionStopObservation>>>,
) -> Responder {
    Box::new(move |request| {
        if request["op"] != "StopGroup" {
            return default_responder(request);
        }
        let probe = probe.lock().unwrap();
        let authority = probe
            .authority
            .as_ref()
            .expect("the production authority must be installed before the stop");
        let capture_stream = probe.capture_stream.as_deref().expect("capture stream");
        let playback_stream = probe.playback_stream.as_deref().expect("playback stream");
        let arrived_at = Instant::now();
        let deadline = probe
            .supervisor
            .as_ref()
            .expect("the production supervisor must be installed before the stop")
            .stop_deadline()
            .expect("the stop deadline must exist before StopGroup is sent");
        *observed.lock().unwrap() = Some(ProductionStopObservation {
            admission_open: authority.admission_open(),
            effects_sealed: authority.effects_sealed(),
            capture_live: authority.media_fd_live(capture_stream),
            playback_live: authority.media_fd_live(playback_stream),
            capture_closed: fd_eof_now(probe.capture_fd.expect("capture fd")),
            playback_closed: fd_eof_now(probe.playback_fd.expect("playback fd")),
            control_socket_sealed: UnixStream::connect(
                probe.control_socket.as_ref().expect("control socket"),
            )
            .is_err(),
            role_socket_sealed: UnixStream::connect(
                probe.role_socket.as_ref().expect("role socket"),
            )
            .is_err(),
            stop_before_deadline: arrived_at < deadline,
            arrived_at,
            since_request: probe.requested_at.map(|requested| requested.elapsed()),
        });
        Some(accepted_stop(request))
    })
}

#[test]
fn supervised_driver_refreshes_graph_published_after_startup() {
    let temp = TempRoot::new("sup-late-graph");
    let supervisor_path = temp.path().join("supervisor.sock");
    let control_path = temp.path().join("control.sock");
    let role_path = temp.path().join("role.sock");
    let _fixture = FixtureSupervisor::start(&supervisor_path, Box::new(default_responder));

    let graph = fixture_graph();
    let backend = Arc::new(FixtureBackend::new(GraphSnapshot::empty()));
    backend.set_read_graph_failure(Some("pipewire runtime socket is not published yet"));
    let clock = Arc::new(ManualClock::new(1_000_000_000));
    let liveness = Arc::new(TestLiveness::default());
    let directory = StaticDirectory::new();
    directory.insert(peer_a(), context_a());
    let config = DaemonConfig {
        socket_path: control_path,
        role_socket: role_path,
        session_directory: Arc::new(directory),
        role_issuer: Arc::new(ClosedRoleIssuer),
        authorization: None,
        lifecycle: Arc::new(daemon::EmptyLifecycleSource),
        driver_interval: Duration::from_millis(10),
        supervisor: Some(supervisor_config(&supervisor_path, GROUP)),
    };
    let servers = daemon::spawn_with(
        config,
        backend.clone() as SharedBackend,
        clock.clone(),
        liveness.clone(),
    )
    .expect("production daemon servers");
    let authority = servers.authority.clone();
    assert!(
        authority.admission_open(),
        "the supervised daemon must open admission before refreshing the graph"
    );
    let conn = authority.register_connection(peer_a(), Some(context_a()));
    let initial = authority
        .read(conn, None)
        .expect("read before PipeWire publishes the graph");
    assert!(
        initial.cards.is_empty()
            && initial.playback_endpoints.is_empty()
            && initial.capture_endpoints.is_empty(),
        "startup before PipeWire must begin with an empty graph: {initial:?}"
    );

    let card = graph
        .cards
        .iter()
        .find(|item| item.reference.id == "card-a")
        .expect("fixture card-a")
        .reference
        .clone();
    let play = graph
        .playback_endpoints
        .iter()
        .find(|item| item.reference.id == "play-a1")
        .expect("fixture play-a1")
        .reference
        .clone();
    let capture = graph
        .capture_endpoints
        .iter()
        .find(|item| item.reference.id == "cap-a1")
        .expect("fixture cap-a1")
        .reference
        .clone();
    let seat = context_a().seat.expect("fixture seat");
    for (resource, mode) in [
        (&card, BindingMode::ExclusiveCard),
        (&play, BindingMode::StreamRoute),
        (&capture, BindingMode::StreamRoute),
    ] {
        let error = authority
            .install_binding(seat.clone(), resource.clone(), mode)
            .expect_err("binding before graph publication must be unavailable");
        assert_eq!(
            error.code, ERR_NOT_AVAILABLE,
            "unexpected binding error before graph publication: {error:?}"
        );
    }

    // The managed PipeWire unit starts after audiod and publishes the graph
    // later; the driver must re-read it and make the objects bindable.
    let published_at = Instant::now();
    backend.set_read_graph_failure(None);
    backend.set_graph(graph.clone());
    let wait_deadline = published_at + Duration::from_secs(2);
    let mut play_binding = None;
    let mut last_error = None;
    while Instant::now() < wait_deadline {
        match authority.install_binding(seat.clone(), play.clone(), BindingMode::StreamRoute) {
            Ok(binding) => {
                play_binding = Some(binding);
                break;
            }
            Err(error) => last_error = Some(error),
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let Some(play_binding) = play_binding else {
        let elapsed = published_at.elapsed();
        let (playback, capture, monitor) = authority.endpoints();
        panic!(
            "driver did not refresh the graph published after startup: install_binding(play-a1) stayed unavailable for {elapsed:?} (last error: {last_error:?}; cards={} playback={} capture={} monitor={})",
            authority.cards().len(),
            playback.len(),
            capture.len(),
            monitor.len()
        );
    };
    let refresh_latency = published_at.elapsed();
    assert!(
        refresh_latency < Duration::from_secs(1),
        "late graph refresh must complete promptly, took {refresh_latency:?}"
    );
    let card_binding = authority
        .install_binding(seat.clone(), card.clone(), BindingMode::ExclusiveCard)
        .expect("card binding after graph publication");
    let capture_binding = authority
        .install_binding(seat.clone(), capture.clone(), BindingMode::StreamRoute)
        .expect("capture binding after graph publication");
    assert_eq!(card_binding.resource, card);
    assert_eq!(play_binding.resource, play);
    assert_eq!(capture_binding.resource, capture);

    let readback = authority
        .read(conn, None)
        .expect("read after the driver loads the late graph");
    assert!(
        readback.cards.contains_key("card-a"),
        "readback must expose the card published after startup: {readback:?}"
    );
    assert!(
        readback.playback_endpoints.contains_key("play-a1"),
        "readback must expose the playback endpoint published after startup: {readback:?}"
    );
    assert!(
        readback.capture_endpoints.contains_key("cap-a1"),
        "readback must expose the capture endpoint published after startup: {readback:?}"
    );
    assert!(
        readback.revision > initial.revision,
        "loading the first non-empty graph must bump the read revision: initial={} loaded={}",
        initial.revision,
        readback.revision
    );
    let _ = servers.stop();
}

#[test]
fn supervised_driver_retries_card_only_graph_until_endpoints_publish() {
    let temp = TempRoot::new("sup-partial-graph");
    let supervisor_path = temp.path().join("supervisor.sock");
    let control_path = temp.path().join("control.sock");
    let role_path = temp.path().join("role.sock");
    let _fixture = FixtureSupervisor::start(&supervisor_path, Box::new(default_responder));

    let graph = fixture_graph();
    // PipeWire publishes the card, profiles and ports before the sink/source
    // nodes that back playback, capture and monitor endpoints.
    let mut card_only = graph.clone();
    card_only.ports.clear();
    card_only.playback_endpoints.clear();
    card_only.capture_endpoints.clear();
    card_only.monitor_endpoints.clear();
    card_only.hardware_controls.clear();
    let backend = Arc::new(FixtureBackend::new(card_only));
    let clock = Arc::new(ManualClock::new(1_000_000_000));
    let liveness = Arc::new(TestLiveness::default());
    let directory = StaticDirectory::new();
    directory.insert(peer_a(), context_a());
    let config = DaemonConfig {
        socket_path: control_path,
        role_socket: role_path,
        session_directory: Arc::new(directory),
        role_issuer: Arc::new(ClosedRoleIssuer),
        authorization: None,
        lifecycle: Arc::new(daemon::EmptyLifecycleSource),
        driver_interval: Duration::from_millis(10),
        supervisor: Some(supervisor_config(&supervisor_path, GROUP)),
    };
    let servers = daemon::spawn_with(
        config,
        backend.clone() as SharedBackend,
        clock.clone(),
        liveness.clone(),
    )
    .expect("production daemon servers");
    let authority = servers.authority.clone();
    assert!(
        authority.admission_open(),
        "the supervised daemon must open admission before refreshing the graph"
    );

    // The startup read plus at least two driver refreshes must observe the
    // card/profile-only snapshot and keep retrying instead of treating it as
    // the final graph.
    wait_until(
        "the driver to re-read the card/profile-only graph",
        Duration::from_secs(2),
        || backend.read_graph_calls() >= 3,
    );
    let conn = authority.register_connection(peer_a(), Some(context_a()));
    let partial_read = authority
        .read(conn, None)
        .expect("read while only card/profile are published");
    assert!(
        partial_read.playback_endpoints.is_empty() && partial_read.capture_endpoints.is_empty(),
        "a card/profile-only snapshot must not expose endpoints: {partial_read:?}"
    );
    let card = graph
        .cards
        .iter()
        .find(|item| item.reference.id == "card-a")
        .expect("fixture card-a")
        .reference
        .clone();
    let play = graph
        .playback_endpoints
        .iter()
        .find(|item| item.reference.id == "play-a1")
        .expect("fixture play-a1")
        .reference
        .clone();
    let capture = graph
        .capture_endpoints
        .iter()
        .find(|item| item.reference.id == "cap-a1")
        .expect("fixture cap-a1")
        .reference
        .clone();
    let seat = context_a().seat.expect("fixture seat");
    let error = authority
        .install_binding(seat.clone(), play.clone(), BindingMode::StreamRoute)
        .expect_err("playback binding must stay unavailable before endpoints publish");
    assert_eq!(error.code, ERR_NOT_AVAILABLE);

    // PipeWire later publishes the sink/source nodes; the driver must merge
    // the missing endpoints into the partial snapshot.
    let published_at = Instant::now();
    backend.set_graph(graph.clone());
    let wait_deadline = published_at + Duration::from_secs(2);
    let mut play_binding = None;
    let mut last_error = None;
    while Instant::now() < wait_deadline {
        match authority.install_binding(seat.clone(), play.clone(), BindingMode::StreamRoute) {
            Ok(binding) => {
                play_binding = Some(binding);
                break;
            }
            Err(error) => last_error = Some(error),
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let Some(play_binding) = play_binding else {
        let elapsed = published_at.elapsed();
        let (playback, capture, monitor) = authority.endpoints();
        panic!(
            "driver did not load endpoints published after a card/profile-only snapshot: install_binding(play-a1) stayed unavailable for {elapsed:?} (last error: {last_error:?}; cards={} playback={} capture={} monitor={})",
            authority.cards().len(),
            playback.len(),
            capture.len(),
            monitor.len()
        );
    };
    let refresh_latency = published_at.elapsed();
    assert!(
        refresh_latency < Duration::from_secs(1),
        "endpoint refresh must complete promptly, took {refresh_latency:?}"
    );
    let card_binding = authority
        .install_binding(seat.clone(), card.clone(), BindingMode::ExclusiveCard)
        .expect("card binding after endpoints publish");
    let capture_binding = authority
        .install_binding(seat.clone(), capture.clone(), BindingMode::StreamRoute)
        .expect("capture binding after endpoints publish");
    assert_eq!(card_binding.resource, card);
    assert_eq!(play_binding.resource, play);
    assert_eq!(capture_binding.resource, capture);

    let readback = authority
        .read(conn, None)
        .expect("read after the driver merges the missing endpoints");
    assert!(
        readback.cards.contains_key("card-a"),
        "readback must expose the card after endpoints publish: {readback:?}"
    );
    assert!(
        readback.playback_endpoints.contains_key("play-a1"),
        "readback must expose the playback endpoint published after the card: {readback:?}"
    );
    assert!(
        readback.capture_endpoints.contains_key("cap-a1"),
        "readback must expose the capture endpoint published after the card: {readback:?}"
    );
    assert!(
        readback.revision > partial_read.revision,
        "merging the missing endpoints must bump the read revision: partial={} loaded={}",
        partial_read.revision,
        readback.revision
    );
    let _ = servers.stop();
}

#[test]
fn supervised_driver_discovers_capture_endpoint_published_after_playback_only_snapshot() {
    let temp = TempRoot::new("sup-playback-first");
    let supervisor_path = temp.path().join("supervisor.sock");
    let control_path = temp.path().join("control.sock");
    let role_path = temp.path().join("role.sock");
    let _fixture = FixtureSupervisor::start(&supervisor_path, Box::new(default_responder));

    let graph = fixture_graph();
    // PipeWire can publish the sink backing playback before the source backing
    // capture, so the first snapshot carries only playback endpoints.
    let mut playback_only = graph.clone();
    playback_only.capture_endpoints.clear();
    playback_only.monitor_endpoints.clear();
    let backend = Arc::new(FixtureBackend::new(playback_only));
    let clock = Arc::new(ManualClock::new(1_000_000_000));
    let liveness = Arc::new(TestLiveness::default());
    let directory = StaticDirectory::new();
    directory.insert(peer_a(), context_a());
    let config = DaemonConfig {
        socket_path: control_path,
        role_socket: role_path,
        session_directory: Arc::new(directory),
        role_issuer: Arc::new(ClosedRoleIssuer),
        authorization: None,
        lifecycle: Arc::new(daemon::EmptyLifecycleSource),
        driver_interval: Duration::from_millis(10),
        supervisor: Some(supervisor_config(&supervisor_path, GROUP)),
    };
    let servers = daemon::spawn_with(
        config,
        backend.clone() as SharedBackend,
        clock.clone(),
        liveness.clone(),
    )
    .expect("production daemon servers");
    let authority = servers.authority.clone();
    assert!(
        authority.admission_open(),
        "the supervised daemon must open admission before merging graphs"
    );
    let conn = authority.register_connection(peer_a(), Some(context_a()));
    let seat = context_a().seat.expect("fixture seat");
    let card = graph
        .cards
        .iter()
        .find(|item| item.reference.id == "card-a")
        .expect("fixture card-a")
        .reference
        .clone();
    let play = graph
        .playback_endpoints
        .iter()
        .find(|item| item.reference.id == "play-a1")
        .expect("fixture play-a1")
        .reference
        .clone();
    let capture = graph
        .capture_endpoints
        .iter()
        .find(|item| item.reference.id == "cap-a1")
        .expect("fixture cap-a1")
        .reference
        .clone();
    let monitor = graph
        .monitor_endpoints
        .iter()
        .find(|item| item.reference.id == "mon-a1")
        .expect("fixture mon-a1")
        .reference
        .clone();

    wait_until(
        "driver to merge the playback-only snapshot",
        Duration::from_secs(2),
        || {
            let (playback, capture, monitor) = authority.endpoints();
            playback.iter().any(|item| item.reference.id == "play-a1")
                && capture.is_empty()
                && monitor.is_empty()
        },
    );
    let _card_binding = authority
        .install_binding(seat.clone(), card.clone(), BindingMode::ExclusiveCard)
        .expect("card binding from the playback-only snapshot");
    let play_binding = authority
        .install_binding(seat.clone(), play.clone(), BindingMode::StreamRoute)
        .expect("playback binding from the playback-only snapshot");
    let partial_read = authority
        .read(conn, None)
        .expect("read during playback-only publication");
    assert!(
        partial_read.playback_endpoints.contains_key("play-a1")
            && partial_read.capture_endpoints.is_empty()
            && partial_read.monitor_endpoints.is_empty(),
        "a playback-only snapshot must expose playback and withhold capture/monitor endpoints: {partial_read:?}"
    );
    let error = authority
        .install_binding(seat.clone(), capture.clone(), BindingMode::StreamRoute)
        .expect_err("capture binding must stay unavailable until capture endpoints publish");
    assert_eq!(error.code, ERR_NOT_AVAILABLE);

    // The capture source is published later; the driver must keep discovering
    // objects instead of treating the playback-only snapshot as ready.
    let mut playback_and_capture = graph.clone();
    playback_and_capture.monitor_endpoints.clear();
    let published_at = Instant::now();
    backend.set_graph(playback_and_capture);
    let mut capture_binding = None;
    let mut last_error = None;
    let wait_deadline = published_at + Duration::from_secs(2);
    while Instant::now() < wait_deadline {
        match authority.install_binding(seat.clone(), capture.clone(), BindingMode::StreamRoute) {
            Ok(binding) => {
                capture_binding = Some(binding);
                break;
            }
            Err(error) => last_error = Some(error),
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let Some(capture_binding) = capture_binding else {
        let elapsed = published_at.elapsed();
        let (playback, capture_count, monitor) = authority.endpoints();
        panic!(
            "driver did not discover the capture endpoint published after a playback-only snapshot: install_binding(cap-a1) stayed unavailable for {elapsed:?} (last error: {last_error:?}; playback={} capture={} monitor={})",
            playback.len(),
            capture_count.len(),
            monitor.len()
        );
    };
    assert_eq!(capture_binding.resource, capture);
    assert!(
        published_at.elapsed() < Duration::from_secs(1),
        "late capture endpoint discovery must complete promptly"
    );

    assert_eq!(play_binding.resource, play);
    let monitor_error = authority
        .install_binding(seat.clone(), monitor.clone(), BindingMode::StreamRoute)
        .expect_err("monitor binding must stay unavailable until monitor endpoints publish");
    assert_eq!(monitor_error.code, ERR_NOT_AVAILABLE);

    let readback = authority
        .read(conn, None)
        .expect("read after the late capture endpoint is merged");
    assert!(
        readback.cards.contains_key("card-a")
            && readback.playback_endpoints.contains_key("play-a1"),
        "readback must keep the playback endpoint from the first snapshot: {readback:?}"
    );
    assert!(
        readback.capture_endpoints.contains_key("cap-a1"),
        "readback must expose the capture endpoint published after playback: {readback:?}"
    );
    assert!(
        readback.monitor_endpoints.is_empty(),
        "monitor endpoints must stay absent until published: {readback:?}"
    );
    assert!(
        readback.revision > partial_read.revision,
        "merging a later published endpoint must bump the read revision: first={} later={}",
        partial_read.revision,
        readback.revision
    );
    let _ = servers.stop();
}

#[test]
fn supervised_driver_discovers_monitor_endpoint_published_after_playback_and_capture() {
    let temp = TempRoot::new("sup-monitor-later");
    let supervisor_path = temp.path().join("supervisor.sock");
    let control_path = temp.path().join("control.sock");
    let role_path = temp.path().join("role.sock");
    let _fixture = FixtureSupervisor::start(&supervisor_path, Box::new(default_responder));

    let graph = fixture_graph();
    let mut without_monitor = graph.clone();
    without_monitor.monitor_endpoints.clear();
    let backend = Arc::new(FixtureBackend::new(without_monitor));
    let clock = Arc::new(ManualClock::new(1_000_000_000));
    let liveness = Arc::new(TestLiveness::default());
    let directory = StaticDirectory::new();
    directory.insert(peer_a(), context_a());
    let config = DaemonConfig {
        socket_path: control_path,
        role_socket: role_path,
        session_directory: Arc::new(directory),
        role_issuer: Arc::new(ClosedRoleIssuer),
        authorization: None,
        lifecycle: Arc::new(daemon::EmptyLifecycleSource),
        driver_interval: Duration::from_millis(10),
        supervisor: Some(supervisor_config(&supervisor_path, GROUP)),
    };
    let servers = daemon::spawn_with(
        config,
        backend.clone() as SharedBackend,
        clock.clone(),
        liveness.clone(),
    )
    .expect("production daemon servers");
    let authority = servers.authority.clone();
    assert!(authority.admission_open());
    let conn = authority.register_connection(peer_a(), Some(context_a()));
    let seat = context_a().seat.expect("fixture seat");
    let card = graph
        .cards
        .iter()
        .find(|item| item.reference.id == "card-a")
        .expect("fixture card-a")
        .reference
        .clone();
    let play = graph
        .playback_endpoints
        .iter()
        .find(|item| item.reference.id == "play-a1")
        .expect("fixture play-a1")
        .reference
        .clone();
    let capture = graph
        .capture_endpoints
        .iter()
        .find(|item| item.reference.id == "cap-a1")
        .expect("fixture cap-a1")
        .reference
        .clone();
    let monitor = graph
        .monitor_endpoints
        .iter()
        .find(|item| item.reference.id == "mon-a1")
        .expect("fixture mon-a1")
        .reference
        .clone();

    wait_until(
        "driver to merge playback and capture endpoints before monitor publication",
        Duration::from_secs(2),
        || {
            let (playback, capture, monitor) = authority.endpoints();
            playback.iter().any(|item| item.reference.id == "play-a1")
                && capture.iter().any(|item| item.reference.id == "cap-a1")
                && monitor.is_empty()
        },
    );
    let _card_binding = authority
        .install_binding(seat.clone(), card.clone(), BindingMode::ExclusiveCard)
        .expect("card binding before monitor publication");
    let _play_binding = authority
        .install_binding(seat.clone(), play.clone(), BindingMode::StreamRoute)
        .expect("playback binding before monitor publication");
    let _capture_binding = authority
        .install_binding(seat.clone(), capture.clone(), BindingMode::StreamRoute)
        .expect("capture binding before monitor publication");
    let partial_read = authority
        .read(conn, None)
        .expect("read before the monitor endpoint is published");
    assert!(
        partial_read.playback_endpoints.contains_key("play-a1")
            && partial_read.capture_endpoints.contains_key("cap-a1")
            && partial_read.monitor_endpoints.is_empty(),
        "a playback/capture snapshot must expose playback and capture and withhold monitor endpoints: {partial_read:?}"
    );
    let error = authority
        .install_binding(seat.clone(), monitor.clone(), BindingMode::StreamRoute)
        .expect_err("monitor binding must stay unavailable until monitor endpoints publish");
    assert_eq!(error.code, ERR_NOT_AVAILABLE);

    let published_at = Instant::now();
    backend.set_graph(graph.clone());
    let mut monitor_binding = None;
    let mut last_error = None;
    let wait_deadline = published_at + Duration::from_secs(2);
    while Instant::now() < wait_deadline {
        match authority.install_binding(seat.clone(), monitor.clone(), BindingMode::StreamRoute) {
            Ok(binding) => {
                monitor_binding = Some(binding);
                break;
            }
            Err(error) => last_error = Some(error),
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let Some(monitor_binding) = monitor_binding else {
        let elapsed = published_at.elapsed();
        let (playback, capture, monitors) = authority.endpoints();
        panic!(
            "driver did not discover the monitor endpoint published after playback and capture: install_binding(mon-a1) stayed unavailable for {elapsed:?} (last error: {last_error:?}; playback={} capture={} monitor={})",
            playback.len(),
            capture.len(),
            monitors.len()
        );
    };
    assert_eq!(monitor_binding.resource, monitor);
    assert!(
        published_at.elapsed() < Duration::from_secs(1),
        "late monitor endpoint discovery must complete promptly"
    );

    let readback = authority
        .read(conn, None)
        .expect("read after the monitor endpoint is merged");
    assert!(
        readback.cards.contains_key("card-a") && readback.monitor_endpoints.contains_key("mon-a1"),
        "readback must expose the monitor endpoint published last: {readback:?}"
    );
    assert!(
        readback.playback_endpoints.contains_key("play-a1")
            && readback.capture_endpoints.contains_key("cap-a1"),
        "readback must keep the endpoints from the first snapshot: {readback:?}"
    );
    assert!(
        readback.revision > partial_read.revision,
        "merging the monitor endpoint must bump the read revision: partial={} loaded={}",
        partial_read.revision,
        readback.revision
    );
    let _ = servers.stop();
}

#[test]
fn supervised_driver_does_not_resurrect_card_removed_while_polling() {
    let temp = TempRoot::new("sup-removed-card-poll");
    let supervisor_path = temp.path().join("supervisor.sock");
    let control_path = temp.path().join("control.sock");
    let role_path = temp.path().join("role.sock");
    let _fixture = FixtureSupervisor::start(&supervisor_path, Box::new(default_responder));

    let graph = fixture_graph();
    let backend = Arc::new(FixtureBackend::new(graph.clone()));
    let clock = Arc::new(ManualClock::new(1_000_000_000));
    let liveness = Arc::new(TestLiveness::default());
    let directory = StaticDirectory::new();
    directory.insert(peer_a(), context_a());
    let config = DaemonConfig {
        socket_path: control_path,
        role_socket: role_path,
        session_directory: Arc::new(directory),
        role_issuer: Arc::new(ClosedRoleIssuer),
        authorization: None,
        lifecycle: Arc::new(daemon::EmptyLifecycleSource),
        driver_interval: Duration::from_millis(10),
        supervisor: Some(supervisor_config(&supervisor_path, GROUP)),
    };
    let servers = daemon::spawn_with(
        config,
        backend.clone() as SharedBackend,
        clock.clone(),
        liveness.clone(),
    )
    .expect("production daemon servers");
    let authority = servers.authority.clone();
    assert!(authority.admission_open());
    let seat = context_a().seat.expect("fixture seat");
    let play = graph
        .playback_endpoints
        .iter()
        .find(|item| item.reference.id == "play-a1")
        .expect("fixture play-a1")
        .reference
        .clone();

    wait_until(
        "driver to load the initial graph before card removal",
        Duration::from_secs(2),
        || {
            authority
                .endpoints()
                .0
                .iter()
                .any(|item| item.reference.id == "play-a1")
        },
    );
    authority.remove_card("card-a");
    let calls_after_removal = backend.read_graph_calls();
    wait_until(
        "driver to keep polling the backend snapshot after authoritative removal",
        Duration::from_secs(2),
        || backend.read_graph_calls() >= calls_after_removal + 2,
    );

    assert!(
        authority
            .cards()
            .iter()
            .all(|item| item.reference.id != "card-a"),
        "continuous polling must not resurrect an authoritatively removed card"
    );
    let (playback, capture, monitor) = authority.endpoints();
    assert!(
        playback.iter().all(|item| item.reference.id != "play-a1")
            && capture.iter().all(|item| item.reference.id != "cap-a1")
            && monitor.iter().all(|item| item.reference.id != "mon-a1"),
        "continuous polling must not resurrect endpoints of a removed card: playback={} capture={} monitor={}",
        playback.len(),
        capture.len(),
        monitor.len()
    );
    let error = authority
        .install_binding(seat, play, BindingMode::StreamRoute)
        .expect_err("removed playback endpoint must stay unbindable after polling");
    assert_eq!(error.code, ERR_NOT_AVAILABLE);
    let _ = servers.stop();
}

#[test]
fn supervised_driver_refuses_late_graph_after_local_seal() {
    let temp = TempRoot::new("sup-sealed-late-graph");
    let supervisor_path = temp.path().join("supervisor.sock");
    let control_path = temp.path().join("control.sock");
    let role_path = temp.path().join("role.sock");
    let _fixture = FixtureSupervisor::start(&supervisor_path, Box::new(default_responder));

    let graph = fixture_graph();
    let backend = Arc::new(FixtureBackend::new(GraphSnapshot::empty()));
    backend.set_read_graph_failure(Some("pipewire runtime socket is not published yet"));
    let clock = Arc::new(ManualClock::new(1_000_000_000));
    let liveness = Arc::new(TestLiveness::default());
    let directory = StaticDirectory::new();
    let config = DaemonConfig {
        socket_path: control_path,
        role_socket: role_path,
        session_directory: Arc::new(directory),
        role_issuer: Arc::new(ClosedRoleIssuer),
        authorization: None,
        lifecycle: Arc::new(daemon::EmptyLifecycleSource),
        driver_interval: Duration::from_millis(10),
        supervisor: Some(supervisor_config(&supervisor_path, GROUP)),
    };
    let servers = daemon::spawn_with(
        config,
        backend.clone() as SharedBackend,
        clock.clone(),
        liveness.clone(),
    )
    .expect("production daemon servers");
    let authority = servers.authority.clone();
    assert!(authority.admission_open());
    authority.seal_local_effects("late graph must not reopen a sealed generation");
    backend.set_read_graph_failure(None);
    backend.set_graph(graph.clone());
    let play = graph
        .playback_endpoints
        .iter()
        .find(|item| item.reference.id == "play-a1")
        .expect("fixture play-a1")
        .reference
        .clone();
    let tick_conn = authority.register_connection(peer_b(), None);
    liveness.kill(peer_b().process());
    wait_until(
        "the driver to run a tick after the local seal",
        Duration::from_secs(2),
        || authority.connection(tick_conn).is_none(),
    );
    std::thread::sleep(Duration::from_millis(30));
    assert!(
        authority.cards().is_empty(),
        "a sealed generation must not load a late graph: {:?}",
        authority.cards()
    );
    let error = authority
        .install_binding(
            context_a().seat.expect("fixture seat"),
            play,
            BindingMode::StreamRoute,
        )
        .expect_err("a sealed generation must not expose late graph objects");
    assert_eq!(error.code, ERR_NOT_AVAILABLE);
    let _ = servers.stop();
}

#[test]
fn supervised_driver_publishes_current_endpoint_after_generation_change() {
    // Start with both positive-evidence paths in one graph:
    // - card-a / play-a1: confirmed profile with verified serial 100/200 that
    //   later rotates to a new verified serial 101/205;
    // - card-b / play-b1: unconfirmed p0 placeholder (no Device/active profile
    //   yet) that later receives its confirmed active profile on the same
    //   verified serial 300/400.
    let mut initial = fixture_graph();
    set_card_provenance(&mut initial, "card-a", 100, 200, true);
    initial.cards.retain(|card| card.reference.id != "card-b");
    initial
        .profiles
        .retain(|profile| profile.card.id != "card-b");
    initial.ports.retain(|port| port.card.id != "card-b");
    for endpoint in &mut initial.playback_endpoints {
        if endpoint.reference.id == "play-b1" {
            endpoint.card = None;
            endpoint.profile = None;
            endpoint.port = None;
        }
    }
    for endpoint in &mut initial.capture_endpoints {
        if endpoint.reference.id == "cap-b1" {
            endpoint.reference.generation = "cap-b1-p0".into();
            endpoint.card = None;
            endpoint.profile = None;
            endpoint.port = None;
        }
    }
    let placeholder_play_b = initial
        .playback_endpoints
        .iter()
        .find(|item| item.reference.id == "play-b1")
        .expect("placeholder play-b1")
        .reference
        .clone();
    let placeholder_cap_b = initial
        .capture_endpoints
        .iter()
        .find(|item| item.reference.id == "cap-b1")
        .expect("placeholder cap-b1")
        .reference
        .clone();
    initial.set_provenance(&placeholder_play_b, Some(400), false);
    initial.set_provenance(&placeholder_cap_b, Some(400), false);

    let (_temp, _fixture, harness, servers) = supervised_harness("sup-gen-change", initial.clone());
    let authority = harness.authority.clone();
    let conn = authority.register_connection(peer_a(), Some(context_a()));
    let seat = context_a().seat.expect("fixture seat");

    let old_play_a = play_ref(&harness, "play-a1");
    let old_card_a = card_ref(&harness, "card-a");
    let old_play_b = play_ref(&harness, "play-b1");
    assert_eq!(old_play_b, placeholder_play_b);
    let old_binding_a = bind(&harness, &seat, &old_play_a, BindingMode::StreamRoute);
    let old_binding_b = bind(&harness, &seat, &old_play_b, BindingMode::StreamRoute);

    // A snapshot with only a different generation string (no serial change and
    // no placeholder->confirmed transition) must not replace confirmed play-a1.
    let mut unverified_string_only = initial.clone();
    rekey_card_graph(&mut unverified_string_only, "card-a", "unverified");
    set_card_provenance(&mut unverified_string_only, "card-a", 100, 200, true);
    let calls_before_noise = harness.backend.read_graph_calls();
    harness.backend.set_graph(unverified_string_only);
    wait_until(
        "driver to poll the unverified generation-string-only snapshot",
        Duration::from_secs(2),
        || harness.backend.read_graph_calls() >= calls_before_noise + 2,
    );
    assert_eq!(
        play_ref(&harness, "play-a1"),
        old_play_a,
        "a generation string change without positive serial evidence must not replace play-a1"
    );

    // Publish current generations with positive evidence:
    // - card-a / play-a1 gets new verified serial 101/205;
    // - card-b / play-b1 transitions from unconfirmed p0 to confirmed profile-b1
    //   on the same verified serial 300/400.
    let mut current = fixture_graph();
    rekey_card_graph(&mut current, "card-a", "s205");
    set_card_provenance(&mut current, "card-a", 101, 205, true);
    set_card_provenance(&mut current, "card-b", 300, 400, true);
    let current_card_a = current
        .cards
        .iter()
        .find(|item| item.reference.id == "card-a")
        .expect("current card-a")
        .reference
        .clone();
    let current_play_a = current
        .playback_endpoints
        .iter()
        .find(|item| item.reference.id == "play-a1")
        .expect("current play-a1")
        .reference
        .clone();
    let current_mon_a = current
        .monitor_endpoints
        .iter()
        .find(|item| item.reference.id == "mon-a1")
        .expect("current mon-a1")
        .reference
        .clone();
    let current_card_b = current
        .cards
        .iter()
        .find(|item| item.reference.id == "card-b")
        .expect("current card-b")
        .reference
        .clone();
    let current_play_b = current
        .playback_endpoints
        .iter()
        .find(|item| item.reference.id == "play-b1")
        .expect("current play-b1")
        .reference
        .clone();
    let current_profile_b = profile_ref(&current, "profile-b1");
    let current_profile_a = profile_ref(&current, "profile-a1");
    let current_port_b = current
        .ports
        .iter()
        .find(|item| item.reference.id == "port-b-out")
        .expect("current port-b-out")
        .reference
        .clone();
    let current_port_a = current
        .ports
        .iter()
        .find(|item| item.reference.id == "port-a-out")
        .expect("current port-a-out")
        .reference
        .clone();
    let current_cap_b = current
        .capture_endpoints
        .iter()
        .find(|item| item.reference.id == "cap-b1")
        .expect("current cap-b1")
        .reference
        .clone();
    assert_ne!(current_play_a, old_play_a);
    assert_eq!(current_play_b, old_play_b);
    assert_ne!(current_cap_b, placeholder_cap_b);

    let calls_before_current = harness.backend.read_graph_calls();
    harness.backend.set_graph(current.clone());
    wait_until(
        "driver to poll the current snapshot twice",
        Duration::from_secs(2),
        || harness.backend.read_graph_calls() >= calls_before_current + 2,
    );

    let (playback, capture, monitor) = authority.endpoints();
    let raw_play_a = playback
        .iter()
        .find(|item| item.reference.id == "play-a1")
        .expect("raw play-a1");
    assert_eq!(raw_play_a.reference, current_play_a);
    assert_eq!(raw_play_a.card.as_ref(), Some(&current_card_a));
    assert_eq!(raw_play_a.profile.as_ref(), Some(&current_profile_a));
    assert_eq!(raw_play_a.port.as_ref(), Some(&current_port_a));
    let raw_mon_a = monitor
        .iter()
        .find(|item| item.reference.id == "mon-a1")
        .expect("raw mon-a1");
    assert_eq!(raw_mon_a.reference, current_mon_a);
    assert_eq!(raw_mon_a.playback_endpoint, current_play_a);
    let raw_play_b = playback
        .iter()
        .find(|item| item.reference.id == "play-b1")
        .expect("raw play-b1");
    assert_eq!(raw_play_b.reference, current_play_b);
    assert_eq!(raw_play_b.card.as_ref(), Some(&current_card_b));
    assert_eq!(raw_play_b.profile.as_ref(), Some(&current_profile_b));
    assert_eq!(raw_play_b.port.as_ref(), Some(&current_port_b));
    let raw_cap_b = capture
        .iter()
        .find(|item| item.reference.id == "cap-b1")
        .expect("raw cap-b1");
    assert_eq!(raw_cap_b.reference, current_cap_b);
    assert_eq!(raw_cap_b.card.as_ref(), Some(&current_card_b));
    assert_eq!(raw_cap_b.profile.as_ref(), Some(&current_profile_b));

    // Old references must no longer be bindable.
    for stale in [&old_card_a, &old_play_a, &placeholder_cap_b] {
        let mode = if stale.kind == "audio_card" {
            BindingMode::ExclusiveCard
        } else {
            BindingMode::StreamRoute
        };
        let error = authority
            .install_binding(seat.clone(), stale.clone(), mode)
            .expect_err("retired old generation must not be bindable");
        assert_eq!(
            error.code, ERR_STALE_GENERATION,
            "old ref {stale:?} must fail with stale_generation: {error:?}"
        );
    }

    // Bind the current refs so the connection can read them back through the
    // projection without rebuilding play-b1's surviving same-ref binding.
    let _new_card_a_binding = bind(&harness, &seat, &current_card_a, BindingMode::ExclusiveCard);
    let _new_card_b_binding = bind(&harness, &seat, &current_card_b, BindingMode::ExclusiveCard);
    let new_binding_a = bind(&harness, &seat, &current_play_a, BindingMode::StreamRoute);
    let _cap_b_binding = bind(&harness, &seat, &current_cap_b, BindingMode::StreamRoute);

    let read = authority.read(conn, None).expect("read current graph");
    assert_eq!(
        read.cards.get("card-a").map(|item| &item.reference),
        Some(&current_card_a),
        "card-a readback must point to the current generation"
    );
    assert_eq!(
        read.playback_endpoints
            .get("play-a1")
            .map(|item| &item.reference),
        Some(&current_play_a),
        "play-a1 readback must point to the current generation"
    );
    assert_eq!(
        read.monitor_endpoints
            .get("mon-a1")
            .map(|item| (&item.reference, &item.playback_endpoint)),
        Some((&current_mon_a, &current_play_a)),
        "monitor association must point to the current play-a1 generation"
    );
    assert_eq!(
        read.cards
            .get("card-b")
            .map(|item| (&item.reference, item.active_profile.as_ref())),
        Some((&current_card_b, Some(&current_profile_b))),
        "card-b readback must expose the confirmed active profile"
    );
    let published_play_b = read
        .playback_endpoints
        .get("play-b1")
        .expect("published play-b1");
    assert_eq!(published_play_b.reference, current_play_b);
    assert_eq!(published_play_b.card.as_ref(), Some(&current_card_b));
    assert_eq!(published_play_b.profile.as_ref(), Some(&current_profile_b));
    assert_eq!(published_play_b.port.as_ref(), Some(&current_port_b));
    let published_cap_b = read
        .capture_endpoints
        .get("cap-b1")
        .expect("published cap-b1");
    assert_eq!(published_cap_b.reference, current_cap_b);
    assert_eq!(published_cap_b.card.as_ref(), Some(&current_card_b));
    assert_eq!(published_cap_b.profile.as_ref(), Some(&current_profile_b));
    assert!(
        read.bindings.contains_key(&old_binding_b.id),
        "same-ref late active profile confirmation must not rebuild the existing play-b1 binding"
    );
    assert!(
        !read.bindings.contains_key(&old_binding_a.id),
        "serial generation replacement must retire the old play-a1 binding"
    );
    let (_stream_a, _, _, fd_a) = active_stream(
        &harness,
        conn,
        &context_a(),
        StreamCategory::Playback,
        &new_binding_a,
        &current_play_a,
    );
    set_nonblocking(&fd_a);
    assert_eq!(read_available(&fd_a), b"media");

    let (_stream_b, _, _, fd_b) = active_stream(
        &harness,
        conn,
        &context_a(),
        StreamCategory::Playback,
        &old_binding_b,
        &current_play_b,
    );
    set_nonblocking(&fd_b);
    assert_eq!(read_available(&fd_b), b"media");

    // Feeding an incomplete/placeholder snapshot afterward must never roll back
    // confirmed objects or associations.
    let mut incomplete = initial.clone();
    incomplete.cards.clear();
    incomplete.profiles.clear();
    incomplete.ports.clear();
    let calls_before_incomplete = harness.backend.read_graph_calls();
    harness.backend.set_graph(incomplete);
    wait_until(
        "driver to poll the later incomplete/placeholder snapshot",
        Duration::from_secs(2),
        || harness.backend.read_graph_calls() >= calls_before_incomplete + 2,
    );
    let after_incomplete = authority
        .read(conn, None)
        .expect("read after incomplete snapshot");
    assert_eq!(
        after_incomplete
            .playback_endpoints
            .get("play-a1")
            .map(|item| &item.reference),
        Some(&current_play_a),
        "incomplete snapshot must not roll back current play-a1"
    );
    assert_eq!(
        after_incomplete
            .playback_endpoints
            .get("play-b1")
            .map(|item| (&item.reference, item.profile.as_ref())),
        Some((&current_play_b, Some(&current_profile_b))),
        "placeholder snapshot must not roll back confirmed play-b1 or its profile"
    );
    assert_eq!(
        after_incomplete
            .capture_endpoints
            .get("cap-b1")
            .map(|item| (&item.reference, item.profile.as_ref())),
        Some((&current_cap_b, Some(&current_profile_b))),
        "placeholder snapshot must not roll back confirmed cap-b1 or its profile"
    );
    let _ = servers.stop();
}

#[test]
fn supervised_driver_rejects_retired_endpoint_effects() {
    let mut initial = fixture_graph();
    set_card_provenance(&mut initial, "card-a", 100, 200, true);
    set_card_provenance(&mut initial, "card-b", 300, 400, true);

    let (_temp, _fixture, harness, servers) =
        supervised_harness("sup-retired-effects", initial.clone());
    let authority = harness.authority.clone();
    let conn = authority.register_connection(peer_a(), Some(context_a()));
    let seat = context_a().seat.expect("fixture seat");
    register_authored_role(&harness, "shell", &peer_a(), &context_a(), 120_000_000_000);

    let old_play_a = play_ref(&harness, "play-a1");
    let old_cap_a = capture_ref(&harness, "cap-a1");
    let play_b = play_ref(&harness, "play-b1");
    let old_ctrl_a = authority
        .endpoints()
        .0
        .into_iter()
        .find(|item| item.reference == old_play_a)
        .and_then(|item| item.control_ref.clone())
        .expect("old ctrl-a");

    // Obtain old binding, old system-write lease, active playback stream, and
    // an unconfirmed media offer before generation replacement.
    let old_play_binding = bind(&harness, &seat, &old_play_a, BindingMode::StreamRoute);
    let old_cap_binding = bind(&harness, &seat, &old_cap_a, BindingMode::StreamRoute);
    grant_consent(&harness, &peer_a(), StreamCategory::Capture, &old_cap_a);
    let (_active_play_stream, _active_route_lease, _, active_play_fd) = active_stream(
        &harness,
        conn,
        &context_a(),
        StreamCategory::Playback,
        &old_play_binding,
        &old_play_a,
    );
    set_nonblocking(&active_play_fd);
    assert_eq!(read_available(&active_play_fd), b"media");

    let pending_stream = create_stream(&harness, conn, &context_a(), StreamCategory::Playback);
    let old_route_lease =
        authorize_endpoint(&harness, conn, &context_a(), &old_play_a, &old_play_binding);
    route_stream(
        &harness,
        conn,
        &context_a(),
        &pending_stream,
        &old_play_binding,
        &old_play_a,
        &old_route_lease,
        None,
    )
    .expect("route pending stream");
    let pending_open = open_media(
        &harness,
        conn,
        &context_a(),
        "open_playback",
        &pending_stream,
        &old_play_binding,
    )
    .expect("open pending stream");
    let pending_offer = pending_open["media_offer"]
        .as_str()
        .expect("pending media_offer")
        .to_string();

    let old_hw_intent = json!({"control_ref": old_ctrl_a, "percent": 42});
    authority.grant_system_permit(
        peer_a().uid,
        peer_a().process(),
        "set_hardware_level",
        old_play_a.clone(),
        old_hw_intent.clone(),
        60_000_000_000,
    );
    let old_hw_lease = acquire(
        &harness,
        conn,
        &context_a(),
        "set_hardware_level",
        &old_play_a,
        None,
        Some(30_000),
        Some(old_hw_intent.clone()),
    )
    .expect("old hardware level lease");
    let old_cap_lease =
        authorize_endpoint(&harness, conn, &context_a(), &old_cap_a, &old_cap_binding);
    let cap_stream = create_stream(&harness, conn, &context_a(), StreamCategory::Capture);
    route_stream(
        &harness,
        conn,
        &context_a(),
        &cap_stream,
        &old_cap_binding,
        &old_cap_a,
        &old_cap_lease,
        None,
    )
    .expect("route capture stream");
    let cap_open = open_media(
        &harness,
        conn,
        &context_a(),
        "open_capture",
        &cap_stream,
        &old_cap_binding,
    )
    .expect("open capture media");
    let cap_offer = cap_open["media_offer"]
        .as_str()
        .expect("capture media_offer")
        .to_string();
    let (_, cap_fd) = take_media(&harness, conn, &cap_offer).expect("take capture fd");
    confirm_media(&harness, conn, &cap_offer, &cap_fd, StreamCategory::Capture)
        .expect("confirm capture media");
    set_nonblocking(&cap_fd);
    assert_eq!(read_available(&cap_fd), b"media");
    assert_eq!(
        authority.reservation_owner(StreamCategory::Capture, &old_cap_a.id),
        Some(cap_stream.id.clone())
    );

    // Block backend close proof so replacement must quarantine rather than
    // falsely claim `stopped`, while still sealing old media fds and leases.
    harness.backend.set_link_close_ignored(true);

    let mut replaced = fixture_graph();
    rekey_card_graph(&mut replaced, "card-a", "s209");
    set_card_provenance(&mut replaced, "card-a", 109, 209, true);
    set_card_provenance(&mut replaced, "card-b", 300, 400, true);
    let new_play_a = replaced
        .playback_endpoints
        .iter()
        .find(|item| item.reference.id == "play-a1")
        .expect("new play-a1")
        .reference
        .clone();
    let calls_before_replace = harness.backend.read_graph_calls();
    harness.backend.set_graph(replaced.clone());
    wait_until(
        "driver to poll the replaced card-a snapshot twice",
        Duration::from_secs(2),
        || harness.backend.read_graph_calls() >= calls_before_replace + 2,
    );
    assert_eq!(
        play_ref(&harness, "play-a1"),
        new_play_a,
        "driver must publish the current card-a generation after positive serial evidence"
    );
    harness.backend.set_link_close_ignored(false);

    // Both old live media fds must be closed, unproven capture close must be
    // recorded as quarantined and keep its reservation, and the pending offer
    // cannot deliver a media fd.
    assert!(
        wait_fd_closed(&active_play_fd, Duration::from_millis(300))
            && wait_fd_closed(&cap_fd, Duration::from_millis(300)),
        "generation replacement must shut down active media fds on the retired endpoint"
    );
    assert_eq!(
        authority.reservation_owner(StreamCategory::Capture, &old_cap_a.id),
        Some(cap_stream.id.clone()),
        "an unproven close during replacement must keep the capture reservation"
    );
    assert!(
        authority.revocations().iter().any(|record| {
            record.stream.as_ref().map(|item| item.id.as_str()) == Some(cap_stream.id.as_str())
                && record.result == "quarantined"
        }),
        "unproven close during replacement must be recorded as quarantined: {:?}",
        authority.revocations()
    );
    let open_calls_before = harness.backend.open_stream_calls();
    let offer_error = take_media(&harness, conn, &pending_offer)
        .expect_err("retired endpoint replacement must invalidate pending media offers");
    assert!(
        matches!(
            offer_error.code.as_str(),
            ERR_NOT_AVAILABLE | ERR_REVOKED | ERR_STALE_GENERATION
        ),
        "unexpected pending offer error after replacement: {offer_error:?}"
    );
    assert_eq!(
        harness.backend.open_stream_calls(),
        open_calls_before,
        "invalidated pending offer must not open a backend stream"
    );

    // Re-feed a stale snapshot containing the retired old card-a references
    // and wait for the driver to poll it at least twice.
    let calls_before_stale = harness.backend.read_graph_calls();
    harness.backend.set_graph(initial.clone());
    wait_until(
        "driver to poll the stale snapshot containing retired card-a refs",
        Duration::from_secs(2),
        || harness.backend.read_graph_calls() >= calls_before_stale + 2,
    );

    // Old ref must not resurrect or become bindable, and old credentials must
    // not produce any new hardware or stream effect.
    assert_eq!(
        play_ref(&harness, "play-a1"),
        new_play_a,
        "stale snapshot must not resurrect retired play-a1"
    );
    let bind_old_err = authority
        .install_binding(seat.clone(), old_play_a.clone(), BindingMode::StreamRoute)
        .expect_err("retired old play-a1 must stay unbindable");
    assert_eq!(bind_old_err.code, ERR_STALE_GENERATION);

    let hw_calls_before = harness.backend.hardware_level_calls();
    let req_id = authority.reserve_request_id(conn).expect("request id");
    let rev = authority.read(conn, None).expect("read").revision;
    let hw_err = authority
        .execute(
            conn,
            ExecuteParams {
                meta: Meta {
                    request_id: req_id,
                    authority_generation: authority.authority_generation(),
                    context: context_a(),
                    expected_revision: rev,
                },
                target: old_play_a.clone(),
                binding: None,
                lease: old_hw_lease.lease,
                capability: old_hw_lease.capability,
                revocation_epoch: old_hw_lease.revocation_epoch,
                action: "set_hardware_level".to_string(),
                payload: old_hw_intent,
            },
        )
        .expect_err("revoked old hardware lease must be rejected");
    assert_eq!(
        hw_err.code,
        luwe_audiod::protocol::ERR_REVOKED,
        "old hardware lease must fail as revoked: {hw_err:?}"
    );
    assert_eq!(
        harness.backend.hardware_level_calls(),
        hw_calls_before,
        "rejected old lease must not reach the backend"
    );

    let route_stream_id = create_stream(&harness, conn, &context_a(), StreamCategory::Playback);
    let route_err = route_stream(
        &harness,
        conn,
        &context_a(),
        &route_stream_id,
        &old_play_binding,
        &old_play_a,
        &old_route_lease,
        None,
    )
    .expect_err("old binding and route lease must not route a new stream");
    assert!(
        matches!(
            route_err.code.as_str(),
            ERR_NOT_AVAILABLE | ERR_STALE_GENERATION | ERR_NOT_AUTHORIZED | ERR_REVOKED
        ),
        "unexpected error for old binding/lease route attempt: {route_err:?}"
    );

    // Current endpoint and unrelated card-b objects must remain usable.
    harness.backend.set_graph(replaced.clone());
    let new_play_binding = bind(&harness, &seat, &new_play_a, BindingMode::StreamRoute);
    let (_new_stream, _, _, new_fd) = active_stream(
        &harness,
        conn,
        &context_a(),
        StreamCategory::Playback,
        &new_play_binding,
        &new_play_a,
    );
    set_nonblocking(&new_fd);
    assert_eq!(read_available(&new_fd), b"media");

    let play_b_binding = bind(&harness, &seat, &play_b, BindingMode::StreamRoute);
    let (_b_stream, _, _, b_fd) = active_stream(
        &harness,
        conn,
        &context_a(),
        StreamCategory::Playback,
        &play_b_binding,
        &play_b,
    );
    set_nonblocking(&b_fd);
    assert_eq!(read_available(&b_fd), b"media");

    // Authoritative removal entry point (`remove_card`) must also retire the
    // current generation and keep unrelated card-b usable even while the
    // backend keeps returning the removed generation.
    authority.remove_card("card-a");
    let calls_after_remove = harness.backend.read_graph_calls();
    wait_until(
        "driver to keep polling after authoritative remove_card",
        Duration::from_secs(2),
        || harness.backend.read_graph_calls() >= calls_after_remove + 2,
    );
    assert!(
        !authority
            .read(conn, None)
            .expect("read after remove_card")
            .playback_endpoints
            .contains_key("play-a1"),
        "authoritatively removed card-a must stay absent across subsequent polls"
    );
    let removed_err = authority
        .install_binding(seat, new_play_a, BindingMode::StreamRoute)
        .expect_err("removed play-a1 must stay unbindable");
    assert_eq!(removed_err.code, ERR_NOT_AVAILABLE);
    assert_eq!(
        play_ref(&harness, "play-b1"),
        play_b,
        "unrelated card-b must remain published after card-a removal"
    );
    let _ = servers.stop();
}

#[test]
fn supervised_driver_enables_late_hardware_control_on_published_endpoint() {
    let full_graph = fixture_graph();
    let mut without_control = full_graph.clone();
    for endpoint in &mut without_control.playback_endpoints {
        if endpoint.reference.id == "play-a1" || endpoint.reference.id == "play-a2" {
            endpoint.control_ref = None;
            endpoint.hardware_level = None;
        }
    }
    without_control
        .hardware_controls
        .retain(|control| control.reference.id != "ctrl-a");
    set_card_provenance(&mut without_control, "card-a", 100, 200, true);

    let (_temp, _fixture, harness, servers) =
        supervised_harness("sup-late-hw-control", without_control.clone());
    let authority = harness.authority.clone();
    let conn = authority.register_connection(peer_a(), Some(context_a()));
    let seat = context_a().seat.expect("fixture seat");
    register_authored_role(&harness, "shell", &peer_a(), &context_a(), 120_000_000_000);

    let play_a = play_ref(&harness, "play-a1");
    let binding_before = bind(&harness, &seat, &play_a, BindingMode::StreamRoute);
    let read_before = authority.read(conn, None).expect("read before control");
    let published_before = read_before
        .playback_endpoints
        .get("play-a1")
        .expect("published play-a1");
    assert_eq!(published_before.reference, play_a);
    assert_eq!(published_before.control_ref, None);
    assert_eq!(published_before.hardware_level, None);

    let expected_control = full_graph
        .hardware_controls
        .iter()
        .find(|item| item.reference.id == "ctrl-a")
        .expect("fixture ctrl-a")
        .reference
        .clone();
    let early_intent = json!({"control_ref": expected_control, "percent": 45});
    authority.grant_system_permit(
        peer_a().uid,
        peer_a().process(),
        "set_hardware_level",
        play_a.clone(),
        early_intent.clone(),
        60_000_000_000,
    );
    let early_err = acquire(
        &harness,
        conn,
        &context_a(),
        "set_hardware_level",
        &play_a,
        None,
        Some(30_000),
        Some(early_intent.clone()),
    )
    .expect_err("hardware write must be rejected before control_ref publishes");
    assert_eq!(
        early_err.code,
        luwe_audiod::protocol::ERR_UNSUPPORTED,
        "missing control_ref must fail with unsupported: {early_err:?}"
    );

    // Publish the same play-a1 generation with its matching hardware control.
    let mut with_control = full_graph.clone();
    set_card_provenance(&mut with_control, "card-a", 100, 200, true);
    let calls_before_control = harness.backend.read_graph_calls();
    harness.backend.set_graph(with_control);
    wait_until(
        "driver to poll the late-control snapshot twice",
        Duration::from_secs(2),
        || harness.backend.read_graph_calls() >= calls_before_control + 2,
    );

    let read_after = authority.read(conn, None).expect("read after control");
    let published_after = read_after
        .playback_endpoints
        .get("play-a1")
        .expect("published play-a1 after late control");
    assert_eq!(
        published_after.reference, play_a,
        "attaching a late control must not rebuild the endpoint generation"
    );
    assert_eq!(
        published_after.control_ref.as_ref(),
        Some(&expected_control)
    );
    assert_eq!(
        published_after
            .hardware_level
            .map(|level| (level.percent, level.muted)),
        Some((80, false))
    );
    assert!(
        read_after.bindings.contains_key(&binding_before.id),
        "attaching a late control must keep the existing endpoint binding intact"
    );
    let (_stream, _, _, stream_fd) = active_stream(
        &harness,
        conn,
        &context_a(),
        StreamCategory::Playback,
        &binding_before,
        &play_a,
    );
    set_nonblocking(&stream_fd);
    assert_eq!(read_available(&stream_fd), b"media");

    // Authorized Acquire -> Execute must write the backend hardware control and
    // update authoritative readback.
    let write_result = perform(
        &harness,
        conn,
        &context_a(),
        "set_hardware_level",
        &play_a,
        None,
        Some(early_intent.clone()),
        early_intent,
    )
    .expect("hardware write must succeed after late control attaches");
    assert_eq!(write_result["status"], "applied");
    assert_eq!(write_result["percent"], 45);
    assert_eq!(harness.backend.hardware_percent("ctrl-a"), Some(45));
    let read_written = authority
        .read(conn, None)
        .expect("read after hardware write");
    assert_eq!(
        read_written
            .playback_endpoints
            .get("play-a1")
            .and_then(|item| item.hardware_level)
            .map(|level| level.percent),
        Some(45),
        "readback must expose the written hardware level"
    );

    // Stale-generation and mismatched-id control Refs must both be rejected
    // without reaching the backend.
    let stale_control = reference("hardware_control", "ctrl-a", "ctrl-a-old");
    let stale_intent = json!({"control_ref": stale_control, "percent": 15});
    authority.grant_system_permit(
        peer_a().uid,
        peer_a().process(),
        "set_hardware_level",
        play_a.clone(),
        stale_intent.clone(),
        60_000_000_000,
    );
    let calls_before_rejected = harness.backend.hardware_level_calls();
    let stale_err = acquire(
        &harness,
        conn,
        &context_a(),
        "set_hardware_level",
        &play_a,
        None,
        Some(30_000),
        Some(stale_intent),
    )
    .expect_err("stale control_ref generation must be rejected");
    assert_eq!(stale_err.code, ERR_STALE_GENERATION);

    let wrong_control = reference("hardware_control", "ctrl-b", "ctrl-b-1");
    let wrong_intent = json!({"control_ref": wrong_control, "percent": 20});
    authority.grant_system_permit(
        peer_a().uid,
        peer_a().process(),
        "set_hardware_level",
        play_a.clone(),
        wrong_intent.clone(),
        60_000_000_000,
    );
    let wrong_err = acquire(
        &harness,
        conn,
        &context_a(),
        "set_hardware_level",
        &play_a,
        None,
        Some(30_000),
        Some(wrong_intent),
    )
    .expect_err("mismatched control_ref must be rejected");
    assert_eq!(wrong_err.code, ERR_NOT_AUTHORIZED);
    assert_eq!(
        harness.backend.hardware_level_calls(),
        calls_before_rejected,
        "rejected control_ref attempts must not touch the backend"
    );

    // A later snapshot omitting control_ref must not erase the attached control.
    let calls_before_omit = harness.backend.read_graph_calls();
    harness.backend.set_graph(without_control);
    wait_until(
        "driver to poll a later snapshot omitting control_ref",
        Duration::from_secs(2),
        || harness.backend.read_graph_calls() >= calls_before_omit + 2,
    );
    assert_eq!(
        authority
            .read(conn, None)
            .expect("read after omit")
            .playback_endpoints
            .get("play-a1")
            .and_then(|item| item.control_ref.clone()),
        Some(expected_control),
        "a later snapshot omitting control_ref must not roll back the attached control"
    );
    let _ = servers.stop();
}

#[test]
fn production_stop_path_sends_stop_group_within_budget_while_driver_holds_state() {
    let _disposition_guard = GLOBAL_DISPOSITION_LOCK.lock().unwrap();
    let temp = TempRoot::new("sup-production-stop");
    let supervisor_path = temp.path().join("supervisor.sock");
    let control_path = temp.path().join("control.sock");
    let role_path = temp.path().join("role.sock");
    let probe = Arc::new(Mutex::new(ProductionStopProbe::default()));
    let observed = Arc::new(Mutex::new(None));
    let _fixture = FixtureSupervisor::start(
        &supervisor_path,
        observe_production_stop(probe.clone(), observed.clone()),
    );

    let graph = fixture_graph();
    let backend = Arc::new(FixtureBackend::new(graph.clone()));
    let clock = Arc::new(ManualClock::new(1_000_000_000));
    let liveness = Arc::new(TestLiveness::default());
    let directory = StaticDirectory::new();
    directory.insert(peer_a(), context_a());
    let config = DaemonConfig {
        socket_path: control_path.clone(),
        role_socket: role_path.clone(),
        session_directory: Arc::new(directory),
        role_issuer: Arc::new(ClosedRoleIssuer),
        authorization: None,
        lifecycle: Arc::new(daemon::EmptyLifecycleSource),
        driver_interval: Duration::from_millis(10),
        supervisor: Some(supervisor_config(&supervisor_path, GROUP)),
    };
    let servers = daemon::spawn_with(
        config,
        backend.clone() as SharedBackend,
        clock.clone(),
        liveness.clone(),
    )
    .expect("production daemon servers");
    let authority = servers.authority.clone();
    assert!(
        authority.admission_open(),
        "the production daemon must admit through the fixture supervisor at startup"
    );
    let harness = Harness {
        authority: authority.clone(),
        backend: backend.clone(),
        clock: clock.clone(),
        liveness: liveness.clone(),
        graph: graph.clone(),
        trusted_role_uids: std::collections::BTreeSet::new(),
    };
    let conn = authority.register_connection(peer_a(), Some(context_a()));
    let cap = capture_ref(&harness, "cap-a1");
    let play = play_ref(&harness, "play-a1");
    let cap_binding = bind(
        &harness,
        &context_a().seat.unwrap(),
        &cap,
        BindingMode::StreamRoute,
    );
    let play_binding = bind(
        &harness,
        &context_a().seat.unwrap(),
        &play,
        BindingMode::StreamRoute,
    );
    grant_consent(&harness, &peer_a(), StreamCategory::Capture, &cap);
    let (capture_stream, _, _, capture_fd) = active_stream(
        &harness,
        conn,
        &context_a(),
        StreamCategory::Capture,
        &cap_binding,
        &cap,
    );
    let (playback_stream, _, _, playback_fd) = active_stream(
        &harness,
        conn,
        &context_a(),
        StreamCategory::Playback,
        &play_binding,
        &play,
    );
    set_nonblocking(&capture_fd);
    set_nonblocking(&playback_fd);
    assert_eq!(read_available(&capture_fd), b"media");
    assert_eq!(read_available(&playback_fd), b"media");

    let holder_stream = create_stream(&harness, conn, &context_a(), StreamCategory::Playback);
    let holder_lease = authorize_endpoint(&harness, conn, &context_a(), &play, &play_binding);
    route_stream(
        &harness,
        conn,
        &context_a(),
        &holder_stream,
        &play_binding,
        &play,
        &holder_lease,
        None,
    )
    .expect("route the state holder stream");
    let holder_open = open_media(
        &harness,
        conn,
        &context_a(),
        "open_playback",
        &holder_stream,
        &play_binding,
    )
    .expect("open the state holder stream");
    let holder_offer = holder_open["media_offer"]
        .as_str()
        .expect("holder media offer")
        .to_string();
    backend.set_open_stream_delay(Some(Duration::from_millis(1500)));
    let before_open = backend.open_stream_calls();
    let holder_authority = authority.clone();
    let holder =
        std::thread::spawn(move || holder_authority.take_media_handle(conn, &holder_offer));
    wait_until(
        "the driver-facing operation to hold the shared State lock",
        Duration::from_secs(2),
        || backend.open_stream_calls() > before_open,
    );
    let supervisor = Arc::new(daemon::SystemSupervisor::new());
    {
        let mut probe = probe.lock().unwrap();
        probe.authority = Some(authority.clone());
        probe.capture_stream = Some(capture_stream.id.clone());
        probe.playback_stream = Some(playback_stream.id.clone());
        probe.capture_fd = Some(capture_fd.as_raw_fd());
        probe.playback_fd = Some(playback_fd.as_raw_fd());
        probe.control_socket = Some(control_path.clone());
        probe.role_socket = Some(role_path.clone());
        probe.supervisor = Some(supervisor.clone());
    }

    let run_supervisor = supervisor.clone();
    let run_thread = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("daemon run runtime");
        runtime.block_on(daemon::run_servers_with_supervisor(servers, run_supervisor))
    });
    std::thread::sleep(Duration::from_millis(40));
    let requested_at = Instant::now();
    probe.lock().unwrap().requested_at = Some(requested_at);
    supervisor.request_stop("production stop path recovery");
    let result = run_thread.join().expect("daemon run thread must not panic");
    let exit_at = Instant::now();
    let total = requested_at.elapsed();
    let deadline = supervisor
        .stop_deadline()
        .expect("an external stop must publish one absolute deadline");
    let error = result.expect_err("a supervisor stop must return a non-zero failure");
    assert!(
        error.contains("system supervisor stop requested"),
        "unexpected daemon stop error: {error}"
    );

    let observation = observed
        .lock()
        .unwrap()
        .take()
        .expect("the supervisor must receive StopGroup even while State is held");
    assert!(
        !observation.admission_open,
        "control admission must be sealed before StopGroup is sent: {observation:?}"
    );
    assert!(
        observation.effects_sealed,
        "the connection effect gate must be sealed before StopGroup is sent: {observation:?}"
    );
    assert!(
        !observation.capture_live && !observation.playback_live,
        "both media descriptor registrations must be cleared at StopGroup time: {observation:?}"
    );
    assert!(
        observation.capture_closed && observation.playback_closed,
        "both live media fds must already be at EOF when the supervisor receives StopGroup: {observation:?}"
    );
    assert!(
        observation.control_socket_sealed,
        "the control listener must be sealed before StopGroup is sent: {observation:?}"
    );
    assert!(
        observation.role_socket_sealed,
        "the role listener must be sealed before StopGroup is sent: {observation:?}"
    );
    assert!(
        observation.stop_before_deadline && observation.arrived_at < deadline,
        "StopGroup must reach the supervisor before the one deadline: arrived={:?} deadline={deadline:?}",
        observation.arrived_at
    );
    let since_request = observation
        .since_request
        .expect("the external stop must record its request time");
    assert!(
        since_request < Duration::from_millis(500),
        "StopGroup must reach the supervisor inside the stop budget while State is held: {since_request:?}"
    );
    assert!(
        deadline <= requested_at + SUPERVISOR_STOP_BUDGET + Duration::from_millis(50),
        "the external stop deadline must be created at the request observation: {deadline:?} vs {requested_at:?}"
    );
    assert!(
        exit_at <= deadline + Duration::from_millis(150),
        "the stop path must return a bounded failure exit inside the one deadline while State is held: exit={exit_at:?} deadline={deadline:?} elapsed={total:?}"
    );

    let held_open = holder.join().expect("state holder thread must not panic");
    let holder_error =
        held_open.expect_err("the in-flight open must fail after the production seal");
    assert_eq!(holder_error.code, ERR_AUTHORITY_UNAVAILABLE);
}

#[test]
fn production_lost_supervisor_path_seals_and_exits_within_one_deadline() {
    let _disposition_guard = GLOBAL_DISPOSITION_LOCK.lock().unwrap();
    let temp = TempRoot::new("sup-production-lost");
    let supervisor_path = temp.path().join("supervisor.sock");
    let control_path = temp.path().join("control.sock");
    let role_path = temp.path().join("role.sock");
    let probe = Arc::new(Mutex::new(ProductionStopProbe::default()));
    let observed = Arc::new(Mutex::new(None));
    let mut stop_observer = observe_production_stop(probe.clone(), observed.clone());
    let slow_read = Arc::new(AtomicBool::new(false));
    let slow_read_seen = Arc::new(AtomicBool::new(false));
    let release_slow_read = Arc::new((Mutex::new(false), Condvar::new()));
    let fixture_slow_read = slow_read.clone();
    let fixture_slow_seen = slow_read_seen.clone();
    let fixture_release = release_slow_read.clone();
    let _fixture = FixtureSupervisor::start(
        &supervisor_path,
        Box::new(move |request| {
            if request["op"] == "StopGroup" {
                let response = stop_observer(request);
                // Delay the receipt so any second stop window lands past the
                // one deadline while a single shared deadline still fits.
                std::thread::sleep(Duration::from_millis(250));
                return response;
            }
            if request["op"] == "ReadAdmission" && fixture_slow_read.load(Ordering::SeqCst) {
                fixture_slow_seen.store(true, Ordering::SeqCst);
                let (lock, cv) = &*fixture_release;
                let mut released = lock.lock().unwrap();
                while !*released {
                    released = cv.wait(released).unwrap();
                }
                return Some(verified_admission(request));
            }
            default_responder(request)
        }),
    );

    let graph = fixture_graph();
    let backend = Arc::new(FixtureBackend::new(graph.clone()));
    let clock = Arc::new(ManualClock::new(1_000_000_000));
    let liveness = Arc::new(TestLiveness::default());
    let directory = StaticDirectory::new();
    directory.insert(peer_a(), context_a());
    let mut supervisor_settings = supervisor_config(&supervisor_path, GROUP);
    supervisor_settings.call_timeout = Duration::from_millis(100);
    let config = DaemonConfig {
        socket_path: control_path.clone(),
        role_socket: role_path.clone(),
        session_directory: Arc::new(directory),
        role_issuer: Arc::new(TrustedUidRoleIssuer::new(std::iter::once(0))),
        authorization: None,
        lifecycle: Arc::new(daemon::EmptyLifecycleSource),
        driver_interval: Duration::from_millis(300),
        supervisor: Some(supervisor_settings),
    };
    let servers = daemon::spawn_with(
        config,
        backend.clone() as SharedBackend,
        clock.clone(),
        liveness.clone(),
    )
    .expect("production daemon servers");
    let authority = servers.authority.clone();
    let supervisor_client = servers
        .supervisor_client
        .clone()
        .expect("production daemon supervisor client");
    assert!(
        authority.admission_open(),
        "the production daemon must admit through the fixture supervisor at startup"
    );
    let supervisor = Arc::new(daemon::SystemSupervisor::new());
    let run_supervisor = supervisor.clone();
    let (run_tx, run_rx) = std::sync::mpsc::channel();
    let run_thread = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("daemon run runtime");
        let result = runtime.block_on(daemon::run_servers_with_supervisor(servers, run_supervisor));
        let _ = run_tx.send((Instant::now(), result));
    });
    let harness = Harness {
        authority: authority.clone(),
        backend: backend.clone(),
        clock: clock.clone(),
        liveness: liveness.clone(),
        graph: graph.clone(),
        trusted_role_uids: std::collections::BTreeSet::new(),
    };
    let conn = authority.register_connection(peer_a(), Some(context_a()));
    let cap = capture_ref(&harness, "cap-a1");
    let play = play_ref(&harness, "play-a1");
    let cap_binding = bind(
        &harness,
        &context_a().seat.unwrap(),
        &cap,
        BindingMode::StreamRoute,
    );
    let play_binding = bind(
        &harness,
        &context_a().seat.unwrap(),
        &play,
        BindingMode::StreamRoute,
    );
    grant_consent(&harness, &peer_a(), StreamCategory::Capture, &cap);
    let (capture_stream, _, _, capture_fd) = active_stream(
        &harness,
        conn,
        &context_a(),
        StreamCategory::Capture,
        &cap_binding,
        &cap,
    );
    let (playback_stream, _, _, playback_fd) = active_stream(
        &harness,
        conn,
        &context_a(),
        StreamCategory::Playback,
        &play_binding,
        &play,
    );
    set_nonblocking(&capture_fd);
    set_nonblocking(&playback_fd);
    assert_eq!(read_available(&capture_fd), b"media");
    assert_eq!(read_available(&playback_fd), b"media");
    assert_eq!(
        authority.reservation_owner(StreamCategory::Capture, &cap.id),
        Some(capture_stream.id.clone()),
        "the active capture stream must own the endpoint reservation"
    );

    // A separate connection is disconnected by the driver's reconcile tick;
    // observing that reconnect-free moment lets the test wait for the driver
    // to be between ticks without touching `State` itself.
    let tick_conn = authority.register_connection(peer_b(), None);
    liveness.kill(peer_b().process());

    register_authored_role(&harness, "shell", &peer_a(), &context_a(), 120_000_000_000);
    let control = authority
        .endpoints()
        .0
        .into_iter()
        .find(|endpoint| endpoint.reference.id == play.id)
        .and_then(|endpoint| endpoint.control_ref)
        .expect("play-a1 hardware control");
    let intent = json!({"control_ref": control, "percent": 33});
    authority.grant_system_permit(
        peer_a().uid,
        peer_a().process(),
        "set_hardware_level",
        play.clone(),
        intent.clone(),
        60_000_000_000,
    );
    let lease = acquire(
        &harness,
        conn,
        &context_a(),
        "set_hardware_level",
        &play,
        None,
        Some(30_000),
        Some(intent.clone()),
    )
    .expect("hardware level lease");
    let holder_request_id = authority.reserve_request_id(conn).expect("request id");
    let holder_generation = authority.authority_generation();

    wait_until(
        "the driver to reconcile the dead probe connection",
        Duration::from_secs(3),
        || authority.connection(tick_conn).is_none(),
    );
    let holder_revision = authority.read(conn, None).expect("read").revision;
    backend.set_hardware_level_delay(Some(Duration::from_millis(1400)));
    let before_level = backend.hardware_level_calls();
    let holder_authority = authority.clone();
    let holder_target = play.clone();
    let holder_payload = intent.clone();
    let holder = std::thread::spawn(move || {
        holder_authority.execute(
            conn,
            ExecuteParams {
                meta: Meta {
                    request_id: holder_request_id,
                    authority_generation: holder_generation,
                    context: context_a(),
                    expected_revision: holder_revision,
                },
                target: holder_target,
                binding: None,
                lease: lease.lease,
                capability: lease.capability,
                revocation_epoch: lease.revocation_epoch,
                action: "set_hardware_level".to_string(),
                payload: holder_payload,
            },
        )
    });
    wait_until(
        "the hardware level execute to hold the shared State lock",
        Duration::from_secs(2),
        || backend.hardware_level_calls() > before_level,
    );
    {
        let mut probe = probe.lock().unwrap();
        probe.authority = Some(authority.clone());
        probe.capture_stream = Some(capture_stream.id.clone());
        probe.playback_stream = Some(playback_stream.id.clone());
        probe.capture_fd = Some(capture_fd.as_raw_fd());
        probe.playback_fd = Some(playback_fd.as_raw_fd());
        probe.control_socket = Some(control_path.clone());
        probe.role_socket = Some(role_path.clone());
        probe.supervisor = Some(supervisor.clone());
    }

    // Hold the supervisor client lock while the real driver's identity probe
    // runs; the probe's call timeout lapses and the driver observes the lost
    // supervisor even though the fixture is still listening.
    slow_read.store(true, Ordering::SeqCst);
    let read_thread = std::thread::spawn(move || {
        supervisor_client.read_admission_until(Instant::now() + Duration::from_secs(2))
    });
    wait_until(
        "the slow ReadAdmission to hold the supervisor client lock",
        Duration::from_secs(2),
        || slow_read_seen.load(Ordering::SeqCst),
    );
    let loss_wait = Instant::now();
    while !authority.effects_sealed() {
        assert!(
            loss_wait.elapsed() < Duration::from_secs(3),
            "the driver must observe the lost supervisor through check_identity"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    let first_loss_at = Instant::now();
    let stop_wait = Instant::now();
    while !supervisor.stop_requested() {
        assert!(
            stop_wait.elapsed() < Duration::from_secs(3),
            "the driver must publish the one-shot stop event after the loss observation"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    {
        let (lock, cv) = &*release_slow_read;
        *lock.lock().unwrap() = true;
        cv.notify_all();
    }
    let _ = read_thread.join().expect("slow ReadAdmission thread");

    let (exit_at, result) = run_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("the production stop path must return inside the stop deadline");
    run_thread.join().expect("daemon run thread must not panic");
    let error = result.expect_err("losing supervision must exit non-zero");
    assert!(
        error.contains("system supervisor stop requested"),
        "unexpected daemon stop error: {error}"
    );
    assert!(
        error.contains("supervisor lost"),
        "the failure exit must name the lost supervisor: {error}"
    );

    let observation = observed
        .lock()
        .unwrap()
        .take()
        .expect("the supervisor must receive StopGroup on the lost-supervisor path");
    assert!(
        !observation.admission_open,
        "control admission must be sealed before StopGroup is sent: {observation:?}"
    );
    assert!(
        observation.effects_sealed,
        "the existing connection effect gate must be sealed before StopGroup is sent: {observation:?}"
    );
    assert!(
        !observation.capture_live && !observation.playback_live,
        "both media descriptor registrations must be cleared at StopGroup time: {observation:?}"
    );
    assert!(
        observation.capture_closed && observation.playback_closed,
        "both live media fds must already be at EOF when the supervisor receives StopGroup: {observation:?}"
    );
    assert!(
        observation.control_socket_sealed && observation.role_socket_sealed,
        "both listeners must be sealed before StopGroup is sent: {observation:?}"
    );
    assert!(
        observation.stop_before_deadline,
        "StopGroup must arrive before the stop deadline: {observation:?}"
    );

    let deadline = supervisor
        .stop_deadline()
        .expect("losing supervision must publish one stop deadline");
    let deadline_after_loss = deadline
        .checked_duration_since(first_loss_at)
        .unwrap_or(Duration::ZERO);
    let expected_deadline = first_loss_at + SUPERVISOR_STOP_BUDGET;
    assert!(
        deadline <= expected_deadline + Duration::from_millis(100)
            && deadline + Duration::from_millis(100) >= expected_deadline,
        "the stop deadline must be one {} ms budget from the first loss observation, not after an independent handshake window: deadline was {deadline_after_loss:?} after the first loss observation",
        SUPERVISOR_STOP_BUDGET.as_millis()
    );
    let elapsed = exit_at.saturating_duration_since(first_loss_at);
    assert!(
        elapsed <= SUPERVISOR_STOP_BUDGET + Duration::from_millis(150),
        "the process stop path must return a non-zero failure inside the one {} ms deadline measured from first loss: took {elapsed:?}",
        SUPERVISOR_STOP_BUDGET.as_millis()
    );
    assert!(
        exit_at <= deadline + Duration::from_millis(150),
        "the failure exit must stay inside the one deadline: exit={exit_at:?} deadline={deadline:?} elapsed={elapsed:?}"
    );

    let stop_requests = _fixture
        .requests()
        .into_iter()
        .filter(|request| request["op"] == "StopGroup")
        .collect::<Vec<_>>();
    assert_eq!(
        stop_requests.len(),
        1,
        "the lost-supervisor path must issue exactly one StopGroup request"
    );
    let stop_id = stop_group_request_id(&stop_requests[0]);
    assert_eq!(stop_requests[0]["reason"], "authority_lost");
    assert_eq!(stop_requests[0]["group"], GROUP);
    assert!(
        observation.arrived_at < deadline,
        "StopGroup arrival must precede the deadline: arrived={:?} deadline={deadline:?}",
        observation.arrived_at
    );

    // The State holder is still active while the process path has returned:
    // the deferred quarantine and stop evidence must already be readable and
    // must never report a stopped group without evidence.
    assert!(
        !holder.is_finished(),
        "the State holder must still cover the exit window for the deferred diagnostics check"
    );
    let deferred = authority
        .deferred_admission_quarantine()
        .expect("deferred quarantine must be readable before exit while State is held");
    assert_eq!(deferred.request_id, stop_id);
    assert_eq!(deferred.group, GROUP);
    assert_eq!(deferred.boot, read_boot_id().unwrap());
    assert_eq!(deferred.code.as_deref(), Some(ERR_AUTHORITY_UNAVAILABLE));
    assert!(
        deferred.detail.contains("supervisor lost"),
        "deferred quarantine must name the lost supervisor: {}",
        deferred.detail
    );
    assert!(
        deferred
            .evidence_fields
            .contains("local seal before StopGroup")
            && deferred.evidence_fields.contains("state_seal=deferred")
            && deferred.evidence_fields.contains(&format!("group={GROUP}"))
            && deferred
                .evidence_fields
                .contains(&format!("stop_request={stop_id}")),
        "deferred quarantine must carry the original request, group and seal evidence: {}",
        deferred.evidence_fields
    );
    let evidence = authority.stop_evidence();
    assert!(
        !evidence.is_empty(),
        "stop evidence must be readable lock-free before exit"
    );
    let stop_record = evidence
        .iter()
        .find(|record| record.gate_id == "supervisor_stop")
        .expect("supervisor stop evidence must be readable before exit");
    assert_eq!(
        stop_record.result, "quarantined",
        "missing evidence must never be reported as stopped"
    );
    assert_eq!(stop_record.request_id.as_deref(), Some(stop_id.as_str()));
    assert_eq!(stop_record.group.as_deref(), Some(GROUP));
    assert!(
        stop_record.evidence.contains("local seal before StopGroup")
            && stop_record.evidence.contains("state_seal=deferred")
            && stop_record.evidence.contains("supervisor_stop=accepted"),
        "stop evidence must name the original request, group, seal and receipt: {}",
        stop_record.evidence
    );
    assert!(
        evidence.iter().all(|record| record.result != "stopped"),
        "a supervisor stop without close evidence must never be recorded stopped: {evidence:?}"
    );

    backend.set_hardware_level_delay(None);
    let held_execute = holder.join().expect("state holder thread must not panic");
    let holder_error =
        held_execute.expect_err("the sealed generation must reject the held execute");
    assert_eq!(holder_error.code, ERR_AUTHORITY_UNAVAILABLE);

    // Releasing the holder flushes the same diagnostics into the audit
    // history without releasing the capture reservation.
    authority.expire_due();
    let quarantine = authority
        .admission_quarantine()
        .expect("the deferred quarantine must flush into the audit state");
    assert_eq!(quarantine.request_id, deferred.request_id);
    assert_eq!(quarantine.group, deferred.group);
    assert_eq!(quarantine.detail, deferred.detail);
    assert_eq!(quarantine.evidence_fields, deferred.evidence_fields);
    let history = authority.revocations();
    let history_stop = history
        .iter()
        .find(|record| record.gate_id == "supervisor_stop")
        .expect("the audit history must contain the supervisor stop");
    assert_eq!(history_stop.result, "quarantined");
    assert_eq!(history_stop.request_id.as_deref(), Some(stop_id.as_str()));
    assert_eq!(history_stop.group.as_deref(), Some(GROUP));
    assert_eq!(history_stop.evidence, stop_record.evidence);
    assert!(
        history.iter().all(|record| record.result != "stopped"),
        "no supervisor stop record may claim the group stopped without evidence: {history:?}"
    );
    assert_eq!(
        authority.reservation_owner(StreamCategory::Capture, &cap.id),
        Some(capture_stream.id.clone()),
        "an unproven supervisor stop must retain the capture reservation"
    );
}

#[test]
fn restart_failure_shares_one_stop_deadline_with_daemon() {
    let _disposition_guard = GLOBAL_DISPOSITION_LOCK.lock().unwrap();
    let temp = TempRoot::new("sup-restart-one-deadline");
    let supervisor_path = temp.path().join("supervisor.sock");
    let control_path = temp.path().join("control.sock");
    let role_path = temp.path().join("role.sock");
    let stop_group_arrived = Arc::new(Mutex::new(None::<Instant>));
    let recorded = stop_group_arrived.clone();
    let _fixture = FixtureSupervisor::start(
        &supervisor_path,
        Box::new(move |request| {
            if request["op"] == "StopGroup" {
                *recorded.lock().unwrap() = Some(Instant::now());
                std::thread::sleep(Duration::from_millis(160));
                return Some(accepted_stop(request));
            }
            default_responder(request)
        }),
    );
    let graph = fixture_graph();
    let backend = Arc::new(FixtureBackend::new(graph.clone()));
    let clock = Arc::new(ManualClock::new(1_000_000_000));
    let liveness = Arc::new(TestLiveness::default());
    let directory = StaticDirectory::new();
    directory.insert(peer_a(), context_a());
    let config = DaemonConfig {
        socket_path: control_path,
        role_socket: role_path,
        session_directory: Arc::new(directory),
        role_issuer: Arc::new(ClosedRoleIssuer),
        authorization: None,
        lifecycle: Arc::new(daemon::EmptyLifecycleSource),
        driver_interval: Duration::from_millis(5_000),
        supervisor: Some(supervisor_config(&supervisor_path, GROUP)),
    };
    let servers = daemon::spawn_with(
        config,
        backend.clone() as SharedBackend,
        clock.clone(),
        liveness.clone(),
    )
    .expect("production daemon servers");
    let authority = servers.authority.clone();
    assert!(
        authority.admission_open(),
        "the production daemon must admit through the fixture supervisor at startup"
    );
    let supervisor = Arc::new(daemon::SystemSupervisor::new());
    let run_supervisor = supervisor.clone();
    let (run_tx, run_rx) = std::sync::mpsc::channel();
    let run_thread = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("daemon run runtime");
        let result = runtime.block_on(daemon::run_servers_with_supervisor(servers, run_supervisor));
        let _ = run_tx.send((Instant::now(), result));
    });
    std::thread::sleep(Duration::from_millis(40));
    let harness = Harness {
        authority: authority.clone(),
        backend: backend.clone(),
        clock: clock.clone(),
        liveness: liveness.clone(),
        graph: graph.clone(),
        trusted_role_uids: std::collections::BTreeSet::new(),
    };
    let conn = authority.register_connection(peer_a(), Some(context_a()));
    let cap = capture_ref(&harness, "cap-a1");
    let play = play_ref(&harness, "play-a1");
    let cap_binding = bind(
        &harness,
        &context_a().seat.unwrap(),
        &cap,
        BindingMode::StreamRoute,
    );
    let play_binding = bind(
        &harness,
        &context_a().seat.unwrap(),
        &play,
        BindingMode::StreamRoute,
    );
    grant_consent(&harness, &peer_a(), StreamCategory::Capture, &cap);
    let (capture_stream, _, _, capture_fd) = active_stream(
        &harness,
        conn,
        &context_a(),
        StreamCategory::Capture,
        &cap_binding,
        &cap,
    );
    let (playback_stream, _, _, playback_fd) = active_stream(
        &harness,
        conn,
        &context_a(),
        StreamCategory::Playback,
        &play_binding,
        &play,
    );
    set_nonblocking(&capture_fd);
    set_nonblocking(&playback_fd);
    assert_eq!(read_available(&capture_fd), b"media");
    assert_eq!(read_available(&playback_fd), b"media");
    backend.set_restart_failure(Some("graph final readback lag"));

    let restart_started = Instant::now();
    let records = authority.restart_service();
    let (exit_at, result) = run_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("the failed restart must drive the daemon stop inside one deadline");
    run_thread.join().expect("daemon run thread must not panic");
    let full_elapsed = exit_at.saturating_duration_since(restart_started);
    let error = result.expect_err("a failed fault-group restart must exit non-zero");
    assert!(
        error.contains("system supervisor stop requested"),
        "unexpected daemon stop error: {error}"
    );
    let event = supervisor.stop_event().expect("restart failure stop event");
    assert_eq!(event.stop_reason, StopReason::GraphFailed);
    let deadline = event.deadline;
    let deadline_after_start = deadline
        .checked_duration_since(restart_started)
        .unwrap_or(Duration::ZERO);
    assert!(
        deadline <= restart_started + SUPERVISOR_STOP_BUDGET + Duration::from_millis(120),
        "the restart failure must create one stop deadline from the failure observation, not after a second send window: deadline was {deadline_after_start:?} after restart began"
    );
    assert!(
        full_elapsed <= SUPERVISOR_STOP_BUDGET + Duration::from_millis(120),
        "a failed restart through the daemon must finish inside one {} ms stop window, took {full_elapsed:?}",
        SUPERVISOR_STOP_BUDGET.as_millis()
    );

    let stop_requests = _fixture
        .requests()
        .into_iter()
        .filter(|request| request["op"] == "StopGroup")
        .collect::<Vec<_>>();
    assert_eq!(
        stop_requests.len(),
        1,
        "the daemon must reuse the prepared StopGroup handshake instead of sending a second takeover"
    );
    let stop_id = stop_group_request_id(&stop_requests[0]);
    assert_eq!(stop_requests[0]["reason"], "graph_failed");
    assert_eq!(stop_requests[0]["group"], GROUP);
    let arrived = stop_group_arrived
        .lock()
        .unwrap()
        .expect("the fixture must receive the StopGroup request");
    assert!(
        arrived < deadline,
        "StopGroup must arrive before the one deadline: arrived={arrived:?} deadline={deadline:?}"
    );
    assert!(
        authority.effects_sealed(),
        "the failed restart must leave local effects sealed"
    );
    assert!(!authority.admission_open());

    assert!(
        !records.is_empty(),
        "failed restart must report stream records"
    );
    for stream in [&capture_stream, &playback_stream] {
        assert!(
            records.iter().any(|record| record
                .stream
                .as_ref()
                .map(|item| item.id == stream.id)
                .unwrap_or(false)),
            "failed restart must report the stream {stream:?}"
        );
    }
    for record in &records {
        assert_eq!(
            record.result, "quarantined",
            "a failed restart must not report a stream stopped"
        );
        assert!(
            record.evidence.contains("local seal before StopGroup")
                && record
                    .evidence
                    .contains(&format!("StopGroup request={stop_id}"))
                && record.evidence.contains(&format!("group={GROUP}")),
            "restart record must carry the local seal, request and group: {}",
            record.evidence
        );
    }
    let history = authority.revocations();
    for record in &records {
        let matching = history
            .iter()
            .filter(|entry| entry.revocation_id == record.revocation_id)
            .collect::<Vec<_>>();
        assert_eq!(
            matching.len(),
            1,
            "returned restart record must be in audit history once"
        );
        assert_eq!(matching[0].result, "quarantined");
        assert_eq!(matching[0].evidence, record.evidence);
    }
    assert!(
        history
            .iter()
            .any(|record| record.gate_id == "supervisor_stop" && record.result == "quarantined"),
        "the daemon must record the shared stop under the restart deadline"
    );
}

#[test]
fn execute_post_commit_seal_withdraws_the_backend_hardware_write() {
    let temp = TempRoot::new("sup-withdraw-hardware");
    let path = temp.path().join("supervisor.sock");
    let harness = setup();
    let _fixture = FixtureSupervisor::start(&path, Box::new(default_responder));
    let client = Arc::new(SupervisorClient::new(supervisor_config(&path, GROUP)));
    harness.authority.set_supervisor(client);
    assert!(harness.authority.refresh_admission().is_verified());
    assert!(harness.authority.load_admitted_graph(harness.graph.clone()));
    let conn = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    register_authored_role(&harness, "shell", &peer_a(), &context_a(), 120_000_000_000);
    let play = play_ref(&harness, "play-a1");
    let control = harness
        .authority
        .endpoints()
        .0
        .into_iter()
        .find(|endpoint| endpoint.reference.id == play.id)
        .and_then(|endpoint| endpoint.control_ref)
        .expect("play-a1 hardware control");
    let intent = json!({"control_ref": control, "percent": 33});
    harness.authority.grant_system_permit(
        peer_a().uid,
        peer_a().process(),
        "set_hardware_level",
        play.clone(),
        intent.clone(),
        60_000_000_000,
    );
    let lease = acquire(
        &harness,
        conn,
        &context_a(),
        "set_hardware_level",
        &play,
        None,
        Some(30_000),
        Some(intent.clone()),
    )
    .expect("hardware level lease");
    let request_id = harness
        .authority
        .reserve_request_id(conn)
        .expect("request id");
    let revision = harness.authority.read(conn, None).expect("read").revision;
    let generation = harness.authority.authority_generation();
    harness
        .backend
        .set_hardware_level_delay(Some(Duration::from_millis(300)));
    let before = harness.backend.hardware_level_calls();
    let authority = harness.authority.clone();
    let target = play.clone();
    let execute = std::thread::spawn(move || {
        authority.execute(
            conn,
            ExecuteParams {
                meta: Meta {
                    request_id,
                    authority_generation: generation,
                    context: context_a(),
                    expected_revision: revision,
                },
                target,
                binding: None,
                lease: lease.lease,
                capability: lease.capability,
                revocation_epoch: lease.revocation_epoch,
                action: "set_hardware_level".to_string(),
                payload: intent,
            },
        )
    });
    wait_until(
        "set_hardware_level to write the backend graph",
        Duration::from_secs(2),
        || harness.backend.hardware_level_calls() > before,
    );
    harness
        .authority
        .seal_local_effects("seal during hardware level write");
    let error = execute
        .join()
        .expect("execute thread must not panic")
        .expect_err("a seal that wins after the graph write must reject the action");
    assert_eq!(error.code, ERR_AUTHORITY_UNAVAILABLE);
    assert_eq!(
        harness.backend.hardware_percent(&control.id),
        Some(80),
        "the committed backend hardware write must be withdrawn after the post-commit seal"
    );
    let endpoint = harness
        .authority
        .endpoints()
        .0
        .into_iter()
        .find(|endpoint| endpoint.reference.id == play.id)
        .expect("play-a1 endpoint");
    assert_eq!(
        endpoint.hardware_level.map(|level| level.percent),
        Some(80),
        "the authority readback must be restored to the previous hardware level"
    );
}

#[test]
fn unconfirmed_capture_keeps_reservation_when_seal_erases_fd_registry() {
    let temp = TempRoot::new("sup-unconfirmed-capture");
    let path = temp.path().join("supervisor.sock");
    let harness = setup();
    let _fixture = FixtureSupervisor::start(&path, Box::new(default_responder));
    let client = Arc::new(SupervisorClient::new(supervisor_config(&path, GROUP)));
    harness.authority.set_supervisor(client);
    assert!(harness.authority.refresh_admission().is_verified());
    assert!(harness.authority.load_admitted_graph(harness.graph.clone()));
    let conn = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let cap = capture_ref(&harness, "cap-a1");
    let binding = bind(
        &harness,
        &context_a().seat.unwrap(),
        &cap,
        BindingMode::StreamRoute,
    );
    grant_consent(&harness, &peer_a(), StreamCategory::Capture, &cap);
    let stream = create_stream(&harness, conn, &context_a(), StreamCategory::Capture);
    let endpoint_lease = authorize_endpoint(&harness, conn, &context_a(), &cap, &binding);
    route_stream(
        &harness,
        conn,
        &context_a(),
        &stream,
        &binding,
        &cap,
        &endpoint_lease,
        None,
    )
    .expect("route capture stream");
    let open = open_media(
        &harness,
        conn,
        &context_a(),
        "open_capture",
        &stream,
        &binding,
    )
    .expect("open capture media");
    let offer = open["media_offer"]
        .as_str()
        .expect("capture media offer")
        .to_string();
    let (_, fd) = take_media(&harness, conn, &offer).expect("take capture media handle");
    assert_eq!(
        harness
            .authority
            .reservation_owner(StreamCategory::Capture, &cap.id),
        Some(stream.id.clone()),
        "opening capture media reserves the endpoint"
    );
    send_confirm_frame(&fd, &offer, "capture").expect("send confirmation frame");
    harness.backend.set_link_close_ignored(true);
    harness
        .backend
        .set_commit_stream_delay(Some(Duration::from_millis(300)));
    let before = harness.backend.commit_stream_calls();
    let authority = harness.authority.clone();
    let offer_thread = offer.clone();
    let confirm = std::thread::spawn(move || authority.confirm_media(conn, &offer_thread));
    wait_until(
        "confirm_media to enter the graph commit",
        Duration::from_secs(2),
        || harness.backend.commit_stream_calls() > before,
    );
    let seal = harness
        .authority
        .seal_local_effects("seal during unconfirmed capture confirmation");
    assert_eq!(
        seal.shutdown_media_fds, 1,
        "the seal must shut the registered capture media fd"
    );
    assert!(!harness.authority.media_fd_live(&stream.id));
    let error = confirm
        .join()
        .expect("confirm thread must not panic")
        .expect_err("a sealed generation must not confirm capture media");
    assert_eq!(error.code, ERR_AUTHORITY_UNAVAILABLE);
    assert!(
        error
            .detail
            .clone()
            .unwrap_or_default()
            .contains("unproven"),
        "an incomplete close must keep the rollback quarantined: {:?}",
        error.detail
    );
    assert_eq!(
        harness
            .authority
            .reservation_owner(StreamCategory::Capture, &cap.id),
        Some(stream.id.clone()),
        "an unproven capture close must retain the endpoint reservation"
    );
    let rollback = harness
        .authority
        .revocations()
        .into_iter()
        .find(|record| record.evidence.contains("pending_offer=true"))
        .expect("the unconfirmed capture rollback must be recorded");
    assert_eq!(
        rollback.result, "quarantined",
        "a capture stream whose fd registry was erased by the seal must not be reported stopped without close evidence"
    );
    assert!(
        rollback.evidence.contains("reservation_held=true"),
        "{}",
        rollback.evidence
    );
}
