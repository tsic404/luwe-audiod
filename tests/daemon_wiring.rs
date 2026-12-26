mod common;

use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use common::*;
use luwe_audiod::adapters::{FixtureBackend, GraphSnapshot};
use luwe_audiod::audio::{ConsentRecord, LifecycleEvent, SystemPermit};
use luwe_audiod::authorization::AuthorizationDocument;
use luwe_audiod::client::AudioClient;
use luwe_audiod::daemon::{self, DaemonConfig};
use luwe_audiod::identity::{
    process_start_time, Clock, FileSessionDirectory, ManualClock, MonotonicClock, PeerIdentity,
    SessionDirectory, SessionDirectoryEntry, StaticDirectory, TrustedUidRoleIssuer,
};
use luwe_audiod::model::{BindingMode, StreamCategory, StreamState};
use luwe_audiod::protocol::{
    AcquireParams, Context, ExecuteParams, Meta, ProtocolError, Ref, Request, Response, RoleRecord,
    ERR_AUTHORITY_UNAVAILABLE, ERR_EXPIRED, ERR_NOT_AUTHORIZED, ERR_REVOKED, ERR_UNAUTHENTICATED,
};
use serde_json::{json, Value as Json};

static NEXT_ROOT: AtomicU64 = AtomicU64::new(0);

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
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).expect("root permissions");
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

fn current_peer() -> PeerIdentity {
    let pid = std::process::id();
    let uid: u32 = unsafe { libc::geteuid() };
    PeerIdentity {
        pid,
        uid,
        start_time: process_start_time(pid).expect("current process start time"),
    }
}

fn sessions_directory(temp: &TempRoot) -> PathBuf {
    let sessions = temp.path().join("sessions");
    fs::create_dir_all(&sessions).expect("create sessions directory");
    fs::set_permissions(&sessions, fs::Permissions::from_mode(0o700))
        .expect("sessions directory permissions");
    sessions
}

fn write_session_entry(sessions: &Path, name: &str, peer: &PeerIdentity, context: Context) {
    let entry = SessionDirectoryEntry {
        peer: peer.clone(),
        context,
    };
    let path = sessions.join(name);
    fs::write(&path, serde_json::to_vec(&entry).expect("serialize entry"))
        .expect("write session entry");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("entry permissions");
}

fn register_role_call(stream: &mut UnixStream, record: RoleRecord) -> Response {
    let request = Request {
        id: 1,
        method: "register_role".to_string(),
        params: json!({ "record": record }),
    };
    let bytes = serde_json::to_vec(&request).expect("serialize request");
    luwe_audiod::ipc::send_message(stream, &bytes, &[]).expect("send role request");
    let message = luwe_audiod::ipc::recv_message(stream).expect("receive role response");
    serde_json::from_slice(&message.body).expect("role response body")
}

fn role_record(peer: &PeerIdentity) -> RoleRecord {
    RoleRecord {
        role: "shell".to_string(),
        uid: peer.uid,
        process: peer.process(),
        launch_generation: "launch-1".to_string(),
        issuer_generation: "issuer-1".to_string(),
        expires_at_ns: MonotonicClock::new().now_ns() + 120_000_000_000,
        login: Some(context_a().login),
        context: Some(context_a()),
    }
}

#[test]
fn daemon_config_without_paths_fails_closed() {
    let config = DaemonConfig::from_lookup(|_| None::<String>).expect("default config");
    assert_eq!(
        config.socket_path,
        PathBuf::from(daemon::DEFAULT_CONTROL_SOCKET)
    );
    assert_eq!(
        config.role_socket,
        PathBuf::from(daemon::DEFAULT_ROLE_SOCKET)
    );
    let peer = current_peer();
    assert!(config.session_directory.resolve(&peer).is_none());
    assert!(!config.role_issuer.authorizes(&peer));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_supervisor_stop_request_stops_daemon_and_exits_failure() {
    let temp = TempRoot::new("supervisor-stop");
    let control = temp.path().join("control.sock");
    let role = temp.path().join("role.sock");
    let config = DaemonConfig {
        socket_path: control.clone(),
        role_socket: role,
        session_directory: Arc::new(luwe_audiod::identity::EmptyDirectory),
        role_issuer: Arc::new(luwe_audiod::identity::ClosedRoleIssuer),
        authorization: None,
        lifecycle: Arc::new(daemon::EmptyLifecycleSource),
        driver_interval: Duration::from_millis(10),
        supervisor: None,
    };
    let supervisor = Arc::new(daemon::SystemSupervisor::new());
    let handle = tokio::spawn(daemon::run_with_supervisor(config, supervisor.clone()));
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !control.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "daemon must bind the control socket before the stop request"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    supervisor.request_stop("C-R5 quarantine test");
    let result = tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("supervisor stop must be observed without waiting for a signal")
        .expect("daemon task must not panic");
    let error = result.expect_err("supervisor stop must make the daemon exit with failure");
    assert!(
        error.contains("system supervisor stop requested"),
        "unexpected supervisor stop error: {error}"
    );
    assert!(
        error.contains("C-R5 quarantine test"),
        "supervisor stop error must preserve the requesting reason: {error}"
    );
    assert!(supervisor.stop_requested());
}

struct BlockingLifecycleSource {
    entered: std::sync::mpsc::Sender<()>,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

impl daemon::LifecycleSource for BlockingLifecycleSource {
    fn drain(&self) -> Vec<LifecycleEvent> {
        let _ = self.entered.send(());
        let _ = self.release.lock().unwrap().recv();
        Vec::new()
    }
}

struct BlockingDropLifecycleSource {
    drop_entered: std::sync::mpsc::Sender<()>,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

impl daemon::LifecycleSource for BlockingDropLifecycleSource {
    fn drain(&self) -> Vec<LifecycleEvent> {
        Vec::new()
    }
}

impl Drop for BlockingDropLifecycleSource {
    fn drop(&mut self) {
        let _ = self.drop_entered.send(());
        let _ = self.release.lock().unwrap().recv();
    }
}

struct ReleaseOnDrop(Option<std::sync::mpsc::Sender<()>>);

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        if let Some(sender) = self.0.take() {
            let _ = sender.send(());
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn supervisor_stop_seals_listeners_and_returns_while_driver_is_blocked() {
    let temp = TempRoot::new("supervisor-stop-blocked-driver");
    let control = temp.path().join("control.sock");
    let role = temp.path().join("role.sock");
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_guard = ReleaseOnDrop(Some(release_tx));
    let lifecycle = Arc::new(BlockingLifecycleSource {
        entered: entered_tx,
        release: std::sync::Mutex::new(release_rx),
    });
    let config = DaemonConfig {
        socket_path: control.clone(),
        role_socket: role.clone(),
        session_directory: Arc::new(luwe_audiod::identity::EmptyDirectory),
        role_issuer: Arc::new(luwe_audiod::identity::ClosedRoleIssuer),
        authorization: None,
        lifecycle,
        driver_interval: Duration::from_millis(10),
        supervisor: None,
    };
    let supervisor = Arc::new(daemon::SystemSupervisor::new());
    let handle = tokio::spawn(daemon::run_with_supervisor(config, supervisor.clone()));
    let ready_deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !control.exists() || !role.exists() {
        assert!(
            std::time::Instant::now() < ready_deadline,
            "daemon must bind control and role sockets before the stop request"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let entered_deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        match entered_rx.try_recv() {
            Ok(()) => break,
            Err(std::sync::mpsc::TryRecvError::Empty) => {
                assert!(
                    std::time::Instant::now() < entered_deadline,
                    "driver must enter the blocking lifecycle task before the stop request"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                panic!("driver thread exited before entering the blocking lifecycle task")
            }
        }
    }

    let window = Duration::from_millis(800);
    let driver_wait = Duration::from_millis(200);
    let seal_before_wait_completes = Duration::from_millis(150);
    let started = std::time::Instant::now();
    supervisor.request_stop("driver blocked stop window test");
    let mut task = Some(handle);
    let mut listeners_sealed_at = None;
    let mut sealed_while_waiting = false;
    let mut handle_result = None;
    while std::time::Instant::now() < started + window {
        if listeners_sealed_at.is_none()
            && UnixStream::connect(&control).is_err()
            && UnixStream::connect(&role).is_err()
        {
            listeners_sealed_at = Some(started.elapsed());
            sealed_while_waiting = task
                .as_ref()
                .map(|handle| !handle.is_finished())
                .unwrap_or(false);
        }
        if listeners_sealed_at.is_some()
            && task
                .as_ref()
                .map(|handle| handle.is_finished())
                .unwrap_or(false)
        {
            handle_result = Some(
                task.take()
                    .expect("daemon task handle")
                    .await
                    .expect("daemon task must not panic"),
            );
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let listeners_sealed_at = listeners_sealed_at.unwrap_or_else(|| {
        panic!(
            "supervisor stop must seal control and role listeners before waiting for a blocked driver within {window:?}, took {:?}",
            started.elapsed()
        )
    });
    let result = handle_result.unwrap_or_else(|| {
        panic!(
            "supervisor stop must return an error within the bounded driver window while the driver is blocked, took {:?}",
            started.elapsed()
        )
    });
    let returned_at = started.elapsed();
    let error = result.expect_err("supervisor stop must make the daemon exit with failure");
    assert!(
        error.contains("system supervisor stop requested"),
        "unexpected supervisor stop error: {error}"
    );
    assert!(
        error.contains("driver blocked stop window test"),
        "supervisor stop error must preserve the requesting reason: {error}"
    );
    assert!(
        listeners_sealed_at <= seal_before_wait_completes,
        "supervisor stop must seal both listeners while the {driver_wait:?} driver wait is still in progress, sealed after {listeners_sealed_at:?}"
    );
    assert!(
        sealed_while_waiting,
        "supervisor stop must seal both listeners before the daemon task starts returning"
    );
    assert!(
        returned_at >= Duration::from_millis(150),
        "supervisor stop must still consume the bounded {driver_wait:?} window for a blocked driver, returned after {returned_at:?}"
    );
    assert!(
        returned_at.saturating_sub(listeners_sealed_at) >= Duration::from_millis(50),
        "listeners must be sealed before the bounded driver wait finishes: sealed={listeners_sealed_at:?}, returned={returned_at:?}"
    );
    drop(release_guard);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn supervisor_stop_is_bounded_after_driver_notifies_before_thread_exit() {
    let temp = TempRoot::new("supervisor-stop-blocking-drop");
    let control = temp.path().join("control.sock");
    let role = temp.path().join("role.sock");
    let (drop_entered_tx, drop_entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_guard = ReleaseOnDrop(Some(release_tx));
    let lifecycle = Arc::new(BlockingDropLifecycleSource {
        drop_entered: drop_entered_tx,
        release: std::sync::Mutex::new(release_rx),
    });
    let config = DaemonConfig {
        socket_path: control.clone(),
        role_socket: role.clone(),
        session_directory: Arc::new(luwe_audiod::identity::EmptyDirectory),
        role_issuer: Arc::new(luwe_audiod::identity::ClosedRoleIssuer),
        authorization: None,
        lifecycle,
        driver_interval: Duration::from_millis(10),
        supervisor: None,
    };
    let supervisor = Arc::new(daemon::SystemSupervisor::new());
    let handle = tokio::spawn(daemon::run_with_supervisor(config, supervisor.clone()));
    let ready_deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !control.exists() || !role.exists() {
        assert!(
            std::time::Instant::now() < ready_deadline,
            "daemon must bind control and role sockets before the stop request"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let started = std::time::Instant::now();
    supervisor.request_stop("driver blocking drop test");
    drop_entered_rx
        .recv_timeout(Duration::from_millis(150))
        .expect(
            "driver must finish its loop and enter lifecycle drop before the stop window expires",
        );
    let mut task = handle;
    assert!(
        !task.is_finished(),
        "the daemon must still be waiting for the driver thread to exit after the driver notification"
    );
    assert!(
        UnixStream::connect(&control).is_err() && UnixStream::connect(&role).is_err(),
        "both listeners must be sealed while the driver thread is still exiting"
    );
    let result = tokio::time::timeout(Duration::from_millis(800), &mut task)
        .await
        .expect("supervisor stop must return inside the bounded window even when the driver thread has not exited")
        .expect("daemon task must not panic");
    let returned_at = started.elapsed();
    assert!(
        returned_at >= Duration::from_millis(150),
        "supervisor stop must still consume the bounded wait while the driver thread is alive, returned after {returned_at:?}"
    );
    let error = result.expect_err("supervisor stop must make the daemon exit with failure");
    assert!(
        error.contains("system supervisor stop requested"),
        "unexpected supervisor stop error: {error}"
    );
    assert!(
        error.contains("driver blocking drop test"),
        "supervisor stop error must preserve the requesting reason: {error}"
    );
    drop(release_guard);
}

#[test]
fn in_process_stop_hands_back_unfinished_driver_ownership() {
    let temp = TempRoot::new("in-process-stop-blocking-drop");
    let control = temp.path().join("control.sock");
    let role = temp.path().join("role.sock");
    let (drop_entered_tx, drop_entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_guard = ReleaseOnDrop(Some(release_tx));
    let lifecycle = Arc::new(BlockingDropLifecycleSource {
        drop_entered: drop_entered_tx,
        release: std::sync::Mutex::new(release_rx),
    });
    let config = DaemonConfig {
        socket_path: control.clone(),
        role_socket: role.clone(),
        session_directory: Arc::new(luwe_audiod::identity::EmptyDirectory),
        role_issuer: Arc::new(luwe_audiod::identity::ClosedRoleIssuer),
        authorization: None,
        lifecycle,
        driver_interval: Duration::from_millis(10),
        supervisor: None,
    };
    let servers = daemon::spawn_with(
        config,
        Arc::new(FixtureBackend::new(fixture_graph())),
        Arc::new(ManualClock::new(1_000_000_000)),
        Arc::new(TestLiveness::default()),
    )
    .expect("spawn in-process daemon");
    let started = std::time::Instant::now();
    let stop = servers.stop();
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(800),
        "in-process stop must be bounded, took {elapsed:?}"
    );
    assert!(
        elapsed >= Duration::from_millis(150),
        "in-process stop must consume the bounded driver window, took {elapsed:?}"
    );
    assert!(
        UnixStream::connect(&control).is_err() && UnixStream::connect(&role).is_err(),
        "in-process stop must seal both listeners before returning"
    );
    drop_entered_rx
        .recv_timeout(Duration::from_millis(100))
        .expect("the driver must finish its loop and enter lifecycle drop");
    let mut unfinished = match stop {
        daemon::DriverStop::TimedOut(unfinished) => unfinished,
        daemon::DriverStop::Stopped => panic!(
            "in-process stop must retain ownership of a driver that missed the stop window instead of reporting it stopped"
        ),
    };
    assert!(
        !unfinished.is_finished(),
        "the timed-out driver must still be unfinished when ownership is handed back"
    );
    drop(release_guard);
    assert!(
        unfinished.wait_within(Duration::from_secs(2)),
        "the retained driver ownership must observe thread exit once the drop finishes"
    );
}

#[test]
fn daemon_config_rejects_zero_driver_interval() {
    let error = DaemonConfig::from_lookup(|key| match key {
        daemon::ENV_DRIVER_INTERVAL_MS => Some("0".to_string()),
        _ => None,
    })
    .err()
    .expect("zero driver interval must be rejected");
    assert!(error.contains("driver interval"), "{error}");

    let config = DaemonConfig::from_lookup(|key| match key {
        daemon::ENV_DRIVER_INTERVAL_MS => Some("25".to_string()),
        _ => None,
    })
    .expect("positive driver interval accepted");
    assert_eq!(config.driver_interval, Duration::from_millis(25));

    let temp = TempRoot::new("zero-driver");
    let config = DaemonConfig {
        socket_path: temp.path().join("zero-control.sock"),
        role_socket: temp.path().join("zero-role.sock"),
        session_directory: Arc::new(luwe_audiod::identity::EmptyDirectory),
        role_issuer: Arc::new(luwe_audiod::identity::ClosedRoleIssuer),
        authorization: None,
        lifecycle: Arc::new(daemon::EmptyLifecycleSource),
        driver_interval: Duration::ZERO,
        supervisor: None,
    };
    let error = daemon::spawn_with(
        config,
        Arc::new(FixtureBackend::new(fixture_graph())),
        Arc::new(ManualClock::new(1_000_000_000)),
        Arc::new(TestLiveness::default()),
    )
    .err()
    .expect("a directly constructed zero interval must not disable the driver");
    assert!(error.contains("driver interval"), "{error}");
}

#[test]
fn configured_session_directory_and_role_issuer_wire_the_production_daemon() {
    let temp = TempRoot::new("wiring");
    let sessions = sessions_directory(&temp);
    let peer = current_peer();
    write_session_entry(&sessions, "login-a.json", &peer, context_a());

    let control_path = temp.path().join("control.sock");
    let role_path = temp.path().join("role.sock");
    let trusted_uid = peer.uid.to_string();
    let config = DaemonConfig::from_lookup(|key| match key {
        daemon::ENV_CONTROL_SOCKET => Some(control_path.to_string_lossy().into_owned()),
        daemon::ENV_ROLE_SOCKET => Some(role_path.to_string_lossy().into_owned()),
        daemon::ENV_SESSION_DIRECTORY => Some(sessions.to_string_lossy().into_owned()),
        daemon::ENV_TRUSTED_ROLE_UIDS => Some(trusted_uid.clone()),
        _ => None,
    })
    .expect("configured daemon");
    assert_eq!(config.session_directory.resolve(&peer), Some(context_a()));
    assert!(config.role_issuer.authorizes(&peer));

    let servers = daemon::spawn(config).expect("production daemon wiring");
    let mut client = AudioClient::connect(&servers.control_socket).expect("control connect");
    let created = client
        .create_stream(&context_a(), &context_a().domain, "playback")
        .expect("configured session directory resolves the live peer");
    assert_eq!(created["state"], "created");

    let mut role_stream = UnixStream::connect(&servers.role_socket).expect("role socket connect");
    role_stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("role read timeout");
    let response = register_role_call(&mut role_stream, role_record(&peer));
    let result: &Json = response
        .result
        .as_ref()
        .expect("trusted issuer registers role");
    assert!(
        result
            .get("reference")
            .and_then(Json::as_str)
            .map(|reference| !reference.is_empty())
            .unwrap_or(false),
        "role registration must return an instance reference"
    );
    assert!(
        servers.stop().is_stopped(),
        "in-process stop must report a stopped driver"
    );
}

#[test]
fn daemon_rejects_role_issuer_outside_configured_uids() {
    let temp = TempRoot::new("untrusted-role");
    let sessions = sessions_directory(&temp);
    let peer = current_peer();
    write_session_entry(&sessions, "login-a.json", &peer, context_a());

    let control_path = temp.path().join("control.sock");
    let role_path = temp.path().join("role.sock");
    let untrusted_uid = peer.uid.wrapping_add(1).to_string();
    let config = DaemonConfig::from_lookup(|key| match key {
        daemon::ENV_CONTROL_SOCKET => Some(control_path.to_string_lossy().into_owned()),
        daemon::ENV_ROLE_SOCKET => Some(role_path.to_string_lossy().into_owned()),
        daemon::ENV_SESSION_DIRECTORY => Some(sessions.to_string_lossy().into_owned()),
        daemon::ENV_TRUSTED_ROLE_UIDS => Some(untrusted_uid.clone()),
        _ => None,
    })
    .expect("configured daemon");

    let servers = daemon::spawn(config).expect("production daemon wiring");
    let mut role_stream = UnixStream::connect(&servers.role_socket).expect("role socket connect");
    role_stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("role read timeout");
    let message = luwe_audiod::ipc::recv_message(&mut role_stream).expect("denial response");
    let response: Response = serde_json::from_slice(&message.body).expect("denial body");
    assert_eq!(
        response.error.expect("untrusted issuer denied").code,
        ERR_NOT_AUTHORIZED
    );
    assert!(
        servers.stop().is_stopped(),
        "in-process stop must report a stopped driver"
    );
}

#[test]
fn session_directory_rejects_insecure_or_ambiguous_entries() {
    let temp = TempRoot::new("insecure");
    let insecure = temp.path().join("insecure");
    fs::create_dir(&insecure).expect("create insecure directory");
    fs::set_permissions(&insecure, fs::Permissions::from_mode(0o770))
        .expect("insecure directory permissions");
    let error = DaemonConfig::from_lookup(|key| match key {
        daemon::ENV_SESSION_DIRECTORY => Some(insecure.to_string_lossy().into_owned()),
        _ => None,
    })
    .err()
    .expect("group-writable session directory must be rejected");
    assert!(error.contains("group- or world-writable"), "{error}");

    let sessions = sessions_directory(&temp);
    let peer = current_peer();
    write_session_entry(&sessions, "login-a.json", &peer, context_a());
    write_session_entry(&sessions, "login-b.json", &peer, context_b());
    let directory = FileSessionDirectory::open(&sessions).expect("open session directory");
    assert!(
        directory.resolve(&peer).is_none(),
        "two contexts for one peer must not resolve"
    );
    let stale_peer = PeerIdentity {
        start_time: peer.start_time.wrapping_add(1),
        ..peer
    };
    assert!(
        directory.resolve(&stale_peer).is_none(),
        "reused pid with another start time must not inherit a session"
    );
}

fn wait_until(timeout: Duration, condition: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        if condition() {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(condition(), "condition not met within {timeout:?}");
}

fn expect_err<T: std::fmt::Debug>(result: Result<T, ProtocolError>, code: &str) {
    match result {
        Ok(value) => panic!("expected {code}, got success {value:?}"),
        Err(error) => assert_eq!(error.code, code, "unexpected error: {error:?}"),
    }
}

fn active_playback_with_ttl(
    harness: &Harness,
    conn: u64,
    context: &Context,
    binding: &Ref,
    endpoint: &Ref,
    ttl_ms: u32,
) -> (Ref, OwnedFd) {
    let stream = create_stream(harness, conn, context, StreamCategory::Playback);
    let endpoint_lease = authorize_endpoint(harness, conn, context, endpoint, binding);
    route_stream(
        harness,
        conn,
        context,
        &stream,
        binding,
        endpoint,
        &endpoint_lease,
        None,
    )
    .unwrap();
    let lease = acquire(
        harness,
        conn,
        context,
        "open_playback",
        &stream,
        Some(binding),
        Some(ttl_ms),
        None,
    )
    .unwrap();
    let request_id = harness.authority.reserve_request_id(conn).unwrap();
    let expected_revision = harness.authority.read(conn, None).unwrap().revision;
    let opened = harness
        .authority
        .execute(
            conn,
            ExecuteParams {
                meta: Meta {
                    request_id,
                    authority_generation: harness.authority.authority_generation(),
                    context: context.clone(),
                    expected_revision,
                },
                target: stream.clone(),
                binding: Some(binding.clone()),
                lease: lease.lease,
                capability: lease.capability,
                revocation_epoch: lease.revocation_epoch,
                action: "open_playback".into(),
                payload: json!({}),
            },
        )
        .unwrap();
    let offer = opened["media_offer"].as_str().unwrap().to_string();
    let (_, fd) = take_media(harness, conn, &offer).unwrap();
    confirm_media(harness, conn, &offer, &fd, StreamCategory::Playback).unwrap();
    (stream, fd)
}

fn stream_state(harness: &Harness, stream_id: &str) -> StreamState {
    harness
        .authority
        .streams()
        .into_iter()
        .find(|stream| stream.reference.id == stream_id)
        .expect("stream exists")
        .state
}

#[test]
fn driver_expires_media_lease_without_further_client_requests() {
    let harness = setup();
    let actor = peer_a();
    let conn = harness
        .authority
        .register_connection(actor.clone(), Some(context_a()));
    let endpoint = play_ref(&harness, "play-a1");
    let binding = harness
        .authority
        .install_binding(
            context_a().seat.unwrap(),
            endpoint.clone(),
            BindingMode::StreamRoute,
        )
        .unwrap()
        .reference;
    let (stream, fd) =
        active_playback_with_ttl(&harness, conn, &context_a(), &binding, &endpoint, 1_000);
    assert_eq!(harness.backend.committed_stream_count(), 1);
    set_nonblocking(&fd);
    assert_eq!(read_available(&fd), b"media");
    assert!(read_available(&fd).is_empty());

    let temp = TempRoot::new("driver-expiry");
    let sessions = sessions_directory(&temp);
    write_session_entry(&sessions, "login-a.json", &actor, context_a());
    let directory: Arc<dyn SessionDirectory> =
        Arc::new(FileSessionDirectory::open(&sessions).expect("session directory"));
    let driver = daemon::spawn_driver(
        harness.authority.clone(),
        directory,
        Arc::new(daemon::EmptyLifecycleSource),
        Duration::from_millis(5),
    );

    // No client request follows; only the driver's deadline sweep runs.
    harness.clock.advance(1_500_000_000);
    wait_until(Duration::from_secs(2), || {
        harness.backend.open_stream_count() == 0
    });
    let record = harness
        .authority
        .streams()
        .into_iter()
        .find(|item| item.reference.id == stream.id)
        .unwrap();
    assert_ne!(record.state, StreamState::Active);
    assert!(record.open_lease.is_none());
    assert!(read_available(&fd).is_empty());
    drop(driver);
}

#[test]
fn driver_reconciles_directory_generation_and_keeps_other_attachment() {
    let harness = setup();
    let actor_a = peer_a();
    let actor_b = peer_b();
    let conn_a = harness
        .authority
        .register_connection(actor_a.clone(), Some(context_a()));
    let conn_b = harness
        .authority
        .register_connection(actor_b.clone(), Some(context_b()));
    let temp = TempRoot::new("driver-reconcile");
    let sessions = sessions_directory(&temp);
    write_session_entry(&sessions, "a.json", &actor_a, context_a());
    write_session_entry(&sessions, "b.json", &actor_b, context_b());
    let directory: Arc<dyn SessionDirectory> =
        Arc::new(FileSessionDirectory::open(&sessions).expect("session directory"));
    let driver = daemon::spawn_driver(
        harness.authority.clone(),
        directory,
        Arc::new(daemon::EmptyLifecycleSource),
        Duration::from_millis(5),
    );
    std::thread::sleep(Duration::from_millis(40));
    assert!(harness.authority.read(conn_a, None).is_ok());
    assert!(harness.authority.read(conn_b, None).is_ok());

    let mut changed = context_a();
    changed.attachment_generation = Some("att-a-2".into());
    write_session_entry(&sessions, "a.json", &actor_a, changed);
    wait_until(Duration::from_secs(2), || {
        harness.authority.read(conn_a, None).is_err()
    });
    assert_eq!(
        harness.authority.read(conn_a, None).unwrap_err().code,
        ERR_UNAUTHENTICATED
    );
    assert!(
        harness.authority.read(conn_b, None).is_ok(),
        "the untouched attachment must keep working"
    );
    drop(driver);
}

#[test]
fn driver_applies_lock_and_logout_events_to_one_login() {
    let harness = setup();
    let actor_a = peer_a();
    let actor_b = peer_b();
    let conn_a = harness
        .authority
        .register_connection(actor_a.clone(), Some(context_a()));
    let conn_b = harness
        .authority
        .register_connection(actor_b.clone(), Some(context_b()));
    let play_a1 = play_ref(&harness, "play-a1");
    let binding_a = harness
        .authority
        .install_binding(
            context_a().seat.unwrap(),
            play_a1.clone(),
            BindingMode::StreamRoute,
        )
        .unwrap()
        .reference;
    let (stream_a, _fd_a) =
        active_playback_with_ttl(&harness, conn_a, &context_a(), &binding_a, &play_a1, 30_000);
    let play_b1 = play_ref(&harness, "play-b1");
    let binding_b = harness
        .authority
        .install_binding(
            context_b().seat.unwrap(),
            play_b1.clone(),
            BindingMode::StreamRoute,
        )
        .unwrap()
        .reference;
    let (stream_b, _fd_b) =
        active_playback_with_ttl(&harness, conn_b, &context_b(), &binding_b, &play_b1, 30_000);
    assert_eq!(harness.backend.committed_stream_count(), 2);

    let temp = TempRoot::new("driver-lifecycle");
    let sessions = sessions_directory(&temp);
    write_session_entry(&sessions, "a.json", &actor_a, context_a());
    write_session_entry(&sessions, "b.json", &actor_b, context_b());
    let directory: Arc<dyn SessionDirectory> =
        Arc::new(FileSessionDirectory::open(&sessions).expect("session directory"));
    let lifecycle = Arc::new(daemon::MemoryLifecycleSource::default());
    let driver = daemon::spawn_driver(
        harness.authority.clone(),
        directory,
        lifecycle.clone(),
        Duration::from_millis(5),
    );

    lifecycle.push(LifecycleEvent::LockLogin {
        login_id: "login-a".into(),
    });
    wait_until(Duration::from_secs(2), || {
        harness.backend.open_stream_count() == 1
    });
    assert_ne!(stream_state(&harness, &stream_a.id), StreamState::Active);
    assert_eq!(stream_state(&harness, &stream_b.id), StreamState::Active);
    expect_err(
        acquire(
            &harness,
            conn_a,
            &context_a(),
            "create_stream",
            &context_a().domain,
            None,
            None,
            None,
        ),
        ERR_NOT_AUTHORIZED,
    );

    lifecycle.push(LifecycleEvent::Logout {
        login_id: "login-a".into(),
    });
    wait_until(Duration::from_secs(2), || {
        stream_state(&harness, &stream_a.id) == StreamState::Stopped
    });
    expect_err(
        acquire(
            &harness,
            conn_a,
            &context_a(),
            "create_stream",
            &context_a().domain,
            None,
            None,
            None,
        ),
        ERR_UNAUTHENTICATED,
    );
    assert_eq!(
        stream_state(&harness, &stream_b.id),
        StreamState::Active,
        "the other login must keep its active stream"
    );
    assert!(harness.authority.read(conn_b, None).is_ok());
    drop(driver);
}

struct AuthDaemon {
    servers: daemon::DaemonServers,
    #[allow(dead_code)]
    temp: TempRoot,
    client: AudioClient,
    auth_path: PathBuf,
    clock: Arc<ManualClock>,
}

impl AuthDaemon {
    fn write_document(&self, document: &AuthorizationDocument) {
        fs::write(
            &self.auth_path,
            serde_json::to_vec(document).expect("serialize auth document"),
        )
        .expect("write authorization file");
    }
}

fn endpoint_by_id(graph: &GraphSnapshot, id: &str) -> Ref {
    graph
        .playback_endpoints
        .iter()
        .map(|item| &item.reference)
        .chain(graph.capture_endpoints.iter().map(|item| &item.reference))
        .chain(graph.monitor_endpoints.iter().map(|item| &item.reference))
        .find(|reference| reference.id == id)
        .cloned()
        .expect("fixture endpoint")
}

fn start_authorized_daemon(
    label: &str,
    document: AuthorizationDocument,
    clock: Arc<ManualClock>,
    peer: PeerIdentity,
) -> AuthDaemon {
    let temp = TempRoot::new(label);
    let auth_path = temp.path().join("authorization.json");
    fs::write(
        &auth_path,
        serde_json::to_vec(&document).expect("serialize auth document"),
    )
    .expect("write authorization file");
    let backend = Arc::new(FixtureBackend::new(fixture_graph()));
    let directory = Arc::new(StaticDirectory::new());
    directory.insert(peer.clone(), context_a());
    let role_issuer = Arc::new(TrustedUidRoleIssuer::new([peer.uid]));
    let config = DaemonConfig {
        socket_path: temp.path().join("control.sock"),
        role_socket: temp.path().join("role.sock"),
        session_directory: directory,
        role_issuer,
        authorization: Some(
            Arc::new(luwe_audiod::authorization::FileAuthorizationSource::new(
                &auth_path,
            )) as Arc<dyn luwe_audiod::audio::SystemAuthorization>,
        ),
        lifecycle: Arc::new(daemon::EmptyLifecycleSource),
        driver_interval: Duration::from_millis(50),
        supervisor: None,
    };
    let servers = daemon::spawn_with(
        config,
        backend,
        clock.clone(),
        Arc::new(TestLiveness::default()),
    )
    .expect("spawn authorized daemon");
    let client = AudioClient::connect(&servers.control_socket).expect("control connect");
    let mut role_stream = UnixStream::connect(&servers.role_socket).expect("role socket connect");
    role_stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("role read timeout");
    let record = RoleRecord {
        role: "shell".into(),
        uid: peer.uid,
        process: peer.process(),
        launch_generation: "launch-1".into(),
        issuer_generation: "issuer-1".into(),
        expires_at_ns: clock.now_ns() + 120_000_000_000,
        login: Some(context_a().login),
        context: Some(context_a()),
    };
    let response = register_role_call(&mut role_stream, record);
    assert!(
        response.result.is_some(),
        "role registration failed: {:?}",
        response.error
    );
    AuthDaemon {
        servers,
        temp,
        client,
        auth_path,
        clock,
    }
}

fn auth_permit(
    peer: &PeerIdentity,
    action: &str,
    target: Ref,
    intent: Json,
    expires_at_ns: u64,
) -> SystemPermit {
    SystemPermit {
        uid: peer.uid,
        process: peer.process(),
        action: action.into(),
        target,
        intent,
        expires_at_ns,
        revoked: false,
    }
}

fn auth_consent(
    peer: &PeerIdentity,
    category: StreamCategory,
    endpoint: Ref,
    expires_at_ns: u64,
) -> ConsentRecord {
    ConsentRecord {
        uid: peer.uid,
        process: peer.process(),
        category,
        endpoint,
        expires_at_ns,
        revoked: false,
    }
}

#[test]
fn authorization_file_governs_system_writes_through_daemon() {
    let graph = fixture_graph();
    let cap_a1 = endpoint_by_id(&graph, "cap-a1");
    let card_a = graph
        .cards
        .iter()
        .find(|card| card.reference.id == "card-a")
        .unwrap()
        .reference
        .clone();
    let profile_a1 = graph
        .profiles
        .iter()
        .find(|profile| profile.reference.id == "profile-a1")
        .unwrap()
        .reference
        .clone();
    let peer = current_peer();
    let clock = Arc::new(ManualClock::new(1_000_000_000));
    let permit = auth_permit(
        &peer,
        "set_privacy_block",
        cap_a1.clone(),
        json!({"blocked": true}),
        clock.now_ns() + 60_000_000_000,
    );
    let mut daemon = start_authorized_daemon(
        "auth-write",
        AuthorizationDocument {
            permits: vec![permit.clone()],
            consents: vec![],
        },
        clock,
        peer,
    );

    let applied = daemon
        .client
        .system_write(
            &context_a(),
            "set_privacy_block",
            &cap_a1,
            json!({"blocked": true}),
        )
        .expect("authorized system write must apply");
    assert_eq!(applied["status"], "applied");
    assert_eq!(applied["policy_blocked"], true);
    expect_err(
        daemon.client.system_write(
            &context_a(),
            "set_privacy_block",
            &cap_a1,
            json!({"blocked": false}),
        ),
        ERR_NOT_AUTHORIZED,
    );
    expect_err(
        daemon.client.system_write(
            &context_a(),
            "set_profile",
            &card_a,
            json!({"profile": profile_a1}),
        ),
        ERR_NOT_AUTHORIZED,
    );

    daemon.write_document(&AuthorizationDocument {
        permits: vec![SystemPermit {
            revoked: true,
            ..permit.clone()
        }],
        consents: vec![],
    });
    expect_err(
        daemon.client.system_write(
            &context_a(),
            "set_privacy_block",
            &cap_a1,
            json!({"blocked": true}),
        ),
        ERR_REVOKED,
    );

    daemon.write_document(&AuthorizationDocument {
        permits: vec![SystemPermit {
            expires_at_ns: daemon.clock.now_ns(),
            ..permit.clone()
        }],
        consents: vec![],
    });
    expect_err(
        daemon.client.system_write(
            &context_a(),
            "set_privacy_block",
            &cap_a1,
            json!({"blocked": true}),
        ),
        ERR_EXPIRED,
    );

    fs::remove_file(&daemon.auth_path).expect("remove authorization file");
    expect_err(
        daemon.client.system_write(
            &context_a(),
            "set_privacy_block",
            &cap_a1,
            json!({"blocked": true}),
        ),
        ERR_AUTHORITY_UNAVAILABLE,
    );
    fs::write(&daemon.auth_path, b"not-json").expect("write invalid authorization file");
    expect_err(
        daemon.client.system_write(
            &context_a(),
            "set_privacy_block",
            &cap_a1,
            json!({"blocked": true}),
        ),
        ERR_AUTHORITY_UNAVAILABLE,
    );

    daemon.write_document(&AuthorizationDocument {
        permits: vec![permit.clone()],
        consents: vec![],
    });
    let lease = daemon
        .client
        .acquire(&AcquireParams {
            target: cap_a1.clone(),
            binding: None,
            action: "set_privacy_block".into(),
            context: context_a(),
            ttl_ms: None,
            intent: Some(json!({"blocked": true})),
        })
        .expect("authorized acquire");
    fs::remove_file(&daemon.auth_path).expect("remove authorization file before execute");
    let request_id = daemon.client.reserve_request_id().unwrap();
    let expected_revision = daemon.client.read(None).unwrap()["revision"]
        .as_u64()
        .unwrap();
    let error = daemon
        .client
        .execute(&ExecuteParams {
            meta: Meta {
                request_id,
                authority_generation: daemon.client.authority_generation().to_string(),
                context: context_a(),
                expected_revision,
            },
            target: cap_a1.clone(),
            binding: None,
            lease: lease.lease,
            capability: lease.capability,
            revocation_epoch: lease.revocation_epoch,
            action: "set_privacy_block".into(),
            payload: json!({"blocked": true}),
        })
        .expect_err("execute must re-check the authorization source");
    assert_eq!(error.code, ERR_AUTHORITY_UNAVAILABLE);
}

#[test]
fn authorization_file_governs_capture_and_monitor_consent_through_daemon() {
    let graph = fixture_graph();
    let cap_a1 = endpoint_by_id(&graph, "cap-a1");
    let mon_a1 = endpoint_by_id(&graph, "mon-a1");
    let peer = current_peer();
    let clock = Arc::new(ManualClock::new(1_000_000_000));
    let mut daemon = start_authorized_daemon(
        "auth-consent",
        AuthorizationDocument {
            permits: vec![],
            consents: vec![],
        },
        clock,
        peer.clone(),
    );
    let binding_cap = daemon
        .servers
        .authority
        .install_binding(
            context_a().seat.unwrap(),
            cap_a1.clone(),
            BindingMode::StreamRoute,
        )
        .unwrap()
        .reference;
    let binding_mon = daemon
        .servers
        .authority
        .install_binding(
            context_a().seat.unwrap(),
            mon_a1.clone(),
            BindingMode::StreamRoute,
        )
        .unwrap()
        .reference;

    let created = daemon
        .client
        .create_stream(&context_a(), &context_a().domain, "capture")
        .unwrap();
    let capture_stream: Ref = serde_json::from_value(created["stream"].clone()).unwrap();
    let lease = daemon
        .client
        .authorize_route_endpoint(&context_a(), &cap_a1, &binding_cap, Some(30_000))
        .unwrap();
    daemon
        .client
        .route(
            &context_a(),
            &capture_stream,
            &binding_cap,
            route_payload(&cap_a1, &lease, None),
        )
        .unwrap();
    expect_err(
        daemon
            .client
            .open_media(&context_a(), "open_capture", &capture_stream, &binding_cap),
        ERR_NOT_AUTHORIZED,
    );

    let allows = daemon.clock.now_ns() + 60_000_000_000;
    daemon.write_document(&AuthorizationDocument {
        permits: vec![],
        consents: vec![auth_consent(
            &peer,
            StreamCategory::Capture,
            cap_a1.clone(),
            allows,
        )],
    });
    let opened = daemon
        .client
        .open_media(&context_a(), "open_capture", &capture_stream, &binding_cap)
        .expect("consent source authorizes capture");
    let offer = opened["media_offer"].as_str().unwrap();
    let handle = daemon
        .client
        .take_media_handle(offer)
        .expect("capture media handle");
    let confirmed = daemon
        .client
        .confirm_media(&handle)
        .expect("capture confirm");
    assert_eq!(confirmed["state"], "active");
    daemon
        .client
        .stop_media(&context_a(), &capture_stream)
        .expect("release capture reservation");

    let created = daemon
        .client
        .create_stream(&context_a(), &context_a().domain, "capture")
        .unwrap();
    let expired_stream: Ref = serde_json::from_value(created["stream"].clone()).unwrap();
    let lease = daemon
        .client
        .authorize_route_endpoint(&context_a(), &cap_a1, &binding_cap, Some(30_000))
        .unwrap();
    daemon
        .client
        .route(
            &context_a(),
            &expired_stream,
            &binding_cap,
            route_payload(&cap_a1, &lease, None),
        )
        .unwrap();
    daemon.write_document(&AuthorizationDocument {
        permits: vec![],
        consents: vec![auth_consent(
            &peer,
            StreamCategory::Capture,
            cap_a1.clone(),
            daemon.clock.now_ns(),
        )],
    });
    expect_err(
        daemon
            .client
            .open_media(&context_a(), "open_capture", &expired_stream, &binding_cap),
        ERR_EXPIRED,
    );
    daemon.write_document(&AuthorizationDocument {
        permits: vec![],
        consents: vec![ConsentRecord {
            revoked: true,
            ..auth_consent(&peer, StreamCategory::Capture, cap_a1.clone(), allows)
        }],
    });
    expect_err(
        daemon
            .client
            .open_media(&context_a(), "open_capture", &expired_stream, &binding_cap),
        ERR_REVOKED,
    );
    fs::remove_file(&daemon.auth_path).expect("remove authorization file");
    expect_err(
        daemon
            .client
            .open_media(&context_a(), "open_capture", &expired_stream, &binding_cap),
        ERR_AUTHORITY_UNAVAILABLE,
    );

    let created = daemon
        .client
        .create_stream(&context_a(), &context_a().domain, "monitor")
        .unwrap();
    let monitor_stream: Ref = serde_json::from_value(created["stream"].clone()).unwrap();
    let lease = daemon
        .client
        .authorize_route_endpoint(&context_a(), &mon_a1, &binding_mon, Some(30_000))
        .unwrap();
    daemon
        .client
        .route(
            &context_a(),
            &monitor_stream,
            &binding_mon,
            route_payload(&mon_a1, &lease, None),
        )
        .unwrap();
    daemon.write_document(&AuthorizationDocument {
        permits: vec![],
        consents: vec![auth_consent(
            &peer,
            StreamCategory::Capture,
            cap_a1.clone(),
            allows,
        )],
    });
    expect_err(
        daemon
            .client
            .open_media(&context_a(), "open_monitor", &monitor_stream, &binding_mon),
        ERR_NOT_AUTHORIZED,
    );
    daemon.write_document(&AuthorizationDocument {
        permits: vec![],
        consents: vec![
            auth_consent(&peer, StreamCategory::Capture, cap_a1.clone(), allows),
            auth_consent(&peer, StreamCategory::Monitor, mon_a1.clone(), allows),
        ],
    });
    let opened = daemon
        .client
        .open_media(&context_a(), "open_monitor", &monitor_stream, &binding_mon)
        .expect("monitor consent authorizes monitor");
    let offer = opened["media_offer"].as_str().unwrap();
    let handle = daemon
        .client
        .take_media_handle(offer)
        .expect("monitor media handle");
    let confirmed = daemon
        .client
        .confirm_media(&handle)
        .expect("monitor confirm");
    assert_eq!(confirmed["state"], "active");
}
