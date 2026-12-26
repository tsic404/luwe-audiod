//! Private supervisor control-plane client for C-R5-S and admission evidence
//! validation for C-R5-E.
//!
//! `luwe-audiod` is the client on `/run/luwe/audio-supervisor/control.sock`.
//! Each packet is one UTF-8 JSON object on a `SOCK_SEQPACKET` endpoint; both
//! the connection (`SO_PEERCRED`) and every response (`SCM_CREDENTIALS`) are
//! checked against the pinned supervisor process instance. The supervisor
//! itself is deployment-owned and outside this repository; this module owns
//! the audiod-side protocol, retry/idempotency state and fail-closed evidence
//! validation.

use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::{json, Map as JsonMap, Value as Json};

use crate::identity::{current_process_ref, process_start_time, PeerIdentity};
use crate::ipc::{recv_datagram, send_datagram};
use crate::lease::random_hex;
use crate::protocol::{
    ProcessRef, ProtocolError, ERR_AUTHORITY_UNAVAILABLE, ERR_CONFLICT, ERR_INVALID_ARGUMENT,
    ERR_NOT_AUTHORIZED, ERR_STALE_GENERATION, ERR_UNAUTHENTICATED,
};

pub const DEFAULT_SUPERVISOR_SOCKET: &str = "/run/luwe/audio-supervisor/control.sock";
pub const ENV_SUPERVISOR_SOCKET: &str = "LUWE_AUDIOD_SUPERVISOR_SOCKET";
pub const ENV_SUPERVISOR_GROUP: &str = "LUWE_AUDIOD_SUPERVISOR_GROUP";
pub const ENV_SUPERVISOR_UID: &str = "LUWE_AUDIOD_SUPERVISOR_UID";
pub const ENV_SUPERVISOR_INVOCATION: &str = "LUWE_AUDIOD_SUPERVISOR_INVOCATION";
pub const ENV_AUDIOD_INVOCATION: &str = "INVOCATION_ID";

pub const SUPERVISOR_PROTOCOL_VERSION: u64 = 1;
pub const OP_STOP_GROUP: &str = "StopGroup";
pub const OP_READ_ADMISSION: &str = "ReadAdmission";
pub const SUPERVISOR_STATUS_ACCEPTED: &str = "accepted";
pub const SUPERVISOR_STATUS_VERIFIED: &str = "verified";
pub const SUPERVISOR_STATUS_BLOCKED: &str = "blocked";
pub const SUPERVISOR_STATUS_ERROR: &str = "error";
pub const SUPERVISOR_CODE_AUTHORITY_UNAVAILABLE: &str = "authority_unavailable";

pub const DEFAULT_SUPERVISOR_TIMEOUT: Duration = Duration::from_millis(200);

/// Bounded window for the `StopGroup` handshake after the listeners and
/// local effects are sealed. A supervisor that does not answer within this
/// window cannot delay the bounded driver stop or the non-zero exit.
pub const STOP_GROUP_WINDOW: Duration = Duration::from_millis(200);

/// Overall budget for a supervisor stop: local seal, bounded `StopGroup`
/// request, stop evidence and the bounded driver wait all share this one
/// window measured from the first observation of supervision loss or an
/// external stop.
pub const SUPERVISOR_STOP_BUDGET: Duration = Duration::from_millis(500);

const MAX_SUPERVISOR_PATH_BYTES: usize = 107;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CloseTiming {
    pub issued_at_ns: u64,
    pub deadline_ns: u64,
}

pub fn monotonic_now_ns() -> Option<u64> {
    let mut value = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: value is a valid writable timespec and CLOCK_MONOTONIC is a
    // constant clock identifier.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut value) };
    if rc != 0 || value.tv_sec < 0 || value.tv_nsec < 0 {
        return None;
    }
    let seconds = (value.tv_sec as u64).checked_mul(1_000_000_000)?;
    seconds.checked_add(value.tv_nsec as u64)
}

pub fn close_timing_for_issue(issued_at_ns: u64, budget: Duration) -> CloseTiming {
    let capped = budget.min(SUPERVISOR_STOP_BUDGET);
    let budget_ns = capped.as_nanos().min(u64::MAX as u128) as u64;
    CloseTiming {
        issued_at_ns,
        deadline_ns: issued_at_ns.saturating_add(budget_ns),
    }
}

pub fn issue_close_timing(budget: Duration) -> Option<CloseTiming> {
    monotonic_now_ns().map(|issued_at_ns| close_timing_for_issue(issued_at_ns, budget))
}

/// One deadline threaded through the whole C-R5 stop path. Every step takes
/// its remaining time from this object instead of computing a fresh deadline,
/// so a lock holder cannot spend the budget that the supervisor request needs.
#[derive(Debug, Clone, Copy)]
pub struct StopBudget {
    deadline: Instant,
}

impl StopBudget {
    pub fn for_window(window: Duration) -> Self {
        Self {
            deadline: Instant::now() + window,
        }
    }

    pub fn from_deadline(deadline: Instant) -> Self {
        Self { deadline }
    }

    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    pub fn expired(&self) -> bool {
        self.remaining().is_zero()
    }

    /// A bounded slice of the same budget. Used for an optional state-lock
    /// attempt whose failure must not consume the time reserved for the
    /// supervisor request.
    pub fn slice(&self, cap: Duration) -> Self {
        Self {
            deadline: self.deadline.min(Instant::now() + cap),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    CloseUnproven,
    GraphFailed,
    AuthorityLost,
}

/// One-shot stop request carrying the absolute deadline created when the stop
/// was first observed. The daemon consumes it once and derives every later
/// step from that same deadline.
#[derive(Debug, Clone)]
pub struct StopEvent {
    pub reason: String,
    pub stop_reason: StopReason,
    pub deadline: Instant,
    pub close_timing: Option<CloseTiming>,
}

impl StopReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CloseUnproven => "close_unproven",
            Self::GraphFailed => "graph_failed",
            Self::AuthorityLost => "authority_lost",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "close_unproven" => Some(Self::CloseUnproven),
            "graph_failed" => Some(Self::GraphFailed),
            "authority_lost" => Some(Self::AuthorityLost),
            _ => None,
        }
    }
}

pub fn valid_opaque_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub fn read_boot_id() -> Result<String, ProtocolError> {
    let raw = fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|error| {
        ProtocolError::with_detail(
            ERR_AUTHORITY_UNAVAILABLE,
            format!("kernel boot id unavailable: {error}"),
        )
    })?;
    let normalized = raw.trim().replace('-', "").to_ascii_lowercase();
    if !valid_opaque_id(&normalized) {
        return Err(ProtocolError::with_detail(
            ERR_AUTHORITY_UNAVAILABLE,
            "kernel boot id is not a 128-bit hex identifier",
        ));
    }
    Ok(normalized)
}

fn current_euid() -> u32 {
    // SAFETY: geteuid has no preconditions and reads only process credentials.
    unsafe { libc::geteuid() }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionEvidence {
    pub previous_group: Option<String>,
    pub members: String,
    pub devices: String,
    pub connections: String,
    pub observed_at_ns: u64,
}

impl AdmissionEvidence {
    pub fn summary(&self) -> String {
        format!(
            "previous_group={} members={} devices={} connections={} observed_at_ns={}",
            self.previous_group.as_deref().unwrap_or("null"),
            self.members,
            self.devices,
            self.connections,
            self.observed_at_ns
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopGroupReceipt {
    pub request_id: String,
    pub boot: String,
    pub group: String,
    pub supervisor: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAdmission {
    pub request_id: String,
    pub boot: String,
    pub group: String,
    pub supervisor: String,
    pub evidence: AdmissionEvidence,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionFailure {
    pub code: String,
    pub detail: String,
    pub supervisor: Option<String>,
    pub evidence_fields: Option<String>,
    pub blocked: bool,
}

#[derive(Debug, Clone)]
pub struct AdmissionReport {
    pub request_id: String,
    pub boot: String,
    pub group: String,
    pub outcome: Result<VerifiedAdmission, AdmissionFailure>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupervisorStopReport {
    pub request_id: Option<String>,
    pub boot: Option<String>,
    pub group: Option<String>,
    pub supervisor: Option<String>,
    pub accepted: bool,
    pub detail: String,
}

/// The one `StopGroup` request installed for the current candidate group.
/// It is prepared before local sealing so the seal diagnostic can name the
/// exact request that will be retried if the receipt is lost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopGroupRequest {
    pub request_id: String,
    pub boot: String,
    pub group: String,
    pub reason: StopReason,
    pub close_timing: Option<CloseTiming>,
}

/// Deployment-provided binding for the private supervisor endpoint. `group` is
/// the supervisor-assigned candidate group generation for this audiod
/// instance; the supervisor pins the same generation to audiod's kernel
/// process instance and systemd invocation before admission.
#[derive(Debug, Clone)]
pub struct SupervisorConfig {
    pub socket_path: PathBuf,
    pub boot_id: String,
    pub group: String,
    pub process: ProcessRef,
    pub uid: u32,
    pub invocation_id: Option<String>,
    pub expected_supervisor_uid: Option<u32>,
    pub expected_supervisor_invocation: Option<String>,
    pub call_timeout: Duration,
}

impl SupervisorConfig {
    /// Reads the deployment binding from the service environment. Both socket
    /// and group default to "unconfigured" when neither variable is present;
    /// when either is present both must be valid, so a partial wiring fails
    /// closed at startup instead of silently skipping supervision.
    pub fn from_lookup<F>(lookup: &mut F) -> Result<Option<Self>, String>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let socket = lookup(ENV_SUPERVISOR_SOCKET).filter(|value| !value.is_empty());
        let group = lookup(ENV_SUPERVISOR_GROUP).filter(|value| !value.is_empty());
        if socket.is_none() && group.is_none() {
            return Ok(None);
        }
        let group = group.ok_or_else(|| {
            format!("{ENV_SUPERVISOR_GROUP} must be set when the supervisor socket is configured")
        })?;
        if !valid_opaque_id(&group) {
            return Err(format!(
                "invalid {ENV_SUPERVISOR_GROUP}: expected 32 lowercase hex characters"
            ));
        }
        let boot_id = read_boot_id().map_err(|error| {
            format!(
                "supervisor boot identity unavailable: {}",
                error.detail.unwrap_or(error.code)
            )
        })?;
        let process = current_process_ref()
            .map_err(|_| "supervisor binding requires the audiod process start time".to_string())?;
        let invocation_id = lookup(ENV_AUDIOD_INVOCATION)
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| valid_opaque_id(value));
        let expected_supervisor_uid =
            match lookup(ENV_SUPERVISOR_UID).filter(|value| !value.is_empty()) {
                Some(text) => Some(
                    text.trim()
                        .parse::<u32>()
                        .map_err(|_| format!("invalid {ENV_SUPERVISOR_UID}: {text}"))?,
                ),
                None => Some(0),
            };
        let expected_supervisor_invocation =
            match lookup(ENV_SUPERVISOR_INVOCATION).filter(|value| !value.is_empty()) {
                Some(text) => {
                    let normalized = text.trim().to_ascii_lowercase();
                    if !valid_opaque_id(&normalized) {
                        return Err(format!(
                        "invalid {ENV_SUPERVISOR_INVOCATION}: expected 32 lowercase hex characters"
                    ));
                    }
                    Some(normalized)
                }
                None => None,
            };
        Ok(Some(Self {
            socket_path: socket
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(DEFAULT_SUPERVISOR_SOCKET)),
            boot_id,
            group,
            process,
            uid: current_euid(),
            invocation_id,
            expected_supervisor_uid,
            expected_supervisor_invocation,
            call_timeout: DEFAULT_SUPERVISOR_TIMEOUT,
        }))
    }
}

struct StopHandshake {
    request_id: String,
    reason: StopReason,
    close_timing: Option<CloseTiming>,
    receipt: Option<StopGroupReceipt>,
}

#[derive(Default)]
struct ClientState {
    pinned_peer: Option<PeerIdentity>,
    pinned_supervisor: Option<String>,
    stop: Option<StopHandshake>,
    last_stop_error: Option<ProtocolError>,
}

/// Private supervisor protocol client bound to one audiod startup identity.
pub struct SupervisorClient {
    config: SupervisorConfig,
    state: Mutex<ClientState>,
}

enum CallError {
    Transient(String),
    Unauthenticated(String),
    InvalidResponse(String),
}

fn unavailable(detail: impl Into<String>) -> ProtocolError {
    ProtocolError::with_detail(ERR_AUTHORITY_UNAVAILABLE, detail)
}

fn remaining_timeout(deadline: Instant) -> Option<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        None
    } else {
        Some(remaining)
    }
}

fn set_socket_int(
    fd: RawFd,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> Result<(), String> {
    // SAFETY: value is a valid c_int and fd is an open socket descriptor.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&value as *const libc::c_int).cast(),
            std::mem::size_of_val(&value) as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(format!(
            "setsockopt({level}, {name}) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn wait_writable(fd: RawFd, timeout: Duration) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    loop {
        let Some(remaining) = remaining_timeout(deadline) else {
            return Err("supervisor connect timed out".into());
        };
        let mut poll_fd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let millis = remaining.as_millis().min(i32::MAX as u128) as libc::c_int;
        // SAFETY: poll_fd is one valid pollfd structure.
        let ready = unsafe { libc::poll(&mut poll_fd, 1, millis) };
        if ready < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("supervisor connect poll failed: {error}"));
        }
        if ready > 0 {
            return Ok(());
        }
    }
}

struct SeqPacketConnection {
    fd: OwnedFd,
    peer: PeerIdentity,
}

impl SeqPacketConnection {
    fn connect(path: &Path, timeout: Duration, expected_uid: Option<u32>) -> Result<Self, String> {
        let bytes = path.as_os_str().as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_SUPERVISOR_PATH_BYTES || bytes.contains(&0) {
            return Err(format!("invalid supervisor socket path {}", path.display()));
        }
        // SAFETY: socket(2) with fixed AF_UNIX / SOCK_SEQPACKET constants.
        let raw = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
            )
        };
        if raw < 0 {
            return Err(format!(
                "supervisor socket creation failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: raw is a fresh descriptor owned by this function.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        set_socket_int(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PASSCRED, 1)?;

        let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        address.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (slot, byte) in address.sun_path.iter_mut().zip(bytes) {
            *slot = *byte as libc::c_char;
        }
        let address_len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1)
            as libc::socklen_t;
        // SAFETY: address contains the NUL-terminated path and matching length.
        let connected = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&address as *const libc::sockaddr_un).cast(),
                address_len,
            )
        };
        if connected != 0 {
            let error = std::io::Error::last_os_error();
            if matches!(
                error.raw_os_error(),
                Some(libc::EINPROGRESS) | Some(libc::EAGAIN)
            ) {
                wait_writable(fd.as_raw_fd(), timeout)?;
                let mut socket_error: libc::c_int = 0;
                let mut length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                // SAFETY: socket_error and length are valid writable buffers.
                let rc = unsafe {
                    libc::getsockopt(
                        fd.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_ERROR,
                        (&mut socket_error as *mut libc::c_int).cast(),
                        &mut length,
                    )
                };
                if rc != 0 || socket_error != 0 {
                    return Err(format!(
                        "supervisor socket connect failed: {}",
                        std::io::Error::from_raw_os_error(socket_error)
                    ));
                }
            } else {
                return Err(format!(
                    "supervisor socket {} connect failed: {error}",
                    path.display()
                ));
            }
        }
        // SAFETY: F_GETFL / F_SETFL operate on an open descriptor.
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
        if flags >= 0 {
            // SAFETY: restoring blocking mode for small sends; receives stay bounded via poll.
            unsafe {
                libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK);
            }
        }

        let mut credentials = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: credentials and length are valid writable buffers.
        let rc = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut credentials as *mut libc::ucred).cast(),
                &mut length,
            )
        };
        if rc != 0 || credentials.pid <= 0 {
            return Err("supervisor SO_PEERCRED is unavailable".into());
        }
        let pid = credentials.pid as u32;
        let start_time = process_start_time(pid)
            .ok_or_else(|| "supervisor process start time is unavailable".to_string())?;
        if let Some(expected_uid) = expected_uid {
            if credentials.uid != expected_uid {
                return Err(format!(
                    "supervisor peer uid {} does not match expected uid {expected_uid}",
                    credentials.uid
                ));
            }
        }
        Ok(Self {
            fd,
            peer: PeerIdentity {
                pid,
                uid: credentials.uid,
                start_time,
            },
        })
    }

    fn send(&self, payload: &[u8]) -> Result<(), String> {
        send_datagram(self.fd.as_raw_fd(), payload).map_err(|error| error.detail)
    }

    fn recv(&self, timeout: Duration) -> Result<Result<Vec<u8>, CallError>, ()> {
        let deadline = Instant::now() + timeout;
        let remaining = remaining_timeout(deadline).ok_or(())?;
        let datagram = match recv_datagram(self.fd.as_raw_fd(), remaining) {
            Ok(datagram) => datagram,
            Err(error) => {
                if error.detail.contains("timeout") {
                    return Err(());
                }
                return Ok(Err(CallError::Transient(format!(
                    "supervisor response failed: {}",
                    error.detail
                ))));
            }
        };
        if datagram.closed {
            return Ok(Err(CallError::Transient(
                "supervisor closed the connection without a receipt".into(),
            )));
        }
        let Some(credentials) = datagram.credentials else {
            return Ok(Err(CallError::Unauthenticated(
                "supervisor response is missing SCM_CREDENTIALS".into(),
            )));
        };
        if credentials.pid != self.peer.pid || credentials.uid != self.peer.uid {
            return Ok(Err(CallError::Unauthenticated(format!(
                "supervisor response subject pid/uid {}/{} does not match connection peer {}/{}",
                credentials.pid, credentials.uid, self.peer.pid, self.peer.uid
            ))));
        }
        match process_start_time(credentials.pid) {
            Some(start_time) if start_time == self.peer.start_time => {}
            _ => {
                return Ok(Err(CallError::Unauthenticated(
                    "supervisor response process instance no longer matches the connection peer"
                        .into(),
                )));
            }
        }
        Ok(Ok(datagram.body))
    }
}

impl SupervisorClient {
    pub fn new(config: SupervisorConfig) -> Self {
        Self {
            config,
            state: Mutex::new(ClientState::default()),
        }
    }

    pub fn config(&self) -> &SupervisorConfig {
        &self.config
    }

    pub fn boot_id(&self) -> &str {
        &self.config.boot_id
    }

    pub fn group(&self) -> &str {
        &self.config.group
    }

    pub fn stop_request_id(&self) -> Option<String> {
        self.stop_request_id_until(Instant::now() + self.config.call_timeout)
    }

    pub fn stop_request_id_until(&self, deadline: Instant) -> Option<String> {
        let state = self.lock_client_until(deadline)?;
        state
            .stop
            .as_ref()
            .map(|handshake| handshake.request_id.clone())
    }

    pub fn stop_request_id_within(&self, budget: &StopBudget) -> Option<String> {
        self.stop_request_id_until(budget.deadline())
    }

    fn lock_client_until(
        &self,
        deadline: Instant,
    ) -> Option<std::sync::MutexGuard<'_, ClientState>> {
        loop {
            match self.state.try_lock() {
                Ok(guard) => return Some(guard),
                Err(_) => {
                    if Instant::now() >= deadline {
                        return None;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        }
    }

    pub fn pinned_supervisor(&self) -> Option<String> {
        self.state.lock().unwrap().pinned_supervisor.clone()
    }

    pub fn last_stop_error(&self) -> Option<ProtocolError> {
        self.state.lock().unwrap().last_stop_error.clone()
    }

    pub fn supervisor_instance(&self) -> Option<String> {
        self.state.lock().unwrap().pinned_supervisor.clone()
    }

    /// Installs the single `StopGroup` handshake for this group without
    /// touching the network. Callers use the returned request ID for local
    /// sealing diagnostics before sending; retries reuse the same ID, boot,
    /// group and reason.
    /// Installs the single `StopGroup` handshake for this group without
    /// touching the network. The same request ID is reused only for the same
    /// reason; preparing a different reason for an already-bound request is a
    /// parameter change and is rejected as `conflict` instead of silently
    /// adopting the new reason. Callers use the returned request ID for local
    /// sealing diagnostics before sending; retries reuse the same ID, boot,
    /// group and reason.
    pub fn prepare_stop(&self, reason: StopReason) -> Result<StopGroupRequest, ProtocolError> {
        self.prepare_stop_until(reason, Instant::now() + self.config.call_timeout)
    }

    pub fn prepare_stop_until(
        &self,
        reason: StopReason,
        deadline: Instant,
    ) -> Result<StopGroupRequest, ProtocolError> {
        let close_timing = issue_close_timing(deadline.saturating_duration_since(Instant::now()));
        self.prepare_stop_inner(reason, deadline, close_timing)
    }

    /// Installs the stop handshake with the close timing captured when the
    /// authoritative close was issued. Retries and replays keep that original
    /// timing instead of recalculating it at send time.
    pub fn prepare_stop_with_timing(
        &self,
        reason: StopReason,
        budget: &StopBudget,
        close_timing: Option<CloseTiming>,
    ) -> Result<StopGroupRequest, ProtocolError> {
        self.prepare_stop_inner(reason, budget.deadline(), close_timing)
    }

    fn prepare_stop_inner(
        &self,
        reason: StopReason,
        deadline: Instant,
        close_timing: Option<CloseTiming>,
    ) -> Result<StopGroupRequest, ProtocolError> {
        let Some(mut state) = self.lock_client_until(deadline) else {
            return Err(unavailable(
                "supervisor client lock deadline expired while preparing StopGroup",
            ));
        };
        match &state.stop {
            Some(handshake) if handshake.reason == reason => {}
            Some(_) => {
                return Err(ProtocolError::with_detail(
                    ERR_CONFLICT,
                    "StopGroup request is already bound to a different reason; a changed reason is a conflict, not a replay",
                ));
            }
            None => {
                state.stop = Some(StopHandshake {
                    request_id: random_hex(16),
                    reason,
                    close_timing,
                    receipt: None,
                });
            }
        }
        let handshake = state.stop.as_ref().expect("stop handshake installed");
        Ok(StopGroupRequest {
            request_id: handshake.request_id.clone(),
            boot: self.config.boot_id.clone(),
            group: self.config.group.clone(),
            reason: handshake.reason,
            close_timing: handshake.close_timing,
        })
    }

    pub fn prepare_stop_within(
        &self,
        reason: StopReason,
        budget: &StopBudget,
    ) -> Result<StopGroupRequest, ProtocolError> {
        self.prepare_stop_with_timing(reason, budget, issue_close_timing(budget.remaining()))
    }

    fn verify_own_identity(&self) -> Result<(), ProtocolError> {
        let current = current_process_ref()
            .map_err(|_| unavailable("audiod process instance can no longer be read"))?;
        if current != self.config.process {
            return Err(unavailable(format!(
                "audiod startup identity changed: expected pid={} start={}, got pid={} start={}",
                self.config.process.pid,
                self.config.process.start_time,
                current.pid,
                current.start_time
            )));
        }
        if current_euid() != self.config.uid {
            return Err(unavailable("audiod effective uid changed since startup"));
        }
        let boot = read_boot_id()?;
        if boot != self.config.boot_id {
            return Err(unavailable("kernel boot id changed since audiod startup"));
        }
        let Some(invocation) = self.config.invocation_id.as_deref() else {
            return Err(unavailable(
                "audiod startup invocation binding is not configured; a managed candidate must bind both designated instances",
            ));
        };
        if !valid_opaque_id(invocation) {
            return Err(unavailable(format!(
                "audiod startup invocation {invocation:?} is not 32 lowercase hex characters"
            )));
        }
        Ok(())
    }

    fn connect_and_exchange(
        &self,
        state: &mut ClientState,
        payload: &[u8],
        deadline: Instant,
    ) -> Result<Vec<u8>, CallError> {
        let Some(remaining) = remaining_timeout(deadline) else {
            return Err(CallError::Transient("supervisor request timed out".into()));
        };
        let connection = SeqPacketConnection::connect(
            &self.config.socket_path,
            remaining,
            self.config.expected_supervisor_uid,
        )
        .map_err(CallError::Transient)?;
        if let Some(pinned) = &state.pinned_peer {
            if pinned != &connection.peer {
                return Err(CallError::InvalidResponse(format!(
                    "supervisor process instance changed: pinned pid={} start={}, got pid={} start={}",
                    pinned.pid, pinned.start_time, connection.peer.pid, connection.peer.start_time
                )));
            }
        } else {
            state.pinned_peer = Some(connection.peer.clone());
        }
        connection.send(payload).map_err(CallError::Transient)?;
        let Some(remaining) = remaining_timeout(deadline) else {
            return Err(CallError::Transient("supervisor response timed out".into()));
        };
        match connection.recv(remaining) {
            Ok(Ok(body)) => Ok(body),
            Ok(Err(error)) => Err(error),
            Err(()) => Err(CallError::Transient("supervisor response timed out".into())),
        }
    }

    fn pin_supervisor(&self, state: &mut ClientState, supervisor: &str) -> Result<(), String> {
        if !valid_opaque_id(supervisor) {
            return Err(format!(
                "supervisor instance identifier {supervisor:?} is not 32 lowercase hex characters"
            ));
        }
        // A managed candidate must verify the supervisor's designated startup
        // instance through a deployment-provided binding. Without it the first
        // response's self-reported identifier is not a trusted binding, so the
        // candidate stays unbound and cannot be admitted.
        let Some(expected) = self.config.expected_supervisor_invocation.as_deref() else {
            return Err(
                "supervisor startup invocation binding is not configured; refusing to bind to a self-reported instance"
                    .to_string(),
            );
        };
        if expected != supervisor {
            return Err(format!(
                "supervisor instance mismatch: expected {expected}, got {supervisor}"
            ));
        }
        if let Some(pinned) = &state.pinned_supervisor {
            if pinned != supervisor {
                return Err(format!(
                    "supervisor instance changed: pinned {pinned}, got {supervisor}"
                ));
            }
        } else {
            state.pinned_supervisor = Some(supervisor.to_string());
        }
        Ok(())
    }

    /// Sends the prepared `StopGroup` handshake, re-using the same request ID,
    /// boot, group and reason on every retry. A lost receipt therefore reads
    /// the original receipt instead of redirecting the stop to a new request
    /// or generation.
    pub fn send_prepared_stop(&self) -> Result<StopGroupReceipt, ProtocolError> {
        self.send_prepared_stop_until(Instant::now() + self.config.call_timeout)
    }

    pub fn send_prepared_stop_until(
        &self,
        deadline: Instant,
    ) -> Result<StopGroupReceipt, ProtocolError> {
        let Some(mut state) = self.lock_client_until(deadline) else {
            return Err(unavailable(
                "supervisor client lock deadline expired before StopGroup",
            ));
        };
        let (request_id, original_reason, close_timing, cached_receipt) = match state.stop.as_ref()
        {
            Some(handshake) => (
                handshake.request_id.clone(),
                handshake.reason,
                handshake.close_timing,
                handshake.receipt.clone(),
            ),
            None => {
                return Err(unavailable(
                    "StopGroup handshake is not prepared; refusing to send an unbound request",
                ));
            }
        };
        if let Some(receipt) = cached_receipt {
            return Ok(receipt);
        }
        if let Err(error) = self.verify_own_identity() {
            state.last_stop_error = Some(error.clone());
            return Err(error);
        }
        let mut body = json!({
            "v": SUPERVISOR_PROTOCOL_VERSION,
            "op": OP_STOP_GROUP,
            "id": request_id,
            "boot": self.config.boot_id,
            "group": self.config.group,
            "reason": original_reason.as_str(),
        });
        if let Some(timing) = close_timing {
            body["close_timing"] = json!({
                "issued_at_ns": timing.issued_at_ns,
                "deadline_ns": timing.deadline_ns,
            });
        }
        let payload =
            serde_json::to_vec(&body).map_err(|_| unavailable("failed to serialize StopGroup"))?;
        let mut attempts = 0;
        loop {
            attempts += 1;
            match self.connect_and_exchange(&mut state, &payload, deadline) {
                Ok(body) => {
                    return match self.parse_stop_response(&mut state, &request_id, &body) {
                        Ok(receipt) => {
                            if let Some(handshake) = state.stop.as_mut() {
                                handshake.receipt = Some(receipt.clone());
                            }
                            state.last_stop_error = None;
                            Ok(receipt)
                        }
                        Err(error) => {
                            state.last_stop_error = Some(error.clone());
                            Err(error)
                        }
                    };
                }
                Err(CallError::Transient(detail)) => {
                    if attempts < 2 && remaining_timeout(deadline).is_some() {
                        continue;
                    }
                    let error = unavailable(detail);
                    state.last_stop_error = Some(error.clone());
                    return Err(error);
                }
                Err(CallError::Unauthenticated(detail)) => {
                    let error = ProtocolError::with_detail(ERR_UNAUTHENTICATED, detail);
                    state.last_stop_error = Some(error.clone());
                    return Err(error);
                }
                Err(CallError::InvalidResponse(detail)) => {
                    let error = unavailable(detail);
                    state.last_stop_error = Some(error.clone());
                    return Err(error);
                }
            }
        }
    }

    pub fn send_prepared_stop_within(
        &self,
        budget: &StopBudget,
    ) -> Result<StopGroupReceipt, ProtocolError> {
        self.send_prepared_stop_until(budget.deadline())
    }

    /// Sends `StopGroup` once per group. Equivalent to preparing the request
    /// and sending it, retained for callers that do not need the request ID
    /// before sealing.
    pub fn stop_group(&self, reason: StopReason) -> Result<StopGroupReceipt, ProtocolError> {
        self.prepare_stop(reason)?;
        self.send_prepared_stop()
    }

    /// Connects to the pinned supervisor process instance and checks its
    /// kernel identity without sending a protocol operation. Used by the
    /// continuous driver to fail closed when supervision disappears.
    pub fn check_identity(&self) -> Result<(), ProtocolError> {
        let deadline = Instant::now() + self.config.call_timeout;
        let Some(mut state) = self.lock_client_until(deadline) else {
            return Err(unavailable(
                "supervisor client lock deadline expired during identity probe",
            ));
        };
        self.verify_own_identity()?;
        let Some(remaining) = remaining_timeout(deadline) else {
            return Err(unavailable("supervisor identity probe timed out"));
        };
        let connection = SeqPacketConnection::connect(
            &self.config.socket_path,
            remaining,
            self.config.expected_supervisor_uid,
        )
        .map_err(|detail| unavailable(format!("supervisor identity probe failed: {detail}")))?;
        if let Some(pinned) = &state.pinned_peer {
            if pinned != &connection.peer {
                return Err(unavailable(format!(
                    "supervisor process instance changed during operation: pinned pid={} start={}, got pid={} start={}",
                    pinned.pid, pinned.start_time, connection.peer.pid, connection.peer.start_time
                )));
            }
        } else {
            state.pinned_peer = Some(connection.peer.clone());
        }
        Ok(())
    }

    fn parse_stop_response(
        &self,
        state: &mut ClientState,
        expected_id: &str,
        body: &[u8],
    ) -> Result<StopGroupReceipt, ProtocolError> {
        let object = parse_json_object(body)?;
        let status = require_string(&object, "status")?;
        if status == SUPERVISOR_STATUS_ERROR {
            return Err(parse_error_response(&object, OP_STOP_GROUP, expected_id));
        }
        require_version_and_echo(&object, OP_STOP_GROUP, expected_id)?;
        if status != SUPERVISOR_STATUS_ACCEPTED {
            return Err(unavailable(format!(
                "unexpected StopGroup status {status:?}"
            )));
        }
        let boot = require_string(&object, "boot")?;
        if boot != self.config.boot_id {
            return Err(unavailable(format!(
                "StopGroup response boot {boot} does not match audiod boot {}",
                self.config.boot_id
            )));
        }
        let group = require_string(&object, "group")?;
        if group != self.config.group {
            return Err(unavailable(format!(
                "StopGroup response group {group} does not match candidate group {}",
                self.config.group
            )));
        }
        let supervisor = require_string(&object, "supervisor")?;
        self.pin_supervisor(state, supervisor)
            .map_err(|detail| unavailable(format!("StopGroup rejected: {detail}")))?;
        Ok(StopGroupReceipt {
            request_id: expected_id.to_string(),
            boot: boot.to_string(),
            group: group.to_string(),
            supervisor: supervisor.to_string(),
        })
    }

    /// Reads a fresh `ReadAdmission` verdict for this candidate group. A new
    /// request ID is generated for every call; no cached success is returned.
    pub fn read_admission(&self) -> AdmissionReport {
        self.read_admission_until(Instant::now() + self.config.call_timeout)
    }

    pub fn read_admission_until(&self, deadline: Instant) -> AdmissionReport {
        let request_id = random_hex(16);
        let boot = self.config.boot_id.clone();
        let group = self.config.group.clone();
        let failure = |code: &str,
                       detail: String,
                       supervisor: Option<String>,
                       evidence_fields: Option<String>,
                       blocked: bool| AdmissionFailure {
            code: code.to_string(),
            detail,
            supervisor,
            evidence_fields,
            blocked,
        };
        let Some(mut state) = self.lock_client_until(deadline) else {
            return AdmissionReport {
                request_id,
                boot,
                group,
                outcome: Err(failure(
                    ERR_AUTHORITY_UNAVAILABLE,
                    "supervisor client lock deadline expired before ReadAdmission".into(),
                    None,
                    None,
                    false,
                )),
            };
        };
        if let Err(error) = self.verify_own_identity() {
            return AdmissionReport {
                request_id,
                boot,
                group,
                outcome: Err(failure(
                    &error.code,
                    error.detail.unwrap_or_default(),
                    None,
                    None,
                    false,
                )),
            };
        }
        let payload = match serde_json::to_vec(&json!({
            "v": SUPERVISOR_PROTOCOL_VERSION,
            "op": OP_READ_ADMISSION,
            "id": request_id,
            "boot": self.config.boot_id,
            "group": self.config.group,
        })) {
            Ok(payload) => payload,
            Err(_) => {
                return AdmissionReport {
                    request_id,
                    boot,
                    group,
                    outcome: Err(failure(
                        ERR_AUTHORITY_UNAVAILABLE,
                        "failed to serialize ReadAdmission".into(),
                        None,
                        None,
                        false,
                    )),
                };
            }
        };
        let body = match self.connect_and_exchange(&mut state, &payload, deadline) {
            Ok(body) => body,
            Err(CallError::Transient(detail)) => {
                return AdmissionReport {
                    request_id,
                    boot,
                    group,
                    outcome: Err(failure(
                        ERR_AUTHORITY_UNAVAILABLE,
                        detail,
                        None,
                        None,
                        false,
                    )),
                };
            }
            Err(CallError::Unauthenticated(detail)) => {
                return AdmissionReport {
                    request_id,
                    boot,
                    group,
                    outcome: Err(failure(ERR_UNAUTHENTICATED, detail, None, None, false)),
                };
            }
            Err(CallError::InvalidResponse(detail)) => {
                return AdmissionReport {
                    request_id,
                    boot,
                    group,
                    outcome: Err(failure(
                        ERR_AUTHORITY_UNAVAILABLE,
                        detail,
                        None,
                        None,
                        false,
                    )),
                };
            }
        };
        match self.parse_admission_response(&mut state, &request_id, &body) {
            Ok(verified) => AdmissionReport {
                request_id,
                boot,
                group,
                outcome: Ok(verified),
            },
            Err(admission_failure) => AdmissionReport {
                request_id,
                boot,
                group,
                outcome: Err(admission_failure),
            },
        }
    }

    pub fn read_admission_within(&self, budget: &StopBudget) -> AdmissionReport {
        self.read_admission_until(budget.deadline())
    }

    fn parse_admission_response(
        &self,
        state: &mut ClientState,
        expected_id: &str,
        body: &[u8],
    ) -> Result<VerifiedAdmission, AdmissionFailure> {
        let fail = |code: &str,
                    detail: String,
                    supervisor: Option<String>,
                    evidence_fields: Option<String>,
                    blocked: bool| AdmissionFailure {
            code: code.to_string(),
            detail,
            supervisor,
            evidence_fields,
            blocked,
        };
        let object = match parse_json_object(body) {
            Ok(object) => object,
            Err(error) => {
                return Err(fail(
                    &error.code,
                    error.detail.unwrap_or_default(),
                    None,
                    None,
                    false,
                ));
            }
        };
        let status = match object.get("status").and_then(Json::as_str) {
            Some(status) => status,
            None => {
                return Err(fail(
                    ERR_AUTHORITY_UNAVAILABLE,
                    "supervisor response is missing status".into(),
                    None,
                    None,
                    false,
                ));
            }
        };
        if status == SUPERVISOR_STATUS_ERROR {
            let error = parse_error_response(&object, OP_READ_ADMISSION, expected_id);
            return Err(fail(
                &error.code,
                error
                    .detail
                    .unwrap_or_else(|| "supervisor rejected ReadAdmission".into()),
                None,
                None,
                false,
            ));
        }
        if let Err(error) = require_version_and_echo(&object, OP_READ_ADMISSION, expected_id) {
            return Err(fail(
                &error.code,
                error.detail.unwrap_or_default(),
                object
                    .get("supervisor")
                    .and_then(Json::as_str)
                    .map(str::to_string),
                None,
                false,
            ));
        }
        let boot = match object.get("boot").and_then(Json::as_str) {
            Some(boot) => boot,
            None => {
                return Err(fail(
                    ERR_AUTHORITY_UNAVAILABLE,
                    "ReadAdmission response is missing boot".into(),
                    None,
                    None,
                    false,
                ));
            }
        };
        if boot != self.config.boot_id {
            return Err(fail(
                ERR_AUTHORITY_UNAVAILABLE,
                format!(
                    "ReadAdmission boot {boot} does not match audiod boot {}",
                    self.config.boot_id
                ),
                None,
                None,
                false,
            ));
        }
        let group = match object.get("group").and_then(Json::as_str) {
            Some(group) => group,
            None => {
                return Err(fail(
                    ERR_AUTHORITY_UNAVAILABLE,
                    "ReadAdmission response is missing group".into(),
                    None,
                    None,
                    false,
                ));
            }
        };
        if group != self.config.group {
            return Err(fail(
                ERR_AUTHORITY_UNAVAILABLE,
                format!(
                    "ReadAdmission group {group} does not match candidate group {}",
                    self.config.group
                ),
                None,
                None,
                false,
            ));
        }
        let supervisor = match object.get("supervisor").and_then(Json::as_str) {
            Some(supervisor) => supervisor,
            None => {
                return Err(fail(
                    ERR_AUTHORITY_UNAVAILABLE,
                    "ReadAdmission response is missing supervisor".into(),
                    None,
                    None,
                    false,
                ));
            }
        };
        if let Err(detail) = self.pin_supervisor(state, supervisor) {
            return Err(fail(
                ERR_AUTHORITY_UNAVAILABLE,
                detail,
                Some(supervisor.to_string()),
                None,
                false,
            ));
        }
        if status == SUPERVISOR_STATUS_BLOCKED {
            let code = match object.get("code").and_then(Json::as_str) {
                Some(code) => code,
                None => {
                    return Err(fail(
                        ERR_AUTHORITY_UNAVAILABLE,
                        "blocked ReadAdmission response is missing code".into(),
                        Some(supervisor.to_string()),
                        None,
                        true,
                    ));
                }
            };
            return Err(fail(
                map_supervisor_code(code),
                format!("supervisor blocked admission: {code}"),
                Some(supervisor.to_string()),
                None,
                true,
            ));
        }
        if status != SUPERVISOR_STATUS_VERIFIED {
            return Err(fail(
                ERR_AUTHORITY_UNAVAILABLE,
                format!("unexpected ReadAdmission status {status:?}"),
                Some(supervisor.to_string()),
                None,
                false,
            ));
        }
        let Some(raw_evidence) = object.get("evidence") else {
            return Err(fail(
                ERR_AUTHORITY_UNAVAILABLE,
                "verified ReadAdmission response is missing evidence".into(),
                Some(supervisor.to_string()),
                None,
                false,
            ));
        };
        let evidence = match parse_evidence(raw_evidence, &self.config.group) {
            Ok(evidence) => evidence,
            Err((detail, summary)) => {
                return Err(fail(
                    ERR_AUTHORITY_UNAVAILABLE,
                    format!("admission evidence rejected: {detail}"),
                    Some(supervisor.to_string()),
                    Some(summary),
                    false,
                ));
            }
        };
        Ok(VerifiedAdmission {
            request_id: expected_id.to_string(),
            boot: boot.to_string(),
            group: group.to_string(),
            supervisor: supervisor.to_string(),
            evidence,
        })
    }
}

fn parse_json_object(body: &[u8]) -> Result<JsonMap<String, Json>, ProtocolError> {
    let value: Json = serde_json::from_slice(body)
        .map_err(|_| unavailable("supervisor response is not valid UTF-8 JSON"))?;
    value
        .as_object()
        .cloned()
        .ok_or_else(|| unavailable("supervisor response is not a JSON object"))
}

fn require_string<'a>(
    object: &'a JsonMap<String, Json>,
    name: &str,
) -> Result<&'a str, ProtocolError> {
    object
        .get(name)
        .and_then(Json::as_str)
        .ok_or_else(|| unavailable(format!("supervisor response is missing string {name}")))
}

fn require_version_and_echo(
    object: &JsonMap<String, Json>,
    expected_op: &str,
    expected_id: &str,
) -> Result<(), ProtocolError> {
    if object.get("v").and_then(Json::as_u64) != Some(SUPERVISOR_PROTOCOL_VERSION) {
        return Err(unavailable("supervisor response protocol version mismatch"));
    }
    match object.get("op").and_then(Json::as_str) {
        Some(op) if op == expected_op => {}
        Some(op) => {
            return Err(unavailable(format!(
                "supervisor response op {op:?} does not match {expected_op:?}"
            )));
        }
        None => return Err(unavailable("supervisor response is missing op")),
    }
    match object.get("id").and_then(Json::as_str) {
        Some(id) if id == expected_id => {}
        Some(id) => {
            return Err(unavailable(format!(
                "supervisor response id {id} does not match request {expected_id}"
            )));
        }
        None => return Err(unavailable("supervisor response is missing id")),
    }
    Ok(())
}

fn map_supervisor_code(code: &str) -> &'static str {
    match code {
        "invalid_argument" => ERR_INVALID_ARGUMENT,
        "unauthenticated" => ERR_UNAUTHENTICATED,
        "not_authorized" => ERR_NOT_AUTHORIZED,
        "stale_generation" => ERR_STALE_GENERATION,
        "conflict" => ERR_CONFLICT,
        SUPERVISOR_CODE_AUTHORITY_UNAVAILABLE => ERR_AUTHORITY_UNAVAILABLE,
        _ => ERR_AUTHORITY_UNAVAILABLE,
    }
}

fn parse_error_response(
    object: &JsonMap<String, Json>,
    expected_op: &str,
    expected_id: &str,
) -> ProtocolError {
    match object.get("v").and_then(Json::as_u64) {
        Some(SUPERVISOR_PROTOCOL_VERSION) => {}
        Some(other) => {
            return unavailable(format!(
                "supervisor error response carries protocol version {other}, expected {SUPERVISOR_PROTOCOL_VERSION}"
            ));
        }
        None => {
            return unavailable(
                "supervisor error response is missing protocol version v; v1 error packets are required",
            );
        }
    }
    match object.get("op").and_then(Json::as_str) {
        Some(op) if op == expected_op => {}
        Some(_) => {
            return unavailable("supervisor error response carries a mismatched operation");
        }
        None => {
            return unavailable("supervisor error response is missing op");
        }
    }
    match object.get("id").and_then(Json::as_str) {
        Some(id) if id == expected_id => {}
        Some(_) => {
            return unavailable("supervisor error response is for a different request id");
        }
        None => {
            return unavailable("supervisor error response is missing id");
        }
    }
    let Some(code) = object.get("code").and_then(Json::as_str) else {
        return unavailable("supervisor error response is missing code");
    };
    ProtocolError::with_detail(
        map_supervisor_code(code),
        format!("supervisor rejected {expected_op} with {code}"),
    )
}

fn raw_field(object: &JsonMap<String, Json>, name: &str) -> String {
    match object.get(name) {
        None => "<missing>".into(),
        Some(Json::Null) => "null".into(),
        Some(Json::String(value)) => value.clone(),
        Some(other) => other.to_string(),
    }
}

fn evidence_summary(object: &JsonMap<String, Json>) -> String {
    format!(
        "previous_group={} members={} devices={} connections={} observed_at_ns={}",
        raw_field(object, "previous_group"),
        raw_field(object, "members"),
        raw_field(object, "devices"),
        raw_field(object, "connections"),
        raw_field(object, "observed_at_ns"),
    )
}

fn parse_evidence(raw: &Json, group: &str) -> Result<AdmissionEvidence, (String, String)> {
    let Some(object) = raw.as_object() else {
        return Err((
            "evidence must be an object".into(),
            "evidence=<non-object>".into(),
        ));
    };
    let summary = |object: &JsonMap<String, Json>| evidence_summary(object);
    let previous_group = match object.get("previous_group") {
        Some(Json::Null) => None,
        Some(Json::String(value)) if valid_opaque_id(value) && value != group => {
            Some(value.clone())
        }
        Some(Json::String(value)) if valid_opaque_id(value) => {
            return Err((
                format!("previous_group {value} equals candidate group {group}"),
                summary(object),
            ));
        }
        Some(_) => {
            return Err((
                "previous_group must be 32 lowercase hex characters or null".into(),
                summary(object),
            ));
        }
        None => {
            return Err(("previous_group is missing".into(), summary(object)));
        }
    };
    let category = |name: &str| -> Result<String, (String, String)> {
        match object.get(name) {
            Some(Json::String(value)) if !value.trim().is_empty() => Ok(value.clone()),
            Some(Json::String(_)) => Err((
                format!("{name} must be a non-empty diagnostic reference"),
                summary(object),
            )),
            Some(_) => Err((
                format!("{name} must be a non-empty string"),
                summary(object),
            )),
            None => Err((format!("{name} is missing"), summary(object))),
        }
    };
    let members = category("members")?;
    let devices = category("devices")?;
    let connections = category("connections")?;
    let observed_at_ns = match object.get("observed_at_ns") {
        Some(value) => value.as_u64().ok_or_else(|| {
            (
                "observed_at_ns must be a non-negative u64".to_string(),
                summary(object),
            )
        })?,
        None => {
            return Err(("observed_at_ns is missing".into(), summary(object)));
        }
    };
    Ok(AdmissionEvidence {
        previous_group,
        members,
        devices,
        connections,
        observed_at_ns,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn evidence() -> Json {
        json!({
            "previous_group": "11111111111111111111111111111111",
            "members": "diag:members:prev-group",
            "devices": "diag:devices:prev-group",
            "connections": "diag:connections:prev-group",
            "observed_at_ns": 42u64
        })
    }

    fn config() -> SupervisorConfig {
        SupervisorConfig {
            socket_path: PathBuf::from("/nonexistent/supervisor.sock"),
            boot_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            group: "22222222222222222222222222222222".into(),
            process: current_process_ref().expect("current process"),
            uid: current_euid(),
            invocation_id: Some("0123456789abcdef0123456789abcdef".into()),
            expected_supervisor_uid: Some(current_euid()),
            expected_supervisor_invocation: Some("abcdef0123456789abcdef0123456789".into()),
            call_timeout: Duration::from_millis(100),
        }
    }

    #[test]
    fn opaque_ids_and_stop_reasons_follow_v1_shape() {
        assert!(valid_opaque_id("0123456789abcdef0123456789abcdef"));
        assert!(!valid_opaque_id("0123456789ABCDEF0123456789ABCDEF"));
        assert!(!valid_opaque_id("short"));
        assert!(!valid_opaque_id("0123456789abcdef0123456789abcdef0"));
        assert!(!valid_opaque_id("0123456789abcdef0123456789abcdeg"));
        for reason in [
            StopReason::CloseUnproven,
            StopReason::GraphFailed,
            StopReason::AuthorityLost,
        ] {
            assert_eq!(StopReason::parse(reason.as_str()), Some(reason));
        }
        assert_eq!(StopReason::parse("other"), None);
    }

    #[test]
    fn evidence_accepts_complete_cold_and_warm_records_and_rejects_defects() {
        let group = "22222222222222222222222222222222";
        let warm = parse_evidence(&evidence(), group).expect("valid warm evidence");
        assert_eq!(
            warm.previous_group.as_deref(),
            Some("11111111111111111111111111111111")
        );
        assert_eq!(warm.observed_at_ns, 42);
        let mut cold = evidence();
        cold["previous_group"] = Json::Null;
        let cold = parse_evidence(&cold, group).expect("legal cold boot evidence");
        assert_eq!(cold.previous_group, None);

        let mut same_group = evidence();
        same_group["previous_group"] = json!(group);
        assert!(parse_evidence(&same_group, group)
            .expect_err("same previous group")
            .0
            .contains("equals candidate group"));

        for name in [
            "previous_group",
            "members",
            "devices",
            "connections",
            "observed_at_ns",
        ] {
            let mut missing = evidence();
            missing.as_object_mut().unwrap().remove(name);
            let error = parse_evidence(&missing, group).expect_err("missing field");
            assert!(error.0.contains("missing"), "{name}: {error:?}");
            assert!(error.1.contains("<missing>"), "{name}: {error:?}");
        }
        for name in ["members", "devices", "connections"] {
            for bad in [json!(""), json!("   "), json!(7), json!(null)] {
                let mut invalid = evidence();
                invalid[name] = bad;
                let error = parse_evidence(&invalid, group).expect_err("empty or wrong field");
                assert!(error.0.contains(name), "{name}: {error:?}");
            }
        }
        for bad in [json!(-1), json!(1.5), json!("12"), json!(null)] {
            let mut invalid = evidence();
            invalid["observed_at_ns"] = bad;
            let error = parse_evidence(&invalid, group).expect_err("invalid observed_at_ns");
            assert!(error.0.contains("observed_at_ns"), "{error:?}");
        }
    }

    #[test]
    fn error_code_mapping_covers_required_supervisor_errors() {
        assert_eq!(
            map_supervisor_code("invalid_argument"),
            ERR_INVALID_ARGUMENT
        );
        assert_eq!(map_supervisor_code("unauthenticated"), ERR_UNAUTHENTICATED);
        assert_eq!(map_supervisor_code("not_authorized"), ERR_NOT_AUTHORIZED);
        assert_eq!(
            map_supervisor_code("stale_generation"),
            ERR_STALE_GENERATION
        );
        assert_eq!(map_supervisor_code("conflict"), ERR_CONFLICT);
        assert_eq!(
            map_supervisor_code("authority_unavailable"),
            ERR_AUTHORITY_UNAVAILABLE
        );
    }

    #[test]
    fn error_response_requires_v1_version_and_maps_code() {
        let id = "0123456789abcdef0123456789abcdef";
        let no_version = json!({
            "op": OP_STOP_GROUP,
            "id": id,
            "status": "error",
            "code": "not_authorized"
        });
        let error = parse_error_response(no_version.as_object().unwrap(), OP_STOP_GROUP, id);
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
        let wrong_version = json!({
            "v": 2,
            "op": OP_STOP_GROUP,
            "id": id,
            "status": "error",
            "code": "not_authorized"
        });
        let error = parse_error_response(wrong_version.as_object().unwrap(), OP_STOP_GROUP, id);
        assert!(
            error
                .detail
                .clone()
                .unwrap_or_default()
                .contains("protocol version 2"),
            "{}",
            error.detail.unwrap_or_default()
        );
        let v1 = json!({
            "v": SUPERVISOR_PROTOCOL_VERSION,
            "op": OP_STOP_GROUP,
            "id": id,
            "status": "error",
            "code": "not_authorized"
        });
        let error = parse_error_response(v1.as_object().unwrap(), OP_STOP_GROUP, id);
        assert_eq!(error.code, ERR_NOT_AUTHORIZED);
    }

    #[test]
    fn managed_candidate_requires_audiod_startup_invocation() {
        let mut config = config();
        config.boot_id = read_boot_id().expect("kernel boot id");
        config.invocation_id = None;
        let client = SupervisorClient::new(config);
        let report = client.read_admission();
        let failure = report
            .outcome
            .expect_err("a candidate without an audiod startup invocation cannot be admitted");
        assert!(
            failure
                .detail
                .contains("invocation binding is not configured"),
            "{}",
            failure.detail
        );
    }

    #[test]
    fn read_admission_fails_closed_when_startup_identity_does_not_match() {
        let mut config = config();
        config.process.start_time = config.process.start_time.wrapping_add(1);
        let client = SupervisorClient::new(config);
        let report = client.read_admission();
        assert!(valid_opaque_id(&report.request_id));
        let failure = report
            .outcome
            .expect_err("changed startup identity fails closed");
        assert_eq!(failure.code, ERR_AUTHORITY_UNAVAILABLE);
        assert!(
            failure.detail.contains("startup identity changed"),
            "{}",
            failure.detail
        );
        assert!(client.pinned_supervisor().is_none());
    }

    #[test]
    fn stop_group_fails_closed_when_supervisor_is_unreachable() {
        let client = SupervisorClient::new(config());
        let error = client
            .stop_group(StopReason::GraphFailed)
            .expect_err("unreachable supervisor");
        assert_eq!(error.code, ERR_AUTHORITY_UNAVAILABLE);
        let request_id = client
            .stop_request_id()
            .expect("request id retained for retry");
        assert!(valid_opaque_id(&request_id));
        let retry = client
            .stop_group(StopReason::GraphFailed)
            .expect_err("same reason retry is still unreachable");
        assert_eq!(retry.code, ERR_AUTHORITY_UNAVAILABLE);
        assert_eq!(
            client.stop_request_id().as_deref(),
            Some(request_id.as_str()),
            "a same-reason retry must reuse the original request id and params"
        );
        let changed = client
            .stop_group(StopReason::AuthorityLost)
            .expect_err("a changed reason for a bound request is a conflict");
        assert_eq!(
            changed.code, ERR_CONFLICT,
            "preparing a different reason for the same request must be a conflict, not a silent replay"
        );
        assert_eq!(
            client.stop_request_id().as_deref(),
            Some(request_id.as_str()),
            "the conflict must not rebind the stop handshake to a new reason"
        );
    }
}
