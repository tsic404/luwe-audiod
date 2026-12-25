//! The audio authority: object state, modes, leases, streams, session routes
//! and the C-R5 revocation state machine.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};

use crate::adapters::{
    request_supervisor_stop_until, AudioGraphBackend, BackendError, GraphObjectProvenance,
    GraphSnapshot, SharedBackend, CLOSE_EVIDENCE_WINDOW,
};
use crate::identity::{Clock, PeerIdentity, ProcessLiveness, RoleIssuer, SessionDirectory};
use crate::ipc::recv_datagram;
use crate::lease::{capability, random_hex, reference_id};
use crate::model::{
    AudioCard, AudioPort, AudioProfile, AudioStream, Binding, BindingMode, BindingState,
    CaptureEndpoint, DelegationState, Direction, HardwareControl, HardwareLevel, Lease, LeaseState,
    MediaOffer, MonitorEndpoint, PlaybackEndpoint, PreparedHandoff, Readback, RequestRecord,
    RoleInstance, RouteCancelRecord, RouteDelegate, RouteRequestRecord, SessionRoute,
    StreamCategory, StreamLevel, StreamState,
};
use crate::physical_gate::{
    affected_capture_endpoints, endpoint_is_capture_allowed, raw_graph_fingerprint,
    AdmissionBinding, AdmittedGate, EndpointGateStatus, GateError, GatePoll,
    PhysicalGateApplicability, PhysicalGateRuntime,
};
use crate::protocol::{
    AcquireParams, AcquireResult, BusSender, Context, ExecuteParams, NegotiateResult,
    PrepareRouteDelegationResult, ProcessRef, ProtocolError, Ref, RegisterRouteDelegateResult,
    ReleaseParams, RoleRecord, RouteDelegationOffer, RouteDelegationRequest, RouteParams,
    ERR_AUTHORITY_UNAVAILABLE, ERR_CONFLICT, ERR_EXPIRED, ERR_INVALID_ARGUMENT, ERR_NOT_AUTHORIZED,
    ERR_NOT_AVAILABLE, ERR_NOT_READY, ERR_PROTOCOL_MISMATCH, ERR_REQUEST_EXPIRED,
    ERR_RESYNC_REQUIRED, ERR_REVOKED, ERR_STALE_GENERATION, ERR_STALE_REVISION,
    ERR_UNAUTHENTICATED, ERR_UNSUPPORTED, MAX_TTL_MS, MEDIA_OFFER_TTL_NS, REQUEST_ID_TTL_NS,
    RESULT_RETENTION_NS, ROUTE_DELEGATION_TTL_NS, ROUTE_DELEGATION_WINDOW_NS,
};
use crate::supervisor::{
    close_timing_for_issue, monotonic_now_ns, AdmissionReport, StopBudget, StopReason,
    SupervisorClient, SUPERVISOR_STOP_BUDGET,
};
use crate::PROTOCOL_MAJOR;

const ROLE_SHELL: &str = "shell";
const ROLE_SETTINGS: &str = "settings";
const ROLE_PROXY: &str = "services_route_proxy";
const SYSTEM_ACTIONS: &[&str] = &["set_hardware_level", "set_profile", "set_privacy_block"];
const OPEN_ACTIONS: &[&str] = &["open_playback", "open_capture", "open_monitor"];

/// Bound on the shared `State` lock when sealing local effects during a
/// supervisor stop. Sealing control admission and live media never waits on
/// this lock; the driver/authority/graph I/O that holds `State` cannot delay
/// the bounded `StopGroup` request or the non-zero exit beyond this window.
pub(crate) const SEAL_LOCK_WINDOW: Duration = Duration::from_millis(100);
/// Bound on one driver graph re-read so a slow PipeWire graph cannot stall
/// lease expiry or a supervisor stop beyond a bounded slice.
pub(crate) const GRAPH_REFRESH_WINDOW: Duration = Duration::from_millis(200);

#[derive(Debug, Clone)]
pub struct ConnectionInfo {
    pub id: u64,
    pub peer: PeerIdentity,
    pub context: Option<Context>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsentRecord {
    pub uid: u32,
    pub process: ProcessRef,
    pub category: StreamCategory,
    pub endpoint: Ref,
    pub expires_at_ns: u64,
    #[serde(default)]
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemPermit {
    pub uid: u32,
    pub process: ProcessRef,
    pub action: String,
    pub target: Ref,
    pub intent: Json,
    pub expires_at_ns: u64,
    #[serde(default)]
    pub revoked: bool,
}

/// Trusted source for system write permits and capture/monitor consent.
/// Production deployments back this with an administrator-owned document;
/// tests use in-memory grants on the authority.
pub trait SystemAuthorization: Send + Sync {
    fn system_permit(
        &self,
        conn: &ConnectionInfo,
        action: &str,
        target: &Ref,
        intent: &Json,
        now: u64,
    ) -> Result<SystemPermit, ProtocolError>;

    fn consent(
        &self,
        uid: u32,
        process: ProcessRef,
        category: StreamCategory,
        endpoint: &Ref,
        now: u64,
    ) -> Result<ConsentRecord, ProtocolError>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum LifecycleEvent {
    LockLogin { login_id: String },
    Logout { login_id: String },
    SeatRetired { seat_id: String },
}

#[derive(Debug, Clone)]
pub struct RevocationReadback {
    pub revocation_id: String,
    pub request_id: Option<String>,
    pub group: Option<String>,
    pub stream: Option<Ref>,
    pub endpoint: Option<Ref>,
    pub gate_id: String,
    pub revocation_epoch: u64,
    pub result: String,
    pub closed_at_ns: u64,
    pub evidence: String,
}

/// Diagnostic record of the supervisor admission verdict that kept this
/// authority quarantined. It is never used to authorize a graph; every open
/// requires a fresh `ReadAdmission`.
#[derive(Debug, Clone)]
pub struct AdmissionQuarantine {
    pub request_id: String,
    pub boot: String,
    pub group: String,
    pub code: Option<String>,
    pub detail: String,
    pub evidence_fields: String,
    pub observed_at_ns: u64,
}

/// Result of checking supervisor admission for this candidate group.
#[derive(Debug, Clone)]
pub enum AdmissionOutcome {
    Unconfigured,
    Verified {
        request_id: String,
        group: String,
        supervisor: String,
        evidence_fields: String,
        observed_at_ns: u64,
        previous_group: Option<String>,
        members: String,
        devices: String,
        connections: String,
    },
    Quarantined {
        request_id: String,
        group: String,
        detail: String,
        evidence_fields: String,
    },
}

impl AdmissionOutcome {
    pub fn is_verified(&self) -> bool {
        matches!(self, Self::Verified { .. })
    }

    pub fn is_blocked(&self) -> bool {
        matches!(self, Self::Quarantined { .. })
    }
}

/// Summary of local effects sealed before requesting `StopGroup`.
#[derive(Debug, Clone)]
pub struct LocalSealReport {
    pub revocation_id: String,
    pub revoked_leases: usize,
    pub shutdown_media_fds: usize,
    pub sealed_streams: usize,
    pub evidence: String,
}

enum ActionUndo {
    OpenOffer(MediaOffer),
    Graph(GraphUndo),
}

enum GraphUndo {
    HardwareLevel {
        control: Ref,
        previous: crate::model::HardwareLevel,
    },
    Profile {
        card: Ref,
        previous: Ref,
    },
    Privacy {
        endpoint: Ref,
        previous_policy: bool,
    },
    SessionRoute {
        route: Ref,
        direction: Direction,
        previous_default: Option<Ref>,
        previous_endpoint: Option<Ref>,
        previous_binding: Option<Ref>,
        previous_streams: Vec<AudioStream>,
        created_leases: Vec<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriptionRecord {
    pub id: String,
    pub connection_id: u64,
    pub revision: u64,
    pub cursor: String,
}

#[derive(Debug, Clone)]
pub struct StreamHandle {
    pub reference: Ref,
    pub state: StreamState,
    pub endpoint: Option<Ref>,
    pub binding: Option<Ref>,
    pub open_lease: Option<Ref>,
}

#[derive(Debug, Clone)]
struct IssuedRequest {
    connection_id: u64,
    authority_generation: String,
    expires_at_ns: u64,
    used: bool,
}

/// Startup binding description recorded when this generation is sealed.
#[derive(Debug, Clone)]
struct SealInfo {
    reason: String,
    request_id: String,
    group: String,
    report: Option<LocalSealReport>,
    state_sealed: bool,
}

/// Effect-seal state guarded independently of the heavy `State` lock.
///
/// The generation gate is a small mutex-protected state so sealing is atomic
/// and an effect submission can re-verify the generation gate at its commit
/// point without waiting on the heavy `State` lock.
struct GateState {
    admission_open: bool,
    sealed: bool,
    epoch: u64,
}

struct PreparedAdmission {
    new_raw_refs: BTreeMap<(String, String), Ref>,
    statuses: BTreeMap<String, EndpointGateStatus>,
    graph: GraphSnapshot,
    revocations: Vec<RevocationReadback>,
}

struct Effects {
    gate: Arc<Mutex<GateState>>,
    media_fds: Arc<Mutex<BTreeMap<String, OwnedFd>>>,
    seal_info: Mutex<SealInfo>,
    supervisor_group: Mutex<Option<String>>,
    pending_revocations: Mutex<Vec<RevocationReadback>>,
    // Readable immediately, even while another operation holds `State`. A
    // failed exit must leave the stop request/group/quarantine evidence
    // available before the process goes away.
    stop_evidence: Mutex<Vec<RevocationReadback>>,
    pending_quarantine: Mutex<Option<AdmissionQuarantine>>,
    // Set when the shared `State` lock could not be taken inside the seal
    // window. The effect gate already rejects every new lease, fd and media
    // commit; this flag makes the next `State` holder finish revoking leases
    // and counting sealed streams before any operation is served.
    pending_state_seal: Mutex<Option<String>>,
}

impl Effects {
    fn new() -> Self {
        Self {
            gate: Arc::new(Mutex::new(GateState {
                admission_open: true,
                sealed: false,
                epoch: 0,
            })),
            media_fds: Arc::new(Mutex::new(BTreeMap::new())),
            seal_info: Mutex::new(SealInfo {
                reason: String::new(),
                request_id: String::new(),
                group: String::new(),
                report: None,
                state_sealed: false,
            }),
            supervisor_group: Mutex::new(None),
            pending_revocations: Mutex::new(Vec::new()),
            stop_evidence: Mutex::new(Vec::new()),
            pending_quarantine: Mutex::new(None),
            pending_state_seal: Mutex::new(None),
        }
    }

    fn admission_open(&self) -> bool {
        let gate = self.gate.lock().unwrap();
        gate.admission_open && !gate.sealed
    }

    fn sealed(&self) -> bool {
        self.gate.lock().unwrap().sealed
    }

    fn close_admission(&self) {
        self.gate.lock().unwrap().admission_open = false;
    }

    /// Seals the generation atomically: once the sealed bit is set, no later
    /// admission can open and every commit-point gate fails.
    fn seal(&self) {
        let mut gate = self.gate.lock().unwrap();
        gate.admission_open = false;
        gate.sealed = true;
        gate.epoch += 1;
    }

    /// Shuts every live media descriptor under the effect lock, without
    /// waiting for the shared `State` lock. Returns how many were shut.
    fn shutdown_media_fds(&self) -> usize {
        let mut media = self.media_fds.lock().unwrap();
        let count = media.len();
        for fd in media.values() {
            // SAFETY: fd is an open socket endpoint owned by this media record.
            unsafe {
                libc::shutdown(fd.as_raw_fd(), libc::SHUT_RDWR);
            }
        }
        media.clear();
        count
    }

    fn insert_media_fd(&self, stream_id: String, fd: OwnedFd) -> Result<(), OwnedFd> {
        let gate = self.gate.lock().unwrap();
        if gate.sealed || !gate.admission_open {
            return Err(fd);
        }
        let mut media = self.media_fds.lock().unwrap();
        media.insert(stream_id, fd);
        Ok(())
    }
}

struct State {
    authority_generation: String,
    revision: u64,
    next_connection: u64,
    backend: SharedBackend,
    connections: BTreeMap<u64, ConnectionInfo>,
    cards: BTreeMap<String, AudioCard>,
    profiles: BTreeMap<String, AudioProfile>,
    ports: BTreeMap<String, AudioPort>,
    playback_endpoints: BTreeMap<String, PlaybackEndpoint>,
    capture_endpoints: BTreeMap<String, CaptureEndpoint>,
    monitor_endpoints: BTreeMap<String, MonitorEndpoint>,
    hardware_controls: BTreeMap<String, HardwareControl>,
    streams: BTreeMap<String, AudioStream>,
    session_routes: BTreeMap<String, SessionRoute>,
    bindings: BTreeMap<String, Binding>,
    leases: BTreeMap<String, Lease>,
    gate_epochs: BTreeMap<String, u64>,
    roles: BTreeMap<String, RoleInstance>,
    requests_issued: BTreeMap<String, IssuedRequest>,
    request_results: BTreeMap<String, RequestRecord>,
    media_offers: BTreeMap<String, MediaOffer>,
    media_fds: Arc<Mutex<BTreeMap<String, OwnedFd>>>,
    reservations: BTreeMap<(String, String), String>,
    quarantined_streams: BTreeSet<String>,
    policy_privacy: BTreeMap<String, bool>,
    consents: Vec<ConsentRecord>,
    system_permits: Vec<SystemPermit>,
    authorization: Option<Arc<dyn SystemAuthorization>>,
    route_delegates: BTreeMap<String, RouteDelegate>,
    route_requests: BTreeMap<String, RouteRequestRecord>,
    route_cancels: BTreeMap<String, RouteCancelRecord>,
    locked_logins: BTreeSet<String>,
    revocations: Vec<RevocationReadback>,
    subscriptions: BTreeMap<String, SubscriptionRecord>,
    backend_online: bool,
    retired_graph_refs: BTreeSet<(String, String, String)>,
    graph_source_epoch: u64,
    graph_provenance: BTreeMap<(String, String, String), GraphObjectProvenance>,
    supervisor_configured: bool,
    supervisor_group: Option<String>,
    admission_quarantine: Option<AdmissionQuarantine>,
    verified_request_id: String,
    verified_supervisor: String,
    verified_evidence_fields: String,
    verified_observed_at_ns: u64,
    verified_previous_group: Option<String>,
    verified_members: String,
    verified_devices: String,
    verified_connections: String,
    physical_gate_enabled: bool,
    gate_max_age_ns: u64,
    raw_refs: BTreeMap<(String, String), Ref>,
    gate_statuses: BTreeMap<String, EndpointGateStatus>,
}

pub struct AudioAuthority {
    state: Mutex<State>,
    effects: Effects,
    clock: Arc<dyn Clock>,
    liveness: Arc<dyn ProcessLiveness>,
    backend: SharedBackend,
    role_issuer: Arc<dyn RoleIssuer>,
    supervisor: Mutex<Option<Arc<SupervisorClient>>>,
    physical_gate: Arc<Mutex<Option<Arc<PhysicalGateRuntime>>>>,
    publication_lock: Mutex<()>,
    media_submit_gate: crate::adapters::MediaSubmitGate,
    gate_diagnostics_path: Mutex<Option<PathBuf>>,
    last_gate_diagnostics: Mutex<Option<String>>,
}

impl AudioAuthority {
    pub fn new(
        backend: SharedBackend,
        clock: Arc<dyn Clock>,
        liveness: Arc<dyn ProcessLiveness>,
        graph: GraphSnapshot,
        backend_online: bool,
        role_issuer: Arc<dyn RoleIssuer>,
    ) -> Self {
        let effects = Effects::new();
        let media_fds = effects.media_fds.clone();
        let physical_gate: Arc<Mutex<Option<Arc<PhysicalGateRuntime>>>> =
            Arc::new(Mutex::new(None));
        let submission_gate_handle = physical_gate.clone();
        let submission_effects_gate = effects.gate.clone();
        let submission_gate: crate::adapters::MediaSubmitGate =
            Arc::new(move |request, fd, bytes| {
                use crate::adapters::MediaSubmitOutcome;
                let gate = submission_effects_gate.lock().unwrap();
                if gate.sealed || !gate.admission_open {
                    // A supervisor seal may land mid-commit; the sample must
                    // not be delivered, but the graph commit itself is finished
                    // by the caller and rolled back by its post-commit gate.
                    return MediaSubmitOutcome::WouldBlock;
                }
                // SAFETY: fd is the open media endpoint supplied by the pump
                // and bytes is a valid readable slice. The non-blocking send
                // is performed while holding the same effect gate that seals
                // media delivery, so no sample can commit after a seal.
                let send_sample = || unsafe {
                    libc::send(
                        fd,
                        bytes.as_ptr().cast(),
                        bytes.len(),
                        libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
                    )
                };
                let sent = if let Some(runtime) = submission_gate_handle.lock().unwrap().clone() {
                    match runtime.commit_media_action(&request.endpoint, send_sample) {
                        Ok(sent) => sent,
                        Err(_) => return MediaSubmitOutcome::Denied,
                    }
                } else {
                    send_sample()
                };
                if sent > 0 {
                    MediaSubmitOutcome::Sent(sent as usize)
                } else if sent == 0 {
                    MediaSubmitOutcome::Denied
                } else {
                    let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                    if code == libc::EAGAIN || code == libc::EWOULDBLOCK {
                        MediaSubmitOutcome::WouldBlock
                    } else {
                        MediaSubmitOutcome::Denied
                    }
                }
            });
        let media_submit_gate = submission_gate.clone();
        backend.install_media_submit_gate(Some(submission_gate));
        let mut state = State {
            authority_generation: random_hex(16),
            revision: 0,
            next_connection: 0,
            backend: backend.clone(),
            connections: BTreeMap::new(),
            cards: BTreeMap::new(),
            profiles: BTreeMap::new(),
            ports: BTreeMap::new(),
            playback_endpoints: BTreeMap::new(),
            capture_endpoints: BTreeMap::new(),
            monitor_endpoints: BTreeMap::new(),
            hardware_controls: BTreeMap::new(),
            streams: BTreeMap::new(),
            session_routes: BTreeMap::new(),
            bindings: BTreeMap::new(),
            leases: BTreeMap::new(),
            gate_epochs: BTreeMap::new(),
            roles: BTreeMap::new(),
            requests_issued: BTreeMap::new(),
            request_results: BTreeMap::new(),
            media_offers: BTreeMap::new(),
            media_fds,
            reservations: BTreeMap::new(),
            quarantined_streams: BTreeSet::new(),
            policy_privacy: BTreeMap::new(),
            consents: Vec::new(),
            system_permits: Vec::new(),
            authorization: None,
            route_delegates: BTreeMap::new(),
            route_requests: BTreeMap::new(),
            route_cancels: BTreeMap::new(),
            locked_logins: BTreeSet::new(),
            revocations: Vec::new(),
            subscriptions: BTreeMap::new(),
            backend_online,
            retired_graph_refs: BTreeSet::new(),
            graph_source_epoch: 0,
            graph_provenance: BTreeMap::new(),
            supervisor_configured: false,
            supervisor_group: None,
            admission_quarantine: None,
            verified_request_id: String::new(),
            verified_supervisor: String::new(),
            verified_evidence_fields: String::new(),
            verified_observed_at_ns: 0,
            verified_previous_group: None,
            verified_members: String::new(),
            verified_devices: String::new(),
            verified_connections: String::new(),
            physical_gate_enabled: false,
            gate_max_age_ns: 0,
            raw_refs: BTreeMap::new(),
            gate_statuses: BTreeMap::new(),
        };
        state.load_graph(graph);
        Self {
            state: Mutex::new(state),
            effects,
            clock,
            liveness,
            backend,
            role_issuer,
            supervisor: Mutex::new(None),
            physical_gate,
            publication_lock: Mutex::new(()),
            media_submit_gate,
            gate_diagnostics_path: Mutex::new(None),
            last_gate_diagnostics: Mutex::new(None),
        }
    }

    pub fn set_gate_diagnostics_path(&self, path: Option<PathBuf>) {
        *self.gate_diagnostics_path.lock().unwrap() = path;
    }

    pub fn write_protected_gate_diagnostics(&self) -> Result<(), std::io::Error> {
        let Some(path) = self.gate_diagnostics_path.lock().unwrap().clone() else {
            return Ok(());
        };
        let Some(runtime) = self.physical_gate_runtime() else {
            return Ok(());
        };
        let diagnostics: crate::physical_gate::GateDiagnostics = runtime.diagnostics();
        let bytes = serde_json::to_vec_pretty(&diagnostics)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
        let serialized = String::from_utf8(bytes.clone())
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
        if *self.last_gate_diagnostics.lock().unwrap() == Some(serialized.clone()) {
            return Ok(());
        }
        let parent = path.parent().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "diagnostics path has no parent",
            )
        })?;
        let temp_path = parent.join(format!(
            "gate-diagnostics.{}.{}.tmp",
            std::process::id(),
            random_hex(8)
        ));
        {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temp_path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
        }
        std::fs::set_permissions(&temp_path, std::fs::Permissions::from_mode(0o600))?;
        std::fs::rename(&temp_path, &path)?;
        *self.last_gate_diagnostics.lock().unwrap() = Some(serialized);
        Ok(())
    }

    pub fn gate_now_ns(&self) -> Result<u64, ProtocolError> {
        if let Some(runtime) = self.physical_gate_runtime() {
            runtime.now_ns().map_err(|_| {
                ProtocolError::with_detail(
                    ERR_AUTHORITY_UNAVAILABLE,
                    "physical gate clock is unavailable",
                )
            })
        } else {
            Ok(self.clock.now_ns())
        }
    }

    pub fn authority_generation(&self) -> String {
        self.state.lock().unwrap().authority_generation.clone()
    }

    pub fn revision(&self) -> u64 {
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        expire_leases(&mut state, now);
        state.revision
    }

    pub fn register_connection(&self, peer: PeerIdentity, context: Option<Context>) -> u64 {
        let mut state = self.state.lock().unwrap();
        state.next_connection += 1;
        let id = state.next_connection;
        if let Some(ctx) = &context {
            ensure_session_routes(&mut state, ctx);
        }
        state
            .connections
            .insert(id, ConnectionInfo { id, peer, context });
        id
    }

    pub fn connection(&self, id: u64) -> Option<ConnectionInfo> {
        self.state.lock().unwrap().connections.get(&id).cloned()
    }

    pub fn disconnect_connection(&self, id: u64) -> Vec<RevocationReadback> {
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        expire_leases(&mut state, now);
        let stream_ids = state
            .streams
            .iter()
            .filter(|(_, stream)| {
                stream.creator_connection == id && stream.state != StreamState::Stopped
            })
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>();
        let mut records = Vec::new();
        for stream_id in stream_ids {
            let backend = state.backend.clone();
            if let Some(record) =
                close_stream_internal(&mut state, &*backend, &stream_id, now, None, true)
            {
                records.push(record);
            }
        }
        seal_connection_dependents(&mut state, id, now);
        let mut revoked_gates = Vec::new();
        for lease in state.leases.values_mut() {
            if (lease.connection_id == id || lease.origin_connection_id == Some(id))
                && matches!(lease.state, LeaseState::Issued | LeaseState::Effective)
            {
                lease.state = LeaseState::Revoked;
                revoked_gates.push(lease.gate_id.clone());
            }
        }
        for gate_id in revoked_gates {
            if let Some(epoch) = state.gate_epochs.get_mut(&gate_id) {
                *epoch += 1;
            }
        }
        state.connections.remove(&id);
        state.revision += 1;
        records
    }

    /// Periodically closes leases whose deadline passed even without a new
    /// client request.
    pub fn expire_due(&self) {
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        self.sync_pending_diagnostics(&mut state);
        expire_leases(&mut state, now);
    }

    /// Flushes stop diagnostics that could not be written while `State` was
    /// held by another operation. Called under `State` by the driver and by
    /// diagnostic readers, so a deferred record is readable as soon as the
    /// lock holder releases it and before the process exits.
    fn sync_pending_diagnostics(&self, state: &mut State) {
        self.flush_pending_stop_evidence(state);
        if self
            .effects
            .pending_state_seal
            .lock()
            .unwrap()
            .take()
            .is_some()
        {
            seal_state_effects(state);
        }
        if let Some(quarantine) = self.effects.pending_quarantine.lock().unwrap().take() {
            state.verified_request_id.clear();
            state.verified_supervisor.clear();
            state.verified_evidence_fields.clear();
            state.verified_observed_at_ns = 0;
            state.verified_previous_group = None;
            state.verified_members.clear();
            state.verified_devices.clear();
            state.verified_connections.clear();
            state.admission_quarantine = Some(quarantine);
        }
    }

    /// Rechecks every connected peer's liveness and current session directory
    /// mapping; a dead instance or a changed/removed entry closes its doors.
    pub fn reconcile_connections(
        &self,
        directory: &dyn SessionDirectory,
    ) -> Vec<RevocationReadback> {
        let candidates = {
            let state = self.state.lock().unwrap();
            state
                .connections
                .iter()
                .filter_map(|(id, conn)| {
                    let dead = !self.liveness.is_alive(&conn.peer.process());
                    let context_changed = conn
                        .context
                        .as_ref()
                        .map(|stored| directory.resolve(&conn.peer).as_ref() != Some(stored))
                        .unwrap_or(false);
                    (dead || context_changed).then_some(*id)
                })
                .collect::<Vec<_>>()
        };
        let mut records = Vec::new();
        for id in candidates {
            records.extend(self.disconnect_connection(id));
        }
        records
    }

    pub fn apply_lifecycle_event(&self, event: &LifecycleEvent) -> Vec<RevocationReadback> {
        match event {
            LifecycleEvent::LockLogin { login_id } => self.lock_login(login_id),
            LifecycleEvent::Logout { login_id } => self.logout(login_id),
            LifecycleEvent::SeatRetired { seat_id } => self.seat_retired(seat_id),
        }
    }

    pub fn register_role(
        &self,
        record: RoleRecord,
        issuer: &PeerIdentity,
    ) -> Result<RoleInstance, ProtocolError> {
        if !self.role_issuer.authorizes(issuer) {
            return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
        }
        if !self.liveness.is_alive(&issuer.process()) {
            return Err(ProtocolError::new(ERR_UNAUTHENTICATED));
        }
        if !matches!(
            record.role.as_str(),
            ROLE_SHELL | ROLE_SETTINGS | ROLE_PROXY
        ) {
            return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
        }
        if record.role == ROLE_PROXY && record.login.is_some() {
            return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
        }
        if record.role != ROLE_PROXY && record.login.is_none() {
            return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
        }
        if record.launch_generation.is_empty() || record.issuer_generation.is_empty() {
            return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
        }
        let Some(context) = record.context.as_ref() else {
            return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
        };
        if !exact_attachment_context(context) {
            return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
        }
        if let Some(login) = &record.login {
            if context.login.id != login.id || context.login.generation != login.generation {
                return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
            }
        }
        let now = self.clock.now_ns();
        if record.expires_at_ns <= now {
            return Err(ProtocolError::new(ERR_EXPIRED));
        }
        if !self.liveness.is_alive(&record.process) {
            return Err(ProtocolError::new(ERR_UNAUTHENTICATED));
        }
        let mut state = self.state.lock().unwrap();
        if !has_live_attachment(&state, context, &self.liveness) {
            return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
        }
        let instance = RoleInstance {
            role: record.role.clone(),
            uid: record.uid,
            process: record.process.clone(),
            launch_generation: record.launch_generation.clone(),
            issuer_generation: record.issuer_generation.clone(),
            context: record.context.clone(),
            expires_at_ns: record.expires_at_ns,
            reference: reference_id(),
        };
        // One current record per process, role and context; replacement or a
        // new launch generation invalidates the previous proof and its gates.
        let removed = state
            .roles
            .iter()
            .filter(|(_, existing)| {
                existing.uid == instance.uid
                    && existing.process == instance.process
                    && existing.context == instance.context
                    && (existing.role == instance.role
                        || existing.launch_generation != instance.launch_generation)
            })
            .map(|(reference, _)| reference.clone())
            .collect::<Vec<_>>();
        for reference in &removed {
            state.roles.remove(reference);
        }
        seal_roles(&mut state, &removed, now);
        state
            .roles
            .insert(instance.reference.clone(), instance.clone());
        state.revision += 1;
        Ok(instance)
    }

    pub fn revoke_role(&self, role_instance: &str) -> bool {
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        let removed = state.roles.remove(role_instance).is_some();
        if removed {
            seal_roles(&mut state, &[role_instance.to_string()], now);
            state.revision += 1;
        }
        removed
    }

    pub fn register_route_delegate(
        &self,
        conn_id: u64,
        context: Context,
    ) -> Result<RegisterRouteDelegateResult, ProtocolError> {
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        expire_leases(&mut state, now);
        expire_route_requests(&mut state, now);
        let conn = state
            .connections
            .get(&conn_id)
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_UNAUTHENTICATED))?;
        if !self.liveness.is_alive(&conn.peer.process()) {
            return Err(ProtocolError::new(ERR_UNAUTHENTICATED));
        }
        if !exact_attachment_context(&context) {
            return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
        }
        if !has_live_attachment(&state, &context, &self.liveness) {
            return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
        }
        let role = current_role_for(
            &state,
            conn.peer.uid,
            &conn.peer.process(),
            &context,
            &[ROLE_PROXY],
            now,
            &self.liveness,
        )
        .ok_or_else(|| ProtocolError::new(ERR_NOT_AUTHORIZED))?;

        let existing_ids = state
            .route_delegates
            .iter()
            .filter(|(_, delegate)| {
                delegate.proxy_uid == role.uid
                    && delegate.proxy_process == role.process
                    && delegate.context == context
            })
            .map(|(reference, _)| reference.clone())
            .collect::<Vec<_>>();
        let mut stale_ids = Vec::new();
        for reference in &existing_ids {
            let Some(existing) = state.route_delegates.get(reference).cloned() else {
                continue;
            };
            let connection_live = state
                .connections
                .get(&existing.connection_id)
                .map(|item| self.liveness.is_alive(&item.peer.process()))
                .unwrap_or(false);
            let valid = connection_live
                && existing.proxy_role_instance == role.reference
                && valid_delegate(
                    &state,
                    &existing.reference,
                    existing.connection_id,
                    now,
                    &self.liveness,
                )
                .is_ok();
            if valid {
                if existing.connection_id == conn_id {
                    return Ok(RegisterRouteDelegateResult {
                        delegate: existing.reference,
                        expires_at_ns: existing.expires_at_ns,
                    });
                }
                return Err(ProtocolError::new(ERR_CONFLICT));
            }
            stale_ids.push(reference.clone());
        }
        for reference in &stale_ids {
            state.route_delegates.remove(reference);
        }
        if !stale_ids.is_empty() {
            cancel_requests_for_delegates(&mut state, &stale_ids);
        }

        let expires_at_ns = now
            .saturating_add(ROUTE_DELEGATION_TTL_NS)
            .min(role.expires_at_ns);
        if expires_at_ns <= now {
            return Err(ProtocolError::new(ERR_EXPIRED));
        }
        let reference = Ref::new("route_delegate", &reference_id(), &reference_id());
        state.route_delegates.insert(
            reference.id.clone(),
            RouteDelegate {
                reference: reference.clone(),
                connection_id: conn_id,
                proxy_role_instance: role.reference,
                proxy_uid: role.uid,
                proxy_process: role.process,
                context,
                registered_at_ns: now,
                expires_at_ns,
            },
        );
        Ok(RegisterRouteDelegateResult {
            delegate: reference,
            expires_at_ns,
        })
    }

    pub fn register_route_request(
        &self,
        conn_id: u64,
        sender: BusSender,
        request: RouteDelegationRequest,
    ) -> Result<Json, ProtocolError> {
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        expire_leases(&mut state, now);
        expire_route_requests(&mut state, now);
        let conn = state
            .connections
            .get(&conn_id)
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_UNAUTHENTICATED))?;
        if !self.liveness.is_alive(&conn.peer.process()) {
            return Err(ProtocolError::new(ERR_UNAUTHENTICATED));
        }
        if request.request_id.is_empty() || !exact_attachment_context(&request.context) {
            return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
        }
        validate_session_route_payload(&request.intent)?;
        if request.target.kind != "session_route"
            || request.binding.kind.is_empty()
            || request.binding.id.is_empty()
            || request.binding.generation.is_empty()
        {
            return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
        }
        let proxy_role = current_role_for(
            &state,
            conn.peer.uid,
            &conn.peer.process(),
            &request.context,
            &[ROLE_PROXY],
            now,
            &self.liveness,
        )
        .ok_or_else(|| ProtocolError::new(ERR_NOT_AUTHORIZED))?;
        if sender.uid != proxy_role.uid || sender.uid != conn.peer.uid {
            return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
        }
        sender_attachment_matches(&state, &sender, &request.context, &self.liveness)?;
        if state
            .route_cancels
            .get(&request.request_id)
            .map(|cancel| cancel.expires_at_ns > now)
            .unwrap_or(false)
        {
            return Err(ProtocolError::new(ERR_REQUEST_EXPIRED));
        }
        if state.route_requests.contains_key(&request.request_id) {
            return Err(ProtocolError::new(ERR_CONFLICT));
        }
        if request.authority_generation != state.authority_generation {
            return Err(ProtocolError::new(ERR_STALE_GENERATION));
        }
        let subject = subject_connection(&sender, &request.context);
        validate_route_selection(&state, &subject, &request)?;
        if request.expected_revision != state.revision {
            return Err(ProtocolError::new(ERR_STALE_REVISION));
        }

        let accept_by_ns = now.saturating_add(ROUTE_DELEGATION_WINDOW_NS);
        state.route_requests.insert(
            request.request_id.clone(),
            RouteRequestRecord {
                request: request.clone(),
                sender,
                offer: None,
                state: DelegationState::Received,
                decision: None,
                receipt: None,
                received_at_ns: now,
                accept_by_ns,
                prepared: None,
                redeemed_lease: None,
                executed_request_id: None,
                created_at_ns: now,
            },
        );
        Ok(json!({
            "state": "received",
            "request_id": request.request_id,
            "accept_by_ns": accept_by_ns,
        }))
    }

    pub fn get_route_delegation(
        &self,
        conn_id: u64,
        sender: &BusSender,
        request_id: &str,
    ) -> Result<RouteDelegationOffer, ProtocolError> {
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        expire_leases(&mut state, now);
        expire_route_requests(&mut state, now);
        let conn = state
            .connections
            .get(&conn_id)
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_UNAUTHENTICATED))?;
        if !self.liveness.is_alive(&conn.peer.process()) {
            return Err(ProtocolError::new(ERR_UNAUTHENTICATED));
        }
        if state
            .route_cancels
            .get(request_id)
            .map(|cancel| cancel.expires_at_ns > now)
            .unwrap_or(false)
        {
            return Err(ProtocolError::new(ERR_REQUEST_EXPIRED));
        }
        let record = state
            .route_requests
            .get(request_id)
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_REQUEST_EXPIRED))?;
        if record.sender != *sender || record.state.is_terminal() {
            return Err(ProtocolError::new(ERR_REQUEST_EXPIRED));
        }
        if now >= record.accept_by_ns {
            return Err(ProtocolError::new(ERR_REQUEST_EXPIRED));
        }
        if !self.liveness.is_alive(&sender.process) {
            return Err(ProtocolError::new(ERR_UNAUTHENTICATED));
        }
        sender_attachment_matches(&state, sender, &record.request.context, &self.liveness)?;

        if let Some(offer) = record.offer.as_ref() {
            let (delegate, _) = valid_delegate_for_offer(&state, offer, now, &self.liveness)?;
            if delegate.connection_id != conn_id {
                return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
            }
            if now >= offer.accept_by_ns {
                return Err(ProtocolError::new(ERR_REQUEST_EXPIRED));
            }
            return Ok(offer.clone());
        }

        let delegate = current_delegate_for_context(
            &state,
            conn_id,
            &record.request.context,
            now,
            &self.liveness,
        )?;
        let accept_by_ns = record
            .received_at_ns
            .saturating_add(ROUTE_DELEGATION_WINDOW_NS)
            .min(delegate.expires_at_ns);
        if accept_by_ns <= now {
            if let Some(record_mut) = state.route_requests.get_mut(request_id) {
                record_mut.accept_by_ns = accept_by_ns;
            }
            expire_route_requests(&mut state, now);
            return Err(ProtocolError::new(ERR_REQUEST_EXPIRED));
        }
        if record.request.authority_generation != state.authority_generation {
            return Err(ProtocolError::new(ERR_STALE_GENERATION));
        }
        let subject = subject_connection(&record.sender, &record.request.context);
        validate_route_selection(&state, &subject, &record.request)?;
        if record.request.expected_revision != state.revision {
            return Err(ProtocolError::new(ERR_STALE_REVISION));
        }

        let offer = RouteDelegationOffer {
            request_id: record.request.request_id.clone(),
            delegate: delegate.reference.clone(),
            context: record.request.context.clone(),
            target: record.request.target.clone(),
            binding: record.request.binding.clone(),
            intent: record.request.intent.clone(),
            authority_generation: record.request.authority_generation.clone(),
            expected_revision: record.request.expected_revision,
            accept_by_ns,
        };
        if let Some(record_mut) = state.route_requests.get_mut(request_id) {
            record_mut.accept_by_ns = accept_by_ns;
            record_mut.offer = Some(offer.clone());
            record_mut.state = DelegationState::Offered;
        }
        Ok(offer)
    }

    pub fn prepare_route_delegation(
        &self,
        conn_id: u64,
        offer: &RouteDelegationOffer,
        request: &RouteDelegationRequest,
    ) -> Result<PrepareRouteDelegationResult, ProtocolError> {
        if offer.request_id != request.request_id
            || offer.context != request.context
            || offer.target != request.target
            || offer.binding != request.binding
            || offer.intent != request.intent
            || offer.authority_generation != request.authority_generation
            || offer.expected_revision != request.expected_revision
        {
            return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
        }
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        expire_leases(&mut state, now);
        expire_route_requests(&mut state, now);
        let conn = state
            .connections
            .get(&conn_id)
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_UNAUTHENTICATED))?;
        if !self.liveness.is_alive(&conn.peer.process()) {
            return Err(ProtocolError::new(ERR_UNAUTHENTICATED));
        }
        if state
            .route_cancels
            .get(&request.request_id)
            .map(|cancel| cancel.expires_at_ns > now)
            .unwrap_or(false)
        {
            return Err(ProtocolError::new(ERR_REQUEST_EXPIRED));
        }
        let record = state
            .route_requests
            .get(&request.request_id)
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_REQUEST_EXPIRED))?;
        if record.state.is_terminal() {
            return Err(route_request_terminal_error(&record));
        }
        if record.sender.uid != conn.peer.uid
            || record.sender.process != conn.peer.process()
            || conn.context.as_ref() != Some(&request.context)
        {
            return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
        }
        sender_attachment_matches(&state, &record.sender, &request.context, &self.liveness)?;
        let Some(stored_offer) = record.offer.as_ref() else {
            return Err(ProtocolError::new(ERR_NOT_READY));
        };
        if now >= stored_offer.accept_by_ns || now >= offer.accept_by_ns {
            return Err(ProtocolError::new(ERR_REQUEST_EXPIRED));
        }
        if record.request.authority_generation != state.authority_generation
            || offer.authority_generation != state.authority_generation
        {
            return Err(ProtocolError::new(ERR_STALE_GENERATION));
        }
        if stored_offer != offer || record.request != *request {
            return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
        }
        let role = current_role_for(
            &state,
            conn.peer.uid,
            &conn.peer.process(),
            &request.context,
            &[ROLE_SHELL, ROLE_SETTINGS],
            now,
            &self.liveness,
        )
        .ok_or_else(|| ProtocolError::new(ERR_NOT_AUTHORIZED))?;
        let (delegate, proxy_role) = valid_delegate_for_offer(&state, offer, now, &self.liveness)?;
        if delegate.proxy_uid != record.sender.uid {
            return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
        }
        let subject = subject_connection(&record.sender, &request.context);
        validate_route_selection(&state, &subject, request)?;
        if record.request.expected_revision != state.revision
            || offer.expected_revision != state.revision
        {
            return Err(ProtocolError::new(ERR_STALE_REVISION));
        }

        if let Some(prepared) = record.prepared.as_ref() {
            if prepared.connection_id != conn_id
                || prepared.role_instance != role.reference
                || prepared.offer_fingerprint != offer_fingerprint(offer)
            {
                return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
            }
            return Ok(PrepareRouteDelegationResult {
                request_id: request.request_id.clone(),
                prepared_until_ns: prepared.prepared_until_ns,
            });
        }

        let prepared_until_ns = offer
            .accept_by_ns
            .min(role.expires_at_ns)
            .min(proxy_role.expires_at_ns);
        if prepared_until_ns <= now {
            return Err(ProtocolError::new(ERR_REQUEST_EXPIRED));
        }
        if let Some(record_mut) = state.route_requests.get_mut(&request.request_id) {
            record_mut.prepared = Some(PreparedHandoff {
                connection_id: conn_id,
                role_instance: role.reference,
                uid: conn.peer.uid,
                process: conn.peer.process(),
                prepared_until_ns,
                offer_fingerprint: offer_fingerprint(offer),
            });
            record_mut.state = DelegationState::Prepared;
        }
        Ok(PrepareRouteDelegationResult {
            request_id: request.request_id.clone(),
            prepared_until_ns,
        })
    }

    pub fn finish_route_delegation(
        &self,
        conn_id: u64,
        request_id: &str,
        decision: &str,
    ) -> Result<Json, ProtocolError> {
        if !matches!(decision, "confirm" | "decline") {
            return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
        }
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        expire_leases(&mut state, now);
        expire_route_requests(&mut state, now);
        let conn = state
            .connections
            .get(&conn_id)
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_UNAUTHENTICATED))?;
        if !self.liveness.is_alive(&conn.peer.process()) {
            return Err(ProtocolError::new(ERR_UNAUTHENTICATED));
        }
        let Some(record) = state.route_requests.get(request_id).cloned() else {
            return Err(ProtocolError::new(ERR_REQUEST_EXPIRED));
        };
        let context = record.request.context.clone();
        if record.sender.uid != conn.peer.uid
            || record.sender.process != conn.peer.process()
            || conn.context.as_ref() != Some(&context)
        {
            return Err(ProtocolError::new(ERR_REQUEST_EXPIRED));
        }
        if let Some(existing) = record.decision.as_deref() {
            if existing == decision {
                return Ok(record.receipt.unwrap_or_else(|| {
                    json!({
                        "status": if existing == "confirm" { "confirmed" } else { "rejected" },
                        "request_id": request_id,
                    })
                }));
            }
            return Err(ProtocolError::new(ERR_CONFLICT));
        }
        if record.state.is_terminal() {
            return Err(route_request_terminal_error(&record));
        }
        let Some(offer) = record.offer.clone() else {
            return Err(ProtocolError::new(ERR_NOT_READY));
        };
        if now >= offer.accept_by_ns || now >= record.accept_by_ns {
            return Err(ProtocolError::new(ERR_REQUEST_EXPIRED));
        }
        if let Some(prepared) = record.prepared.as_ref() {
            if prepared.connection_id != conn_id {
                return Err(ProtocolError::new(ERR_REQUEST_EXPIRED));
            }
        }
        match decision {
            "confirm" => {
                let Some(prepared) = record.prepared.as_ref() else {
                    return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
                };
                if now >= prepared.prepared_until_ns {
                    return Err(ProtocolError::new(ERR_REQUEST_EXPIRED));
                }
                if record.request.authority_generation != state.authority_generation
                    || offer.authority_generation != state.authority_generation
                {
                    return Err(ProtocolError::new(ERR_STALE_GENERATION));
                }
                let origin_role = state
                    .roles
                    .get(&prepared.role_instance)
                    .cloned()
                    .ok_or_else(|| ProtocolError::new(ERR_NOT_AUTHORIZED))?;
                if !matches!(origin_role.role.as_str(), ROLE_SHELL | ROLE_SETTINGS)
                    || origin_role.uid != prepared.uid
                    || origin_role.uid != record.sender.uid
                    || origin_role.process != prepared.process
                    || origin_role.process != record.sender.process
                    || origin_role.context.as_ref() != Some(&context)
                    || origin_role.expires_at_ns <= now
                    || !self.liveness.is_alive(&origin_role.process)
                {
                    return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
                }
                let (delegate, _) = valid_delegate_for_offer(&state, &offer, now, &self.liveness)?;
                if delegate.proxy_uid != record.sender.uid {
                    return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
                }
                let subject = subject_connection(&record.sender, &context);
                validate_route_selection(&state, &subject, &record.request)?;
                if record.request.expected_revision != state.revision
                    || offer.expected_revision != state.revision
                {
                    return Err(ProtocolError::new(ERR_STALE_REVISION));
                }
                let receipt = json!({
                    "status": "confirmed",
                    "request_id": request_id,
                    "accept_by_ns": offer.accept_by_ns,
                    "prepared_until_ns": prepared.prepared_until_ns,
                });
                if let Some(record_mut) = state.route_requests.get_mut(request_id) {
                    record_mut.decision = Some("confirm".into());
                    record_mut.state = DelegationState::Confirmed;
                    record_mut.receipt = Some(receipt.clone());
                }
                Ok(receipt)
            }
            "decline" => {
                let receipt = json!({
                    "status": "rejected",
                    "request_id": request_id,
                    "error": {"code": ERR_NOT_AUTHORIZED},
                });
                if let Some(record_mut) = state.route_requests.get_mut(request_id) {
                    record_mut.decision = Some("decline".into());
                    record_mut.state = DelegationState::Declined;
                    record_mut.prepared = None;
                    record_mut.receipt = Some(receipt.clone());
                }
                Ok(receipt)
            }
            _ => Err(ProtocolError::new(ERR_INVALID_ARGUMENT)),
        }
    }

    pub fn acquire_delegated_route(
        &self,
        conn_id: u64,
        offer: &RouteDelegationOffer,
        request: &RouteDelegationRequest,
        origin_process: &ProcessRef,
    ) -> Result<AcquireResult, ProtocolError> {
        if offer.request_id != request.request_id
            || offer.context != request.context
            || offer.target != request.target
            || offer.binding != request.binding
            || offer.intent != request.intent
            || offer.authority_generation != request.authority_generation
            || offer.expected_revision != request.expected_revision
        {
            return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
        }
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        expire_leases(&mut state, now);
        expire_route_requests(&mut state, now);
        let conn = state
            .connections
            .get(&conn_id)
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_UNAUTHENTICATED))?;
        if !self.liveness.is_alive(&conn.peer.process()) {
            return Err(ProtocolError::new(ERR_UNAUTHENTICATED));
        }
        if state
            .route_cancels
            .get(&request.request_id)
            .map(|cancel| cancel.expires_at_ns > now)
            .unwrap_or(false)
        {
            return Err(ProtocolError::new(ERR_REQUEST_EXPIRED));
        }
        let record = state
            .route_requests
            .get(&request.request_id)
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_REQUEST_EXPIRED))?;
        match record.state {
            DelegationState::Redeemed => return Err(ProtocolError::new(ERR_NOT_AUTHORIZED)),
            DelegationState::Cancelled => return Err(route_request_terminal_error(&record)),
            DelegationState::Declined | DelegationState::Received => {
                return Err(ProtocolError::new(ERR_REQUEST_EXPIRED));
            }
            DelegationState::Offered | DelegationState::Prepared => {
                return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
            }
            DelegationState::Confirmed => {}
        }
        if now >= offer.accept_by_ns || now >= record.accept_by_ns {
            expire_route_requests(&mut state, now);
            return Err(ProtocolError::new(ERR_REQUEST_EXPIRED));
        }
        if record.request.authority_generation != state.authority_generation
            || offer.authority_generation != state.authority_generation
        {
            return Err(ProtocolError::new(ERR_STALE_GENERATION));
        }
        if record.offer.as_ref() != Some(offer) || record.request != *request {
            return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
        }
        let (delegate, proxy_role) = valid_delegate_for_offer(&state, offer, now, &self.liveness)?;
        if delegate.connection_id != conn_id || delegate.proxy_uid != record.sender.uid {
            return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
        }
        if *origin_process != record.sender.process {
            return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
        }
        sender_attachment_matches(&state, &record.sender, &request.context, &self.liveness)?;
        let Some(prepared) = record.prepared.as_ref() else {
            return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
        };
        if now >= prepared.prepared_until_ns {
            return Err(ProtocolError::new(ERR_REQUEST_EXPIRED));
        }
        let origin_connection = state
            .connections
            .get(&prepared.connection_id)
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_NOT_AUTHORIZED))?;
        if origin_connection.peer.uid != prepared.uid
            || origin_connection.peer.process() != prepared.process
            || origin_connection.context.as_ref() != Some(&request.context)
            || !self.liveness.is_alive(&origin_connection.peer.process())
        {
            cancel_one_route_request(&mut state, &request.request_id);
            return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
        }
        let origin_role = state
            .roles
            .get(&prepared.role_instance)
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_NOT_AUTHORIZED))?;
        if !matches!(origin_role.role.as_str(), ROLE_SHELL | ROLE_SETTINGS)
            || origin_role.uid != prepared.uid
            || origin_role.process != prepared.process
            || origin_role.context.as_ref() != Some(&request.context)
            || origin_role.expires_at_ns <= now
            || !self.liveness.is_alive(&origin_role.process)
        {
            cancel_one_route_request(&mut state, &request.request_id);
            return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
        }
        let subject = subject_connection(&record.sender, &request.context);
        validate_route_selection(&state, &subject, request)?;
        if record.request.expected_revision != state.revision
            || offer.expected_revision != state.revision
        {
            return Err(ProtocolError::new(ERR_STALE_REVISION));
        }

        let expires_at_ns = now
            .saturating_add(ROUTE_DELEGATION_TTL_NS)
            .min(
                delegate
                    .registered_at_ns
                    .saturating_add(ROUTE_DELEGATION_TTL_NS),
            )
            .min(delegate.expires_at_ns)
            .min(origin_role.expires_at_ns)
            .min(proxy_role.expires_at_ns)
            .min(prepared.prepared_until_ns)
            .min(offer.accept_by_ns);
        if expires_at_ns <= now {
            return Err(ProtocolError::new(ERR_REQUEST_EXPIRED));
        }
        let gate_id = reference_id();
        let lease_ref = Ref::new("lease", &reference_id(), &reference_id());
        let lease = Lease {
            reference: lease_ref.clone(),
            connection_id: conn_id,
            role_instance: Some(origin_role.reference),
            binding: Some(request.binding.clone()),
            target: request.target.clone(),
            action: "set_session_route".into(),
            capability: capability(),
            gate_id: gate_id.clone(),
            revocation_epoch: 1,
            issued_at_ns: now,
            expires_at_ns,
            state: LeaseState::Issued,
            intent: Some(request.intent.clone()),
            origin_connection_id: Some(prepared.connection_id),
            origin_uid: Some(record.sender.uid),
            origin_process: Some(record.sender.process.clone()),
            origin_context: Some(request.context.clone()),
            delegate: Some(offer.delegate.clone()),
            delegated_request_id: Some(request.request_id.clone()),
        };
        let result = AcquireResult {
            lease: lease_ref.clone(),
            capability: lease.capability.clone(),
            expires_at_ns,
            gate_id,
            revocation_epoch: 1,
        };
        let _commit_gate = self.lock_commit_gate()?;
        state.gate_epochs.insert(lease.gate_id.clone(), 1);
        state.leases.insert(lease_ref.id.clone(), lease);
        if let Some(record_mut) = state.route_requests.get_mut(&request.request_id) {
            record_mut.state = DelegationState::Redeemed;
            record_mut.redeemed_lease = Some(lease_ref);
            record_mut.receipt = Some(json!({
                "status": "pending",
                "request_id": request.request_id,
            }));
        }
        Ok(result)
    }

    pub fn cancel_route_delegation(
        &self,
        conn_id: u64,
        offer: &RouteDelegationOffer,
        origin_process: &ProcessRef,
    ) -> Result<Json, ProtocolError> {
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        expire_leases(&mut state, now);
        expire_route_requests(&mut state, now);
        let conn = state
            .connections
            .get(&conn_id)
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_UNAUTHENTICATED))?;
        if !self.liveness.is_alive(&conn.peer.process()) {
            return Err(ProtocolError::new(ERR_UNAUTHENTICATED));
        }
        if offer.request_id.is_empty() || !exact_attachment_context(&offer.context) {
            return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
        }
        if let Some(cancel) = state.route_cancels.get(&offer.request_id).cloned() {
            if cancel.expires_at_ns > now {
                if cancel.delegate == offer.delegate
                    && cancel.connection_id == conn_id
                    && cancel.context == offer.context
                    && cancel.origin_process == *origin_process
                    && cancel.offer_fingerprint == offer_fingerprint(offer)
                {
                    return Ok(json!({
                        "status": "cancelled",
                        "request_id": offer.request_id,
                    }));
                }
                return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
            }
        }
        let delegate = state
            .route_delegates
            .get(&offer.delegate.id)
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_NOT_AUTHORIZED))?;
        if delegate.reference != offer.delegate
            || delegate.connection_id != conn_id
            || delegate.context != offer.context
        {
            return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
        }
        if let Some(record) = state.route_requests.get(&offer.request_id).cloned() {
            if record.sender.process != *origin_process {
                return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
            }
            if let Some(stored) = record.offer.as_ref() {
                if stored != offer {
                    return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
                }
            } else if record.request.context != offer.context
                || record.request.target != offer.target
                || record.request.binding != offer.binding
                || record.request.intent != offer.intent
                || record.request.authority_generation != offer.authority_generation
                || record.request.expected_revision != offer.expected_revision
            {
                return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
            }
            if record.state == DelegationState::Redeemed {
                return Ok(record.receipt.unwrap_or_else(|| {
                    json!({
                        "status": "dispatched",
                        "request_id": offer.request_id,
                    })
                }));
            }
            if record.state == DelegationState::Declined
                || record.state == DelegationState::Cancelled
            {
                return Ok(record.receipt.unwrap_or_else(|| {
                    json!({
                        "status": "cancelled",
                        "request_id": offer.request_id,
                    })
                }));
            }
            let receipt = json!({
                "status": "cancelled",
                "request_id": offer.request_id,
            });
            if let Some(record_mut) = state.route_requests.get_mut(&offer.request_id) {
                record_mut.state = DelegationState::Cancelled;
                record_mut.decision = record_mut.decision.take();
                record_mut.prepared = None;
                record_mut.receipt = Some(receipt.clone());
            }
            state.route_cancels.insert(
                offer.request_id.clone(),
                RouteCancelRecord {
                    request_id: offer.request_id.clone(),
                    offer_fingerprint: offer_fingerprint(offer),
                    delegate: offer.delegate.clone(),
                    connection_id: conn_id,
                    context: offer.context.clone(),
                    origin_process: origin_process.clone(),
                    expires_at_ns: offer.accept_by_ns.min(record.accept_by_ns),
                    created_at_ns: now,
                },
            );
            return Ok(receipt);
        }
        if now >= offer.accept_by_ns {
            return Err(ProtocolError::new(ERR_REQUEST_EXPIRED));
        }
        state.route_cancels.insert(
            offer.request_id.clone(),
            RouteCancelRecord {
                request_id: offer.request_id.clone(),
                offer_fingerprint: offer_fingerprint(offer),
                delegate: offer.delegate.clone(),
                connection_id: conn_id,
                context: offer.context.clone(),
                origin_process: origin_process.clone(),
                expires_at_ns: offer.accept_by_ns,
                created_at_ns: now,
            },
        );
        Ok(json!({
            "status": "cancelled",
            "request_id": offer.request_id,
        }))
    }

    pub fn route_request(&self, request_id: &str) -> Option<RouteRequestRecord> {
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        expire_leases(&mut state, now);
        expire_route_requests(&mut state, now);
        state.route_requests.get(request_id).cloned()
    }

    pub fn route_delegates(&self) -> Vec<RouteDelegate> {
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        expire_route_requests(&mut state, now);
        state.route_delegates.values().cloned().collect()
    }

    pub fn grant_consent(
        &self,
        uid: u32,
        process: ProcessRef,
        category: StreamCategory,
        endpoint: Ref,
        ttl_ns: u64,
    ) {
        let mut state = self.state.lock().unwrap();
        state.consents.push(ConsentRecord {
            uid,
            process,
            category,
            endpoint,
            expires_at_ns: self.clock.now_ns() + ttl_ns,
            revoked: false,
        });
    }

    pub fn grant_system_permit(
        &self,
        uid: u32,
        process: ProcessRef,
        action: &str,
        target: Ref,
        intent: Json,
        ttl_ns: u64,
    ) {
        let mut state = self.state.lock().unwrap();
        state.system_permits.push(SystemPermit {
            uid,
            process,
            action: action.to_string(),
            target,
            intent,
            expires_at_ns: self.clock.now_ns() + ttl_ns,
            revoked: false,
        });
    }

    pub fn set_authorization_source(&self, source: Arc<dyn SystemAuthorization>) {
        self.state.lock().unwrap().authorization = Some(source);
    }

    /// Installs the private supervisor client for this candidate group. Until
    /// a fresh `ReadAdmission` returns `verified` with complete evidence, the
    /// authority stays quarantined and refuses to open a graph or issue media.
    pub fn set_supervisor(&self, client: Arc<SupervisorClient>) {
        let mut state = self.state.lock().unwrap();
        // Start the candidate group with no graph: a quarantined startup must
        // not expose a previously loaded snapshot before admission verifies.
        state.replace_graph(GraphSnapshot::empty());
        state.retired_graph_refs.clear();
        state.graph_source_epoch = state.graph_source_epoch.saturating_add(1);
        self.effects.close_admission();
        state.supervisor_configured = true;
        state.supervisor_group = Some(client.group().to_string());
        self.effects
            .supervisor_group
            .lock()
            .unwrap()
            .replace(client.group().to_string());
        state.verified_request_id.clear();
        state.verified_supervisor.clear();
        state.verified_evidence_fields.clear();
        state.verified_observed_at_ns = 0;
        state.verified_previous_group = None;
        state.verified_members.clear();
        state.verified_devices.clear();
        state.verified_connections.clear();
        state.admission_quarantine = Some(AdmissionQuarantine {
            request_id: String::new(),
            boot: client.boot_id().to_string(),
            group: client.group().to_string(),
            code: Some("authority_unavailable".into()),
            detail: "supervisor admission has not been verified for this startup".into(),
            evidence_fields: String::new(),
            observed_at_ns: 0,
        });
        drop(state);
        *self.supervisor.lock().unwrap() = Some(client);
    }

    fn supervisor_client(&self) -> Option<Arc<SupervisorClient>> {
        self.supervisor.lock().unwrap().clone()
    }

    pub fn has_supervisor(&self) -> bool {
        self.supervisor_client().is_some()
    }

    pub fn supervisor_group(&self) -> Option<String> {
        self.state.lock().unwrap().supervisor_group.clone()
    }

    pub fn admission_open(&self) -> bool {
        self.effects.admission_open()
    }

    pub fn admission_quarantine(&self) -> Option<AdmissionQuarantine> {
        let mut state = self.state.lock().unwrap();
        self.sync_pending_diagnostics(&mut state);
        state.admission_quarantine.clone()
    }

    /// Lock-free snapshot of quarantine evidence deferred because `State` was
    /// held across the stop window. A failing process can read this before it
    /// exits, even while the lock holder is still active.
    pub fn deferred_admission_quarantine(&self) -> Option<AdmissionQuarantine> {
        self.effects.pending_quarantine.lock().unwrap().clone()
    }

    /// Lock-free snapshot of every supervisor-stop record this process wrote,
    /// including the deferred one when `State` could not be taken.
    pub fn stop_evidence(&self) -> Vec<RevocationReadback> {
        self.effects.stop_evidence.lock().unwrap().clone()
    }

    pub fn admission_outcome(&self) -> AdmissionOutcome {
        let mut state = self.state.lock().unwrap();
        self.sync_pending_diagnostics(&mut state);
        if !state.supervisor_configured {
            return AdmissionOutcome::Unconfigured;
        }
        if self.effects.admission_open() && state.admission_quarantine.is_none() {
            return AdmissionOutcome::Verified {
                request_id: state.verified_request_id.clone(),
                group: state.supervisor_group.clone().unwrap_or_default(),
                supervisor: state.verified_supervisor.clone(),
                evidence_fields: state.verified_evidence_fields.clone(),
                observed_at_ns: state.verified_observed_at_ns,
                previous_group: state.verified_previous_group.clone(),
                members: state.verified_members.clone(),
                devices: state.verified_devices.clone(),
                connections: state.verified_connections.clone(),
            };
        }
        match &state.admission_quarantine {
            Some(quarantine) => AdmissionOutcome::Quarantined {
                request_id: quarantine.request_id.clone(),
                group: quarantine.group.clone(),
                detail: quarantine.detail.clone(),
                evidence_fields: quarantine.evidence_fields.clone(),
            },
            None => AdmissionOutcome::Quarantined {
                request_id: String::new(),
                group: String::new(),
                detail: "admission is closed".into(),
                evidence_fields: String::new(),
            },
        }
    }

    /// Issues a fresh `ReadAdmission` for the candidate group. A previous
    /// `verified` result is never reused: every call asks the supervisor
    /// again, and any blocked, mismatched or lost response keeps the
    /// authority quarantined.
    pub fn refresh_admission(&self) -> AdmissionOutcome {
        let Some(client) = self.supervisor_client() else {
            return AdmissionOutcome::Unconfigured;
        };
        let report = client.read_admission();
        self.apply_admission_report(&report)
    }

    fn apply_admission_report(&self, report: &AdmissionReport) -> AdmissionOutcome {
        // A stop is irreversible for this generation: a `verified` receipt that
        // was issued before the seal, or arrives after it, must not reopen
        // admission or authorize a graph. `State` is taken first and the
        // effect gate second (the same order as every commit point), so a
        // concurrent seal cannot interleave between the sealed check and the
        // verified fields becoming visible.
        let mut state = self.state.lock().unwrap();
        self.sync_pending_diagnostics(&mut state);
        let mut gate = self.effects.gate.lock().unwrap();
        if gate.sealed {
            // The stop path owns the sealed generation's diagnostic. A late
            // receipt must not rewrite it or reopen admission.
            if let Some(existing) = state.admission_quarantine.clone() {
                return AdmissionOutcome::Quarantined {
                    request_id: existing.request_id,
                    group: existing.group,
                    detail: existing.detail,
                    evidence_fields: existing.evidence_fields,
                };
            }
            let (code, detail, evidence_fields) = match &report.outcome {
                Ok(verified) => (
                    ERR_AUTHORITY_UNAVAILABLE.to_string(),
                    format!(
                        "admission is sealed for this generation; a verified receipt for request {} cannot reopen",
                        verified.request_id
                    ),
                    verified.evidence.summary(),
                ),
                Err(failure) => (
                    failure.code.clone(),
                    failure.detail.clone(),
                    failure
                        .evidence_fields
                        .clone()
                        .unwrap_or_else(|| "<none>".into()),
                ),
            };
            state.verified_request_id.clear();
            state.verified_supervisor.clear();
            state.verified_evidence_fields.clear();
            state.verified_observed_at_ns = 0;
            state.verified_previous_group = None;
            state.verified_members.clear();
            state.verified_devices.clear();
            state.verified_connections.clear();
            state.admission_quarantine = Some(AdmissionQuarantine {
                request_id: report.request_id.clone(),
                boot: report.boot.clone(),
                group: report.group.clone(),
                code: Some(code),
                detail: detail.clone(),
                evidence_fields: evidence_fields.clone(),
                observed_at_ns: 0,
            });
            return AdmissionOutcome::Quarantined {
                request_id: report.request_id.clone(),
                group: report.group.clone(),
                detail,
                evidence_fields,
            };
        }
        match &report.outcome {
            Ok(verified) => {
                let evidence_fields = verified.evidence.summary();
                gate.admission_open = true;
                state.admission_quarantine = None;
                state.verified_request_id = verified.request_id.clone();
                state.verified_supervisor = verified.supervisor.clone();
                state.verified_evidence_fields = evidence_fields.clone();
                state.verified_observed_at_ns = verified.evidence.observed_at_ns;
                state.verified_previous_group = verified.evidence.previous_group.clone();
                state.verified_members = verified.evidence.members.clone();
                state.verified_devices = verified.evidence.devices.clone();
                state.verified_connections = verified.evidence.connections.clone();
                drop(gate);
                AdmissionOutcome::Verified {
                    request_id: verified.request_id.clone(),
                    group: verified.group.clone(),
                    supervisor: verified.supervisor.clone(),
                    evidence_fields,
                    observed_at_ns: verified.evidence.observed_at_ns,
                    previous_group: verified.evidence.previous_group.clone(),
                    members: verified.evidence.members.clone(),
                    devices: verified.evidence.devices.clone(),
                    connections: verified.evidence.connections.clone(),
                }
            }
            Err(failure) => {
                gate.admission_open = false;
                state.verified_request_id.clear();
                state.verified_supervisor.clear();
                state.verified_evidence_fields.clear();
                state.verified_observed_at_ns = 0;
                state.verified_previous_group = None;
                state.verified_members.clear();
                state.verified_devices.clear();
                state.verified_connections.clear();
                let evidence_fields = failure
                    .evidence_fields
                    .clone()
                    .unwrap_or_else(|| "<none>".into());
                let detail = if let Some(supervisor) = &failure.supervisor {
                    format!(
                        "{} (supervisor={supervisor}, blocked={})",
                        failure.detail, failure.blocked
                    )
                } else {
                    format!("{} (blocked={})", failure.detail, failure.blocked)
                };
                state.admission_quarantine = Some(AdmissionQuarantine {
                    request_id: report.request_id.clone(),
                    boot: report.boot.clone(),
                    group: report.group.clone(),
                    code: Some(failure.code.clone()),
                    detail,
                    evidence_fields: evidence_fields.clone(),
                    observed_at_ns: 0,
                });
                AdmissionOutcome::Quarantined {
                    request_id: report.request_id.clone(),
                    group: report.group.clone(),
                    detail: failure.detail.clone(),
                    evidence_fields,
                }
            }
        }
    }

    /// Probes the pinned supervisor process instance from the continuous
    /// driver. Losing supervision only seals local effects that do not depend
    /// on `State` and publishes one stop event carrying the absolute deadline;
    /// the daemon owns the `StopGroup` handshake, evidence, quarantine and
    /// bounded exit, so the driver cannot spend a separate handshake window.
    pub fn probe_supervisor(&self) -> bool {
        let Some(client) = self.supervisor_client() else {
            return true;
        };
        if self.effects.sealed() {
            return false;
        }
        match client.check_identity() {
            Ok(()) => true,
            Err(error) => {
                let detail = format!(
                    "supervisor lost: {}",
                    error.detail.clone().unwrap_or_else(|| error.code.clone())
                );
                let deadline = Instant::now() + SUPERVISOR_STOP_BUDGET;
                // Only the `State`-independent half of the seal runs here.
                // The daemon observes the event, seals the listeners, sends
                // `StopGroup`, writes diagnostics and bounds the driver stop
                // from the same absolute deadline.
                let _ = self.begin_local_seal("supervisor lost");
                request_supervisor_stop_until(&detail, StopReason::AuthorityLost, deadline);
                false
            }
        }
    }

    fn require_fresh_admission(&self) -> Result<AdmissionOutcome, ProtocolError> {
        if self.supervisor_client().is_none() {
            return Ok(AdmissionOutcome::Unconfigured);
        }
        let outcome = self.refresh_admission();
        match &outcome {
            AdmissionOutcome::Verified { .. } => Ok(outcome),
            AdmissionOutcome::Unconfigured => Ok(outcome),
            AdmissionOutcome::Quarantined { detail, .. } => Err(ProtocolError::with_detail(
                ERR_AUTHORITY_UNAVAILABLE,
                format!("supervisor admission quarantined: {detail}"),
            )),
        }
    }

    /// Locally seals control admission, existing connection effect gates and
    /// media delivery before a `StopGroup` request. Control admission and the
    /// live media descriptors are sealed under the effect lock and never wait
    /// on `State`; lease gates and stream state are sealed under a bounded
    /// `State` attempt. Neither phase depends on a driver, authority or graph
    /// operation holding `State` finishing.
    pub fn seal_local_effects(&self, reason: &str) -> LocalSealReport {
        let budget = StopBudget::for_window(SEAL_LOCK_WINDOW);
        let mut seal = self.begin_local_seal(reason);
        self.complete_local_seal(&mut seal, None, &budget);
        seal
    }

    /// Phase one of the stop seal: atomically closes control admission and
    /// shuts every live media descriptor without touching `State`. The caller
    /// can send `StopGroup` immediately afterwards; the state-only half is
    /// completed from the same `StopBudget` once the request is out. The first
    /// report is retained so a second caller (driver then daemon) cannot
    /// reopen, re-seal or reset the request id and media count.
    pub(crate) fn begin_local_seal(&self, reason: &str) -> LocalSealReport {
        if let Some(existing) = self.effects.seal_info.lock().unwrap().report.clone() {
            return existing;
        }
        // The group generation is read from the effect-seal state, which never
        // waits on the shared `State` lock a driver, authority or graph I/O may
        // still be holding.
        let group = self
            .effects
            .supervisor_group
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| "unconfigured".into());
        let mut info = self.effects.seal_info.lock().unwrap();
        if let Some(existing) = &info.report {
            return existing.clone();
        }
        info.reason = reason.to_string();
        info.request_id.clear();
        info.group = group.clone();
        // Control admission, live media descriptors and the generation gate
        // are sealed under the effect lock without touching `State`; a holder
        // of `State` cannot delay them.
        self.effects.seal();
        let shutdown_media_fds = self.effects.shutdown_media_fds();
        let report = LocalSealReport {
            revocation_id: reference_id(),
            revoked_leases: 0,
            shutdown_media_fds,
            sealed_streams: 0,
            evidence: format!(
                "local seal before StopGroup ({reason}): control_admission=closed group={group} shutdown_media_fds={shutdown_media_fds} state_seal=pending"
            ),
        };
        info.report = Some(report.clone());
        report
    }

    /// Phase two: revokes leases and counts sealed streams under the shared
    /// `State` lock, using only what remains of the stop budget. If the lock
    /// is still held, the state half is deferred and the effect gate continues
    /// to reject every lease, fd and media submission.
    pub(crate) fn complete_local_seal(
        &self,
        seal: &mut LocalSealReport,
        stop_request_id: Option<String>,
        budget: &StopBudget,
    ) {
        let (group, reason, state_sealed, prior) = {
            let mut info = self.effects.seal_info.lock().unwrap();
            if let Some(request_id) = stop_request_id {
                if info.request_id.is_empty() {
                    info.request_id = request_id;
                }
            }
            (
                info.group.clone(),
                info.reason.clone(),
                info.state_sealed,
                info.report.clone(),
            )
        };
        // Lease gates and stream state are sealed under a bounded `State`
        // attempt; if the holder does not release in time, the effect-level
        // gate still rejects every new lease, fd and media submission and the
        // remaining diagnostic state is reconciled by the next holder.
        let (revoked_leases, sealed_streams, state_seal) = if state_sealed {
            prior
                .as_ref()
                .map(|report| (report.revoked_leases, report.sealed_streams, "applied"))
                .unwrap_or((0, 0, "applied"))
        } else {
            let mut state = self.state_lock_until(budget.deadline());
            match state.as_mut() {
                Some(state) => {
                    *self.effects.pending_state_seal.lock().unwrap() = None;
                    let (revoked, sealed) = seal_state_effects(state);
                    self.effects.seal_info.lock().unwrap().state_sealed = true;
                    (revoked, sealed, "applied")
                }
                None => {
                    *self.effects.pending_state_seal.lock().unwrap() = Some(reason.clone());
                    (0usize, 0usize, "deferred")
                }
            }
        };
        seal.revoked_leases = revoked_leases;
        seal.sealed_streams = sealed_streams;
        seal.evidence = format!(
            "local seal before StopGroup ({reason}): control_admission=closed group={group} revoked_leases={revoked_leases} shutdown_media_fds={} sealed_streams={sealed_streams} state_seal={state_seal}",
            seal.shutdown_media_fds
        );
        self.effects.seal_info.lock().unwrap().report = Some(seal.clone());
    }

    /// Acquires the shared `State` lock, waiting only until the deadline. Returns
    /// `None` when a lock holder has not released it, so a stop never blocks on
    /// driver, authority or graph I/O beyond `SEAL_LOCK_WINDOW`.
    fn state_lock_until(&self, deadline: Instant) -> Option<std::sync::MutexGuard<'_, State>> {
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

    /// Re-verifies the generation gate before an effect is actually committed.
    /// An admission check taken before a seal does not authorize a lease, fd or
    /// media submission that lands after it; this is checked with the state lock
    /// already held, so it never reopens a sealed generation.
    fn admission_gate(&self) -> Result<(), ProtocolError> {
        if self.supervisor_client().is_none() {
            return Ok(());
        }
        if !self.effects.admission_open() {
            return Err(ProtocolError::with_detail(
                ERR_AUTHORITY_UNAVAILABLE,
                "supervisor admission is sealed for this generation; no new lease, fd or media effect may be committed",
            ));
        }
        Ok(())
    }

    /// Re-verifies the generation gate at the exact commit point of an effect.
    /// `admission_open` and `sealed` are one locked state, so a seal either
    /// happens before this check (and rejects) or after the commit point.
    fn commit_gate(&self) -> Result<(), ProtocolError> {
        if self.supervisor_client().is_none() {
            return Ok(());
        }
        self.admission_gate()
    }

    /// Runs the actual `SCM_RIGHTS` send while holding the generation gate.
    /// A seal therefore linearizes either before the send (and rejects it) or
    /// after it (and shuts the service-side descriptor, which the client sees
    /// as EOF); there is no check-then-send window.
    pub fn with_media_send_gate<T>(
        &self,
        offer_id: Option<&str>,
        send: impl FnOnce() -> T,
    ) -> Result<T, ProtocolError> {
        let _publication = self.publication_lock.lock().unwrap();
        let runtime = self.physical_gate_runtime();
        let mut capture_public_ref = None;
        if let Some(offer_id) = offer_id {
            let state = self.state.lock().unwrap();
            let Some(offer) = state.media_offers.get(offer_id) else {
                return Err(ProtocolError::with_detail(
                    ERR_CONFLICT,
                    "media offer is no longer valid for fd delivery",
                ));
            };
            if !offer.accepted || !offer.consumed {
                return Err(ProtocolError::with_detail(
                    ERR_CONFLICT,
                    "media offer is not awaiting fd delivery",
                ));
            }
            let stream_id = offer.stream.id.clone();
            let stream = state.streams.get(&stream_id).cloned();
            let is_capture = stream
                .as_ref()
                .map(|stream| stream.category == StreamCategory::Capture)
                .unwrap_or(false);
            let capture_endpoint = stream.and_then(|stream| stream.endpoint.clone());
            drop(state);
            let poll = runtime.as_ref().map(|runtime| runtime.poll(0));
            let mut state = self.state.lock().unwrap();
            if let Some(poll) = poll {
                state.apply_gate_poll(&poll, self.clock.now_ns());
            }
            if is_capture && runtime.is_some() {
                let Some(endpoint) = capture_endpoint.as_ref() else {
                    return Err(ProtocolError::new(ERR_NOT_READY));
                };
                if let Err(error) =
                    capture_gate_decision(&state, &endpoint.id, self.gate_now_ns().ok())
                {
                    let now = self.clock.now_ns();
                    revoke_capture_endpoint(&mut state, &*self.backend, &endpoint.id, now);
                    state.invalidate_offers_for_endpoint(&endpoint.id, now);
                    return Err(error);
                }
            }
            let Some(current) = state.media_offers.get(offer_id) else {
                return Err(ProtocolError::with_detail(
                    ERR_CONFLICT,
                    "media offer was invalidated before fd delivery",
                ));
            };
            if !current.accepted || !current.consumed {
                return Err(ProtocolError::with_detail(
                    ERR_CONFLICT,
                    "media offer was invalidated before fd delivery",
                ));
            }
            if is_capture {
                capture_public_ref = capture_endpoint;
            }
        }
        if self.supervisor_client().is_none() && capture_public_ref.is_none() {
            return Ok(send());
        }
        let gate = self.effects.gate.lock().unwrap();
        if gate.sealed || !gate.admission_open {
            return Err(ProtocolError::with_detail(
                ERR_AUTHORITY_UNAVAILABLE,
                "supervisor admission is sealed for this generation; media fd cannot be delivered",
            ));
        }
        if let Some(public_ref) = capture_public_ref {
            if let Some(runtime) = runtime.as_ref() {
                return runtime.commit_media_action(&public_ref, send).map_err(|_| {
                    ProtocolError::with_detail(
                        ERR_AUTHORITY_UNAVAILABLE,
                        "capture physical gate is not current at the fd delivery commit point",
                    )
                });
            }
        }
        Ok(send())
    }

    pub fn effects_sealed(&self) -> bool {
        self.effects.sealed()
    }

    /// The production media submission gate installed on the backend. Exposed
    /// so bridge/pump tests can exercise the exact atomic check-and-send path.
    #[doc(hidden)]
    pub fn media_submission_gate(&self) -> crate::adapters::MediaSubmitGate {
        self.media_submit_gate.clone()
    }

    #[cfg(test)]
    pub(crate) fn mark_admission_open_for_test(&self) {
        let mut state = self.state.lock().unwrap();
        state.admission_quarantine = None;
        state.verified_request_id = "0".repeat(32);
        state.verified_supervisor = "0".repeat(32);
        drop(state);
        let mut gate = self.effects.gate.lock().unwrap();
        gate.admission_open = true;
        gate.sealed = false;
    }

    /// Test/diagnostic accessor: whether a stream still holds a live media
    /// descriptor. Does not take the shared `State` lock.
    pub fn media_fd_live(&self, stream_id: &str) -> bool {
        self.effects
            .media_fds
            .lock()
            .unwrap()
            .contains_key(stream_id)
    }

    /// Locks the generation commit gate and verifies it is still open. A
    /// caller holds the returned guard across a state-only commit so a
    /// concurrent seal either linearizes before it (and rejects) or after it
    /// (and then revokes or shuts down what was committed). No I/O is done
    /// under this guard, so a seal never waits on a driver or graph operation.
    fn lock_commit_gate(
        &self,
    ) -> Result<Option<std::sync::MutexGuard<'_, GateState>>, ProtocolError> {
        if self.supervisor_client().is_none() {
            return Ok(None);
        }
        let gate = self.effects.gate.lock().unwrap();
        if gate.sealed || !gate.admission_open {
            return Err(ProtocolError::with_detail(
                ERR_AUTHORITY_UNAVAILABLE,
                "supervisor admission is sealed for this generation; no new lease, fd or media effect may be committed",
            ));
        }
        Ok(Some(gate))
    }

    /// Inserts a new lease only if this generation is still open. The effect
    /// gate is held across the insertion, so a concurrent seal either rejects
    /// the lease or observes it and revokes it; a lease that passed the initial
    /// admission check cannot be issued after the seal.
    fn insert_lease_if_open(&self, state: &mut State, lease: Lease) -> Result<(), ProtocolError> {
        let _gate = self.lock_commit_gate()?;
        state.leases.insert(lease.reference.id.clone(), lease);
        Ok(())
    }

    /// Records the local seal report and `StopGroup` result in the revocation
    /// history with the original request id, group generation and available
    /// evidence. A missing close is never reported as `stopped`.
    pub(crate) fn record_supervisor_stop_evidence_within(
        &self,
        seal: &LocalSealReport,
        receipt: Option<&crate::supervisor::StopGroupReceipt>,
        reason: &str,
        stop_request_id: Option<String>,
        budget: &StopBudget,
    ) {
        let request_id = receipt
            .map(|item| item.request_id.clone())
            .or(stop_request_id);
        let group = self.effects.seal_info.lock().unwrap().group.clone();
        let evidence = match receipt {
            Some(receipt) => format!(
                "{} supervisor_stop=accepted request={} group={} supervisor={}",
                seal.evidence, receipt.request_id, receipt.group, receipt.supervisor
            ),
            None => format!(
                "{} supervisor_stop=unproven request={} group={} reason={reason}",
                seal.evidence,
                request_id.as_deref().unwrap_or("<none>"),
                group
            ),
        };
        let mut record = RevocationReadback {
            revocation_id: reference_id(),
            request_id,
            group: Some(group),
            stream: None,
            endpoint: None,
            gate_id: "supervisor_stop".into(),
            revocation_epoch: 0,
            result: "quarantined".into(),
            closed_at_ns: self.clock.now_ns(),
            evidence,
        };
        // Preserve the evidence where a failing process can read it even
        // while `State` is held; the audit history is filled in when the lock
        // is available (or flushed by the next holder).
        self.effects
            .stop_evidence
            .lock()
            .unwrap()
            .push(record.clone());
        // The evidence write is best-effort under a bounded `State` attempt: a
        // lock holder that does not release within the window cannot delay the
        // `StopGroup` request or the non-zero exit. The record is deferred and
        // flushed by the driver loop on the next `State` acquisition.
        match self.state_lock_until(budget.deadline()) {
            Some(mut state) => {
                let epoch = state.revocations.len() as u64 + 1;
                record.revocation_epoch = epoch;
                state.revocations.push(record);
            }
            None => {
                self.effects
                    .pending_revocations
                    .lock()
                    .unwrap()
                    .push(record);
            }
        }
    }

    /// Records the quarantine diagnostic for a daemon-owned supervisor stop
    /// with the original request id, group generation and seal evidence. The
    /// deferred copy stays readable before the process exits when `State` is
    /// held across the stop window; once the lock is free the next holder
    /// moves the same record into `State`.
    pub(crate) fn record_supervisor_stop_quarantine_within(
        &self,
        reason: &str,
        seal: &LocalSealReport,
        receipt: Option<&crate::supervisor::StopGroupReceipt>,
        stop_request_id: Option<String>,
        budget: &StopBudget,
    ) {
        let request_id = receipt
            .map(|item| item.request_id.clone())
            .or(stop_request_id)
            .unwrap_or_default();
        let (boot, group) = match self.supervisor_client() {
            Some(client) => (client.boot_id().to_string(), client.group().to_string()),
            None => (
                String::new(),
                self.effects.seal_info.lock().unwrap().group.clone(),
            ),
        };
        let evidence_fields = format!(
            "{}; group={} stop_request={}",
            seal.evidence,
            group,
            if request_id.is_empty() {
                "<none>"
            } else {
                request_id.as_str()
            }
        );
        let quarantine = AdmissionQuarantine {
            request_id,
            boot,
            group,
            code: Some(ERR_AUTHORITY_UNAVAILABLE.to_string()),
            detail: reason.to_string(),
            evidence_fields,
            observed_at_ns: 0,
        };
        match self.state_lock_until(budget.deadline()) {
            Some(mut state) => {
                state.verified_request_id.clear();
                state.verified_supervisor.clear();
                state.verified_evidence_fields.clear();
                state.verified_observed_at_ns = 0;
                state.verified_previous_group = None;
                state.verified_members.clear();
                state.verified_devices.clear();
                state.verified_connections.clear();
                let observed_at_ns = state
                    .admission_quarantine
                    .as_ref()
                    .map(|existing| existing.observed_at_ns)
                    .unwrap_or(0);
                state.admission_quarantine = Some(AdmissionQuarantine {
                    observed_at_ns,
                    ..quarantine
                });
            }
            None => {
                *self.effects.pending_quarantine.lock().unwrap() = Some(quarantine);
            }
        }
    }

    /// Flushes deferred supervisor-stop evidence into the revocation history
    /// while the shared `State` lock is held. Called by the driver loop so a
    /// stop that could not write its evidence under the bounded window still
    /// records it once the lock is free.
    fn flush_pending_stop_evidence(&self, state: &mut State) {
        let mut pending = self.effects.pending_revocations.lock().unwrap();
        if pending.is_empty() {
            return;
        }
        let epoch = state.revocations.len() as u64;
        for mut record in pending.drain(..) {
            record.revocation_epoch = epoch + 1;
            state.revocations.push(record);
        }
    }

    /// Loads a fresh graph only after a fresh supervisor admission verdict
    /// succeeds. Returns false and keeps the authority quarantined otherwise.
    pub fn load_admitted_graph(&self, graph: GraphSnapshot) -> bool {
        if self.supervisor_client().is_some() && !self.refresh_admission().is_verified() {
            return false;
        }
        if self.physical_gate_runtime().is_some() {
            return self.admit_physical_gate(&graph);
        }
        let mut state = self.state.lock().unwrap();
        state.load_graph(graph);
        state.revision += 1;
        true
    }

    /// Whether the continuous driver should attempt another backend graph
    /// read. Refreshes stay active across publication phases so objects
    /// published in any order (cards, profiles, ports, playback, capture,
    /// monitor endpoints or hardware controls) are merged without a terminal
    /// readiness latch.
    pub(crate) fn graph_refresh_needed(&self) -> bool {
        let supervised = self.supervisor_client().is_some();
        if supervised && (self.effects.sealed() || !self.effects.admission_open()) {
            return false;
        }
        self.state.try_lock().is_ok()
    }

    /// Re-reads the backend graph on a bounded cadence and merges newly
    /// published objects into authority state. Replacement is accepted only
    /// with positive evidence: an unconfirmed `p0` placeholder becoming a
    /// confirmed active profile, or a same-ID object whose verified
    /// `object.serial` changed. Old effects are sealed and closed before the
    /// commit gate, then current objects are written under `State` +
    /// `lock_commit_gate()` with no I/O under the gate.
    pub(crate) fn refresh_backend_graph(&self) -> bool {
        let supervised = self.supervisor_client().is_some();
        if supervised && (self.effects.sealed() || !self.effects.admission_open()) {
            return false;
        }
        if self.physical_gate_runtime().is_some() {
            let deadline = Instant::now() + GRAPH_REFRESH_WINDOW;
            let graph = match self.backend.read_graph_until(deadline) {
                Ok(graph) => graph,
                Err(_) => return false,
            };
            return self.admit_physical_gate(&graph);
        }
        let epoch_before = match self.state.try_lock() {
            Ok(state) => state.graph_source_epoch,
            Err(_) => return false,
        };
        let deadline = Instant::now() + GRAPH_REFRESH_WINDOW;
        let graph = match self.backend.read_graph_until(deadline) {
            Ok(graph) => graph,
            Err(_) => return false,
        };
        let mut state = match self.state.try_lock() {
            Ok(state) => state,
            Err(_) => return false,
        };
        if state.graph_source_epoch != epoch_before {
            return false;
        }
        if supervised && (self.effects.sealed() || !self.effects.admission_open()) {
            return false;
        }
        let now = self.clock.now_ns();
        let graph = state.normalize_graph(graph);
        let mut changed = state.prepare_graph_replacement(&graph, &*self.backend, now);
        state.backend_online = true;
        let gate = match self.lock_commit_gate() {
            Ok(gate) => gate,
            Err(_) => {
                if changed {
                    state.revision += 1;
                }
                return changed;
            }
        };
        if state.graph_source_epoch == epoch_before {
            changed |= state.merge_graph(graph);
        }
        drop(gate);
        if changed {
            state.revision += 1;
        }
        changed
    }

    pub fn set_physical_privacy(
        &self,
        endpoint_id: &str,
        blocked: Option<bool>,
    ) -> Vec<RevocationReadback> {
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        if let Some(endpoint) = state.capture_endpoints.get_mut(endpoint_id) {
            endpoint.physical_blocked = blocked;
            endpoint.is_capture_allowed = endpoint_is_capture_allowed(
                endpoint.policy_blocked,
                blocked,
                endpoint.physical_gate_applicability,
            );
        }
        let mut records = Vec::new();
        if blocked != Some(false) {
            records.extend(revoke_capture_endpoint(
                &mut state,
                &*self.backend,
                endpoint_id,
                now,
            ));
        }
        state.revision += 1;
        records
    }

    pub fn install_physical_gate(&self, runtime: Arc<PhysicalGateRuntime>) {
        let max_age_ns = runtime.max_age_ns();
        *self.physical_gate.lock().unwrap() = Some(runtime);
        let mut state = self.state.lock().unwrap();
        state.physical_gate_enabled = true;
        state.gate_max_age_ns = max_age_ns;
        for endpoint in state.capture_endpoints.values_mut() {
            endpoint.physical_blocked = None;
            endpoint.physical_gate_applicability = Some(PhysicalGateApplicability::Unknown);
            endpoint.is_capture_allowed = false;
        }
    }

    pub fn physical_gate_runtime(&self) -> Option<Arc<PhysicalGateRuntime>> {
        self.physical_gate.lock().unwrap().clone()
    }

    pub fn admit_physical_gate_for_group<F>(
        &self,
        raw: &GraphSnapshot,
        group_generation: &str,
        reader: F,
    ) -> bool
    where
        F: FnMut() -> Result<GraphSnapshot, GateError>,
    {
        let epoch_before = self
            .state
            .try_lock()
            .map(|state| state.graph_source_epoch)
            .ok();
        self.admit_physical_gate_for_group_with_epoch(raw, group_generation, reader, epoch_before)
    }

    pub fn admit_physical_gate_for_group_with_epoch<F>(
        &self,
        raw: &GraphSnapshot,
        group_generation: &str,
        reader: F,
        epoch_before: Option<u64>,
    ) -> bool
    where
        F: FnMut() -> Result<GraphSnapshot, GateError>,
    {
        let Some(runtime) = self.physical_gate_runtime() else {
            return false;
        };
        // Revoke any pending token as soon as a newer actual graph is observed,
        // before waiting for the publication lock held by an in-flight
        // admission. This is the graph-side synchronous invalidation boundary.
        runtime.observe_external_graph(raw, self.clock.now_ns());
        let _publication = self.publication_lock.lock().unwrap();
        let mut reader = reader;
        let now = self.clock.now_ns();
        let admission_before = match self.verify_supervisor_for_publication(group_generation) {
            Ok(value) => value,
            Err(error) => {
                let detail = error.detail.unwrap_or(error.code);
                runtime.abort_pending_admission(&detail);
                self.handle_admission_failure(&runtime, raw, &detail, now);
                return false;
            }
        };
        if runtime.admitted().is_some() {
            let poll = runtime.poll(0);
            self.apply_gate_poll(&poll);
        }
        if let Some(admitted) = runtime.admitted() {
            if admitted.group_generation != group_generation {
                runtime.abort_pending_admission("group_changed_before_candidate");
                let mut state = self.state.lock().unwrap();
                state.apply_gate_loss("group_changed_before_candidate", now);
            } else if admitted.raw_graph_fingerprint != raw_graph_fingerprint(raw) {
                let affected = affected_capture_endpoints(&admitted, raw);
                if !affected.is_empty() {
                    runtime.invalidate_endpoints(&affected, "graph_changed_before_candidate", now);
                    let mut state = self.state.lock().unwrap();
                    state.apply_gate_loss_for(&affected, "graph_changed_before_candidate", now);
                }
            }
        }
        let admitted = match runtime.admit_with_reader(&mut reader, group_generation) {
            Ok(admitted) => admitted,
            Err(error) => {
                self.handle_candidate_rejection(&runtime, raw, &error.detail, now);
                return false;
            }
        };
        let admission_after = match self.verify_supervisor_for_publication(group_generation) {
            Ok(value) => value,
            Err(error) => {
                let detail = error.detail.unwrap_or(error.code);
                runtime.abort_pending_admission(&detail);
                self.handle_admission_failure(&runtime, raw, &detail, now);
                return false;
            }
        };
        if admission_before != admission_after {
            runtime.abort_pending_admission("supervisor_admission_changed_before_publication");
            self.handle_admission_failure(
                &runtime,
                raw,
                "supervisor_admission_changed_before_publication",
                now,
            );
            return false;
        }
        if self.supervisor_client().is_some()
            && (!self.effects.admission_open()
                || self.state.lock().unwrap().admission_quarantine.is_some())
        {
            runtime.abort_pending_admission("admission_not_verified_for_publication");
            self.handle_admission_failure(
                &runtime,
                raw,
                "admission_not_verified_for_publication",
                now,
            );
            return false;
        }
        // External readback and subscription preparation run without holding
        // the seal commit gate or the shared State lock so an emergency seal
        // can always go first.
        let (verified_raw, pending) = match runtime.prepare_admission_for_publication(
            &admitted,
            &mut reader,
            group_generation,
        ) {
            Ok(value) => value,
            Err(error) => {
                self.handle_candidate_rejection(&runtime, raw, &error.detail, now);
                return false;
            }
        };
        // Preparing the State transition can stop old streams and block.
        // Run it before the final external confirmation so any graph, grant
        // or binding change while it is blocked invalidates the candidate.
        let (prepared, prepared_revision, prepared_epoch) = {
            let mut state = self.state.lock().unwrap();
            let expected_epoch = epoch_before.unwrap_or(state.graph_source_epoch);
            if state.graph_source_epoch != expected_epoch {
                drop(state);
                runtime.abort_pending_admission("graph_source_epoch_changed");
                self.handle_admission_failure(&runtime, raw, "graph_source_epoch_changed", now);
                return false;
            }
            if self.supervisor_client().is_some()
                && (state.supervisor_group.as_deref() != Some(group_generation)
                    || !self.effects.admission_open()
                    || state.admission_quarantine.is_some())
            {
                drop(state);
                runtime.abort_pending_admission("admission_not_verified_for_publication");
                self.handle_admission_failure(
                    &runtime,
                    raw,
                    "admission_not_verified_for_publication",
                    now,
                );
                return false;
            }
            let prepared = state.prepare_admitted_gate(&verified_raw, &pending, now);
            (prepared, state.revision, state.graph_source_epoch)
        };
        let confirmation = match runtime.confirm_admission_for_publication(
            &pending,
            &mut reader,
            group_generation,
        ) {
            Ok((_, confirmation)) => confirmation,
            Err(error) => {
                self.handle_candidate_rejection(&runtime, raw, &error.detail, now);
                return false;
            }
        };
        // Short, I/O-free publication point: consume the fresh external
        // confirmation token and swap State under the commit gate. A local
        // State revision drift is only a candidate mismatch; losing the graph
        // epoch, group generation or supervisor admission is a real gate loss.
        let mut state = self.state.lock().unwrap();
        let revision_changed = state.revision != prepared_revision;
        let epoch_changed = state.graph_source_epoch != prepared_epoch;
        let supervisor_lost = self.supervisor_client().is_some()
            && (state.supervisor_group.as_deref() != Some(group_generation)
                || !self.effects.admission_open()
                || state.admission_quarantine.is_some());
        if epoch_changed || supervisor_lost {
            drop(state);
            let reason = if epoch_changed {
                "graph_source_epoch_changed"
            } else {
                "admission_not_verified_for_publication"
            };
            runtime.abort_pending_admission(reason);
            self.handle_admission_failure(&runtime, raw, reason, now);
            return false;
        }
        if revision_changed {
            drop(state);
            runtime.drop_pending_admission("state_changed_before_publication");
            self.handle_candidate_rejection(&runtime, raw, "state_changed_before_publication", now);
            return false;
        }
        let commit_guard = self.effects.gate.lock().unwrap();
        if commit_guard.sealed || !commit_guard.admission_open {
            drop(commit_guard);
            drop(state);
            runtime.abort_pending_admission("admission_sealed_before_publication");
            self.handle_admission_failure(
                &runtime,
                raw,
                "admission_sealed_before_publication",
                now,
            );
            return false;
        }
        if let Err(error) =
            runtime.publish_pending_admission(&pending, &confirmation, self.clock.now_ns())
        {
            drop(commit_guard);
            drop(state);
            self.handle_candidate_rejection(&runtime, raw, &error.detail, now);
            return false;
        }
        let _ = state.commit_admitted_gate(prepared);
        drop(commit_guard);
        true
    }

    fn verify_supervisor_for_publication(
        &self,
        group_generation: &str,
    ) -> Result<Option<AdmissionBinding>, ProtocolError> {
        if self.supervisor_client().is_none() {
            if let Some(runtime) = self.physical_gate_runtime() {
                runtime.set_admission_binding(None);
            }
            return Ok(None);
        }
        let outcome = self.refresh_admission();
        match outcome {
            AdmissionOutcome::Verified {
                group,
                supervisor,
                members,
                devices,
                connections,
                observed_at_ns,
                previous_group,
                ..
            } if group == group_generation && observed_at_ns > 0 => {
                let binding = AdmissionBinding {
                    group_generation: group,
                    supervisor,
                    observed_at_ns,
                    previous_group,
                    members,
                    devices,
                    connections,
                    registrar: None,
                    authority: None,
                };
                if let Some(runtime) = self.physical_gate_runtime() {
                    let boot = self
                        .supervisor_client()
                        .map(|client| client.boot_id().to_string())
                        .unwrap_or_default();
                    match runtime.bind_admission_members(binding, &boot) {
                        Ok(bound) => return Ok(Some(bound)),
                        Err(error) => {
                            runtime.set_admission_binding(None);
                            return Err(ProtocolError::with_detail(
                                ERR_AUTHORITY_UNAVAILABLE,
                                format!(
                                    "supervisor admission members are unavailable for this admission: {}",
                                    error.detail
                                ),
                            ));
                        }
                    }
                }
                Ok(Some(binding))
            }
            _ => {
                if let Some(runtime) = self.physical_gate_runtime() {
                    runtime.set_admission_binding(None);
                }
                Err(ProtocolError::with_detail(
                    ERR_AUTHORITY_UNAVAILABLE,
                    "supervisor admission is not verified for the candidate group",
                ))
            }
        }
    }

    fn handle_admission_failure(
        &self,
        _runtime: &PhysicalGateRuntime,
        raw: &GraphSnapshot,
        detail: &str,
        now: u64,
    ) {
        let mut state = self.state.lock().unwrap();
        if state.graph_is_empty() {
            state.apply_unadmitted_graph(raw, detail, now);
        } else {
            state.apply_gate_loss(detail, now);
        }
    }

    fn handle_candidate_rejection(
        &self,
        runtime: &PhysicalGateRuntime,
        raw: &GraphSnapshot,
        detail: &str,
        now: u64,
    ) {
        if let Some(admitted) = runtime.admitted() {
            let poll = GatePoll {
                statuses: admitted.statuses.clone(),
                lost_endpoints: Vec::new(),
                admission_lost: None,
            };
            let _ = self.apply_gate_poll(&poll);
            return;
        }
        let mut state = self.state.lock().unwrap();
        if state.graph_is_empty() {
            state.apply_unadmitted_graph(raw, detail, now);
        } else {
            state.apply_gate_loss(detail, now);
        }
    }

    pub fn admit_physical_gate_with_raw(
        &self,
        raw: &GraphSnapshot,
        group_generation: &str,
    ) -> bool {
        let raw_copy = raw.clone();
        self.admit_physical_gate_for_group(raw, group_generation, move || Ok(raw_copy.clone()))
    }

    pub fn admit_physical_gate(&self, raw: &GraphSnapshot) -> bool {
        let group = {
            let state = self.state.lock().unwrap();
            if state.supervisor_configured
                && self.effects.admission_open()
                && state.admission_quarantine.is_none()
            {
                state.supervisor_group.clone()
            } else {
                None
            }
        };
        let Some(group) = group else {
            let now = self.clock.now_ns();
            let mut state = self.state.lock().unwrap();
            state.apply_gate_loss("verified_group_unavailable", now);
            return false;
        };
        let epoch_before = self
            .state
            .try_lock()
            .map(|state| state.graph_source_epoch)
            .ok();
        let backend = self.backend.clone();
        self.admit_physical_gate_for_group_with_epoch(
            raw,
            &group,
            move || {
                backend
                    .read_graph_until(Instant::now() + GRAPH_REFRESH_WINDOW)
                    .map_err(|error| GateError::unavailable(error.detail))
            },
            epoch_before,
        )
    }

    pub fn apply_gate_poll(&self, poll: &GatePoll) -> Vec<RevocationReadback> {
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        state.apply_gate_poll(poll, now)
    }

    pub fn poll_physical_gate(&self) -> Vec<RevocationReadback> {
        let _publication = self.publication_lock.lock().unwrap();
        let Some(runtime) = self.physical_gate_runtime() else {
            return Vec::new();
        };
        let poll = runtime.poll(0);
        self.apply_gate_poll(&poll)
    }

    pub fn set_backend_online(&self, online: bool) {
        self.state.lock().unwrap().backend_online = online;
    }

    pub fn set_monitor_audience(
        &self,
        endpoint_id: &str,
        audience: &str,
    ) -> Vec<RevocationReadback> {
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        let mut records = Vec::new();
        if let Some(endpoint) = state.monitor_endpoints.get_mut(endpoint_id) {
            if endpoint.audience != audience {
                endpoint.audience = audience.to_string();
                let monitor_streams = state
                    .streams
                    .values()
                    .filter(|stream| {
                        stream.category == StreamCategory::Monitor
                            && stream.endpoint.as_ref().map(|item| item.id.as_str())
                                == Some(endpoint_id)
                            && stream.state != StreamState::Stopped
                    })
                    .map(|stream| stream.reference.id.clone())
                    .collect::<Vec<_>>();
                let backend = state.backend.clone();
                for stream_id in monitor_streams {
                    if let Some(record) =
                        close_stream_internal(&mut state, &*backend, &stream_id, now, None, false)
                    {
                        records.push(record);
                    }
                    if let Some(stream) = state.streams.get_mut(&stream_id) {
                        stream.state = StreamState::Suspended;
                        stream.open_lease = None;
                    }
                }
                state.revision += 1;
            }
        }
        records
    }

    pub fn grant_stream_level_consumer(&self, stream_ref: &Ref, connection_id: u64) -> bool {
        let mut state = self.state.lock().unwrap();
        if let Some(stream) = state.streams.get_mut(&stream_ref.id) {
            if stream.reference.generation == stream_ref.generation {
                stream.level_grants.push(connection_id);
                return true;
            }
        }
        false
    }

    pub fn install_binding(
        &self,
        seat: Ref,
        resource: Ref,
        mode: BindingMode,
    ) -> Result<Binding, ProtocolError> {
        let mut state = self.state.lock().unwrap();
        let kind = match mode {
            BindingMode::ExclusiveCard => "audio_card",
            BindingMode::SharedEndpoint => "playback_endpoint",
            BindingMode::StreamRoute => {
                if !matches!(
                    resource.kind.as_str(),
                    "playback_endpoint" | "capture_endpoint" | "monitor_endpoint"
                ) {
                    return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
                }
                resource.kind.as_str()
            }
        };
        if resource.kind != kind {
            return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
        }
        let live_generation = match resource.kind.as_str() {
            "audio_card" => state
                .cards
                .get(&resource.id)
                .map(|item| &item.reference.generation),
            "playback_endpoint" => state
                .playback_endpoints
                .get(&resource.id)
                .map(|item| &item.reference.generation),
            "capture_endpoint" => state
                .capture_endpoints
                .get(&resource.id)
                .map(|item| &item.reference.generation),
            "monitor_endpoint" => state
                .monitor_endpoints
                .get(&resource.id)
                .map(|item| &item.reference.generation),
            _ => None,
        };
        let Some(live_generation) = live_generation else {
            return Err(ProtocolError::new(ERR_NOT_AVAILABLE));
        };
        if live_generation != &resource.generation {
            return Err(ProtocolError::new(ERR_STALE_GENERATION));
        }
        if mode == BindingMode::ExclusiveCard {
            let conflict = state.bindings.values().any(|binding| {
                binding.mode == BindingMode::ExclusiveCard
                    && binding.state == BindingState::Active
                    && binding.resource.id == resource.id
                    && binding.seat.as_ref() != Some(&seat)
            });
            if conflict {
                return Err(ProtocolError::new(ERR_CONFLICT));
            }
        }
        let binding = Binding {
            reference: Ref::new("binding", &reference_id(), &reference_id()),
            seat: Some(seat),
            resource,
            mode,
            state: BindingState::Active,
            audience_revision: 1,
        };
        state
            .bindings
            .insert(binding.reference.id.clone(), binding.clone());
        state.revision += 1;
        Ok(binding)
    }

    pub fn revoke_binding(&self, binding: &Ref) -> Result<Binding, ProtocolError> {
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        let current = state
            .bindings
            .get_mut(&binding.id)
            .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
        if current.reference.generation != binding.generation {
            return Err(ProtocolError::new(ERR_STALE_GENERATION));
        }
        current.state = BindingState::Retired;
        current.audience_revision += 1;
        let binding_id = binding.id.clone();
        for lease in state.leases.values_mut() {
            if lease.binding.as_ref().map(|bound| bound.id.as_str()) == Some(binding_id.as_str()) {
                lease.state = LeaseState::Revoked;
            }
        }
        let stream_ids = state
            .streams
            .iter()
            .filter(|(_, stream)| {
                stream
                    .endpoint_binding
                    .as_ref()
                    .map(|bound| bound.id.as_str())
                    == Some(binding_id.as_str())
                    && stream.state != StreamState::Stopped
            })
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>();
        for stream_id in stream_ids {
            let backend = state.backend.clone();
            close_stream_internal(&mut state, &*backend, &stream_id, now, None, false);
            if let Some(stream) = state.streams.get_mut(&stream_id) {
                stream.state = StreamState::Suspended;
                stream.open_lease = None;
            }
        }
        state.revision += 1;
        Ok(state.bindings.get(&binding.id).cloned().unwrap())
    }

    pub fn negotiate(&self, major: u16) -> Result<NegotiateResult, ProtocolError> {
        if major != PROTOCOL_MAJOR {
            return Err(ProtocolError::with_detail(
                ERR_PROTOCOL_MISMATCH,
                "supported_majors=[1]",
            ));
        }
        Ok(NegotiateResult::current(self.authority_generation()))
    }

    pub fn read(&self, conn_id: u64, filter: Option<&Ref>) -> Result<Readback, ProtocolError> {
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        expire_leases(&mut state, now);
        self.admission_gate()?;
        let gate_now = self.gate_now_ns().ok();
        let conn = state
            .connections
            .get(&conn_id)
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_UNAUTHENTICATED))?;
        let Some(context) = conn.context.as_ref() else {
            return Ok(Readback::empty(state.revision, now));
        };
        ensure_session_routes(&mut state, context);
        let readback = build_readback(&state, &conn, now, gate_now, filter)?;
        Ok(readback)
    }

    pub fn subscribe(
        &self,
        conn_id: u64,
        cursor: Option<&str>,
    ) -> Result<(SubscriptionRecord, Readback), ProtocolError> {
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        expire_leases(&mut state, now);
        self.admission_gate()?;
        let gate_now = self.gate_now_ns().ok();
        let conn = state
            .connections
            .get(&conn_id)
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_UNAUTHENTICATED))?;
        if let Some(token) = cursor {
            let record = state
                .subscriptions
                .values()
                .find(|item| item.cursor == token && item.connection_id == conn_id)
                .cloned();
            match record {
                Some(record) if record.revision == state.revision => {
                    let readback = build_readback(&state, &conn, now, gate_now, None)?;
                    return Ok((record, readback));
                }
                Some(_) => return Err(ProtocolError::new(ERR_RESYNC_REQUIRED)),
                None => return Err(ProtocolError::new(ERR_RESYNC_REQUIRED)),
            }
        }
        let id = reference_id();
        let cursor = format!(
            "v1:{}:{}:{}",
            conn_id, state.authority_generation, state.revision
        );
        let record = SubscriptionRecord {
            id: id.clone(),
            connection_id: conn_id,
            revision: state.revision,
            cursor: cursor.clone(),
        };
        state.subscriptions.insert(id, record.clone());
        let readback = build_readback(&state, &conn, now, gate_now, None)?;
        Ok((record, readback))
    }

    pub fn reserve_request_id(&self, conn_id: u64) -> Result<String, ProtocolError> {
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        if !state.connections.contains_key(&conn_id) {
            return Err(ProtocolError::new(ERR_UNAUTHENTICATED));
        }
        let request_id = random_hex(16);
        let generation = state.authority_generation.clone();
        state.requests_issued.insert(
            request_id.clone(),
            IssuedRequest {
                connection_id: conn_id,
                authority_generation: generation,
                expires_at_ns: now + REQUEST_ID_TTL_NS,
                used: false,
            },
        );
        Ok(request_id)
    }

    pub fn acquire(
        &self,
        conn_id: u64,
        params: AcquireParams,
    ) -> Result<AcquireResult, ProtocolError> {
        if action_requires_admission(&params.action) {
            self.require_fresh_admission()?;
        }
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        self.sync_pending_diagnostics(&mut state);
        expire_leases(&mut state, now);
        let conn = state
            .connections
            .get(&conn_id)
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_UNAUTHENTICATED))?;
        if !self.liveness.is_alive(&conn.peer.process()) {
            return Err(ProtocolError::new(ERR_UNAUTHENTICATED));
        }
        let context = conn
            .context
            .clone()
            .ok_or_else(|| ProtocolError::new(ERR_UNAUTHENTICATED))?;
        if params.context != context {
            return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
        }
        if state.locked_logins.contains(&context.login.id) {
            return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
        }
        let ttl_ms = params.ttl_ms.unwrap_or(MAX_TTL_MS);
        if ttl_ms == 0 || ttl_ms > MAX_TTL_MS {
            return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
        }
        if !is_known_action(&params.action) {
            return Err(ProtocolError::new(ERR_UNSUPPORTED));
        }
        validate_acquire_shape(&params)?;
        let mut bound_role: Option<RoleInstance> = None;
        let mut expires_bound = None;
        let system_action = SYSTEM_ACTIONS.contains(&params.action.as_str());
        match params.action.as_str() {
            "create_stream" => {
                if params.binding.is_some() || params.intent.is_some() {
                    return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
                }
                if context.attachment_generation.is_none() {
                    return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
                }
                if state.locked_logins.contains(&context.login.id) {
                    return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
                }
                check_domain_target(&state, &conn, &params.target)?;
            }
            "authorize_route_endpoint" => {
                if !matches!(
                    params.target.kind.as_str(),
                    "playback_endpoint" | "capture_endpoint" | "monitor_endpoint"
                ) {
                    return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
                }
                let binding = params
                    .binding
                    .as_ref()
                    .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
                if !target_visible(&state, &conn, &params.target, "authorize_route_endpoint")? {
                    return Err(ProtocolError::new(ERR_NOT_AVAILABLE));
                }
                check_binding_usable(&state, &conn, binding, &params.target, "route")?;
            }
            "route" => {
                let stream = stream_for_conn(&state, &conn, &params.target)?;
                if !matches!(
                    stream.state,
                    StreamState::Created | StreamState::Routed | StreamState::Suspended
                ) {
                    return Err(ProtocolError::new(ERR_CONFLICT));
                }
                let binding = params
                    .binding
                    .as_ref()
                    .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
                let binding_view = check_binding_ready(&state, &conn, binding)?;
                if binding_view.mode == BindingMode::SharedEndpoint
                    && stream.category != StreamCategory::Playback
                {
                    return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
                }
            }
            action if is_open_action(action) => {
                if !state.backend_online {
                    return Err(ProtocolError::new(ERR_AUTHORITY_UNAVAILABLE));
                }
                let category =
                    open_category(action).ok_or_else(|| ProtocolError::new(ERR_UNSUPPORTED))?;
                let stream = stream_for_conn(&state, &conn, &params.target)?;
                if state.quarantined_streams.contains(&stream.reference.id) {
                    return Err(ProtocolError::new(ERR_CONFLICT));
                }
                if stream.category != category {
                    return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
                }
                if stream.state != StreamState::Routed {
                    return Err(ProtocolError::new(ERR_CONFLICT));
                }
                let binding = params
                    .binding
                    .as_ref()
                    .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
                if stream.endpoint_binding.as_ref() != Some(binding) {
                    return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
                }
                let endpoint = stream
                    .endpoint
                    .as_ref()
                    .ok_or_else(|| ProtocolError::new(ERR_NOT_READY))?;
                check_binding_usable(&state, &conn, binding, endpoint, action)?;
                if !find_endpoint(&state, endpoint)?.is_available {
                    return Err(ProtocolError::new(ERR_NOT_AVAILABLE));
                }
                if category != StreamCategory::Playback
                    && state
                        .reservations
                        .get(&(category.as_str().to_string(), endpoint.id.clone()))
                        .map(|owner| owner != &stream.reference.id)
                        .unwrap_or(false)
                {
                    return Err(ProtocolError::new(ERR_CONFLICT));
                }
            }
            "renew_media" => {
                let stream = stream_for_conn(&state, &conn, &params.target)?;
                if stream.state != StreamState::Active {
                    return Err(ProtocolError::new(ERR_NOT_READY));
                }
                let binding = params
                    .binding
                    .as_ref()
                    .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
                if stream.endpoint_binding.as_ref() != Some(binding) {
                    return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
                }
            }
            "set_session_route" => {
                if !state.backend_online {
                    return Err(ProtocolError::new(ERR_AUTHORITY_UNAVAILABLE));
                }
                let role = require_role(
                    &state,
                    &conn,
                    &context,
                    &[ROLE_SHELL, ROLE_SETTINGS],
                    now,
                    &self.liveness,
                )?;
                bound_role = Some(role.clone());
                check_session_route_target(&state, &conn, &params)?;
                expires_bound = Some(role.expires_at_ns);
            }
            "set_stream_level" => {
                let stream = stream_for_level_conn(&state, &conn, &params.target)?;
                if stream.endpoint.is_none() {
                    return Err(ProtocolError::new(ERR_NOT_READY));
                }
                let binding = params
                    .binding
                    .as_ref()
                    .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
                if stream.endpoint_binding.as_ref() != Some(binding) {
                    return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
                }
                check_binding_usable(
                    &state,
                    &conn,
                    binding,
                    stream.endpoint.as_ref().unwrap(),
                    "set_stream_level",
                )?;
            }
            "stop_media" | "close_stream" => {
                stream_for_conn(&state, &conn, &params.target)?;
            }
            action if system_action => {
                if !state.backend_online {
                    return Err(ProtocolError::new(ERR_AUTHORITY_UNAVAILABLE));
                }
                if params.binding.is_some() {
                    return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
                }
                let role = require_role(
                    &state,
                    &conn,
                    &context,
                    &[ROLE_SHELL, ROLE_SETTINGS],
                    now,
                    &self.liveness,
                )?;
                let intent = params
                    .intent
                    .as_ref()
                    .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
                let permit =
                    check_system_permit(&state, &conn, action, &params.target, intent, now)?;
                if role.uid != conn.peer.uid || role.process != conn.peer.process() {
                    return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
                }
                check_system_target(&state, &conn, action, &params.target, intent, now)?;
                bound_role = Some(role.clone());
                expires_bound = Some(permit.expires_at_ns);
            }
            _ => return Err(ProtocolError::new(ERR_UNSUPPORTED)),
        };
        let mut expires_at_ns = now + (ttl_ms as u64) * 1_000_000;
        if let Some(limit) = expires_bound {
            expires_at_ns = expires_at_ns.min(limit);
        }
        if expires_at_ns <= now {
            return Err(ProtocolError::new(ERR_EXPIRED));
        }
        let gate_id = reference_id();
        state.gate_epochs.insert(gate_id.clone(), 1);
        let lease_ref = Ref::new("lease", &reference_id(), &reference_id());
        let lease = Lease {
            reference: lease_ref.clone(),
            connection_id: conn_id,
            role_instance: bound_role.map(|role| role.reference),
            binding: params.binding.clone(),
            target: params.target.clone(),
            action: params.action.clone(),
            capability: capability(),
            gate_id: gate_id.clone(),
            revocation_epoch: 1,
            issued_at_ns: now,
            expires_at_ns,
            state: LeaseState::Issued,
            intent: params.intent.clone(),
            origin_connection_id: None,
            origin_uid: None,
            origin_process: None,
            origin_context: None,
            delegate: None,
            delegated_request_id: None,
        };
        let result = AcquireResult {
            lease: lease_ref,
            capability: lease.capability.clone(),
            expires_at_ns,
            gate_id,
            revocation_epoch: 1,
        };
        self.insert_lease_if_open(&mut state, lease)?;
        Ok(result)
    }

    pub fn execute(&self, conn_id: u64, params: ExecuteParams) -> Result<Json, ProtocolError> {
        if action_requires_admission(&params.action) {
            self.require_fresh_admission()?;
        }
        let now = self.clock.now_ns();
        let gate_now = || self.gate_now_ns().ok();
        let refresh_gate = || self.physical_gate_runtime().map(|runtime| runtime.poll(0));
        let mut state = self.state.lock().unwrap();
        self.sync_pending_diagnostics(&mut state);
        expire_leases(&mut state, now);
        let conn = state
            .connections
            .get(&conn_id)
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_UNAUTHENTICATED))?;
        if !self.liveness.is_alive(&conn.peer.process()) {
            return Err(ProtocolError::new(ERR_UNAUTHENTICATED));
        }
        if !is_known_action(&params.action) {
            return Err(ProtocolError::new(ERR_UNSUPPORTED));
        }
        validate_execute_shape(&params)?;

        // C-R2-L order 3: request ID before target permission/generation checks.
        let fingerprint = execute_fingerprint(&params);
        if let Some(record) = state.request_results.get(&params.meta.request_id).cloned() {
            if record.connection_id != conn_id || now >= record.expires_at_ns {
                return Err(ProtocolError::new(ERR_REQUEST_EXPIRED));
            }
            if record.params_fingerprint != fingerprint {
                return Err(ProtocolError::new(ERR_CONFLICT));
            }
            return Ok(record.result);
        }
        let generation = state.authority_generation.clone();
        let issued = state
            .requests_issued
            .get(&params.meta.request_id)
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_REQUEST_EXPIRED))?;
        if issued.authority_generation != generation
            || issued.connection_id != conn_id
            || now >= issued.expires_at_ns
            || issued.used
        {
            return Err(ProtocolError::new(ERR_REQUEST_EXPIRED));
        }
        if let Some(issued) = state.requests_issued.get_mut(&params.meta.request_id) {
            issued.used = true;
        }
        let generation = state.authority_generation.clone();
        let lease_before = state.leases.get(&params.lease.id).cloned();
        if let Some(lease) = lease_before.as_ref() {
            if let Some(delegated_id) = lease.delegated_request_id.as_ref() {
                if let Some(record) = state.route_requests.get_mut(delegated_id) {
                    match record.executed_request_id.as_deref() {
                        Some(existing) if existing != params.meta.request_id => {
                            return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
                        }
                        Some(_) => {}
                        None => record.executed_request_id = Some(params.meta.request_id.clone()),
                    }
                }
            }
        }
        if action_requires_admission(&params.action) {
            if let Err(error) = self.commit_gate() {
                if let Some(lease) = lease_before.as_ref() {
                    update_delegated_receipt(&mut state, lease, Err(&error));
                }
                let rejected = json!({
                    "status": "rejected",
                    "error": {"code": error.code, "detail": error.detail},
                });
                let response_generation = state.authority_generation.clone();
                state.request_results.insert(
                    params.meta.request_id.clone(),
                    RequestRecord {
                        request_id: params.meta.request_id.clone(),
                        connection_id: conn_id,
                        authority_generation: response_generation,
                        params_fingerprint: fingerprint,
                        result: rejected,
                        created_at_ns: now,
                        expires_at_ns: now + RESULT_RETENTION_NS,
                    },
                );
                return Err(error);
            }
        }
        let mut undo = None;
        let outcome = execute_action(
            &mut state,
            &*self.backend,
            &self.liveness,
            &conn,
            &params,
            &generation,
            now,
            &gate_now,
            &refresh_gate,
            &mut undo,
        );
        let outcome = match outcome {
            Ok(value) if action_requires_admission(&params.action) => {
                if is_open_action(&params.action) {
                    let offer_id = value.get("media_offer").and_then(Json::as_str);
                    if let Some(offer) =
                        offer_id.and_then(|offer_id| state.media_offers.get(offer_id).cloned())
                    {
                        undo = Some(ActionUndo::OpenOffer(offer));
                    }
                }
                match self.commit_gate() {
                    Ok(()) => Ok(value),
                    Err(error) => match withdraw_action(&mut state, undo.take(), now) {
                        Ok(()) => Err(error),
                        Err(withdraw) => Err(ProtocolError::with_detail(
                            &error.code,
                            format!(
                                "{}; graph write withdrawal failed: {}",
                                error.detail.unwrap_or_default(),
                                withdraw.detail.unwrap_or_default()
                            ),
                        )),
                    },
                }
            }
            other => other,
        };
        let result = match outcome {
            Ok(value) => value,
            Err(error) => {
                if let Some(lease) = lease_before.as_ref() {
                    update_delegated_receipt(&mut state, lease, Err(&error));
                }
                let rejected = json!({
                    "status": "rejected",
                    "error": {"code": error.code, "detail": error.detail},
                });
                let response_generation = state.authority_generation.clone();
                state.request_results.insert(
                    params.meta.request_id.clone(),
                    RequestRecord {
                        request_id: params.meta.request_id.clone(),
                        connection_id: conn_id,
                        authority_generation: response_generation,
                        params_fingerprint: fingerprint,
                        result: rejected,
                        created_at_ns: now,
                        expires_at_ns: now + RESULT_RETENTION_NS,
                    },
                );
                return Err(error);
            }
        };
        if let Some(lease) = lease_before.as_ref() {
            update_delegated_receipt(&mut state, lease, Ok(&result));
        }
        if !is_open_action(&params.action) {
            if let Some(lease_mut) = state.leases.get_mut(&params.lease.id) {
                if lease_mut.state == LeaseState::Issued {
                    lease_mut.state = LeaseState::Effective;
                }
            }
        }
        let response_generation = state.authority_generation.clone();
        state.request_results.insert(
            params.meta.request_id.clone(),
            RequestRecord {
                request_id: params.meta.request_id.clone(),
                connection_id: conn_id,
                authority_generation: response_generation,
                params_fingerprint: fingerprint,
                result: result.clone(),
                created_at_ns: now,
                expires_at_ns: now + RESULT_RETENTION_NS,
            },
        );
        state.revision += 1;
        Ok(result)
    }

    pub fn release(&self, conn_id: u64, params: ReleaseParams) -> Result<Json, ProtocolError> {
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        expire_leases(&mut state, now);
        let _conn = state
            .connections
            .get(&conn_id)
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_UNAUTHENTICATED))?;
        let lease_snapshot = state
            .leases
            .get(&params.lease.id)
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
        if lease_snapshot.reference.generation != params.lease.generation {
            return Err(ProtocolError::new(ERR_STALE_GENERATION));
        }
        if lease_snapshot.connection_id != conn_id || lease_snapshot.capability != params.capability
        {
            return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
        }
        let already = lease_snapshot.state == LeaseState::Revoked;
        if matches!(
            lease_snapshot.state,
            LeaseState::Issued | LeaseState::Effective
        ) {
            if let Some(lease) = state.leases.get_mut(&params.lease.id) {
                lease.state = LeaseState::Revoked;
            }
            let epoch = state
                .gate_epochs
                .entry(lease_snapshot.gate_id.clone())
                .or_insert(1);
            *epoch += 1;
            if is_media_lease_action(&lease_snapshot.action) {
                let stream_id = lease_snapshot.target.id.clone();
                close_stream_media(&mut state, &*self.backend, &stream_id, now);
            }
            state.revision += 1;
        }
        Ok(json!({
            "lease": params.lease,
            "state": "revoked",
            "already_revoked": already,
        }))
    }

    pub fn create_stream(
        &self,
        conn_id: u64,
        target_domain: Ref,
        category: StreamCategory,
    ) -> Result<Json, ProtocolError> {
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        self.sync_pending_diagnostics(&mut state);
        expire_leases(&mut state, now);
        let conn = state
            .connections
            .get(&conn_id)
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_UNAUTHENTICATED))?;
        let context = conn
            .context
            .clone()
            .ok_or_else(|| ProtocolError::new(ERR_UNAUTHENTICATED))?;
        if target_domain.kind != "domain" {
            return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
        }
        if target_domain.id != context.domain.id
            || target_domain.generation != context.domain.generation
        {
            return Err(ProtocolError::new(ERR_STALE_GENERATION));
        }
        if state.locked_logins.contains(&context.login.id) {
            return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
        }
        let reference = Ref::new("audio_stream", &reference_id(), &reference_id());
        let stream = AudioStream {
            reference: reference.clone(),
            creator_uid: conn.peer.uid,
            creator_process: conn.peer.process(),
            creator_connection: conn_id,
            level_grants: Vec::new(),
            context: context.clone(),
            category,
            state: StreamState::Created,
            endpoint: None,
            endpoint_binding: None,
            follow_route: None,
            level: StreamLevel::default(),
            open_lease: None,
        };
        state.streams.insert(reference.id.clone(), stream);
        state.revision += 1;
        Ok(json!({
            "stream": reference,
            "category": category.as_str(),
            "state": "created",
            "endpoint": null,
        }))
    }

    pub fn route(&self, conn_id: u64, params: RouteParams) -> Result<Json, ProtocolError> {
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        self.sync_pending_diagnostics(&mut state);
        expire_leases(&mut state, now);
        let conn = state
            .connections
            .get(&conn_id)
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_UNAUTHENTICATED))?;
        let context = conn
            .context
            .clone()
            .ok_or_else(|| ProtocolError::new(ERR_UNAUTHENTICATED))?;
        let stream = stream_for_conn(&state, &conn, &params.target)?.clone();
        if !matches!(
            stream.state,
            StreamState::Created | StreamState::Routed | StreamState::Suspended
        ) {
            return Err(ProtocolError::new(ERR_CONFLICT));
        }
        let endpoint = endpoint_ref_for_stream(&state, &params.endpoint, stream.category)?;
        if !target_visible(&state, &conn, &endpoint, "route")? {
            return Err(ProtocolError::new(ERR_NOT_AVAILABLE));
        }
        let binding = check_binding_usable(&state, &conn, &params.binding, &endpoint, "route")?;
        if binding.mode == BindingMode::SharedEndpoint
            && stream.category != StreamCategory::Playback
        {
            return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
        }
        check_card_exclusivity(&state, &conn, &endpoint)?;
        if let Some(follow) = &params.follow_route {
            if stream.category == StreamCategory::Monitor {
                return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
            }
            let route = state
                .session_routes
                .get(&follow.id)
                .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
            if route.reference.generation != follow.generation {
                return Err(ProtocolError::new(ERR_STALE_GENERATION));
            }
            if route.context.login.id != context.login.id
                || route.context.attachment_generation != context.attachment_generation
                || route.direction.as_str() != stream.category.as_str()
            {
                return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
            }
            match &route.endpoint {
                None => return Err(ProtocolError::new(ERR_NOT_READY)),
                Some(resolved) if resolved != &endpoint => {
                    return Err(ProtocolError::new(ERR_CONFLICT))
                }
                Some(_) => {}
            }
        }
        let endpoint_lease = state
            .leases
            .get(&params.endpoint_lease.id)
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
        if endpoint_lease.reference.generation != params.endpoint_lease.generation
            || endpoint_lease.action != "authorize_route_endpoint"
            || endpoint_lease.connection_id != conn_id
            || endpoint_lease.target != endpoint
            || endpoint_lease.capability != params.endpoint_capability
        {
            return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
        }
        let epoch = state
            .gate_epochs
            .get(&endpoint_lease.gate_id)
            .copied()
            .unwrap_or(1);
        if params.endpoint_epoch != endpoint_lease.revocation_epoch
            || epoch != endpoint_lease.revocation_epoch
            || endpoint_lease.state == LeaseState::Revoked
        {
            return Err(ProtocolError::new(ERR_REVOKED));
        }
        if now >= endpoint_lease.expires_at_ns || endpoint_lease.state == LeaseState::Expired {
            return Err(ProtocolError::new(ERR_EXPIRED));
        }
        let binding_ref = params.binding.clone();
        let endpoint_ref = endpoint.clone();
        let follow = params.follow_route.clone();
        // The route lease and stream route commit under the generation gate so
        // a concurrent seal either rejects them or sees and revokes them.
        let _commit_gate = self.lock_commit_gate()?;
        if let Some(existing) = state.streams.get_mut(&stream.reference.id) {
            existing.endpoint = Some(endpoint_ref.clone());
            existing.endpoint_binding = Some(binding_ref.clone());
            existing.follow_route = follow.clone();
            existing.state = StreamState::Routed;
        }
        let gate_id = reference_id();
        state.gate_epochs.insert(gate_id.clone(), 1);
        let route_lease = Ref::new("lease", &reference_id(), &reference_id());
        let route_lease_record = Lease {
            reference: route_lease.clone(),
            connection_id: conn_id,
            role_instance: None,
            binding: Some(binding_ref.clone()),
            target: stream.reference.clone(),
            action: "route".into(),
            capability: capability(),
            gate_id,
            revocation_epoch: 1,
            issued_at_ns: now,
            expires_at_ns: now + 30 * 1_000_000_000,
            state: LeaseState::Effective,
            intent: follow.clone().map(|route| json!({"follow_route": route})),
            origin_connection_id: None,
            origin_uid: None,
            origin_process: None,
            origin_context: None,
            delegate: None,
            delegated_request_id: None,
        };
        state
            .leases
            .insert(route_lease_record.reference.id.clone(), route_lease_record);
        state.revision += 1;
        Ok(json!({
            "status": "applied",
            "stream": stream.reference,
            "state": "routed",
            "endpoint": endpoint_ref,
            "binding": binding_ref,
            "route_lease": route_lease,
            "follow_route": follow,
        }))
    }

    pub fn take_media_handle(
        &self,
        conn_id: u64,
        offer_id: &str,
    ) -> Result<(Json, OwnedFd), ProtocolError> {
        self.require_fresh_admission()?;
        let _ = self.poll_physical_gate();
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        self.sync_pending_diagnostics(&mut state);
        expire_leases(&mut state, now);
        self.admission_gate()?;
        let offer = state
            .media_offers
            .get_mut(offer_id)
            .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
        if offer.connection_id != conn_id {
            return Err(ProtocolError::new(ERR_NOT_AVAILABLE));
        }
        if now >= offer.expires_at_ns {
            offer.accepted = false;
            return Err(ProtocolError::new(ERR_EXPIRED));
        }
        if offer.consumed {
            return Err(ProtocolError::new(ERR_CONFLICT));
        }
        let stream_id = offer.stream.id.clone();
        let lease_id = offer.lease.id.clone();
        let stream = state
            .streams
            .get(&stream_id)
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
        if stream.state != StreamState::Routed {
            return Err(ProtocolError::new(ERR_CONFLICT));
        }
        let lease = state
            .leases
            .get(&lease_id)
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
        if lease.state == LeaseState::Revoked {
            return Err(ProtocolError::new(ERR_REVOKED));
        }
        if lease.state == LeaseState::Expired {
            return Err(ProtocolError::new(ERR_EXPIRED));
        }
        if now >= lease.expires_at_ns {
            return Err(ProtocolError::new(ERR_EXPIRED));
        }
        let endpoint = stream
            .endpoint
            .clone()
            .ok_or_else(|| ProtocolError::new(ERR_NOT_READY))?;
        if stream.category == StreamCategory::Capture {
            let gate_now = self.gate_now_ns().ok();
            if let Err(error) = capture_gate_decision(&state, &endpoint.id, gate_now) {
                if let Some(offer) = state.media_offers.get(offer_id).cloned() {
                    offer_failure(&mut state, &offer, now);
                }
                return Err(error);
            }
        }
        let backend_endpoint = state.backend_ref(&endpoint);
        self.commit_gate()?;
        let handle = self
            .backend
            .open_stream_for_binding(
                &stream_id,
                &backend_endpoint,
                stream.category,
                Some(&endpoint),
            )
            .map_err(backend_error)?;
        if stream.category == StreamCategory::Capture {
            if let Some(runtime) = self.physical_gate_runtime() {
                let poll = runtime.poll(0);
                state.apply_gate_poll(&poll, self.clock.now_ns());
            }
            let terminal_gate_now = self.gate_now_ns().ok();
            if let Err(error) = capture_gate_decision(&state, &endpoint.id, terminal_gate_now) {
                let _ = self
                    .backend
                    .close_stream_until(&stream_id, Instant::now() + CLOSE_EVIDENCE_WINDOW);
                if let Some(offer) = state.media_offers.get(offer_id).cloned() {
                    offer_failure(&mut state, &offer, now);
                }
                return Err(error);
            }
        }
        if let Err(error) = self.commit_gate() {
            let _ = self
                .backend
                .close_stream_until(&stream_id, Instant::now() + CLOSE_EVIDENCE_WINDOW);
            return Err(error);
        }
        let media_insert = if self.supervisor_client().is_some() {
            self.effects
                .insert_media_fd(stream_id.clone(), handle.service_fd)
        } else {
            self.effects
                .media_fds
                .lock()
                .unwrap()
                .insert(stream_id.clone(), handle.service_fd);
            Ok(())
        };
        if media_insert.is_err() {
            let _ = self
                .backend
                .close_stream_until(&stream_id, Instant::now() + CLOSE_EVIDENCE_WINDOW);
            return Err(ProtocolError::with_detail(
                ERR_AUTHORITY_UNAVAILABLE,
                "supervisor admission is sealed for this generation; media fd cannot be committed",
            ));
        }
        let offer = state.media_offers.get_mut(offer_id).unwrap();
        offer.consumed = true;
        let response = json!({
            "stream": stream.reference,
            "lease": lease.reference,
            "handle_kind": "media_connection",
            "category": stream.category.as_str(),
            "link_id": handle.link_id,
            "evidence": handle.evidence,
        });
        Ok((response, handle.fd))
    }

    pub fn confirm_media(&self, conn_id: u64, offer_id: &str) -> Result<Json, ProtocolError> {
        self.require_fresh_admission()?;
        let _ = self.poll_physical_gate();
        let now = self.clock.now_ns();
        let (service_fd, expected_process, expected_uid, expected_direction) = {
            let mut state = self.state.lock().unwrap();
            self.sync_pending_diagnostics(&mut state);
            expire_leases(&mut state, now);
            self.admission_gate()?;
            let offer = state
                .media_offers
                .get(offer_id)
                .cloned()
                .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
            if offer.connection_id != conn_id {
                return Err(ProtocolError::new(ERR_NOT_AVAILABLE));
            }
            if offer.confirmed {
                return Ok(json!({
                    "status": "applied",
                    "stream": offer.stream,
                    "state": "active",
                }));
            }
            let gate_now = self.gate_now_ns().ok();
            let (_, stream, _) =
                validate_media_confirmation(&state, conn_id, offer_id, now, gate_now)?;
            let media_fds = state.media_fds.lock().unwrap();
            let fd = media_fds
                .get(&offer.stream.id)
                .ok_or_else(|| ProtocolError::new(ERR_NOT_READY))?;
            let dup = dup_owned_fd(fd).map_err(backend_error)?;
            (
                dup,
                stream.creator_process.clone(),
                stream.creator_uid,
                stream.category.as_str().to_string(),
            )
        };
        // The confirmation frame is read and its kernel credentials are checked
        // on the media endpoint itself, not on the control connection.
        let received = recv_datagram(service_fd.as_raw_fd(), Duration::from_millis(250))
            .map_err(|error| ProtocolError::with_detail(ERR_NOT_READY, error.detail))?;
        if received.closed {
            return Err(ProtocolError::with_detail(
                ERR_NOT_AVAILABLE,
                "media endpoint closed before confirmation",
            ));
        }
        let credentials = received
            .credentials
            .ok_or_else(|| ProtocolError::new(ERR_UNAUTHENTICATED))?;
        if !self
            .liveness
            .verify_credentials(&expected_process, expected_uid, &credentials)
        {
            return Err(ProtocolError::with_detail(
                ERR_UNAUTHENTICATED,
                "media confirmation sender does not match the original process",
            ));
        }
        let frame: MediaConfirmationFrame = serde_json::from_slice(&received.body)
            .map_err(|_| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
        if frame.method != "confirm_media"
            || frame.media_offer != offer_id
            || frame.direction != expected_direction
        {
            return Err(ProtocolError::with_detail(
                ERR_NOT_AUTHORIZED,
                "media confirmation endpoint or direction mismatch",
            ));
        }
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        expire_leases(&mut state, now);
        if let Some(runtime) = self.physical_gate_runtime() {
            let poll = runtime.poll(0);
            state.apply_gate_poll(&poll, self.clock.now_ns());
        }
        let gate_now = self.gate_now_ns().ok();
        let (offer, _stream, _) =
            validate_media_confirmation(&state, conn_id, offer_id, now, gate_now)?;
        if offer.confirmed {
            return Ok(json!({
                "status": "applied",
                "stream": offer.stream,
                "state": "active",
            }));
        }
        // Pre-check the gate; the graph commit below runs without the gate so
        // a seal never waits on graph I/O, and the post-commit gate re-check
        // rolls the stream back if a seal landed meanwhile.
        self.commit_gate()?;
        let stream_id = offer.stream.id.clone();
        if let Err(error) = state.backend.commit_stream(&stream_id) {
            if let Some(lease_mut) = state.leases.get_mut(&offer.lease.id) {
                lease_mut.state = LeaseState::Effective;
            }
            offer_failure(&mut state, &offer, now);
            return Err(backend_error(error));
        }
        if _stream.category == StreamCategory::Capture {
            if let Some(runtime) = self.physical_gate_runtime() {
                let poll = runtime.poll(0);
                state.apply_gate_poll(&poll, self.clock.now_ns());
            }
        }
        let _commit_gate = match self.lock_commit_gate() {
            Ok(gate) => gate,
            Err(error) => {
                // The graph link committed before the seal won the gate, so
                // withdraw that write explicitly and only report success when
                // the backend produced complete close evidence.
                return Err(rollback_unconfirmed_media(
                    &mut state, &offer, offer_id, &stream_id, now, error,
                ));
            }
        };
        if _stream.category == StreamCategory::Capture {
            if let Some(endpoint) = offer_endpoint(&state, &offer.stream) {
                let terminal_gate_now = self.gate_now_ns().ok();
                if let Err(error) = capture_gate_decision(&state, &endpoint.id, terminal_gate_now) {
                    drop(_commit_gate);
                    return Err(rollback_unconfirmed_media(
                        &mut state, &offer, offer_id, &stream_id, now, error,
                    ));
                }
            }
        }
        if let Some(lease_mut) = state.leases.get_mut(&offer.lease.id) {
            lease_mut.state = LeaseState::Effective;
        }
        let stream = state.streams.get_mut(&stream_id).unwrap();
        stream.state = StreamState::Active;
        stream.open_lease = Some(offer.lease.clone());
        if let Some(offer_mut) = state.media_offers.get_mut(offer_id) {
            offer_mut.confirmed = true;
        }
        let endpoint = offer_endpoint(&state, &offer.stream);
        update_open_request_result(
            &mut state,
            &offer,
            json!({"status": "applied", "stream": offer.stream, "state": "active"}),
        );
        state.revision += 1;
        Ok(json!({
            "status": "applied",
            "stream": offer.stream,
            "state": "active",
            "endpoint": endpoint,
        }))
    }

    pub fn stop_media(&self, conn_id: u64, stream_ref: &Ref) -> Result<Json, ProtocolError> {
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        self.sync_pending_diagnostics(&mut state);
        expire_leases(&mut state, now);
        let conn = state
            .connections
            .get(&conn_id)
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_UNAUTHENTICATED))?;
        let stream = stream_for_conn(&state, &conn, stream_ref)?.clone();
        let was_active = stream.state == StreamState::Active;
        let route_valid = stream.endpoint.is_some();
        if was_active {
            let record =
                close_stream_media_record(&mut state, &*self.backend, &stream.reference.id, now);
            if record
                .as_ref()
                .map(|item| item.result != "stopped")
                .unwrap_or(false)
            {
                state.revision += 1;
                return Ok(json!({
                    "status": "unknown",
                    "stream": stream.reference,
                    "state": "quarantined",
                }));
            }
            if let Some(entry) = state.streams.get_mut(&stream.reference.id) {
                entry.state = if route_valid {
                    StreamState::Routed
                } else {
                    StreamState::Suspended
                };
                entry.open_lease = None;
            }
            state.revision += 1;
        }
        let current = state.streams.get(&stream.reference.id).cloned();
        Ok(json!({
            "status": "applied",
            "stream": stream.reference,
            "state": current.map(|item| item.state.as_str().to_string()).unwrap_or_else(|| "stopped".into()),
        }))
    }

    pub fn close_stream(&self, conn_id: u64, stream_ref: &Ref) -> Result<Json, ProtocolError> {
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        self.sync_pending_diagnostics(&mut state);
        expire_leases(&mut state, now);
        let conn = state
            .connections
            .get(&conn_id)
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_UNAUTHENTICATED))?;
        let stream = stream_for_conn(&state, &conn, stream_ref)?.clone();
        let record =
            close_stream_media_record(&mut state, &*self.backend, &stream.reference.id, now);
        for lease in state.leases.values_mut() {
            if lease.target.id == stream.reference.id && lease.state != LeaseState::Revoked {
                lease.state = LeaseState::Revoked;
            }
        }
        if record
            .as_ref()
            .map(|item| item.result != "stopped")
            .unwrap_or(false)
        {
            state.revision += 1;
            return Ok(json!({
                "status": "unknown",
                "stream": stream.reference,
                "state": "quarantined",
            }));
        }
        if let Some(entry) = state.streams.get_mut(&stream.reference.id) {
            entry.state = StreamState::Stopped;
            entry.endpoint = None;
            entry.endpoint_binding = None;
            entry.follow_route = None;
            entry.open_lease = None;
        }
        state.revision += 1;
        Ok(json!({
            "status": "applied",
            "stream": stream.reference,
            "state": "stopped",
        }))
    }

    pub fn lock_login(&self, login_id: &str) -> Vec<RevocationReadback> {
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        state.locked_logins.insert(login_id.to_string());
        let records = revoke_login_effects(&mut state, &*self.backend, login_id, now, true, None);
        for record in state.route_requests.values_mut() {
            if record.request.context.login.id == login_id && !record.state.is_terminal() {
                invalidate_route_request(record);
            }
        }
        state.revision += 1;
        records
    }

    pub fn unlock_login(&self, login_id: &str) {
        let mut state = self.state.lock().unwrap();
        state.locked_logins.remove(login_id);
        state.revision += 1;
    }

    pub fn logout(&self, login_id: &str) -> Vec<RevocationReadback> {
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        let records = revoke_login_effects(&mut state, &*self.backend, login_id, now, false, None);
        for stream in state.streams.values_mut() {
            if stream.context.login.id == login_id {
                stream.state = StreamState::Stopped;
                stream.endpoint = None;
                stream.endpoint_binding = None;
            }
        }
        state
            .session_routes
            .retain(|_, route| route.context.login.id != login_id);
        state.roles.retain(|_, role| {
            role.context
                .as_ref()
                .map(|context| context.login.id != login_id)
                .unwrap_or(true)
        });
        state
            .route_delegates
            .retain(|_, delegate| delegate.context.login.id != login_id);
        for record in state.route_requests.values_mut() {
            if record.request.context.login.id == login_id && !record.state.is_terminal() {
                invalidate_route_request(record);
            }
        }
        state
            .route_cancels
            .retain(|_, cancel| cancel.context.login.id != login_id);
        for connection in state.connections.values_mut() {
            if connection
                .context
                .as_ref()
                .map(|context| context.login.id == login_id)
                .unwrap_or(false)
            {
                connection.context = None;
            }
        }
        state.revision += 1;
        records
    }

    pub fn seat_retired(&self, seat_id: &str) -> Vec<RevocationReadback> {
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        let mut records = Vec::new();
        let stream_ids = state
            .streams
            .iter()
            .filter(|(_, stream)| {
                stream.context.seat.as_ref().map(|seat| seat.id.as_str()) == Some(seat_id)
            })
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>();
        for stream_id in stream_ids {
            if let Some(record) =
                close_stream_internal(&mut state, &*self.backend, &stream_id, now, None, false)
            {
                records.push(record);
            }
            if let Some(stream) = state.streams.get_mut(&stream_id) {
                stream.state = StreamState::Suspended;
            }
        }
        state.session_routes.retain(|_, route| {
            route.context.seat.as_ref().map(|seat| seat.id.as_str()) != Some(seat_id)
        });
        let retired_roles = state
            .roles
            .values()
            .filter(|role| {
                role.context
                    .as_ref()
                    .and_then(|context| context.seat.as_ref())
                    .map(|seat| seat.id.as_str() == seat_id)
                    .unwrap_or(false)
            })
            .map(|role| role.reference.clone())
            .collect::<BTreeSet<_>>();
        state
            .roles
            .retain(|reference, _| !retired_roles.contains(reference));
        state.route_delegates.retain(|_, delegate| {
            delegate.context.seat.as_ref().map(|seat| seat.id.as_str()) != Some(seat_id)
        });
        for record in state.route_requests.values_mut() {
            if record
                .request
                .context
                .seat
                .as_ref()
                .map(|seat| seat.id.as_str())
                == Some(seat_id)
                && !record.state.is_terminal()
            {
                invalidate_route_request(record);
            }
        }
        state.route_cancels.retain(|_, cancel| {
            cancel.context.seat.as_ref().map(|seat| seat.id.as_str()) != Some(seat_id)
        });
        let retired_bindings = state
            .bindings
            .values()
            .filter(|binding| {
                binding
                    .seat
                    .as_ref()
                    .map(|seat| seat.id.as_str() == seat_id)
                    .unwrap_or(false)
            })
            .map(|binding| binding.reference.clone())
            .collect::<Vec<_>>();
        for lease in state.leases.values_mut() {
            let retired_role = lease
                .role_instance
                .as_ref()
                .map(|role| retired_roles.contains(role))
                .unwrap_or(false);
            let retired_binding = lease
                .binding
                .as_ref()
                .map(|binding| retired_bindings.iter().any(|item| item == binding))
                .unwrap_or(false);
            if (retired_role || retired_binding)
                && matches!(lease.state, LeaseState::Issued | LeaseState::Effective)
            {
                lease.state = LeaseState::Revoked;
            }
        }
        state.bindings.retain(|_, binding| {
            binding.seat.as_ref().map(|seat| seat.id.as_str()) != Some(seat_id)
        });
        state.revision += 1;
        records
    }

    pub fn remove_card(&self, card_id: &str) -> Vec<RevocationReadback> {
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        let endpoint_ids = state
            .playback_endpoints
            .values()
            .filter(|item| item.card.as_ref().map(|card| card.id.as_str()) == Some(card_id))
            .map(|item| item.reference.id.clone())
            .chain(
                state
                    .capture_endpoints
                    .values()
                    .filter(|item| item.card.as_ref().map(|card| card.id.as_str()) == Some(card_id))
                    .map(|item| item.reference.id.clone()),
            )
            .collect::<Vec<_>>();
        let mut records = Vec::new();
        for endpoint_id in &endpoint_ids {
            records.extend(revoke_endpoint_streams(
                &mut state,
                &*self.backend,
                endpoint_id,
                now,
                None,
            ));
        }
        state.retire_card_graph(card_id);
        state.cards.remove(card_id);
        state
            .profiles
            .retain(|_, profile| profile.card.id != card_id);
        state.ports.retain(|_, port| port.card.id != card_id);
        state
            .playback_endpoints
            .retain(|_, item| item.card.as_ref().map(|card| card.id.as_str()) != Some(card_id));
        state
            .capture_endpoints
            .retain(|_, item| item.card.as_ref().map(|card| card.id.as_str()) != Some(card_id));
        state
            .monitor_endpoints
            .retain(|_, item| !endpoint_ids.contains(&item.playback_endpoint.id));
        for route in state.session_routes.values_mut() {
            if route
                .endpoint
                .as_ref()
                .map(|endpoint| endpoint_ids.contains(&endpoint.id))
                .unwrap_or(false)
            {
                route.endpoint = None;
                route.binding = None;
                route.audience_revision += 1;
            }
        }
        state.bindings.retain(|_, binding| {
            if binding.resource.kind == "audio_card" {
                binding.resource.id != card_id
            } else {
                !endpoint_ids.contains(&binding.resource.id)
            }
        });
        for lease in state.leases.values_mut() {
            if (lease.target.id == card_id || endpoint_ids.contains(&lease.target.id))
                && matches!(lease.state, LeaseState::Issued | LeaseState::Effective)
            {
                lease.state = LeaseState::Revoked;
            }
        }
        state.revision += 1;
        records
    }

    pub fn replug_card(&self, snapshot: GraphSnapshot) -> Vec<Ref> {
        let now = self.clock.now_ns();
        let mut state = self.state.lock().unwrap();
        let old_cards = state
            .cards
            .values()
            .filter(|card| {
                snapshot
                    .cards
                    .iter()
                    .find(|new_card| new_card.reference.id == card.reference.id)
                    .map(|new_card| new_card.reference.generation != card.reference.generation)
                    .unwrap_or(false)
            })
            .map(|card| card.reference.id.clone())
            .collect::<BTreeSet<_>>();
        let old_endpoint_ids = state
            .playback_endpoints
            .values()
            .filter(|item| {
                item.card
                    .as_ref()
                    .map(|card| old_cards.contains(&card.id))
                    .unwrap_or(false)
            })
            .map(|item| item.reference.id.clone())
            .chain(
                state
                    .capture_endpoints
                    .values()
                    .filter(|item| {
                        item.card
                            .as_ref()
                            .map(|card| old_cards.contains(&card.id))
                            .unwrap_or(false)
                    })
                    .map(|item| item.reference.id.clone()),
            )
            .collect::<Vec<_>>();
        let backend = state.backend.clone();
        for endpoint_id in &old_endpoint_ids {
            revoke_endpoint_streams(&mut state, &*backend, endpoint_id, now, None);
        }
        for card_id in &old_cards {
            state.retire_card_graph(card_id);
        }
        for route in state.session_routes.values_mut() {
            if route
                .endpoint
                .as_ref()
                .map(|endpoint| old_endpoint_ids.contains(&endpoint.id))
                .unwrap_or(false)
            {
                route.endpoint = None;
                route.binding = None;
                route.audience_revision += 1;
            }
        }
        state.bindings.retain(|_, binding| {
            !(old_endpoint_ids.contains(&binding.resource.id)
                || (binding.resource.kind == "audio_card"
                    && old_cards.contains(&binding.resource.id)))
        });
        if state.physical_gate_enabled {
            state.raw_refs.clear();
            state.gate_statuses.clear();
            state.replace_graph(GraphSnapshot::empty());
        } else {
            state.replace_graph(snapshot);
        }
        state.revision += 1;
        state
            .cards
            .values()
            .map(|item| item.reference.clone())
            .collect()
    }

    pub fn restart_service(&self) -> Vec<RevocationReadback> {
        let now = self.clock.now_ns();
        // The authoritative close for this round is issued here, before any
        // StopGroup request; the close timing must not be recalculated later.
        let close_issued_at_ns = monotonic_now_ns();
        // Local seal happens first: close control admission, revoke every live
        // gate and shut media delivery down before any StopGroup or graph
        // readback is attempted.
        let seal = self.seal_local_effects("fault-group restart");
        let group;
        let prior_reservations;
        let mut records;
        let close_incomplete;
        let group_deadline;
        let restart_result;
        let mut graph_to_admit = None;
        {
            let mut state = self.state.lock().unwrap();
            self.sync_pending_diagnostics(&mut state);
            state.graph_source_epoch = state.graph_source_epoch.saturating_add(1);
            prior_reservations = state.reservations.clone();
            group = state.supervisor_group.clone();
            state.authority_generation = random_hex(16);
            state.roles.clear();
            state.requests_issued.clear();
            state.request_results.clear();
            state.leases.clear();
            state.media_offers.clear();
            state.route_delegates.clear();
            state.route_requests.clear();
            state.route_cancels.clear();
            let stream_ids = state.streams.keys().cloned().collect::<Vec<_>>();
            group_deadline = Instant::now() + CLOSE_EVIDENCE_WINDOW;
            self.backend.begin_group_fence(&stream_ids);
            records = Vec::with_capacity(stream_ids.len());
            for stream_id in &stream_ids {
                let record = close_stream_media_evidence(
                    &mut state,
                    &*self.backend,
                    stream_id,
                    now,
                    group_deadline,
                );
                if record.result == "stopped" {
                    if let Some(stream) = state.streams.get_mut(stream_id) {
                        stream.state = StreamState::Suspended;
                        stream.endpoint = None;
                        stream.endpoint_binding = None;
                        stream.open_lease = None;
                    }
                }
                records.push(record);
            }
            close_incomplete = records.iter().any(|record| record.result != "stopped");
            restart_result = self.backend.restart_until(group_deadline);
        }
        let stop_reason = if close_incomplete {
            StopReason::CloseUnproven
        } else {
            StopReason::GraphFailed
        };
        let mut failure: Option<String> = None;
        let mut graph_to_load: Option<GraphSnapshot> = None;
        match restart_result {
            Ok(graph) if !close_incomplete => {
                if self.supervisor_client().is_some() {
                    if self.refresh_admission().is_verified() {
                        graph_to_load = Some(graph);
                    } else {
                        failure = Some(
                            "fault-group admission not verified after restart; quarantine required"
                                .into(),
                        );
                    }
                } else {
                    graph_to_load = Some(graph);
                }
            }
            Ok(_) => {
                failure = Some(format!(
                    "fault-group close evidence incomplete; graph restart evidence unavailable within the {} ms C-R5 window; quarantine required",
                    CLOSE_EVIDENCE_WINDOW.as_millis()
                ));
            }
            Err(error) if close_incomplete => {
                failure = Some(format!(
                    "fault-group close evidence incomplete; graph restart evidence unavailable: {}; quarantine required",
                    error.detail
                ));
            }
            Err(error) => {
                failure = Some(format!(
                    "graph restart evidence unavailable: {}; quarantine required",
                    error.detail
                ));
            }
        }
        let mut stop_note = String::new();
        if let Some(detail) = &failure {
            // The failure branch owns one absolute deadline: the stop
            // handshake, the published stop event and the `StopGroup` request
            // all share it, and the daemon reuses the same deadline for
            // evidence, quarantine and the bounded failure exit.
            let budget = StopBudget::for_window(SUPERVISOR_STOP_BUDGET);
            let close_timing = close_issued_at_ns
                .map(|issued_at_ns| close_timing_for_issue(issued_at_ns, SUPERVISOR_STOP_BUDGET));
            let event_reason = format!(
                "fault-group restart could not prove all managed instances stopped within {} ms: {detail}",
                CLOSE_EVIDENCE_WINDOW.as_millis()
            );
            if let Some(client) = self.supervisor_client() {
                let request = client
                    .prepare_stop_with_timing(stop_reason, &budget, close_timing)
                    .ok();
                let request_id = request
                    .as_ref()
                    .map(|item| item.request_id.clone())
                    .or_else(|| client.stop_request_id_within(&budget));
                let group_label = request
                    .as_ref()
                    .map(|item| item.group.clone())
                    .unwrap_or_else(|| client.group().to_string());
                let reason_label = request
                    .as_ref()
                    .map(|item| item.reason.as_str().to_string())
                    .unwrap_or_else(|| stop_reason.as_str().to_string());
                if let Some(request_id) = &request_id {
                    stop_note = format!(
                        "; StopGroup request={request_id} group={group_label} reason={reason_label}"
                    );
                }
                let _ =
                    request_supervisor_stop_until(&event_reason, stop_reason, budget.deadline());
                let _ = client.send_prepared_stop_within(&budget);
            } else {
                let _ =
                    request_supervisor_stop_until(&event_reason, stop_reason, budget.deadline());
            }
        }
        {
            let mut state = self.state.lock().unwrap();
            if let Some(detail) = &failure {
                state.reservations = prior_reservations;
                for record in records.iter_mut() {
                    if let Some(stream_ref) = record.stream.clone() {
                        state.quarantined_streams.insert(stream_ref.id.clone());
                    }
                    record.result = "quarantined".into();
                    record.group = group.clone();
                    record.evidence = format!(
                        "{}; {}; {detail}{stop_note}",
                        record.evidence, seal.evidence
                    );
                }
            } else if let Some(graph) = graph_to_load {
                if state.physical_gate_enabled {
                    graph_to_admit = Some(graph);
                } else {
                    state.retired_graph_refs.clear();
                    state.load_graph(graph);
                }
            }
            for record in &records {
                state.revocations.push(record.clone());
            }
            for route in state.session_routes.values_mut() {
                route.endpoint = None;
                route.binding = None;
                route.audience_revision += 1;
            }
            state.revision += 1;
        }
        if let Some(graph) = graph_to_admit {
            let _ = self.admit_physical_gate(&graph);
        }
        records
    }

    pub fn revocations(&self) -> Vec<RevocationReadback> {
        let mut state = self.state.lock().unwrap();
        self.sync_pending_diagnostics(&mut state);
        state.revocations.clone()
    }

    pub fn bindings(&self) -> Vec<Binding> {
        self.state
            .lock()
            .unwrap()
            .bindings
            .values()
            .cloned()
            .collect()
    }

    pub fn session_routes(&self) -> Vec<SessionRoute> {
        self.state
            .lock()
            .unwrap()
            .session_routes
            .values()
            .cloned()
            .collect()
    }

    pub fn streams(&self) -> Vec<AudioStream> {
        self.state
            .lock()
            .unwrap()
            .streams
            .values()
            .cloned()
            .collect()
    }

    /// Test/diagnostic accessor: which stream currently owns the capture or
    /// monitor reservation for an endpoint. Does not modify the reservation.
    pub fn reservation_owner(&self, category: StreamCategory, endpoint_id: &str) -> Option<String> {
        self.state
            .lock()
            .unwrap()
            .reservations
            .get(&(category.as_str().to_string(), endpoint_id.to_string()))
            .cloned()
    }

    pub fn endpoints(
        &self,
    ) -> (
        Vec<PlaybackEndpoint>,
        Vec<CaptureEndpoint>,
        Vec<MonitorEndpoint>,
    ) {
        let state = self.state.lock().unwrap();
        (
            state.playback_endpoints.values().cloned().collect(),
            state.capture_endpoints.values().cloned().collect(),
            state.monitor_endpoints.values().cloned().collect(),
        )
    }

    pub fn cards(&self) -> Vec<AudioCard> {
        self.state.lock().unwrap().cards.values().cloned().collect()
    }
}

impl State {
    fn normalize_graph(&self, mut graph: GraphSnapshot) -> GraphSnapshot {
        for endpoint in &mut graph.capture_endpoints {
            if let Some(existing) = self
                .capture_endpoints
                .get(&endpoint.reference.id)
                .filter(|existing| existing.reference == endpoint.reference)
            {
                endpoint.physical_blocked = existing.physical_blocked;
            }
            endpoint.policy_blocked = self
                .policy_privacy
                .get(&endpoint.reference.id)
                .copied()
                .unwrap_or(endpoint.policy_blocked);
            endpoint.is_capture_allowed = endpoint_is_capture_allowed(
                endpoint.policy_blocked,
                endpoint.physical_blocked,
                endpoint.physical_gate_applicability,
            );
        }
        graph
    }

    fn backend_ref(&self, reference: &Ref) -> Ref {
        self.raw_refs
            .get(&(reference.kind.clone(), reference.id.clone()))
            .cloned()
            .unwrap_or_else(|| reference.clone())
    }

    fn has_capture_activity(&self, endpoint_id: &str) -> bool {
        self.streams.values().any(|stream| {
            stream.category == StreamCategory::Capture
                && stream.state != StreamState::Stopped
                && stream
                    .endpoint
                    .as_ref()
                    .map(|endpoint| endpoint.id == endpoint_id)
                    .unwrap_or(false)
        }) || self.media_offers.values().any(|offer| {
            !offer.confirmed
                && self
                    .streams
                    .get(&offer.stream.id)
                    .and_then(|stream| stream.endpoint.as_ref())
                    .map(|endpoint| endpoint.id == endpoint_id)
                    .unwrap_or(false)
        })
    }

    fn invalidate_offers_for_endpoint(&mut self, endpoint_id: &str, now: u64) {
        let offers: Vec<MediaOffer> = self
            .media_offers
            .values()
            .filter(|offer| {
                !offer.confirmed
                    && self
                        .streams
                        .get(&offer.stream.id)
                        .and_then(|stream| stream.endpoint.as_ref())
                        .map(|endpoint| endpoint.id == endpoint_id)
                        .unwrap_or(false)
            })
            .cloned()
            .collect();
        for offer in offers {
            offer_failure(self, &offer, now);
        }
    }

    fn retire_gate_capture(&mut self, backend: &dyn AudioGraphBackend, public_id: &str, now: u64) {
        let _ = revoke_capture_endpoint(self, backend, public_id, now);
        self.invalidate_offers_for_endpoint(public_id, now);
        if let Some(endpoint) = self.capture_endpoints.remove(public_id) {
            self.retire_ref(&endpoint.reference);
        }
    }

    fn retire_gate_card(&mut self, backend: &dyn AudioGraphBackend, public_id: &str, now: u64) {
        let capture_ids: Vec<String> = self
            .capture_endpoints
            .values()
            .filter(|endpoint| {
                endpoint
                    .card
                    .as_ref()
                    .map(|card| card.id == public_id)
                    .unwrap_or(false)
            })
            .map(|endpoint| endpoint.reference.id.clone())
            .collect();
        for capture_id in capture_ids {
            self.retire_gate_capture(backend, &capture_id, now);
        }
        self.retire_card_graph(public_id);
        self.cards.remove(public_id);
        self.profiles
            .retain(|_, profile| profile.card.id != public_id);
        self.ports.retain(|_, port| port.card.id != public_id);
        self.playback_endpoints.retain(|_, endpoint| {
            endpoint.card.as_ref().map(|card| card.id.as_str()) != Some(public_id)
        });
    }

    fn apply_statuses_to_endpoints(
        &mut self,
        statuses: &BTreeMap<String, EndpointGateStatus>,
        old_statuses: &BTreeMap<String, EndpointGateStatus>,
        now: u64,
    ) -> Vec<RevocationReadback> {
        let backend = self.backend.clone();
        let endpoint_ids: Vec<String> = self.capture_endpoints.keys().cloned().collect();
        let mut revocations = Vec::new();
        for endpoint_id in endpoint_ids {
            let Some(status) = statuses.get(&endpoint_id) else {
                continue;
            };
            let (applicability, physical) = match status.applicability {
                PhysicalGateApplicability::NotApplicable => {
                    (PhysicalGateApplicability::NotApplicable, None)
                }
                PhysicalGateApplicability::Applicable => {
                    (PhysicalGateApplicability::Applicable, status.hardware_gate)
                }
                PhysicalGateApplicability::Unknown => (PhysicalGateApplicability::Unknown, None),
            };
            let policy = self
                .policy_privacy
                .get(&endpoint_id)
                .copied()
                .unwrap_or(false);
            let allowed = endpoint_is_capture_allowed(policy, physical, Some(applicability));
            if let Some(endpoint) = self.capture_endpoints.get_mut(&endpoint_id) {
                endpoint.policy_blocked = policy;
                endpoint.physical_gate_applicability = Some(applicability);
                endpoint.physical_blocked = physical;
                endpoint.is_capture_allowed = allowed;
            }
            let was_allowed = old_statuses
                .get(&endpoint_id)
                .map(|previous| {
                    previous.applicability == PhysicalGateApplicability::NotApplicable
                        || (previous.applicability == PhysicalGateApplicability::Applicable
                            && previous.hardware_gate == Some(false))
                })
                .unwrap_or(false);
            if !allowed && (was_allowed || self.has_capture_activity(&endpoint_id)) {
                revocations.extend(revoke_capture_endpoint(self, &*backend, &endpoint_id, now));
                self.invalidate_offers_for_endpoint(&endpoint_id, now);
            }
        }
        revocations
    }

    fn prepare_admitted_gate(
        &mut self,
        raw: &GraphSnapshot,
        admitted: &AdmittedGate,
        now: u64,
    ) -> PreparedAdmission {
        let backend = self.backend.clone();
        let old_statuses = self.gate_statuses.clone();
        let old_raw_refs = self.raw_refs.clone();
        let mut changed_old_public: Vec<(String, String)> = Vec::new();
        for ((kind, public_id), old_raw) in &old_raw_refs {
            let new_public = if kind == "audio_card" {
                admitted.card_refs.get(&old_raw.id)
            } else {
                admitted.capture_refs.get(&old_raw.id)
            };
            let old_public = if kind == "audio_card" {
                self.cards.get(public_id).map(|card| card.reference.clone())
            } else {
                self.capture_endpoints
                    .get(public_id)
                    .map(|endpoint| endpoint.reference.clone())
            };
            if new_public
                .map(|reference| Some(reference) != old_public.as_ref())
                .unwrap_or(true)
            {
                changed_old_public.push((kind.clone(), public_id.clone()));
            }
        }
        for (kind, public_id) in changed_old_public {
            if kind == "capture_endpoint" {
                self.retire_gate_capture(&*backend, &public_id, now);
            } else {
                self.retire_gate_card(&*backend, &public_id, now);
            }
        }
        for (new_public_id, raw_ref) in &admitted.capture_public_to_raw {
            let old_public = old_raw_refs.iter().find_map(|((kind, id), raw)| {
                (kind == "capture_endpoint" && raw.id == raw_ref.id).then(|| id.clone())
            });
            if let Some(old_public) = old_public {
                if old_public != *new_public_id {
                    if let Some(policy) = self.policy_privacy.remove(&old_public) {
                        self.policy_privacy.insert(new_public_id.clone(), policy);
                    }
                }
            }
        }
        let mut new_raw_refs = BTreeMap::new();
        for (public_id, raw_ref) in &admitted.card_public_to_raw {
            new_raw_refs.insert(
                ("audio_card".to_string(), public_id.clone()),
                raw_ref.clone(),
            );
        }
        for (public_id, raw_ref) in &admitted.capture_public_to_raw {
            new_raw_refs.insert(
                ("capture_endpoint".to_string(), public_id.clone()),
                raw_ref.clone(),
            );
        }
        let graph = publicize_graph(raw, admitted);
        let revocations = self.apply_statuses_to_endpoints(&admitted.statuses, &old_statuses, now);
        PreparedAdmission {
            new_raw_refs,
            statuses: admitted.statuses.clone(),
            graph,
            revocations,
        }
    }

    fn commit_admitted_gate(&mut self, prepared: PreparedAdmission) -> Vec<RevocationReadback> {
        self.raw_refs = prepared.new_raw_refs;
        self.gate_statuses = prepared.statuses.clone();
        // Reconcile gate status before the new graph is visible so a newly
        // published capture endpoint never appears with a stale open decision.
        for (endpoint_id, status) in &prepared.statuses {
            if let Some(endpoint) = self.capture_endpoints.get_mut(endpoint_id) {
                endpoint.physical_gate_applicability = Some(status.applicability);
                endpoint.physical_blocked =
                    if status.applicability == PhysicalGateApplicability::Applicable {
                        status.hardware_gate
                    } else {
                        None
                    };
                let policy = self
                    .policy_privacy
                    .get(endpoint_id)
                    .copied()
                    .unwrap_or(endpoint.policy_blocked);
                endpoint.policy_blocked = policy;
                endpoint.is_capture_allowed = endpoint_is_capture_allowed(
                    policy,
                    endpoint.physical_blocked,
                    Some(status.applicability),
                );
            }
        }
        self.load_graph(prepared.graph);
        for (endpoint_id, policy) in &self.policy_privacy {
            if let Some(endpoint) = self.capture_endpoints.get_mut(endpoint_id) {
                endpoint.policy_blocked = *policy;
                endpoint.is_capture_allowed = endpoint_is_capture_allowed(
                    *policy,
                    endpoint.physical_blocked,
                    endpoint.physical_gate_applicability,
                );
            }
        }
        self.revision += 1;
        prepared.revocations
    }

    fn apply_gate_poll(&mut self, poll: &GatePoll, now: u64) -> Vec<RevocationReadback> {
        let old_statuses = self.gate_statuses.clone();
        self.gate_statuses = poll.statuses.clone();
        self.apply_statuses_to_endpoints(&poll.statuses, &old_statuses, now)
    }

    fn apply_gate_loss(&mut self, reason: &str, now: u64) -> Vec<RevocationReadback> {
        if !self.physical_gate_enabled {
            return Vec::new();
        }
        let mut statuses = BTreeMap::new();
        let endpoint_ids: Vec<String> = self
            .capture_endpoints
            .keys()
            .chain(self.gate_statuses.keys())
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        for endpoint_id in endpoint_ids {
            let reference = self
                .capture_endpoints
                .get(&endpoint_id)
                .map(|endpoint| endpoint.reference.clone())
                .or_else(|| {
                    self.gate_statuses
                        .get(&endpoint_id)
                        .map(|status| status.endpoint_ref.clone())
                });
            let Some(reference) = reference else {
                continue;
            };
            let upstream = self
                .gate_statuses
                .get(&endpoint_id)
                .map(|status| status.upstream_microphones.clone())
                .unwrap_or_default();
            statuses.insert(
                endpoint_id,
                EndpointGateStatus::unknown(reference, upstream, reason.to_string()),
            );
        }
        let poll = GatePoll {
            statuses,
            lost_endpoints: Vec::new(),
            admission_lost: Some(reason.to_string()),
        };
        self.apply_gate_poll(&poll, now)
    }

    fn apply_gate_loss_for(
        &mut self,
        endpoint_ids: &BTreeSet<String>,
        reason: &str,
        now: u64,
    ) -> Vec<RevocationReadback> {
        if !self.physical_gate_enabled {
            return Vec::new();
        }
        let mut statuses = self.gate_statuses.clone();
        for endpoint_id in endpoint_ids {
            let reference = self
                .capture_endpoints
                .get(endpoint_id)
                .map(|endpoint| endpoint.reference.clone())
                .or_else(|| {
                    self.gate_statuses
                        .get(endpoint_id)
                        .map(|status| status.endpoint_ref.clone())
                });
            let Some(reference) = reference else {
                continue;
            };
            let upstream = self
                .gate_statuses
                .get(endpoint_id)
                .map(|status| status.upstream_microphones.clone())
                .unwrap_or_default();
            let mut status = EndpointGateStatus::unknown(reference, upstream, reason.to_string());
            status.loss_at_ns = Some(now);
            statuses.insert(endpoint_id.clone(), status);
        }
        let poll = GatePoll {
            statuses,
            lost_endpoints: Vec::new(),
            admission_lost: None,
        };
        self.apply_gate_poll(&poll, now)
    }

    fn replace_graph(&mut self, graph: GraphSnapshot) {
        self.cards.clear();
        self.profiles.clear();
        self.ports.clear();
        self.playback_endpoints.clear();
        self.capture_endpoints.clear();
        self.monitor_endpoints.clear();
        self.hardware_controls.clear();
        self.graph_provenance.clear();
        self.load_graph(graph);
    }

    fn load_graph(&mut self, graph: GraphSnapshot) {
        let GraphSnapshot {
            cards,
            profiles,
            ports,
            playback_endpoints,
            capture_endpoints,
            monitor_endpoints,
            hardware_controls,
            provenance,
            raw_nodes: _,
            raw_links: _,
            raw_enumeration_complete: _,
        } = graph;
        let provenance: BTreeMap<GraphRefKey, GraphObjectProvenance> = provenance
            .into_iter()
            .map(|item| (ref_key(&item.reference), item))
            .collect();
        // Authoritative loads reinstate their own generations; only references
        // absent from the loaded snapshot stay retired against stale polls.
        for card in cards {
            self.retired_graph_refs.remove(&ref_key(&card.reference));
            self.record_graph_provenance(
                &card.reference,
                provenance.get(&ref_key(&card.reference)),
            );
            self.cards.insert(card.reference.id.clone(), card);
        }
        for profile in profiles {
            self.retired_graph_refs.remove(&ref_key(&profile.reference));
            self.record_graph_provenance(
                &profile.reference,
                provenance.get(&ref_key(&profile.reference)),
            );
            self.profiles.insert(profile.reference.id.clone(), profile);
        }
        for port in ports {
            self.retired_graph_refs.remove(&ref_key(&port.reference));
            self.record_graph_provenance(
                &port.reference,
                provenance.get(&ref_key(&port.reference)),
            );
            self.ports.insert(port.reference.id.clone(), port);
        }
        for endpoint in playback_endpoints {
            self.retired_graph_refs
                .remove(&ref_key(&endpoint.reference));
            self.record_graph_provenance(
                &endpoint.reference,
                provenance.get(&ref_key(&endpoint.reference)),
            );
            self.playback_endpoints
                .insert(endpoint.reference.id.clone(), endpoint);
        }
        for endpoint in capture_endpoints {
            let mut endpoint = endpoint;
            self.retired_graph_refs
                .remove(&ref_key(&endpoint.reference));
            self.record_graph_provenance(
                &endpoint.reference,
                provenance.get(&ref_key(&endpoint.reference)),
            );
            endpoint.is_capture_allowed = endpoint_is_capture_allowed(
                endpoint.policy_blocked,
                endpoint.physical_blocked,
                endpoint.physical_gate_applicability,
            );
            self.capture_endpoints
                .insert(endpoint.reference.id.clone(), endpoint);
        }
        for endpoint in monitor_endpoints {
            self.retired_graph_refs
                .remove(&ref_key(&endpoint.reference));
            self.record_graph_provenance(
                &endpoint.reference,
                provenance.get(&ref_key(&endpoint.reference)),
            );
            self.monitor_endpoints
                .insert(endpoint.reference.id.clone(), endpoint);
        }
        for control in hardware_controls {
            self.retired_graph_refs.remove(&ref_key(&control.reference));
            self.record_graph_provenance(
                &control.reference,
                provenance.get(&ref_key(&control.reference)),
            );
            self.hardware_controls
                .insert(control.reference.id.clone(), control);
        }
    }

    fn graph_is_empty(&self) -> bool {
        self.cards.is_empty()
            && self.profiles.is_empty()
            && self.ports.is_empty()
            && self.playback_endpoints.is_empty()
            && self.capture_endpoints.is_empty()
            && self.monitor_endpoints.is_empty()
            && self.hardware_controls.is_empty()
    }

    fn apply_unadmitted_graph(&mut self, _raw: &GraphSnapshot, reason: &str, now: u64) {
        // The raw backend graph is not an admission and must not publish
        // unproven cards, playback or monitor routes by itself. Any objects
        // already proven by an earlier admission remain in place; capture
        // endpoints that exist in state are marked unknown.
        for endpoint in self.capture_endpoints.values_mut() {
            endpoint.physical_gate_applicability = Some(PhysicalGateApplicability::Unknown);
            endpoint.physical_blocked = None;
            endpoint.is_capture_allowed = false;
            let reference = endpoint.reference.clone();
            let mut status =
                EndpointGateStatus::unknown(reference.clone(), Vec::new(), reason.to_string());
            status.loss_at_ns = Some(now);
            self.gate_statuses.insert(reference.id.clone(), status);
        }
    }

    fn record_graph_provenance(
        &mut self,
        reference: &Ref,
        provenance: Option<&GraphObjectProvenance>,
    ) {
        let entry = provenance
            .cloned()
            .unwrap_or_else(|| GraphObjectProvenance {
                reference: reference.clone(),
                serial: None,
                profile_confirmed: false,
            });
        self.graph_provenance.insert(ref_key(reference), entry);
    }

    fn upgrade_graph_provenance(
        &mut self,
        reference: &Ref,
        provenance: Option<&GraphObjectProvenance>,
    ) {
        let Some(provenance) = provenance else {
            return;
        };
        let entry = self
            .graph_provenance
            .entry(ref_key(reference))
            .or_insert_with(|| GraphObjectProvenance {
                reference: reference.clone(),
                serial: None,
                profile_confirmed: false,
            });
        if entry.serial.is_none() {
            entry.serial = provenance.serial;
        }
        entry.profile_confirmed |= provenance.profile_confirmed;
    }

    fn graph_provenance_for(&self, reference: &Ref) -> GraphObjectProvenance {
        self.graph_provenance
            .get(&ref_key(reference))
            .cloned()
            .unwrap_or_else(|| GraphObjectProvenance {
                reference: reference.clone(),
                serial: None,
                profile_confirmed: false,
            })
    }

    fn retire_ref(&mut self, reference: &Ref) {
        self.retired_graph_refs.insert(ref_key(reference));
        self.graph_provenance.remove(&ref_key(reference));
    }

    fn is_retired(&self, reference: &Ref) -> bool {
        self.retired_graph_refs.contains(&ref_key(reference))
    }

    /// Marks the current card objects as retired before an authoritative
    /// removal or replacement so a later driver snapshot cannot resurrect them.
    fn retire_card_graph(&mut self, card_id: &str) {
        let mut retired = Vec::new();
        if let Some(card) = self.cards.get(card_id) {
            retired.push(card.reference.clone());
        }
        let mut endpoint_ids = Vec::new();
        for endpoint in self.playback_endpoints.values() {
            if endpoint.card.as_ref().map(|card| card.id.as_str()) == Some(card_id) {
                retired.push(endpoint.reference.clone());
                endpoint_ids.push(endpoint.reference.id.clone());
                if let Some(control) = &endpoint.control_ref {
                    retired.push(control.clone());
                }
            }
        }
        for endpoint in self.capture_endpoints.values() {
            if endpoint.card.as_ref().map(|card| card.id.as_str()) == Some(card_id) {
                retired.push(endpoint.reference.clone());
                endpoint_ids.push(endpoint.reference.id.clone());
                if let Some(control) = &endpoint.control_ref {
                    retired.push(control.clone());
                }
            }
        }
        for profile in self.profiles.values() {
            if profile.card.id == card_id {
                retired.push(profile.reference.clone());
            }
        }
        for port in self.ports.values() {
            if port.card.id == card_id {
                retired.push(port.reference.clone());
            }
        }
        for endpoint in self.monitor_endpoints.values() {
            if endpoint_ids.contains(&endpoint.playback_endpoint.id) {
                retired.push(endpoint.reference.clone());
            }
        }
        for reference in retired {
            self.retire_ref(&reference);
        }
    }

    fn remove_graph_object(&mut self, reference: &Ref) -> bool {
        let removed = match reference.kind.as_str() {
            "audio_card" => remove_matching_ref(&mut self.cards, reference, |item| &item.reference),
            "audio_profile" => {
                remove_matching_ref(&mut self.profiles, reference, |item| &item.reference)
            }
            "audio_port" => remove_matching_ref(&mut self.ports, reference, |item| &item.reference),
            "playback_endpoint" => {
                remove_matching_ref(&mut self.playback_endpoints, reference, |item| {
                    &item.reference
                })
            }
            "capture_endpoint" => {
                remove_matching_ref(&mut self.capture_endpoints, reference, |item| {
                    &item.reference
                })
            }
            "monitor_endpoint" => {
                remove_matching_ref(&mut self.monitor_endpoints, reference, |item| {
                    &item.reference
                })
            }
            "hardware_control" => {
                remove_matching_ref(&mut self.hardware_controls, reference, |item| {
                    &item.reference
                })
            }
            _ => false,
        };
        if removed {
            self.graph_provenance.remove(&ref_key(reference));
        }
        removed
    }

    /// Seals and closes effects of objects that the new snapshot replaces with
    /// positive evidence. Runs under `State` and no commit gate, so backend
    /// close I/O cannot delay a seal or the closed C-R5 stop deadline.
    fn prepare_graph_replacement(
        &mut self,
        graph: &GraphSnapshot,
        backend: &dyn AudioGraphBackend,
        now: u64,
    ) -> bool {
        let mut removals: BTreeMap<GraphRefKey, Ref> = BTreeMap::new();
        let mut retire: BTreeSet<GraphRefKey> = BTreeSet::new();
        let mut affected_cards: BTreeSet<String> = BTreeSet::new();
        let mut affected_endpoints: BTreeSet<String> = BTreeSet::new();

        for candidate in &graph.cards {
            if self.is_retired(&candidate.reference) {
                continue;
            }
            let Some(existing) = self.cards.get(&candidate.reference.id) else {
                continue;
            };
            if existing.reference == candidate.reference {
                continue;
            }
            let old_ref = existing.reference.clone();
            let old_prov = self.graph_provenance_for(&old_ref);
            if positive_graph_replacement(
                &old_ref,
                Some(&old_prov),
                &candidate.reference,
                graph.provenance_for(&candidate.reference),
            ) {
                removals.insert(ref_key(&old_ref), old_ref.clone());
                retire.insert(ref_key(&old_ref));
                affected_cards.insert(old_ref.id.clone());
                self.collect_card_graph_removals(
                    &old_ref,
                    &mut removals,
                    &mut retire,
                    &mut affected_endpoints,
                );
            }
        }

        for candidate in &graph.playback_endpoints {
            self.detect_endpoint_replacement(
                &candidate.reference,
                candidate.port.as_ref(),
                candidate.control_ref.as_ref(),
                graph.provenance_for(&candidate.reference),
                &mut removals,
                &mut retire,
                &mut affected_endpoints,
            );
        }
        for candidate in &graph.capture_endpoints {
            self.detect_endpoint_replacement(
                &candidate.reference,
                candidate.port.as_ref(),
                candidate.control_ref.as_ref(),
                graph.provenance_for(&candidate.reference),
                &mut removals,
                &mut retire,
                &mut affected_endpoints,
            );
        }
        for candidate in &graph.profiles {
            if self.is_retired(&candidate.reference) || self.is_retired(&candidate.card) {
                continue;
            }
            let Some(existing) = self.profiles.get(&candidate.reference.id) else {
                continue;
            };
            if existing.reference != candidate.reference {
                let old_ref = existing.reference.clone();
                let old_prov = self.graph_provenance_for(&old_ref);
                if positive_graph_replacement(
                    &old_ref,
                    Some(&old_prov),
                    &candidate.reference,
                    graph.provenance_for(&candidate.reference),
                ) {
                    removals.insert(ref_key(&old_ref), old_ref.clone());
                    retire.insert(ref_key(&old_ref));
                }
            }
        }
        for candidate in &graph.ports {
            if self.is_retired(&candidate.reference) || self.is_retired(&candidate.card) {
                continue;
            }
            let Some(existing) = self.ports.get(&candidate.reference.id) else {
                continue;
            };
            if existing.reference != candidate.reference {
                let old_ref = existing.reference.clone();
                let old_prov = self.graph_provenance_for(&old_ref);
                if positive_graph_replacement(
                    &old_ref,
                    Some(&old_prov),
                    &candidate.reference,
                    graph.provenance_for(&candidate.reference),
                ) {
                    removals.insert(ref_key(&old_ref), old_ref.clone());
                    retire.insert(ref_key(&old_ref));
                }
            }
        }
        for candidate in &graph.hardware_controls {
            if self.is_retired(&candidate.reference) {
                continue;
            }
            let Some(existing) = self.hardware_controls.get(&candidate.reference.id) else {
                continue;
            };
            if existing.reference != candidate.reference {
                let old_ref = existing.reference.clone();
                let old_prov = self.graph_provenance_for(&old_ref);
                if positive_graph_replacement(
                    &old_ref,
                    Some(&old_prov),
                    &candidate.reference,
                    graph.provenance_for(&candidate.reference),
                ) {
                    removals.insert(ref_key(&old_ref), old_ref.clone());
                    retire.insert(ref_key(&old_ref));
                }
            }
        }
        for candidate in &graph.monitor_endpoints {
            if self.is_retired(&candidate.reference)
                || self.is_retired(&candidate.playback_endpoint)
            {
                continue;
            }
            let Some(existing) = self.monitor_endpoints.get(&candidate.reference.id) else {
                continue;
            };
            if existing.reference != candidate.reference {
                let old_ref = existing.reference.clone();
                let old_prov = self.graph_provenance_for(&old_ref);
                if positive_graph_replacement(
                    &old_ref,
                    Some(&old_prov),
                    &candidate.reference,
                    graph.provenance_for(&candidate.reference),
                ) {
                    removals.insert(ref_key(&old_ref), old_ref.clone());
                    retire.insert(ref_key(&old_ref));
                }
            }
        }

        if removals.is_empty() {
            return false;
        }
        let newly_retired = retire;
        let mut changed = false;
        for (key, reference) in &removals {
            if newly_retired.contains(key) {
                self.retire_ref(reference);
            } else {
                self.graph_provenance.remove(key);
            }
            if self.remove_graph_object(reference) {
                changed = true;
            }
        }
        if !newly_retired.is_empty() {
            for profile in self.profiles.values_mut() {
                let before = (profile.ports.len(), profile.endpoints.len());
                profile
                    .ports
                    .retain(|port| !newly_retired.contains(&ref_key(port)));
                profile
                    .endpoints
                    .retain(|endpoint| !newly_retired.contains(&ref_key(endpoint)));
                if before != (profile.ports.len(), profile.endpoints.len()) {
                    changed = true;
                }
            }
            for port in self.ports.values_mut() {
                let before = port.profiles.len();
                port.profiles
                    .retain(|profile| !newly_retired.contains(&ref_key(profile)));
                if before != port.profiles.len() {
                    changed = true;
                }
            }
        }
        if !affected_endpoints.is_empty() || !affected_cards.is_empty() {
            for endpoint_id in &affected_endpoints {
                revoke_endpoint_streams(self, backend, endpoint_id, now, None);
            }
            let affected_streams: BTreeSet<String> = self
                .streams
                .values()
                .filter(|stream| {
                    stream
                        .endpoint
                        .as_ref()
                        .map(|endpoint| affected_endpoints.contains(&endpoint.id))
                        .unwrap_or(false)
                })
                .map(|stream| stream.reference.id.clone())
                .collect();
            for offer in self.media_offers.values_mut() {
                if !offer.confirmed && affected_streams.contains(&offer.stream.id) {
                    offer.accepted = false;
                }
            }
            let affected_offers: Vec<String> = self
                .media_offers
                .iter()
                .filter(|(_, offer)| {
                    !offer.confirmed && affected_streams.contains(&offer.stream.id)
                })
                .map(|(id, _)| id.clone())
                .collect();
            for offer_id in affected_offers {
                self.media_offers.remove(&offer_id);
            }
            for stream in self.streams.values_mut() {
                if affected_streams.contains(&stream.reference.id) {
                    stream.endpoint = None;
                    stream.endpoint_binding = None;
                    stream.open_lease = None;
                }
            }
            self.bindings.retain(|_, binding| {
                let resource_key = ref_key(&binding.resource);
                let endpoint_binding = matches!(
                    binding.resource.kind.as_str(),
                    "playback_endpoint" | "capture_endpoint" | "monitor_endpoint"
                );
                !(newly_retired.contains(&resource_key)
                    || (binding.resource.kind == "audio_card"
                        && affected_cards.contains(&binding.resource.id))
                    || (endpoint_binding && affected_endpoints.contains(&binding.resource.id)))
            });
            for lease in self.leases.values_mut() {
                if matches!(lease.state, LeaseState::Issued | LeaseState::Effective)
                    && (newly_retired.contains(&ref_key(&lease.target))
                        || affected_cards.contains(&lease.target.id)
                        || affected_endpoints.contains(&lease.target.id)
                        || affected_streams.contains(&lease.target.id)
                        || lease
                            .binding
                            .as_ref()
                            .map(|binding| !self.bindings.contains_key(&binding.id))
                            .unwrap_or(false))
                {
                    lease.state = LeaseState::Revoked;
                    if let Some(epoch) = self.gate_epochs.get_mut(&lease.gate_id) {
                        *epoch = epoch.saturating_add(1);
                    }
                }
            }
            for route in self.session_routes.values_mut() {
                let affected = route
                    .endpoint
                    .as_ref()
                    .map(|endpoint| {
                        affected_endpoints.contains(&endpoint.id)
                            || newly_retired.contains(&ref_key(endpoint))
                    })
                    .unwrap_or(false);
                if affected {
                    route.endpoint = None;
                    route.binding = None;
                    route.audience_revision = route.audience_revision.saturating_add(1);
                }
            }
            changed = true;
        }
        changed
    }

    fn collect_card_graph_removals(
        &self,
        old_card_ref: &Ref,
        removals: &mut BTreeMap<GraphRefKey, Ref>,
        retire: &mut BTreeSet<GraphRefKey>,
        affected_endpoints: &mut BTreeSet<String>,
    ) {
        let mut add = |reference: &Ref| {
            removals.insert(ref_key(reference), reference.clone());
            retire.insert(ref_key(reference));
        };
        for profile in self.profiles.values() {
            if profile.card == *old_card_ref {
                add(&profile.reference);
            }
        }
        for port in self.ports.values() {
            if port.card == *old_card_ref {
                add(&port.reference);
            }
        }
        let mut endpoint_refs = Vec::new();
        for endpoint in self.playback_endpoints.values() {
            if endpoint.card.as_ref() == Some(old_card_ref) {
                endpoint_refs.push(endpoint.reference.clone());
                add(&endpoint.reference);
                affected_endpoints.insert(endpoint.reference.id.clone());
                if let Some(control) = &endpoint.control_ref {
                    add(control);
                }
            }
        }
        for endpoint in self.capture_endpoints.values() {
            if endpoint.card.as_ref() == Some(old_card_ref) {
                endpoint_refs.push(endpoint.reference.clone());
                add(&endpoint.reference);
                affected_endpoints.insert(endpoint.reference.id.clone());
                if let Some(control) = &endpoint.control_ref {
                    add(control);
                }
            }
        }
        for monitor in self.monitor_endpoints.values() {
            if endpoint_refs.contains(&monitor.playback_endpoint) {
                add(&monitor.reference);
                affected_endpoints.insert(monitor.reference.id.clone());
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn detect_endpoint_replacement(
        &self,
        candidate_ref: &Ref,
        candidate_port: Option<&Ref>,
        candidate_control: Option<&Ref>,
        candidate_prov: Option<&GraphObjectProvenance>,
        removals: &mut BTreeMap<GraphRefKey, Ref>,
        retire: &mut BTreeSet<GraphRefKey>,
        affected_endpoints: &mut BTreeSet<String>,
    ) {
        if self.is_retired(candidate_ref) {
            return;
        }
        let existing = match candidate_ref.kind.as_str() {
            "playback_endpoint" => self.playback_endpoints.get(&candidate_ref.id).map(|item| {
                (
                    item.reference.clone(),
                    item.port.clone(),
                    item.control_ref.clone(),
                )
            }),
            "capture_endpoint" => self.capture_endpoints.get(&candidate_ref.id).map(|item| {
                (
                    item.reference.clone(),
                    item.port.clone(),
                    item.control_ref.clone(),
                )
            }),
            _ => None,
        };
        let Some((old_ref, old_port, old_control)) = existing else {
            return;
        };
        if old_ref == *candidate_ref {
            return;
        }
        let old_prov = self.graph_provenance_for(&old_ref);
        if !positive_graph_replacement(&old_ref, Some(&old_prov), candidate_ref, candidate_prov) {
            return;
        }
        removals.insert(ref_key(&old_ref), old_ref.clone());
        retire.insert(ref_key(&old_ref));
        affected_endpoints.insert(old_ref.id.clone());
        for monitor in self.monitor_endpoints.values() {
            if monitor.playback_endpoint == old_ref {
                removals.insert(ref_key(&monitor.reference), monitor.reference.clone());
                retire.insert(ref_key(&monitor.reference));
                affected_endpoints.insert(monitor.reference.id.clone());
            }
        }
        if let Some(old_port) = old_port {
            if candidate_port != Some(&old_port) {
                removals.insert(ref_key(&old_port), old_port.clone());
                retire.insert(ref_key(&old_port));
            }
        }
        if let Some(old_control) = old_control {
            let serial_changed = matches!(
                (
                    old_prov.serial,
                    candidate_prov.and_then(|item| item.serial)
                ),
                (Some(old_serial), Some(new_serial)) if old_serial != new_serial
            );
            let same_control = candidate_control == Some(&old_control);
            if !same_control && (serial_changed || candidate_control.is_some()) {
                removals.insert(ref_key(&old_control), old_control.clone());
                retire.insert(ref_key(&old_control));
            }
        }
    }

    fn merge_graph(&mut self, graph: GraphSnapshot) -> bool {
        // Additive discovery after replacement effects were sealed: absent
        // objects are inserted, same-reference objects may only be enriched by
        // positive confirmation, and references retired from authoritative
        // operations stay out.
        let GraphSnapshot {
            cards,
            profiles,
            ports,
            playback_endpoints,
            capture_endpoints,
            monitor_endpoints,
            hardware_controls,
            provenance,
            raw_nodes: _,
            raw_links: _,
            raw_enumeration_complete: _,
        } = graph;
        let snapshot_prov: BTreeMap<GraphRefKey, GraphObjectProvenance> = provenance
            .into_iter()
            .map(|item| (ref_key(&item.reference), item))
            .collect();
        let snapshot_controls: BTreeMap<GraphRefKey, HardwareControl> = hardware_controls
            .iter()
            .map(|control| (ref_key(&control.reference), control.clone()))
            .collect();
        let playback_candidates: Vec<(String, Ref, Option<Ref>)> = playback_endpoints
            .iter()
            .map(|endpoint| {
                (
                    endpoint.reference.id.clone(),
                    endpoint.reference.clone(),
                    endpoint.control_ref.clone(),
                )
            })
            .collect();
        let capture_candidates: Vec<(String, Ref, Option<Ref>)> = capture_endpoints
            .iter()
            .map(|endpoint| {
                (
                    endpoint.reference.id.clone(),
                    endpoint.reference.clone(),
                    endpoint.control_ref.clone(),
                )
            })
            .collect();
        let mut changed = false;
        for card in cards {
            if self.is_retired(&card.reference) {
                continue;
            }
            let prov = snapshot_prov.get(&ref_key(&card.reference)).cloned();
            if let Some(existing) = self.cards.get_mut(&card.reference.id) {
                if existing.reference == card.reference {
                    let existing_confirmed = self
                        .graph_provenance
                        .get(&ref_key(&existing.reference))
                        .map(|item| item.profile_confirmed)
                        .unwrap_or(false);
                    let candidate_confirmed = prov
                        .as_ref()
                        .map(|item| item.profile_confirmed)
                        .unwrap_or(false);
                    if !existing_confirmed
                        && candidate_confirmed
                        && existing.active_profile.is_none()
                        && card.active_profile.is_some()
                    {
                        existing.active_profile = card.active_profile.clone();
                        changed = true;
                    }
                    self.upgrade_graph_provenance(&card.reference, prov.as_ref());
                }
            } else {
                self.cards.insert(card.reference.id.clone(), card.clone());
                self.upgrade_graph_provenance(&card.reference, prov.as_ref());
                changed = true;
            }
        }
        for profile in profiles {
            if self.is_retired(&profile.reference) || self.is_retired(&profile.card) {
                continue;
            }
            let prov = snapshot_prov.get(&ref_key(&profile.reference)).cloned();
            if let Some(existing) = self.profiles.get_mut(&profile.reference.id) {
                if existing.reference == profile.reference {
                    for port in profile.ports {
                        if !self.retired_graph_refs.contains(&ref_key(&port))
                            && !existing.ports.contains(&port)
                        {
                            existing.ports.push(port);
                            changed = true;
                        }
                    }
                    for endpoint in profile.endpoints {
                        if !self.retired_graph_refs.contains(&ref_key(&endpoint))
                            && !existing.endpoints.contains(&endpoint)
                        {
                            existing.endpoints.push(endpoint);
                            changed = true;
                        }
                    }
                    self.upgrade_graph_provenance(&profile.reference, prov.as_ref());
                }
            } else {
                self.profiles
                    .insert(profile.reference.id.clone(), profile.clone());
                self.upgrade_graph_provenance(&profile.reference, prov.as_ref());
                changed = true;
            }
        }
        for port in ports {
            if self.is_retired(&port.reference) || self.is_retired(&port.card) {
                continue;
            }
            let prov = snapshot_prov.get(&ref_key(&port.reference)).cloned();
            if let Some(existing) = self.ports.get_mut(&port.reference.id) {
                if existing.reference == port.reference {
                    for profile in port.profiles {
                        if !self.retired_graph_refs.contains(&ref_key(&profile))
                            && !existing.profiles.contains(&profile)
                        {
                            existing.profiles.push(profile);
                            changed = true;
                        }
                    }
                    self.upgrade_graph_provenance(&port.reference, prov.as_ref());
                }
            } else {
                self.ports.insert(port.reference.id.clone(), port.clone());
                self.upgrade_graph_provenance(&port.reference, prov.as_ref());
                changed = true;
            }
        }
        for control in hardware_controls {
            if self.is_retired(&control.reference) {
                continue;
            }
            if let Some(existing) = self.hardware_controls.get(&control.reference.id) {
                if existing.reference == control.reference {
                    self.upgrade_graph_provenance(
                        &control.reference,
                        snapshot_prov.get(&ref_key(&control.reference)),
                    );
                }
            } else {
                self.hardware_controls
                    .insert(control.reference.id.clone(), control.clone());
                self.upgrade_graph_provenance(
                    &control.reference,
                    snapshot_prov.get(&ref_key(&control.reference)),
                );
                changed = true;
            }
        }
        for endpoint in playback_endpoints {
            let card_retired = endpoint
                .card
                .as_ref()
                .map(|card| self.is_retired(card))
                .unwrap_or(false);
            if self.is_retired(&endpoint.reference) || card_retired {
                continue;
            }
            let prov = snapshot_prov.get(&ref_key(&endpoint.reference)).cloned();
            if let Some(existing) = self.playback_endpoints.get_mut(&endpoint.reference.id) {
                if existing.reference == endpoint.reference {
                    let existing_confirmed = self
                        .graph_provenance
                        .get(&ref_key(&existing.reference))
                        .map(|item| item.profile_confirmed)
                        .unwrap_or(false);
                    let candidate_confirmed = prov
                        .as_ref()
                        .map(|item| item.profile_confirmed)
                        .unwrap_or(false);
                    if !existing_confirmed
                        && candidate_confirmed
                        && enrich_playback_endpoint(existing, &endpoint)
                    {
                        changed = true;
                    }
                    self.upgrade_graph_provenance(&endpoint.reference, prov.as_ref());
                }
            } else {
                self.playback_endpoints
                    .insert(endpoint.reference.id.clone(), endpoint.clone());
                self.upgrade_graph_provenance(&endpoint.reference, prov.as_ref());
                changed = true;
            }
        }
        for endpoint in capture_endpoints {
            let endpoint_ref = endpoint.reference.clone();
            let card_retired = endpoint
                .card
                .as_ref()
                .map(|card| self.is_retired(card))
                .unwrap_or(false);
            if self.is_retired(&endpoint.reference) || card_retired {
                continue;
            }
            let prov = snapshot_prov.get(&ref_key(&endpoint.reference)).cloned();
            if let Some(existing) = self.capture_endpoints.get_mut(&endpoint.reference.id) {
                if existing.reference == endpoint.reference {
                    let existing_confirmed = self
                        .graph_provenance
                        .get(&ref_key(&existing.reference))
                        .map(|item| item.profile_confirmed)
                        .unwrap_or(false);
                    let candidate_confirmed = prov
                        .as_ref()
                        .map(|item| item.profile_confirmed)
                        .unwrap_or(false);
                    if !existing_confirmed
                        && candidate_confirmed
                        && enrich_capture_endpoint(existing, &endpoint)
                    {
                        changed = true;
                    }
                    self.upgrade_graph_provenance(&endpoint_ref, prov.as_ref());
                }
            } else {
                let mut endpoint = endpoint;
                endpoint.is_capture_allowed = endpoint_is_capture_allowed(
                    endpoint.policy_blocked,
                    endpoint.physical_blocked,
                    endpoint.physical_gate_applicability,
                );
                self.capture_endpoints
                    .insert(endpoint.reference.id.clone(), endpoint.clone());
                self.upgrade_graph_provenance(&endpoint_ref, prov.as_ref());
                changed = true;
            }
        }
        for endpoint in monitor_endpoints {
            if self.is_retired(&endpoint.reference) || self.is_retired(&endpoint.playback_endpoint)
            {
                continue;
            }
            if let Some(existing) = self.monitor_endpoints.get(&endpoint.reference.id) {
                if existing.reference == endpoint.reference {
                    self.upgrade_graph_provenance(
                        &endpoint.reference,
                        snapshot_prov.get(&ref_key(&endpoint.reference)),
                    );
                }
            } else {
                self.monitor_endpoints
                    .insert(endpoint.reference.id.clone(), endpoint.clone());
                self.upgrade_graph_provenance(
                    &endpoint.reference,
                    snapshot_prov.get(&ref_key(&endpoint.reference)),
                );
                changed = true;
            }
        }
        for (id, reference, control) in playback_candidates.into_iter().chain(capture_candidates) {
            let Some(control_ref) = control else {
                continue;
            };
            if self.is_retired(&reference) || self.is_retired(&control_ref) {
                continue;
            }
            let Some(snapshot_control) = snapshot_controls.get(&ref_key(&control_ref)) else {
                continue;
            };
            if snapshot_control.reference != control_ref {
                continue;
            }
            if let Some(existing_control) = self.hardware_controls.get(&control_ref.id) {
                if existing_control.reference != control_ref {
                    continue;
                }
            }
            let level = HardwareLevel {
                percent: snapshot_control.percent,
                muted: snapshot_control.muted,
            };
            let mut matched = false;
            if let Some(endpoint) = self.playback_endpoints.get_mut(&id) {
                if endpoint.reference == reference && endpoint.control_ref.is_none() {
                    endpoint.control_ref = Some(control_ref.clone());
                    endpoint.hardware_level = Some(level);
                    matched = true;
                }
            }
            if let Some(endpoint) = self.capture_endpoints.get_mut(&id) {
                if endpoint.reference == reference && endpoint.control_ref.is_none() {
                    endpoint.control_ref = Some(control_ref.clone());
                    endpoint.hardware_level = Some(level);
                    matched = true;
                }
            }
            if matched {
                if !self.hardware_controls.contains_key(&control_ref.id) {
                    self.hardware_controls
                        .insert(control_ref.id.clone(), snapshot_control.clone());
                }
                self.upgrade_graph_provenance(
                    &control_ref,
                    snapshot_prov.get(&ref_key(&control_ref)),
                );
                changed = true;
            }
        }
        changed
    }
}

type GraphRefKey = (String, String, String);

fn publicize_graph(raw: &GraphSnapshot, admitted: &AdmittedGate) -> GraphSnapshot {
    let map_ref = |reference: &Ref| -> Ref {
        match reference.kind.as_str() {
            "audio_card" => admitted
                .card_refs
                .get(&reference.id)
                .cloned()
                .unwrap_or_else(|| reference.clone()),
            "capture_endpoint" => admitted
                .capture_refs
                .get(&reference.id)
                .cloned()
                .unwrap_or_else(|| reference.clone()),
            _ => reference.clone(),
        }
    };
    let mut cards = raw.cards.clone();
    for card in &mut cards {
        card.reference = map_ref(&card.reference);
        card.hardware_generation = card.reference.generation.clone();
    }
    let mut profiles = raw.profiles.clone();
    for profile in &mut profiles {
        profile.card = map_ref(&profile.card);
        profile.ports = profile.ports.iter().map(&map_ref).collect();
        profile.endpoints = profile.endpoints.iter().map(&map_ref).collect();
    }
    let mut ports = raw.ports.clone();
    for port in &mut ports {
        port.card = map_ref(&port.card);
    }
    let mut playback = raw.playback_endpoints.clone();
    for endpoint in &mut playback {
        endpoint.card = endpoint.card.as_ref().map(map_ref);
    }
    let mut capture = raw.capture_endpoints.clone();
    for endpoint in &mut capture {
        endpoint.reference = map_ref(&endpoint.reference);
        endpoint.card = endpoint.card.as_ref().map(map_ref);
        endpoint.profile = endpoint.profile.as_ref().map(map_ref);
        endpoint.port = endpoint.port.as_ref().map(map_ref);
        let status = admitted.statuses.get(&endpoint.reference.id);
        let applicability = status
            .map(|item| item.applicability)
            .or_else(|| admitted.applicability.get(&endpoint.reference.id).copied())
            .unwrap_or(PhysicalGateApplicability::Unknown);
        let physical = if applicability == PhysicalGateApplicability::Applicable {
            status.and_then(|item| item.hardware_gate)
        } else {
            None
        };
        endpoint.physical_gate_applicability = Some(applicability);
        endpoint.physical_blocked = physical;
        endpoint.is_capture_allowed =
            endpoint_is_capture_allowed(endpoint.policy_blocked, physical, Some(applicability));
    }
    let mut monitors = raw.monitor_endpoints.clone();
    for monitor in &mut monitors {
        monitor.playback_endpoint = map_ref(&monitor.playback_endpoint);
    }
    let mut provenance = raw.provenance.clone();
    for entry in &mut provenance {
        entry.reference = map_ref(&entry.reference);
    }
    GraphSnapshot {
        cards,
        profiles,
        ports,
        playback_endpoints: playback,
        capture_endpoints: capture,
        monitor_endpoints: monitors,
        hardware_controls: raw.hardware_controls.clone(),
        provenance,
        raw_nodes: raw.raw_nodes.clone(),
        raw_links: raw.raw_links.clone(),
        raw_enumeration_complete: raw.raw_enumeration_complete,
    }
}

fn gate_status_current(state: &State, status: &EndpointGateStatus, now: u64) -> bool {
    match status.applicability {
        PhysicalGateApplicability::NotApplicable => true,
        PhysicalGateApplicability::Unknown => false,
        PhysicalGateApplicability::Applicable => {
            if !status.upstream_microphones.is_empty() {
                return match status.hardware_gate {
                    Some(true) => status.upstream_microphones.iter().any(|upstream| {
                        state
                            .gate_statuses
                            .get(&upstream.id)
                            .map(|item| {
                                item.applicability == PhysicalGateApplicability::Applicable
                                    && item.hardware_gate == Some(true)
                                    && gate_status_current(state, item, now)
                            })
                            .unwrap_or(false)
                    }),
                    Some(false) => status.upstream_microphones.iter().all(|upstream| {
                        state
                            .gate_statuses
                            .get(&upstream.id)
                            .map(|item| {
                                item.applicability == PhysicalGateApplicability::Applicable
                                    && item.hardware_gate == Some(false)
                                    && gate_status_current(state, item, now)
                            })
                            .unwrap_or(false)
                    }),
                    None => false,
                };
            }
            match status.observed_at_ns {
                Some(observed) if state.gate_max_age_ns > 0 && now >= observed => {
                    now - observed < state.gate_max_age_ns
                }
                _ => false,
            }
        }
    }
}

fn capture_gate_decision(
    state: &State,
    endpoint_id: &str,
    gate_now: Option<u64>,
) -> Result<(), ProtocolError> {
    let Some(endpoint) = state.capture_endpoints.get(endpoint_id) else {
        return Err(ProtocolError::new(ERR_NOT_AVAILABLE));
    };
    if state
        .policy_privacy
        .get(endpoint_id)
        .copied()
        .unwrap_or(endpoint.policy_blocked)
    {
        return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
    }
    if !state.physical_gate_enabled {
        return match endpoint.physical_blocked {
            Some(true) => Err(ProtocolError::new(ERR_NOT_AUTHORIZED)),
            Some(false) => Ok(()),
            None => Err(ProtocolError::new(ERR_AUTHORITY_UNAVAILABLE)),
        };
    }
    let Some(now) = gate_now else {
        return Err(ProtocolError::with_detail(
            ERR_AUTHORITY_UNAVAILABLE,
            "physical gate clock is unavailable",
        ));
    };
    let Some(status) = state.gate_statuses.get(endpoint_id) else {
        return Err(ProtocolError::new(ERR_AUTHORITY_UNAVAILABLE));
    };
    if !gate_status_current(state, status, now) {
        return Err(ProtocolError::new(ERR_AUTHORITY_UNAVAILABLE));
    }
    match status.applicability {
        PhysicalGateApplicability::NotApplicable => Ok(()),
        PhysicalGateApplicability::Applicable => match status.hardware_gate {
            Some(true) => Err(ProtocolError::new(ERR_NOT_AUTHORIZED)),
            Some(false) => Ok(()),
            None => Err(ProtocolError::new(ERR_AUTHORITY_UNAVAILABLE)),
        },
        PhysicalGateApplicability::Unknown => Err(ProtocolError::new(ERR_AUTHORITY_UNAVAILABLE)),
    }
}

fn gate_receipt_fields(
    state: &State,
    endpoint_id: &str,
    gate_now: Option<u64>,
) -> (PhysicalGateApplicability, Option<bool>) {
    if !state.physical_gate_enabled {
        let physical = state
            .capture_endpoints
            .get(endpoint_id)
            .and_then(|endpoint| endpoint.physical_blocked);
        return (PhysicalGateApplicability::Applicable, physical);
    }
    let Some(status) = state.gate_statuses.get(endpoint_id) else {
        return (PhysicalGateApplicability::Unknown, None);
    };
    let Some(now) = gate_now else {
        return (PhysicalGateApplicability::Unknown, None);
    };
    if !gate_status_current(state, status, now) {
        return (PhysicalGateApplicability::Unknown, None);
    }
    match status.applicability {
        PhysicalGateApplicability::NotApplicable => {
            (PhysicalGateApplicability::NotApplicable, None)
        }
        PhysicalGateApplicability::Applicable => {
            (PhysicalGateApplicability::Applicable, status.hardware_gate)
        }
        PhysicalGateApplicability::Unknown => (PhysicalGateApplicability::Unknown, None),
    }
}

fn ref_key(reference: &Ref) -> GraphRefKey {
    (
        reference.kind.clone(),
        reference.id.clone(),
        reference.generation.clone(),
    )
}

fn remove_matching_ref<T>(
    map: &mut BTreeMap<String, T>,
    reference: &Ref,
    get_ref: impl Fn(&T) -> &Ref,
) -> bool {
    let matches = map
        .get(&reference.id)
        .map(|item| get_ref(item) == reference)
        .unwrap_or(false);
    if matches {
        map.remove(&reference.id);
    }
    matches
}

fn positive_graph_replacement(
    existing_ref: &Ref,
    existing_prov: Option<&GraphObjectProvenance>,
    candidate_ref: &Ref,
    candidate_prov: Option<&GraphObjectProvenance>,
) -> bool {
    if existing_ref == candidate_ref {
        return false;
    }
    let existing = existing_prov
        .cloned()
        .unwrap_or_else(|| GraphObjectProvenance {
            reference: existing_ref.clone(),
            serial: None,
            profile_confirmed: false,
        });
    let candidate = candidate_prov
        .cloned()
        .unwrap_or_else(|| GraphObjectProvenance {
            reference: candidate_ref.clone(),
            serial: None,
            profile_confirmed: false,
        });
    let same_serial = match (existing.serial, candidate.serial) {
        (Some(old_serial), Some(new_serial)) => old_serial == new_serial,
        _ => true,
    };
    if !existing.profile_confirmed && candidate.profile_confirmed && same_serial {
        return true;
    }
    matches!(
        (existing.serial, candidate.serial),
        (Some(old_serial), Some(new_serial)) if old_serial != new_serial
    )
}

fn enrich_playback_endpoint(existing: &mut PlaybackEndpoint, candidate: &PlaybackEndpoint) -> bool {
    let mut changed = false;
    if existing.card.is_none() && candidate.card.is_some() {
        existing.card = candidate.card.clone();
        changed = true;
    }
    if existing.profile.is_none() && candidate.profile.is_some() {
        existing.profile = candidate.profile.clone();
        changed = true;
    }
    if existing.port.is_none() && candidate.port.is_some() {
        existing.port = candidate.port.clone();
        changed = true;
    }
    if !existing.is_available && candidate.is_available {
        existing.is_available = true;
        changed = true;
    }
    changed
}

fn enrich_capture_endpoint(existing: &mut CaptureEndpoint, candidate: &CaptureEndpoint) -> bool {
    let mut changed = false;
    if existing.card.is_none() && candidate.card.is_some() {
        existing.card = candidate.card.clone();
        changed = true;
    }
    if existing.profile.is_none() && candidate.profile.is_some() {
        existing.profile = candidate.profile.clone();
        changed = true;
    }
    if existing.port.is_none() && candidate.port.is_some() {
        existing.port = candidate.port.clone();
        changed = true;
    }
    if !existing.is_available && candidate.is_available {
        existing.is_available = true;
        changed = true;
    }
    changed
}

fn is_known_action(action: &str) -> bool {
    matches!(
        action,
        "create_stream"
            | "authorize_route_endpoint"
            | "route"
            | "stop_media"
            | "close_stream"
            | "open_playback"
            | "open_capture"
            | "open_monitor"
            | "renew_media"
            | "set_session_route"
            | "set_stream_level"
            | "set_hardware_level"
            | "set_profile"
            | "set_privacy_block"
    )
}

fn action_requires_admission(action: &str) -> bool {
    !matches!(action, "stop_media" | "close_stream")
}

fn is_open_action(action: &str) -> bool {
    OPEN_ACTIONS.contains(&action)
}

fn is_media_lease_action(action: &str) -> bool {
    is_open_action(action) || action == "renew_media"
}

#[derive(Deserialize)]
struct MediaConfirmationFrame {
    method: String,
    media_offer: String,
    direction: String,
}

fn validate_media_confirmation(
    state: &State,
    conn_id: u64,
    offer_id: &str,
    now: u64,
    gate_now: Option<u64>,
) -> Result<(MediaOffer, AudioStream, Lease), ProtocolError> {
    let offer = state
        .media_offers
        .get(offer_id)
        .cloned()
        .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
    if offer.connection_id != conn_id {
        return Err(ProtocolError::new(ERR_NOT_AVAILABLE));
    }
    if now >= offer.expires_at_ns {
        return Err(ProtocolError::new(ERR_EXPIRED));
    }
    if !offer.consumed {
        return Err(ProtocolError::new(ERR_NOT_READY));
    }
    let stream = state
        .streams
        .get(&offer.stream.id)
        .cloned()
        .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
    let conn_process_ref = conn_process(state, conn_id);
    if Some(stream.creator_process.clone()) != conn_process_ref {
        return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
    }
    if stream.state != StreamState::Routed {
        return Err(ProtocolError::new(ERR_CONFLICT));
    }
    if let Some(endpoint) = &stream.endpoint {
        if stream.category == StreamCategory::Capture {
            capture_gate_decision(state, &endpoint.id, gate_now)?;
        }
        if matches!(
            stream.category,
            StreamCategory::Capture | StreamCategory::Monitor
        ) {
            require_consent_for(
                state,
                stream.creator_uid,
                stream.creator_process.clone(),
                stream.category,
                endpoint,
                now,
            )?;
        }
    }
    let lease = state
        .leases
        .get(&offer.lease.id)
        .cloned()
        .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
    if lease.state == LeaseState::Revoked {
        return Err(ProtocolError::new(ERR_REVOKED));
    }
    if now >= lease.expires_at_ns {
        return Err(ProtocolError::new(ERR_EXPIRED));
    }
    Ok((offer, stream, lease))
}

fn open_category(action: &str) -> Option<StreamCategory> {
    match action {
        "open_playback" => Some(StreamCategory::Playback),
        "open_capture" => Some(StreamCategory::Capture),
        "open_monitor" => Some(StreamCategory::Monitor),
        _ => None,
    }
}

fn validate_acquire_shape(params: &AcquireParams) -> Result<(), ProtocolError> {
    match params.action.as_str() {
        "create_stream" | "stop_media" | "close_stream" => {
            if params.binding.is_some() || params.intent.is_some() {
                return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
            }
        }
        "authorize_route_endpoint" | "route" | "renew_media" => {
            if params.binding.is_none() || params.intent.is_some() {
                return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
            }
        }
        "open_playback" | "open_capture" | "open_monitor" => {
            if params.binding.is_none() || params.intent.is_some() {
                return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
            }
        }
        "set_session_route" => {
            if params.binding.is_none() {
                return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
            }
            validate_session_route_payload(
                params
                    .intent
                    .as_ref()
                    .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?,
            )?;
        }
        "set_stream_level" => {
            if params.binding.is_none() || params.intent.is_some() {
                return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
            }
        }
        "set_hardware_level" => {
            if params.binding.is_some() {
                return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
            }
            validate_hardware_level_payload(
                params
                    .intent
                    .as_ref()
                    .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?,
            )?;
        }
        "set_profile" => {
            if params.binding.is_some() {
                return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
            }
            let intent = params
                .intent
                .as_ref()
                .and_then(Json::as_object)
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
            if !intent.get("profile").map(Json::is_object).unwrap_or(false) || intent.len() != 1 {
                return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
            }
        }
        "set_privacy_block" => {
            if params.binding.is_some() {
                return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
            }
            let intent = params
                .intent
                .as_ref()
                .and_then(Json::as_object)
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
            if !intent.get("blocked").map(Json::is_boolean).unwrap_or(false) || intent.len() != 1 {
                return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
            }
        }
        _ => return Err(ProtocolError::new(ERR_UNSUPPORTED)),
    }
    Ok(())
}

fn validate_execute_shape(params: &ExecuteParams) -> Result<(), ProtocolError> {
    match params.action.as_str() {
        "create_stream" => {
            if params.binding.is_some() {
                return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
            }
            let payload = params
                .payload
                .as_object()
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
            let category = payload
                .get("category")
                .and_then(Json::as_str)
                .and_then(StreamCategory::parse)
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
            let _ = category;
            if payload.len() != 1 {
                return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
            }
        }
        "open_playback" | "open_capture" | "open_monitor" => {
            if params.binding.is_none() {
                return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
            }
            if !params
                .payload
                .as_object()
                .map(|map| map.is_empty())
                .unwrap_or(false)
            {
                return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
            }
        }
        "route" => {
            if params.binding.is_none() {
                return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
            }
            let payload = params
                .payload
                .as_object()
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
            if !payload
                .get("endpoint")
                .map(Json::is_object)
                .unwrap_or(false)
                || !payload
                    .get("endpoint_lease")
                    .map(Json::is_object)
                    .unwrap_or(false)
                || !payload
                    .get("endpoint_capability")
                    .map(Json::is_string)
                    .unwrap_or(false)
                || payload
                    .get("endpoint_epoch")
                    .and_then(Json::as_u64)
                    .is_none()
            {
                return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
            }
            for key in payload.keys() {
                if !matches!(
                    key.as_str(),
                    "endpoint"
                        | "endpoint_lease"
                        | "endpoint_capability"
                        | "endpoint_epoch"
                        | "follow_route"
                ) {
                    return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
                }
            }
            if let Some(follow) = payload.get("follow_route") {
                if !follow.is_object() {
                    return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
                }
            }
        }
        "stop_media" | "close_stream" => {
            if params.binding.is_some() {
                return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
            }
            if !params
                .payload
                .as_object()
                .map(|map| map.is_empty())
                .unwrap_or(false)
            {
                return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
            }
        }
        "renew_media" => {
            if params.binding.is_none() {
                return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
            }
            let payload = params
                .payload
                .as_object()
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
            if !payload
                .get("previous_lease")
                .map(Json::is_object)
                .unwrap_or(false)
                || payload.len() != 1
            {
                return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
            }
        }
        "set_session_route" => {
            if params.binding.is_none() {
                return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
            }
            validate_session_route_payload(&params.payload)?;
        }
        "set_stream_level" => {
            if params.binding.is_none() {
                return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
            }
            let payload = params
                .payload
                .as_object()
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
            validate_stream_level_payload(payload)?;
        }
        "set_hardware_level" => {
            if params.binding.is_some() {
                return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
            }
            validate_hardware_level_payload(&params.payload)?;
        }
        "set_profile" => {
            if params.binding.is_some() {
                return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
            }
            let payload = params
                .payload
                .as_object()
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
            if !payload.get("profile").map(Json::is_object).unwrap_or(false) || payload.len() != 1 {
                return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
            }
        }
        "set_privacy_block" => {
            if params.binding.is_some() {
                return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
            }
            let payload = params
                .payload
                .as_object()
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
            if !payload
                .get("blocked")
                .map(Json::is_boolean)
                .unwrap_or(false)
                || payload.len() != 1
            {
                return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
            }
        }
        "authorize_route_endpoint" => return Err(ProtocolError::new(ERR_UNSUPPORTED)),
        _ => return Err(ProtocolError::new(ERR_UNSUPPORTED)),
    }
    Ok(())
}

fn validate_session_route_payload(payload: &Json) -> Result<(), ProtocolError> {
    let payload = payload
        .as_object()
        .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
    let direction = payload
        .get("direction")
        .and_then(Json::as_str)
        .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
    if !matches!(direction, "playback" | "capture") {
        return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
    }
    if !payload
        .get("endpoint")
        .map(Json::is_object)
        .unwrap_or(false)
        || payload.len() != 2
    {
        return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
    }
    Ok(())
}

fn validate_stream_level_payload(
    payload: &serde_json::Map<String, Json>,
) -> Result<(), ProtocolError> {
    if payload.len() != 1 {
        return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
    }
    if let Some(percent) = payload.get("percent") {
        let value = percent
            .as_u64()
            .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
        if value > 100 {
            return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
        }
    } else if let Some(muted) = payload.get("muted") {
        if !muted.is_boolean() {
            return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
        }
    } else {
        return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
    }
    Ok(())
}

fn validate_hardware_level_payload(payload: &Json) -> Result<(), ProtocolError> {
    let payload = payload
        .as_object()
        .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
    if !payload
        .get("control_ref")
        .map(Json::is_object)
        .unwrap_or(false)
        || payload.len() != 2
    {
        return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
    }
    if let Some(percent) = payload.get("percent") {
        let value = percent
            .as_u64()
            .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
        if value > 100 {
            return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
        }
    } else if let Some(muted) = payload.get("muted") {
        if !muted.is_boolean() {
            return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
        }
    } else {
        return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
    }
    Ok(())
}

fn execute_fingerprint(params: &ExecuteParams) -> String {
    let value = json!({
        "target": params.target,
        "binding": params.binding,
        "action": params.action,
        "payload": params.payload,
    });
    value.to_string()
}

fn backend_error(error: BackendError) -> ProtocolError {
    ProtocolError::with_detail(error.code, error.detail)
}

fn conn_process(state: &State, conn_id: u64) -> Option<ProcessRef> {
    state
        .connections
        .get(&conn_id)
        .map(|conn| conn.peer.process())
}

fn exact_attachment_context(context: &Context) -> bool {
    !context.login.id.is_empty()
        && !context.login.generation.is_empty()
        && !context.domain.id.is_empty()
        && !context.domain.generation.is_empty()
        && context.seat.is_some()
        && context
            .attachment_generation
            .as_ref()
            .map(|generation| !generation.is_empty())
            .unwrap_or(false)
        && context.scope.is_none()
}

fn same_attachment(left: &Context, right: &Context) -> bool {
    left.login.id == right.login.id
        && left.login.generation == right.login.generation
        && left.domain.id == right.domain.id
        && left.domain.generation == right.domain.generation
        && left.seat == right.seat
        && left.attachment_generation == right.attachment_generation
}

fn has_live_attachment(
    state: &State,
    context: &Context,
    liveness: &Arc<dyn ProcessLiveness>,
) -> bool {
    state.connections.values().any(|connection| {
        connection.context.as_ref() == Some(context)
            && liveness.is_alive(&connection.peer.process())
    })
}

fn current_role_for(
    state: &State,
    uid: u32,
    process: &ProcessRef,
    context: &Context,
    allowed: &[&str],
    now: u64,
    liveness: &Arc<dyn ProcessLiveness>,
) -> Option<RoleInstance> {
    state
        .roles
        .values()
        .find(|role| {
            role.uid == uid
                && role.process == *process
                && allowed.contains(&role.role.as_str())
                && role.expires_at_ns > now
                && role.context.as_ref() == Some(context)
                && liveness.is_alive(&role.process)
        })
        .cloned()
}

fn seal_roles(state: &mut State, role_refs: &[String], now: u64) {
    if role_refs.is_empty() {
        return;
    }
    let removed_delegates = state
        .route_delegates
        .iter()
        .filter(|(_, delegate)| role_refs.contains(&delegate.proxy_role_instance))
        .map(|(reference, _)| reference.clone())
        .collect::<BTreeSet<_>>();
    state
        .route_delegates
        .retain(|reference, _| !removed_delegates.contains(reference));
    for lease in state.leases.values_mut() {
        let role_bound = lease
            .role_instance
            .as_ref()
            .map(|role| role_refs.contains(role))
            .unwrap_or(false);
        let delegate_bound = lease
            .delegate
            .as_ref()
            .map(|delegate| removed_delegates.contains(&delegate.id))
            .unwrap_or(false);
        if (role_bound || delegate_bound)
            && matches!(lease.state, LeaseState::Issued | LeaseState::Effective)
        {
            lease.state = LeaseState::Revoked;
            if let Some(epoch) = state.gate_epochs.get_mut(&lease.gate_id) {
                *epoch += 1;
            }
        }
    }
    for record in state.route_requests.values_mut() {
        if record.state.is_terminal() {
            continue;
        }
        let prepared_role = record
            .prepared
            .as_ref()
            .map(|prepared| role_refs.contains(&prepared.role_instance))
            .unwrap_or(false);
        let delegate_removed = record
            .offer
            .as_ref()
            .map(|offer| removed_delegates.contains(&offer.delegate.id))
            .unwrap_or(false);
        if prepared_role || delegate_removed {
            invalidate_route_request(record);
        }
    }
    let _ = now;
}

fn seal_connection_dependents(state: &mut State, conn_id: u64, now: u64) {
    let _ = now;
    let removed_delegates = state
        .route_delegates
        .iter()
        .filter(|(_, delegate)| delegate.connection_id == conn_id)
        .map(|(reference, _)| reference.clone())
        .collect::<BTreeSet<_>>();
    state
        .route_delegates
        .retain(|reference, _| !removed_delegates.contains(reference));
    let disconnected = state.connections.get(&conn_id).cloned();
    for record in state.route_requests.values_mut() {
        if record.state.is_terminal() {
            continue;
        }
        let delegate_removed = record
            .offer
            .as_ref()
            .map(|offer| removed_delegates.contains(&offer.delegate.id))
            .unwrap_or(false);
        let origin_prepared = record
            .prepared
            .as_ref()
            .map(|prepared| prepared.connection_id == conn_id)
            .unwrap_or(false);
        let origin_connection = disconnected
            .as_ref()
            .map(|conn| {
                conn.peer.uid == record.sender.uid
                    && conn.peer.process() == record.sender.process
                    && conn.context.as_ref() == Some(&record.request.context)
            })
            .unwrap_or(false);
        if delegate_removed || origin_prepared || origin_connection {
            invalidate_route_request(record);
        }
    }
}

fn valid_delegate(
    state: &State,
    delegate_ref: &Ref,
    conn_id: u64,
    now: u64,
    liveness: &Arc<dyn ProcessLiveness>,
) -> Result<(RouteDelegate, RoleInstance), ProtocolError> {
    let delegate = state
        .route_delegates
        .get(&delegate_ref.id)
        .cloned()
        .ok_or_else(|| ProtocolError::new(ERR_NOT_AUTHORIZED))?;
    if delegate.reference.generation != delegate_ref.generation
        || delegate.connection_id != conn_id
        || now >= delegate.expires_at_ns
    {
        return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
    }
    let role = state
        .roles
        .get(&delegate.proxy_role_instance)
        .cloned()
        .ok_or_else(|| ProtocolError::new(ERR_NOT_AUTHORIZED))?;
    if role.role != ROLE_PROXY
        || role.uid != delegate.proxy_uid
        || role.process != delegate.proxy_process
        || role.context.as_ref() != Some(&delegate.context)
        || role.expires_at_ns <= now
        || !liveness.is_alive(&role.process)
    {
        return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
    }
    Ok((delegate, role))
}

fn offer_fingerprint(offer: &RouteDelegationOffer) -> String {
    serde_json::to_string(offer).unwrap_or_default()
}

fn subject_connection(sender: &BusSender, context: &Context) -> ConnectionInfo {
    ConnectionInfo {
        id: 0,
        peer: PeerIdentity {
            pid: sender.process.pid,
            uid: sender.uid,
            start_time: sender.process.start_time,
        },
        context: Some(context.clone()),
    }
}

fn validate_route_selection(
    state: &State,
    subject: &ConnectionInfo,
    request: &RouteDelegationRequest,
) -> Result<(), ProtocolError> {
    if state.locked_logins.contains(&request.context.login.id) {
        return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
    }
    validate_session_route_payload(&request.intent)?;
    let route = state
        .session_routes
        .get(&request.target.id)
        .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
    if route.reference.generation != request.target.generation {
        return Err(ProtocolError::new(ERR_STALE_GENERATION));
    }
    if !same_attachment(&route.context, &request.context) {
        return Err(ProtocolError::new(ERR_STALE_GENERATION));
    }
    let direction = request
        .intent
        .get("direction")
        .and_then(Json::as_str)
        .and_then(Direction::parse)
        .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
    if route.direction != direction {
        return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
    }
    let endpoint: Ref = serde_json::from_value(
        request
            .intent
            .get("endpoint")
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?,
    )
    .map_err(|_| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
    let endpoint_kind = match direction {
        Direction::Playback => "playback_endpoint",
        Direction::Capture => "capture_endpoint",
    };
    if endpoint.kind != endpoint_kind {
        return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
    }
    let binding = check_binding_usable(
        state,
        subject,
        &request.binding,
        &endpoint,
        "set_session_route",
    )?;
    if !find_endpoint(state, &endpoint)?.is_available {
        return Err(ProtocolError::new(ERR_NOT_AVAILABLE));
    }
    if !target_visible(state, subject, &endpoint, "set_session_route")? {
        return Err(ProtocolError::new(ERR_NOT_AVAILABLE));
    }
    if direction == Direction::Capture && binding.mode != BindingMode::StreamRoute {
        return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
    }
    check_card_exclusivity(state, subject, &endpoint)?;
    Ok(())
}

fn sender_attachment_matches(
    state: &State,
    sender: &BusSender,
    context: &Context,
    liveness: &Arc<dyn ProcessLiveness>,
) -> Result<(), ProtocolError> {
    if !liveness.is_alive(&sender.process) {
        return Err(ProtocolError::new(ERR_UNAUTHENTICATED));
    }
    if sender.bus_instance.is_empty()
        || sender.unique_name.is_empty()
        || sender.login_generation.is_empty()
    {
        return Err(ProtocolError::new(ERR_UNAUTHENTICATED));
    }
    let mut matches = state.connections.values().filter(|connection| {
        connection.peer.uid == sender.uid
            && connection.peer.process() == sender.process
            && liveness.is_alive(&connection.peer.process())
            && connection
                .context
                .as_ref()
                .map(|item| item.login.generation == sender.login_generation)
                .unwrap_or(false)
    });
    let Some(first) = matches.next() else {
        return Err(ProtocolError::new(ERR_UNAUTHENTICATED));
    };
    if matches.any(|connection| connection.context.as_ref() != first.context.as_ref()) {
        return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
    }
    let Some(first_context) = first.context.as_ref() else {
        return Err(ProtocolError::new(ERR_UNAUTHENTICATED));
    };
    if !same_attachment(first_context, context) {
        return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
    }
    Ok(())
}

fn valid_delegate_for_offer(
    state: &State,
    offer: &RouteDelegationOffer,
    now: u64,
    liveness: &Arc<dyn ProcessLiveness>,
) -> Result<(RouteDelegate, RoleInstance), ProtocolError> {
    let delegate = state
        .route_delegates
        .get(&offer.delegate.id)
        .cloned()
        .ok_or_else(|| ProtocolError::new(ERR_NOT_AUTHORIZED))?;
    if delegate.reference != offer.delegate || delegate.context != offer.context {
        return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
    }
    let Some(connection) = state.connections.get(&delegate.connection_id) else {
        return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
    };
    if !liveness.is_alive(&connection.peer.process()) {
        return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
    }
    valid_delegate(
        state,
        &offer.delegate,
        delegate.connection_id,
        now,
        liveness,
    )
}

fn current_delegate_for_context(
    state: &State,
    conn_id: u64,
    context: &Context,
    now: u64,
    liveness: &Arc<dyn ProcessLiveness>,
) -> Result<RouteDelegate, ProtocolError> {
    let candidates = state
        .route_delegates
        .values()
        .filter(|delegate| delegate.context == *context)
        .cloned()
        .collect::<Vec<_>>();
    if candidates.is_empty() {
        return Err(ProtocolError::new(ERR_NOT_READY));
    }
    let on_connection = candidates
        .iter()
        .filter(|delegate| delegate.connection_id == conn_id)
        .cloned()
        .collect::<Vec<_>>();
    if on_connection.is_empty() {
        let other_active = candidates.iter().any(|delegate| {
            state
                .connections
                .get(&delegate.connection_id)
                .map(|conn| liveness.is_alive(&conn.peer.process()))
                .unwrap_or(false)
                && valid_delegate(
                    state,
                    &delegate.reference,
                    delegate.connection_id,
                    now,
                    liveness,
                )
                .is_ok()
        });
        if other_active {
            return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
        }
        return Err(ProtocolError::new(ERR_NOT_READY));
    }
    if on_connection.len() != 1 {
        return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
    }
    let delegate = on_connection[0].clone();
    let Some(conn) = state.connections.get(&delegate.connection_id) else {
        return Err(ProtocolError::new(ERR_NOT_READY));
    };
    if !liveness.is_alive(&conn.peer.process()) {
        return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
    }
    let (validated, _) = valid_delegate(state, &delegate.reference, conn_id, now, liveness)?;
    Ok(validated)
}

fn expire_route_requests(state: &mut State, now: u64) {
    for record in state.route_requests.values_mut() {
        if record.state.is_terminal() {
            continue;
        }
        if now >= record.accept_by_ns {
            record.state = DelegationState::Cancelled;
            record.prepared = None;
            record.receipt = Some(json!({
                "status": "failed",
                "request_id": record.request.request_id,
                "error": {"code": "backend_timeout"},
            }));
        }
    }
    state
        .route_cancels
        .retain(|_, cancel| cancel.expires_at_ns.saturating_add(RESULT_RETENTION_NS) > now);
}

fn invalidate_route_request(record: &mut RouteRequestRecord) {
    if record.state.is_terminal() {
        return;
    }
    record.state = DelegationState::Cancelled;
    record.prepared = None;
    record.receipt = Some(json!({
        "status": "failed",
        "request_id": record.request.request_id,
        "error": {"code": ERR_NOT_AUTHORIZED},
    }));
}

fn route_request_terminal_error(record: &RouteRequestRecord) -> ProtocolError {
    if record.state == DelegationState::Cancelled
        && record
            .receipt
            .as_ref()
            .and_then(|receipt| receipt.get("error"))
            .and_then(|error| error.get("code"))
            .and_then(Json::as_str)
            == Some(ERR_NOT_AUTHORIZED)
    {
        ProtocolError::new(ERR_NOT_AUTHORIZED)
    } else {
        ProtocolError::new(ERR_REQUEST_EXPIRED)
    }
}

fn cancel_requests_for_delegates(state: &mut State, delegate_ids: &[String]) {
    for record in state.route_requests.values_mut() {
        if record.state.is_terminal() {
            continue;
        }
        let affected = record
            .offer
            .as_ref()
            .map(|offer| delegate_ids.contains(&offer.delegate.id))
            .unwrap_or(false);
        if affected {
            invalidate_route_request(record);
        }
    }
}

fn cancel_one_route_request(state: &mut State, request_id: &str) {
    if let Some(record) = state.route_requests.get_mut(request_id) {
        invalidate_route_request(record);
    }
}

fn update_delegated_receipt(
    state: &mut State,
    lease: &Lease,
    outcome: Result<&Json, &ProtocolError>,
) {
    let Some(request_id) = lease.delegated_request_id.as_ref() else {
        return;
    };
    let Some(record) = state.route_requests.get_mut(request_id) else {
        return;
    };
    match outcome {
        Ok(result) => {
            record.receipt = Some(result.clone());
        }
        Err(error) => {
            let status = if error.code == ERR_AUTHORITY_UNAVAILABLE || error.code == "failed" {
                "unknown"
            } else {
                "failed"
            };
            let code = if error.code == ERR_REVOKED {
                ERR_NOT_AUTHORIZED.to_string()
            } else {
                error.code.clone()
            };
            record.receipt = Some(json!({
                "status": status,
                "request_id": request_id,
                "error": {"code": code, "detail": error.detail},
            }));
        }
    }
}

fn require_role(
    state: &State,
    conn: &ConnectionInfo,
    context: &Context,
    allowed: &[&str],
    now: u64,
    liveness: &Arc<dyn ProcessLiveness>,
) -> Result<RoleInstance, ProtocolError> {
    for role in state.roles.values() {
        if role.uid != conn.peer.uid
            || role.process != conn.peer.process()
            || !allowed.contains(&role.role.as_str())
            || role.expires_at_ns <= now
            || !liveness.is_alive(&role.process)
        {
            continue;
        }
        let Some(role_context) = &role.context else {
            continue;
        };
        if role_context.login.id == context.login.id
            && role_context.login.generation == context.login.generation
            && role_context.domain.id == context.domain.id
            && role_context.domain.generation == context.domain.generation
            && role_context.attachment_generation == context.attachment_generation
            && role_context.seat == context.seat
        {
            return Ok(role.clone());
        }
    }
    Err(ProtocolError::new(ERR_NOT_AUTHORIZED))
}

fn check_system_permit(
    state: &State,
    conn: &ConnectionInfo,
    action: &str,
    target: &Ref,
    intent: &Json,
    now: u64,
) -> Result<SystemPermit, ProtocolError> {
    if let Some(source) = state.authorization.as_ref() {
        return source.system_permit(conn, action, target, intent, now);
    }
    state
        .system_permits
        .iter()
        .find(|permit| {
            permit.uid == conn.peer.uid
                && permit.process == conn.peer.process()
                && permit.action == action
                && permit.target == *target
                && permit.intent == *intent
                && !permit.revoked
                && permit.expires_at_ns > now
        })
        .cloned()
        .ok_or_else(|| ProtocolError::new(ERR_NOT_AUTHORIZED))
}

fn stream_for_conn<'a>(
    state: &'a State,
    conn: &ConnectionInfo,
    stream_ref: &Ref,
) -> Result<&'a AudioStream, ProtocolError> {
    let stream = stream_visible_to_connection(state, conn, stream_ref)?;
    if stream.creator_connection != conn.id {
        return Err(ProtocolError::new(ERR_NOT_AVAILABLE));
    }
    if stream.creator_uid != conn.peer.uid || stream.creator_process != conn.peer.process() {
        return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
    }
    Ok(stream)
}

fn stream_for_level_conn<'a>(
    state: &'a State,
    conn: &ConnectionInfo,
    stream_ref: &Ref,
) -> Result<&'a AudioStream, ProtocolError> {
    let stream = stream_visible_to_connection(state, conn, stream_ref)?;
    if stream.creator_connection != conn.id && !stream.level_grants.contains(&conn.id) {
        return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
    }
    if stream.creator_uid != conn.peer.uid && !stream.level_grants.contains(&conn.id) {
        return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
    }
    Ok(stream)
}

fn stream_visible_to_connection<'a>(
    state: &'a State,
    conn: &ConnectionInfo,
    stream_ref: &Ref,
) -> Result<&'a AudioStream, ProtocolError> {
    let stream = state
        .streams
        .get(&stream_ref.id)
        .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
    if stream.reference.generation != stream_ref.generation {
        return Err(ProtocolError::new(ERR_STALE_GENERATION));
    }
    let Some(context) = &conn.context else {
        return Err(ProtocolError::new(ERR_UNAUTHENTICATED));
    };
    if stream.context.login.id != context.login.id {
        return Err(ProtocolError::new(ERR_NOT_AVAILABLE));
    }
    if stream.context.domain.id != context.domain.id
        || stream.context.domain.generation != context.domain.generation
    {
        return Err(ProtocolError::new(ERR_STALE_GENERATION));
    }
    if stream.context.attachment_generation != context.attachment_generation {
        return Err(ProtocolError::new(ERR_STALE_GENERATION));
    }
    if stream.context.seat != context.seat {
        return Err(ProtocolError::new(ERR_NOT_AVAILABLE));
    }
    Ok(stream)
}

fn check_domain_target(
    _state: &State,
    conn: &ConnectionInfo,
    target: &Ref,
) -> Result<(), ProtocolError> {
    let Some(context) = &conn.context else {
        return Err(ProtocolError::new(ERR_UNAUTHENTICATED));
    };
    if target.kind != "domain" {
        return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
    }
    if target.id != context.domain.id || target.generation != context.domain.generation {
        return Err(ProtocolError::new(ERR_STALE_GENERATION));
    }
    Ok(())
}

fn check_binding_ready(
    state: &State,
    conn: &ConnectionInfo,
    binding_ref: &Ref,
) -> Result<Binding, ProtocolError> {
    let binding = state
        .bindings
        .get(&binding_ref.id)
        .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
    if binding.reference.generation != binding_ref.generation {
        return Err(ProtocolError::new(ERR_STALE_GENERATION));
    }
    let Some(context) = &conn.context else {
        return Err(ProtocolError::new(ERR_UNAUTHENTICATED));
    };
    if binding.seat.as_ref() != context.seat.as_ref() {
        return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
    }
    if binding.state == BindingState::Pending {
        return Err(ProtocolError::new(ERR_NOT_READY));
    }
    if binding.state != BindingState::Active {
        return Err(ProtocolError::new(ERR_CONFLICT));
    }
    let live_generation = match binding.resource.kind.as_str() {
        "audio_card" => state
            .cards
            .get(&binding.resource.id)
            .map(|item| item.reference.generation.clone()),
        "playback_endpoint" => state
            .playback_endpoints
            .get(&binding.resource.id)
            .map(|item| item.reference.generation.clone()),
        "capture_endpoint" => state
            .capture_endpoints
            .get(&binding.resource.id)
            .map(|item| item.reference.generation.clone()),
        "monitor_endpoint" => state
            .monitor_endpoints
            .get(&binding.resource.id)
            .map(|item| item.reference.generation.clone()),
        _ => None,
    };
    match live_generation {
        None => return Err(ProtocolError::new(ERR_NOT_AVAILABLE)),
        Some(generation) if generation != binding.resource.generation => {
            return Err(ProtocolError::new(ERR_STALE_GENERATION))
        }
        Some(_) => {}
    }
    Ok(binding.clone())
}

fn check_system_target(
    state: &State,
    conn: &ConnectionInfo,
    action: &str,
    target: &Ref,
    intent: &Json,
    now: u64,
) -> Result<(), ProtocolError> {
    match action {
        "set_hardware_level" => {
            let view = find_endpoint(state, target)?;
            let Some(published) = view.control_ref else {
                return Err(ProtocolError::new(ERR_UNSUPPORTED));
            };
            let intent_control: Ref = serde_json::from_value(
                intent
                    .get("control_ref")
                    .cloned()
                    .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?,
            )
            .map_err(|_| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
            if intent_control.kind != published.kind || intent_control.id != published.id {
                return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
            }
            if intent_control.generation != published.generation {
                return Err(ProtocolError::new(ERR_STALE_GENERATION));
            }
            let conflict = state.leases.values().any(|lease| {
                lease.action == "set_hardware_level"
                    && lease.state == LeaseState::Issued
                    && lease.expires_at_ns > now
                    && lease
                        .intent
                        .as_ref()
                        .and_then(|value| value.get("control_ref"))
                        .and_then(|value| serde_json::from_value::<Ref>(value.clone()).ok())
                        .map(|item| item.id == published.id)
                        .unwrap_or(false)
            });
            if conflict {
                return Err(ProtocolError::new(ERR_CONFLICT));
            }
        }
        "set_profile" => {
            if target.kind != "audio_card" {
                return Err(ProtocolError::new(ERR_UNSUPPORTED));
            }
            let card = state
                .cards
                .get(&target.id)
                .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
            if card.reference.generation != target.generation {
                return Err(ProtocolError::new(ERR_STALE_GENERATION));
            }
            let profile: Ref = serde_json::from_value(
                intent
                    .get("profile")
                    .cloned()
                    .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?,
            )
            .map_err(|_| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
            let belongs = state
                .profiles
                .get(&profile.id)
                .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
            if belongs.card.id != card.reference.id
                || belongs.reference.generation != profile.generation
            {
                return Err(ProtocolError::new(ERR_STALE_GENERATION));
            }
            let conflict = state.leases.values().any(|lease| {
                lease.action == "set_profile"
                    && lease.state == LeaseState::Issued
                    && lease.expires_at_ns > now
                    && lease.target.id == target.id
            });
            if conflict {
                return Err(ProtocolError::new(ERR_CONFLICT));
            }
        }
        "set_privacy_block" => {
            if target.kind != "capture_endpoint" {
                return Err(ProtocolError::new(ERR_UNSUPPORTED));
            }
            let endpoint = state
                .capture_endpoints
                .get(&target.id)
                .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
            if endpoint.reference.generation != target.generation {
                return Err(ProtocolError::new(ERR_STALE_GENERATION));
            }
            let _ = conn;
            let conflict = state.leases.values().any(|lease| {
                lease.action == "set_privacy_block"
                    && lease.state == LeaseState::Issued
                    && lease.expires_at_ns > now
                    && lease.target.id == target.id
            });
            if conflict {
                return Err(ProtocolError::new(ERR_CONFLICT));
            }
        }
        _ => return Err(ProtocolError::new(ERR_UNSUPPORTED)),
    }
    Ok(())
}

fn target_visible(
    state: &State,
    conn: &ConnectionInfo,
    target: &Ref,
    action: &str,
) -> Result<bool, ProtocolError> {
    let Some(context) = &conn.context else {
        return Ok(false);
    };
    match target.kind.as_str() {
        "audio_card" => {
            let card = state.cards.get(&target.id);
            let Some(card) = card else {
                return Ok(false);
            };
            if card.reference.generation != target.generation {
                return Err(ProtocolError::new(ERR_STALE_GENERATION));
            }
            Ok(state.bindings.values().any(|binding| {
                binding.state == BindingState::Active
                    && binding.seat.as_ref() == context.seat.as_ref()
                    && binding.resource.kind == "audio_card"
                    && binding.resource.id == target.id
            }))
        }
        "audio_profile" => {
            let profile = state
                .profiles
                .get(&target.id)
                .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
            if profile.reference.generation != target.generation {
                return Err(ProtocolError::new(ERR_STALE_GENERATION));
            }
            Ok(card_bound_to_seat(state, context, &profile.card.id))
        }
        "audio_port" => {
            let port = state
                .ports
                .get(&target.id)
                .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
            if port.reference.generation != target.generation {
                return Err(ProtocolError::new(ERR_STALE_GENERATION));
            }
            Ok(card_bound_to_seat(state, context, &port.card.id))
        }
        "playback_endpoint" | "capture_endpoint" | "monitor_endpoint" => {
            let _endpoint = find_endpoint(state, target)?;
            if action == "open_capture"
                || action == "open_monitor"
                || action == "set_privacy_block"
                || action == "route"
            {
                // Capture/Monitor need a direct endpoint binding and matching kind.
                if target.kind == "playback_endpoint" && action == "route" {
                    return Ok(endpoint_visible(state, context, target));
                }
            }
            Ok(endpoint_visible(state, context, target))
        }
        "audio_stream" => {
            let stream = state
                .streams
                .get(&target.id)
                .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
            if stream.reference.generation != target.generation {
                return Err(ProtocolError::new(ERR_STALE_GENERATION));
            }
            Ok(stream.context.login.id == context.login.id)
        }
        "session_route" => {
            let route = state
                .session_routes
                .get(&target.id)
                .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
            if route.reference.generation != target.generation {
                return Err(ProtocolError::new(ERR_STALE_GENERATION));
            }
            Ok(route.context.login.id == context.login.id)
        }
        "domain" => {
            if target.id != context.domain.id || target.generation != context.domain.generation {
                return Err(ProtocolError::new(ERR_STALE_GENERATION));
            }
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn card_bound_to_seat(state: &State, context: &Context, card_id: &str) -> bool {
    state.bindings.values().any(|binding| {
        binding.state == BindingState::Active
            && binding.seat.as_ref() == context.seat.as_ref()
            && binding.resource.kind == "audio_card"
            && binding.resource.id == card_id
    })
}

fn endpoint_visible(state: &State, context: &Context, target: &Ref) -> bool {
    let card_id = match target.kind.as_str() {
        "playback_endpoint" => state
            .playback_endpoints
            .get(&target.id)
            .and_then(|item| item.card.clone()),
        "capture_endpoint" => state
            .capture_endpoints
            .get(&target.id)
            .and_then(|item| item.card.clone()),
        "monitor_endpoint" => state.monitor_endpoints.get(&target.id).and_then(|item| {
            state
                .playback_endpoints
                .get(&item.playback_endpoint.id)
                .and_then(|playback| playback.card.clone())
        }),
        _ => None,
    };
    if let Some(ref card) = card_id {
        if state.bindings.values().any(|binding| {
            binding.mode == BindingMode::ExclusiveCard
                && binding.state == BindingState::Active
                && binding.resource.id == card.id
                && binding.seat.as_ref() != context.seat.as_ref()
        }) {
            return false;
        }
    }
    state.bindings.values().any(|binding| {
        binding.state == BindingState::Active
            && binding.seat.as_ref() == context.seat.as_ref()
            && ((binding.resource.kind == target.kind && binding.resource.id == target.id)
                || (binding.resource.kind == "audio_card"
                    && card_id
                        .as_ref()
                        .map(|card| card.id == binding.resource.id)
                        .unwrap_or(false)))
    })
}

fn find_endpoint(state: &State, target: &Ref) -> Result<EndpointView, ProtocolError> {
    match target.kind.as_str() {
        "playback_endpoint" => {
            let item = state
                .playback_endpoints
                .get(&target.id)
                .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
            if item.reference.generation != target.generation {
                return Err(ProtocolError::new(ERR_STALE_GENERATION));
            }
            Ok(EndpointView {
                card: item.card.clone(),
                control_ref: item.control_ref.clone(),
                is_available: item.is_available,
                audience: None,
                playback_source: None,
            })
        }
        "capture_endpoint" => {
            let item = state
                .capture_endpoints
                .get(&target.id)
                .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
            if item.reference.generation != target.generation {
                return Err(ProtocolError::new(ERR_STALE_GENERATION));
            }
            Ok(EndpointView {
                card: item.card.clone(),
                control_ref: item.control_ref.clone(),
                is_available: item.is_available,
                audience: None,
                playback_source: None,
            })
        }
        "monitor_endpoint" => {
            let item = state
                .monitor_endpoints
                .get(&target.id)
                .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
            if item.reference.generation != target.generation {
                return Err(ProtocolError::new(ERR_STALE_GENERATION));
            }
            Ok(EndpointView {
                card: state
                    .playback_endpoints
                    .get(&item.playback_endpoint.id)
                    .and_then(|playback| playback.card.clone()),
                control_ref: None,
                is_available: item.is_available,
                audience: Some(item.audience.clone()),
                playback_source: Some(item.playback_endpoint.clone()),
            })
        }
        _ => Err(ProtocolError::new(ERR_INVALID_ARGUMENT)),
    }
}

pub struct EndpointView {
    pub card: Option<Ref>,
    pub control_ref: Option<Ref>,
    pub is_available: bool,
    pub audience: Option<String>,
    pub playback_source: Option<Ref>,
}

fn check_binding_usable(
    state: &State,
    conn: &ConnectionInfo,
    binding_ref: &Ref,
    endpoint: &Ref,
    action: &str,
) -> Result<Binding, ProtocolError> {
    let binding = check_binding_ready(state, conn, binding_ref)?;
    let context = conn
        .context
        .as_ref()
        .ok_or_else(|| ProtocolError::new(ERR_UNAUTHENTICATED))?;
    let view = find_endpoint(state, endpoint)?;
    let expected = match binding.mode {
        BindingMode::ExclusiveCard => view.card.as_ref().map(|card| card.id.clone()),
        BindingMode::SharedEndpoint => {
            if endpoint.kind != "playback_endpoint" {
                return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
            }
            Some(endpoint.id.clone())
        }
        BindingMode::StreamRoute => Some(endpoint.id.clone()),
    };
    if expected.as_deref() != Some(binding.resource.id.as_str()) {
        return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
    }
    if binding.mode == BindingMode::ExclusiveCard {
        if let Some(card) = view.card.as_ref() {
            if binding.resource.generation != card.generation {
                return Err(ProtocolError::new(ERR_STALE_GENERATION));
            }
        }
    } else if binding.resource.generation != endpoint.generation {
        return Err(ProtocolError::new(ERR_STALE_GENERATION));
    }
    if binding.mode == BindingMode::ExclusiveCard
        && !state.bindings.values().any(|direct| {
            direct.state == BindingState::Active
                && direct.seat.as_ref() == context.seat.as_ref()
                && direct.resource.kind == endpoint.kind
                && direct.resource.id == endpoint.id
                && direct.resource.generation == endpoint.generation
        })
    {
        return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
    }
    let _ = action;
    Ok(binding.clone())
}

fn check_card_exclusivity(
    state: &State,
    conn: &ConnectionInfo,
    endpoint: &Ref,
) -> Result<(), ProtocolError> {
    let view = find_endpoint(state, endpoint)?;
    let Some(card) = view.card else {
        return Ok(());
    };
    let context = conn
        .context
        .as_ref()
        .ok_or_else(|| ProtocolError::new(ERR_UNAUTHENTICATED))?;
    if state.bindings.values().any(|binding| {
        binding.mode == BindingMode::ExclusiveCard
            && binding.state == BindingState::Active
            && binding.resource.id == card.id
            && binding.seat.as_ref() != context.seat.as_ref()
    }) {
        return Err(ProtocolError::new(ERR_CONFLICT));
    }
    Ok(())
}

fn endpoint_ref_for_stream(
    state: &State,
    endpoint: &Ref,
    category: StreamCategory,
) -> Result<Ref, ProtocolError> {
    let expected = match category {
        StreamCategory::Playback => "playback_endpoint",
        StreamCategory::Capture => "capture_endpoint",
        StreamCategory::Monitor => "monitor_endpoint",
    };
    if endpoint.kind != expected {
        return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
    }
    let view = find_endpoint(state, endpoint)?;
    if !view.is_available {
        return Err(ProtocolError::new(ERR_NOT_AVAILABLE));
    }
    Ok(endpoint.clone())
}

fn check_session_route_target(
    state: &State,
    conn: &ConnectionInfo,
    params: &AcquireParams,
) -> Result<(), ProtocolError> {
    let route = state
        .session_routes
        .get(&params.target.id)
        .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
    if route.reference.generation != params.target.generation {
        return Err(ProtocolError::new(ERR_STALE_GENERATION));
    }
    let Some(context) = &conn.context else {
        return Err(ProtocolError::new(ERR_UNAUTHENTICATED));
    };
    if route.context.login.id != context.login.id
        || route.context.login.generation != context.login.generation
        || route.context.domain.id != context.domain.id
        || route.context.domain.generation != context.domain.generation
        || route.context.attachment_generation != context.attachment_generation
        || route.context.seat != context.seat
    {
        return Err(ProtocolError::new(ERR_STALE_GENERATION));
    }
    let intent = params
        .intent
        .as_ref()
        .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
    let direction = intent
        .get("direction")
        .and_then(Json::as_str)
        .and_then(Direction::parse)
        .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
    if direction != route.direction {
        return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
    }
    let endpoint: Ref = serde_json::from_value(
        intent
            .get("endpoint")
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?,
    )
    .map_err(|_| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
    let expected_kind = match direction {
        Direction::Playback => "playback_endpoint",
        Direction::Capture => "capture_endpoint",
    };
    if endpoint.kind != expected_kind {
        return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
    }
    if let Some(binding) = &params.binding {
        let binding_view =
            check_binding_usable(state, conn, binding, &endpoint, "set_session_route")?;
        if !find_endpoint(state, &endpoint)?.is_available {
            return Err(ProtocolError::new(ERR_NOT_AVAILABLE));
        }
        if !target_visible(state, conn, &endpoint, "set_session_route")? {
            return Err(ProtocolError::new(ERR_NOT_AVAILABLE));
        }
        if direction == Direction::Capture && binding_view.mode != BindingMode::StreamRoute {
            return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
        }
    } else {
        return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
    }
    check_card_exclusivity(state, conn, &endpoint)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn execute_action(
    state: &mut State,
    backend: &dyn AudioGraphBackend,
    liveness: &Arc<dyn ProcessLiveness>,
    conn: &ConnectionInfo,
    params: &ExecuteParams,
    generation: &str,
    now: u64,
    gate_now: &dyn Fn() -> Option<u64>,
    refresh_gate: &dyn Fn() -> Option<GatePoll>,
    undo: &mut Option<ActionUndo>,
) -> Result<Json, ProtocolError> {
    if params.meta.authority_generation != generation {
        return Err(ProtocolError::new(ERR_STALE_GENERATION));
    }
    let lease = state
        .leases
        .get(&params.lease.id)
        .cloned()
        .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
    if lease.reference.generation != params.lease.generation
        || lease.connection_id != conn.id
        || lease.action != params.action
        || lease.target != params.target
        || lease.binding != params.binding
    {
        return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
    }
    if lease.capability != params.capability {
        return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
    }
    let delegated = lease.delegate.is_some() || lease.delegated_request_id.is_some();
    let effective_conn = if delegated {
        if params.action != "set_session_route" {
            return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
        }
        let origin_context = lease
            .origin_context
            .as_ref()
            .ok_or_else(|| ProtocolError::new(ERR_NOT_AUTHORIZED))?;
        if params.meta.context != *origin_context {
            return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
        }
        let delegate_ref = lease
            .delegate
            .as_ref()
            .ok_or_else(|| ProtocolError::new(ERR_NOT_AUTHORIZED))?;
        let (delegate, _) = valid_delegate(state, delegate_ref, conn.id, now, liveness)?;
        if delegate.context != *origin_context || lease.origin_uid != Some(delegate.proxy_uid) {
            return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
        }
        let origin_role_ref = lease
            .role_instance
            .as_ref()
            .ok_or_else(|| ProtocolError::new(ERR_NOT_AUTHORIZED))?;
        let origin_role = state
            .roles
            .get(origin_role_ref)
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_NOT_AUTHORIZED))?;
        if !matches!(origin_role.role.as_str(), ROLE_SHELL | ROLE_SETTINGS)
            || Some(origin_role.uid) != lease.origin_uid
            || lease.origin_process.as_ref() != Some(&origin_role.process)
            || origin_role.context.as_ref() != Some(origin_context)
            || origin_role.expires_at_ns <= now
            || !liveness.is_alive(&origin_role.process)
        {
            return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
        }
        let origin_connection_id = lease
            .origin_connection_id
            .ok_or_else(|| ProtocolError::new(ERR_NOT_AUTHORIZED))?;
        let origin_connection = state
            .connections
            .get(&origin_connection_id)
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_NOT_AUTHORIZED))?;
        if origin_connection.peer.uid != origin_role.uid
            || origin_connection.peer.process() != origin_role.process
            || origin_connection.context.as_ref() != Some(origin_context)
            || !liveness.is_alive(&origin_connection.peer.process())
        {
            return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
        }
        if let Some(request_id) = lease.delegated_request_id.as_ref() {
            let record = state
                .route_requests
                .get(request_id)
                .ok_or_else(|| ProtocolError::new(ERR_NOT_AUTHORIZED))?;
            if record.state != DelegationState::Redeemed {
                return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
            }
            let prepared = record
                .prepared
                .as_ref()
                .ok_or_else(|| ProtocolError::new(ERR_NOT_AUTHORIZED))?;
            if prepared.role_instance != *origin_role_ref
                || prepared.connection_id != origin_connection_id
            {
                return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
            }
        }
        origin_connection
    } else {
        if Some(&params.meta.context) != conn.context.as_ref() {
            return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
        }
        if let Some(role_ref) = &lease.role_instance {
            let role = state
                .roles
                .get(role_ref)
                .cloned()
                .ok_or_else(|| ProtocolError::new(ERR_NOT_AUTHORIZED))?;
            if role.expires_at_ns <= now
                || !liveness.is_alive(&role.process)
                || role.uid != conn.peer.uid
                || role.process != conn.peer.process()
                || role.context.as_ref() != conn.context.as_ref()
            {
                return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
            }
        }
        conn.clone()
    };
    if params.meta.expected_revision != state.revision {
        return Err(ProtocolError::new(ERR_STALE_REVISION));
    }
    let current_epoch = state.gate_epochs.get(&lease.gate_id).copied().unwrap_or(1);
    if lease.state == LeaseState::Revoked
        || params.revocation_epoch != lease.revocation_epoch
        || current_epoch != lease.revocation_epoch
    {
        return Err(ProtocolError::new(ERR_REVOKED));
    }
    if now >= lease.expires_at_ns || lease.state == LeaseState::Expired {
        return Err(ProtocolError::new(ERR_EXPIRED));
    }
    match params.action.as_str() {
        "create_stream" => execute_create_stream(state, conn, params),
        "route" => execute_route(state, conn, params, now),
        "open_playback" | "open_capture" | "open_monitor" => execute_open(
            state,
            backend,
            conn,
            &lease,
            params,
            now,
            gate_now,
            refresh_gate,
        ),
        "renew_media" => {
            execute_renew_media(state, conn, &lease, params, now, gate_now, refresh_gate)
        }
        "stop_media" => execute_stop_media(state, backend, conn, params, now),
        "close_stream" => execute_close_stream(state, backend, conn, params, now),
        "set_session_route" => execute_session_route(
            state,
            backend,
            &effective_conn,
            &lease,
            params,
            now,
            gate_now,
            refresh_gate,
            undo,
        ),
        "set_stream_level" => execute_stream_level(state, conn, &lease, params, now),
        "set_hardware_level" | "set_profile" | "set_privacy_block" => execute_system_write(
            state,
            backend,
            conn,
            &lease,
            params,
            now,
            gate_now,
            refresh_gate,
            undo,
        ),
        "authorize_route_endpoint" => Err(ProtocolError::new(ERR_NOT_AUTHORIZED)),
        _ => Err(ProtocolError::new(ERR_UNSUPPORTED)),
    }
}

fn execute_create_stream(
    state: &mut State,
    conn: &ConnectionInfo,
    params: &ExecuteParams,
) -> Result<Json, ProtocolError> {
    let context = conn
        .context
        .clone()
        .ok_or_else(|| ProtocolError::new(ERR_UNAUTHENTICATED))?;
    if context.attachment_generation.is_none() || state.locked_logins.contains(&context.login.id) {
        return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
    }
    check_domain_target(state, conn, &params.target)?;
    let category = params
        .payload
        .get("category")
        .and_then(Json::as_str)
        .and_then(StreamCategory::parse)
        .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
    let reference = Ref::new("audio_stream", &reference_id(), &reference_id());
    let stream = AudioStream {
        reference: reference.clone(),
        creator_uid: conn.peer.uid,
        creator_process: conn.peer.process(),
        creator_connection: conn.id,
        level_grants: Vec::new(),
        context,
        category,
        state: StreamState::Created,
        endpoint: None,
        endpoint_binding: None,
        follow_route: None,
        level: StreamLevel::default(),
        open_lease: None,
    };
    state.streams.insert(reference.id.clone(), stream);
    Ok(json!({
        "status": "applied",
        "stream": reference,
        "category": category.as_str(),
        "state": "created",
        "endpoint": Json::Null,
    }))
}

fn execute_route(
    state: &mut State,
    conn: &ConnectionInfo,
    params: &ExecuteParams,
    now: u64,
) -> Result<Json, ProtocolError> {
    let stream = stream_for_conn(state, conn, &params.target)?.clone();
    if !matches!(
        stream.state,
        StreamState::Created | StreamState::Routed | StreamState::Suspended
    ) {
        return Err(ProtocolError::new(ERR_CONFLICT));
    }
    let endpoint: Ref = serde_json::from_value(
        params
            .payload
            .get("endpoint")
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?,
    )
    .map_err(|_| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
    let endpoint = endpoint_ref_for_stream(state, &endpoint, stream.category)?;
    if !target_visible(state, conn, &endpoint, "route")? {
        return Err(ProtocolError::new(ERR_NOT_AVAILABLE));
    }
    let binding_ref = params
        .binding
        .as_ref()
        .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
    let binding = check_binding_usable(state, conn, binding_ref, &endpoint, "route")?;
    if binding.mode == BindingMode::SharedEndpoint && stream.category != StreamCategory::Playback {
        return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
    }
    check_card_exclusivity(state, conn, &endpoint)?;
    let follow = match params.payload.get("follow_route") {
        Some(value) => Some(
            serde_json::from_value::<Ref>(value.clone())
                .map_err(|_| ProtocolError::new(ERR_INVALID_ARGUMENT))?,
        ),
        None => None,
    };
    if let Some(follow) = &follow {
        if stream.category == StreamCategory::Monitor {
            return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
        }
        let route = state
            .session_routes
            .get(&follow.id)
            .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
        if route.reference.generation != follow.generation {
            return Err(ProtocolError::new(ERR_STALE_GENERATION));
        }
        if route.context.login.id != stream.context.login.id
            || route.context.domain.id != stream.context.domain.id
            || route.context.attachment_generation != stream.context.attachment_generation
            || route.direction.as_str() != stream.category.as_str()
        {
            return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
        }
        match &route.endpoint {
            None => return Err(ProtocolError::new(ERR_NOT_READY)),
            Some(resolved)
                if resolved.id != endpoint.id || resolved.generation != endpoint.generation =>
            {
                return Err(ProtocolError::new(ERR_CONFLICT))
            }
            Some(_) => {}
        }
    }
    let endpoint_lease_ref: Ref = serde_json::from_value(
        params
            .payload
            .get("endpoint_lease")
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?,
    )
    .map_err(|_| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
    let endpoint_capability = params
        .payload
        .get("endpoint_capability")
        .and_then(Json::as_str)
        .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
    let endpoint_epoch = params
        .payload
        .get("endpoint_epoch")
        .and_then(Json::as_u64)
        .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
    let endpoint_lease = state
        .leases
        .get(&endpoint_lease_ref.id)
        .cloned()
        .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
    if endpoint_lease.reference.generation != endpoint_lease_ref.generation
        || endpoint_lease.action != "authorize_route_endpoint"
        || endpoint_lease.connection_id != conn.id
        || endpoint_lease.target != endpoint
        || endpoint_lease.binding.as_ref() != Some(binding_ref)
        || endpoint_lease.capability != endpoint_capability
    {
        return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
    }
    let epoch = state
        .gate_epochs
        .get(&endpoint_lease.gate_id)
        .copied()
        .unwrap_or(1);
    if endpoint_epoch != endpoint_lease.revocation_epoch || epoch != endpoint_lease.revocation_epoch
    {
        return Err(ProtocolError::new(ERR_REVOKED));
    }
    if endpoint_lease.state == LeaseState::Revoked {
        return Err(ProtocolError::new(ERR_REVOKED));
    }
    if now >= endpoint_lease.expires_at_ns || endpoint_lease.state == LeaseState::Expired {
        return Err(ProtocolError::new(ERR_EXPIRED));
    }
    if let Some(entry) = state.streams.get_mut(&stream.reference.id) {
        entry.endpoint = Some(endpoint.clone());
        entry.endpoint_binding = Some(binding_ref.clone());
        entry.follow_route = follow.clone();
        entry.state = StreamState::Routed;
    }
    Ok(json!({
        "status": "applied",
        "stream": stream.reference,
        "state": "routed",
        "endpoint": endpoint,
        "binding": binding_ref,
        "route_lease": params.lease,
        "follow_route": follow,
    }))
}

fn execute_stop_media(
    state: &mut State,
    backend: &dyn AudioGraphBackend,
    conn: &ConnectionInfo,
    params: &ExecuteParams,
    now: u64,
) -> Result<Json, ProtocolError> {
    let stream = stream_for_conn(state, conn, &params.target)?.clone();
    if stream.state == StreamState::Stopped {
        return Ok(json!({"status": "applied", "stream": stream.reference, "state": "stopped"}));
    }
    let record = close_stream_media_record(state, backend, &stream.reference.id, now);
    for lease in state.leases.values_mut() {
        if lease.target.id == stream.reference.id
            && is_media_lease_action(&lease.action)
            && lease.state != LeaseState::Revoked
        {
            lease.state = LeaseState::Revoked;
            if let Some(epoch) = state.gate_epochs.get_mut(&lease.gate_id) {
                *epoch += 1;
            }
        }
    }
    if record
        .as_ref()
        .map(|item| item.result != "stopped")
        .unwrap_or(false)
    {
        return Ok(json!({
            "status": "unknown",
            "stream": stream.reference,
            "state": "quarantined",
        }));
    }
    let next_state = if stream.endpoint.is_some() {
        StreamState::Routed
    } else {
        StreamState::Suspended
    };
    if let Some(entry) = state.streams.get_mut(&stream.reference.id) {
        entry.state = next_state;
        entry.open_lease = None;
    }
    Ok(json!({
        "status": "applied",
        "stream": stream.reference,
        "state": next_state.as_str(),
    }))
}

fn execute_close_stream(
    state: &mut State,
    backend: &dyn AudioGraphBackend,
    conn: &ConnectionInfo,
    params: &ExecuteParams,
    now: u64,
) -> Result<Json, ProtocolError> {
    let stream = stream_for_conn(state, conn, &params.target)?.clone();
    let record = close_stream_media_record(state, backend, &stream.reference.id, now);
    for lease in state.leases.values_mut() {
        if lease.target.id == stream.reference.id
            && lease.reference.id != params.lease.id
            && lease.state != LeaseState::Revoked
        {
            lease.state = LeaseState::Revoked;
            if let Some(epoch) = state.gate_epochs.get_mut(&lease.gate_id) {
                *epoch += 1;
            }
        }
    }
    if record
        .as_ref()
        .map(|item| item.result != "stopped")
        .unwrap_or(false)
    {
        return Ok(json!({
            "status": "unknown",
            "stream": stream.reference,
            "state": "quarantined",
        }));
    }
    if let Some(entry) = state.streams.get_mut(&stream.reference.id) {
        entry.state = StreamState::Stopped;
        entry.endpoint = None;
        entry.endpoint_binding = None;
        entry.follow_route = None;
        entry.open_lease = None;
    }
    Ok(json!({
        "status": "applied",
        "stream": stream.reference,
        "state": "stopped",
    }))
}

#[allow(clippy::too_many_arguments)]
fn execute_open(
    state: &mut State,
    backend: &dyn AudioGraphBackend,
    conn: &ConnectionInfo,
    lease: &Lease,
    params: &ExecuteParams,
    now: u64,
    gate_now: &dyn Fn() -> Option<u64>,
    refresh_gate: &dyn Fn() -> Option<GatePoll>,
) -> Result<Json, ProtocolError> {
    let category =
        open_category(&params.action).ok_or_else(|| ProtocolError::new(ERR_UNSUPPORTED))?;
    let stream = stream_for_conn(state, conn, &params.target)?.clone();
    if state.quarantined_streams.contains(&stream.reference.id) {
        return Err(ProtocolError::new(ERR_CONFLICT));
    }
    if stream.category != category {
        return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
    }
    if stream.state != StreamState::Routed {
        return Err(ProtocolError::new(ERR_CONFLICT));
    }
    if state.media_offers.values().any(|offer| {
        offer.stream.id == stream.reference.id
            && !offer.confirmed
            && offer.accepted
            && now < offer.expires_at_ns
    }) {
        return Err(ProtocolError::new(ERR_CONFLICT));
    }
    let binding = params
        .binding
        .as_ref()
        .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
    if stream.endpoint_binding.as_ref() != Some(binding) {
        return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
    }
    let endpoint = stream
        .endpoint
        .clone()
        .ok_or_else(|| ProtocolError::new(ERR_NOT_READY))?;
    let view = find_endpoint(state, &endpoint)?;
    if !view.is_available {
        return Err(ProtocolError::new(ERR_NOT_AVAILABLE));
    }
    if category == StreamCategory::Capture {
        if let Some(poll) = refresh_gate() {
            state.apply_gate_poll(&poll, now);
        }
        capture_gate_decision(state, &endpoint.id, gate_now())?;
        require_consent(state, conn, StreamCategory::Capture, &endpoint, now)?;
        check_reservation(
            state,
            StreamCategory::Capture,
            &endpoint.id,
            &stream.reference.id,
        )?;
    }
    if category == StreamCategory::Monitor {
        require_consent(state, conn, StreamCategory::Monitor, &endpoint, now)?;
        let source = view
            .playback_source
            .clone()
            .ok_or_else(|| ProtocolError::new(ERR_NOT_READY))?;
        let shared_mix = state.bindings.values().any(|binding| {
            binding.mode == BindingMode::SharedEndpoint
                && binding.state == BindingState::Active
                && binding.resource.id == source.id
        }) || state
            .streams
            .values()
            .filter(|item| {
                item.state == StreamState::Active && item.category == StreamCategory::Playback
            })
            .filter(|item| {
                item.endpoint.as_ref().map(|item| item.id.as_str()) == Some(source.id.as_str())
            })
            .map(|item| item.context.login.id.clone())
            .collect::<BTreeSet<_>>()
            .len()
            > 1;
        if shared_mix {
            return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
        }
        if let Some(audience) = view.audience.as_ref() {
            let context = conn
                .context
                .as_ref()
                .ok_or_else(|| ProtocolError::new(ERR_UNAUTHENTICATED))?;
            if audience != &context.login.id && audience != "same_audience" {
                return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
            }
        }
        check_reservation(
            state,
            StreamCategory::Monitor,
            &endpoint.id,
            &stream.reference.id,
        )?;
    }
    if category == StreamCategory::Playback {
        // Shared playback endpoints mix at the sink; no reservation is taken.
    }
    let offer = random_hex(16);
    let expires_at_ns = now
        .saturating_add(MEDIA_OFFER_TTL_NS)
        .min(lease.expires_at_ns);
    let media_offer = MediaOffer {
        offer: offer.clone(),
        connection_id: conn.id,
        stream: stream.reference.clone(),
        lease: lease.reference.clone(),
        expires_at_ns,
        accepted: true,
        consumed: false,
        confirmed: false,
    };
    state.media_offers.insert(offer.clone(), media_offer);
    if category == StreamCategory::Capture || category == StreamCategory::Monitor {
        state.reservations.insert(
            (category.as_str().to_string(), endpoint.id.clone()),
            stream.reference.id.clone(),
        );
    }
    let _ = backend;
    Ok(json!({
        "status": "accepted",
        "stream": stream.reference,
        "state": "routed",
        "media_offer": offer,
        "offer_expires_at_ns": expires_at_ns,
        "lease": lease.reference,
        "request_id": params.meta.request_id,
    }))
}

fn require_consent(
    state: &State,
    conn: &ConnectionInfo,
    category: StreamCategory,
    endpoint: &Ref,
    now: u64,
) -> Result<(), ProtocolError> {
    require_consent_for(
        state,
        conn.peer.uid,
        conn.peer.process(),
        category,
        endpoint,
        now,
    )
}

fn require_consent_for(
    state: &State,
    uid: u32,
    process: ProcessRef,
    category: StreamCategory,
    endpoint: &Ref,
    now: u64,
) -> Result<(), ProtocolError> {
    if let Some(source) = state.authorization.as_ref() {
        return source
            .consent(uid, process, category, endpoint, now)
            .map(|_| ());
    }
    let allowed = state.consents.iter().any(|consent| {
        consent.uid == uid
            && consent.process == process
            && consent.category == category
            && consent.endpoint.id == endpoint.id
            && consent.endpoint.generation == endpoint.generation
            && !consent.revoked
            && consent.expires_at_ns > now
    });
    if allowed {
        Ok(())
    } else {
        Err(ProtocolError::new(ERR_NOT_AUTHORIZED))
    }
}

fn check_reservation(
    state: &State,
    category: StreamCategory,
    endpoint_id: &str,
    stream_id: &str,
) -> Result<(), ProtocolError> {
    if let Some(owner) = state
        .reservations
        .get(&(category.as_str().to_string(), endpoint_id.to_string()))
    {
        if owner != stream_id {
            return Err(ProtocolError::new(ERR_CONFLICT));
        }
    }
    Ok(())
}

fn execute_renew_media(
    state: &mut State,
    conn: &ConnectionInfo,
    lease: &Lease,
    params: &ExecuteParams,
    now: u64,
    gate_now: &dyn Fn() -> Option<u64>,
    refresh_gate: &dyn Fn() -> Option<GatePoll>,
) -> Result<Json, ProtocolError> {
    let stream = stream_for_conn(state, conn, &params.target)?.clone();
    if stream.state != StreamState::Active {
        return Err(ProtocolError::new(ERR_NOT_READY));
    }
    if stream.category == StreamCategory::Capture {
        if let Some(endpoint) = stream.endpoint.as_ref() {
            if let Some(poll) = refresh_gate() {
                state.apply_gate_poll(&poll, now);
            }
            capture_gate_decision(state, &endpoint.id, gate_now())?;
        }
    }
    let previous: Ref = serde_json::from_value(
        params
            .payload
            .get("previous_lease")
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?,
    )
    .map_err(|_| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
    let old = state
        .leases
        .get(&previous.id)
        .cloned()
        .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
    if old.reference.generation != previous.generation
        || old.connection_id != conn.id
        || !is_media_lease_action(&old.action)
        || old.target != stream.reference
        || old.state == LeaseState::Revoked
        || now >= old.expires_at_ns
    {
        return Err(ProtocolError::new(ERR_EXPIRED));
    }
    if stream.open_lease.as_ref().map(|item| item.id.as_str()) != Some(previous.id.as_str()) {
        return Err(ProtocolError::new(ERR_CONFLICT));
    }
    // The new lease replaces the old one atomically; the old ticket no longer opens doors.
    let new_lease = state
        .leases
        .get(&lease.reference.id)
        .cloned()
        .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
    let new_expiry = new_lease.expires_at_ns;
    if let Some(old_mut) = state.leases.get_mut(&old.reference.id) {
        old_mut.state = LeaseState::Revoked;
    }
    if let Some(new_mut) = state.leases.get_mut(&lease.reference.id) {
        new_mut.expires_at_ns = new_expiry;
        new_mut.state = LeaseState::Effective;
    }
    if let Some(stream_mut) = state.streams.get_mut(&stream.reference.id) {
        stream_mut.open_lease = Some(lease.reference.clone());
    }
    Ok(json!({
        "status": "applied",
        "stream": stream.reference,
        "lease": lease.reference,
        "expires_at_ns": new_expiry,
        "state": "active",
        "new_handle": false,
    }))
}

fn execute_stream_level(
    state: &mut State,
    conn: &ConnectionInfo,
    lease: &Lease,
    params: &ExecuteParams,
    now: u64,
) -> Result<Json, ProtocolError> {
    let _ = now;
    let stream = stream_for_level_conn(state, conn, &params.target)?.clone();
    if stream.endpoint.is_none() {
        return Err(ProtocolError::new(ERR_NOT_READY));
    }
    if let Some(intent) = &lease.intent {
        if intent != &params.payload {
            return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
        }
    }
    let payload = params
        .payload
        .as_object()
        .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
    let stream = state.streams.get_mut(&params.target.id).unwrap();
    if let Some(percent) = payload.get("percent").and_then(Json::as_u64) {
        stream.level.percent = percent as u8;
        stream.level.muted = false;
    } else if let Some(muted) = payload.get("muted").and_then(Json::as_bool) {
        stream.level.muted = muted;
    }
    Ok(json!({
        "status": "applied",
        "stream": stream.reference,
        "level": stream.level,
        "hardware_touched": false,
    }))
}

#[allow(clippy::too_many_arguments)]
fn execute_system_write(
    state: &mut State,
    backend: &dyn AudioGraphBackend,
    conn: &ConnectionInfo,
    lease: &Lease,
    params: &ExecuteParams,
    now: u64,
    gate_now: &dyn Fn() -> Option<u64>,
    refresh_gate: &dyn Fn() -> Option<GatePoll>,
    undo: &mut Option<ActionUndo>,
) -> Result<Json, ProtocolError> {
    if let Some(intent) = &lease.intent {
        if intent != &params.payload {
            return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
        }
    }
    let intent = lease
        .intent
        .as_ref()
        .ok_or_else(|| ProtocolError::new(ERR_NOT_AUTHORIZED))?;
    check_system_permit(state, conn, &params.action, &params.target, intent, now)?;
    match params.action.as_str() {
        "set_hardware_level" => {
            let payload = params
                .payload
                .as_object()
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
            let control_ref: Ref = serde_json::from_value(
                payload
                    .get("control_ref")
                    .cloned()
                    .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?,
            )
            .map_err(|_| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
            let view = find_endpoint(state, &params.target)?;
            let published = view
                .control_ref
                .ok_or_else(|| ProtocolError::new(ERR_UNSUPPORTED))?;
            if published.kind != control_ref.kind
                || published.id != control_ref.id
                || published.generation != control_ref.generation
            {
                return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
            }
            let control_matches = state
                .hardware_controls
                .get(&control_ref.id)
                .map(|item| item.reference == control_ref)
                .unwrap_or(false);
            if !control_matches {
                return Err(ProtocolError::new(ERR_STALE_GENERATION));
            }
            let previous_level = state
                .hardware_controls
                .get(&control_ref.id)
                .map(|control| crate::model::HardwareLevel {
                    percent: control.percent,
                    muted: control.muted,
                })
                .or_else(|| {
                    state
                        .playback_endpoints
                        .get(&params.target.id)
                        .and_then(|endpoint| endpoint.hardware_level)
                })
                .or_else(|| {
                    state
                        .capture_endpoints
                        .get(&params.target.id)
                        .and_then(|endpoint| endpoint.hardware_level)
                });
            let actual = backend
                .set_hardware_level(&control_ref, params.payload.clone())
                .map_err(backend_error)?;
            let level = HardwareLevel {
                percent: actual.percent,
                muted: actual.muted,
            };
            for endpoint in state.playback_endpoints.values_mut() {
                if endpoint.control_ref.as_ref() == Some(&actual.reference) {
                    endpoint.hardware_level = Some(level);
                }
            }
            for endpoint in state.capture_endpoints.values_mut() {
                if endpoint.control_ref.as_ref() == Some(&actual.reference) {
                    endpoint.hardware_level = Some(level);
                }
            }
            state
                .hardware_controls
                .insert(actual.reference.id.clone(), actual.clone());
            if let Some(previous) = previous_level {
                *undo = Some(ActionUndo::Graph(GraphUndo::HardwareLevel {
                    control: control_ref,
                    previous,
                }));
            }
            Ok(json!({
                "status": "applied",
                "control_ref": actual.reference,
                "percent": actual.percent,
                "muted": actual.muted,
                "scope": "system",
            }))
        }
        "set_profile" => {
            let payload = params
                .payload
                .as_object()
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
            let profile: Ref = serde_json::from_value(
                payload
                    .get("profile")
                    .cloned()
                    .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?,
            )
            .map_err(|_| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
            let card = state
                .cards
                .get(&params.target.id)
                .cloned()
                .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
            if card.reference.generation != params.target.generation {
                return Err(ProtocolError::new(ERR_STALE_GENERATION));
            }
            let belongs = state
                .profiles
                .get(&profile.id)
                .map(|item| {
                    item.card.id == card.reference.id
                        && item.reference.generation == profile.generation
                })
                .unwrap_or(false);
            if !belongs {
                return Err(ProtocolError::new(ERR_NOT_AVAILABLE));
            }
            let previous_profile = card.active_profile.clone();
            // Seal the card before applying the new profile.
            let endpoint_ids = state
                .playback_endpoints
                .values()
                .filter(|item| {
                    item.card.as_ref().map(|item| item.id.as_str())
                        == Some(card.reference.id.as_str())
                })
                .map(|item| item.reference.id.clone())
                .chain(
                    state
                        .capture_endpoints
                        .values()
                        .filter(|item| {
                            item.card.as_ref().map(|item| item.id.as_str())
                                == Some(card.reference.id.as_str())
                        })
                        .map(|item| item.reference.id.clone()),
                )
                .collect::<Vec<_>>();
            for endpoint_id in &endpoint_ids {
                revoke_endpoint_streams(state, backend, endpoint_id, now, None);
            }
            let backend_card = state.backend_ref(&card.reference);
            let snapshot = match backend.set_profile(&backend_card, &profile) {
                Ok(snapshot) => snapshot,
                Err(error) => {
                    let record = RevocationReadback {
                        revocation_id: reference_id(),
                        request_id: Some(params.meta.request_id.clone()),
                        group: state.supervisor_group.clone(),
                        stream: None,
                        endpoint: None,
                        gate_id: card.reference.id.clone(),
                        revocation_epoch: 2,
                        result: "quarantined".into(),
                        closed_at_ns: now,
                        evidence: format!(
                            "profile switch failed; old configuration unverified: {}",
                            error.detail
                        ),
                    };
                    state.revocations.push(record);
                    return Ok(json!({
                        "status": "unknown",
                        "error": "profile_switch_unverified",
                        "quarantined": true,
                        "card": card.reference,
                    }));
                }
            };
            state.retire_card_graph(&card.reference.id);
            state.cards.remove(&card.reference.id);
            state
                .profiles
                .retain(|_, item| item.card.id != card.reference.id);
            state
                .ports
                .retain(|_, item| item.card.id != card.reference.id);
            state.playback_endpoints.retain(|_, item| {
                item.card.as_ref().map(|card| card.id.as_str()) != Some(card.reference.id.as_str())
            });
            state.capture_endpoints.retain(|_, item| {
                item.card.as_ref().map(|card| card.id.as_str()) != Some(card.reference.id.as_str())
            });
            if state.physical_gate_enabled {
                state.raw_refs.clear();
                state.gate_statuses.clear();
            } else {
                state.load_graph(snapshot);
            }
            for stream in state.streams.values_mut() {
                if stream
                    .endpoint
                    .as_ref()
                    .map(|endpoint| endpoint_ids.contains(&endpoint.id))
                    .unwrap_or(false)
                {
                    stream.state = StreamState::Suspended;
                    stream.endpoint = None;
                    stream.endpoint_binding = None;
                    stream.open_lease = None;
                }
            }
            for route in state.session_routes.values_mut() {
                if route
                    .endpoint
                    .as_ref()
                    .map(|endpoint| endpoint_ids.contains(&endpoint.id))
                    .unwrap_or(false)
                {
                    route.endpoint = None;
                    route.binding = None;
                    route.audience_revision += 1;
                }
            }
            let new_endpoints = state
                .playback_endpoints
                .values()
                .filter(|item| {
                    item.card.as_ref().map(|item| item.id.as_str())
                        == Some(card.reference.id.as_str())
                })
                .map(|item| item.reference.clone())
                .chain(
                    state
                        .capture_endpoints
                        .values()
                        .filter(|item| {
                            item.card.as_ref().map(|item| item.id.as_str())
                                == Some(card.reference.id.as_str())
                        })
                        .map(|item| item.reference.clone()),
                )
                .collect::<Vec<_>>();
            if let Some(previous) = previous_profile {
                *undo = Some(ActionUndo::Graph(GraphUndo::Profile {
                    card: card.reference.clone(),
                    previous,
                }));
            }
            Ok(json!({
                "status": "applied",
                "card": state.cards.get(&card.reference.id).map(|item| item.reference.clone()),
                "profile": profile,
                "endpoints": new_endpoints,
                "streams": "suspended_until_rerouted",
            }))
        }
        "set_privacy_block" => {
            let payload = params
                .payload
                .as_object()
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
            let blocked = payload
                .get("blocked")
                .and_then(Json::as_bool)
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
            if params.target.kind != "capture_endpoint" {
                return Err(ProtocolError::new(ERR_UNSUPPORTED));
            }
            if !state.capture_endpoints.contains_key(&params.target.id) {
                return Err(ProtocolError::new(ERR_NOT_AVAILABLE));
            }
            let previous_policy = state
                .capture_endpoints
                .get(&params.target.id)
                .map(|endpoint| endpoint.policy_blocked)
                .unwrap_or(false);
            let backend_target = state.backend_ref(&params.target);
            let readback = backend
                .set_privacy_block(&backend_target, blocked)
                .map_err(backend_error)?;
            state
                .policy_privacy
                .insert(params.target.id.clone(), blocked);
            let stop_now = gate_now().unwrap_or(now);
            // A physical gate poll sees the policy change and any evidence loss
            // that occurred during the blocking write. Without a gate runtime the
            // policy block itself stops active capture and is accounted for here.
            let revoked = match refresh_gate() {
                Some(poll) if !poll.statuses.is_empty() || !state.physical_gate_enabled => {
                    state.apply_gate_poll(&poll, stop_now)
                }
                Some(_) => state.apply_gate_loss("physical_gate_evidence_lost", stop_now),
                None if blocked => {
                    revoke_capture_endpoint(state, backend, &params.target.id, stop_now)
                }
                None => Vec::new(),
            };
            let (applicability, hardware_gate) =
                gate_receipt_fields(state, &params.target.id, gate_now());
            let physical = if applicability == PhysicalGateApplicability::Applicable {
                hardware_gate
            } else {
                None
            };
            if let Some(endpoint) = state.capture_endpoints.get_mut(&params.target.id) {
                endpoint.policy_blocked = readback.policy_blocked;
                endpoint.physical_gate_applicability = Some(applicability);
                endpoint.physical_blocked = physical;
                endpoint.is_capture_allowed = endpoint_is_capture_allowed(
                    readback.policy_blocked,
                    physical,
                    Some(applicability),
                );
            }
            let capture_allowed =
                endpoint_is_capture_allowed(readback.policy_blocked, physical, Some(applicability));
            let target_revoked = revoked
                .iter()
                .filter(|record| {
                    record
                        .endpoint
                        .as_ref()
                        .map(|endpoint| endpoint.id == params.target.id)
                        .unwrap_or(false)
                })
                .collect::<Vec<_>>();
            let stopped = target_revoked
                .iter()
                .filter(|record| record.result == "stopped")
                .count();
            let unproven = target_revoked.len() - stopped;
            if unproven > 0 {
                return Ok(json!({
                    "status": "unknown",
                    "error": "privacy_block_stop_unverified",
                    "quarantined": true,
                    "endpoint": params.target,
                    "policy_blocked": readback.policy_blocked,
                    "physical_gate_applicability": applicability,
                    "hardware_gate": hardware_gate,
                    "hardware_blocked": hardware_gate,
                    "capture_allowed": capture_allowed,
                    "stopped": stopped,
                    "unproven": unproven,
                }));
            }
            *undo = Some(ActionUndo::Graph(GraphUndo::Privacy {
                endpoint: params.target.clone(),
                previous_policy,
            }));
            Ok(json!({
                "status": "applied",
                "endpoint": params.target,
                "policy_blocked": readback.policy_blocked,
                "physical_gate_applicability": applicability,
                "hardware_gate": hardware_gate,
                "hardware_blocked": hardware_gate,
                "capture_allowed": capture_allowed,
                "stopped": stopped,
            }))
        }
        _ => Err(ProtocolError::new(ERR_UNSUPPORTED)),
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_session_route(
    state: &mut State,
    backend: &dyn AudioGraphBackend,
    conn: &ConnectionInfo,
    lease: &Lease,
    params: &ExecuteParams,
    now: u64,
    gate_now: &dyn Fn() -> Option<u64>,
    refresh_gate: &dyn Fn() -> Option<GatePoll>,
    undo: &mut Option<ActionUndo>,
) -> Result<Json, ProtocolError> {
    let intent = params
        .payload
        .as_object()
        .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
    if lease.intent.as_ref() != Some(&params.payload) {
        return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
    }
    let direction = intent
        .get("direction")
        .and_then(Json::as_str)
        .and_then(Direction::parse)
        .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
    let endpoint: Ref = serde_json::from_value(
        intent
            .get("endpoint")
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?,
    )
    .map_err(|_| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
    let binding_ref = params
        .binding
        .as_ref()
        .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))?;
    let route = state
        .session_routes
        .get(&params.target.id)
        .cloned()
        .ok_or_else(|| ProtocolError::new(ERR_NOT_AVAILABLE))?;
    if route.reference.generation != params.target.generation {
        return Err(ProtocolError::new(ERR_STALE_GENERATION));
    }
    if route.direction != direction {
        return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
    }
    let binding = check_binding_usable(state, conn, binding_ref, &endpoint, "set_session_route")?;
    check_card_exclusivity(state, conn, &endpoint)?;
    let endpoint_kind = match direction {
        Direction::Playback => "playback_endpoint",
        Direction::Capture => "capture_endpoint",
    };
    if endpoint.kind != endpoint_kind {
        return Err(ProtocolError::new(ERR_INVALID_ARGUMENT));
    }
    if !find_endpoint(state, &endpoint)?.is_available {
        return Err(ProtocolError::new(ERR_NOT_AVAILABLE));
    }
    if !target_visible(state, conn, &endpoint, "set_session_route")? {
        return Err(ProtocolError::new(ERR_NOT_AVAILABLE));
    }
    // Capture selection requires an existing input route permission, never consent for capture.
    if direction == Direction::Capture && binding.mode != BindingMode::StreamRoute {
        return Err(ProtocolError::new(ERR_NOT_AUTHORIZED));
    }
    // Only streams following this session route move; fixed endpoints stay untouched.
    let affected = state
        .streams
        .values()
        .filter(|stream| {
            stream.follow_route.as_ref().map(|item| item.id.as_str())
                == Some(route.reference.id.as_str())
                && stream.context.login.id == route.context.login.id
                && stream.context.domain.id == route.context.domain.id
                && stream.context.domain.generation == route.context.domain.generation
                && stream.context.attachment_generation == route.context.attachment_generation
                && stream.context.seat == route.context.seat
                && stream.category.as_str() == direction.as_str()
                && stream.state != StreamState::Stopped
        })
        .map(|stream| stream.reference.id.clone())
        .collect::<Vec<_>>();
    let mut pending_offers = Vec::new();
    for offer in state.media_offers.values() {
        if !offer.confirmed && affected.contains(&offer.stream.id) && now < offer.expires_at_ns {
            pending_offers.push(offer.offer.clone());
        }
    }
    if !pending_offers.is_empty() {
        return Err(ProtocolError::new(ERR_CONFLICT));
    }
    let previous_endpoint = route.endpoint.clone();
    let previous_binding = route.binding.clone();
    let previous_streams = affected
        .iter()
        .filter_map(|stream_id| state.streams.get(stream_id).cloned())
        .collect::<Vec<_>>();
    let leases_before = state.leases.keys().cloned().collect::<BTreeSet<_>>();
    let mut graph_changed = false;
    // Pre-validate every affected stream before mutating anything.
    for stream_id in &affected {
        let stream = state.streams.get(stream_id).unwrap().clone();
        if stream.state == StreamState::Active && stream.category == StreamCategory::Capture {
            require_consent_for(
                state,
                stream.creator_uid,
                stream.creator_process.clone(),
                StreamCategory::Capture,
                &endpoint,
                now,
            )?;
        }
        if stream.state == StreamState::Active && stream.category == StreamCategory::Capture {
            if let Some(poll) = refresh_gate() {
                state.apply_gate_poll(&poll, now);
            }
            capture_gate_decision(state, &endpoint.id, gate_now())?;
            check_card_exclusivity(state, conn, &endpoint)?;
            check_reservation(state, StreamCategory::Capture, &endpoint.id, stream_id)?;
        }
    }
    let mut switched = Vec::new();
    for stream_id in &affected {
        let stream = state.streams.get(stream_id).unwrap().clone();
        if stream.state == StreamState::Active {
            let backend_endpoint = state.backend_ref(&endpoint);
            let result = backend
                .switch_route(stream_id, &backend_endpoint)
                .map_err(backend_error)?;
            graph_changed = true;
            if !result.verified {
                *undo = Some(session_route_undo(
                    state,
                    &route,
                    direction,
                    previous_endpoint.clone(),
                    previous_binding.clone(),
                    &previous_streams,
                    &leases_before,
                ));
                return Ok(json!({
                    "status": "unknown",
                    "route": route.reference,
                    "streams": affected,
                    "error": "graph_switch_unverified",
                }));
            }
            // Replace the media lease target binding without extending its deadline.
            if let Some(old_lease_ref) = &stream.open_lease {
                if let Some(old) = state.leases.get(old_lease_ref.id.as_str()).cloned() {
                    let new_lease_ref = Ref::new("lease", &reference_id(), &reference_id());
                    let mut new_lease = old.clone();
                    new_lease.reference = new_lease_ref.clone();
                    new_lease.binding = Some(binding_ref.clone());
                    new_lease.revocation_epoch = 1;
                    new_lease.expires_at_ns = old.expires_at_ns.min(lease.expires_at_ns);
                    new_lease.state = LeaseState::Effective;
                    let gate_id = reference_id();
                    state.gate_epochs.insert(gate_id.clone(), 1);
                    new_lease.gate_id = gate_id;
                    state.leases.insert(new_lease_ref.id.clone(), new_lease);
                    if let Some(old_mut) = state.leases.get_mut(&old_lease_ref.id) {
                        old_mut.state = LeaseState::Revoked;
                    }
                    if let Some(stream_mut) = state.streams.get_mut(stream_id) {
                        stream_mut.open_lease = Some(new_lease_ref.clone());
                        stream_mut.endpoint = Some(endpoint.clone());
                        stream_mut.endpoint_binding = Some(binding_ref.clone());
                    }
                    switched.push(json!({"stream": stream.reference, "lease": new_lease_ref}));
                    continue;
                }
            }
        }
        if let Some(stream_mut) = state.streams.get_mut(stream_id) {
            stream_mut.endpoint = Some(endpoint.clone());
            stream_mut.endpoint_binding = Some(binding_ref.clone());
        }
        switched.push(json!({"stream": stream.reference, "state": stream.state}));
    }
    if affected.is_empty() {
        let backend_endpoint = state.backend_ref(&endpoint);
        let result = backend
            .set_session_default(&route.reference.id, direction, &backend_endpoint)
            .map_err(backend_error)?;
        graph_changed = true;
        if !result.verified {
            *undo = Some(session_route_undo(
                state,
                &route,
                direction,
                previous_endpoint.clone(),
                previous_binding.clone(),
                &previous_streams,
                &leases_before,
            ));
            return Ok(json!({
                "status": "unknown",
                "route": route.reference,
                "error": "session_default_unverified",
            }));
        }
    }
    if let Some(route_mut) = state.session_routes.get_mut(&route.reference.id) {
        route_mut.endpoint = Some(endpoint.clone());
        route_mut.binding = Some(binding_ref.clone());
        route_mut.audience_revision += 1;
    }
    if graph_changed {
        *undo = Some(session_route_undo(
            state,
            &route,
            direction,
            previous_endpoint,
            previous_binding,
            &previous_streams,
            &leases_before,
        ));
    }
    Ok(json!({
        "status": "applied",
        "request_id": params.meta.request_id,
        "route": route.reference,
        "direction": direction.as_str(),
        "endpoint": endpoint,
        "binding": binding_ref,
        "affected_streams": switched,
        "audience_revision": state.session_routes.get(&route.reference.id).map(|item| item.audience_revision).unwrap_or_default(),
    }))
}

fn session_route_undo(
    state: &State,
    route: &SessionRoute,
    direction: Direction,
    previous_endpoint: Option<Ref>,
    previous_binding: Option<Ref>,
    previous_streams: &[AudioStream],
    leases_before: &BTreeSet<String>,
) -> ActionUndo {
    ActionUndo::Graph(GraphUndo::SessionRoute {
        route: route.reference.clone(),
        direction,
        previous_default: previous_endpoint.clone(),
        previous_endpoint,
        previous_binding,
        previous_streams: previous_streams.to_vec(),
        created_leases: state
            .leases
            .keys()
            .filter(|lease_id| !leases_before.contains(*lease_id))
            .cloned()
            .collect(),
    })
}

/// Reverses the graph write an action performed before its post-commit gate
/// check failed. State-only fields are restored to the captured values; a
/// backend that cannot prove the reversal is reported as unproven instead of
/// being counted as withdrawn.
fn withdraw_action(
    state: &mut State,
    undo: Option<ActionUndo>,
    now: u64,
) -> Result<(), ProtocolError> {
    match undo {
        None => Ok(()),
        Some(ActionUndo::OpenOffer(offer)) => {
            offer_failure(state, &offer, now);
            Ok(())
        }
        Some(ActionUndo::Graph(undo)) => withdraw_graph(state, undo),
    }
}

fn withdraw_graph(state: &mut State, undo: GraphUndo) -> Result<(), ProtocolError> {
    let backend = state.backend.clone();
    match undo {
        GraphUndo::HardwareLevel { control, previous } => {
            backend
                .set_hardware_level(
                    &control,
                    json!({"percent": previous.percent, "muted": previous.muted}),
                )
                .map_err(backend_error)?;
            for endpoint in state.playback_endpoints.values_mut() {
                if endpoint.control_ref.as_ref().map(|item| item.id.as_str())
                    == Some(control.id.as_str())
                {
                    endpoint.hardware_level = Some(previous);
                }
            }
            for endpoint in state.capture_endpoints.values_mut() {
                if endpoint.control_ref.as_ref().map(|item| item.id.as_str())
                    == Some(control.id.as_str())
                {
                    endpoint.hardware_level = Some(previous);
                }
            }
            if let Some(entry) = state.hardware_controls.get_mut(&control.id) {
                entry.percent = previous.percent;
                entry.muted = previous.muted;
            }
        }
        GraphUndo::Profile { card, previous } => {
            let backend_card = state.backend_ref(&card);
            let snapshot = backend
                .set_profile(&backend_card, &previous)
                .map_err(backend_error)?;
            state.retire_card_graph(&card.id);
            if state.physical_gate_enabled {
                state.raw_refs.clear();
                state.gate_statuses.clear();
                state.replace_graph(GraphSnapshot::empty());
            } else {
                state.replace_graph(snapshot);
            }
        }
        GraphUndo::Privacy {
            endpoint,
            previous_policy,
        } => {
            let backend_endpoint = state.backend_ref(&endpoint);
            let readback = backend
                .set_privacy_block(&backend_endpoint, previous_policy)
                .map_err(backend_error)?;
            state
                .policy_privacy
                .insert(endpoint.id.clone(), previous_policy);
            if let Some(capture) = state.capture_endpoints.get_mut(&endpoint.id) {
                capture.policy_blocked = readback.policy_blocked;
                capture.is_capture_allowed = endpoint_is_capture_allowed(
                    readback.policy_blocked,
                    capture.physical_blocked,
                    capture.physical_gate_applicability,
                );
            }
        }
        GraphUndo::SessionRoute {
            route,
            direction,
            previous_default,
            previous_endpoint,
            previous_binding,
            previous_streams,
            created_leases,
        } => {
            for previous_stream in &previous_streams {
                if let Some(old_endpoint) = previous_stream.endpoint.as_ref() {
                    let backend_endpoint = state.backend_ref(old_endpoint);
                    let result = backend
                        .switch_route(&previous_stream.reference.id, &backend_endpoint)
                        .map_err(backend_error)?;
                    if !result.verified {
                        return Err(ProtocolError::with_detail(
                            ERR_AUTHORITY_UNAVAILABLE,
                            format!(
                                "session-route rollback for {} was not verified",
                                previous_stream.reference.id
                            ),
                        ));
                    }
                }
                state.streams.insert(
                    previous_stream.reference.id.clone(),
                    previous_stream.clone(),
                );
            }
            if previous_streams.is_empty() {
                let Some(previous) = previous_default.as_ref() else {
                    return Err(ProtocolError::with_detail(
                        ERR_AUTHORITY_UNAVAILABLE,
                        "session default cannot be withdrawn because no previous endpoint was recorded",
                    ));
                };
                let backend_previous = state.backend_ref(previous);
                let result = backend
                    .set_session_default(&route.id, direction, &backend_previous)
                    .map_err(backend_error)?;
                if !result.verified {
                    return Err(ProtocolError::with_detail(
                        ERR_AUTHORITY_UNAVAILABLE,
                        "session-default rollback was not verified",
                    ));
                }
            }
            if let Some(route_mut) = state.session_routes.get_mut(&route.id) {
                route_mut.endpoint = previous_endpoint;
                route_mut.binding = previous_binding;
            }
            for lease_id in created_leases {
                state.leases.remove(&lease_id);
            }
        }
    }
    Ok(())
}

fn offer_failure(state: &mut State, offer: &MediaOffer, now: u64) {
    let backend = state.backend.clone();
    let _ = close_stream_media_record(state, &*backend, &offer.stream.id, now);
    if let Some(entry) = state.media_offers.get_mut(&offer.offer) {
        entry.accepted = false;
    }
    if let Some(lease) = state.leases.get_mut(&offer.lease.id) {
        lease.state = LeaseState::Expired;
    }
    if let Some(stream) = state.streams.get_mut(&offer.stream.id) {
        if stream.state == StreamState::Active {
            stream.state = StreamState::Routed;
        }
    }
    update_open_request_result(
        state,
        offer,
        json!({"status": "failed", "stream": offer.stream, "error": "offer_expired"}),
    );
}

fn update_open_request_result(state: &mut State, offer: &MediaOffer, result: Json) {
    if let Some(record) = state.request_results.values_mut().find(|record| {
        record.result.get("media_offer").and_then(Json::as_str) == Some(offer.offer.as_str())
    }) {
        record.result = result;
    }
}

fn expire_leases(state: &mut State, now: u64) -> bool {
    let mut changed = false;
    let expired = state
        .leases
        .values()
        .filter(|lease| {
            matches!(lease.state, LeaseState::Issued | LeaseState::Effective)
                && now >= lease.expires_at_ns
        })
        .map(|lease| {
            (
                lease.reference.id.clone(),
                lease.target.id.clone(),
                lease.reference.clone(),
                lease.action.clone(),
            )
        })
        .collect::<Vec<_>>();
    for (lease_id, _, _, _) in &expired {
        changed = true;
        let Some(lease) = state.leases.get_mut(lease_id) else {
            continue;
        };
        lease.state = LeaseState::Expired;
    }
    for (_, stream_id, lease_ref, action) in expired {
        if !is_media_lease_action(&action) {
            continue;
        }
        let backend = state.backend.clone();
        let _ = close_stream_media_record(state, &*backend, &stream_id, now);
        let quarantined = state.quarantined_streams.contains(&stream_id);
        if let Some(stream) = state.streams.get_mut(&stream_id) {
            if stream.open_lease.as_ref() == Some(&lease_ref) && stream.state == StreamState::Active
            {
                stream.state = if quarantined {
                    StreamState::Suspended
                } else if stream.endpoint.is_some() {
                    StreamState::Routed
                } else {
                    StreamState::Suspended
                };
                stream.open_lease = None;
            }
        }
    }
    let stale_offers = state
        .media_offers
        .values()
        .filter(|offer| offer.accepted && now >= offer.expires_at_ns && !offer.confirmed)
        .map(|offer| offer.offer.clone())
        .collect::<Vec<_>>();
    for offer_id in stale_offers {
        changed = true;
        if let Some(offer) = state.media_offers.get(&offer_id).cloned() {
            offer_failure(state, &offer, now);
        }
    }
    state
        .revocations
        .retain(|record| record.result != "expired_discarded");
    // Drop finished request records after their retention window.
    state
        .request_results
        .retain(|_, record| record.expires_at_ns > now);
    changed
}

fn close_stream_media(
    state: &mut State,
    backend: &dyn AudioGraphBackend,
    stream_id: &str,
    now: u64,
) {
    let _ = close_stream_media_record(state, backend, stream_id, now);
}

fn close_stream_media_evidence(
    state: &mut State,
    backend: &dyn AudioGraphBackend,
    stream_id: &str,
    now: u64,
    deadline: Instant,
) -> RevocationReadback {
    let media_fd = state.media_fds.lock().unwrap().remove(stream_id);
    let had_fd = media_fd.is_some();
    if let Some(fd) = media_fd.as_ref() {
        // SAFETY: fd is an open socket endpoint owned by this media record.
        unsafe {
            libc::shutdown(fd.as_raw_fd(), libc::SHUT_RDWR);
        }
    }
    drop(media_fd);
    let stream = state.streams.get(stream_id).cloned();
    // A seal clears the descriptor registry before the close evidence is
    // collected. An offer whose handle was already issued still owns a media
    // endpoint even though it was never confirmed, so it must not be mistaken
    // for "no pending resource"; the endpoint reservation is reported
    // separately because it must likewise survive an unproven close.
    let reservation_held = state.reservations.values().any(|owner| owner == stream_id);
    let pending_offer = state
        .media_offers
        .values()
        .any(|offer| offer.stream.id == stream_id && !offer.confirmed && offer.consumed);
    let had_active_media = had_fd
        || pending_offer
        || state.quarantined_streams.contains(stream_id)
        || stream
            .as_ref()
            .map(|item| item.state == StreamState::Active || item.open_lease.is_some())
            .unwrap_or(false);
    let evidence = match backend.close_stream_until(stream_id, deadline) {
        Ok(evidence) => evidence,
        Err(error) => crate::adapters::ClosingEvidence {
            link_closed: false,
            buffered_closed: false,
            detail: format!("backend close failed: {}", error.detail),
        },
    };
    let closed = !had_active_media || (evidence.link_closed && evidence.buffered_closed);
    if closed {
        state.reservations.retain(|_, owner| owner != stream_id);
        state.quarantined_streams.remove(stream_id);
    } else {
        state.quarantined_streams.insert(stream_id.to_string());
    }
    let lease_ref = stream.as_ref().and_then(|item| item.open_lease.clone());
    if let Some(stream) = &stream {
        for lease in state.leases.values_mut() {
            if lease.target.id == stream.reference.id
                && matches!(lease.state, LeaseState::Issued | LeaseState::Effective)
            {
                lease.state = LeaseState::Revoked;
                if let Some(epoch) = state.gate_epochs.get_mut(&lease.gate_id) {
                    *epoch += 1;
                }
            }
        }
    }
    let record = RevocationReadback {
        revocation_id: reference_id(),
        request_id: None,
        group: state.supervisor_group.clone(),
        stream: stream.as_ref().map(|item| item.reference.clone()),
        endpoint: stream.as_ref().and_then(|item| item.endpoint.clone()),
        gate_id: lease_ref
            .as_ref()
            .map(|item| item.id.clone())
            .unwrap_or_default(),
        revocation_epoch: 2,
        result: if closed {
            "stopped".into()
        } else {
            "quarantined".into()
        },
        closed_at_ns: now,
        evidence: format!(
            "{}; link_closed={} buffered_closed={} media_fd_shutdown={} reservation_held={} pending_offer={} quarantined={}",
            evidence.detail,
            evidence.link_closed,
            evidence.buffered_closed,
            had_fd,
            reservation_held,
            pending_offer,
            !closed
        ),
    };
    record
}

/// Revokes every live lease gate and counts sealed streams under the shared
/// `State` lock. Live media descriptors are shut under the effect lock in
/// `AudioAuthority::seal_local_effects`, so a `State` holder cannot delay them.
fn seal_state_effects(state: &mut State) -> (usize, usize) {
    state.verified_request_id.clear();
    state.verified_supervisor.clear();
    state.verified_evidence_fields.clear();
    state.verified_observed_at_ns = 0;
    state.verified_previous_group = None;
    state.verified_members.clear();
    state.verified_devices.clear();
    state.verified_connections.clear();
    let mut revoked_leases = 0usize;
    let mut gates = Vec::new();
    for lease in state.leases.values_mut() {
        if matches!(lease.state, LeaseState::Issued | LeaseState::Effective) {
            lease.state = LeaseState::Revoked;
            revoked_leases += 1;
            gates.push(lease.gate_id.clone());
        }
    }
    for gate_id in gates {
        if let Some(epoch) = state.gate_epochs.get_mut(&gate_id) {
            *epoch += 1;
        }
    }
    let sealed_streams = state
        .streams
        .values()
        .filter(|stream| stream.state != StreamState::Stopped)
        .count();
    for offer in state.media_offers.values_mut() {
        if !offer.confirmed {
            offer.accepted = false;
        }
    }
    state.revision += 1;
    (revoked_leases, sealed_streams)
}

fn close_stream_media_record(
    state: &mut State,
    backend: &dyn AudioGraphBackend,
    stream_id: &str,
    now: u64,
) -> Option<RevocationReadback> {
    let deadline = Instant::now() + CLOSE_EVIDENCE_WINDOW;
    let record = close_stream_media_evidence(state, backend, stream_id, now, deadline);
    state.revocations.push(record.clone());
    Some(record)
}

fn close_stream_internal(
    state: &mut State,
    backend: &dyn AudioGraphBackend,
    stream_id: &str,
    now: u64,
    request_id: Option<String>,
    clear_route: bool,
) -> Option<RevocationReadback> {
    let record = close_stream_media_record(state, backend, stream_id, now);
    let closed = record
        .as_ref()
        .map(|item| item.result == "stopped")
        .unwrap_or(true);
    if closed {
        if let Some(stream) = state.streams.get_mut(stream_id) {
            stream.state = if clear_route {
                StreamState::Stopped
            } else {
                StreamState::Suspended
            };
            if clear_route {
                stream.endpoint = None;
                stream.endpoint_binding = None;
            }
            stream.open_lease = None;
        }
    }
    record.map(|mut item| {
        item.request_id = request_id;
        item
    })
}

fn revoke_endpoint_streams(
    state: &mut State,
    backend: &dyn AudioGraphBackend,
    endpoint_id: &str,
    now: u64,
    request_id: Option<String>,
) -> Vec<RevocationReadback> {
    let stream_ids = state
        .streams
        .values()
        .filter(|stream| {
            stream
                .endpoint
                .as_ref()
                .map(|endpoint| endpoint.id.as_str())
                == Some(endpoint_id)
                && stream.state != StreamState::Stopped
        })
        .map(|stream| stream.reference.id.clone())
        .collect::<Vec<_>>();
    let mut records = Vec::new();
    for stream_id in stream_ids {
        if let Some(record) =
            close_stream_internal(state, backend, &stream_id, now, request_id.clone(), false)
        {
            records.push(record);
        }
        if let Some(stream) = state.streams.get_mut(&stream_id) {
            if stream.state != StreamState::Stopped {
                stream.state = StreamState::Suspended;
                stream.open_lease = None;
            }
        }
    }
    let affected_streams = state
        .streams
        .values()
        .filter(|stream| {
            stream
                .endpoint
                .as_ref()
                .map(|endpoint| endpoint.id.as_str())
                == Some(endpoint_id)
                && stream.state != StreamState::Stopped
        })
        .map(|stream| stream.reference.id.clone())
        .collect::<BTreeSet<_>>();
    for lease in state.leases.values_mut() {
        if (lease.target.id == endpoint_id || affected_streams.contains(&lease.target.id))
            && matches!(lease.state, LeaseState::Issued | LeaseState::Effective)
        {
            lease.state = LeaseState::Revoked;
        }
    }
    records
}

fn revoke_capture_endpoint(
    state: &mut State,
    backend: &dyn AudioGraphBackend,
    endpoint_id: &str,
    now: u64,
) -> Vec<RevocationReadback> {
    let capture_stream_ids = state
        .streams
        .values()
        .filter(|stream| {
            stream.category == StreamCategory::Capture
                && stream
                    .endpoint
                    .as_ref()
                    .map(|endpoint| endpoint.id.as_str())
                    == Some(endpoint_id)
                && stream.state != StreamState::Stopped
        })
        .map(|stream| stream.reference.id.clone())
        .collect::<Vec<_>>();
    let mut records = Vec::new();
    for stream_id in capture_stream_ids {
        if let Some(record) = close_stream_internal(state, backend, &stream_id, now, None, false) {
            records.push(record);
        }
        if let Some(stream) = state.streams.get_mut(&stream_id) {
            stream.state = StreamState::Suspended;
            stream.open_lease = None;
        }
    }
    for lease in state.leases.values_mut() {
        if lease.target.id == endpoint_id && lease.action == "open_capture" {
            lease.state = LeaseState::Revoked;
        }
    }
    records
}

fn revoke_login_effects(
    state: &mut State,
    backend: &dyn AudioGraphBackend,
    login_id: &str,
    now: u64,
    keep_streams: bool,
    request_id: Option<String>,
) -> Vec<RevocationReadback> {
    let stream_ids = state
        .streams
        .values()
        .filter(|stream| {
            stream.context.login.id == login_id && stream.state != StreamState::Stopped
        })
        .map(|stream| stream.reference.id.clone())
        .collect::<Vec<_>>();
    let mut records = Vec::new();
    for stream_id in stream_ids {
        if let Some(record) = close_stream_internal(
            state,
            backend,
            &stream_id,
            now,
            request_id.clone(),
            !keep_streams,
        ) {
            records.push(record);
        }
        if let Some(stream) = state.streams.get_mut(&stream_id) {
            if keep_streams {
                stream.state = StreamState::Suspended;
            } else {
                stream.state = StreamState::Stopped;
                stream.endpoint = None;
                stream.endpoint_binding = None;
            }
            stream.open_lease = None;
        }
    }
    let login_streams = state
        .streams
        .values()
        .filter(|stream| stream.context.login.id == login_id)
        .map(|stream| stream.reference.id.clone())
        .collect::<BTreeSet<_>>();
    let login_routes = state
        .session_routes
        .values()
        .filter(|route| route.context.login.id == login_id)
        .map(|route| route.reference.id.clone())
        .collect::<BTreeSet<_>>();
    let login_roles = state
        .roles
        .values()
        .filter(|role| {
            role.context
                .as_ref()
                .map(|context| context.login.id == login_id)
                .unwrap_or(false)
        })
        .map(|role| role.reference.clone())
        .collect::<BTreeSet<_>>();
    let login_connections = state
        .connections
        .values()
        .filter(|connection| {
            connection
                .context
                .as_ref()
                .map(|context| context.login.id == login_id)
                .unwrap_or(false)
        })
        .map(|connection| connection.id)
        .collect::<BTreeSet<_>>();
    for lease in state.leases.values_mut() {
        let belongs = login_streams.contains(&lease.target.id)
            || login_routes.contains(&lease.target.id)
            || lease
                .role_instance
                .as_ref()
                .map(|role| login_roles.contains(role))
                .unwrap_or(false)
            || login_connections.contains(&lease.connection_id);
        if belongs && matches!(lease.state, LeaseState::Issued | LeaseState::Effective) {
            lease.state = LeaseState::Revoked;
            if let Some(epoch) = state.gate_epochs.get_mut(&lease.gate_id) {
                *epoch += 1;
            }
        }
    }
    records
}

fn ensure_session_routes(state: &mut State, context: &Context) {
    for direction in [Direction::Playback, Direction::Capture] {
        let id = session_route_id(context, direction);
        state
            .session_routes
            .entry(id.clone())
            .or_insert_with(|| SessionRoute {
                reference: Ref::new("session_route", &id, &reference_id()),
                context: context.clone(),
                direction,
                endpoint: None,
                binding: None,
                audience_revision: 0,
            });
    }
}

fn session_route_id(context: &Context, direction: Direction) -> String {
    format!(
        "{}:{}:{}",
        context.login.id,
        context.attachment_generation.as_deref().unwrap_or("0"),
        direction.as_str()
    )
}

fn build_readback(
    state: &State,
    conn: &ConnectionInfo,
    now: u64,
    gate_now: Option<u64>,
    filter: Option<&Ref>,
) -> Result<Readback, ProtocolError> {
    let Some(context) = &conn.context else {
        return Ok(Readback::empty(state.revision, now));
    };
    let mut readback = Readback::empty(state.revision, now);
    for card in state.cards.values() {
        if target_visible(state, conn, &card.reference, "read")? {
            readback
                .cards
                .insert(card.reference.id.clone(), card.clone());
        }
    }
    for profile in state.profiles.values() {
        if card_bound_to_seat(state, context, &profile.card.id) {
            readback
                .profiles
                .insert(profile.reference.id.clone(), profile.clone());
        }
    }
    for port in state.ports.values() {
        if card_bound_to_seat(state, context, &port.card.id) {
            readback
                .ports
                .insert(port.reference.id.clone(), port.clone());
        }
    }
    for endpoint in state.playback_endpoints.values() {
        if endpoint_visible(state, context, &endpoint.reference) {
            readback
                .playback_endpoints
                .insert(endpoint.reference.id.clone(), endpoint.clone());
        }
    }
    for endpoint in state.capture_endpoints.values() {
        if endpoint_visible(state, context, &endpoint.reference) {
            let mut endpoint = endpoint.clone();
            endpoint.policy_blocked = state
                .policy_privacy
                .get(&endpoint.reference.id)
                .copied()
                .unwrap_or(endpoint.policy_blocked);
            if state.physical_gate_enabled {
                let (applicability, hardware_gate) =
                    gate_receipt_fields(state, &endpoint.reference.id, gate_now);
                endpoint.physical_gate_applicability = Some(applicability);
                endpoint.physical_blocked =
                    if applicability == PhysicalGateApplicability::Applicable {
                        hardware_gate
                    } else {
                        None
                    };
            }
            endpoint.is_capture_allowed = endpoint_is_capture_allowed(
                endpoint.policy_blocked,
                endpoint.physical_blocked,
                endpoint.physical_gate_applicability,
            );
            readback
                .capture_endpoints
                .insert(endpoint.reference.id.clone(), endpoint);
        }
    }
    for endpoint in state.monitor_endpoints.values() {
        if endpoint_visible(state, context, &endpoint.reference) {
            readback
                .monitor_endpoints
                .insert(endpoint.reference.id.clone(), endpoint.clone());
        }
    }
    for stream in state.streams.values() {
        if stream.context.login.id == context.login.id
            && (stream.creator_connection == conn.id || stream.level_grants.contains(&conn.id))
        {
            let mut stream = stream.clone();
            let actions = match stream.state {
                StreamState::Created => vec!["route", "close_stream"],
                StreamState::Routed => {
                    vec!["open_media", "route", "close_stream", "set_stream_level"]
                }
                StreamState::Active => vec![
                    "stop_media",
                    "close_stream",
                    "set_stream_level",
                    "renew_media",
                ],
                StreamState::Suspended => vec!["route", "close_stream"],
                StreamState::Stopped => vec![],
            };
            readback.available_actions.insert(
                format!("audio_stream:{}", stream.reference.id),
                actions.into_iter().map(str::to_string).collect(),
            );
            stream.open_lease = stream.open_lease.clone();
            readback.streams.insert(stream.reference.id.clone(), stream);
        }
    }
    for route in state.session_routes.values() {
        if route.context.login.id == context.login.id
            && route.context.attachment_generation == context.attachment_generation
        {
            readback
                .session_routes
                .insert(route.reference.id.clone(), route.clone());
        }
    }
    for binding in state.bindings.values() {
        if binding.seat.as_ref() == context.seat.as_ref() {
            readback
                .bindings
                .insert(binding.reference.id.clone(), binding.clone());
        }
    }
    if let Some(filter) = filter {
        readback = filter_readback(readback, filter)?;
    }
    Ok(readback)
}

fn filter_readback(readback: Readback, filter: &Ref) -> Result<Readback, ProtocolError> {
    let mut filtered = Readback::empty(readback.revision, readback.observed_at_ns);
    let matches = |reference: &Ref| {
        reference.kind == filter.kind
            && reference.id == filter.id
            && reference.generation == filter.generation
    };
    for (id, item) in readback.cards {
        if matches(&item.reference) {
            filtered.cards.insert(id, item);
        }
    }
    for (id, item) in readback.profiles {
        if matches(&item.reference) {
            filtered.profiles.insert(id, item);
        }
    }
    for (id, item) in readback.ports {
        if matches(&item.reference) {
            filtered.ports.insert(id, item);
        }
    }
    for (id, item) in readback.playback_endpoints {
        if matches(&item.reference) {
            filtered.playback_endpoints.insert(id, item);
        }
    }
    for (id, item) in readback.capture_endpoints {
        if matches(&item.reference) {
            filtered.capture_endpoints.insert(id, item);
        }
    }
    for (id, item) in readback.monitor_endpoints {
        if matches(&item.reference) {
            filtered.monitor_endpoints.insert(id, item);
        }
    }
    for (id, item) in readback.streams {
        if matches(&item.reference) {
            filtered.streams.insert(id, item);
        }
    }
    for (id, item) in readback.session_routes {
        if matches(&item.reference) {
            filtered.session_routes.insert(id, item);
        }
    }
    for (id, item) in readback.bindings {
        if matches(&item.reference) {
            filtered.bindings.insert(id, item);
        }
    }
    filtered.available_actions = readback.available_actions;
    if filtered.cards.is_empty()
        && filtered.profiles.is_empty()
        && filtered.ports.is_empty()
        && filtered.playback_endpoints.is_empty()
        && filtered.capture_endpoints.is_empty()
        && filtered.monitor_endpoints.is_empty()
        && filtered.streams.is_empty()
        && filtered.session_routes.is_empty()
        && filtered.bindings.is_empty()
    {
        return Err(ProtocolError::new(ERR_NOT_AVAILABLE));
    }
    Ok(filtered)
}

fn offer_endpoint(state: &State, stream_ref: &Ref) -> Option<Ref> {
    state
        .streams
        .get(&stream_ref.id)
        .and_then(|stream| stream.endpoint.clone())
}

fn rollback_unconfirmed_media(
    state: &mut State,
    offer: &MediaOffer,
    offer_id: &str,
    stream_id: &str,
    now: u64,
    error: ProtocolError,
) -> ProtocolError {
    let backend = state.backend.clone();
    let rollback = close_stream_media_evidence(
        state,
        &*backend,
        stream_id,
        now,
        Instant::now() + CLOSE_EVIDENCE_WINDOW,
    );
    let withdrawn = rollback.result == "stopped";
    state.revocations.push(rollback);
    if let Some(offer_mut) = state.media_offers.get_mut(offer_id) {
        offer_mut.accepted = false;
    }
    if let Some(lease_mut) = state.leases.get_mut(&offer.lease.id) {
        lease_mut.state = LeaseState::Revoked;
    }
    if let Some(stream) = state.streams.get_mut(stream_id) {
        if stream.state == StreamState::Active {
            stream.state = StreamState::Routed;
        }
        stream.open_lease = None;
    }
    if !withdrawn {
        return ProtocolError::with_detail(
            &error.code,
            format!(
                "{}; media graph rollback for {stream_id} is unproven and stays quarantined",
                error.detail.unwrap_or_default()
            ),
        );
    }
    error
}

fn dup_owned_fd(fd: &OwnedFd) -> Result<OwnedFd, BackendError> {
    // SAFETY: dup(2) duplicates a valid descriptor owned by `fd`.
    let dup = unsafe { libc::dup(fd.as_raw_fd()) };
    if dup < 0 {
        return Err(BackendError::unavailable("dup media fd failed"));
    }
    // SAFETY: dup returned a fresh descriptor owned by this process.
    Ok(unsafe { OwnedFd::from_raw_fd(dup) })
}

impl StreamState {
    pub fn as_str(self) -> &'static str {
        match self {
            StreamState::Created => "created",
            StreamState::Routed => "routed",
            StreamState::Active => "active",
            StreamState::Stopped => "stopped",
            StreamState::Suspended => "suspended",
        }
    }
}

impl LeaseState {
    pub fn as_str(self) -> &'static str {
        match self {
            LeaseState::Issued => "issued",
            LeaseState::Effective => "effective",
            LeaseState::Revoked => "revoked",
            LeaseState::Expired => "expired",
        }
    }
}

pub fn make_context(login: Ref, domain: Ref, seat: Ref, attachment_generation: &str) -> Context {
    Context {
        login,
        domain,
        seat: Some(seat),
        attachment_generation: Some(attachment_generation.to_string()),
        scope: None,
    }
}
