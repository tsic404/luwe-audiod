//! System daemon entrypoint: control and role Unix sockets supervised by systemd,
//! plus the continuous expiry, session-reconcile and lifecycle-event driver.

use std::collections::VecDeque;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::watch;

use crate::adapters::{GraphSnapshot, SharedBackend, SupervisorDisposition, SystemBackend};
use crate::audio::{AudioAuthority, LifecycleEvent, SystemAuthorization};
use crate::authorization::FileAuthorizationSource;
use crate::identity::{
    Clock, ClosedRoleIssuer, EmptyDirectory, FileSessionDirectory, MonotonicClock, ProcLiveness,
    ProcessLiveness, RoleIssuer, SessionDirectory, TrustedUidRoleIssuer,
};
use crate::ipc::{
    spawn_control_server, spawn_role_server, PeerAuthenticator, ServerHandle, ServerSeal,
    SoPeerCredAuthenticator,
};
use crate::physical_gate::{
    BoottimeClock, FileAdmissionMemberSource, FileRecordSource, PhysicalGateConfig,
    PhysicalGateRuntime, RandomIdGenerator, SocketGateTransport, SystemctlProbe,
    DEFAULT_AUTHORITY_CONFIG_PATH, DEFAULT_GATE_CONFIG_PATH,
};
use crate::supervisor::{
    close_timing_for_issue, monotonic_now_ns, StopBudget, StopEvent, StopReason, SupervisorClient,
    SupervisorConfig, SUPERVISOR_STOP_BUDGET,
};

pub const DEFAULT_CONTROL_SOCKET: &str = "/run/luwe-audiod/control.sock";
pub const DEFAULT_ROLE_SOCKET: &str = "/run/luwe-audiod/role.sock";
pub const ENV_CONTROL_SOCKET: &str = "LUWE_AUDIOD_SOCKET";
pub const ENV_ROLE_SOCKET: &str = "LUWE_AUDIOD_ROLE_SOCKET";
pub const ENV_SESSION_DIRECTORY: &str = "LUWE_AUDIOD_SESSION_DIRECTORY";
pub const ENV_TRUSTED_ROLE_UIDS: &str = "LUWE_AUDIOD_TRUSTED_ROLE_UIDS";
pub const ENV_AUTHORIZATION_FILE: &str = "LUWE_AUDIOD_AUTHORIZATION_FILE";
pub const ENV_EVENT_DIRECTORY: &str = "LUWE_AUDIOD_EVENT_DIRECTORY";
pub const ENV_DRIVER_INTERVAL_MS: &str = "LUWE_AUDIOD_DRIVER_INTERVAL_MS";
pub const ENV_GRANT_AUTHORITY_CONFIG: &str = "LUWE_AUDIOD_GRANT_AUTHORITY_CONFIG";
pub const ENV_MIC_GATE_CONFIG: &str = "LUWE_AUDIOD_MIC_GATE_CONFIG";
pub const DEFAULT_DRIVER_INTERVAL_MS: u64 = 50;
// Seal listeners first and wait only this long for the driver so a driver
// blocked on authority/graph work cannot delay the C-R5 non-zero exit.
const DRIVER_STOP_WINDOW: Duration = Duration::from_millis(200);
// An empty or offline graph is retried at this cadence until PipeWire
// publishes devices after `luwe-audiod.service` starts.
const GRAPH_REFRESH_INTERVAL: Duration = Duration::from_millis(200);
/// System supervisor disposition entry for C-R5 stop requests. The production
/// daemon exposes one stop request channel; observing it stops the control/role
/// servers and exits non-zero so the service supervisor terminates the whole
/// audio failure group.
type StopHandler = Arc<dyn Fn(&str) + Send + Sync>;

pub struct SystemSupervisor {
    stop: watch::Sender<bool>,
    event: Mutex<Option<StopEvent>>,
    stop_handler: Mutex<Option<StopHandler>>,
}

impl Default for SystemSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemSupervisor {
    pub fn new() -> Self {
        let (stop, _) = watch::channel(false);
        Self {
            stop,
            event: Mutex::new(None),
            stop_handler: Mutex::new(None),
        }
    }

    /// Installs the daemon-owned stop handler that seals the entry points and
    /// local effects and submits the bounded `StopGroup` request. If a stop
    /// event was already published, the handler runs immediately so sealing
    /// still precedes the daemon's `StopGroup` request.
    pub fn install_stop_handler(&self, handler: StopHandler) {
        let event = self.event.lock().unwrap();
        let existing = event.as_ref().map(|item| item.reason.clone());
        if let Some(reason) = existing {
            drop(event);
            handler(&reason);
        } else {
            *self.stop_handler.lock().unwrap() = Some(handler);
        }
    }

    fn record_stop_request(&self, reason: String, stop_reason: StopReason, deadline: Instant) {
        let handler = {
            let mut event = self.event.lock().unwrap();
            if event.is_some() {
                return;
            }
            let close_timing = monotonic_now_ns().map(|issued_at_ns| {
                close_timing_for_issue(
                    issued_at_ns,
                    deadline.saturating_duration_since(Instant::now()),
                )
            });
            *event = Some(StopEvent {
                reason: reason.clone(),
                stop_reason,
                deadline,
                close_timing,
            });
            self.stop_handler.lock().unwrap().take()
        };
        self.stop.send_replace(true);
        if let Some(handler) = handler {
            handler(&reason);
        }
    }

    pub fn request_stop(&self, reason: impl Into<String>) {
        self.record_stop_request(
            reason.into(),
            StopReason::AuthorityLost,
            Instant::now() + SUPERVISOR_STOP_BUDGET,
        );
    }

    pub fn stop_requested(&self) -> bool {
        *self.stop.borrow()
    }

    pub fn stop_reason(&self) -> Option<String> {
        self.event
            .lock()
            .unwrap()
            .as_ref()
            .map(|event| event.reason.clone())
    }

    pub fn stop_deadline(&self) -> Option<Instant> {
        self.event
            .lock()
            .unwrap()
            .as_ref()
            .map(|event| event.deadline)
    }

    pub fn stop_event(&self) -> Option<StopEvent> {
        self.event.lock().unwrap().clone()
    }

    async fn wait_for_stop(&self) -> StopEvent {
        let mut receiver = self.stop.subscribe();
        loop {
            if *receiver.borrow() {
                if let Some(event) = self.stop_event() {
                    return event;
                }
            }
            if receiver.changed().await.is_err() {
                return self
                    .stop_event()
                    .expect("stop event must exist when the watch sender closes");
            }
        }
    }
}

impl SupervisorDisposition for SystemSupervisor {
    fn request_stop(&self, reason: &str) {
        self.request_stop(reason.to_string());
    }

    fn request_stop_until(&self, reason: &str, stop_reason: StopReason, deadline: Instant) {
        self.record_stop_request(reason.to_string(), stop_reason, deadline);
    }
}

/// Trusted source of lock/logout/seat-retirement events for the driver.
pub trait LifecycleSource: Send + Sync {
    fn drain(&self) -> Vec<LifecycleEvent>;
}

#[derive(Default)]
pub struct EmptyLifecycleSource;

impl LifecycleSource for EmptyLifecycleSource {
    fn drain(&self) -> Vec<LifecycleEvent> {
        Vec::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
enum SpoolRecord {
    One(LifecycleEvent),
    Many(Vec<LifecycleEvent>),
}

/// Deployment-owned spool directory: each `*.json` file carries one event (or
/// an array of events). Processed files are removed after being drained.
pub struct FileLifecycleSource {
    root: PathBuf,
}

impl FileLifecycleSource {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, String> {
        let root = root.into();
        let metadata = fs::metadata(&root)
            .map_err(|error| format!("event directory {}: {error}", root.display()))?;
        if !metadata.is_dir() {
            return Err(format!(
                "event directory {} is not a directory",
                root.display()
            ));
        }
        fs::read_dir(&root).map_err(|error| {
            format!("event directory {} is unreadable: {error}", root.display())
        })?;
        Ok(Self { root })
    }

    fn read_directory(&self) -> Vec<LifecycleEvent> {
        let Ok(entries) = fs::read_dir(&self.root) else {
            return Vec::new();
        };
        let mut paths = entries
            .filter_map(|entry| entry.ok().map(|item| item.path()))
            .filter(|path| path.extension().and_then(|value| value.to_str()) == Some("json"))
            .collect::<Vec<_>>();
        paths.sort();
        let mut events = Vec::new();
        for path in paths {
            let Ok(bytes) = fs::read(&path) else {
                continue;
            };
            let _ = fs::remove_file(&path);
            match serde_json::from_slice::<SpoolRecord>(&bytes) {
                Ok(SpoolRecord::One(event)) => events.push(event),
                Ok(SpoolRecord::Many(many)) => events.extend(many),
                Err(_) => {}
            }
        }
        events
    }
}

impl LifecycleSource for FileLifecycleSource {
    fn drain(&self) -> Vec<LifecycleEvent> {
        self.read_directory()
    }
}

#[derive(Default)]
pub struct MemoryLifecycleSource {
    events: Mutex<VecDeque<LifecycleEvent>>,
}

impl MemoryLifecycleSource {
    pub fn push(&self, event: LifecycleEvent) {
        self.events.lock().unwrap().push_back(event);
    }
}

impl LifecycleSource for MemoryLifecycleSource {
    fn drain(&self) -> Vec<LifecycleEvent> {
        self.events.lock().unwrap().drain(..).collect()
    }
}

/// Deployment wiring for the system daemon. Missing configuration stays
/// fail-closed: an absent session directory resolves no sessions, an absent
/// issuer allowlist authorizes no role records, and an absent authorization
/// file rejects system writes and capture consent.
pub struct DaemonConfig {
    pub socket_path: PathBuf,
    pub role_socket: PathBuf,
    pub session_directory: Arc<dyn SessionDirectory>,
    pub role_issuer: Arc<dyn RoleIssuer>,
    pub authorization: Option<Arc<dyn SystemAuthorization>>,
    pub lifecycle: Arc<dyn LifecycleSource>,
    pub driver_interval: Duration,
    pub supervisor: Option<SupervisorConfig>,
}

impl DaemonConfig {
    pub fn from_env() -> Result<Self, String> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    pub fn from_lookup<F>(mut lookup: F) -> Result<Self, String>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let socket_path = lookup(ENV_CONTROL_SOCKET)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_CONTROL_SOCKET));
        let role_socket = lookup(ENV_ROLE_SOCKET)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_ROLE_SOCKET));
        let session_directory: Arc<dyn SessionDirectory> =
            match lookup(ENV_SESSION_DIRECTORY).filter(|value| !value.is_empty()) {
                Some(path) => Arc::new(FileSessionDirectory::open(path)?),
                None => Arc::new(EmptyDirectory),
            };
        let trusted_uids: Vec<u32> = match lookup(ENV_TRUSTED_ROLE_UIDS) {
            Some(text) => text
                .split(',')
                .map(str::trim)
                .filter(|part| !part.is_empty())
                .map(|part| {
                    part.parse::<u32>()
                        .map_err(|_| format!("invalid trusted role UID: {part}"))
                })
                .collect::<Result<Vec<_>, _>>()?,
            None => Vec::new(),
        };
        let role_issuer: Arc<dyn RoleIssuer> = if trusted_uids.is_empty() {
            Arc::new(ClosedRoleIssuer)
        } else {
            Arc::new(TrustedUidRoleIssuer::new(trusted_uids))
        };
        let authorization: Option<Arc<dyn SystemAuthorization>> = lookup(ENV_AUTHORIZATION_FILE)
            .filter(|value| !value.is_empty())
            .map(|path| {
                Arc::new(FileAuthorizationSource::new(path)) as Arc<dyn SystemAuthorization>
            });
        let lifecycle: Arc<dyn LifecycleSource> =
            match lookup(ENV_EVENT_DIRECTORY).filter(|value| !value.is_empty()) {
                Some(path) => Arc::new(FileLifecycleSource::open(path)?),
                None => Arc::new(EmptyLifecycleSource),
            };
        let driver_interval = match lookup(ENV_DRIVER_INTERVAL_MS) {
            Some(text) => {
                let millis = text
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| format!("invalid driver interval: {text}"))?;
                if millis == 0 {
                    return Err(
                        "invalid driver interval: the continuous driver cannot be disabled (0 ms)"
                            .into(),
                    );
                }
                Duration::from_millis(millis)
            }
            None => Duration::from_millis(DEFAULT_DRIVER_INTERVAL_MS),
        };
        let supervisor = SupervisorConfig::from_lookup(&mut lookup)?;
        Ok(Self {
            socket_path,
            role_socket,
            session_directory,
            role_issuer,
            authorization,
            lifecycle,
            driver_interval,
            supervisor,
        })
    }
}

pub struct DriverHandle {
    stop: Arc<AtomicBool>,
    wake: Arc<(Mutex<()>, Condvar)>,
    finished: Option<tokio::sync::oneshot::Receiver<()>>,
    join: Option<JoinHandle<()>>,
}

/// Outcome of stopping the continuous driver inside a bounded window.
pub enum DriverStop {
    Stopped,
    TimedOut(UnfinishedDriver),
}

impl DriverStop {
    pub fn is_stopped(&self) -> bool {
        matches!(self, Self::Stopped)
    }

    pub fn timed_out(self) -> Option<UnfinishedDriver> {
        match self {
            Self::Stopped => None,
            Self::TimedOut(unfinished) => Some(unfinished),
        }
    }
}

/// Ownership of a driver thread that did not exit inside the stop window.
/// The caller can keep observing it or hand it to a supervisor that owns the
/// remaining failure group.
pub struct UnfinishedDriver {
    driver: DriverHandle,
}

impl UnfinishedDriver {
    pub fn is_finished(&self) -> bool {
        self.driver.thread_finished()
    }

    pub fn wait_within(&mut self, window: Duration) -> bool {
        let deadline = Instant::now() + window;
        while !self.driver.thread_finished() {
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(2));
        }
        self.driver.join_now();
        true
    }
}

impl DriverHandle {
    fn request_stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let _guard = self.wake.0.lock().unwrap();
        self.wake.1.notify_all();
    }

    fn thread_finished(&self) -> bool {
        self.join
            .as_ref()
            .map(|join| join.is_finished())
            .unwrap_or(true)
    }

    fn join_now(&mut self) {
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }

    fn stop_within(mut self, window: Duration) -> DriverStop {
        self.request_stop();
        let deadline = Instant::now() + window;
        while !self.thread_finished() {
            if Instant::now() >= deadline {
                return DriverStop::TimedOut(UnfinishedDriver { driver: self });
            }
            thread::sleep(Duration::from_millis(2));
        }
        self.join_now();
        DriverStop::Stopped
    }

    async fn stop_within_async(mut self, window: Duration) -> DriverStop {
        self.request_stop();
        let deadline = tokio::time::Instant::now() + window;
        if let Some(receiver) = self.finished.take() {
            let _ = tokio::time::timeout_at(deadline, receiver).await;
        }
        while !self.thread_finished() {
            if tokio::time::Instant::now() >= deadline {
                return DriverStop::TimedOut(UnfinishedDriver { driver: self });
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        self.join_now();
        DriverStop::Stopped
    }

    pub fn stop(self) -> DriverStop {
        self.stop_within(DRIVER_STOP_WINDOW)
    }
}

impl Drop for DriverHandle {
    fn drop(&mut self) {
        self.request_stop();
        if self.thread_finished() {
            self.join_now();
        }
    }
}

/// Starts the continuous driver: lease deadlines, live-process/session
/// reconciliation and lifecycle event draining, independent of client calls.
pub fn spawn_driver(
    authority: Arc<AudioAuthority>,
    directory: Arc<dyn SessionDirectory>,
    lifecycle: Arc<dyn LifecycleSource>,
    interval: Duration,
) -> DriverHandle {
    let stop = Arc::new(AtomicBool::new(false));
    let wake = Arc::new((Mutex::new(()), Condvar::new()));
    let stop_thread = stop.clone();
    let wake_thread = wake.clone();
    let (finished_tx, finished_rx) = tokio::sync::oneshot::channel();
    let mut last_graph_refresh = Instant::now();
    let join = thread::spawn(move || {
        while !stop_thread.load(Ordering::SeqCst) {
            // The identity probe must run before any operation that can block
            // on `State`, so losing supervision is still observed while a
            // driver/authority/graph operation holds that lock.
            authority.probe_supervisor();
            authority.poll_physical_gate();
            authority.expire_due();
            let _ = authority.write_protected_gate_diagnostics();
            authority.reconcile_connections(&*directory);
            for event in lifecycle.drain() {
                authority.apply_lifecycle_event(&event);
            }
            crate::adapters::ensure_bridge_cleanup_coordinator();
            crate::adapters::ensure_managed_reaper_coordinator();
            if last_graph_refresh.elapsed() >= GRAPH_REFRESH_INTERVAL
                && authority.graph_refresh_needed()
            {
                let _ = authority.refresh_backend_graph();
                let _ = authority.write_protected_gate_diagnostics();
                last_graph_refresh = Instant::now();
            }
            if stop_thread.load(Ordering::SeqCst) {
                break;
            }
            let guard = wake_thread.0.lock().unwrap();
            if !stop_thread.load(Ordering::SeqCst) {
                let _ = wake_thread
                    .1
                    .wait_timeout(guard, interval.max(Duration::from_millis(1)))
                    .unwrap();
            }
        }
        let _ = finished_tx.send(());
    });
    DriverHandle {
        stop,
        wake,
        finished: Some(finished_rx),
        join: Some(join),
    }
}

pub struct DaemonServers {
    control: Option<ServerHandle>,
    role: Option<ServerHandle>,
    driver: Option<DriverHandle>,
    pub control_socket: PathBuf,
    pub role_socket: PathBuf,
    pub authority: Arc<AudioAuthority>,
    pub control_seal: ServerSeal,
    pub role_seal: ServerSeal,
    pub supervisor_client: Option<Arc<SupervisorClient>>,
}

impl DaemonServers {
    pub fn stop_listeners(&mut self) {
        if let Some(control) = self.control.take() {
            control.stop();
        }
        if let Some(role) = self.role.take() {
            role.stop();
        }
    }

    pub fn stop_driver_within(&mut self, window: Duration) -> DriverStop {
        self.driver
            .take()
            .map(|driver| driver.stop_within(window))
            .unwrap_or(DriverStop::Stopped)
    }

    pub async fn stop_driver_within_async(&mut self, window: Duration) -> DriverStop {
        match self.driver.take() {
            Some(driver) => driver.stop_within_async(window).await,
            None => DriverStop::Stopped,
        }
    }

    pub fn stop(mut self) -> DriverStop {
        self.stop_listeners();
        self.stop_driver_within(DRIVER_STOP_WINDOW)
    }
}

/// Spawns the control and role servers for an already-constructed authority.
pub fn spawn_servers(
    authority: Arc<AudioAuthority>,
    authenticator: Arc<dyn PeerAuthenticator>,
    config: &DaemonConfig,
) -> Result<DaemonServers, String> {
    let control = spawn_control_server(
        authority.clone(),
        &config.socket_path,
        authenticator.clone(),
        config.session_directory.clone(),
    )
    .map_err(|error| error.to_string())?;
    let role = spawn_role_server(
        authority.clone(),
        &config.role_socket,
        authenticator,
        config.role_issuer.clone(),
    )
    .map_err(|error| error.to_string())?;
    let control_seal = control.seal_token();
    let role_seal = role.seal_token();
    Ok(DaemonServers {
        control: Some(control),
        role: Some(role),
        driver: None,
        control_socket: config.socket_path.clone(),
        role_socket: config.role_socket.clone(),
        authority,
        control_seal,
        role_seal,
        supervisor_client: None,
    })
}

/// Production daemon wiring with injectable backend, clock and liveness.
pub fn spawn_with(
    config: DaemonConfig,
    backend: SharedBackend,
    clock: Arc<dyn Clock>,
    liveness: Arc<dyn ProcessLiveness>,
) -> Result<DaemonServers, String> {
    spawn_with_supervisor_client(config, backend, clock, liveness, None)
}

fn spawn_with_supervisor_client(
    config: DaemonConfig,
    backend: SharedBackend,
    clock: Arc<dyn Clock>,
    liveness: Arc<dyn ProcessLiveness>,
    supervisor_client: Option<Arc<SupervisorClient>>,
) -> Result<DaemonServers, String> {
    if config.driver_interval.is_zero() {
        return Err(
            "driver interval must be positive; the continuous driver cannot be disabled".into(),
        );
    }
    let supervisor_client = match supervisor_client {
        Some(client) => Some(client),
        None => config
            .supervisor
            .clone()
            .map(|config| Arc::new(SupervisorClient::new(config))),
    };
    // A supervised candidate starts quarantined with no graph until a fresh
    // `ReadAdmission` returns `verified` with complete evidence. Unconfigured
    // deployments keep the previous direct graph read.
    let (graph, online) = if supervisor_client.is_some() {
        (GraphSnapshot::empty(), true)
    } else {
        match backend.read_graph() {
            Ok(graph) => (graph, true),
            Err(_) => (GraphSnapshot::empty(), false),
        }
    };
    let authority = Arc::new(AudioAuthority::new(
        Arc::clone(&backend),
        clock,
        liveness,
        graph,
        online,
        config.role_issuer.clone(),
    ));
    let gate_config_paths = match (
        std::env::var(ENV_GRANT_AUTHORITY_CONFIG)
            .ok()
            .filter(|value| !value.is_empty()),
        std::env::var(ENV_MIC_GATE_CONFIG)
            .ok()
            .filter(|value| !value.is_empty()),
    ) {
        (Some(authority_path), Some(gate_path)) => {
            Some((PathBuf::from(authority_path), PathBuf::from(gate_path)))
        }
        (None, None) => {
            let authority_path = PathBuf::from(DEFAULT_AUTHORITY_CONFIG_PATH);
            let gate_path = PathBuf::from(DEFAULT_GATE_CONFIG_PATH);
            if authority_path.exists() || gate_path.exists() {
                Some((authority_path, gate_path))
            } else {
                None
            }
        }
        _ => {
            return Err(
                "both grant authority and mic gate protected config paths must be configured"
                    .into(),
            );
        }
    };
    if let Some((authority_path, gate_path)) = gate_config_paths {
        let physical_config = PhysicalGateConfig::from_paths(&authority_path, &gate_path)
            .map_err(|error| format!("protected physical gate config: {error}"))?;
        let probe = Arc::new(SystemctlProbe::default());
        let records = Arc::new(FileRecordSource::new(
            physical_config.authority.device_grants_path.clone(),
            physical_config.authority.graph_bindings_path.clone(),
            Some(physical_config.authority.grants_path.clone()),
            Some(physical_config.authority.authority_uid),
        ));
        let transport = Arc::new(SocketGateTransport::new(
            physical_config.clone(),
            probe.clone(),
        ));
        let runtime = Arc::new(PhysicalGateRuntime::new(
            physical_config,
            probe.clone(),
            records,
            transport,
            Arc::new(BoottimeClock),
            Arc::new(RandomIdGenerator),
        ));
        runtime.set_admission_members_source(Some(Arc::new(FileAdmissionMemberSource::new(
            probe as Arc<dyn crate::physical_gate::SystemManagerProbe>,
            crate::adapters::configured_pipewire_socket_path(),
        ))));
        authority.install_physical_gate(runtime);
        authority.set_gate_diagnostics_path(Some(
            config.socket_path.with_file_name("gate-diagnostics.json"),
        ));
    }
    // Kept for the post-admission graph read; the authority holds its own clone.
    let backend_for_graph = backend;
    if let Some(authorization) = config.authorization.clone() {
        authority.set_authorization_source(authorization);
    }
    if let Some(client) = &supervisor_client {
        authority.set_supervisor(client.clone());
        if authority.refresh_admission().is_verified() {
            match backend_for_graph.read_graph() {
                Ok(graph) => {
                    authority.load_admitted_graph(graph);
                }
                Err(_) => {
                    authority.set_backend_online(false);
                }
            }
        }
    }
    let mut servers = spawn_servers(authority, Arc::new(SoPeerCredAuthenticator), &config)?;
    servers.supervisor_client = supervisor_client;
    servers.driver = Some(spawn_driver(
        servers.authority.clone(),
        config.session_directory.clone(),
        config.lifecycle.clone(),
        config.driver_interval,
    ));
    Ok(servers)
}

/// Production daemon wiring: system PipeWire backend, kernel peer credentials,
/// the configured session directory, role issuer and authorization source.
pub fn spawn(config: DaemonConfig) -> Result<DaemonServers, String> {
    let backend: SharedBackend = Arc::new(SystemBackend::new());
    spawn_with(
        config,
        backend,
        Arc::new(MonotonicClock::new()),
        Arc::new(ProcLiveness),
    )
}

pub async fn run(config: DaemonConfig) -> Result<(), String> {
    let supervisor = Arc::new(SystemSupervisor::new());
    run_with_supervisor(config, supervisor).await
}

/// Production daemon wiring with an explicit supervisor disposition handle.
pub async fn run_with_supervisor(
    config: DaemonConfig,
    supervisor: Arc<SystemSupervisor>,
) -> Result<(), String> {
    let servers = spawn(config)?;
    run_servers_with_supervisor(servers, supervisor).await
}

/// Runs the production stop loop over already-composed servers. Tests use
/// this entry point to exercise the real stop path with an injectable backend
/// and driver while holding `State` across the stop window.
pub async fn run_servers_with_supervisor(
    mut servers: DaemonServers,
    supervisor: Arc<SystemSupervisor>,
) -> Result<(), String> {
    crate::adapters::install_supervisor_disposition(supervisor.clone());
    let handler_control_seal = servers.control_seal.clone();
    let handler_role_seal = servers.role_seal.clone();
    supervisor.install_stop_handler(Arc::new(move |reason| {
        // Seal the entry points immediately on the request thread, before the
        // run loop can observe the stop; local effects and the bounded
        // `StopGroup` request follow in the run path.
        handler_control_seal.seal();
        handler_role_seal.seal();
        let _ = reason;
    }));
    let mut terminate =
        signal(SignalKind::terminate()).map_err(|error| format!("signal setup failed: {error}"))?;
    let stop_event: Option<StopEvent> = {
        let stop_future = supervisor.wait_for_stop();
        tokio::pin!(stop_future);
        tokio::select! {
            _ = tokio::signal::ctrl_c() => supervisor.stop_event(),
            _ = terminate.recv() => supervisor.stop_event(),
            event = &mut stop_future => Some(event),
        }
    };
    // C-R5: seal the listener entry points before waiting for the driver so a
    // driver blocked on authority/graph work cannot keep the daemon accepting.
    servers.stop_listeners();
    // A supervisor stop reuses the deadline carried by the one-shot event; a
    // signal stop has no upstream deadline and creates its single local one.
    // Nothing may wait on an unbounded lock before the request is sent.
    let budget = match &stop_event {
        Some(event) => StopBudget::from_deadline(event.deadline),
        None => StopBudget::for_window(SUPERVISOR_STOP_BUDGET),
    };
    if let Some(event) = &stop_event {
        let reason = event.reason.clone();
        // Phase one never waits on `State`; the request is sent from the same
        // budget before the state-only half is attempted.
        let mut seal = servers.authority.begin_local_seal(&reason);
        let mut receipt = None;
        let mut stop_request_id = None;
        if let Some(client) = &servers.supervisor_client {
            match client.prepare_stop_with_timing(event.stop_reason, &budget, event.close_timing) {
                Ok(request) => stop_request_id = Some(request.request_id),
                Err(_) => stop_request_id = client.stop_request_id_within(&budget),
            }
            receipt = client.send_prepared_stop_within(&budget).ok();
        }
        // State bookkeeping shares one bounded slice of the same deadline so
        // an optional lock wait cannot spend the time reserved for the
        // bounded driver stop and non-zero exit.
        let diagnostics = budget.slice(crate::audio::SEAL_LOCK_WINDOW);
        servers
            .authority
            .complete_local_seal(&mut seal, stop_request_id.clone(), &diagnostics);
        servers.authority.record_supervisor_stop_evidence_within(
            &seal,
            receipt.as_ref(),
            &reason,
            stop_request_id.clone(),
            &diagnostics,
        );
        servers.authority.record_supervisor_stop_quarantine_within(
            &reason,
            &seal,
            receipt.as_ref(),
            stop_request_id,
            &diagnostics,
        );
    }
    let driver_window = budget.remaining().min(DRIVER_STOP_WINDOW);
    let driver_stop = servers.stop_driver_within_async(driver_window).await;
    if let Some(unfinished) = driver_stop.timed_out() {
        // The process exits after this function returns (non-zero on a
        // supervisor stop), so the service supervisor owns the remaining
        // failure group, including a driver thread that missed the window.
        drop(unfinished);
    }
    match stop_event {
        Some(event) => Err(format!(
            "system supervisor stop requested: {}",
            event.reason
        )),
        None => Ok(()),
    }
}
