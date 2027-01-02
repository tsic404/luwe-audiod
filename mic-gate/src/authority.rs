use crate::catalog::CatalogSnapshot;
use crate::clock::MonotonicClock;
use crate::config::{
    read_protected_bytes_if_exists, write_protected_file, AuthorityConfigSource,
    AuthorityDeploymentConfig, ConfigError,
};
use crate::device_grants::{
    lock_protected_device_grants, DeviceGrantRecord, DeviceGrantSource, ProtectedFileDeviceGrants,
};
use crate::exchange::{
    encode_error, encode_snapshot, parse_client_message, ClientMessage, ErrorCode, ErrorMessage,
    SnapshotMessage, MAX_EXCHANGE_PACKET_BYTES,
};
use crate::grants::{remove_protected_catalog, write_protected_catalog};
use crate::graph_bindings::{
    lock_protected_graph_bindings, GraphBindingRecord, GraphBindingSource,
    ProtectedFileGraphBindings,
};
use crate::ids::{IdGenerator, OpaqueId};
use crate::instance::{InstanceError, SystemManager};
use crate::notify::PathNotify;
use crate::process::{bind_process, ProcessBinding};
use crate::registry::{
    AuthorityRegistry, AuthorityRegistryState, BindingInvalidation, RegistrationError,
    SubmissionPlan,
};
use crate::socket::{
    accept_peer, bind_seqpacket_listener, message_subject_matches, poll_fds,
    recv_packet_with_limit, send_packet, PeerCredentials, RecvOutcome,
};
use std::fmt;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const CONFIG_CHECK_INTERVAL_NS: u64 = 100_000_000;
const INSTANCE_CHECK_INTERVAL_NS: u64 = 250_000_000;
const MAX_POLL_TIMEOUT_MS: i32 = 1000;
const AUTHORITY_STATE_FILE: &str = "authority-state.json";
const AUTHORITY_STATE_FILE_MODE: u32 = 0o600;

fn authority_state_path(grants_path: &str) -> std::path::PathBuf {
    let path = std::path::Path::new(grants_path);
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    parent.join(AUTHORITY_STATE_FILE)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeIdentity {
    pub self_pid: u32,
    pub self_uid: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorityClose {
    PeerNotAuthorized,
    PeerExited,
    AudiodInstanceChanged,
    PublisherInstanceChanged,
    MessageSubjectMismatch,
    DescriptorRejected,
    ProtocolViolation,
    ClosedByPeer,
    CouldNotBindProcess,
    DeviceGrantsChanged,
    DeviceGrantsUnavailable,
    GraphBindingsUnavailable,
    GraphBindingsChanged,
    RegistrarInstanceChanged,
    RegistrationInputsChanged,
    ConfigChanged,
    ConfigInvalid,
    AuthorityInstanceChanged,
    ClockRegression,
    SendFailed,
}

impl AuthorityClose {
    pub fn as_str(self) -> &'static str {
        match self {
            AuthorityClose::PeerNotAuthorized => "peer_not_authorized",
            AuthorityClose::PeerExited => "peer_exited",
            AuthorityClose::AudiodInstanceChanged => "audiod_instance_changed",
            AuthorityClose::PublisherInstanceChanged => "publisher_instance_changed",
            AuthorityClose::MessageSubjectMismatch => "message_subject_mismatch",
            AuthorityClose::DescriptorRejected => "descriptor_rejected",
            AuthorityClose::ProtocolViolation => "protocol_violation",
            AuthorityClose::ClosedByPeer => "closed_by_peer",
            AuthorityClose::CouldNotBindProcess => "could_not_bind_process",
            AuthorityClose::DeviceGrantsChanged => "device_grants_changed",
            AuthorityClose::DeviceGrantsUnavailable => "device_grants_unavailable",
            AuthorityClose::GraphBindingsUnavailable => "graph_bindings_unavailable",
            AuthorityClose::GraphBindingsChanged => "graph_bindings_changed",
            AuthorityClose::RegistrarInstanceChanged => "registrar_instance_changed",
            AuthorityClose::RegistrationInputsChanged => "registration_inputs_changed",
            AuthorityClose::ConfigChanged => "config_changed",
            AuthorityClose::ConfigInvalid => "config_invalid",
            AuthorityClose::AuthorityInstanceChanged => "authority_instance_changed",
            AuthorityClose::ClockRegression => "clock_regression",
            AuthorityClose::SendFailed => "send_failed",
        }
    }
}

pub trait AuthorityObserver: Send + Sync {
    fn catalog_registered(&self, _snapshot: &CatalogSnapshot) {}
    fn catalog_withdrawn(&self, _reason: AuthorityClose) {}
    fn candidate_rejected(&self, _id: OpaqueId, _code: ErrorCode) {}
    fn connection_closed(&self, _peer: PeerCredentials, _reason: AuthorityClose) {}
    fn graph_bindings_loaded(&self, _record: &GraphBindingRecord) {}
    fn graph_bindings_rejected(&self) {}
    fn registration_point_reached(&self) {}
    fn registration_commit_reached(&self) {}
}

pub struct AuthorityDeps {
    pub config: Box<dyn AuthorityConfigSource>,
    pub manager: Arc<dyn SystemManager>,
    pub clock: Arc<dyn MonotonicClock>,
    pub id_generator: Arc<dyn IdGenerator>,
    pub observer: Option<Arc<dyn AuthorityObserver>>,
    pub protected_owner_uid: u32,
}

#[derive(Debug)]
pub enum AuthorityServerError {
    Config(ConfigError),
    Instance(InstanceError),
    Identity(String),
    AuthorityNotCurrent { unit: String, detail: String },
    AuthorityInstanceChanged,
    Socket(io::Error),
    Catalog(ConfigError),
    State(String),
    RestartRequired(&'static str),
    Poll(io::Error),
}

impl fmt::Display for AuthorityServerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthorityServerError::Config(error) => write!(formatter, "{error}"),
            AuthorityServerError::Instance(error) => write!(formatter, "{error}"),
            AuthorityServerError::Identity(detail) => write!(formatter, "{detail}"),
            AuthorityServerError::AuthorityNotCurrent { unit, detail } => write!(
                formatter,
                "authority unit {unit} is not the current instance: {detail}"
            ),
            AuthorityServerError::AuthorityInstanceChanged => {
                formatter.write_str("grant authority unit instance changed; restart required")
            }
            AuthorityServerError::Socket(error) => {
                write!(formatter, "exchange socket failure: {error}")
            }
            AuthorityServerError::Catalog(error) => {
                write!(formatter, "protected catalog copy failure: {error}")
            }
            AuthorityServerError::State(detail) => {
                write!(formatter, "authority registry state failure: {detail}")
            }
            AuthorityServerError::RestartRequired(detail) => formatter.write_str(detail),
            AuthorityServerError::Poll(error) => write!(formatter, "poll failed: {error}"),
        }
    }
}

impl std::error::Error for AuthorityServerError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Audiod,
    Publisher,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NotifyKind {
    Config,
    DeviceGrants,
    GraphBindings,
}

enum GraphBindingsError {
    Unavailable(ConfigError),
    Unproven(ConfigError),
}

struct AuthorityConnection {
    socket: OwnedFd,
    peer: PeerCredentials,
    process: ProcessBinding,
    matches_audiod: Option<OpaqueId>,
    matches_publisher: Option<OpaqueId>,
    role: Option<Role>,
    peer_generation: Option<OpaqueId>,
    subscribed_publisher_id: Option<OpaqueId>,
}

pub struct AuthorityServer {
    deps: AuthorityDeps,
    identity: RuntimeIdentity,
    listener: OwnedFd,
    config: AuthorityDeploymentConfig,
    is_config_valid: bool,
    generation: OpaqueId,
    registrar_generation: Option<OpaqueId>,
    device_grants: Option<DeviceGrantRecord>,
    device_grants_source: ProtectedFileDeviceGrants,
    is_device_grants_valid: bool,
    graph_bindings: Option<GraphBindingRecord>,
    graph_bindings_source: ProtectedFileGraphBindings,
    is_graph_bindings_valid: bool,
    graph_bindings_unproven: bool,
    registry: AuthorityRegistry,
    connections: Vec<AuthorityConnection>,
    last_config_check_ns: u64,
    last_instance_check_ns: u64,
    config_notify: Option<PathNotify>,
    device_grants_notify: Option<PathNotify>,
    graph_bindings_notify: Option<PathNotify>,
}

impl AuthorityServer {
    pub fn start(
        mut deps: AuthorityDeps,
        identity: RuntimeIdentity,
    ) -> Result<Self, AuthorityServerError> {
        let config = deps.config.load().map_err(AuthorityServerError::Config)?;
        if config.authority.uid != identity.self_uid {
            return Err(AuthorityServerError::Identity(format!(
                "authority uid {} does not match the running identity {}",
                config.authority.uid, identity.self_uid
            )));
        }
        let generation = verify_self_instance(deps.manager.as_ref(), &config, &identity)?;
        let listener = bind_seqpacket_listener(
            std::path::Path::new(&config.socket.path),
            &config.socket.group,
        )
        .map_err(AuthorityServerError::Socket)?;
        remove_protected_catalog(
            std::path::Path::new(&config.grants_path),
            config.authority.uid,
        )
        .map_err(AuthorityServerError::Catalog)?;

        let watch_path = deps.config.watch_path().map(|path| path.to_path_buf());
        let config_notify = watch_path.and_then(|path| PathNotify::for_path(&path));
        let device_grants_notify =
            PathNotify::for_path(std::path::Path::new(&config.device_grants_path));
        let graph_bindings_notify =
            PathNotify::for_path(std::path::Path::new(&config.graph_bindings_path));
        let registrar_generation =
            active_unit_instance(deps.manager.as_ref(), &config.registrar.unit)
                .map(|(generation, _)| generation);
        let mut device_grants_source =
            ProtectedFileDeviceGrants::new(&config.device_grants_path, deps.protected_owner_uid);
        let (device_grants, is_device_grants_valid) = match device_grants_source.load() {
            Ok(record) => (Some(record), true),
            Err(error) => {
                eprintln!("luwe-audio-grant-authority: managed device grants unavailable: {error}");
                (None, false)
            }
        };
        let state_path = authority_state_path(&config.grants_path);
        let registry = match read_protected_bytes_if_exists(&state_path, config.authority.uid)
            .map_err(|error| AuthorityServerError::State(error.to_string()))?
        {
            Some(bytes) => {
                let state: AuthorityRegistryState = serde_json::from_slice(&bytes)
                    .map_err(|error| AuthorityServerError::State(error.to_string()))?;
                AuthorityRegistry::from_persisted_state(state, Arc::clone(&deps.id_generator))
                    .map_err(AuthorityServerError::State)?
            }
            None => AuthorityRegistry::new(Arc::clone(&deps.id_generator)),
        };
        let graph_bindings_source =
            ProtectedFileGraphBindings::new(&config.graph_bindings_path, config.registrar.uid);
        let mut server = Self {
            deps,
            identity,
            listener,
            config,
            is_config_valid: true,
            generation,
            registrar_generation,
            device_grants,
            device_grants_source,
            is_device_grants_valid,
            graph_bindings: None,
            graph_bindings_source,
            is_graph_bindings_valid: false,
            graph_bindings_unproven: false,
            registry,
            connections: Vec::new(),
            last_config_check_ns: 0,
            last_instance_check_ns: 0,
            config_notify,
            device_grants_notify,
            graph_bindings_notify,
        };
        server.reload_graph_bindings();
        Ok(server)
    }

    pub fn run(self) -> Result<(), AuthorityServerError> {
        self.run_until(Arc::new(AtomicBool::new(false)))
    }

    pub fn run_until(mut self, shutdown: Arc<AtomicBool>) -> Result<(), AuthorityServerError> {
        loop {
            if shutdown.load(Ordering::Relaxed) {
                self.tick_instances()?;
                return Ok(());
            }
            let now = self.deps.clock.now_ns();
            if let Some(now) = now {
                if now.saturating_sub(self.last_config_check_ns) >= CONFIG_CHECK_INTERVAL_NS {
                    self.last_config_check_ns = now;
                    self.check_config()?;
                    self.reload_device_grants();
                }
                if self.last_instance_check_ns == 0
                    || now.saturating_sub(self.last_instance_check_ns) >= INSTANCE_CHECK_INTERVAL_NS
                {
                    self.last_instance_check_ns = now;
                    self.tick_instances()?;
                }
            } else {
                self.close_all(AuthorityClose::ClockRegression);
            }
            let timeout_ms = self.poll_timeout_ms(now);
            let mut poll_entries = Vec::new();
            poll_entries.push(libc::pollfd {
                fd: self.listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
            let mut notify_indices = Vec::new();
            if let Some(notify) = &self.config_notify {
                poll_entries.push(libc::pollfd {
                    fd: notify.raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
                notify_indices.push((poll_entries.len() - 1, NotifyKind::Config));
            }
            if let Some(notify) = &self.device_grants_notify {
                poll_entries.push(libc::pollfd {
                    fd: notify.raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
                notify_indices.push((poll_entries.len() - 1, NotifyKind::DeviceGrants));
            }
            if let Some(notify) = &self.graph_bindings_notify {
                poll_entries.push(libc::pollfd {
                    fd: notify.raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
                notify_indices.push((poll_entries.len() - 1, NotifyKind::GraphBindings));
            }
            let connection_start = poll_entries.len();
            for connection in &self.connections {
                poll_entries.push(libc::pollfd {
                    fd: connection.socket.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
            }
            let process_start = poll_entries.len();
            for connection in &self.connections {
                poll_entries.push(libc::pollfd {
                    fd: connection.process.raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
            }
            let ready =
                poll_fds(&mut poll_entries, timeout_ms).map_err(AuthorityServerError::Poll)?;
            if ready == 0 {
                continue;
            }
            for (index, kind) in notify_indices {
                if poll_entries[index].revents & libc::POLLIN != 0 {
                    match kind {
                        NotifyKind::Config => {
                            if let Some(notify) = &self.config_notify {
                                notify.drain();
                            }
                            self.check_config()?;
                        }
                        NotifyKind::DeviceGrants => {
                            if let Some(notify) = &self.device_grants_notify {
                                notify.drain();
                            }
                            self.reload_device_grants();
                        }
                        NotifyKind::GraphBindings => {
                            if let Some(notify) = &self.graph_bindings_notify {
                                notify.drain();
                            }
                            self.reload_graph_bindings();
                        }
                    }
                }
            }
            let connection_fds: Vec<RawFd> = self
                .connections
                .iter()
                .map(|connection| connection.socket.as_raw_fd())
                .collect();
            let mut closed_fds = Vec::new();
            for (offset, fd) in connection_fds.iter().enumerate() {
                if poll_entries[process_start + offset].revents != 0 {
                    closed_fds.push((*fd, AuthorityClose::PeerExited));
                }
            }
            let socket_events: Vec<(RawFd, i16)> = poll_entries[connection_start..process_start]
                .iter()
                .filter(|entry| entry.revents != 0)
                .map(|entry| (entry.fd, entry.revents))
                .collect();
            for (fd, revents) in socket_events {
                if revents & libc::POLLIN != 0 {
                    if let Some(reason) = self.process_packet(fd) {
                        closed_fds.push((fd, reason));
                    }
                } else if revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
                    closed_fds.push((fd, AuthorityClose::ClosedByPeer));
                }
            }
            for (fd, reason) in closed_fds {
                self.close_fd(fd, reason);
            }
            if poll_entries[0].revents & libc::POLLIN != 0 {
                self.accept_pending()?;
            }
        }
    }

    fn check_config(&mut self) -> Result<(), AuthorityServerError> {
        match self.deps.config.load() {
            Ok(new_config) => {
                if new_config != self.config {
                    self.close_all(AuthorityClose::ConfigChanged);
                    return Err(AuthorityServerError::RestartRequired(
                        "grant authority configuration changed; restart the service",
                    ));
                }
                self.is_config_valid = true;
            }
            Err(error) => {
                if self.is_config_valid {
                    eprintln!("luwe-audio-grant-authority: protected config rejected: {error}");
                    self.is_config_valid = false;
                    self.close_all(AuthorityClose::ConfigInvalid);
                }
            }
        }
        Ok(())
    }

    fn tick_instances(&mut self) -> Result<(), AuthorityServerError> {
        let own = self
            .deps
            .manager
            .unit_instance(&self.config.authority.unit)
            .map_err(AuthorityServerError::Instance)?;
        if own.active_generation() != Some(self.generation)
            || own.main_pid != self.identity.self_pid
        {
            self.close_all(AuthorityClose::AuthorityInstanceChanged);
            return Err(AuthorityServerError::AuthorityInstanceChanged);
        }
        let audiod = active_unit_instance(self.deps.manager.as_ref(), &self.config.audiod.unit);
        let publisher =
            active_unit_instance(self.deps.manager.as_ref(), &self.config.publisher.unit);
        let registrar =
            active_unit_instance(self.deps.manager.as_ref(), &self.config.registrar.unit)
                .map(|(generation, _)| generation);
        if self.registrar_generation != registrar {
            self.registrar_generation = registrar;
            self.graph_bindings = None;
            self.is_graph_bindings_valid = false;
            self.graph_bindings_unproven = false;
            self.withdraw_catalog(AuthorityClose::RegistrarInstanceChanged);
            self.reload_graph_bindings();
        }
        let audiod_uid = self.config.audiod.uid;
        let publisher_uid = self.config.publisher.uid;
        let mut retained = Vec::new();
        let connections = std::mem::take(&mut self.connections);
        for mut connection in connections {
            let matches_audiod = audiod
                .filter(|(_, pid)| *pid == connection.peer.pid && connection.peer.uid == audiod_uid)
                .map(|(generation, _)| generation);
            let matches_publisher = publisher
                .filter(|(_, pid)| {
                    *pid == connection.peer.pid && connection.peer.uid == publisher_uid
                })
                .map(|(generation, _)| generation);
            connection.matches_audiod = matches_audiod;
            connection.matches_publisher = matches_publisher;
            let reason = if !connection.process.is_alive() {
                Some(AuthorityClose::PeerExited)
            } else if matches_audiod.is_none() && matches_publisher.is_none() {
                Some(AuthorityClose::ClosedByPeer)
            } else {
                match connection.role {
                    Some(Role::Audiod) if matches_audiod != connection.peer_generation => {
                        Some(AuthorityClose::AudiodInstanceChanged)
                    }
                    Some(Role::Publisher) if matches_publisher != connection.peer_generation => {
                        Some(AuthorityClose::PublisherInstanceChanged)
                    }
                    _ => None,
                }
            };
            match reason {
                Some(reason) => self.notify_closed(connection.peer, reason),
                None => retained.push(connection),
            }
        }
        self.connections = retained;
        Ok(())
    }

    fn reload_device_grants(&mut self) {
        match self.device_grants_source.load() {
            Ok(record) => {
                let changed =
                    !self.is_device_grants_valid || self.device_grants.as_ref() != Some(&record);
                self.device_grants = Some(record);
                self.is_device_grants_valid = true;
                if changed {
                    self.withdraw_catalog(AuthorityClose::DeviceGrantsChanged);
                }
            }
            Err(error) => {
                let was_valid = self.is_device_grants_valid;
                self.is_device_grants_valid = false;
                self.device_grants = None;
                if was_valid {
                    eprintln!(
                        "luwe-audio-grant-authority: managed device grants rejected: {error}"
                    );
                    self.withdraw_catalog(AuthorityClose::DeviceGrantsUnavailable);
                }
            }
        }
        self.reload_graph_bindings();
    }

    fn load_graph_bindings_checked(&mut self) -> Result<GraphBindingRecord, GraphBindingsError> {
        let record = self
            .graph_bindings_source
            .load()
            .map_err(GraphBindingsError::Unavailable)?;
        let registrar = self.registrar_generation.ok_or_else(|| {
            GraphBindingsError::Unavailable(ConfigError::Invalid {
                field: "registrar.unit",
                reason: "registrar unit is not the current active instance".into(),
            })
        })?;
        if record.registrar_generation != registrar {
            return Err(GraphBindingsError::Unavailable(ConfigError::Invalid {
                field: "registrar_generation",
                reason: "graph bindings registrar generation is not the current registrar instance"
                    .into(),
            }));
        }
        let Some(device_grants) = self.device_grants.as_ref() else {
            return Err(GraphBindingsError::Unavailable(ConfigError::Invalid {
                field: "device_grants_path",
                reason: "managed device grants are unavailable".into(),
            }));
        };
        if !self.is_device_grants_valid {
            return Err(GraphBindingsError::Unavailable(ConfigError::Invalid {
                field: "device_grants_path",
                reason: "managed device grants are unavailable".into(),
            }));
        }
        record
            .verify_against_device_grants(device_grants)
            .map_err(GraphBindingsError::Unproven)?;
        Ok(record)
    }

    fn reload_graph_bindings(&mut self) {
        let was_valid = self.is_graph_bindings_valid;
        let was_unproven = self.graph_bindings_unproven;
        match self.load_graph_bindings_checked() {
            Ok(record) => {
                let changed =
                    !was_valid || was_unproven || self.graph_bindings.as_ref() != Some(&record);
                self.graph_bindings_unproven = false;
                self.graph_bindings = Some(record.clone());
                self.is_graph_bindings_valid = true;
                if changed {
                    if let Some(observer) = &self.deps.observer {
                        observer.graph_bindings_loaded(&record);
                    }
                    self.invalidate_catalog_for_graph_bindings();
                }
            }
            Err(error) => {
                let unproven = matches!(error, GraphBindingsError::Unproven(_));
                let changed = was_valid || was_unproven != unproven;
                let message = match &error {
                    GraphBindingsError::Unavailable(error) => error.to_string(),
                    GraphBindingsError::Unproven(error) => error.to_string(),
                };
                self.graph_bindings_unproven = unproven;
                self.is_graph_bindings_valid = false;
                self.graph_bindings = None;
                if was_valid || self.registry.current().is_some() {
                    eprintln!("luwe-audio-grant-authority: graph bindings rejected: {message}");
                }
                if changed {
                    if let Some(observer) = &self.deps.observer {
                        observer.graph_bindings_rejected();
                    }
                }
                self.withdraw_catalog(AuthorityClose::GraphBindingsUnavailable);
            }
        }
    }

    fn invalidate_catalog_for_graph_bindings(&mut self) {
        let Some(device_grants) = self
            .device_grants
            .clone()
            .filter(|_| self.is_device_grants_valid)
        else {
            self.withdraw_catalog(AuthorityClose::GraphBindingsChanged);
            return;
        };
        let Some(graph_bindings) = self.current_graph_bindings().cloned() else {
            self.withdraw_catalog(AuthorityClose::GraphBindingsChanged);
            return;
        };
        match self
            .registry
            .invalidate_affected_bindings(&device_grants, &graph_bindings)
        {
            BindingInvalidation::Unchanged => {}
            BindingInvalidation::Withdrawn => {
                self.withdraw_catalog(AuthorityClose::GraphBindingsChanged);
            }
            BindingInvalidation::Reduced(snapshot) => {
                if let Err(error) = write_protected_catalog(
                    std::path::Path::new(&self.config.grants_path),
                    self.config.authority.uid,
                    &snapshot,
                ) {
                    eprintln!(
                        "luwe-audio-grant-authority: reduced catalog copy write failed: {error}"
                    );
                    self.withdraw_catalog(AuthorityClose::GraphBindingsChanged);
                    return;
                }
                if let Err(error) = self.persist_registry_state() {
                    eprintln!(
                        "luwe-audio-grant-authority: authority state persist failed: {error}"
                    );
                    self.withdraw_catalog(AuthorityClose::GraphBindingsChanged);
                    return;
                }
                self.push_snapshot_to_publishers(&snapshot);
            }
        }
    }

    fn current_graph_bindings(&self) -> Option<&GraphBindingRecord> {
        if !self.is_graph_bindings_valid
            || self.graph_bindings_unproven
            || !self.is_device_grants_valid
        {
            return None;
        }
        let record = self.graph_bindings.as_ref()?;
        if Some(record.registrar_generation) != self.registrar_generation {
            return None;
        }
        Some(record)
    }

    fn withdraw_catalog(&mut self, reason: AuthorityClose) {
        let withdrawn = self.registry.withdraw().is_some();
        if withdrawn {
            if let Err(error) = self.persist_registry_state() {
                eprintln!("luwe-audio-grant-authority: authority state persist failed: {error}");
            }
            self.close_all(reason);
            let _ = remove_protected_catalog(
                std::path::Path::new(&self.config.grants_path),
                self.config.authority.uid,
            );
            self.notify_withdrawn(reason);
        }
    }

    fn persist_registry_state(&self) -> Result<(), ConfigError> {
        let state = self.registry.to_persisted_state();
        let mut payload = serde_json::to_vec_pretty(&state)
            .map_err(|error| ConfigError::Json(error.to_string()))?;
        payload.push(b'\n');
        write_protected_file(
            &authority_state_path(&self.config.grants_path),
            self.config.authority.uid,
            AUTHORITY_STATE_FILE_MODE,
            &payload,
        )
    }

    fn accept_pending(&mut self) -> Result<(), AuthorityServerError> {
        let audiod = active_unit_instance(self.deps.manager.as_ref(), &self.config.audiod.unit);
        let publisher =
            active_unit_instance(self.deps.manager.as_ref(), &self.config.publisher.unit);
        loop {
            match accept_peer(&self.listener) {
                Ok((socket, peer)) => {
                    if !self.is_config_valid {
                        self.notify_closed(peer, AuthorityClose::ConfigInvalid);
                        continue;
                    }
                    let matches_audiod = audiod
                        .filter(|(_, pid)| *pid == peer.pid && peer.uid == self.config.audiod.uid)
                        .map(|(generation, _)| generation);
                    let matches_publisher = publisher
                        .filter(|(_, pid)| {
                            *pid == peer.pid && peer.uid == self.config.publisher.uid
                        })
                        .map(|(generation, _)| generation);
                    if matches_audiod.is_none() && matches_publisher.is_none() {
                        self.notify_closed(peer, AuthorityClose::PeerNotAuthorized);
                        continue;
                    }
                    let process = match bind_process(peer.pid) {
                        Ok(binding) if binding.is_alive() => binding,
                        _ => {
                            self.notify_closed(peer, AuthorityClose::CouldNotBindProcess);
                            continue;
                        }
                    };
                    self.connections.push(AuthorityConnection {
                        socket,
                        peer,
                        process,
                        matches_audiod,
                        matches_publisher,
                        role: None,
                        peer_generation: None,
                        subscribed_publisher_id: None,
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => {
                    eprintln!("luwe-audio-grant-authority: accept failed: {error}");
                    break;
                }
            }
        }
        Ok(())
    }

    fn process_packet(&mut self, fd: RawFd) -> Option<AuthorityClose> {
        let index = self
            .connections
            .iter()
            .position(|connection| connection.socket.as_raw_fd() == fd)?;
        let received = match recv_packet_with_limit(fd, MAX_EXCHANGE_PACKET_BYTES) {
            Ok(outcome) => outcome,
            Err(error) => {
                if error.kind() == io::ErrorKind::WouldBlock {
                    return None;
                }
                if error.kind() == io::ErrorKind::ConnectionReset
                    || error.kind() == io::ErrorKind::BrokenPipe
                {
                    return Some(AuthorityClose::ClosedByPeer);
                }
                return Some(if error.kind() == io::ErrorKind::InvalidData {
                    AuthorityClose::DescriptorRejected
                } else {
                    AuthorityClose::ProtocolViolation
                });
            }
        };
        let packet = match received {
            RecvOutcome::WouldBlock => return None,
            RecvOutcome::Closed => return Some(AuthorityClose::ClosedByPeer),
            RecvOutcome::Packet(packet) => packet,
        };
        if !packet.fds.is_empty() {
            return Some(AuthorityClose::DescriptorRejected);
        }
        let peer = self.connections[index].peer;
        if !message_subject_matches(&peer, packet.credentials.as_ref()) {
            return Some(AuthorityClose::MessageSubjectMismatch);
        }
        if !self.connections[index].process.is_alive() {
            return Some(AuthorityClose::PeerExited);
        }
        match parse_client_message(&packet.payload) {
            Ok(ClientMessage::Candidate(request)) => {
                self.handle_candidate(index, request.id, request.candidate)
            }
            Ok(ClientMessage::Subscribe(request)) => self.handle_subscribe(index, request.id),
            Err(error) => {
                let message = ErrorMessage {
                    id: error.id,
                    code: error.code,
                };
                if self.send_to_index(index, &encode_error(&message)).is_err() {
                    return Some(AuthorityClose::SendFailed);
                }
                if error.fatal {
                    Some(AuthorityClose::ProtocolViolation)
                } else {
                    None
                }
            }
        }
    }

    fn handle_subscribe(&mut self, index: usize, id: OpaqueId) -> Option<AuthorityClose> {
        let connection = &mut self.connections[index];
        if connection.role.is_some() {
            return Some(AuthorityClose::ProtocolViolation);
        }
        let Some(generation) = connection.matches_publisher else {
            let error = ErrorMessage {
                id: Some(id),
                code: ErrorCode::NotAuthorized,
            };
            let _ = self.send_to_index(index, &encode_error(&error));
            return Some(AuthorityClose::PeerNotAuthorized);
        };
        connection.role = Some(Role::Publisher);
        connection.peer_generation = Some(generation);
        connection.subscribed_publisher_id = Some(id);
        match self.registry.current().cloned() {
            Some(snapshot) => {
                let message = SnapshotMessage { id, snapshot };
                if self
                    .send_to_index(index, &encode_snapshot(&message))
                    .is_err()
                {
                    return Some(AuthorityClose::SendFailed);
                }
            }
            None => {
                let error = ErrorMessage {
                    id: Some(id),
                    code: ErrorCode::AuthorityUnavailable,
                };
                if self.send_to_index(index, &encode_error(&error)).is_err() {
                    return Some(AuthorityClose::SendFailed);
                }
            }
        }
        None
    }

    fn handle_candidate(
        &mut self,
        index: usize,
        id: OpaqueId,
        candidate: crate::catalog::Candidate,
    ) -> Option<AuthorityClose> {
        let (matches_audiod, current_generation, role_already_publisher) = {
            let connection = &self.connections[index];
            (
                connection.matches_audiod,
                connection.peer_generation,
                connection.role == Some(Role::Publisher),
            )
        };
        if role_already_publisher {
            let error = ErrorMessage {
                id: Some(id),
                code: ErrorCode::NotAuthorized,
            };
            let _ = self.send_to_index(index, &encode_error(&error));
            return Some(AuthorityClose::PeerNotAuthorized);
        }
        let Some(generation) = matches_audiod else {
            let error = ErrorMessage {
                id: Some(id),
                code: ErrorCode::NotAuthorized,
            };
            let _ = self.send_to_index(index, &encode_error(&error));
            return Some(AuthorityClose::PeerNotAuthorized);
        };
        if let Some(existing) = current_generation {
            if existing != generation {
                return Some(AuthorityClose::AudiodInstanceChanged);
            }
        } else {
            self.connections[index].role = Some(Role::Audiod);
            self.connections[index].peer_generation = Some(generation);
        }
        if !self.is_config_valid {
            return Some(AuthorityClose::ConfigInvalid);
        }
        let (Some(device_grants), true) = (&self.device_grants, self.is_device_grants_valid) else {
            let error = ErrorMessage {
                id: Some(id),
                code: ErrorCode::AuthorityUnavailable,
            };
            let _ = self.send_to_index(index, &encode_error(&error));
            return None;
        };
        let Some(graph_bindings) = self.current_graph_bindings() else {
            let code = if self.graph_bindings_unproven && self.is_device_grants_valid {
                ErrorCode::NotAuthorized
            } else {
                ErrorCode::AuthorityUnavailable
            };
            self.notify_rejected(id, code);
            let error = ErrorMessage { id: Some(id), code };
            let _ = self.send_to_index(index, &encode_error(&error));
            return None;
        };
        if graph_bindings.group_generation != candidate.group_generation {
            let code = ErrorCode::NotAuthorized;
            self.notify_rejected(id, code);
            let error = ErrorMessage { id: Some(id), code };
            let _ = self.send_to_index(index, &encode_error(&error));
            return None;
        }
        match self
            .registry
            .plan_submission(generation, &candidate, device_grants, graph_bindings)
        {
            Err(error) => {
                let code = match error {
                    RegistrationError::InvalidArgument(_) => ErrorCode::InvalidArgument,
                    RegistrationError::NotAuthorized(_) => ErrorCode::NotAuthorized,
                    RegistrationError::StaleRevision => ErrorCode::StaleRevision,
                    RegistrationError::Conflict(_) => ErrorCode::Conflict,
                    RegistrationError::Exhausted => ErrorCode::AuthorityUnavailable,
                };
                self.notify_rejected(id, code);
                let message = ErrorMessage { id: Some(id), code };
                if self.send_to_index(index, &encode_error(&message)).is_err() {
                    return Some(AuthorityClose::SendFailed);
                }
                None
            }
            Ok(plan) => self.register_plan(index, id, &candidate, plan),
        }
    }

    /// Re-read both current protected records at the registration point. A
    /// candidate whose bindings or grants changed since submission is rejected
    /// instead of receiving a stale receipt.
    fn fresh_registration_inputs(
        &self,
        candidate: &crate::catalog::Candidate,
        plan: &SubmissionPlan,
    ) -> Result<(DeviceGrantRecord, GraphBindingRecord), ErrorCode> {
        let mut grants_source = ProtectedFileDeviceGrants::new(
            &self.config.device_grants_path,
            self.deps.protected_owner_uid,
        );
        let grants = grants_source
            .load()
            .map_err(|_| ErrorCode::AuthorityUnavailable)?;
        let mut bindings_source = ProtectedFileGraphBindings::new(
            &self.config.graph_bindings_path,
            self.config.registrar.uid,
        );
        let bindings = bindings_source
            .load()
            .map_err(|_| ErrorCode::AuthorityUnavailable)?;
        bindings
            .verify_against_device_grants(&grants)
            .map_err(|_| ErrorCode::NotAuthorized)?;
        let registrar_now =
            active_unit_instance(self.deps.manager.as_ref(), &self.config.registrar.unit)
                .map(|(generation, _)| generation);
        if Some(bindings.registrar_generation) != registrar_now {
            return Err(ErrorCode::AuthorityUnavailable);
        }
        if bindings.group_generation != candidate.group_generation {
            return Err(ErrorCode::NotAuthorized);
        }
        AuthorityRegistry::confirm_candidate_bindings(
            candidate,
            &plan.bindings,
            &grants,
            &bindings,
        )
        .map_err(|error| match error {
            RegistrationError::InvalidArgument(_) => ErrorCode::InvalidArgument,
            RegistrationError::Conflict(_) => ErrorCode::Conflict,
            _ => ErrorCode::NotAuthorized,
        })?;
        Ok((grants, bindings))
    }

    fn register_plan(
        &mut self,
        index: usize,
        id: OpaqueId,
        candidate: &crate::catalog::Candidate,
        plan: SubmissionPlan,
    ) -> Option<AuthorityClose> {
        if let Some(observer) = &self.deps.observer {
            observer.registration_point_reached();
        }
        // Both the registrar and the M-R1 device policy replace or withdraw
        // their protected records under exclusive directory locks; the
        // authority holds shared locks on both directories across the
        // registration-point readback, the commit and the reply so a legal
        // withdrawal cannot interleave between the final readback and the
        // committed snapshot.
        let grants_lock = match lock_protected_device_grants(
            std::path::Path::new(&self.config.device_grants_path),
            self.deps.protected_owner_uid,
            false,
        ) {
            Ok(lock) => lock,
            Err(_) => return self.reject_registration(index, id, ErrorCode::AuthorityUnavailable),
        };
        let lock = match lock_protected_graph_bindings(
            std::path::Path::new(&self.config.graph_bindings_path),
            self.config.registrar.uid,
            false,
        ) {
            Ok(lock) => lock,
            Err(_) => return self.reject_registration(index, id, ErrorCode::AuthorityUnavailable),
        };
        let verified = match self.fresh_registration_inputs(candidate, &plan) {
            Ok(inputs) => inputs,
            Err(code) => return self.reject_registration(index, id, code),
        };
        self.device_grants = Some(verified.0.clone());
        self.is_device_grants_valid = true;
        self.graph_bindings = Some(verified.1.clone());
        self.is_graph_bindings_valid = true;

        if let Some(observer) = &self.deps.observer {
            observer.registration_commit_reached();
        }
        // One more readback right before the commit: a withdrawal or a
        // replacement that slipped past the shared lock is rejected instead of
        // committing a snapshot that was already invalid.
        let final_inputs = match self.fresh_registration_inputs(candidate, &plan) {
            Ok(inputs) => inputs,
            Err(code) => return self.reject_registration(index, id, code),
        };
        if final_inputs != verified {
            return self.reject_registration(index, id, ErrorCode::Conflict);
        }

        let idempotent = plan.is_idempotent();
        if !idempotent {
            if let Err(error) = write_protected_catalog(
                std::path::Path::new(&self.config.grants_path),
                self.config.authority.uid,
                &plan.snapshot,
            ) {
                eprintln!("luwe-audio-grant-authority: catalog copy write failed: {error}");
                let message = ErrorMessage {
                    id: Some(id),
                    code: ErrorCode::AuthorityUnavailable,
                };
                if self.send_to_index(index, &encode_error(&message)).is_err() {
                    return Some(AuthorityClose::SendFailed);
                }
                return None;
            }
            let snapshot = plan.snapshot.clone();
            self.registry.commit(plan);
            if let Err(error) = self.persist_registry_state() {
                eprintln!("luwe-audio-grant-authority: authority state persist failed: {error}");
                let message = ErrorMessage {
                    id: Some(id),
                    code: ErrorCode::AuthorityUnavailable,
                };
                if self.send_to_index(index, &encode_error(&message)).is_err() {
                    return Some(AuthorityClose::SendFailed);
                }
                self.withdraw_catalog(AuthorityClose::RegistrationInputsChanged);
                return None;
            }
            self.notify_registered(&snapshot);
            let reply = SnapshotMessage {
                id,
                snapshot: snapshot.clone(),
            };
            if self.send_to_index(index, &encode_snapshot(&reply)).is_err() {
                return Some(AuthorityClose::SendFailed);
            }
            self.push_snapshot_to_publishers(&snapshot);
        } else {
            let snapshot = self.registry.current().cloned()?;
            let reply = SnapshotMessage { id, snapshot };
            if self.send_to_index(index, &encode_snapshot(&reply)).is_err() {
                return Some(AuthorityClose::SendFailed);
            }
        }
        drop(grants_lock);
        drop(lock);
        None
    }

    fn reject_registration(
        &mut self,
        index: usize,
        id: OpaqueId,
        code: ErrorCode,
    ) -> Option<AuthorityClose> {
        self.notify_rejected(id, code);
        let message = ErrorMessage { id: Some(id), code };
        if self.send_to_index(index, &encode_error(&message)).is_err() {
            return Some(AuthorityClose::SendFailed);
        }
        self.withdraw_catalog(AuthorityClose::RegistrationInputsChanged);
        None
    }

    fn push_snapshot_to_publishers(&mut self, snapshot: &CatalogSnapshot) {
        let targets: Vec<(usize, OpaqueId)> = self
            .connections
            .iter()
            .enumerate()
            .filter_map(|(index, connection)| {
                if connection.role == Some(Role::Publisher) {
                    connection.subscribed_publisher_id.map(|id| (index, id))
                } else {
                    None
                }
            })
            .collect();
        let mut failed = Vec::new();
        for (index, id) in targets {
            let message = SnapshotMessage {
                id,
                snapshot: snapshot.clone(),
            };
            if self
                .send_to_index(index, &encode_snapshot(&message))
                .is_err()
            {
                failed.push(index);
            }
        }
        for index in failed {
            let fd = self.connections[index].socket.as_raw_fd();
            self.close_fd(fd, AuthorityClose::SendFailed);
        }
    }

    fn send_to_index(&self, index: usize, payload: &[u8]) -> io::Result<()> {
        send_packet(self.connections[index].socket.as_raw_fd(), payload)
    }

    fn close_fd(&mut self, fd: RawFd, reason: AuthorityClose) {
        if let Some(index) = self
            .connections
            .iter()
            .position(|connection| connection.socket.as_raw_fd() == fd)
        {
            let connection = self.connections.swap_remove(index);
            self.notify_closed(connection.peer, reason);
        }
    }

    fn close_all(&mut self, reason: AuthorityClose) {
        let connections = std::mem::take(&mut self.connections);
        for connection in connections {
            self.notify_closed(connection.peer, reason);
        }
    }

    fn notify_registered(&self, snapshot: &CatalogSnapshot) {
        if let Some(observer) = &self.deps.observer {
            observer.catalog_registered(snapshot);
        }
    }

    fn notify_withdrawn(&self, reason: AuthorityClose) {
        if let Some(observer) = &self.deps.observer {
            observer.catalog_withdrawn(reason);
        }
    }

    fn notify_rejected(&self, id: OpaqueId, code: ErrorCode) {
        if let Some(observer) = &self.deps.observer {
            observer.candidate_rejected(id, code);
        }
    }

    fn notify_closed(&self, peer: PeerCredentials, reason: AuthorityClose) {
        if let Some(observer) = &self.deps.observer {
            observer.connection_closed(peer, reason);
        }
    }

    fn poll_timeout_ms(&self, now: Option<u64>) -> i32 {
        let mut timeout_ns = CONFIG_CHECK_INTERVAL_NS;
        if let Some(now) = now {
            timeout_ns = timeout_ns.min(
                CONFIG_CHECK_INTERVAL_NS
                    .saturating_sub(now.saturating_sub(self.last_config_check_ns)),
            );
            timeout_ns = timeout_ns.min(
                INSTANCE_CHECK_INTERVAL_NS
                    .saturating_sub(now.saturating_sub(self.last_instance_check_ns)),
            );
        }
        timeout_ns
            .div_ceil(1_000_000)
            .clamp(1, MAX_POLL_TIMEOUT_MS as u64) as i32
    }
}

fn active_unit_instance(manager: &dyn SystemManager, unit: &str) -> Option<(OpaqueId, u32)> {
    match manager.unit_instance(unit) {
        Ok(instance)
            if instance.is_active && instance.main_pid != 0 && instance.invocation_id.is_some() =>
        {
            instance
                .invocation_id
                .map(|generation| (generation, instance.main_pid))
        }
        _ => None,
    }
}

fn verify_self_instance(
    manager: &dyn SystemManager,
    config: &AuthorityDeploymentConfig,
    identity: &RuntimeIdentity,
) -> Result<OpaqueId, AuthorityServerError> {
    let instance = manager
        .unit_instance(&config.authority.unit)
        .map_err(AuthorityServerError::Instance)?;
    let Some(generation) = instance.active_generation() else {
        return Err(AuthorityServerError::AuthorityNotCurrent {
            unit: config.authority.unit.clone(),
            detail: "unit is not active".into(),
        });
    };
    if instance.main_pid != identity.self_pid {
        return Err(AuthorityServerError::AuthorityNotCurrent {
            unit: config.authority.unit.clone(),
            detail: format!(
                "MainPID {} does not match running pid {}",
                instance.main_pid, identity.self_pid
            ),
        });
    }
    Ok(generation)
}
