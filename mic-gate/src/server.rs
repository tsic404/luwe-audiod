use std::fmt;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::catalog::CatalogSnapshot;
use crate::clock::MonotonicClock;
use crate::config::{socket_path, ConfigError, ConfigSource, DeploymentConfig, GateSpec};
use crate::exchange::{
    encode_subscribe, parse_server_message, ErrorCode, ServerMessage, SubscribeRequest,
    MAX_EXCHANGE_PACKET_BYTES,
};
use crate::gate::PhysicalGate;
use crate::grants::load_protected_catalog;
use crate::ids::{OpaqueId, Reference};
use crate::instance::{InstanceError, SystemManager, UnitInstance};
use crate::notify::PathNotify;
use crate::process::{bind_process, ProcessBinding};
use crate::protocol::{parse_watch, ParsedWatch, StatePacket};
use crate::socket::{
    accept_peer, bind_seqpacket_listener, connect_seqpacket, enable_passcred,
    message_subject_matches, peer_credentials, poll_fds, recv_packet, recv_packet_with_limit,
    send_packet, verify_protected_socket, PeerCredentials, RecvOutcome,
};
use crate::subscription::{
    observe_gates, resolve_endpoint_gates, CloseReason, Subscription, SubscriptionLimits,
    SubscriptionStep,
};

const WATCH_TIMEOUT_NS: u64 = 5_000_000_000;
const CONFIG_CHECK_INTERVAL_NS: u64 = 100_000_000;
const INSTANCE_CHECK_INTERVAL_NS: u64 = 250_000_000;
const CATALOG_RETRY_NS: u64 = 100_000_000;
const PEER_EXIT_GRACE: Duration = Duration::from_millis(20);
const MIN_TICK_INTERVAL_NS: u64 = 10_000_000;
const MAX_TICK_INTERVAL_NS: u64 = 50_000_000;
const MAX_POLL_TIMEOUT_MS: i32 = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeIdentity {
    pub self_pid: u32,
    pub self_uid: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionClose {
    WatchTimeout,
    PeerNotAuthorized,
    ProtocolViolation,
    DescriptorRejected,
    MessageSubjectMismatch,
    ConsumerProcessExited,
    ConsumerInstanceChanged,
    ConsumerUnavailable,
    CatalogChanged,
    CatalogUnavailable,
    CatalogInvalid,
    CatalogAuthorityChanged,
    ConfigChanged,
    ConfigInvalid,
    CouldNotBindProcess,
    WatchUnmatched,
    InvalidObservation,
    EvidenceExpired,
    ClockRegression,
    SequenceExhausted,
    SendFailed,
    ClosedByPeer,
}

impl ConnectionClose {
    pub fn as_str(self) -> &'static str {
        match self {
            ConnectionClose::WatchTimeout => "watch_timeout",
            ConnectionClose::PeerNotAuthorized => "peer_not_authorized",
            ConnectionClose::ProtocolViolation => "protocol_violation",
            ConnectionClose::DescriptorRejected => "descriptor_rejected",
            ConnectionClose::MessageSubjectMismatch => "message_subject_mismatch",
            ConnectionClose::ConsumerProcessExited => "consumer_process_exited",
            ConnectionClose::ConsumerInstanceChanged => "consumer_instance_changed",
            ConnectionClose::ConsumerUnavailable => "consumer_unavailable",
            ConnectionClose::CatalogChanged => "catalog_changed",
            ConnectionClose::CatalogUnavailable => "catalog_unavailable",
            ConnectionClose::CatalogInvalid => "catalog_invalid",
            ConnectionClose::CatalogAuthorityChanged => "catalog_authority_changed",
            ConnectionClose::ConfigChanged => "config_changed",
            ConnectionClose::ConfigInvalid => "config_invalid",
            ConnectionClose::CouldNotBindProcess => "could_not_bind_process",
            ConnectionClose::WatchUnmatched => "watch_unmatched",
            ConnectionClose::InvalidObservation => "invalid_observation",
            ConnectionClose::EvidenceExpired => "evidence_expired",
            ConnectionClose::ClockRegression => "clock_regression",
            ConnectionClose::SequenceExhausted => "sequence_exhausted",
            ConnectionClose::SendFailed => "send_failed",
            ConnectionClose::ClosedByPeer => "closed_by_peer",
        }
    }
}

/// Protected diagnostics boundary. Production logs exact published packets and
/// close reasons to the journal; tests record events without parsing stderr.
pub trait PublisherObserver: Send + Sync {
    fn published(&self, peer: PeerCredentials, packet: &StatePacket);
    fn closed(&self, peer: PeerCredentials, target: Option<&Reference>, reason: ConnectionClose);
    fn catalog_published(&self, _snapshot: &CatalogSnapshot) {}
    fn catalog_lost(&self, _reason: CatalogLoss) {}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogLoss {
    Unavailable,
    Invalid,
    AuthorityChanged,
}

impl CatalogLoss {
    pub fn as_str(self) -> &'static str {
        match self {
            CatalogLoss::Unavailable => "catalog_unavailable",
            CatalogLoss::Invalid => "catalog_invalid",
            CatalogLoss::AuthorityChanged => "catalog_authority_changed",
        }
    }
}

pub struct ServerDeps {
    pub config: Box<dyn ConfigSource>,
    pub protected_owner_uid: u32,
    pub gate: Arc<dyn PhysicalGate>,
    pub clock: Arc<dyn MonotonicClock>,
    pub manager: Arc<dyn SystemManager>,
    pub observer: Option<Arc<dyn PublisherObserver>>,
}

#[derive(Debug)]
pub enum ServerError {
    Config(ConfigError),
    Instance(InstanceError),
    Identity(String),
    AuthorityNotCurrent { unit: String, detail: String },
    AuthorityInstanceChanged,
    Socket(io::Error),
    RestartRequired(&'static str),
    Poll(io::Error),
}

impl fmt::Display for ServerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServerError::Config(error) => write!(formatter, "{error}"),
            ServerError::Instance(error) => write!(formatter, "{error}"),
            ServerError::Identity(detail) => write!(formatter, "{detail}"),
            ServerError::AuthorityNotCurrent { unit, detail } => {
                write!(
                    formatter,
                    "authority unit {unit} is not the current instance: {detail}"
                )
            }
            ServerError::AuthorityInstanceChanged => {
                formatter.write_str("publisher authority unit instance changed; restart required")
            }
            ServerError::Socket(error) => write!(formatter, "control socket failure: {error}"),
            ServerError::RestartRequired(detail) => write!(formatter, "{detail}"),
            ServerError::Poll(error) => write!(formatter, "poll failed: {error}"),
        }
    }
}

impl std::error::Error for ServerError {}

struct Connection {
    socket: OwnedFd,
    peer: PeerCredentials,
    process: ProcessBinding,
    consumer_generation: OpaqueId,
    state: ConnectionState,
}

enum ConnectionState {
    AwaitingWatch {
        deadline_ns: u64,
    },
    Active {
        subscription: Box<Subscription>,
        watch: ParsedWatch,
        gates: Vec<GateSpec>,
        config_epoch: u64,
    },
}

impl Connection {
    fn endpoint(&self) -> Option<&Reference> {
        match &self.state {
            ConnectionState::AwaitingWatch { .. } => None,
            ConnectionState::Active { watch, .. } => Some(&watch.endpoint),
        }
    }
}

pub struct Server {
    deps: ServerDeps,
    identity: RuntimeIdentity,
    listener: OwnedFd,
    config: DeploymentConfig,
    is_config_valid: bool,
    config_epoch: u64,
    generation: OpaqueId,
    catalog_connection: Option<CatalogConnection>,
    catalog: Option<CatalogSnapshot>,
    is_catalog_valid: bool,
    last_catalog_attempt_ns: u64,
    consumer_instance: Option<UnitInstance>,
    connections: Vec<Connection>,
    last_config_check_ns: u64,
    last_instance_check_ns: u64,
    config_notify: Option<PathNotify>,
    catalog_notify: Option<PathNotify>,
}

struct CatalogConnection {
    socket: OwnedFd,
    peer: PeerCredentials,
    process: ProcessBinding,
    authority_generation: OpaqueId,
    subscribe_id: OpaqueId,
    last_revision: u64,
}

impl Server {
    pub fn start(mut deps: ServerDeps, identity: RuntimeIdentity) -> Result<Self, ServerError> {
        let config = deps.config.load().map_err(ServerError::Config)?;
        if config.publisher.uid != identity.self_uid {
            return Err(ServerError::Identity(format!(
                "publisher uid {} does not match the running identity {}",
                config.publisher.uid, identity.self_uid
            )));
        }
        let generation = verify_self_instance(deps.manager.as_ref(), &config, &identity)?;
        let listener = bind_seqpacket_listener(&socket_path(&config), &config.socket.group)
            .map_err(ServerError::Socket)?;
        let watch_path = deps.config.watch_path().map(Path::to_path_buf);
        let config_notify = watch_path.and_then(|path| PathNotify::for_path(&path));
        let catalog_notify = PathNotify::for_path(Path::new(&config.grants_path));
        let consumer_instance = query_consumer(deps.manager.as_ref(), &config);
        Ok(Self {
            deps,
            identity,
            listener,
            config,
            is_config_valid: true,
            config_epoch: 1,
            generation,
            catalog_connection: None,
            catalog: None,
            is_catalog_valid: false,
            last_catalog_attempt_ns: 0,
            consumer_instance,
            connections: Vec::new(),
            last_config_check_ns: 0,
            last_instance_check_ns: 0,
            config_notify,
            catalog_notify,
        })
    }

    pub fn run(self) -> Result<(), ServerError> {
        self.run_until(Arc::new(AtomicBool::new(false)))
    }

    pub fn run_until(mut self, shutdown: Arc<AtomicBool>) -> Result<(), ServerError> {
        let clock = Arc::clone(&self.deps.clock);
        loop {
            if shutdown.load(Ordering::Relaxed) {
                return Ok(());
            }
            let now = clock.now_ns();
            if let Some(now) = now {
                if now.saturating_sub(self.last_config_check_ns) >= CONFIG_CHECK_INTERVAL_NS {
                    self.last_config_check_ns = now;
                    self.reload_config()?;
                    self.verify_catalog_copy();
                }
                if self.catalog_connection.is_none()
                    && now.saturating_sub(self.last_catalog_attempt_ns) >= CATALOG_RETRY_NS
                {
                    self.last_catalog_attempt_ns = now;
                    self.try_connect_catalog();
                }
                if now.saturating_sub(self.last_instance_check_ns) >= INSTANCE_CHECK_INTERVAL_NS {
                    self.last_instance_check_ns = now;
                    self.recheck_instances()?;
                }
                self.tick_connections(now);
            } else {
                self.close_all(ConnectionClose::ClockRegression);
                self.drop_catalog_connection(Some(ConnectionClose::CatalogUnavailable));
            }
            let timeout_ms = self.poll_timeout_ms(now);
            let mut poll_fds_vec = Vec::new();
            poll_fds_vec.push(libc::pollfd {
                fd: self.listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
            let mut notify_indices = Vec::new();
            if let Some(notify) = &self.config_notify {
                poll_fds_vec.push(libc::pollfd {
                    fd: notify.raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
                notify_indices.push((poll_fds_vec.len() - 1, false));
            }
            let catalog_notify_index = self.catalog_notify.as_ref().map(|notify| {
                poll_fds_vec.push(libc::pollfd {
                    fd: notify.raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
                poll_fds_vec.len() - 1
            });
            let catalog_socket_index = self.catalog_connection.as_ref().map(|catalog| {
                poll_fds_vec.push(libc::pollfd {
                    fd: catalog.socket.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
                poll_fds_vec.len() - 1
            });
            let catalog_process_index = self.catalog_connection.as_ref().map(|catalog| {
                poll_fds_vec.push(libc::pollfd {
                    fd: catalog.process.raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
                poll_fds_vec.len() - 1
            });
            let connection_start = poll_fds_vec.len();
            let connection_socket_fds: Vec<RawFd> = self
                .connections
                .iter()
                .map(|connection| connection.socket.as_raw_fd())
                .collect();
            for connection in &self.connections {
                poll_fds_vec.push(libc::pollfd {
                    fd: connection.socket.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
            }
            let process_start = poll_fds_vec.len();
            for connection in &self.connections {
                poll_fds_vec.push(libc::pollfd {
                    fd: connection.process.raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
            }
            let ready = poll_fds(&mut poll_fds_vec, timeout_ms).map_err(ServerError::Poll)?;
            if ready == 0 {
                continue;
            }
            for (index, _) in notify_indices {
                if poll_fds_vec[index].revents & libc::POLLIN != 0 {
                    if let Some(notify) = &self.config_notify {
                        notify.drain();
                    }
                    self.reload_config()?;
                    self.last_config_check_ns = clock.now_ns().unwrap_or(self.last_config_check_ns);
                }
            }
            if let Some(index) = catalog_process_index {
                if poll_fds_vec[index].revents != 0 {
                    self.drop_catalog_connection(Some(ConnectionClose::CatalogAuthorityChanged));
                }
            }
            if let Some(index) = catalog_socket_index {
                let revents = poll_fds_vec[index].revents;
                if revents & libc::POLLIN != 0 {
                    if let Some(reason) = self.advance_catalog_connection() {
                        self.drop_catalog_connection(Some(reason));
                    }
                } else if revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
                    self.drop_catalog_connection(Some(ConnectionClose::CatalogUnavailable));
                }
            }
            if let Some(index) = catalog_notify_index {
                if poll_fds_vec[index].revents & libc::POLLIN != 0 {
                    if let Some(notify) = &self.catalog_notify {
                        notify.drain();
                    }
                    self.verify_catalog_copy();
                }
            }
            let socket_events: Vec<(RawFd, i16)> = poll_fds_vec[connection_start..process_start]
                .iter()
                .filter(|entry| entry.revents != 0)
                .map(|entry| (entry.fd, entry.revents))
                .collect();
            for (offset, socket_fd) in connection_socket_fds.iter().enumerate() {
                if poll_fds_vec[process_start + offset].revents != 0 {
                    self.close_connection_fd(*socket_fd, ConnectionClose::ConsumerProcessExited);
                }
            }
            for (fd, revents) in socket_events {
                if revents & libc::POLLIN != 0 {
                    self.handle_readable_connection(fd);
                }
                if revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
                    self.close_peer_fd(fd);
                }
            }
            if poll_fds_vec[0].revents & libc::POLLIN != 0 {
                self.accept_pending()?;
            }
        }
    }

    fn reload_config(&mut self) -> Result<(), ServerError> {
        match self.deps.config.load() {
            Ok(new_config) => {
                if new_config.socket != self.config.socket
                    || new_config.authority != self.config.authority
                {
                    self.close_all(ConnectionClose::ConfigChanged);
                    return Err(ServerError::RestartRequired(
                        "socket or authority unit changed; restart the publisher",
                    ));
                }
                if !self.is_config_valid || new_config != self.config {
                    let catalog_changed = new_config.catalog != self.config.catalog
                        || new_config.grants_path != self.config.grants_path;
                    let grants_path_changed = new_config.grants_path != self.config.grants_path;
                    self.config = new_config;
                    if grants_path_changed {
                        self.catalog_notify =
                            PathNotify::for_path(Path::new(&self.config.grants_path));
                    }
                    self.is_config_valid = true;
                    self.config_epoch += 1;
                    self.close_all(ConnectionClose::ConfigChanged);
                    if catalog_changed {
                        self.drop_catalog_connection(None);
                        self.last_catalog_attempt_ns = 0;
                    }
                }
            }
            Err(error) => {
                if self.is_config_valid {
                    eprintln!("luwe-audio-mic-gate: protected config rejected: {error}");
                    self.is_config_valid = false;
                    self.config_epoch += 1;
                    self.close_all(ConnectionClose::ConfigInvalid);
                    self.drop_catalog_connection(None);
                }
            }
        }
        Ok(())
    }

    fn verify_catalog_copy(&mut self) {
        let Some(snapshot) = &self.catalog else {
            return;
        };
        let matches = match load_protected_catalog(
            Path::new(&self.config.grants_path),
            self.config.catalog.authority.uid,
        ) {
            Ok(copy) => &copy == snapshot || copy.revision > snapshot.revision,
            Err(_) => false,
        };
        if !matches {
            self.drop_catalog_connection(Some(ConnectionClose::CatalogInvalid));
        }
    }

    fn recheck_instances(&mut self) -> Result<(), ServerError> {
        let own = self
            .deps
            .manager
            .unit_instance(&self.config.authority.unit)
            .map_err(ServerError::Instance)?;
        if own.active_generation() != Some(self.generation)
            || own.main_pid != self.identity.self_pid
        {
            self.close_all(ConnectionClose::ConfigChanged);
            return Err(ServerError::AuthorityInstanceChanged);
        }
        let catalog_identity = self
            .catalog_connection
            .as_ref()
            .map(|catalog| (catalog.peer, catalog.authority_generation));
        if let Some((peer, expected_generation)) = catalog_identity {
            match self
                .deps
                .manager
                .unit_instance(&self.config.catalog.authority.unit)
            {
                Ok(instance)
                    if instance.active_generation() == Some(expected_generation)
                        && instance.main_pid == peer.pid => {}
                Ok(_) => {
                    self.drop_catalog_connection(Some(ConnectionClose::CatalogAuthorityChanged))
                }
                Err(_) => self.drop_catalog_connection(Some(ConnectionClose::CatalogUnavailable)),
            }
        }
        self.sync_consumer_identity();
        Ok(())
    }

    fn try_connect_catalog(&mut self) {
        if !self.is_config_valid || self.catalog_connection.is_some() {
            return;
        }
        let path = PathBuf::from(&self.config.catalog.socket.path);
        if verify_protected_socket(
            &path,
            self.config.catalog.authority.uid,
            &self.config.catalog.socket.group,
        )
        .is_err()
        {
            return;
        }
        let Ok(socket) = connect_seqpacket(&path) else {
            return;
        };
        if enable_passcred(socket.as_raw_fd()).is_err() {
            return;
        }
        let Ok(peer) = peer_credentials(socket.as_raw_fd()) else {
            return;
        };
        if peer.uid != self.config.catalog.authority.uid || peer.pid == 0 {
            return;
        }
        let Ok(instance) = self
            .deps
            .manager
            .unit_instance(&self.config.catalog.authority.unit)
        else {
            return;
        };
        let Some(generation) = instance.active_generation() else {
            return;
        };
        if instance.main_pid != peer.pid {
            return;
        }
        let Ok(process) = bind_process(peer.pid) else {
            return;
        };
        if !process.is_alive() {
            return;
        }
        let Ok(subscribe_id) = OpaqueId::random() else {
            return;
        };
        if send_packet(
            socket.as_raw_fd(),
            &encode_subscribe(&SubscribeRequest { id: subscribe_id }),
        )
        .is_err()
        {
            return;
        }
        self.catalog_connection = Some(CatalogConnection {
            socket,
            peer,
            process,
            authority_generation: generation,
            subscribe_id,
            last_revision: 0,
        });
    }

    fn drop_catalog_connection(&mut self, reason: Option<ConnectionClose>) {
        let had_connection = self.catalog_connection.take().is_some();
        let had_catalog = self.catalog.take().is_some();
        let was_valid = self.is_catalog_valid;
        self.is_catalog_valid = false;
        if had_connection || had_catalog || was_valid {
            let loss = match reason {
                Some(ConnectionClose::CatalogInvalid) => CatalogLoss::Invalid,
                Some(ConnectionClose::CatalogAuthorityChanged) => CatalogLoss::AuthorityChanged,
                _ => CatalogLoss::Unavailable,
            };
            if let Some(observer) = &self.deps.observer {
                observer.catalog_lost(loss);
            }
        }
        if let Some(reason) = reason {
            self.close_all(reason);
        }
    }

    fn advance_catalog_connection(&mut self) -> Option<ConnectionClose> {
        let (fd, peer, subscribe_id, last_revision) = {
            let connection = self.catalog_connection.as_ref()?;
            (
                connection.socket.as_raw_fd(),
                connection.peer,
                connection.subscribe_id,
                connection.last_revision,
            )
        };
        let received = match recv_packet_with_limit(fd, MAX_EXCHANGE_PACKET_BYTES) {
            Ok(outcome) => outcome,
            Err(error) => {
                if error.kind() == io::ErrorKind::WouldBlock {
                    return None;
                }
                if error.kind() == io::ErrorKind::InvalidData {
                    return Some(ConnectionClose::CatalogInvalid);
                }
                return Some(ConnectionClose::CatalogUnavailable);
            }
        };
        let packet = match received {
            RecvOutcome::WouldBlock => return None,
            RecvOutcome::Closed => return Some(ConnectionClose::CatalogUnavailable),
            RecvOutcome::Packet(packet) => packet,
        };
        if !packet.fds.is_empty() {
            return Some(ConnectionClose::CatalogInvalid);
        }
        if !message_subject_matches(&peer, packet.credentials.as_ref()) {
            return Some(ConnectionClose::CatalogInvalid);
        }
        let alive = self
            .catalog_connection
            .as_ref()
            .map(|connection| connection.process.is_alive())
            .unwrap_or(false);
        if !alive {
            return Some(ConnectionClose::CatalogAuthorityChanged);
        }
        match parse_server_message(&packet.payload) {
            Ok(ServerMessage::Snapshot(message)) => {
                if message.id != subscribe_id || message.snapshot.validate().is_err() {
                    return Some(ConnectionClose::CatalogInvalid);
                }
                if message.snapshot.revision < last_revision {
                    return Some(ConnectionClose::CatalogInvalid);
                }
                if message.snapshot.revision == last_revision {
                    if self.catalog.as_ref() == Some(&message.snapshot) {
                        return None;
                    }
                    return Some(ConnectionClose::CatalogInvalid);
                }
                let expected_generation = self
                    .catalog_connection
                    .as_ref()
                    .map(|connection| connection.authority_generation);
                match self
                    .deps
                    .manager
                    .unit_instance(&self.config.catalog.authority.unit)
                {
                    Ok(instance)
                        if instance.active_generation() == expected_generation
                            && instance.main_pid == peer.pid => {}
                    _ => return Some(ConnectionClose::CatalogAuthorityChanged),
                }
                match load_protected_catalog(
                    Path::new(&self.config.grants_path),
                    self.config.catalog.authority.uid,
                ) {
                    Ok(copy) if copy == message.snapshot => {}
                    _ => return Some(ConnectionClose::CatalogInvalid),
                }
                let snapshot = message.snapshot;
                let previous = self.catalog.replace(snapshot.clone());
                if let Some(connection) = self.catalog_connection.as_mut() {
                    connection.last_revision = snapshot.revision;
                }
                self.is_catalog_valid = true;
                if previous.as_ref() != Some(&snapshot) {
                    self.reconcile_catalog_change();
                    if let Some(observer) = &self.deps.observer {
                        observer.catalog_published(&snapshot);
                    }
                }
                None
            }
            Ok(ServerMessage::Error(error)) => {
                if error.code == ErrorCode::AuthorityUnavailable && error.id == Some(subscribe_id) {
                    self.is_catalog_valid = false;
                    None
                } else {
                    Some(ConnectionClose::CatalogInvalid)
                }
            }
            Err(_) => Some(ConnectionClose::CatalogInvalid),
        }
    }

    fn reconcile_catalog_change(&mut self) {
        let Some(catalog) = self.catalog.clone() else {
            return;
        };
        let connections = std::mem::take(&mut self.connections);
        let mut retained = Vec::new();
        for connection in connections {
            let keep = match &connection.state {
                ConnectionState::Active {
                    watch,
                    gates,
                    config_epoch,
                    ..
                } => {
                    *config_epoch == self.config_epoch
                        && resolve_endpoint_gates(&self.config, &catalog, watch).as_deref()
                            == Some(gates.as_slice())
                }
                ConnectionState::AwaitingWatch { .. } => true,
            };
            if keep {
                retained.push(connection);
            } else {
                self.notify_closed(&connection, ConnectionClose::CatalogChanged);
            }
        }
        self.connections = retained;
    }

    fn sync_consumer_identity(&mut self) {
        let consumer = query_consumer(self.deps.manager.as_ref(), &self.config);
        let uid = self.config.consumer.uid;
        match consumer {
            Some(instance) => {
                let changed = self.consumer_instance.as_ref() != Some(&instance);
                if changed {
                    self.close_all(ConnectionClose::ConsumerInstanceChanged);
                }
                let main_pid = instance.main_pid;
                let generation = instance.active_generation();
                self.consumer_instance = Some(instance);
                let mut retained = Vec::new();
                let observer = self.deps.observer.clone();
                for connection in self.connections.drain(..) {
                    if connection.peer.uid == uid
                        && connection.peer.pid == main_pid
                        && Some(connection.consumer_generation) == generation
                    {
                        retained.push(connection);
                    } else {
                        notify_closed(
                            &observer,
                            &connection,
                            ConnectionClose::ConsumerInstanceChanged,
                        );
                    }
                }
                self.connections = retained;
            }
            None => {
                self.close_all(ConnectionClose::ConsumerUnavailable);
                self.consumer_instance = None;
            }
        }
    }

    fn accept_pending(&mut self) -> Result<(), ServerError> {
        let own = self
            .deps
            .manager
            .unit_instance(&self.config.authority.unit)
            .map_err(ServerError::Instance)?;
        if own.active_generation() != Some(self.generation)
            || own.main_pid != self.identity.self_pid
        {
            self.close_all(ConnectionClose::ConfigChanged);
            return Err(ServerError::AuthorityInstanceChanged);
        }
        self.sync_consumer_identity();
        loop {
            match accept_peer(&self.listener) {
                Ok((socket, peer)) => {
                    let Some(now) = self.deps.clock.now_ns() else {
                        continue;
                    };
                    if !self.is_config_valid
                        || peer.uid != self.config.consumer.uid
                        || peer.pid == 0
                    {
                        self.notify_raw_closed(peer, None, ConnectionClose::PeerNotAuthorized);
                        continue;
                    }
                    let Some(instance) = self.consumer_instance.as_ref() else {
                        self.notify_raw_closed(peer, None, ConnectionClose::PeerNotAuthorized);
                        continue;
                    };
                    if peer.pid != instance.main_pid {
                        self.notify_raw_closed(peer, None, ConnectionClose::PeerNotAuthorized);
                        continue;
                    }
                    let Some(generation) = instance.active_generation() else {
                        self.notify_raw_closed(peer, None, ConnectionClose::PeerNotAuthorized);
                        continue;
                    };
                    let process = match bind_process(peer.pid) {
                        Ok(binding) if binding.is_alive() => binding,
                        _ => {
                            self.notify_raw_closed(
                                peer,
                                None,
                                ConnectionClose::CouldNotBindProcess,
                            );
                            continue;
                        }
                    };
                    self.connections.push(Connection {
                        socket,
                        peer,
                        process,
                        consumer_generation: generation,
                        state: ConnectionState::AwaitingWatch {
                            deadline_ns: now.saturating_add(WATCH_TIMEOUT_NS),
                        },
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => {
                    eprintln!("luwe-audio-mic-gate: accept failed: {error}");
                    break;
                }
            }
        }
        Ok(())
    }

    fn tick_connections(&mut self, now: u64) {
        let file_descriptors: Vec<RawFd> = self
            .connections
            .iter()
            .map(|connection| connection.socket.as_raw_fd())
            .collect();
        for fd in file_descriptors {
            let Some(index) = self
                .connections
                .iter()
                .position(|connection| connection.socket.as_raw_fd() == fd)
            else {
                continue;
            };
            let mut connection = self.connections.swap_remove(index);
            match self.advance_connection(&mut connection, now) {
                None => self.connections.push(connection),
                Some(reason) => self.notify_closed(&connection, reason),
            }
        }
    }

    fn advance_connection(
        &mut self,
        connection: &mut Connection,
        now: u64,
    ) -> Option<ConnectionClose> {
        match &mut connection.state {
            ConnectionState::AwaitingWatch { deadline_ns } => {
                if now < *deadline_ns {
                    None
                } else {
                    Some(ConnectionClose::WatchTimeout)
                }
            }
            ConnectionState::Active {
                subscription,
                watch,
                gates,
                config_epoch,
            } => {
                if !self.is_config_valid {
                    return Some(ConnectionClose::ConfigInvalid);
                }
                if *config_epoch != self.config_epoch {
                    return Some(ConnectionClose::ConfigChanged);
                }
                if !self.is_catalog_valid {
                    return Some(ConnectionClose::CatalogUnavailable);
                }
                let Some(catalog) = self.catalog.as_ref() else {
                    return Some(ConnectionClose::CatalogUnavailable);
                };
                if !connection.process.is_alive() {
                    return Some(ConnectionClose::ConsumerProcessExited);
                }
                let Some(consumer) = self.consumer_instance.as_ref() else {
                    return Some(ConnectionClose::ConsumerUnavailable);
                };
                if consumer.main_pid != connection.peer.pid
                    || Some(connection.consumer_generation) != consumer.active_generation()
                    || connection.peer.uid != self.config.consumer.uid
                {
                    return Some(ConnectionClose::ConsumerInstanceChanged);
                }
                let current_gates = resolve_endpoint_gates(&self.config, catalog, watch);
                if current_gates.as_deref() != Some(gates.as_slice()) {
                    return Some(ConnectionClose::CatalogChanged);
                }
                let clock = Arc::clone(&self.deps.clock);
                let Some(observation) =
                    observe_gates(gates, self.deps.gate.as_ref(), clock.as_ref())
                else {
                    return Some(ConnectionClose::ClockRegression);
                };
                let Some(now_after) = clock.now_ns() else {
                    return Some(ConnectionClose::ClockRegression);
                };
                let effective_now = now_after.max(now);
                match subscription.advance(effective_now, observation) {
                    SubscriptionStep::Idle => None,
                    SubscriptionStep::Publish(packet) => {
                        if send_packet(connection.socket.as_raw_fd(), &packet.to_json_bytes())
                            .is_err()
                        {
                            return Some(ConnectionClose::SendFailed);
                        }
                        self.notify_published(connection.peer, &packet);
                        None
                    }
                    SubscriptionStep::Close(reason) => Some(map_subscription_close(reason)),
                }
            }
        }
    }

    fn handle_readable_connection(&mut self, fd: RawFd) {
        let Some(index) = self
            .connections
            .iter()
            .position(|connection| connection.socket.as_raw_fd() == fd)
        else {
            return;
        };
        let mut connection = self.connections.swap_remove(index);
        match self.process_connection_packet(&mut connection) {
            None => self.connections.push(connection),
            Some(reason) => self.notify_closed(&connection, reason),
        }
    }

    fn close_connection_fd(&mut self, fd: RawFd, reason: ConnectionClose) {
        if let Some(index) = self
            .connections
            .iter()
            .position(|connection| connection.socket.as_raw_fd() == fd)
        {
            let connection = self.connections.swap_remove(index);
            self.notify_closed(&connection, reason);
        }
    }

    fn close_peer_fd(&mut self, fd: RawFd) {
        if let Some(index) = self
            .connections
            .iter()
            .position(|connection| connection.socket.as_raw_fd() == fd)
        {
            let connection = self.connections.swap_remove(index);
            let reason = if connection.process.is_alive_after(PEER_EXIT_GRACE) {
                ConnectionClose::ClosedByPeer
            } else {
                ConnectionClose::ConsumerProcessExited
            };
            self.notify_closed(&connection, reason);
        }
    }

    fn process_connection_packet(
        &mut self,
        connection: &mut Connection,
    ) -> Option<ConnectionClose> {
        let received = match recv_packet(connection.socket.as_raw_fd()) {
            Ok(outcome) => outcome,
            Err(error) => {
                if error.kind() == io::ErrorKind::WouldBlock {
                    return None;
                }
                if error.kind() == io::ErrorKind::ConnectionReset
                    || error.kind() == io::ErrorKind::BrokenPipe
                {
                    return Some(self.peer_close_reason(connection));
                }
                eprintln!("luwe-audio-mic-gate: receive failed: {error}");
                return Some(if error.kind() == io::ErrorKind::InvalidData {
                    ConnectionClose::DescriptorRejected
                } else {
                    ConnectionClose::ProtocolViolation
                });
            }
        };
        let packet = match received {
            RecvOutcome::WouldBlock => return None,
            RecvOutcome::Closed => return Some(self.peer_close_reason(connection)),
            RecvOutcome::Packet(packet) => packet,
        };
        if !packet.fds.is_empty() {
            return Some(ConnectionClose::DescriptorRejected);
        }
        if !message_subject_matches(&connection.peer, packet.credentials.as_ref()) {
            return Some(ConnectionClose::MessageSubjectMismatch);
        }
        if !matches!(connection.state, ConnectionState::AwaitingWatch { .. }) {
            return Some(ConnectionClose::ProtocolViolation);
        }
        if !self.is_config_valid {
            return Some(ConnectionClose::ConfigInvalid);
        }
        let Ok(watch) = parse_watch(&packet.payload) else {
            return Some(ConnectionClose::ProtocolViolation);
        };
        if !connection.process.is_alive() {
            return Some(ConnectionClose::ConsumerProcessExited);
        }
        let Some(consumer) = query_consumer(self.deps.manager.as_ref(), &self.config) else {
            return Some(ConnectionClose::ConsumerUnavailable);
        };
        if consumer.main_pid != connection.peer.pid
            || Some(connection.consumer_generation) != consumer.active_generation()
            || connection.peer.uid != self.config.consumer.uid
        {
            return Some(ConnectionClose::ConsumerInstanceChanged);
        }
        if !self.is_catalog_valid {
            return Some(ConnectionClose::CatalogUnavailable);
        }
        let Some(catalog) = self.catalog.as_ref() else {
            return Some(ConnectionClose::CatalogUnavailable);
        };
        let Some(gates) = resolve_endpoint_gates(&self.config, catalog, &watch) else {
            return Some(ConnectionClose::WatchUnmatched);
        };
        let clock = Arc::clone(&self.deps.clock);
        let Some(watch_received_at_ns) = clock.now_ns() else {
            return Some(ConnectionClose::ClockRegression);
        };
        let Some(observation) = observe_gates(&gates, self.deps.gate.as_ref(), clock.as_ref())
        else {
            return Some(ConnectionClose::ClockRegression);
        };
        let limits = SubscriptionLimits {
            max_age_ns: self.config.max_age_ns,
            refresh_ns: self.config.refresh_ns,
        };
        match Subscription::begin(
            watch.clone(),
            limits,
            self.generation,
            watch_received_at_ns,
            observation,
        ) {
            Ok((subscription, initial_packet)) => {
                if send_packet(
                    connection.socket.as_raw_fd(),
                    &initial_packet.to_json_bytes(),
                )
                .is_err()
                {
                    return Some(ConnectionClose::SendFailed);
                }
                self.notify_published(connection.peer, &initial_packet);
                connection.state = ConnectionState::Active {
                    subscription: Box::new(subscription),
                    watch,
                    gates,
                    config_epoch: self.config_epoch,
                };
                None
            }
            Err(reason) => Some(map_subscription_close(reason)),
        }
    }

    fn close_all(&mut self, reason: ConnectionClose) {
        let observer = self.deps.observer.clone();
        for connection in self.connections.drain(..) {
            notify_closed(&observer, &connection, reason);
        }
    }

    fn peer_close_reason(&self, connection: &Connection) -> ConnectionClose {
        if connection.process.is_alive_after(PEER_EXIT_GRACE) {
            ConnectionClose::ClosedByPeer
        } else {
            ConnectionClose::ConsumerProcessExited
        }
    }

    fn notify_published(&self, peer: PeerCredentials, packet: &StatePacket) {
        notify_published(&self.deps.observer, peer, packet);
    }

    fn notify_closed(&self, connection: &Connection, reason: ConnectionClose) {
        notify_closed(&self.deps.observer, connection, reason);
    }

    fn notify_raw_closed(
        &self,
        peer: PeerCredentials,
        target: Option<&Reference>,
        reason: ConnectionClose,
    ) {
        notify_closed_target(&self.deps.observer, peer, target, reason);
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
            if self.catalog_connection.is_none() {
                timeout_ns = timeout_ns.min(
                    CATALOG_RETRY_NS
                        .saturating_sub(now.saturating_sub(self.last_catalog_attempt_ns)),
                );
            }
            if !self.connections.is_empty() {
                if self
                    .connections
                    .iter()
                    .any(|connection| matches!(connection.state, ConnectionState::Active { .. }))
                {
                    timeout_ns = timeout_ns.min(self.tick_interval_ns());
                }
                for connection in &self.connections {
                    if let ConnectionState::AwaitingWatch { deadline_ns } = connection.state {
                        timeout_ns = timeout_ns.min(deadline_ns.saturating_sub(now));
                    }
                }
            }
        }
        let milliseconds = timeout_ns
            .div_ceil(1_000_000)
            .clamp(1, MAX_POLL_TIMEOUT_MS as u64);
        milliseconds as i32
    }

    fn tick_interval_ns(&self) -> u64 {
        (self.config.refresh_ns / 4).clamp(MIN_TICK_INTERVAL_NS, MAX_TICK_INTERVAL_NS)
    }
}

fn map_subscription_close(reason: CloseReason) -> ConnectionClose {
    match reason {
        CloseReason::ObservedBeforeWatch | CloseReason::InvalidObservation => {
            ConnectionClose::InvalidObservation
        }
        CloseReason::EvidenceExpired => ConnectionClose::EvidenceExpired,
        CloseReason::ClockRegression => ConnectionClose::ClockRegression,
        CloseReason::SequenceExhausted => ConnectionClose::SequenceExhausted,
    }
}

fn notify_published(
    observer: &Option<Arc<dyn PublisherObserver>>,
    peer: PeerCredentials,
    packet: &StatePacket,
) {
    if let Some(observer) = observer {
        observer.published(peer, packet);
    }
}

fn notify_closed(
    observer: &Option<Arc<dyn PublisherObserver>>,
    connection: &Connection,
    reason: ConnectionClose,
) {
    notify_closed_target(observer, connection.peer, connection.endpoint(), reason);
}

fn notify_closed_target(
    observer: &Option<Arc<dyn PublisherObserver>>,
    peer: PeerCredentials,
    target: Option<&Reference>,
    reason: ConnectionClose,
) {
    if let Some(observer) = observer {
        observer.closed(peer, target, reason);
    }
}

fn verify_self_instance(
    manager: &dyn SystemManager,
    config: &DeploymentConfig,
    identity: &RuntimeIdentity,
) -> Result<OpaqueId, ServerError> {
    let instance = manager
        .unit_instance(&config.authority.unit)
        .map_err(ServerError::Instance)?;
    let Some(generation) = instance.active_generation() else {
        return Err(ServerError::AuthorityNotCurrent {
            unit: config.authority.unit.clone(),
            detail: "unit is not active".into(),
        });
    };
    if instance.main_pid != identity.self_pid {
        return Err(ServerError::AuthorityNotCurrent {
            unit: config.authority.unit.clone(),
            detail: format!(
                "MainPID {} does not match running pid {}",
                instance.main_pid, identity.self_pid
            ),
        });
    }
    Ok(generation)
}

fn query_consumer(manager: &dyn SystemManager, config: &DeploymentConfig) -> Option<UnitInstance> {
    match manager.unit_instance(&config.consumer.unit) {
        Ok(instance)
            if instance.is_active && instance.invocation_id.is_some() && instance.main_pid != 0 =>
        {
            Some(instance)
        }
        _ => None,
    }
}
