use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::backend_channel::{
    encode_backend_reply, parse_backend_request, BackendReject, BackendReply, BackendRequest,
    BackendSealRequest, MAX_BACKEND_PACKET_BYTES,
};
use crate::config::{ConfigError, RegistrarDeploymentConfig};
use crate::device_grants::{DeviceGrantRecord, DeviceGrantSource};
use crate::graph_bindings::{
    load_protected_graph_bindings, remove_protected_graph_bindings, write_protected_graph_bindings,
    GraphBindingRecord, GraphCardBinding, GraphInputBinding, GRAPH_BINDING_RECORD_VERSION,
};
use crate::ids::{IdGenerator, OpaqueId};
use crate::instance::{InstanceError, SystemManager};
use crate::process::{bind_process, ProcessBinding};
use crate::proven_bindings::ProvenBindingRecord;
use crate::socket::{
    accept_peer, bind_seqpacket_listener, enable_passcred, message_subject_matches, poll_fds,
    recv_packet_with_limit, send_packet, PeerCredentials, RecvOutcome,
};

pub const REGISTRAR_POLL_INTERVAL: Duration = Duration::from_millis(50);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistrarIdentity {
    pub self_pid: u32,
    pub self_uid: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrarClose {
    DeviceGrantsUnavailable,
    DeviceGrantsChanged,
    ProvenBindingsUnavailable,
    GraphUnavailable,
    UnprovenAssociation,
    GroupGenerationMismatch,
    BackendInstanceChanged,
    RegistrarInstanceChanged,
    AffectedBindingWithdrawn,
    ObservationExpired,
}

impl RegistrarClose {
    pub fn as_str(self) -> &'static str {
        match self {
            RegistrarClose::DeviceGrantsUnavailable => "device_grants_unavailable",
            RegistrarClose::DeviceGrantsChanged => "device_grants_changed",
            RegistrarClose::ProvenBindingsUnavailable => "proven_bindings_unavailable",
            RegistrarClose::GraphUnavailable => "graph_unavailable",
            RegistrarClose::UnprovenAssociation => "unproven_association",
            RegistrarClose::GroupGenerationMismatch => "group_generation_mismatch",
            RegistrarClose::BackendInstanceChanged => "backend_instance_changed",
            RegistrarClose::RegistrarInstanceChanged => "registrar_instance_changed",
            RegistrarClose::AffectedBindingWithdrawn => "affected_binding_withdrawn",
            RegistrarClose::ObservationExpired => "observation_expired",
        }
    }

    fn retires_known_grants(self) -> bool {
        matches!(
            self,
            RegistrarClose::ProvenBindingsUnavailable
                | RegistrarClose::UnprovenAssociation
                | RegistrarClose::GroupGenerationMismatch
                | RegistrarClose::BackendInstanceChanged
        )
    }
}

pub trait RegistrarObserver: Send + Sync {
    fn bindings_withdrawn(&self, _reason: RegistrarClose, _record: Option<&GraphBindingRecord>) {}
    fn bindings_registered(&self, _record: &GraphBindingRecord) {}
}

pub struct RegistrarDeps {
    pub device_grants: Box<dyn DeviceGrantSource>,
    pub manager: Arc<dyn SystemManager>,
    pub id_generator: Arc<dyn IdGenerator>,
    pub observer: Option<Arc<dyn RegistrarObserver>>,
}

#[derive(Debug)]
pub enum RegistrarError {
    Identity(String),
    Instance(InstanceError),
    RegistrarNotCurrent { unit: String, detail: String },
    RegistrarInstanceChanged,
    GraphBindings(ConfigError),
    Channel(String),
    Exhausted,
}

impl fmt::Display for RegistrarError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegistrarError::Identity(detail) => formatter.write_str(detail),
            RegistrarError::Instance(error) => write!(formatter, "{error}"),
            RegistrarError::RegistrarNotCurrent { unit, detail } => write!(
                formatter,
                "registrar unit {unit} is not the current instance: {detail}"
            ),
            RegistrarError::RegistrarInstanceChanged => {
                formatter.write_str("registrar unit instance changed; restart required")
            }
            RegistrarError::GraphBindings(error) => {
                write!(formatter, "protected graph binding record failure: {error}")
            }
            RegistrarError::Channel(detail) => {
                write!(formatter, "managed backend channel failure: {detail}")
            }
            RegistrarError::Exhausted => {
                formatter.write_str("registrar could not allocate a fresh binding generation")
            }
        }
    }
}

impl std::error::Error for RegistrarError {}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct CardSourceKey {
    serial: u64,
    grant: OpaqueId,
    device_instance: OpaqueId,
    profile_revision: OpaqueId,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct InputSourceKey {
    serial: u64,
    card_serial: u64,
    card_grant: OpaqueId,
    card_device_instance: OpaqueId,
    actual_input: OpaqueId,
    source: Option<OpaqueId>,
    profile_revision: OpaqueId,
}

struct BackendConnection {
    socket: OwnedFd,
    peer: PeerCredentials,
    process: ProcessBinding,
}

pub struct GraphRegistrar {
    deps: RegistrarDeps,
    config: RegistrarDeploymentConfig,
    identity: RegistrarIdentity,
    group_generation: OpaqueId,
    registrar_generation: OpaqueId,
    listener: OwnedFd,
    connections: Vec<BackendConnection>,
    device_grants: Option<DeviceGrantRecord>,
    observed: Option<ProvenBindingRecord>,
    known_cards: BTreeMap<u64, (OpaqueId, OpaqueId)>,
    active_cards: BTreeMap<CardSourceKey, OpaqueId>,
    active_inputs: BTreeMap<InputSourceKey, OpaqueId>,
    retained_backend_generation: Option<OpaqueId>,
    retired_generations: BTreeSet<OpaqueId>,
    retired_grants: BTreeSet<OpaqueId>,
    retired_device_instances: BTreeSet<OpaqueId>,
    sealed_cards: BTreeMap<u64, CardSourceKey>,
    sealed_inputs: BTreeMap<u64, InputSourceKey>,
    last_observation: Option<std::time::Instant>,
    written: Option<GraphBindingRecord>,
}

impl GraphRegistrar {
    pub fn start(
        deps: RegistrarDeps,
        config: RegistrarDeploymentConfig,
        identity: RegistrarIdentity,
        group_generation: OpaqueId,
    ) -> Result<Self, RegistrarError> {
        if config.registrar.uid != identity.self_uid {
            return Err(RegistrarError::Identity(format!(
                "registrar uid {} does not match the running identity {}",
                config.registrar.uid, identity.self_uid
            )));
        }
        let registrar_generation =
            verify_current_instance(deps.manager.as_ref(), &config.registrar.unit, identity)?;
        let mut retired_generations = BTreeSet::new();
        if let Ok(stale) =
            load_protected_graph_bindings(Path::new(&config.graph_bindings_path), identity.self_uid)
        {
            for card in stale.cards {
                retired_generations.insert(card.binding_generation);
            }
            for input in stale.inputs {
                retired_generations.insert(input.binding_generation);
            }
        }
        remove_protected_graph_bindings(Path::new(&config.graph_bindings_path), identity.self_uid)
            .map_err(RegistrarError::GraphBindings)?;
        let listener = bind_seqpacket_listener(
            Path::new(&config.backend_socket.path),
            &config.backend_socket.group,
        )
        .map_err(|error| RegistrarError::Channel(error.to_string()))?;
        Ok(Self {
            deps,
            config,
            identity,
            group_generation,
            registrar_generation,
            listener,
            connections: Vec::new(),
            device_grants: None,
            observed: None,
            known_cards: BTreeMap::new(),
            active_cards: BTreeMap::new(),
            active_inputs: BTreeMap::new(),
            retained_backend_generation: None,
            retired_generations,
            retired_grants: BTreeSet::new(),
            retired_device_instances: BTreeSet::new(),
            sealed_cards: BTreeMap::new(),
            sealed_inputs: BTreeMap::new(),
            last_observation: None,
            written: None,
        })
    }

    pub fn backend_socket_path(&self) -> &Path {
        Path::new(&self.config.backend_socket.path)
    }

    pub fn registrar_generation(&self) -> OpaqueId {
        self.registrar_generation
    }

    pub fn written(&self) -> Option<&GraphBindingRecord> {
        self.written.as_ref()
    }

    pub fn run_until(mut self, shutdown: Arc<AtomicBool>) -> Result<(), RegistrarError> {
        loop {
            if shutdown.load(Ordering::Relaxed) {
                return Ok(());
            }
            self.poll(REGISTRAR_POLL_INTERVAL.as_millis() as i32)?;
        }
    }

    /// One event-loop turn: verify our own and the backend unit instances,
    /// reload the protected device grant record, then serve authenticated
    /// managed-backend observations and pre-change seals.
    pub fn poll(&mut self, timeout_ms: i32) -> Result<(), RegistrarError> {
        self.check_own_instance()?;
        self.reload_device_grants()?;
        self.check_backend_connections()?;
        self.check_observation_freshness()?;

        let mut entries: Vec<libc::pollfd> = Vec::with_capacity(1 + self.connections.len());
        entries.push(libc::pollfd {
            fd: self.listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        for connection in &self.connections {
            entries.push(libc::pollfd {
                fd: connection.socket.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }
        let ready = poll_fds(&mut entries, timeout_ms)
            .map_err(|error| RegistrarError::Channel(error.to_string()))?;
        if ready == 0 {
            return Ok(());
        }
        if entries[0].revents & libc::POLLIN != 0 {
            self.accept_connections()?;
        }
        let connection_events: Vec<(i32, i16)> = entries[1..]
            .iter()
            .map(|entry| (entry.fd, entry.revents))
            .collect();
        for (fd, revents) in connection_events {
            if revents & libc::POLLIN != 0 {
                self.pump_connection(fd)?;
            } else if revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
                self.drop_connection(fd, RegistrarClose::ProvenBindingsUnavailable)?;
            }
        }
        Ok(())
    }

    fn check_observation_freshness(&mut self) -> Result<(), RegistrarError> {
        let Some(last) = self.last_observation else {
            return Ok(());
        };
        if self.written.is_some()
            && last.elapsed() > Duration::from_nanos(self.config.observation_max_age_ns)
        {
            self.last_observation = None;
            self.withdraw(RegistrarClose::ObservationExpired)?;
        }
        Ok(())
    }

    fn check_own_instance(&mut self) -> Result<(), RegistrarError> {
        let current = self
            .deps
            .manager
            .unit_instance(&self.config.registrar.unit)
            .map_err(RegistrarError::Instance)?;
        if current.active_generation() != Some(self.registrar_generation)
            || current.main_pid != self.identity.self_pid
        {
            self.withdraw(RegistrarClose::RegistrarInstanceChanged)?;
            return Err(RegistrarError::RegistrarInstanceChanged);
        }
        Ok(())
    }

    fn reload_device_grants(&mut self) -> Result<(), RegistrarError> {
        match self.deps.device_grants.load() {
            Ok(grants) => {
                let changed = self.device_grants.as_ref() != Some(&grants);
                if changed {
                    let retired_pairs: Vec<(OpaqueId, OpaqueId)> = self
                        .known_cards
                        .values()
                        .copied()
                        .filter(|(grant, device_instance)| {
                            !grants.grants.iter().any(|entry| {
                                entry.grant == *grant && entry.device_instance == *device_instance
                            })
                        })
                        .collect();
                    for (grant, device_instance) in retired_pairs {
                        self.retired_grants.insert(grant);
                        self.retired_device_instances.insert(device_instance);
                    }
                    let had_evidence = self.device_grants.is_some()
                        && (self.written.is_some()
                            || !self.active_cards.is_empty()
                            || !self.active_inputs.is_empty());
                    self.device_grants = Some(grants);
                    if had_evidence {
                        self.withdraw(RegistrarClose::DeviceGrantsChanged)?;
                    }
                }
            }
            Err(_) => {
                let had_evidence = self.written.is_some()
                    || !self.active_cards.is_empty()
                    || !self.active_inputs.is_empty();
                self.device_grants = None;
                if had_evidence {
                    self.withdraw(RegistrarClose::DeviceGrantsUnavailable)?;
                }
            }
        }
        Ok(())
    }

    fn check_backend_connections(&mut self) -> Result<(), RegistrarError> {
        let current_backend = self.current_backend_instance();
        let required_generation = self
            .observed
            .as_ref()
            .map(|observed| observed.backend_generation)
            .or(self.retained_backend_generation);
        if let Some(required) = required_generation {
            if current_backend.as_ref().map(|(generation, _)| *generation) != Some(required) {
                self.close_all_connections();
                self.withdraw(RegistrarClose::BackendInstanceChanged)?;
                return Ok(());
            }
        }
        let mut retained = Vec::new();
        let connections = std::mem::take(&mut self.connections);
        let mut dropped = false;
        for connection in connections {
            let matches = connection.process.is_alive()
                && current_backend
                    .as_ref()
                    .is_some_and(|(_, main_pid)| *main_pid == connection.peer.pid);
            if matches {
                retained.push(connection);
            } else {
                dropped = true;
            }
        }
        self.connections = retained;
        if dropped
            && (self.written.is_some()
                || self.observed.is_some()
                || self.retained_backend_generation.is_some())
        {
            self.withdraw(RegistrarClose::ProvenBindingsUnavailable)?;
        }
        Ok(())
    }

    fn current_backend_instance(&self) -> Option<(OpaqueId, u32)> {
        match self.deps.manager.unit_instance(&self.config.backend.unit) {
            Ok(instance)
                if instance.is_active
                    && instance.main_pid != 0
                    && instance.active_generation().is_some() =>
            {
                instance
                    .active_generation()
                    .map(|generation| (generation, instance.main_pid))
            }
            _ => None,
        }
    }

    fn accept_connections(&mut self) -> Result<(), RegistrarError> {
        loop {
            match accept_peer(&self.listener) {
                Ok((socket, peer)) => {
                    if peer.uid != self.config.backend.uid {
                        continue;
                    }
                    let Some((_, backend_pid)) = self.current_backend_instance() else {
                        continue;
                    };
                    if backend_pid != peer.pid {
                        continue;
                    }
                    if enable_passcred(socket.as_raw_fd()).is_err() {
                        continue;
                    }
                    let process = match bind_process(peer.pid) {
                        Ok(process) if process.is_alive() => process,
                        _ => continue,
                    };
                    self.connections.push(BackendConnection {
                        socket,
                        peer,
                        process,
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => {
                    return Err(RegistrarError::Channel(format!(
                        "accept managed backend connection failed: {error}"
                    )))
                }
            }
        }
        Ok(())
    }

    fn pump_connection(&mut self, fd: i32) -> Result<(), RegistrarError> {
        loop {
            let Some(index) = self
                .connections
                .iter()
                .position(|connection| connection.socket.as_raw_fd() == fd)
            else {
                return Ok(());
            };
            let received = match recv_packet_with_limit(fd, MAX_BACKEND_PACKET_BYTES) {
                Ok(outcome) => outcome,
                Err(error) => {
                    if error.kind() == std::io::ErrorKind::WouldBlock {
                        return Ok(());
                    }
                    self.drop_connection(fd, RegistrarClose::ProvenBindingsUnavailable)?;
                    return Ok(());
                }
            };
            match received {
                RecvOutcome::WouldBlock => return Ok(()),
                RecvOutcome::Closed => {
                    self.drop_connection(fd, RegistrarClose::ProvenBindingsUnavailable)?;
                    return Ok(());
                }
                RecvOutcome::Packet(packet) => {
                    if !packet.fds.is_empty()
                        || !message_subject_matches(
                            &self.connections[index].peer,
                            packet.credentials.as_ref(),
                        )
                        || !self.connections[index].process.is_alive()
                    {
                        self.drop_connection(fd, RegistrarClose::UnprovenAssociation)?;
                        return Ok(());
                    }
                    let reply = match parse_backend_request(&packet.payload) {
                        Ok(request) => self.handle_request(request)?,
                        Err(_) => {
                            self.withdraw(RegistrarClose::UnprovenAssociation)?;
                            BackendReply::Rejected {
                                id: None,
                                reason: BackendReject::InvalidArgument,
                            }
                        }
                    };
                    if send_packet(fd, &encode_backend_reply(&reply)).is_err() {
                        self.drop_connection(fd, RegistrarClose::ProvenBindingsUnavailable)?;
                        return Ok(());
                    }
                }
            }
        }
    }

    fn drop_connection(&mut self, fd: i32, reason: RegistrarClose) -> Result<(), RegistrarError> {
        if let Some(index) = self
            .connections
            .iter()
            .position(|connection| connection.socket.as_raw_fd() == fd)
        {
            self.connections.swap_remove(index);
        }
        if self.written.is_some()
            || self.observed.is_some()
            || self.retained_backend_generation.is_some()
        {
            self.withdraw(reason)?;
        }
        Ok(())
    }

    fn close_all_connections(&mut self) {
        self.connections.clear();
    }

    fn handle_request(&mut self, request: BackendRequest) -> Result<BackendReply, RegistrarError> {
        match request {
            BackendRequest::Observe(record) => self.handle_observation(record),
            BackendRequest::Seal(request) => self.handle_seal(request),
            BackendRequest::Unavailable {
                group_generation,
                backend_generation,
            } => self.handle_unavailable(group_generation, backend_generation),
        }
    }

    fn current_backend_generation(&self) -> Option<OpaqueId> {
        self.current_backend_instance()
            .map(|(generation, _)| generation)
    }

    fn handle_unavailable(
        &mut self,
        group_generation: OpaqueId,
        backend_generation: OpaqueId,
    ) -> Result<BackendReply, RegistrarError> {
        if group_generation != self.group_generation
            || self.current_backend_generation() != Some(backend_generation)
        {
            return Ok(BackendReply::Rejected {
                id: None,
                reason: BackendReject::BackendInstanceChanged,
            });
        }
        // A temporary graph/authorization read failure withdraws the current
        // evidence without burning device grants: when the live backend
        // proves the same grant and instance again, a fresh binding generation
        // registers.
        self.withdraw(RegistrarClose::GraphUnavailable)?;
        Ok(BackendReply::Withdrawn)
    }

    fn handle_observation(
        &mut self,
        record: ProvenBindingRecord,
    ) -> Result<BackendReply, RegistrarError> {
        if record.group_generation != self.group_generation {
            self.withdraw(RegistrarClose::GroupGenerationMismatch)?;
            return Ok(BackendReply::Rejected {
                id: None,
                reason: BackendReject::GroupGenerationMismatch,
            });
        }
        if self.current_backend_generation() != Some(record.backend_generation) {
            self.withdraw(RegistrarClose::BackendInstanceChanged)?;
            return Ok(BackendReply::Rejected {
                id: None,
                reason: BackendReject::BackendInstanceChanged,
            });
        }
        // Retained generations were proven by an earlier backend instance;
        // once that instance is gone they cannot be reused.
        if let Some(retained) = self.retained_backend_generation {
            if Some(retained) != self.current_backend_generation() {
                self.withdraw(RegistrarClose::BackendInstanceChanged)?;
                return Ok(BackendReply::Rejected {
                    id: None,
                    reason: BackendReject::BackendInstanceChanged,
                });
            }
        }
        let grants = match self.deps.device_grants.load() {
            Ok(grants) => grants,
            Err(_) => {
                self.device_grants = None;
                self.withdraw(RegistrarClose::DeviceGrantsUnavailable)?;
                return Ok(BackendReply::Rejected {
                    id: None,
                    reason: BackendReject::Unavailable,
                });
            }
        };
        if record.verify_against_device_grants(&grants).is_err() {
            self.withdraw(RegistrarClose::UnprovenAssociation)?;
            return Ok(BackendReply::Rejected {
                id: None,
                reason: BackendReject::UnprovenAssociation,
            });
        }
        self.device_grants = Some(grants);

        let present_pairs: BTreeSet<(OpaqueId, OpaqueId)> = record
            .cards
            .iter()
            .map(|card| (card.grant, card.device_instance))
            .collect();
        for (grant, device_instance) in self.known_cards.values() {
            if !present_pairs.contains(&(*grant, *device_instance)) {
                self.retired_grants.insert(*grant);
                self.retired_device_instances.insert(*device_instance);
            }
        }
        if record.cards.iter().any(|card| {
            self.retired_grants.contains(&card.grant)
                || self
                    .retired_device_instances
                    .contains(&card.device_instance)
        }) {
            return Ok(BackendReply::Rejected {
                id: None,
                reason: BackendReject::UnprovenAssociation,
            });
        }

        let target = match self.build_target(&record) {
            Ok(target) => target,
            Err(RegistrarError::GraphBindings(_)) => {
                self.withdraw(RegistrarClose::UnprovenAssociation)?;
                return Ok(BackendReply::Rejected {
                    id: None,
                    reason: BackendReject::UnprovenAssociation,
                });
            }
            Err(error) => return Err(error),
        };
        let current = self.written.clone();
        let removed_cards = self
            .active_cards
            .keys()
            .any(|key| !target.card_keys.contains_key(key));
        let removed_inputs = self
            .active_inputs
            .keys()
            .any(|key| !target.input_keys.contains_key(key));
        let intermediate = target.without_keys(
            &self.active_cards.keys().cloned().collect::<BTreeSet<_>>(),
            &self.active_inputs.keys().cloned().collect::<BTreeSet<_>>(),
        );
        if (removed_cards || removed_inputs)
            && intermediate != target.record
            && current.as_ref() != Some(&intermediate)
        {
            self.write(&intermediate)?;
            self.notify_withdrawn(
                RegistrarClose::AffectedBindingWithdrawn,
                Some(&intermediate),
            );
        }
        let record_changed = self.written.as_ref() != Some(&target.record);
        if record_changed {
            self.write(&target.record)?;
            self.notify_registered(&target.record);
        }
        self.known_cards = record
            .cards
            .iter()
            .map(|card| (card.serial, (card.grant, card.device_instance)))
            .collect();
        self.active_cards = target.card_keys;
        self.active_inputs = target.input_keys;
        for serial in &target.unsealed_cards {
            self.sealed_cards.remove(serial);
        }
        for serial in &target.unsealed_inputs {
            self.sealed_inputs.remove(serial);
        }
        self.written = Some(target.record);
        self.observed = Some(record);
        self.retained_backend_generation = None;
        self.last_observation = Some(std::time::Instant::now());
        Ok(BackendReply::Observed)
    }

    fn handle_seal(&mut self, request: BackendSealRequest) -> Result<BackendReply, RegistrarError> {
        if request.group_generation != self.group_generation {
            return Ok(BackendReply::Rejected {
                id: Some(request.id),
                reason: BackendReject::GroupGenerationMismatch,
            });
        }
        if self.current_backend_generation() != Some(request.backend_generation) {
            self.withdraw(RegistrarClose::BackendInstanceChanged)?;
            return Ok(BackendReply::Rejected {
                id: Some(request.id),
                reason: BackendReject::BackendInstanceChanged,
            });
        }
        let Some(current) = self.written.clone() else {
            return Ok(BackendReply::Rejected {
                id: Some(request.id),
                reason: BackendReject::Unavailable,
            });
        };
        let requested_cards: BTreeSet<u64> = request.cards.iter().copied().collect();
        let requested_inputs: BTreeSet<u64> = request.inputs.iter().copied().collect();
        let mut next_sealed_cards = self.sealed_cards.clone();
        let mut next_sealed_inputs = self.sealed_inputs.clone();
        for serial in &requested_cards {
            if let Some(key) = self.active_cards.keys().find(|key| key.serial == *serial) {
                next_sealed_cards.insert(*serial, key.clone());
            }
        }
        for serial in &requested_inputs {
            if let Some(key) = self.active_inputs.keys().find(|key| key.serial == *serial) {
                next_sealed_inputs.insert(*serial, key.clone());
            }
        }
        let intermediate = GraphBindingRecord {
            v: GRAPH_BINDING_RECORD_VERSION,
            group_generation: current.group_generation,
            registrar_generation: current.registrar_generation,
            cards: current
                .cards
                .iter()
                .filter(|card| !requested_cards.contains(&card.serial))
                .cloned()
                .collect(),
            inputs: current
                .inputs
                .iter()
                .filter(|input| {
                    !requested_inputs.contains(&input.serial)
                        && !requested_cards.contains(&input.card_serial)
                })
                .cloned()
                .collect(),
        };
        if intermediate != current {
            if self.write(&intermediate).is_err() {
                self.withdraw(RegistrarClose::ProvenBindingsUnavailable)?;
                return Ok(BackendReply::Rejected {
                    id: Some(request.id),
                    reason: BackendReject::Unavailable,
                });
            }
            let readback = load_protected_graph_bindings(
                Path::new(&self.config.graph_bindings_path),
                self.identity.self_uid,
            );
            if readback.as_ref() != Ok(&intermediate) {
                self.withdraw(RegistrarClose::ProvenBindingsUnavailable)?;
                return Ok(BackendReply::Rejected {
                    id: Some(request.id),
                    reason: BackendReject::Unavailable,
                });
            }
            self.active_cards
                .retain(|key, _| !requested_cards.contains(&key.serial));
            self.active_inputs.retain(|key, _| {
                !requested_inputs.contains(&key.serial)
                    && !requested_cards.contains(&key.card_serial)
            });
            self.written = Some(intermediate.clone());
            self.sealed_cards = next_sealed_cards;
            self.sealed_inputs = next_sealed_inputs;
            self.notify_withdrawn(
                RegistrarClose::AffectedBindingWithdrawn,
                Some(&intermediate),
            );
        } else {
            self.sealed_cards = next_sealed_cards;
            self.sealed_inputs = next_sealed_inputs;
        }
        Ok(BackendReply::Sealed(request.id))
    }

    fn build_target(
        &mut self,
        proven: &ProvenBindingRecord,
    ) -> Result<TargetRecord, RegistrarError> {
        let mut card_keys: BTreeMap<CardSourceKey, OpaqueId> = BTreeMap::new();
        let mut card_entries: Vec<(CardSourceKey, GraphCardBinding)> = Vec::new();
        let mut card_parents: BTreeMap<u64, (OpaqueId, OpaqueId)> = BTreeMap::new();
        let mut skipped_cards: BTreeSet<u64> = BTreeSet::new();
        let mut unsealed_cards: Vec<u64> = Vec::new();
        for card in &proven.cards {
            let key = CardSourceKey {
                serial: card.serial,
                grant: card.grant,
                device_instance: card.device_instance,
                profile_revision: card.profile_revision,
            };
            match self.sealed_cards.get(&card.serial) {
                Some(sealed) if *sealed == key => {
                    // The pre-change proof is still the one that was sealed;
                    // only a genuinely new proof may register a new generation.
                    skipped_cards.insert(card.serial);
                    continue;
                }
                Some(_) => unsealed_cards.push(card.serial),
                None => {}
            }
            let generation = match self.active_cards.get(&key) {
                Some(existing) => *existing,
                None => self.fresh_generation()?,
            };
            card_keys.insert(key.clone(), generation);
            card_parents.insert(card.serial, (card.grant, card.device_instance));
            card_entries.push((
                key,
                GraphCardBinding {
                    serial: card.serial,
                    grant: card.grant,
                    device_instance: card.device_instance,
                    binding_generation: generation,
                },
            ));
        }
        let mut input_keys: BTreeMap<InputSourceKey, OpaqueId> = BTreeMap::new();
        let mut input_entries: Vec<(InputSourceKey, GraphInputBinding)> = Vec::new();
        let mut unsealed_inputs: Vec<u64> = Vec::new();
        for input in &proven.inputs {
            if skipped_cards.contains(&input.card_serial) {
                continue;
            }
            let Some((card_grant, card_device_instance)) = card_parents.get(&input.card_serial)
            else {
                continue;
            };
            let key = InputSourceKey {
                serial: input.serial,
                card_serial: input.card_serial,
                card_grant: *card_grant,
                card_device_instance: *card_device_instance,
                actual_input: input.actual_input,
                source: input.source.clone().into_option(),
                profile_revision: input.profile_revision,
            };
            match self.sealed_inputs.get(&input.serial) {
                Some(sealed) if *sealed == key => continue,
                Some(_) => unsealed_inputs.push(input.serial),
                None => {}
            }
            let generation = match self.active_inputs.get(&key) {
                Some(existing) => *existing,
                None => self.fresh_generation()?,
            };
            input_keys.insert(key.clone(), generation);
            input_entries.push((
                key,
                GraphInputBinding {
                    serial: input.serial,
                    card_serial: input.card_serial,
                    actual_input: input.actual_input,
                    binding_generation: generation,
                },
            ));
        }
        let record = GraphBindingRecord {
            v: GRAPH_BINDING_RECORD_VERSION,
            group_generation: self.group_generation,
            registrar_generation: self.registrar_generation,
            cards: card_entries.iter().map(|(_, card)| card.clone()).collect(),
            inputs: input_entries
                .iter()
                .map(|(_, input)| input.clone())
                .collect(),
        };
        record.validate().map_err(RegistrarError::GraphBindings)?;
        Ok(TargetRecord {
            record,
            card_keys,
            input_keys,
            card_entries,
            input_entries,
            unsealed_cards,
            unsealed_inputs,
        })
    }

    fn fresh_generation(&mut self) -> Result<OpaqueId, RegistrarError> {
        for _ in 0..128 {
            let value = self
                .deps
                .id_generator
                .next()
                .map_err(|_| RegistrarError::Exhausted)?;
            if !self.retired_generations.contains(&value) {
                self.retired_generations.insert(value);
                return Ok(value);
            }
        }
        Err(RegistrarError::Exhausted)
    }

    fn write(&self, record: &GraphBindingRecord) -> Result<(), RegistrarError> {
        write_protected_graph_bindings(
            Path::new(&self.config.graph_bindings_path),
            self.identity.self_uid,
            record,
        )
        .map_err(RegistrarError::GraphBindings)
    }

    fn withdraw(&mut self, reason: RegistrarClose) -> Result<(), RegistrarError> {
        if reason.retires_known_grants() {
            let pairs: Vec<(OpaqueId, OpaqueId)> = self
                .known_cards
                .values()
                .copied()
                .chain(
                    self.active_cards
                        .keys()
                        .map(|key| (key.grant, key.device_instance)),
                )
                .chain(
                    self.active_inputs
                        .keys()
                        .map(|key| (key.card_grant, key.card_device_instance)),
                )
                .collect();
            for (grant, device_instance) in pairs {
                self.retired_grants.insert(grant);
                self.retired_device_instances.insert(device_instance);
            }
        }
        if reason == RegistrarClose::DeviceGrantsChanged {
            if let Some(observed) = &self.observed {
                self.retained_backend_generation = Some(observed.backend_generation);
            }
            self.retain_current_grant_bindings();
            if self.active_cards.is_empty() && self.active_inputs.is_empty() {
                self.retained_backend_generation = None;
            }
        } else {
            self.active_cards.clear();
            self.active_inputs.clear();
            self.retained_backend_generation = None;
        }
        remove_protected_graph_bindings(
            Path::new(&self.config.graph_bindings_path),
            self.identity.self_uid,
        )
        .map_err(RegistrarError::GraphBindings)?;
        self.known_cards.clear();
        self.observed = None;
        self.written = None;
        self.last_observation = None;
        self.notify_withdrawn(reason, None);
        Ok(())
    }

    /// A grant record change withdraws the written record, but a card or input
    /// whose grant facts are still current keeps its generation for the next
    /// proven observation; other bindings are unaffected per C-R4-P-M-B.
    fn retain_current_grant_bindings(&mut self) {
        let Some(grants) = &self.device_grants else {
            self.active_cards.clear();
            self.active_inputs.clear();
            return;
        };
        self.active_cards.retain(|key, _| {
            grants.grants.iter().any(|grant| {
                grant.grant == key.grant && grant.device_instance == key.device_instance
            })
        });
        self.active_inputs.retain(|key, _| {
            grants.grants.iter().any(|grant| {
                grant.grant == key.card_grant
                    && grant.device_instance == key.card_device_instance
                    && grant.inputs.iter().any(|input| {
                        input.actual_input == key.actual_input
                            && input.source.as_ref() == key.source.as_ref()
                    })
            })
        });
    }

    fn notify_withdrawn(&self, reason: RegistrarClose, record: Option<&GraphBindingRecord>) {
        if let Some(observer) = &self.deps.observer {
            observer.bindings_withdrawn(reason, record);
        }
    }

    fn notify_registered(&self, record: &GraphBindingRecord) {
        if let Some(observer) = &self.deps.observer {
            observer.bindings_registered(record);
        }
    }
}

struct TargetRecord {
    record: GraphBindingRecord,
    card_keys: BTreeMap<CardSourceKey, OpaqueId>,
    input_keys: BTreeMap<InputSourceKey, OpaqueId>,
    card_entries: Vec<(CardSourceKey, GraphCardBinding)>,
    input_entries: Vec<(InputSourceKey, GraphInputBinding)>,
    unsealed_cards: Vec<u64>,
    unsealed_inputs: Vec<u64>,
}

impl TargetRecord {
    fn without_keys(
        &self,
        keep_cards: &BTreeSet<CardSourceKey>,
        keep_inputs: &BTreeSet<InputSourceKey>,
    ) -> GraphBindingRecord {
        GraphBindingRecord {
            v: GRAPH_BINDING_RECORD_VERSION,
            group_generation: self.record.group_generation,
            registrar_generation: self.record.registrar_generation,
            cards: self
                .card_entries
                .iter()
                .filter(|(key, _)| keep_cards.contains(key))
                .map(|(_, card)| card.clone())
                .collect(),
            inputs: self
                .input_entries
                .iter()
                .filter(|(key, _)| keep_inputs.contains(key))
                .map(|(_, input)| input.clone())
                .collect(),
        }
    }
}

fn verify_current_instance(
    manager: &dyn SystemManager,
    unit: &str,
    identity: RegistrarIdentity,
) -> Result<OpaqueId, RegistrarError> {
    let instance = manager
        .unit_instance(unit)
        .map_err(RegistrarError::Instance)?;
    let Some(generation) = instance.active_generation() else {
        return Err(RegistrarError::RegistrarNotCurrent {
            unit: unit.to_string(),
            detail: "unit is not active".into(),
        });
    };
    if instance.main_pid != identity.self_pid {
        return Err(RegistrarError::RegistrarNotCurrent {
            unit: unit.to_string(),
            detail: format!(
                "MainPID {} does not match running pid {}",
                instance.main_pid, identity.self_pid
            ),
        });
    }
    Ok(generation)
}
