//! The managed PipeWire backend observer: derives object-level proven graph
//! bindings from the real managed PipeWire graph and the M-R1 authorization,
//! reports them over the protected backend channel to the graph registrar and
//! serves the before-change seal gate the managed `luwe-audio-graph-change`
//! entry talks to.
//!
//! The observer is carried by the `luwe-audio-pipewire.service` unit lifecycle
//! (`backend_generation` is its own unit invocation; the graph comes from the
//! same protected `PIPEWIRE_RUNTIME_DIR` as that unit). A confirmed seal is
//! remembered locally: an observation carrying the same pre-change proof is
//! withheld until a genuinely new proof (changed profile revision, grant or
//! device instance) is observed, so an apply failure, a temporarily missing
//! record or an unrelated property change cannot restore the affected binding.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value as Json;

use crate::graph_bindings::{
    build_proven_binding, load_graph_bindings_record, load_protected_authorization,
    load_protected_device_grants_for_owner, random_hex32, ObjectOpenProof,
    ProducerDeploymentConfig, ProvenBindingRecord, MAX_GRAPH_PROBE_BYTES,
};
use crate::identity::PeerIdentity;
use crate::physical_gate::{
    connect_seqpacket, group_gid, parse_unique_json, poll_fd, recv_seqpacket, send_seqpacket,
    verify_message_credentials, GateError, SystemManagerProbe,
};

pub const BACKEND_CHANNEL_VERSION: u64 = 1;
pub const BACKEND_CHANNEL_MAX_BYTES: usize = 512 * 1024;
pub const CHANGE_GATE_REPLY_TIMEOUT: Duration = Duration::from_millis(1000);
pub const REGISTRAR_REPLY_TIMEOUT: Duration = Duration::from_millis(1000);
pub const OBSERVE_INTERVAL: Duration = Duration::from_millis(100);

/// Settings resolved from the protected producer deployment configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObserverSettings {
    pub group_generation: String,
    pub backend_socket_path: PathBuf,
    pub backend_socket_group: String,
    pub change_gate_path: PathBuf,
    pub change_gate_group: String,
    pub graph_bindings_path: PathBuf,
    pub device_grants_path: PathBuf,
    pub backend_authorization_path: PathBuf,
    pub registrar_uid: u32,
    pub backend_uid: u32,
    pub audiod_uid: u32,
    pub protected_owner_uid: u32,
    pub graph_probe_timeout_ms: u64,
}

impl ObserverSettings {
    pub fn from_producer_config(config: &ProducerDeploymentConfig, group_generation: &str) -> Self {
        Self {
            group_generation: group_generation.to_string(),
            backend_socket_path: PathBuf::from(&config.backend_socket.path),
            backend_socket_group: config.backend_socket.group.clone(),
            change_gate_path: PathBuf::from(&config.change_gate.path),
            change_gate_group: config.change_gate.group.clone(),
            graph_bindings_path: PathBuf::from(&config.graph_bindings_path),
            device_grants_path: PathBuf::from(&config.device_grants_path),
            backend_authorization_path: PathBuf::from(&config.backend_authorization_path),
            registrar_uid: config.registrar.uid,
            backend_uid: config.producer.uid,
            audiod_uid: config.audiod.uid,
            protected_owner_uid: 0,
            graph_probe_timeout_ms: config.graph_probe_timeout_ms,
        }
    }
}

/// The live system facts the observer cannot inject in production: its own
/// backend generation, the managed PipeWire main process, the audiod main
/// process and the bounded graph probe.
pub trait ObserverEnvironment: Send + Sync {
    fn backend_generation(&self) -> Result<String, GateError>;
    fn pipewire_pid(&self) -> Result<u32, GateError>;
    fn wireplumber_pid(&self) -> Result<u32, GateError>;
    fn audiod_main_pid(&self) -> Result<u32, GateError>;
    fn graph_probe(&self) -> Result<Vec<u8>, GateError>;
}

/// Production environment backed by the system manager and the configured
/// bounded `pw-dump` probe.
pub struct SystemdObserverEnvironment {
    probe: Arc<dyn SystemManagerProbe>,
    producer_unit: String,
    pipewire_unit: String,
    audiod_unit: String,
    graph_probe_command: String,
    pipewire_runtime_dir: String,
    graph_probe_timeout_ms: u64,
}

impl SystemdObserverEnvironment {
    pub fn new(probe: Arc<dyn SystemManagerProbe>, config: &ProducerDeploymentConfig) -> Self {
        Self {
            probe,
            producer_unit: config.producer.unit.clone(),
            pipewire_unit: config.pipewire.unit.clone(),
            audiod_unit: config.audiod.unit.clone(),
            graph_probe_command: config.graph_probe_command.clone(),
            pipewire_runtime_dir: config.pipewire_runtime_dir.clone(),
            graph_probe_timeout_ms: config.graph_probe_timeout_ms,
        }
    }

    fn active_instance(&self, unit: &str, fresh: bool) -> Result<(String, u32), GateError> {
        let instance = if fresh {
            self.probe.unit_instance_fresh(unit)?
        } else {
            self.probe.unit_instance(unit)?
        };
        let generation = instance.active_generation().ok_or_else(|| {
            GateError::unavailable(format!("unit {unit} is not active with an InvocationID"))
        })?;
        Ok((generation.to_string(), instance.main_pid.unwrap_or(0)))
    }
}

impl ObserverEnvironment for SystemdObserverEnvironment {
    fn backend_generation(&self) -> Result<String, GateError> {
        let (generation, main_pid) = self.active_instance(&self.producer_unit, true)?;
        let own_pid = std::process::id();
        if main_pid == 0 || main_pid != own_pid {
            return Err(GateError::unavailable(format!(
                "observer unit {} MainPID {main_pid} does not match this process {own_pid}",
                self.producer_unit
            )));
        }
        Ok(generation)
    }

    fn pipewire_pid(&self) -> Result<u32, GateError> {
        let (_, main_pid) = self.active_instance(&self.pipewire_unit, true)?;
        if main_pid == 0 {
            return Err(GateError::unavailable(
                "managed PipeWire backend has no MainPID",
            ));
        }
        Ok(main_pid)
    }

    fn wireplumber_pid(&self) -> Result<u32, GateError> {
        let (_, main_pid) = self.active_instance(crate::physical_gate::WIREPLUMBER_UNIT, true)?;
        if main_pid == 0 {
            return Err(GateError::unavailable(
                "managed WirePlumber backend has no MainPID",
            ));
        }
        Ok(main_pid)
    }

    fn audiod_main_pid(&self) -> Result<u32, GateError> {
        let (_, main_pid) = self.active_instance(&self.audiod_unit, true)?;
        if main_pid == 0 {
            return Err(GateError::unavailable(
                "managed audio daemon has no MainPID",
            ));
        }
        Ok(main_pid)
    }

    fn graph_probe(&self) -> Result<Vec<u8>, GateError> {
        run_graph_probe_bounded(
            &self.graph_probe_command,
            &self.pipewire_runtime_dir,
            Duration::from_millis(self.graph_probe_timeout_ms),
        )
    }
}

/// Run the configured graph probe within its failure deadline and read at most
/// `MAX_GRAPH_PROBE_BYTES` of JSON.
pub fn run_graph_probe_bounded(
    command: &str,
    runtime_dir: &str,
    timeout: Duration,
) -> Result<Vec<u8>, GateError> {
    let mut child = Command::new(command)
        .env("PIPEWIRE_RUNTIME_DIR", runtime_dir)
        .env("XDG_RUNTIME_DIR", runtime_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| {
            GateError::unavailable(format!("graph probe {command} cannot start: {error}"))
        })?;
    let mut stdout = match child.stdout.take() {
        Some(stdout) => stdout,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(GateError::unavailable("graph probe has no stdout"));
        }
    };
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("graph-probe-reader".into())
        .spawn(move || {
            let mut bytes = Vec::new();
            let mut buffer = [0u8; 16 * 1024];
            loop {
                match stdout.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(count) => {
                        if bytes.len() + count > MAX_GRAPH_PROBE_BYTES {
                            let _ = tx.send(Err(GateError::invalid(
                                "graph probe output exceeds the size limit",
                            )));
                            return;
                        }
                        bytes.extend_from_slice(&buffer[..count]);
                    }
                    Err(error) => {
                        let _ = tx.send(Err(GateError::unavailable(format!(
                            "graph probe read failed: {error}"
                        ))));
                        return;
                    }
                }
            }
            let _ = tx.send(Ok(bytes));
        })
        .map_err(|error| {
            let _ = child.kill();
            let _ = child.wait();
            GateError::unavailable(format!("graph probe reader cannot start: {error}"))
        })?;
    let deadline = Instant::now() + timeout;
    match rx.recv_timeout(timeout) {
        Ok(result) => {
            let status = loop {
                match child.try_wait() {
                    Ok(Some(status)) => break status,
                    Ok(None) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    _ => {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(GateError::unavailable("graph probe did not exit"));
                    }
                }
            };
            if !status.success() {
                return Err(GateError::unavailable(format!(
                    "graph probe {command} exited {}",
                    status.code().unwrap_or(-1)
                )));
            }
            result
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            Err(GateError::unavailable(
                "graph probe exceeded the failure deadline",
            ))
        }
    }
}

/// One live capture-of-serial seal entry. The snapshot records the pre-change
/// proof that must not be allowed to re-register.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum SealedKey {
    Card(u64),
    Input(u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SealedSnapshot {
    grant: String,
    device_instance: String,
    actual_input: Option<String>,
    profile_revision: String,
}

/// What the change gate answered for one seal request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealOutcome {
    Sealed,
    Rejected(String),
}

/// The core observer state machine: graph evidence, the local seal hold and
/// the change-gate decision. Socket I/O is layered on top by `BackendClient`
/// and `ObserverRuntime`.
pub struct GraphObserver {
    settings: ObserverSettings,
    env: Arc<dyn ObserverEnvironment>,
    proof: Arc<dyn ObjectOpenProof>,
    sealed: BTreeMap<SealedKey, Option<SealedSnapshot>>,
    last_observation: Option<ProvenBindingRecord>,
    held_fds: Vec<File>,
}

impl GraphObserver {
    pub fn new(
        settings: ObserverSettings,
        env: Arc<dyn ObserverEnvironment>,
        proof: Arc<dyn ObjectOpenProof>,
    ) -> Self {
        Self {
            settings,
            env,
            proof,
            sealed: BTreeMap::new(),
            last_observation: None,
            held_fds: Vec::new(),
        }
    }

    pub fn settings(&self) -> &ObserverSettings {
        &self.settings
    }

    pub fn sealed_count(&self) -> usize {
        self.sealed.len()
    }

    pub fn last_observation(&self) -> Option<&ProvenBindingRecord> {
        self.last_observation.as_ref()
    }

    /// Build the current proven observation and apply the local seal hold.
    pub fn observe(&mut self) -> Result<ProvenBindingRecord, GateError> {
        let authorization = load_protected_authorization(
            &self.settings.backend_authorization_path,
            self.settings.protected_owner_uid,
        )?;
        if authorization.group_generation != self.settings.group_generation {
            return Err(GateError::unavailable(
                "the protected authorization result belongs to another group generation",
            ));
        }
        let grants = load_protected_device_grants_for_owner(
            &self.settings.device_grants_path,
            self.settings.protected_owner_uid,
        )?;
        let backend_generation = self.env.backend_generation()?;
        let backend_pids = [self.env.pipewire_pid()?, self.env.wireplumber_pid()?];
        let bytes = self.env.graph_probe()?;
        let graph = crate::graph_bindings::GraphModel::from_probe(&bytes)?;
        let (mut record, held_fds) = build_proven_binding(
            &self.settings.group_generation,
            &backend_generation,
            &authorization,
            &grants,
            &graph,
            &backend_pids,
            self.proof.as_ref(),
        )?;
        self.held_fds = held_fds;
        self.apply_seal_hold(&mut record);
        self.last_observation = Some(record.clone());
        Ok(record)
    }

    /// Withhold any card or input whose proof is still the pre-change snapshot
    /// recorded when its seal was confirmed. A genuinely new proof (changed
    /// profile revision or grant/device instance) clears the seal and, when a
    /// card proof is renewed, also releases the inputs under that card.
    fn apply_seal_hold(&mut self, record: &mut ProvenBindingRecord) {
        let mut released_cards: BTreeSet<u64> = BTreeSet::new();
        let mut withheld_cards: BTreeSet<u64> = BTreeSet::new();
        for card in &record.cards {
            let key = SealedKey::Card(card.serial);
            if let Some(sealed) = self.sealed.get(&key) {
                let snapshot = SealedSnapshot {
                    grant: card.grant.clone(),
                    device_instance: card.device_instance.clone(),
                    actual_input: None,
                    profile_revision: card.profile_revision.clone(),
                };
                if sealed.as_ref() == Some(&snapshot) {
                    withheld_cards.insert(card.serial);
                } else {
                    self.sealed.remove(&key);
                    released_cards.insert(card.serial);
                }
            }
        }
        let mut withheld_inputs: BTreeSet<u64> = BTreeSet::new();
        for input in &record.inputs {
            if released_cards.contains(&input.card_serial) {
                self.sealed.remove(&SealedKey::Input(input.serial));
                continue;
            }
            let key = SealedKey::Input(input.serial);
            if let Some(sealed) = self.sealed.get(&key) {
                let matches = sealed.as_ref().is_some_and(|existing| {
                    existing.actual_input.as_deref() == Some(input.actual_input.as_str())
                        && existing.profile_revision == input.profile_revision
                });
                if matches {
                    withheld_inputs.insert(input.serial);
                } else {
                    self.sealed.remove(&key);
                }
            }
        }
        if !withheld_cards.is_empty() {
            record
                .cards
                .retain(|card| !withheld_cards.contains(&card.serial));
        }
        if !withheld_inputs.is_empty() || !withheld_cards.is_empty() {
            record.inputs.retain(|input| {
                !withheld_inputs.contains(&input.serial)
                    && !withheld_cards.contains(&input.card_serial)
            });
        }
    }

    /// Handle one seal request from `luwe-audio-graph-change`: refuse when the
    /// protected record is missing or unreadable (an unreadable record is not
    /// proof of a seal), forward to the registrar and only remember the seal
    /// after the registrar confirms it.
    pub fn handle_seal(
        &mut self,
        cards: &[u64],
        inputs: &[u64],
        registrar: Option<&mut BackendClient>,
    ) -> Result<SealOutcome, GateError> {
        if load_graph_bindings_record(
            &self.settings.graph_bindings_path,
            Some(self.settings.registrar_uid),
        )
        .is_err()
        {
            return Ok(SealOutcome::Rejected("unavailable".into()));
        }
        let Some(client) = registrar else {
            return Ok(SealOutcome::Rejected("unavailable".into()));
        };
        let backend_generation = self.env.backend_generation()?;
        let request_id = random_hex32();
        match client.seal(
            &self.settings.group_generation,
            &backend_generation,
            cards,
            inputs,
            &request_id,
        )? {
            BackendReply::Sealed(id) if id == request_id => {
                self.record_seal(cards, inputs);
                Ok(SealOutcome::Sealed)
            }
            BackendReply::Rejected { reason, .. } => Ok(SealOutcome::Rejected(reason)),
            _ => Ok(SealOutcome::Rejected("unavailable".into())),
        }
    }

    fn record_seal(&mut self, cards: &[u64], inputs: &[u64]) {
        for serial in cards {
            let snapshot = self.last_observation.as_ref().and_then(|record| {
                record
                    .cards
                    .iter()
                    .find(|card| card.serial == *serial)
                    .map(|card| SealedSnapshot {
                        grant: card.grant.clone(),
                        device_instance: card.device_instance.clone(),
                        actual_input: None,
                        profile_revision: card.profile_revision.clone(),
                    })
            });
            self.sealed.insert(SealedKey::Card(*serial), snapshot);
        }
        for serial in inputs {
            let snapshot = self.last_observation.as_ref().and_then(|record| {
                record
                    .inputs
                    .iter()
                    .find(|input| input.serial == *serial)
                    .map(|input| SealedSnapshot {
                        grant: String::new(),
                        device_instance: String::new(),
                        actual_input: Some(input.actual_input.clone()),
                        profile_revision: input.profile_revision.clone(),
                    })
            });
            self.sealed.insert(SealedKey::Input(*serial), snapshot);
        }
    }
}

/// The backend channel reply envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendReply {
    Observed,
    Withdrawn,
    Sealed(String),
    Rejected { id: Option<String>, reason: String },
}

/// Protected client of the graph registrar's backend channel socket.
pub struct BackendClient {
    socket: OwnedFd,
    peer: PeerIdentity,
}

impl BackendClient {
    pub fn connect(path: &Path, registrar_uid: u32, group: &str) -> Result<Self, GateError> {
        verify_observer_socket(path, registrar_uid, group)?;
        let (socket, peer) =
            connect_seqpacket(path, registrar_uid, None, Duration::from_millis(250))?;
        Ok(Self { socket, peer })
    }

    pub fn request(&mut self, payload: &[u8]) -> Result<BackendReply, GateError> {
        send_seqpacket(self.socket.as_raw_fd(), payload)?;
        let Some((body, credentials)) =
            recv_seqpacket(self.socket.as_raw_fd(), REGISTRAR_REPLY_TIMEOUT)?
        else {
            return Err(GateError::unavailable(
                "the graph registrar did not answer within the deadline",
            ));
        };
        verify_message_credentials(&self.peer, &credentials)?;
        parse_backend_reply(&body)
    }

    pub fn observe(&mut self, record: &ProvenBindingRecord) -> Result<BackendReply, GateError> {
        let payload = record.to_request_bytes()?;
        self.request(&payload)
    }

    pub fn seal(
        &mut self,
        group_generation: &str,
        backend_generation: &str,
        cards: &[u64],
        inputs: &[u64],
        id: &str,
    ) -> Result<BackendReply, GateError> {
        let payload = encode_seal_request(group_generation, backend_generation, cards, inputs, id)?;
        self.request(&payload)
    }

    pub fn unavailable(
        &mut self,
        group_generation: &str,
        backend_generation: &str,
    ) -> Result<BackendReply, GateError> {
        let payload = encode_unavailable_request(group_generation, backend_generation)?;
        self.request(&payload)
    }
}

/// Verify the protected socket the observer connects to: a non-symlinked
/// socket owned by the expected identity, mode 0660, inside a directory owned
/// by that identity and group that is not group- or world-writable.
pub fn verify_observer_socket(
    path: &Path,
    expected_owner_uid: u32,
    expected_group: &str,
) -> Result<(), GateError> {
    let canonical = std::fs::canonicalize(path).map_err(|error| {
        GateError::unavailable(format!("socket {} is unavailable: {error}", path.display()))
    })?;
    if canonical != path {
        return Err(GateError::invalid(format!(
            "socket {} must not traverse a symlink",
            path.display()
        )));
    }
    let expected_gid = group_gid(expected_group)?;
    let metadata = std::fs::symlink_metadata(path).map_err(|error| {
        GateError::unavailable(format!(
            "socket {} metadata failed: {error}",
            path.display()
        ))
    })?;
    if !metadata.file_type().is_socket()
        || metadata.uid() != expected_owner_uid
        || metadata.gid() != expected_gid
        || metadata.mode() & 0o7777 != 0o660
    {
        return Err(GateError::invalid(format!(
            "socket {} ownership, type or 0660 mode does not match the protected config",
            path.display()
        )));
    }
    let parent = path
        .parent()
        .ok_or_else(|| GateError::invalid("socket path has no parent"))?;
    let parent_metadata = std::fs::symlink_metadata(parent).map_err(|error| {
        GateError::unavailable(format!(
            "socket directory {} metadata failed: {error}",
            parent.display()
        ))
    })?;
    if !parent_metadata.file_type().is_dir()
        || parent_metadata.uid() != expected_owner_uid
        || parent_metadata.gid() != expected_gid
        || parent_metadata.mode() & 0o022 != 0
    {
        return Err(GateError::invalid(format!(
            "socket directory {} ownership or permissions are not protected",
            parent.display()
        )));
    }
    Ok(())
}

fn encode_seal_request(
    group_generation: &str,
    backend_generation: &str,
    cards: &[u64],
    inputs: &[u64],
    id: &str,
) -> Result<Vec<u8>, GateError> {
    let mut sorted_cards = cards.to_vec();
    sorted_cards.sort_unstable();
    sorted_cards.dedup();
    let mut sorted_inputs = inputs.to_vec();
    sorted_inputs.sort_unstable();
    sorted_inputs.dedup();
    serde_json::to_vec(&serde_json::json!({
        "v": BACKEND_CHANNEL_VERSION,
        "op": "seal",
        "id": id,
        "group_generation": group_generation,
        "backend_generation": backend_generation,
        "cards": sorted_cards,
        "inputs": sorted_inputs,
    }))
    .map_err(|error| GateError::invalid(format!("seal request does not serialize: {error}")))
}

fn encode_unavailable_request(
    group_generation: &str,
    backend_generation: &str,
) -> Result<Vec<u8>, GateError> {
    serde_json::to_vec(&serde_json::json!({
        "v": BACKEND_CHANNEL_VERSION,
        "op": "unavailable",
        "group_generation": group_generation,
        "backend_generation": backend_generation,
    }))
    .map_err(|error| GateError::invalid(format!("unavailable request does not serialize: {error}")))
}

fn exact_reply_object<'a>(
    value: &'a Json,
    keys: &[&str],
) -> Result<&'a serde_json::Map<String, Json>, GateError> {
    let crate::physical_gate::GateError { .. } = GateError::invalid("");
    let object = value
        .as_object()
        .ok_or_else(|| GateError::invalid("backend reply must be a JSON object"))?;
    if object.len() != keys.len() || !keys.iter().all(|key| object.contains_key(*key)) {
        return Err(GateError::invalid(
            "backend reply field set does not match the schema",
        ));
    }
    Ok(object)
}

/// Parse one backend channel reply, matching the registrar's strict wire
/// schema.
pub fn parse_backend_reply(bytes: &[u8]) -> Result<BackendReply, GateError> {
    let value = parse_unique_json(bytes)?;
    let object = value
        .as_object()
        .ok_or_else(|| GateError::invalid("backend reply must be an object"))?;
    if object.get("v").and_then(Json::as_u64) != Some(BACKEND_CHANNEL_VERSION) {
        return Err(GateError::invalid("backend reply version must be 1"));
    }
    match object.get("op").and_then(Json::as_str) {
        Some("observed") => {
            exact_reply_object(&value, &["v", "op"])?;
            Ok(BackendReply::Observed)
        }
        Some("withdrawn") => {
            exact_reply_object(&value, &["v", "op"])?;
            Ok(BackendReply::Withdrawn)
        }
        Some("sealed") => {
            let object = exact_reply_object(&value, &["v", "op", "id"])?;
            let id = object
                .get("id")
                .and_then(Json::as_str)
                .filter(|id| {
                    id.len() == 32
                        && id
                            .bytes()
                            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                })
                .ok_or_else(|| GateError::invalid("sealed reply id must be 32 lowercase hex"))?;
            Ok(BackendReply::Sealed(id.to_string()))
        }
        Some("rejected") => {
            let keys: &[&str] = if object.contains_key("id") {
                &["v", "op", "id", "reason"]
            } else {
                &["v", "op", "reason"]
            };
            exact_reply_object(&value, keys)?;
            let reason = object
                .get("reason")
                .and_then(Json::as_str)
                .ok_or_else(|| GateError::invalid("backend reply reason must be a string"))?
                .to_string();
            let id = object
                .get("id")
                .and_then(Json::as_str)
                .map(ToOwned::to_owned);
            Ok(BackendReply::Rejected { id, reason })
        }
        _ => Err(GateError::invalid("backend reply operation is unknown")),
    }
}

/// The before-change seal request the managed change entry sends to the
/// observer's change gate: `{v:1,op:"seal",id,cards,inputs}`.
pub fn parse_change_gate_request(bytes: &[u8]) -> Result<(String, Vec<u64>, Vec<u64>), GateError> {
    let value = parse_unique_json(bytes)?;
    let object = exact_reply_object(&value, &["v", "op", "id", "cards", "inputs"])?;
    if object.get("v").and_then(Json::as_u64) != Some(BACKEND_CHANNEL_VERSION)
        || object.get("op").and_then(Json::as_str) != Some("seal")
    {
        return Err(GateError::invalid("change gate request must be a v1 seal"));
    }
    let id = object
        .get("id")
        .and_then(Json::as_str)
        .filter(|id| {
            id.len() == 32
                && id
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        })
        .ok_or_else(|| GateError::invalid("seal request id must be 32 lowercase hex"))?
        .to_string();
    let cards = parse_serial_list(object.get("cards"), "cards")?;
    let inputs = parse_serial_list(object.get("inputs"), "inputs")?;
    Ok((id, cards, inputs))
}

fn parse_serial_list(value: Option<&Json>, field: &str) -> Result<Vec<u64>, GateError> {
    let items = value
        .and_then(Json::as_array)
        .ok_or_else(|| GateError::invalid(format!("seal request {field} must be an array")))?;
    let mut seen = BTreeSet::new();
    let mut serials = Vec::with_capacity(items.len());
    for item in items {
        let serial = item
            .as_u64()
            .ok_or_else(|| GateError::invalid(format!("seal request {field} item must be u64")))?;
        if !seen.insert(serial) {
            return Err(GateError::invalid(format!(
                "seal request {field} contains a repeated serial"
            )));
        }
        serials.push(serial);
    }
    Ok(serials)
}

pub fn encode_change_gate_reply(id: Option<&str>, outcome: &SealOutcome) -> Vec<u8> {
    let mut value = serde_json::Map::new();
    value.insert("v".into(), Json::from(BACKEND_CHANNEL_VERSION));
    match outcome {
        SealOutcome::Sealed => {
            value.insert("op".into(), Json::from("sealed"));
            if let Some(id) = id {
                value.insert("id".into(), Json::from(id));
            }
        }
        SealOutcome::Rejected(reason) => {
            value.insert("op".into(), Json::from("rejected"));
            if let Some(id) = id {
                value.insert("id".into(), Json::from(id));
            }
            value.insert("reason".into(), Json::from(reason.as_str()));
        }
    }
    serde_json::to_vec(&Json::Object(value)).unwrap_or_default()
}

/// Bind the protected before-change seal socket as the managed backend
/// observer. The containing directory must already be a protected directory
/// owned by `owner_uid` and the configured group.
pub fn bind_change_gate(path: &Path, owner_uid: u32, group: &str) -> Result<OwnedFd, GateError> {
    let parent = path
        .parent()
        .ok_or_else(|| GateError::invalid("change gate path has no parent"))?;
    let expected_gid = group_gid(group)?;
    let parent_metadata = std::fs::symlink_metadata(parent).map_err(|error| {
        GateError::unavailable(format!(
            "change gate directory {} is unavailable: {error}",
            parent.display()
        ))
    })?;
    if !parent_metadata.file_type().is_dir()
        || parent_metadata.uid() != owner_uid
        || parent_metadata.gid() != expected_gid
        || parent_metadata.mode() & 0o022 != 0
    {
        return Err(GateError::invalid(format!(
            "change gate directory {} ownership or permissions are not protected",
            parent.display()
        )));
    }
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if metadata.file_type().is_socket() && metadata.uid() == owner_uid {
            let _ = std::fs::remove_file(path);
        } else {
            return Err(GateError::invalid(format!(
                "change gate path {} is occupied by an untrusted entry",
                path.display()
            )));
        }
    }
    let raw = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if raw < 0 {
        return Err(GateError::unavailable(format!(
            "change gate socket failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.len() >= 108 || bytes.contains(&0) {
        return Err(GateError::invalid("change gate path is invalid"));
    }
    for (slot, byte) in address.sun_path.iter_mut().zip(bytes) {
        *slot = *byte as libc::c_char;
    }
    let length =
        (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1) as libc::socklen_t;
    if unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&address as *const libc::sockaddr_un).cast(),
            length,
        )
    } != 0
    {
        return Err(GateError::unavailable(format!(
            "change gate bind failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
        .map_err(|error| GateError::unavailable(format!("change gate chmod failed: {error}")))?;
    if unsafe { libc::listen(fd.as_raw_fd(), 16) } != 0 {
        return Err(GateError::unavailable(format!(
            "change gate listen failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    crate::physical_gate::socket_int(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PASSCRED, 1)?;
    Ok(fd)
}

/// Accept one pending change-gate peer without blocking.
pub fn accept_change_gate_peer(
    listener: &OwnedFd,
    expected_uid: u32,
) -> Result<Option<(OwnedFd, PeerIdentity)>, GateError> {
    let raw = unsafe {
        libc::accept4(
            listener.as_raw_fd(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            libc::SOCK_CLOEXEC,
        )
    };
    if raw < 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EAGAIN) {
            return Ok(None);
        }
        return Err(GateError::unavailable(format!(
            "change gate accept failed: {error}"
        )));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    crate::physical_gate::socket_int(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PASSCRED, 1)?;
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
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
        return Err(GateError::unavailable(
            "change gate peer credentials unavailable",
        ));
    }
    if credentials.uid != expected_uid {
        return Err(GateError::invalid(
            "change gate peer uid is not the configured audio daemon",
        ));
    }
    let start_time = crate::identity::process_start_time(credentials.pid as u32)
        .ok_or_else(|| GateError::unavailable("change gate peer process is gone"))?;
    Ok(Some((
        fd,
        PeerIdentity {
            pid: credentials.pid as u32,
            uid: credentials.uid,
            start_time,
        },
    )))
}

/// Production observer loop state: the registrar connection, the change gate
/// listener and the pending seal connections.
pub struct ObserverRuntime {
    observer: GraphObserver,
    env: Arc<dyn ObserverEnvironment>,
    listener: OwnedFd,
    gate_peers: Vec<(OwnedFd, PeerIdentity)>,
    registrar: Option<BackendClient>,
    last_observe: Option<Instant>,
}

impl ObserverRuntime {
    pub fn start(
        settings: ObserverSettings,
        env: Arc<dyn ObserverEnvironment>,
        proof: Arc<dyn ObjectOpenProof>,
    ) -> Result<Self, GateError> {
        let listener = bind_change_gate(
            &settings.change_gate_path,
            settings.backend_uid,
            &settings.change_gate_group,
        )?;
        Ok(Self {
            observer: GraphObserver::new(settings, Arc::clone(&env), proof),
            env,
            listener,
            gate_peers: Vec::new(),
            registrar: None,
            last_observe: None,
        })
    }

    pub fn observer(&self) -> &GraphObserver {
        &self.observer
    }

    pub fn observer_mut(&mut self) -> &mut GraphObserver {
        &mut self.observer
    }

    fn ensure_registrar(&mut self) {
        if self.registrar.is_some() {
            return;
        }
        let settings = self.observer.settings();
        if let Ok(client) = BackendClient::connect(
            &settings.backend_socket_path,
            settings.registrar_uid,
            &settings.backend_socket_group,
        ) {
            self.registrar = Some(client);
        }
    }

    /// Report the current observation. Any failure reports `unavailable` so the
    /// registrar withdraws the affected bindings before the caller retries.
    pub fn observe_and_report(&mut self) -> Result<BackendReply, GateError> {
        self.ensure_registrar();
        if self.registrar.is_none() {
            return Err(GateError::unavailable(
                "the graph registrar backend channel is unavailable",
            ));
        }
        let backend_generation = self.env.backend_generation()?;
        match self.observer.observe() {
            Ok(record) => {
                let client = self.registrar.as_mut().expect("registrar connected");
                match client.observe(&record) {
                    Ok(reply) => Ok(reply),
                    Err(error) => {
                        self.registrar = None;
                        Err(error)
                    }
                }
            }
            Err(_) => {
                let client = self.registrar.as_mut().expect("registrar connected");
                let settings = self.observer.settings().clone();
                let reply = client.unavailable(&settings.group_generation, &backend_generation);
                if reply.is_err() {
                    self.registrar = None;
                }
                Err(GateError::unavailable(
                    "graph binding proof is unavailable; reported withdrawn",
                ))
            }
        }
    }

    /// Accept pending change-gate peers, read any complete seal request and
    /// answer it after forwarding the seal to the registrar. Returns true when
    /// at least one packet was handled.
    pub fn pump_change_gate(&mut self, timeout: Duration) -> Result<bool, GateError> {
        let mut handled = false;
        while let Some((fd, peer)) =
            accept_change_gate_peer(&self.listener, self.observer.settings().audiod_uid)?
        {
            self.gate_peers.push((fd, peer));
            handled = true;
        }
        let mut ready_peers = Vec::new();
        for (index, (fd, _)) in self.gate_peers.iter().enumerate() {
            if poll_fd(fd.as_raw_fd(), libc::POLLIN, Duration::ZERO)? {
                ready_peers.push(index);
            }
        }
        for index in ready_peers.into_iter().rev() {
            let (fd, peer) = self.gate_peers.remove(index);
            let received = match recv_seqpacket(fd.as_raw_fd(), timeout) {
                Ok(Some(packet)) => packet,
                _ => continue,
            };
            let (body, credentials) = received;
            if verify_message_credentials(&peer, &credentials).is_err() {
                continue;
            }
            let (id, cards, inputs) = match parse_change_gate_request(&body) {
                Ok(parsed) => parsed,
                Err(_) => {
                    let reply = encode_change_gate_reply(
                        None,
                        &SealOutcome::Rejected("invalid_argument".into()),
                    );
                    let _ = send_seqpacket(fd.as_raw_fd(), &reply);
                    continue;
                }
            };
            self.ensure_registrar();
            let outcome = self
                .observer
                .handle_seal(&cards, &inputs, self.registrar.as_mut())?;
            let reply = encode_change_gate_reply(Some(&id), &outcome);
            let _ = send_seqpacket(fd.as_raw_fd(), &reply);
            handled = true;
        }
        Ok(handled)
    }

    /// One production loop step: serve the change gate briefly, then publish a
    /// fresh observation once the observe interval elapsed.
    pub fn poll_once(&mut self, timeout: Duration) -> Result<(), GateError> {
        if self.pump_change_gate(timeout)? {
            return Ok(());
        }
        let due = self
            .last_observe
            .map_or(true, |at| at.elapsed() >= OBSERVE_INTERVAL);
        if due {
            self.last_observe = Some(Instant::now());
            let _ = self.observe_and_report();
        }
        Ok(())
    }
}
