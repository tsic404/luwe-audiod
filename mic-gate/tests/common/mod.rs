#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use luwe_audio_mic_gate::authority::{
    AuthorityClose, AuthorityDeps, AuthorityObserver, AuthorityServer, AuthorityServerError,
    RuntimeIdentity as AuthorityIdentity,
};
use luwe_audio_mic_gate::catalog::{
    Candidate, CandidateCard, CandidateHardwareEndpoint, CandidateSoftwareEndpoint,
    CandidateUpstreamInput, CatalogSnapshot, EndpointKind, GraphKey,
};
use luwe_audio_mic_gate::clock::{BoottimeClock, MonotonicClock};
use luwe_audio_mic_gate::config::{
    AuthorityConfig, AuthorityConfigSource, AuthorityDeploymentConfig,
    AuthorityIdentity as ConfigAuthorityIdentity, CatalogAuthorityIdentity, CatalogConfig,
    ConfigError, ConfigSource, ConsumerIdentity, DeploymentConfig, GateSpec, PeerIdentity,
    PublisherIdentity, SocketConfig, SourceGates,
};
use luwe_audio_mic_gate::device_grants::{
    remove_protected_device_grants, write_protected_device_grants, DeviceGrant, DeviceGrantRecord,
    DeviceInput, InputCapability,
};
use luwe_audio_mic_gate::exchange::{
    encode_candidate, parse_server_message, CandidateRequest, ErrorCode, ErrorMessage,
    ServerMessage, MAX_EXCHANGE_PACKET_BYTES,
};
use luwe_audio_mic_gate::gate::{GateObservation, PhysicalGate};
use luwe_audio_mic_gate::grants::write_protected_catalog;
use luwe_audio_mic_gate::graph_bindings::{
    remove_protected_graph_bindings, write_protected_graph_bindings, GraphBindingRecord,
    GraphCardBinding, GraphInputBinding,
};
use luwe_audio_mic_gate::ids::{OpaqueId, OsIdGenerator, Reference};
use luwe_audio_mic_gate::instance::{InstanceError, SystemManager, UnitInstance};
use luwe_audio_mic_gate::protocol::{encode_watch, ParsedWatch, StatePacket};
use luwe_audio_mic_gate::registry::AuthorityRegistry;
use luwe_audio_mic_gate::server::{
    CatalogLoss, ConnectionClose, PublisherObserver, RuntimeIdentity, Server, ServerDeps,
    ServerError,
};
use luwe_audio_mic_gate::socket::{
    connect_seqpacket, poll_fds, recv_packet, recv_packet_with_limit, send_packet, PeerCredentials,
    RecvOutcome,
};
use luwe_audio_mic_gate::strict_json::Nullable;

pub const AUTHORITY_UNIT: &str = "luwe-audio-mic-gate.service";
pub const GRANT_AUTHORITY_UNIT: &str = "luwe-audio-grant-authority.service";
pub const CONSUMER_UNIT: &str = "luwe-audiod.service";
pub const REGISTRAR_UNIT: &str = "luwe-audio-graph-registrar.service";
pub const PRODUCER_UNIT: &str = "luwe-audio-graph-observer.service";
pub const BACKEND_UNIT: &str = "luwe-audio-pipewire.service";
pub const SOURCE_HEX: &str = "00112233445566778899aabbccddeeff";
pub const OTHER_SOURCE_HEX: &str = "11112233445566778899aabbccddeeff";
pub const GRANT_HEX: &str = "ffeeddccbbaa99887766554433221100";
pub const GRANT2_HEX: &str = "ffeeddccbbaa99887766554433221101";
pub const PUBLISHER_GENERATION_HEX: &str = "0102030405060708090a0b0c0d0e0f10";
pub const GRANT_AUTHORITY_GENERATION_HEX: &str = "0a0b0c0d0e0f10010203040506070809";
pub const CONSUMER_GENERATION_HEX: &str = "aabbccddeeff00112233445566778899";
pub const CONSUMER_GENERATION2_HEX: &str = "1234567890abcdef1234567890abcdef";
pub const REGISTRAR_GENERATION_HEX: &str = "1a1b1c1d1e1f20010203040506070809";
pub const PRODUCER_GENERATION_HEX: &str = "1b1c1d1e1f2001020304050607080910";
pub const BACKEND_GENERATION_HEX: &str = "2a2b2c2d2e2f30010203040506070809";
pub const CARD_SERIAL: u64 = 100;
pub const MIC1_SERIAL: u64 = 200;
pub const MIC2_SERIAL: u64 = 201;
pub const LINE_SERIAL: u64 = 202;
pub const CARD_BINDING_GENERATION_HEX: &str = "3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a";
pub const MIC1_BINDING_GENERATION_HEX: &str = "3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b";
pub const MIC2_BINDING_GENERATION_HEX: &str = "3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c";
pub const LINE_BINDING_GENERATION_HEX: &str = "3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d";

pub const GROUP_HEX: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub const CARD_GRAPH_INSTANCE: &str = "b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1";
pub const MIC1_GRAPH_INSTANCE: &str = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";
pub const MIC2_GRAPH_INSTANCE: &str = "b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3";
pub const LINE_GRAPH_INSTANCE: &str = "b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4";
pub const SW1_GRAPH_INSTANCE: &str = "b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5";
pub const SW2_GRAPH_INSTANCE: &str = "b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6";
pub const DEVICE_INSTANCE_HEX: &str = "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1";
pub const INPUT_MIC1_HEX: &str = "d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1";
pub const INPUT_MIC2_HEX: &str = "d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2";
pub const INPUT_LINE_HEX: &str = "d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3";
pub const SW1_REF_ID: &str = "e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1";
pub const SW1_REF_GENERATION: &str = "e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2";
pub const SW2_REF_ID: &str = "e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3";
pub const SW2_REF_GENERATION: &str = "e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4";

pub fn id(text: &str) -> OpaqueId {
    OpaqueId::parse(text).expect("128-bit identifier")
}

pub fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}

pub fn current_group_name() -> String {
    let group_id = unsafe { libc::getegid() };
    let mut group = std::mem::MaybeUninit::<libc::group>::uninit();
    let mut buffer = vec![0u8; 16 * 1024];
    let mut result: *mut libc::group = std::ptr::null_mut();
    let status = unsafe {
        libc::getgrgid_r(
            group_id,
            group.as_mut_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        )
    };
    assert_eq!(status, 0, "current group lookup failed");
    assert!(!result.is_null(), "current group must exist");
    let group = unsafe { group.assume_init() };
    let name = unsafe { std::ffi::CStr::from_ptr(group.gr_name) };
    name.to_string_lossy().into_owned()
}

pub fn unique_name(label: &str) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    format!(
        "{label}-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

pub fn sysfs_gate(label: &str) -> GateSpec {
    GateSpec::Sysfs {
        path: format!("/sys/devices/platform/luwe-mic-switch-{label}/state"),
        open: "0".into(),
        blocked: "1".into(),
    }
}

pub fn source_gates(source_hex: &str, gates: Vec<GateSpec>) -> SourceGates {
    SourceGates {
        source: id(source_hex),
        gates,
    }
}

pub fn standard_device_grants() -> DeviceGrantRecord {
    DeviceGrantRecord {
        v: 1,
        grants: vec![DeviceGrant {
            grant: id(GRANT_HEX),
            device_instance: id(DEVICE_INSTANCE_HEX),
            inputs: vec![
                DeviceInput {
                    actual_input: id(INPUT_MIC1_HEX),
                    capability: InputCapability::Microphone,
                    source: Nullable(Some(id(SOURCE_HEX))),
                },
                DeviceInput {
                    actual_input: id(INPUT_MIC2_HEX),
                    capability: InputCapability::Microphone,
                    source: Nullable(Some(id(OTHER_SOURCE_HEX))),
                },
                DeviceInput {
                    actual_input: id(INPUT_LINE_HEX),
                    capability: InputCapability::NonMicrophoneCapture,
                    source: Nullable(None),
                },
            ],
        }],
    }
}

pub fn graph_bindings_for(grants: &DeviceGrantRecord) -> GraphBindingRecord {
    let mut cards = Vec::new();
    let mut inputs = Vec::new();
    let mut generation_byte: u8 = 0x3a;
    for (index, grant) in grants.grants.iter().enumerate() {
        let card_serial = 100 + index as u64;
        let card_generation = OpaqueId::from_bytes([generation_byte; 16]);
        generation_byte += 1;
        cards.push(GraphCardBinding {
            serial: card_serial,
            grant: grant.grant,
            device_instance: grant.device_instance,
            binding_generation: card_generation,
        });
        for input in &grant.inputs {
            let input_serial = 200 + inputs.len() as u64;
            let input_generation = OpaqueId::from_bytes([generation_byte; 16]);
            generation_byte += 1;
            inputs.push(GraphInputBinding {
                serial: input_serial,
                card_serial,
                actual_input: input.actual_input,
                binding_generation: input_generation,
            });
        }
    }
    GraphBindingRecord {
        v: 1,
        group_generation: id(GROUP_HEX),
        registrar_generation: id(REGISTRAR_GENERATION_HEX),
        cards,
        inputs,
    }
}

pub fn standard_graph_bindings() -> GraphBindingRecord {
    graph_bindings_for(&standard_device_grants())
}

pub fn graph_key(instance: &str) -> GraphKey {
    GraphKey {
        group_generation: id(GROUP_HEX),
        instance: id(instance),
    }
}

pub fn standard_candidate(graph_revision: u64) -> Candidate {
    Candidate {
        group_generation: id(GROUP_HEX),
        graph_revision,
        cards: vec![CandidateCard {
            graph_card: graph_key(CARD_GRAPH_INSTANCE),
            grant: id(GRANT_HEX),
        }],
        hardware_endpoints: vec![
            CandidateHardwareEndpoint {
                graph_endpoint: graph_key(MIC1_GRAPH_INSTANCE),
                graph_card: graph_key(CARD_GRAPH_INSTANCE),
                actual_input: id(INPUT_MIC1_HEX),
            },
            CandidateHardwareEndpoint {
                graph_endpoint: graph_key(MIC2_GRAPH_INSTANCE),
                graph_card: graph_key(CARD_GRAPH_INSTANCE),
                actual_input: id(INPUT_MIC2_HEX),
            },
            CandidateHardwareEndpoint {
                graph_endpoint: graph_key(LINE_GRAPH_INSTANCE),
                graph_card: graph_key(CARD_GRAPH_INSTANCE),
                actual_input: id(INPUT_LINE_HEX),
            },
        ],
        software_endpoints: vec![
            CandidateSoftwareEndpoint {
                graph_endpoint: graph_key(SW1_GRAPH_INSTANCE),
                endpoint_ref: Reference::capture_endpoint(id(SW1_REF_ID), id(SW1_REF_GENERATION)),
                upstream_inputs: vec![CandidateUpstreamInput {
                    actual_input: id(INPUT_MIC1_HEX),
                    source: Nullable(Some(id(SOURCE_HEX))),
                }],
            },
            CandidateSoftwareEndpoint {
                graph_endpoint: graph_key(SW2_GRAPH_INSTANCE),
                endpoint_ref: Reference::capture_endpoint(id(SW2_REF_ID), id(SW2_REF_GENERATION)),
                upstream_inputs: Vec::new(),
            },
        ],
    }
}

pub fn hardware_microphone_watch(snapshot: &CatalogSnapshot, source_hex: &str) -> ParsedWatch {
    let entry = snapshot
        .endpoints
        .iter()
        .find(|endpoint| {
            endpoint.kind == EndpointKind::HardwareMicrophone
                && endpoint.source.as_ref() == Some(&id(source_hex))
        })
        .expect("hardware microphone endpoint");
    watch_from_endpoint(snapshot, &entry.endpoint_ref)
}

pub fn standard_catalog() -> CatalogSnapshot {
    let mut registry = AuthorityRegistry::new(Arc::new(OsIdGenerator));
    let audiod_generation = id("abababababababababababababababab");
    let plan = registry
        .plan_submission(
            audiod_generation,
            &standard_candidate(1),
            &standard_device_grants(),
            &standard_graph_bindings(),
        )
        .expect("standard catalog plan");
    registry.commit(plan);
    registry.current().expect("catalog").clone()
}

pub fn watch_from_endpoint(snapshot: &CatalogSnapshot, endpoint_ref: &Reference) -> ParsedWatch {
    let entry = snapshot.endpoint_for(endpoint_ref).expect("endpoint entry");
    let card_ref = entry.card_ref.as_ref().expect("hardware card ref").clone();
    let source = *entry.source.as_ref().expect("hardware source");
    ParsedWatch {
        card: card_ref,
        endpoint: entry.endpoint_ref.clone(),
        source,
    }
}

pub struct FixtureGate {
    reads: AtomicUsize,
    observations: Mutex<BTreeMap<GateSpec, GateObservation>>,
}

impl FixtureGate {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            reads: AtomicUsize::new(0),
            observations: Mutex::new(BTreeMap::new()),
        })
    }

    pub fn set(&self, spec: &GateSpec, observation: GateObservation) {
        self.observations
            .lock()
            .expect("gate lock")
            .insert(spec.clone(), observation);
    }

    pub fn read_count(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }
}

impl PhysicalGate for FixtureGate {
    fn read(&self, spec: &GateSpec) -> GateObservation {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.observations
            .lock()
            .expect("gate lock")
            .get(spec)
            .copied()
            .unwrap_or(GateObservation::Unreadable)
    }
}

pub struct FixtureManager {
    units: Mutex<HashMap<String, UnitInstance>>,
    failing: Mutex<HashSet<String>>,
}

impl FixtureManager {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            units: Mutex::new(HashMap::new()),
            failing: Mutex::new(HashSet::new()),
        })
    }

    pub fn set_active(&self, unit: &str, generation_hex: &str, main_pid: u32) {
        self.units.lock().expect("units lock").insert(
            unit.to_string(),
            UnitInstance {
                invocation_id: Some(id(generation_hex)),
                main_pid,
                is_active: true,
            },
        );
    }

    pub fn set_inactive(&self, unit: &str) {
        self.units.lock().expect("units lock").insert(
            unit.to_string(),
            UnitInstance {
                invocation_id: None,
                main_pid: 0,
                is_active: false,
            },
        );
    }

    pub fn set_failing(&self, unit: &str, failing: bool) {
        let mut failing_units = self.failing.lock().expect("failing lock");
        if failing {
            failing_units.insert(unit.to_string());
        } else {
            failing_units.remove(unit);
        }
    }
}

impl SystemManager for FixtureManager {
    fn unit_instance(&self, unit: &str) -> Result<UnitInstance, InstanceError> {
        if self.failing.lock().expect("failing lock").contains(unit) {
            return Err(InstanceError(format!("{unit} lookup failed")));
        }
        self.units
            .lock()
            .expect("units lock")
            .get(unit)
            .cloned()
            .ok_or_else(|| InstanceError(format!("{unit} is unknown")))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObservedEvent {
    Published {
        peer: PeerCredentials,
        packet: StatePacket,
    },
    Closed {
        peer: PeerCredentials,
        target: Option<Reference>,
        reason: ConnectionClose,
    },
    CatalogPublished(CatalogSnapshot),
    CatalogLost(CatalogLoss),
    AuthorityCatalogRegistered(CatalogSnapshot),
    AuthorityCatalogWithdrawn(AuthorityClose),
    AuthorityGraphBindingsLoaded(GraphBindingRecord),
    AuthorityGraphBindingsRejected,
    AuthorityCandidateRejected {
        id: OpaqueId,
        code: ErrorCode,
    },
    AuthorityClosed {
        peer: PeerCredentials,
        reason: AuthorityClose,
    },
}

pub struct Recorder {
    events: Mutex<Vec<ObservedEvent>>,
    changed: Condvar,
    registration_pause: Mutex<Option<Arc<RegistrationPause>>>,
    registration_commit_pause: Mutex<Option<Arc<RegistrationPause>>>,
}

impl Recorder {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            events: Mutex::new(Vec::new()),
            changed: Condvar::new(),
            registration_pause: Mutex::new(None),
            registration_commit_pause: Mutex::new(None),
        })
    }

    pub fn events(&self) -> Vec<ObservedEvent> {
        self.events.lock().expect("recorder lock").clone()
    }

    pub fn event_count(&self) -> usize {
        self.events.lock().expect("recorder lock").len()
    }

    pub fn wait_for(
        &self,
        predicate: impl Fn(&ObservedEvent) -> bool,
        timeout: Duration,
    ) -> Option<ObservedEvent> {
        self.wait_for_after(0, predicate, timeout)
    }

    pub fn wait_for_after(
        &self,
        start: usize,
        predicate: impl Fn(&ObservedEvent) -> bool,
        timeout: Duration,
    ) -> Option<ObservedEvent> {
        let deadline = Instant::now() + timeout;
        let mut events = self.events.lock().expect("recorder lock");
        loop {
            if let Some(event) = events.iter().skip(start).find(|event| predicate(event)) {
                return Some(event.clone());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            let (guard, _) = self
                .changed
                .wait_timeout(events, remaining)
                .expect("recorder wait");
            events = guard;
        }
    }

    fn push(&self, event: ObservedEvent) {
        self.events.lock().expect("recorder lock").push(event);
        self.changed.notify_all();
    }
}

#[derive(Default)]
pub struct RegistrationPause {
    reached: Mutex<bool>,
    released: Mutex<bool>,
    changed: Condvar,
}

impl RegistrationPause {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn wait_reached(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut reached = self.reached.lock().expect("pause lock");
        loop {
            if *reached {
                return true;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            let (guard, _) = self
                .changed
                .wait_timeout(reached, remaining)
                .expect("pause wait");
            reached = guard;
        }
    }

    pub fn release(&self) {
        *self.released.lock().expect("pause release lock") = true;
        self.changed.notify_all();
    }
}

impl PublisherObserver for Recorder {
    fn published(&self, peer: PeerCredentials, packet: &StatePacket) {
        self.push(ObservedEvent::Published {
            peer,
            packet: packet.clone(),
        });
    }

    fn closed(&self, peer: PeerCredentials, target: Option<&Reference>, reason: ConnectionClose) {
        self.push(ObservedEvent::Closed {
            peer,
            target: target.cloned(),
            reason,
        });
    }

    fn catalog_published(&self, snapshot: &CatalogSnapshot) {
        self.push(ObservedEvent::CatalogPublished(snapshot.clone()));
    }

    fn catalog_lost(&self, reason: CatalogLoss) {
        self.push(ObservedEvent::CatalogLost(reason));
    }
}

impl AuthorityObserver for Recorder {
    fn catalog_registered(&self, snapshot: &CatalogSnapshot) {
        self.push(ObservedEvent::AuthorityCatalogRegistered(snapshot.clone()));
    }

    fn catalog_withdrawn(&self, reason: AuthorityClose) {
        self.push(ObservedEvent::AuthorityCatalogWithdrawn(reason));
    }

    fn candidate_rejected(&self, id: OpaqueId, code: ErrorCode) {
        self.push(ObservedEvent::AuthorityCandidateRejected { id, code });
    }

    fn connection_closed(&self, peer: PeerCredentials, reason: AuthorityClose) {
        self.push(ObservedEvent::AuthorityClosed { peer, reason });
    }

    fn graph_bindings_loaded(&self, record: &GraphBindingRecord) {
        self.push(ObservedEvent::AuthorityGraphBindingsLoaded(record.clone()));
    }

    fn graph_bindings_rejected(&self) {
        self.push(ObservedEvent::AuthorityGraphBindingsRejected);
    }

    fn registration_point_reached(&self) {
        let pause = self
            .registration_pause
            .lock()
            .expect("registration pause lock")
            .take();
        if let Some(pause) = pause {
            *pause.reached.lock().expect("pause reached lock") = true;
            pause.changed.notify_all();
            let mut released = pause.released.lock().expect("pause released lock");
            while !*released {
                released = pause.changed.wait(released).expect("pause wait release");
            }
        }
    }

    fn registration_commit_reached(&self) {
        let pause = self
            .registration_commit_pause
            .lock()
            .expect("registration commit pause lock")
            .take();
        if let Some(pause) = pause {
            *pause.reached.lock().expect("pause reached lock") = true;
            pause.changed.notify_all();
            let mut released = pause.released.lock().expect("pause released lock");
            while !*released {
                released = pause.changed.wait(released).expect("pause wait release");
            }
        }
    }
}

pub struct TestDeployment {
    pub dir: PathBuf,
    pub publisher_config: DeploymentConfig,
    pub authority_config: AuthorityDeploymentConfig,
    pub device_grants_path: PathBuf,
    pub graph_bindings_path: PathBuf,
    pub socket_path: PathBuf,
    pub authority_socket_path: PathBuf,
    pub catalog_path: PathBuf,
    pub gate: Arc<FixtureGate>,
    pub manager: Arc<FixtureManager>,
    pub clock: Arc<dyn MonotonicClock>,
    pub recorder: Arc<Recorder>,
    shutdown: Arc<AtomicBool>,
    authority_shutdown: Arc<AtomicBool>,
    publisher_thread: Option<JoinHandle<Result<(), ServerError>>>,
    authority_thread: Option<JoinHandle<Result<(), AuthorityServerError>>>,
}

impl TestDeployment {
    pub fn new(
        label: &str,
        sources: Vec<SourceGates>,
        device_grants: DeviceGrantRecord,
        max_age_ns: u64,
        refresh_ns: u64,
    ) -> Self {
        Self::new_with(
            label,
            sources,
            device_grants,
            max_age_ns,
            refresh_ns,
            |_| {},
        )
    }

    pub fn new_with(
        label: &str,
        sources: Vec<SourceGates>,
        device_grants: DeviceGrantRecord,
        max_age_ns: u64,
        refresh_ns: u64,
        mutate_publisher: impl FnOnce(&mut DeploymentConfig),
    ) -> Self {
        let dir = std::env::temp_dir().join(unique_name(&format!("luwe-mg-{label}")));
        fs::create_dir_all(&dir).expect("test dir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("dir mode");
        let socket_path = dir.join("control.sock");
        let authority_socket_path = dir.join("catalog.sock");
        let catalog_path = dir.join("catalog.json");
        let device_dir = dir.join("device");
        let graph_dir = dir.join("graph");
        fs::create_dir_all(&device_dir).expect("device dir");
        fs::create_dir_all(&graph_dir).expect("graph dir");
        fs::set_permissions(&device_dir, fs::Permissions::from_mode(0o700))
            .expect("device dir mode");
        fs::set_permissions(&graph_dir, fs::Permissions::from_mode(0o700)).expect("graph dir mode");
        let device_grants_path = device_dir.join("device-grants.json");
        let graph_bindings_path = graph_dir.join("bindings.json");
        let authority_config_path = dir.join("authority.json");
        let publisher_config_path = dir.join("deployment.json");
        let group = current_group_name();
        let uid = current_uid();

        let authority_config = AuthorityDeploymentConfig {
            socket: SocketConfig {
                path: authority_socket_path.to_string_lossy().into_owned(),
                group: group.clone(),
            },
            authority: ConfigAuthorityIdentity {
                unit: GRANT_AUTHORITY_UNIT.into(),
                uid,
            },
            audiod: PeerIdentity {
                unit: CONSUMER_UNIT.into(),
                uid,
            },
            publisher: PeerIdentity {
                unit: AUTHORITY_UNIT.into(),
                uid,
            },
            registrar: PeerIdentity {
                unit: REGISTRAR_UNIT.into(),
                uid,
            },
            grants_path: catalog_path.to_string_lossy().into_owned(),
            device_grants_path: device_grants_path.to_string_lossy().into_owned(),
            graph_bindings_path: graph_bindings_path.to_string_lossy().into_owned(),
        };
        let mut publisher_config = DeploymentConfig {
            socket: SocketConfig {
                path: socket_path.to_string_lossy().into_owned(),
                group: group.clone(),
            },
            authority: AuthorityConfig {
                unit: AUTHORITY_UNIT.into(),
            },
            publisher: PublisherIdentity { uid: uid + 1 },
            consumer: ConsumerIdentity {
                unit: CONSUMER_UNIT.into(),
                uid,
            },
            catalog: CatalogConfig {
                socket: SocketConfig {
                    path: authority_socket_path.to_string_lossy().into_owned(),
                    group: group.clone(),
                },
                authority: CatalogAuthorityIdentity {
                    unit: GRANT_AUTHORITY_UNIT.into(),
                    uid,
                },
            },
            max_age_ns,
            refresh_ns,
            grants_path: catalog_path.to_string_lossy().into_owned(),
            sources,
        };
        mutate_publisher(&mut publisher_config);

        fs::write(
            &device_grants_path,
            serde_json::to_vec_pretty(&device_grants).expect("device grants json"),
        )
        .expect("write device grants");
        fs::set_permissions(&device_grants_path, fs::Permissions::from_mode(0o644))
            .expect("device grants mode");
        write_protected_graph_bindings(
            &graph_bindings_path,
            uid,
            &graph_bindings_for(&device_grants),
        )
        .expect("write graph bindings");
        fs::write(
            &authority_config_path,
            serde_json::to_vec_pretty(&authority_config).expect("authority config json"),
        )
        .expect("write authority config");
        fs::set_permissions(&authority_config_path, fs::Permissions::from_mode(0o644))
            .expect("authority config mode");
        fs::write(
            &publisher_config_path,
            serde_json::to_vec_pretty(&publisher_config).expect("publisher config json"),
        )
        .expect("write publisher config");
        fs::set_permissions(&publisher_config_path, fs::Permissions::from_mode(0o644))
            .expect("publisher config mode");

        let gate = FixtureGate::new();
        for source in &publisher_config.sources {
            for spec in &source.gates {
                if matches!(spec, GateSpec::Sysfs { .. }) {
                    gate.set(spec, GateObservation::Open);
                }
            }
        }
        let manager = FixtureManager::new();
        let pid = std::process::id();
        manager.set_active(AUTHORITY_UNIT, PUBLISHER_GENERATION_HEX, pid);
        manager.set_active(GRANT_AUTHORITY_UNIT, GRANT_AUTHORITY_GENERATION_HEX, pid);
        manager.set_active(CONSUMER_UNIT, CONSUMER_GENERATION_HEX, pid);
        manager.set_active(REGISTRAR_UNIT, REGISTRAR_GENERATION_HEX, pid);
        manager.set_active(BACKEND_UNIT, BACKEND_GENERATION_HEX, pid);
        let clock: Arc<dyn MonotonicClock> = Arc::new(BoottimeClock);
        let recorder = Recorder::new();
        let shutdown = Arc::new(AtomicBool::new(false));
        let authority_shutdown = Arc::new(AtomicBool::new(false));

        let authority_deps = AuthorityDeps {
            config: Box::new(TestAuthorityConfigSource {
                path: authority_config_path.clone(),
            }),
            manager: manager.clone(),
            clock: Arc::clone(&clock),
            id_generator: Arc::new(OsIdGenerator),
            observer: Some(recorder.clone()),
            protected_owner_uid: uid,
        };
        let authority = AuthorityServer::start(
            authority_deps,
            AuthorityIdentity {
                self_pid: pid,
                self_uid: uid,
            },
        )
        .expect("authority starts");
        let authority_flag = Arc::clone(&authority_shutdown);
        let authority_thread = thread::spawn(move || authority.run_until(authority_flag));

        let publisher_deps = ServerDeps {
            config: Box::new(TestPublisherConfigSource {
                path: publisher_config_path.clone(),
            }),
            protected_owner_uid: uid,
            gate: gate.clone(),
            clock: Arc::clone(&clock),
            manager: manager.clone(),
            observer: Some(recorder.clone()),
        };
        let publisher = Server::start(
            publisher_deps,
            RuntimeIdentity {
                self_pid: pid,
                self_uid: publisher_config.publisher.uid,
            },
        )
        .expect("publisher starts");
        let publisher_shutdown = Arc::clone(&shutdown);
        let publisher_thread = thread::spawn(move || publisher.run_until(publisher_shutdown));

        Self {
            dir: dir.clone(),
            publisher_config,
            authority_config,
            device_grants_path,
            graph_bindings_path,
            socket_path,
            authority_socket_path,
            catalog_path,
            gate,
            manager,
            clock,
            recorder,
            shutdown,
            authority_shutdown,
            publisher_thread: Some(publisher_thread),
            authority_thread: Some(authority_thread),
        }
    }

    pub fn restart_authority(&mut self) {
        self.authority_shutdown.store(true, Ordering::Relaxed);
        if let Some(thread) = self.authority_thread.take() {
            thread
                .join()
                .expect("authority thread panicked")
                .expect("authority exits cleanly on restart");
        }
        let uid = current_uid();
        let authority_deps = AuthorityDeps {
            config: Box::new(TestAuthorityConfigSource {
                path: self.authority_config_path(),
            }),
            manager: self.manager.clone(),
            clock: Arc::clone(&self.clock),
            id_generator: Arc::new(OsIdGenerator),
            observer: Some(self.recorder.clone()),
            protected_owner_uid: uid,
        };
        let authority = AuthorityServer::start(
            authority_deps,
            AuthorityIdentity {
                self_pid: std::process::id(),
                self_uid: uid,
            },
        )
        .expect("authority restarts from persisted state");
        let flag = Arc::new(AtomicBool::new(false));
        let thread_flag = Arc::clone(&flag);
        self.authority_shutdown = flag;
        self.authority_thread = Some(thread::spawn(move || authority.run_until(thread_flag)));
    }

    pub fn publisher_config_path(&self) -> PathBuf {
        self.dir.join("deployment.json")
    }

    pub fn write_config(&self, config: &DeploymentConfig) {
        let temporary = self.dir.join("deployment.json.tmp");
        fs::write(
            &temporary,
            serde_json::to_vec_pretty(config).expect("config json"),
        )
        .expect("write config");
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o644)).expect("config mode");
        fs::rename(&temporary, self.publisher_config_path()).expect("replace config");
    }

    pub fn authority_config_path(&self) -> PathBuf {
        self.dir.join("authority.json")
    }

    pub fn write_authority_config(&self, config: &AuthorityDeploymentConfig) {
        let temporary = self.dir.join("authority.json.tmp");
        fs::write(
            &temporary,
            serde_json::to_vec_pretty(config).expect("authority config json"),
        )
        .expect("write authority config");
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o644))
            .expect("authority config mode");
        fs::rename(&temporary, self.authority_config_path()).expect("replace authority config");
    }

    pub fn write_device_grants(&self, record: &DeviceGrantRecord) {
        write_protected_device_grants(&self.device_grants_path, current_uid(), record)
            .expect("write device grants");
    }

    pub fn remove_device_grants(&self) {
        remove_protected_device_grants(&self.device_grants_path, current_uid())
            .expect("remove device grants");
    }

    pub fn write_graph_bindings(&self, record: &GraphBindingRecord) {
        write_protected_graph_bindings(&self.graph_bindings_path, current_uid(), record)
            .expect("write graph bindings");
    }

    pub fn remove_graph_bindings(&self) {
        remove_protected_graph_bindings(&self.graph_bindings_path, current_uid())
            .expect("remove graph bindings");
    }

    pub fn write_catalog_copy(&self, snapshot: &CatalogSnapshot) {
        write_protected_catalog(&self.catalog_path, current_uid(), snapshot)
            .expect("write catalog copy");
    }

    pub fn connect(&self) -> OwnedFd {
        connect_seqpacket(&self.socket_path).expect("connect to publisher")
    }

    pub fn connect_authority(&self) -> OwnedFd {
        connect_seqpacket(&self.authority_socket_path).expect("connect to authority")
    }

    pub fn publish_standard_catalog(&self) -> CatalogSnapshot {
        self.submit_candidate(&standard_candidate(1))
            .expect("standard candidate accepted")
    }

    pub fn submit_candidate(&self, candidate: &Candidate) -> Result<CatalogSnapshot, ErrorMessage> {
        let connection = self.connect_authority();
        let request = CandidateRequest {
            id: OpaqueId::random().expect("request id"),
            candidate: candidate.clone(),
        };
        send_packet(connection.as_raw_fd(), &encode_candidate(&request)).expect("send candidate");
        match read_authority_message(connection.as_raw_fd(), WAIT) {
            AuthorityReply::Snapshot(snapshot) => Ok(snapshot),
            AuthorityReply::Error(error) => Err(error),
            AuthorityReply::Closed => panic!("authority closed candidate connection"),
            AuthorityReply::Timeout => panic!("authority candidate reply timed out"),
        }
    }

    pub fn await_publisher_catalog(&self, revision: u64) -> CatalogSnapshot {
        match self.recorder.wait_for(
            |event| {
                matches!(
                    event,
                    ObservedEvent::CatalogPublished(snapshot) if snapshot.revision == revision
                )
            },
            WAIT,
        ) {
            Some(ObservedEvent::CatalogPublished(snapshot)) => snapshot,
            other => panic!("publisher did not publish catalog revision {revision}: {other:?}"),
        }
    }

    pub fn await_catalog_lost(&self) -> CatalogLoss {
        match self
            .recorder
            .wait_for(|event| matches!(event, ObservedEvent::CatalogLost(_)), WAIT)
        {
            Some(ObservedEvent::CatalogLost(loss)) => loss,
            other => panic!("publisher did not report catalog loss: {other:?}"),
        }
    }

    pub fn pause_next_registration(&self) -> Arc<RegistrationPause> {
        let pause = RegistrationPause::new();
        *self
            .recorder
            .registration_pause
            .lock()
            .expect("registration pause lock") = Some(pause.clone());
        pause
    }

    pub fn pause_next_registration_commit(&self) -> Arc<RegistrationPause> {
        let pause = RegistrationPause::new();
        *self
            .recorder
            .registration_commit_pause
            .lock()
            .expect("registration commit pause lock") = Some(pause.clone());
        pause
    }

    fn stop_inner(&mut self) -> (Result<(), ServerError>, Result<(), AuthorityServerError>) {
        self.shutdown.store(true, Ordering::Relaxed);
        self.authority_shutdown.store(true, Ordering::Relaxed);
        let publisher_result = match self.publisher_thread.take() {
            Some(thread) => thread.join().expect("publisher thread panicked"),
            None => Ok(()),
        };
        let authority_result = match self.authority_thread.take() {
            Some(thread) => thread.join().expect("authority thread panicked"),
            None => Ok(()),
        };
        let _ = fs::remove_dir_all(&self.dir);
        (publisher_result, authority_result)
    }

    pub fn stop(mut self) -> (Result<(), ServerError>, Result<(), AuthorityServerError>) {
        self.stop_inner()
    }
}

impl Drop for TestDeployment {
    fn drop(&mut self) {
        if self.publisher_thread.is_some() || self.authority_thread.is_some() {
            let _ = self.stop_inner();
        }
    }
}

#[derive(Debug)]
pub enum AuthorityReply {
    Snapshot(CatalogSnapshot),
    Error(ErrorMessage),
    Closed,
    Timeout,
}

pub fn read_authority_message(fd: RawFd, timeout: Duration) -> AuthorityReply {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return AuthorityReply::Timeout;
        }
        let mut poll_entry = [libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        }];
        poll_fds(&mut poll_entry, remaining.as_millis().min(1000) as i32).expect("poll authority");
        match recv_packet_with_limit(fd, MAX_EXCHANGE_PACKET_BYTES).expect("receive authority") {
            RecvOutcome::WouldBlock => continue,
            RecvOutcome::Closed => return AuthorityReply::Closed,
            RecvOutcome::Packet(packet) => {
                assert!(packet.fds.is_empty(), "authority sent an unexpected fd");
                match parse_server_message(&packet.payload).expect("parse authority message") {
                    ServerMessage::Snapshot(message) => {
                        message.snapshot.validate().expect("valid snapshot");
                        return AuthorityReply::Snapshot(message.snapshot);
                    }
                    ServerMessage::Error(error) => return AuthorityReply::Error(error),
                }
            }
        }
    }
}

pub enum ClientEvent {
    Packet(Vec<u8>),
    Closed,
    Timeout,
}

pub fn send_watch(fd: RawFd, watch: &ParsedWatch) {
    send_packet(fd, &encode_watch(watch)).expect("send watch");
}

pub fn try_send_watch(fd: RawFd, watch: &ParsedWatch) -> std::io::Result<()> {
    send_packet(fd, &encode_watch(watch))
}

pub fn next_client_event(fd: RawFd, timeout: Duration) -> ClientEvent {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return ClientEvent::Timeout;
        }
        let mut poll_entry = [libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        }];
        poll_fds(&mut poll_entry, remaining.as_millis().min(1000) as i32).expect("poll");
        match recv_packet(fd) {
            Ok(RecvOutcome::WouldBlock) => continue,
            Ok(RecvOutcome::Closed) => return ClientEvent::Closed,
            Ok(RecvOutcome::Packet(packet)) => {
                assert!(packet.fds.is_empty(), "publisher sent an unexpected fd");
                return ClientEvent::Packet(packet.payload);
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                ) =>
            {
                return ClientEvent::Closed
            }
            Err(error) => panic!("receive: {error:?}"),
        }
    }
}

pub fn read_state(fd: RawFd, timeout: Duration) -> StatePacket {
    match next_client_event(fd, timeout) {
        ClientEvent::Packet(payload) => {
            luwe_audio_mic_gate::protocol::parse_state(&payload).expect("valid state packet")
        }
        ClientEvent::Closed => panic!("connection closed while waiting for a state packet"),
        ClientEvent::Timeout => panic!("timed out waiting for a state packet"),
    }
}

pub fn drain_until_closed_without_packet(fd: RawFd, timeout: Duration) {
    match next_client_event(fd, timeout) {
        ClientEvent::Closed => {}
        ClientEvent::Packet(packet) => {
            panic!("unexpected packet: {}", String::from_utf8_lossy(&packet))
        }
        ClientEvent::Timeout => panic!("connection stayed open without a packet"),
    }
}

pub fn drain_until_closed(fd: RawFd, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            panic!("connection did not close");
        }
        match next_client_event(fd, remaining) {
            ClientEvent::Closed => return,
            ClientEvent::Packet(_) => continue,
            ClientEvent::Timeout => panic!("connection did not close"),
        }
    }
}

pub fn raw_send_fd(fd: RawFd, payload: &[u8], attached: Option<RawFd>) {
    use std::mem::{size_of, zeroed};
    let mut iovec = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    let mut control = [0u8; 64];
    let mut header: libc::msghdr = unsafe { zeroed() };
    header.msg_iov = &mut iovec;
    header.msg_iovlen = 1;
    if let Some(descriptor) = attached {
        let space = unsafe { libc::CMSG_SPACE(size_of::<libc::c_int>() as u32) as usize };
        assert!(space <= control.len());
        header.msg_control = control.as_mut_ptr() as *mut libc::c_void;
        header.msg_controllen = space;
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&header);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<libc::c_int>() as u32) as usize;
            let data = libc::CMSG_DATA(cmsg);
            std::ptr::copy_nonoverlapping(
                &descriptor as *const libc::c_int as *const u8,
                data,
                size_of::<libc::c_int>(),
            );
        }
    }
    let sent = unsafe { libc::sendmsg(fd, &header, libc::MSG_NOSIGNAL) };
    assert!(
        sent >= 0,
        "sendmsg failed: {}",
        std::io::Error::last_os_error()
    );
}

pub fn fd_of(socket: &OwnedFd) -> RawFd {
    socket.as_raw_fd()
}

pub fn create_pipe() -> [RawFd; 2] {
    let mut descriptors = [0 as libc::c_int; 2];
    assert_eq!(
        unsafe { libc::pipe2(descriptors.as_mut_ptr(), libc::O_CLOEXEC) },
        0
    );
    descriptors
}

pub fn close_raw(fd: RawFd) {
    unsafe {
        libc::close(fd);
    }
}

pub fn pipe_inode(fd: RawFd) -> u64 {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::fstat(fd, &mut stat) }, 0);
    stat.st_ino as u64
}

pub fn open_descriptors_for_pipe(inode: u64) -> usize {
    let target = format!("pipe:[{inode}]");
    let mut count = 0;
    for entry in fs::read_dir("/proc/self/fd")
        .expect("read fd table")
        .flatten()
    {
        if let Ok(link) = fs::read_link(entry.path()) {
            if link.to_string_lossy() == target {
                count += 1;
            }
        }
    }
    count
}

pub fn watcher_binary() -> PathBuf {
    let binary = std::env::var_os("CARGO_BIN_EXE_luwe-audio-mic-gate-watch")
        .map(PathBuf::from)
        .expect("cargo sets CARGO_BIN_EXE for integration tests");
    assert!(binary.is_file(), "watcher binary is missing: {binary:?}");
    binary
}

pub fn spawn_watcher(deployment: &TestDeployment, watch: &ParsedWatch) -> Child {
    spawn_watcher_after_delay(deployment, watch, "0.2")
}

pub fn spawn_watcher_after_delay(
    deployment: &TestDeployment,
    watch: &ParsedWatch,
    delay_seconds: &str,
) -> Child {
    let watcher = watcher_binary();
    Command::new("sh")
        .args(["-c", &format!("sleep {delay_seconds}; exec \"$@\""), "sh"])
        .arg(&watcher)
        .args([
            "--socket",
            deployment.socket_path.to_str().expect("socket path"),
            "--card-id",
            &watch.card.id.to_hex(),
            "--card-generation",
            &watch.card.generation.to_hex(),
            "--endpoint-id",
            &watch.endpoint.id.to_hex(),
            "--endpoint-generation",
            &watch.endpoint.generation.to_hex(),
            "--source",
            &watch.source.to_hex(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn watcher")
}

pub fn read_watcher_state(child: &mut Child, timeout: Duration) -> StatePacket {
    let stdout = child.stdout.take().expect("watcher stdout");
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        if reader.read_line(&mut line).is_ok() && !line.is_empty() {
            let _ = sender.send(line);
        }
    });
    let line = receiver
        .recv_timeout(timeout)
        .expect("watcher did not print a state packet");
    let value: serde_json::Value = serde_json::from_str(line.trim()).expect("watcher line json");
    let packet = value.get("packet").expect("packet field");
    luwe_audio_mic_gate::protocol::parse_state(&serde_json::to_vec(packet).expect("packet json"))
        .expect("valid state packet")
}

pub const WAIT: Duration = Duration::from_secs(3);

struct TestPublisherConfigSource {
    path: PathBuf,
}

impl ConfigSource for TestPublisherConfigSource {
    fn load(&mut self) -> Result<DeploymentConfig, ConfigError> {
        let bytes = fs::read(&self.path).map_err(|error| ConfigError::Io(error.to_string()))?;
        serde_json::from_slice(&bytes).map_err(|error| ConfigError::Json(error.to_string()))
    }

    fn watch_path(&self) -> Option<&Path> {
        Some(&self.path)
    }
}

struct TestAuthorityConfigSource {
    path: PathBuf,
}

impl AuthorityConfigSource for TestAuthorityConfigSource {
    fn load(&mut self) -> Result<AuthorityDeploymentConfig, ConfigError> {
        let bytes = fs::read(&self.path).map_err(|error| ConfigError::Io(error.to_string()))?;
        serde_json::from_slice(&bytes).map_err(|error| ConfigError::Json(error.to_string()))
    }

    fn watch_path(&self) -> Option<&Path> {
        Some(&self.path)
    }
}
