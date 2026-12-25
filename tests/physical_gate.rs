mod common;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use luwe_audiod::adapters::{FixtureBackend, GraphSnapshot, RawGraphLink, RawGraphNode};
use luwe_audiod::audio::AudioAuthority;
use luwe_audiod::identity::{Clock, ManualClock, TrustedUidRoleIssuer};
use luwe_audiod::model::{
    AudioCard, BindingMode, CaptureEndpoint, HardwareLevel, PlaybackEndpoint, StreamCategory,
};
use luwe_audiod::physical_gate::{
    read_protected_bytes, read_protected_bytes_for_writer, Candidate, CandidateCard,
    CandidateHardwareEndpoint, CandidateSoftwareEndpoint, CandidateUpstreamInput,
    CatalogEndpointKind, CatalogSnapshot, DeviceGrantsRecord, FileRecordSource, GateError,
    GateState, GateSubscriptionHandle, GateTarget, GateTransport, GraphBindingsRecord,
    PhysicalGateApplicability, PhysicalGateConfig, PhysicalGateRuntime, ProtectedRecordSource,
    SequenceIdGenerator, StatePacket, SystemManagerProbe, UnitInstance, WIREPLUMBER_UNIT,
};
use luwe_audiod::protocol::{ProtocolError, Ref, ERR_AUTHORITY_UNAVAILABLE, ERR_NOT_AUTHORIZED};
use serde_json::{json, Value as Json};

const GROUP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const REGISTRAR_GEN: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const PUBLISHER_GEN: &str = "cccccccccccccccccccccccccccccccc";
const AUTHORITY_GEN: &str = "dddddddddddddddddddddddddddddddd";
const AUDIOD_GEN: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
const GRANT: &str = "11111111111111111111111111111111";
const DEVICE: &str = "22222222222222222222222222222222";
const ACTUAL_MIC: &str = "33333333333333333333333333333333";
const SOURCE: &str = "44444444444444444444444444444444";
const ACTUAL_LINE: &str = "55555555555555555555555555555555";
const ACTUAL_MIC2: &str = "66666666666666666666666666666666";
const SOURCE2: &str = "77777777777777777777777777777777";
const RAW_CARD_ID: &str = "c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0";
const RAW_MIC_ID: &str = "e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1";
const RAW_LINE_ID: &str = "e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2";
const RAW_SOFTWARE_ID: &str = "e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3";
const RAW_MIC2_ID: &str = "e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4";
const RAW_SOFTWARE_B_ID: &str = "e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5";
const RAW_PLAYBACK_ID: &str = "f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1";

const AUTHORITY_UNIT: &str = "luwe-audio-grant-authority.service";
const AUDIOD_UNIT: &str = "luwe-audiod.service";
const PUBLISHER_UNIT: &str = "luwe-audio-mic-gate.service";

fn raw_card_ref() -> Ref {
    Ref::new("audio_card", RAW_CARD_ID, RAW_CARD_ID)
}

fn raw_mic_ref() -> Ref {
    Ref::new("capture_endpoint", RAW_MIC_ID, RAW_MIC_ID)
}

fn raw_line_ref() -> Ref {
    Ref::new("capture_endpoint", RAW_LINE_ID, RAW_LINE_ID)
}

fn raw_software_ref() -> Ref {
    Ref::new("capture_endpoint", RAW_SOFTWARE_ID, RAW_SOFTWARE_ID)
}

fn raw_mic2_ref() -> Ref {
    Ref::new("capture_endpoint", RAW_MIC2_ID, RAW_MIC2_ID)
}

fn raw_software_b_ref() -> Ref {
    Ref::new("capture_endpoint", RAW_SOFTWARE_B_ID, RAW_SOFTWARE_B_ID)
}

fn raw_playback_ref() -> Ref {
    Ref::new("playback_endpoint", RAW_PLAYBACK_ID, RAW_PLAYBACK_ID)
}

fn base_device_grants() -> DeviceGrantsRecord {
    DeviceGrantsRecord::from_bytes(
        &serde_json::to_vec(&json!({
            "v": 1,
            "grants": [{
                "grant": GRANT,
                "device_instance": DEVICE,
                "inputs": [
                    {
                        "actual_input": ACTUAL_MIC,
                        "capability": "microphone",
                        "source": SOURCE
                    },
                    {
                        "actual_input": ACTUAL_LINE,
                        "capability": "non_microphone_capture",
                        "source": null
                    }
                ]
            }]
        }))
        .unwrap(),
    )
    .unwrap()
}

fn base_bindings() -> GraphBindingsRecord {
    GraphBindingsRecord::from_bytes(
        &serde_json::to_vec(&json!({
            "v": 1,
            "group_generation": GROUP,
            "registrar_generation": REGISTRAR_GEN,
            "cards": [{
                "serial": 100,
                "grant": GRANT,
                "device_instance": DEVICE,
                "binding_generation": "b1000000000000000000000000000000"
            }],
            "inputs": [
                {
                    "serial": 201,
                    "card_serial": 100,
                    "actual_input": ACTUAL_MIC,
                    "binding_generation": "b2010000000000000000000000000000"
                },
                {
                    "serial": 202,
                    "card_serial": 100,
                    "actual_input": ACTUAL_LINE,
                    "binding_generation": "b2020000000000000000000000000000"
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap()
}

fn raw_graph(with_mic: bool, with_software: bool) -> GraphSnapshot {
    let card = raw_card_ref();
    let mut endpoints = vec![CaptureEndpoint {
        reference: raw_line_ref(),
        name: "Line In".into(),
        card: Some(card.clone()),
        profile: None,
        port: None,
        control_ref: None,
        hardware_level: Some(HardwareLevel {
            percent: 40,
            muted: false,
        }),
        scope: Some("system".into()),
        is_available: true,
        policy_blocked: false,
        physical_blocked: None,
        is_capture_allowed: false,
        physical_gate_applicability: None,
        raw_serial: Some(202),
        raw_node_id: Some(22),
    }];
    let mut nodes = vec![RawGraphNode {
        node_id: 22,
        media_class: "Audio/Source".into(),
        device_id: Some(10),
        serial: Some(202),
        input_ports: 0,
        output_ports: 0,
        self_generated: false,
    }];
    let mut links = Vec::new();
    if with_mic {
        endpoints.push(CaptureEndpoint {
            reference: raw_mic_ref(),
            name: "Internal Mic".into(),
            card: Some(card.clone()),
            profile: None,
            port: None,
            control_ref: None,
            hardware_level: Some(HardwareLevel {
                percent: 50,
                muted: false,
            }),
            scope: Some("system".into()),
            is_available: true,
            policy_blocked: false,
            physical_blocked: None,
            is_capture_allowed: false,
            physical_gate_applicability: None,
            raw_serial: Some(201),
            raw_node_id: Some(21),
        });
        nodes.push(RawGraphNode {
            node_id: 21,
            media_class: "Audio/Source".into(),
            device_id: Some(10),
            serial: Some(201),
            input_ports: 0,
            output_ports: 0,
            self_generated: false,
        });
    }
    if with_software {
        let input_ports = if with_mic { 2 } else { 1 };
        nodes.push(RawGraphNode {
            node_id: 23,
            media_class: "Audio/Source/Virtual".into(),
            device_id: None,
            serial: Some(203),
            input_ports,
            output_ports: 0,
            self_generated: false,
        });
        endpoints.push(CaptureEndpoint {
            reference: raw_software_ref(),
            name: "Software Capture".into(),
            card: None,
            profile: None,
            port: None,
            control_ref: None,
            hardware_level: None,
            scope: Some("system".into()),
            is_available: true,
            policy_blocked: false,
            physical_blocked: None,
            is_capture_allowed: false,
            physical_gate_applicability: None,
            raw_serial: Some(203),
            raw_node_id: Some(23),
        });
        if with_mic {
            links.push(RawGraphLink {
                output_node_id: 21,
                output_port_id: 0,
                input_node_id: 23,
                input_port_id: 0,
            });
            links.push(RawGraphLink {
                output_node_id: 22,
                output_port_id: 0,
                input_node_id: 23,
                input_port_id: 1,
            });
        } else {
            links.push(RawGraphLink {
                output_node_id: 22,
                output_port_id: 0,
                input_node_id: 23,
                input_port_id: 0,
            });
        }
    }
    GraphSnapshot {
        cards: vec![AudioCard {
            reference: card,
            name: "Test Card".into(),
            active_profile: None,
            hardware_generation: RAW_CARD_ID.into(),
            raw_serial: Some(100),
        }],
        profiles: Vec::new(),
        ports: Vec::new(),
        playback_endpoints: Vec::new(),
        capture_endpoints: endpoints,
        monitor_endpoints: Vec::new(),
        hardware_controls: Vec::new(),
        provenance: Vec::new(),
        raw_nodes: nodes,
        raw_links: links,
        raw_enumeration_complete: true,
    }
}

fn device_grants_two_mics() -> DeviceGrantsRecord {
    DeviceGrantsRecord::from_bytes(
        &serde_json::to_vec(&json!({
            "v": 1,
            "grants": [{
                "grant": GRANT,
                "device_instance": DEVICE,
                "inputs": [
                    {"actual_input": ACTUAL_MIC, "capability": "microphone", "source": SOURCE},
                    {"actual_input": ACTUAL_MIC2, "capability": "microphone", "source": SOURCE2}
                ]
            }]
        }))
        .unwrap(),
    )
    .unwrap()
}

fn bindings_two_mics() -> GraphBindingsRecord {
    GraphBindingsRecord::from_bytes(
        &serde_json::to_vec(&json!({
            "v": 1,
            "group_generation": GROUP,
            "registrar_generation": REGISTRAR_GEN,
            "cards": [{
                "serial": 100,
                "grant": GRANT,
                "device_instance": DEVICE,
                "binding_generation": "b1000000000000000000000000000000"
            }],
            "inputs": [
                {
                    "serial": 201,
                    "card_serial": 100,
                    "actual_input": ACTUAL_MIC,
                    "binding_generation": "b2010000000000000000000000000000"
                },
                {
                    "serial": 204,
                    "card_serial": 100,
                    "actual_input": ACTUAL_MIC2,
                    "binding_generation": "b2040000000000000000000000000000"
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap()
}

fn raw_graph_two_mics() -> GraphSnapshot {
    let card = raw_card_ref();
    let capture = vec![
        CaptureEndpoint {
            reference: raw_mic_ref(),
            name: "Mic One".into(),
            card: Some(card.clone()),
            profile: None,
            port: None,
            control_ref: None,
            hardware_level: Some(HardwareLevel {
                percent: 50,
                muted: false,
            }),
            scope: Some("system".into()),
            is_available: true,
            policy_blocked: false,
            physical_blocked: None,
            is_capture_allowed: false,
            physical_gate_applicability: None,
            raw_serial: Some(201),
            raw_node_id: Some(21),
        },
        CaptureEndpoint {
            reference: raw_mic2_ref(),
            name: "Mic Two".into(),
            card: Some(card.clone()),
            profile: None,
            port: None,
            control_ref: None,
            hardware_level: Some(HardwareLevel {
                percent: 60,
                muted: false,
            }),
            scope: Some("system".into()),
            is_available: true,
            policy_blocked: false,
            physical_blocked: None,
            is_capture_allowed: false,
            physical_gate_applicability: None,
            raw_serial: Some(204),
            raw_node_id: Some(24),
        },
        CaptureEndpoint {
            reference: raw_software_ref(),
            name: "Software Capture".into(),
            card: None,
            profile: None,
            port: None,
            control_ref: None,
            hardware_level: None,
            scope: Some("system".into()),
            is_available: true,
            policy_blocked: false,
            physical_blocked: None,
            is_capture_allowed: false,
            physical_gate_applicability: None,
            raw_serial: Some(203),
            raw_node_id: Some(23),
        },
    ];
    let nodes = vec![
        RawGraphNode {
            node_id: 21,
            media_class: "Audio/Source".into(),
            device_id: Some(10),
            serial: Some(201),
            input_ports: 0,
            output_ports: 0,
            self_generated: false,
        },
        RawGraphNode {
            node_id: 24,
            media_class: "Audio/Source".into(),
            device_id: Some(10),
            serial: Some(204),
            input_ports: 0,
            output_ports: 0,
            self_generated: false,
        },
        RawGraphNode {
            node_id: 23,
            media_class: "Audio/Source/Virtual".into(),
            device_id: None,
            serial: Some(203),
            input_ports: 2,
            output_ports: 0,
            self_generated: false,
        },
    ];
    let links = vec![
        RawGraphLink {
            output_node_id: 21,
            output_port_id: 0,
            input_node_id: 23,
            input_port_id: 0,
        },
        RawGraphLink {
            output_node_id: 24,
            output_port_id: 0,
            input_node_id: 23,
            input_port_id: 1,
        },
    ];
    GraphSnapshot {
        cards: vec![AudioCard {
            reference: card,
            name: "Test Card".into(),
            active_profile: None,
            hardware_generation: RAW_CARD_ID.into(),
            raw_serial: Some(100),
        }],
        profiles: Vec::new(),
        ports: Vec::new(),
        playback_endpoints: Vec::new(),
        capture_endpoints: capture,
        monitor_endpoints: Vec::new(),
        hardware_controls: Vec::new(),
        provenance: Vec::new(),
        raw_nodes: nodes,
        raw_links: links,
        raw_enumeration_complete: true,
    }
}

fn add_self_generated_software(graph: &mut GraphSnapshot) {
    graph.capture_endpoints.push(CaptureEndpoint {
        reference: raw_software_b_ref(),
        name: "Self Generated Capture".into(),
        card: None,
        profile: None,
        port: None,
        control_ref: None,
        hardware_level: None,
        scope: Some("system".into()),
        is_available: true,
        policy_blocked: false,
        physical_blocked: None,
        is_capture_allowed: false,
        physical_gate_applicability: None,
        raw_serial: Some(205),
        raw_node_id: Some(25),
    });
    graph.raw_nodes.push(RawGraphNode {
        node_id: 25,
        media_class: "Audio/Source/Virtual".into(),
        device_id: None,
        serial: Some(205),
        input_ports: 0,
        output_ports: 0,
        self_generated: true,
    });
}

fn raw_graph_with_self_generated_software() -> GraphSnapshot {
    let mut graph = raw_graph(false, false);
    add_self_generated_software(&mut graph);
    graph
}

fn raw_graph_with_playback() -> GraphSnapshot {
    let mut graph = raw_graph(true, false);
    let card = raw_card_ref();
    graph.playback_endpoints.push(PlaybackEndpoint {
        reference: raw_playback_ref(),
        name: "Test Playback".into(),
        card: Some(card),
        profile: None,
        port: None,
        control_ref: None,
        hardware_level: None,
        scope: Some("system".into()),
        is_available: true,
    });
    graph
}

fn physical_config() -> PhysicalGateConfig {
    let authority = json!({
        "socket": {"path": "/run/luwe-gate/authority.sock", "group": "luwe-audio"},
        "authority": {"unit": AUTHORITY_UNIT, "uid": 1201},
        "audiod": {"unit": AUDIOD_UNIT, "uid": 1202},
        "publisher": {"unit": PUBLISHER_UNIT, "uid": 1203},
        "grants_path": "/run/luwe-gate/catalog.json",
        "device_grants_path": "/run/luwe-gate/device-grants.json",
        "graph_bindings_path": "/run/luwe-gate/graph-bindings.json"
    });
    let gate = json!({
        "socket": {"path": "/run/luwe-gate/gate.sock", "group": "luwe-audio"},
        "authority": {"unit": PUBLISHER_UNIT},
        "publisher": {"uid": 1203},
        "consumer": {"unit": AUDIOD_UNIT, "uid": 1202},
        "catalog": {
            "socket": {"path": "/run/luwe-gate/authority.sock", "group": "luwe-audio"},
            "authority": {"unit": AUTHORITY_UNIT, "uid": 1201}
        },
        "max_age_ns": 1_000_000_000u64,
        "refresh_ns": 100_000_000u64,
        "grants_path": "/run/luwe-gate/catalog.json",
        "sources": [{"source": SOURCE, "gates": [{"gate": "test"}]}]
    });
    PhysicalGateConfig::from_bytes(
        serde_json::to_vec(&authority).unwrap().as_slice(),
        serde_json::to_vec(&gate).unwrap().as_slice(),
    )
    .expect("valid protected physical gate config")
}

struct FakeProbe {
    units: Mutex<BTreeMap<String, UnitInstance>>,
}

impl FakeProbe {
    fn new() -> Self {
        let mut units = BTreeMap::new();
        for (unit, generation, pid) in [
            (AUTHORITY_UNIT, AUTHORITY_GEN, 1001),
            (AUDIOD_UNIT, AUDIOD_GEN, 1002),
            (PUBLISHER_UNIT, PUBLISHER_GEN, 1003),
            (WIREPLUMBER_UNIT, REGISTRAR_GEN, 1004),
        ] {
            units.insert(
                unit.to_string(),
                UnitInstance {
                    unit: unit.to_string(),
                    active: true,
                    invocation_id: Some(generation.to_string()),
                    main_pid: Some(pid),
                },
            );
        }
        Self {
            units: Mutex::new(units),
        }
    }

    fn set_generation(&self, unit: &str, generation: &str) {
        let mut units = self.units.lock().unwrap();
        if let Some(instance) = units.get_mut(unit) {
            instance.invocation_id = Some(generation.to_string());
        }
    }

    fn set_unavailable(&self, unit: &str) {
        self.units.lock().unwrap().remove(unit);
    }
}

impl SystemManagerProbe for FakeProbe {
    fn unit_instance(&self, unit: &str) -> Result<UnitInstance, GateError> {
        self.units
            .lock()
            .unwrap()
            .get(unit)
            .cloned()
            .ok_or_else(|| GateError::unavailable(format!("unit {unit} is unknown")))
    }
}

struct FakeRecords {
    state: Mutex<FakeRecordsState>,
}

struct FakeRecordsState {
    device: Result<DeviceGrantsRecord, GateError>,
    bindings: Result<GraphBindingsRecord, GateError>,
    catalog: Result<CatalogSnapshot, GateError>,
}

impl FakeRecords {
    fn new() -> Self {
        Self {
            state: Mutex::new(FakeRecordsState {
                device: Ok(base_device_grants()),
                bindings: Ok(base_bindings()),
                catalog: Err(GateError::unavailable("no current catalog")),
            }),
        }
    }

    fn set_bindings(&self, bindings: Result<GraphBindingsRecord, GateError>) {
        self.state.lock().unwrap().bindings = bindings;
    }

    fn set_device(&self, device: Result<DeviceGrantsRecord, GateError>) {
        self.state.lock().unwrap().device = device;
    }

    fn set_catalog(&self, catalog: CatalogSnapshot) {
        self.state.lock().unwrap().catalog = Ok(catalog);
    }
}

impl ProtectedRecordSource for FakeRecords {
    fn device_grants(&self) -> Result<DeviceGrantsRecord, GateError> {
        self.state.lock().unwrap().device.clone()
    }

    fn graph_bindings(&self) -> Result<GraphBindingsRecord, GateError> {
        self.state.lock().unwrap().bindings.clone()
    }

    fn catalog_snapshot(&self) -> Result<CatalogSnapshot, GateError> {
        self.state.lock().unwrap().catalog.clone()
    }
}

struct FakeGateState {
    target: GateTarget,
    publisher_generation: String,
    watch: Option<GateTarget>,
    packets: VecDeque<Result<Option<StatePacket>, GateError>>,
}

struct FakeGateHandle {
    state: Arc<Mutex<FakeGateState>>,
}

impl GateSubscriptionHandle for FakeGateHandle {
    fn publisher_generation(&self) -> Option<String> {
        Some(self.state.lock().unwrap().publisher_generation.clone())
    }

    fn send_watch(&mut self, target: &GateTarget) -> Result<(), GateError> {
        let mut state = self.state.lock().unwrap();
        if target != &state.target {
            return Err(GateError::invalid("watch target mismatch"));
        }
        state.watch = Some(target.clone());
        Ok(())
    }

    fn poll_state(&mut self, _timeout: Duration) -> Result<Option<StatePacket>, GateError> {
        let mut state = self.state.lock().unwrap();
        match state.packets.pop_front() {
            Some(Ok(packet)) => Ok(packet),
            Some(Err(error)) => Err(error),
            None => Ok(None),
        }
    }
}

struct FakeTransportState {
    exchange_calls: Vec<Json>,
    next_error: Option<GateError>,
    snapshot_override: Option<CatalogSnapshot>,
    after_submit: Option<Arc<dyn Fn() + Send + Sync>>,
    card_refs: BTreeMap<String, Ref>,
    endpoint_refs: BTreeMap<String, Ref>,
    next_ref: u64,
    next_revision: u64,
    gates: BTreeMap<String, Arc<Mutex<FakeGateState>>>,
}

struct FakeTransport {
    records: Arc<FakeRecords>,
    state: Mutex<FakeTransportState>,
}

impl FakeTransport {
    fn new(records: Arc<FakeRecords>) -> Self {
        Self {
            records,
            state: Mutex::new(FakeTransportState {
                exchange_calls: Vec::new(),
                next_error: None,
                snapshot_override: None,
                after_submit: None,
                card_refs: BTreeMap::new(),
                endpoint_refs: BTreeMap::new(),
                next_ref: 1,
                next_revision: 0,
                gates: BTreeMap::new(),
            }),
        }
    }

    fn exchange_calls(&self) -> usize {
        self.state.lock().unwrap().exchange_calls.len()
    }

    fn set_next_error(&self, error: GateError) {
        self.state.lock().unwrap().next_error = Some(error);
    }

    fn override_snapshot(&self, snapshot: CatalogSnapshot) {
        self.state.lock().unwrap().snapshot_override = Some(snapshot);
    }

    fn after_submit(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        self.state.lock().unwrap().after_submit = Some(hook);
    }

    fn gate(&self, endpoint_id: &str) -> Arc<Mutex<FakeGateState>> {
        self.state
            .lock()
            .unwrap()
            .gates
            .get(endpoint_id)
            .cloned()
            .unwrap_or_else(|| panic!("gate subscription {endpoint_id}"))
    }

    fn gate_count(&self) -> usize {
        self.state.lock().unwrap().gates.len()
    }

    fn push_packet(&self, endpoint_id: &str, state: GateState, sequence: u64, observed_at_ns: u64) {
        let gate = self.gate(endpoint_id);
        let mut gate = gate.lock().unwrap();
        let target = gate.target.clone();
        let publisher_generation = gate.publisher_generation.clone();
        gate.packets.push_back(Ok(Some(StatePacket {
            card: target.card,
            endpoint: target.endpoint,
            source: target.source,
            publisher_generation,
            sequence,
            observed_at_ns,
            state,
        })));
    }
}

impl GateTransport for FakeTransport {
    fn submit_candidate(
        &self,
        request: &[u8],
        expected_id: &str,
        expected_group: &str,
        expected_graph_revision: u64,
    ) -> Result<CatalogSnapshot, GateError> {
        let value: Json = serde_json::from_slice(request)
            .map_err(|_| GateError::invalid("candidate is not JSON"))?;
        let mut state = self.state.lock().unwrap();
        state.exchange_calls.push(value.clone());
        if let Some(error) = state.next_error.take() {
            return Err(error);
        }
        assert_eq!(value["id"], expected_id);
        assert_eq!(value["group_generation"], expected_group);
        assert_eq!(value["graph_revision"], expected_graph_revision);
        let group = expected_group.to_string();
        let graph_revision = expected_graph_revision;
        let mut cards = Vec::new();
        let mut card_key_to_ref: BTreeMap<String, Ref> = BTreeMap::new();
        let device = self.records.device_grants()?;
        let bindings = self.records.graph_bindings()?;
        for raw_card in value["cards"].as_array().cloned().unwrap_or_default() {
            let graph_card = raw_card["graph_card"].clone();
            let key = graph_card.to_string();
            let grant = raw_card["grant"].as_str().unwrap().to_string();
            let binding = bindings
                .cards
                .iter()
                .find(|binding| binding.grant == grant)
                .ok_or_else(|| GateError::new("not_authorized", "unknown card grant"))?;
            let map_key = format!("{key}:{grant}:{}", binding.binding_generation);
            let card_ref = if let Some(existing) = state.card_refs.get(&map_key) {
                existing.clone()
            } else {
                let value = state.next_ref;
                state.next_ref += 1;
                let reference = Ref::new(
                    "audio_card",
                    &format!("{value:032x}"),
                    &format!("{:032x}", value + 0x1000),
                );
                state.card_refs.insert(map_key, reference.clone());
                reference
            };
            card_key_to_ref.insert(key, card_ref.clone());
            cards.push(luwe_audiod::physical_gate::CatalogCard {
                card_ref,
                graph_card: serde_json::from_value(graph_card).unwrap(),
                grant,
            });
        }
        let mut hardware = Vec::new();
        let mut hardware_by_actual: BTreeMap<String, (Option<String>, Ref)> = BTreeMap::new();
        for raw_endpoint in value["hardware_endpoints"]
            .as_array()
            .cloned()
            .unwrap_or_default()
        {
            let graph_endpoint = raw_endpoint["graph_endpoint"].clone();
            let key = graph_endpoint.to_string();
            let graph_card = raw_endpoint["graph_card"].clone();
            let card_ref = card_key_to_ref
                .get(&graph_card.to_string())
                .cloned()
                .ok_or_else(|| GateError::new("not_authorized", "unknown card"))?;
            let card = cards
                .iter()
                .find(|card| card.card_ref == card_ref)
                .ok_or_else(|| GateError::new("not_authorized", "unknown card grant"))?;
            let grant = device
                .grant(&card.grant)
                .ok_or_else(|| GateError::new("not_authorized", "unknown device grant"))?;
            let actual_input = raw_endpoint["actual_input"].as_str().unwrap();
            let input = grant
                .input(actual_input)
                .ok_or_else(|| GateError::new("not_authorized", "unknown actual input"))?;
            let card_binding = bindings
                .cards
                .iter()
                .find(|binding| binding.grant == card.grant)
                .ok_or_else(|| GateError::new("not_authorized", "unknown card binding"))?;
            let input_binding = bindings
                .inputs
                .iter()
                .find(|binding| {
                    binding.actual_input == actual_input
                        && binding.card_serial == card_binding.serial
                })
                .ok_or_else(|| GateError::new("not_authorized", "unknown input binding"))?;
            let map_key = format!(
                "{key}:{}:{}",
                card_binding.binding_generation, input_binding.binding_generation
            );
            let kind = match input.capability {
                luwe_audiod::physical_gate::DeviceCapability::Microphone => {
                    CatalogEndpointKind::HardwareMicrophone
                }
                luwe_audiod::physical_gate::DeviceCapability::NonMicrophoneCapture => {
                    CatalogEndpointKind::HardwareNonMicrophone
                }
            };
            let endpoint_ref = if let Some(existing) = state.endpoint_refs.get(&map_key) {
                existing.clone()
            } else {
                let value = state.next_ref;
                state.next_ref += 1;
                let reference = Ref::new(
                    "capture_endpoint",
                    &format!("{value:032x}"),
                    &format!("{:032x}", value + 0x2000),
                );
                state.endpoint_refs.insert(map_key, reference.clone());
                reference
            };
            hardware_by_actual.insert(
                actual_input.to_string(),
                (input.source.clone(), endpoint_ref.clone()),
            );
            hardware.push(luwe_audiod::physical_gate::CatalogEndpoint {
                endpoint_ref,
                graph_endpoint: serde_json::from_value(graph_endpoint).unwrap(),
                kind,
                card_ref: Some(card_ref),
                graph_card: Some(serde_json::from_value(graph_card).unwrap()),
                source: input.source.clone(),
                upstream_microphones: Vec::new(),
            });
        }
        let mut software = Vec::new();
        for raw_endpoint in value["software_endpoints"]
            .as_array()
            .cloned()
            .unwrap_or_default()
        {
            let graph_endpoint = raw_endpoint["graph_endpoint"].clone();
            let key = graph_endpoint.to_string();
            let endpoint_ref: Ref =
                serde_json::from_value(raw_endpoint["endpoint_ref"].clone()).unwrap();
            let mut upstream = Vec::new();
            for raw_input in raw_endpoint["upstream_inputs"]
                .as_array()
                .cloned()
                .unwrap_or_default()
            {
                let actual = raw_input["actual_input"].as_str().unwrap();
                let source = raw_input["source"].as_str().map(str::to_string);
                let (proven, reference) = hardware_by_actual
                    .get(actual)
                    .ok_or_else(|| GateError::new("not_authorized", "unknown upstream input"))?;
                if *proven != source {
                    return Err(GateError::new("not_authorized", "upstream source mismatch"));
                }
                if source.is_some() && !upstream.contains(reference) {
                    upstream.push(reference.clone());
                }
            }
            state.endpoint_refs.insert(key, endpoint_ref.clone());
            software.push(luwe_audiod::physical_gate::CatalogEndpoint {
                endpoint_ref,
                graph_endpoint: serde_json::from_value(graph_endpoint).unwrap(),
                kind: CatalogEndpointKind::Software,
                card_ref: None,
                graph_card: None,
                source: None,
                upstream_microphones: upstream,
            });
        }
        state.next_revision += 1;
        let snapshot = CatalogSnapshot {
            group_generation: group,
            graph_revision,
            revision: state.next_revision,
            cards,
            endpoints: hardware.into_iter().chain(software).collect(),
        };
        let snapshot = if let Some(override_snapshot) = state.snapshot_override.take() {
            override_snapshot
        } else {
            snapshot
        };
        self.records.set_catalog(snapshot.clone());
        if let Some(hook) = state.after_submit.take() {
            drop(state);
            hook();
            return Ok(snapshot);
        }
        Ok(snapshot)
    }

    fn open_gate(&self, target: &GateTarget) -> Result<Box<dyn GateSubscriptionHandle>, GateError> {
        let mut state = self.state.lock().unwrap();
        let gate = state
            .gates
            .entry(target.endpoint.id.clone())
            .or_insert_with(|| {
                Arc::new(Mutex::new(FakeGateState {
                    target: target.clone(),
                    publisher_generation: PUBLISHER_GEN.to_string(),
                    watch: None,
                    packets: VecDeque::new(),
                }))
            })
            .clone();
        Ok(Box::new(FakeGateHandle { state: gate }))
    }
}

struct TestWorld {
    harness: Harness,
    runtime: Arc<PhysicalGateRuntime>,
    transport: Arc<FakeTransport>,
    records: Arc<FakeRecords>,
    probe: Arc<FakeProbe>,
    clock: Arc<ManualClock>,
}

impl TestWorld {
    fn new(raw: GraphSnapshot) -> Self {
        Self::new_with_initial(raw.clone(), raw)
    }

    fn new_with_initial(raw: GraphSnapshot, initial: GraphSnapshot) -> Self {
        let clock = Arc::new(ManualClock::new(1_000_000_000));
        let probe = Arc::new(FakeProbe::new());
        let records = Arc::new(FakeRecords::new());
        let transport = Arc::new(FakeTransport::new(records.clone()));
        let runtime = Arc::new(PhysicalGateRuntime::new(
            physical_config(),
            probe.clone(),
            records.clone(),
            transport.clone(),
            clock.clone(),
            Arc::new(SequenceIdGenerator::default()),
        ));
        let backend = Arc::new(FixtureBackend::new(raw.clone()));
        let liveness = Arc::new(TestLiveness::default());
        let mut trusted = BTreeSet::new();
        trusted.insert(0);
        let authority = Arc::new(AudioAuthority::new(
            backend.clone(),
            clock.clone(),
            liveness.clone(),
            initial,
            true,
            Arc::new(TrustedUidRoleIssuer::new(trusted.iter().copied())),
        ));
        authority.install_physical_gate(runtime.clone());
        let harness = Harness {
            authority,
            backend,
            clock: clock.clone(),
            liveness,
            graph: raw,
            trusted_role_uids: trusted,
        };
        Self {
            harness,
            runtime,
            transport,
            records,
            probe,
            clock,
        }
    }

    fn admit(&self, raw: &GraphSnapshot) -> bool {
        self.harness
            .authority
            .admit_physical_gate_with_raw(raw, GROUP)
    }

    fn capture_by_name(&self, name: &str) -> Ref {
        let (_, capture, _) = self.harness.authority.endpoints();
        capture
            .into_iter()
            .find(|endpoint| endpoint.name == name)
            .map(|endpoint| endpoint.reference)
            .unwrap_or_else(|| panic!("capture endpoint {name}"))
    }
}

fn expect_error<T: std::fmt::Debug>(result: Result<T, ProtocolError>, code: &str) {
    match result {
        Ok(value) => panic!("expected {code}, got {value:?}"),
        Err(error) => assert_eq!(error.code, code, "unexpected error: {error:?}"),
    }
}

fn candidate_validate_error(candidate: &Candidate) -> GateError {
    candidate
        .validate()
        .expect_err("candidate must be rejected")
}

#[test]
fn catalog_snapshot_rejects_missing_fields_and_kind_conflicts() {
    let valid = json!({
        "group_generation": GROUP,
        "graph_revision": 1,
        "revision": 1,
        "cards": [{
            "card_ref": {
                "kind": "audio_card",
                "id": "01010101010101010101010101010101",
                "generation": "02020202020202020202020202020202"
            },
            "graph_card": {"group_generation": GROUP, "instance": "03030303030303030303030303030303"},
            "grant": GRANT
        }],
        "endpoints": [
            {
                "endpoint_ref": {
                    "kind": "capture_endpoint",
                    "id": "04040404040404040404040404040404",
                    "generation": "05050505050505050505050505050505"
                },
                "graph_endpoint": {"group_generation": GROUP, "instance": "06060606060606060606060606060606"},
                "kind": "hardware_microphone",
                "card_ref": {
                    "kind": "audio_card",
                    "id": "01010101010101010101010101010101",
                    "generation": "02020202020202020202020202020202"
                },
                "graph_card": {"group_generation": GROUP, "instance": "03030303030303030303030303030303"},
                "source": SOURCE,
                "upstream_microphones": []
            },
            {
                "endpoint_ref": {
                    "kind": "capture_endpoint",
                    "id": "07070707070707070707070707070707",
                    "generation": "08080808080808080808080808080808"
                },
                "graph_endpoint": {"group_generation": GROUP, "instance": "09090909090909090909090909090909"},
                "kind": "software",
                "card_ref": null,
                "graph_card": null,
                "source": null,
                "upstream_microphones": []
            }
        ]
    });
    assert!(CatalogSnapshot::from_json(&valid).is_ok());

    let mut missing = valid.clone();
    missing["endpoints"][0]
        .as_object_mut()
        .unwrap()
        .remove("source");
    assert!(CatalogSnapshot::from_json(&missing).is_err());

    let mut mic_null_source = valid.clone();
    mic_null_source["endpoints"][0]["source"] = Json::Null;
    assert!(CatalogSnapshot::from_json(&mic_null_source).is_err());

    let mut software_with_card = valid.clone();
    software_with_card["endpoints"][1]["card_ref"] = valid["cards"][0]["card_ref"].clone();
    assert!(CatalogSnapshot::from_json(&software_with_card).is_err());

    let mut software_with_source = valid.clone();
    software_with_source["endpoints"][1]["source"] = json!(SOURCE);
    assert!(CatalogSnapshot::from_json(&software_with_source).is_err());

    let mut hardware_with_upstream = valid.clone();
    hardware_with_upstream["endpoints"][0]["upstream_microphones"] =
        json!([valid["endpoints"][0]["endpoint_ref"].clone()]);
    assert!(CatalogSnapshot::from_json(&hardware_with_upstream).is_err());

    let mut software_names_hardware = valid.clone();
    software_names_hardware["endpoints"][1]["upstream_microphones"] =
        json!([valid["endpoints"][0]["endpoint_ref"].clone()]);
    assert!(CatalogSnapshot::from_json(&software_names_hardware).is_ok());

    let mut duplicate_ref = valid.clone();
    duplicate_ref["endpoints"][1]["endpoint_ref"] = valid["endpoints"][0]["endpoint_ref"].clone();
    assert!(CatalogSnapshot::from_json(&duplicate_ref).is_err());

    let mut duplicate_graph_key = valid.clone();
    duplicate_graph_key["endpoints"][1]["graph_endpoint"] =
        valid["endpoints"][0]["graph_endpoint"].clone();
    assert!(CatalogSnapshot::from_json(&duplicate_graph_key).is_err());
}

#[test]
fn candidate_and_records_reject_duplicate_refs_and_unproven_shapes() {
    let card_key =
        luwe_audiod::physical_gate::GraphKey::new(GROUP, "03030303030303030303030303030303");
    let endpoint_key =
        luwe_audiod::physical_gate::GraphKey::new(GROUP, "06060606060606060606060606060606");
    let software_key =
        luwe_audiod::physical_gate::GraphKey::new(GROUP, "08080808080808080808080808080808");
    let card = CandidateCard {
        graph_card: card_key.clone(),
        grant: GRANT.into(),
    };
    let hardware = CandidateHardwareEndpoint {
        graph_endpoint: endpoint_key.clone(),
        graph_card: card_key.clone(),
        actual_input: ACTUAL_MIC.into(),
    };
    let software = CandidateSoftwareEndpoint {
        graph_endpoint: software_key.clone(),
        endpoint_ref: Ref::new(
            "capture_endpoint",
            "04040404040404040404040404040404",
            "05050505050505050505050505050505",
        ),
        upstream_inputs: vec![CandidateUpstreamInput {
            actual_input: ACTUAL_MIC.into(),
            source: Some(SOURCE.into()),
        }],
    };
    let base = Candidate {
        group_generation: GROUP.into(),
        graph_revision: 1,
        cards: vec![card.clone()],
        hardware_endpoints: vec![hardware.clone()],
        software_endpoints: vec![software.clone()],
    };
    assert!(base.validate().is_ok());

    let mut duplicate_card = base.clone();
    duplicate_card.cards.push(card.clone());
    assert_eq!(
        candidate_validate_error(&duplicate_card).code,
        "invalid_argument"
    );

    let mut duplicate_input = base.clone();
    duplicate_input.hardware_endpoints.push(hardware.clone());
    assert_eq!(
        candidate_validate_error(&duplicate_input).code,
        "invalid_argument"
    );

    let mut duplicate_software = base.clone();
    duplicate_software.software_endpoints.push(software.clone());
    assert_eq!(
        candidate_validate_error(&duplicate_software).code,
        "invalid_argument"
    );

    let mut duplicate_upstream = base.clone();
    duplicate_upstream.software_endpoints[0]
        .upstream_inputs
        .push(CandidateUpstreamInput {
            actual_input: ACTUAL_MIC.into(),
            source: Some(SOURCE.into()),
        });
    assert_eq!(
        candidate_validate_error(&duplicate_upstream).code,
        "invalid_argument"
    );

    let mut duplicate_grant = base.clone();
    duplicate_grant.cards.push(CandidateCard {
        graph_card: luwe_audiod::physical_gate::GraphKey::new(
            GROUP,
            "07070707070707070707070707070707",
        ),
        grant: GRANT.into(),
    });
    assert_eq!(
        candidate_validate_error(&duplicate_grant).code,
        "invalid_argument"
    );

    let duplicate_device_inputs = DeviceGrantsRecord::from_bytes(
        serde_json::to_vec(&json!({
            "v": 1,
            "grants": [{
                "grant": GRANT,
                "device_instance": DEVICE,
                "inputs": [
                    {"actual_input": ACTUAL_MIC, "capability": "microphone", "source": SOURCE},
                    {"actual_input": ACTUAL_MIC, "capability": "microphone", "source": SOURCE}
                ]
            }]
        }))
        .unwrap()
        .as_slice(),
    );
    assert!(duplicate_device_inputs.is_err());

    let missing_source = DeviceGrantsRecord::from_bytes(
        serde_json::to_vec(&json!({
            "v": 1,
            "grants": [{
                "grant": GRANT,
                "device_instance": DEVICE,
                "inputs": [{"actual_input": ACTUAL_MIC, "capability": "microphone", "source": null}]
            }]
        }))
        .unwrap()
        .as_slice(),
    );
    assert!(missing_source.is_err());

    let non_mic_source = DeviceGrantsRecord::from_bytes(
        serde_json::to_vec(&json!({
            "v": 1,
            "grants": [{
                "grant": GRANT,
                "device_instance": DEVICE,
                "inputs": [{
                    "actual_input": ACTUAL_LINE,
                    "capability": "non_microphone_capture",
                    "source": SOURCE
                }]
            }]
        }))
        .unwrap()
        .as_slice(),
    );
    assert!(non_mic_source.is_err());

    let cross_card = GraphBindingsRecord::from_bytes(
        serde_json::to_vec(&json!({
            "v": 1,
            "group_generation": GROUP,
            "registrar_generation": REGISTRAR_GEN,
            "cards": [{
                "serial": 100,
                "grant": GRANT,
                "device_instance": DEVICE,
                "binding_generation": "b1000000000000000000000000000000"
            }],
            "inputs": [{
                "serial": 201,
                "card_serial": 999,
                "actual_input": ACTUAL_MIC,
                "binding_generation": "b2010000000000000000000000000000"
            }]
        }))
        .unwrap()
        .as_slice(),
    );
    assert!(cross_card.is_err());

    let duplicate_key = br#"{"v":1,"v":1,"group_generation":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","registrar_generation":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","cards":[],"inputs":[]}"#;
    assert!(GraphBindingsRecord::from_bytes(duplicate_key).is_err());
}

#[test]
fn graph_only_and_missing_binding_never_open_capture() {
    let raw = raw_graph(true, true);
    let world = TestWorld::new(raw.clone());
    world
        .transport
        .set_next_error(GateError::unavailable("no current catalog"));
    assert!(!world.admit(&raw));
    let mic = world.capture_by_name("Internal Mic");
    let (_, capture, _) = world.harness.authority.endpoints();
    let endpoint = capture
        .into_iter()
        .find(|endpoint| endpoint.reference == mic)
        .expect("mic endpoint");
    assert!(!endpoint.is_capture_allowed);
    assert_eq!(
        endpoint.physical_gate_applicability,
        Some(PhysicalGateApplicability::Unknown)
    );

    let records = Arc::new(FakeRecords::new());
    records.set_bindings(Err(GateError::unavailable("binding file missing")));
    let transport = Arc::new(FakeTransport::new(records.clone()));
    let runtime = Arc::new(PhysicalGateRuntime::new(
        physical_config(),
        Arc::new(FakeProbe::new()),
        records,
        transport.clone(),
        Arc::new(ManualClock::new(1_000_000_000)),
        Arc::new(SequenceIdGenerator::default()),
    ));
    assert!(runtime.admit(&raw, GROUP).is_err());
    assert_eq!(transport.exchange_calls(), 0);
}

fn admit_ok(raw: &GraphSnapshot) -> (TestWorld, Ref, Ref, Ref) {
    let world = TestWorld::new(raw.clone());
    assert!(world.admit(raw));
    let mic = world.capture_by_name("Internal Mic");
    let line = world.capture_by_name("Line In");
    let software = world.capture_by_name("Software Capture");
    (world, mic, line, software)
}

fn capture_binding(world: &TestWorld, _conn: u64, endpoint: &Ref) -> Ref {
    world.harness.authority.grant_consent(
        peer_a().uid,
        peer_a().process(),
        StreamCategory::Capture,
        endpoint.clone(),
        120_000_000_000,
    );
    world
        .harness
        .authority
        .install_binding(
            context_a().seat.unwrap(),
            endpoint.clone(),
            BindingMode::StreamRoute,
        )
        .expect("capture binding")
        .reference
}

fn capture_attempt(
    world: &TestWorld,
    conn: u64,
    endpoint: &Ref,
    binding: &Ref,
) -> Result<Json, ProtocolError> {
    let stream = create_stream(&world.harness, conn, &context_a(), StreamCategory::Capture);
    let lease = authorize_endpoint(&world.harness, conn, &context_a(), endpoint, binding);
    route_stream(
        &world.harness,
        conn,
        &context_a(),
        &stream,
        binding,
        endpoint,
        &lease,
        None,
    )?;
    open_media(
        &world.harness,
        conn,
        &context_a(),
        "open_capture",
        &stream,
        binding,
    )
}

fn set_privacy_block(
    world: &TestWorld,
    conn: u64,
    endpoint: &Ref,
    blocked: bool,
) -> Result<Json, ProtocolError> {
    let intent = json!({"blocked": blocked});
    world.harness.authority.grant_system_permit(
        peer_a().uid,
        peer_a().process(),
        "set_privacy_block",
        endpoint.clone(),
        intent.clone(),
        60_000_000_000,
    );
    perform(
        &world.harness,
        conn,
        &context_a(),
        "set_privacy_block",
        endpoint,
        None,
        Some(intent.clone()),
        intent,
    )
}

#[test]
fn admission_rejects_wrong_revision_and_late_confirmation() {
    let raw = raw_graph(true, true);
    let (reference_world, _, _, _) = admit_ok(&raw);
    let snapshot = reference_world
        .runtime
        .admitted()
        .expect("reference admission")
        .snapshot
        .clone();

    let mut wrong_revision = snapshot.clone();
    wrong_revision.graph_revision += 1;
    let wrong_world = TestWorld::new(raw.clone());
    wrong_world.transport.override_snapshot(wrong_revision);
    assert!(!wrong_world.admit(&raw));
    assert!(wrong_world.runtime.admitted().is_none());

    let mut wrong_group = snapshot.clone();
    wrong_group.group_generation = "ffffffffffffffffffffffffffffffff".into();
    let wrong_group_world = TestWorld::new(raw.clone());
    wrong_group_world.transport.override_snapshot(wrong_group);
    assert!(!wrong_group_world.admit(&raw));

    let changed = raw_graph(false, true);
    let graph_world = TestWorld::new(raw.clone());
    let first = raw.clone();
    let mut calls = 0;
    let ok = graph_world
        .harness
        .authority
        .admit_physical_gate_for_group(&raw, GROUP, move || {
            calls += 1;
            Ok(if calls == 1 {
                first.clone()
            } else {
                changed.clone()
            })
        });
    assert!(!ok);
    assert_eq!(graph_world.transport.exchange_calls(), 1);
    assert!(graph_world.runtime.admitted().is_none());

    let record_world = TestWorld::new(raw.clone());
    let records = record_world.records.clone();
    record_world.transport.after_submit(Arc::new(move || {
        let mut bindings = base_bindings();
        bindings.cards[0].binding_generation = "b9999999999999999999999999999999".into();
        records.set_bindings(Ok(bindings));
    }));
    assert!(!record_world.admit(&raw));
    assert!(record_world.runtime.admitted().is_none());
}

#[test]
fn stale_or_ambiguous_binding_records_never_submit_candidate() {
    let raw = raw_graph(true, true);
    for mutate in [
        |bindings: &mut GraphBindingsRecord| {
            bindings.registrar_generation = "ffffffffffffffffffffffffffffffff".into();
        },
        |bindings: &mut GraphBindingsRecord| {
            bindings.group_generation = "ffffffffffffffffffffffffffffffff".into();
        },
        |bindings: &mut GraphBindingsRecord| {
            bindings.inputs[0].card_serial = 999;
        },
        |bindings: &mut GraphBindingsRecord| {
            bindings.inputs[0].actual_input = "99999999999999999999999999999999".into();
        },
    ] {
        let mut bindings = base_bindings();
        mutate(&mut bindings);
        let records = Arc::new(FakeRecords::new());
        records.set_bindings(Ok(bindings));
        let transport = Arc::new(FakeTransport::new(records.clone()));
        let runtime = Arc::new(PhysicalGateRuntime::new(
            physical_config(),
            Arc::new(FakeProbe::new()),
            records,
            transport.clone(),
            Arc::new(ManualClock::new(1_000_000_000)),
            Arc::new(SequenceIdGenerator::default()),
        ));
        assert!(runtime.admit(&raw, GROUP).is_err());
        assert_eq!(transport.exchange_calls(), 0);
    }

    let raw_with_unmapped_hardware = {
        let mut graph = raw.clone();
        graph.raw_links[0].output_node_id = 99;
        graph
    };
    let world = TestWorld::new(raw_with_unmapped_hardware.clone());
    assert!(!world.admit(&raw_with_unmapped_hardware));
    assert_eq!(world.transport.exchange_calls(), 0);
}

#[test]
fn catalog_empty_upstream_cannot_override_local_microphone_trace() {
    let raw = raw_graph(true, true);
    let (reference_world, _, _, _) = admit_ok(&raw);
    let mut snapshot = reference_world
        .runtime
        .admitted()
        .expect("reference admission")
        .snapshot
        .clone();
    for endpoint in &mut snapshot.endpoints {
        if endpoint.kind == CatalogEndpointKind::Software {
            endpoint.upstream_microphones.clear();
        }
    }
    let world = TestWorld::new(raw.clone());
    world.transport.override_snapshot(snapshot);
    assert!(!world.admit(&raw));
    let mic = world.capture_by_name("Internal Mic");
    let (_, capture, _) = world.harness.authority.endpoints();
    let software = capture
        .into_iter()
        .find(|endpoint| endpoint.name == "Software Capture")
        .unwrap();
    assert_ne!(software.reference, mic);
    assert!(!software.is_capture_allowed);
    assert_eq!(
        software.physical_gate_applicability,
        Some(PhysicalGateApplicability::Unknown)
    );
    let conn = world
        .harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    register_authored_role(
        &world.harness,
        "shell",
        &peer_a(),
        &context_a(),
        120_000_000_000,
    );
    let binding = capture_binding(&world, conn, &software.reference);
    expect_error(
        capture_attempt(&world, conn, &software.reference, &binding),
        ERR_AUTHORITY_UNAVAILABLE,
    );
    assert_eq!(
        world.harness.backend.open_stream_count(),
        0,
        "a software capture with an unproven upstream trace must not open a media stream"
    );
}

#[test]
fn gate_open_unknown_blocked_and_expiry_control_capture() {
    let raw = raw_graph(true, true);
    let (world, mic, _, software) = admit_ok(&raw);
    assert_eq!(world.transport.gate_count(), 1);
    let conn = world
        .harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    register_authored_role(
        &world.harness,
        "shell",
        &peer_a(),
        &context_a(),
        120_000_000_000,
    );
    let binding = capture_binding(&world, conn, &mic);
    let now = world.clock.now_ns();

    expect_error(
        capture_attempt(&world, conn, &mic, &binding),
        ERR_AUTHORITY_UNAVAILABLE,
    );

    world
        .transport
        .push_packet(&mic.id, GateState::Open, 1, now);
    let revoked = world.harness.authority.poll_physical_gate();
    assert!(revoked.is_empty());
    let (_, capture, _) = world.harness.authority.endpoints();
    let mic_state = capture
        .iter()
        .find(|endpoint| endpoint.reference == mic)
        .unwrap();
    assert_eq!(
        mic_state.physical_gate_applicability,
        Some(PhysicalGateApplicability::Applicable)
    );
    assert_eq!(mic_state.physical_blocked, Some(false));
    assert!(mic_state.is_capture_allowed);
    let open = capture_attempt(&world, conn, &mic, &binding).expect("open capture with gate open");
    let offer = open["media_offer"].as_str().unwrap().to_string();
    let (_, fd) = take_media(&world.harness, conn, &offer).expect("media handle");
    confirm_media(&world.harness, conn, &offer, &fd, StreamCategory::Capture)
        .expect("confirm capture");
    set_nonblocking(&fd);
    assert_eq!(read_available(&fd), b"media");

    world.clock.advance(1);
    world
        .transport
        .push_packet(&mic.id, GateState::Unknown, 2, world.clock.now_ns());
    let revoked = world.harness.authority.poll_physical_gate();
    assert!(!revoked.is_empty());
    assert_eq!(world.harness.backend.open_stream_count(), 0);
    assert!(read_available(&fd).is_empty());
    expect_error(
        capture_attempt(&world, conn, &mic, &binding),
        ERR_AUTHORITY_UNAVAILABLE,
    );

    world.clock.advance(1);
    world
        .transport
        .push_packet(&mic.id, GateState::Blocked, 3, world.clock.now_ns());
    world.harness.authority.poll_physical_gate();
    expect_error(
        capture_attempt(&world, conn, &mic, &binding),
        ERR_NOT_AUTHORIZED,
    );

    world.clock.advance(1);
    world
        .transport
        .push_packet(&mic.id, GateState::Open, 4, world.clock.now_ns());
    world.harness.authority.poll_physical_gate();
    let receipt = set_privacy_block(&world, conn, &mic, false).expect("policy write");
    assert_eq!(receipt["physical_gate_applicability"], "applicable");
    assert_eq!(receipt["hardware_gate"], false);

    world.clock.advance(1_000_000_000);
    world.harness.authority.poll_physical_gate();
    expect_error(
        capture_attempt(&world, conn, &mic, &binding),
        ERR_AUTHORITY_UNAVAILABLE,
    );

    let software_binding = capture_binding(&world, conn, &software);
    expect_error(
        capture_attempt(&world, conn, &software, &software_binding),
        ERR_AUTHORITY_UNAVAILABLE,
    );
}

#[test]
fn gate_loss_on_record_or_registrar_change_revokes_and_recovery_is_explicit() {
    let raw = raw_graph(true, true);
    let (world, mic, _, _) = admit_ok(&raw);
    let conn = world
        .harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    register_authored_role(
        &world.harness,
        "shell",
        &peer_a(),
        &context_a(),
        120_000_000_000,
    );
    let binding = capture_binding(&world, conn, &mic);
    let now = world.clock.now_ns();
    world
        .transport
        .push_packet(&mic.id, GateState::Open, 1, now);
    world.harness.authority.poll_physical_gate();
    let first = capture_attempt(&world, conn, &mic, &binding).expect("first capture");
    let first_offer = first["media_offer"].as_str().unwrap().to_string();
    let (_, first_fd) = take_media(&world.harness, conn, &first_offer).unwrap();
    confirm_media(
        &world.harness,
        conn,
        &first_offer,
        &first_fd,
        StreamCategory::Capture,
    )
    .unwrap();
    set_nonblocking(&first_fd);
    assert_eq!(read_available(&first_fd), b"media");

    let mut changed = base_bindings();
    changed.cards[0].binding_generation = "b7777777777777777777777777777777".into();
    world.records.set_bindings(Ok(changed));
    world.harness.authority.poll_physical_gate();
    assert_eq!(world.harness.backend.open_stream_count(), 0);
    expect_error(
        capture_attempt(&world, conn, &mic, &binding),
        ERR_AUTHORITY_UNAVAILABLE,
    );

    let mut restored = base_bindings();
    restored.cards[0].binding_generation = "b8888888888888888888888888888888".into();
    world.records.set_bindings(Ok(restored));
    assert!(world.admit(&raw));
    let revision_after = world.runtime.admitted().unwrap().graph_revision;
    assert!(revision_after > 1);
    let now = world.clock.now_ns();
    let mic = world.capture_by_name("Internal Mic");
    let binding = capture_binding(&world, conn, &mic);
    world
        .transport
        .push_packet(&mic.id, GateState::Open, 1, now);
    world.harness.authority.poll_physical_gate();
    capture_attempt(&world, conn, &mic, &binding).expect("explicit new capture after recovery");
}

#[test]
fn privacy_block_four_states_and_loss_does_not_reject_policy_write() {
    let raw = raw_graph(true, true);
    let (world, mic, _, _) = admit_ok(&raw);
    let conn = world
        .harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    register_authored_role(
        &world.harness,
        "shell",
        &peer_a(),
        &context_a(),
        120_000_000_000,
    );

    let unknown =
        set_privacy_block(&world, conn, &mic, false).expect("policy write with lost gate");
    assert_eq!(unknown["physical_gate_applicability"], "unknown");
    assert_eq!(unknown["hardware_gate"], Json::Null);
    assert_eq!(unknown["capture_allowed"], false);

    let now = world.clock.now_ns();
    world
        .transport
        .push_packet(&mic.id, GateState::Open, 1, now);
    world.harness.authority.poll_physical_gate();
    let open = set_privacy_block(&world, conn, &mic, false).expect("open policy write");
    assert_eq!(open["physical_gate_applicability"], "applicable");
    assert_eq!(open["hardware_gate"], false);

    world.clock.advance(1_000_000_000);
    let expired = set_privacy_block(&world, conn, &mic, false).expect("expired policy write");
    assert_eq!(expired["physical_gate_applicability"], "unknown");
    assert_eq!(expired["hardware_gate"], Json::Null);
    assert_eq!(expired["capture_allowed"], false);

    world.clock.advance(1);
    world
        .transport
        .push_packet(&mic.id, GateState::Blocked, 2, world.clock.now_ns());
    world.harness.authority.poll_physical_gate();
    let blocked = set_privacy_block(&world, conn, &mic, false).expect("blocked policy write");
    assert_eq!(blocked["physical_gate_applicability"], "applicable");
    assert_eq!(blocked["hardware_gate"], true);

    let non_mic_raw = raw_graph(false, false);
    let non_mic_world = TestWorld::new(non_mic_raw.clone());
    assert!(non_mic_world.admit(&non_mic_raw));
    let line = non_mic_world.capture_by_name("Line In");
    let line_conn = non_mic_world
        .harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    register_authored_role(
        &non_mic_world.harness,
        "shell",
        &peer_a(),
        &context_a(),
        120_000_000_000,
    );
    let not_applicable =
        set_privacy_block(&non_mic_world, line_conn, &line, false).expect("line policy write");
    assert_eq!(
        not_applicable["physical_gate_applicability"],
        "not_applicable"
    );
    assert_eq!(not_applicable["hardware_gate"], Json::Null);
    let line_binding = capture_binding(&non_mic_world, line_conn, &line);
    capture_attempt(&non_mic_world, line_conn, &line, &line_binding)
        .expect("non-microphone line input is not blocked by the physical gate");
}

#[test]
fn software_applicability_aggregates_upstream_microphones() {
    let raw = raw_graph(true, true);
    let (world, mic, line, software) = admit_ok(&raw);
    assert_eq!(world.transport.gate_count(), 1);
    let conn = world
        .harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    register_authored_role(
        &world.harness,
        "shell",
        &peer_a(),
        &context_a(),
        120_000_000_000,
    );
    let line_binding = capture_binding(&world, conn, &line);
    capture_attempt(&world, conn, &line, &line_binding)
        .expect("line input is proven non-microphone");

    let software_binding = capture_binding(&world, conn, &software);
    expect_error(
        capture_attempt(&world, conn, &software, &software_binding),
        ERR_AUTHORITY_UNAVAILABLE,
    );

    let now = world.clock.now_ns();
    world
        .transport
        .push_packet(&mic.id, GateState::Open, 1, now);
    world.harness.authority.poll_physical_gate();
    let (_, capture, _) = world.harness.authority.endpoints();
    let software_state = capture
        .into_iter()
        .find(|endpoint| endpoint.reference == software)
        .unwrap();
    assert_eq!(
        software_state.physical_gate_applicability,
        Some(PhysicalGateApplicability::Applicable)
    );
    assert_eq!(software_state.physical_blocked, Some(false));
    let open = capture_attempt(&world, conn, &software, &software_binding)
        .expect("software endpoint with open microphone ancestor");
    let offer = open["media_offer"].as_str().unwrap().to_string();
    let (_, fd) = take_media(&world.harness, conn, &offer).unwrap();
    confirm_media(&world.harness, conn, &offer, &fd, StreamCategory::Capture).unwrap();
    set_nonblocking(&fd);
    assert_eq!(read_available(&fd), b"media");

    world.clock.advance(1);
    world
        .transport
        .push_packet(&mic.id, GateState::Blocked, 2, world.clock.now_ns());
    world.harness.authority.poll_physical_gate();
    assert!(read_available(&fd).is_empty());
    expect_error(
        capture_attempt(&world, conn, &software, &software_binding),
        ERR_NOT_AUTHORIZED,
    );
    let receipt = set_privacy_block(&world, conn, &software, false).expect("software policy write");
    assert_eq!(receipt["physical_gate_applicability"], "applicable");
    assert_eq!(receipt["hardware_gate"], true);

    let no_mic_raw = raw_graph(false, true);
    let no_mic_world = TestWorld::new(no_mic_raw.clone());
    assert!(no_mic_world.admit(&no_mic_raw));
    assert_eq!(no_mic_world.transport.gate_count(), 0);
    let no_mic_software = no_mic_world.capture_by_name("Software Capture");
    let no_mic_conn = no_mic_world
        .harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    register_authored_role(
        &no_mic_world.harness,
        "shell",
        &peer_a(),
        &context_a(),
        120_000_000_000,
    );
    let no_mic_binding = capture_binding(&no_mic_world, no_mic_conn, &no_mic_software);
    capture_attempt(
        &no_mic_world,
        no_mic_conn,
        &no_mic_software,
        &no_mic_binding,
    )
    .expect("software endpoint with no microphone ancestor is not applicable");
    let (_, no_mic_capture, _) = no_mic_world.harness.authority.endpoints();
    let software_state = no_mic_capture
        .into_iter()
        .find(|endpoint| endpoint.reference == no_mic_software)
        .unwrap();
    assert_eq!(
        software_state.physical_gate_applicability,
        Some(PhysicalGateApplicability::NotApplicable)
    );
}

#[test]
fn software_ref_generation_changes_on_upstream_relation_change() {
    let raw = raw_graph(true, true);
    let (world, _mic, line, software) = admit_ok(&raw);
    let first = world.runtime.admitted().expect("first admission");
    let first_line = first
        .snapshot
        .endpoints
        .iter()
        .find(|endpoint| endpoint.kind == CatalogEndpointKind::HardwareNonMicrophone)
        .unwrap()
        .endpoint_ref
        .clone();
    assert_eq!(first_line, line);
    let first_software = software.clone();

    let mut corrected = raw_graph(false, true);
    corrected.cards[0].raw_serial = Some(100);
    assert!(world.admit(&corrected));
    let second = world.runtime.admitted().expect("second admission");
    assert!(second.graph_revision > first.graph_revision);
    let second_software = world.capture_by_name("Software Capture");
    assert_eq!(second_software.id, first_software.id);
    assert_ne!(second_software.generation, first_software.generation);
    let second_line = second
        .snapshot
        .endpoints
        .iter()
        .find(|endpoint| endpoint.kind == CatalogEndpointKind::HardwareNonMicrophone)
        .unwrap()
        .endpoint_ref
        .clone();
    assert_eq!(second_line, first_line);
}

#[test]
fn publisher_generation_change_or_gate_error_loses_evidence() {
    let raw = raw_graph(true, true);
    let (world, mic, _, _) = admit_ok(&raw);
    let conn = world
        .harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    register_authored_role(
        &world.harness,
        "shell",
        &peer_a(),
        &context_a(),
        120_000_000_000,
    );
    let binding = capture_binding(&world, conn, &mic);
    let now = world.clock.now_ns();
    world
        .transport
        .push_packet(&mic.id, GateState::Open, 1, now);
    world.harness.authority.poll_physical_gate();
    capture_attempt(&world, conn, &mic, &binding).expect("open capture");

    world
        .probe
        .set_generation(PUBLISHER_UNIT, "ffffffffffffffffffffffffffffffff");
    world.harness.authority.poll_physical_gate();
    expect_error(
        capture_attempt(&world, conn, &mic, &binding),
        ERR_AUTHORITY_UNAVAILABLE,
    );

    let registrar_world = TestWorld::new(raw.clone());
    assert!(registrar_world.admit(&raw));
    let registrar_mic = registrar_world.capture_by_name("Internal Mic");
    let registrar_conn = registrar_world
        .harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let registrar_binding = capture_binding(&registrar_world, registrar_conn, &registrar_mic);
    let now = registrar_world.clock.now_ns();
    registrar_world
        .transport
        .push_packet(&registrar_mic.id, GateState::Open, 1, now);
    registrar_world.harness.authority.poll_physical_gate();
    registrar_world
        .probe
        .set_generation(WIREPLUMBER_UNIT, "ffffffffffffffffffffffffffffffff");
    registrar_world.harness.authority.poll_physical_gate();
    expect_error(
        capture_attempt(
            &registrar_world,
            registrar_conn,
            &registrar_mic,
            &registrar_binding,
        ),
        ERR_AUTHORITY_UNAVAILABLE,
    );
}

#[test]
fn gate_loss_invalidates_pending_offer_before_handle_delivery() {
    let raw = raw_graph(true, true);
    let (world, mic, _, _) = admit_ok(&raw);
    let conn = world
        .harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let binding = capture_binding(&world, conn, &mic);
    let now = world.clock.now_ns();
    world
        .transport
        .push_packet(&mic.id, GateState::Open, 1, now);
    world.harness.authority.poll_physical_gate();
    let stream = create_stream(&world.harness, conn, &context_a(), StreamCategory::Capture);
    let lease = authorize_endpoint(&world.harness, conn, &context_a(), &mic, &binding);
    route_stream(
        &world.harness,
        conn,
        &context_a(),
        &stream,
        &binding,
        &mic,
        &lease,
        None,
    )
    .unwrap();
    let accepted = open_media(
        &world.harness,
        conn,
        &context_a(),
        "open_capture",
        &stream,
        &binding,
    )
    .expect("open accepted while gate is open");
    let offer = accepted["media_offer"].as_str().unwrap().to_string();

    world.clock.advance(1);
    world
        .transport
        .push_packet(&mic.id, GateState::Unknown, 2, world.clock.now_ns());
    world.harness.authority.poll_physical_gate();
    expect_error(take_media(&world.harness, conn, &offer), "conflict");
    assert_eq!(world.harness.backend.open_stream_count(), 0);
}

#[test]
fn catalog_diagnostics_and_public_refs_exclude_graph_keys() {
    let raw = raw_graph(true, true);
    let (world, mic, _, software) = admit_ok(&raw);
    let admitted = world.runtime.admitted().expect("admitted catalog");
    assert_ne!(mic.id, RAW_MIC_ID);
    assert_ne!(software.id, RAW_SOFTWARE_ID);
    let diagnostics = world.runtime.diagnostics();
    assert_eq!(
        diagnostics.registrar_generation.as_deref(),
        Some(REGISTRAR_GEN)
    );
    assert!(diagnostics
        .upstream_comparisons
        .iter()
        .all(|comparison| comparison.matched));
    assert!(diagnostics
        .candidates
        .last()
        .map(|record| record.result == "admitted")
        .unwrap_or(false));
    assert!(!diagnostics.binding_generations.is_empty());
    let card_json = serde_json::to_string(
        &world
            .harness
            .authority
            .cards()
            .into_iter()
            .next()
            .expect("public card"),
    )
    .unwrap();
    assert!(!card_json.contains(&admitted.group_generation));
    assert!(!card_json.contains("graph_key"));
}

#[test]
fn protected_record_reader_requires_writer_and_link_free_path_boundary() {
    let safe_path = [
        "/etc/passwd",
        "/etc/group",
        "/etc/hostname",
        "/etc/os-release",
    ]
    .into_iter()
    .map(Path::new)
    .find(|path| read_protected_bytes(path).is_ok())
    .expect("a root-owned protected file must be available for boundary assertions");
    let owner = std::fs::metadata(safe_path).unwrap().uid();
    assert!(read_protected_bytes_for_writer(safe_path, owner).is_ok());
    assert_eq!(
        read_protected_bytes_for_writer(safe_path, owner.wrapping_add(1))
            .expect_err("wrong writer must fail")
            .code,
        "invalid_argument"
    );
    assert_eq!(
        read_protected_bytes(Path::new("relative/path"))
            .expect_err("relative path must fail")
            .code,
        "invalid_argument"
    );
    assert_eq!(
        read_protected_bytes(Path::new("/etc/../etc/passwd"))
            .expect_err("unnormalized path must fail")
            .code,
        "invalid_argument"
    );
    assert_eq!(
        read_protected_bytes(Path::new("/proc/self/status"))
            .expect_err("symlink component must fail")
            .code,
        "authority_unavailable"
    );

    let root = unique_temp_dir("protected-read");
    let record = root.join("bindings.json");
    std::fs::write(&record, b"{}").unwrap();
    std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        read_protected_bytes(&record)
            .expect_err("world-writable ancestor must fail")
            .code,
        "invalid_argument"
    );
    let link = root.join("bindings-link.json");
    std::os::unix::fs::symlink(&record, &link).unwrap();
    assert!(read_protected_bytes(&link).is_err());
    let _ = std::fs::remove_dir_all(&root);

    let source = FileRecordSource {
        device_grants_path: PathBuf::from(safe_path),
        graph_bindings_path: PathBuf::from("/proc/self/status"),
        grants_path: None,
    };
    assert!(source.graph_bindings_checked(Some(owner)).is_err());
    let unconfigured = FileRecordSource {
        device_grants_path: PathBuf::from(safe_path),
        graph_bindings_path: PathBuf::new(),
        grants_path: None,
    };
    assert_eq!(
        unconfigured
            .graph_bindings_checked(Some(owner))
            .expect_err("unconfigured bindings path")
            .code,
        "authority_unavailable"
    );
}

fn unique_temp_dir(label: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "luwe-audiod-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    path
}

#[test]
fn admission_requires_fresh_same_admission_registrar_and_authority_instances() {
    let raw = raw_graph(true, true);

    let registrar_world = TestWorld::new(raw.clone());
    let registrar_probe = registrar_world.probe.clone();
    registrar_world.transport.after_submit(Arc::new(move || {
        registrar_probe.set_generation(WIREPLUMBER_UNIT, "ffffffffffffffffffffffffffffffff");
    }));
    assert!(!registrar_world.admit(&raw));
    assert!(registrar_world.runtime.admitted().is_none());

    let authority_world = TestWorld::new(raw.clone());
    let authority_probe = authority_world.probe.clone();
    authority_world.transport.after_submit(Arc::new(move || {
        authority_probe.set_generation(AUTHORITY_UNIT, "ffffffffffffffffffffffffffffffff");
    }));
    assert!(!authority_world.admit(&raw));
    assert!(authority_world.runtime.admitted().is_none());

    let registrar_after = TestWorld::new(raw.clone());
    assert!(registrar_after.admit(&raw));
    registrar_after.probe.set_unavailable(WIREPLUMBER_UNIT);
    registrar_after.harness.authority.poll_physical_gate();
    assert!(
        registrar_after.runtime.admitted().is_none(),
        "a registrar instance change after admission must revoke the old admission"
    );

    let (world, mic, _, _) = admit_ok(&raw);
    let conn = world
        .harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    register_authored_role(
        &world.harness,
        "shell",
        &peer_a(),
        &context_a(),
        120_000_000_000,
    );
    let binding = capture_binding(&world, conn, &mic);
    let now = world.clock.now_ns();
    world
        .transport
        .push_packet(&mic.id, GateState::Open, 1, now);
    world.harness.authority.poll_physical_gate();
    capture_attempt(&world, conn, &mic, &binding).expect("capture open before authority loss");

    world.probe.set_unavailable(AUTHORITY_UNIT);
    world.harness.authority.poll_physical_gate();
    assert!(
        world.runtime.admitted().is_none(),
        "a lost catalog authority with an unchanged copy must revoke old evidence"
    );
    expect_error(
        capture_attempt(&world, conn, &mic, &binding),
        ERR_AUTHORITY_UNAVAILABLE,
    );
}

#[test]
fn final_commit_recheck_is_co_ordered_and_restored_bindings_use_higher_revision() {
    let raw = raw_graph(true, true);
    let changed = raw_graph(false, true);
    let world = TestWorld::new(raw.clone());
    let first = raw.clone();
    let mut calls = 0;
    let ok = world
        .harness
        .authority
        .admit_physical_gate_for_group(&raw, GROUP, move || {
            calls += 1;
            Ok(if calls <= 2 {
                first.clone()
            } else {
                changed.clone()
            })
        });
    assert!(
        !ok,
        "a graph change at the final publication point must reject"
    );
    assert!(world.runtime.admitted().is_none());

    let restore_world = TestWorld::new(raw.clone());
    assert!(restore_world.admit(&raw));
    let first_revision = restore_world.runtime.admitted().unwrap().graph_revision;
    let calls_before = restore_world.transport.exchange_calls();
    let conn = restore_world
        .harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    register_authored_role(
        &restore_world.harness,
        "shell",
        &peer_a(),
        &context_a(),
        120_000_000_000,
    );
    let mic = restore_world.capture_by_name("Internal Mic");
    let binding = capture_binding(&restore_world, conn, &mic);

    let mut broken = base_bindings();
    broken.inputs[0].binding_generation = "b9999999999999999999999999999999".into();
    restore_world.records.set_bindings(Ok(broken));
    restore_world.harness.authority.poll_physical_gate();
    expect_error(
        capture_attempt(&restore_world, conn, &mic, &binding),
        ERR_AUTHORITY_UNAVAILABLE,
    );

    restore_world.records.set_bindings(Ok(base_bindings()));
    assert!(restore_world.admit(&raw));
    let restored = restore_world
        .runtime
        .admitted()
        .expect("restored admission");
    assert!(
        restored.graph_revision > first_revision,
        "an exact binding restore after invalidation must not reuse the old revision"
    );
    assert_eq!(restore_world.transport.exchange_calls(), calls_before + 1);
}

#[test]
fn binding_generation_rotates_only_affected_software_ref_generation() {
    let mut raw = raw_graph(true, true);
    add_self_generated_software(&mut raw);
    let world = TestWorld::new(raw.clone());
    assert!(world.admit(&raw));
    let first_software_a = world.capture_by_name("Software Capture");
    let first_software_b = world.capture_by_name("Self Generated Capture");
    let first_line = world.capture_by_name("Line In");
    let first_revision = world.runtime.admitted().unwrap().graph_revision;

    let mut changed = base_bindings();
    changed.inputs[0].binding_generation = "b2990000000000000000000000000000".into();
    world.records.set_bindings(Ok(changed));
    assert!(world.admit(&raw));
    let second_revision = world
        .runtime
        .admitted()
        .expect("second admission")
        .graph_revision;
    assert!(second_revision > first_revision);
    let second_software_a = world.capture_by_name("Software Capture");
    let second_software_b = world.capture_by_name("Self Generated Capture");
    let second_line = world.capture_by_name("Line In");
    assert_eq!(second_software_a.id, first_software_a.id);
    assert_ne!(
        second_software_a.generation, first_software_a.generation,
        "a changed microphone binding generation must rotate the affected software Ref"
    );
    assert_eq!(second_software_b, first_software_b);
    assert_eq!(second_line, first_line);
}

#[test]
fn serial_less_software_capture_gets_a_fresh_key_each_admission() {
    let mut raw = raw_graph(false, false);
    raw.capture_endpoints.push(CaptureEndpoint {
        reference: raw_software_ref(),
        name: "Serial-less Capture".into(),
        card: None,
        profile: None,
        port: None,
        control_ref: None,
        hardware_level: None,
        scope: Some("system".into()),
        is_available: true,
        policy_blocked: false,
        physical_blocked: None,
        is_capture_allowed: false,
        physical_gate_applicability: None,
        raw_serial: None,
        raw_node_id: Some(23),
    });
    raw.raw_nodes.push(RawGraphNode {
        node_id: 23,
        media_class: "Audio/Source/Virtual".into(),
        device_id: None,
        serial: None,
        input_ports: 1,
        output_ports: 0,
        self_generated: false,
    });
    raw.raw_links.push(RawGraphLink {
        output_node_id: 22,
        output_port_id: 0,
        input_node_id: 23,
        input_port_id: 0,
    });
    let world = TestWorld::new(raw.clone());
    assert!(world.admit(&raw));
    let first_key = world
        .runtime
        .admitted()
        .unwrap()
        .snapshot
        .endpoints
        .iter()
        .find(|endpoint| endpoint.kind == CatalogEndpointKind::Software)
        .unwrap()
        .graph_endpoint
        .clone();
    let first_ref = world.capture_by_name("Serial-less Capture");

    assert!(world.admit(&raw));
    let second_key = world
        .runtime
        .admitted()
        .unwrap()
        .snapshot
        .endpoints
        .iter()
        .find(|endpoint| endpoint.kind == CatalogEndpointKind::Software)
        .unwrap()
        .graph_endpoint
        .clone();
    let second_ref = world.capture_by_name("Serial-less Capture");
    assert_ne!(
        first_key, second_key,
        "a serial-less software object cannot prove instance continuity by node id"
    );
    assert_ne!(first_ref, second_ref);
    assert!(world
        .runtime
        .diagnostics()
        .key_events
        .iter()
        .any(|event| event.action == "retired"));
}

#[test]
fn media_fd_delivery_refuses_expired_or_closed_capture_gate() {
    let raw = raw_graph(true, true);
    let (world, mic, _, _) = admit_ok(&raw);
    let conn = world
        .harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    register_authored_role(
        &world.harness,
        "shell",
        &peer_a(),
        &context_a(),
        120_000_000_000,
    );
    let binding = capture_binding(&world, conn, &mic);
    let now = world.clock.now_ns();
    world
        .transport
        .push_packet(&mic.id, GateState::Open, 1, now);
    world.harness.authority.poll_physical_gate();
    let stream = create_stream(&world.harness, conn, &context_a(), StreamCategory::Capture);
    let lease = authorize_endpoint(&world.harness, conn, &context_a(), &mic, &binding);
    route_stream(
        &world.harness,
        conn,
        &context_a(),
        &stream,
        &binding,
        &mic,
        &lease,
        None,
    )
    .unwrap();
    let accepted = open_media(
        &world.harness,
        conn,
        &context_a(),
        "open_capture",
        &stream,
        &binding,
    )
    .expect("capture open accepted");
    let offer = accepted["media_offer"].as_str().unwrap().to_string();
    let (_, fd) = take_media(&world.harness, conn, &offer).expect("media handle");
    drop(fd);

    world.clock.advance(world.runtime.max_age_ns());
    let called = AtomicBool::new(false);
    let outcome = world
        .harness
        .authority
        .with_media_send_gate(Some(&offer), || {
            called.store(true, Ordering::SeqCst);
        });
    expect_error(outcome, ERR_AUTHORITY_UNAVAILABLE);
    assert!(
        !called.load(Ordering::SeqCst),
        "the SCM_RIGHTS send must not run after capture gate expiry"
    );
    assert_eq!(world.harness.backend.open_stream_count(), 0);

    world.clock.advance(1);
    world
        .transport
        .push_packet(&mic.id, GateState::Open, 2, world.clock.now_ns());
    world.harness.authority.poll_physical_gate();
    let revived = world
        .harness
        .authority
        .with_media_send_gate(Some(&offer), || {
            called.store(true, Ordering::SeqCst);
        });
    expect_error(revived, "conflict");
    assert!(
        !called.load(Ordering::SeqCst),
        "a reopened gate must not revive an invalidated media ticket"
    );
}

#[test]
fn mixed_blocked_and_unknown_upstreams_prefer_not_authorized() {
    let raw = raw_graph_two_mics();
    let world = TestWorld::new(raw.clone());
    world.records.set_device(Ok(device_grants_two_mics()));
    world.records.set_bindings(Ok(bindings_two_mics()));
    assert!(world.admit(&raw));
    let mic_ref = world.capture_by_name("Mic One");
    let mic2_ref = world.capture_by_name("Mic Two");
    let software = world.capture_by_name("Software Capture");
    let conn = world
        .harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    register_authored_role(
        &world.harness,
        "shell",
        &peer_a(),
        &context_a(),
        120_000_000_000,
    );
    let software_binding = capture_binding(&world, conn, &software);

    expect_error(
        capture_attempt(&world, conn, &software, &software_binding),
        ERR_AUTHORITY_UNAVAILABLE,
    );
    let unknown_receipt = set_privacy_block(&world, conn, &software, false).expect("policy write");
    assert_eq!(unknown_receipt["physical_gate_applicability"], "unknown");
    assert_eq!(unknown_receipt["hardware_gate"], Json::Null);

    let now = world.clock.now_ns();
    world
        .transport
        .push_packet(&mic_ref.id, GateState::Blocked, 1, now);
    world.harness.authority.poll_physical_gate();
    let receipt = set_privacy_block(&world, conn, &software, false).expect("policy write");
    assert_eq!(
        receipt["physical_gate_applicability"], "applicable",
        "blocked must dominate lost evidence for a software endpoint"
    );
    assert_eq!(receipt["hardware_gate"], true);
    assert_eq!(receipt["capture_allowed"], false);
    expect_error(
        capture_attempt(&world, conn, &software, &software_binding),
        ERR_NOT_AUTHORIZED,
    );

    world.clock.advance(1);
    let open_at = world.clock.now_ns();
    world
        .transport
        .push_packet(&mic_ref.id, GateState::Open, 2, open_at);
    world
        .transport
        .push_packet(&mic2_ref.id, GateState::Open, 1, open_at);
    world.harness.authority.poll_physical_gate();
    capture_attempt(&world, conn, &software, &software_binding)
        .expect("all upstream microphones open");
    assert_eq!(world.transport.gate_count(), 2);
}

#[test]
fn privacy_block_receipt_reflects_post_write_gate_and_unproven_stop() {
    let raw = raw_graph(true, true);
    let (world, mic, _, _) = admit_ok(&raw);
    let conn = world
        .harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    register_authored_role(
        &world.harness,
        "shell",
        &peer_a(),
        &context_a(),
        120_000_000_000,
    );
    let now = world.clock.now_ns();
    world
        .transport
        .push_packet(&mic.id, GateState::Open, 1, now);
    world.harness.authority.poll_physical_gate();
    let max_age = world.runtime.max_age_ns();
    world
        .harness
        .backend
        .set_privacy_block_delay(Some(Duration::from_millis(80)));
    let clock = world.clock.clone();
    let advancer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(20));
        clock.advance(max_age);
    });
    let delayed = set_privacy_block(&world, conn, &mic, false).expect("slow policy write");
    advancer.join().unwrap();
    world.harness.backend.set_privacy_block_delay(None);
    assert_eq!(delayed["status"], "applied");
    assert_eq!(
        delayed["physical_gate_applicability"], "unknown",
        "the receipt must use evidence current at response time, not the request snapshot"
    );
    assert_eq!(delayed["hardware_gate"], Json::Null);
    assert_eq!(delayed["capture_allowed"], false);

    let (world2, mic2, _, _) = admit_ok(&raw);
    let conn2 = world2
        .harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    register_authored_role(
        &world2.harness,
        "shell",
        &peer_a(),
        &context_a(),
        120_000_000_000,
    );
    let binding2 = capture_binding(&world2, conn2, &mic2);
    let now2 = world2.clock.now_ns();
    world2
        .transport
        .push_packet(&mic2.id, GateState::Open, 1, now2);
    world2.harness.authority.poll_physical_gate();
    let accepted = capture_attempt(&world2, conn2, &mic2, &binding2).expect("active capture");
    let offer = accepted["media_offer"].as_str().unwrap().to_string();
    let (_, fd) = take_media(&world2.harness, conn2, &offer).unwrap();
    confirm_media(&world2.harness, conn2, &offer, &fd, StreamCategory::Capture).unwrap();
    world2
        .harness
        .backend
        .set_close_failure(Some("fixture stop failure"));
    let unproven = set_privacy_block(&world2, conn2, &mic2, true).expect("policy write with stop");
    let _ = binding2;
    assert_eq!(unproven["status"], "unknown");
    assert_eq!(unproven["quarantined"], true);
    assert_eq!(unproven["error"], "privacy_block_stop_unverified");
    assert_eq!(unproven["policy_blocked"], true);
    assert_eq!(unproven["stopped"], 0);
    assert_eq!(unproven["unproven"], 1);
}

fn start_capture_attempt(world: &TestWorld) -> (u64, Ref, Ref) {
    let conn = world
        .harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    register_authored_role(
        &world.harness,
        "shell",
        &peer_a(),
        &context_a(),
        120_000_000_000,
    );
    let mic = world.capture_by_name("Internal Mic");
    let binding = capture_binding(world, conn, &mic);
    (conn, mic, binding)
}

#[test]
fn gate_clock_boundaries_reject_pre_watch_future_backwards_and_exact_expiry() {
    let raw = raw_graph(true, true);

    let (world, _, _, _) = admit_ok(&raw);
    let (conn, mic, binding) = start_capture_attempt(&world);
    let start = world.clock.now_ns();
    world
        .transport
        .push_packet(&mic.id, GateState::Open, 1, start - 1);
    world.harness.authority.poll_physical_gate();
    expect_error(
        capture_attempt(&world, conn, &mic, &binding),
        ERR_AUTHORITY_UNAVAILABLE,
    );

    let (world, mic, _, _) = admit_ok(&raw);
    let conn = world
        .harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    register_authored_role(
        &world.harness,
        "shell",
        &peer_a(),
        &context_a(),
        120_000_000_000,
    );
    let binding = capture_binding(&world, conn, &mic);
    let now = world.clock.now_ns();
    world
        .transport
        .push_packet(&mic.id, GateState::Open, 1, now);
    world.harness.authority.poll_physical_gate();
    world.clock.advance(world.runtime.max_age_ns() - 1);
    capture_attempt(&world, conn, &mic, &binding)
        .expect("age just below the maximum remains valid");
    world.clock.advance(1);
    world.harness.authority.poll_physical_gate();
    let (_, capture, _) = world.harness.authority.endpoints();
    let mic_state = capture
        .iter()
        .find(|endpoint| endpoint.reference == mic)
        .unwrap();
    assert_eq!(
        mic_state.physical_gate_applicability,
        Some(PhysicalGateApplicability::Unknown),
        "age equal to max_age_ns must be expired"
    );

    let (world, _, _, _) = admit_ok(&raw);
    let conn = world
        .harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    register_authored_role(
        &world.harness,
        "shell",
        &peer_a(),
        &context_a(),
        120_000_000_000,
    );
    let mic = world.capture_by_name("Internal Mic");
    let binding = capture_binding(&world, conn, &mic);
    let start = world.clock.now_ns();
    world
        .transport
        .push_packet(&mic.id, GateState::Open, 1, start + 10);
    world.harness.authority.poll_physical_gate();
    expect_error(
        capture_attempt(&world, conn, &mic, &binding),
        ERR_AUTHORITY_UNAVAILABLE,
    );

    let (world, _, _, _) = admit_ok(&raw);
    let conn = world
        .harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    register_authored_role(
        &world.harness,
        "shell",
        &peer_a(),
        &context_a(),
        120_000_000_000,
    );
    let mic = world.capture_by_name("Internal Mic");
    let binding = capture_binding(&world, conn, &mic);
    let start = world.clock.now_ns();
    world.clock.advance(40);
    world
        .transport
        .push_packet(&mic.id, GateState::Open, 1, start + 20);
    world.harness.authority.poll_physical_gate();
    world
        .transport
        .push_packet(&mic.id, GateState::Open, 2, start + 10);
    world.harness.authority.poll_physical_gate();
    expect_error(
        capture_attempt(&world, conn, &mic, &binding),
        ERR_AUTHORITY_UNAVAILABLE,
    );

    let (world, _, _, _) = admit_ok(&raw);
    let conn = world
        .harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    register_authored_role(
        &world.harness,
        "shell",
        &peer_a(),
        &context_a(),
        120_000_000_000,
    );
    let mic = world.capture_by_name("Internal Mic");
    let binding = capture_binding(&world, conn, &mic);
    let now = world.clock.now_ns();
    world
        .transport
        .push_packet(&mic.id, GateState::Open, 1, now);
    world.harness.authority.poll_physical_gate();
    world.clock.set(0);
    world.harness.authority.poll_physical_gate();
    expect_error(
        capture_attempt(&world, conn, &mic, &binding),
        ERR_AUTHORITY_UNAVAILABLE,
    );
}

#[test]
fn self_generated_software_needs_positive_proof_and_unknown_branches_fail_closed() {
    let raw = raw_graph_with_self_generated_software();
    let world = TestWorld::new(raw.clone());
    assert!(world.admit(&raw));
    let conn = world
        .harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    register_authored_role(
        &world.harness,
        "shell",
        &peer_a(),
        &context_a(),
        120_000_000_000,
    );
    let software = world.capture_by_name("Self Generated Capture");
    let (_, capture, _) = world.harness.authority.endpoints();
    let software_state = capture
        .iter()
        .find(|endpoint| endpoint.reference == software)
        .unwrap();
    assert_eq!(
        software_state.physical_gate_applicability,
        Some(PhysicalGateApplicability::NotApplicable)
    );
    let binding = capture_binding(&world, conn, &software);
    capture_attempt(&world, conn, &software, &binding)
        .expect("positive self-generated proof is not applicable");

    let mut incomplete = raw.clone();
    incomplete.raw_enumeration_complete = false;
    let incomplete_world = TestWorld::new(incomplete.clone());
    assert!(!incomplete_world.admit(&incomplete));
    assert_eq!(incomplete_world.transport.exchange_calls(), 0);
    let conn = incomplete_world
        .harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    register_authored_role(
        &incomplete_world.harness,
        "shell",
        &peer_a(),
        &context_a(),
        120_000_000_000,
    );
    let endpoint = incomplete_world.capture_by_name("Self Generated Capture");
    let installed = capture_binding(&incomplete_world, conn, &endpoint);
    expect_error(
        capture_attempt(&incomplete_world, conn, &endpoint, &installed),
        ERR_AUTHORITY_UNAVAILABLE,
    );
    assert_eq!(incomplete_world.harness.backend.open_stream_count(), 0);

    let mut unknown_branch = raw.clone();
    let node = unknown_branch
        .raw_nodes
        .iter_mut()
        .find(|node| node.node_id == 25)
        .unwrap();
    node.input_ports = 1;
    node.self_generated = false;
    unknown_branch.raw_links.push(RawGraphLink {
        output_node_id: 99,
        output_port_id: 0,
        input_node_id: 25,
        input_port_id: 0,
    });
    let unknown_world = TestWorld::new(unknown_branch.clone());
    assert!(!unknown_world.admit(&unknown_branch));
    assert_eq!(unknown_world.transport.exchange_calls(), 0);
    assert!(unknown_world.runtime.admitted().is_none());
}

#[test]
fn gate_loss_and_unrelated_binding_change_keep_independent_paths_open() {
    let mut raw = raw_graph(true, true);
    add_self_generated_software(&mut raw);
    raw.playback_endpoints.push(PlaybackEndpoint {
        reference: raw_playback_ref(),
        name: "Test Playback".into(),
        card: Some(raw_card_ref()),
        profile: None,
        port: None,
        control_ref: None,
        hardware_level: None,
        scope: Some("system".into()),
        is_available: true,
    });
    let world = TestWorld::new(raw.clone());
    assert!(world.admit(&raw));
    let conn = world
        .harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    register_authored_role(
        &world.harness,
        "shell",
        &peer_a(),
        &context_a(),
        120_000_000_000,
    );
    let mic = world.capture_by_name("Internal Mic");
    let line = world.capture_by_name("Line In");
    let software_b = world.capture_by_name("Self Generated Capture");
    let playback = raw_playback_ref();
    let mic_binding = capture_binding(&world, conn, &mic);
    let line_binding = capture_binding(&world, conn, &line);
    let software_b_binding = capture_binding(&world, conn, &software_b);
    let playback_binding = world
        .harness
        .authority
        .install_binding(
            context_a().seat.unwrap(),
            playback.clone(),
            BindingMode::StreamRoute,
        )
        .unwrap()
        .reference;
    let now = world.clock.now_ns();
    world
        .transport
        .push_packet(&mic.id, GateState::Open, 1, now);
    world.harness.authority.poll_physical_gate();
    active_stream(
        &world.harness,
        conn,
        &context_a(),
        StreamCategory::Capture,
        &line_binding,
        &line,
    );
    active_stream(
        &world.harness,
        conn,
        &context_a(),
        StreamCategory::Capture,
        &software_b_binding,
        &software_b,
    );
    active_stream(
        &world.harness,
        conn,
        &context_a(),
        StreamCategory::Playback,
        &playback_binding,
        &playback,
    );
    assert_eq!(world.harness.backend.open_stream_count(), 3);

    world.probe.set_unavailable(PUBLISHER_UNIT);
    world.harness.authority.poll_physical_gate();
    assert_eq!(world.harness.backend.open_stream_count(), 3);
    expect_error(
        capture_attempt(&world, conn, &mic, &mic_binding),
        ERR_AUTHORITY_UNAVAILABLE,
    );

    let renew = TestWorld::new(raw.clone());
    assert!(renew.admit(&raw));
    let conn = renew
        .harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    register_authored_role(
        &renew.harness,
        "shell",
        &peer_a(),
        &context_a(),
        120_000_000_000,
    );
    let mic = renew.capture_by_name("Internal Mic");
    let line = renew.capture_by_name("Line In");
    let software_a = renew.capture_by_name("Software Capture");
    let software_b = renew.capture_by_name("Self Generated Capture");
    let line_binding = capture_binding(&renew, conn, &line);
    let software_a_binding = capture_binding(&renew, conn, &software_a);
    let software_b_binding = capture_binding(&renew, conn, &software_b);
    let playback_binding = renew
        .harness
        .authority
        .install_binding(
            context_a().seat.unwrap(),
            raw_playback_ref(),
            BindingMode::StreamRoute,
        )
        .unwrap()
        .reference;
    let now = renew.clock.now_ns();
    renew
        .transport
        .push_packet(&mic.id, GateState::Open, 1, now);
    renew.harness.authority.poll_physical_gate();
    active_stream(
        &renew.harness,
        conn,
        &context_a(),
        StreamCategory::Capture,
        &line_binding,
        &line,
    );
    active_stream(
        &renew.harness,
        conn,
        &context_a(),
        StreamCategory::Capture,
        &software_b_binding,
        &software_b,
    );
    active_stream(
        &renew.harness,
        conn,
        &context_a(),
        StreamCategory::Playback,
        &playback_binding,
        &raw_playback_ref(),
    );
    active_stream(
        &renew.harness,
        conn,
        &context_a(),
        StreamCategory::Capture,
        &software_a_binding,
        &software_a,
    );
    assert_eq!(renew.harness.backend.open_stream_count(), 4);
    let mut changed = base_bindings();
    changed.inputs[0].binding_generation = "b7777777777777777777777777777777".into();
    renew.records.set_bindings(Ok(changed));
    renew.harness.authority.poll_physical_gate();
    assert_eq!(
        renew.harness.backend.open_stream_count(),
        3,
        "only the microphone and its software ancestor lose their streams"
    );

    let unavailable = TestWorld::new(raw.clone());
    assert!(unavailable.admit(&raw));
    let conn = unavailable
        .harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    register_authored_role(
        &unavailable.harness,
        "shell",
        &peer_a(),
        &context_a(),
        120_000_000_000,
    );
    let mic = unavailable.capture_by_name("Internal Mic");
    let line = unavailable.capture_by_name("Line In");
    let software_b = unavailable.capture_by_name("Self Generated Capture");
    let mic_binding = capture_binding(&unavailable, conn, &mic);
    let line_binding = capture_binding(&unavailable, conn, &line);
    let software_b_binding = capture_binding(&unavailable, conn, &software_b);
    let playback_binding = unavailable
        .harness
        .authority
        .install_binding(
            context_a().seat.unwrap(),
            raw_playback_ref(),
            BindingMode::StreamRoute,
        )
        .unwrap()
        .reference;
    let now = unavailable.clock.now_ns();
    unavailable
        .transport
        .push_packet(&mic.id, GateState::Open, 1, now);
    unavailable.harness.authority.poll_physical_gate();
    active_stream(
        &unavailable.harness,
        conn,
        &context_a(),
        StreamCategory::Capture,
        &line_binding,
        &line,
    );
    active_stream(
        &unavailable.harness,
        conn,
        &context_a(),
        StreamCategory::Capture,
        &software_b_binding,
        &software_b,
    );
    active_stream(
        &unavailable.harness,
        conn,
        &context_a(),
        StreamCategory::Playback,
        &playback_binding,
        &raw_playback_ref(),
    );
    assert_eq!(unavailable.harness.backend.open_stream_count(), 3);
    unavailable.records.set_bindings(Err(GateError::unavailable(
        "graph bindings record unavailable",
    )));
    unavailable.harness.authority.poll_physical_gate();
    assert_eq!(
        unavailable.harness.backend.open_stream_count(),
        2,
        "record-dependent line input loses proof while self-generated software and playback stay usable"
    );
    expect_error(
        capture_attempt(&unavailable, conn, &line, &line_binding),
        ERR_AUTHORITY_UNAVAILABLE,
    );
    expect_error(
        capture_attempt(&unavailable, conn, &mic, &mic_binding),
        ERR_AUTHORITY_UNAVAILABLE,
    );
    let (_, capture, _) = unavailable.harness.authority.endpoints();
    let software_b_state = capture
        .iter()
        .find(|endpoint| endpoint.reference == software_b)
        .unwrap();
    assert_eq!(
        software_b_state.physical_gate_applicability,
        Some(PhysicalGateApplicability::NotApplicable)
    );
}

#[test]
fn startup_without_bindings_keeps_capture_closed_while_playback_loads() {
    let raw = raw_graph_with_playback();
    let world = TestWorld::new_with_initial(raw.clone(), GraphSnapshot::empty());
    world
        .records
        .set_bindings(Err(GateError::unavailable("graph bindings unavailable")));
    assert!(!world
        .harness
        .authority
        .admit_physical_gate_with_raw(&raw, GROUP));
    let conn = world
        .harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    register_authored_role(
        &world.harness,
        "shell",
        &peer_a(),
        &context_a(),
        120_000_000_000,
    );
    let playback_binding = world
        .harness
        .authority
        .install_binding(
            context_a().seat.unwrap(),
            raw_playback_ref(),
            BindingMode::StreamRoute,
        )
        .unwrap()
        .reference;
    active_stream(
        &world.harness,
        conn,
        &context_a(),
        StreamCategory::Playback,
        &playback_binding,
        &raw_playback_ref(),
    );
    let mic = world.capture_by_name("Internal Mic");
    let mic_binding = capture_binding(&world, conn, &mic);
    expect_error(
        capture_attempt(&world, conn, &mic, &mic_binding),
        ERR_AUTHORITY_UNAVAILABLE,
    );
    assert_eq!(world.harness.backend.open_stream_count(), 1);
}

#[test]
fn protected_gate_diagnostics_file_is_private_complete_and_bounded() {
    let raw = raw_graph(true, true);
    let (world, mic, _, _) = admit_ok(&raw);
    let directory = unique_temp_dir("diagnostics");
    let path = directory.join("gate-diagnostics.json");
    world
        .harness
        .authority
        .set_gate_diagnostics_path(Some(path.clone()));
    world
        .harness
        .authority
        .write_protected_gate_diagnostics()
        .expect("write diagnostics");
    let metadata = std::fs::metadata(&path).unwrap();
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    let value: Json = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let candidate = value["candidates"]
        .as_array()
        .unwrap()
        .last()
        .expect("candidate record");
    assert_eq!(
        candidate["request_id"].as_str().unwrap().len(),
        32,
        "diagnostics must associate the request id"
    );
    assert_eq!(candidate["result"], "admitted");
    assert_eq!(candidate["group_generation"], GROUP);
    assert!(candidate["graph_revision"].as_u64().unwrap() >= 1);
    assert!(candidate["catalog_revision"].as_u64().unwrap() >= 1);
    assert_eq!(value["registrar_generation"], REGISTRAR_GEN);
    assert!(value["binding_generations"]["card:100"].is_string());
    assert!(value["binding_generations"]["input:201"].is_string());
    assert!(!value["binding_generations"].as_object().unwrap().is_empty());
    let conn = world
        .harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let public_readback = read_json(&world.harness, conn, None).to_string();
    assert!(!public_readback.contains("graph_key"));

    let now = world.clock.now_ns();
    world
        .transport
        .push_packet(&mic.id, GateState::Unknown, 1, now);
    world.harness.authority.poll_physical_gate();
    world
        .harness
        .authority
        .write_protected_gate_diagnostics()
        .unwrap();
    let after: Json = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert!(!after["losses"].as_array().unwrap().is_empty());
    assert!(after["losses"]
        .as_array()
        .unwrap()
        .iter()
        .all(|loss| loss["at_ns"].as_u64().is_some()));

    let bounded_raw = raw_graph(true, false);
    let bounded = TestWorld::new(bounded_raw.clone());
    for _ in 0..100 {
        assert!(bounded.admit(&bounded_raw));
    }
    let diagnostics = bounded.runtime.diagnostics();
    assert!(diagnostics.candidates.len() <= 64);
    assert!(diagnostics.candidates.len() >= 64);
    assert!(diagnostics.losses.len() <= 128);
    assert!(diagnostics.key_events.len() <= 256);
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn cross_card_input_binding_is_rejected_with_two_valid_cards() {
    let grant_b = "88888888888888888888888888888888";
    let device_b = "99999999999999999999999999999999";
    let actual_b = "abababababababababababababababab";
    let source_b = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
    let device = DeviceGrantsRecord::from_bytes(
        serde_json::to_vec(&json!({
            "v": 1,
            "grants": [
                {
                    "grant": GRANT,
                    "device_instance": DEVICE,
                    "inputs": [
                        {"actual_input": ACTUAL_MIC, "capability": "microphone", "source": SOURCE},
                        {"actual_input": ACTUAL_LINE, "capability": "non_microphone_capture", "source": null}
                    ]
                },
                {
                    "grant": grant_b,
                    "device_instance": device_b,
                    "inputs": [
                        {"actual_input": actual_b, "capability": "microphone", "source": source_b}
                    ]
                }
            ]
        }))
        .unwrap()
        .as_slice(),
    )
    .unwrap();
    let bindings = |mic_card_serial: u64| {
        GraphBindingsRecord::from_bytes(
            serde_json::to_vec(&json!({
                "v": 1,
                "group_generation": GROUP,
                "registrar_generation": REGISTRAR_GEN,
                "cards": [
                    {
                        "serial": 100,
                        "grant": GRANT,
                        "device_instance": DEVICE,
                        "binding_generation": "b1000000000000000000000000000000"
                    },
                    {
                        "serial": 300,
                        "grant": grant_b,
                        "device_instance": device_b,
                        "binding_generation": "b3000000000000000000000000000000"
                    }
                ],
                "inputs": [
                    {
                        "serial": 201,
                        "card_serial": mic_card_serial,
                        "actual_input": ACTUAL_MIC,
                        "binding_generation": "b2010000000000000000000000000000"
                    },
                    {
                        "serial": 202,
                        "card_serial": 100,
                        "actual_input": ACTUAL_LINE,
                        "binding_generation": "b2020000000000000000000000000000"
                    }
                ]
            }))
            .unwrap()
            .as_slice(),
        )
        .unwrap()
    };
    let mut raw = raw_graph(true, true);
    raw.cards.push(AudioCard {
        reference: Ref::new(
            "audio_card",
            "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1",
            "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1",
        ),
        name: "Second Card".into(),
        active_profile: None,
        hardware_generation: "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1".into(),
        raw_serial: Some(300),
    });

    let cross = TestWorld::new(raw.clone());
    cross.records.set_device(Ok(device.clone()));
    cross.records.set_bindings(Ok(bindings(300)));
    assert!(
        !cross.admit(&raw),
        "an input bound to another valid card must still be rejected"
    );
    assert_eq!(cross.transport.exchange_calls(), 0);

    let control = TestWorld::new(raw.clone());
    control.records.set_device(Ok(device));
    control.records.set_bindings(Ok(bindings(100)));
    assert!(control.admit(&raw));
}

#[test]
fn aborted_pending_admission_is_not_published_and_forces_a_new_revision() {
    let raw = raw_graph(true, true);
    let world = TestWorld::new(raw.clone());
    assert!(world.admit(&raw));
    let first_revision = world.runtime.admitted().unwrap().graph_revision;
    world
        .runtime
        .abort_pending_admission("supervisor_admission_changed_before_publication");
    assert!(world.runtime.admitted().is_none());
    assert!(world.admit(&raw));
    assert!(world.runtime.admitted().unwrap().graph_revision > first_revision);
}
