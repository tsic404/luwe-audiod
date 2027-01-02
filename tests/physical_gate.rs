mod common;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use luwe_audiod::adapters::{FixtureBackend, GraphSnapshot, RawGraphLink, RawGraphNode};
use luwe_audiod::audio::AudioAuthority;
use luwe_audiod::client::AudioClient;
use luwe_audiod::identity::{
    current_process_ref, Clock, ManualClock, StaticDirectory, TrustedUidRoleIssuer,
};
use luwe_audiod::ipc::{recv_datagram, spawn_control_server, QueueAuthenticator};
use luwe_audiod::model::{
    AudioCard, BindingMode, CaptureEndpoint, HardwareLevel, MonitorEndpoint, PlaybackEndpoint,
    StreamCategory,
};
use luwe_audiod::physical_gate::{
    read_protected_bytes, read_protected_bytes_for_writer, verify_pipewire_graph_peer,
    AdmissionBinding, AdmissionMemberInstance, AdmissionMemberProcess, AdmissionMembersProjection,
    AdmissionMembersProof, AdmissionMembersSnapshot, AdmissionMembersSource, AdmittedGate,
    Candidate, CandidateCard, CandidateHardwareEndpoint, CandidateSoftwareEndpoint,
    CandidateUpstreamInput, CatalogEndpointKind, CatalogSnapshot, DeviceGrantsRecord,
    ExchangeReadback, FileRecordSource, GateError, GateState, GateSubscriptionHandle, GateTarget,
    GateTransport, GraphBindingsRecord, MemberInstance, PhysicalGateApplicability,
    PhysicalGateConfig, PhysicalGateRuntime, ProtectedFileStamp, ProtectedRecordSource,
    PublicationConfirmation, RecordObservationStamp, SequenceIdGenerator, StatePacket,
    SystemManagerProbe, UnitInstance, PIPEWIRE_UNIT, WIREPLUMBER_UNIT,
};
use luwe_audiod::protocol::{
    ProtocolError, Ref, ERR_AUTHORITY_UNAVAILABLE, ERR_NOT_AUTHORIZED, ERR_NOT_AVAILABLE,
};
use luwe_audiod::supervisor::{read_boot_id, SupervisorClient, SupervisorConfig};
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
const SUPERVISOR_INVOCATION: &str = "abababababababababababababababab";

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

fn device_grants_two_mics_and_line() -> DeviceGrantsRecord {
    DeviceGrantsRecord::from_bytes(
        &serde_json::to_vec(&json!({
            "v": 1,
            "grants": [{
                "grant": GRANT,
                "device_instance": DEVICE,
                "inputs": [
                    {"actual_input": ACTUAL_MIC, "capability": "microphone", "source": SOURCE},
                    {"actual_input": ACTUAL_MIC2, "capability": "microphone", "source": SOURCE2},
                    {"actual_input": ACTUAL_LINE, "capability": "non_microphone_capture", "source": null}
                ]
            }]
        }))
        .unwrap(),
    )
    .unwrap()
}

fn bindings_two_mics_and_line() -> GraphBindingsRecord {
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

fn raw_graph_two_mics_and_line() -> GraphSnapshot {
    let mut graph = raw_graph_two_mics();
    let card = raw_card_ref();
    graph.capture_endpoints.push(CaptureEndpoint {
        reference: raw_line_ref(),
        name: "Line In".into(),
        card: Some(card),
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
    });
    graph.raw_nodes.push(RawGraphNode {
        node_id: 22,
        media_class: "Audio/Source".into(),
        device_id: Some(10),
        serial: Some(202),
        input_ports: 0,
        output_ports: 0,
        self_generated: false,
    });
    graph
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
    graph.monitor_endpoints.push(MonitorEndpoint {
        reference: Ref::new(
            "monitor_endpoint",
            "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
            "a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2",
        ),
        name: "Test Monitor".into(),
        playback_endpoint: raw_playback_ref(),
        audience: "same_audience".into(),
        is_available: true,
    });
    graph
}

fn raw_graph_with_unrelated_sink(mut graph: GraphSnapshot) -> GraphSnapshot {
    graph.raw_nodes.push(RawGraphNode {
        node_id: 90,
        media_class: "Audio/Sink".into(),
        device_id: None,
        serial: Some(990),
        input_ports: 1,
        output_ports: 0,
        self_generated: false,
    });
    graph.raw_links.push(RawGraphLink {
        output_node_id: 22,
        output_port_id: 0,
        input_node_id: 90,
        input_port_id: 0,
    });
    graph
}

fn reject_admission_after_authority_accepts(world: &TestWorld, raw: &GraphSnapshot) {
    let changed = raw_graph_with_unrelated_sink(raw.clone());
    let current = raw.clone();
    let mut calls = 0usize;
    let accepted = world
        .harness
        .authority
        .admit_physical_gate_for_group(raw, GROUP, move || {
            calls += 1;
            Ok(if calls >= 5 {
                changed.clone()
            } else {
                current.clone()
            })
        });
    assert!(
        !accepted,
        "the admission must be rejected at final confirmation after the authority accepted its candidate"
    );
    assert_eq!(
        world.transport.exchange_calls(),
        2,
        "one candidate submission and one readback are expected"
    );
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

type FreshUnitHook = Arc<dyn Fn(&str) + Send + Sync>;

struct FakeProbe {
    units: Mutex<BTreeMap<String, UnitInstance>>,
    fresh_hook: Mutex<Option<FreshUnitHook>>,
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
                    exec_main_start_monotonic_ns: Some(500_000_000),
                },
            );
        }
        Self {
            units: Mutex::new(units),
            fresh_hook: Mutex::new(None),
        }
    }

    fn set_fresh_hook(&self, hook: FreshUnitHook) {
        *self.fresh_hook.lock().unwrap() = Some(hook);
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

    fn set_start_time(&self, unit: &str, start_ns: u64) {
        if let Some(instance) = self.units.lock().unwrap().get_mut(unit) {
            instance.exec_main_start_monotonic_ns = Some(start_ns);
        }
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

    fn unit_instance_fresh(&self, unit: &str) -> Result<UnitInstance, GateError> {
        let hook = self.fresh_hook.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook(unit);
        }
        self.unit_instance(unit)
    }
}

struct FakeMembersState {
    projection: AdmissionMembersProjection,
    epoch: u64,
    processes: BTreeMap<String, AdmissionMemberProcess>,
    instances: BTreeMap<String, (String, u32)>,
    fail_read: Option<String>,
    graph_peer_ok: bool,
}

struct FakeAdmissionMembers {
    state: Mutex<FakeMembersState>,
    verify_calls: AtomicUsize,
    verify_hook: Mutex<Option<MemberVerifyHook>>,
}

type MemberVerifyHook = Arc<dyn Fn(usize) + Send + Sync>;

impl FakeAdmissionMembers {
    fn new(epoch: u64) -> Self {
        let audiod = AdmissionMemberInstance {
            unit: AUDIOD_UNIT.to_string(),
            invocation_id: AUDIOD_GEN.to_string(),
            main_pid: std::process::id(),
            start_ns: 100_000,
            cgroup: "/luwe.slice/luwe-audio.slice/luwe-audiod.service".into(),
            cgroup_id: 1001,
        };
        let wireplumber = AdmissionMemberInstance {
            unit: WIREPLUMBER_UNIT.to_string(),
            invocation_id: REGISTRAR_GEN.to_string(),
            main_pid: 1004,
            start_ns: 500_000_000,
            cgroup: "/luwe.slice/luwe-audio.slice/luwe-audio-wireplumber.service".into(),
            cgroup_id: 1002,
        };
        let pipewire = AdmissionMemberInstance {
            unit: PIPEWIRE_UNIT.to_string(),
            invocation_id: "14141414141414141414141414141414".into(),
            main_pid: 1005,
            start_ns: 600_000_000,
            cgroup: "/luwe.slice/luwe-audio.slice/luwe-audio-pipewire.service".into(),
            cgroup_id: 1003,
        };
        let mut processes = BTreeMap::new();
        let mut instances = BTreeMap::new();
        for member in [&audiod, &wireplumber, &pipewire] {
            processes.insert(
                member.unit.clone(),
                AdmissionMemberProcess {
                    pid: member.main_pid,
                    start_ticks: member.start_ns,
                    cgroup: member.cgroup.clone(),
                    cgroup_id: member.cgroup_id,
                },
            );
            instances.insert(
                member.unit.clone(),
                (member.invocation_id.clone(), member.main_pid),
            );
        }
        Self {
            state: Mutex::new(FakeMembersState {
                projection: AdmissionMembersProjection {
                    v: 1,
                    boot: read_boot_id().expect("kernel boot id"),
                    group: GROUP.to_string(),
                    supervisor: SUPERVISOR_INVOCATION.to_string(),
                    epoch,
                    audiod,
                    wireplumber,
                    pipewire,
                },
                epoch,
                processes,
                instances,
                fail_read: None,
                graph_peer_ok: true,
            }),
            verify_calls: AtomicUsize::new(0),
            verify_hook: Mutex::new(None),
        }
    }

    fn mutate(&self, action: impl FnOnce(&mut FakeMembersState)) {
        action(&mut self.state.lock().unwrap());
    }

    fn advance_epoch(&self) {
        self.mutate(|state| {
            state.epoch += 2;
            state.projection.epoch = state.epoch;
        });
    }

    fn epoch(&self) -> u64 {
        self.state.lock().unwrap().epoch
    }

    fn replace_live_member(&self, unit: &str, invocation_id: &str, main_pid: u32, start_ns: u64) {
        self.mutate(|state| {
            state
                .instances
                .insert(unit.to_string(), (invocation_id.to_string(), main_pid));
            state.processes.insert(
                unit.to_string(),
                AdmissionMemberProcess {
                    pid: main_pid,
                    start_ticks: start_ns,
                    cgroup: state
                        .processes
                        .get(unit)
                        .map(|process| process.cgroup.clone())
                        .unwrap_or_default(),
                    cgroup_id: state
                        .processes
                        .get(unit)
                        .map(|process| process.cgroup_id)
                        .unwrap_or(0),
                },
            );
        });
    }

    fn set_verify_hook(&self, hook: MemberVerifyHook) {
        *self.verify_hook.lock().unwrap() = Some(hook);
    }

    fn set_graph_peer_ok(&self, ok: bool) {
        self.mutate(|state| {
            state.graph_peer_ok = ok;
        });
    }
}

impl AdmissionMembersSource for FakeAdmissionMembers {
    fn read(&self) -> Result<AdmissionMembersSnapshot, GateError> {
        let state = self.state.lock().unwrap();
        if let Some(detail) = &state.fail_read {
            return Err(GateError::unavailable(detail.clone()));
        }
        let projection = state.projection.clone();
        let epoch = state.epoch;
        let peer_ok = state.graph_peer_ok;
        drop(state);
        if !peer_ok {
            return Err(GateError::unavailable(
                "fake PipeWire graph peer does not belong to the certified instance",
            ));
        }
        let audiod_process = self.verify_instance(&projection.audiod, &projection.audiod.unit)?;
        let wireplumber_process =
            self.verify_instance(&projection.wireplumber, &projection.wireplumber.unit)?;
        let pipewire_process =
            self.verify_instance(&projection.pipewire, &projection.pipewire.unit)?;
        Ok(AdmissionMembersSnapshot {
            proof: AdmissionMembersProof {
                projection,
                members_stamp: ProtectedFileStamp {
                    device: 1,
                    inode: epoch,
                    size: 1,
                    mtime_sec: 0,
                    mtime_nsec: 0,
                    ctime_sec: 0,
                    ctime_nsec: 0,
                },
                epoch_stamp: ProtectedFileStamp {
                    device: 1,
                    inode: epoch,
                    size: 8,
                    mtime_sec: 0,
                    mtime_nsec: 0,
                    ctime_sec: 0,
                    ctime_nsec: 0,
                },
                audiod_process,
                wireplumber_process,
                pipewire_process,
            },
        })
    }

    fn verify_instance(
        &self,
        member: &AdmissionMemberInstance,
        expected_unit: &str,
    ) -> Result<AdmissionMemberProcess, GateError> {
        if member.unit != expected_unit {
            return Err(GateError::unavailable(
                "fake admission member unit mismatch",
            ));
        }
        let state = self.state.lock().unwrap();
        let process = state
            .processes
            .get(expected_unit)
            .cloned()
            .ok_or_else(|| GateError::unavailable("fake admission member is missing"))?;
        if state.instances.get(expected_unit)
            != Some(&(member.invocation_id.clone(), member.main_pid))
            || process.pid != member.main_pid
            || process.start_ticks != member.start_ns
            || process.cgroup != member.cgroup
            || process.cgroup_id != member.cgroup_id
        {
            return Err(GateError::unavailable(
                "fake admission member instance does not match",
            ));
        }
        Ok(process)
    }

    fn verify_live(&self, proof: &AdmissionMembersProof) -> Result<(), GateError> {
        let call = self.verify_calls.fetch_add(1, Ordering::SeqCst) + 1;
        let hook = self.verify_hook.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook(call);
        }
        let state = self.state.lock().unwrap();
        if !state.graph_peer_ok {
            return Err(GateError::unavailable(
                "fake PipeWire graph peer does not belong to the certified instance",
            ));
        }
        for (member, process) in [
            (&proof.projection.audiod, &proof.audiod_process),
            (&proof.projection.wireplumber, &proof.wireplumber_process),
            (&proof.projection.pipewire, &proof.pipewire_process),
        ] {
            let current =
                state.processes.get(&member.unit).cloned().ok_or_else(|| {
                    GateError::unavailable("the fake admission member disappeared")
                })?;
            if state.instances.get(&member.unit)
                != Some(&(member.invocation_id.clone(), member.main_pid))
                || current != *process
            {
                return Err(GateError::unavailable(
                    "the fake admission member was replaced",
                ));
            }
        }
        Ok(())
    }

    fn verify_epoch(&self, proof: &AdmissionMembersProof) -> Result<(), GateError> {
        let state = self.state.lock().unwrap();
        if state.epoch != proof.projection.epoch {
            return Err(GateError::unavailable(
                "the fake authoritative admission epoch changed",
            ));
        }
        Ok(())
    }
}

struct PauseCall {
    skip: usize,
    go: std::sync::mpsc::Sender<()>,
    done: std::sync::mpsc::Receiver<()>,
}

struct InterleavingClock {
    now_ns: Mutex<u64>,
    pause: Mutex<Option<PauseCall>>,
}

impl InterleavingClock {
    fn new(now_ns: u64) -> Self {
        Self {
            now_ns: Mutex::new(now_ns),
            pause: Mutex::new(None),
        }
    }

    fn advance(&self, delta_ns: u64) {
        *self.now_ns.lock().unwrap() += delta_ns;
    }

    fn arm_pause(
        &self,
        skip: usize,
        go: std::sync::mpsc::Sender<()>,
        done: std::sync::mpsc::Receiver<()>,
    ) {
        *self.pause.lock().unwrap() = Some(PauseCall { skip, go, done });
    }
}

impl Clock for InterleavingClock {
    fn now_ns(&self) -> u64 {
        let plan = {
            let mut pause = self.pause.lock().unwrap();
            match pause.as_mut() {
                Some(plan) if plan.skip == 0 => pause.take(),
                Some(plan) => {
                    plan.skip -= 1;
                    None
                }
                None => None,
            }
        };
        if let Some(plan) = plan {
            let sampled = *self.now_ns.lock().unwrap();
            let _ = plan.go.send(());
            let _ = plan.done.recv_timeout(Duration::from_secs(2));
            return sampled;
        }
        *self.now_ns.lock().unwrap()
    }
}

struct FailingPollClock {
    now_ns: Mutex<u64>,
    fail_on_call: AtomicUsize,
    calls: AtomicUsize,
}

impl FailingPollClock {
    fn new(now_ns: u64, fail_on_call: usize) -> Self {
        Self {
            now_ns: Mutex::new(now_ns),
            fail_on_call: AtomicUsize::new(fail_on_call),
            calls: AtomicUsize::new(0),
        }
    }

    fn arm_fail(&self, call: usize) {
        self.fail_on_call.store(call, Ordering::SeqCst);
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Clock for FailingPollClock {
    fn now_ns(&self) -> u64 {
        let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        let fail_on_call = self.fail_on_call.load(Ordering::SeqCst);
        if fail_on_call > 0 && call == fail_on_call {
            0
        } else {
            *self.now_ns.lock().unwrap()
        }
    }
}

struct FakeRecords {
    state: Mutex<FakeRecordsState>,
    read_hook: Mutex<Option<RecordReadHook>>,
}

type RecordReadHook = Arc<dyn Fn(&str) + Send + Sync>;

struct FakeRecordsState {
    device: Result<DeviceGrantsRecord, GateError>,
    bindings: Result<GraphBindingsRecord, GateError>,
    catalog: Result<CatalogSnapshot, GateError>,
    device_stamp: u64,
    bindings_stamp: u64,
    catalog_stamp: u64,
    window_stamps: Option<(u64, u64, u64)>,
}

impl FakeRecords {
    fn new() -> Self {
        Self {
            state: Mutex::new(FakeRecordsState {
                device: Ok(base_device_grants()),
                bindings: Ok(base_bindings()),
                catalog: Err(GateError::unavailable("no current catalog")),
                device_stamp: 1,
                bindings_stamp: 1,
                catalog_stamp: 1,
                window_stamps: None,
            }),
            read_hook: Mutex::new(None),
        }
    }

    fn set_bindings(&self, bindings: Result<GraphBindingsRecord, GateError>) {
        let mut state = self.state.lock().unwrap();
        state.bindings = bindings;
        state.bindings_stamp += 1;
    }

    fn set_device(&self, device: Result<DeviceGrantsRecord, GateError>) {
        let mut state = self.state.lock().unwrap();
        state.device = device;
        state.device_stamp += 1;
    }

    fn set_catalog(&self, catalog: CatalogSnapshot) {
        let mut state = self.state.lock().unwrap();
        state.catalog = Ok(catalog);
        state.catalog_stamp += 1;
    }

    fn invoke_read_hook(&self, kind: &str) {
        let hook = self.read_hook.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook(kind);
        }
    }
}

impl ProtectedRecordSource for FakeRecords {
    fn device_grants(&self) -> Result<DeviceGrantsRecord, GateError> {
        self.device_grants_stamped().map(|(record, _)| record)
    }

    fn graph_bindings(&self) -> Result<GraphBindingsRecord, GateError> {
        self.graph_bindings_checked_stamped(None)
            .map(|(record, _)| record)
    }

    fn catalog_snapshot(&self) -> Result<CatalogSnapshot, GateError> {
        self.catalog_snapshot_stamped()
            .map(|(snapshot, _)| snapshot)
    }

    fn device_grants_stamped(
        &self,
    ) -> Result<(DeviceGrantsRecord, RecordObservationStamp), GateError> {
        let (value, stamp) = {
            let state = self.state.lock().unwrap();
            (state.device.clone(), state.device_stamp)
        };
        self.invoke_read_hook("device");
        value.map(|record| (record, RecordObservationStamp::Generation(stamp)))
    }

    fn graph_bindings_checked_stamped(
        &self,
        _writer_uid: Option<u32>,
    ) -> Result<(GraphBindingsRecord, RecordObservationStamp), GateError> {
        let (value, stamp) = {
            let state = self.state.lock().unwrap();
            (state.bindings.clone(), state.bindings_stamp)
        };
        self.invoke_read_hook("bindings");
        value.map(|record| (record, RecordObservationStamp::Generation(stamp)))
    }

    fn catalog_snapshot_stamped(
        &self,
    ) -> Result<(CatalogSnapshot, RecordObservationStamp), GateError> {
        let (value, stamp) = {
            let state = self.state.lock().unwrap();
            (state.catalog.clone(), state.catalog_stamp)
        };
        self.invoke_read_hook("catalog");
        value.map(|snapshot| (snapshot, RecordObservationStamp::Generation(stamp)))
    }

    fn begin_record_window(&self) -> Result<(), GateError> {
        let mut state = self.state.lock().unwrap();
        state.window_stamps = Some((
            state.device_stamp,
            state.bindings_stamp,
            state.catalog_stamp,
        ));
        Ok(())
    }

    fn verify_record_window(&self) -> Result<(), GateError> {
        let state = self.state.lock().unwrap();
        let current = (
            state.device_stamp,
            state.bindings_stamp,
            state.catalog_stamp,
        );
        if state.window_stamps.is_none() || state.window_stamps != Some(current) {
            return Err(GateError::unavailable(
                "a protected record changed after the final observation",
            ));
        }
        Ok(())
    }
}

struct FakeGateState {
    target: GateTarget,
    publisher_generation: String,
    watch: Option<GateTarget>,
    packets: VecDeque<Result<Option<StatePacket>, GateError>>,
    poll_hook: Option<Arc<dyn Fn() + Send + Sync>>,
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
        let hook = { self.state.lock().unwrap().poll_hook.take() };
        if let Some(hook) = hook {
            hook();
        }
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
    snapshot_mutator: Option<SnapshotMutator>,
    on_open_gate: Option<Arc<dyn Fn() + Send + Sync>>,
    on_verify_online: Option<Arc<dyn Fn() + Send + Sync>>,
    online: bool,
    card_refs: BTreeMap<String, Ref>,
    endpoint_refs: BTreeMap<String, Ref>,
    next_ref: u64,
    next_revision: u64,
    gates: BTreeMap<String, Arc<Mutex<FakeGateState>>>,
    directory_snapshot: Option<CatalogSnapshot>,
    directory_content: Option<Json>,
    verify_calls: usize,
}

type SnapshotMutator = Arc<dyn Fn(&mut CatalogSnapshot) + Send + Sync>;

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
                snapshot_mutator: None,
                on_open_gate: None,
                on_verify_online: None,
                online: true,
                card_refs: BTreeMap::new(),
                endpoint_refs: BTreeMap::new(),
                next_ref: 0x10000,
                next_revision: 0,
                gates: BTreeMap::new(),
                directory_snapshot: None,
                directory_content: None,
                verify_calls: 0,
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

    fn set_snapshot_mutator(&self, hook: SnapshotMutator) {
        self.state.lock().unwrap().snapshot_mutator = Some(hook);
    }

    fn on_open_gate(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        self.state.lock().unwrap().on_open_gate = Some(hook);
    }

    fn set_online(&self, online: bool) {
        self.state.lock().unwrap().online = online;
    }

    fn on_verify_online(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        self.state.lock().unwrap().on_verify_online = Some(hook);
    }

    fn set_directory_snapshot(&self, snapshot: CatalogSnapshot) {
        self.state.lock().unwrap().directory_snapshot = Some(snapshot);
    }

    fn verify_calls(&self) -> usize {
        self.state.lock().unwrap().verify_calls
    }

    fn candidate_revisions(&self) -> Vec<u64> {
        self.state
            .lock()
            .unwrap()
            .exchange_calls
            .iter()
            .filter_map(|value| value["graph_revision"].as_u64())
            .collect()
    }

    fn clear_directory(&self) {
        let mut state = self.state.lock().unwrap();
        state.directory_snapshot = None;
        state.directory_content = None;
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

    fn push_gate_error(&self, endpoint_id: &str, detail: &str) {
        let gate = self.gate(endpoint_id);
        gate.lock()
            .unwrap()
            .packets
            .push_back(Err(GateError::unavailable(detail)));
    }

    fn set_poll_hook(&self, endpoint_id: &str, hook: Arc<dyn Fn() + Send + Sync>) {
        self.gate(endpoint_id).lock().unwrap().poll_hook = Some(hook);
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
        let mut content = value.clone();
        content.as_object_mut().map(|object| object.remove("id"));
        if let Some(directory) = state.directory_snapshot.as_ref() {
            if directory.graph_revision == expected_graph_revision {
                if state.directory_content.as_ref() == Some(&content) {
                    return Ok(directory.clone());
                }
                return Err(GateError::new(
                    "conflict",
                    "same graph_revision with different candidate content",
                ));
            }
            if expected_graph_revision < directory.graph_revision {
                return Err(GateError::new(
                    "stale_revision",
                    "graph_revision is lower than the accepted revision",
                ));
            }
        }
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
        let mut snapshot = snapshot;
        if let Some(mutator) = state.snapshot_mutator.clone() {
            mutator(&mut snapshot);
        }
        self.records.set_catalog(snapshot.clone());
        if let Some(hook) = state.after_submit.take() {
            state.directory_snapshot = Some(snapshot.clone());
            state.directory_content = Some(content);
            drop(state);
            hook();
            return Ok(snapshot);
        }
        state.directory_snapshot = Some(snapshot.clone());
        state.directory_content = Some(content);
        Ok(snapshot)
    }

    fn open_gate(&self, target: &GateTarget) -> Result<Box<dyn GateSubscriptionHandle>, GateError> {
        let hook = self.state.lock().unwrap().on_open_gate.clone();
        if let Some(hook) = hook {
            hook();
        }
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
                    poll_hook: None,
                }))
            })
            .clone();
        Ok(Box::new(FakeGateHandle { state: gate }))
    }

    fn verify_online(
        &self,
        request: &[u8],
        expected_id: &str,
        expected_group: &str,
        expected_graph_revision: u64,
    ) -> Result<luwe_audiod::physical_gate::ExchangeReadback, GateError> {
        let hook = self.state.lock().unwrap().on_verify_online.clone();
        if let Some(hook) = hook {
            hook();
        }
        let value: Json = serde_json::from_slice(request)
            .map_err(|_| GateError::invalid("readback request is not JSON"))?;
        if value["v"] != 2
            || value["op"] != "candidate"
            || value["group_generation"] != expected_group
            || value["graph_revision"] != expected_graph_revision
        {
            return Err(GateError::invalid(
                "readback request is not the exact candidate replay",
            ));
        }
        if value["id"] != expected_id {
            return Err(GateError::invalid(
                "catalog readback request id does not match",
            ));
        }
        let mut content = value.clone();
        content.as_object_mut().map(|object| object.remove("id"));
        let mut state = self.state.lock().unwrap();
        state.verify_calls += 1;
        if !state.online {
            return Err(GateError::unavailable(
                "catalog authority accepts the connection but has no contemporary answer",
            ));
        }
        let Some(directory) = state.directory_snapshot.clone() else {
            return Err(GateError::unavailable(
                "catalog authority has no accepted snapshot to prove",
            ));
        };
        if directory.group_generation != expected_group {
            return Err(GateError::unavailable(
                "catalog authority current group differs from the requested group",
            ));
        }
        if expected_graph_revision < directory.graph_revision {
            return Ok(luwe_audiod::physical_gate::ExchangeReadback::StaleRevision);
        }
        if directory.graph_revision == expected_graph_revision {
            if state.directory_content.as_ref() == Some(&content) {
                return Ok(luwe_audiod::physical_gate::ExchangeReadback::Current(
                    directory,
                ));
            }
            return Err(GateError::new(
                "conflict",
                "same graph_revision with different candidate content",
            ));
        }
        if expected_graph_revision > directory.graph_revision {
            return Err(GateError::unavailable(
                "catalog authority has no proof for an unaccepted graph revision",
            ));
        }
        unreachable!()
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

    let source = FileRecordSource::new(
        PathBuf::from(safe_path),
        PathBuf::from("/proc/self/status"),
        None,
        None,
    );
    assert!(source.graph_bindings_checked(Some(owner)).is_err());
    let unconfigured = FileRecordSource::new(PathBuf::from(safe_path), PathBuf::new(), None, None);
    assert_eq!(
        unconfigured
            .graph_bindings_checked(Some(owner))
            .expect_err("unconfigured bindings path")
            .code,
        "authority_unavailable"
    );
}

#[test]
fn protected_record_reader_accepts_non_root_authority_catalog_only_for_its_writer() {
    use std::os::unix::fs::PermissionsExt;

    // SAFETY: geteuid has no preconditions and reads only process credentials.
    let authority_uid = unsafe { libc::geteuid() };
    let mut root = std::path::PathBuf::from("/run/user");
    root.push(authority_uid.to_string());
    let root = root.join(format!(
        "luwe-audiod-protected-catalog-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).expect("create non-root catalog directory");
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let catalog = root.join("catalog.json");
    std::fs::write(
        &catalog,
        serde_json::to_vec(&json!({
            "group_generation": GROUP,
            "graph_revision": 0,
            "revision": 0,
            "cards": [],
            "endpoints": []
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::set_permissions(&catalog, std::fs::Permissions::from_mode(0o600)).unwrap();
    let foreign_uid = authority_uid.wrapping_add(1);

    let source = FileRecordSource::new(
        PathBuf::from("/etc/passwd"),
        PathBuf::new(),
        Some(catalog.clone()),
        Some(authority_uid),
    );
    assert!(
        source.catalog_snapshot().is_ok(),
        "a legitimate non-root grant authority catalog copy must be readable"
    );
    let root_only = FileRecordSource::new(catalog.clone(), catalog.clone(), None, None);
    assert_eq!(
        root_only
            .device_grants()
            .expect_err("device policy record has no declared non-root writer")
            .code,
        "invalid_argument"
    );
    assert_eq!(
        root_only
            .graph_bindings_checked(Some(foreign_uid))
            .expect_err("bindings record must be owned by the live registrar uid")
            .code,
        "invalid_argument"
    );

    let source = FileRecordSource::new(
        PathBuf::from("/etc/passwd"),
        PathBuf::new(),
        Some(catalog.clone()),
        Some(foreign_uid),
    );
    assert_eq!(
        source
            .catalog_snapshot()
            .expect_err("wrong catalog writer must fail")
            .code,
        "invalid_argument"
    );
    let _ = std::fs::remove_dir_all(&root);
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

    let mut unproven = raw.clone();
    let node = unproven
        .raw_nodes
        .iter_mut()
        .find(|node| node.node_id == 25)
        .unwrap();
    node.self_generated = false;
    let unproven_world = TestWorld::new(unproven.clone());
    assert!(
        !unproven_world.admit(&unproven),
        "an inputless source without managed-graph provenance must not be reported as self-generated"
    );
    assert_eq!(unproven_world.transport.exchange_calls(), 0);
    assert!(unproven_world.runtime.admitted().is_none());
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
fn startup_without_bindings_does_not_publish_bare_graph_but_keeps_proven_playback() {
    let raw = raw_graph_with_playback();
    let world = TestWorld::new_with_initial(raw.clone(), GraphSnapshot::empty());
    world
        .records
        .set_bindings(Err(GateError::unavailable("graph bindings unavailable")));
    assert!(!world
        .harness
        .authority
        .admit_physical_gate_with_raw(&raw, GROUP));
    let (playback, capture, monitor) = world.harness.authority.endpoints();
    assert!(
        playback.is_empty() && capture.is_empty() && monitor.is_empty(),
        "an unadmitted raw graph must not publish cards, playback, monitor or capture targets"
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
    expect_error(
        world
            .harness
            .authority
            .install_binding(
                context_a().seat.unwrap(),
                raw_playback_ref(),
                BindingMode::StreamRoute,
            )
            .map(|_| ()),
        ERR_NOT_AVAILABLE,
    );
    expect_error(
        acquire(
            &world.harness,
            conn,
            &context_a(),
            "authorize_route_endpoint",
            &raw_mic_ref(),
            Some(&raw_mic_ref()),
            Some(30_000),
            None,
        )
        .map(|_| ()),
        ERR_NOT_AVAILABLE,
    );
    assert_eq!(world.harness.backend.open_stream_count(), 0);

    // A playback path already proven by an earlier admission stays usable
    // when a later candidate is rejected for missing bindings.
    let proven = raw_graph_with_playback();
    let proven_world = TestWorld::new(proven.clone());
    assert!(proven_world.admit(&proven));
    let (_, _, monitor_endpoints) = proven_world.harness.authority.endpoints();
    assert_eq!(
        monitor_endpoints.len(),
        1,
        "the proven independent monitor path must be published"
    );
    let conn = proven_world
        .harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    register_authored_role(
        &proven_world.harness,
        "shell",
        &peer_a(),
        &context_a(),
        120_000_000_000,
    );
    let playback_binding = proven_world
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
        &proven_world.harness,
        conn,
        &context_a(),
        StreamCategory::Playback,
        &playback_binding,
        &raw_playback_ref(),
    );
    proven_world
        .records
        .set_bindings(Err(GateError::unavailable("graph bindings unavailable")));
    assert!(!proven_world.admit(&proven));
    assert_eq!(
        proven_world.harness.backend.open_stream_count(),
        1,
        "the independently proven playback path must remain active"
    );
    let (_, _, monitor_endpoints) = proven_world.harness.authority.endpoints();
    assert_eq!(
        monitor_endpoints.len(),
        1,
        "the independently proven monitor path must remain when a later candidate is rejected"
    );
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

#[test]
fn same_admission_registrar_binding_rejects_live_but_foreign_and_offline_authority() {
    let raw = raw_graph(true, true);
    let world = TestWorld::new(raw.clone());
    world.runtime.set_admission_binding(Some(AdmissionBinding {
        group_generation: GROUP.to_string(),
        supervisor: REGISTRAR_GEN.to_string(),
        observed_at_ns: 700_000_000,
        previous_group: None,
        members: "members:reference".into(),
        devices: "devices:reference".into(),
        connections: "connections:reference".into(),
        registrar: Some(MemberInstance {
            generation: REGISTRAR_GEN.to_string(),
            main_pid: Some(1004),
            start_ns: Some(500_000_000),
        }),
        authority: None,
    }));
    let foreign = world
        .runtime
        .admit_with_reader(|| Ok(raw.clone()), GROUP)
        .expect_err("a live registrar that predates the admission evidence is foreign");
    assert!(
        foreign.detail.contains("predates"),
        "unexpected error: {foreign:?}"
    );

    world.probe.set_start_time(WIREPLUMBER_UNIT, 800_000_000);
    world.runtime.set_admission_binding(Some(AdmissionBinding {
        group_generation: GROUP.to_string(),
        supervisor: REGISTRAR_GEN.to_string(),
        observed_at_ns: 700_000_000,
        previous_group: None,
        members: "members:reference".into(),
        devices: "devices:reference".into(),
        connections: "connections:reference".into(),
        registrar: Some(MemberInstance {
            generation: REGISTRAR_GEN.to_string(),
            main_pid: Some(1004),
            start_ns: Some(800_000_000),
        }),
        authority: None,
    }));
    let admitted = world
        .runtime
        .admit_with_reader(|| Ok(raw.clone()), GROUP)
        .expect("registrar started after the admission evidence");
    let (_, pending) = world
        .runtime
        .prepare_admission_for_publication(&admitted, &mut || Ok(raw.clone()), GROUP)
        .expect("prepare the admitted gate");
    let (_, confirmation) = world
        .runtime
        .confirm_admission_for_publication(&pending, &mut || Ok(raw.clone()), GROUP)
        .expect("confirm the admitted gate");
    world
        .runtime
        .publish_pending_admission(&pending, &confirmation, world.clock.now_ns())
        .expect("publish the admitted gate");
    assert!(world.runtime.admitted().is_some());
    world.probe.set_start_time(WIREPLUMBER_UNIT, 650_000_000);
    let poll = world.runtime.poll(0);
    assert!(
        poll.admission_lost.is_some(),
        "a probe that now points at an earlier foreign instance must revoke"
    );
    assert!(world.runtime.admitted().is_none());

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
    capture_attempt(&world, conn, &mic, &binding).expect("capture open before exchange loss");
    world.transport.set_online(false);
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
fn pending_admission_is_not_published_to_pumps_and_final_readback_rejects_changes() {
    use std::sync::mpsc;

    let raw = raw_graph(true, true);
    let world = TestWorld::new(raw.clone());
    let authority = world.harness.authority.clone();
    let raw_for_reader = raw.clone();
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let mut calls = 0;
    let admission = std::thread::spawn(move || {
        let raw_arg = raw_for_reader.clone();
        authority.admit_physical_gate_for_group(&raw_arg, GROUP, move || {
            calls += 1;
            if calls == 3 {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            }
            Ok(raw_for_reader.clone())
        })
    });
    entered_rx.recv().unwrap();
    assert!(
        world.runtime.admitted().is_none(),
        "a pending admission must not become the published gate"
    );
    assert!(
        !world
            .runtime
            .media_submit_allowed(&raw_mic_ref(), world.clock.now_ns()),
        "pumps must not accept an unpublished candidate"
    );
    release_tx.send(()).unwrap();
    assert!(admission.join().unwrap());
    assert!(world.runtime.admitted().is_some());

    let mut calls = 0;
    let changed = raw_graph(false, true);
    let raw_for_reader = raw.clone();
    let world = TestWorld::new(raw.clone());
    let ok = world
        .harness
        .authority
        .admit_physical_gate_for_group(&raw, GROUP, move || {
            calls += 1;
            Ok(if calls <= 3 {
                raw_for_reader.clone()
            } else {
                changed.clone()
            })
        });
    assert!(
        !ok,
        "a graph change at the final confirmation read must reject publication"
    );
    assert!(world.runtime.admitted().is_none());
    assert_eq!(world.transport.exchange_calls(), 1);
}

#[test]
fn graph_or_catalog_change_between_confirmation_and_publication_rejects() {
    let raw = raw_graph(true, true);

    let reference = TestWorld::new(raw.clone());
    assert!(reference.admit(&raw));
    let original_snapshot = reference
        .runtime
        .admitted()
        .expect("reference admission")
        .snapshot
        .clone();
    let mut changed_snapshot = original_snapshot.clone();
    changed_snapshot.revision += 100;

    let catalog_world = TestWorld::new(raw.clone());
    let records = catalog_world.records.clone();
    catalog_world.transport.on_open_gate(Arc::new(move || {
        records.set_catalog(changed_snapshot.clone());
    }));
    assert!(
        !catalog_world.admit(&raw),
        "a catalog change during subscription preparation must reject publication"
    );
    assert!(catalog_world.runtime.admitted().is_none());

    let graph_world = TestWorld::new(raw.clone());
    let current_raw = Arc::new(Mutex::new(raw.clone()));
    let graph = current_raw.clone();
    graph_world.transport.on_open_gate(Arc::new(move || {
        *graph.lock().unwrap() = raw_graph(false, true);
    }));
    let current_for_reader = current_raw.clone();
    assert!(
        !graph_world
            .harness
            .authority
            .admit_physical_gate_for_group(&raw, GROUP, move || {
                Ok(current_for_reader.lock().unwrap().clone())
            }),
        "a graph change during subscription preparation must reject publication"
    );
    assert!(graph_world.runtime.admitted().is_none());
}

#[test]
fn emergency_seal_wins_while_final_external_readback_is_blocked() {
    use std::sync::mpsc;
    use std::time::Instant;

    let raw = raw_graph(true, true);
    let world = TestWorld::new(raw.clone());
    let authority = world.harness.authority.clone();
    let raw_for_reader = raw.clone();
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let mut calls = 0;
    let admission = std::thread::spawn(move || {
        let raw_arg = raw_for_reader.clone();
        authority.admit_physical_gate_for_group(&raw_arg, GROUP, move || {
            calls += 1;
            if calls == 4 {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            }
            Ok(raw_for_reader.clone())
        })
    });
    entered_rx.recv().unwrap();

    let started = Instant::now();
    let seal = world
        .harness
        .authority
        .seal_local_effects("emergency stop during admission readback");
    let elapsed = started.elapsed();
    assert!(
        world.harness.authority.effects_sealed(),
        "the emergency seal must not wait for the final external readback"
    );
    assert!(
        seal.evidence.contains("state_seal=applied"),
        "the seal must complete without waiting on the admission: {}",
        seal.evidence
    );
    assert!(
        elapsed < Duration::from_millis(250),
        "the seal must stay independent of the blocked readback: {elapsed:?}"
    );

    release_tx.send(()).unwrap();
    assert!(!admission.join().unwrap());
    assert!(
        world.runtime.admitted().is_none(),
        "a sealed admission must not be published after the readback returns"
    );
}

#[test]
fn ref_history_rejects_stale_hardware_ref_and_cross_key_reuse() {
    let raw = raw_graph(true, true);
    let world = TestWorld::new(raw.clone());
    assert!(world.admit(&raw));
    let first = world.runtime.admitted().expect("first admission");
    let old_mic = world.capture_by_name("Internal Mic");
    let old_card = first.snapshot.cards[0].card_ref.clone();

    let mut rebinding = base_bindings();
    rebinding.inputs[0].binding_generation = "b9999999999999999999999999999999".into();
    world.records.set_bindings(Ok(rebinding));
    world.harness.authority.poll_physical_gate();
    assert!(
        !world
            .runtime
            .media_submit_allowed(&old_mic, world.clock.now_ns()),
        "the binding generation change must revoke the old microphone gate first"
    );

    let stale_mic = old_mic.clone();
    let stale_card = old_card.clone();
    world
        .transport
        .set_snapshot_mutator(Arc::new(move |snapshot: &mut CatalogSnapshot| {
            for card in &mut snapshot.cards {
                card.card_ref = stale_card.clone();
            }
            for endpoint in &mut snapshot.endpoints {
                match endpoint.kind {
                    CatalogEndpointKind::HardwareMicrophone => {
                        endpoint.endpoint_ref = stale_mic.clone();
                        endpoint.card_ref = Some(stale_card.clone());
                    }
                    CatalogEndpointKind::Software => {
                        for upstream in &mut endpoint.upstream_microphones {
                            *upstream = stale_mic.clone();
                        }
                    }
                    _ => {}
                }
            }
        }));
    assert!(
        !world.admit(&raw),
        "a pre-loss hardware Ref must not be returned for the new binding"
    );
    assert_eq!(world.transport.exchange_calls(), 2);
    assert!(
        !world
            .runtime
            .media_submit_allowed(&old_mic, world.clock.now_ns()),
        "the rejected stale snapshot must not restore the old microphone gate"
    );

    world
        .transport
        .set_snapshot_mutator(Arc::new(|_: &mut CatalogSnapshot| {}));
    assert!(world.admit(&raw));
    let second_mic = world.capture_by_name("Internal Mic");
    let second_card = world
        .runtime
        .admitted()
        .expect("second admission")
        .snapshot
        .cards[0]
        .card_ref
        .clone();
    assert_ne!(second_mic, old_mic);
    assert_eq!(
        second_card, old_card,
        "the card binding generation did not change, so its Ref must not rotate"
    );

    let without_mic = raw_graph(false, true);
    assert!(world.admit(&without_mic));
    let line = world.capture_by_name("Line In");
    let retired_ref = old_mic.clone();
    world
        .transport
        .set_snapshot_mutator(Arc::new(move |snapshot: &mut CatalogSnapshot| {
            for endpoint in &mut snapshot.endpoints {
                match endpoint.kind {
                    CatalogEndpointKind::HardwareMicrophone => {
                        endpoint.endpoint_ref = retired_ref.clone();
                    }
                    CatalogEndpointKind::Software => {
                        for upstream in &mut endpoint.upstream_microphones {
                            *upstream = retired_ref.clone();
                        }
                    }
                    _ => {}
                }
            }
        }));
    assert!(
        !world.admit(&raw),
        "a retired Ref from a disappeared object must not be repointed to the rebuilt key"
    );
    assert!(
        world.runtime.admitted().is_some(),
        "the rejected rebuilt microphone must not withdraw the independent line path"
    );
    assert!(world
        .runtime
        .media_submit_allowed(&line, world.clock.now_ns()));

    let positive = TestWorld::new(raw.clone());
    assert!(positive.admit(&raw));
    let first_line = positive.capture_by_name("Line In");
    let first_mic = positive.capture_by_name("Internal Mic");
    let mut mic_change = base_bindings();
    mic_change.inputs[0].binding_generation = "b8888888888888888888888888888888".into();
    positive.records.set_bindings(Ok(mic_change));
    assert!(positive.admit(&raw));
    assert_eq!(
        positive.capture_by_name("Line In"),
        first_line,
        "an unrelated hardware Ref must not rotate with the microphone binding"
    );
    assert_ne!(positive.capture_by_name("Internal Mic"), first_mic);
}

#[test]
fn media_handle_rechecks_gate_after_blocking_open_and_clock_failure() {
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
    .expect("capture offer");
    let offer = accepted["media_offer"].as_str().unwrap().to_string();

    world
        .harness
        .backend
        .set_open_stream_delay(Some(Duration::from_millis(80)));
    let clock = world.clock.clone();
    let max_age = world.runtime.max_age_ns();
    let advancer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(20));
        clock.advance(max_age);
    });
    let expired = take_media(&world.harness, conn, &offer)
        .expect_err("gate expiry during blocking open must refuse the handle");
    advancer.join().unwrap();
    world.harness.backend.set_open_stream_delay(None);
    assert_eq!(expired.code, ERR_AUTHORITY_UNAVAILABLE);
    assert_eq!(
        world.harness.backend.open_stream_count(),
        0,
        "the blocked-open media endpoint must be closed when the gate fails"
    );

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
    let accepted = capture_attempt(&world, conn, &mic, &binding).expect("capture open");
    let offer = accepted["media_offer"].as_str().unwrap().to_string();
    let (_, fd) = take_media(&world.harness, conn, &offer).expect("media handle");
    drop(fd);

    world.clock.set(0);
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
        "a clock failure at the fd commit point must not deliver the descriptor"
    );
}

#[test]
fn media_fd_delivery_rechecks_expiry_after_authority_readback_and_seal() {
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
    let accepted = capture_attempt(&world, conn, &mic, &binding).expect("capture open");
    let offer = accepted["media_offer"].as_str().unwrap().to_string();
    let (_, fd) = take_media(&world.harness, conn, &offer).expect("media handle");
    drop(fd);

    let clock = world.clock.clone();
    let max_age = world.runtime.max_age_ns();
    world.transport.on_verify_online(Arc::new(move || {
        clock.advance(max_age);
    }));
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
        "expiry observed during fd accounting must reject the send"
    );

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
    let accepted = capture_attempt(&world, conn, &mic, &binding).expect("capture open");
    let offer = accepted["media_offer"].as_str().unwrap().to_string();
    let (_, fd) = take_media(&world.harness, conn, &offer).expect("media handle");
    drop(fd);
    world
        .harness
        .authority
        .seal_local_effects("seal before fd delivery");
    let called = AtomicBool::new(false);
    let outcome = world
        .harness
        .authority
        .with_media_send_gate(Some(&offer), || {
            called.store(true, Ordering::SeqCst);
        });
    assert!(outcome.is_err());
    assert!(!called.load(Ordering::SeqCst));
}

#[test]
fn production_media_submit_gate_stops_pump_after_seal_or_ref_generation_change() {
    use luwe_audiod::adapters::{
        AudioGraphBackend, MediaBridge, MediaPumpSubmit, MediaSubmitRequest, PipeWireMediaBridge,
        PipeWireTools,
    };
    use std::os::fd::{AsRawFd, OwnedFd};

    const PUMP_BLOCK_BYTES: usize = 8192;

    fn recv_chunk(fd: std::os::fd::RawFd, timeout: Duration) -> Vec<u8> {
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            let mut poll = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&mut poll, 1, 20) };
            if ready <= 0 {
                continue;
            }
            let mut buffer = [0u8; PUMP_BLOCK_BYTES];
            let count = unsafe {
                libc::recv(
                    fd,
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if count > 0 {
                return buffer[..count as usize].to_vec();
            }
            return Vec::new();
        }
        Vec::new()
    }

    fn recv_bytes(fd: std::os::fd::RawFd, want: usize, timeout: Duration) -> Vec<u8> {
        let deadline = std::time::Instant::now() + timeout;
        let mut received = Vec::new();
        while received.len() < want && std::time::Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            let chunk = recv_chunk(fd, remaining);
            if !chunk.is_empty() {
                received.extend_from_slice(&chunk);
            }
        }
        received
    }

    fn bridge(root: &Path) -> PipeWireMediaBridge {
        let script = root.join("fake-pw-cat");
        std::fs::write(
            &script,
            "#!/usr/bin/sh\n/usr/bin/dd if=/dev/zero bs=8192 count=1 2>/dev/null\nsleep 0.35\n/usr/bin/dd if=/dev/zero bs=8192 count=1 2>/dev/null\nsleep 0.35\n",
        )
        .expect("write gated fake pw-cat");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
            .expect("executable fake pw-cat");
        let mut tools = PipeWireTools::commands();
        tools.pw_cat = script.to_string_lossy().into_owned();
        PipeWireMediaBridge::new(
            &tools,
            Some(PathBuf::from("/run/luwe-audiod/pipewire")),
            None,
        )
    }

    fn production_media_pair() -> (OwnedFd, OwnedFd) {
        let backend = FixtureBackend::new(GraphSnapshot::empty());
        let endpoint = Ref::new(
            "capture_endpoint",
            "aaaa1111aaaa1111aaaa1111aaaa1111",
            "aaaa1111aaaa1111aaaa1111aaaa1111",
        );
        let handle = backend
            .open_stream("production-media-pair", &endpoint, StreamCategory::Capture)
            .expect("bounded production media pair");
        // `fd` is the client end; `service_fd` duplicates the confined service
        // end that bounded_socket_pair() allocated for the managed stream.
        (handle.fd, handle.service_fd)
    }

    fn open_world() -> (TestWorld, Ref, Ref) {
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
        (world, mic, binding)
    }

    let root = unique_temp_dir("pw-production-gate");
    let media_bridge = bridge(&root);

    // Positive control: an open gate delivers both 8192-byte pump blocks
    // across the bounded production media pair.
    let (world, mic, _) = open_world();
    let gate = world.harness.authority.media_submission_gate();
    let request = MediaSubmitRequest {
        endpoint: mic.clone(),
        category: StreamCategory::Capture,
    };
    let pump_gate: MediaPumpSubmit = Arc::new(move |fd, bytes| gate(&request, fd, bytes));
    let (client, media_fd) = production_media_pair();
    let session = media_bridge
        .start_with_gate(
            StreamCategory::Capture,
            "luwe-capture-open",
            &media_fd,
            Some(pump_gate),
        )
        .expect("open gate bridge");
    assert_eq!(
        recv_bytes(
            client.as_raw_fd(),
            2 * PUMP_BLOCK_BYTES,
            Duration::from_secs(2)
        ),
        vec![0u8; 2 * PUMP_BLOCK_BYTES],
        "open gate must deliver both pw-cat blocks intact"
    );
    session.shutdown();
    drop(client);

    // Seal after the first sample has been decided and sent: no next sample.
    let (world, mic, _) = open_world();
    let gate = world.harness.authority.media_submission_gate();
    let request = MediaSubmitRequest {
        endpoint: mic.clone(),
        category: StreamCategory::Capture,
    };
    let pump_gate: MediaPumpSubmit = Arc::new(move |fd, bytes| gate(&request, fd, bytes));
    let (client, media_fd) = production_media_pair();
    let session = media_bridge
        .start_with_gate(
            StreamCategory::Capture,
            "luwe-capture-seal",
            &media_fd,
            Some(pump_gate),
        )
        .expect("seal bridge");
    assert_eq!(
        recv_bytes(client.as_raw_fd(), PUMP_BLOCK_BYTES, Duration::from_secs(2)),
        vec![0u8; PUMP_BLOCK_BYTES],
        "the first pw-cat block must arrive before the seal"
    );
    world
        .harness
        .authority
        .seal_local_effects("seal between pump samples");
    assert!(
        recv_chunk(client.as_raw_fd(), Duration::from_millis(700)).is_empty(),
        "no sample may be delivered after the seal wins the submission gate"
    );
    session.shutdown();
    drop(client);

    // Ref generation rotation after the first sample: the pump is bound to
    // the old Ref generation and must not receive a second sample.
    let (world, mic, _) = open_world();
    let gate = world.harness.authority.media_submission_gate();
    let request = MediaSubmitRequest {
        endpoint: mic.clone(),
        category: StreamCategory::Capture,
    };
    let pump_gate: MediaPumpSubmit = Arc::new(move |fd, bytes| gate(&request, fd, bytes));
    let (client, media_fd) = production_media_pair();
    let session = media_bridge
        .start_with_gate(
            StreamCategory::Capture,
            "luwe-capture-rotate",
            &media_fd,
            Some(pump_gate),
        )
        .expect("rotate bridge");
    assert_eq!(
        recv_bytes(client.as_raw_fd(), PUMP_BLOCK_BYTES, Duration::from_secs(2)),
        vec![0u8; PUMP_BLOCK_BYTES],
        "the first pw-cat block must arrive before the Ref generation rotates"
    );
    let mut rotated = base_bindings();
    rotated.inputs[0].binding_generation = "b7777777777777777777777777777777".into();
    world.records.set_bindings(Ok(rotated));
    let raw = raw_graph(true, true);
    assert!(world.admit(&raw));
    assert_ne!(world.capture_by_name("Internal Mic"), mic);
    assert!(
        recv_chunk(client.as_raw_fd(), Duration::from_millis(700)).is_empty(),
        "an old pump bound to the previous Ref generation must not continue"
    );
    session.shutdown();
    drop(client);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn privacy_block_unblock_with_mid_write_evidence_loss_and_failed_stop_is_unknown() {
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
    let accepted = capture_attempt(&world, conn, &mic, &binding).expect("capture open");
    let offer = accepted["media_offer"].as_str().unwrap().to_string();
    let (_, fd) = take_media(&world.harness, conn, &offer).expect("media handle");
    confirm_media(&world.harness, conn, &offer, &fd, StreamCategory::Capture)
        .expect("active capture");
    assert_eq!(world.harness.backend.open_stream_count(), 1);

    world
        .harness
        .backend
        .set_privacy_block_delay(Some(Duration::from_millis(80)));
    world
        .harness
        .backend
        .set_close_failure(Some("fixture stop failure"));
    let clock = world.clock.clone();
    let max_age = world.runtime.max_age_ns();
    let advancer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(20));
        clock.advance(max_age);
    });
    let receipt = set_privacy_block(&world, conn, &mic, false).expect("policy write");
    advancer.join().unwrap();
    world.harness.backend.set_privacy_block_delay(None);
    assert_eq!(
        receipt["status"], "unknown",
        "a failed required stop must not be reported as applied: {receipt}"
    );
    assert_eq!(receipt["quarantined"], true);
    assert_eq!(receipt["error"], "privacy_block_stop_unverified");
    assert_eq!(receipt["physical_gate_applicability"], "unknown");
    assert_eq!(receipt["hardware_gate"], Json::Null);
    assert_eq!(receipt["capture_allowed"], false);
    assert!(receipt["unproven"].as_u64().unwrap() >= 1);
}

#[test]
fn rejected_pending_admission_withdraws_published_capture() {
    let raw = raw_graph(true, true);
    let (world, mic, line, _) = admit_ok(&raw);
    let published_revision = world.runtime.admitted().unwrap().graph_revision;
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
    let accepted = capture_attempt(&world, conn, &mic, &binding).expect("capture open");
    let offer = accepted["media_offer"].as_str().unwrap().to_string();
    let (_, fd) = take_media(&world.harness, conn, &offer).expect("media handle");
    confirm_media(&world.harness, conn, &offer, &fd, StreamCategory::Capture)
        .expect("active capture");
    assert_eq!(world.harness.backend.open_stream_count(), 1);

    let first = raw.clone();
    let changed = raw_graph(false, true);
    let mut calls = 0;
    let ok = world
        .harness
        .authority
        .admit_physical_gate_for_group(&raw, GROUP, move || {
            calls += 1;
            Ok(if calls <= 3 {
                first.clone()
            } else {
                changed.clone()
            })
        });
    assert!(!ok);
    let rejected = world
        .runtime
        .admitted()
        .expect("the independent line path keeps its publication");
    assert!(
        !world
            .runtime
            .media_submit_allowed(&mic, world.clock.now_ns()),
        "the lost microphone path must be withdrawn"
    );
    assert!(
        world
            .runtime
            .media_submit_allowed(&line, world.clock.now_ns()),
        "an independent line path must not be withdrawn by a rejected candidate"
    );
    assert_eq!(
        rejected.graph_revision, published_revision,
        "the rejected candidate must not publish a new revision"
    );
    assert_eq!(
        world.harness.backend.open_stream_count(),
        0,
        "rejecting a pending admission must withdraw the previously published capture"
    );
    expect_error(
        capture_attempt(&world, conn, &mic, &binding),
        ERR_AUTHORITY_UNAVAILABLE,
    );
}

#[test]
fn capture_refresh_keeps_unaffected_streams_and_gate_until_related_input_changes() {
    use std::sync::mpsc;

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
    let software_a = world.capture_by_name("Software Capture");
    let software_b = world.capture_by_name("Self Generated Capture");
    let line_binding = capture_binding(&world, conn, &line);
    let software_a_binding = capture_binding(&world, conn, &software_a);
    let software_b_binding = capture_binding(&world, conn, &software_b);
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
    let _ = capture_binding(&world, conn, &mic);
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
        &software_a_binding,
        &software_a,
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
        &raw_playback_ref(),
    );
    assert_eq!(world.harness.backend.open_stream_count(), 4);

    // A downstream node/link outside the capture lineage must not close the
    // unrelated line, self-generated and playback streams or their gate.
    let mut unrelated = raw.clone();
    unrelated.raw_nodes.push(RawGraphNode {
        node_id: 90,
        media_class: "Audio/Sink".into(),
        device_id: None,
        serial: Some(990),
        input_ports: 1,
        output_ports: 0,
        self_generated: false,
    });
    unrelated.raw_links.push(RawGraphLink {
        output_node_id: 22,
        output_port_id: 0,
        input_node_id: 90,
        input_port_id: 0,
    });
    let authority = world.harness.authority.clone();
    let unrelated_arg = unrelated.clone();
    let unrelated_reader = unrelated.clone();
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let mut calls = 0;
    let admission = std::thread::spawn(move || {
        authority.admit_physical_gate_for_group(&unrelated_arg, GROUP, move || {
            calls += 1;
            if calls == 4 {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            }
            Ok(unrelated_reader.clone())
        })
    });
    entered_rx
        .recv()
        .expect("unrelated refresh reaches its final readback");
    assert!(
        world
            .runtime
            .media_submit_allowed(&line, world.clock.now_ns()),
        "an unrelated downstream change must not pre-seal an unaffected capture gate"
    );
    assert!(world
        .runtime
        .media_submit_allowed(&software_b, world.clock.now_ns()));
    assert_eq!(world.harness.backend.open_stream_count(), 4);
    release_tx.send(()).unwrap();
    assert!(admission.join().expect("unrelated refresh thread"));
    assert_eq!(world.harness.backend.open_stream_count(), 4);
    assert!(world
        .runtime
        .media_submit_allowed(&line, world.clock.now_ns()));
    assert!(world
        .runtime
        .media_submit_allowed(&software_b, world.clock.now_ns()));

    // A real upstream change (line node/route plus its binding generation)
    // invalidates the line and its software ancestor before the candidate,
    // while self-generated capture and playback stay running.
    let mut related = raw.clone();
    let line_endpoint = related
        .capture_endpoints
        .iter_mut()
        .find(|endpoint| endpoint.name == "Line In")
        .expect("line endpoint");
    line_endpoint.raw_node_id = Some(24);
    related.raw_nodes.push(RawGraphNode {
        node_id: 24,
        media_class: "Audio/Source".into(),
        device_id: Some(10),
        serial: Some(202),
        input_ports: 0,
        output_ports: 0,
        self_generated: false,
    });
    for link in &mut related.raw_links {
        if link.output_node_id == 22 && link.input_node_id == 23 {
            link.output_node_id = 24;
        }
    }
    let mut changed_bindings = base_bindings();
    changed_bindings.inputs[1].binding_generation = "b7777777777777777777777777777777".into();
    world.records.set_bindings(Ok(changed_bindings));

    let authority = world.harness.authority.clone();
    let related_arg = related.clone();
    let related_reader = related.clone();
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let mut calls = 0;
    let admission = std::thread::spawn(move || {
        authority.admit_physical_gate_for_group(&related_arg, GROUP, move || {
            calls += 1;
            if calls == 3 {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            }
            Ok(related_reader.clone())
        })
    });
    entered_rx
        .recv()
        .expect("related refresh reaches its final readback");
    assert!(
        !world
            .runtime
            .media_submit_allowed(&line, world.clock.now_ns()),
        "a changed upstream input must close the affected capture gate before publication"
    );
    assert!(!world
        .runtime
        .media_submit_allowed(&software_a, world.clock.now_ns()));
    assert!(
        world
            .runtime
            .media_submit_allowed(&software_b, world.clock.now_ns()),
        "unrelated self-generated capture keeps its gate"
    );
    assert_eq!(
        world.harness.backend.open_stream_count(),
        2,
        "only the affected line and software ancestor streams close before publication"
    );
    release_tx.send(()).unwrap();
    assert!(admission.join().expect("related refresh thread"));
    assert_eq!(world.harness.backend.open_stream_count(), 2);
    assert!(world
        .runtime
        .media_submit_allowed(&software_b, world.clock.now_ns()));
}

struct SupervisorFixture {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

fn supervisor_send_with_credentials(fd: RawFd, payload: &[u8]) {
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr().cast::<libc::c_void>().cast_mut(),
        iov_len: payload.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    let mut control = [0u64; 16];
    msg.msg_control = control.as_mut_ptr().cast();
    // SAFETY: one ucred control block fits in the fixed control buffer.
    msg.msg_controllen =
        unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::ucred>() as u32) } as usize;
    // SAFETY: control header and credentials are initialized for the send.
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&msg);
        assert!(!header.is_null(), "control header");
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_CREDENTIALS;
        (*header).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::ucred>() as u32) as _;
        let credentials = libc::ucred {
            pid: std::process::id() as i32,
            uid: libc::geteuid(),
            gid: libc::getegid(),
        };
        std::ptr::write_unaligned(libc::CMSG_DATA(header).cast::<libc::ucred>(), credentials);
    }
    let sent = unsafe { libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL) };
    assert_eq!(
        sent as usize,
        payload.len(),
        "fixture supervisor response send failed"
    );
}

impl SupervisorFixture {
    fn start(path: &Path) -> Self {
        let _ = fs::remove_file(path);
        // SAFETY: fixed AF_UNIX / SOCK_SEQPACKET constants.
        let raw =
            unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
        assert!(raw >= 0, "fixture supervisor socket creation failed");
        let listener = unsafe { OwnedFd::from_raw_fd(raw) };
        let bytes = path.as_os_str().as_bytes();
        let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        address.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (slot, byte) in address.sun_path.iter_mut().zip(bytes) {
            *slot = *byte as libc::c_char;
        }
        let address_len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1)
            as libc::socklen_t;
        // SAFETY: address contains a NUL-terminated socket path and matching length.
        let rc = unsafe {
            libc::bind(
                listener.as_raw_fd(),
                (&address as *const libc::sockaddr_un).cast(),
                address_len,
            )
        };
        assert_eq!(rc, 0, "fixture supervisor bind failed");
        assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 16) }, 0);
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = stop.clone();
        let handle = std::thread::spawn(move || {
            while !thread_stop.load(Ordering::SeqCst) {
                let mut pollfd = libc::pollfd {
                    fd: listener.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                let ready = unsafe { libc::poll(&mut pollfd, 1, 20) };
                if ready <= 0 {
                    continue;
                }
                let conn = unsafe {
                    libc::accept(
                        listener.as_raw_fd(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                };
                if conn < 0 {
                    continue;
                }
                let conn_fd = unsafe { OwnedFd::from_raw_fd(conn) };
                if let Ok(datagram) = recv_datagram(conn_fd.as_raw_fd(), Duration::from_millis(150))
                {
                    if !datagram.closed {
                        if let Ok(request) = serde_json::from_slice::<Json>(&datagram.body) {
                            if request["op"] == "ReadAdmission" {
                                let response = json!({
                                    "v": 1,
                                    "op": "ReadAdmission",
                                    "id": request["id"],
                                    "status": "verified",
                                    "boot": request["boot"],
                                    "group": request["group"],
                                    "supervisor": SUPERVISOR_INVOCATION,
                                    "evidence": {
                                        "previous_group": null,
                                        "members": "diag:members:ipc",
                                        "devices": "diag:devices:ipc",
                                        "connections": "diag:connections:ipc",
                                        "observed_at_ns": 7u64,
                                    }
                                });
                                let bytes = serde_json::to_vec(&response).expect("response json");
                                supervisor_send_with_credentials(conn_fd.as_raw_fd(), &bytes);
                            }
                        }
                    }
                }
            }
        });
        Self {
            path: path.to_path_buf(),
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for SupervisorFixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.path);
    }
}

fn supervisor_config(path: &Path) -> SupervisorConfig {
    SupervisorConfig {
        socket_path: path.to_path_buf(),
        boot_id: read_boot_id().expect("kernel boot id"),
        group: GROUP.to_string(),
        process: current_process_ref().expect("current process ref"),
        uid: unsafe { libc::geteuid() },
        invocation_id: Some("0123456789abcdef0123456789abcdef".to_string()),
        expected_supervisor_uid: Some(unsafe { libc::geteuid() }),
        expected_supervisor_invocation: Some(SUPERVISOR_INVOCATION.to_string()),
        call_timeout: Duration::from_millis(200),
    }
}

#[test]
fn production_ipc_delivers_playback_and_monitor_fds_but_capture_gate_closed_rejects() {
    let raw = raw_graph_with_playback();
    let world = TestWorld::new(raw.clone());
    let root = unique_temp_dir("ipc-gate-fd");
    let supervisor_path = root.join("supervisor.sock");
    let _supervisor = SupervisorFixture::start(&supervisor_path);
    let supervisor = Arc::new(SupervisorClient::new(supervisor_config(&supervisor_path)));
    world.harness.authority.set_supervisor(supervisor);
    world
        .runtime
        .set_admission_members_source(Some(Arc::new(FakeAdmissionMembers::new(2))));
    assert!(
        world.admit(&raw),
        "supervised admission with physical runtime"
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
    let mic = world.capture_by_name("Internal Mic");
    let _mic_binding = capture_binding(&world, conn, &mic);
    let playback_binding = world
        .harness
        .authority
        .install_binding(
            context_a().seat.unwrap(),
            raw_playback_ref(),
            BindingMode::StreamRoute,
        )
        .expect("playback binding")
        .reference;
    let monitor = raw.monitor_endpoints[0].reference.clone();
    world
        .harness
        .authority
        .set_monitor_audience(&monitor.id, "same_audience");
    let monitor_binding = world
        .harness
        .authority
        .install_binding(
            context_a().seat.unwrap(),
            monitor.clone(),
            BindingMode::StreamRoute,
        )
        .expect("monitor binding")
        .reference;
    world.harness.authority.grant_consent(
        peer_a().uid,
        peer_a().process(),
        StreamCategory::Monitor,
        monitor.clone(),
        120_000_000_000,
    );

    let directory = StaticDirectory::new();
    directory.insert(peer_a(), context_a());
    let control_path = root.join("control.sock");
    let server = spawn_control_server(
        world.harness.authority.clone(),
        &control_path,
        Arc::new(QueueAuthenticator::new(vec![peer_a()])),
        Arc::new(directory),
    )
    .expect("spawn production control server");
    let mut client = AudioClient::connect(&control_path).expect("production control client");

    let created = client
        .create_stream(&context_a(), &context_a().domain, "playback")
        .expect("playback stream over production IPC");
    let playback_stream: Ref = serde_json::from_value(created["stream"].clone()).unwrap();
    let playback_lease = client
        .authorize_route_endpoint(
            &context_a(),
            &raw_playback_ref(),
            &playback_binding,
            Some(30_000),
        )
        .expect("playback endpoint authorization");
    client
        .route(
            &context_a(),
            &playback_stream,
            &playback_binding,
            route_payload(&raw_playback_ref(), &playback_lease, None),
        )
        .expect("playback route");
    let opened = client
        .open_media(
            &context_a(),
            "open_playback",
            &playback_stream,
            &playback_binding,
        )
        .expect("playback open");
    let playback_offer = opened["media_offer"].as_str().unwrap().to_string();
    let playback_handle = client
        .take_media_handle(&playback_offer)
        .expect("playback SCM_RIGHTS delivered by production IPC");
    assert_eq!(playback_handle.category, StreamCategory::Playback);

    let created = client
        .create_stream(&context_a(), &context_a().domain, "monitor")
        .expect("monitor stream over production IPC");
    let monitor_stream: Ref = serde_json::from_value(created["stream"].clone()).unwrap();
    let monitor_lease = client
        .authorize_route_endpoint(&context_a(), &monitor, &monitor_binding, Some(30_000))
        .expect("monitor endpoint authorization");
    client
        .route(
            &context_a(),
            &monitor_stream,
            &monitor_binding,
            route_payload(&monitor, &monitor_lease, None),
        )
        .expect("monitor route");
    let opened = client
        .open_media(
            &context_a(),
            "open_monitor",
            &monitor_stream,
            &monitor_binding,
        )
        .expect("monitor open");
    let monitor_offer = opened["media_offer"].as_str().unwrap().to_string();
    let monitor_handle = client
        .take_media_handle(&monitor_offer)
        .expect("monitor SCM_RIGHTS delivered by production IPC");
    assert_eq!(monitor_handle.category, StreamCategory::Monitor);

    let created = client
        .create_stream(&context_a(), &context_a().domain, "capture")
        .expect("capture stream over production IPC");
    let capture_stream: Ref = serde_json::from_value(created["stream"].clone()).unwrap();
    let capture_lease = client
        .authorize_route_endpoint(&context_a(), &mic, &_mic_binding, Some(30_000))
        .expect("capture endpoint authorization");
    client
        .route(
            &context_a(),
            &capture_stream,
            &_mic_binding,
            route_payload(&mic, &capture_lease, None),
        )
        .expect("capture route");
    match client.open_media(&context_a(), "open_capture", &capture_stream, &_mic_binding) {
        Err(error) => assert_eq!(
            error.code, ERR_AUTHORITY_UNAVAILABLE,
            "a closed capture gate must reject capture open over production IPC"
        ),
        Ok(opened) => {
            let offer = opened["media_offer"].as_str().unwrap().to_string();
            let error = match client.take_media_handle(&offer) {
                Ok(_) => panic!("a closed capture gate must reject fd delivery"),
                Err(error) => error,
            };
            assert_eq!(error.code, ERR_AUTHORITY_UNAVAILABLE);
        }
    }
    drop(server);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn pinned_admission_members_reject_later_started_foreign_instances() {
    let raw = raw_graph(true, true);
    let world = TestWorld::new(raw.clone());
    let binding = AdmissionBinding {
        group_generation: GROUP.to_string(),
        supervisor: REGISTRAR_GEN.to_string(),
        observed_at_ns: 400_000_000,
        previous_group: None,
        members: "diag:members:pinned".into(),
        devices: "diag:devices:pinned".into(),
        connections: "diag:connections:pinned".into(),
        registrar: Some(MemberInstance {
            generation: REGISTRAR_GEN.to_string(),
            main_pid: Some(1004),
            start_ns: Some(500_000_000),
        }),
        authority: None,
    };
    let pinned = world
        .runtime
        .bind_verified_admission(binding.clone())
        .expect("pin members observed with the verified admission");
    assert_eq!(
        pinned
            .registrar
            .as_ref()
            .map(|item| item.generation.as_str()),
        Some(REGISTRAR_GEN)
    );
    assert_eq!(
        pinned
            .authority
            .as_ref()
            .map(|item| item.generation.as_str()),
        Some(AUTHORITY_GEN)
    );

    world
        .probe
        .set_generation(WIREPLUMBER_UNIT, "99999999999999999999999999999999");
    world.probe.set_start_time(WIREPLUMBER_UNIT, 900_000_000);
    let rebound = world
        .runtime
        .bind_verified_admission(binding.clone())
        .expect("re-reading the same admission keeps its pinned members");
    assert_eq!(
        rebound.registrar, pinned.registrar,
        "a later replacement instance must not rebind itself to the same admission evidence"
    );
    let foreign = world
        .runtime
        .admit_with_reader(|| Ok(raw.clone()), GROUP)
        .expect_err("a later-started non-member registrar must be rejected");
    assert!(
        foreign.detail.contains("not a member"),
        "unexpected error: {foreign:?}"
    );

    world.probe.set_generation(WIREPLUMBER_UNIT, REGISTRAR_GEN);
    world.probe.set_start_time(WIREPLUMBER_UNIT, 500_000_000);
    let admitted = world
        .runtime
        .admit_with_reader(|| Ok(raw.clone()), GROUP)
        .expect("the pinned members are still current");
    let (_, pending) = world
        .runtime
        .prepare_admission_for_publication(&admitted, &mut || Ok(raw.clone()), GROUP)
        .expect("prepare pinned admission");
    let (_, confirmation) = world
        .runtime
        .confirm_admission_for_publication(&pending, &mut || Ok(raw.clone()), GROUP)
        .expect("confirm pinned admission");
    world
        .runtime
        .publish_pending_admission(&pending, &confirmation, world.clock.now_ns())
        .expect("publish pinned admission");

    world
        .probe
        .set_generation(AUTHORITY_UNIT, "88888888888888888888888888888888");
    world.probe.set_start_time(AUTHORITY_UNIT, 900_000_000);
    let poll = world.runtime.poll(0);
    assert!(
        poll.admission_lost.is_some(),
        "a later-started authority that is not the pinned admission member must revoke"
    );
    assert!(world.runtime.admitted().is_none());

    let raw = raw_graph(true, true);
    let world = TestWorld::new(raw.clone());
    world
        .runtime
        .bind_verified_admission(AdmissionBinding {
            group_generation: GROUP.to_string(),
            supervisor: REGISTRAR_GEN.to_string(),
            observed_at_ns: 400_000_000,
            previous_group: None,
            members: "diag:members:pinned".into(),
            devices: "diag:devices:pinned".into(),
            connections: "diag:connections:pinned".into(),
            registrar: Some(MemberInstance {
                generation: REGISTRAR_GEN.to_string(),
                main_pid: Some(1004),
                start_ns: Some(500_000_000),
            }),
            authority: None,
        })
        .expect("pin members");
    let admitted = world
        .runtime
        .admit_with_reader(|| Ok(raw.clone()), GROUP)
        .expect("admit pinned members");
    let (_, pending) = world
        .runtime
        .prepare_admission_for_publication(&admitted, &mut || Ok(raw.clone()), GROUP)
        .expect("prepare pinned admission");
    let (_, confirmation) = world
        .runtime
        .confirm_admission_for_publication(&pending, &mut || Ok(raw.clone()), GROUP)
        .expect("confirm pinned admission");
    world
        .runtime
        .publish_pending_admission(&pending, &confirmation, world.clock.now_ns())
        .expect("publish pinned admission");
    world
        .probe
        .set_generation(WIREPLUMBER_UNIT, "99999999999999999999999999999999");
    world.probe.set_start_time(WIREPLUMBER_UNIT, 900_000_000);
    let poll = world.runtime.poll(0);
    assert!(
        poll.admission_lost.is_some(),
        "a later-started registrar that is not the pinned admission member must revoke"
    );
    assert!(world.runtime.admitted().is_none());
}

#[test]
fn exchange_readback_requires_a_contemporary_authenticated_proof() {
    let raw = raw_graph(true, true);
    let world = TestWorld::new(raw.clone());
    world.transport.set_online(false);
    assert!(
        !world.admit(&raw),
        "a connection that accepts but answers no contemporary proof must reject admission"
    );
    assert!(world.runtime.admitted().is_none());
    assert!(
        world.transport.verify_calls() > 0,
        "the admission path must use the authenticated exchange readback"
    );

    let reference = TestWorld::new(raw.clone());
    assert!(reference.admit(&raw));
    let base_snapshot = reference
        .runtime
        .admitted()
        .expect("reference admission")
        .snapshot
        .clone();
    let mut wrong_proof = base_snapshot.clone();
    wrong_proof.group_generation = "ffffffffffffffffffffffffffffffff".into();
    let world = TestWorld::new(raw.clone());
    let transport = world.transport.clone();
    world.transport.on_verify_online(Arc::new(move || {
        transport.set_directory_snapshot(wrong_proof.clone());
    }));
    assert!(
        !world.admit(&raw),
        "an authenticated exchange answer for another group must not confirm the candidate"
    );
    assert!(world.runtime.admitted().is_none());
    assert!(world.transport.verify_calls() > 0);

    // The protected copy stays unchanged; only the final authenticated
    // confirmation (third readback) observes a different directory proof.
    let mut directory_only = base_snapshot.clone();
    directory_only.revision += 100;
    let world = TestWorld::new(raw.clone());
    let transport = world.transport.clone();
    let verify_calls = Arc::new(AtomicUsize::new(0));
    let verify_calls_clone = verify_calls.clone();
    let directory_clone = directory_only.clone();
    world.transport.on_verify_online(Arc::new(move || {
        let call = verify_calls_clone.fetch_add(1, Ordering::SeqCst) + 1;
        if call == 3 {
            transport.set_directory_snapshot(directory_clone.clone());
        }
    }));
    assert!(
        !world.admit(&raw),
        "the final confirmation must reject a directory proof that changed after preparation"
    );
    assert!(world.runtime.admitted().is_none());
    assert_eq!(verify_calls.load(Ordering::SeqCst), 3);

    // A well-formed stale-revision rejection is a late confirmation: it does
    // not publish, and the next candidate raises graph_revision.
    let mut newer = base_snapshot.clone();
    newer.graph_revision += 1;
    newer.revision += 1;
    let world = TestWorld::new(raw.clone());
    let transport = world.transport.clone();
    let verify_calls = Arc::new(AtomicUsize::new(0));
    let verify_calls_clone = verify_calls.clone();
    let newer_clone = newer.clone();
    world.transport.on_verify_online(Arc::new(move || {
        let call = verify_calls_clone.fetch_add(1, Ordering::SeqCst) + 1;
        if call == 2 {
            transport.set_directory_snapshot(newer_clone.clone());
        }
    }));
    assert!(
        !world.admit(&raw),
        "a newer accepted graph revision must reject the old confirmation as late"
    );
    assert!(world.runtime.admitted().is_none());
    let revisions = world.transport.candidate_revisions();
    assert_eq!(revisions.len(), 1);
    world.transport.clear_directory();
    assert!(world.admit(&raw));
    let revisions = world.transport.candidate_revisions();
    assert_eq!(revisions.len(), 2);
    assert!(
        revisions[1] > revisions[0],
        "the candidate after a rejected late confirmation must raise graph_revision"
    );
}

#[test]
fn ref_history_rejects_a_third_binding_returning_the_first_ref() {
    let raw = raw_graph(true, true);
    let world = TestWorld::new(raw.clone());
    assert!(world.admit(&raw));
    let first_line = world.capture_by_name("Line In");
    let first_card = world.runtime.admitted().unwrap().snapshot.cards[0]
        .card_ref
        .clone();
    let first_mic = world.capture_by_name("Internal Mic");

    let mut second_bindings = base_bindings();
    second_bindings.inputs[0].binding_generation = "b9111111111111111111111111111111".into();
    world.records.set_bindings(Ok(second_bindings));
    assert!(world.admit(&raw));
    let second_mic = world.capture_by_name("Internal Mic");
    assert_ne!(second_mic, first_mic);

    let mut third_bindings = base_bindings();
    third_bindings.inputs[0].binding_generation = "b9222222222222222222222222222222".into();
    world.records.set_bindings(Ok(third_bindings));
    assert!(world.admit(&raw));
    let third_mic = world.capture_by_name("Internal Mic");
    assert_ne!(third_mic, second_mic);

    // Returning to the first binding makes the fake directory answer with the
    // first Ref, which is no longer the previous generation.
    world.records.set_bindings(Ok(base_bindings()));
    assert!(
        !world.admit(&raw),
        "a third binding that jumps back to the first Ref must be rejected"
    );
    assert!(world.runtime.admitted().is_some());
    assert_eq!(
        world.capture_by_name("Line In"),
        first_line,
        "an independent object keeps its original generation across the rejected rotation"
    );
    assert_eq!(
        world.runtime.admitted().unwrap().snapshot.cards[0].card_ref,
        first_card,
        "an independent card keeps its original generation"
    );
}

#[test]
fn privacy_block_receipt_excludes_independent_endpoint_stop_failures() {
    let raw = raw_graph_two_mics();
    let world = TestWorld::new(raw.clone());
    world.records.set_device(Ok(device_grants_two_mics()));
    world.records.set_bindings(Ok(bindings_two_mics()));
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
    let mic_one = world.capture_by_name("Mic One");
    let mic_two = world.capture_by_name("Mic Two");
    let binding_one = capture_binding(&world, conn, &mic_one);
    let binding_two = capture_binding(&world, conn, &mic_two);
    let now = world.clock.now_ns();
    world
        .transport
        .push_packet(&mic_one.id, GateState::Open, 1, now);
    world
        .transport
        .push_packet(&mic_two.id, GateState::Open, 1, now);
    world.harness.authority.poll_physical_gate();
    let (_stream_one, _, _, _fd_one) = active_stream(
        &world.harness,
        conn,
        &context_a(),
        StreamCategory::Capture,
        &binding_one,
        &mic_one,
    );
    let (stream_two, _, _, _fd_two) = active_stream(
        &world.harness,
        conn,
        &context_a(),
        StreamCategory::Capture,
        &binding_two,
        &mic_two,
    );
    assert_eq!(world.harness.backend.open_stream_count(), 2);
    world
        .harness
        .backend
        .set_close_failure(Some("fixture stop failure"));
    world
        .harness
        .backend
        .set_close_failure_for_stream(Some(&stream_two.id));

    world.clock.advance(world.runtime.max_age_ns());
    let receipt = set_privacy_block(&world, conn, &mic_one, true).expect("policy write");
    assert_eq!(
        receipt["status"], "applied",
        "a stop failure on an independent endpoint must not replace the target accounting: {receipt}"
    );
    assert_eq!(receipt["stopped"], 1);
    assert!(
        receipt.get("unproven").is_none(),
        "an applied target stop must not report an unproven independent failure as its own: {receipt}"
    );
    assert_eq!(receipt["policy_blocked"], true);
    assert_eq!(receipt["capture_allowed"], false);
    let independent_failure = world
        .harness
        .authority
        .revocations()
        .into_iter()
        .find(|record| {
            record
                .endpoint
                .as_ref()
                .map(|endpoint| endpoint.id == mic_two.id)
                .unwrap_or(false)
        })
        .expect("the independent endpoint stop failure is still recorded");
    assert_ne!(
        independent_failure.result, "stopped",
        "the independent failure remains accounted for in its own record"
    );
}

#[test]
fn emergency_seal_wins_while_an_active_pump_competes_and_no_sample_follows() {
    use std::sync::mpsc;
    use std::time::Instant;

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
    let _binding = capture_binding(&world, conn, &mic);
    let now = world.clock.now_ns();
    world
        .transport
        .push_packet(&mic.id, GateState::Open, 1, now);
    world.harness.authority.poll_physical_gate();
    let gate = world.harness.authority.media_submission_gate();
    let request = luwe_audiod::adapters::MediaSubmitRequest {
        endpoint: mic.clone(),
        category: StreamCategory::Capture,
    };
    let (client, service) = std::os::unix::net::UnixStream::pair().unwrap();
    let service_fd = OwnedFd::from(service);
    let client = OwnedFd::from(client);
    set_nonblocking(&client);
    let before = gate(&request, service_fd.as_raw_fd(), b"before-seal");
    assert_eq!(before, luwe_audiod::adapters::MediaSubmitOutcome::Sent(11));
    assert_eq!(read_available(&client), b"before-seal");

    let authority = world.harness.authority.clone();
    let raw_for_reader = raw.clone();
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let mut calls = 0;
    let admission = std::thread::spawn(move || {
        let raw_arg = raw_for_reader.clone();
        authority.admit_physical_gate_for_group(&raw_arg, GROUP, move || {
            calls += 1;
            if calls == 1 {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            }
            Ok(raw_for_reader.clone())
        })
    });
    entered_rx
        .recv()
        .expect("admission reaches its blocked graph read");

    let (pump_tx, pump_rx) = mpsc::channel();
    let gate_for_pump = gate.clone();
    let request_for_pump = request.clone();
    let service_for_pump = service_fd.as_raw_fd();
    let pump = std::thread::spawn(move || {
        let _ = pump_tx.send(gate_for_pump(
            &request_for_pump,
            service_for_pump,
            b"during-seal",
        ));
    });
    let pump_outcome = pump_rx
        .recv_timeout(Duration::from_millis(200))
        .expect("an active pump must not block while the readback is blocked");
    pump.join().unwrap();
    assert_eq!(
        pump_outcome,
        luwe_audiod::adapters::MediaSubmitOutcome::Sent(11)
    );
    assert_eq!(read_available(&client), b"during-seal");

    let started = Instant::now();
    let seal = world
        .harness
        .authority
        .seal_local_effects("seal while blocked readback holds no pump");
    let elapsed = started.elapsed();
    assert!(
        world.harness.authority.effects_sealed(),
        "the seal must win while the readback is still blocked"
    );
    assert!(
        seal.evidence.contains("state_seal=applied"),
        "the seal must complete without waiting for the blocked readback: {}",
        seal.evidence
    );
    assert!(
        elapsed < Duration::from_millis(250),
        "the seal must stay inside its window: {elapsed:?}"
    );
    let after_seal = gate(&request, service_fd.as_raw_fd(), b"after-seal");
    assert_eq!(
        after_seal,
        luwe_audiod::adapters::MediaSubmitOutcome::WouldBlock
    );
    assert!(read_available(&client).is_empty());

    release_tx.send(()).unwrap();
    assert!(!admission.join().unwrap());
}

fn received_scm_rights_count(fd: RawFd) -> usize {
    let mut total = 0usize;
    let mut buffer = [0u8; 4096];
    loop {
        let mut iov = libc::iovec {
            iov_base: buffer.as_mut_ptr().cast(),
            iov_len: buffer.len(),
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        let mut control = [0u64; 16];
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = control.len() * 8;
        // SAFETY: valid buffers for recvmsg on the fixture socket.
        let received =
            unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC) };
        if received <= 0 {
            break;
        }
        // SAFETY: cmsg iteration follows the kernel-filled control buffer.
        unsafe {
            let mut header = libc::CMSG_FIRSTHDR(&msg);
            while !header.is_null() {
                if (*header).cmsg_level == libc::SOL_SOCKET
                    && (*header).cmsg_type == libc::SCM_RIGHTS
                {
                    let payload = (*header).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                    let fds = payload / std::mem::size_of::<RawFd>();
                    for index in 0..fds {
                        let mut received_fd: RawFd = -1;
                        std::ptr::copy_nonoverlapping(
                            libc::CMSG_DATA(header).add(index * 4).cast::<RawFd>(),
                            &mut received_fd,
                            1,
                        );
                        if received_fd >= 0 {
                            libc::close(received_fd);
                            total += 1;
                        }
                    }
                }
                header = libc::CMSG_NXTHDR(&msg, header);
            }
        }
    }
    total
}

#[test]
fn sample_commit_is_co_ordered_with_expiry_and_gate_loss() {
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
    let _binding = capture_binding(&world, conn, &mic);
    let now = world.clock.now_ns();
    world
        .transport
        .push_packet(&mic.id, GateState::Open, 1, now);
    world.harness.authority.poll_physical_gate();
    let gate = world.harness.authority.media_submission_gate();
    let request = luwe_audiod::adapters::MediaSubmitRequest {
        endpoint: mic.clone(),
        category: StreamCategory::Capture,
    };
    let (client, service) = std::os::unix::net::UnixStream::pair().unwrap();
    let service_fd = OwnedFd::from(service);
    let client = OwnedFd::from(client);
    set_nonblocking(&client);

    assert_eq!(
        gate(&request, service_fd.as_raw_fd(), b"first"),
        luwe_audiod::adapters::MediaSubmitOutcome::Sent(5)
    );
    assert_eq!(read_available(&client), b"first");

    world.clock.advance(world.runtime.max_age_ns());
    assert_eq!(
        gate(&request, service_fd.as_raw_fd(), b"expired"),
        luwe_audiod::adapters::MediaSubmitOutcome::Denied
    );
    assert!(
        read_available(&client).is_empty(),
        "an expired gate must not send a new sample"
    );

    world
        .transport
        .push_packet(&mic.id, GateState::Open, 2, world.clock.now_ns());
    world.harness.authority.poll_physical_gate();
    let mut rebinding = base_bindings();
    rebinding.inputs[0].binding_generation = "b7777777777777777777777777777777".into();
    world.records.set_bindings(Ok(rebinding));
    world.harness.authority.poll_physical_gate();
    assert_eq!(
        gate(&request, service_fd.as_raw_fd(), b"lost"),
        luwe_audiod::adapters::MediaSubmitOutcome::Denied
    );
    assert!(
        read_available(&client).is_empty(),
        "a gate loss before the terminal commit must not send a new sample"
    );
}

#[test]
fn fd_delivery_is_nonblocking_and_co_ordered_with_expiry_loss_and_backpressure() {
    use std::sync::mpsc;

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
    let accepted = capture_attempt(&world, conn, &mic, &binding).expect("capture open");
    let offer = accepted["media_offer"].as_str().unwrap().to_string();
    let (_, _service_fd) = take_media(&world.harness, conn, &offer).expect("media handle");
    let (fd_holder, _) = std::os::unix::net::UnixStream::pair().unwrap();
    let holder_fd = fd_holder.as_raw_fd();

    // Positive in-window delivery with a real SCM_RIGHTS frame.
    let (mut sender, receiver) = std::os::unix::net::UnixStream::pair().unwrap();
    let receiver = OwnedFd::from(receiver);
    let delivered = world
        .harness
        .authority
        .with_media_send_gate(Some(&offer), || {
            luwe_audiod::ipc::send_message_nonblocking(&mut sender, b"window", &[holder_fd])
        })
        .expect("in-window fd gate");
    assert!(delivered.is_ok(), "in-window delivery must succeed");
    let mut receiver_stream = std::os::unix::net::UnixStream::from(receiver);
    let received = luwe_audiod::ipc::recv_message(&mut receiver_stream).expect("scm frame");
    assert_eq!(received.body, b"window");
    assert_eq!(received.fds.len(), 1, "exactly one media fd is delivered");

    // Expiry before the terminal send: no closure call, no SCM_RIGHTS.
    world.clock.advance(world.runtime.max_age_ns());
    let (mut expired_sender, expired_receiver) = std::os::unix::net::UnixStream::pair().unwrap();
    let expired_receiver_fd = expired_receiver.as_raw_fd();
    let called = Arc::new(AtomicBool::new(false));
    let called_clone = called.clone();
    let outcome = world
        .harness
        .authority
        .with_media_send_gate(Some(&offer), move || {
            called_clone.store(true, Ordering::SeqCst);
            luwe_audiod::ipc::send_message_nonblocking(
                &mut expired_sender,
                b"expired",
                &[holder_fd],
            )
        });
    expect_error(outcome, ERR_AUTHORITY_UNAVAILABLE);
    assert!(!called.load(Ordering::SeqCst));
    assert_eq!(
        received_scm_rights_count(expired_receiver_fd),
        0,
        "an expired gate must not deliver a new SCM_RIGHTS descriptor"
    );

    // Loss during the terminal readback: no closure call, no SCM_RIGHTS.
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
    let accepted = capture_attempt(&world, conn, &mic, &binding).expect("capture open");
    let offer = accepted["media_offer"].as_str().unwrap().to_string();
    let (_, _service_fd) = take_media(&world.harness, conn, &offer).expect("media handle");
    let records = world.records.clone();
    world.transport.on_verify_online(Arc::new(move || {
        let mut rebinding = base_bindings();
        rebinding.inputs[0].binding_generation = "b8888888888888888888888888888888".into();
        records.set_bindings(Ok(rebinding));
    }));
    let (mut lost_sender, lost_receiver) = std::os::unix::net::UnixStream::pair().unwrap();
    let lost_receiver_fd = lost_receiver.as_raw_fd();
    let called = Arc::new(AtomicBool::new(false));
    let called_clone = called.clone();
    let outcome = world
        .harness
        .authority
        .with_media_send_gate(Some(&offer), move || {
            called_clone.store(true, Ordering::SeqCst);
            luwe_audiod::ipc::send_message_nonblocking(&mut lost_sender, b"lost", &[holder_fd])
        });
    expect_error(outcome, ERR_AUTHORITY_UNAVAILABLE);
    assert!(!called.load(Ordering::SeqCst));
    assert_eq!(
        received_scm_rights_count(lost_receiver_fd),
        0,
        "a gate loss before the FD commit must not deliver a new descriptor"
    );

    // FD backpressure: a full socket queue must fail without blocking and
    // without queueing any SCM_RIGHTS message.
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
    let accepted = capture_attempt(&world, conn, &mic, &binding).expect("capture open");
    let offer = accepted["media_offer"].as_str().unwrap().to_string();
    let (_, _service_fd) = take_media(&world.harness, conn, &offer).expect("media handle");
    let (sender, receiver) = std::os::unix::net::UnixStream::pair().unwrap();
    let sender_fd = sender.as_raw_fd();
    let receiver_fd = receiver.as_raw_fd();
    let filler = vec![0u8; 65536];
    loop {
        let sent = unsafe {
            libc::send(
                sender_fd,
                filler.as_ptr().cast(),
                filler.len(),
                libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
            )
        };
        if sent <= 0 {
            break;
        }
    }
    let (done_tx, done_rx) = mpsc::channel();
    let authority = world.harness.authority.clone();
    let offer_for_thread = offer.clone();
    let backpressure = std::thread::spawn(move || {
        let mut sender = sender;
        let outcome = authority.with_media_send_gate(Some(&offer_for_thread), || {
            luwe_audiod::ipc::send_message_nonblocking(&mut sender, b"x", &[holder_fd])
        });
        let _ = done_tx.send(outcome);
    });
    let started = std::time::Instant::now();
    let outcome = done_rx
        .recv_timeout(Duration::from_millis(200))
        .expect("FD backpressure must not block the delivery thread");
    let elapsed = started.elapsed();
    backpressure.join().unwrap();
    match outcome {
        Ok(Err(_)) => {}
        other => panic!("a full queue must fail the non-blocking send: {other:?}"),
    }
    assert!(
        elapsed < Duration::from_millis(150),
        "FD backpressure must not block past the evidence window: {elapsed:?}"
    );
    assert_eq!(
        received_scm_rights_count(receiver_fd),
        0,
        "a backpressured send must not queue an SCM_RIGHTS descriptor"
    );
    drop(receiver);
}

#[test]
fn final_confirmation_consumes_fresh_state_after_blocking_old_object_stop() {
    use std::sync::mpsc;

    for change_records in [false, true] {
        let raw = raw_graph(true, true);
        let world = TestWorld::new(raw.clone());
        assert!(world.admit(&raw));
        let published_revision = world.runtime.admitted().unwrap().graph_revision;
        let line = world.capture_by_name("Line In");
        let mic = world.capture_by_name("Internal Mic");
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
        let (_stream, _, _, _fd) = active_stream(
            &world.harness,
            conn,
            &context_a(),
            StreamCategory::Capture,
            &binding,
            &mic,
        );
        assert_eq!(world.harness.backend.open_stream_count(), 1);

        let mut candidate_bindings = base_bindings();
        candidate_bindings.inputs[0].binding_generation = "b3111111111111111111111111111111".into();
        let mut second_bindings = base_bindings();
        second_bindings.inputs[0].binding_generation = "b3222222222222222222222222222222".into();

        let current_raw = Arc::new(Mutex::new(raw.clone()));
        let records = world.records.clone();
        let records_for_reader = world.records.clone();
        let candidate_for_reader = candidate_bindings.clone();
        let mut calls = 0;
        let reader_raw = current_raw.clone();
        let reader = move || {
            calls += 1;
            if calls == 1 {
                records_for_reader.set_bindings(Ok(candidate_for_reader.clone()));
            }
            Ok(reader_raw.lock().unwrap().clone())
        };

        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
        let release_rx = Arc::new(Mutex::new(release_rx));
        world
            .harness
            .backend
            .set_close_hook(Some(Arc::new(move |_| {
                if let Some(tx) = entered_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                let _ = release_rx.lock().unwrap().recv();
            })));
        let authority = world.harness.authority.clone();
        let admission_raw = raw.clone();
        let admission = std::thread::spawn(move || {
            let raw_arg = admission_raw.clone();
            authority.admit_physical_gate_for_group(&raw_arg, GROUP, reader)
        });
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the old-object stop must block the commit");
        world.harness.backend.set_close_hook(None);
        if change_records {
            records.set_bindings(Ok(second_bindings));
        } else {
            let mut changed = raw.clone();
            changed.raw_nodes.push(RawGraphNode {
                node_id: 90,
                media_class: "Audio/Sink".into(),
                device_id: None,
                serial: Some(990),
                input_ports: 1,
                output_ports: 0,
                self_generated: false,
            });
            changed.raw_links.push(RawGraphLink {
                output_node_id: 22,
                output_port_id: 0,
                input_node_id: 90,
                input_port_id: 0,
            });
            *current_raw.lock().unwrap() = changed;
        }
        release_tx.send(()).unwrap();
        assert!(
            !admission.join().expect("admission thread"),
            "the stale confirmation must not publish"
        );
        let kept = world
            .runtime
            .admitted()
            .expect("the independent line path keeps its publication");
        assert_eq!(
            kept.graph_revision, published_revision,
            "the rejected confirmation must not advance the published revision"
        );
        assert!(
            world
                .runtime
                .media_submit_allowed(&line, world.clock.now_ns()),
            "an independent capture path must remain submittable after the rejection"
        );
        let gate = world.harness.authority.media_submission_gate();
        let line_request = luwe_audiod::adapters::MediaSubmitRequest {
            endpoint: line.clone(),
            category: StreamCategory::Capture,
        };
        let (client, service) = std::os::unix::net::UnixStream::pair().unwrap();
        let service_fd = OwnedFd::from(service);
        let client = OwnedFd::from(client);
        set_nonblocking(&client);
        assert_eq!(
            gate(&line_request, service_fd.as_raw_fd(), b"survives"),
            luwe_audiod::adapters::MediaSubmitOutcome::Sent(8),
            "the independent endpoint must still submit a real sample"
        );
        assert_eq!(read_available(&client), b"survives");
        assert_eq!(
            world.harness.backend.open_stream_count(),
            0,
            "the retired old capture stream stays stopped"
        );

        if change_records {
            world.records.set_bindings(Ok(candidate_bindings));
        } else {
            *current_raw.lock().unwrap() = raw.clone();
            world.records.set_bindings(Ok(candidate_bindings));
        }
        assert!(
            world.admit(&raw),
            "a fresh admission after restoring current evidence must succeed"
        );
        let next = world.runtime.admitted().expect("fresh admission");
        assert!(
            next.graph_revision > published_revision,
            "the next admission after a rejected confirmation must raise graph_revision"
        );
        assert_eq!(
            world.capture_by_name("Line In"),
            line,
            "the independent line Ref stays unchanged"
        );
    }
}

#[test]
fn observed_gate_loss_closes_published_gate_before_another_subscription_polls() {
    use std::os::unix::net::UnixStream;
    use std::sync::mpsc;

    for mode in ["blocked", "unknown", "error", "record"] {
        let raw = raw_graph_two_mics_and_line();
        let world = TestWorld::new(raw.clone());
        world
            .records
            .set_device(Ok(device_grants_two_mics_and_line()));
        world.records.set_bindings(Ok(bindings_two_mics_and_line()));
        assert!(world.admit(&raw));
        let mic_one = world.capture_by_name("Mic One");
        let mic_two = world.capture_by_name("Mic Two");
        let line = world.capture_by_name("Line In");
        let (first, second, first_serial) = if mic_one.id < mic_two.id {
            (mic_one.clone(), mic_two.clone(), 201u64)
        } else {
            (mic_two.clone(), mic_one.clone(), 204u64)
        };
        let now = world.clock.now_ns();
        world
            .transport
            .push_packet(&mic_one.id, GateState::Open, 1, now);
        world
            .transport
            .push_packet(&mic_two.id, GateState::Open, 1, now);
        world.harness.authority.poll_physical_gate();
        assert!(world.runtime.media_submit_allowed(&first, now));
        assert!(world.runtime.media_submit_allowed(&second, now));
        assert!(world.runtime.media_submit_allowed(&line, now));

        match mode {
            "blocked" => world
                .transport
                .push_packet(&first.id, GateState::Blocked, 2, now),
            "unknown" => world
                .transport
                .push_packet(&first.id, GateState::Unknown, 2, now),
            "error" => world
                .transport
                .push_gate_error(&first.id, "gate link broken"),
            "record" => {
                let mut mutated = bindings_two_mics_and_line();
                let input = mutated
                    .inputs
                    .iter_mut()
                    .find(|input| input.serial == first_serial)
                    .expect("first microphone input binding");
                input.binding_generation = "b9999999999999999999999999999999".into();
                world.records.set_bindings(Ok(mutated));
            }
            _ => unreachable!(),
        }

        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
        let release_rx = Arc::new(Mutex::new(release_rx));
        world.transport.set_poll_hook(
            &second.id,
            Arc::new(move || {
                if let Some(tx) = entered_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                let _ = release_rx.lock().unwrap().recv();
            }),
        );
        let runtime = world.runtime.clone();
        let poll = std::thread::spawn(move || runtime.poll(0));
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the second subscription poll must block after the first loss is applied");

        assert!(
            !world.runtime.media_submit_allowed(&first, now),
            "{mode}: an observed gate loss must close the published endpoint before the next subscription I/O"
        );
        let gate = world.harness.authority.media_submission_gate();
        let first_request = luwe_audiod::adapters::MediaSubmitRequest {
            endpoint: first.clone(),
            category: StreamCategory::Capture,
        };
        let (client, service) = UnixStream::pair().unwrap();
        let service_fd = OwnedFd::from(service);
        let client = OwnedFd::from(client);
        set_nonblocking(&client);
        assert_eq!(
            gate(&first_request, service_fd.as_raw_fd(), b"blocked"),
            luwe_audiod::adapters::MediaSubmitOutcome::Denied,
            "{mode}: the affected endpoint must not send a new sample"
        );
        assert!(read_available(&client).is_empty());

        let line_request = luwe_audiod::adapters::MediaSubmitRequest {
            endpoint: line.clone(),
            category: StreamCategory::Capture,
        };
        let (line_client, line_service) = UnixStream::pair().unwrap();
        let line_service_fd = OwnedFd::from(line_service);
        let line_client = OwnedFd::from(line_client);
        set_nonblocking(&line_client);
        assert_eq!(
            gate(&line_request, line_service_fd.as_raw_fd(), b"line-ok"),
            luwe_audiod::adapters::MediaSubmitOutcome::Sent(7),
            "{mode}: an independent endpoint must still be able to submit a sample"
        );
        assert_eq!(read_available(&line_client), b"line-ok");

        release_tx.send(()).unwrap();
        let poll = poll.join().expect("poll thread");
        assert!(
            poll.admission_lost.is_none(),
            "{mode}: expected a scoped gate loss"
        );
        assert!(
            poll.lost_endpoints
                .iter()
                .any(|(reference, _)| reference.id == first.id),
            "{mode}: the affected endpoint must be reported as lost"
        );
        assert!(
            poll.lost_endpoints
                .iter()
                .all(|(reference, _)| reference.id != second.id),
            "{mode}: the independent microphone must not be reported as lost"
        );
        assert!(world.runtime.media_submit_allowed(&second, now));
    }
}

#[test]
fn poll_uses_post_io_clock_for_fresh_refresh_and_closes_on_clock_failure() {
    let raw = raw_graph(true, true);
    let (world, mic, _, _) = admit_ok(&raw);
    let now = world.clock.now_ns();
    world
        .transport
        .push_packet(&mic.id, GateState::Open, 1, now);
    world.harness.authority.poll_physical_gate();
    assert!(world.runtime.media_submit_allowed(&mic, now));

    let clock = world.clock.clone();
    let transport = world.transport.clone();
    let mic_id = mic.id.clone();
    world.transport.set_poll_hook(
        &mic.id,
        Arc::new(move || {
            clock.advance(600_000_000);
            let refreshed = clock.now_ns();
            transport.push_packet(&mic_id, GateState::Open, 2, refreshed);
        }),
    );
    let poll = world.runtime.poll(0);
    let refreshed = world.clock.now_ns();
    assert_eq!(refreshed, now + 600_000_000);
    assert!(
        poll.admission_lost.is_none(),
        "a legal refresh observed while the poll was in flight must keep the gate"
    );
    let status = poll.statuses.get(&mic.id).expect("microphone gate status");
    assert_eq!(
        status.hardware_gate,
        Some(false),
        "a packet observed after the poll started must be projected at its completion time"
    );
    assert!(world.runtime.media_submit_allowed(&mic, refreshed));

    let (world, mic, _, _) = admit_ok(&raw);
    let now = world.clock.now_ns();
    world
        .transport
        .push_packet(&mic.id, GateState::Open, 1, now);
    world.harness.authority.poll_physical_gate();
    assert!(world.runtime.media_submit_allowed(&mic, now));
    let clock = world.clock.clone();
    world
        .transport
        .set_poll_hook(&mic.id, Arc::new(move || clock.set(0)));
    let poll = world.runtime.poll(0);
    assert!(
        poll.admission_lost.is_some(),
        "a clock failure during poll must close the gate"
    );
    assert!(world.runtime.admitted().is_none());
    assert!(!world.runtime.media_submit_allowed(&mic, now));
}

#[test]
fn final_authenticated_reply_change_cannot_publish_old_candidate_and_retry_raises_revision() {
    let raw = raw_graph(true, true);
    for change_records in [false, true] {
        let world = TestWorld::new(raw.clone());
        let records = world.records.clone();
        let current_raw = Arc::new(Mutex::new(raw.clone()));
        let current_raw_hook = current_raw.clone();
        let verify_calls = Arc::new(AtomicUsize::new(0));
        let verify_calls_hook = verify_calls.clone();
        world.transport.on_verify_online(Arc::new(move || {
            let call = verify_calls_hook.fetch_add(1, Ordering::SeqCst) + 1;
            if call == 3 {
                if change_records {
                    let mut mutated = base_bindings();
                    mutated.inputs[0].binding_generation =
                        "b9999999999999999999999999999999".into();
                    records.set_bindings(Ok(mutated));
                } else {
                    *current_raw_hook.lock().unwrap() = raw_graph(false, true);
                }
            }
        }));
        let reader_raw = current_raw.clone();
        let admitted =
            world
                .harness
                .authority
                .admit_physical_gate_for_group(&raw, GROUP, move || {
                    Ok(reader_raw.lock().unwrap().clone())
                });
        assert!(
            !admitted,
            "change_records={change_records}: a change before the final authenticated reply must not publish the old candidate"
        );
        assert!(
            world.runtime.admitted().is_none(),
            "change_records={change_records}: no stale path may be published"
        );
        let revisions_after_rejection = world.transport.candidate_revisions();
        assert_eq!(
            revisions_after_rejection.len(),
            1,
            "change_records={change_records}: unexpected candidates {revisions_after_rejection:?}"
        );
        let rejected_revision = revisions_after_rejection[0];

        world.transport.on_verify_online(Arc::new(|| {}));
        if change_records {
            world.records.set_bindings(Ok(base_bindings()));
        } else {
            *current_raw.lock().unwrap() = raw.clone();
        }
        let retry_raw = current_raw.clone();
        assert!(
            world.harness.authority.admit_physical_gate_for_group(
                &raw,
                GROUP,
                move || Ok(retry_raw.lock().unwrap().clone()),
            ),
            "change_records={change_records}: a fresh admission after restoring evidence must succeed"
        );
        let revisions = world.transport.candidate_revisions();
        assert_eq!(
            revisions.len(),
            2,
            "change_records={change_records}: {revisions:?}"
        );
        assert!(
            revisions[1] > rejected_revision,
            "change_records={change_records}: the retry after a rejected confirmation must raise graph_revision: {revisions:?}"
        );
    }
}

#[test]
fn first_later_registrar_replacement_with_self_consistent_files_never_submits_candidate() {
    let raw = raw_graph(true, true);
    let later_generation = "99999999999999999999999999999999";
    let world = TestWorld::new(raw.clone());
    world
        .probe
        .set_generation(WIREPLUMBER_UNIT, later_generation);
    world.probe.set_start_time(WIREPLUMBER_UNIT, 900_000_000);
    let mut consistent = base_bindings();
    consistent.registrar_generation = later_generation.to_string();
    world.records.set_bindings(Ok(consistent));

    let old_evidence = AdmissionBinding {
        group_generation: GROUP.to_string(),
        supervisor: REGISTRAR_GEN.to_string(),
        observed_at_ns: 400_000_000,
        previous_group: None,
        members: "members:old".into(),
        devices: "devices:old".into(),
        connections: "connections:old".into(),
        registrar: None,
        authority: None,
    };
    assert!(
        world
            .runtime
            .bind_verified_admission(old_evidence.clone())
            .is_err(),
        "a verified admission without current graph member evidence must fail closed"
    );
    world.runtime.set_admission_binding(Some(old_evidence));
    let missing = world
        .runtime
        .admit_with_reader(|| Ok(raw.clone()), GROUP)
        .expect_err("missing same-admission registrar member evidence must reject the candidate");
    assert!(
        missing.detail.contains("does not carry") || missing.detail.contains("member instance"),
        "unexpected error: {missing:?}"
    );
    assert_eq!(
        world.transport.exchange_calls(),
        0,
        "no candidate may be submitted without member evidence"
    );

    world.runtime.set_admission_binding(Some(AdmissionBinding {
        group_generation: GROUP.to_string(),
        supervisor: REGISTRAR_GEN.to_string(),
        observed_at_ns: 400_000_000,
        previous_group: None,
        members: "members:old".into(),
        devices: "devices:old".into(),
        connections: "connections:old".into(),
        registrar: Some(MemberInstance {
            generation: REGISTRAR_GEN.to_string(),
            main_pid: Some(1004),
            start_ns: Some(500_000_000),
        }),
        authority: None,
    }));
    let foreign = world
        .runtime
        .admit_with_reader(|| Ok(raw.clone()), GROUP)
        .expect_err("a later self-consistent replacement is foreign to the admission");
    assert!(
        foreign.detail.contains("not a member"),
        "unexpected error: {foreign:?}"
    );
    assert_eq!(
        world.transport.exchange_calls(),
        0,
        "a foreign registrar must not reach candidate submission"
    );
}

#[test]
fn stale_revision_requires_current_protected_copy_and_keeps_independent_paths() {
    let raw = raw_graph(true, true);
    let world = TestWorld::new(raw.clone());
    assert!(world.admit(&raw));
    let mic = world.capture_by_name("Internal Mic");
    let now = world.clock.now_ns();
    world
        .transport
        .push_packet(&mic.id, GateState::Open, 1, now);
    world.harness.authority.poll_physical_gate();
    assert!(world.runtime.media_submit_allowed(&mic, now));
    let admitted_snapshot = world.runtime.admitted().unwrap().snapshot.clone();
    let mut newer = admitted_snapshot.clone();
    newer.graph_revision += 1;
    newer.revision += 1;
    world.transport.set_directory_snapshot(newer);
    world
        .transport
        .push_packet(&mic.id, GateState::Open, 2, world.clock.now_ns());
    let poll = world.runtime.poll(0);
    assert!(
        poll.admission_lost.is_some(),
        "a stale revision with an unchanged protected copy must stop published paths"
    );
    assert!(world.runtime.admitted().is_none());
    assert!(!world
        .runtime
        .media_submit_allowed(&mic, world.clock.now_ns()));
    let gate = world.harness.authority.media_submission_gate();
    let request = luwe_audiod::adapters::MediaSubmitRequest {
        endpoint: mic.clone(),
        category: StreamCategory::Capture,
    };
    let (client, service) = std::os::unix::net::UnixStream::pair().unwrap();
    let service_fd = OwnedFd::from(service);
    let client = OwnedFd::from(client);
    set_nonblocking(&client);
    assert_eq!(
        gate(&request, service_fd.as_raw_fd(), b"stale"),
        luwe_audiod::adapters::MediaSubmitOutcome::Denied
    );
    assert!(read_available(&client).is_empty());

    let world = TestWorld::new(raw.clone());
    assert!(world.admit(&raw));
    let mic = world.capture_by_name("Internal Mic");
    let line = world.capture_by_name("Line In");
    let now = world.clock.now_ns();
    world
        .transport
        .push_packet(&mic.id, GateState::Open, 1, now);
    world.harness.authority.poll_physical_gate();
    let mut newer_bindings = base_bindings();
    newer_bindings.inputs[0].binding_generation = "f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0".into();
    world.records.set_bindings(Ok(newer_bindings));
    reject_admission_after_authority_accepts(&world, &raw);
    let poll = world.runtime.poll(0);
    assert!(
        poll.admission_lost.is_none(),
        "an independent path with current proof must stay published"
    );
    assert!(world.runtime.admitted().is_some());
    assert!(
        !world
            .runtime
            .media_submit_allowed(&mic, world.clock.now_ns()),
        "the changed microphone must stop"
    );
    assert!(
        world
            .runtime
            .media_submit_allowed(&line, world.clock.now_ns()),
        "the independent line path must stay submittable"
    );
    let gate = world.harness.authority.media_submission_gate();
    let line_request = luwe_audiod::adapters::MediaSubmitRequest {
        endpoint: line.clone(),
        category: StreamCategory::Capture,
    };
    let (line_client, line_service) = std::os::unix::net::UnixStream::pair().unwrap();
    let line_service_fd = OwnedFd::from(line_service);
    let line_client = OwnedFd::from(line_client);
    set_nonblocking(&line_client);
    assert_eq!(
        gate(&line_request, line_service_fd.as_raw_fd(), b"line-ok"),
        luwe_audiod::adapters::MediaSubmitOutcome::Sent(7)
    );
    assert_eq!(read_available(&line_client), b"line-ok");
}

#[test]
fn unrelated_state_revision_rejects_candidate_but_keeps_published_capture_stream() {
    let raw = raw_graph_with_playback();
    let world = TestWorld::new(raw.clone());
    assert!(world.admit(&raw));
    let published_revision = world.runtime.admitted().unwrap().graph_revision;
    let monitor_id = raw.monitor_endpoints[0].reference.id.clone();
    let line = world.capture_by_name("Line In");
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
    let (stream, _, _, _) = active_stream(
        &world.harness,
        conn,
        &context_a(),
        StreamCategory::Capture,
        &line_binding,
        &line,
    );
    assert_eq!(world.harness.backend.open_stream_count(), 1);
    assert!(world.harness.authority.media_fd_live(&stream.id));

    let authority = world.harness.authority.clone();
    let reader_raw = raw.clone();
    let mut calls = 0;
    let admitted = world
        .harness
        .authority
        .admit_physical_gate_for_group(&raw, GROUP, move || {
            calls += 1;
            if calls == 4 {
                authority.set_monitor_audience(&monitor_id, "different_audience");
            }
            Ok(reader_raw.clone())
        });
    assert!(
        !admitted,
        "a candidate whose prepared State raced an unrelated change must be rejected"
    );
    let kept = world
        .runtime
        .admitted()
        .expect("the published gate must remain after a local State race");
    assert_eq!(
        kept.graph_revision, published_revision,
        "the rejected candidate must not advance the published revision"
    );
    assert!(
        world.harness.authority.media_fd_live(&stream.id),
        "an active independent capture stream must keep its handle"
    );
    assert_eq!(world.harness.backend.open_stream_count(), 1);
    assert!(world
        .runtime
        .media_submit_allowed(&line, world.clock.now_ns()));
    let gate = world.harness.authority.media_submission_gate();
    let request = luwe_audiod::adapters::MediaSubmitRequest {
        endpoint: line.clone(),
        category: StreamCategory::Capture,
    };
    let (client, service) = std::os::unix::net::UnixStream::pair().unwrap();
    let service_fd = OwnedFd::from(service);
    let client = OwnedFd::from(client);
    set_nonblocking(&client);
    assert_eq!(
        gate(&request, service_fd.as_raw_fd(), b"keep"),
        luwe_audiod::adapters::MediaSubmitOutcome::Sent(4)
    );
    assert_eq!(read_available(&client), b"keep");
}

#[test]
fn final_manager_probe_change_cannot_publish_old_admission_and_retry_raises_revision() {
    let raw = raw_graph(true, true);
    for change_records in [false, true] {
        let world = TestWorld::new(raw.clone());
        let current_raw = Arc::new(Mutex::new(raw.clone()));
        let reader_calls = Arc::new(AtomicUsize::new(0));
        let fired = Arc::new(AtomicBool::new(false));
        let records = world.records.clone();
        let hook_raw = current_raw.clone();
        let hook_calls = reader_calls.clone();
        world.probe.set_fresh_hook(Arc::new(move |unit| {
            if unit != AUTHORITY_UNIT
                || hook_calls.load(Ordering::SeqCst) < 4
                || fired.swap(true, Ordering::SeqCst)
            {
                return;
            }
            if change_records {
                let mut mutated = base_bindings();
                mutated.inputs[0].binding_generation = "b9999999999999999999999999999999".into();
                records.set_bindings(Ok(mutated));
            } else {
                *hook_raw.lock().unwrap() = raw_graph(false, true);
            }
        }));
        let reader_raw = current_raw.clone();
        let reader_call_count = reader_calls.clone();
        let admitted =
            world
                .harness
                .authority
                .admit_physical_gate_for_group(&raw, GROUP, move || {
                    reader_call_count.fetch_add(1, Ordering::SeqCst);
                    Ok(reader_raw.lock().unwrap().clone())
                });
        let mode = if change_records { "binding" } else { "graph" };
        assert!(
            !admitted,
            "{mode}: a change during the final authority probe must not publish the old admission"
        );
        assert!(
            world.runtime.admitted().is_none(),
            "{mode}: no stale path may be published"
        );
        let revisions = world.transport.candidate_revisions();
        assert_eq!(revisions.len(), 1, "{mode}: {revisions:?}");
        let rejected = revisions[0];

        world.probe.set_fresh_hook(Arc::new(|_| {}));
        if change_records {
            world.records.set_bindings(Ok(base_bindings()));
        } else {
            *current_raw.lock().unwrap() = raw.clone();
        }
        let retry_raw = current_raw.clone();
        assert!(
            world
                .harness
                .authority
                .admit_physical_gate_for_group(&raw, GROUP, move || {
                    Ok(retry_raw.lock().unwrap().clone())
                }),
            "{mode}: a fresh admission after restoring external facts must succeed"
        );
        let revisions = world.transport.candidate_revisions();
        assert_eq!(revisions.len(), 2, "{mode}: {revisions:?}");
        assert!(
            revisions[1] > rejected,
            "{mode}: the retry after a rejected confirmation must raise graph_revision: {revisions:?}"
        );
    }
}

fn admit_two_mics_and_line_world() -> (TestWorld, Ref, Ref, Ref) {
    let raw = raw_graph_two_mics_and_line();
    let world = TestWorld::new(raw.clone());
    world
        .records
        .set_device(Ok(device_grants_two_mics_and_line()));
    world.records.set_bindings(Ok(bindings_two_mics_and_line()));
    assert!(world.admit(&raw));
    let mic_one = world.capture_by_name("Mic One");
    let mic_two = world.capture_by_name("Mic Two");
    let line = world.capture_by_name("Line In");
    (world, mic_one, mic_two, line)
}

#[test]
fn stale_revision_with_unverified_local_copy_never_keeps_published_paths() {
    let (world, mic_one, mic_two, line) = admit_two_mics_and_line_world();
    let now = world.clock.now_ns();
    world
        .transport
        .push_packet(&mic_one.id, GateState::Open, 1, now);
    world
        .transport
        .push_packet(&mic_two.id, GateState::Open, 1, now);
    world.harness.authority.poll_physical_gate();
    assert!(world.runtime.media_submit_allowed(&mic_one, now));
    assert!(world.runtime.media_submit_allowed(&mic_two, now));
    assert!(world.runtime.media_submit_allowed(&line, now));

    let admitted_snapshot = world.runtime.admitted().unwrap().snapshot.clone();
    // B is a higher local copy whose targets are identical to A; C is the
    // online authority and its targets differ from both.
    let mut copy_b = admitted_snapshot.clone();
    copy_b.graph_revision += 1;
    copy_b.revision += 1;
    world.records.set_catalog(copy_b);
    let mut authority_c = admitted_snapshot.clone();
    authority_c.graph_revision += 2;
    authority_c.revision += 2;
    for endpoint in &mut authority_c.endpoints {
        endpoint.endpoint_ref.generation = "f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0".into();
    }
    world.transport.set_directory_snapshot(authority_c);
    let poll = world.runtime.poll(0);
    assert!(
        poll.admission_lost.is_some(),
        "a local B copy cannot make the online C authority proof current"
    );
    assert!(world.runtime.admitted().is_none());
    assert!(!world.runtime.media_submit_allowed(&mic_one, now));
    assert!(!world.runtime.media_submit_allowed(&mic_two, now));
    assert!(!world.runtime.media_submit_allowed(&line, now));
    assert!(world.runtime.commit_media_action(&line, || "line").is_err());

    // With an authenticated current proof for B, an unrelated microphone and
    // the non-microphone line keep their published proof.
    let (world, mic_one, mic_two, line) = admit_two_mics_and_line_world();
    let now = world.clock.now_ns();
    world
        .transport
        .push_packet(&mic_one.id, GateState::Open, 1, now);
    world
        .transport
        .push_packet(&mic_two.id, GateState::Open, 1, now);
    world.harness.authority.poll_physical_gate();
    let mut b_bindings = bindings_two_mics_and_line();
    b_bindings.inputs[0].binding_generation = "f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1".into();
    world.records.set_bindings(Ok(b_bindings));
    reject_admission_after_authority_accepts(&world, &raw_graph_two_mics_and_line());
    let poll = world.runtime.poll(0);
    assert!(
        poll.admission_lost.is_none(),
        "an authenticated current B proof must keep independent paths"
    );
    assert!(!world.runtime.media_submit_allowed(&mic_one, now));
    assert!(world.runtime.media_submit_allowed(&mic_two, now));
    assert!(world.runtime.media_submit_allowed(&line, now));
    assert_eq!(
        world
            .runtime
            .commit_media_action(&mic_two, || "mic-two")
            .expect("independent microphone commit"),
        "mic-two"
    );
    assert_eq!(
        world
            .runtime
            .commit_media_action(&line, || "line")
            .expect("independent line commit"),
        "line"
    );
}

fn published_two_mic_runtime(
    clock: Arc<dyn Clock>,
) -> (Arc<PhysicalGateRuntime>, Arc<FakeTransport>, Ref, Ref, Ref) {
    let raw = raw_graph_two_mics_and_line();
    let probe = Arc::new(FakeProbe::new());
    let records = Arc::new(FakeRecords::new());
    records.set_device(Ok(device_grants_two_mics_and_line()));
    records.set_bindings(Ok(bindings_two_mics_and_line()));
    let transport = Arc::new(FakeTransport::new(records.clone()));
    let runtime = Arc::new(PhysicalGateRuntime::new(
        physical_config(),
        probe,
        records,
        transport.clone(),
        clock.clone(),
        Arc::new(SequenceIdGenerator::default()),
    ));
    let admitted = runtime.admit(&raw, GROUP).expect("admit two microphones");
    let (_, pending) = runtime
        .prepare_admission_for_publication(&admitted, &mut || Ok(raw.clone()), GROUP)
        .expect("prepare two microphones");
    let (_, confirmation) = runtime
        .confirm_admission_for_publication(&pending, &mut || Ok(raw.clone()), GROUP)
        .expect("confirm two microphones");
    runtime
        .publish_pending_admission(&pending, &confirmation, clock.now_ns())
        .expect("publish two microphones");
    let published = runtime.admitted().expect("published gate");
    let mic_one = published
        .capture_refs
        .get(&raw_mic_ref().id)
        .cloned()
        .expect("mic one mapping");
    let mic_two = published
        .capture_refs
        .get(&raw_mic2_ref().id)
        .cloned()
        .expect("mic two mapping");
    let line = published
        .capture_refs
        .get(&raw_line_ref().id)
        .cloned()
        .expect("line mapping");
    (runtime, transport, mic_one, mic_two, line)
}

#[test]
fn concurrent_poll_projection_keeps_newer_refresh_until_current_clock() {
    let clock_impl = Arc::new(InterleavingClock::new(1_000_000_000));
    let clock: Arc<dyn Clock> = clock_impl.clone();
    let (runtime, transport, mic_one, mic_two, line) = published_two_mic_runtime(clock);
    let (first, second) = if mic_one.id < mic_two.id {
        (mic_one, mic_two)
    } else {
        (mic_two, mic_one)
    };
    let initial_now = 1_000_000_000u64;
    let refreshed_at = 1_500_000_000u64;
    transport.push_packet(&first.id, GateState::Open, 1, initial_now);
    transport.push_packet(&second.id, GateState::Open, 1, refreshed_at);
    let hook_clock = clock_impl.clone();
    transport.set_poll_hook(
        &second.id,
        Arc::new(move || hook_clock.advance(500_000_000)),
    );

    let (go_tx, go_rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    clock_impl.arm_pause(2, go_tx, done_rx);
    let runtime_for_second = runtime.clone();
    let second_poll = std::thread::spawn(move || {
        let _ = go_rx.recv_timeout(Duration::from_secs(2));
        let poll = runtime_for_second.poll(0);
        let _ = done_tx.send(());
        poll
    });
    let poll = runtime.poll(0);
    let second_poll = second_poll.join().expect("concurrent poll thread");
    assert!(second_poll.admission_lost.is_none());

    assert!(
        poll.admission_lost.is_none(),
        "an earlier packet clock must not clear a concurrent valid refresh"
    );
    let status = poll
        .statuses
        .get(&second.id)
        .expect("second microphone status");
    assert_eq!(
        status.hardware_gate,
        Some(false),
        "the later refresh must survive the earlier poll projection"
    );
    assert!(
        !poll
            .lost_endpoints
            .iter()
            .any(|(reference, _)| reference.id == second.id),
        "the refreshed microphone must not be reported as lost"
    );
    assert!(runtime.media_submit_allowed(&first, refreshed_at));
    assert!(runtime.media_submit_allowed(&second, refreshed_at));
    assert!(runtime.media_submit_allowed(&line, refreshed_at));
    assert_eq!(
        runtime
            .commit_media_action(&second, || "second")
            .expect("refreshed microphone commit"),
        "second"
    );
    assert_eq!(
        runtime
            .commit_media_action(&line, || "line")
            .expect("independent line commit"),
        "line"
    );
}

#[test]
fn poll_closes_when_the_fresh_projection_clock_fails() {
    let clock_impl = Arc::new(FailingPollClock::new(1_000_000_000, 0));
    let clock: Arc<dyn Clock> = clock_impl.clone();
    let (runtime, transport, mic_one, mic_two, _line) = published_two_mic_runtime(clock);
    let now = 1_000_000_000u64;
    transport.push_packet(&mic_one.id, GateState::Open, 1, now);
    transport.push_packet(&mic_two.id, GateState::Open, 1, now);
    let opened = runtime.poll(0);
    assert!(opened.admission_lost.is_none());
    assert!(runtime.media_submit_allowed(&mic_one, now));

    clock_impl.arm_fail(clock_impl.calls() + 4);
    let poll = runtime.poll(0);
    assert!(
        poll.admission_lost.is_some(),
        "a failed lock-time refresh clock must close the published gate"
    );
    assert!(runtime.admitted().is_none());
    assert!(!runtime.media_submit_allowed(&mic_one, now));
    assert!(!runtime.media_submit_allowed(&mic_two, now));
}

fn staged_two_mic_runtime(
    clock: Arc<dyn Clock>,
) -> (
    Arc<PhysicalGateRuntime>,
    Arc<FakeTransport>,
    Arc<FakeRecords>,
    AdmittedGate,
    PublicationConfirmation,
    GraphSnapshot,
) {
    let raw = raw_graph_two_mics_and_line();
    let probe = Arc::new(FakeProbe::new());
    let records = Arc::new(FakeRecords::new());
    records.set_device(Ok(device_grants_two_mics_and_line()));
    records.set_bindings(Ok(bindings_two_mics_and_line()));
    let transport = Arc::new(FakeTransport::new(records.clone()));
    let runtime = Arc::new(PhysicalGateRuntime::new(
        physical_config(),
        probe,
        records.clone(),
        transport.clone(),
        clock,
        Arc::new(SequenceIdGenerator::default()),
    ));
    let admitted = runtime.admit(&raw, GROUP).expect("admit");
    let raw_for_reader = raw.clone();
    let (_, pending) = runtime
        .prepare_admission_for_publication(&admitted, &mut || Ok(raw_for_reader.clone()), GROUP)
        .expect("prepare");
    let raw_for_reader = raw.clone();
    let (_, confirmation) = runtime
        .confirm_admission_for_publication(&pending, &mut || Ok(raw_for_reader.clone()), GROUP)
        .expect("confirm");
    (runtime, transport, records, pending, confirmation, raw)
}

#[test]
fn external_change_after_final_observation_revokes_publication_token_and_retry_raises_revision() {
    for change_binding in [false, true] {
        let clock = Arc::new(ManualClock::new(1_000_000_000));
        let clock_dyn: Arc<dyn Clock> = clock.clone();
        let (runtime, transport, records, pending, confirmation, raw) =
            staged_two_mic_runtime(clock_dyn);
        let rejected_revision = pending.graph_revision;
        if change_binding {
            let mut changed = bindings_two_mics_and_line();
            changed.inputs[0].binding_generation = "b7777777777777777777777777777777".into();
            records.set_bindings(Ok(changed));
        } else {
            let changed = raw_graph_with_unrelated_sink(raw.clone());
            runtime.observe_external_graph(&changed, clock.now_ns());
        }
        let error = runtime
            .publish_pending_admission(&pending, &confirmation, clock.now_ns())
            .expect_err("a post-observation external change must revoke the publication token");
        let mode = if change_binding { "binding" } else { "graph" };
        assert!(
            runtime.admitted().is_none(),
            "{mode}: no old admission may be published: {error:?}"
        );
        if change_binding {
            records.set_bindings(Ok(bindings_two_mics_and_line()));
        }
        let admitted = runtime
            .admit(&raw, GROUP)
            .expect("a fresh admission after external facts are restored");
        assert!(
            admitted.graph_revision > rejected_revision,
            "{mode}: retry after token invalidation must raise graph_revision"
        );
        assert_eq!(
            transport.candidate_revisions().last(),
            Some(&admitted.graph_revision)
        );
    }
}

#[test]
fn replay_readback_requires_exact_accepted_candidate_and_never_probes_unaccepted_revision() {
    let raw = raw_graph(true, true);
    let world = TestWorld::new(raw.clone());
    assert!(world.admit(&raw));
    let admitted = world.runtime.admitted().expect("published A");
    let before_exchange = world.transport.exchange_calls();
    let before_catalog = world.records.catalog_snapshot().expect("catalog A");
    let id = "01010101010101010101010101010101";
    let request = admitted.candidate.to_request_json(id).unwrap();
    assert_eq!(
        world
            .transport
            .verify_online(&request, id, GROUP, admitted.graph_revision)
            .expect("exact idempotent replay"),
        ExchangeReadback::Current(admitted.snapshot.clone())
    );

    let mut forged = admitted.candidate.clone();
    forged.graph_revision += 1;
    let forged_id = "02020202020202020202020202020202";
    let forged_request = forged.to_request_json(forged_id).unwrap();
    let error = world
        .transport
        .verify_online(&forged_request, forged_id, GROUP, forged.graph_revision)
        .expect_err("an unaccepted higher revision must not be probed or written");
    assert_eq!(error.code, "authority_unavailable");
    assert_eq!(world.transport.exchange_calls(), before_exchange);
    assert_eq!(
        world.records.catalog_snapshot().expect("catalog unchanged"),
        before_catalog
    );

    let mut changed_bindings = base_bindings();
    changed_bindings.inputs[0].binding_generation = "b7777777777777777777777777777777".into();
    world.records.set_bindings(Ok(changed_bindings));
    assert!(world.admit(&raw));
    let published_b = world.runtime.admitted().expect("published B");
    let mut forged_b = admitted.candidate.clone();
    forged_b.graph_revision = published_b.graph_revision;
    let forged_b_id = "03030303030303030303030303030303";
    let forged_b_request = forged_b.to_request_json(forged_b_id).unwrap();
    let conflict = world
        .transport
        .verify_online(
            &forged_b_request,
            forged_b_id,
            GROUP,
            published_b.graph_revision,
        )
        .expect_err("old candidate content at B revision must conflict");
    assert_eq!(conflict.code, "conflict");
    assert_eq!(
        world
            .runtime
            .admitted()
            .expect("published B remains")
            .snapshot,
        published_b.snapshot
    );
    let b_id = "04040404040404040404040404040404";
    let b_request = published_b.candidate.to_request_json(b_id).unwrap();
    assert_eq!(
        world
            .transport
            .verify_online(&b_request, b_id, GROUP, published_b.graph_revision)
            .expect("exact B replay"),
        ExchangeReadback::Current(published_b.snapshot)
    );
}

#[test]
fn observed_stale_holds_media_before_second_online_readback() {
    use std::sync::mpsc;

    let raw = raw_graph_two_mics_and_line();
    let (world, mic_one, mic_two, line) = admit_two_mics_and_line_world();
    let now = world.clock.now_ns();
    world
        .transport
        .push_packet(&mic_two.id, GateState::Open, 1, now);
    world.harness.authority.poll_physical_gate();
    // Keep published A while asking the authority to accept B; the admission
    // is rejected at its final confirmation so A remains published and B is
    // the last accepted exchange that poll can legally replay.
    let mut changed_bindings = bindings_two_mics_and_line();
    changed_bindings.inputs[0].binding_generation = "b7777777777777777777777777777777".into();
    world.records.set_bindings(Ok(changed_bindings));
    reject_admission_after_authority_accepts(&world, &raw);
    assert!(world.runtime.media_submit_allowed(&line, now));

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let release_rx = Mutex::new(release_rx);
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_hook = calls.clone();
    world.transport.on_verify_online(Arc::new(move || {
        let call = calls_hook.fetch_add(1, Ordering::SeqCst) + 1;
        if call == 2 {
            let _ = entered_tx.send(());
            let _ = release_rx.lock().unwrap().recv();
        }
    }));
    let runtime = world.runtime.clone();
    let poll_thread = std::thread::spawn(move || runtime.poll(0));
    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("the second online readback must be entered after a stale reply");
    assert!(
        !world.runtime.media_submit_allowed(&line, now),
        "media must be held while the second online readback is blocked"
    );
    assert!(
        world.runtime.commit_media_action(&line, || "line").is_err(),
        "the terminal media commit must not pass during the stale readback window"
    );
    release_tx.send(()).unwrap();
    let poll = poll_thread.join().expect("poll thread");
    assert!(
        poll.admission_lost.is_none(),
        "the authenticated B replay keeps the unrelated line path"
    );
    assert!(world.runtime.media_submit_allowed(&line, now));
    assert!(!world.runtime.media_submit_allowed(&mic_one, now));
    assert!(world.runtime.media_submit_allowed(&mic_two, now));

    // Without a previously accepted exchange there is no second readback at
    // all: stale closes the published path immediately.
    let raw = raw_graph(true, true);
    let world = TestWorld::new(raw.clone());
    assert!(world.admit(&raw));
    let admitted_snapshot = world.runtime.admitted().unwrap().snapshot.clone();
    let mut newer = admitted_snapshot;
    newer.graph_revision += 1;
    newer.revision += 1;
    world.transport.set_directory_snapshot(newer);
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_hook = calls.clone();
    world.transport.on_verify_online(Arc::new(move || {
        calls_hook.fetch_add(1, Ordering::SeqCst);
    }));
    let poll = world.runtime.poll(0);
    assert!(poll.admission_lost.is_some());
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "a stale reply with no accepted exchange must not start another online readback"
    );
    assert!(world.runtime.admitted().is_none());
}

fn member_binding(supervisor: &str, group: &str) -> AdmissionBinding {
    AdmissionBinding {
        group_generation: group.to_string(),
        supervisor: supervisor.to_string(),
        observed_at_ns: 7,
        previous_group: None,
        members: "diag:members:members".into(),
        devices: "diag:devices:members".into(),
        connections: "diag:connections:members".into(),
        registrar: None,
        authority: None,
    }
}

fn member_world() -> (TestWorld, Arc<FakeAdmissionMembers>) {
    let raw = raw_graph(true, true);
    let world = TestWorld::new(raw);
    let members = Arc::new(FakeAdmissionMembers::new(2));
    world
        .runtime
        .set_admission_members_source(Some(members.clone()));
    (world, members)
}

fn publish_runtime_admission(
    runtime: &PhysicalGateRuntime,
    raw: &GraphSnapshot,
    clock: &ManualClock,
) {
    let admitted = runtime.admit(raw, GROUP).expect("admit");
    let raw_reader = raw.clone();
    let (_, pending) = runtime
        .prepare_admission_for_publication(&admitted, &mut || Ok(raw_reader.clone()), GROUP)
        .expect("prepare");
    let raw_reader = raw.clone();
    let (_, confirmation) = runtime
        .confirm_admission_for_publication(&pending, &mut || Ok(raw_reader.clone()), GROUP)
        .expect("confirm");
    runtime
        .publish_pending_admission(&pending, &confirmation, clock.now_ns())
        .expect("publish");
}

#[test]
fn same_admission_member_projection_is_pinned_once_and_epoch_advance_revokes() {
    let (world, members) = member_world();
    let boot = read_boot_id().expect("kernel boot id");
    let first = world
        .runtime
        .bind_admission_members(member_binding(SUPERVISOR_INVOCATION, GROUP), &boot)
        .expect("bind same-admission members");
    let repeated = world
        .runtime
        .bind_admission_members(member_binding(SUPERVISOR_INVOCATION, GROUP), &boot)
        .expect("the same admission returns its pinned member proof");
    assert_eq!(first, repeated);
    let raw = raw_graph(true, true);
    publish_runtime_admission(&world.runtime, &raw, &world.clock);
    assert!(world.runtime.admitted().is_some());

    members.advance_epoch();
    let poll = world.runtime.poll(0);
    assert!(
        poll.admission_lost.is_some(),
        "an authoritative epoch advance must revoke the old member proof even with the same copy"
    );
    assert!(world.runtime.admitted().is_none());
}

#[test]
fn authority_restart_revokes_and_a_fresh_verified_admission_rebinds_the_new_instance() {
    let (world, _members) = member_world();
    let boot = read_boot_id().expect("kernel boot id");
    let pinned = world
        .runtime
        .bind_admission_members(member_binding(SUPERVISOR_INVOCATION, GROUP), &boot)
        .expect("bind same-admission members");
    assert_eq!(
        pinned
            .authority
            .as_ref()
            .map(|instance| instance.generation.as_str()),
        Some(AUTHORITY_GEN)
    );
    let raw = raw_graph(true, true);
    publish_runtime_admission(&world.runtime, &raw, &world.clock);
    assert!(world.runtime.admitted().is_some());

    world
        .probe
        .set_generation(AUTHORITY_UNIT, "88888888888888888888888888888888");
    world.probe.set_start_time(AUTHORITY_UNIT, 900_000_000);
    let poll = world.runtime.poll(0);
    assert!(
        poll.admission_lost.is_some(),
        "a restarted grant authority must revoke the admission it no longer backs"
    );
    assert!(world.runtime.admitted().is_none());

    let rebound = world
        .runtime
        .bind_admission_members(member_binding(SUPERVISOR_INVOCATION, GROUP), &boot)
        .expect("a fresh supervisor admission binds the live authority instance");
    assert_eq!(
        rebound
            .authority
            .as_ref()
            .map(|instance| instance.generation.as_str()),
        Some("88888888888888888888888888888888")
    );
    publish_runtime_admission(&world.runtime, &raw, &world.clock);
    let admitted = world
        .runtime
        .admitted()
        .expect("re-admission succeeds against the restarted authority");
    assert_eq!(
        admitted.authority_generation,
        "88888888888888888888888888888888"
    );
}

#[test]
fn same_name_member_replacement_and_reused_epoch_are_rejected() {
    for unit in [WIREPLUMBER_UNIT, PIPEWIRE_UNIT] {
        let (world, members) = member_world();
        let boot = read_boot_id().expect("kernel boot id");
        world
            .runtime
            .bind_admission_members(member_binding(SUPERVISOR_INVOCATION, GROUP), &boot)
            .expect("bind members");
        let raw = raw_graph(true, true);
        publish_runtime_admission(&world.runtime, &raw, &world.clock);
        members.replace_live_member(unit, "99999999999999999999999999999999", 9001, 900_000_000);
        let poll = world.runtime.poll(0);
        assert!(
            poll.admission_lost.is_some(),
            "{unit}: a same-name replacement must revoke the old admission"
        );
        assert!(world.runtime.admitted().is_none());
    }

    let (world, members) = member_world();
    let boot = read_boot_id().expect("kernel boot id");
    world
        .runtime
        .bind_admission_members(member_binding(SUPERVISOR_INVOCATION, GROUP), &boot)
        .expect("bind first admission");
    let next_supervisor = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
    members.mutate(|state| {
        state.projection.supervisor = next_supervisor.to_string();
    });
    let error = world
        .runtime
        .bind_admission_members(member_binding(next_supervisor, GROUP), &boot)
        .expect_err("a later admission must not reuse the same epoch");
    assert!(
        error.detail.contains("epoch"),
        "unexpected error: {error:?}"
    );
}

#[test]
fn late_member_after_observed_at_ns_and_registrar_binding_mismatch_are_rejected() {
    let (world, _members) = member_world();
    let boot = read_boot_id().expect("kernel boot id");
    world
        .probe
        .set_generation(WIREPLUMBER_UNIT, "99999999999999999999999999999999");
    world.probe.set_start_time(WIREPLUMBER_UNIT, 900_000_000);
    let late = world
        .runtime
        .bind_admission_members(member_binding(SUPERVISOR_INVOCATION, GROUP), &boot)
        .expect_err("a later foreign registrar instance must not bind to this admission");
    assert!(
        late.detail.contains("live registrar") || late.detail.contains("projection"),
        "unexpected error: {late:?}"
    );
    assert_eq!(
        world.transport.exchange_calls(),
        0,
        "a late member must not reach candidate submission"
    );

    let (world, _members) = member_world();
    world
        .runtime
        .bind_admission_members(member_binding(SUPERVISOR_INVOCATION, GROUP), &boot)
        .expect("bind matching members");
    let mut mismatched = base_bindings();
    mismatched.registrar_generation = "99999999999999999999999999999999".into();
    world.records.set_bindings(Ok(mismatched));
    let raw = raw_graph(true, true);
    let error = world
        .runtime
        .admit(&raw, GROUP)
        .expect_err("graph_bindings.registrar_generation must match the WirePlumber member");
    assert!(
        error.detail.contains("registrar_generation"),
        "unexpected error: {error:?}"
    );
    assert_eq!(
        world.transport.exchange_calls(),
        0,
        "a mismatched registrar generation must not submit a candidate"
    );
}

#[test]
fn member_projection_requires_self_identity_boot_group_supervisor_and_source() {
    let raw = raw_graph(true, true);
    let boot = read_boot_id().expect("kernel boot id");

    let world = TestWorld::new(raw.clone());
    assert!(
        world
            .runtime
            .bind_admission_members(member_binding(SUPERVISOR_INVOCATION, GROUP), &boot)
            .is_err(),
        "a missing protected member source must fail closed"
    );

    let (world, members) = member_world();
    members.mutate(|state| {
        let foreign_pid = std::process::id().saturating_add(1);
        state.projection.audiod.main_pid = foreign_pid;
        state.instances.insert(
            AUDIOD_UNIT.to_string(),
            (AUDIOD_GEN.to_string(), foreign_pid),
        );
        if let Some(process) = state.processes.get_mut(AUDIOD_UNIT) {
            process.pid = foreign_pid;
        }
    });
    assert!(
        world
            .runtime
            .bind_admission_members(member_binding(SUPERVISOR_INVOCATION, GROUP), &boot)
            .is_err(),
        "the audiod row must match this process"
    );

    let (world, members) = member_world();
    members.mutate(|state| {
        state.projection.boot = "00000000000000000000000000000000".into();
    });
    assert!(
        world
            .runtime
            .bind_admission_members(member_binding(SUPERVISOR_INVOCATION, GROUP), &boot)
            .is_err(),
        "a projection for another boot must fail closed"
    );

    let (world, members) = member_world();
    members.mutate(|state| {
        state.projection.group = "11111111111111111111111111111111".into();
    });
    assert!(
        world
            .runtime
            .bind_admission_members(member_binding(SUPERVISOR_INVOCATION, GROUP), &boot)
            .is_err(),
        "a projection for another group must fail closed"
    );

    let (world, members) = member_world();
    members.mutate(|state| {
        state.projection.supervisor = "22222222222222222222222222222222".into();
    });
    assert!(
        world
            .runtime
            .bind_admission_members(member_binding(SUPERVISOR_INVOCATION, GROUP), &boot)
            .is_err(),
        "a projection for another supervisor invocation must fail closed"
    );
}

#[test]
fn member_epoch_change_at_the_publish_point_rejects_publication() {
    let (world, members) = member_world();
    let boot = read_boot_id().expect("kernel boot id");
    world
        .runtime
        .bind_admission_members(member_binding(SUPERVISOR_INVOCATION, GROUP), &boot)
        .expect("bind members");
    let raw = raw_graph(true, true);
    let admitted = world.runtime.admit(&raw, GROUP).expect("admit");
    let raw_reader = raw.clone();
    let (_, pending) = world
        .runtime
        .prepare_admission_for_publication(&admitted, &mut || Ok(raw_reader.clone()), GROUP)
        .expect("prepare");
    let raw_reader = raw.clone();
    let (_, confirmation) = world
        .runtime
        .confirm_admission_for_publication(&pending, &mut || Ok(raw_reader.clone()), GROUP)
        .expect("confirm");
    let hook_members = members.clone();
    members.set_verify_hook(Arc::new(move |_| hook_members.advance_epoch()));
    let error = world
        .runtime
        .publish_pending_admission(&pending, &confirmation, world.clock.now_ns())
        .expect_err("the commit-point epoch read must reject the old admission");
    assert!(
        error.detail.contains("epoch"),
        "unexpected error: {error:?}"
    );
    assert!(world.runtime.admitted().is_none());
}

#[test]
fn admission_member_projection_rejects_bad_shape_and_unprotected_cgroup() {
    let valid = json!({
        "v": 1,
        "boot": read_boot_id().expect("boot"),
        "group": GROUP,
        "supervisor": SUPERVISOR_INVOCATION,
        "epoch": 2u64,
        "audiod": {
            "unit": AUDIOD_UNIT,
            "invocation_id": AUDIOD_GEN,
            "main_pid": 10u64,
            "start_ns": 20u64,
            "cgroup": "/luwe.slice/luwe-audio.slice/luwe-audiod.service",
            "cgroup_id": 30u64
        },
        "wireplumber": {
            "unit": WIREPLUMBER_UNIT,
            "invocation_id": REGISTRAR_GEN,
            "main_pid": 11u64,
            "start_ns": 21u64,
            "cgroup": "/luwe.slice/luwe-audio.slice/luwe-audio-wireplumber.service",
            "cgroup_id": 31u64
        },
        "pipewire": {
            "unit": PIPEWIRE_UNIT,
            "invocation_id": "14141414141414141414141414141414",
            "main_pid": 12u64,
            "start_ns": 22u64,
            "cgroup": "/luwe.slice/luwe-audio.slice/luwe-audio-pipewire.service",
            "cgroup_id": 32u64
        }
    });
    assert!(AdmissionMembersProjection::from_bytes(&serde_json::to_vec(&valid).unwrap()).is_ok());

    let mut missing = valid.clone();
    missing.as_object_mut().unwrap().remove("pipewire");
    assert!(
        AdmissionMembersProjection::from_bytes(&serde_json::to_vec(&missing).unwrap()).is_err()
    );

    let mut extra = valid.clone();
    extra
        .as_object_mut()
        .unwrap()
        .insert("extra".into(), json!(true));
    assert!(AdmissionMembersProjection::from_bytes(&serde_json::to_vec(&extra).unwrap()).is_err());

    let mut odd = valid.clone();
    odd["epoch"] = json!(3u64);
    assert!(AdmissionMembersProjection::from_bytes(&serde_json::to_vec(&odd).unwrap()).is_err());

    let mut zero = valid.clone();
    zero["epoch"] = json!(0u64);
    assert!(AdmissionMembersProjection::from_bytes(&serde_json::to_vec(&zero).unwrap()).is_err());

    let mut outside = valid.clone();
    outside["wireplumber"]["cgroup"] = json!("/system.slice/luwe-audio-wireplumber.service");
    assert!(
        AdmissionMembersProjection::from_bytes(&serde_json::to_vec(&outside).unwrap()).is_err()
    );

    let mut duplicate = valid;
    duplicate["next"] = json!(1u64);
    let text = serde_json::to_string(&duplicate).unwrap();
    let duplicate_text = text.replacen("\"v\":1", "\"v\":1,\"v\":1", 1);
    assert!(AdmissionMembersProjection::from_bytes(duplicate_text.as_bytes()).is_err());
}

#[test]
fn concurrent_graph_observation_revokes_inflight_confirmation_token() {
    use std::sync::mpsc;

    let raw = raw_graph(true, true);
    let changed = raw_graph_with_unrelated_sink(raw.clone());
    let world = TestWorld::new(raw.clone());
    let authority = world.harness.authority.clone();
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let release_rx = Mutex::new(release_rx);
    let reader_raw = raw.clone();
    let reply_raw = raw.clone();
    let mut calls = 0usize;
    let first = std::thread::spawn(move || {
        authority.admit_physical_gate_for_group(&reader_raw, GROUP, move || {
            calls += 1;
            if calls == 5 {
                let _ = entered_tx.send(());
                let _ = release_rx.lock().unwrap().recv();
            }
            Ok(reply_raw.clone())
        })
    });
    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("the second final-observation graph read must be blocked");

    let second_authority = world.harness.authority.clone();
    let changed_arg = changed.clone();
    let (observed_tx, observed_rx) = mpsc::channel();
    let observer_runtime = world.runtime.clone();
    let observer_raw = changed.clone();
    let observer = std::thread::spawn(move || {
        observer_runtime.observe_external_graph(&observer_raw, 0);
        let _ = observed_tx.send(());
    });
    observed_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("the graph observation handshake must complete before publication resumes");
    observer.join().expect("observer thread");
    release_tx.send(()).unwrap();
    assert!(
        !first.join().expect("first admission thread"),
        "an external graph observed before publication must revoke the in-flight token"
    );
    assert!(second_authority.admit_physical_gate_with_raw(&changed_arg, GROUP));
    let admitted = world.runtime.admitted().expect("the newer graph publishes");
    assert!(
        admitted.graph_revision > 1,
        "the newer graph must publish a higher revision, not the old one"
    );
}

#[test]
fn record_change_while_later_commit_checks_block_rejects_old_token() {
    use std::sync::mpsc;

    let (world, members) = member_world();
    let boot = read_boot_id().expect("kernel boot id");
    world
        .runtime
        .bind_admission_members(member_binding(SUPERVISOR_INVOCATION, GROUP), &boot)
        .expect("bind members");
    let raw = raw_graph(true, true);
    let admitted = world.runtime.admit(&raw, GROUP).expect("admit");
    let raw_reader = raw.clone();
    let (_, pending) = world
        .runtime
        .prepare_admission_for_publication(&admitted, &mut || Ok(raw_reader.clone()), GROUP)
        .expect("prepare");
    let raw_reader = raw.clone();
    let (_, confirmation) = world
        .runtime
        .confirm_admission_for_publication(&pending, &mut || Ok(raw_reader.clone()), GROUP)
        .expect("confirm");
    let rejected_revision = pending.graph_revision;

    // The first external commit check (member liveness) blocks; while it is
    // blocked, an already-observed protected record changes. The commit
    // boundary must still reject the old token instead of trusting the
    // earlier per-record checks.
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let release_rx = Mutex::new(release_rx);
    let once = AtomicBool::new(false);
    members.set_verify_hook(Arc::new(move |_| {
        if !once.swap(true, Ordering::SeqCst) {
            let _ = entered_tx.send(());
            let _ = release_rx.lock().unwrap().recv();
        }
    }));
    let runtime = world.runtime.clone();
    let publish_now = world.clock.now_ns();
    let publish_pending = pending.clone();
    let publish_confirmation = confirmation.clone();
    let publisher = std::thread::spawn(move || {
        runtime.publish_pending_admission(&publish_pending, &publish_confirmation, publish_now)
    });
    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("publish must reach its member liveness check");

    let mut changed_bindings = bindings_two_mics_and_line();
    changed_bindings.inputs[0].binding_generation = "b7777777777777777777777777777777".into();
    world.records.set_bindings(Ok(changed_bindings));
    release_tx.send(()).unwrap();
    let error = publisher
        .join()
        .expect("publisher thread")
        .expect_err("a record change during the commit checks must revoke the publication token");
    assert!(
        error.detail.contains("protected record"),
        "unexpected error: {error:?}"
    );
    assert!(
        world.runtime.admitted().is_none(),
        "no old publication may be consumed after the record change"
    );

    let admitted = world.runtime.admit(&raw, GROUP).expect("fresh admission");
    assert!(
        admitted.graph_revision > rejected_revision,
        "a retry after token invalidation must raise graph_revision"
    );
}

#[test]
fn earlier_current_poll_cannot_clear_a_newer_stale_hold() {
    use std::sync::mpsc;

    let raw = raw_graph_two_mics_and_line();
    let (world, mic_one, mic_two, line) = admit_two_mics_and_line_world();
    let now = world.clock.now_ns();
    world
        .transport
        .push_packet(&mic_two.id, GateState::Open, 1, now);
    world.harness.authority.poll_physical_gate();
    assert!(world.runtime.media_submit_allowed(&line, now));

    // P1 obtains Current(A) and then blocks at the record readback.
    let (p1_entered_tx, p1_entered_rx) = mpsc::channel();
    let (p1_release_tx, p1_release_rx) = mpsc::channel();
    let p1_release_rx = Mutex::new(p1_release_rx);
    let blocked_once = Arc::new(AtomicBool::new(false));
    let blocked_hook = blocked_once.clone();
    *world.records.read_hook.lock().unwrap() = Some(Arc::new(move |kind| {
        if kind == "device" && !blocked_hook.swap(true, Ordering::SeqCst) {
            let _ = p1_entered_tx.send(());
            let _ = p1_release_rx.lock().unwrap().recv();
        }
    }));
    let p1_runtime = world.runtime.clone();
    let first = std::thread::spawn(move || p1_runtime.poll(0));
    p1_entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("the first poll must enter its record readback after a Current reply");

    // While P1 is blocked, the authority accepts B (changing only mic_one)
    // and A remains published after the rejected confirmation.
    let mut changed_bindings = bindings_two_mics_and_line();
    changed_bindings.inputs[0].binding_generation = "b7777777777777777777777777777777".into();
    world.records.set_bindings(Ok(changed_bindings));
    reject_admission_after_authority_accepts(&world, &raw);
    assert!(world.runtime.media_submit_allowed(&line, now));

    // P2 sees stale, raises the media hold and blocks in the second online
    // readback. Only its own resolution may clear that hold.
    let (p2_entered_tx, p2_entered_rx) = mpsc::channel();
    let (p2_release_tx, p2_release_rx) = mpsc::channel();
    let p2_release_rx = Mutex::new(p2_release_rx);
    let verify_calls = Arc::new(AtomicUsize::new(0));
    let verify_calls_hook = verify_calls.clone();
    world.transport.on_verify_online(Arc::new(move || {
        let call = verify_calls_hook.fetch_add(1, Ordering::SeqCst) + 1;
        if call == 2 {
            let _ = p2_entered_tx.send(());
            let _ = p2_release_rx.lock().unwrap().recv();
        }
    }));
    let p2_runtime = world.runtime.clone();
    let second = std::thread::spawn(move || p2_runtime.poll(0));
    p2_entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("the second poll must block in the stale re-verification");

    p1_release_tx.send(()).unwrap();
    let first_poll = first.join().expect("first poll thread");
    assert!(first_poll.admission_lost.is_none());
    assert!(
        !world.runtime.media_submit_allowed(&line, now),
        "an earlier Current poll must not clear a newer stale hold"
    );
    let mut sent = false;
    assert!(
        world
            .runtime
            .commit_media_action(&line, || {
                sent = true;
            })
            .is_err(),
        "the terminal media commit must not pass while the stale hold is active"
    );
    assert!(!sent);

    p2_release_tx.send(()).unwrap();
    let second_poll = second.join().expect("second poll thread");
    assert!(second_poll.admission_lost.is_none());
    assert!(world.runtime.media_submit_allowed(&line, now));
    assert!(!world.runtime.media_submit_allowed(&mic_one, now));
    assert!(world.runtime.media_submit_allowed(&mic_two, now));
}

#[test]
fn member_epoch_revocation_blocks_terminal_media_commit_before_next_poll() {
    let (world, members) = member_world();
    let boot = read_boot_id().expect("kernel boot id");
    world
        .runtime
        .bind_admission_members(member_binding(SUPERVISOR_INVOCATION, GROUP), &boot)
        .expect("bind members");
    let raw = raw_graph(true, true);
    publish_runtime_admission(&world.runtime, &raw, &world.clock);
    let admitted = world.runtime.admitted().expect("published admission");
    let line = admitted
        .snapshot
        .endpoints
        .iter()
        .find(|endpoint| endpoint.kind == CatalogEndpointKind::HardwareNonMicrophone)
        .expect("line endpoint")
        .endpoint_ref
        .clone();
    let now = world.clock.now_ns();
    assert!(world.runtime.media_submit_allowed(&line, now));

    members.advance_epoch();
    assert!(
        !world.runtime.media_submit_allowed(&line, now),
        "a revoked authoritative epoch must block the next terminal media check even before poll"
    );
    let mut sent = false;
    assert!(
        world
            .runtime
            .commit_media_action(&line, || {
                sent = true;
            })
            .is_err(),
        "the terminal media commit must re-check the authoritative epoch"
    );
    assert!(!sent);
}

#[test]
fn member_exit_or_replacement_blocks_terminal_media_without_epoch_change() {
    for (unit, replace) in [
        (PIPEWIRE_UNIT, true),
        (WIREPLUMBER_UNIT, true),
        (PIPEWIRE_UNIT, false),
        (WIREPLUMBER_UNIT, false),
    ] {
        let (world, members) = member_world();
        let boot = read_boot_id().expect("kernel boot id");
        world
            .runtime
            .bind_admission_members(member_binding(SUPERVISOR_INVOCATION, GROUP), &boot)
            .expect("bind members");
        let raw = raw_graph(true, true);
        publish_runtime_admission(&world.runtime, &raw, &world.clock);
        let admitted = world.runtime.admitted().expect("published admission");
        let line = admitted
            .snapshot
            .endpoints
            .iter()
            .find(|endpoint| endpoint.kind == CatalogEndpointKind::HardwareNonMicrophone)
            .expect("line endpoint")
            .endpoint_ref
            .clone();
        let now = world.clock.now_ns();
        assert!(world.runtime.media_submit_allowed(&line, now));

        let epoch_before = members.epoch();
        if replace {
            members.replace_live_member(
                unit,
                "99999999999999999999999999999999",
                9001,
                900_000_000,
            );
        } else {
            members.mutate(|state| {
                state.processes.remove(unit);
            });
        }
        assert_eq!(
            members.epoch(),
            epoch_before,
            "{unit}: the authoritative epoch must stay unchanged in this counterexample"
        );

        let action = if replace {
            "a replaced member"
        } else {
            "an exited member"
        };
        assert!(
            !world.runtime.media_submit_allowed(&line, now),
            "{unit}: {action} must block the terminal media check before the next poll"
        );
        let mut sent = false;
        assert!(
            world
                .runtime
                .commit_media_action(&line, || {
                    sent = true;
                })
                .is_err(),
            "{unit}: {action} must reject the terminal media commit before the next poll"
        );
        assert!(!sent, "{unit}: the terminal media action must not run");
    }
}

#[test]
fn graph_peer_mismatch_rejects_publication_and_media_samples() {
    let boot = read_boot_id().expect("kernel boot id");
    let (world, members) = member_world();
    world
        .runtime
        .bind_admission_members(member_binding(SUPERVISOR_INVOCATION, GROUP), &boot)
        .expect("bind members");
    let raw = raw_graph(true, true);
    let admitted = world.runtime.admit(&raw, GROUP).expect("admit");
    let raw_reader = raw.clone();
    let (_, pending) = world
        .runtime
        .prepare_admission_for_publication(&admitted, &mut || Ok(raw_reader.clone()), GROUP)
        .expect("prepare");
    let raw_reader = raw.clone();
    let (_, confirmation) = world
        .runtime
        .confirm_admission_for_publication(&pending, &mut || Ok(raw_reader.clone()), GROUP)
        .expect("confirm");
    let line = pending
        .snapshot
        .endpoints
        .iter()
        .find(|endpoint| endpoint.kind == CatalogEndpointKind::HardwareNonMicrophone)
        .expect("line endpoint")
        .endpoint_ref
        .clone();

    members.set_graph_peer_ok(false);
    let error = world
        .runtime
        .publish_pending_admission(&pending, &confirmation, world.clock.now_ns())
        .expect_err("a graph peer mismatch must reject publication");
    assert!(
        error.detail.to_lowercase().contains("peer"),
        "unexpected error: {error:?}"
    );
    assert!(world.runtime.admitted().is_none());
    let now = world.clock.now_ns();
    assert!(!world.runtime.media_submit_allowed(&line, now));
    let mut sent = false;
    assert!(world
        .runtime
        .commit_media_action(&line, || {
            sent = true;
        })
        .is_err());
    assert!(!sent);

    let (unbound_world, unbound_members) = member_world();
    unbound_members.set_graph_peer_ok(false);
    assert!(
        unbound_world
            .runtime
            .bind_admission_members(member_binding(SUPERVISOR_INVOCATION, GROUP), &boot)
            .is_err(),
        "a graph peer mismatch must fail the admission binding"
    );
}

#[test]
fn pipewire_graph_peer_must_be_held_by_the_certified_process() {
    let root = unique_temp_dir("pipewire-peer");
    let socket = root.join("pipewire-0");
    let listener = std::os::unix::net::UnixListener::bind(&socket).expect("bind listener");
    verify_pipewire_graph_peer(&socket, std::process::id())
        .expect("the certified process owns the graph socket");

    let mut foreign = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawn foreign process");
    let error = verify_pipewire_graph_peer(&socket, foreign.id())
        .expect_err("a foreign process must not own the graph peer");
    let _ = foreign.kill();
    let _ = foreign.wait();
    assert!(
        error.detail.contains("certified PipeWire process"),
        "unexpected error: {error:?}"
    );

    let link = root.join("pipewire-link");
    std::os::unix::fs::symlink(&socket, &link).expect("symlink");
    assert!(
        verify_pipewire_graph_peer(&link, std::process::id()).is_err(),
        "a symlinked graph endpoint must not bind"
    );
    drop(listener);
    let _ = std::fs::remove_dir_all(&root);
}
