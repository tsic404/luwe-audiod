mod common;

use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use common::*;
use luwe_audio_mic_gate::backend_channel::{
    encode_backend_reply, encode_observe_request, encode_seal_request, encode_unavailable_request,
    parse_change_gate_seal, BackendClient, BackendClientError, BackendReject, BackendReply,
    BackendSealRequest,
};
use luwe_audio_mic_gate::config::{
    PeerIdentity, ProducerDeploymentConfig, RegistrarDeploymentConfig, SocketConfig,
};
use luwe_audio_mic_gate::device_grants::{
    DeviceGrant, DeviceGrantRecord, DeviceInput, InputCapability, ProtectedFileDeviceGrants,
};
use luwe_audio_mic_gate::graph_bindings::{
    load_protected_graph_bindings, write_protected_graph_bindings, GraphBindingRecord,
};
use luwe_audio_mic_gate::graph_change::{run_managed_graph_change_entry, ChangeError};
use luwe_audio_mic_gate::ids::{IdError, IdGenerator, OpaqueId};
use luwe_audio_mic_gate::proven_bindings::{
    BindingDirection, ProvenBindingRecord, ProvenCardBinding, ProvenInputBinding,
};
use luwe_audio_mic_gate::registrar::{
    GraphRegistrar, RegistrarClose, RegistrarDeps, RegistrarError, RegistrarIdentity,
    RegistrarObserver,
};
use luwe_audio_mic_gate::socket::{
    accept_peer, bind_seqpacket_listener, recv_packet, send_packet, RecvOutcome,
};
use luwe_audio_mic_gate::strict_json::Nullable;

const GROUP: &str = GROUP_HEX;
const PROFILE_ONE: &str = "6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a";
const PROFILE_TWO: &str = "6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b";
const SECOND_DEVICE_HEX: &str = "c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2";
const NEW_GRANT_HEX: &str = "effeffeffeffeffeffeffeffeffeffef";
const NEW_DEVICE_HEX: &str = "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3";
const NEW_INPUT_HEX: &str = "d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4";
const NEW_SOURCE_HEX: &str = "e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5";

struct SequenceIdGenerator {
    next: AtomicU64,
}

impl SequenceIdGenerator {
    fn new(first: u64) -> Arc<Self> {
        Arc::new(Self {
            next: AtomicU64::new(first),
        })
    }
}

impl IdGenerator for SequenceIdGenerator {
    fn next(&self) -> Result<OpaqueId, IdError> {
        let value = self.next.fetch_add(1, Ordering::SeqCst) as u8;
        Ok(OpaqueId::from_bytes([value; 16]))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RegistrarEvent {
    Withdrawn(RegistrarClose, Option<GraphBindingRecord>),
    Registered(GraphBindingRecord),
}

struct RegistrarRecorder {
    events: Mutex<Vec<RegistrarEvent>>,
}

impl RegistrarRecorder {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            events: Mutex::new(Vec::new()),
        })
    }

    fn events(&self) -> Vec<RegistrarEvent> {
        self.events.lock().expect("events lock").clone()
    }
}

impl RegistrarObserver for RegistrarRecorder {
    fn bindings_withdrawn(&self, reason: RegistrarClose, record: Option<&GraphBindingRecord>) {
        self.events
            .lock()
            .expect("events lock")
            .push(RegistrarEvent::Withdrawn(reason, record.cloned()));
    }

    fn bindings_registered(&self, record: &GraphBindingRecord) {
        self.events
            .lock()
            .expect("events lock")
            .push(RegistrarEvent::Registered(record.clone()));
    }
}

struct RegistrarFixture {
    dir: PathBuf,
    config: RegistrarDeploymentConfig,
    graph_bindings_path: PathBuf,
    device_grants_path: PathBuf,
    group: String,
    manager: Arc<FixtureManager>,
    recorder: Arc<RegistrarRecorder>,
    id_generator: Arc<dyn IdGenerator>,
    shutdown: Arc<AtomicBool>,
    thread: Option<JoinHandle<Result<(), RegistrarError>>>,
}

impl RegistrarFixture {
    fn new(label: &str, first_id: u64) -> Self {
        Self::with_observation_age(label, first_id, 5_000_000_000)
    }

    fn with_observation_age(label: &str, first_id: u64, observation_max_age_ns: u64) -> Self {
        let dir = std::env::temp_dir().join(unique_name(&format!("luwe-registrar-{label}")));
        fs::create_dir_all(&dir).expect("test dir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o750)).expect("dir mode");
        let control = dir.join("control");
        fs::create_dir_all(&control).expect("control dir");
        fs::set_permissions(&control, fs::Permissions::from_mode(0o750)).expect("control mode");
        let graph_bindings_path = dir.join("bindings.json");
        let device_grants_path = dir.join("device-grants.json");
        let group = current_group_name();
        let uid = current_uid();
        let config = RegistrarDeploymentConfig {
            registrar: PeerIdentity {
                unit: REGISTRAR_UNIT.into(),
                uid,
            },
            backend: PeerIdentity {
                unit: PRODUCER_UNIT.into(),
                uid,
            },
            graph_bindings_path: graph_bindings_path.to_string_lossy().into_owned(),
            device_grants_path: device_grants_path.to_string_lossy().into_owned(),
            observation_max_age_ns,
            backend_socket: SocketConfig {
                path: control.join("backend.sock").to_string_lossy().into_owned(),
                group: group.clone(),
            },
        };
        let manager = FixtureManager::new();
        let pid = std::process::id();
        manager.set_active(REGISTRAR_UNIT, REGISTRAR_GENERATION_HEX, pid);
        manager.set_active(PRODUCER_UNIT, PRODUCER_GENERATION_HEX, pid);
        manager.set_active(BACKEND_UNIT, BACKEND_GENERATION_HEX, pid);
        Self {
            dir,
            config,
            graph_bindings_path,
            device_grants_path,
            group,
            manager,
            recorder: RegistrarRecorder::new(),
            id_generator: SequenceIdGenerator::new(first_id),
            shutdown: Arc::new(AtomicBool::new(false)),
            thread: None,
        }
    }

    fn write_device_grants(&self, record: &DeviceGrantRecord) {
        write_regular(
            &self.device_grants_path,
            &serde_json::to_vec(record).expect("json"),
        );
    }

    fn start(&mut self) -> Result<(), RegistrarError> {
        let deps = RegistrarDeps {
            device_grants: Box::new(ProtectedFileDeviceGrants::new(
                &self.device_grants_path,
                current_uid(),
            )),
            manager: self.manager.clone(),
            id_generator: self.id_generator.clone(),
            observer: Some(self.recorder.clone()),
        };
        let registrar = GraphRegistrar::start(
            deps,
            self.config.clone(),
            RegistrarIdentity {
                self_pid: std::process::id(),
                self_uid: current_uid(),
            },
            id(GROUP),
        )?;
        let shutdown = self.shutdown.clone();
        self.thread = Some(std::thread::spawn(move || registrar.run_until(shutdown)));
        Ok(())
    }

    fn connect(&self) -> BackendClient {
        BackendClient::connect(
            std::path::Path::new(&self.config.backend_socket.path),
            current_uid(),
            &self.group,
        )
        .expect("connected managed backend peer")
    }

    fn record(&self) -> Option<GraphBindingRecord> {
        load_protected_graph_bindings(&self.graph_bindings_path, current_uid()).ok()
    }

    fn wait_until(&self, predicate: impl Fn(Option<&GraphBindingRecord>) -> bool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let record = self.record();
            if predicate(record.as_ref()) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn wait_for_event(&self, predicate: impl Fn(&RegistrarEvent) -> bool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if self.recorder.events().iter().any(&predicate) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn wait_for_registered_count(&self, count: usize) -> bool {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let seen = self
                .recorder
                .events()
                .iter()
                .filter(|event| matches!(event, RegistrarEvent::Registered(_)))
                .count();
            if seen >= count {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for RegistrarFixture {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn write_regular(path: &std::path::Path, bytes: &[u8]) {
    fs::write(path, bytes).expect("write file");
    fs::set_permissions(path, fs::Permissions::from_mode(0o640)).expect("file mode");
}

fn two_card_grants() -> DeviceGrantRecord {
    DeviceGrantRecord {
        v: 1,
        grants: vec![
            DeviceGrant {
                grant: id(GRANT_HEX),
                device_instance: id(DEVICE_INSTANCE_HEX),
                inputs: vec![
                    DeviceInput {
                        actual_input: id(INPUT_MIC1_HEX),
                        capability: InputCapability::Microphone,
                        source: Nullable(Some(id(SOURCE_HEX))),
                    },
                    DeviceInput {
                        actual_input: id(INPUT_LINE_HEX),
                        capability: InputCapability::NonMicrophoneCapture,
                        source: Nullable(None),
                    },
                ],
            },
            DeviceGrant {
                grant: id(GRANT2_HEX),
                device_instance: id(SECOND_DEVICE_HEX),
                inputs: vec![DeviceInput {
                    actual_input: id(INPUT_MIC2_HEX),
                    capability: InputCapability::Microphone,
                    source: Nullable(Some(id(OTHER_SOURCE_HEX))),
                }],
            },
        ],
    }
}

fn two_card_proven() -> ProvenBindingRecord {
    ProvenBindingRecord {
        v: 1,
        group_generation: id(GROUP),
        backend_generation: id(PRODUCER_GENERATION_HEX),
        cards: vec![
            ProvenCardBinding {
                serial: CARD_SERIAL,
                grant: id(GRANT_HEX),
                device_instance: id(DEVICE_INSTANCE_HEX),
                profile_revision: id(PROFILE_ONE),
            },
            ProvenCardBinding {
                serial: 500,
                grant: id(GRANT2_HEX),
                device_instance: id(SECOND_DEVICE_HEX),
                profile_revision: id(PROFILE_ONE),
            },
        ],
        inputs: vec![
            ProvenInputBinding {
                serial: MIC1_SERIAL,
                card_serial: CARD_SERIAL,
                actual_input: id(INPUT_MIC1_HEX),
                direction: BindingDirection::Capture,
                source: Nullable(Some(id(SOURCE_HEX))),
                profile_revision: id(PROFILE_ONE),
            },
            ProvenInputBinding {
                serial: LINE_SERIAL,
                card_serial: CARD_SERIAL,
                actual_input: id(INPUT_LINE_HEX),
                direction: BindingDirection::Capture,
                source: Nullable(None),
                profile_revision: id(PROFILE_ONE),
            },
            ProvenInputBinding {
                serial: 700,
                card_serial: 500,
                actual_input: id(INPUT_MIC2_HEX),
                direction: BindingDirection::Capture,
                source: Nullable(Some(id(OTHER_SOURCE_HEX))),
                profile_revision: id(PROFILE_ONE),
            },
        ],
    }
}

fn observe(client: &mut BackendClient, record: &ProvenBindingRecord) -> BackendReply {
    client
        .request(&encode_observe_request(record))
        .expect("observe reply")
}

#[test]
fn registrar_writes_current_bindings_and_keeps_generations_while_unchanged() {
    let mut fixture = RegistrarFixture::new("unchanged", 1);
    fixture.write_device_grants(&two_card_grants());
    fixture.start().expect("registrar starts");
    let mut client = fixture.connect();
    assert_eq!(
        observe(&mut client, &two_card_proven()),
        BackendReply::Observed
    );

    let record = fixture.record().expect("record written");
    assert_eq!(record.v, 1);
    assert_eq!(record.group_generation, id(GROUP));
    assert_eq!(record.registrar_generation, id(REGISTRAR_GENERATION_HEX));
    assert_eq!(record.cards.len(), 2);
    assert_eq!(record.inputs.len(), 3);
    assert_eq!(record.cards[0].serial, CARD_SERIAL);
    assert_eq!(record.cards[0].grant, id(GRANT_HEX));
    assert_eq!(record.cards[0].device_instance, id(DEVICE_INSTANCE_HEX));
    assert_eq!(record.inputs[0].serial, MIC1_SERIAL);
    assert_eq!(record.inputs[0].card_serial, CARD_SERIAL);
    assert_eq!(record.inputs[0].actual_input, id(INPUT_MIC1_HEX));
    let metadata = fs::symlink_metadata(&fixture.graph_bindings_path).expect("metadata");
    assert_eq!(metadata.mode() & 0o7777, 0o640);

    assert_eq!(
        observe(&mut client, &two_card_proven()),
        BackendReply::Observed
    );
    assert!(fixture.wait_for_registered_count(1));
    assert_eq!(fixture.record().expect("record"), record);
    assert_eq!(
        fixture
            .recorder
            .events()
            .iter()
            .filter(|event| matches!(event, RegistrarEvent::Registered(_)))
            .count(),
        1,
        "unchanged bindings must not be rewritten"
    );
}

#[test]
fn pre_change_seal_withdraws_only_affected_bindings_before_the_actual_switch() {
    let mut fixture = RegistrarFixture::new("profile", 1);
    fixture.write_device_grants(&two_card_grants());
    fixture.start().expect("registrar starts");
    let mut client = fixture.connect();
    assert_eq!(
        observe(&mut client, &two_card_proven()),
        BackendReply::Observed
    );
    let first = fixture.record().expect("record");
    let unaffected_generation = first
        .cards
        .iter()
        .find(|card| card.serial == 500)
        .expect("second card")
        .binding_generation;

    let seal = BackendSealRequest {
        id: id("abababababababababababababababab"),
        group_generation: id(GROUP),
        backend_generation: id(PRODUCER_GENERATION_HEX),
        cards: vec![CARD_SERIAL],
        inputs: Vec::new(),
    };
    assert_eq!(
        client.request(&encode_seal_request(&seal)).expect("sealed"),
        BackendReply::Sealed(seal.id)
    );
    // The actual profile switch has not happened yet. The affected old
    // binding must already be unreadable and the unrelated path preserved.
    let sealed = fixture.record().expect("intermediate record");
    assert!(sealed.cards.iter().all(|card| card.serial != CARD_SERIAL));
    assert!(sealed
        .inputs
        .iter()
        .all(|input| input.card_serial != CARD_SERIAL));
    let preserved = sealed
        .cards
        .iter()
        .find(|card| card.serial == 500)
        .expect("unrelated card stays");
    assert_eq!(preserved.binding_generation, unaffected_generation);
    assert!(sealed.inputs.iter().any(|input| input.serial == 700));
    assert!(fixture.recorder.events().iter().any(|event| matches!(
        event,
        RegistrarEvent::Withdrawn(RegistrarClose::AffectedBindingWithdrawn, Some(record))
            if record.cards.iter().all(|card| card.serial == 500)
    )));

    // The producer keeps observing between `sealed` and the actual switch:
    // replaying the still-unswitched observation must not restore the sealed
    // card or let it register a new generation first.
    assert_eq!(
        observe(&mut client, &two_card_proven()),
        BackendReply::Observed
    );
    let still_sealed = fixture.record().expect("intermediate record");
    assert!(
        still_sealed
            .cards
            .iter()
            .all(|card| card.serial != CARD_SERIAL),
        "an unswitched observation must not restore the sealed binding"
    );
    assert!(still_sealed
        .inputs
        .iter()
        .all(|input| input.card_serial != CARD_SERIAL));
    assert!(still_sealed.cards.iter().any(|card| card.serial == 500));

    let mut switched = two_card_proven();
    switched.cards[0].profile_revision = id(PROFILE_TWO);
    switched.inputs[0].profile_revision = id(PROFILE_TWO);
    switched.inputs[1].profile_revision = id(PROFILE_TWO);
    assert_eq!(observe(&mut client, &switched), BackendReply::Observed);
    let second = fixture.record().expect("record");
    assert_eq!(second.cards[0].serial, first.cards[0].serial);
    assert_eq!(second.cards[0].grant, first.cards[0].grant);
    assert_eq!(
        second.cards[0].device_instance,
        first.cards[0].device_instance
    );
    assert_ne!(
        second.cards[0].binding_generation,
        first.cards[0].binding_generation
    );
    assert_ne!(
        second.inputs[0].binding_generation,
        first.inputs[0].binding_generation
    );
    assert_eq!(
        second
            .cards
            .iter()
            .find(|card| card.serial == 500)
            .expect("second card")
            .binding_generation,
        unaffected_generation,
        "an unaffected card keeps its binding generation"
    );
    let events = fixture.recorder.events();
    let withdraw_index = events
        .iter()
        .rposition(|event| {
            matches!(
                event,
                RegistrarEvent::Withdrawn(RegistrarClose::AffectedBindingWithdrawn, _)
            )
        })
        .expect("affected withdrawal recorded");
    let registered_index = events
        .iter()
        .rposition(|event| matches!(event, RegistrarEvent::Registered(_)))
        .expect("registration recorded");
    assert!(
        withdraw_index < registered_index,
        "the affected old binding must be withdrawn before the new generation is registered"
    );
}

#[test]
fn unplug_removes_bindings_immediately_and_old_grant_observation_cannot_restore() {
    let mut fixture = RegistrarFixture::new("unplug", 1);
    fixture.write_device_grants(&two_card_grants());
    fixture.start().expect("registrar starts");
    let mut client = fixture.connect();
    assert_eq!(
        observe(&mut client, &two_card_proven()),
        BackendReply::Observed
    );
    let first = fixture.record().expect("record");
    let first_unaffected_generation = first
        .cards
        .iter()
        .find(|card| card.serial == CARD_SERIAL)
        .expect("first card")
        .binding_generation;

    let mut unplugged = two_card_proven();
    unplugged.cards.pop();
    unplugged.inputs.pop();
    assert_eq!(observe(&mut client, &unplugged), BackendReply::Observed);
    let after_unplug = fixture.record().expect("record");
    assert_eq!(after_unplug.cards.len(), 1);
    assert_eq!(after_unplug.cards[0].serial, CARD_SERIAL);
    assert_eq!(
        after_unplug.cards[0].binding_generation,
        first_unaffected_generation
    );
    assert!(after_unplug.inputs.iter().all(|input| input.serial != 700));

    // Re-reporting the old authorization observation must not restore the
    // unplugged grant/device_instance.
    assert!(matches!(
        client.request(&encode_observe_request(&two_card_proven())),
        Err(BackendClientError::Rejected(
            BackendReject::UnprovenAssociation
        ))
    ));
    let still_unplugged = fixture.record().expect("record");
    assert_eq!(still_unplugged.cards.len(), 1);
    assert_eq!(still_unplugged.cards[0].serial, CARD_SERIAL);

    // A new device instance and grant must be verified before replug registers.
    let mut new_grants = two_card_grants();
    new_grants.grants[1].grant = id(NEW_GRANT_HEX);
    new_grants.grants[1].device_instance = id(NEW_DEVICE_HEX);
    new_grants.grants[1].inputs[0].actual_input = id(NEW_INPUT_HEX);
    new_grants.grants[1].inputs[0].source = Nullable(Some(id(NEW_SOURCE_HEX)));
    fixture.write_device_grants(&new_grants);
    let mut replugged = unplugged.clone();
    replugged.cards.push(ProvenCardBinding {
        serial: 500,
        grant: id(NEW_GRANT_HEX),
        device_instance: id(NEW_DEVICE_HEX),
        profile_revision: id(PROFILE_ONE),
    });
    replugged.inputs.push(ProvenInputBinding {
        serial: 700,
        card_serial: 500,
        actual_input: id(NEW_INPUT_HEX),
        direction: BindingDirection::Capture,
        source: Nullable(Some(id(NEW_SOURCE_HEX))),
        profile_revision: id(PROFILE_ONE),
    });
    let outcome = client.request(&encode_observe_request(&replugged));
    assert!(
        matches!(outcome, Ok(BackendReply::Observed)),
        "new grant/instance observation should register: {outcome:?}"
    );
    let replugged_record = fixture.record().expect("record");
    let new_card = replugged_record
        .cards
        .iter()
        .find(|card| card.serial == 500)
        .expect("replugged card");
    assert_eq!(new_card.grant, id(NEW_GRANT_HEX));
    assert_eq!(new_card.device_instance, id(NEW_DEVICE_HEX));
    assert_ne!(
        new_card.binding_generation,
        first
            .cards
            .iter()
            .find(|card| card.serial == 500)
            .expect("old card")
            .binding_generation
    );
}

#[test]
fn loss_of_proof_withdraws_immediately_and_old_observation_cannot_restore() {
    let mut fixture = RegistrarFixture::new("loss", 1);
    fixture.write_device_grants(&two_card_grants());
    fixture.start().expect("registrar starts");
    let mut client = fixture.connect();
    assert_eq!(
        observe(&mut client, &two_card_proven()),
        BackendReply::Observed
    );
    assert!(fixture.record().is_some());

    drop(client);
    assert!(
        fixture.wait_until(|record| record.is_none()),
        "closing the managed backend channel must withdraw immediately"
    );
    assert!(fixture.wait_for_event(|event| matches!(
        event,
        RegistrarEvent::Withdrawn(RegistrarClose::ProvenBindingsUnavailable, None)
    )));

    let mut client = fixture.connect();
    assert!(matches!(
        client.request(&encode_observe_request(&two_card_proven())),
        Err(BackendClientError::Rejected(
            BackendReject::UnprovenAssociation
        ))
    ));
    assert!(fixture.record().is_none());

    let mut new_grants = two_card_grants();
    new_grants.grants[0].grant = OpaqueId::from_bytes([0x7a; 16]);
    new_grants.grants[0].device_instance = OpaqueId::from_bytes([0x7b; 16]);
    new_grants.grants[0].inputs[0].actual_input = OpaqueId::from_bytes([0x7c; 16]);
    new_grants.grants[0].inputs[0].source = Nullable(Some(OpaqueId::from_bytes([0x7d; 16])));
    new_grants.grants[1].grant = OpaqueId::from_bytes([0x6a; 16]);
    new_grants.grants[1].device_instance = OpaqueId::from_bytes([0x6b; 16]);
    new_grants.grants[1].inputs[0].actual_input = OpaqueId::from_bytes([0x6c; 16]);
    new_grants.grants[1].inputs[0].source = Nullable(Some(OpaqueId::from_bytes([0x6d; 16])));
    fixture.write_device_grants(&new_grants);
    let mut fresh = ProvenBindingRecord {
        v: 1,
        group_generation: id(GROUP),
        backend_generation: id(PRODUCER_GENERATION_HEX),
        cards: vec![
            ProvenCardBinding {
                serial: CARD_SERIAL,
                grant: OpaqueId::from_bytes([0x7a; 16]),
                device_instance: OpaqueId::from_bytes([0x7b; 16]),
                profile_revision: id(PROFILE_ONE),
            },
            ProvenCardBinding {
                serial: 500,
                grant: OpaqueId::from_bytes([0x7a; 16]),
                device_instance: OpaqueId::from_bytes([0x7b; 16]),
                profile_revision: id(PROFILE_ONE),
            },
        ],
        inputs: vec![],
    };
    // Two cards sharing one grant is invalid; build a valid fresh record with
    // one card instead.
    fresh.cards.truncate(1);
    fresh.inputs.push(ProvenInputBinding {
        serial: MIC1_SERIAL,
        card_serial: CARD_SERIAL,
        actual_input: OpaqueId::from_bytes([0x7c; 16]),
        direction: BindingDirection::Capture,
        source: Nullable(Some(OpaqueId::from_bytes([0x7d; 16]))),
        profile_revision: id(PROFILE_ONE),
    });
    assert_eq!(observe(&mut client, &fresh), BackendReply::Observed);
    assert!(fixture.record().is_some());
}

#[test]
fn stale_record_at_startup_is_removed_and_generations_are_not_reused() {
    let mut fixture = RegistrarFixture::new("stale", 1);
    fixture.write_device_grants(&two_card_grants());
    let stale = GraphBindingRecord {
        v: 1,
        group_generation: id(GROUP),
        registrar_generation: id("8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a"),
        cards: vec![luwe_audio_mic_gate::graph_bindings::GraphCardBinding {
            serial: CARD_SERIAL,
            grant: id(GRANT_HEX),
            device_instance: id(DEVICE_INSTANCE_HEX),
            binding_generation: id("01010101010101010101010101010101"),
        }],
        inputs: vec![luwe_audio_mic_gate::graph_bindings::GraphInputBinding {
            serial: MIC1_SERIAL,
            card_serial: CARD_SERIAL,
            actual_input: id(INPUT_MIC1_HEX),
            binding_generation: id("02020202020202020202020202020202"),
        }],
    };
    write_protected_graph_bindings(&fixture.graph_bindings_path, current_uid(), &stale)
        .expect("seed stale");
    fixture.start().expect("registrar starts");
    assert!(
        fixture.record().is_none(),
        "startup must remove the stale record"
    );
    let mut client = fixture.connect();
    assert_eq!(
        observe(&mut client, &two_card_proven()),
        BackendReply::Observed
    );
    let record = fixture.record().expect("record");
    for card in &record.cards {
        assert_ne!(
            card.binding_generation,
            id("01010101010101010101010101010101")
        );
    }
    for input in &record.inputs {
        assert_ne!(
            input.binding_generation,
            id("02020202020202020202020202020202")
        );
    }
}

#[test]
fn registrar_rejects_symlinked_or_unprotected_paths_and_instance_changes() {
    let mut fixture = RegistrarFixture::new("protected", 1);
    fixture.write_device_grants(&two_card_grants());
    let link_target = fixture.dir.join("real.json");
    std::os::unix::fs::symlink(&link_target, &fixture.graph_bindings_path).expect("symlink");
    assert!(matches!(
        fixture.start(),
        Err(RegistrarError::GraphBindings(_))
    ));
    fs::remove_file(&fixture.graph_bindings_path).expect("remove symlink");

    fs::set_permissions(&fixture.dir, fs::Permissions::from_mode(0o777)).expect("mode");
    assert!(matches!(
        fixture.start(),
        Err(RegistrarError::GraphBindings(_))
    ));
    fs::set_permissions(&fixture.dir, fs::Permissions::from_mode(0o750)).expect("mode");

    fixture.start().expect("registrar starts");
    let mut client = fixture.connect();
    assert_eq!(
        observe(&mut client, &two_card_proven()),
        BackendReply::Observed
    );
    assert!(fixture.record().is_some());
    fixture.manager.set_inactive(REGISTRAR_UNIT);
    assert!(fixture.wait_until(|record| record.is_none()));
    let outcome = BackendClient::connect(
        std::path::Path::new(&fixture.config.backend_socket.path),
        current_uid(),
        &fixture.group,
    )
    .and_then(|mut client| client.request(&encode_observe_request(&two_card_proven())));
    assert!(
        outcome.is_err(),
        "an inactive registrar instance must not accept a new backend observation"
    );
}

#[test]
fn device_grant_change_without_graph_change_withdraws_until_reproven() {
    let mut fixture = RegistrarFixture::new("regrant", 1);
    fixture.write_device_grants(&two_card_grants());
    fixture.start().expect("registrar starts");
    let mut client = fixture.connect();
    assert_eq!(
        observe(&mut client, &two_card_proven()),
        BackendReply::Observed
    );
    assert!(fixture.record().is_some());

    fixture.write_device_grants(&DeviceGrantRecord {
        v: 1,
        grants: Vec::new(),
    });
    assert!(
        fixture.wait_until(|record| record.is_none()),
        "without a current device grant the bindings lose proof"
    );
}

#[test]
fn single_card_regrant_keeps_unchanged_card_and_input_generations() {
    let mut fixture = RegistrarFixture::new("regrant-keep", 1);
    fixture.write_device_grants(&two_card_grants());
    fixture.start().expect("registrar starts");
    let mut client = fixture.connect();
    assert_eq!(
        observe(&mut client, &two_card_proven()),
        BackendReply::Observed
    );
    let before = fixture.record().expect("record");

    let mut regranted_grants = two_card_grants();
    regranted_grants.grants[0].grant = id(NEW_GRANT_HEX);
    regranted_grants.grants[0].device_instance = id(NEW_DEVICE_HEX);
    regranted_grants.grants[0].inputs[0].actual_input = id(NEW_INPUT_HEX);
    regranted_grants.grants[0].inputs[0].source = Nullable(Some(id(NEW_SOURCE_HEX)));
    fixture.write_device_grants(&regranted_grants);
    assert!(
        fixture.wait_until(|record| record.is_none()),
        "a grant change withdraws the written record until re-proven"
    );
    assert!(fixture.wait_for_event(|event| matches!(
        event,
        RegistrarEvent::Withdrawn(RegistrarClose::DeviceGrantsChanged, None)
    )));

    // The new proof arrives only after the grant reload; the other card and
    // its input are unchanged.
    let mut reproven = two_card_proven();
    reproven.cards[0].grant = id(NEW_GRANT_HEX);
    reproven.cards[0].device_instance = id(NEW_DEVICE_HEX);
    reproven.inputs[0].actual_input = id(NEW_INPUT_HEX);
    reproven.inputs[0].source = Nullable(Some(id(NEW_SOURCE_HEX)));
    assert_eq!(observe(&mut client, &reproven), BackendReply::Observed);
    let after = fixture.record().expect("record");

    let card_generation = |record: &GraphBindingRecord, serial: u64| {
        record
            .cards
            .iter()
            .find(|card| card.serial == serial)
            .expect("card")
            .binding_generation
    };
    let input_generation = |record: &GraphBindingRecord, serial: u64| {
        record
            .inputs
            .iter()
            .find(|input| input.serial == serial)
            .expect("input")
            .binding_generation
    };

    assert_ne!(
        card_generation(&after, CARD_SERIAL),
        card_generation(&before, CARD_SERIAL)
    );
    assert_eq!(
        after
            .cards
            .iter()
            .find(|card| card.serial == CARD_SERIAL)
            .expect("regranted card")
            .grant,
        id(NEW_GRANT_HEX)
    );
    for input in [MIC1_SERIAL, LINE_SERIAL] {
        assert_ne!(
            input_generation(&after, input),
            input_generation(&before, input),
            "an input on the regranted card must take a new generation"
        );
    }
    assert_eq!(
        card_generation(&after, 500),
        card_generation(&before, 500),
        "the card whose grant did not change keeps its generation"
    );
    assert_eq!(
        input_generation(&after, 700),
        input_generation(&before, 700),
        "the input on the unchanged card keeps its generation"
    );
    assert_eq!(
        after
            .cards
            .iter()
            .find(|card| card.serial == 500)
            .expect("unchanged card")
            .grant,
        id(GRANT2_HEX)
    );

    assert!(matches!(
        client.request(&encode_observe_request(&two_card_proven())),
        Err(BackendClientError::Rejected(
            BackendReject::UnprovenAssociation
        ))
    ));
    assert!(
        fixture.record().is_none(),
        "an observation of the replaced grant is rejected and closes the record"
    );
}

#[test]
fn single_card_regrant_then_backend_change_retires_retained_generations() {
    let changed_generation = "9e".repeat(16);
    let mut fixture = RegistrarFixture::new("regrant-instance", 1);
    fixture.write_device_grants(&two_card_grants());
    fixture.start().expect("registrar starts");
    let mut client = fixture.connect();
    assert_eq!(
        observe(&mut client, &two_card_proven()),
        BackendReply::Observed
    );
    let before = fixture.record().expect("record");

    let mut regranted_grants = two_card_grants();
    regranted_grants.grants[0].grant = id(NEW_GRANT_HEX);
    regranted_grants.grants[0].device_instance = id(NEW_DEVICE_HEX);
    regranted_grants.grants[0].inputs[0].actual_input = id(NEW_INPUT_HEX);
    regranted_grants.grants[0].inputs[0].source = Nullable(Some(id(NEW_SOURCE_HEX)));
    fixture.write_device_grants(&regranted_grants);
    assert!(fixture.wait_until(|record| record.is_none()));
    assert!(fixture.wait_for_event(|event| matches!(
        event,
        RegistrarEvent::Withdrawn(RegistrarClose::DeviceGrantsChanged, None)
    )));

    // No proof arrives before the observer backend instance changes, so the
    // generations retained for the unchanged card and input belong to an
    // instance that no longer exists.
    fixture
        .manager
        .set_active(PRODUCER_UNIT, &changed_generation, std::process::id());
    assert!(fixture.wait_for_event(|event| matches!(
        event,
        RegistrarEvent::Withdrawn(RegistrarClose::BackendInstanceChanged, None)
    )));
    assert!(fixture.record().is_none());

    let mut client = fixture.connect();
    let mut reproven = two_card_proven();
    reproven.backend_generation = id(&changed_generation);
    reproven.cards[0].grant = id(NEW_GRANT_HEX);
    reproven.cards[0].device_instance = id(NEW_DEVICE_HEX);
    reproven.inputs[0].actual_input = id(NEW_INPUT_HEX);
    reproven.inputs[0].source = Nullable(Some(id(NEW_SOURCE_HEX)));
    assert!(matches!(
        client.request(&encode_observe_request(&reproven)),
        Err(BackendClientError::Rejected(
            BackendReject::UnprovenAssociation
        ))
    ));
    assert!(
        fixture.record().is_none(),
        "the retired grant of the unchanged card cannot be republished"
    );

    let mut new_grants = two_card_grants();
    new_grants.grants[0].grant = id(NEW_GRANT_HEX);
    new_grants.grants[0].device_instance = id(NEW_DEVICE_HEX);
    new_grants.grants[0].inputs[0].actual_input = id(NEW_INPUT_HEX);
    new_grants.grants[0].inputs[0].source = Nullable(Some(id(NEW_SOURCE_HEX)));
    new_grants.grants[1].grant = OpaqueId::from_bytes([0x8f; 16]);
    new_grants.grants[1].device_instance = OpaqueId::from_bytes([0x90; 16]);
    new_grants.grants[1].inputs[0].actual_input = OpaqueId::from_bytes([0x91; 16]);
    new_grants.grants[1].inputs[0].source = Nullable(Some(OpaqueId::from_bytes([0x92; 16])));
    fixture.write_device_grants(&new_grants);
    let fresh = ProvenBindingRecord {
        v: 1,
        group_generation: id(GROUP),
        backend_generation: id(&changed_generation),
        cards: vec![
            ProvenCardBinding {
                serial: CARD_SERIAL,
                grant: id(NEW_GRANT_HEX),
                device_instance: id(NEW_DEVICE_HEX),
                profile_revision: id(PROFILE_ONE),
            },
            ProvenCardBinding {
                serial: 500,
                grant: OpaqueId::from_bytes([0x8f; 16]),
                device_instance: OpaqueId::from_bytes([0x90; 16]),
                profile_revision: id(PROFILE_ONE),
            },
        ],
        inputs: vec![
            ProvenInputBinding {
                serial: MIC1_SERIAL,
                card_serial: CARD_SERIAL,
                actual_input: id(NEW_INPUT_HEX),
                direction: BindingDirection::Capture,
                source: Nullable(Some(id(NEW_SOURCE_HEX))),
                profile_revision: id(PROFILE_ONE),
            },
            ProvenInputBinding {
                serial: LINE_SERIAL,
                card_serial: CARD_SERIAL,
                actual_input: id(INPUT_LINE_HEX),
                direction: BindingDirection::Capture,
                source: Nullable(None),
                profile_revision: id(PROFILE_ONE),
            },
            ProvenInputBinding {
                serial: 700,
                card_serial: 500,
                actual_input: OpaqueId::from_bytes([0x91; 16]),
                direction: BindingDirection::Capture,
                source: Nullable(Some(OpaqueId::from_bytes([0x92; 16]))),
                profile_revision: id(PROFILE_ONE),
            },
        ],
    };
    assert_eq!(observe(&mut client, &fresh), BackendReply::Observed);
    let after = fixture.record().expect("record");

    for serial in [CARD_SERIAL, 500] {
        let previous = before
            .cards
            .iter()
            .find(|card| card.serial == serial)
            .expect("previous card")
            .binding_generation;
        let current = after
            .cards
            .iter()
            .find(|card| card.serial == serial)
            .expect("current card")
            .binding_generation;
        assert_ne!(
            current, previous,
            "card {serial} kept a dead instance generation"
        );
    }
    for serial in [MIC1_SERIAL, LINE_SERIAL, 700] {
        let previous = before
            .inputs
            .iter()
            .find(|input| input.serial == serial)
            .expect("previous input")
            .binding_generation;
        let current = after
            .inputs
            .iter()
            .find(|input| input.serial == serial)
            .expect("current input")
            .binding_generation;
        assert_ne!(
            current, previous,
            "input {serial} kept a dead instance generation"
        );
    }
}

#[test]
fn backend_report_with_same_names_or_plain_graph_properties_cannot_register() {
    let mut fixture = RegistrarFixture::new("names", 1);
    fixture.write_device_grants(&two_card_grants());
    fixture.start().expect("registrar starts");
    let mut client = fixture.connect();

    let mut with_name = serde_json::to_value(two_card_proven()).expect("json");
    with_name["op"] = serde_json::json!("observe");
    with_name["cards"][0]["name"] = serde_json::json!("same-name-card");
    with_name["cards"][0]["api_alsa_card"] = serde_json::json!(0);
    assert!(matches!(
        client.request(&serde_json::to_vec(&with_name).expect("json")),
        Err(BackendClientError::Rejected(BackendReject::InvalidArgument))
            | Err(BackendClientError::Rejected(
                BackendReject::UnprovenAssociation
            ))
    ));
    assert!(fixture.record().is_none());

    let mut wrong_instance = two_card_proven();
    wrong_instance.cards[0].device_instance = id("99999999999999999999999999999999");
    assert!(matches!(
        client.request(&encode_observe_request(&wrong_instance)),
        Err(BackendClientError::Rejected(
            BackendReject::UnprovenAssociation
        ))
    ));
    assert!(fixture.record().is_none());

    let mut wrong_group = two_card_proven();
    wrong_group.group_generation = id("9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f");
    assert!(matches!(
        client.request(&encode_observe_request(&wrong_group)),
        Err(BackendClientError::Rejected(
            BackendReject::GroupGenerationMismatch
        ))
    ));
    assert!(fixture.record().is_none());

    // The unproven attempts must not have poisoned a later valid report.
    assert_eq!(
        observe(&mut client, &two_card_proven()),
        BackendReply::Observed
    );
    assert!(fixture.record().is_some());
}

#[test]
fn backend_unit_change_and_unavailable_messages_withdraw_the_record() {
    let mut fixture = RegistrarFixture::new("backend-change", 1);
    fixture.write_device_grants(&two_card_grants());
    fixture.start().expect("registrar starts");
    let mut client = fixture.connect();
    assert_eq!(
        observe(&mut client, &two_card_proven()),
        BackendReply::Observed
    );
    assert!(fixture.record().is_some());

    fixture.manager.set_active(
        PRODUCER_UNIT,
        "9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e",
        std::process::id(),
    );
    assert!(fixture.wait_until(|record| record.is_none()));
    assert!(fixture.wait_for_event(|event| matches!(
        event,
        RegistrarEvent::Withdrawn(RegistrarClose::BackendInstanceChanged, None)
    )));

    fixture
        .manager
        .set_active(PRODUCER_UNIT, PRODUCER_GENERATION_HEX, std::process::id());
    let mut client = fixture.connect();
    let mut fresh = two_card_proven();
    // The withdrawn known grants were retired on the instance change.
    assert!(matches!(
        client.request(&encode_observe_request(&fresh)),
        Err(BackendClientError::Rejected(
            BackendReject::UnprovenAssociation
        ))
    ));

    let mut new_grants = two_card_grants();
    new_grants.grants[0].grant = OpaqueId::from_bytes([0x8a; 16]);
    new_grants.grants[0].device_instance = OpaqueId::from_bytes([0x8b; 16]);
    new_grants.grants[0].inputs[0].actual_input = OpaqueId::from_bytes([0x8c; 16]);
    new_grants.grants[0].inputs[0].source = Nullable(Some(OpaqueId::from_bytes([0x8d; 16])));
    new_grants.grants[0].inputs[1].actual_input = OpaqueId::from_bytes([0x8e; 16]);
    new_grants.grants[1].grant = OpaqueId::from_bytes([0x8f; 16]);
    new_grants.grants[1].device_instance = OpaqueId::from_bytes([0x90; 16]);
    new_grants.grants[1].inputs[0].actual_input = OpaqueId::from_bytes([0x91; 16]);
    new_grants.grants[1].inputs[0].source = Nullable(Some(OpaqueId::from_bytes([0x92; 16])));
    fixture.write_device_grants(&new_grants);
    fresh = ProvenBindingRecord {
        v: 1,
        group_generation: id(GROUP),
        backend_generation: id(PRODUCER_GENERATION_HEX),
        cards: vec![
            ProvenCardBinding {
                serial: CARD_SERIAL,
                grant: OpaqueId::from_bytes([0x8a; 16]),
                device_instance: OpaqueId::from_bytes([0x8b; 16]),
                profile_revision: id(PROFILE_ONE),
            },
            ProvenCardBinding {
                serial: 500,
                grant: OpaqueId::from_bytes([0x8f; 16]),
                device_instance: OpaqueId::from_bytes([0x90; 16]),
                profile_revision: id(PROFILE_ONE),
            },
        ],
        inputs: vec![
            ProvenInputBinding {
                serial: MIC1_SERIAL,
                card_serial: CARD_SERIAL,
                actual_input: OpaqueId::from_bytes([0x8c; 16]),
                direction: BindingDirection::Capture,
                source: Nullable(Some(OpaqueId::from_bytes([0x8d; 16]))),
                profile_revision: id(PROFILE_ONE),
            },
            ProvenInputBinding {
                serial: LINE_SERIAL,
                card_serial: CARD_SERIAL,
                actual_input: OpaqueId::from_bytes([0x8e; 16]),
                direction: BindingDirection::Capture,
                source: Nullable(None),
                profile_revision: id(PROFILE_ONE),
            },
            ProvenInputBinding {
                serial: 700,
                card_serial: 500,
                actual_input: OpaqueId::from_bytes([0x91; 16]),
                direction: BindingDirection::Capture,
                source: Nullable(Some(OpaqueId::from_bytes([0x92; 16]))),
                profile_revision: id(PROFILE_ONE),
            },
        ],
    };
    assert_eq!(observe(&mut client, &fresh), BackendReply::Observed);
    assert!(fixture.record().is_some());

    assert_eq!(
        client
            .request(&encode_unavailable_request(
                id(GROUP),
                id(PRODUCER_GENERATION_HEX)
            ))
            .expect("withdrawn"),
        BackendReply::Withdrawn
    );
    assert!(fixture.record().is_none());
}

#[test]
fn failed_switch_keeps_the_affected_paths_sealed_until_a_new_proof() {
    let mut fixture = RegistrarFixture::new("switch-failure", 1);
    fixture.write_device_grants(&two_card_grants());
    fixture.start().expect("registrar starts");
    let mut client = fixture.connect();
    assert_eq!(
        observe(&mut client, &two_card_proven()),
        BackendReply::Observed
    );

    let seal = BackendSealRequest {
        id: id("acacacacacacacacacacacacacacacac"),
        group_generation: id(GROUP),
        backend_generation: id(PRODUCER_GENERATION_HEX),
        cards: vec![CARD_SERIAL],
        inputs: Vec::new(),
    };
    assert_eq!(
        client.request(&encode_seal_request(&seal)).expect("sealed"),
        BackendReply::Sealed(seal.id)
    );

    // The real switch failed and the old graph is still present. Repeated
    // observations of that exact old proof must keep the affected card
    // withdrawn; the unrelated card stays available.
    for _ in 0..3 {
        assert_eq!(
            observe(&mut client, &two_card_proven()),
            BackendReply::Observed
        );
        let record = fixture.record().expect("intermediate record");
        assert!(record.cards.iter().all(|card| card.serial != CARD_SERIAL));
        assert!(record.cards.iter().any(|card| card.serial == 500));
        assert!(record
            .inputs
            .iter()
            .all(|input| input.card_serial != CARD_SERIAL));
    }

    // A genuinely new proof (new profile) registers a new generation.
    let mut switched = two_card_proven();
    switched.cards[0].profile_revision = id(PROFILE_TWO);
    switched.inputs[0].profile_revision = id(PROFILE_TWO);
    switched.inputs[1].profile_revision = id(PROFILE_TWO);
    assert_eq!(observe(&mut client, &switched), BackendReply::Observed);
    let renewed = fixture.record().expect("renewed record");
    assert!(renewed.cards.iter().any(|card| card.serial == CARD_SERIAL));
}

#[test]
fn seal_without_a_written_record_is_rejected_instead_of_acknowledged() {
    let mut fixture = RegistrarFixture::new("seal-without-record", 1);
    fixture.write_device_grants(&two_card_grants());
    fixture.start().expect("registrar starts");
    let mut client = fixture.connect();
    let seal = BackendSealRequest {
        id: id("adadadadadadadadadadadadadadadad"),
        group_generation: id(GROUP),
        backend_generation: id(PRODUCER_GENERATION_HEX),
        cards: vec![CARD_SERIAL],
        inputs: Vec::new(),
    };
    assert!(matches!(
        client.request(&encode_seal_request(&seal)),
        Err(BackendClientError::Rejected(BackendReject::Unavailable))
    ));
    assert!(
        fixture.record().is_none(),
        "a rejected seal must not leave a fabricated protected record"
    );
}

#[test]
fn real_change_entry_seals_before_apply_and_keeps_the_seal_after_failure() {
    let mut fixture = RegistrarFixture::new("change-entry", 1);
    fixture.write_device_grants(&two_card_grants());
    fixture.start().expect("registrar starts");
    let mut client = fixture.connect();
    assert_eq!(
        observe(&mut client, &two_card_proven()),
        BackendReply::Observed
    );
    let before = fixture.record().expect("record");
    let unaffected_generation = before
        .cards
        .iter()
        .find(|card| card.serial == 500)
        .expect("unrelated card")
        .binding_generation;

    let change_dir = fixture.dir.join("change");
    fs::create_dir_all(&change_dir).expect("change dir");
    fs::set_permissions(&change_dir, fs::Permissions::from_mode(0o750)).expect("change mode");
    let change_socket = change_dir.join("change.sock");
    let listener = bind_seqpacket_listener(&change_socket, &fixture.group).expect("change gate");
    let shutdown = Arc::new(AtomicBool::new(false));
    let thread_shutdown = shutdown.clone();
    let thread_backend = client;
    let gate_thread = std::thread::spawn(move || {
        let mut backend = thread_backend;
        while !thread_shutdown.load(Ordering::Relaxed) {
            let (peer, _) = match accept_peer(&listener) {
                Ok(accepted) => accepted,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                }
                Err(error) => panic!("accept change gate peer: {error}"),
            };
            loop {
                match recv_packet(peer.as_raw_fd()).expect("change gate packet") {
                    RecvOutcome::WouldBlock => {
                        if thread_shutdown.load(Ordering::Relaxed) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    RecvOutcome::Closed => break,
                    RecvOutcome::Packet(packet) => {
                        let (request_id, cards, inputs) =
                            parse_change_gate_seal(&packet.payload).expect("seal request");
                        let seal = BackendSealRequest {
                            id: request_id,
                            group_generation: id(GROUP),
                            backend_generation: id(PRODUCER_GENERATION_HEX),
                            cards,
                            inputs,
                        };
                        let reply = match backend.request(&encode_seal_request(&seal)) {
                            Ok(reply) => reply,
                            Err(BackendClientError::Rejected(reason)) => BackendReply::Rejected {
                                id: Some(request_id),
                                reason,
                            },
                            Err(error) => panic!("registrar seal request failed: {error}"),
                        };
                        send_packet(peer.as_raw_fd(), &encode_backend_reply(&reply))
                            .expect("change gate reply");
                    }
                }
            }
        }
    });

    let uid = current_uid();
    let config = ProducerDeploymentConfig {
        producer: PeerIdentity {
            unit: PRODUCER_UNIT.into(),
            uid,
        },
        pipewire: PeerIdentity {
            unit: BACKEND_UNIT.into(),
            uid,
        },
        audiod: PeerIdentity {
            unit: CONSUMER_UNIT.into(),
            uid,
        },
        registrar: PeerIdentity {
            unit: REGISTRAR_UNIT.into(),
            uid,
        },
        backend_socket: fixture.config.backend_socket.clone(),
        change_gate: SocketConfig {
            path: change_socket.to_string_lossy().into_owned(),
            group: fixture.group.clone(),
        },
        pipewire_runtime_dir: fixture.dir.join("pipewire").to_string_lossy().into_owned(),
        graph_probe_command: "/bin/true".into(),
        graph_probe_timeout_ms: 1000,
        device_grants_path: fixture.device_grants_path.to_string_lossy().into_owned(),
        graph_bindings_path: fixture.graph_bindings_path.to_string_lossy().into_owned(),
        backend_authorization_path: fixture
            .dir
            .join("authorization.json")
            .to_string_lossy()
            .into_owned(),
    };
    let bindings = fixture.graph_bindings_path.to_string_lossy().into_owned();
    let script = "grep -q '\"serial\": 500' \"$1\" && ! grep -q '\"serial\": 100' \"$1\"";
    let apply = vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        script.to_string(),
        "check-sealed".to_string(),
        bindings.clone(),
    ];
    run_managed_graph_change_entry(&config, &[CARD_SERIAL], &[], &apply)
        .expect("the apply command only runs after the affected card is sealed");

    let failed_apply = vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        "exit 3".to_string(),
    ];
    assert!(matches!(
        run_managed_graph_change_entry(&config, &[CARD_SERIAL], &[], &failed_apply),
        Err(ChangeError::Apply(_))
    ));
    let sealed = fixture.record().expect("sealed record remains");
    assert!(sealed.cards.iter().all(|card| card.serial != CARD_SERIAL));
    assert!(sealed
        .inputs
        .iter()
        .all(|input| input.card_serial != CARD_SERIAL));
    let preserved = sealed
        .cards
        .iter()
        .find(|card| card.serial == 500)
        .expect("unrelated card stays after failed apply");
    assert_eq!(preserved.binding_generation, unaffected_generation);

    shutdown.store(true, Ordering::Relaxed);
    gate_thread.join().expect("change gate thread stops");
}

#[test]
fn observation_freshness_withdraws_stale_evidence_until_a_fresh_report() {
    let mut fixture = RegistrarFixture::with_observation_age("freshness", 1, 200_000_000);
    fixture.write_device_grants(&two_card_grants());
    fixture.start().expect("registrar starts");
    let mut client = fixture.connect();
    assert_eq!(
        observe(&mut client, &two_card_proven()),
        BackendReply::Observed
    );
    let before = fixture.record().expect("record");
    assert!(
        fixture.wait_until(|record| record.is_none()),
        "a stale observation must withdraw the record without waiting for replacement data"
    );
    assert!(fixture.wait_for_event(|event| matches!(
        event,
        RegistrarEvent::Withdrawn(RegistrarClose::ObservationExpired, None)
    )));

    assert_eq!(
        observe(&mut client, &two_card_proven()),
        BackendReply::Observed
    );
    let recovered = fixture.record().expect("fresh record");
    assert_eq!(recovered.cards.len(), 2);
    assert_ne!(
        recovered.cards[0].binding_generation, before.cards[0].binding_generation,
        "recovered evidence must use a fresh binding generation"
    );
}
