mod common;

use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use luwe_audio_mic_gate::authority::AuthorityClose;
use luwe_audio_mic_gate::catalog::{
    Candidate, CandidateCard, CandidateHardwareEndpoint, CandidateSoftwareEndpoint,
    CandidateUpstreamInput,
};
use luwe_audio_mic_gate::device_grants::{
    remove_protected_device_grants, DeviceGrant, DeviceGrantRecord, DeviceInput, InputCapability,
};
use luwe_audio_mic_gate::exchange::{encode_candidate, CandidateRequest, ErrorCode};
use luwe_audio_mic_gate::grants::load_protected_catalog;
use luwe_audio_mic_gate::graph_bindings::{
    remove_protected_graph_bindings, write_protected_graph_bindings, GraphBindingRecord,
    GraphCardBinding, GraphInputBinding,
};
use luwe_audio_mic_gate::ids::Reference;
use luwe_audio_mic_gate::server::ConnectionClose;
use luwe_audio_mic_gate::socket::send_packet;
use luwe_audio_mic_gate::strict_json::Nullable;

const WAIT: Duration = Duration::from_secs(3);
const SECOND_DEVICE_HEX: &str = "c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2";
const SECOND_CARD_INSTANCE: &str = "b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9";
const SECOND_CARD_INPUT_INSTANCE: &str = "b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7";
const SECOND_CARD_BINDING: &str = "56000000000000000000000000000000";
const PROFILE_SWITCHED_BINDING: &str = "57000000000000000000000000000000";
const REPLUG_DEVICE_HEX: &str = "d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9d9";
const REPLUG_BINDING: &str = "9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c";

fn deployment(label: &str) -> TestDeployment {
    TestDeployment::new(
        label,
        vec![source_gates(SOURCE_HEX, vec![sysfs_gate("default")])],
        standard_device_grants(),
        2_000_000_000,
        500_000_000,
    )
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

fn two_card_bindings() -> GraphBindingRecord {
    GraphBindingRecord {
        v: 1,
        group_generation: id(GROUP_HEX),
        registrar_generation: id(REGISTRAR_GENERATION_HEX),
        cards: vec![
            GraphCardBinding {
                serial: CARD_SERIAL,
                grant: id(GRANT_HEX),
                device_instance: id(DEVICE_INSTANCE_HEX),
                binding_generation: id(CARD_BINDING_GENERATION_HEX),
            },
            GraphCardBinding {
                serial: 500,
                grant: id(GRANT2_HEX),
                device_instance: id(SECOND_DEVICE_HEX),
                binding_generation: id(SECOND_CARD_BINDING),
            },
        ],
        inputs: vec![
            GraphInputBinding {
                serial: MIC1_SERIAL,
                card_serial: CARD_SERIAL,
                actual_input: id(INPUT_MIC1_HEX),
                binding_generation: id(MIC1_BINDING_GENERATION_HEX),
            },
            GraphInputBinding {
                serial: LINE_SERIAL,
                card_serial: CARD_SERIAL,
                actual_input: id(INPUT_LINE_HEX),
                binding_generation: id(LINE_BINDING_GENERATION_HEX),
            },
            GraphInputBinding {
                serial: 700,
                card_serial: 500,
                actual_input: id(INPUT_MIC2_HEX),
                binding_generation: id(SECOND_CARD_BINDING),
            },
        ],
    }
}

fn two_card_candidate(graph_revision: u64) -> Candidate {
    let first_card = graph_key(CARD_GRAPH_INSTANCE);
    let second_card = graph_key(SECOND_CARD_INSTANCE);
    Candidate {
        group_generation: id(GROUP_HEX),
        graph_revision,
        cards: vec![
            CandidateCard {
                graph_card: first_card.clone(),
                grant: id(GRANT_HEX),
            },
            CandidateCard {
                graph_card: second_card.clone(),
                grant: id(GRANT2_HEX),
            },
        ],
        hardware_endpoints: vec![
            CandidateHardwareEndpoint {
                graph_endpoint: graph_key(MIC1_GRAPH_INSTANCE),
                graph_card: first_card.clone(),
                actual_input: id(INPUT_MIC1_HEX),
            },
            CandidateHardwareEndpoint {
                graph_endpoint: graph_key(LINE_GRAPH_INSTANCE),
                graph_card: first_card,
                actual_input: id(INPUT_LINE_HEX),
            },
            CandidateHardwareEndpoint {
                graph_endpoint: graph_key(SECOND_CARD_INPUT_INSTANCE),
                graph_card: second_card,
                actual_input: id(INPUT_MIC2_HEX),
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

fn await_graph_bindings_from(
    deployment: &TestDeployment,
    start: usize,
    expected: &GraphBindingRecord,
) {
    assert!(
        deployment
            .recorder
            .wait_for_after(
                start,
                |event| matches!(
                    event,
                    ObservedEvent::AuthorityGraphBindingsLoaded(record) if record == expected
                ),
                WAIT,
            )
            .is_some(),
        "authority did not load the expected graph bindings record"
    );
}

fn await_graph_bindings_rejected_from(deployment: &TestDeployment, start: usize) {
    assert!(
        deployment
            .recorder
            .wait_for_after(
                start,
                |event| matches!(event, ObservedEvent::AuthorityGraphBindingsRejected),
                WAIT,
            )
            .is_some(),
        "authority did not reject the graph bindings record"
    );
}

fn write_and_await_bindings(deployment: &TestDeployment, record: &GraphBindingRecord) {
    let start = deployment.recorder.event_count();
    deployment.write_graph_bindings(record);
    await_graph_bindings_from(deployment, start, record);
}

fn write_and_await_bindings_rejected(deployment: &TestDeployment, record: &GraphBindingRecord) {
    let start = deployment.recorder.event_count();
    deployment.write_graph_bindings(record);
    await_graph_bindings_rejected_from(deployment, start);
}

fn await_catalog_withdrawn(deployment: &TestDeployment, expected: AuthorityClose) {
    assert!(deployment
        .recorder
        .wait_for(
            |event| matches!(
                event,
                ObservedEvent::AuthorityCatalogWithdrawn(reason) if *reason == expected
            ),
            WAIT,
        )
        .is_some());
}

#[test]
fn positive_candidate_reports_only_grant_and_actual_input_and_gets_a_snapshot() {
    let deployment = deployment("graph-positive");
    let candidate = standard_candidate(1);
    let wire = encode_candidate(&CandidateRequest {
        id: id("10101010101010101010101010101010"),
        candidate: candidate.clone(),
    });
    let text = String::from_utf8(wire).expect("wire utf8");
    assert!(
        !text.contains("device_instance"),
        "the candidate must not report device_instance"
    );
    assert!(text.contains(&format!("\"grant\":\"{GRANT_HEX}\"")));
    assert!(text.contains(&format!("\"actual_input\":\"{INPUT_MIC1_HEX}\"")));

    let snapshot = deployment
        .submit_candidate(&candidate)
        .expect("proven candidate accepted");
    assert_eq!(snapshot.group_generation, id(GROUP_HEX));
    assert_eq!(snapshot.graph_revision, 1);
    assert_eq!(snapshot.cards.len(), 1);
    assert_eq!(snapshot.cards[0].grant, id(GRANT_HEX));

    let bindings = luwe_audio_mic_gate::graph_bindings::load_protected_graph_bindings(
        &deployment.graph_bindings_path,
        current_uid(),
    )
    .expect("protected bindings readable");
    let card = bindings
        .card_for_grant_and_instance(id(GRANT_HEX), id(DEVICE_INSTANCE_HEX))
        .expect("card binding matches grant and instance");
    assert_eq!(card.serial, CARD_SERIAL);
    assert!(bindings
        .input_for_card_and_actual_input(card.serial, id(INPUT_MIC1_HEX))
        .is_some());
    deployment.await_publisher_catalog(snapshot.revision);
}

#[test]
fn two_same_named_cards_bind_only_their_own_instance_grant_and_inputs() {
    let deployment = deployment("graph-same-name");
    deployment.write_device_grants(&two_card_grants());
    let mut only_second = two_card_bindings();
    only_second.cards.remove(0);
    only_second.inputs.retain(|input| input.card_serial == 500);
    write_and_await_bindings(&deployment, &only_second);
    assert_eq!(
        deployment
            .submit_candidate(&two_card_candidate(1))
            .expect_err("the first same-name card instance has no binding")
            .code,
        ErrorCode::NotAuthorized
    );
    assert!(
        deployment
            .recorder
            .events()
            .iter()
            .all(|event| !matches!(event, ObservedEvent::AuthorityCatalogRegistered(_))),
        "an unbound card instance must not register"
    );

    let both = two_card_bindings();
    write_and_await_bindings(&deployment, &both);
    let snapshot = deployment
        .submit_candidate(&two_card_candidate(1))
        .expect("both card instances proven");
    assert_eq!(snapshot.cards.len(), 2);
    let first = snapshot
        .cards
        .iter()
        .find(|card| card.grant == id(GRANT_HEX))
        .expect("first card");
    let second = snapshot
        .cards
        .iter()
        .find(|card| card.grant == id(GRANT2_HEX))
        .expect("second card");
    assert_ne!(first.card_ref, second.card_ref);
    let second_input = snapshot
        .endpoints
        .iter()
        .find(|endpoint| endpoint.graph_endpoint == graph_key(SECOND_CARD_INPUT_INSTANCE))
        .expect("second card input");
    assert_eq!(second_input.card_ref.as_ref(), Some(&second.card_ref));
    assert_eq!(second_input.source.as_ref(), Some(&id(OTHER_SOURCE_HEX)));

    let mut wrong_grant_input = two_card_candidate(2);
    wrong_grant_input.hardware_endpoints[0].actual_input = id(INPUT_MIC2_HEX);
    wrong_grant_input.hardware_endpoints.pop();
    assert_eq!(
        deployment
            .submit_candidate(&wrong_grant_input)
            .expect_err("input does not belong to the first card grant")
            .code,
        ErrorCode::NotAuthorized
    );
}

#[test]
fn counterexamples_reject_the_whole_candidate_and_keep_the_catalog_unproven() {
    let deployment = deployment("graph-counterexamples");
    let baseline = deployment
        .submit_candidate(&standard_candidate(1))
        .expect("baseline accepted");
    deployment.await_publisher_catalog(baseline.revision);

    let mut wrong_instance = standard_graph_bindings();
    wrong_instance.cards[0].device_instance = id("99999999999999999999999999999999");
    write_and_await_bindings_rejected(&deployment, &wrong_instance);
    assert_eq!(
        deployment
            .submit_candidate(&standard_candidate(2))
            .expect_err("wrong binding device instance")
            .code,
        ErrorCode::NotAuthorized
    );

    let mut missing_card = standard_graph_bindings();
    missing_card.cards.clear();
    missing_card.inputs.clear();
    write_and_await_bindings(&deployment, &missing_card);
    assert_eq!(
        deployment
            .submit_candidate(&standard_candidate(3))
            .expect_err("missing binding")
            .code,
        ErrorCode::NotAuthorized
    );

    let mut cross_card = standard_graph_bindings();
    cross_card.cards.push(GraphCardBinding {
        serial: 150,
        grant: id(GRANT2_HEX),
        device_instance: id(SECOND_DEVICE_HEX),
        binding_generation: id("55111111111111111111111111111111"),
    });
    cross_card.inputs[0].card_serial = 150;
    write_and_await_bindings_rejected(&deployment, &cross_card);
    assert_eq!(
        deployment
            .submit_candidate(&standard_candidate(4))
            .expect_err("input bound to another card")
            .code,
        ErrorCode::NotAuthorized
    );

    let valid = standard_graph_bindings();
    write_and_await_bindings(&deployment, &valid);
    let mut unknown_input = standard_candidate(5);
    unknown_input.hardware_endpoints[0].actual_input = id("99999999999999999999999999999999");
    assert_eq!(
        deployment
            .submit_candidate(&unknown_input)
            .expect_err("input outside the card grant")
            .code,
        ErrorCode::NotAuthorized
    );

    let mut duplicate_binding = standard_graph_bindings();
    let copy = duplicate_binding.cards[0].clone();
    duplicate_binding.cards.push(copy);
    let start = deployment.recorder.event_count();
    fs::write(
        &deployment.graph_bindings_path,
        serde_json::to_vec(&duplicate_binding).expect("json"),
    )
    .expect("write duplicate binding record");
    await_graph_bindings_rejected_from(&deployment, start);
    assert_eq!(
        deployment
            .submit_candidate(&standard_candidate(6))
            .expect_err("duplicate binding")
            .code,
        ErrorCode::AuthorityUnavailable
    );

    let mut extra_field = serde_json::to_value(standard_graph_bindings()).expect("json");
    extra_field["default"] = serde_json::json!(true);
    fs::write(
        &deployment.graph_bindings_path,
        serde_json::to_vec(&extra_field).expect("json"),
    )
    .expect("write malformed bindings");
    assert_eq!(
        deployment
            .submit_candidate(&standard_candidate(7))
            .expect_err("extra field")
            .code,
        ErrorCode::AuthorityUnavailable
    );
    let duplicate_key_text = serde_json::to_string(&standard_graph_bindings())
        .expect("json")
        .replacen("\"v\":1", "\"v\":1,\"v\":1", 1);
    fs::write(&deployment.graph_bindings_path, duplicate_key_text).expect("write duplicate");
    assert_eq!(
        deployment
            .submit_candidate(&standard_candidate(8))
            .expect_err("duplicate key")
            .code,
        ErrorCode::AuthorityUnavailable
    );

    let mut stale_registrar = standard_graph_bindings();
    stale_registrar.registrar_generation = id("9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a");
    deployment.write_graph_bindings(&stale_registrar);
    assert_eq!(
        deployment
            .submit_candidate(&standard_candidate(9))
            .expect_err("stale registrar generation")
            .code,
        ErrorCode::AuthorityUnavailable
    );

    let mut stale_group = standard_graph_bindings();
    stale_group.group_generation = id("9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b");
    write_and_await_bindings(&deployment, &stale_group);
    assert_eq!(
        deployment
            .submit_candidate(&standard_candidate(10))
            .expect_err("stale group generation")
            .code,
        ErrorCode::NotAuthorized
    );
}

#[test]
fn profile_switch_with_same_serial_renews_binding_and_ref_generation_but_keeps_unrelated_refs() {
    let deployment = deployment("graph-profile");
    deployment.write_device_grants(&two_card_grants());
    let bindings = two_card_bindings();
    write_and_await_bindings(&deployment, &bindings);

    let first = deployment
        .submit_candidate(&two_card_candidate(1))
        .expect("two-card catalog");
    deployment.await_publisher_catalog(first.revision);
    let affected_card_ref = first
        .cards
        .iter()
        .find(|card| card.grant == id(GRANT_HEX))
        .expect("first card")
        .card_ref
        .clone();
    let unrelated_card_ref = first
        .cards
        .iter()
        .find(|card| card.grant == id(GRANT2_HEX))
        .expect("second card")
        .card_ref
        .clone();
    let unrelated_input_ref = first
        .endpoints
        .iter()
        .find(|endpoint| endpoint.graph_endpoint == graph_key(SECOND_CARD_INPUT_INSTANCE))
        .expect("second card input")
        .endpoint_ref
        .clone();

    // Profile switch on the first card: object.serial 100 stays, its
    // binding_generation changes; the second card binding stays unchanged.
    let mut switched = two_card_bindings();
    switched.cards[0].binding_generation = id(PROFILE_SWITCHED_BINDING);
    switched.inputs[0].binding_generation = id(PROFILE_SWITCHED_BINDING);
    switched.inputs[1].binding_generation = id(PROFILE_SWITCHED_BINDING);
    write_and_await_bindings(&deployment, &switched);
    let reduced = deployment.await_publisher_catalog(first.revision + 1);
    assert_eq!(reduced.cards.len(), 1);
    assert_eq!(reduced.cards[0].grant, id(GRANT2_HEX));

    assert_eq!(
        deployment
            .submit_candidate(&two_card_candidate(1))
            .expect_err("stale idempotent receipt")
            .code,
        ErrorCode::Conflict
    );
    let mut next_candidate = two_card_candidate(2);
    next_candidate.software_endpoints[0].endpoint_ref.generation =
        id("5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c");
    let next = deployment
        .submit_candidate(&next_candidate)
        .expect("higher revision after binding switch");
    assert_eq!(next.revision, 3);
    assert_eq!(next.graph_revision, 2);
    let next_card = next
        .cards
        .iter()
        .find(|card| card.grant == id(GRANT_HEX))
        .expect("first card");
    assert_eq!(next_card.card_ref.id, affected_card_ref.id);
    assert_ne!(next_card.card_ref.generation, affected_card_ref.generation);
    let next_unrelated = next
        .cards
        .iter()
        .find(|card| card.grant == id(GRANT2_HEX))
        .expect("second card");
    assert_eq!(next_unrelated.card_ref, unrelated_card_ref);
    let next_unrelated_input = next
        .endpoints
        .iter()
        .find(|endpoint| endpoint.graph_endpoint == graph_key(SECOND_CARD_INPUT_INSTANCE))
        .expect("second card input");
    assert_eq!(next_unrelated_input.endpoint_ref, unrelated_input_ref);
    let next_affected_input = next
        .endpoints
        .iter()
        .find(|endpoint| endpoint.graph_endpoint == graph_key(MIC1_GRAPH_INSTANCE))
        .expect("first card microphone");
    let first_affected_input = first
        .endpoints
        .iter()
        .find(|endpoint| endpoint.graph_endpoint == graph_key(MIC1_GRAPH_INSTANCE))
        .expect("first card microphone");
    assert_eq!(
        next_affected_input.endpoint_ref.id,
        first_affected_input.endpoint_ref.id
    );
    assert_ne!(
        next_affected_input.endpoint_ref.generation,
        first_affected_input.endpoint_ref.generation
    );
}

#[test]
fn unplug_and_replug_never_inherit_old_bindings() {
    let deployment = deployment("graph-unplug");
    let first = deployment
        .submit_candidate(&standard_candidate(1))
        .expect("accepted");
    deployment.await_publisher_catalog(first.revision);

    let mut unplugged = standard_graph_bindings();
    unplugged.cards.clear();
    unplugged.inputs.clear();
    write_and_await_bindings(&deployment, &unplugged);
    assert_eq!(
        deployment
            .submit_candidate(&standard_candidate(2))
            .expect_err("unplugged card must not be admitted")
            .code,
        ErrorCode::NotAuthorized
    );

    let mut replugged_grants = standard_device_grants();
    replugged_grants.grants[0].grant = id(GRANT2_HEX);
    replugged_grants.grants[0].device_instance = id(REPLUG_DEVICE_HEX);
    deployment.write_device_grants(&replugged_grants);
    let replugged_bindings = GraphBindingRecord {
        v: 1,
        group_generation: id(GROUP_HEX),
        registrar_generation: id(REGISTRAR_GENERATION_HEX),
        cards: vec![GraphCardBinding {
            serial: 900,
            grant: id(GRANT2_HEX),
            device_instance: id(REPLUG_DEVICE_HEX),
            binding_generation: id(REPLUG_BINDING),
        }],
        inputs: vec![GraphInputBinding {
            serial: 901,
            card_serial: 900,
            actual_input: id(INPUT_MIC1_HEX),
            binding_generation: id(REPLUG_BINDING),
        }],
    };
    write_and_await_bindings(&deployment, &replugged_bindings);

    let card_key = graph_key(CARD_GRAPH_INSTANCE);
    let replugged_candidate = Candidate {
        group_generation: id(GROUP_HEX),
        graph_revision: 3,
        cards: vec![CandidateCard {
            graph_card: card_key.clone(),
            grant: id(GRANT2_HEX),
        }],
        hardware_endpoints: vec![CandidateHardwareEndpoint {
            graph_endpoint: graph_key(MIC1_GRAPH_INSTANCE),
            graph_card: card_key,
            actual_input: id(INPUT_MIC1_HEX),
        }],
        software_endpoints: Vec::new(),
    };
    let replugged = deployment
        .submit_candidate(&replugged_candidate)
        .expect("replugged device proves a new binding");
    assert_ne!(replugged.cards[0].card_ref, first.cards[0].card_ref);
}

#[test]
fn binding_withdrawal_after_registration_invalidates_the_old_receipt_until_a_higher_revision() {
    let deployment = deployment("graph-withdraw");
    let first = deployment
        .submit_candidate(&standard_candidate(1))
        .expect("accepted");
    deployment.await_publisher_catalog(first.revision);

    let mut empty = standard_graph_bindings();
    empty.cards.clear();
    empty.inputs.clear();
    write_and_await_bindings(&deployment, &empty);
    assert_eq!(
        deployment
            .submit_candidate(&standard_candidate(1))
            .expect_err("withdrawn binding cannot reuse the old receipt")
            .code,
        ErrorCode::NotAuthorized
    );

    let mut restored = standard_graph_bindings();
    restored.cards[0].binding_generation = id("5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b");
    restored.inputs[0].binding_generation = id("5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b");
    restored.inputs[1].binding_generation = id("5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b");
    restored.inputs[2].binding_generation = id("5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b");
    write_and_await_bindings(&deployment, &restored);
    assert_eq!(
        deployment
            .submit_candidate(&standard_candidate(1))
            .expect_err("withdrawn graph revision cannot re-register at the same revision")
            .code,
        ErrorCode::Conflict
    );
    let mut recovered_candidate = standard_candidate(2);
    recovered_candidate.software_endpoints[0]
        .endpoint_ref
        .generation = id("5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d");
    let second = deployment
        .submit_candidate(&recovered_candidate)
        .expect("higher revision after recovery");
    assert_eq!(second.graph_revision, 2);
    assert!(second.revision > first.revision);
    assert_ne!(second.cards[0].card_ref, first.cards[0].card_ref);
}

#[test]
fn valid_binding_replacement_withdraws_affected_catalog_evidence_and_keeps_unrelated_paths() {
    let deployment = TestDeployment::new(
        "graph-partial-invalidation",
        vec![
            source_gates(SOURCE_HEX, vec![sysfs_gate("first")]),
            source_gates(OTHER_SOURCE_HEX, vec![sysfs_gate("second")]),
        ],
        two_card_grants(),
        2_000_000_000,
        500_000_000,
    );
    write_and_await_bindings(&deployment, &two_card_bindings());
    let first = deployment
        .submit_candidate(&two_card_candidate(1))
        .expect("two-card catalog");
    deployment.await_publisher_catalog(first.revision);

    let first_watch = hardware_microphone_watch(&first, SOURCE_HEX);
    let second_watch = hardware_microphone_watch(&first, OTHER_SOURCE_HEX);
    let first_connection = deployment.connect();
    send_watch(fd_of(&first_connection), &first_watch);
    let second_connection = deployment.connect();
    send_watch(fd_of(&second_connection), &second_watch);
    assert_eq!(
        read_state(fd_of(&first_connection), WAIT).state,
        luwe_audio_mic_gate::protocol::GateState::Open
    );
    assert_eq!(
        read_state(fd_of(&second_connection), WAIT).state,
        luwe_audio_mic_gate::protocol::GateState::Open
    );

    let mut replaced = two_card_bindings();
    replaced.cards[0].binding_generation = id("5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c");
    replaced.inputs[0].binding_generation = id("5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c");
    replaced.inputs[1].binding_generation = id("5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c");
    write_and_await_bindings(&deployment, &replaced);

    let reduced = deployment.await_publisher_catalog(first.revision + 1);
    assert_eq!(reduced.cards.len(), 1);
    assert_eq!(reduced.cards[0].grant, id(GRANT2_HEX));
    assert!(reduced
        .endpoints
        .iter()
        .all(|endpoint| endpoint.graph_card.as_ref() != Some(&graph_key(CARD_GRAPH_INSTANCE))));
    assert_eq!(
        load_protected_catalog(&deployment.catalog_path, current_uid()).expect("reduced copy"),
        reduced
    );
    drain_until_closed(fd_of(&first_connection), WAIT);
    assert!(deployment
        .recorder
        .wait_for(
            |event| matches!(
                event,
                ObservedEvent::Closed {
                    reason: ConnectionClose::CatalogChanged,
                    ..
                }
            ),
            WAIT
        )
        .is_some());
    let kept = read_state(fd_of(&second_connection), WAIT);
    assert_eq!(kept.endpoint, second_watch.endpoint);
    assert_eq!(kept.state, luwe_audio_mic_gate::protocol::GateState::Open);

    let self_generated_software = reduced
        .endpoints
        .iter()
        .find(|endpoint| endpoint.graph_endpoint == graph_key(SW2_GRAPH_INSTANCE))
        .expect("self-generated software endpoint")
        .endpoint_ref
        .clone();
    let mut empty = two_card_bindings();
    empty.cards.clear();
    empty.inputs.clear();
    write_and_await_bindings(&deployment, &empty);
    drain_until_closed(fd_of(&second_connection), WAIT);
    assert!(deployment
        .recorder
        .wait_for(
            |event| matches!(
                event,
                ObservedEvent::CatalogPublished(snapshot)
                    if snapshot.cards.is_empty() && snapshot.endpoints.len() == 1
            ),
            WAIT
        )
        .is_some());
    let reduced_again = deployment.await_publisher_catalog(reduced.revision + 1);
    assert!(reduced_again.cards.is_empty());
    assert_eq!(reduced_again.endpoints.len(), 1);
    assert_eq!(
        reduced_again.endpoints[0].endpoint_ref, self_generated_software,
        "an independent self-generated software source keeps its path and Ref"
    );
    assert_eq!(
        load_protected_catalog(&deployment.catalog_path, current_uid()).expect("reduced copy"),
        reduced_again
    );
}

#[test]
fn registration_point_pause_rejects_binding_and_legal_grant_fact_changes() {
    let binding_deployment = deployment("graph-registration-pause-binding");
    let pause = binding_deployment.pause_next_registration();
    let connection = binding_deployment.connect_authority();
    let request = CandidateRequest {
        id: id("30303030303030303030303030303030"),
        candidate: standard_candidate(1),
    };
    send_packet(fd_of(&connection), &encode_candidate(&request)).expect("send candidate");
    assert!(
        pause.wait_reached(WAIT),
        "registration point was not reached"
    );
    let mut changed_bindings = standard_graph_bindings();
    changed_bindings.cards[0].binding_generation = id("5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d5d");
    binding_deployment.write_graph_bindings(&changed_bindings);
    pause.release();
    match read_authority_message(fd_of(&connection), WAIT) {
        AuthorityReply::Error(error) => assert_eq!(error.code, ErrorCode::Conflict),
        other => panic!("expected conflict after binding change, got {other:?}"),
    }
    assert!(binding_deployment
        .recorder
        .events()
        .iter()
        .all(|event| !matches!(
            event,
            ObservedEvent::AuthorityCatalogRegistered(_) | ObservedEvent::CatalogPublished(_)
        )));
    assert!(!binding_deployment.catalog_path.exists());

    let grant_deployment = deployment("graph-registration-pause-grant");
    let pause = grant_deployment.pause_next_registration();
    let connection = grant_deployment.connect_authority();
    let request = CandidateRequest {
        id: id("31313131313131313131313131313131"),
        candidate: standard_candidate(1),
    };
    send_packet(fd_of(&connection), &encode_candidate(&request)).expect("send candidate");
    assert!(
        pause.wait_reached(WAIT),
        "registration point was not reached"
    );
    let mut grants = standard_device_grants();
    grants.grants[0].inputs[0].capability = InputCapability::NonMicrophoneCapture;
    grants.grants[0].inputs[0].source = Nullable(None);
    grant_deployment.write_device_grants(&grants);
    pause.release();
    match read_authority_message(fd_of(&connection), WAIT) {
        AuthorityReply::Error(error) => assert_eq!(error.code, ErrorCode::Conflict),
        other => panic!("expected conflict after grant fact change, got {other:?}"),
    }
    assert!(grant_deployment
        .recorder
        .events()
        .iter()
        .all(|event| !matches!(
            event,
            ObservedEvent::AuthorityCatalogRegistered(_) | ObservedEvent::CatalogPublished(_)
        )));
    assert!(!grant_deployment.catalog_path.exists());
}

#[test]
fn line_input_renewal_renews_downstream_software_ref_and_conflicts_with_old_ref() {
    let deployment = deployment("graph-software-line");
    deployment.write_device_grants(&two_card_grants());
    write_and_await_bindings(&deployment, &two_card_bindings());
    let mut candidate = two_card_candidate(1);
    candidate.software_endpoints[0].upstream_inputs = vec![CandidateUpstreamInput {
        actual_input: id(INPUT_LINE_HEX),
        source: Nullable(None),
    }];
    let first = deployment
        .submit_candidate(&candidate)
        .expect("line-fed software endpoint accepted");
    let line_software_before = first
        .endpoints
        .iter()
        .find(|endpoint| endpoint.graph_endpoint == graph_key(SW1_GRAPH_INSTANCE))
        .expect("line software endpoint");
    assert!(line_software_before.upstream_microphones.is_empty());
    let unrelated_before = first
        .endpoints
        .iter()
        .find(|endpoint| endpoint.graph_endpoint == graph_key(SW2_GRAPH_INSTANCE))
        .expect("unrelated software endpoint")
        .endpoint_ref
        .clone();

    let mut changed = two_card_bindings();
    changed.inputs[1].binding_generation = id("7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e");
    write_and_await_bindings(&deployment, &changed);

    let mut old_ref = candidate.clone();
    old_ref.graph_revision = 2;
    assert_eq!(
        deployment
            .submit_candidate(&old_ref)
            .expect_err("old software Ref after line input renewal")
            .code,
        ErrorCode::Conflict
    );
    let mut renewed = candidate.clone();
    renewed.graph_revision = 2;
    renewed.software_endpoints[0].endpoint_ref.generation = id("7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f");
    let second = deployment
        .submit_candidate(&renewed)
        .expect("new software Ref after line input renewal");
    let line_software_after = second
        .endpoints
        .iter()
        .find(|endpoint| endpoint.graph_endpoint == graph_key(SW1_GRAPH_INSTANCE))
        .expect("line software endpoint after renewal");
    assert_eq!(
        line_software_after.endpoint_ref.id,
        line_software_before.endpoint_ref.id
    );
    assert_ne!(
        line_software_after.endpoint_ref.generation,
        line_software_before.endpoint_ref.generation
    );
    assert!(line_software_after.upstream_microphones.is_empty());
    let unrelated_after = second
        .endpoints
        .iter()
        .find(|endpoint| endpoint.graph_endpoint == graph_key(SW2_GRAPH_INSTANCE))
        .expect("unrelated software endpoint")
        .endpoint_ref
        .clone();
    assert_eq!(
        unrelated_after, unrelated_before,
        "an unrelated software source keeps its Ref"
    );
}

#[test]
fn registrar_instance_change_withdraws_the_catalog_and_stale_file_loses_proof() {
    let deployment = deployment("graph-registrar-change");
    let snapshot = deployment
        .submit_candidate(&standard_candidate(1))
        .expect("accepted");
    deployment.await_publisher_catalog(snapshot.revision);

    deployment.manager.set_active(
        REGISTRAR_UNIT,
        "4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a",
        std::process::id(),
    );
    await_catalog_withdrawn(&deployment, AuthorityClose::RegistrarInstanceChanged);
    assert!(
        !deployment.catalog_path.exists(),
        "registrar instance change must withdraw the old catalog receipt"
    );
    assert_eq!(
        deployment
            .submit_candidate(&standard_candidate(2))
            .expect_err("old registrar generation")
            .code,
        ErrorCode::AuthorityUnavailable
    );

    let mut renewed = standard_graph_bindings();
    renewed.registrar_generation = id("4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a");
    renewed.cards[0].binding_generation = id("4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b");
    renewed.inputs[0].binding_generation = id("4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b");
    renewed.inputs[1].binding_generation = id("4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b");
    renewed.inputs[2].binding_generation = id("4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b");
    write_and_await_bindings(&deployment, &renewed);
    let mut renewed_candidate = standard_candidate(2);
    renewed_candidate.software_endpoints[0]
        .endpoint_ref
        .generation = id("8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b");
    renewed_candidate.software_endpoints[1]
        .endpoint_ref
        .generation = id("8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c8c");
    let snapshot2 = deployment
        .submit_candidate(&renewed_candidate)
        .expect("renewed registrar generation");
    assert_eq!(snapshot2.revision, 2);
}

#[test]
fn missing_or_symlinked_graph_bindings_leave_capture_closed() {
    let deployment = deployment("graph-loss");
    let snapshot = deployment
        .submit_candidate(&standard_candidate(1))
        .expect("accepted");
    deployment.await_publisher_catalog(snapshot.revision);

    fs::remove_file(&deployment.graph_bindings_path).expect("remove bindings");
    await_catalog_withdrawn(&deployment, AuthorityClose::GraphBindingsUnavailable);
    assert!(!deployment.catalog_path.exists());
    assert_eq!(
        deployment
            .submit_candidate(&standard_candidate(2))
            .expect_err("missing binding input")
            .code,
        ErrorCode::AuthorityUnavailable
    );

    let link_target = deployment.dir.join("real-bindings.json");
    write_protected_graph_bindings(&link_target, current_uid(), &standard_graph_bindings())
        .expect("write target");
    std::os::unix::fs::symlink(&link_target, &deployment.graph_bindings_path).expect("symlink");
    assert_eq!(
        deployment
            .submit_candidate(&standard_candidate(3))
            .expect_err("symlinked binding input")
            .code,
        ErrorCode::AuthorityUnavailable
    );
    fs::remove_file(&deployment.graph_bindings_path).expect("remove symlink");

    let restored = standard_graph_bindings();
    write_and_await_bindings(&deployment, &restored);
    let mut recovered_candidate = standard_candidate(4);
    recovered_candidate.software_endpoints[0]
        .endpoint_ref
        .generation = id("9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b9b");
    recovered_candidate.software_endpoints[1]
        .endpoint_ref
        .generation = id("9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c");
    let recovered = deployment
        .submit_candidate(&recovered_candidate)
        .expect("recovered binding input");
    assert_eq!(recovered.revision, 2);
}

#[test]
fn candidate_unknown_fields_cannot_smuggle_device_instance() {
    let deployment = deployment("graph-candidate-strict");
    let mut value = serde_json::to_value(standard_candidate(1)).expect("json");
    value["cards"][0]["device_instance"] = serde_json::json!(DEVICE_INSTANCE_HEX);
    let mut message = serde_json::json!({
        "v": 2,
        "op": "candidate",
        "id": id("20202020202020202020202020202020").to_hex(),
    });
    for (key, item) in value.as_object().expect("object") {
        message[key] = item.clone();
    }
    let connection = deployment.connect_authority();
    luwe_audio_mic_gate::socket::send_packet(
        std::os::fd::AsRawFd::as_raw_fd(&connection),
        &serde_json::to_vec(&message).expect("json"),
    )
    .expect("send");
    match read_authority_message(std::os::fd::AsRawFd::as_raw_fd(&connection), WAIT) {
        AuthorityReply::Error(error) => assert_eq!(error.code, ErrorCode::InvalidArgument),
        other => panic!("expected invalid_argument, got {other:?}"),
    }
}

#[test]
fn graph_key_renewal_issues_new_refs_instead_of_inheriting_old_ones() {
    let deployment = deployment("graph-key-renewal");
    let first = deployment
        .submit_candidate(&standard_candidate(1))
        .expect("accepted");
    let mut renewed = standard_candidate(2);
    renewed.hardware_endpoints[0].graph_endpoint = graph_key("77a1b2c3d4e5f60718293a4b5c6d7e8f");
    renewed.software_endpoints[0].endpoint_ref.generation = id("5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e");
    let second = deployment
        .submit_candidate(&renewed)
        .expect("renewed graph key accepted");
    assert_ne!(
        first.endpoints[0].endpoint_ref.id,
        second.endpoints[0].endpoint_ref.id
    );
    assert_ne!(
        first.endpoints[0].endpoint_ref.generation,
        second.endpoints[0].endpoint_ref.generation
    );
}

fn line_fed_single_card_candidate(graph_revision: u64, software_generation: &str) -> Candidate {
    let card = graph_key(CARD_GRAPH_INSTANCE);
    Candidate {
        group_generation: id(GROUP_HEX),
        graph_revision,
        cards: vec![CandidateCard {
            graph_card: card.clone(),
            grant: id(GRANT_HEX),
        }],
        hardware_endpoints: vec![CandidateHardwareEndpoint {
            graph_endpoint: graph_key(LINE_GRAPH_INSTANCE),
            graph_card: card,
            actual_input: id(INPUT_LINE_HEX),
        }],
        software_endpoints: vec![CandidateSoftwareEndpoint {
            graph_endpoint: graph_key(SW1_GRAPH_INSTANCE),
            endpoint_ref: Reference::capture_endpoint(id(SW1_REF_ID), id(software_generation)),
            upstream_inputs: vec![CandidateUpstreamInput {
                actual_input: id(INPUT_LINE_HEX),
                source: Nullable(None),
            }],
        }],
    }
}

#[test]
fn full_card_loss_keeps_an_unrelated_self_generated_software_source_readable() {
    let deployment = deployment("graph-self-source");
    let first = deployment
        .submit_candidate(&standard_candidate(1))
        .expect("accepted");
    deployment.await_publisher_catalog(first.revision);
    let self_generated = first
        .endpoints
        .iter()
        .find(|endpoint| endpoint.graph_endpoint == graph_key(SW2_GRAPH_INSTANCE))
        .expect("self-generated software endpoint")
        .endpoint_ref
        .clone();

    let mut empty = standard_graph_bindings();
    empty.cards.clear();
    empty.inputs.clear();
    write_and_await_bindings(&deployment, &empty);
    let reduced = deployment.await_publisher_catalog(first.revision + 1);
    assert!(reduced.cards.is_empty());
    let surviving = reduced
        .endpoints
        .iter()
        .find(|endpoint| endpoint.graph_endpoint == graph_key(SW2_GRAPH_INSTANCE))
        .expect("self-generated software endpoint survives the last card loss");
    assert_eq!(surviving.endpoint_ref, self_generated);
    assert!(!deployment
        .recorder
        .events()
        .iter()
        .any(|event| matches!(event, ObservedEvent::AuthorityCatalogWithdrawn(_))));
}

#[test]
fn full_evidence_loss_retires_the_software_generation_until_a_fresh_ref() {
    let deployment = deployment("graph-software-loss");
    let first = deployment
        .submit_candidate(&line_fed_single_card_candidate(1, SW1_REF_GENERATION))
        .expect("line-fed software endpoint accepted");
    deployment.await_publisher_catalog(first.revision);
    let software_before = first
        .endpoints
        .iter()
        .find(|endpoint| endpoint.graph_endpoint == graph_key(SW1_GRAPH_INSTANCE))
        .expect("software endpoint")
        .endpoint_ref
        .clone();

    let mut empty = standard_graph_bindings();
    empty.cards.clear();
    empty.inputs.clear();
    write_and_await_bindings(&deployment, &empty);
    await_catalog_withdrawn(&deployment, AuthorityClose::GraphBindingsChanged);
    assert!(!deployment.catalog_path.exists());

    // Restore fresh card/input proof so the only conflict is the withdrawn
    // software generation.
    let mut restored = standard_graph_bindings();
    restored.cards[0].binding_generation = id("6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c");
    restored.inputs[0].binding_generation = id("6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c");
    restored.inputs[1].binding_generation = id("6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c");
    restored.inputs[2].binding_generation = id("6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c6c");
    write_and_await_bindings(&deployment, &restored);

    let old_ref = line_fed_single_card_candidate(2, SW1_REF_GENERATION);
    assert_eq!(
        deployment
            .submit_candidate(&old_ref)
            .expect_err("the withdrawn software generation must not be re-accepted")
            .code,
        ErrorCode::Conflict
    );
    let renewed = line_fed_single_card_candidate(2, "f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0");
    let second = deployment
        .submit_candidate(&renewed)
        .expect("a fresh software generation re-registers");
    assert_eq!(second.revision, 2);
    let software_after = second
        .endpoints
        .iter()
        .find(|endpoint| endpoint.graph_endpoint == graph_key(SW1_GRAPH_INSTANCE))
        .expect("re-registered software endpoint");
    assert_eq!(software_after.endpoint_ref.id, software_before.id);
    assert_ne!(
        software_after.endpoint_ref.generation,
        software_before.generation
    );
}

#[test]
fn a_withdrawal_between_the_final_readback_and_commit_is_not_published() {
    let deployment = deployment("graph-commit-window");
    let pause = deployment.pause_next_registration_commit();
    let connection = deployment.connect_authority();
    let request = CandidateRequest {
        id: id("40404040404040404040404040404040"),
        candidate: standard_candidate(1),
    };
    send_packet(fd_of(&connection), &encode_candidate(&request)).expect("send candidate");
    assert!(
        pause.wait_reached(WAIT),
        "the registration commit window was not reached"
    );
    // Remove the protected binding record after the authority's readback and
    // before it commits. The authority must reject the candidate instead of
    // writing or publishing the invalidated snapshot.
    fs::remove_file(&deployment.graph_bindings_path).expect("remove protected record");
    pause.release();
    match read_authority_message(fd_of(&connection), WAIT) {
        AuthorityReply::Error(error) => assert_eq!(error.code, ErrorCode::AuthorityUnavailable),
        other => panic!("expected the binding readback to reject the commit, got {other:?}"),
    }
    assert!(deployment.recorder.events().iter().all(|event| !matches!(
        event,
        ObservedEvent::AuthorityCatalogRegistered(_) | ObservedEvent::CatalogPublished(_)
    )));
    assert!(!deployment.catalog_path.exists());
}

#[test]
fn a_legal_registrar_withdrawal_is_ordered_after_the_registration_commit() {
    let deployment = deployment("graph-commit-ordering");
    let pause = deployment.pause_next_registration_commit();
    let connection = deployment.connect_authority();
    let request = CandidateRequest {
        id: id("41414141414141414141414141414141"),
        candidate: standard_candidate(1),
    };
    send_packet(fd_of(&connection), &encode_candidate(&request)).expect("send candidate");
    assert!(
        pause.wait_reached(WAIT),
        "the registration commit window was not reached"
    );

    // A registrar withdrawal uses the exclusive lock on the protected
    // directory. While the authority holds the shared lock across its commit,
    // the withdrawal cannot complete first.
    let removed = Arc::new(AtomicBool::new(false));
    let removed_clone = removed.clone();
    let path = deployment.graph_bindings_path.clone();
    let removal = std::thread::spawn(move || {
        let result = remove_protected_graph_bindings(&path, current_uid());
        removed_clone.store(true, Ordering::SeqCst);
        result
    });
    std::thread::sleep(Duration::from_millis(150));
    assert!(
        !removed.load(Ordering::SeqCst),
        "a registrar withdrawal must wait for the authority's commit ordering"
    );
    pause.release();

    let reply = match read_authority_message(fd_of(&connection), WAIT) {
        AuthorityReply::Snapshot(snapshot) => snapshot,
        other => panic!("expected the committed snapshot, got {other:?}"),
    };
    assert!(removal_or_wait(removal, &removed));
    assert_eq!(reply.revision, 1);
    assert!(deployment
        .recorder
        .events()
        .iter()
        .any(|event| matches!(event, ObservedEvent::AuthorityCatalogRegistered(_))));
    await_catalog_withdrawn(&deployment, AuthorityClose::GraphBindingsUnavailable);
    assert!(!deployment.catalog_path.exists());
}

#[test]
fn a_legal_grant_withdrawal_before_commit_is_not_published() {
    let deployment = deployment("graph-grant-withdrawal");
    let pause = deployment.pause_next_registration();
    let connection = deployment.connect_authority();
    let request = CandidateRequest {
        id: id("42424242424242424242424242424242"),
        candidate: standard_candidate(1),
    };
    send_packet(fd_of(&connection), &encode_candidate(&request)).expect("send candidate");
    assert!(
        pause.wait_reached(WAIT),
        "the registration point was not reached"
    );
    // A legal M-R1 withdrawal replaces the protected grants under the
    // exclusive directory lock before the authority commits.
    deployment.remove_device_grants();
    pause.release();
    match read_authority_message(fd_of(&connection), WAIT) {
        AuthorityReply::Error(error) => assert_eq!(error.code, ErrorCode::AuthorityUnavailable),
        other => panic!("expected the grant withdrawal to reject the commit, got {other:?}"),
    }
    assert!(deployment.recorder.events().iter().all(|event| !matches!(
        event,
        ObservedEvent::AuthorityCatalogRegistered(_) | ObservedEvent::CatalogPublished(_)
    )));
    assert!(!deployment.catalog_path.exists());
}

#[test]
fn a_legal_grant_withdrawal_is_ordered_after_the_registration_commit() {
    let deployment = deployment("graph-grant-commit-ordering");
    let pause = deployment.pause_next_registration_commit();
    let connection = deployment.connect_authority();
    let request = CandidateRequest {
        id: id("43434343434343434343434343434343"),
        candidate: standard_candidate(1),
    };
    send_packet(fd_of(&connection), &encode_candidate(&request)).expect("send candidate");
    assert!(
        pause.wait_reached(WAIT),
        "the registration commit window was not reached"
    );

    let removed = Arc::new(AtomicBool::new(false));
    let removed_clone = removed.clone();
    let path = deployment.device_grants_path.clone();
    let removal = std::thread::spawn(move || {
        let result = remove_protected_device_grants(&path, current_uid());
        removed_clone.store(true, Ordering::SeqCst);
        result
    });
    std::thread::sleep(Duration::from_secs(1));
    let blocked = !removed.load(Ordering::SeqCst);
    pause.release();
    assert!(
        blocked,
        "a legal grant withdrawal must wait for the authority's commit ordering"
    );

    let reply = match read_authority_message(fd_of(&connection), WAIT) {
        AuthorityReply::Snapshot(snapshot) => snapshot,
        other => panic!("expected the committed snapshot, got {other:?}"),
    };
    assert!(removal_or_wait(removal, &removed));
    assert_eq!(reply.revision, 1);
    assert!(deployment
        .recorder
        .events()
        .iter()
        .any(|event| matches!(event, ObservedEvent::AuthorityCatalogRegistered(_))));
    await_catalog_withdrawn(&deployment, AuthorityClose::DeviceGrantsUnavailable);
    assert!(!deployment.catalog_path.exists());
}

fn removal_or_wait(
    removal: std::thread::JoinHandle<Result<(), luwe_audio_mic_gate::config::ConfigError>>,
    removed: &AtomicBool,
) -> bool {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if removed.load(Ordering::SeqCst) {
            removal
                .join()
                .expect("removal thread panicked")
                .expect("removal succeeded");
            return true;
        }
        assert!(
            Instant::now() < deadline,
            "registrar withdrawal did not complete"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}
