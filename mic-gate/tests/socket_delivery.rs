mod common;

use std::time::{Duration, Instant};

use common::*;
use luwe_audio_mic_gate::catalog::{
    Candidate, CandidateCard, CandidateHardwareEndpoint, CatalogSnapshot,
};
use luwe_audio_mic_gate::clock::{BoottimeClock, MonotonicClock};
use luwe_audio_mic_gate::config::{GateSpec, SourceGates};
use luwe_audio_mic_gate::device_grants::{
    DeviceGrant, DeviceGrantRecord, DeviceInput, InputCapability,
};
use luwe_audio_mic_gate::exchange::ErrorCode;
use luwe_audio_mic_gate::gate::GateObservation;
use luwe_audio_mic_gate::ids::{OpaqueId, Reference};
use luwe_audio_mic_gate::protocol::{encode_watch, GateState, ParsedWatch};
use luwe_audio_mic_gate::server::ConnectionClose;
use luwe_audio_mic_gate::socket::send_packet;
use luwe_audio_mic_gate::strict_json::Nullable;

const LONG_AGE_NS: u64 = 2_000_000_000;
const FAST_REFRESH_NS: u64 = 40_000_000;

fn standard_sources() -> Vec<SourceGates> {
    vec![
        source_gates(SOURCE_HEX, vec![sysfs_gate("a")]),
        source_gates(OTHER_SOURCE_HEX, vec![sysfs_gate("b")]),
    ]
}

fn deployment(label: &str) -> TestDeployment {
    TestDeployment::new(
        label,
        standard_sources(),
        standard_device_grants(),
        LONG_AGE_NS,
        FAST_REFRESH_NS,
    )
}

fn publish_and_wait(deployment: &TestDeployment) -> CatalogSnapshot {
    let snapshot = deployment.publish_standard_catalog();
    let publisher_snapshot = deployment.await_publisher_catalog(snapshot.revision);
    assert_eq!(publisher_snapshot, snapshot);
    snapshot
}

fn random_opaque() -> OpaqueId {
    OpaqueId::from_bytes([0x5a; 16])
}

#[test]
fn subscription_publishes_initial_readback_then_refreshes_and_tracks_changes() {
    let deployment = deployment("basic");
    let snapshot = publish_and_wait(&deployment);
    let watch = hardware_microphone_watch(&snapshot, SOURCE_HEX);
    let gate_spec = sysfs_gate("a");
    let connection = deployment.connect();
    let before_watch = BoottimeClock.now_ns().expect("boottime");
    send_watch(fd_of(&connection), &watch);

    let first = read_state(fd_of(&connection), WAIT);
    assert_eq!(first.sequence, 1);
    assert_eq!(first.state, GateState::Open);
    assert_eq!(first.card, watch.card);
    assert_eq!(first.endpoint, watch.endpoint);
    assert_eq!(first.source, watch.source);
    assert_eq!(
        first.publisher_generation.to_hex(),
        PUBLISHER_GENERATION_HEX
    );
    assert!(first.observed_at_ns >= before_watch);
    assert!(first.observed_at_ns <= BoottimeClock.now_ns().expect("boottime"));

    let second = read_state(fd_of(&connection), WAIT);
    assert_eq!(second.sequence, 2);
    assert_eq!(second.state, GateState::Open);
    assert!(second.observed_at_ns >= first.observed_at_ns);
    assert!(
        deployment.gate.read_count() >= 2,
        "refresh must re-read the gate instead of re-timestamping a cached value"
    );

    deployment.gate.set(&gate_spec, GateObservation::Blocked);
    let blocked = loop {
        let state = read_state(fd_of(&connection), WAIT);
        if state.state == GateState::Blocked {
            break state;
        }
    };
    assert_eq!(blocked.state, GateState::Blocked);

    deployment.gate.set(&gate_spec, GateObservation::Open);
    let reopened = loop {
        let state = read_state(fd_of(&connection), WAIT);
        if state.state == GateState::Open {
            break state;
        }
    };
    assert_eq!(reopened.state, GateState::Open);
}

#[test]
fn sequence_restarts_at_one_for_each_new_connection() {
    let deployment = deployment("restart-seq");
    let snapshot = publish_and_wait(&deployment);
    let watch = hardware_microphone_watch(&snapshot, SOURCE_HEX);
    let first_connection = deployment.connect();
    send_watch(fd_of(&first_connection), &watch);
    let first = read_state(fd_of(&first_connection), WAIT);
    assert_eq!(first.sequence, 1);
    let second = read_state(fd_of(&first_connection), WAIT);
    assert_eq!(second.sequence, 2);
    drop(first_connection);

    let second_connection = deployment.connect();
    send_watch(fd_of(&second_connection), &watch);
    let restarted = read_state(fd_of(&second_connection), WAIT);
    assert_eq!(restarted.sequence, 1);
}

#[test]
fn unmatched_targets_close_without_publishing_evidence() {
    let deployment = deployment("unmatched");
    let snapshot = publish_and_wait(&deployment);
    let base = hardware_microphone_watch(&snapshot, SOURCE_HEX);

    let mut wrong_endpoint_generation = base.clone();
    wrong_endpoint_generation.endpoint.generation = random_opaque();
    let mut wrong_card_generation = base.clone();
    wrong_card_generation.card.generation = random_opaque();
    let mut wrong_source = base.clone();
    wrong_source.source = random_opaque();
    let mut unknown_endpoint = base.clone();
    unknown_endpoint.endpoint = Reference::capture_endpoint(random_opaque(), random_opaque());
    for watch in [
        wrong_endpoint_generation,
        wrong_card_generation,
        wrong_source,
        unknown_endpoint,
    ] {
        let connection = deployment.connect();
        send_watch(fd_of(&connection), &watch);
        drain_until_closed_without_packet(fd_of(&connection), WAIT);
    }
}

#[test]
fn non_128_bit_references_never_obtain_evidence() {
    let deployment = deployment("refs");
    let snapshot = publish_and_wait(&deployment);
    let watch = hardware_microphone_watch(&snapshot, SOURCE_HEX);
    let valid: serde_json::Value =
        serde_json::from_slice(&encode_watch(&watch)).expect("watch json");
    let mut legacy_card = valid.clone();
    legacy_card["card"]["id"] = serde_json::Value::String("card-58".into());
    let mut legacy_generation = valid.clone();
    legacy_generation["endpoint"]["generation"] = serde_json::Value::String("pw-62-5-p1".into());
    let mut uppercase = valid;
    uppercase["card"]["id"] = serde_json::Value::String("A".repeat(32));
    for value in [legacy_card, legacy_generation, uppercase] {
        let connection = deployment.connect();
        send_packet(
            fd_of(&connection),
            &serde_json::to_vec(&value).expect("json"),
        )
        .expect("send watch");
        drain_until_closed_without_packet(fd_of(&connection), WAIT);
    }
}

#[test]
fn empty_source_wiring_or_empty_catalog_close_every_watch_fail_closed() {
    let no_wiring = TestDeployment::new(
        "unwired",
        Vec::new(),
        standard_device_grants(),
        LONG_AGE_NS,
        FAST_REFRESH_NS,
    );
    let snapshot = publish_and_wait(&no_wiring);
    let connection = no_wiring.connect();
    send_watch(
        fd_of(&connection),
        &hardware_microphone_watch(&snapshot, SOURCE_HEX),
    );
    drain_until_closed_without_packet(fd_of(&connection), WAIT);

    let no_catalog = TestDeployment::new(
        "empty-catalog",
        standard_sources(),
        standard_device_grants(),
        LONG_AGE_NS,
        FAST_REFRESH_NS,
    );
    let empty = Candidate {
        group_generation: id(GROUP_HEX),
        graph_revision: 1,
        cards: Vec::new(),
        hardware_endpoints: Vec::new(),
        software_endpoints: Vec::new(),
    };
    let empty_snapshot = no_catalog.submit_candidate(&empty).expect("empty catalog");
    no_catalog.await_publisher_catalog(empty_snapshot.revision);
    let connection = no_catalog.connect();
    let arbitrary = ParsedWatch {
        card: Reference::audio_card(random_opaque(), random_opaque()),
        endpoint: Reference::capture_endpoint(random_opaque(), random_opaque()),
        source: random_opaque(),
    };
    send_watch(fd_of(&connection), &arbitrary);
    drain_until_closed_without_packet(fd_of(&connection), WAIT);
}

#[test]
fn unwired_none_gate_publishes_only_unknown_and_never_claims_open() {
    let sources = vec![source_gates(SOURCE_HEX, vec![GateSpec::None])];
    let deployment = TestDeployment::new(
        "none-gate",
        sources,
        standard_device_grants(),
        LONG_AGE_NS,
        FAST_REFRESH_NS,
    );
    let snapshot = publish_and_wait(&deployment);
    let watch = hardware_microphone_watch(&snapshot, SOURCE_HEX);
    let connection = deployment.connect();
    send_watch(fd_of(&connection), &watch);
    let first = read_state(fd_of(&connection), WAIT);
    assert_eq!(first.sequence, 1);
    assert_eq!(first.state, GateState::Unknown);
    for expected in 2..=5 {
        let next = read_state(fd_of(&connection), WAIT);
        assert_eq!(next.sequence, expected);
        assert_eq!(next.state, GateState::Unknown);
    }
}

#[test]
fn multiple_gates_aggregate_blocked_unknown_and_open() {
    let sources = vec![source_gates(
        SOURCE_HEX,
        vec![sysfs_gate("a"), sysfs_gate("b")],
    )];
    let deployment = TestDeployment::new(
        "aggregate",
        sources,
        standard_device_grants(),
        LONG_AGE_NS,
        FAST_REFRESH_NS,
    );
    let snapshot = publish_and_wait(&deployment);
    let watch = hardware_microphone_watch(&snapshot, SOURCE_HEX);
    let gate_a = sysfs_gate("a");
    let gate_b = sysfs_gate("b");
    let connection = deployment.connect();
    send_watch(fd_of(&connection), &watch);
    assert_eq!(read_state(fd_of(&connection), WAIT).state, GateState::Open);

    deployment.gate.set(&gate_b, GateObservation::Blocked);
    assert_eq!(
        wait_for_state(fd_of(&connection), GateState::Blocked),
        GateState::Blocked
    );

    deployment.gate.set(&gate_b, GateObservation::Open);
    deployment.gate.set(&gate_a, GateObservation::Unreadable);
    assert_eq!(
        wait_for_state(fd_of(&connection), GateState::Unknown),
        GateState::Unknown
    );

    deployment.gate.set(&gate_a, GateObservation::Open);
    assert_eq!(
        wait_for_state(fd_of(&connection), GateState::Open),
        GateState::Open
    );
}

#[test]
fn endpoints_on_the_same_card_follow_their_own_physical_gates() {
    let deployment = deployment("same-card");
    let snapshot = publish_and_wait(&deployment);
    let first_watch = hardware_microphone_watch(&snapshot, SOURCE_HEX);
    let second_watch = hardware_microphone_watch(&snapshot, OTHER_SOURCE_HEX);
    assert_eq!(first_watch.card, second_watch.card);
    assert_ne!(first_watch.endpoint, second_watch.endpoint);
    deployment
        .gate
        .set(&sysfs_gate("a"), GateObservation::Blocked);
    let first_connection = deployment.connect();
    let second_connection = deployment.connect();
    send_watch(fd_of(&first_connection), &first_watch);
    send_watch(fd_of(&second_connection), &second_watch);
    let first = read_state(fd_of(&first_connection), WAIT);
    let second = read_state(fd_of(&second_connection), WAIT);
    assert_eq!(first.endpoint, first_watch.endpoint);
    assert_eq!(first.state, GateState::Blocked);
    assert_eq!(second.endpoint, second_watch.endpoint);
    assert_eq!(second.state, GateState::Open);
}

#[test]
fn one_physical_switch_publishes_for_every_covered_endpoint() {
    let grants = DeviceGrantRecord {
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
                    source: Nullable(Some(id(SOURCE_HEX))),
                },
            ],
        }],
    };
    let candidate = Candidate {
        group_generation: id(GROUP_HEX),
        graph_revision: 1,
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
        ],
        software_endpoints: Vec::new(),
    };
    let deployment = TestDeployment::new(
        "shared-switch",
        vec![source_gates(SOURCE_HEX, vec![sysfs_gate("shared")])],
        grants,
        LONG_AGE_NS,
        FAST_REFRESH_NS,
    );
    let snapshot = deployment.submit_candidate(&candidate).expect("candidate");
    deployment.await_publisher_catalog(snapshot.revision);
    let first_watch = watch_from_endpoint(&snapshot, &snapshot.endpoints[0].endpoint_ref);
    let second_watch = watch_from_endpoint(&snapshot, &snapshot.endpoints[1].endpoint_ref);
    let first_connection = deployment.connect();
    let second_connection = deployment.connect();
    send_watch(fd_of(&first_connection), &first_watch);
    send_watch(fd_of(&second_connection), &second_watch);
    assert_eq!(
        read_state(fd_of(&first_connection), WAIT).state,
        GateState::Open
    );
    assert_eq!(
        read_state(fd_of(&second_connection), WAIT).state,
        GateState::Open
    );

    deployment
        .gate
        .set(&sysfs_gate("shared"), GateObservation::Blocked);
    assert_eq!(
        wait_for_state(fd_of(&first_connection), GateState::Blocked),
        GateState::Blocked
    );
    assert_eq!(
        wait_for_state(fd_of(&second_connection), GateState::Blocked),
        GateState::Blocked
    );
}

#[test]
fn malformed_watch_attached_fd_and_second_packet_close_without_evidence_or_leaks() {
    let deployment = deployment("malformed");
    let snapshot = publish_and_wait(&deployment);
    let watch = hardware_microphone_watch(&snapshot, SOURCE_HEX);

    let bad_json = deployment.connect();
    send_packet(fd_of(&bad_json), b"{\"v\":1,\"op\":\"watch\"}").expect("send malformed");
    drain_until_closed_without_packet(fd_of(&bad_json), WAIT);

    let wrong_op = deployment.connect();
    send_packet(
        fd_of(&wrong_op),
        b"{\"v\":1,\"op\":\"open\",\"card\":{},\"endpoint\":{},\"source\":\"00112233445566778899aabbccddeeff\"}",
    )
    .expect("send wrong op");
    drain_until_closed_without_packet(fd_of(&wrong_op), WAIT);

    let pipe = create_pipe();
    let inode = pipe_inode(pipe[0]);
    let baseline = open_descriptors_for_pipe(inode);
    assert_eq!(baseline, 2);
    let with_fd = deployment.connect();
    raw_send_fd(fd_of(&with_fd), &encode_watch(&watch), Some(pipe[0]));
    drain_until_closed_without_packet(fd_of(&with_fd), WAIT);
    assert_eq!(
        open_descriptors_for_pipe(inode),
        baseline,
        "publisher retained a descriptor delivered by a rejected packet"
    );
    close_raw(pipe[0]);
    close_raw(pipe[1]);

    let second_packet = deployment.connect();
    send_watch(fd_of(&second_packet), &watch);
    let _ = read_state(fd_of(&second_packet), WAIT);
    send_watch(fd_of(&second_packet), &watch);
    drain_until_closed(fd_of(&second_packet), WAIT);
}

#[test]
fn device_grant_revocation_stops_old_evidence_and_requires_a_new_candidate() {
    let deployment = deployment("grant-revoked");
    let snapshot = publish_and_wait(&deployment);
    let watch = hardware_microphone_watch(&snapshot, SOURCE_HEX);
    let connection = deployment.connect();
    send_watch(fd_of(&connection), &watch);
    let first = read_state(fd_of(&connection), WAIT);
    assert_eq!(first.state, GateState::Open);
    let second = read_state(fd_of(&connection), WAIT);
    assert_eq!(second.state, GateState::Open);

    deployment.write_device_grants(&DeviceGrantRecord {
        v: 1,
        grants: Vec::new(),
    });
    drain_until_closed(fd_of(&connection), WAIT);
    let close_event = deployment
        .recorder
        .wait_for(
            |event| {
                matches!(
                    event,
                    ObservedEvent::Closed {
                        reason: ConnectionClose::CatalogUnavailable
                            | ConnectionClose::CatalogInvalid,
                        ..
                    }
                )
            },
            WAIT,
        )
        .expect("catalog withdrawal closes the gate subscription");
    let _ = close_event;
    let events = deployment.recorder.events();
    let close_index = events
        .iter()
        .position(|event| {
            matches!(
                event,
                ObservedEvent::Closed {
                    reason: ConnectionClose::CatalogUnavailable | ConnectionClose::CatalogInvalid,
                    ..
                }
            )
        })
        .expect("close event");
    std::thread::sleep(Duration::from_millis(150));
    assert!(
        deployment.recorder.events()[close_index + 1..]
            .iter()
            .all(|event| !matches!(event, ObservedEvent::Published { .. })),
        "publisher refreshed old evidence after the current catalog was withdrawn"
    );

    let stale_connection = deployment.connect();
    send_watch(fd_of(&stale_connection), &watch);
    drain_until_closed_without_packet(fd_of(&stale_connection), WAIT);

    deployment.write_device_grants(&standard_device_grants());
    assert_eq!(
        deployment
            .submit_candidate(&standard_candidate(1))
            .expect_err("withdrawn graph revision cannot re-register at the same revision")
            .code,
        ErrorCode::Conflict
    );
    let mut renewed = standard_candidate(2);
    renewed.software_endpoints[0].endpoint_ref.generation = id("8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a");
    renewed.software_endpoints[1].endpoint_ref.generation = id("8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b");
    let next_snapshot = deployment
        .submit_candidate(&renewed)
        .expect("new candidate at a higher revision after grants return");
    assert_eq!(next_snapshot.revision, 2);
    assert_ne!(
        next_snapshot.endpoints[0].endpoint_ref,
        snapshot.endpoints[0].endpoint_ref
    );
    deployment.await_publisher_catalog(next_snapshot.revision);
    let current_watch = hardware_microphone_watch(&next_snapshot, SOURCE_HEX);
    let current_connection = deployment.connect();
    send_watch(fd_of(&current_connection), &current_watch);
    let current = read_state(fd_of(&current_connection), WAIT);
    assert_eq!(current.sequence, 1);
    assert_eq!(current.state, GateState::Open);
    assert_eq!(current.endpoint, current_watch.endpoint);
}

#[test]
fn missing_or_invalid_catalog_copy_closes_evidence_until_it_returns() {
    let deployment = deployment("copy-missing");
    let snapshot = publish_and_wait(&deployment);
    let watch = hardware_microphone_watch(&snapshot, SOURCE_HEX);
    let connection = deployment.connect();
    send_watch(fd_of(&connection), &watch);
    let _ = read_state(fd_of(&connection), WAIT);

    std::fs::remove_file(&deployment.catalog_path).expect("remove catalog copy");
    drain_until_closed(fd_of(&connection), WAIT);
    assert!(deployment
        .recorder
        .wait_for(
            |event| matches!(
                event,
                ObservedEvent::Closed {
                    reason: ConnectionClose::CatalogInvalid,
                    ..
                }
            ),
            WAIT
        )
        .is_some());

    let unwired_connection = deployment.connect();
    send_watch(fd_of(&unwired_connection), &watch);
    drain_until_closed_without_packet(fd_of(&unwired_connection), WAIT);

    deployment.write_catalog_copy(&snapshot);
    wait_for_catalog_publish_count(&deployment, 2);
    let current_connection = deployment.connect();
    send_watch(fd_of(&current_connection), &watch);
    let current = read_state(fd_of(&current_connection), WAIT);
    assert_eq!(current.sequence, 1);
    assert_eq!(current.state, GateState::Open);

    std::fs::write(&deployment.catalog_path, b"{\"v\":1,\"grants\":[]}").expect("write v1 copy");
    std::fs::set_permissions(
        &deployment.catalog_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o644),
    )
    .expect("mode");
    drain_until_closed(fd_of(&current_connection), WAIT);
    let v1_connection = deployment.connect();
    send_watch(fd_of(&v1_connection), &watch);
    drain_until_closed_without_packet(fd_of(&v1_connection), WAIT);
}

#[test]
fn config_change_closes_active_subscription_and_requires_new_watch() {
    let deployment = deployment("config-change");
    let snapshot = publish_and_wait(&deployment);
    let watch = hardware_microphone_watch(&snapshot, SOURCE_HEX);
    let connection = deployment.connect();
    send_watch(fd_of(&connection), &watch);
    let first = read_state(fd_of(&connection), WAIT);
    assert_eq!(first.sequence, 1);

    deployment.gate.set(&sysfs_gate("b"), GateObservation::Open);
    let mut updated = deployment.publisher_config.clone();
    updated.sources = vec![source_gates(SOURCE_HEX, vec![sysfs_gate("b")])];
    deployment.write_config(&updated);

    drain_until_closed(fd_of(&connection), WAIT);
    assert!(deployment
        .recorder
        .wait_for(
            |event| matches!(
                event,
                ObservedEvent::Closed {
                    reason: ConnectionClose::ConfigChanged,
                    ..
                }
            ),
            WAIT
        )
        .is_some());

    let current_connection = deployment.connect();
    send_watch(fd_of(&current_connection), &watch);
    let current = read_state(fd_of(&current_connection), WAIT);
    assert_eq!(current.sequence, 1);
    assert_eq!(current.state, GateState::Open);
}

#[test]
fn wrong_consumer_uid_closes_before_any_evidence() {
    let deployment = TestDeployment::new_with(
        "wrong-uid",
        standard_sources(),
        standard_device_grants(),
        LONG_AGE_NS,
        FAST_REFRESH_NS,
        |config| config.consumer.uid = current_uid() + 555,
    );
    let snapshot = publish_and_wait(&deployment);
    let watch = hardware_microphone_watch(&snapshot, SOURCE_HEX);
    let connection = deployment.connect();
    let _ = try_send_watch(fd_of(&connection), &watch);
    drain_until_closed_without_packet(fd_of(&connection), WAIT);
}

#[test]
fn consumer_main_pid_mismatch_closes_before_any_evidence() {
    let deployment = deployment("wrong-pid");
    let snapshot = publish_and_wait(&deployment);
    deployment.manager.set_active(
        CONSUMER_UNIT,
        CONSUMER_GENERATION_HEX,
        std::process::id() + 1,
    );
    let watch = hardware_microphone_watch(&snapshot, SOURCE_HEX);
    let connection = deployment.connect();
    let _ = try_send_watch(fd_of(&connection), &watch);
    drain_until_closed_without_packet(fd_of(&connection), WAIT);
}

#[test]
fn consumer_instance_change_closes_the_subscription_until_resubscribed() {
    let deployment = deployment("consumer-change");
    let snapshot = publish_and_wait(&deployment);
    let watch = hardware_microphone_watch(&snapshot, SOURCE_HEX);
    let connection = deployment.connect();
    send_watch(fd_of(&connection), &watch);
    let first = read_state(fd_of(&connection), WAIT);
    assert_eq!(first.sequence, 1);

    deployment
        .manager
        .set_active(CONSUMER_UNIT, CONSUMER_GENERATION2_HEX, std::process::id());
    drain_until_closed(fd_of(&connection), WAIT);

    let next_connection = deployment.connect();
    send_watch(fd_of(&next_connection), &watch);
    let state = read_state(fd_of(&next_connection), WAIT);
    assert_eq!(state.sequence, 1);
    assert_eq!(state.state, GateState::Open);
}

#[test]
fn consumer_process_exit_closes_subscription_and_new_instance_resubscribes() {
    let deployment = deployment("consumer-exit");
    let snapshot = publish_and_wait(&deployment);
    let watch = hardware_microphone_watch(&snapshot, SOURCE_HEX);

    let mut first_process = spawn_watcher(&deployment, &watch);
    let first_pid = first_process.id();
    deployment
        .manager
        .set_active(CONSUMER_UNIT, CONSUMER_GENERATION_HEX, first_pid);
    let first_packet = read_watcher_state(&mut first_process, WAIT);
    assert_eq!(first_packet.sequence, 1);
    assert_eq!(first_packet.state, GateState::Open);
    assert!(deployment
        .recorder
        .wait_for(
            |event| matches!(
                event,
                ObservedEvent::Published { peer, .. } if peer.pid == first_pid
            ),
            WAIT
        )
        .is_some());

    first_process.kill().expect("kill first consumer");
    let _ = first_process.wait();
    let closed = deployment
        .recorder
        .wait_for(
            |event| {
                matches!(
                    event,
                    ObservedEvent::Closed {
                        peer,
                        reason: ConnectionClose::ConsumerProcessExited,
                        ..
                    } if peer.pid == first_pid
                )
            },
            WAIT,
        )
        .unwrap_or_else(|| {
            panic!(
                "consumer process exit closes its subscription; events={:?}",
                deployment.recorder.events()
            )
        });
    let _ = closed;
    let events = deployment.recorder.events();
    let close_index = events
        .iter()
        .position(|event| {
            matches!(
                event,
                ObservedEvent::Closed {
                    peer,
                    reason: ConnectionClose::ConsumerProcessExited,
                    ..
                } if peer.pid == first_pid
            )
        })
        .expect("close event index");
    std::thread::sleep(Duration::from_millis(150));
    assert!(
        deployment.recorder.events()[close_index + 1..]
            .iter()
            .all(|event| !matches!(
                event,
                ObservedEvent::Published { peer, .. } if peer.pid == first_pid
            )),
        "publisher kept emitting evidence for the exited process"
    );

    let mut second_process = spawn_watcher(&deployment, &watch);
    let second_pid = second_process.id();
    deployment
        .manager
        .set_active(CONSUMER_UNIT, CONSUMER_GENERATION2_HEX, second_pid);
    let second_packet = read_watcher_state(&mut second_process, WAIT);
    assert_eq!(second_packet.sequence, 1);
    assert_eq!(second_packet.state, GateState::Open);
    second_process.kill().expect("kill second consumer");
    let _ = second_process.wait();
}

#[test]
fn publisher_instance_change_fails_closed_and_stops_the_daemon() {
    let deployment = deployment("authority-change");
    let snapshot = publish_and_wait(&deployment);
    let watch = hardware_microphone_watch(&snapshot, SOURCE_HEX);
    let connection = deployment.connect();
    send_watch(fd_of(&connection), &watch);
    let _ = read_state(fd_of(&connection), WAIT);

    deployment.manager.set_active(
        AUTHORITY_UNIT,
        "abcdef0123456789abcdef0123456789",
        std::process::id(),
    );
    drain_until_closed(fd_of(&connection), WAIT);
    std::thread::sleep(Duration::from_millis(400));
    let (publisher_result, _) = deployment.stop();
    assert!(
        publisher_result.is_err(),
        "publisher instance change must terminate fail-closed"
    );
}

#[test]
fn grant_authority_instance_change_stops_authority_and_invalidates_publisher_catalog() {
    let deployment = deployment("grant-authority-change");
    let snapshot = publish_and_wait(&deployment);
    let watch = hardware_microphone_watch(&snapshot, SOURCE_HEX);
    let connection = deployment.connect();
    send_watch(fd_of(&connection), &watch);
    let _ = read_state(fd_of(&connection), WAIT);

    deployment.manager.set_active(
        GRANT_AUTHORITY_UNIT,
        "abcdef0123456789abcdef0123456789",
        std::process::id(),
    );
    drain_until_closed(fd_of(&connection), WAIT);
    assert!(deployment
        .recorder
        .wait_for(
            |event| matches!(
                event,
                ObservedEvent::Closed {
                    reason: ConnectionClose::CatalogAuthorityChanged
                        | ConnectionClose::CatalogUnavailable,
                    ..
                }
            ),
            WAIT
        )
        .is_some());
    let unwired = deployment.connect();
    send_watch(fd_of(&unwired), &watch);
    drain_until_closed_without_packet(fd_of(&unwired), WAIT);
    let (_, authority_result) = deployment.stop();
    assert!(
        authority_result.is_err(),
        "grant authority instance change must terminate fail-closed"
    );
}

fn wait_for_state(fd: i32, wanted: GateState) -> GateState {
    let deadline = Instant::now() + WAIT;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for state {wanted:?}"
        );
        let state = read_state(fd, remaining.max(Duration::from_millis(1)));
        if state.state == wanted {
            return state.state;
        }
    }
}

fn wait_for_catalog_publish_count(deployment: &TestDeployment, count: usize) {
    let deadline = Instant::now() + WAIT;
    loop {
        let seen = deployment
            .recorder
            .events()
            .iter()
            .filter(|event| matches!(event, ObservedEvent::CatalogPublished(_)))
            .count();
        if seen >= count {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "publisher did not publish catalog {count} times"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}
