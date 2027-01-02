mod common;

use std::os::unix::fs::MetadataExt;
use std::time::Duration;

use common::*;
use luwe_audio_mic_gate::authority::AuthorityClose;
use luwe_audio_mic_gate::catalog::EndpointKind;
use luwe_audio_mic_gate::config::SourceGates;
use luwe_audio_mic_gate::exchange::{
    encode_candidate, encode_subscribe, CandidateRequest, ErrorCode, SubscribeRequest,
};
use luwe_audio_mic_gate::grants::load_protected_catalog;
use luwe_audio_mic_gate::ids::{OpaqueId, Reference};
use luwe_audio_mic_gate::protocol::ParsedWatch;
use luwe_audio_mic_gate::server::{CatalogLoss, ConnectionClose};
use luwe_audio_mic_gate::socket::send_packet;
use luwe_audio_mic_gate::strict_json::Nullable;

const LONG_AGE_NS: u64 = 2_000_000_000;
const FAST_REFRESH_NS: u64 = 40_000_000;

fn sources() -> Vec<SourceGates> {
    vec![
        source_gates(SOURCE_HEX, vec![sysfs_gate("a")]),
        source_gates(OTHER_SOURCE_HEX, vec![sysfs_gate("b")]),
    ]
}

fn deployment(label: &str) -> TestDeployment {
    TestDeployment::new(
        label,
        sources(),
        standard_device_grants(),
        LONG_AGE_NS,
        FAST_REFRESH_NS,
    )
}

fn arbitrary_watch() -> ParsedWatch {
    ParsedWatch {
        card: Reference::audio_card(
            OpaqueId::from_bytes([0x11; 16]),
            OpaqueId::from_bytes([0x12; 16]),
        ),
        endpoint: Reference::capture_endpoint(
            OpaqueId::from_bytes([0x13; 16]),
            OpaqueId::from_bytes([0x14; 16]),
        ),
        source: OpaqueId::from_bytes([0x15; 16]),
    }
}

fn raw_exchange(deployment: &TestDeployment, payload: &[u8]) -> (AuthorityReply, bool) {
    let connection = deployment.connect_authority();
    send_packet(fd_of(&connection), payload).expect("send raw exchange packet");
    let reply = read_authority_message(fd_of(&connection), WAIT);
    let closed = matches!(
        next_authority_event(fd_of(&connection), Duration::from_millis(200)),
        AuthorityReply::Closed
    );
    (reply, closed)
}

fn next_authority_event(fd: i32, timeout: Duration) -> AuthorityReply {
    read_authority_message(fd, timeout)
}

fn standard_watch_connection(
    deployment: &TestDeployment,
    watch: &ParsedWatch,
) -> std::os::fd::OwnedFd {
    let connection = deployment.connect();
    send_watch(fd_of(&connection), watch);
    connection
}

fn wait_for_catalog_registered_count(deployment: &TestDeployment, count: usize) {
    let deadline = std::time::Instant::now() + WAIT;
    loop {
        let seen = deployment
            .recorder
            .events()
            .iter()
            .filter(|event| matches!(event, ObservedEvent::AuthorityCatalogRegistered(_)))
            .count();
        if seen >= count {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "authority did not register catalog {count} times"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn authority_restart_preserves_published_refs_for_unchanged_bindings() {
    let mut deployment = deployment("authority-restart-refs");
    let first = deployment
        .submit_candidate(&standard_candidate(1))
        .expect("first candidate");
    deployment.await_publisher_catalog(first.revision);
    let state_path = deployment.dir.join("authority-state.json");
    let state_metadata = std::fs::metadata(&state_path).expect("authority state file");
    assert_eq!(state_metadata.mode() & 0o777, 0o600);

    deployment.restart_authority();
    let subscription = deployment.connect_authority();
    let subscribe_id = OpaqueId::random().expect("subscribe id");
    send_packet(
        fd_of(&subscription),
        &encode_subscribe(&SubscribeRequest { id: subscribe_id }),
    )
    .expect("send subscribe");
    match read_authority_message(fd_of(&subscription), WAIT) {
        AuthorityReply::Error(error) => {
            assert_eq!(error.code, ErrorCode::AuthorityUnavailable);
            assert_eq!(error.id, Some(subscribe_id));
        }
        other => {
            panic!("a new authority must not serve predecessor catalog evidence, got {other:?}")
        }
    }

    let second = deployment
        .submit_candidate(&standard_candidate(2))
        .expect("restarted authority accepts a higher-revision candidate");
    assert_eq!(second.revision, 2);
    assert_eq!(
        second.cards, first.cards,
        "unchanged card bindings must keep their Refs"
    );
    assert_eq!(
        second.endpoints, first.endpoints,
        "unchanged objects must keep their Refs"
    );
    assert_eq!(
        load_protected_catalog(&deployment.catalog_path, current_uid()).expect("copy"),
        second
    );
}

#[test]
fn authority_restart_after_withdrawal_requires_fresh_software_generations() {
    let mut deployment = deployment("authority-restart-withdrawal");
    let first = deployment
        .submit_candidate(&standard_candidate(1))
        .expect("first candidate");
    deployment.await_publisher_catalog(first.revision);
    deployment.write_device_grants(&luwe_audio_mic_gate::device_grants::DeviceGrantRecord {
        v: 1,
        grants: Vec::new(),
    });
    deployment
        .recorder
        .wait_for(
            |event| matches!(event, ObservedEvent::AuthorityCatalogWithdrawn(_)),
            WAIT,
        )
        .expect("authority withdraws the catalog");
    deployment.write_device_grants(&standard_device_grants());

    deployment.restart_authority();
    assert_eq!(
        deployment
            .submit_candidate(&standard_candidate(1))
            .expect_err("withdrawn revision must not return after a restart")
            .code,
        ErrorCode::Conflict
    );
    let mut renewed = standard_candidate(2);
    renewed.software_endpoints[0].endpoint_ref.generation = id("7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a");
    renewed.software_endpoints[1].endpoint_ref.generation = id("7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b");
    let current = deployment
        .submit_candidate(&renewed)
        .expect("a restarted authority accepts a fresh-generation candidate");
    assert_eq!(current.revision, 2);
    assert_eq!(
        current.cards[0].card_ref.id, first.cards[0].card_ref.id,
        "a withdrawn hardware object keeps its Ref id"
    );
    assert_ne!(
        current.cards[0].card_ref.generation,
        first.cards[0].card_ref.generation
    );
    assert_eq!(
        current.endpoints[0].endpoint_ref.id,
        first.endpoints[0].endpoint_ref.id
    );
    assert_ne!(
        current.endpoints[0].endpoint_ref.generation,
        first.endpoints[0].endpoint_ref.generation
    );
}

#[test]
fn accepted_candidate_reply_matches_publisher_snapshot_and_unrelated_revision_keeps_subscriptions()
{
    let deployment = deployment("catalog-revisions");
    let pre_catalog = deployment.connect();
    send_watch(fd_of(&pre_catalog), &arbitrary_watch());
    drain_until_closed_without_packet(fd_of(&pre_catalog), WAIT);

    let first = deployment
        .submit_candidate(&standard_candidate(1))
        .expect("first candidate");
    let publisher_first = deployment.await_publisher_catalog(first.revision);
    assert_eq!(publisher_first, first);
    assert_eq!(first.revision, 1);
    assert_eq!(first.graph_revision, 1);
    assert_eq!(
        load_protected_catalog(&deployment.catalog_path, current_uid()).expect("copy"),
        first
    );
    assert!(deployment
        .recorder
        .wait_for(
            |event| matches!(event, ObservedEvent::CatalogPublished(snapshot) if snapshot.revision == 1),
            WAIT
        )
        .is_some());

    let mic1_watch = hardware_microphone_watch(&first, SOURCE_HEX);
    let mic2_watch = hardware_microphone_watch(&first, OTHER_SOURCE_HEX);
    let mic1_connection = standard_watch_connection(&deployment, &mic1_watch);
    let mic2_connection = standard_watch_connection(&deployment, &mic2_watch);
    assert_eq!(
        read_state(fd_of(&mic1_connection), WAIT).state,
        luwe_audio_mic_gate::protocol::GateState::Open
    );
    assert_eq!(
        read_state(fd_of(&mic2_connection), WAIT).state,
        luwe_audio_mic_gate::protocol::GateState::Open
    );

    let second = deployment
        .submit_candidate(&standard_candidate(2))
        .expect("second candidate");
    assert_eq!(second.revision, 2);
    assert_eq!(second.cards, first.cards);
    assert_eq!(second.endpoints, first.endpoints);
    deployment.await_publisher_catalog(second.revision);
    let unchanged = read_state(fd_of(&mic1_connection), WAIT);
    assert!(unchanged.sequence >= 2);
    assert_eq!(
        unchanged.state,
        luwe_audio_mic_gate::protocol::GateState::Open
    );

    let mut rebuilt = standard_candidate(3);
    rebuilt.hardware_endpoints[0].graph_endpoint = graph_key("b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7");
    rebuilt.software_endpoints[0].endpoint_ref.generation = id("e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5");
    let third = deployment
        .submit_candidate(&rebuilt)
        .expect("third candidate");
    assert_eq!(third.revision, 3);
    deployment.await_publisher_catalog(third.revision);
    let third_mic1 = hardware_microphone_watch(&third, SOURCE_HEX);
    assert_ne!(third_mic1.endpoint, mic1_watch.endpoint);
    let third_mic2 = hardware_microphone_watch(&third, OTHER_SOURCE_HEX);
    assert_eq!(third_mic2.endpoint, mic2_watch.endpoint);

    drain_until_closed(fd_of(&mic1_connection), WAIT);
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
    let kept = read_state(fd_of(&mic2_connection), WAIT);
    assert_eq!(kept.endpoint, mic2_watch.endpoint);
    assert_eq!(kept.state, luwe_audio_mic_gate::protocol::GateState::Open);

    let current_connection = standard_watch_connection(&deployment, &third_mic1);
    let current = read_state(fd_of(&current_connection), WAIT);
    assert_eq!(current.sequence, 1);
    assert_eq!(current.endpoint, third_mic1.endpoint);
    assert_eq!(
        current.state,
        luwe_audio_mic_gate::protocol::GateState::Open
    );
}

#[test]
fn catalog_serves_only_hardware_microphone_watches_and_carries_kind_fields() {
    let deployment = deployment("catalog-kinds");
    let snapshot = deployment.publish_standard_catalog();
    deployment.await_publisher_catalog(snapshot.revision);
    assert_eq!(snapshot.cards.len(), 1);
    assert_eq!(
        snapshot
            .endpoints
            .iter()
            .filter(|endpoint| endpoint.kind == EndpointKind::HardwareMicrophone)
            .count(),
        2
    );
    assert_eq!(
        snapshot
            .endpoints
            .iter()
            .filter(|endpoint| endpoint.kind == EndpointKind::HardwareNonMicrophone)
            .count(),
        1
    );
    assert_eq!(
        snapshot
            .endpoints
            .iter()
            .filter(|endpoint| endpoint.kind == EndpointKind::Software)
            .count(),
        2
    );

    let mic1 = hardware_microphone_watch(&snapshot, SOURCE_HEX);
    let software_with_microphone = snapshot
        .endpoints
        .iter()
        .find(|endpoint| {
            endpoint.kind == EndpointKind::Software && !endpoint.upstream_microphones.is_empty()
        })
        .expect("software with microphone ancestor");
    assert_eq!(
        software_with_microphone.upstream_microphones,
        vec![snapshot
            .hardware_microphone_for(&mic1.endpoint)
            .expect("mic endpoint")
            .endpoint_ref
            .clone()]
    );
    let software_without_microphone = snapshot
        .endpoints
        .iter()
        .find(|endpoint| {
            endpoint.kind == EndpointKind::Software && endpoint.upstream_microphones.is_empty()
        })
        .expect("software without microphone ancestor");
    assert!(software_without_microphone.upstream_microphones.is_empty());

    let line = snapshot
        .endpoints
        .iter()
        .find(|endpoint| endpoint.kind == EndpointKind::HardwareNonMicrophone)
        .expect("line endpoint");
    assert!(line.source.is_none());
    assert!(line.upstream_microphones.is_empty());
    let line_watch = ParsedWatch {
        card: line.card_ref.as_ref().expect("card").clone(),
        endpoint: line.endpoint_ref.clone(),
        source: OpaqueId::from_bytes([0x44; 16]),
    };
    let line_connection = standard_watch_connection(&deployment, &line_watch);
    drain_until_closed_without_packet(fd_of(&line_connection), WAIT);

    let software_entry = snapshot
        .endpoints
        .iter()
        .find(|endpoint| endpoint.kind == EndpointKind::Software)
        .expect("software");
    let software_watch = ParsedWatch {
        card: snapshot.cards[0].card_ref.clone(),
        endpoint: software_entry.endpoint_ref.clone(),
        source: OpaqueId::from_bytes([0x45; 16]),
    };
    let software_connection = standard_watch_connection(&deployment, &software_watch);
    drain_until_closed_without_packet(fd_of(&software_connection), WAIT);
}

#[test]
fn publisher_subscription_receives_current_and_pushed_snapshots() {
    let deployment = deployment("catalog-subscribe");
    let subscription = deployment.connect_authority();
    let subscribe_id = OpaqueId::random().expect("subscribe id");
    send_packet(
        fd_of(&subscription),
        &encode_subscribe(&SubscribeRequest { id: subscribe_id }),
    )
    .expect("send subscribe");
    match read_authority_message(fd_of(&subscription), WAIT) {
        AuthorityReply::Error(error) => {
            assert_eq!(error.code, ErrorCode::AuthorityUnavailable);
            assert_eq!(error.id, Some(subscribe_id));
        }
        other => panic!("expected authority_unavailable before any candidate, got {other:?}"),
    }

    let first = deployment
        .submit_candidate(&standard_candidate(1))
        .expect("first candidate");
    match read_authority_message(fd_of(&subscription), WAIT) {
        AuthorityReply::Snapshot(pushed) => {
            assert_eq!(pushed, first);
            let _ = subscribe_id;
        }
        other => panic!("expected pushed snapshot, got {other:?}"),
    }
    let second = deployment
        .submit_candidate(&standard_candidate(2))
        .expect("second candidate");
    match read_authority_message(fd_of(&subscription), WAIT) {
        AuthorityReply::Snapshot(pushed) => assert_eq!(pushed, second),
        other => panic!("expected second pushed snapshot, got {other:?}"),
    }
    send_packet(
        fd_of(&subscription),
        &encode_subscribe(&SubscribeRequest { id: subscribe_id }),
    )
    .expect("second subscribe on a subscribed connection");
    match next_authority_event(fd_of(&subscription), WAIT) {
        AuthorityReply::Closed => {}
        other => panic!("expected protocol violation close, got {other:?}"),
    }
}

#[test]
fn candidate_counterexamples_are_rejected_and_never_register_evidence() {
    let deployment = deployment("catalog-counterexamples");
    let mut rejected = 0usize;

    let mut unknown_grant = standard_candidate(1);
    unknown_grant.cards[0].grant = OpaqueId::from_bytes([0x91; 16]);
    assert_eq!(
        deployment
            .submit_candidate(&unknown_grant)
            .expect_err("unknown grant")
            .code,
        ErrorCode::NotAuthorized
    );
    rejected += 1;

    let mut wrong_source = standard_candidate(1);
    wrong_source.software_endpoints[0].upstream_inputs[0].source =
        Nullable(Some(id(OTHER_SOURCE_HEX)));
    assert_eq!(
        deployment
            .submit_candidate(&wrong_source)
            .expect_err("wrong source")
            .code,
        ErrorCode::NotAuthorized
    );
    rejected += 1;

    let mut duplicate_card = standard_candidate(1);
    let copy = duplicate_card.cards[0].clone();
    duplicate_card.cards.push(copy);
    assert_eq!(
        deployment
            .submit_candidate(&duplicate_card)
            .expect_err("duplicate card")
            .code,
        ErrorCode::InvalidArgument
    );
    rejected += 1;

    let mut duplicate_input = standard_candidate(1);
    duplicate_input.hardware_endpoints[1].actual_input = id(INPUT_MIC1_HEX);
    assert_eq!(
        deployment
            .submit_candidate(&duplicate_input)
            .expect_err("duplicate input")
            .code,
        ErrorCode::InvalidArgument
    );
    rejected += 1;

    let mut missing_field = serde_json::to_value(standard_candidate(1)).expect("candidate json");
    missing_field
        .as_object_mut()
        .expect("object")
        .remove("cards");
    let mut message = serde_json::json!({
        "v": 2,
        "op": "candidate",
        "id": OpaqueId::from_bytes([0x92; 16]).to_hex(),
    });
    let object = missing_field.as_object().expect("object");
    for (key, value) in object {
        message[key] = value.clone();
    }
    let (reply, _) = raw_exchange(&deployment, &serde_json::to_vec(&message).expect("json"));
    match reply {
        AuthorityReply::Error(error) => assert_eq!(error.code, ErrorCode::InvalidArgument),
        other => panic!("expected invalid_argument, got {other:?}"),
    }
    rejected += 1;

    let (reply, _) = raw_exchange(
        &deployment,
        b"{\"v\":1,\"op\":\"candidate\",\"id\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}",
    );
    match reply {
        AuthorityReply::Error(error) => assert_eq!(error.code, ErrorCode::ProtocolMismatch),
        other => panic!("expected protocol_mismatch, got {other:?}"),
    }
    rejected += 1;

    let (reply, _) = raw_exchange(
        &deployment,
        b"{\"v\":2,\"op\":\"watch\",\"id\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}",
    );
    match reply {
        AuthorityReply::Error(error) => assert_eq!(error.code, ErrorCode::Unsupported),
        other => panic!("expected unsupported, got {other:?}"),
    }
    rejected += 1;

    assert_eq!(rejected, 7);
    assert!(
        deployment
            .recorder
            .events()
            .iter()
            .all(|event| !matches!(event, ObservedEvent::AuthorityCatalogRegistered(_))),
        "rejected candidates registered catalog evidence"
    );
    let gate_connection = deployment.connect();
    send_watch(fd_of(&gate_connection), &arbitrary_watch());
    drain_until_closed_without_packet(fd_of(&gate_connection), WAIT);

    let accepted = deployment
        .submit_candidate(&standard_candidate(1))
        .expect("valid candidate after rejections");
    deployment.await_publisher_catalog(accepted.revision);
    let watch = hardware_microphone_watch(&accepted, SOURCE_HEX);
    let connection = standard_watch_connection(&deployment, &watch);
    assert_eq!(
        read_state(fd_of(&connection), WAIT).state,
        luwe_audio_mic_gate::protocol::GateState::Open
    );

    let mut rejected_after_accept = standard_candidate(2);
    rejected_after_accept.cards[0].grant = OpaqueId::from_bytes([0x93; 16]);
    assert_eq!(
        deployment
            .submit_candidate(&rejected_after_accept)
            .expect_err("rejected revision")
            .code,
        ErrorCode::NotAuthorized
    );
    let still = read_state(fd_of(&connection), WAIT);
    assert!(still.sequence >= 2);
    assert_eq!(still.state, luwe_audio_mic_gate::protocol::GateState::Open);
    assert_eq!(
        load_protected_catalog(&deployment.catalog_path, current_uid()).expect("copy"),
        accepted
    );
}

#[test]
fn revisions_are_idempotent_stale_or_conflicting() {
    let deployment = deployment("catalog-revisions-errors");
    let first = deployment
        .submit_candidate(&standard_candidate(5))
        .expect("first accepted");
    assert_eq!(first.graph_revision, 5);
    assert_eq!(first.revision, 1);

    let retransmitted = deployment
        .submit_candidate(&standard_candidate(5))
        .expect("idempotent retransmit");
    assert_eq!(retransmitted, first);
    wait_for_catalog_registered_count(&deployment, 1);
    assert_eq!(
        deployment
            .recorder
            .events()
            .iter()
            .filter(|event| matches!(event, ObservedEvent::AuthorityCatalogRegistered(_)))
            .count(),
        1,
        "idempotent retransmit must not register a new revision"
    );

    let mut changed_same_revision = standard_candidate(5);
    changed_same_revision.hardware_endpoints.pop();
    assert_eq!(
        deployment
            .submit_candidate(&changed_same_revision)
            .expect_err("changed same revision")
            .code,
        ErrorCode::Conflict
    );
    assert_eq!(
        deployment
            .submit_candidate(&standard_candidate(4))
            .expect_err("stale revision")
            .code,
        ErrorCode::StaleRevision
    );
    let next = deployment
        .submit_candidate(&standard_candidate(6))
        .expect("next revision");
    assert_eq!(next.revision, 2);
    assert_eq!(next.graph_revision, 6);
}

#[test]
fn device_grants_change_withdraws_catalog_and_requires_a_current_candidate() {
    let deployment = deployment("catalog-withdraw");
    let snapshot = deployment.publish_standard_catalog();
    deployment.await_publisher_catalog(snapshot.revision);
    let watch = hardware_microphone_watch(&snapshot, SOURCE_HEX);
    let connection = standard_watch_connection(&deployment, &watch);
    assert_eq!(
        read_state(fd_of(&connection), WAIT).state,
        luwe_audio_mic_gate::protocol::GateState::Open
    );

    deployment.write_device_grants(&luwe_audio_mic_gate::device_grants::DeviceGrantRecord {
        v: 1,
        grants: Vec::new(),
    });
    drain_until_closed(fd_of(&connection), WAIT);
    assert!(deployment
        .recorder
        .wait_for(
            |event| matches!(
                event,
                ObservedEvent::AuthorityCatalogWithdrawn(AuthorityClose::DeviceGrantsChanged)
            ),
            WAIT
        )
        .is_some());
    assert!(deployment
        .recorder
        .wait_for(
            |event| matches!(
                event,
                ObservedEvent::CatalogLost(CatalogLoss::Unavailable)
                    | ObservedEvent::CatalogLost(CatalogLoss::Invalid)
            ),
            WAIT
        )
        .is_some());
    assert!(
        !deployment.catalog_path.exists(),
        "withdrawing the catalog must remove the protected copy"
    );
    assert_eq!(
        deployment
            .submit_candidate(&standard_candidate(1))
            .expect_err("old grant no longer current")
            .code,
        ErrorCode::NotAuthorized
    );

    deployment.write_device_grants(&standard_device_grants());
    assert_eq!(
        deployment
            .submit_candidate(&standard_candidate(1))
            .expect_err("withdrawn graph revision cannot re-register at the same revision")
            .code,
        ErrorCode::Conflict
    );
    let mut renewed = standard_candidate(2);
    renewed.software_endpoints[0].endpoint_ref.generation = id("7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a");
    renewed.software_endpoints[1].endpoint_ref.generation = id("7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b");
    let current = deployment
        .submit_candidate(&renewed)
        .expect("higher revision after grants return");
    assert_eq!(current.revision, 2);
    assert_ne!(
        current.endpoints[0].endpoint_ref,
        snapshot.endpoints[0].endpoint_ref
    );
    deployment.await_publisher_catalog(current.revision);
    let current_watch = hardware_microphone_watch(&current, SOURCE_HEX);
    let current_connection = standard_watch_connection(&deployment, &current_watch);
    let state = read_state(fd_of(&current_connection), WAIT);
    assert_eq!(state.sequence, 1);
    assert_eq!(state.state, luwe_audio_mic_gate::protocol::GateState::Open);
}

#[test]
fn catalog_copy_is_protected_and_v1_or_writable_copies_are_rejected() {
    let deployment = deployment("catalog-copy");
    let snapshot = deployment.publish_standard_catalog();
    deployment.await_publisher_catalog(snapshot.revision);
    let metadata = std::fs::metadata(&deployment.catalog_path).expect("catalog metadata");
    assert_eq!(metadata.mode() & 0o7777, 0o644);
    assert_eq!(metadata.uid(), current_uid());

    let watch = hardware_microphone_watch(&snapshot, SOURCE_HEX);
    let connection = standard_watch_connection(&deployment, &watch);
    let _ = read_state(fd_of(&connection), WAIT);
    std::fs::set_permissions(
        &deployment.catalog_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o666),
    )
    .expect("make copy writable");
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

    std::fs::write(&deployment.catalog_path, b"{\"v\":1,\"grants\":[]}").expect("write v1");
    std::fs::set_permissions(
        &deployment.catalog_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o644),
    )
    .expect("restore mode");
    let unwired = deployment.connect();
    send_watch(fd_of(&unwired), &watch);
    drain_until_closed_without_packet(fd_of(&unwired), WAIT);
}

#[test]
fn authority_rejects_descriptor_and_malformed_packets_without_catalog_change() {
    let deployment = deployment("authority-packet-rejections");
    let snapshot = deployment.publish_standard_catalog();
    deployment.await_publisher_catalog(snapshot.revision);

    let pipe = create_pipe();
    let inode = pipe_inode(pipe[0]);
    let baseline = open_descriptors_for_pipe(inode);
    let with_fd = deployment.connect_authority();
    let candidate = CandidateRequest {
        id: OpaqueId::from_bytes([0xa1; 16]),
        candidate: standard_candidate(2),
    };
    raw_send_fd(
        fd_of(&with_fd),
        &encode_candidate(&candidate),
        Some(pipe[0]),
    );
    match read_authority_message(fd_of(&with_fd), WAIT) {
        AuthorityReply::Closed => {}
        other => panic!("did not reject descriptor: {other:?}"),
    }
    assert_eq!(
        open_descriptors_for_pipe(inode),
        baseline,
        "authority leaked a descriptor delivered by a rejected packet"
    );
    close_raw(pipe[0]);
    close_raw(pipe[1]);

    let (reply, closed) = raw_exchange(&deployment, b"{\"v\":2,\"op\":\"candidate\"");
    assert!(closed, "malformed JSON must be fatal");
    match reply {
        AuthorityReply::Error(error) => assert_eq!(error.code, ErrorCode::InvalidArgument),
        other => panic!("expected invalid_argument, got {other:?}"),
    }

    let (reply, closed) = raw_exchange(
        &deployment,
        b"{\"v\":2,\"op\":\"subscribe\",\"id\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"id\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"}",
    );
    assert!(closed, "duplicate keys must be fatal");
    match reply {
        AuthorityReply::Error(error) => assert_eq!(error.code, ErrorCode::InvalidArgument),
        other => panic!("expected invalid_argument, got {other:?}"),
    }
    assert_eq!(
        load_protected_catalog(&deployment.catalog_path, current_uid()).expect("copy"),
        snapshot
    );
}
