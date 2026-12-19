mod common;

use std::os::unix::net::UnixStream;
use std::process::Command;

use common::*;
use luwe_audiod::identity::{process_start_time, Clock, ProcLiveness, ProcessLiveness};
use luwe_audiod::ipc::{MessageCredentials, PeerAuthenticator, SoPeerCredAuthenticator};
use luwe_audiod::model::StreamCategory;
use luwe_audiod::protocol::{
    AcquireParams, ExecuteParams, Meta, ProtocolError, ERR_CONFLICT, ERR_EXPIRED,
    ERR_INVALID_ARGUMENT, ERR_NOT_AUTHORIZED, ERR_NOT_AVAILABLE, ERR_REQUEST_EXPIRED,
    ERR_RESYNC_REQUIRED, ERR_REVOKED, ERR_UNAUTHENTICATED, ERR_UNSUPPORTED, REQUEST_ID_TTL_NS,
};
use serde_json::json;

fn expect_err<T: std::fmt::Debug>(result: Result<T, ProtocolError>, code: &str) {
    match result {
        Ok(value) => panic!("expected {code}, got success {value:?}"),
        Err(error) => assert_eq!(error.code, code, "unexpected error: {error:?}"),
    }
}

#[test]
fn peer_cred_reads_kernel_uid_pid_and_process_start() {
    let (left, _right) = UnixStream::pair().expect("socket pair");
    let identity = SoPeerCredAuthenticator
        .authenticate(1, &left)
        .expect("SO_PEERCRED identity");
    assert_eq!(identity.pid, std::process::id());
    assert_eq!(identity.uid, unsafe { libc::geteuid() });
    assert_eq!(Some(identity.start_time), process_start_time(identity.pid));
}

#[test]
fn proc_liveness_rejects_mismatched_and_unverifiable_credentials() {
    let liveness = ProcLiveness;
    let pid = std::process::id();
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    let process = luwe_audiod::protocol::ProcessRef {
        pid,
        start_time: process_start_time(pid).expect("current process start time"),
    };
    let valid = MessageCredentials { pid, uid, gid };
    assert!(liveness.verify_credentials(&process, uid, &valid));
    assert!(!liveness.verify_credentials(&process, uid.wrapping_add(1), &valid));
    assert!(!liveness.verify_credentials(
        &luwe_audiod::protocol::ProcessRef {
            pid,
            start_time: process.start_time.wrapping_add(1),
        },
        uid,
        &valid,
    ));
    assert!(!liveness.verify_credentials(
        &process,
        uid,
        &MessageCredentials {
            pid: pid.wrapping_add(1),
            uid,
            gid,
        },
    ));

    let mut child = Command::new("true")
        .spawn()
        .expect("spawn short-lived child");
    let dead_pid = child.id();
    let _ = child.wait();
    let dead_process = luwe_audiod::protocol::ProcessRef {
        pid: dead_pid,
        start_time: 1,
    };
    assert!(!liveness.is_alive(&dead_process));
    assert!(
        !liveness.verify_credentials(
            &dead_process,
            uid,
            &MessageCredentials {
                pid: dead_pid,
                uid,
                gid,
            },
        ),
        "an unreadable process start time must fail closed"
    );
}

#[test]
fn dead_process_instance_loses_authority() {
    let harness = setup();
    let conn = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    create_stream(&harness, conn, &context_a(), StreamCategory::Playback);
    harness.liveness.kill(peer_a().process());
    expect_err(
        acquire(
            &harness,
            conn,
            &context_a(),
            "create_stream",
            &context_a().domain,
            None,
            None,
            None,
        ),
        ERR_UNAUTHENTICATED,
    );
    harness.liveness.revive(&peer_a().process());
    create_stream(&harness, conn, &context_a(), StreamCategory::Playback);
}

#[test]
fn second_uid_cannot_see_or_drive_first_session() {
    let harness = setup();
    let conn_a = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let conn_b = harness
        .authority
        .register_connection(peer_b(), Some(context_b()));

    let card_a = card_ref(&harness, "card-a");
    let play_a1 = play_ref(&harness, "play-a1");
    let binding_card_a = harness
        .authority
        .install_binding(
            context_a().seat.clone().unwrap(),
            card_a.clone(),
            luwe_audiod::model::BindingMode::ExclusiveCard,
        )
        .unwrap()
        .reference;
    let binding_play_a1 = harness
        .authority
        .install_binding(
            context_a().seat.clone().unwrap(),
            play_a1.clone(),
            luwe_audiod::model::BindingMode::StreamRoute,
        )
        .unwrap()
        .reference;
    let card_b = card_ref(&harness, "card-b");
    let play_b1 = play_ref(&harness, "play-b1");
    harness
        .authority
        .install_binding(
            context_b().seat.clone().unwrap(),
            card_b,
            luwe_audiod::model::BindingMode::ExclusiveCard,
        )
        .unwrap();
    let binding_play_b1 = harness
        .authority
        .install_binding(
            context_b().seat.clone().unwrap(),
            play_b1.clone(),
            luwe_audiod::model::BindingMode::StreamRoute,
        )
        .unwrap()
        .reference;

    let (stream_a, _lease_a, open_a, _fd_a) = active_stream(
        &harness,
        conn_a,
        &context_a(),
        StreamCategory::Playback,
        &binding_play_a1,
        &play_a1,
    );
    let offer_a = open_a["media_offer"].as_str().unwrap().to_string();
    let read_a = read_json(&harness, conn_a, None);
    assert!(read_a["streams"].get(&stream_a.id).is_some());
    assert!(read_a["bindings"].get(&binding_play_a1.id).is_some());

    let read_b = read_json(&harness, conn_b, None);
    assert!(read_b["streams"].get(&stream_a.id).is_none());
    assert!(read_b["cards"].get(&card_a.id).is_none());
    assert!(read_b["playback_endpoints"].get(&play_a1.id).is_none());
    assert!(read_b["bindings"].get(&binding_card_a.id).is_none());
    assert!(read_b["bindings"].get(&binding_play_a1.id).is_none());

    expect_err(
        harness.authority.read(conn_b, Some(&play_a1)),
        ERR_NOT_AVAILABLE,
    );

    expect_err(
        open_media(
            &harness,
            conn_b,
            &context_b(),
            "open_playback",
            &stream_a,
            &binding_play_a1,
        ),
        ERR_NOT_AVAILABLE,
    );
    expect_err(take_media(&harness, conn_b, &offer_a), ERR_NOT_AVAILABLE);
    expect_err(
        acquire(
            &harness,
            conn_b,
            &context_b(),
            "route",
            &stream_a,
            Some(&binding_play_b1),
            Some(30_000),
            None,
        ),
        ERR_NOT_AVAILABLE,
    );
    expect_err(
        acquire(
            &harness,
            conn_b,
            &context_b(),
            "authorize_route_endpoint",
            &play_a1,
            Some(&binding_play_a1),
            Some(30_000),
            None,
        ),
        ERR_NOT_AVAILABLE,
    );

    let stream_b = create_stream(&harness, conn_b, &context_b(), StreamCategory::Playback);
    let lease_b = authorize_endpoint(&harness, conn_b, &context_b(), &play_b1, &binding_play_b1);
    let route_b = route_stream(
        &harness,
        conn_b,
        &context_b(),
        &stream_b,
        &binding_play_b1,
        &play_b1,
        &lease_b,
        None,
    )
    .unwrap();
    assert_eq!(route_b["state"], "routed");

    let lease_a = acquire(
        &harness,
        conn_a,
        &context_a(),
        "create_stream",
        &context_a().domain,
        None,
        None,
        None,
    )
    .unwrap();
    let forged = ExecuteParams {
        meta: Meta {
            request_id: harness.authority.reserve_request_id(conn_b).unwrap(),
            authority_generation: harness.authority.authority_generation(),
            context: context_b(),
            expected_revision: harness.authority.read(conn_b, None).unwrap().revision,
        },
        target: context_a().domain,
        binding: None,
        lease: lease_a.lease,
        capability: lease_a.capability,
        revocation_epoch: lease_a.revocation_epoch,
        action: "create_stream".into(),
        payload: json!({"category": "playback"}),
    };
    expect_err(
        harness.authority.execute(conn_b, forged),
        ERR_NOT_AUTHORIZED,
    );
}

#[test]
fn session_route_and_system_writes_require_trusted_role_and_permit() {
    let harness = setup();
    let conn = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let play_a1 = play_ref(&harness, "play-a1");
    let cap_a1 = capture_ref(&harness, "cap-a1");
    let binding_play = harness
        .authority
        .install_binding(
            context_a().seat.clone().unwrap(),
            play_a1.clone(),
            luwe_audiod::model::BindingMode::StreamRoute,
        )
        .unwrap()
        .reference;
    let route = harness
        .authority
        .session_routes()
        .into_iter()
        .find(|route| {
            route.context.login.id == context_a().login.id
                && route.direction == luwe_audiod::model::Direction::Playback
        })
        .unwrap()
        .reference;
    let intent = json!({"direction": "playback", "endpoint": play_a1});

    expect_err(
        acquire(
            &harness,
            conn,
            &context_a(),
            "set_session_route",
            &route,
            Some(&binding_play),
            Some(30_000),
            Some(intent.clone()),
        ),
        ERR_NOT_AUTHORIZED,
    );

    let untrusted = luwe_audiod::protocol::RoleRecord {
        role: "shell".into(),
        uid: peer_a().uid,
        process: peer_a().process(),
        launch_generation: "launch-1".into(),
        issuer_generation: "issuer-1".into(),
        expires_at_ns: harness.clock.now_ns() + 60_000_000_000,
        login: Some(context_a().login.clone()),
        context: Some(context_a()),
    };
    expect_err(
        harness.authority.register_role(untrusted, &peer_a()),
        ERR_NOT_AUTHORIZED,
    );

    register_authored_role(&harness, "shell", &peer_a(), &context_a(), 1_000_000_000);
    let lease = acquire(
        &harness,
        conn,
        &context_a(),
        "set_session_route",
        &route,
        Some(&binding_play),
        Some(30_000),
        Some(intent.clone()),
    )
    .unwrap();
    assert_eq!(
        lease.expires_at_ns,
        harness.clock.now_ns() + 1_000_000_000,
        "lease must not outlive the role record"
    );
    let applied = perform(
        &harness,
        conn,
        &context_a(),
        "set_session_route",
        &route,
        Some(&binding_play),
        Some(intent.clone()),
        intent,
    )
    .unwrap();
    assert_eq!(applied["status"], "applied");
    assert_eq!(applied["endpoint"]["id"], "play-a1");

    let conn_other_process = harness
        .authority
        .register_connection(peer_a2(), Some(context_a()));
    expect_err(
        acquire(
            &harness,
            conn_other_process,
            &context_a(),
            "set_session_route",
            &route,
            Some(&binding_play),
            Some(30_000),
            Some(json!({"direction": "playback", "endpoint": play_a1})),
        ),
        ERR_NOT_AUTHORIZED,
    );

    let privacy_intent = json!({"blocked": true});
    expect_err(
        acquire(
            &harness,
            conn,
            &context_a(),
            "set_privacy_block",
            &cap_a1,
            None,
            Some(30_000),
            Some(privacy_intent.clone()),
        ),
        ERR_NOT_AUTHORIZED,
    );
    harness.authority.grant_system_permit(
        peer_a().uid,
        peer_a().process(),
        "set_privacy_block",
        cap_a1.clone(),
        privacy_intent.clone(),
        30_000_000_000,
    );
    let blocked = perform(
        &harness,
        conn,
        &context_a(),
        "set_privacy_block",
        &cap_a1,
        None,
        Some(privacy_intent),
        json!({"blocked": true}),
    )
    .unwrap();
    assert_eq!(blocked["policy_blocked"], true);
    assert_eq!(blocked["capture_allowed"], false);

    harness.clock.advance(2_000_000_000);
    expect_err(
        acquire(
            &harness,
            conn,
            &context_a(),
            "set_session_route",
            &route,
            Some(&binding_play),
            Some(30_000),
            Some(json!({"direction": "playback", "endpoint": play_a1})),
        ),
        ERR_NOT_AUTHORIZED,
    );
}

#[test]
fn request_ids_replay_once_and_expire_with_their_leases() {
    let harness = setup();
    let conn = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let request_id = harness.authority.reserve_request_id(conn).unwrap();
    let revision = harness.authority.read(conn, None).unwrap().revision;
    let lease = acquire(
        &harness,
        conn,
        &context_a(),
        "create_stream",
        &context_a().domain,
        None,
        None,
        None,
    )
    .unwrap();
    let meta = Meta {
        request_id: request_id.clone(),
        authority_generation: harness.authority.authority_generation(),
        context: context_a(),
        expected_revision: revision,
    };
    let params = ExecuteParams {
        meta: meta.clone(),
        target: context_a().domain,
        binding: None,
        lease: lease.lease.clone(),
        capability: lease.capability.clone(),
        revocation_epoch: lease.revocation_epoch,
        action: "create_stream".into(),
        payload: json!({"category": "playback"}),
    };
    let first = harness.authority.execute(conn, params.clone()).unwrap();
    assert_eq!(first["state"], "created");
    let streams_after_first = harness.authority.streams().len();
    let replay = harness.authority.execute(conn, params.clone()).unwrap();
    assert_eq!(replay["stream"], first["stream"]);
    assert_eq!(harness.authority.streams().len(), streams_after_first);

    let mut changed = params.clone();
    changed.payload = json!({"category": "capture"});
    expect_err(harness.authority.execute(conn, changed), ERR_CONFLICT);

    let mut unknown = params.clone();
    unknown.meta.request_id = "unknown-request".into();
    expect_err(
        harness.authority.execute(conn, unknown),
        ERR_REQUEST_EXPIRED,
    );

    let conn_b = harness
        .authority
        .register_connection(peer_b(), Some(context_b()));
    let foreign_request = harness.authority.reserve_request_id(conn).unwrap();
    let mut foreign = params.clone();
    foreign.meta.request_id = foreign_request;
    foreign.meta.context = context_b();
    foreign.target = context_a().domain;
    expect_err(
        harness.authority.execute(conn_b, foreign),
        ERR_REQUEST_EXPIRED,
    );

    let expired_request = harness.authority.reserve_request_id(conn).unwrap();
    harness.clock.advance(REQUEST_ID_TTL_NS + 1);
    let mut late = params.clone();
    late.meta.request_id = expired_request;
    late.meta.expected_revision = harness.authority.read(conn, None).unwrap().revision;
    expect_err(harness.authority.execute(conn, late), ERR_REQUEST_EXPIRED);

    let short = acquire(
        &harness,
        conn,
        &context_a(),
        "create_stream",
        &context_a().domain,
        None,
        Some(1_000),
        None,
    )
    .unwrap();
    let short_request = harness.authority.reserve_request_id(conn).unwrap();
    let short_revision = harness.authority.read(conn, None).unwrap().revision;
    harness.clock.advance(1_001_000_000);
    let late_lease = harness.authority.execute(
        conn,
        ExecuteParams {
            meta: Meta {
                request_id: short_request,
                authority_generation: harness.authority.authority_generation(),
                context: context_a(),
                expected_revision: short_revision,
            },
            target: context_a().domain,
            binding: None,
            lease: short.lease,
            capability: short.capability,
            revocation_epoch: short.revocation_epoch,
            action: "create_stream".into(),
            payload: json!({"category": "playback"}),
        },
    );
    expect_err(late_lease, ERR_EXPIRED);

    let revoked = acquire(
        &harness,
        conn,
        &context_a(),
        "create_stream",
        &context_a().domain,
        None,
        Some(10_000),
        None,
    )
    .unwrap();
    harness
        .authority
        .release(
            conn,
            luwe_audiod::protocol::ReleaseParams {
                lease: revoked.lease.clone(),
                capability: revoked.capability.clone(),
            },
        )
        .unwrap();
    let revoked_request = harness.authority.reserve_request_id(conn).unwrap();
    let revoked_revision = harness.authority.read(conn, None).unwrap().revision;
    harness.clock.advance(20_000_000_000);
    let revoked_outcome = harness.authority.execute(
        conn,
        ExecuteParams {
            meta: Meta {
                request_id: revoked_request,
                authority_generation: harness.authority.authority_generation(),
                context: context_a(),
                expected_revision: revoked_revision,
            },
            target: context_a().domain,
            binding: None,
            lease: revoked.lease,
            capability: revoked.capability,
            revocation_epoch: revoked.revocation_epoch,
            action: "create_stream".into(),
            payload: json!({"category": "playback"}),
        },
    );
    expect_err(revoked_outcome, ERR_REVOKED);
}

#[test]
fn acquire_validates_ttl_shape_and_subscription_cursors() {
    let harness = setup();
    let conn = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let domain = context_a().domain;
    for ttl in [0, 30_001] {
        expect_err(
            acquire(
                &harness,
                conn,
                &context_a(),
                "create_stream",
                &domain,
                None,
                Some(ttl),
                None,
            ),
            ERR_INVALID_ARGUMENT,
        );
    }
    expect_err(
        acquire(
            &harness,
            conn,
            &context_a(),
            "teleport",
            &domain,
            None,
            None,
            None,
        ),
        ERR_UNSUPPORTED,
    );
    expect_err(
        acquire(
            &harness,
            conn,
            &context_a(),
            "open_playback",
            &domain,
            None,
            None,
            None,
        ),
        ERR_INVALID_ARGUMENT,
    );
    expect_err(
        harness.authority.acquire(
            conn,
            AcquireParams {
                target: domain.clone(),
                binding: None,
                action: "create_stream".into(),
                context: context_b(),
                ttl_ms: Some(1_000),
                intent: None,
            },
        ),
        ERR_NOT_AUTHORIZED,
    );
}

#[test]
fn subscription_cursor_requires_resync_after_change() {
    let harness = setup();
    let conn = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let (record, first) = subscribe(&harness, conn, None).unwrap();
    assert!(first["revision"].is_u64());
    create_stream(&harness, conn, &context_a(), StreamCategory::Playback);
    expect_err(
        subscribe(&harness, conn, Some(&record.cursor)),
        ERR_RESYNC_REQUIRED,
    );
    expect_err(
        subscribe(&harness, conn, Some("bogus")),
        ERR_RESYNC_REQUIRED,
    );
    let (fresh, _) = subscribe(&harness, conn, None).unwrap();
    assert_ne!(fresh.cursor, record.cursor);
}
