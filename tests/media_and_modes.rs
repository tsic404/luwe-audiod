mod common;

use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

use common::*;
use luwe_audiod::audio::RevocationReadback;
use luwe_audiod::identity::Clock;
use luwe_audiod::model::{BindingMode, Direction, StreamCategory, StreamState};
use luwe_audiod::protocol::{
    ProtocolError, Ref, ERR_CONFLICT, ERR_EXPIRED, ERR_INVALID_ARGUMENT, ERR_NOT_AUTHORIZED,
    ERR_NOT_AVAILABLE, ERR_NOT_READY, ERR_STALE_GENERATION, ERR_UNAUTHENTICATED,
};
use serde_json::{json, Value as Json};

fn expect_err<T: std::fmt::Debug>(result: Result<T, ProtocolError>, code: &str) {
    match result {
        Ok(value) => panic!("expected {code}, got success {value:?}"),
        Err(error) => assert_eq!(error.code, code, "unexpected error: {error:?}"),
    }
}

fn bind(harness: &Harness, seat: &Ref, resource: &Ref, mode: BindingMode) -> Ref {
    harness
        .authority
        .install_binding(seat.clone(), resource.clone(), mode)
        .expect("install binding")
        .reference
}

fn grant_consent(
    harness: &Harness,
    actor: &luwe_audiod::identity::PeerIdentity,
    category: StreamCategory,
    endpoint: &Ref,
) {
    harness.authority.grant_consent(
        actor.uid,
        actor.process(),
        category,
        endpoint.clone(),
        120_000_000_000,
    );
}

fn open_accepted(
    harness: &Harness,
    conn: u64,
    context: &luwe_audiod::protocol::Context,
    action: &str,
    stream: &Ref,
    binding: &Ref,
) -> String {
    let opened =
        open_media(harness, conn, context, action, stream, binding).expect("open media accepted");
    assert_eq!(opened["status"], "accepted");
    opened["media_offer"].as_str().unwrap().to_string()
}

fn set_session_route(
    harness: &Harness,
    conn: u64,
    context: &luwe_audiod::protocol::Context,
    route: &Ref,
    binding: &Ref,
    direction: &str,
    endpoint: &Ref,
) -> Result<Json, ProtocolError> {
    let intent = json!({"direction": direction, "endpoint": endpoint});
    perform(
        harness,
        conn,
        context,
        "set_session_route",
        route,
        Some(binding),
        Some(intent.clone()),
        intent,
    )
}

#[test]
fn exclusive_card_blocks_second_seat_from_card_and_children() {
    let harness = setup();
    let conn_a = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let conn_b = harness
        .authority
        .register_connection(peer_b(), Some(context_b()));
    let card_a = card_ref(&harness, "card-a");
    let play_a1 = play_ref(&harness, "play-a1");
    let binding_card_a = bind(
        &harness,
        &context_a().seat.unwrap(),
        &card_a,
        BindingMode::ExclusiveCard,
    );
    let binding_a = bind(
        &harness,
        &context_a().seat.unwrap(),
        &play_a1,
        BindingMode::StreamRoute,
    );
    let binding_b = bind(
        &harness,
        &context_b().seat.unwrap(),
        &play_a1,
        BindingMode::StreamRoute,
    );

    expect_err(
        harness.authority.install_binding(
            context_b().seat.unwrap(),
            card_a.clone(),
            BindingMode::ExclusiveCard,
        ),
        ERR_CONFLICT,
    );

    let stream_b = create_stream(&harness, conn_b, &context_b(), StreamCategory::Playback);
    expect_err(
        acquire(
            &harness,
            conn_b,
            &context_b(),
            "authorize_route_endpoint",
            &play_a1,
            Some(&binding_b),
            Some(30_000),
            None,
        ),
        ERR_NOT_AVAILABLE,
    );
    let read_b = read_json(&harness, conn_b, None);
    assert!(read_b["cards"].get(&card_a.id).is_none());
    assert!(read_b["playback_endpoints"].get(&play_a1.id).is_none());
    assert!(read_b["bindings"].get(&binding_card_a.id).is_none());

    active_stream(
        &harness,
        conn_a,
        &context_a(),
        StreamCategory::Playback,
        &binding_a,
        &play_a1,
    );
    let _ = (stream_b, binding_b);
}

#[test]
fn shared_endpoint_mixes_two_seats_without_sharing_streams() {
    let harness = setup();
    let conn_a = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let conn_b = harness
        .authority
        .register_connection(peer_b(), Some(context_b()));
    let play_a1 = play_ref(&harness, "play-a1");
    let binding_a = bind(
        &harness,
        &context_a().seat.unwrap(),
        &play_a1,
        BindingMode::SharedEndpoint,
    );
    let binding_b = bind(
        &harness,
        &context_b().seat.unwrap(),
        &play_a1,
        BindingMode::SharedEndpoint,
    );
    let cap_a1 = capture_ref(&harness, "cap-a1");
    expect_err(
        harness.authority.install_binding(
            context_a().seat.unwrap(),
            cap_a1,
            BindingMode::SharedEndpoint,
        ),
        ERR_INVALID_ARGUMENT,
    );

    let stream_a = create_stream(&harness, conn_a, &context_a(), StreamCategory::Playback);
    let lease_a = authorize_endpoint(&harness, conn_a, &context_a(), &play_a1, &binding_a);
    route_stream(
        &harness,
        conn_a,
        &context_a(),
        &stream_a,
        &binding_a,
        &play_a1,
        &lease_a,
        None,
    )
    .unwrap();
    let offer_a = open_accepted(
        &harness,
        conn_a,
        &context_a(),
        "open_playback",
        &stream_a,
        &binding_a,
    );

    let stream_b = create_stream(&harness, conn_b, &context_b(), StreamCategory::Playback);
    let lease_b = authorize_endpoint(&harness, conn_b, &context_b(), &play_a1, &binding_b);
    route_stream(
        &harness,
        conn_b,
        &context_b(),
        &stream_b,
        &binding_b,
        &play_a1,
        &lease_b,
        None,
    )
    .unwrap();
    let offer_b = open_accepted(
        &harness,
        conn_b,
        &context_b(),
        "open_playback",
        &stream_b,
        &binding_b,
    );
    expect_err(take_media(&harness, conn_b, &offer_a), ERR_NOT_AVAILABLE);

    let (_, fd_b) = take_media(&harness, conn_b, &offer_b).unwrap();
    confirm_media(&harness, conn_b, &offer_b, &fd_b, StreamCategory::Playback).unwrap();
    let (_, fd_a) = take_media(&harness, conn_a, &offer_a).unwrap();
    confirm_media(&harness, conn_a, &offer_a, &fd_a, StreamCategory::Playback).unwrap();
    set_nonblocking(&fd_a);
    set_nonblocking(&fd_b);
    assert_eq!(harness.backend.committed_stream_count(), 2);
    assert_eq!(read_available(&fd_a), b"media");
    assert_eq!(read_available(&fd_b), b"media");

    let read_a = read_json(&harness, conn_a, None);
    let read_b = read_json(&harness, conn_b, None);
    assert!(read_a["streams"].get(&stream_a.id).is_some());
    assert!(read_a["streams"].get(&stream_b.id).is_none());
    assert!(read_b["streams"].get(&stream_b.id).is_some());
    assert!(read_b["streams"].get(&stream_a.id).is_none());

    expect_err(
        perform(
            &harness,
            conn_b,
            &context_b(),
            "stop_media",
            &stream_a,
            None,
            None,
            json!({}),
        ),
        ERR_NOT_AVAILABLE,
    );
}

#[test]
fn capture_and_monitor_allow_one_media_recipient_at_a_time() {
    let harness = setup();
    let conn_a = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let conn_b = harness
        .authority
        .register_connection(peer_b(), Some(context_b()));
    let cap_a1 = capture_ref(&harness, "cap-a1");
    let binding_a = bind(
        &harness,
        &context_a().seat.unwrap(),
        &cap_a1,
        BindingMode::StreamRoute,
    );
    let binding_b = bind(
        &harness,
        &context_b().seat.unwrap(),
        &cap_a1,
        BindingMode::StreamRoute,
    );
    grant_consent(&harness, &peer_a(), StreamCategory::Capture, &cap_a1);
    grant_consent(&harness, &peer_b(), StreamCategory::Capture, &cap_a1);

    let stream_a = create_stream(&harness, conn_a, &context_a(), StreamCategory::Capture);
    let lease_a = authorize_endpoint(&harness, conn_a, &context_a(), &cap_a1, &binding_a);
    route_stream(
        &harness,
        conn_a,
        &context_a(),
        &stream_a,
        &binding_a,
        &cap_a1,
        &lease_a,
        None,
    )
    .unwrap();
    let offer_a = open_accepted(
        &harness,
        conn_a,
        &context_a(),
        "open_capture",
        &stream_a,
        &binding_a,
    );

    let stream_b = create_stream(&harness, conn_b, &context_b(), StreamCategory::Capture);
    let lease_b = authorize_endpoint(&harness, conn_b, &context_b(), &cap_a1, &binding_b);
    route_stream(
        &harness,
        conn_b,
        &context_b(),
        &stream_b,
        &binding_b,
        &cap_a1,
        &lease_b,
        None,
    )
    .unwrap();
    expect_err(
        open_media(
            &harness,
            conn_b,
            &context_b(),
            "open_capture",
            &stream_b,
            &binding_b,
        ),
        ERR_CONFLICT,
    );
    let (_, fd_a) = take_media(&harness, conn_a, &offer_a).unwrap();
    confirm_media(&harness, conn_a, &offer_a, &fd_a, StreamCategory::Capture).unwrap();
    expect_err(
        open_media(
            &harness,
            conn_b,
            &context_b(),
            "open_capture",
            &stream_b,
            &binding_b,
        ),
        ERR_CONFLICT,
    );
    perform(
        &harness,
        conn_a,
        &context_a(),
        "stop_media",
        &stream_a,
        None,
        None,
        json!({}),
    )
    .unwrap();
    let offer_b = open_accepted(
        &harness,
        conn_b,
        &context_b(),
        "open_capture",
        &stream_b,
        &binding_b,
    );
    let (_, fd_b) = take_media(&harness, conn_b, &offer_b).unwrap();
    confirm_media(&harness, conn_b, &offer_b, &fd_b, StreamCategory::Capture).unwrap();

    let mon_a1 = monitor_ref(&harness, "mon-a1");
    harness
        .authority
        .set_monitor_audience("mon-a1", "same_audience");
    let monitor_a = bind(
        &harness,
        &context_a().seat.unwrap(),
        &mon_a1,
        BindingMode::StreamRoute,
    );
    let monitor_b = bind(
        &harness,
        &context_b().seat.unwrap(),
        &mon_a1,
        BindingMode::StreamRoute,
    );
    grant_consent(&harness, &peer_a(), StreamCategory::Monitor, &mon_a1);
    grant_consent(&harness, &peer_b(), StreamCategory::Monitor, &mon_a1);
    let mon_stream_a = create_stream(&harness, conn_a, &context_a(), StreamCategory::Monitor);
    let mon_lease_a = authorize_endpoint(&harness, conn_a, &context_a(), &mon_a1, &monitor_a);
    route_stream(
        &harness,
        conn_a,
        &context_a(),
        &mon_stream_a,
        &monitor_a,
        &mon_a1,
        &mon_lease_a,
        None,
    )
    .unwrap();
    let mon_offer_a = open_accepted(
        &harness,
        conn_a,
        &context_a(),
        "open_monitor",
        &mon_stream_a,
        &monitor_a,
    );
    let mon_stream_b = create_stream(&harness, conn_b, &context_b(), StreamCategory::Monitor);
    let mon_lease_b = authorize_endpoint(&harness, conn_b, &context_b(), &mon_a1, &monitor_b);
    route_stream(
        &harness,
        conn_b,
        &context_b(),
        &mon_stream_b,
        &monitor_b,
        &mon_a1,
        &mon_lease_b,
        None,
    )
    .unwrap();
    expect_err(
        open_media(
            &harness,
            conn_b,
            &context_b(),
            "open_monitor",
            &mon_stream_b,
            &monitor_b,
        ),
        ERR_CONFLICT,
    );
    let (_, mon_fd) = take_media(&harness, conn_a, &mon_offer_a).unwrap();
    confirm_media(
        &harness,
        conn_a,
        &mon_offer_a,
        &mon_fd,
        StreamCategory::Monitor,
    )
    .unwrap();
}

#[test]
fn monitor_requires_consent_and_rejects_shared_mix() {
    let harness = setup();
    let conn_a = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let conn_b = harness
        .authority
        .register_connection(peer_b(), Some(context_b()));
    let play_a1 = play_ref(&harness, "play-a1");
    let mon_a1 = monitor_ref(&harness, "mon-a1");
    harness
        .authority
        .set_monitor_audience("mon-a1", "same_audience");
    let binding_play_a = bind(
        &harness,
        &context_a().seat.unwrap(),
        &play_a1,
        BindingMode::StreamRoute,
    );
    let binding_play_b = bind(
        &harness,
        &context_b().seat.unwrap(),
        &play_a1,
        BindingMode::StreamRoute,
    );
    let binding_mon_a = bind(
        &harness,
        &context_a().seat.unwrap(),
        &mon_a1,
        BindingMode::StreamRoute,
    );
    active_stream(
        &harness,
        conn_a,
        &context_a(),
        StreamCategory::Playback,
        &binding_play_a,
        &play_a1,
    );
    active_stream(
        &harness,
        conn_b,
        &context_b(),
        StreamCategory::Playback,
        &binding_play_b,
        &play_a1,
    );

    let monitor_stream = create_stream(&harness, conn_a, &context_a(), StreamCategory::Monitor);
    let lease = authorize_endpoint(&harness, conn_a, &context_a(), &mon_a1, &binding_mon_a);
    route_stream(
        &harness,
        conn_a,
        &context_a(),
        &monitor_stream,
        &binding_mon_a,
        &mon_a1,
        &lease,
        None,
    )
    .unwrap();
    expect_err(
        open_media(
            &harness,
            conn_a,
            &context_a(),
            "open_monitor",
            &monitor_stream,
            &binding_mon_a,
        ),
        ERR_NOT_AUTHORIZED,
    );
    grant_consent(&harness, &peer_a(), StreamCategory::Monitor, &mon_a1);
    expect_err(
        open_media(
            &harness,
            conn_a,
            &context_a(),
            "open_monitor",
            &monitor_stream,
            &binding_mon_a,
        ),
        ERR_NOT_AUTHORIZED,
    );

    let b_streams = harness.authority.streams();
    let b_playback = b_streams
        .iter()
        .find(|stream| stream.context.login.id == "login-b")
        .unwrap()
        .reference
        .clone();
    perform(
        &harness,
        conn_b,
        &context_b(),
        "close_stream",
        &b_playback,
        None,
        None,
        json!({}),
    )
    .unwrap();
    let offer = open_accepted(
        &harness,
        conn_a,
        &context_a(),
        "open_monitor",
        &monitor_stream,
        &binding_mon_a,
    );
    let (_, fd) = take_media(&harness, conn_a, &offer).unwrap();
    confirm_media(&harness, conn_a, &offer, &fd, StreamCategory::Monitor).unwrap();
}

#[test]
fn session_route_selection_updates_default_and_following_streams_only() {
    let harness = setup();
    let conn_a = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let conn_b = harness
        .authority
        .register_connection(peer_b(), Some(context_b()));
    let play_a1 = play_ref(&harness, "play-a1");
    let play_a2 = play_ref(&harness, "play-a2");
    let play_b1 = play_ref(&harness, "play-b1");
    let cap_a1 = capture_ref(&harness, "cap-a1");
    let binding_a1 = bind(
        &harness,
        &context_a().seat.unwrap(),
        &play_a1,
        BindingMode::StreamRoute,
    );
    let binding_a2 = bind(
        &harness,
        &context_a().seat.unwrap(),
        &play_a2,
        BindingMode::StreamRoute,
    );
    let binding_cap = bind(
        &harness,
        &context_a().seat.unwrap(),
        &cap_a1,
        BindingMode::StreamRoute,
    );
    let binding_b = bind(
        &harness,
        &context_b().seat.unwrap(),
        &play_b1,
        BindingMode::StreamRoute,
    );
    register_authored_role(&harness, "shell", &peer_a(), &context_a(), 120_000_000_000);
    let playback_route = harness
        .authority
        .session_routes()
        .into_iter()
        .find(|route| route.context.login.id == "login-a" && route.direction == Direction::Playback)
        .unwrap()
        .reference;
    let capture_route = harness
        .authority
        .session_routes()
        .into_iter()
        .find(|route| route.context.login.id == "login-a" && route.direction == Direction::Capture)
        .unwrap()
        .reference;

    let first = set_session_route(
        &harness,
        conn_a,
        &context_a(),
        &playback_route,
        &binding_a1,
        "playback",
        &play_a1,
    )
    .unwrap();
    assert_eq!(first["status"], "applied");
    assert_eq!(first["affected_streams"].as_array().unwrap().len(), 0);
    assert_eq!(
        harness.backend.session_default(&playback_route.id),
        Some(play_a1.clone())
    );

    let stream_follow = create_stream(&harness, conn_a, &context_a(), StreamCategory::Playback);
    let lease_follow = authorize_endpoint(&harness, conn_a, &context_a(), &play_a1, &binding_a1);
    route_stream(
        &harness,
        conn_a,
        &context_a(),
        &stream_follow,
        &binding_a1,
        &play_a1,
        &lease_follow,
        Some(&playback_route),
    )
    .unwrap();
    let stream_fixed = create_stream(&harness, conn_a, &context_a(), StreamCategory::Playback);
    let lease_fixed = authorize_endpoint(&harness, conn_a, &context_a(), &play_a1, &binding_a1);
    route_stream(
        &harness,
        conn_a,
        &context_a(),
        &stream_fixed,
        &binding_a1,
        &play_a1,
        &lease_fixed,
        None,
    )
    .unwrap();
    let stream_b = active_stream(
        &harness,
        conn_b,
        &context_b(),
        StreamCategory::Playback,
        &binding_b,
        &play_b1,
    )
    .0;

    let offer_follow = open_accepted(
        &harness,
        conn_a,
        &context_a(),
        "open_playback",
        &stream_follow,
        &binding_a1,
    );
    let (_, fd_follow) = take_media(&harness, conn_a, &offer_follow).unwrap();
    confirm_media(
        &harness,
        conn_a,
        &offer_follow,
        &fd_follow,
        StreamCategory::Playback,
    )
    .unwrap();
    let offer_fixed = open_accepted(
        &harness,
        conn_a,
        &context_a(),
        "open_playback",
        &stream_fixed,
        &binding_a1,
    );
    let (_, fd_fixed) = take_media(&harness, conn_a, &offer_fixed).unwrap();
    confirm_media(
        &harness,
        conn_a,
        &offer_fixed,
        &fd_fixed,
        StreamCategory::Playback,
    )
    .unwrap();

    let before = read_json(&harness, conn_a, None);
    let old_follow_lease = before["streams"][&stream_follow.id]["open_lease"].clone();
    let switched = set_session_route(
        &harness,
        conn_a,
        &context_a(),
        &playback_route,
        &binding_a2,
        "playback",
        &play_a2,
    )
    .unwrap();
    assert_eq!(switched["status"], "applied");
    let affected = switched["affected_streams"].as_array().unwrap();
    assert!(affected
        .iter()
        .any(|item| item["stream"]["id"] == stream_follow.id));
    assert!(!affected
        .iter()
        .any(|item| item["stream"]["id"] == stream_fixed.id));
    assert!(!affected
        .iter()
        .any(|item| item["stream"]["id"] == stream_b.id));

    let after_a = read_json(&harness, conn_a, None);
    assert_eq!(
        after_a["streams"][&stream_follow.id]["endpoint"]["id"],
        "play-a2"
    );
    assert_eq!(after_a["streams"][&stream_follow.id]["state"], "active");
    assert_ne!(
        after_a["streams"][&stream_follow.id]["open_lease"],
        old_follow_lease
    );
    assert_eq!(
        after_a["streams"][&stream_fixed.id]["endpoint"]["id"],
        "play-a1"
    );
    assert_eq!(after_a["streams"][&stream_fixed.id]["state"], "active");
    assert_eq!(
        after_a["session_routes"][&playback_route.id]["endpoint"]["id"],
        "play-a2"
    );
    assert_eq!(
        after_a["session_routes"][&playback_route.id]["binding"]["id"],
        binding_a2.id
    );
    let after_b = read_json(&harness, conn_b, None);
    assert_eq!(
        after_b["streams"][&stream_b.id]["endpoint"]["id"],
        "play-b1"
    );
    assert_eq!(after_b["streams"][&stream_b.id]["state"], "active");

    set_session_route(
        &harness,
        conn_a,
        &context_a(),
        &capture_route,
        &binding_cap,
        "capture",
        &cap_a1,
    )
    .unwrap();
    let capture_stream = create_stream(&harness, conn_a, &context_a(), StreamCategory::Capture);
    let capture_lease = authorize_endpoint(&harness, conn_a, &context_a(), &cap_a1, &binding_cap);
    route_stream(
        &harness,
        conn_a,
        &context_a(),
        &capture_stream,
        &binding_cap,
        &cap_a1,
        &capture_lease,
        Some(&capture_route),
    )
    .unwrap();
    expect_err(
        open_media(
            &harness,
            conn_a,
            &context_a(),
            "open_capture",
            &capture_stream,
            &binding_cap,
        ),
        ERR_NOT_AUTHORIZED,
    );

    harness.authority.revoke_binding(&binding_a2).unwrap();
    expect_err(
        set_session_route(
            &harness,
            conn_a,
            &context_a(),
            &playback_route,
            &binding_a2,
            "playback",
            &play_a2,
        ),
        ERR_CONFLICT,
    );
    set_nonblocking(&fd_follow);
    set_nonblocking(&fd_fixed);
    assert!(read_available(&fd_follow).contains(&b'm'));
    assert!(read_available(&fd_fixed).contains(&b'm'));
}

#[test]
fn capture_session_route_switches_only_with_new_consent() {
    let harness = setup();
    let conn_a = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let cap_a1 = capture_ref(&harness, "cap-a1");
    let cap_b1 = capture_ref(&harness, "cap-b1");
    let binding_a = bind(
        &harness,
        &context_a().seat.unwrap(),
        &cap_a1,
        BindingMode::StreamRoute,
    );
    let binding_b = bind(
        &harness,
        &context_a().seat.unwrap(),
        &cap_b1,
        BindingMode::StreamRoute,
    );
    register_authored_role(
        &harness,
        "settings",
        &peer_a(),
        &context_a(),
        120_000_000_000,
    );
    let capture_route = harness
        .authority
        .session_routes()
        .into_iter()
        .find(|route| route.context.login.id == "login-a" && route.direction == Direction::Capture)
        .unwrap()
        .reference;
    set_session_route(
        &harness,
        conn_a,
        &context_a(),
        &capture_route,
        &binding_a,
        "capture",
        &cap_a1,
    )
    .unwrap();
    let stream = create_stream(&harness, conn_a, &context_a(), StreamCategory::Capture);
    let lease = authorize_endpoint(&harness, conn_a, &context_a(), &cap_a1, &binding_a);
    route_stream(
        &harness,
        conn_a,
        &context_a(),
        &stream,
        &binding_a,
        &cap_a1,
        &lease,
        Some(&capture_route),
    )
    .unwrap();
    grant_consent(&harness, &peer_a(), StreamCategory::Capture, &cap_a1);
    let offer = open_accepted(
        &harness,
        conn_a,
        &context_a(),
        "open_capture",
        &stream,
        &binding_a,
    );
    let (_, fd) = take_media(&harness, conn_a, &offer).unwrap();
    confirm_media(&harness, conn_a, &offer, &fd, StreamCategory::Capture).unwrap();

    expect_err(
        set_session_route(
            &harness,
            conn_a,
            &context_a(),
            &capture_route,
            &binding_b,
            "capture",
            &cap_b1,
        ),
        ERR_NOT_AUTHORIZED,
    );
    let unchanged = read_json(&harness, conn_a, None);
    assert_eq!(
        unchanged["session_routes"][&capture_route.id]["endpoint"]["id"],
        "cap-a1"
    );
    assert_eq!(unchanged["streams"][&stream.id]["endpoint"]["id"], "cap-a1");
    assert_eq!(unchanged["streams"][&stream.id]["state"], "active");

    grant_consent(&harness, &peer_a(), StreamCategory::Capture, &cap_b1);
    let switched = set_session_route(
        &harness,
        conn_a,
        &context_a(),
        &capture_route,
        &binding_b,
        "capture",
        &cap_b1,
    )
    .unwrap();
    assert_eq!(switched["status"], "applied");
    let moved = read_json(&harness, conn_a, None);
    assert_eq!(moved["streams"][&stream.id]["endpoint"]["id"], "cap-b1");
    assert_eq!(moved["streams"][&stream.id]["state"], "active");
}

#[test]
fn media_offer_is_one_shot_and_only_confirms_after_handle_take() {
    let harness = setup();
    let conn_a = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let conn_same_login = harness
        .authority
        .register_connection(peer_a2(), Some(context_a()));
    let conn_b = harness
        .authority
        .register_connection(peer_b(), Some(context_b()));
    let play_a1 = play_ref(&harness, "play-a1");
    let binding_a = bind(
        &harness,
        &context_a().seat.unwrap(),
        &play_a1,
        BindingMode::StreamRoute,
    );
    let stream = create_stream(&harness, conn_a, &context_a(), StreamCategory::Playback);
    let lease = authorize_endpoint(&harness, conn_a, &context_a(), &play_a1, &binding_a);
    route_stream(
        &harness,
        conn_a,
        &context_a(),
        &stream,
        &binding_a,
        &play_a1,
        &lease,
        None,
    )
    .unwrap();
    let offer = open_accepted(
        &harness,
        conn_a,
        &context_a(),
        "open_playback",
        &stream,
        &binding_a,
    );
    expect_err(
        harness.authority.confirm_media(conn_a, &offer),
        ERR_NOT_READY,
    );
    expect_err(
        take_media(&harness, conn_same_login, &offer),
        ERR_NOT_AVAILABLE,
    );
    expect_err(take_media(&harness, conn_b, &offer), ERR_NOT_AVAILABLE);

    let (handle, fd) = take_media(&harness, conn_a, &offer).unwrap();
    assert_eq!(handle["stream"]["id"], stream.id);
    assert_eq!(handle["handle_kind"], "media_connection");
    set_nonblocking(&fd);
    assert!(read_available(&fd).is_empty());
    assert_eq!(harness.backend.committed_stream_count(), 0);
    let routed = read_json(&harness, conn_a, None);
    assert_eq!(routed["streams"][&stream.id]["state"], "routed");
    expect_err(take_media(&harness, conn_a, &offer), ERR_CONFLICT);

    let confirmed = confirm_media(&harness, conn_a, &offer, &fd, StreamCategory::Playback).unwrap();
    assert_eq!(confirmed["state"], "active");
    assert_eq!(harness.backend.committed_stream_count(), 1);
    assert_eq!(read_available(&fd), b"media");
    assert_eq!(
        harness.authority.confirm_media(conn_a, &offer).unwrap()["state"],
        "active"
    );

    let stopped = perform(
        &harness,
        conn_a,
        &context_a(),
        "stop_media",
        &stream,
        None,
        None,
        json!({}),
    )
    .unwrap();
    assert_eq!(stopped["state"], "routed");
    assert_eq!(harness.backend.open_stream_count(), 0);
    assert!(read_available(&fd).is_empty());

    let closed = perform(
        &harness,
        conn_a,
        &context_a(),
        "close_stream",
        &stream,
        None,
        None,
        json!({}),
    )
    .unwrap();
    assert_eq!(closed["state"], "stopped");
    let state = harness
        .authority
        .streams()
        .into_iter()
        .find(|item| item.reference == stream)
        .unwrap();
    assert_eq!(state.state, StreamState::Stopped);
    expect_err(
        open_media(
            &harness,
            conn_a,
            &context_a(),
            "open_playback",
            &stream,
            &binding_a,
        ),
        ERR_CONFLICT,
    );
}

#[test]
fn expired_offer_and_expired_lease_close_media_without_new_frames() {
    let harness = setup();
    let conn_a = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let cap_a1 = capture_ref(&harness, "cap-a1");
    let binding = bind(
        &harness,
        &context_a().seat.unwrap(),
        &cap_a1,
        BindingMode::StreamRoute,
    );
    grant_consent(&harness, &peer_a(), StreamCategory::Capture, &cap_a1);
    let stream = create_stream(&harness, conn_a, &context_a(), StreamCategory::Capture);
    let lease = authorize_endpoint(&harness, conn_a, &context_a(), &cap_a1, &binding);
    route_stream(
        &harness,
        conn_a,
        &context_a(),
        &stream,
        &binding,
        &cap_a1,
        &lease,
        None,
    )
    .unwrap();
    let offer = open_accepted(
        &harness,
        conn_a,
        &context_a(),
        "open_capture",
        &stream,
        &binding,
    );
    harness.clock.advance(5_000_000_001);
    expect_err(take_media(&harness, conn_a, &offer), ERR_EXPIRED);
    expect_err(harness.authority.confirm_media(conn_a, &offer), ERR_EXPIRED);
    let after_offer = read_json(&harness, conn_a, None);
    assert_eq!(after_offer["streams"][&stream.id]["state"], "routed");
    let second_stream = create_stream(&harness, conn_a, &context_a(), StreamCategory::Capture);
    let second_lease = authorize_endpoint(&harness, conn_a, &context_a(), &cap_a1, &binding);
    route_stream(
        &harness,
        conn_a,
        &context_a(),
        &second_stream,
        &binding,
        &cap_a1,
        &second_lease,
        None,
    )
    .unwrap();
    let opened = open_media(
        &harness,
        conn_a,
        &context_a(),
        "open_capture",
        &second_stream,
        &binding,
    )
    .unwrap();
    let second_offer = opened["media_offer"].as_str().unwrap().to_string();
    let (_, second_fd) = take_media(&harness, conn_a, &second_offer).unwrap();
    confirm_media(
        &harness,
        conn_a,
        &second_offer,
        &second_fd,
        StreamCategory::Capture,
    )
    .unwrap();
    set_nonblocking(&second_fd);
    assert_eq!(read_available(&second_fd), b"media");
    harness.clock.advance(30_000_000_001);
    let expired = read_json(&harness, conn_a, None);
    assert_ne!(expired["streams"][&second_stream.id]["state"], "active");
    assert_eq!(harness.backend.open_stream_count(), 0);
    assert!(read_available(&second_fd).is_empty());
}

#[test]
fn renew_media_replaces_lease_without_issuing_second_fd() {
    let harness = setup();
    let conn_a = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let play_a1 = play_ref(&harness, "play-a1");
    let binding = bind(
        &harness,
        &context_a().seat.unwrap(),
        &play_a1,
        BindingMode::StreamRoute,
    );
    let stream = create_stream(&harness, conn_a, &context_a(), StreamCategory::Playback);
    let route_lease = authorize_endpoint(&harness, conn_a, &context_a(), &play_a1, &binding);
    route_stream(
        &harness,
        conn_a,
        &context_a(),
        &stream,
        &binding,
        &play_a1,
        &route_lease,
        None,
    )
    .unwrap();
    let opened = perform_with_ttl(
        &harness,
        conn_a,
        &context_a(),
        "open_playback",
        &stream,
        Some(&binding),
        Some(10_000),
        None,
        json!({}),
    )
    .unwrap();
    let offer = opened["media_offer"].as_str().unwrap().to_string();
    let (_, fd) = take_media(&harness, conn_a, &offer).unwrap();
    confirm_media(&harness, conn_a, &offer, &fd, StreamCategory::Playback).unwrap();
    set_nonblocking(&fd);
    assert_eq!(read_available(&fd), b"media");
    let before = read_json(&harness, conn_a, None);
    let previous_lease: Ref =
        serde_json::from_value(before["streams"][&stream.id]["open_lease"].clone()).unwrap();
    harness.clock.advance(4_000_000_000);
    let renewed = perform_with_ttl(
        &harness,
        conn_a,
        &context_a(),
        "renew_media",
        &stream,
        Some(&binding),
        Some(10_000),
        None,
        json!({"previous_lease": previous_lease.clone()}),
    )
    .unwrap();
    assert_eq!(renewed["status"], "applied");
    assert_eq!(renewed["state"], "active");
    assert_eq!(renewed["new_handle"], false);
    let after = read_json(&harness, conn_a, None);
    let current_lease: Ref =
        serde_json::from_value(after["streams"][&stream.id]["open_lease"].clone()).unwrap();
    assert_ne!(current_lease, previous_lease);
    assert_eq!(harness.backend.committed_stream_count(), 1);
    expect_err(
        perform_with_ttl(
            &harness,
            conn_a,
            &context_a(),
            "renew_media",
            &stream,
            Some(&binding),
            Some(10_000),
            None,
            json!({"previous_lease": previous_lease}),
        ),
        ERR_EXPIRED,
    );
    perform(
        &harness,
        conn_a,
        &context_a(),
        "stop_media",
        &stream,
        None,
        None,
        json!({}),
    )
    .unwrap();
    expect_err(
        perform_with_ttl(
            &harness,
            conn_a,
            &context_a(),
            "renew_media",
            &stream,
            Some(&binding),
            Some(10_000),
            None,
            json!({"previous_lease": current_lease}),
        ),
        ERR_NOT_READY,
    );
}

#[test]
fn renew_media_can_renew_twice_and_new_lease_expiry_closes_media() {
    let harness = setup();
    let conn_a = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let play_a1 = play_ref(&harness, "play-a1");
    let binding = bind(
        &harness,
        &context_a().seat.unwrap(),
        &play_a1,
        BindingMode::StreamRoute,
    );
    let stream = create_stream(&harness, conn_a, &context_a(), StreamCategory::Playback);
    let route_lease = authorize_endpoint(&harness, conn_a, &context_a(), &play_a1, &binding);
    route_stream(
        &harness,
        conn_a,
        &context_a(),
        &stream,
        &binding,
        &play_a1,
        &route_lease,
        None,
    )
    .unwrap();
    let opened = perform_with_ttl(
        &harness,
        conn_a,
        &context_a(),
        "open_playback",
        &stream,
        Some(&binding),
        Some(10_000),
        None,
        json!({}),
    )
    .unwrap();
    let offer = opened["media_offer"].as_str().unwrap().to_string();
    let (_, fd) = take_media(&harness, conn_a, &offer).unwrap();
    confirm_media(&harness, conn_a, &offer, &fd, StreamCategory::Playback).unwrap();
    set_nonblocking(&fd);
    assert_eq!(read_available(&fd), b"media");
    let first = read_json(&harness, conn_a, None);
    let first_lease: Ref =
        serde_json::from_value(first["streams"][&stream.id]["open_lease"].clone()).unwrap();

    harness.clock.advance(4_000_000_000);
    let second = perform_with_ttl(
        &harness,
        conn_a,
        &context_a(),
        "renew_media",
        &stream,
        Some(&binding),
        Some(10_000),
        None,
        json!({"previous_lease": first_lease.clone()}),
    )
    .unwrap();
    assert_eq!(second["status"], "applied");
    let second_state = read_json(&harness, conn_a, None);
    let second_lease: Ref =
        serde_json::from_value(second_state["streams"][&stream.id]["open_lease"].clone()).unwrap();
    assert_ne!(second_lease, first_lease);

    harness.clock.advance(4_000_000_000);
    let third = perform_with_ttl(
        &harness,
        conn_a,
        &context_a(),
        "renew_media",
        &stream,
        Some(&binding),
        Some(10_000),
        None,
        json!({"previous_lease": second_lease.clone()}),
    )
    .unwrap();
    assert_eq!(third["status"], "applied");
    assert_eq!(third["state"], "active");
    let third_state = read_json(&harness, conn_a, None);
    let third_lease: Ref =
        serde_json::from_value(third_state["streams"][&stream.id]["open_lease"].clone()).unwrap();
    assert_ne!(third_lease, second_lease);
    expect_err(
        perform_with_ttl(
            &harness,
            conn_a,
            &context_a(),
            "renew_media",
            &stream,
            Some(&binding),
            Some(10_000),
            None,
            json!({"previous_lease": second_lease}),
        ),
        ERR_EXPIRED,
    );

    let expires_at = third["expires_at_ns"].as_u64().unwrap();
    let now = harness.clock.now_ns();
    harness.clock.advance(expires_at.saturating_sub(now));
    harness.authority.expire_due();
    assert_eq!(harness.backend.open_stream_count(), 0);
    let after = read_json(&harness, conn_a, None);
    assert_ne!(after["streams"][&stream.id]["state"], "active");
    assert!(read_available(&fd).is_empty());
}

#[test]
fn stream_level_is_independent_grant_and_hardware_level_is_system_write() {
    let harness = setup();
    let conn_a = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let conn_a2 = harness
        .authority
        .register_connection(peer_a2(), Some(context_a()));
    let conn_b = harness
        .authority
        .register_connection(peer_b(), Some(context_b()));
    let play_a1 = play_ref(&harness, "play-a1");
    let binding_a = bind(
        &harness,
        &context_a().seat.unwrap(),
        &play_a1,
        BindingMode::StreamRoute,
    );
    let binding_b = bind(
        &harness,
        &context_b().seat.unwrap(),
        &play_a1,
        BindingMode::StreamRoute,
    );
    bind(
        &harness,
        &context_a().seat.unwrap(),
        &play_ref(&harness, "play-a2"),
        BindingMode::StreamRoute,
    );
    let (stream_a, _, _, _) = active_stream(
        &harness,
        conn_a,
        &context_a(),
        StreamCategory::Playback,
        &binding_a,
        &play_a1,
    );
    active_stream(
        &harness,
        conn_b,
        &context_b(),
        StreamCategory::Playback,
        &binding_b,
        &play_a1,
    );

    let leveled = perform(
        &harness,
        conn_a,
        &context_a(),
        "set_stream_level",
        &stream_a,
        Some(&binding_a),
        None,
        json!({"percent": 40}),
    )
    .unwrap();
    assert_eq!(leveled["level"]["percent"], 40);
    assert_eq!(leveled["level"]["muted"], false);
    assert_eq!(leveled["hardware_touched"], false);
    let read = read_json(&harness, conn_a, None);
    assert_eq!(read["streams"][&stream_a.id]["level"]["percent"], 40);
    assert_eq!(
        read["playback_endpoints"][&play_a1.id]["hardware_level"]["percent"],
        80
    );
    let read_b = read_json(&harness, conn_b, None);
    let stream_b_id = read_b["streams"]
        .as_object()
        .unwrap()
        .keys()
        .next()
        .unwrap()
        .clone();
    assert_eq!(read_b["streams"][&stream_b_id]["level"]["percent"], 0);

    for bad in [
        json!({"percent": 101}),
        json!({"percent": 40, "muted": true}),
    ] {
        expect_err(
            perform(
                &harness,
                conn_a,
                &context_a(),
                "set_stream_level",
                &stream_a,
                Some(&binding_a),
                None,
                bad,
            ),
            ERR_INVALID_ARGUMENT,
        );
    }
    let muted = perform(
        &harness,
        conn_a,
        &context_a(),
        "set_stream_level",
        &stream_a,
        Some(&binding_a),
        None,
        json!({"muted": true}),
    )
    .unwrap();
    assert_eq!(muted["level"]["percent"], 40);
    assert_eq!(muted["level"]["muted"], true);

    expect_err(
        perform(
            &harness,
            conn_b,
            &context_b(),
            "set_stream_level",
            &stream_a,
            Some(&binding_b),
            None,
            json!({"percent": 10}),
        ),
        ERR_NOT_AVAILABLE,
    );
    expect_err(
        perform(
            &harness,
            conn_a2,
            &context_a(),
            "set_stream_level",
            &stream_a,
            Some(&binding_a),
            None,
            json!({"percent": 10}),
        ),
        ERR_NOT_AUTHORIZED,
    );
    assert!(harness
        .authority
        .grant_stream_level_consumer(&stream_a, conn_a2));
    perform(
        &harness,
        conn_a2,
        &context_a(),
        "set_stream_level",
        &stream_a,
        Some(&binding_a),
        None,
        json!({"percent": 30}),
    )
    .unwrap();

    register_authored_role(&harness, "shell", &peer_a(), &context_a(), 120_000_000_000);
    let ctrl_a: Ref = serde_json::from_value(
        read_json(&harness, conn_a, Some(&play_a1))["playback_endpoints"][&play_a1.id]
            ["control_ref"]
            .clone(),
    )
    .unwrap();
    let hardware_intent = json!({"control_ref": ctrl_a, "percent": 55});
    harness.authority.grant_system_permit(
        peer_a().uid,
        peer_a().process(),
        "set_hardware_level",
        play_a1.clone(),
        hardware_intent.clone(),
        60_000_000_000,
    );
    let first_lease = acquire(
        &harness,
        conn_a,
        &context_a(),
        "set_hardware_level",
        &play_a1,
        None,
        Some(30_000),
        Some(hardware_intent.clone()),
    )
    .unwrap();
    expect_err(
        acquire(
            &harness,
            conn_a,
            &context_a(),
            "set_hardware_level",
            &play_a1,
            None,
            Some(30_000),
            Some(hardware_intent.clone()),
        ),
        ERR_CONFLICT,
    );
    harness
        .authority
        .release(
            conn_a,
            luwe_audiod::protocol::ReleaseParams {
                lease: first_lease.lease,
                capability: first_lease.capability,
            },
        )
        .unwrap();
    let hardware = perform(
        &harness,
        conn_a,
        &context_a(),
        "set_hardware_level",
        &play_a1,
        None,
        Some(hardware_intent.clone()),
        hardware_intent,
    )
    .unwrap();
    assert_eq!(hardware["percent"], 55);
    assert_eq!(hardware["scope"], "system");
    let after_hw = read_json(&harness, conn_a, None);
    let play_a2 = play_ref(&harness, "play-a2");
    assert_eq!(
        after_hw["playback_endpoints"][&play_a1.id]["hardware_level"]["percent"],
        55
    );
    assert_eq!(
        after_hw["playback_endpoints"][&play_a1.id]["control_ref"]["id"],
        ctrl_a.id
    );
    assert_eq!(
        after_hw["playback_endpoints"][&play_a2.id]["hardware_level"]["percent"],
        55
    );
    assert_eq!(after_hw["streams"][&stream_a.id]["level"]["percent"], 30);
}

#[test]
fn stream_route_defers_default_selection_and_rejects_mismatched_shape() {
    let harness = setup();
    let conn_a = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let play_a1 = play_ref(&harness, "play-a1");
    let binding = bind(
        &harness,
        &context_a().seat.unwrap(),
        &play_a1,
        BindingMode::SharedEndpoint,
    );
    let stream = create_stream(&harness, conn_a, &context_a(), StreamCategory::Capture);
    let lease = authorize_endpoint(&harness, conn_a, &context_a(), &play_a1, &binding);
    let routed = route_stream(
        &harness,
        conn_a,
        &context_a(),
        &stream,
        &binding,
        &play_a1,
        &lease,
        None,
    );
    expect_err(routed, ERR_INVALID_ARGUMENT);
    expect_err(
        perform(
            &harness,
            conn_a,
            &context_a(),
            "create_stream",
            &context_b().domain,
            None,
            None,
            json!({"category": "playback"}),
        ),
        ERR_STALE_GENERATION,
    );
}

fn prepared_playback_offer(harness: &Harness, conn: u64) -> (Ref, String, OwnedFd) {
    let endpoint = play_ref(harness, "play-a1");
    let binding = bind(
        harness,
        &context_a().seat.unwrap(),
        &endpoint,
        BindingMode::StreamRoute,
    );
    let stream = create_stream(harness, conn, &context_a(), StreamCategory::Playback);
    let lease = authorize_endpoint(harness, conn, &context_a(), &endpoint, &binding);
    route_stream(
        harness,
        conn,
        &context_a(),
        &stream,
        &binding,
        &endpoint,
        &lease,
        None,
    )
    .unwrap();
    let offer = open_accepted(
        harness,
        conn,
        &context_a(),
        "open_playback",
        &stream,
        &binding,
    );
    let (_, fd) = take_media(harness, conn, &offer).unwrap();
    (stream, offer, fd)
}

fn stream_state(harness: &Harness, stream_id: &str) -> StreamState {
    harness
        .authority
        .streams()
        .into_iter()
        .find(|item| item.reference.id == stream_id)
        .expect("stream exists")
        .state
}

fn assert_quarantined_revocations_match_history(
    harness: &Harness,
    returned: &[RevocationReadback],
) {
    assert!(
        !returned.is_empty(),
        "restart must return revocation records"
    );
    assert!(
        returned.iter().all(|record| record.result == "quarantined"),
        "every record in a failed fault-group restart must be quarantined: {returned:?}"
    );
    let history = harness.authority.revocations();
    for record in returned {
        let matches = history
            .iter()
            .filter(|entry| entry.revocation_id == record.revocation_id)
            .collect::<Vec<_>>();
        assert_eq!(
            matches.len(),
            1,
            "revocation {} must appear exactly once in audit history",
            record.revocation_id
        );
        assert_eq!(
            matches[0].result, "quarantined",
            "audit history for {} must not retain stopped from an earlier close result",
            record.revocation_id
        );
        assert_eq!(
            matches[0].evidence, record.evidence,
            "audit history evidence for {} must match the returned record",
            record.revocation_id
        );
    }
}

#[test]
fn media_confirmation_without_endpoint_datagram_is_rejected() {
    let harness = setup();
    let conn = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let (stream, offer, fd) = prepared_playback_offer(&harness, conn);
    expect_err(harness.authority.confirm_media(conn, &offer), ERR_NOT_READY);
    assert_eq!(harness.backend.committed_stream_count(), 0);
    assert_eq!(stream_state(&harness, &stream.id), StreamState::Routed);
    drop(fd);
}

#[test]
fn media_confirmation_on_closed_endpoint_is_rejected() {
    let harness = setup();
    let conn = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let (stream, offer, fd) = prepared_playback_offer(&harness, conn);
    drop(fd);
    expect_err(
        harness.authority.confirm_media(conn, &offer),
        ERR_NOT_AVAILABLE,
    );
    assert_eq!(harness.backend.committed_stream_count(), 0);
    assert_eq!(stream_state(&harness, &stream.id), StreamState::Routed);
}

#[test]
fn media_confirmation_wrong_direction_is_rejected() {
    let harness = setup();
    let conn = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let (stream, offer, fd) = prepared_playback_offer(&harness, conn);
    send_confirm_frame(&fd, &offer, "capture").unwrap();
    expect_err(
        harness.authority.confirm_media(conn, &offer),
        ERR_NOT_AUTHORIZED,
    );
    assert_eq!(harness.backend.committed_stream_count(), 0);
    assert_eq!(stream_state(&harness, &stream.id), StreamState::Routed);

    send_confirm_frame(&fd, &offer, "playback").unwrap();
    let confirmed = harness.authority.confirm_media(conn, &offer).unwrap();
    assert_eq!(confirmed["state"], "active");
    assert_eq!(harness.backend.committed_stream_count(), 1);
    assert_eq!(stream_state(&harness, &stream.id), StreamState::Active);
}

#[test]
fn media_confirmation_rejects_unverifiable_process_instance() {
    let harness = setup();
    let conn = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let (stream, offer, fd) = prepared_playback_offer(&harness, conn);
    harness.liveness.mark_unverifiable(peer_a().process());
    send_confirm_frame(&fd, &offer, "playback").unwrap();
    expect_err(
        harness.authority.confirm_media(conn, &offer),
        ERR_UNAUTHENTICATED,
    );
    assert_eq!(harness.backend.committed_stream_count(), 0);
    assert_eq!(stream_state(&harness, &stream.id), StreamState::Routed);
    drop(fd);
}

struct CaptureContention {
    harness: Harness,
    conn_a: u64,
    conn_b: u64,
    stream_a: Ref,
    stream_b: Ref,
    binding_a: Ref,
    binding_b: Ref,
}

fn capture_contention() -> CaptureContention {
    let harness = setup();
    let conn_a = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let conn_b = harness
        .authority
        .register_connection(peer_b(), Some(context_b()));
    let cap_a1 = capture_ref(&harness, "cap-a1");
    let binding_a = bind(
        &harness,
        &context_a().seat.unwrap(),
        &cap_a1,
        BindingMode::StreamRoute,
    );
    let binding_b = bind(
        &harness,
        &context_b().seat.unwrap(),
        &cap_a1,
        BindingMode::StreamRoute,
    );
    grant_consent(&harness, &peer_a(), StreamCategory::Capture, &cap_a1);
    grant_consent(&harness, &peer_b(), StreamCategory::Capture, &cap_a1);
    let (stream_a, _, _, _) = active_stream(
        &harness,
        conn_a,
        &context_a(),
        StreamCategory::Capture,
        &binding_a,
        &cap_a1,
    );
    let stream_b = create_stream(&harness, conn_b, &context_b(), StreamCategory::Capture);
    let lease_b = authorize_endpoint(&harness, conn_b, &context_b(), &cap_a1, &binding_b);
    route_stream(
        &harness,
        conn_b,
        &context_b(),
        &stream_b,
        &binding_b,
        &cap_a1,
        &lease_b,
        None,
    )
    .unwrap();
    CaptureContention {
        harness,
        conn_a,
        conn_b,
        stream_a,
        stream_b,
        binding_a,
        binding_b,
    }
}

fn stop_media_result(contention: &CaptureContention) -> Json {
    perform(
        &contention.harness,
        contention.conn_a,
        &context_a(),
        "stop_media",
        &contention.stream_a,
        None,
        None,
        json!({}),
    )
    .unwrap()
}

fn capture_offer_for_b(contention: &CaptureContention) -> Result<Json, ProtocolError> {
    open_media(
        &contention.harness,
        contention.conn_b,
        &context_b(),
        "open_capture",
        &contention.stream_b,
        &contention.binding_b,
    )
}

#[test]
fn close_failure_keeps_capture_reservation_and_quarantine() {
    let contention = capture_contention();
    contention
        .harness
        .backend
        .set_close_failure(Some("simulated backend close failure"));
    let stopped = stop_media_result(&contention);
    assert_eq!(stopped["status"], "unknown");
    assert_eq!(stopped["state"], "quarantined");
    assert_eq!(contention.harness.backend.open_stream_count(), 1);
    expect_err(capture_offer_for_b(&contention), ERR_CONFLICT);
    expect_err(
        open_media(
            &contention.harness,
            contention.conn_a,
            &context_a(),
            "open_capture",
            &contention.stream_a,
            &contention.binding_a,
        ),
        ERR_CONFLICT,
    );
    assert_eq!(
        stream_state(&contention.harness, &contention.stream_a.id),
        StreamState::Active,
        "an unverified close must not be recorded as stopped"
    );

    contention.harness.backend.set_close_failure(None);
    let retried = stop_media_result(&contention);
    assert_eq!(retried["status"], "applied");
    assert_eq!(contention.harness.backend.open_stream_count(), 0);
    let offer =
        capture_offer_for_b(&contention).expect("reservation is released after a verified close");
    assert_eq!(offer["status"], "accepted");
}

#[test]
fn ignored_link_close_keeps_capture_reservation() {
    let contention = capture_contention();
    contention.harness.backend.set_link_close_ignored(true);
    let stopped = stop_media_result(&contention);
    assert_eq!(stopped["status"], "unknown");
    assert_eq!(stopped["state"], "quarantined");
    assert_eq!(
        contention.harness.backend.open_stream_count(),
        1,
        "a lingering graph link must not be treated as closed"
    );
    expect_err(capture_offer_for_b(&contention), ERR_CONFLICT);
}

#[test]
fn unclosed_buffer_keeps_capture_reservation() {
    let contention = capture_contention();
    contention.harness.backend.set_buffer_closed(false);
    let stopped = stop_media_result(&contention);
    assert_eq!(stopped["status"], "unknown");
    assert_eq!(stopped["state"], "quarantined");
    expect_err(capture_offer_for_b(&contention), ERR_CONFLICT);
    assert_eq!(
        stream_state(&contention.harness, &contention.stream_a.id),
        StreamState::Active,
        "missing buffered-close evidence must not release the stream"
    );
}

#[test]
fn lagging_close_without_buffer_evidence_quarantines_within_c_r5_window() {
    let contention = capture_contention();
    contention.harness.backend.set_buffer_closed(false);
    contention
        .harness
        .backend
        .set_close_delay(Some(std::time::Duration::from_millis(300)));
    let started = std::time::Instant::now();
    let stopped = stop_media_result(&contention);
    let elapsed = started.elapsed();
    assert!(
        elapsed < std::time::Duration::from_millis(500),
        "incomplete close evidence must settle inside the C-R5 window, took {elapsed:?}"
    );
    assert_eq!(stopped["status"], "unknown");
    assert_eq!(stopped["state"], "quarantined");
    assert_eq!(
        stream_state(&contention.harness, &contention.stream_a.id),
        StreamState::Active,
        "a late or missing close proof must not be recorded as stopped"
    );
    expect_err(capture_offer_for_b(&contention), ERR_CONFLICT);
}

#[test]
fn restart_with_close_failure_keeps_capture_reservation_and_reports_quarantined() {
    let contention = capture_contention();
    contention.harness.backend.set_buffer_closed(false);
    let records = contention.harness.authority.restart_service();
    let stream_records = records
        .iter()
        .filter(|record| {
            record
                .stream
                .as_ref()
                .map(|stream| stream.id == contention.stream_a.id)
                .unwrap_or(false)
        })
        .collect::<Vec<_>>();
    assert!(!stream_records.is_empty());
    assert!(
        stream_records
            .iter()
            .all(|record| record.result != "stopped"),
        "restart with missing close evidence must not report stopped: {stream_records:?}"
    );
    assert!(
        stream_records
            .iter()
            .any(|record| record.result == "quarantined"),
        "restart with missing close evidence must report quarantined: {stream_records:?}"
    );
    assert_quarantined_revocations_match_history(&contention.harness, &records);
    assert_eq!(
        stream_state(&contention.harness, &contention.stream_a.id),
        StreamState::Active,
        "missing close evidence must not rewrite the stream as stopped"
    );
    expect_err(capture_offer_for_b(&contention), ERR_CONFLICT);
}

#[test]
fn restart_with_graph_failure_keeps_capture_reservation_and_reports_quarantined() {
    let contention = capture_contention();
    contention
        .harness
        .backend
        .set_restart_failure(Some("graph final readback lag"));
    let records = contention.harness.authority.restart_service();
    let stream_records = records
        .iter()
        .filter(|record| {
            record
                .stream
                .as_ref()
                .map(|stream| stream.id == contention.stream_a.id)
                .unwrap_or(false)
        })
        .collect::<Vec<_>>();
    assert!(!stream_records.is_empty());
    assert!(
        stream_records
            .iter()
            .all(|record| record.result != "stopped"),
        "failed graph restart must not report stopped: {stream_records:?}"
    );
    assert!(
        stream_records.iter().any(|record| {
            record.result == "quarantined"
                && record
                    .evidence
                    .contains("graph restart evidence unavailable")
        }),
        "failed graph restart must retain quarantine evidence: {stream_records:?}"
    );
    assert_quarantined_revocations_match_history(&contention.harness, &records);
    expect_err(capture_offer_for_b(&contention), ERR_CONFLICT);
}

struct RestartGroupFixture {
    harness: Harness,
    conn_b: u64,
    capture_stream: Ref,
    playback_stream: Ref,
    capture_fd: OwnedFd,
    playback_fd: OwnedFd,
    contender_stream: Ref,
    contender_binding: Ref,
}

fn restart_group_fixture() -> RestartGroupFixture {
    let harness = setup();
    let conn_a = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let conn_b = harness
        .authority
        .register_connection(peer_b(), Some(context_b()));
    let cap_a1 = capture_ref(&harness, "cap-a1");
    let play_a1 = play_ref(&harness, "play-a1");
    let capture_binding = bind(
        &harness,
        &context_a().seat.unwrap(),
        &cap_a1,
        BindingMode::StreamRoute,
    );
    let playback_binding = bind(
        &harness,
        &context_a().seat.unwrap(),
        &play_a1,
        BindingMode::StreamRoute,
    );
    let contender_binding = bind(
        &harness,
        &context_b().seat.unwrap(),
        &cap_a1,
        BindingMode::StreamRoute,
    );
    grant_consent(&harness, &peer_a(), StreamCategory::Capture, &cap_a1);
    grant_consent(&harness, &peer_b(), StreamCategory::Capture, &cap_a1);
    let (capture_stream, _, _, capture_fd) = active_stream(
        &harness,
        conn_a,
        &context_a(),
        StreamCategory::Capture,
        &capture_binding,
        &cap_a1,
    );
    let (playback_stream, _, _, playback_fd) = active_stream(
        &harness,
        conn_a,
        &context_a(),
        StreamCategory::Playback,
        &playback_binding,
        &play_a1,
    );
    let contender_stream = create_stream(&harness, conn_b, &context_b(), StreamCategory::Capture);
    let lease_b = authorize_endpoint(&harness, conn_b, &context_b(), &cap_a1, &contender_binding);
    route_stream(
        &harness,
        conn_b,
        &context_b(),
        &contender_stream,
        &contender_binding,
        &cap_a1,
        &lease_b,
        None,
    )
    .unwrap();
    RestartGroupFixture {
        harness,
        conn_b,
        capture_stream,
        playback_stream,
        capture_fd,
        playback_fd,
        contender_stream,
        contender_binding,
    }
}

fn wait_fd_closed(fd: &OwnedFd, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        let mut pollfd = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: pollfd points to one valid descriptor owned by the test.
        let rc = unsafe { libc::poll(&mut pollfd, 1, 5) };
        if rc > 0 {
            let mut byte = [0u8; 1];
            // SAFETY: fd is an open socket descriptor and byte is one writable byte.
            let count = unsafe { libc::read(fd.as_raw_fd(), byte.as_mut_ptr().cast(), 1) };
            if count == 0 {
                return true;
            }
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn restart_fences_two_live_streams_and_shares_one_fault_group_deadline() {
    let fixture = restart_group_fixture();
    fixture
        .harness
        .backend
        .set_close_delay(Some(Duration::from_millis(400)));
    let RestartGroupFixture {
        harness,
        conn_b,
        capture_stream,
        playback_stream,
        capture_fd,
        playback_fd,
        contender_stream,
        contender_binding,
    } = fixture;
    set_nonblocking(&capture_fd);
    set_nonblocking(&playback_fd);
    assert_eq!(read_available(&capture_fd), b"media");
    assert_eq!(read_available(&playback_fd), b"media");

    let started = Instant::now();
    let worker = std::thread::spawn(move || {
        let records = harness.authority.restart_service();
        (harness, records)
    });
    assert!(
        wait_fd_closed(&capture_fd, Duration::from_millis(200)),
        "capture gate must close before waiting on any other stream"
    );
    assert!(
        wait_fd_closed(&playback_fd, Duration::from_millis(200)),
        "playback gate must close before waiting on any other stream"
    );
    let (harness, records) = worker.join().expect("restart thread must finish");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(500),
        "all live stream fences must share one C-R5 fault-group window, took {elapsed:?}"
    );
    for stream in [&capture_stream, &playback_stream] {
        let record = records
            .iter()
            .find(|record| {
                record
                    .stream
                    .as_ref()
                    .map(|item| item.id == stream.id)
                    .unwrap_or(false)
            })
            .unwrap_or_else(|| panic!("missing restart revocation for stream {stream:?}"));
        assert_eq!(
            record.result, "quarantined",
            "streams without verified close/restart evidence must be quarantined"
        );
    }
    assert_quarantined_revocations_match_history(&harness, &records);
    expect_err(
        open_media(
            &harness,
            conn_b,
            &context_b(),
            "open_capture",
            &contender_stream,
            &contender_binding,
        ),
        ERR_CONFLICT,
    );
}

#[test]
fn restart_counts_backend_restart_in_shared_fault_group_window() {
    let fixture = restart_group_fixture();
    fixture
        .harness
        .backend
        .set_close_delay(Some(Duration::from_millis(120)));
    fixture
        .harness
        .backend
        .set_restart_delay(Some(Duration::from_millis(300)));
    let RestartGroupFixture {
        harness,
        conn_b,
        capture_stream,
        playback_stream,
        contender_stream,
        contender_binding,
        ..
    } = fixture;
    let started = Instant::now();
    let records = harness.authority.restart_service();
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(500),
        "backend restart must share the fault-group C-R5 window instead of opening a new one, took {elapsed:?}"
    );
    for stream in [&capture_stream, &playback_stream] {
        let record = records
            .iter()
            .find(|record| {
                record
                    .stream
                    .as_ref()
                    .map(|item| item.id == stream.id)
                    .unwrap_or(false)
            })
            .unwrap_or_else(|| panic!("missing restart revocation for stream {stream:?}"));
        assert_eq!(
            record.result, "quarantined",
            "graph restart deadline exhaustion must quarantine close results"
        );
        assert!(
            record
                .evidence
                .contains("graph restart evidence unavailable"),
            "quarantine evidence must name the failed graph restart: {}",
            record.evidence
        );
    }
    assert_quarantined_revocations_match_history(&harness, &records);
    expect_err(
        open_media(
            &harness,
            conn_b,
            &context_b(),
            "open_capture",
            &contender_stream,
            &contender_binding,
        ),
        ERR_CONFLICT,
    );
}
