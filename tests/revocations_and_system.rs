mod common;

use common::*;
use luwe_audiod::adapters::GraphSnapshot;
use luwe_audiod::model::{BindingMode, Direction, HardwareLevel, StreamCategory, StreamState};
use luwe_audiod::protocol::{
    ProtocolError, Ref, ERR_AUTHORITY_UNAVAILABLE, ERR_CONFLICT, ERR_NOT_AUTHORIZED,
    ERR_NOT_AVAILABLE, ERR_REQUEST_EXPIRED, ERR_STALE_GENERATION, ERR_UNAUTHENTICATED,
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

fn refresh_card_a(graph: &mut GraphSnapshot, tag: &str) {
    let card_tag = format!("card-a-{tag}");
    let id_tag = |id: &str| format!("{id}-{tag}");
    for card in graph
        .cards
        .iter_mut()
        .filter(|item| item.reference.id == "card-a")
    {
        card.reference.generation = card_tag.clone();
        card.hardware_generation = format!("hw-a-{tag}");
        if let Some(profile) = card.active_profile.as_mut() {
            profile.generation = id_tag(&profile.id);
        }
    }
    for profile in graph
        .profiles
        .iter_mut()
        .filter(|item| item.card.id == "card-a")
    {
        profile.reference.generation = id_tag(&profile.reference.id);
        profile.card.generation = card_tag.clone();
        for port in &mut profile.ports {
            port.generation = id_tag(&port.id);
        }
        for endpoint in &mut profile.endpoints {
            endpoint.generation = id_tag(&endpoint.id);
        }
    }
    for port in graph
        .ports
        .iter_mut()
        .filter(|item| item.card.id == "card-a")
    {
        port.reference.generation = id_tag(&port.reference.id);
        port.card.generation = card_tag.clone();
        for profile in &mut port.profiles {
            profile.generation = id_tag(&profile.id);
        }
    }
    for endpoint in graph
        .playback_endpoints
        .iter_mut()
        .filter(|item| item.card.as_ref().map(|card| card.id.as_str()) == Some("card-a"))
    {
        endpoint.reference.generation = id_tag(&endpoint.reference.id);
        if let Some(card) = endpoint.card.as_mut() {
            card.generation = card_tag.clone();
        }
        if let Some(profile) = endpoint.profile.as_mut() {
            profile.generation = id_tag(&profile.id);
        }
        if let Some(port) = endpoint.port.as_mut() {
            port.generation = id_tag(&port.id);
        }
    }
    for endpoint in graph
        .capture_endpoints
        .iter_mut()
        .filter(|item| item.card.as_ref().map(|card| card.id.as_str()) == Some("card-a"))
    {
        endpoint.reference.generation = id_tag(&endpoint.reference.id);
        if let Some(card) = endpoint.card.as_mut() {
            card.generation = card_tag.clone();
        }
        if let Some(profile) = endpoint.profile.as_mut() {
            profile.generation = id_tag(&profile.id);
        }
        if let Some(port) = endpoint.port.as_mut() {
            port.generation = id_tag(&port.id);
        }
    }
    for endpoint in graph
        .monitor_endpoints
        .iter_mut()
        .filter(|item| item.playback_endpoint.id == "play-a1")
    {
        endpoint.reference.generation = id_tag(&endpoint.reference.id);
        endpoint.playback_endpoint.generation = id_tag(&endpoint.playback_endpoint.id);
    }
    for control in graph
        .hardware_controls
        .iter_mut()
        .filter(|item| item.reference.id == "ctrl-a" || item.reference.id == "ctrl-cap-a")
    {
        control.reference.generation = id_tag(&control.reference.id);
    }
}

#[test]
fn lock_revokes_login_effects_without_touching_other_seat() {
    let harness = setup();
    let conn_a = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let conn_b = harness
        .authority
        .register_connection(peer_b(), Some(context_b()));
    let play_a1 = play_ref(&harness, "play-a1");
    let play_b1 = play_ref(&harness, "play-b1");
    let binding_a = bind(
        &harness,
        &context_a().seat.unwrap(),
        &play_a1,
        BindingMode::StreamRoute,
    );
    let binding_b = bind(
        &harness,
        &context_b().seat.unwrap(),
        &play_b1,
        BindingMode::StreamRoute,
    );
    let (stream_a, _, _, fd_a) = active_stream(
        &harness,
        conn_a,
        &context_a(),
        StreamCategory::Playback,
        &binding_a,
        &play_a1,
    );
    let (stream_b, _, _, fd_b) = active_stream(
        &harness,
        conn_b,
        &context_b(),
        StreamCategory::Playback,
        &binding_b,
        &play_b1,
    );
    set_nonblocking(&fd_a);
    set_nonblocking(&fd_b);
    assert_eq!(read_available(&fd_a), b"media");
    assert_eq!(read_available(&fd_b), b"media");
    assert_eq!(harness.backend.open_stream_count(), 2);

    let records = harness.authority.lock_login("login-a");
    assert!(records.iter().any(|item| {
        item.stream.as_ref().map(|stream| stream.id.as_str()) == Some(stream_a.id.as_str())
            && item.result == "stopped"
    }));
    assert_eq!(harness.backend.open_stream_count(), 1);
    assert!(read_available(&fd_a).is_empty());
    let after_lock = read_json(&harness, conn_a, None);
    assert!(after_lock["streams"].get(&stream_a.id).is_some());
    let state_a = harness
        .authority
        .streams()
        .into_iter()
        .find(|item| item.reference == stream_a)
        .unwrap();
    assert_eq!(state_a.state, StreamState::Suspended);
    let state_b = harness
        .authority
        .streams()
        .into_iter()
        .find(|item| item.reference == stream_b)
        .unwrap();
    assert_eq!(state_b.state, StreamState::Active);
    assert_eq!(
        read_json(&harness, conn_b, None)["streams"][&stream_b.id]["state"],
        "active"
    );
    expect_err(
        acquire(
            &harness,
            conn_a,
            &context_a(),
            "create_stream",
            &context_a().domain,
            None,
            None,
            None,
        ),
        ERR_NOT_AUTHORIZED,
    );
    expect_err(
        open_media(
            &harness,
            conn_a,
            &context_a(),
            "open_playback",
            &stream_a,
            &binding_a,
        ),
        ERR_NOT_AUTHORIZED,
    );

    harness.authority.unlock_login("login-a");
    let after_unlock = read_json(&harness, conn_a, None);
    assert_eq!(after_unlock["streams"][&stream_a.id]["state"], "suspended");
    expect_err(
        open_media(
            &harness,
            conn_a,
            &context_a(),
            "open_playback",
            &stream_a,
            &binding_a,
        ),
        ERR_CONFLICT,
    );
    let endpoint_lease = authorize_endpoint(&harness, conn_a, &context_a(), &play_a1, &binding_a);
    route_stream(
        &harness,
        conn_a,
        &context_a(),
        &stream_a,
        &binding_a,
        &play_a1,
        &endpoint_lease,
        None,
    )
    .unwrap();
    let offer = open_media(
        &harness,
        conn_a,
        &context_a(),
        "open_playback",
        &stream_a,
        &binding_a,
    )
    .unwrap();
    let offer_id = offer["media_offer"].as_str().unwrap().to_string();
    let (_, new_fd) = take_media(&harness, conn_a, &offer_id).unwrap();
    confirm_media(
        &harness,
        conn_a,
        &offer_id,
        &new_fd,
        StreamCategory::Playback,
    )
    .unwrap();
    set_nonblocking(&new_fd);
    assert_eq!(read_available(&new_fd), b"media");
    assert!(read_available(&fd_a).is_empty());
    assert_eq!(harness.backend.open_stream_count(), 2);
}

#[test]
fn logout_stops_streams_and_drops_routes_and_roles() {
    let harness = setup();
    let conn_a = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let conn_b = harness
        .authority
        .register_connection(peer_b(), Some(context_b()));
    let play_a1 = play_ref(&harness, "play-a1");
    let play_b1 = play_ref(&harness, "play-b1");
    let binding_a = bind(
        &harness,
        &context_a().seat.unwrap(),
        &play_a1,
        BindingMode::StreamRoute,
    );
    let binding_b = bind(
        &harness,
        &context_b().seat.unwrap(),
        &play_b1,
        BindingMode::StreamRoute,
    );
    register_authored_role(&harness, "shell", &peer_a(), &context_a(), 120_000_000_000);
    let (stream_a, _, _, _) = active_stream(
        &harness,
        conn_a,
        &context_a(),
        StreamCategory::Playback,
        &binding_a,
        &play_a1,
    );
    let (stream_b, _, _, fd_b) = active_stream(
        &harness,
        conn_b,
        &context_b(),
        StreamCategory::Playback,
        &binding_b,
        &play_b1,
    );
    set_nonblocking(&fd_b);
    assert_eq!(read_available(&fd_b), b"media");

    let records = harness.authority.logout("login-a");
    assert!(records.iter().any(|item| {
        item.stream.as_ref().map(|stream| stream.id.as_str()) == Some(stream_a.id.as_str())
    }));
    assert_eq!(harness.backend.open_stream_count(), 1);
    let state_a = harness
        .authority
        .streams()
        .into_iter()
        .find(|item| item.reference == stream_a)
        .unwrap();
    assert_eq!(state_a.state, StreamState::Stopped);
    assert!(harness
        .authority
        .session_routes()
        .iter()
        .all(|route| route.context.login.id != "login-a"));
    let read_after_logout = read_json(&harness, conn_a, None);
    assert!(read_after_logout["streams"].as_object().unwrap().is_empty());
    expect_err(
        acquire(
            &harness,
            conn_a,
            &context_a(),
            "create_stream",
            &context_a().domain,
            None,
            None,
            None,
        ),
        ERR_UNAUTHENTICATED,
    );
    assert_eq!(
        read_json(&harness, conn_b, None)["streams"][&stream_b.id]["state"],
        "active"
    );
    perform(
        &harness,
        conn_b,
        &context_b(),
        "stop_media",
        &stream_b,
        None,
        None,
        json!({}),
    )
    .unwrap();
}

#[test]
fn seat_retirement_only_releases_that_departure() {
    let harness = setup();
    let conn_a = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let conn_b = harness
        .authority
        .register_connection(peer_b(), Some(context_b()));
    let play_a1 = play_ref(&harness, "play-a1");
    let play_b1 = play_ref(&harness, "play-b1");
    let binding_a = bind(
        &harness,
        &context_a().seat.unwrap(),
        &play_a1,
        BindingMode::StreamRoute,
    );
    let binding_b = bind(
        &harness,
        &context_b().seat.unwrap(),
        &play_b1,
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
    let (stream_b, _, _, _) = active_stream(
        &harness,
        conn_b,
        &context_b(),
        StreamCategory::Playback,
        &binding_b,
        &play_b1,
    );
    let records = harness.authority.seat_retired("seat-a");
    assert!(records.iter().any(|item| {
        item.stream.as_ref().map(|stream| stream.id.as_str()) == Some(stream_a.id.as_str())
    }));
    assert_eq!(harness.backend.open_stream_count(), 1);
    let state_a = harness
        .authority
        .streams()
        .into_iter()
        .find(|item| item.reference == stream_a)
        .unwrap();
    assert_eq!(state_a.state, StreamState::Suspended);
    assert!(harness.authority.bindings().iter().all(|binding| binding
        .seat
        .as_ref()
        .map(|seat| seat.id.as_str())
        != Some("seat-a")));
    expect_err(
        acquire(
            &harness,
            conn_a,
            &context_a(),
            "authorize_route_endpoint",
            &play_a1,
            Some(&binding_a),
            Some(30_000),
            None,
        ),
        ERR_NOT_AVAILABLE,
    );
    assert_eq!(
        read_json(&harness, conn_b, None)["streams"][&stream_b.id]["state"],
        "active"
    );
}

#[test]
fn card_unplug_replug_uses_new_generations_without_migrating_streams() {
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
    let play_b1 = play_ref(&harness, "play-b1");
    let binding_b = bind(
        &harness,
        &context_b().seat.unwrap(),
        &play_b1,
        BindingMode::StreamRoute,
    );
    let (stream_a, _, _, fd_a) = active_stream(
        &harness,
        conn_a,
        &context_a(),
        StreamCategory::Playback,
        &binding_a,
        &play_a1,
    );
    let (stream_b, _, _, fd_b) = active_stream(
        &harness,
        conn_b,
        &context_b(),
        StreamCategory::Playback,
        &binding_b,
        &play_b1,
    );
    set_nonblocking(&fd_a);
    set_nonblocking(&fd_b);
    assert_eq!(read_available(&fd_a), b"media");
    assert_eq!(read_available(&fd_b), b"media");

    let records = harness.authority.remove_card("card-a");
    assert!(records.iter().any(|item| {
        item.stream.as_ref().map(|stream| stream.id.as_str()) == Some(stream_a.id.as_str())
    }));
    assert_eq!(harness.backend.open_stream_count(), 1);
    assert!(read_available(&fd_a).is_empty());
    let state_a = harness
        .authority
        .streams()
        .into_iter()
        .find(|item| item.reference == stream_a)
        .unwrap();
    assert_eq!(state_a.state, StreamState::Suspended);
    assert!(read_a_card_missing(&harness, conn_a));

    let mut replug = fixture_graph();
    refresh_card_a(&mut replug, "2");
    let new_cards = harness.authority.replug_card(replug);
    assert!(new_cards
        .iter()
        .any(|item| item.id == "card-a" && item.generation == "card-a-2"));
    assert_eq!(harness.backend.open_stream_count(), 1);
    assert_eq!(
        read_json(&harness, conn_b, None)["streams"][&stream_b.id]["state"],
        "active"
    );
    let new_card_a = card_ref(&harness, "card-a");
    let new_play_a1 = play_ref(&harness, "play-a1");
    assert_eq!(new_card_a.generation, "card-a-2");
    assert_eq!(new_play_a1.generation, "play-a1-2");
    expect_err(
        acquire(
            &harness,
            conn_a,
            &context_a(),
            "authorize_route_endpoint",
            &play_a1,
            Some(&binding_a),
            Some(30_000),
            None,
        ),
        ERR_STALE_GENERATION,
    );
    let _ = binding_card_a;
    let new_binding_card = bind(
        &harness,
        &context_a().seat.unwrap(),
        &new_card_a,
        BindingMode::ExclusiveCard,
    );
    let new_binding_play = bind(
        &harness,
        &context_a().seat.unwrap(),
        &new_play_a1,
        BindingMode::StreamRoute,
    );
    assert_eq!(
        harness
            .authority
            .streams()
            .into_iter()
            .find(|item| item.reference == stream_a)
            .unwrap()
            .state,
        StreamState::Suspended
    );
    let endpoint_lease = authorize_endpoint(
        &harness,
        conn_a,
        &context_a(),
        &new_play_a1,
        &new_binding_play,
    );
    route_stream(
        &harness,
        conn_a,
        &context_a(),
        &stream_a,
        &new_binding_play,
        &new_play_a1,
        &endpoint_lease,
        None,
    )
    .unwrap();
    let offer = open_media(
        &harness,
        conn_a,
        &context_a(),
        "open_playback",
        &stream_a,
        &new_binding_play,
    )
    .unwrap();
    let offer_id = offer["media_offer"].as_str().unwrap().to_string();
    let (_, new_fd) = take_media(&harness, conn_a, &offer_id).unwrap();
    confirm_media(
        &harness,
        conn_a,
        &offer_id,
        &new_fd,
        StreamCategory::Playback,
    )
    .unwrap();
    set_nonblocking(&new_fd);
    assert_eq!(read_available(&new_fd), b"media");
    assert!(read_available(&fd_a).is_empty());
    let _ = new_binding_card;
}

fn read_a_card_missing(harness: &Harness, conn_a: u64) -> bool {
    let read = read_json(harness, conn_a, None);
    read["cards"].get("card-a").is_none()
}

#[test]
fn profile_switch_suspends_card_streams_and_publishes_new_endpoint_generations() {
    let harness = setup();
    let conn_a = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let conn_b = harness
        .authority
        .register_connection(peer_b(), Some(context_b()));
    let card_a = card_ref(&harness, "card-a");
    let play_a1 = play_ref(&harness, "play-a1");
    let binding_card = bind(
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
    let play_b1 = play_ref(&harness, "play-b1");
    let binding_b = bind(
        &harness,
        &context_b().seat.unwrap(),
        &play_b1,
        BindingMode::StreamRoute,
    );
    let (stream_a, _, _, fd_a) = active_stream(
        &harness,
        conn_a,
        &context_a(),
        StreamCategory::Playback,
        &binding_a,
        &play_a1,
    );
    let (stream_b, _, _, fd_b) = active_stream(
        &harness,
        conn_b,
        &context_b(),
        StreamCategory::Playback,
        &binding_b,
        &play_b1,
    );
    set_nonblocking(&fd_a);
    set_nonblocking(&fd_b);
    assert_eq!(read_available(&fd_a), b"media");
    assert_eq!(read_available(&fd_b), b"media");
    register_authored_role(&harness, "shell", &peer_a(), &context_a(), 120_000_000_000);
    let profile_a2 = profile_ref(&harness.graph, "profile-a2");
    let intent = json!({"profile": profile_a2.clone()});
    harness.authority.grant_system_permit(
        peer_a().uid,
        peer_a().process(),
        "set_profile",
        card_a.clone(),
        intent.clone(),
        60_000_000_000,
    );
    let applied = perform(
        &harness,
        conn_a,
        &context_a(),
        "set_profile",
        &card_a,
        None,
        Some(intent.clone()),
        intent,
    )
    .unwrap();
    assert_eq!(applied["status"], "applied");
    assert_eq!(applied["profile"]["id"], "profile-a2");
    assert_eq!(harness.backend.open_stream_count(), 1);
    assert!(read_available(&fd_a).is_empty());
    assert_eq!(
        read_json(&harness, conn_b, None)["streams"][&stream_b.id]["state"],
        "active"
    );
    let state_a = harness
        .authority
        .streams()
        .into_iter()
        .find(|item| item.reference == stream_a)
        .unwrap();
    assert_eq!(state_a.state, StreamState::Suspended);
    assert!(state_a.endpoint.is_none());

    let new_card = card_ref(&harness, "card-a");
    let new_play_a2 = play_ref(&harness, "play-a2");
    assert_ne!(new_play_a2.generation, play_a1.generation);
    let (playback_now, _, _) = harness.authority.endpoints();
    assert!(
        !playback_now
            .iter()
            .find(|item| item.reference.id == "play-a1")
            .unwrap()
            .is_available
    );
    assert!(
        playback_now
            .iter()
            .find(|item| item.reference.id == "play-a2")
            .unwrap()
            .is_available
    );
    assert!(
        harness
            .authority
            .cards()
            .into_iter()
            .find(|item| item.reference.id == "card-a")
            .unwrap()
            .active_profile
            .as_ref()
            .map(|item| item.id.as_str())
            == Some("profile-a2")
    );
    let _ = (binding_card, binding_a);
    let binding_new_card = bind(
        &harness,
        &context_a().seat.unwrap(),
        &new_card,
        BindingMode::ExclusiveCard,
    );
    let binding_new_play = bind(
        &harness,
        &context_a().seat.unwrap(),
        &new_play_a2,
        BindingMode::StreamRoute,
    );
    let endpoint_lease = authorize_endpoint(
        &harness,
        conn_a,
        &context_a(),
        &new_play_a2,
        &binding_new_play,
    );
    route_stream(
        &harness,
        conn_a,
        &context_a(),
        &stream_a,
        &binding_new_play,
        &new_play_a2,
        &endpoint_lease,
        None,
    )
    .unwrap();
    let _ = binding_new_card;
}

#[test]
fn failed_profile_switch_quarantines_instead_of_rolling_back() {
    let harness = setup();
    let conn_a = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let card_a = card_ref(&harness, "card-a");
    let play_a1 = play_ref(&harness, "play-a1");
    let binding_a = bind(
        &harness,
        &context_a().seat.unwrap(),
        &play_a1,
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
    register_authored_role(&harness, "shell", &peer_a(), &context_a(), 120_000_000_000);
    let profile_a2 = profile_ref(&harness.graph, "profile-a2");
    let intent = json!({"profile": profile_a2});
    harness.authority.grant_system_permit(
        peer_a().uid,
        peer_a().process(),
        "set_profile",
        card_a.clone(),
        intent.clone(),
        60_000_000_000,
    );
    harness
        .backend
        .set_profile_failure(Some("driver restart lost"));
    let outcome = perform(
        &harness,
        conn_a,
        &context_a(),
        "set_profile",
        &card_a,
        None,
        Some(intent.clone()),
        intent,
    )
    .unwrap();
    assert_eq!(outcome["status"], "unknown");
    assert_eq!(outcome["quarantined"], true);
    let revoked = harness.authority.revocations();
    assert!(revoked.iter().any(|item| item.result == "quarantined"));
    assert_eq!(harness.backend.open_stream_count(), 0);
    let state_a = harness
        .authority
        .streams()
        .into_iter()
        .find(|item| item.reference == stream_a)
        .unwrap();
    assert_eq!(state_a.state, StreamState::Suspended);
    assert!(
        harness
            .authority
            .cards()
            .into_iter()
            .find(|item| item.reference.id == "card-a")
            .unwrap()
            .active_profile
            .as_ref()
            .map(|item| item.id.as_str())
            == Some("profile-a1")
    );
}

#[test]
fn privacy_gates_revoke_capture_and_unblock_never_autostarts() {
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
    harness.authority.grant_consent(
        peer_a().uid,
        peer_a().process(),
        StreamCategory::Capture,
        cap_a1.clone(),
        120_000_000_000,
    );
    let (stream, _, _, fd) = active_stream(
        &harness,
        conn_a,
        &context_a(),
        StreamCategory::Capture,
        &binding,
        &cap_a1,
    );
    set_nonblocking(&fd);
    assert_eq!(read_available(&fd), b"media");
    let physical_records = harness.authority.set_physical_privacy("cap-a1", Some(true));
    assert!(physical_records.iter().any(|item| item.result == "stopped"));
    assert_eq!(harness.backend.open_stream_count(), 0);
    assert!(read_available(&fd).is_empty());
    let blocked = read_json(&harness, conn_a, None);
    assert_eq!(
        blocked["capture_endpoints"][&cap_a1.id]["physical_blocked"],
        true
    );
    assert_eq!(
        blocked["capture_endpoints"][&cap_a1.id]["is_capture_allowed"],
        false
    );
    assert_eq!(blocked["streams"][&stream.id]["state"], "suspended");
    let endpoint_lease = authorize_endpoint(&harness, conn_a, &context_a(), &cap_a1, &binding);
    route_stream(
        &harness,
        conn_a,
        &context_a(),
        &stream,
        &binding,
        &cap_a1,
        &endpoint_lease,
        None,
    )
    .unwrap();
    expect_err(
        open_media(
            &harness,
            conn_a,
            &context_a(),
            "open_capture",
            &stream,
            &binding,
        ),
        ERR_NOT_AUTHORIZED,
    );
    harness
        .authority
        .set_physical_privacy("cap-a1", Some(false));
    let unblocked = read_json(&harness, conn_a, None);
    assert_eq!(
        unblocked["capture_endpoints"][&cap_a1.id]["is_capture_allowed"],
        true
    );
    assert_eq!(unblocked["streams"][&stream.id]["state"], "routed");
    let offer = open_media(
        &harness,
        conn_a,
        &context_a(),
        "open_capture",
        &stream,
        &binding,
    )
    .unwrap();
    let offer_id = offer["media_offer"].as_str().unwrap().to_string();
    let (_, fd_second) = take_media(&harness, conn_a, &offer_id).unwrap();
    confirm_media(
        &harness,
        conn_a,
        &offer_id,
        &fd_second,
        StreamCategory::Capture,
    )
    .unwrap();
    set_nonblocking(&fd_second);
    assert_eq!(read_available(&fd_second), b"media");

    register_authored_role(&harness, "shell", &peer_a(), &context_a(), 120_000_000_000);
    let block_intent = json!({"blocked": true});
    harness.authority.grant_system_permit(
        peer_a().uid,
        peer_a().process(),
        "set_privacy_block",
        cap_a1.clone(),
        block_intent.clone(),
        60_000_000_000,
    );
    let policy_blocked = perform(
        &harness,
        conn_a,
        &context_a(),
        "set_privacy_block",
        &cap_a1,
        None,
        Some(block_intent.clone()),
        block_intent,
    )
    .unwrap();
    assert_eq!(policy_blocked["policy_blocked"], true);
    assert_eq!(policy_blocked["hardware_blocked"], false);
    assert_eq!(policy_blocked["capture_allowed"], false);
    assert_eq!(harness.backend.open_stream_count(), 0);
    assert!(read_available(&fd_second).is_empty());
    harness.authority.set_physical_privacy("cap-a1", Some(true));
    let unblock_intent = json!({"blocked": false});
    harness.authority.grant_system_permit(
        peer_a().uid,
        peer_a().process(),
        "set_privacy_block",
        cap_a1.clone(),
        unblock_intent.clone(),
        60_000_000_000,
    );
    let policy_open = perform(
        &harness,
        conn_a,
        &context_a(),
        "set_privacy_block",
        &cap_a1,
        None,
        Some(unblock_intent.clone()),
        unblock_intent,
    )
    .unwrap();
    assert_eq!(policy_open["policy_blocked"], false);
    assert_eq!(policy_open["hardware_blocked"], true);
    assert_eq!(policy_open["capture_allowed"], false);
    let lease_after_policy = authorize_endpoint(&harness, conn_a, &context_a(), &cap_a1, &binding);
    route_stream(
        &harness,
        conn_a,
        &context_a(),
        &stream,
        &binding,
        &cap_a1,
        &lease_after_policy,
        None,
    )
    .unwrap();
    expect_err(
        open_media(
            &harness,
            conn_a,
            &context_a(),
            "open_capture",
            &stream,
            &binding,
        ),
        ERR_NOT_AUTHORIZED,
    );
    harness
        .authority
        .set_physical_privacy("cap-a1", Some(false));
    let offer = open_media(
        &harness,
        conn_a,
        &context_a(),
        "open_capture",
        &stream,
        &binding,
    )
    .unwrap();
    let offer_id = offer["media_offer"].as_str().unwrap().to_string();
    let (_, fd_third) = take_media(&harness, conn_a, &offer_id).unwrap();
    confirm_media(
        &harness,
        conn_a,
        &offer_id,
        &fd_third,
        StreamCategory::Capture,
    )
    .unwrap();
    set_nonblocking(&fd_third);
    assert_eq!(read_available(&fd_third), b"media");

    harness.authority.set_physical_privacy("cap-a1", None);
    let lease_unknown = authorize_endpoint(&harness, conn_a, &context_a(), &cap_a1, &binding);
    route_stream(
        &harness,
        conn_a,
        &context_a(),
        &stream,
        &binding,
        &cap_a1,
        &lease_unknown,
        None,
    )
    .unwrap();
    expect_err(
        open_media(
            &harness,
            conn_a,
            &context_a(),
            "open_capture",
            &stream,
            &binding,
        ),
        ERR_AUTHORITY_UNAVAILABLE,
    );
}

#[test]
fn monitor_audience_change_suspends_monitor_until_new_audience_allows() {
    let harness = setup();
    let conn_a = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let conn_b = harness
        .authority
        .register_connection(peer_b(), Some(context_b()));
    let mon_a1 = monitor_ref(&harness, "mon-a1");
    harness
        .authority
        .set_monitor_audience("mon-a1", "same_audience");
    let binding_a = bind(
        &harness,
        &context_a().seat.unwrap(),
        &mon_a1,
        BindingMode::StreamRoute,
    );
    harness.authority.grant_consent(
        peer_a().uid,
        peer_a().process(),
        StreamCategory::Monitor,
        mon_a1.clone(),
        120_000_000_000,
    );
    let (stream_a, _, _, fd_a) = active_stream(
        &harness,
        conn_a,
        &context_a(),
        StreamCategory::Monitor,
        &binding_a,
        &mon_a1,
    );
    set_nonblocking(&fd_a);
    assert_eq!(read_available(&fd_a), b"media");
    let records = harness.authority.set_monitor_audience("mon-a1", "login-b");
    assert!(records.iter().any(|item| {
        item.stream.as_ref().map(|stream| stream.id.as_str()) == Some(stream_a.id.as_str())
    }));
    assert_eq!(harness.backend.open_stream_count(), 0);
    assert!(read_available(&fd_a).is_empty());
    let read_a = read_json(&harness, conn_a, None);
    assert_eq!(
        read_a["monitor_endpoints"][&mon_a1.id]["audience"],
        "login-b"
    );
    assert_eq!(read_a["streams"][&stream_a.id]["state"], "suspended");
    let lease = authorize_endpoint(&harness, conn_a, &context_a(), &mon_a1, &binding_a);
    route_stream(
        &harness,
        conn_a,
        &context_a(),
        &stream_a,
        &binding_a,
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
            &stream_a,
            &binding_a,
        ),
        ERR_NOT_AUTHORIZED,
    );
    let binding_b = bind(
        &harness,
        &context_b().seat.unwrap(),
        &mon_a1,
        BindingMode::StreamRoute,
    );
    harness.authority.grant_consent(
        peer_b().uid,
        peer_b().process(),
        StreamCategory::Monitor,
        mon_a1.clone(),
        120_000_000_000,
    );
    let stream_b = create_stream(&harness, conn_b, &context_b(), StreamCategory::Monitor);
    let lease_b = authorize_endpoint(&harness, conn_b, &context_b(), &mon_a1, &binding_b);
    route_stream(
        &harness,
        conn_b,
        &context_b(),
        &stream_b,
        &binding_b,
        &mon_a1,
        &lease_b,
        None,
    )
    .unwrap();
    let offer = open_media(
        &harness,
        conn_b,
        &context_b(),
        "open_monitor",
        &stream_b,
        &binding_b,
    )
    .unwrap();
    assert_eq!(offer["status"], "accepted");
}

#[test]
fn restart_replaces_authority_and_requires_fresh_bindings_and_requests() {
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
        BindingMode::StreamRoute,
    );
    let play_b1 = play_ref(&harness, "play-b1");
    let binding_b = bind(
        &harness,
        &context_b().seat.unwrap(),
        &play_b1,
        BindingMode::StreamRoute,
    );
    let (stream_a, _, _, fd_a) = active_stream(
        &harness,
        conn_a,
        &context_a(),
        StreamCategory::Playback,
        &binding_a,
        &play_a1,
    );
    let (_stream_b, _, _, fd_b) = active_stream(
        &harness,
        conn_b,
        &context_b(),
        StreamCategory::Playback,
        &binding_b,
        &play_b1,
    );
    set_nonblocking(&fd_a);
    set_nonblocking(&fd_b);
    assert_eq!(read_available(&fd_a), b"media");
    assert_eq!(read_available(&fd_b), b"media");
    register_authored_role(&harness, "shell", &peer_a(), &context_a(), 120_000_000_000);
    let old_generation = harness.authority.authority_generation();
    let reserved = harness.authority.reserve_request_id(conn_a).unwrap();

    let records = harness.authority.restart_service();
    assert!(!records.is_empty());
    assert_ne!(harness.authority.authority_generation(), old_generation);
    assert_eq!(harness.backend.open_stream_count(), 0);
    assert!(read_available(&fd_a).is_empty());
    assert!(read_available(&fd_b).is_empty());
    let state_a = harness
        .authority
        .streams()
        .into_iter()
        .find(|item| item.reference == stream_a)
        .unwrap();
    assert_eq!(state_a.state, StreamState::Suspended);
    assert!(state_a.endpoint.is_none());
    expect_err(
        acquire(
            &harness,
            conn_a,
            &context_a(),
            "authorize_route_endpoint",
            &play_a1,
            Some(&binding_a),
            Some(30_000),
            None,
        ),
        ERR_STALE_GENERATION,
    );
    let read_a = read_json(&harness, conn_a, None);
    let new_play_a1_ref: Ref = serde_json::from_value(
        read_a["playback_endpoints"]
            .as_object()
            .unwrap()
            .values()
            .find(|item| item["reference"]["id"] == "play-a1")
            .unwrap()["reference"]
            .clone(),
    )
    .unwrap();
    assert_ne!(new_play_a1_ref.generation, play_a1.generation);
    let new_binding = bind(
        &harness,
        &context_a().seat.unwrap(),
        &new_play_a1_ref,
        BindingMode::StreamRoute,
    );
    record_stale_error(
        harness.authority.execute(
            conn_a,
            luwe_audiod::protocol::ExecuteParams {
                meta: luwe_audiod::protocol::Meta {
                    request_id: reserved,
                    authority_generation: harness.authority.authority_generation(),
                    context: context_a(),
                    expected_revision: harness.authority.read(conn_a, None).unwrap().revision,
                },
                target: context_a().domain,
                binding: None,
                lease: Ref::new("lease", "old", "old"),
                capability: "old".into(),
                revocation_epoch: 1,
                action: "create_stream".into(),
                payload: json!({"category": "playback"}),
            },
        ),
        ERR_REQUEST_EXPIRED,
    );
    let endpoint_lease = authorize_endpoint(
        &harness,
        conn_a,
        &context_a(),
        &new_play_a1_ref,
        &new_binding,
    );
    route_stream(
        &harness,
        conn_a,
        &context_a(),
        &stream_a,
        &new_binding,
        &new_play_a1_ref,
        &endpoint_lease,
        None,
    )
    .unwrap();
    let offer = open_media(
        &harness,
        conn_a,
        &context_a(),
        "open_playback",
        &stream_a,
        &new_binding,
    )
    .unwrap();
    let offer_id = offer["media_offer"].as_str().unwrap().to_string();
    let (_, new_fd) = take_media(&harness, conn_a, &offer_id).unwrap();
    confirm_media(
        &harness,
        conn_a,
        &offer_id,
        &new_fd,
        StreamCategory::Playback,
    )
    .unwrap();
    set_nonblocking(&new_fd);
    assert_eq!(read_available(&new_fd), b"media");
    assert!(read_available(&fd_b).is_empty());
}

fn record_stale_error<T: std::fmt::Debug>(result: Result<T, ProtocolError>, code: &str) {
    expect_err(result, code);
}

#[test]
fn conflict_and_stale_binding_shapes_are_rejected_for_system_writes() {
    let harness = setup();
    let conn_a = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let card_a = card_ref(&harness, "card-a");
    let cap_a1 = capture_ref(&harness, "cap-a1");
    register_authored_role(
        &harness,
        "settings",
        &peer_a(),
        &context_a(),
        120_000_000_000,
    );
    let intent = json!({"blocked": true});
    harness.authority.grant_system_permit(
        peer_a().uid,
        peer_a().process(),
        "set_privacy_block",
        cap_a1.clone(),
        intent.clone(),
        60_000_000_000,
    );
    let first = acquire(
        &harness,
        conn_a,
        &context_a(),
        "set_privacy_block",
        &cap_a1,
        None,
        Some(30_000),
        Some(intent.clone()),
    )
    .unwrap();
    expect_err(
        acquire(
            &harness,
            conn_a,
            &context_a(),
            "set_privacy_block",
            &cap_a1,
            None,
            Some(30_000),
            Some(intent.clone()),
        ),
        ERR_CONFLICT,
    );
    harness
        .authority
        .release(
            conn_a,
            luwe_audiod::protocol::ReleaseParams {
                lease: first.lease,
                capability: first.capability,
            },
        )
        .unwrap();
    let profile_a2 = profile_ref(&harness.graph, "profile-a2");
    let profile_intent = json!({"profile": profile_a2});
    harness.authority.grant_system_permit(
        peer_a().uid,
        peer_a().process(),
        "set_profile",
        card_a.clone(),
        profile_intent.clone(),
        60_000_000_000,
    );
    let stale_card = Ref::new("audio_card", "card-a", "card-a-0");
    expect_err(
        acquire(
            &harness,
            conn_a,
            &context_a(),
            "set_profile",
            &stale_card,
            None,
            Some(30_000),
            Some(profile_intent.clone()),
        ),
        ERR_NOT_AUTHORIZED,
    );
    let profile_ref_wrong = Ref::new("audio_profile", "profile-b1", "prof-b1-1");
    let wrong_intent = json!({"profile": profile_ref_wrong});
    harness.authority.grant_system_permit(
        peer_a().uid,
        peer_a().process(),
        "set_profile",
        card_a.clone(),
        wrong_intent.clone(),
        60_000_000_000,
    );
    expect_err(
        acquire(
            &harness,
            conn_a,
            &context_a(),
            "set_profile",
            &card_a,
            None,
            Some(30_000),
            Some(wrong_intent),
        ),
        ERR_STALE_GENERATION,
    );
    let _ = (
        HardwareLevel {
            percent: 0,
            muted: false,
        },
        Direction::Playback,
        Json::Null,
    );
}
