mod common;

use std::path::PathBuf;
use std::sync::Arc;

use common::*;
use luwe_audiod::audio::make_context;
use luwe_audiod::client::AudioClient;
use luwe_audiod::identity::{Clock, PeerIdentity, SessionDirectory, StaticDirectory};
use luwe_audiod::ipc::{spawn_control_server, QueueAuthenticator};
use luwe_audiod::lease::random_hex;
use luwe_audiod::model::{BindingMode, DelegationState, Direction};
use luwe_audiod::protocol::{
    AcquireResult, BusSender, Context, ExecuteParams, Meta, ProtocolError, Ref,
    RegisterRouteDelegateResult, RoleRecord, RouteDelegationOffer, RouteDelegationRequest,
    CAPABILITY_ROUTE_DELEGATION_V1, ERR_CONFLICT, ERR_INVALID_ARGUMENT, ERR_NOT_AUTHORIZED,
    ERR_NOT_READY, ERR_REQUEST_EXPIRED, ERR_STALE_REVISION,
};
use serde_json::{json, Value as Json};

fn expect_err<T: std::fmt::Debug>(result: Result<T, ProtocolError>, code: &str) {
    match result {
        Ok(value) => panic!("expected {code}, got success {value:?}"),
        Err(error) => assert_eq!(error.code, code, "unexpected error: {error:?}"),
    }
}

fn proxy_peer() -> PeerIdentity {
    peer(1001, 5100, 51)
}

fn role_record(
    role: &str,
    peer: &PeerIdentity,
    context: &Context,
    expires_at_ns: u64,
) -> RoleRecord {
    RoleRecord {
        role: role.into(),
        uid: peer.uid,
        process: peer.process(),
        launch_generation: "launch-1".into(),
        issuer_generation: "issuer-1".into(),
        expires_at_ns,
        login: if role == "services_route_proxy" {
            None
        } else {
            Some(context.login.clone())
        },
        context: Some(context.clone()),
    }
}

fn route_for(harness: &Harness, context: &Context, direction: Direction) -> Ref {
    harness
        .authority
        .session_routes()
        .into_iter()
        .find(|route| route.context.login.id == context.login.id && route.direction == direction)
        .map(|route| route.reference)
        .expect("session route")
}

fn make_request(
    harness: &Harness,
    context: &Context,
    route: &Ref,
    binding: &Ref,
    endpoint: &Ref,
) -> RouteDelegationRequest {
    RouteDelegationRequest {
        request_id: random_hex(16),
        context: context.clone(),
        target: route.clone(),
        binding: binding.clone(),
        intent: json!({"direction": "playback", "endpoint": endpoint}),
        authority_generation: harness.authority.authority_generation(),
        expected_revision: harness.authority.revision(),
    }
}

fn sender(uid: u32, process: &PeerIdentity, unique_name: &str, context: &Context) -> BusSender {
    BusSender {
        bus_instance: "bus-a".into(),
        unique_name: unique_name.into(),
        uid,
        process: process.process(),
        login_generation: context.login.generation.clone(),
    }
}

struct DelegationFixture {
    harness: Harness,
    shell_conn: u64,
    proxy_conn: u64,
    shell_role: String,
    proxy_role: String,
    route: Ref,
    binding: Ref,
    endpoint: Ref,
    delegate: RegisterRouteDelegateResult,
}

fn setup_delegation() -> DelegationFixture {
    let harness = setup();
    let shell_conn = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let proxy_conn = harness.authority.register_connection(proxy_peer(), None);
    let endpoint = play_ref(&harness, "play-a1");
    let binding = harness
        .authority
        .install_binding(
            context_a().seat.unwrap(),
            endpoint.clone(),
            BindingMode::StreamRoute,
        )
        .unwrap()
        .reference;
    let route = route_for(&harness, &context_a(), Direction::Playback);
    let shell_role =
        register_authored_role(&harness, "shell", &peer_a(), &context_a(), 120_000_000_000);
    let proxy_role = harness
        .authority
        .register_role(
            role_record(
                "services_route_proxy",
                &proxy_peer(),
                &context_a(),
                harness.clock.now_ns() + 120_000_000_000,
            ),
            &issuer_peer(),
        )
        .unwrap()
        .reference;
    let delegate = harness
        .authority
        .register_route_delegate(proxy_conn, context_a())
        .unwrap();
    DelegationFixture {
        harness,
        shell_conn,
        proxy_conn,
        shell_role,
        proxy_role,
        route,
        binding,
        endpoint,
        delegate,
    }
}

fn received_offer(
    fixture: &DelegationFixture,
    request: &RouteDelegationRequest,
) -> RouteDelegationOffer {
    let sender = sender(1001, &peer_a(), ":1.7", &context_a());
    fixture
        .harness
        .authority
        .register_route_request(fixture.proxy_conn, sender.clone(), request.clone())
        .unwrap();
    fixture
        .harness
        .authority
        .get_route_delegation(fixture.proxy_conn, &sender, &request.request_id)
        .unwrap()
}

fn prepared_offer(fixture: &DelegationFixture) -> (RouteDelegationRequest, RouteDelegationOffer) {
    let request = make_request(
        &fixture.harness,
        &context_a(),
        &fixture.route,
        &fixture.binding,
        &fixture.endpoint,
    );
    let offer = received_offer(fixture, &request);
    fixture
        .harness
        .authority
        .prepare_route_delegation(fixture.shell_conn, &offer, &request)
        .unwrap();
    (request, offer)
}

fn execute_with_lease(
    fixture: &DelegationFixture,
    request: &RouteDelegationRequest,
    lease: &AcquireResult,
) -> Result<Json, ProtocolError> {
    let request_id = fixture
        .harness
        .authority
        .reserve_request_id(fixture.proxy_conn)
        .unwrap();
    execute_with_request_id(fixture, request, lease, &request_id)
}

fn execute_with_request_id(
    fixture: &DelegationFixture,
    request: &RouteDelegationRequest,
    lease: &AcquireResult,
    request_id: &str,
) -> Result<Json, ProtocolError> {
    let authority = &fixture.harness.authority;
    let expected_revision = authority.revision();
    authority.execute(
        fixture.proxy_conn,
        ExecuteParams {
            meta: Meta {
                request_id: request_id.to_string(),
                authority_generation: authority.authority_generation(),
                context: request.context.clone(),
                expected_revision,
            },
            target: request.target.clone(),
            binding: Some(request.binding.clone()),
            lease: lease.lease.clone(),
            capability: lease.capability.clone(),
            revocation_epoch: lease.revocation_epoch,
            action: "set_session_route".into(),
            payload: request.intent.clone(),
        },
    )
}

#[test]
fn delegated_route_handoff_confirms_prepares_and_applies_once() {
    let fixture = setup_delegation();
    let authority = &fixture.harness.authority;
    let request = make_request(
        &fixture.harness,
        &context_a(),
        &fixture.route,
        &fixture.binding,
        &fixture.endpoint,
    );
    let sender = sender(1001, &peer_a(), ":1.7", &context_a());
    let revision_before = authority.revision();
    authority
        .register_route_request(fixture.proxy_conn, sender.clone(), request.clone())
        .unwrap();
    let offer = authority
        .get_route_delegation(fixture.proxy_conn, &sender, &request.request_id)
        .unwrap();
    assert_eq!(offer.delegate, fixture.delegate.delegate);
    assert_eq!(offer.context, context_a());
    assert_eq!(offer.target, fixture.route);
    assert_eq!(offer.binding, fixture.binding);
    assert_eq!(offer.intent, request.intent);
    assert_eq!(offer.accept_by_ns, 1_000_000_000 + 5_000_000_000);
    assert_eq!(offer.authority_generation, authority.authority_generation());
    assert_eq!(offer.expected_revision, revision_before);
    assert_eq!(authority.revision(), revision_before);
    assert!(authority
        .session_routes()
        .iter()
        .all(|route| route.reference.id != fixture.route.id || route.endpoint.is_none()));

    let repeated = authority
        .get_route_delegation(fixture.proxy_conn, &sender, &request.request_id)
        .unwrap();
    assert_eq!(repeated, offer);

    let prepared = authority
        .prepare_route_delegation(fixture.shell_conn, &offer, &request)
        .unwrap();
    assert_eq!(prepared.request_id, request.request_id);
    assert_eq!(prepared.prepared_until_ns, offer.accept_by_ns);
    assert_eq!(authority.revision(), revision_before);

    let confirmed = authority
        .finish_route_delegation(fixture.shell_conn, &request.request_id, "confirm")
        .unwrap();
    assert_eq!(confirmed["status"], "confirmed");
    assert_eq!(
        authority
            .finish_route_delegation(fixture.shell_conn, &request.request_id, "confirm")
            .unwrap(),
        confirmed
    );
    expect_err(
        authority.finish_route_delegation(fixture.shell_conn, &request.request_id, "decline"),
        ERR_CONFLICT,
    );
    assert!(authority
        .session_routes()
        .iter()
        .all(|route| route.reference.id != fixture.route.id || route.endpoint.is_none()));

    let lease = authority
        .acquire_delegated_route(fixture.proxy_conn, &offer, &request, &sender.process)
        .unwrap();
    assert!(lease.expires_at_ns <= offer.accept_by_ns);
    assert!(lease.expires_at_ns <= fixture.delegate.expires_at_ns);
    assert_eq!(lease.lease.kind, "lease");
    assert!(authority
        .session_routes()
        .iter()
        .all(|route| route.reference.id != fixture.route.id || route.endpoint.is_none()));
    expect_err(
        authority.acquire_delegated_route(fixture.proxy_conn, &offer, &request, &sender.process),
        ERR_NOT_AUTHORIZED,
    );

    let applied = execute_with_lease(&fixture, &request, &lease).unwrap();
    assert_eq!(applied["status"], "applied");
    assert_eq!(applied["endpoint"]["id"], "play-a1");
    assert_eq!(
        applied["binding"]["id"].as_str(),
        Some(fixture.binding.id.as_str())
    );
    let route = authority
        .session_routes()
        .into_iter()
        .find(|route| route.reference.id == fixture.route.id)
        .unwrap();
    assert_eq!(
        route.endpoint.as_ref().map(|item| item.id.as_str()),
        Some("play-a1")
    );
    assert_eq!(
        route.binding.as_ref().map(|item| item.id.as_str()),
        Some(fixture.binding.id.as_str())
    );

    let record = authority.route_request(&request.request_id).unwrap();
    assert_eq!(record.state, DelegationState::Redeemed);
    assert_eq!(record.receipt.unwrap()["status"], "applied");
    assert_eq!(
        record.redeemed_lease.map(|lease| lease.id),
        Some(lease.lease.id)
    );
}

#[test]
fn delegated_route_handoff_binds_one_execution_per_request_id() {
    let fixture = setup_delegation();
    let authority = &fixture.harness.authority;
    let (request, offer) = prepared_offer(&fixture);
    authority
        .finish_route_delegation(fixture.shell_conn, &request.request_id, "confirm")
        .unwrap();
    let sender_process = sender(1001, &peer_a(), ":1.7", &context_a()).process;
    let lease = authority
        .acquire_delegated_route(fixture.proxy_conn, &offer, &request, &sender_process)
        .unwrap();

    let first_request_id = authority.reserve_request_id(fixture.proxy_conn).unwrap();
    let applied = execute_with_request_id(&fixture, &request, &lease, &first_request_id).unwrap();
    assert_eq!(applied["status"], "applied");
    let route_after_first = authority
        .session_routes()
        .into_iter()
        .find(|route| route.reference.id == fixture.route.id)
        .unwrap();
    let calls_after_first = fixture.harness.backend.session_default_calls();
    assert_eq!(calls_after_first, 1);
    let revision_after_first = authority.revision();

    let replay = execute_with_request_id(&fixture, &request, &lease, &first_request_id).unwrap();
    assert_eq!(replay, applied);
    assert_eq!(
        fixture.harness.backend.session_default_calls(),
        calls_after_first,
        "replaying the same request ID must only read the cached result"
    );
    assert_eq!(authority.revision(), revision_after_first);

    let second_request_id = authority.reserve_request_id(fixture.proxy_conn).unwrap();
    let error = execute_with_request_id(&fixture, &request, &lease, &second_request_id)
        .expect_err("a second execution ID for the same delegation must be rejected");
    assert_eq!(error.code, ERR_NOT_AUTHORIZED);
    assert_eq!(
        fixture.harness.backend.session_default_calls(),
        calls_after_first,
        "rejected duplicate execution must not call the backend again"
    );
    assert_eq!(
        authority.revision(),
        revision_after_first,
        "rejected duplicate execution must not advance the revision"
    );
    let route_after_second = authority
        .session_routes()
        .into_iter()
        .find(|route| route.reference.id == fixture.route.id)
        .unwrap();
    assert_eq!(route_after_second.endpoint, route_after_first.endpoint);
    assert_eq!(route_after_second.binding, route_after_first.binding);
    assert_eq!(
        route_after_second.audience_revision,
        route_after_first.audience_revision
    );
    assert_eq!(
        fixture.harness.backend.session_default(&fixture.route.id),
        Some(fixture.endpoint.clone())
    );
}

#[test]
fn delegated_route_handoff_rejects_wrong_sender_unprepared_confirm_and_stale_offer() {
    let fixture = setup_delegation();
    let authority = &fixture.harness.authority;
    let request = make_request(
        &fixture.harness,
        &context_a(),
        &fixture.route,
        &fixture.binding,
        &fixture.endpoint,
    );
    let sender = sender(1001, &peer_a(), ":1.7", &context_a());
    authority
        .register_route_request(fixture.proxy_conn, sender.clone(), request.clone())
        .unwrap();
    let mut other_sender = sender.clone();
    other_sender.unique_name = ":1.8".into();
    expect_err(
        authority.get_route_delegation(fixture.proxy_conn, &other_sender, &request.request_id),
        ERR_REQUEST_EXPIRED,
    );
    let offer = authority
        .get_route_delegation(fixture.proxy_conn, &sender, &request.request_id)
        .unwrap();
    expect_err(
        authority.finish_route_delegation(fixture.shell_conn, &request.request_id, "confirm"),
        ERR_NOT_AUTHORIZED,
    );
    let declined = authority
        .finish_route_delegation(fixture.shell_conn, &request.request_id, "decline")
        .unwrap();
    assert_eq!(declined["status"], "rejected");
    assert_eq!(declined["error"]["code"], ERR_NOT_AUTHORIZED);
    assert_eq!(
        authority.route_request(&request.request_id).unwrap().state,
        DelegationState::Declined
    );
    expect_err(
        authority.get_route_delegation(fixture.proxy_conn, &sender, &request.request_id),
        ERR_REQUEST_EXPIRED,
    );
    expect_err(
        authority.acquire_delegated_route(fixture.proxy_conn, &offer, &request, &sender.process),
        ERR_REQUEST_EXPIRED,
    );

    let play_a2 = play_ref(&fixture.harness, "play-a2");
    let binding_a2 = authority
        .install_binding(context_a().seat.unwrap(), play_a2, BindingMode::StreamRoute)
        .unwrap()
        .reference;
    let (stale_request, stale_offer) = prepared_offer(&fixture);
    let mut changed_request = stale_request.clone();
    changed_request.binding = binding_a2.clone();
    let mut changed_offer = stale_offer.clone();
    changed_offer.binding = binding_a2.clone();
    authority
        .finish_route_delegation(fixture.shell_conn, &stale_request.request_id, "confirm")
        .unwrap();
    expect_err(
        authority.acquire_delegated_route(
            fixture.proxy_conn,
            &changed_offer,
            &changed_request,
            &sender.process,
        ),
        ERR_NOT_AUTHORIZED,
    );
    authority
        .install_binding(
            context_a().seat.unwrap(),
            capture_ref(&fixture.harness, "cap-a1"),
            BindingMode::StreamRoute,
        )
        .unwrap();
    expect_err(
        authority.acquire_delegated_route(
            fixture.proxy_conn,
            &stale_offer,
            &stale_request,
            &sender.process,
        ),
        ERR_STALE_REVISION,
    );
    assert_eq!(
        authority
            .route_request(&stale_request.request_id)
            .unwrap()
            .state,
        DelegationState::Confirmed
    );
}

#[test]
fn second_proxy_connection_conflicts_and_cross_uid_delegate_cannot_redeem() {
    let fixture = setup_delegation();
    let authority = &fixture.harness.authority;
    let second_conn = authority.register_connection(proxy_peer(), None);
    expect_err(
        authority.register_route_delegate(second_conn, context_a()),
        ERR_CONFLICT,
    );

    let (request, offer) = prepared_offer(&fixture);
    authority
        .finish_route_delegation(fixture.shell_conn, &request.request_id, "confirm")
        .unwrap();
    let conn_b = authority.register_connection(peer_b(), Some(context_b()));
    let role_b = authority
        .register_role(
            role_record(
                "services_route_proxy",
                &peer_b(),
                &context_b(),
                fixture.harness.clock.now_ns() + 120_000_000_000,
            ),
            &issuer_peer(),
        )
        .unwrap()
        .reference;
    assert!(!role_b.is_empty());
    let delegate_b = authority
        .register_route_delegate(conn_b, context_b())
        .unwrap();
    let wrong = authority.acquire_delegated_route(conn_b, &offer, &request, &peer_a().process());
    assert_eq!(wrong.unwrap_err().code, ERR_NOT_AUTHORIZED);
    assert_ne!(delegate_b.delegate, fixture.delegate.delegate);
}

#[test]
fn delegated_route_handoff_enforces_deadline_and_backend_timeout_receipt() {
    let fixture = setup_delegation();
    let authority = &fixture.harness.authority;
    let (request, offer) = prepared_offer(&fixture);
    authority
        .finish_route_delegation(fixture.shell_conn, &request.request_id, "confirm")
        .unwrap();
    let remaining = offer.accept_by_ns - fixture.harness.clock.now_ns();
    fixture.harness.clock.advance(remaining);
    expect_err(
        authority.acquire_delegated_route(
            fixture.proxy_conn,
            &offer,
            &request,
            &peer_a().process(),
        ),
        ERR_REQUEST_EXPIRED,
    );
    let record = authority.route_request(&request.request_id).unwrap();
    let receipt = record.receipt.unwrap();
    assert_eq!(receipt["status"], "failed");
    assert_eq!(receipt["error"]["code"], "backend_timeout");
}

#[test]
fn delegated_route_cancel_blocks_late_prepare_and_redeem() {
    let fixture = setup_delegation();
    let authority = &fixture.harness.authority;
    let request = make_request(
        &fixture.harness,
        &context_a(),
        &fixture.route,
        &fixture.binding,
        &fixture.endpoint,
    );
    let offer = received_offer(&fixture, &request);
    let other_conn = authority.register_connection(peer_a(), Some(context_a()));
    expect_err(
        authority.cancel_route_delegation(other_conn, &offer, &peer_a().process()),
        ERR_NOT_AUTHORIZED,
    );
    expect_err(
        authority.cancel_route_delegation(fixture.proxy_conn, &offer, &peer_b().process()),
        ERR_NOT_AUTHORIZED,
    );
    let cancelled = authority
        .cancel_route_delegation(fixture.proxy_conn, &offer, &peer_a().process())
        .unwrap();
    assert_eq!(cancelled["status"], "cancelled");
    assert_eq!(
        authority
            .cancel_route_delegation(fixture.proxy_conn, &offer, &peer_a().process())
            .unwrap(),
        cancelled
    );
    expect_err(
        authority.prepare_route_delegation(fixture.shell_conn, &offer, &request),
        ERR_REQUEST_EXPIRED,
    );
    expect_err(
        authority.acquire_delegated_route(
            fixture.proxy_conn,
            &offer,
            &request,
            &peer_a().process(),
        ),
        ERR_REQUEST_EXPIRED,
    );

    let unsent = make_request(
        &fixture.harness,
        &context_a(),
        &fixture.route,
        &fixture.binding,
        &fixture.endpoint,
    );
    let unsent_offer = RouteDelegationOffer {
        request_id: unsent.request_id.clone(),
        delegate: fixture.delegate.delegate.clone(),
        context: unsent.context.clone(),
        target: unsent.target.clone(),
        binding: unsent.binding.clone(),
        intent: unsent.intent.clone(),
        authority_generation: unsent.authority_generation.clone(),
        expected_revision: unsent.expected_revision,
        accept_by_ns: fixture.harness.clock.now_ns() + 5_000_000_000,
    };
    authority
        .cancel_route_delegation(fixture.proxy_conn, &unsent_offer, &peer_a().process())
        .unwrap();
    expect_err(
        authority.register_route_request(
            fixture.proxy_conn,
            sender(1001, &peer_a(), ":1.7", &context_a()),
            unsent,
        ),
        ERR_REQUEST_EXPIRED,
    );
}

#[test]
fn delegated_route_handoff_requires_ready_offer_and_valid_decision() {
    let harness = setup();
    let authority = &harness.authority;
    let shell_conn = authority.register_connection(peer_a(), Some(context_a()));
    let proxy_conn = authority.register_connection(proxy_peer(), None);
    let endpoint = play_ref(&harness, "play-a1");
    let binding = authority
        .install_binding(
            context_a().seat.unwrap(),
            endpoint.clone(),
            BindingMode::StreamRoute,
        )
        .unwrap()
        .reference;
    let route = route_for(&harness, &context_a(), Direction::Playback);
    register_authored_role(&harness, "shell", &peer_a(), &context_a(), 120_000_000_000);
    authority
        .register_role(
            role_record(
                "services_route_proxy",
                &proxy_peer(),
                &context_a(),
                harness.clock.now_ns() + 120_000_000_000,
            ),
            &issuer_peer(),
        )
        .unwrap();
    let request = make_request(&harness, &context_a(), &route, &binding, &endpoint);
    let sender = sender(1001, &peer_a(), ":1.7", &context_a());
    authority
        .register_route_request(proxy_conn, sender.clone(), request.clone())
        .unwrap();
    expect_err(
        authority.get_route_delegation(proxy_conn, &sender, &request.request_id),
        ERR_NOT_READY,
    );
    expect_err(
        authority.finish_route_delegation(shell_conn, &request.request_id, "confirm"),
        ERR_NOT_READY,
    );
    authority
        .register_route_delegate(proxy_conn, context_a())
        .unwrap();
    let offer = authority
        .get_route_delegation(proxy_conn, &sender, &request.request_id)
        .unwrap();
    authority
        .prepare_route_delegation(shell_conn, &offer, &request)
        .unwrap();
    expect_err(
        authority.finish_route_delegation(shell_conn, &request.request_id, "maybe"),
        ERR_INVALID_ARGUMENT,
    );
    authority
        .finish_route_delegation(shell_conn, &request.request_id, "confirm")
        .unwrap();

    let fixture = setup_delegation();
    let request = make_request(
        &fixture.harness,
        &context_a(),
        &fixture.route,
        &fixture.binding,
        &fixture.endpoint,
    );
    let offer = received_offer(&fixture, &request);
    assert!(fixture.harness.authority.revoke_role(&fixture.proxy_role));
    expect_err(
        fixture
            .harness
            .authority
            .prepare_route_delegation(fixture.shell_conn, &offer, &request),
        ERR_NOT_AUTHORIZED,
    );
}

#[test]
fn revoked_role_between_acquire_and_execute_fails_not_authorized() {
    let fixture = setup_delegation();
    let authority = &fixture.harness.authority;
    let sender = sender(1001, &peer_a(), ":1.7", &context_a());
    let (request, offer) = prepared_offer(&fixture);
    authority
        .finish_route_delegation(fixture.shell_conn, &request.request_id, "confirm")
        .unwrap();
    let lease = authority
        .acquire_delegated_route(fixture.proxy_conn, &offer, &request, &sender.process)
        .unwrap();
    assert!(authority.revoke_role(&fixture.shell_role));
    expect_err(
        execute_with_lease(&fixture, &request, &lease),
        ERR_NOT_AUTHORIZED,
    );
    let record = authority.route_request(&request.request_id).unwrap();
    let receipt = record.receipt.unwrap();
    assert_eq!(receipt["status"], "failed");
    assert_eq!(receipt["error"]["code"], ERR_NOT_AUTHORIZED);
    assert!(authority
        .session_routes()
        .iter()
        .all(|route| route.endpoint.is_none()));

    let second_shell = register_authored_role(
        &fixture.harness,
        "shell",
        &peer_a(),
        &context_a(),
        120_000_000_000,
    );
    let (direct_request, direct_offer) = prepared_offer(&fixture);
    authority
        .finish_route_delegation(fixture.shell_conn, &direct_request.request_id, "confirm")
        .unwrap();
    let direct_lease = authority
        .acquire_delegated_route(
            fixture.proxy_conn,
            &direct_offer,
            &direct_request,
            &sender.process,
        )
        .unwrap();
    assert!(authority.revoke_role(&second_shell));
    expect_err(
        execute_with_lease(&fixture, &direct_request, &direct_lease),
        ERR_NOT_AUTHORIZED,
    );
    assert!(!fixture.proxy_role.is_empty());
}

#[test]
fn same_uid_two_logins_isolate_delegates_and_contexts() {
    let fixture = setup_delegation();
    let authority = &fixture.harness.authority;
    let second_context = make_context(
        reference("login", "login-a2", "login-a2-1"),
        reference("domain", "domain-a2", "dom-a2-1"),
        reference("seat", "seat-a2", "seat-a2-1"),
        "att-a2-1",
    );
    let second_peer = peer(1001, 4103, 13);
    let second_conn =
        authority.register_connection(second_peer.clone(), Some(second_context.clone()));
    let second_endpoint = play_ref(&fixture.harness, "play-a2");
    let second_binding = authority
        .install_binding(
            second_context.seat.clone().unwrap(),
            second_endpoint.clone(),
            BindingMode::StreamRoute,
        )
        .unwrap()
        .reference;
    let second_route = route_for(&fixture.harness, &second_context, Direction::Playback);
    authority
        .register_role(
            role_record(
                "shell",
                &second_peer,
                &second_context,
                fixture.harness.clock.now_ns() + 120_000_000_000,
            ),
            &issuer_peer(),
        )
        .unwrap();
    authority
        .register_role(
            role_record(
                "services_route_proxy",
                &proxy_peer(),
                &second_context,
                fixture.harness.clock.now_ns() + 120_000_000_000,
            ),
            &issuer_peer(),
        )
        .unwrap();
    let second_delegate = authority
        .register_route_delegate(fixture.proxy_conn, second_context.clone())
        .unwrap();
    assert_ne!(second_delegate.delegate, fixture.delegate.delegate);

    let second_request = make_request(
        &fixture.harness,
        &second_context,
        &second_route,
        &second_binding,
        &second_endpoint,
    );
    let second_sender = sender(1001, &second_peer, ":1.9", &second_context);
    authority
        .register_route_request(
            fixture.proxy_conn,
            second_sender.clone(),
            second_request.clone(),
        )
        .unwrap();
    let second_offer = authority
        .get_route_delegation(
            fixture.proxy_conn,
            &second_sender,
            &second_request.request_id,
        )
        .unwrap();
    assert_eq!(second_offer.delegate, second_delegate.delegate);
    assert_eq!(second_offer.context, second_context);
    expect_err(
        authority.prepare_route_delegation(fixture.shell_conn, &second_offer, &second_request),
        ERR_NOT_AUTHORIZED,
    );
    authority
        .prepare_route_delegation(second_conn, &second_offer, &second_request)
        .unwrap();
    authority
        .finish_route_delegation(second_conn, &second_request.request_id, "confirm")
        .unwrap();

    let (first_request, first_offer) = prepared_offer(&fixture);
    authority
        .finish_route_delegation(fixture.shell_conn, &first_request.request_id, "confirm")
        .unwrap();
    let mut wrong_offer = first_offer.clone();
    wrong_offer.delegate = second_delegate.delegate.clone();
    expect_err(
        authority.acquire_delegated_route(
            fixture.proxy_conn,
            &wrong_offer,
            &first_request,
            &peer_a().process(),
        ),
        ERR_NOT_AUTHORIZED,
    );

    let second_lease = authority
        .acquire_delegated_route(
            fixture.proxy_conn,
            &second_offer,
            &second_request,
            &second_peer.process(),
        )
        .unwrap();
    let applied = execute_with_lease(&fixture, &second_request, &second_lease).unwrap();
    assert_eq!(applied["status"], "applied");
    assert_eq!(applied["endpoint"]["id"], "play-a2");
    assert!(authority.session_routes().iter().any(|route| {
        route.reference.id == second_route.id
            && route.endpoint.as_ref().map(|endpoint| endpoint.id.as_str()) == Some("play-a2")
    }));
    assert!(authority
        .session_routes()
        .iter()
        .any(|route| { route.reference.id == fixture.route.id && route.endpoint.is_none() }));

    authority.logout("login-a");
    let delegates = authority.route_delegates();
    assert!(delegates
        .iter()
        .any(|delegate| delegate.reference == second_delegate.delegate));
    assert!(!delegates
        .iter()
        .any(|delegate| delegate.reference == fixture.delegate.delegate));
    assert_eq!(
        authority
            .route_request(&second_request.request_id)
            .unwrap()
            .receipt
            .unwrap()["status"],
        "applied"
    );
}

#[test]
fn direct_session_route_role_revoked_before_execute_fails_not_authorized() {
    let harness = setup();
    let conn = harness
        .authority
        .register_connection(peer_a(), Some(context_a()));
    let endpoint = play_ref(&harness, "play-a1");
    let binding = harness
        .authority
        .install_binding(
            context_a().seat.unwrap(),
            endpoint.clone(),
            BindingMode::StreamRoute,
        )
        .unwrap()
        .reference;
    let route = route_for(&harness, &context_a(), Direction::Playback);
    let role = register_authored_role(&harness, "shell", &peer_a(), &context_a(), 120_000_000_000);
    let intent = json!({"direction": "playback", "endpoint": endpoint});
    let lease = acquire(
        &harness,
        conn,
        &context_a(),
        "set_session_route",
        &route,
        Some(&binding),
        Some(30_000),
        Some(intent.clone()),
    )
    .unwrap();
    assert!(harness.authority.revoke_role(&role));
    let request_id = harness.authority.reserve_request_id(conn).unwrap();
    let expected_revision = harness.authority.revision();
    let result = harness.authority.execute(
        conn,
        ExecuteParams {
            meta: Meta {
                request_id,
                authority_generation: harness.authority.authority_generation(),
                context: context_a(),
                expected_revision,
            },
            target: route.clone(),
            binding: Some(binding),
            lease: lease.lease,
            capability: lease.capability,
            revocation_epoch: lease.revocation_epoch,
            action: "set_session_route".into(),
            payload: intent,
        },
    );
    expect_err(result, ERR_NOT_AUTHORIZED);
    assert!(harness
        .authority
        .session_routes()
        .iter()
        .find(|item| item.reference == route)
        .unwrap()
        .endpoint
        .is_none());
}

fn socket_path() -> PathBuf {
    std::env::temp_dir().join(format!(
        "luwe-delegation-{}-{}.sock",
        std::process::id(),
        random_hex(4)
    ))
}

#[test]
fn delegated_route_handoff_runs_over_the_control_socket() {
    let harness = setup();
    let endpoint = play_ref(&harness, "play-a1");
    let binding = harness
        .authority
        .install_binding(
            context_a().seat.unwrap(),
            endpoint.clone(),
            BindingMode::StreamRoute,
        )
        .unwrap()
        .reference;
    let directory = StaticDirectory::new();
    directory.insert(peer_a(), context_a());
    let directory: Arc<dyn SessionDirectory> = Arc::new(directory);
    let path = socket_path();
    let server = spawn_control_server(
        harness.authority.clone(),
        &path,
        Arc::new(QueueAuthenticator::new(vec![peer_a(), proxy_peer()])),
        directory,
    )
    .unwrap();
    let mut shell = AudioClient::connect(&path).expect("shell connect");
    let mut proxy = AudioClient::connect(&path).expect("proxy connect");
    let route = route_for(&harness, &context_a(), Direction::Playback);
    assert!(proxy
        .capabilities()
        .iter()
        .any(|item| item == CAPABILITY_ROUTE_DELEGATION_V1));

    register_authored_role(&harness, "shell", &peer_a(), &context_a(), 120_000_000_000);
    harness
        .authority
        .register_role(
            role_record(
                "services_route_proxy",
                &proxy_peer(),
                &context_a(),
                harness.clock.now_ns() + 120_000_000_000,
            ),
            &issuer_peer(),
        )
        .unwrap();
    let delegate = proxy
        .register_route_delegate(&context_a())
        .expect("register delegate over socket");
    assert_eq!(delegate.delegate.kind, "route_delegate");

    let request = make_request(&harness, &context_a(), &route, &binding, &endpoint);
    let sender = sender(1001, &peer_a(), ":1.7", &context_a());
    proxy
        .register_route_request(&sender, &request)
        .expect("register received request over socket");
    let offer = proxy
        .get_route_delegation(&sender, &request.request_id)
        .expect("get offer over socket");
    assert_eq!(offer.delegate, delegate.delegate);
    let prepared = shell
        .prepare_route_delegation(&offer, &request)
        .expect("prepare over socket");
    assert_eq!(prepared.prepared_until_ns, offer.accept_by_ns);
    assert_eq!(
        shell
            .finish_route_delegation(&request.request_id, "confirm")
            .expect("confirm over socket")["status"],
        "confirmed"
    );
    let applied = proxy
        .execute_delegated_route(&context_a(), &offer, &request, &sender.process)
        .expect("execute delegated route over socket");
    assert_eq!(applied["status"], "applied");
    assert_eq!(applied["endpoint"]["id"], "play-a1");
    let readback = shell.read(None).expect("shell readback");
    assert_eq!(
        readback["session_routes"][&route.id]["endpoint"]["id"],
        "play-a1"
    );
    drop(server);
    assert!(!path.exists());
}
