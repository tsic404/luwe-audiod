mod common;

use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use luwe_audiod::client::AudioClient;
use luwe_audiod::identity::{
    process_start_time, Clock, EmptyDirectory, PeerIdentity, SessionDirectory, StaticDirectory,
    TrustedUidRoleIssuer,
};
use luwe_audiod::ipc::{
    spawn_control_server, spawn_role_server, MessageCredentials, PeerAuthenticator,
    SoPeerCredAuthenticator,
};
use luwe_audiod::model::{BindingMode, Direction, StreamCategory, StreamState};
use luwe_audiod::protocol::{
    AcquireParams, ProtocolError, Ref, Request, Response, RoleRecord, ERR_CONFLICT,
    ERR_NOT_AUTHORIZED, ERR_NOT_AVAILABLE, ERR_PROTOCOL_MISMATCH, ERR_UNAUTHENTICATED,
};
use serde_json::{json, Value as Json};

struct FixedIdentities {
    identities: Vec<PeerIdentity>,
}

impl PeerAuthenticator for FixedIdentities {
    fn authenticate(
        &self,
        connection_index: usize,
        _stream: &UnixStream,
    ) -> Result<PeerIdentity, ProtocolError> {
        self.identities
            .get(connection_index.saturating_sub(1))
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_UNAUTHENTICATED))
    }

    fn verify_message(
        &self,
        _connection_index: usize,
        _peer: &PeerIdentity,
        credentials: Option<MessageCredentials>,
    ) -> Result<(), ProtocolError> {
        match credentials {
            Some(_) => Ok(()),
            None => Err(ProtocolError::new(ERR_UNAUTHENTICATED)),
        }
    }
}

fn socket_path(name: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let index = COUNTER.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!(
        "laud-{}-{}-{}.sock",
        std::process::id(),
        name.chars().next().unwrap_or('x'),
        index
    ))
}

const HANDOFF_SERVER_ENV: &str = "LUWE_AUDIOD_TEST_HANDOFF_SERVER";
const HANDOFF_BRIDGE_ENV: &str = "LUWE_AUDIOD_TEST_HANDOFF_BRIDGE";
const BODY_SERVER_ENV: &str = "LUWE_AUDIOD_TEST_BODY_SERVER";
const BODY_BRIDGE_ENV: &str = "LUWE_AUDIOD_TEST_BODY_BRIDGE";

fn forged_acquire_body() -> Vec<u8> {
    serde_json::to_vec(&Request {
        id: 2,
        method: "acquire".to_string(),
        params: serde_json::to_value(AcquireParams {
            target: context_a().domain,
            binding: None,
            action: "create_stream".to_string(),
            context: context_a(),
            ttl_ms: Some(5_000),
            intent: None,
        })
        .expect("acquire params serialize"),
    })
    .expect("request serialize")
}

fn accept_with_timeout(listener: &UnixListener, timeout: Duration) -> UnixStream {
    listener
        .set_nonblocking(true)
        .expect("bridge listener nonblocking");
    let deadline = Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream
                    .set_nonblocking(false)
                    .expect("bridge connection blocking");
                return stream;
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    panic!("timed out waiting for helper process");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("bridge accept failed: {error}"),
        }
    }
}

fn wait_for_child(child: &mut Child, timeout: Duration) -> ExitStatus {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait().expect("wait helper process") {
            Some(status) => return status,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("helper process did not exit");
            }
            None => std::thread::sleep(Duration::from_millis(10)),
        }
    }
}

fn fixed(identities: Vec<PeerIdentity>) -> Arc<dyn PeerAuthenticator> {
    Arc::new(FixedIdentities { identities })
}

fn raw_call(stream: &mut UnixStream, id: u64, method: &str, params: Json) -> Response {
    let request = Request {
        id,
        method: method.to_string(),
        params,
    };
    let bytes = serde_json::to_vec(&request).unwrap();
    luwe_audiod::ipc::send_message(stream, &bytes, &[]).unwrap();
    let message = luwe_audiod::ipc::recv_message(stream).unwrap();
    serde_json::from_slice(&message.body).unwrap()
}

fn expect_protocol_err<T>(result: Result<T, ProtocolError>, code: &str) {
    match result {
        Ok(_) => panic!("expected {code}, got success"),
        Err(error) => assert_eq!(error.code, code),
    }
}

#[test]
fn control_socket_passes_one_media_fd_and_isolates_two_uid_sessions() {
    let harness = setup();
    let play_a1 = play_ref(&harness, "play-a1");
    let binding_a = harness
        .authority
        .install_binding(
            context_a().seat.unwrap(),
            play_a1.clone(),
            BindingMode::StreamRoute,
        )
        .unwrap()
        .reference;
    let play_b1 = play_ref(&harness, "play-b1");
    harness
        .authority
        .install_binding(context_b().seat.unwrap(), play_b1, BindingMode::StreamRoute)
        .unwrap();
    let directory = StaticDirectory::new();
    directory.insert(peer_a(), context_a());
    directory.insert(peer_b(), context_b());
    let directory: Arc<dyn SessionDirectory> = Arc::new(directory);
    let path = socket_path("control");
    let server = spawn_control_server(
        harness.authority.clone(),
        &path,
        fixed(vec![peer_a(), peer_b()]),
        directory,
    )
    .unwrap();

    let mut client_a = AudioClient::connect(&path).expect("client A negotiate");
    let mut client_b = AudioClient::connect(&path).expect("client B negotiate");

    let created = client_a
        .create_stream(&context_a(), &context_a().domain, "playback")
        .unwrap();
    let stream: Ref = serde_json::from_value(created["stream"].clone()).unwrap();
    let endpoint_lease = client_a
        .authorize_route_endpoint(&context_a(), &play_a1, &binding_a, Some(30_000))
        .unwrap();
    let routed = client_a
        .route(
            &context_a(),
            &stream,
            &binding_a,
            route_payload(&play_a1, &endpoint_lease, None),
        )
        .unwrap();
    assert_eq!(routed["state"], "routed");
    let opened = client_a
        .open_media(&context_a(), "open_playback", &stream, &binding_a)
        .unwrap();
    assert_eq!(opened["status"], "accepted");
    let offer = opened["media_offer"].as_str().unwrap().to_string();

    let read_b = client_b.read(None).unwrap();
    assert!(read_b["streams"].get(&stream.id).is_none());
    let filtered_b = client_b.read(Some(&play_a1));
    assert_eq!(filtered_b.unwrap_err().code, ERR_NOT_AVAILABLE);
    expect_protocol_err(client_b.take_media_handle(&offer), ERR_NOT_AVAILABLE);

    let handle = client_a
        .take_media_handle(&offer)
        .expect("SCM_RIGHTS handle");
    assert_eq!(handle.stream, stream);
    assert_eq!(handle.handle_kind, "media_connection");
    set_nonblocking(&handle.fd);
    assert!(read_available(&handle.fd).is_empty());
    assert_eq!(harness.backend.committed_stream_count(), 0);
    expect_protocol_err(client_a.take_media_handle(&offer), ERR_CONFLICT);

    let confirmed = client_a.confirm_media(&handle).unwrap();
    assert_eq!(confirmed["state"], "active");
    assert_eq!(harness.backend.committed_stream_count(), 1);
    assert_eq!(read_available(&handle.fd), b"media");

    let stopped = client_a.stop_media(&context_a(), &stream).unwrap();
    assert_eq!(stopped["state"], "routed");
    assert_eq!(harness.backend.open_stream_count(), 0);
    assert!(read_available(&handle.fd).is_empty());
    drop(server);
    assert!(!path.exists());
}

#[test]
fn so_peer_cred_control_socket_handshakes_current_process() {
    let harness = setup();
    let path = socket_path("peercred");
    let server = spawn_control_server(
        harness.authority.clone(),
        &path,
        Arc::new(SoPeerCredAuthenticator),
        Arc::new(EmptyDirectory),
    )
    .unwrap();
    let mut client = AudioClient::connect(&path).expect("SO_PEERCRED control connection");
    let readback = client.read(None).unwrap();
    assert!(readback["cards"].as_object().unwrap().is_empty());
    drop(server);
}

#[test]
fn message_credentials_must_match_connection_peer() {
    let authenticator = SoPeerCredAuthenticator;
    let pid = std::process::id();
    let uid: u32 = unsafe { libc::geteuid() };
    let gid: u32 = unsafe { libc::getegid() };
    let start_time = process_start_time(pid).expect("current process start time");
    let peer = PeerIdentity {
        pid,
        uid,
        start_time,
    };
    let valid = MessageCredentials { pid, uid, gid };
    assert!(authenticator.verify_message(1, &peer, Some(valid)).is_ok());

    let mismatches = [
        (peer.clone(), None),
        (
            peer.clone(),
            Some(MessageCredentials {
                uid: uid.wrapping_add(1),
                ..valid
            }),
        ),
        (
            peer.clone(),
            Some(MessageCredentials {
                pid: pid.wrapping_add(1),
                ..valid
            }),
        ),
        (
            PeerIdentity {
                start_time: start_time.wrapping_add(1),
                ..peer.clone()
            },
            Some(valid),
        ),
    ];
    for (expected_peer, credentials) in mismatches {
        let error = authenticator
            .verify_message(1, &expected_peer, credentials)
            .expect_err("mismatched frame credentials must be rejected");
        assert_eq!(error.code, ERR_UNAUTHENTICATED);
    }
}

#[test]
#[ignore = "child-process entrypoint for control_socket_rejects_forwarded_frame_from_another_process"]
fn forwarded_control_socket_child_process() {
    let server_path = std::env::var(HANDOFF_SERVER_ENV).expect("helper server path");
    let bridge_path = std::env::var(HANDOFF_BRIDGE_ENV).expect("helper bridge path");
    let mut control = UnixStream::connect(&server_path).expect("helper connects control socket");
    control
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("control read timeout");
    let negotiated = raw_call(&mut control, 1, "negotiate", json!({"major": 1}));
    assert!(
        negotiated.error.is_none(),
        "helper connection must authenticate on its own frames"
    );

    let mut bridge = UnixStream::connect(&bridge_path).expect("helper connects bridge");
    luwe_audiod::ipc::send_message(&mut bridge, b"handoff", &[control.as_raw_fd()])
        .expect("helper sends connected control fd");
    // Keep this process and its instance alive until the parent releases us so
    // the server can distinguish the original peer from the forwarding sender.
    let mut wake = [0u8; 1];
    let _ = bridge.read(&mut wake);
}

#[test]
fn control_socket_rejects_forwarded_frame_from_another_process() {
    let harness = setup();
    let server_path = socket_path("handoff-control");
    let bridge_path = socket_path("handoff-bridge");
    let _ = std::fs::remove_file(&bridge_path);
    let server = spawn_control_server(
        harness.authority.clone(),
        &server_path,
        Arc::new(SoPeerCredAuthenticator),
        Arc::new(EmptyDirectory),
    )
    .unwrap();
    let bridge_listener = UnixListener::bind(&bridge_path).expect("bridge listener");
    let mut helper = Command::new(std::env::current_exe().expect("test executable"))
        .args([
            "--ignored",
            "--exact",
            "forwarded_control_socket_child_process",
            "--nocapture",
        ])
        .env(HANDOFF_SERVER_ENV, &server_path)
        .env(HANDOFF_BRIDGE_ENV, &bridge_path)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn helper process");

    let mut bridge = accept_with_timeout(&bridge_listener, Duration::from_secs(5));
    let handoff =
        luwe_audiod::ipc::recv_message(&mut bridge).expect("receive forwarded descriptor");
    assert_eq!(handoff.body, b"handoff");
    assert_eq!(handoff.fds.len(), 1);
    let forwarded_fd = handoff.fds.into_iter().next().expect("forwarded fd");
    // SAFETY: the received descriptor is an open AF_UNIX stream socket.
    let mut forwarded = unsafe { UnixStream::from_raw_fd(forwarded_fd.into_raw_fd()) };
    forwarded
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("forwarded read timeout");

    let request = Request {
        id: 2,
        method: "negotiate".to_string(),
        params: json!({"major": 1}),
    };
    let bytes = serde_json::to_vec(&request).unwrap();
    luwe_audiod::ipc::send_message(&mut forwarded, &bytes, &[]).expect("parent sends frame");
    let reply = luwe_audiod::ipc::recv_message(&mut forwarded).expect("server reply");
    let response: Response = serde_json::from_slice(&reply.body).expect("response body");
    let error = response.error.expect("forwarded frame must be rejected");
    assert_eq!(error.code, ERR_UNAUTHENTICATED);
    let mut eof = [0u8; 1];
    match forwarded.read(&mut eof) {
        Ok(0) => {}
        Ok(count) => panic!("expected EOF after rejection, read {count} bytes"),
        Err(error) => panic!("expected EOF after rejection, got {error}"),
    }

    drop(bridge);
    let status = wait_for_child(&mut helper, Duration::from_secs(5));
    assert!(status.success(), "helper exited with {status}");
    drop(bridge_listener);
    let _ = std::fs::remove_file(&bridge_path);
    drop(server);
}

#[test]
#[ignore = "child-process entrypoint for control_socket_rejects_body_from_another_process"]
fn forwarded_body_child_process() {
    let server_path = std::env::var(BODY_SERVER_ENV).expect("helper server path");
    let bridge_path = std::env::var(BODY_BRIDGE_ENV).expect("helper bridge path");
    let mut bridge = UnixStream::connect(&bridge_path).expect("helper connects bridge");
    bridge
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("bridge read timeout");
    let pid = std::process::id();
    let uid: u32 = unsafe { libc::geteuid() };
    let start_time = process_start_time(pid).expect("helper start time");
    let identity = PeerIdentity {
        pid,
        uid,
        start_time,
    };
    let identity_bytes = serde_json::to_vec(&identity).expect("identity serialize");
    luwe_audiod::ipc::send_message(&mut bridge, &identity_bytes, &[])
        .expect("helper sends identity");
    let ready = luwe_audiod::ipc::recv_message(&mut bridge).expect("helper waits for ready");
    assert_eq!(ready.body, b"ready");

    let mut control = UnixStream::connect(&server_path).expect("helper connects control socket");
    control
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("control read timeout");
    let negotiated = raw_call(&mut control, 1, "negotiate", json!({"major": 1}));
    assert!(
        negotiated.error.is_none(),
        "helper connection must authenticate on its own frames"
    );
    luwe_audiod::ipc::send_message(&mut bridge, b"handoff", &[control.as_raw_fd()])
        .expect("helper forwards connected control fd");
    let body = forged_acquire_body();
    let header = (body.len() as u32).to_be_bytes();
    control
        .write_all(&header)
        .expect("helper writes only the frame header");
    luwe_audiod::ipc::send_message(&mut bridge, b"header", &[])
        .expect("helper signals header written");
    // Stay alive without reading the control socket so the parent observes
    // the server reply on the forwarded descriptor.
    let mut wake = [0u8; 1];
    let _ = bridge.read(&mut wake);
}

#[test]
fn control_socket_rejects_body_from_another_process() {
    let harness = setup();
    let server_path = socket_path("body-control");
    let bridge_path = socket_path("body-bridge");
    let _ = std::fs::remove_file(&bridge_path);
    let directory = Arc::new(StaticDirectory::new());
    let directory_trait: Arc<dyn SessionDirectory> = directory.clone();
    let server = spawn_control_server(
        harness.authority.clone(),
        &server_path,
        Arc::new(SoPeerCredAuthenticator),
        directory_trait,
    )
    .unwrap();
    let bridge_listener = UnixListener::bind(&bridge_path).expect("bridge listener");
    let mut helper = Command::new(std::env::current_exe().expect("test executable"))
        .args([
            "--ignored",
            "--exact",
            "forwarded_body_child_process",
            "--nocapture",
        ])
        .env(BODY_SERVER_ENV, &server_path)
        .env(BODY_BRIDGE_ENV, &bridge_path)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn helper process");

    let mut bridge = accept_with_timeout(&bridge_listener, Duration::from_secs(5));
    let identity = luwe_audiod::ipc::recv_message(&mut bridge).expect("child identity");
    let child_peer: PeerIdentity =
        serde_json::from_slice(&identity.body).expect("parse child identity");
    directory.insert(child_peer, context_a());
    luwe_audiod::ipc::send_message(&mut bridge, b"ready", &[]).expect("signal ready");

    let handoff =
        luwe_audiod::ipc::recv_message(&mut bridge).expect("receive forwarded descriptor");
    assert_eq!(handoff.body, b"handoff");
    assert_eq!(handoff.fds.len(), 1);
    let forwarded_fd = handoff.fds.into_iter().next().expect("forwarded fd");
    // SAFETY: the received descriptor is an open AF_UNIX stream socket.
    let mut forwarded = unsafe { UnixStream::from_raw_fd(forwarded_fd.into_raw_fd()) };
    forwarded
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("forwarded read timeout");
    let header_signal = luwe_audiod::ipc::recv_message(&mut bridge).expect("header signal");
    assert_eq!(header_signal.body, b"header");

    let body = forged_acquire_body();
    forwarded
        .write_all(&body)
        .expect("parent writes the JSON body for the helper's header");
    let reply = luwe_audiod::ipc::recv_message(&mut forwarded).expect("server reply");
    let response: Response = serde_json::from_slice(&reply.body).expect("response body");
    assert_eq!(
        response.id, 0,
        "rejected frame must not reach dispatch and echo the request id"
    );
    let error = response
        .error
        .expect("body sent by another process must be rejected");
    assert_eq!(error.code, ERR_UNAUTHENTICATED);
    let mut eof = [0u8; 1];
    match forwarded.read(&mut eof) {
        Ok(0) => {}
        Ok(count) => panic!("expected EOF after rejection, read {count} bytes"),
        Err(error) => panic!("expected EOF after rejection, got {error}"),
    }
    assert!(
        harness.authority.streams().is_empty(),
        "rejected frame must not create a stream"
    );

    drop(bridge);
    let status = wait_for_child(&mut helper, Duration::from_secs(5));
    assert!(status.success(), "helper exited with {status}");
    drop(bridge_listener);
    let _ = std::fs::remove_file(&bridge_path);
    drop(server);
}

const MEDIA_TRANSFER_BRIDGE_ENV: &str = "LUWE_AUDIOD_TEST_MEDIA_BRIDGE";
const MEDIA_TRANSFER_OFFER_ENV: &str = "LUWE_AUDIOD_TEST_MEDIA_OFFER";

fn current_process_peer() -> PeerIdentity {
    let pid = std::process::id();
    let uid: u32 = unsafe { libc::geteuid() };
    let start_time = process_start_time(pid).expect("current process start time");
    PeerIdentity {
        pid,
        uid,
        start_time,
    }
}

#[test]
#[ignore = "child-process entrypoint for media_confirmation_from_transferred_endpoint_process_is_rejected"]
fn transferred_media_confirm_child_process() {
    let bridge_path = std::env::var(MEDIA_TRANSFER_BRIDGE_ENV).expect("helper bridge path");
    let offer = std::env::var(MEDIA_TRANSFER_OFFER_ENV).expect("helper media offer");
    let mut bridge = UnixStream::connect(&bridge_path).expect("helper connects bridge");
    let received =
        luwe_audiod::ipc::recv_message(&mut bridge).expect("helper receives media endpoint");
    assert_eq!(received.fds.len(), 1);
    let fd = received.fds.into_iter().next().expect("media fd");
    send_confirm_frame(&fd, &offer, "playback").expect("helper sends confirmation datagram");
    luwe_audiod::ipc::send_message(&mut bridge, b"sent", &[]).expect("helper signals sent");
    let mut wake = [0u8; 1];
    let _ = bridge.read(&mut wake);
}

#[test]
fn media_confirmation_from_transferred_endpoint_process_is_rejected() {
    let harness = setup();
    let actor = current_process_peer();
    let conn = harness
        .authority
        .register_connection(actor, Some(context_a()));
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
    let stream = create_stream(&harness, conn, &context_a(), StreamCategory::Playback);
    let lease = authorize_endpoint(&harness, conn, &context_a(), &endpoint, &binding);
    route_stream(
        &harness,
        conn,
        &context_a(),
        &stream,
        &binding,
        &endpoint,
        &lease,
        None,
    )
    .unwrap();
    let opened = open_media(
        &harness,
        conn,
        &context_a(),
        "open_playback",
        &stream,
        &binding,
    )
    .unwrap();
    let offer = opened
        .get("media_offer")
        .and_then(Json::as_str)
        .unwrap()
        .to_string();
    let (_, fd) = take_media(&harness, conn, &offer).unwrap();

    let bridge_path = socket_path("media-transfer");
    let _ = std::fs::remove_file(&bridge_path);
    let bridge_listener = UnixListener::bind(&bridge_path).expect("media bridge listener");
    let mut helper = Command::new(std::env::current_exe().expect("test executable"))
        .args([
            "--ignored",
            "--exact",
            "transferred_media_confirm_child_process",
            "--nocapture",
        ])
        .env(MEDIA_TRANSFER_BRIDGE_ENV, &bridge_path)
        .env(MEDIA_TRANSFER_OFFER_ENV, &offer)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn media helper");
    let mut bridge = accept_with_timeout(&bridge_listener, Duration::from_secs(5));
    luwe_audiod::ipc::send_message(&mut bridge, b"media", &[fd.as_raw_fd()])
        .expect("forward media endpoint");
    let sent = luwe_audiod::ipc::recv_message(&mut bridge).expect("helper sent signal");
    assert_eq!(sent.body, b"sent");

    let error = harness
        .authority
        .confirm_media(conn, &offer)
        .expect_err("confirmation sent from another process must be rejected");
    assert_eq!(error.code, ERR_UNAUTHENTICATED);
    assert_eq!(harness.backend.committed_stream_count(), 0);
    let streams = harness.authority.streams();
    let record = streams
        .iter()
        .find(|item| item.reference.id == stream.id)
        .expect("stream still exists");
    assert_eq!(record.state, StreamState::Routed);

    drop(bridge);
    let status = wait_for_child(&mut helper, Duration::from_secs(5));
    assert!(status.success(), "helper exited with {status}");
    drop(bridge_listener);
    let _ = std::fs::remove_file(&bridge_path);
    drop(fd);
}

#[test]
fn negotiate_rejects_unknown_protocol_major() {
    let harness = setup();
    let path = socket_path("negotiate");
    let server = spawn_control_server(
        harness.authority.clone(),
        &path,
        fixed(vec![peer_a()]),
        Arc::new(EmptyDirectory),
    )
    .unwrap();
    let mut stream = UnixStream::connect(&path).expect("raw connect");
    let response = raw_call(&mut stream, 1, "negotiate", json!({"major": 2}));
    let error = response.error.expect("protocol mismatch error");
    assert_eq!(error.code, ERR_PROTOCOL_MISMATCH);
    drop(server);
}

#[test]
fn role_socket_registers_and_revokes_session_route_authority() {
    let harness = setup();
    let play_a1 = play_ref(&harness, "play-a1");
    let binding = harness
        .authority
        .install_binding(
            context_a().seat.unwrap(),
            play_a1.clone(),
            BindingMode::StreamRoute,
        )
        .unwrap()
        .reference;
    let directory = StaticDirectory::new();
    directory.insert(peer_a(), context_a());
    let control_path = socket_path("role-control");
    let role_path = socket_path("role");
    let issuer = peer(0, 5000, 50);
    let control = spawn_control_server(
        harness.authority.clone(),
        &control_path,
        fixed(vec![peer_a()]),
        Arc::new(directory),
    )
    .unwrap();
    let role_server = spawn_role_server(
        harness.authority.clone(),
        &role_path,
        fixed(vec![issuer, peer_a()]),
        Arc::new(TrustedUidRoleIssuer::new([0])),
    )
    .unwrap();
    let mut control_client = AudioClient::connect(&control_path).expect("control client");
    let route = harness
        .authority
        .session_routes()
        .into_iter()
        .find(|route| route.context.login.id == "login-a" && route.direction == Direction::Playback)
        .unwrap()
        .reference;
    assert_eq!(
        control_client
            .set_session_route(&context_a(), &route, &binding, "playback", &play_a1)
            .unwrap_err()
            .code,
        ERR_NOT_AUTHORIZED
    );

    let record = RoleRecord {
        role: "shell".into(),
        uid: peer_a().uid,
        process: peer_a().process(),
        launch_generation: "launch-1".into(),
        issuer_generation: "issuer-1".into(),
        expires_at_ns: harness.clock.now_ns() + 120_000_000_000,
        login: Some(context_a().login.clone()),
        context: Some(context_a()),
    };
    let mut role_stream = UnixStream::connect(&role_path).expect("role connect");
    let registered = raw_call(
        &mut role_stream,
        1,
        "register_role",
        json!({"record": record}),
    );
    let role_instance = registered
        .result
        .expect("role registered")
        .get("reference")
        .and_then(Json::as_str)
        .unwrap()
        .to_string();

    let applied = control_client
        .set_session_route(&context_a(), &route, &binding, "playback", &play_a1)
        .unwrap();
    assert_eq!(applied["status"], "applied");
    assert_eq!(applied["endpoint"]["id"], "play-a1");

    let revoked = raw_call(
        &mut role_stream,
        2,
        "revoke_role",
        json!({"role_instance": role_instance}),
    );
    assert_eq!(revoked.result.unwrap()["revoked"], true);
    assert_eq!(
        control_client
            .set_session_route(&context_a(), &route, &binding, "playback", &play_a1)
            .unwrap_err()
            .code,
        ERR_NOT_AUTHORIZED
    );

    let mut untrusted = UnixStream::connect(&role_path).expect("second role connect");
    let denied = raw_call(
        &mut untrusted,
        1,
        "register_role",
        json!({"record": RoleRecord {
            role: "shell".into(),
            uid: peer_a().uid,
            process: peer_a().process(),
            launch_generation: "launch-1".into(),
            issuer_generation: "issuer-1".into(),
            expires_at_ns: harness.clock.now_ns() + 120_000_000_000,
            login: Some(context_a().login.clone()),
            context: Some(context_a()),
        }}),
    );
    assert_eq!(denied.error.unwrap().code, ERR_NOT_AUTHORIZED);
    drop(role_server);
    drop(control);
}
