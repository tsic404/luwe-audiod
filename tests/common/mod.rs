#![allow(dead_code)]

use std::collections::BTreeSet;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::{Arc, Mutex};

use luwe_audiod::adapters::{FixtureBackend, GraphSnapshot, SharedBackend};
use luwe_audiod::audio::{make_context, AudioAuthority, SubscriptionRecord};
use luwe_audiod::identity::{
    process_start_time, Clock, ManualClock, PeerIdentity, ProcessLiveness, TrustedUidRoleIssuer,
};
use luwe_audiod::ipc::MessageCredentials;
use luwe_audiod::model::{
    AudioCard, AudioPort, AudioProfile, CaptureEndpoint, Direction, HardwareControl,
    MonitorEndpoint, PlaybackEndpoint, StreamCategory,
};
use luwe_audiod::protocol::{
    AcquireParams, AcquireResult, Context, ExecuteParams, Meta, ProcessRef, ProtocolError, Ref,
};
use serde_json::{json, Value as Json};

pub struct TestLiveness {
    dead: Mutex<Vec<ProcessRef>>,
    unverifiable: Mutex<Vec<ProcessRef>>,
    alive_gate: Mutex<Option<AliveGate>>,
}

pub type AliveGate = Arc<(Mutex<(bool, bool)>, std::sync::Condvar)>;

impl Default for TestLiveness {
    fn default() -> Self {
        Self {
            dead: Mutex::new(Vec::new()),
            unverifiable: Mutex::new(Vec::new()),
            alive_gate: Mutex::new(None),
        }
    }
}

impl TestLiveness {
    pub fn kill(&self, process: ProcessRef) {
        self.dead.lock().unwrap().push(process);
    }

    pub fn revive(&self, process: &ProcessRef) {
        self.dead.lock().unwrap().retain(|item| item != process);
    }

    pub fn mark_unverifiable(&self, process: ProcessRef) {
        self.unverifiable.lock().unwrap().push(process);
    }

    pub fn block_alive(&self, gate: AliveGate) {
        *self.alive_gate.lock().unwrap() = Some(gate);
    }
}

impl ProcessLiveness for TestLiveness {
    fn is_alive(&self, process: &ProcessRef) -> bool {
        let gate = self.alive_gate.lock().unwrap().clone();
        if let Some(gate) = gate {
            let (lock, cv) = &*gate;
            let mut state = lock.lock().unwrap();
            state.0 = true;
            cv.notify_all();
            while !state.1 {
                state = cv.wait(state).unwrap();
            }
        }
        !self.dead.lock().unwrap().iter().any(|item| item == process)
    }

    fn verify_credentials(
        &self,
        process: &ProcessRef,
        uid: u32,
        credentials: &MessageCredentials,
    ) -> bool {
        if self.dead.lock().unwrap().iter().any(|item| item == process)
            || self
                .unverifiable
                .lock()
                .unwrap()
                .iter()
                .any(|item| item == process)
        {
            return false;
        }
        let is_current_process = process.pid == std::process::id()
            && process_start_time(process.pid) == Some(process.start_time);
        if is_current_process {
            return credentials.pid == process.pid
                && credentials.uid == uid
                && process_start_time(credentials.pid) == Some(process.start_time);
        }
        // Fixture identities simulate other UIDs and PIDs over a real media
        // endpoint, so only require that the kernel attached credentials.
        credentials.pid > 0
    }
}

pub struct Harness {
    pub authority: Arc<AudioAuthority>,
    pub backend: Arc<FixtureBackend>,
    pub clock: Arc<ManualClock>,
    pub liveness: Arc<TestLiveness>,
    pub graph: GraphSnapshot,
    pub trusted_role_uids: BTreeSet<u32>,
}

pub fn reference(kind: &str, id: &str, generation: &str) -> Ref {
    Ref::new(kind, id, generation)
}

pub fn fixture_graph() -> GraphSnapshot {
    let card_a = reference("audio_card", "card-a", "card-a-1");
    let card_b = reference("audio_card", "card-b", "card-b-1");
    let profile_a1 = reference("audio_profile", "profile-a1", "prof-a1-1");
    let profile_a2 = reference("audio_profile", "profile-a2", "prof-a2-1");
    let profile_b1 = reference("audio_profile", "profile-b1", "prof-b1-1");
    let port_a_out = reference("audio_port", "port-a-out", "port-a-out-1");
    let port_a_in = reference("audio_port", "port-a-in", "port-a-in-1");
    let port_b_out = reference("audio_port", "port-b-out", "port-b-out-1");
    let port_b_in = reference("audio_port", "port-b-in", "port-b-in-1");
    let play_a1 = reference("playback_endpoint", "play-a1", "play-a1-1");
    let play_a2 = reference("playback_endpoint", "play-a2", "play-a2-1");
    let play_b1 = reference("playback_endpoint", "play-b1", "play-b1-1");
    let cap_a1 = reference("capture_endpoint", "cap-a1", "cap-a1-1");
    let cap_b1 = reference("capture_endpoint", "cap-b1", "cap-b1-1");
    let mon_a1 = reference("monitor_endpoint", "mon-a1", "mon-a1-1");
    let mon_b1 = reference("monitor_endpoint", "mon-b1", "mon-b1-1");
    let ctrl_a = reference("hardware_control", "ctrl-a", "ctrl-a-1");
    let ctrl_cap_a = reference("hardware_control", "ctrl-cap-a", "ctrl-cap-a-1");
    let ctrl_b = reference("hardware_control", "ctrl-b", "ctrl-b-1");

    GraphSnapshot {
        cards: vec![
            AudioCard {
                reference: card_a.clone(),
                name: "Analog Card A".into(),
                active_profile: Some(profile_a1.clone()),
                hardware_generation: "hw-a-1".into(),
                raw_serial: None,
            },
            AudioCard {
                reference: card_b.clone(),
                name: "USB Card B".into(),
                active_profile: Some(profile_b1.clone()),
                hardware_generation: "hw-b-1".into(),
                raw_serial: None,
            },
        ],
        profiles: vec![
            AudioProfile {
                reference: profile_a1.clone(),
                name: "A Analog Duplex".into(),
                card: card_a.clone(),
                ports: vec![port_a_out.clone(), port_a_in.clone()],
                endpoints: vec![play_a1.clone(), play_a2.clone(), cap_a1.clone()],
            },
            AudioProfile {
                reference: profile_a2.clone(),
                name: "A Digital Duplex".into(),
                card: card_a.clone(),
                ports: vec![port_a_out.clone(), port_a_in.clone()],
                endpoints: vec![play_a2.clone(), cap_a1.clone()],
            },
            AudioProfile {
                reference: profile_b1.clone(),
                name: "B Stereo".into(),
                card: card_b.clone(),
                ports: vec![port_b_out.clone(), port_b_in.clone()],
                endpoints: vec![play_b1.clone(), cap_b1.clone()],
            },
        ],
        ports: vec![
            AudioPort {
                reference: port_a_out.clone(),
                name: "A Output".into(),
                card: card_a.clone(),
                direction: Direction::Playback,
                is_available: true,
                profiles: vec![profile_a1.clone(), profile_a2.clone()],
            },
            AudioPort {
                reference: port_a_in.clone(),
                name: "A Input".into(),
                card: card_a.clone(),
                direction: Direction::Capture,
                is_available: true,
                profiles: vec![profile_a1.clone(), profile_a2.clone()],
            },
            AudioPort {
                reference: port_b_out.clone(),
                name: "B Output".into(),
                card: card_b.clone(),
                direction: Direction::Playback,
                is_available: true,
                profiles: vec![profile_b1.clone()],
            },
            AudioPort {
                reference: port_b_in.clone(),
                name: "B Input".into(),
                card: card_b.clone(),
                direction: Direction::Capture,
                is_available: true,
                profiles: vec![profile_b1.clone()],
            },
        ],
        playback_endpoints: vec![
            PlaybackEndpoint {
                reference: play_a1.clone(),
                name: "Speaker A".into(),
                card: Some(card_a.clone()),
                profile: Some(profile_a1.clone()),
                port: Some(port_a_out.clone()),
                control_ref: Some(ctrl_a.clone()),
                hardware_level: Some(luwe_audiod::model::HardwareLevel {
                    percent: 80,
                    muted: false,
                }),
                scope: Some("system".into()),
                is_available: true,
            },
            PlaybackEndpoint {
                reference: play_a2.clone(),
                name: "Headphone A".into(),
                card: Some(card_a.clone()),
                profile: Some(profile_a1.clone()),
                port: Some(port_a_out.clone()),
                control_ref: Some(ctrl_a.clone()),
                hardware_level: Some(luwe_audiod::model::HardwareLevel {
                    percent: 80,
                    muted: false,
                }),
                scope: Some("system".into()),
                is_available: true,
            },
            PlaybackEndpoint {
                reference: play_b1.clone(),
                name: "Speaker B".into(),
                card: Some(card_b.clone()),
                profile: Some(profile_b1.clone()),
                port: Some(port_b_out.clone()),
                control_ref: Some(ctrl_b.clone()),
                hardware_level: Some(luwe_audiod::model::HardwareLevel {
                    percent: 60,
                    muted: false,
                }),
                scope: Some("system".into()),
                is_available: true,
            },
        ],
        capture_endpoints: vec![
            CaptureEndpoint {
                reference: cap_a1.clone(),
                name: "Mic A".into(),
                card: Some(card_a.clone()),
                profile: Some(profile_a1.clone()),
                port: Some(port_a_in.clone()),
                control_ref: Some(ctrl_cap_a.clone()),
                hardware_level: Some(luwe_audiod::model::HardwareLevel {
                    percent: 50,
                    muted: false,
                }),
                scope: Some("system".into()),
                is_available: true,
                policy_blocked: false,
                physical_blocked: Some(false),
                is_capture_allowed: true,
                physical_gate_applicability: None,
                raw_serial: None,
                raw_node_id: None,
            },
            CaptureEndpoint {
                reference: cap_b1.clone(),
                name: "Mic B".into(),
                card: Some(card_b.clone()),
                profile: Some(profile_b1.clone()),
                port: Some(port_b_in.clone()),
                control_ref: Some(ctrl_b.clone()),
                hardware_level: Some(luwe_audiod::model::HardwareLevel {
                    percent: 60,
                    muted: false,
                }),
                scope: Some("system".into()),
                is_available: true,
                policy_blocked: false,
                physical_blocked: Some(false),
                is_capture_allowed: true,
                physical_gate_applicability: None,
                raw_serial: None,
                raw_node_id: None,
            },
        ],
        monitor_endpoints: vec![
            MonitorEndpoint {
                reference: mon_a1.clone(),
                name: "Monitor A".into(),
                playback_endpoint: play_a1.clone(),
                audience: "login-a".into(),
                is_available: true,
            },
            MonitorEndpoint {
                reference: mon_b1.clone(),
                name: "Monitor B".into(),
                playback_endpoint: play_b1.clone(),
                audience: "login-b".into(),
                is_available: true,
            },
        ],
        hardware_controls: vec![
            HardwareControl {
                reference: ctrl_a,
                percent: 80,
                muted: false,
            },
            HardwareControl {
                reference: ctrl_cap_a,
                percent: 50,
                muted: false,
            },
            HardwareControl {
                reference: ctrl_b,
                percent: 60,
                muted: false,
            },
        ],
        provenance: Vec::new(),
        raw_nodes: Vec::new(),
        raw_links: Vec::new(),
        raw_enumeration_complete: false,
    }
}

pub fn setup() -> Harness {
    let graph = fixture_graph();
    let backend = Arc::new(FixtureBackend::new(graph.clone()));
    let clock = Arc::new(ManualClock::new(1_000_000_000));
    let liveness = Arc::new(TestLiveness::default());
    let mut trusted = BTreeSet::new();
    trusted.insert(0);
    let role_issuer = Arc::new(TrustedUidRoleIssuer::new(trusted.iter().copied()));
    let shared: SharedBackend = backend.clone();
    let authority = Arc::new(AudioAuthority::new(
        shared,
        clock.clone(),
        liveness.clone(),
        graph.clone(),
        true,
        role_issuer,
    ));
    Harness {
        authority,
        backend,
        clock,
        liveness,
        graph,
        trusted_role_uids: trusted,
    }
}

pub fn peer(uid: u32, pid: u32, start_time: u64) -> PeerIdentity {
    PeerIdentity {
        pid,
        uid,
        start_time,
    }
}

pub fn peer_a() -> PeerIdentity {
    peer(1001, 4101, 11)
}

pub fn peer_b() -> PeerIdentity {
    peer(1002, 4202, 22)
}

pub fn issuer_peer() -> PeerIdentity {
    peer(0, 1, 1)
}

pub fn peer_a2() -> PeerIdentity {
    peer(1001, 4102, 12)
}

pub fn context_a() -> Context {
    make_context(
        reference("login", "login-a", "login-a-1"),
        reference("domain", "domain-a", "dom-a-1"),
        reference("seat", "seat-a", "seat-a-1"),
        "att-a-1",
    )
}

pub fn context_b() -> Context {
    make_context(
        reference("login", "login-b", "login-b-1"),
        reference("domain", "domain-b", "dom-b-1"),
        reference("seat", "seat-b", "seat-b-1"),
        "att-b-1",
    )
}

pub fn register_authored_role(
    harness: &Harness,
    role: &str,
    actor: &PeerIdentity,
    context: &Context,
    ttl_ns: u64,
) -> String {
    let record = luwe_audiod::protocol::RoleRecord {
        role: role.to_string(),
        uid: actor.uid,
        process: actor.process(),
        launch_generation: "launch-1".into(),
        issuer_generation: "issuer-1".into(),
        expires_at_ns: harness.clock.now_ns() + ttl_ns,
        login: Some(context.login.clone()),
        context: Some(context.clone()),
    };
    let instance = harness
        .authority
        .register_role(record, &issuer_peer())
        .expect("trusted issuer registers role");
    instance.reference
}

pub fn card_ref(harness: &Harness, id: &str) -> Ref {
    harness
        .authority
        .cards()
        .into_iter()
        .find(|item| item.reference.id == id)
        .map(|item| item.reference)
        .unwrap()
}

pub fn play_ref(harness: &Harness, id: &str) -> Ref {
    let (playback, _, _) = harness.authority.endpoints();
    playback
        .into_iter()
        .find(|item| item.reference.id == id)
        .map(|item| item.reference)
        .unwrap()
}

pub fn capture_ref(harness: &Harness, id: &str) -> Ref {
    let (_, capture, _) = harness.authority.endpoints();
    capture
        .into_iter()
        .find(|item| item.reference.id == id)
        .map(|item| item.reference)
        .unwrap()
}

pub fn monitor_ref(harness: &Harness, id: &str) -> Ref {
    let (_, _, monitor) = harness.authority.endpoints();
    monitor
        .into_iter()
        .find(|item| item.reference.id == id)
        .map(|item| item.reference)
        .unwrap()
}

pub fn profile_ref(graph: &GraphSnapshot, id: &str) -> Ref {
    graph
        .profiles
        .iter()
        .find(|item| item.reference.id == id)
        .map(|item| item.reference.clone())
        .unwrap()
}

#[allow(clippy::too_many_arguments)]
pub fn acquire(
    harness: &Harness,
    conn: u64,
    context: &Context,
    action: &str,
    target: &Ref,
    binding: Option<&Ref>,
    ttl_ms: Option<u32>,
    intent: Option<Json>,
) -> Result<AcquireResult, ProtocolError> {
    harness.authority.acquire(
        conn,
        AcquireParams {
            target: target.clone(),
            binding: binding.cloned(),
            action: action.to_string(),
            context: context.clone(),
            ttl_ms,
            intent,
        },
    )
}

#[allow(clippy::too_many_arguments)]
pub fn perform_with_ttl(
    harness: &Harness,
    conn: u64,
    context: &Context,
    action: &str,
    target: &Ref,
    binding: Option<&Ref>,
    ttl_ms: Option<u32>,
    intent: Option<Json>,
    payload: Json,
) -> Result<Json, ProtocolError> {
    let lease = acquire(
        harness, conn, context, action, target, binding, ttl_ms, intent,
    )?;
    let request_id = harness.authority.reserve_request_id(conn)?;
    let expected_revision = harness.authority.read(conn, None)?.revision;
    harness.authority.execute(
        conn,
        ExecuteParams {
            meta: Meta {
                request_id,
                authority_generation: harness.authority.authority_generation(),
                context: context.clone(),
                expected_revision,
            },
            target: target.clone(),
            binding: binding.cloned(),
            lease: lease.lease,
            capability: lease.capability,
            revocation_epoch: lease.revocation_epoch,
            action: action.to_string(),
            payload,
        },
    )
}

#[allow(clippy::too_many_arguments)]
pub fn perform(
    harness: &Harness,
    conn: u64,
    context: &Context,
    action: &str,
    target: &Ref,
    binding: Option<&Ref>,
    intent: Option<Json>,
    payload: Json,
) -> Result<Json, ProtocolError> {
    perform_with_ttl(
        harness, conn, context, action, target, binding, None, intent, payload,
    )
}

pub fn authorize_endpoint(
    harness: &Harness,
    conn: u64,
    context: &Context,
    endpoint: &Ref,
    binding: &Ref,
) -> AcquireResult {
    acquire(
        harness,
        conn,
        context,
        "authorize_route_endpoint",
        endpoint,
        Some(binding),
        Some(30_000),
        None,
    )
    .expect("endpoint route authorization")
}

pub fn route_payload(endpoint: &Ref, endpoint_lease: &AcquireResult, follow: Option<&Ref>) -> Json {
    let mut payload = json!({
        "endpoint": endpoint,
        "endpoint_lease": endpoint_lease.lease,
        "endpoint_capability": endpoint_lease.capability,
        "endpoint_epoch": endpoint_lease.revocation_epoch,
    });
    if let Some(follow) = follow {
        payload["follow_route"] = json!(follow);
    }
    payload
}

pub fn create_stream(
    harness: &Harness,
    conn: u64,
    context: &Context,
    category: StreamCategory,
) -> Ref {
    let result = perform(
        harness,
        conn,
        context,
        "create_stream",
        &context.domain,
        None,
        None,
        json!({"category": category.as_str()}),
    )
    .expect("create stream");
    serde_json::from_value(result.get("stream").cloned().unwrap()).unwrap()
}

#[allow(clippy::too_many_arguments)]
pub fn route_stream(
    harness: &Harness,
    conn: u64,
    context: &Context,
    stream: &Ref,
    binding: &Ref,
    endpoint: &Ref,
    endpoint_lease: &AcquireResult,
    follow: Option<&Ref>,
) -> Result<Json, ProtocolError> {
    perform(
        harness,
        conn,
        context,
        "route",
        stream,
        Some(binding),
        None,
        route_payload(endpoint, endpoint_lease, follow),
    )
}

pub fn open_media(
    harness: &Harness,
    conn: u64,
    context: &Context,
    action: &str,
    stream: &Ref,
    binding: &Ref,
) -> Result<Json, ProtocolError> {
    perform(
        harness,
        conn,
        context,
        action,
        stream,
        Some(binding),
        None,
        json!({}),
    )
}

pub fn take_media(
    harness: &Harness,
    conn: u64,
    offer: &str,
) -> Result<(Json, OwnedFd), ProtocolError> {
    harness.authority.take_media_handle(conn, offer)
}

pub fn send_confirm_frame(fd: &OwnedFd, offer: &str, direction: &str) -> Result<(), ProtocolError> {
    let frame = serde_json::to_vec(&json!({
        "method": "confirm_media",
        "media_offer": offer,
        "direction": direction,
    }))
    .map_err(|_| ProtocolError::new("invalid_argument"))?;
    // SAFETY: fd is an open media endpoint owned by the caller and frame is readable.
    let sent = unsafe {
        libc::send(
            fd.as_raw_fd(),
            frame.as_ptr().cast(),
            frame.len(),
            libc::MSG_NOSIGNAL,
        )
    };
    if sent < 0 || sent as usize != frame.len() {
        return Err(ProtocolError::new("not_available"));
    }
    Ok(())
}

pub fn confirm_media(
    harness: &Harness,
    conn: u64,
    offer: &str,
    fd: &OwnedFd,
    category: StreamCategory,
) -> Result<Json, ProtocolError> {
    send_confirm_frame(fd, offer, category.as_str())?;
    harness.authority.confirm_media(conn, offer)
}

pub fn active_stream(
    harness: &Harness,
    conn: u64,
    context: &Context,
    category: StreamCategory,
    binding: &Ref,
    endpoint: &Ref,
) -> (Ref, AcquireResult, Json, OwnedFd) {
    let stream = create_stream(harness, conn, context, category);
    let endpoint_lease = authorize_endpoint(harness, conn, context, endpoint, binding);
    route_stream(
        harness,
        conn,
        context,
        &stream,
        binding,
        endpoint,
        &endpoint_lease,
        None,
    )
    .expect("route stream");
    let action = match category {
        StreamCategory::Playback => "open_playback",
        StreamCategory::Capture => "open_capture",
        StreamCategory::Monitor => "open_monitor",
    };
    let open = open_media(harness, conn, context, action, &stream, binding).expect("open media");
    let offer = open
        .get("media_offer")
        .and_then(Json::as_str)
        .unwrap()
        .to_string();
    let (_, fd) = take_media(harness, conn, &offer).expect("take media handle");
    confirm_media(harness, conn, &offer, &fd, category).expect("confirm media");
    (stream, endpoint_lease, open, fd)
}

pub fn read_json(harness: &Harness, conn: u64, filter: Option<&Ref>) -> Json {
    let readback = harness
        .authority
        .read(conn, filter)
        .expect("authority read");
    serde_json::to_value(readback).unwrap()
}

pub fn set_nonblocking(fd: &OwnedFd) {
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    assert!(flags >= 0);
    let rc = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) };
    assert_eq!(rc, 0);
}

pub fn read_available(fd: &OwnedFd) -> Vec<u8> {
    let mut buffer = [0u8; 64];
    let count = unsafe { libc::read(fd.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len()) };
    if count <= 0 {
        return Vec::new();
    }
    buffer[..count as usize].to_vec()
}

pub fn subscribe(
    harness: &Harness,
    conn: u64,
    cursor: Option<&str>,
) -> Result<(SubscriptionRecord, Json), ProtocolError> {
    let (record, readback) = harness.authority.subscribe(conn, cursor)?;
    Ok((record, serde_json::to_value(readback).unwrap()))
}
