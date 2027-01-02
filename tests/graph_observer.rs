//! Managed PipeWire backend observer fixtures: a real protected backend
//! channel to a scripted registrar, a real protected before-change seal gate,
//! and the persistent local seal hold across unrelated changes and failures.

use std::collections::BTreeMap;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use luwe_audiod::graph_bindings::{
    update_device_grants_and_authorization, BackendAuthorization, BackendAuthorizationEntry,
    BackendAuthorizationInput, CaptureStreamState, KernelDeviceIdentity, NodeOpener,
    ObjectOpenProof,
};
use luwe_audiod::graph_observer::{ObserverEnvironment, ObserverRuntime, ObserverSettings};
use luwe_audiod::physical_gate::{DeviceCapability, GateError};
use serde_json::{json, Value as Json};

const GROUP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BACKEND: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const GRANT0: &str = "11111111111111111111111111111111";
const INSTANCE0: &str = "22222222222222222222222222222222";
const INPUT0: &str = "33333333333333333333333333333333";
const SOURCE0: &str = "44444444444444444444444444444444";
const GRANT1: &str = "55555555555555555555555555555555";
const INSTANCE1: &str = "66666666666666666666666666666666";
const INPUT1: &str = "77777777777777777777777777777777";
const SOURCE1: &str = "88888888888888888888888888888888";

fn test_root(name: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    // The protected socket path limit is 108 bytes and `/tmp` is world
    // writable, so fixtures live in a short, user-owned directory under HOME.
    let home = std::env::var_os("HOME").expect("HOME is set for protected fixtures");
    let root = PathBuf::from(home).join(".luwe-audiod-ob").join(format!(
        "{}-{}-{}",
        &name[..name.len().min(6)],
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&root).unwrap();
    for dir in ["backend", "gate", "bindings", "records"] {
        let path = root.join(dir);
        std::fs::create_dir_all(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o750)).unwrap();
    }
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    root
}

fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}

fn current_gid() -> u32 {
    unsafe { libc::getgid() }
}

fn current_group_name() -> String {
    let gid = unsafe { libc::getgid() };
    // SAFETY: getgrgid returns a pointer to a static entry for the process.
    let entry = unsafe { libc::getgrgid(gid) };
    assert!(!entry.is_null(), "primary group must resolve");
    let name = unsafe { std::ffi::CStr::from_ptr((*entry).gr_name) };
    name.to_string_lossy().into_owned()
}

fn host_identity(path: &str) -> KernelDeviceIdentity {
    let file = File::open(path).unwrap();
    KernelDeviceIdentity::from_file(&file).unwrap()
}

fn synthetic_card_identity(identity: KernelDeviceIdentity) -> KernelDeviceIdentity {
    KernelDeviceIdentity {
        sysfs_path: "/sys/devices/pci0000:00/0000:00:04.0/sound/card0/controlC0".to_string(),
        ..identity
    }
}

fn synthetic_capture_identity(identity: KernelDeviceIdentity) -> KernelDeviceIdentity {
    KernelDeviceIdentity {
        sysfs_path: "/sys/devices/pci0000:00/0000:00:04.0/sound/card0/pcmC0D0c".to_string(),
        ..identity
    }
}

struct TestNodeOpener {
    map: BTreeMap<String, String>,
}

impl TestNodeOpener {
    fn new(entries: &[(&str, &str)]) -> Self {
        Self {
            map: entries
                .iter()
                .map(|(logical, host)| ((*logical).to_string(), (*host).to_string()))
                .collect(),
        }
    }
}

impl NodeOpener for TestNodeOpener {
    fn open_node(&self, path: &str) -> Result<(File, KernelDeviceIdentity), GateError> {
        let Some(host) = self.map.get(path) else {
            return Err(GateError::unavailable(format!("node {path} is not mapped")));
        };
        let file = File::open(host).map_err(|error| {
            GateError::unavailable(format!("host device {host} cannot be opened: {error}"))
        })?;
        let mut identity = KernelDeviceIdentity::from_file(&file)?;
        if let Some(sysfs) = synthetic_alsa_sysfs(path) {
            identity.sysfs_path = sysfs;
        }
        Ok((file, identity))
    }
}

fn synthetic_alsa_sysfs(path: &str) -> Option<String> {
    let name = std::path::Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())?;
    if let Some(rest) = name.strip_prefix("controlC") {
        let card: u32 = rest.parse().ok()?;
        return Some(format!(
            "/sys/devices/pci0000:00/0000:00:04.0/sound/card{card}/controlC{card}"
        ));
    }
    if let Some(rest) = name.strip_prefix("pcmC") {
        let (card_text, rest) = rest.split_once('D')?;
        let card: u32 = card_text.parse().ok()?;
        let device: u32 = rest.strip_suffix('c')?.parse().ok()?;
        return Some(format!(
            "/sys/devices/pci0000:00/0000:00:04.0/sound/card{card}/pcmC{card}D{device}c"
        ));
    }
    if std::path::Path::new(path).parent() == Some(std::path::Path::new("/dev/snd")) {
        return Some(format!(
            "/sys/devices/pci0000:00/0000:00:04.0/sound/card0/{name}"
        ));
    }
    None
}

struct TestProof {
    opener: TestNodeOpener,
    pcm: CaptureStreamState,
}

impl ObjectOpenProof for TestProof {
    fn prove_node(
        &self,
        path: &str,
        expected: &KernelDeviceIdentity,
    ) -> Result<(File, KernelDeviceIdentity), GateError> {
        let Some(host) = self.opener.map.get(path) else {
            return Err(GateError::unavailable(format!("node {path} is not mapped")));
        };
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(host)
            .map_err(|error| GateError::unavailable(format!("host device {host}: {error}")))?;
        let mut identity = KernelDeviceIdentity::from_file(&file)?;
        if let Some(sysfs) = synthetic_alsa_sysfs(path) {
            identity.sysfs_path = sysfs;
        }
        if &identity != expected {
            return Err(GateError::invalid(format!(
                "the kernel identity of {path} is not the granted device instance"
            )));
        }
        Ok((file, identity))
    }

    fn backend_holds_node(
        &self,
        _backend_pids: &[u32],
        _path: &str,
        _identity: &KernelDeviceIdentity,
    ) -> Result<bool, GateError> {
        Ok(true)
    }

    fn capture_stream_state(
        &self,
        backend_pids: &[u32],
        _card: u32,
        _device: u32,
    ) -> Result<CaptureStreamState, GateError> {
        Ok(if backend_pids.is_empty() {
            CaptureStreamState::Missing
        } else {
            self.pcm
        })
    }
}

struct FakeEnv {
    state: Mutex<Vec<Json>>,
}

impl FakeEnv {
    fn new(graph: Vec<Json>) -> Self {
        Self {
            state: Mutex::new(graph),
        }
    }

    fn set_graph(&self, graph: Vec<Json>) {
        *self.state.lock().unwrap() = graph;
    }
}

impl ObserverEnvironment for FakeEnv {
    fn backend_generation(&self) -> Result<String, GateError> {
        Ok(BACKEND.to_string())
    }

    fn pipewire_pid(&self) -> Result<u32, GateError> {
        Ok(4242)
    }

    fn wireplumber_pid(&self) -> Result<u32, GateError> {
        Ok(4343)
    }

    fn audiod_main_pid(&self) -> Result<u32, GateError> {
        Ok(std::process::id())
    }

    fn graph_probe(&self) -> Result<Vec<u8>, GateError> {
        serde_json::to_vec(&*self.state.lock().unwrap())
            .map_err(|error| GateError::invalid(error.to_string()))
    }
}

fn card_json(id: u64, card_index: u32, _path: &str, serial: u64, profile: &str) -> Json {
    json!({
        "id": id,
        "type": "PipeWire:Interface:Device",
        "info": {
            "props": {
                "media.class": "Audio/Device",
                "device.api": "alsa",
                "device.sysfs.path": format!(
                    "/devices/pci0000:00/0000:00:04.0/sound/card{card_index}"
                ),
                "api.alsa.card": card_index,
                "api.alsa.path": "hw:0",
                "object.serial": serial,
            },
            "params": {
                "Profile": [{"index": 1, "name": profile, "save": false}]
            }
        }
    })
}

fn node_json(
    id: u64,
    card_index: u32,
    device_id: u64,
    serial: u64,
    state: &str,
    nick: &str,
) -> Json {
    json!({
        "id": id,
        "type": "PipeWire:Interface:Node",
        "info": {
            "state": state,
            "props": {
                "media.class": "Audio/Source",
                "device.class": "sound",
                "device.api": "alsa",
                "device.id": device_id,
                "object.serial": serial,
                "alsa.card": card_index,
                "alsa.device": 0,
                "api.alsa.pcm.card": card_index,
                "api.alsa.pcm.stream": "capture",
                "api.alsa.path": "front:0",
                "device.profile.name": "analog-stereo",
                "card.profile.device": 0,
                "object.path": format!("alsa:acp:Intel:{card_index}:capture"),
                "node.nick": nick
            },
            "params": {
                "Props": [{"volume": 0.5, "mute": false}]
            }
        }
    })
}

fn two_card_graph(profile0: &str, nick0: &str) -> Vec<Json> {
    vec![
        card_json(10, 0, "/dev/snd/controlC0", 100, profile0),
        node_json(20, 0, 10, 200, "running", nick0),
        card_json(11, 1, "/dev/snd/controlC1", 300, "output:analog-stereo"),
        node_json(21, 1, 11, 400, "running", "Second Mic"),
    ]
}

fn write_protected_json(path: &Path, value: &Json) {
    let bytes = serde_json::to_vec_pretty(value).unwrap();
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o640)).unwrap();
}

fn seed_records(root: &Path, with_bindings: bool) {
    let uid = current_uid();
    let gid = current_gid();
    let card0 = host_identity("/dev/zero");
    let input0 = host_identity("/dev/full");
    let card1 = host_identity("/dev/random");
    let input1 = host_identity("/dev/urandom");
    let card0 = synthetic_card_identity(card0);
    let input0 = synthetic_capture_identity(input0);
    let card1 = KernelDeviceIdentity {
        sysfs_path: "/sys/devices/pci0000:00/0000:00:04.0/sound/card1/controlC1".to_string(),
        ..card1
    };
    let input1 = KernelDeviceIdentity {
        sysfs_path: "/sys/devices/pci0000:00/0000:00:04.0/sound/card1/pcmC1D0c".to_string(),
        ..input1
    };
    let authorization = BackendAuthorization {
        v: 1,
        group_generation: GROUP.to_string(),
        entries: vec![
            BackendAuthorizationEntry {
                grant: GRANT0.to_string(),
                device_instance: INSTANCE0.to_string(),
                card_node: "/dev/snd/controlC0".to_string(),
                card_device: card0,
                inputs: vec![BackendAuthorizationInput {
                    actual_input: INPUT0.to_string(),
                    node_path: "/dev/snd/pcmC0D0c".to_string(),
                    node_device: input0,
                    direction: "capture".to_string(),
                }],
            },
            BackendAuthorizationEntry {
                grant: GRANT1.to_string(),
                device_instance: INSTANCE1.to_string(),
                card_node: "/dev/snd/controlC1".to_string(),
                card_device: card1,
                inputs: vec![BackendAuthorizationInput {
                    actual_input: INPUT1.to_string(),
                    node_path: "/dev/snd/pcmC1D0c".to_string(),
                    node_device: input1,
                    direction: "capture".to_string(),
                }],
            },
        ],
    };
    let grants = luwe_audiod::physical_gate::DeviceGrantsRecord {
        grants: vec![
            luwe_audiod::physical_gate::DeviceGrant {
                grant: GRANT0.to_string(),
                device_instance: INSTANCE0.to_string(),
                inputs: vec![luwe_audiod::physical_gate::DeviceInput {
                    actual_input: INPUT0.to_string(),
                    capability: DeviceCapability::Microphone,
                    source: Some(SOURCE0.to_string()),
                }],
            },
            luwe_audiod::physical_gate::DeviceGrant {
                grant: GRANT1.to_string(),
                device_instance: INSTANCE1.to_string(),
                inputs: vec![luwe_audiod::physical_gate::DeviceInput {
                    actual_input: INPUT1.to_string(),
                    capability: DeviceCapability::Microphone,
                    source: Some(SOURCE1.to_string()),
                }],
            },
        ],
    };
    update_device_grants_and_authorization(
        &root.join("records/device-grants.json"),
        &root.join("records/authorization.json"),
        uid,
        gid,
        &grants,
        &authorization,
    )
    .expect("seed protected records");
    let auth_metadata = std::fs::metadata(root.join("records/authorization.json")).unwrap();
    assert_eq!(auth_metadata.mode() & 0o777, 0o640);
    assert_eq!(auth_metadata.uid(), uid);
    assert_eq!(
        auth_metadata.gid(),
        gid,
        "the observer group must be able to read the protected authorization without write access"
    );
    if with_bindings {
        let bindings = json!({
            "v": 1,
            "group_generation": GROUP,
            "registrar_generation": "cccccccccccccccccccccccccccccccc",
            "cards": [
                {"serial": 100, "grant": GRANT0, "device_instance": INSTANCE0, "binding_generation": "d0000000000000000000000000000001"},
                {"serial": 300, "grant": GRANT1, "device_instance": INSTANCE1, "binding_generation": "d0000000000000000000000000000002"}
            ],
            "inputs": [
                {"serial": 200, "card_serial": 100, "actual_input": INPUT0, "binding_generation": "e0000000000000000000000000000001"},
                {"serial": 400, "card_serial": 300, "actual_input": INPUT1, "binding_generation": "e0000000000000000000000000000002"}
            ]
        });
        write_protected_json(&root.join("bindings/graph-bindings.json"), &bindings);
    }
}

fn make_settings(root: &Path) -> ObserverSettings {
    let uid = current_uid();
    let group = current_group_name();
    ObserverSettings {
        group_generation: GROUP.to_string(),
        backend_socket_path: root.join("backend/backend.sock"),
        backend_socket_group: group.clone(),
        change_gate_path: root.join("gate/change.sock"),
        change_gate_group: group,
        graph_bindings_path: root.join("bindings/graph-bindings.json"),
        device_grants_path: root.join("records/device-grants.json"),
        backend_authorization_path: root.join("records/authorization.json"),
        registrar_uid: uid,
        backend_uid: uid,
        audiod_uid: uid,
        protected_owner_uid: uid,
        graph_probe_timeout_ms: 1000,
    }
}

fn test_proof() -> TestProof {
    TestProof {
        opener: TestNodeOpener::new(&[
            ("/dev/snd/controlC0", "/dev/zero"),
            ("/dev/snd/pcmC0D0c", "/dev/full"),
            ("/dev/snd/controlC1", "/dev/random"),
            ("/dev/snd/pcmC1D0c", "/dev/urandom"),
        ]),
        pcm: CaptureStreamState::Running,
    }
}

// Raw `SOCK_SEQPACKET` helpers for the test-side registrar and change gate
// client. The production wire frames stay exercised end to end.
fn bind_raw_listener(path: &Path) -> OwnedFd {
    let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
    assert!(raw >= 0, "socket");
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = path.as_os_str().as_encoded_bytes();
    for (slot, byte) in address.sun_path.iter_mut().zip(bytes) {
        *slot = *byte as libc::c_char;
    }
    let length =
        (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1) as libc::socklen_t;
    assert_eq!(
        unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&address as *const libc::sockaddr_un).cast(),
                length,
            )
        },
        0,
        "bind"
    );
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660)).unwrap();
    assert_eq!(unsafe { libc::listen(fd.as_raw_fd(), 4) }, 0, "listen");
    fd
}

fn connect_raw(path: &Path) -> OwnedFd {
    let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
    assert!(raw >= 0, "client socket");
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let enable: i32 = 1;
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PASSCRED,
            (&enable as *const i32).cast(),
            std::mem::size_of::<i32>() as libc::socklen_t,
        );
    }
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = path.as_os_str().as_encoded_bytes();
    for (slot, byte) in address.sun_path.iter_mut().zip(bytes) {
        *slot = *byte as libc::c_char;
    }
    let length =
        (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1) as libc::socklen_t;
    assert_eq!(
        unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&address as *const libc::sockaddr_un).cast(),
                length,
            )
        },
        0,
        "connect"
    );
    fd
}

fn send_packet(fd: &OwnedFd, payload: &[u8]) {
    let sent = unsafe {
        libc::send(
            fd.as_raw_fd(),
            payload.as_ptr().cast(),
            payload.len(),
            libc::MSG_NOSIGNAL,
        )
    };
    assert_eq!(sent as usize, payload.len(), "send packet");
}

fn recv_packet(fd: &OwnedFd, timeout: Duration) -> Option<Vec<u8>> {
    let millis = timeout.as_millis().min(i32::MAX as u128) as i32;
    let mut poll = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let ready = unsafe { libc::poll(&mut poll, 1, millis) };
    if ready <= 0 {
        return None;
    }
    let mut buffer = vec![0u8; 64 * 1024];
    let received =
        unsafe { libc::recv(fd.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len(), 0) };
    if received <= 0 {
        return None;
    }
    buffer.truncate(received as usize);
    Some(buffer)
}

fn accept_raw(listener: &OwnedFd, timeout: Duration) -> Option<OwnedFd> {
    let millis = timeout.as_millis().min(i32::MAX as u128) as i32;
    let mut poll = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    if unsafe { libc::poll(&mut poll, 1, millis) } <= 0 {
        return None;
    }
    let raw = unsafe {
        libc::accept4(
            listener.as_raw_fd(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            libc::SOCK_CLOEXEC,
        )
    };
    if raw < 0 {
        return None;
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let enable: i32 = 1;
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PASSCRED,
            (&enable as *const i32).cast(),
            std::mem::size_of::<i32>() as libc::socklen_t,
        );
    }
    Some(fd)
}

struct FakeRegistrar {
    stop: Arc<AtomicBool>,
    received: Arc<Mutex<Vec<Json>>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl FakeRegistrar {
    fn start(path: &Path, seed_graph: Option<Arc<FakeEnv>>) -> Self {
        // Seed the graph from the fake environment so the observer's first
        // observation is deterministic.
        let _ = seed_graph;
        let listener = bind_raw_listener(path);
        let stop = Arc::new(AtomicBool::new(false));
        let received = Arc::new(Mutex::new(Vec::new()));
        let stop_thread = stop.clone();
        let received_thread = received.clone();
        let handle = std::thread::spawn(move || {
            let mut connections: Vec<OwnedFd> = Vec::new();
            while !stop_thread.load(Ordering::SeqCst) {
                if let Some(fd) = accept_raw(&listener, Duration::from_millis(10)) {
                    connections.push(fd);
                }
                let mut index = 0;
                while index < connections.len() {
                    let packet = match recv_packet(&connections[index], Duration::from_millis(5)) {
                        Some(packet) => packet,
                        None => {
                            index += 1;
                            continue;
                        }
                    };
                    let value: Json = serde_json::from_slice(&packet).expect("json packet");
                    received_thread.lock().unwrap().push(value.clone());
                    let op = value.get("op").and_then(Json::as_str).unwrap_or("");
                    let reply = match op {
                        "observe" | "unavailable" => json!({"v": 1, "op": "observed"}),
                        "seal" => json!({
                            "v": 1,
                            "op": "sealed",
                            "id": value.get("id").cloned().unwrap_or(Json::Null),
                        }),
                        _ => json!({"v": 1, "op": "rejected", "reason": "invalid_argument"}),
                    };
                    send_packet(&connections[index], &serde_json::to_vec(&reply).unwrap());
                    index += 1;
                }
            }
        });
        Self {
            stop,
            received,
            handle: Some(handle),
        }
    }

    fn packets(&self) -> Vec<Json> {
        self.received.lock().unwrap().clone()
    }
}

impl Drop for FakeRegistrar {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn seal_request(id: &str, cards: &[u64], inputs: &[u64]) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "v": 1,
        "op": "seal",
        "id": id,
        "cards": cards,
        "inputs": inputs,
    }))
    .unwrap()
}

fn drive_change_gate(runtime: &mut ObserverRuntime, client: &OwnedFd, payload: &[u8]) -> Json {
    send_packet(client, payload);
    // The gate listener needs a moment to see the connection; pump until the
    // reply is available.
    for _ in 0..40 {
        let _ = runtime.pump_change_gate(Duration::from_millis(20));
        if let Some(reply) = recv_packet(client, Duration::from_millis(50)) {
            return serde_json::from_slice(&reply).expect("reply json");
        }
    }
    panic!("change gate did not answer");
}

#[test]
fn observer_reports_proven_binding_and_holds_a_seal_until_a_new_profile_proof_arrives() {
    let root = test_root("seal-hold");
    seed_records(&root, true);
    let settings = make_settings(&root);
    let registry_path = settings.backend_socket_path.clone();
    let registrar = FakeRegistrar::start(&registry_path, None);
    let env = Arc::new(FakeEnv::new(two_card_graph(
        "output:analog-stereo",
        "Built-in Mic",
    )));
    let mut runtime = ObserverRuntime::start(settings.clone(), env.clone(), Arc::new(test_proof()))
        .expect("runtime");

    let reply = runtime.observe_and_report().expect("observe");
    assert_eq!(reply, luwe_audiod::graph_observer::BackendReply::Observed);
    let first = runtime.observer().last_observation().unwrap().clone();
    assert_eq!(first.cards.len(), 2);
    assert_eq!(first.inputs.len(), 2);
    assert_eq!(first.cards[0].serial, 100);
    assert_eq!(first.cards[0].grant, GRANT0);
    assert_eq!(first.cards[0].device_instance, INSTANCE0);
    assert_eq!(first.inputs[0].serial, 200);
    assert_eq!(first.inputs[0].card_serial, 100);
    assert_eq!(first.inputs[0].actual_input, INPUT0);
    assert_eq!(first.inputs[0].source.as_deref(), Some(SOURCE0));

    // Confirm the seal through the real change gate wire: the registrar
    // answered sealed with the request id and the observer now holds card 100
    // and its input 200 sealed.
    let client = connect_raw(&settings.change_gate_path);
    let reply = drive_change_gate(
        &mut runtime,
        &client,
        &seal_request("0123456789abcdef0123456789abcdef", &[100], &[200]),
    );
    assert_eq!(reply["op"], "sealed", "reply: {reply}");
    assert_eq!(reply["id"], "0123456789abcdef0123456789abcdef");
    assert_eq!(runtime.observer().sealed_count(), 2);

    // An unrelated node property changes: the card-0 proof is unchanged, so
    // it stays sealed while the unrelated card-1 binding is still reported.
    env.set_graph(two_card_graph("output:analog-stereo", "Renamed Mic"));
    runtime
        .observe_and_report()
        .expect("observe after unrelated change");
    let after_unrelated = runtime.observer().last_observation().unwrap().clone();
    assert_eq!(
        after_unrelated.cards.len(),
        1,
        "sealed card 100 stays withheld"
    );
    assert_eq!(after_unrelated.cards[0].serial, 300);
    assert_eq!(after_unrelated.inputs.len(), 1);
    assert_eq!(after_unrelated.inputs[0].serial, 400);

    // A real Profile switch on card 0 (same object.serial) produces a new
    // profile revision, which clears the seal and reports the renewed binding.
    env.set_graph(two_card_graph("pro-audio", "Built-in Mic"));
    runtime
        .observe_and_report()
        .expect("observe after profile switch");
    let after_switch = runtime.observer().last_observation().unwrap().clone();
    assert_eq!(after_switch.cards.len(), 2);
    let card0 = after_switch
        .cards
        .iter()
        .find(|card| card.serial == 100)
        .expect("card 0 back");
    assert_eq!(card0.serial, first.cards[0].serial);
    assert_ne!(card0.profile_revision, first.cards[0].profile_revision);
    let input0 = after_switch
        .inputs
        .iter()
        .find(|input| input.serial == 200)
        .expect("input 0 back");
    assert_ne!(input0.profile_revision, first.inputs[0].profile_revision);
    assert_eq!(runtime.observer().sealed_count(), 0);

    let packets = registrar.packets();
    let ops: Vec<&str> = packets
        .iter()
        .filter_map(|packet| packet.get("op").and_then(Json::as_str))
        .collect();
    assert!(ops.contains(&"observe"));
    assert!(ops.contains(&"seal"));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn change_gate_refuses_seal_when_the_protected_bindings_record_is_missing() {
    let root = test_root("missing-record");
    seed_records(&root, false);
    let settings = make_settings(&root);
    let registrar = FakeRegistrar::start(&settings.backend_socket_path, None);
    let env = Arc::new(FakeEnv::new(two_card_graph(
        "output:analog-stereo",
        "Built-in Mic",
    )));
    let mut runtime =
        ObserverRuntime::start(settings.clone(), env, Arc::new(test_proof())).expect("runtime");

    let client = connect_raw(&settings.change_gate_path);
    let reply = drive_change_gate(
        &mut runtime,
        &client,
        &seal_request("fedcba9876543210fedcba9876543210", &[100], &[200]),
    );
    assert_eq!(reply["op"], "rejected");
    assert_eq!(reply["reason"], "unavailable");
    assert_eq!(runtime.observer().sealed_count(), 0);
    let seal_forwarded = registrar
        .packets()
        .iter()
        .any(|packet| packet.get("op").and_then(Json::as_str) == Some("seal"));
    assert!(
        !seal_forwarded,
        "an unreadable record is not proof of a seal and must not be forwarded"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn missing_record_after_seal_does_not_restore_the_old_binding() {
    let root = test_root("record-loss-after-seal");
    seed_records(&root, true);
    let settings = make_settings(&root);
    let _registrar = FakeRegistrar::start(&settings.backend_socket_path, None);
    let env = Arc::new(FakeEnv::new(two_card_graph(
        "output:analog-stereo",
        "Built-in Mic",
    )));
    let mut runtime = ObserverRuntime::start(settings.clone(), env.clone(), Arc::new(test_proof()))
        .expect("runtime");
    runtime.observe_and_report().expect("baseline observe");
    let client = connect_raw(&settings.change_gate_path);
    let reply = drive_change_gate(
        &mut runtime,
        &client,
        &seal_request("00112233445566778899aabbccddeeff", &[100], &[200]),
    );
    assert_eq!(reply["op"], "sealed");

    // Simulate a temporarily missing protected record while the apply fails:
    // the observer's seal hold survives and the old observation cannot restore.
    std::fs::remove_file(&settings.graph_bindings_path).unwrap();
    runtime
        .observe_and_report()
        .expect("observe with record missing");
    let first = runtime.observer().last_observation().unwrap().clone();
    assert!(first.cards.iter().all(|card| card.serial != 100));
    assert!(first.inputs.iter().all(|input| input.serial != 200));

    // Restore the record with the same pre-change proof: still sealed.
    seed_records(&root, true);
    runtime.observe_and_report().expect("observe after restore");
    let second = runtime.observer().last_observation().unwrap().clone();
    assert!(
        second.cards.iter().all(|card| card.serial != 100),
        "restored old observation must not unseal the affected card"
    );
    assert!(second.cards.iter().any(|card| card.serial == 300));
    let _ = std::fs::remove_dir_all(&root);
}
