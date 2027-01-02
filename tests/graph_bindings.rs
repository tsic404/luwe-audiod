//! Same-version fixtures for the managed graph binding production wiring:
//! object-level open proof, protected co-ordered device grant publication, and
//! the TC-R5-P positive/negative shapes.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};

use luwe_audiod::device_policy::{
    load_device_grants, CaptureDeviceRequest, CaptureInputRequest, DevicePolicy,
    DevicePolicyConfig, IdSource, InputCapabilityProbe, SystemInputCapabilityProbe,
};
use luwe_audiod::graph_bindings::{
    build_proven_binding, load_protected_authorization, load_protected_device_grants_for_owner,
    lock_protected_directory, publish_protected_authorization,
    update_device_grants_and_authorization, write_authorization_locked, write_device_grants_locked,
    BackendAuthorization, BackendAuthorizationEntry, BackendAuthorizationInput, CaptureStreamState,
    DeviceGrantRecordDocument, GraphModel, KernelDeviceIdentity, NodeOpener, ObjectOpenProof,
    SystemNodeOpener, SystemObjectOpenProof,
};
use luwe_audiod::physical_gate::{DeviceCapability, DeviceGrant, DeviceGrantsRecord, DeviceInput};
use serde_json::{json, Value as Json};

const GROUP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BACKEND: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const GRANT: &str = "11111111111111111111111111111111";
const INSTANCE: &str = "22222222222222222222222222222222";
const INPUT: &str = "33333333333333333333333333333333";
const SOURCE: &str = "44444444444444444444444444444444";

fn test_root(name: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join("graph-bindings-tests")
        .join(format!(
            "{}-{}-{}",
            name,
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
    std::fs::create_dir_all(&root).expect("create test root");
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
        .expect("protect test root");
    root
}

fn cleanup(root: &Path) {
    let _ = std::fs::remove_dir_all(root);
}

fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}

fn observer_gid() -> u32 {
    let egid = unsafe { libc::getegid() };
    if current_uid() == 0 {
        return if egid == 1 { 2 } else { 1 };
    }
    let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    if count > 0 {
        let mut groups = vec![0 as libc::gid_t; count as usize];
        // SAFETY: groups has room for the count returned by getgroups(0, ...).
        let filled = unsafe { libc::getgroups(count, groups.as_mut_ptr()) };
        if filled > 0 {
            groups.truncate(filled as usize);
            if let Some(gid) = groups.into_iter().find(|gid| *gid != egid && *gid != 0) {
                return gid;
            }
        }
    }
    egid
}

fn host_identity(path: &str) -> KernelDeviceIdentity {
    let file = File::open(path).expect("open host device");
    KernelDeviceIdentity::from_file(&file).expect("host kernel identity")
}

fn with_inode(mut identity: KernelDeviceIdentity, inode: u64) -> KernelDeviceIdentity {
    identity.node_inode = inode;
    identity
}

/// Maps synthetic ALSA node paths to real host character devices, so the
/// production logic runs over real opened descriptors while tests exercise
/// `controlC0`/`pcmC0D0c` model names.
struct TestNodeOpener {
    map: BTreeMap<String, (String, Option<KernelDeviceIdentity>)>,
    busy_open: BTreeSet<String>,
}

struct ReferenceNodeOpener {
    inner: TestNodeOpener,
}

impl NodeOpener for ReferenceNodeOpener {
    fn open_node(
        &self,
        path: &str,
    ) -> Result<(File, KernelDeviceIdentity), luwe_audiod::physical_gate::GateError> {
        self.inner.inspect_node(path)
    }
}

impl TestNodeOpener {
    fn new(entries: &[(&str, &str)]) -> Self {
        let mut map = BTreeMap::new();
        for (logical, host) in entries {
            map.insert((*logical).to_string(), ((*host).to_string(), None));
        }
        Self {
            map,
            busy_open: BTreeSet::new(),
        }
    }

    fn with_identity(mut self, logical: &str, identity: KernelDeviceIdentity) -> Self {
        if let Some(slot) = self.map.get_mut(logical) {
            slot.1 = Some(identity);
        }
        self
    }

    fn with_busy_open(mut self, logical: &str) -> Self {
        self.busy_open.insert(logical.to_string());
        self
    }

    fn inspect_node(
        &self,
        path: &str,
    ) -> Result<(File, KernelDeviceIdentity), luwe_audiod::physical_gate::GateError> {
        let Some((host, override_identity)) = self.map.get(path) else {
            return Err(luwe_audiod::physical_gate::GateError::unavailable(format!(
                "test node {path} is not mapped"
            )));
        };
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(host)
            .map_err(|error| {
                luwe_audiod::physical_gate::GateError::unavailable(format!(
                    "host device {host} cannot be inspected: {error}"
                ))
            })?;
        let identity = override_identity.clone().unwrap_or_else(|| {
            let mut identity = KernelDeviceIdentity::from_file(&file).expect("host identity");
            if let Some(sysfs) = synthetic_alsa_sysfs(path) {
                identity.sysfs_path = sysfs;
            }
            identity
        });
        Ok((file, identity))
    }
}

impl NodeOpener for TestNodeOpener {
    fn open_node(
        &self,
        path: &str,
    ) -> Result<(File, KernelDeviceIdentity), luwe_audiod::physical_gate::GateError> {
        let Some((host, override_identity)) = self.map.get(path) else {
            return Err(luwe_audiod::physical_gate::GateError::unavailable(format!(
                "test node {path} is not mapped"
            )));
        };
        if self.busy_open.contains(path) {
            return Err(luwe_audiod::physical_gate::GateError::unavailable(format!(
                "host device {host} cannot be opened: {}",
                std::io::Error::from_raw_os_error(libc::EBUSY)
            )));
        }
        let file = File::open(host).map_err(|error| {
            luwe_audiod::physical_gate::GateError::unavailable(format!(
                "host device {host} cannot be opened: {error}"
            ))
        })?;
        let identity = override_identity.clone().unwrap_or_else(|| {
            let mut identity = KernelDeviceIdentity::from_file(&file).expect("host identity");
            if let Some(sysfs) = synthetic_alsa_sysfs(path) {
                identity.sysfs_path = sysfs;
            }
            identity
        });
        Ok((file, identity))
    }
}

fn synthetic_alsa_sysfs(path: &str) -> Option<String> {
    let name = Path::new(path).file_name()?.to_str()?;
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
    if Path::new(path).parent() == Some(Path::new("/dev/snd")) {
        return Some(format!(
            "/sys/devices/pci0000:00/0000:00:04.0/sound/card0/{name}"
        ));
    }
    None
}

struct TestProof {
    opener: TestNodeOpener,
    held: BTreeSet<(u32, String, KernelDeviceIdentity)>,
    pcm: BTreeMap<(u32, u32), (u32, CaptureStreamState)>,
    busy: BTreeSet<String>,
}

impl TestProof {
    fn holding(opener: TestNodeOpener, held: &[(&str, &KernelDeviceIdentity)]) -> Self {
        let held = held
            .iter()
            .map(|(path, identity)| (DEFAULT_PID, (*path).to_string(), (*identity).clone()))
            .collect();
        Self {
            opener,
            held,
            pcm: BTreeMap::new(),
            busy: BTreeSet::new(),
        }
    }

    fn holding_for(
        opener: TestNodeOpener,
        pid: u32,
        held: &[(&str, &KernelDeviceIdentity)],
    ) -> Self {
        let held = held
            .iter()
            .map(|(path, identity)| (pid, (*path).to_string(), (*identity).clone()))
            .collect();
        Self {
            opener,
            held,
            pcm: BTreeMap::new(),
            busy: BTreeSet::new(),
        }
    }

    fn with_holding_for(mut self, pid: u32, held: &[(&str, &KernelDeviceIdentity)]) -> Self {
        for (path, identity) in held {
            self.held
                .insert((pid, (*path).to_string(), (*identity).clone()));
        }
        self
    }

    fn with_pcm(mut self, card: u32, device: u32, state: CaptureStreamState) -> Self {
        self.pcm.insert((card, device), (DEFAULT_PID, state));
        self
    }

    fn with_pid(mut self, pid: u32, card: u32, device: u32, state: CaptureStreamState) -> Self {
        self.pcm.insert((card, device), (pid, state));
        self
    }

    fn with_busy(mut self, path: &str) -> Self {
        self.busy.insert(path.to_string());
        self
    }
}

const DEFAULT_PID: u32 = 4242;
const PIPEWIRE_PID: u32 = 4242;
const WIREPLUMBER_PID: u32 = 4343;

impl ObjectOpenProof for TestProof {
    fn prove_node(
        &self,
        path: &str,
        expected: &KernelDeviceIdentity,
    ) -> Result<(File, KernelDeviceIdentity), luwe_audiod::physical_gate::GateError> {
        if self.busy.contains(path) {
            let (file, identity) = self.opener.inspect_node(path)?;
            if &identity != expected {
                return Err(luwe_audiod::physical_gate::GateError::invalid(format!(
                    "the kernel identity of {path} is not the granted device instance"
                )));
            }
            return Ok((file, identity));
        }
        self.opener.verify_node(path, expected)
    }

    fn backend_holds_node(
        &self,
        backend_pids: &[u32],
        path: &str,
        identity: &KernelDeviceIdentity,
    ) -> Result<bool, luwe_audiod::physical_gate::GateError> {
        Ok(backend_pids.iter().any(|pid| {
            self.held
                .contains(&(*pid, path.to_string(), identity.clone()))
        }))
    }

    fn capture_stream_state(
        &self,
        backend_pids: &[u32],
        card: u32,
        device: u32,
    ) -> Result<CaptureStreamState, luwe_audiod::physical_gate::GateError> {
        Ok(self
            .pcm
            .get(&(card, device))
            .and_then(|(owner, state)| backend_pids.contains(owner).then_some(*state))
            .unwrap_or(CaptureStreamState::Missing))
    }
}

struct FixedIds {
    next: u32,
}

impl FixedIds {
    fn new(start: u32) -> Self {
        Self { next: start }
    }
}

impl IdSource for FixedIds {
    fn next_hex32(&mut self) -> String {
        self.next += 1;
        format!("{:032x}", self.next)
    }
}

#[derive(Clone)]
struct FixedCapabilityProbe {
    capabilities: BTreeMap<String, DeviceCapability>,
    unavailable: BTreeSet<String>,
}

impl FixedCapabilityProbe {
    fn new(entries: &[(&str, DeviceCapability)]) -> Self {
        Self {
            capabilities: entries
                .iter()
                .map(|(path, capability)| ((*path).to_string(), *capability))
                .collect(),
            unavailable: BTreeSet::new(),
        }
    }

    fn unavailable(mut self, node_path: &str) -> Self {
        self.unavailable.insert(node_path.to_string());
        self
    }
}

impl InputCapabilityProbe for FixedCapabilityProbe {
    fn prove_input_capability(
        &self,
        _card_node: &str,
        node_path: &str,
    ) -> Result<DeviceCapability, luwe_audiod::physical_gate::GateError> {
        if self.unavailable.contains(node_path) {
            return Err(luwe_audiod::physical_gate::GateError::unavailable(format!(
                "test probe cannot prove {node_path}"
            )));
        }
        self.capabilities.get(node_path).copied().ok_or_else(|| {
            luwe_audiod::physical_gate::GateError::unavailable(format!(
                "test probe has no driver fact for {node_path}"
            ))
        })
    }
}

const CARD_NODE: &str = "/dev/snd/controlC0";
const CAPTURE_NODE: &str = "/dev/snd/pcmC0D0c";
const LINE_NODE: &str = "/dev/snd/pcmC0D1c";

fn card_json(path: &str, serial: u64, profile: &str) -> Json {
    let card = Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix("controlC"))
        .unwrap_or("0");
    json!({
        "id": 10,
        "type": "PipeWire:Interface:Device",
        "info": {
            "props": {
                "media.class": "Audio/Device",
                "device.api": "alsa",
                "device.sysfs.path": format!("/devices/pci0000:00/0000:00:04.0/sound/card{card}"),
                "api.alsa.card": 0,
                "api.alsa.path": "hw:0",
                "object.serial": serial,
                "device.description": "Internal Audio"
            },
            "params": {
                "Profile": [{"index": 1, "name": profile, "save": false}]
            }
        }
    })
}

fn node_json(serial: u64, state: &str, node_nick: &str) -> Json {
    json!({
        "id": 20,
        "type": "PipeWire:Interface:Node",
        "info": {
            "state": state,
            "props": {
                "media.class": "Audio/Source",
                "device.class": "sound",
                "device.api": "alsa",
                "device.id": 10,
                "object.serial": serial,
                "alsa.card": 0,
                "alsa.device": 0,
                "api.alsa.pcm.card": 0,
                "api.alsa.pcm.stream": "capture",
                "api.alsa.path": "front:0",
                "device.profile.name": "analog-stereo",
                "device.profile.description": "Analog Stereo",
                "card.profile.device": 0,
                "object.path": "alsa:acp:Intel:0:capture",
                "node.description": "Internal Mic",
                "node.nick": node_nick
            },
            "params": {
                "Props": [{"volume": 0.5, "mute": false}]
            }
        }
    })
}

fn active_link_json() -> Json {
    json!({
        "id": 30,
        "type": "PipeWire:Interface:Link",
        "info": {
            "state": "active",
            "output-node-id": 20,
            "input-node-id": 99
        }
    })
}

fn grants() -> DeviceGrantsRecord {
    DeviceGrantsRecord {
        grants: vec![DeviceGrant {
            grant: GRANT.to_string(),
            device_instance: INSTANCE.to_string(),
            inputs: vec![
                DeviceInput {
                    actual_input: INPUT.to_string(),
                    capability: DeviceCapability::Microphone,
                    source: Some(SOURCE.to_string()),
                },
                DeviceInput {
                    actual_input: "55555555555555555555555555555555".to_string(),
                    capability: DeviceCapability::NonMicrophoneCapture,
                    source: None,
                },
            ],
        }],
    }
}

fn authorization_for(
    grant: &str,
    instance: &str,
    card_device: &KernelDeviceIdentity,
    node_device: &KernelDeviceIdentity,
) -> BackendAuthorization {
    BackendAuthorization {
        v: 1,
        group_generation: GROUP.to_string(),
        entries: vec![BackendAuthorizationEntry {
            grant: grant.to_string(),
            device_instance: instance.to_string(),
            card_node: CARD_NODE.to_string(),
            card_device: card_device.clone(),
            inputs: vec![BackendAuthorizationInput {
                actual_input: INPUT.to_string(),
                node_path: CAPTURE_NODE.to_string(),
                node_device: node_device.clone(),
                direction: "capture".to_string(),
            }],
        }],
    }
}

fn baseline() -> (
    KernelDeviceIdentity,
    KernelDeviceIdentity,
    BackendAuthorization,
    GraphModel,
) {
    let card_device = host_identity("/dev/zero");
    let node_device = host_identity("/dev/full");
    let card_device = synthetic_card_identity(card_device);
    let node_device = synthetic_capture_identity(node_device);
    let authorization = authorization_for(GRANT, INSTANCE, &card_device, &node_device);
    let graph = GraphModel::from_objects(&[
        card_json(CARD_NODE, 100, "output:analog-stereo"),
        node_json(200, "running", "Built-in Mic"),
        active_link_json(),
    ]);
    (card_device, node_device, authorization, graph)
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

fn build(
    authorization: &BackendAuthorization,
    grants: &DeviceGrantsRecord,
    graph: &GraphModel,
    proof: &TestProof,
) -> Result<
    (luwe_audiod::graph_bindings::ProvenBindingRecord, Vec<File>),
    luwe_audiod::physical_gate::GateError,
> {
    build_proven_binding(
        GROUP,
        BACKEND,
        authorization,
        grants,
        graph,
        &[DEFAULT_PID],
        proof,
    )
}

#[test]
fn kernel_device_identity_proves_the_real_open_and_rejects_regular_files() {
    let zero = host_identity("/dev/zero");
    assert_eq!((zero.major, zero.minor), (1, 5));
    assert!(zero.node_inode > 0);
    let full = host_identity("/dev/full");
    assert_ne!(zero, full);

    let root = test_root("regular");
    let regular = root.join("not-a-device");
    std::fs::write(&regular, b"x").expect("write regular file");
    let file = File::open(&regular).expect("open regular file");
    assert!(KernelDeviceIdentity::from_file(&file).is_err());

    let (held, identity) =
        luwe_audiod::graph_bindings::open_checked_node("/dev/zero", &zero).expect("real open");
    assert_eq!(identity, zero);
    drop(held);
    assert!(luwe_audiod::graph_bindings::open_checked_node("/dev/zero", &full).is_err());

    let (path_file, path_identity) =
        KernelDeviceIdentity::from_path_reference("/dev/zero").expect("O_PATH identity");
    assert_eq!(path_identity, zero);
    drop(path_file);
    assert!(KernelDeviceIdentity::from_path_reference(&regular.to_string_lossy()).is_err());

    // A device the observer cannot read must still prove its kernel identity
    // without opening the driver.
    if File::open("/dev/port").is_err() {
        let (_, expected) = KernelDeviceIdentity::from_path_reference("/dev/port")
            .expect("inspect unreadable character device");
        let (reference_file, proven) = SystemNodeOpener
            .open_node("/dev/port")
            .expect("production node opener must not need driver read access");
        assert_eq!(proven, expected);
        drop(reference_file);
        let (reference_file, proven) = SystemObjectOpenProof
            .prove_node("/dev/port", &expected)
            .expect("O_PATH proof must not need driver read access");
        assert_eq!(proven, expected);
        drop(reference_file);
    }
    cleanup(&root);
}

#[test]
fn managed_binding_registers_only_the_opened_card_and_input_object() {
    let (card_device, node_device, authorization, graph) = baseline();
    let opener = TestNodeOpener::new(&[(CARD_NODE, "/dev/zero"), (CAPTURE_NODE, "/dev/full")]);
    let proof = TestProof::holding(
        opener,
        &[(CARD_NODE, &card_device), (CAPTURE_NODE, &node_device)],
    )
    .with_pcm(0, 0, CaptureStreamState::Running);
    let (record, held) = build(&authorization, &grants(), &graph, &proof).expect("proven binding");
    assert_eq!(held.len(), 2, "both opened descriptors stay alive");
    assert_eq!(record.cards.len(), 1);
    assert_eq!(record.cards[0].serial, 100);
    assert_eq!(record.cards[0].grant, GRANT);
    assert_eq!(record.cards[0].device_instance, INSTANCE);
    assert_eq!(record.inputs.len(), 1);
    assert_eq!(record.inputs[0].serial, 200);
    assert_eq!(record.inputs[0].card_serial, 100);
    assert_eq!(record.inputs[0].actual_input, INPUT);
    assert_eq!(record.inputs[0].direction, "capture");
    assert_eq!(record.inputs[0].source.as_deref(), Some(SOURCE));
}

#[test]
fn backend_holding_device_without_the_object_using_it_does_not_sign() {
    let (card_device, node_device, authorization, _) = baseline();
    let opener = TestNodeOpener::new(&[(CARD_NODE, "/dev/zero"), (CAPTURE_NODE, "/dev/full")]);
    // The process holds both device descriptors and the kernel PCM substream
    // is running, but the graph object itself is suspended and unlinked.
    let graph = GraphModel::from_objects(&[
        card_json(CARD_NODE, 100, "output:analog-stereo"),
        node_json(200, "suspended", "Built-in Mic"),
    ]);
    let proof = TestProof::holding(
        opener,
        &[(CARD_NODE, &card_device), (CAPTURE_NODE, &node_device)],
    )
    .with_pcm(0, 0, CaptureStreamState::Running);
    let (record, _) = build(&authorization, &grants(), &graph, &proof).expect("proof builds");
    assert!(
        record.inputs.is_empty(),
        "a held open not used by the graph object must not sign an input"
    );
    assert_eq!(record.cards.len(), 1, "the card object itself is open");
}

#[test]
fn idle_object_needs_an_active_link_to_sign_and_running_does_not_need_one() {
    let (card_device, node_device, authorization, _) = baseline();
    let opener = TestNodeOpener::new(&[(CARD_NODE, "/dev/zero"), (CAPTURE_NODE, "/dev/full")]);
    let proof = TestProof::holding(
        opener,
        &[(CARD_NODE, &card_device), (CAPTURE_NODE, &node_device)],
    )
    .with_pcm(0, 0, CaptureStreamState::Prepared);

    let idle_unlinked = GraphModel::from_objects(&[
        card_json(CARD_NODE, 100, "output:analog-stereo"),
        node_json(200, "idle", "Built-in Mic"),
    ]);
    let (record, _) =
        build(&authorization, &grants(), &idle_unlinked, &proof).expect("proof builds");
    assert!(record.inputs.is_empty(), "idle without a link is not used");

    let idle_linked = GraphModel::from_objects(&[
        card_json(CARD_NODE, 100, "output:analog-stereo"),
        node_json(200, "idle", "Built-in Mic"),
        active_link_json(),
    ]);
    let (record, _) = build(&authorization, &grants(), &idle_linked, &proof).expect("proof builds");
    assert_eq!(record.inputs.len(), 1, "idle with an active link is used");
}

#[test]
fn live_pcm_states_keep_the_input_while_closed_missing_or_suspended_withdraw() {
    let (card_device, node_device, authorization, graph) = baseline();
    for state in [
        CaptureStreamState::Open,
        CaptureStreamState::Setup,
        CaptureStreamState::Prepared,
        CaptureStreamState::Running,
        CaptureStreamState::Paused,
        CaptureStreamState::Xrun,
    ] {
        let opener = TestNodeOpener::new(&[(CARD_NODE, "/dev/zero"), (CAPTURE_NODE, "/dev/full")]);
        let proof = TestProof::holding(
            opener,
            &[(CARD_NODE, &card_device), (CAPTURE_NODE, &node_device)],
        )
        .with_pcm(0, 0, state);
        let (record, _) = build(&authorization, &grants(), &graph, &proof).expect("proof builds");
        assert_eq!(
            record.inputs.len(),
            1,
            "state {state:?} must corroborate the open"
        );
    }
    for state in [
        CaptureStreamState::Closed,
        CaptureStreamState::Missing,
        CaptureStreamState::Suspended,
    ] {
        let opener = TestNodeOpener::new(&[(CARD_NODE, "/dev/zero"), (CAPTURE_NODE, "/dev/full")]);
        let proof = TestProof::holding(
            opener,
            &[(CARD_NODE, &card_device), (CAPTURE_NODE, &node_device)],
        )
        .with_pcm(0, 0, state);
        let (record, _) = build(&authorization, &grants(), &graph, &proof).expect("proof builds");
        assert!(
            record.inputs.is_empty(),
            "state {state:?} must withdraw the input"
        );
    }
}

#[test]
fn active_capture_substream_busy_open_still_registers_the_used_input() {
    let (card_device, node_device, authorization, graph) = baseline();
    let opener = TestNodeOpener::new(&[(CARD_NODE, "/dev/zero"), (CAPTURE_NODE, "/dev/full")])
        .with_busy_open(CAPTURE_NODE);

    let busy_running = TestProof::holding(
        opener,
        &[(CARD_NODE, &card_device), (CAPTURE_NODE, &node_device)],
    )
    .with_pcm(0, 0, CaptureStreamState::Running)
    .with_busy(CAPTURE_NODE);
    let (record, held) =
        build(&authorization, &grants(), &graph, &busy_running).expect("proven binding");
    assert_eq!(record.cards.len(), 1);
    assert_eq!(record.inputs.len(), 1);
    assert_eq!(held.len(), 2, "the inspected references stay alive");

    let busy_closed = TestProof::holding(
        TestNodeOpener::new(&[(CARD_NODE, "/dev/zero"), (CAPTURE_NODE, "/dev/full")])
            .with_busy_open(CAPTURE_NODE),
        &[(CARD_NODE, &card_device), (CAPTURE_NODE, &node_device)],
    )
    .with_pcm(0, 0, CaptureStreamState::Closed)
    .with_busy(CAPTURE_NODE);
    let (record, _) = build(&authorization, &grants(), &graph, &busy_closed).expect("builds");
    assert!(
        record.inputs.is_empty(),
        "a busy but closed capture substream must not sign"
    );

    let busy_not_held = TestProof::holding(
        TestNodeOpener::new(&[(CARD_NODE, "/dev/zero"), (CAPTURE_NODE, "/dev/full")])
            .with_busy_open(CAPTURE_NODE),
        &[(CARD_NODE, &card_device)],
    )
    .with_pcm(0, 0, CaptureStreamState::Running)
    .with_busy(CAPTURE_NODE);
    let (record, _) = build(&authorization, &grants(), &graph, &busy_not_held).expect("builds");
    assert!(
        record.inputs.is_empty(),
        "a busy node not held by the backend must not sign"
    );

    let recreated = with_inode(node_device.clone(), node_device.node_inode + 100);
    let busy_recreated = TestProof::holding(
        TestNodeOpener::new(&[(CARD_NODE, "/dev/zero"), (CAPTURE_NODE, "/dev/full")])
            .with_identity(CAPTURE_NODE, recreated)
            .with_busy_open(CAPTURE_NODE),
        &[(CARD_NODE, &card_device), (CAPTURE_NODE, &node_device)],
    )
    .with_pcm(0, 0, CaptureStreamState::Running)
    .with_busy(CAPTURE_NODE);
    let (record, _) = build(&authorization, &grants(), &graph, &busy_recreated).expect("builds");
    assert!(
        record.inputs.is_empty(),
        "a recreated busy node must not inherit the granted identity"
    );
}

#[test]
fn wrong_instance_cross_card_and_unknown_grant_do_not_sign() {
    let (card_device, node_device, authorization, graph) = baseline();
    let opener = TestNodeOpener::new(&[(CARD_NODE, "/dev/zero"), (CAPTURE_NODE, "/dev/full")]);
    let proof = TestProof::holding(
        opener,
        &[(CARD_NODE, &card_device), (CAPTURE_NODE, &node_device)],
    )
    .with_pcm(0, 0, CaptureStreamState::Running);

    // Wrong device instance in the grant record.
    let mut wrong_grants = grants();
    wrong_grants.grants[0].device_instance = "99999999999999999999999999999999".into();
    let (record, _) = build(&authorization, &wrong_grants, &graph, &proof).expect("builds");
    assert!(record.cards.is_empty() && record.inputs.is_empty());

    // Unknown grant.
    let mut unknown = grants();
    unknown.grants.clear();
    let (record, _) = build(&authorization, &unknown, &graph, &proof).expect("builds");
    assert!(record.cards.is_empty() && record.inputs.is_empty());

    // Card object on a different ALSA card than the authorization.
    let mut other_card = card_json(CARD_NODE, 100, "output:analog-stereo");
    other_card["info"]["props"]["api.alsa.card"] = json!(3);
    let graph_other =
        GraphModel::from_objects(&[other_card, node_json(200, "running", "Built-in Mic")]);
    let (record, _) = build(&authorization, &grants(), &graph_other, &proof).expect("builds");
    assert!(record.cards.is_empty() && record.inputs.is_empty());
}

#[test]
fn recreated_inode_and_regrant_never_inherit_the_old_binding() {
    let (card_device, node_device, authorization, graph) = baseline();
    let opener = TestNodeOpener::new(&[(CARD_NODE, "/dev/zero"), (CAPTURE_NODE, "/dev/full")]);
    let proof = TestProof::holding(
        opener,
        &[(CARD_NODE, &card_device), (CAPTURE_NODE, &node_device)],
    )
    .with_pcm(0, 0, CaptureStreamState::Running);
    let (first, _) = build(&authorization, &grants(), &graph, &proof).expect("baseline");
    assert_eq!(first.cards.len(), 1);

    // Same path and device numbers, recreated node lifecycle inode.
    let recreated_card = with_inode(card_device.clone(), card_device.node_inode + 100);
    let opener = TestNodeOpener::new(&[(CARD_NODE, "/dev/zero"), (CAPTURE_NODE, "/dev/full")])
        .with_identity(CARD_NODE, recreated_card.clone());
    let proof = TestProof::holding(
        opener,
        &[(CARD_NODE, &recreated_card), (CAPTURE_NODE, &node_device)],
    )
    .with_pcm(0, 0, CaptureStreamState::Running);
    let (record, _) = build(&authorization, &grants(), &graph, &proof).expect("builds");
    assert!(
        record.cards.is_empty(),
        "a recreated node inode must not inherit the old binding"
    );

    // A fresh grant and device instance with the new inode signs a new binding.
    let new_grant = "66666666666666666666666666666666";
    let new_instance = "77777777777777777777777777777777";
    let new_grant_record = DeviceGrantsRecord {
        grants: vec![DeviceGrant {
            grant: new_grant.to_string(),
            device_instance: new_instance.to_string(),
            inputs: vec![DeviceInput {
                actual_input: INPUT.to_string(),
                capability: DeviceCapability::Microphone,
                source: Some(SOURCE.to_string()),
            }],
        }],
    };
    let new_authorization =
        authorization_for(new_grant, new_instance, &recreated_card, &node_device);
    let (record, _) = build(&new_authorization, &new_grant_record, &graph, &proof).expect("builds");
    assert_eq!(record.cards.len(), 1);
    assert_eq!(record.cards[0].grant, new_grant);
    assert_eq!(record.cards[0].device_instance, new_instance);
    assert_eq!(
        record.cards[0].profile_revision, first.cards[0].profile_revision,
        "an unchanged Profile keeps its profile revision even under a new grant"
    );
}

#[test]
fn duplicate_objects_and_ambiguous_serials_never_sign() {
    let (card_device, node_device, authorization, _) = baseline();
    let opener = TestNodeOpener::new(&[(CARD_NODE, "/dev/zero"), (CAPTURE_NODE, "/dev/full")]);
    let proof = TestProof::holding(
        opener,
        &[(CARD_NODE, &card_device), (CAPTURE_NODE, &node_device)],
    )
    .with_pcm(0, 0, CaptureStreamState::Running);

    // Two nodes claim the same capture input object.
    let duplicate_nodes = GraphModel::from_objects(&[
        card_json(CARD_NODE, 100, "output:analog-stereo"),
        node_json(200, "running", "Built-in Mic"),
        node_json(201, "running", "Built-in Mic copy"),
    ]);
    let (record, _) = build(&authorization, &grants(), &duplicate_nodes, &proof).expect("builds");
    assert!(
        record.inputs.is_empty(),
        "ambiguous input objects must not sign"
    );

    // Two objects share one serial.
    let duplicate_serial = GraphModel::from_objects(&[
        card_json(CARD_NODE, 100, "output:analog-stereo"),
        node_json(100, "running", "Built-in Mic"),
        active_link_json(),
    ]);
    let (record, _) = build(&authorization, &grants(), &duplicate_serial, &proof).expect("builds");
    assert!(record.cards.is_empty() && record.inputs.is_empty());
}

#[test]
fn profile_switch_changes_profile_revision_without_serial_change_while_unrelated_properties_do_not()
{
    let (card_device, node_device, authorization, graph) = baseline();
    let opener = TestNodeOpener::new(&[(CARD_NODE, "/dev/zero"), (CAPTURE_NODE, "/dev/full")]);
    let proof = TestProof::holding(
        opener,
        &[(CARD_NODE, &card_device), (CAPTURE_NODE, &node_device)],
    )
    .with_pcm(0, 0, CaptureStreamState::Running);
    let (base, _) = build(&authorization, &grants(), &graph, &proof).expect("baseline");

    // Unrelated properties and volume parameters change, serials and Profile stay.
    let unrelated = GraphModel::from_objects(&[
        card_json(CARD_NODE, 100, "output:analog-stereo"),
        node_json(200, "running", "Renamed Mic"),
        active_link_json(),
    ]);
    let (after_unrelated, _) =
        build(&authorization, &grants(), &unrelated, &proof).expect("builds");
    assert_eq!(
        after_unrelated.cards[0].profile_revision, base.cards[0].profile_revision,
        "unrelated graph properties must not change the card profile revision"
    );
    assert_eq!(
        after_unrelated.inputs[0].profile_revision, base.inputs[0].profile_revision,
        "unrelated graph properties must not change the input profile revision"
    );

    // Real Profile switch keeps object.serial but must renew both revisions.
    let switched = GraphModel::from_objects(&[
        card_json(CARD_NODE, 100, "pro-audio"),
        node_json(200, "running", "Built-in Mic"),
        active_link_json(),
    ]);
    let (after_switch, _) = build(&authorization, &grants(), &switched, &proof).expect("builds");
    assert_eq!(after_switch.cards[0].serial, base.cards[0].serial);
    assert_eq!(after_switch.inputs[0].serial, base.inputs[0].serial);
    assert_ne!(
        after_switch.cards[0].profile_revision,
        base.cards[0].profile_revision
    );
    assert_ne!(
        after_switch.inputs[0].profile_revision,
        base.inputs[0].profile_revision
    );
    assert_eq!(
        after_switch.inputs[0].serial, 200,
        "object.serial is unchanged across the Profile switch"
    );
}

fn real_pwdump_graph(profile: &str, description: &str) -> Vec<Json> {
    vec![
        json!({
            "id": 41,
            "type": "PipeWire:Interface:Device",
            "info": {
                "props": {
                    "media.class": "Audio/Device",
                    "device.api": "alsa",
                    "device.sysfs.path": "/devices/pci0000:00/0000:00:04.0/sound/card0",
                    "api.alsa.card": 0,
                    "alsa.card": 0,
                    "api.alsa.path": "hw:0",
                    "device.description": description,
                    "object.serial": 42
                },
                "params": {
                    "Profile": [{
                        "index": 1,
                        "name": profile,
                        "classes": [
                            ["Audio/Source", 1, "card.profile.devices", [0]],
                            ["Audio/Sink", 1, "card.profile.devices", [3]]
                        ],
                        "save": false
                    }]
                }
            }
        }),
        json!({
            "id": 45,
            "type": "PipeWire:Interface:Node",
            "info": {
                "state": "suspended",
                "props": {
                    "media.class": "Audio/Sink",
                    "device.class": "sound",
                    "device.api": "alsa",
                    "device.id": 41,
                    "alsa.card": 0,
                    "alsa.device": 0,
                    "api.alsa.pcm.card": 0,
                    "api.alsa.pcm.stream": "playback",
                    "api.alsa.path": "front:0",
                    "device.profile.name": "analog-stereo",
                    "card.profile.device": 3,
                    "object.path": "alsa:acp:Intel:0:playback",
                    "object.serial": 46
                },
                "params": {"Props": [{"volume": 0.5, "mute": false}]}
            }
        }),
        json!({
            "id": 46,
            "type": "PipeWire:Interface:Node",
            "info": {
                "state": "running",
                "props": {
                    "media.class": "Audio/Source",
                    "device.class": "sound",
                    "device.api": "alsa",
                    "device.id": 41,
                    "alsa.card": 0,
                    "alsa.device": 0,
                    "api.alsa.pcm.card": 0,
                    "api.alsa.pcm.stream": "capture",
                    "api.alsa.path": "front:0",
                    "device.profile.name": "analog-stereo",
                    "device.profile.description": "Analog Stereo",
                    "card.profile.device": 0,
                    "object.path": "alsa:acp:Intel:0:capture",
                    "node.description": description,
                    "object.serial": 47
                },
                "params": {"Props": [{"volume": 0.5, "mute": false}]}
            }
        }),
        json!({
            "id": 59,
            "type": "PipeWire:Interface:Link",
            "info": {
                "state": "active",
                "output-node-id": 46,
                "input-node-id": 54
            }
        }),
    ]
}

#[test]
fn real_pwdump_graph_binds_card_and_capture_across_wireplumber_and_pipewire_holders() {
    let (card_device, node_device, authorization, _) = baseline();
    let opener = TestNodeOpener::new(&[(CARD_NODE, "/dev/zero"), (CAPTURE_NODE, "/dev/full")]);
    // WirePlumber owns the ALSA control fd; PipeWire owns the capture node and
    // kernel PCM substream. Both managed processes together prove the binding.
    let proof = TestProof::holding_for(opener, WIREPLUMBER_PID, &[(CARD_NODE, &card_device)])
        .with_holding_for(PIPEWIRE_PID, &[(CAPTURE_NODE, &node_device)])
        .with_pid(PIPEWIRE_PID, 0, 0, CaptureStreamState::Running);
    let graph = GraphModel::from_objects(&real_pwdump_graph(
        "output:analog-stereo+input:analog-stereo",
        "Internal Audio",
    ));
    let (record, held) = build_proven_binding(
        GROUP,
        BACKEND,
        &authorization,
        &grants(),
        &graph,
        &[PIPEWIRE_PID, WIREPLUMBER_PID],
        &proof,
    )
    .expect("real graph binding");
    assert_eq!(record.cards.len(), 1);
    assert_eq!(record.cards[0].serial, 42);
    assert_eq!(record.cards[0].grant, GRANT);
    assert_eq!(record.cards[0].device_instance, INSTANCE);
    assert_eq!(record.inputs.len(), 1);
    assert_eq!(record.inputs[0].serial, 47);
    assert_eq!(record.inputs[0].card_serial, 42);
    assert_eq!(record.inputs[0].actual_input, INPUT);
    assert_eq!(record.inputs[0].source.as_deref(), Some(SOURCE));
    assert_eq!(held.len(), 2, "both opened descriptors stay alive");

    // A single process cannot stand in for the other holder.
    let (cards_only, inputs_only) = {
        let (pipewire_only, _) = build_proven_binding(
            GROUP,
            BACKEND,
            &authorization,
            &grants(),
            &graph,
            &[PIPEWIRE_PID],
            &proof,
        )
        .expect("pipewire-only binding");
        let (wireplumber_only, _) = build_proven_binding(
            GROUP,
            BACKEND,
            &authorization,
            &grants(),
            &graph,
            &[WIREPLUMBER_PID],
            &proof,
        )
        .expect("wireplumber-only binding");
        (
            (pipewire_only.cards.len(), pipewire_only.inputs.len()),
            (wireplumber_only.cards.len(), wireplumber_only.inputs.len()),
        )
    };
    assert_eq!(cards_only, (0, 0), "PipeWire alone does not hold controlC0");
    assert_eq!(
        inputs_only,
        (1, 0),
        "WirePlumber alone does not hold the capture PCM"
    );
}

#[test]
fn real_pwdump_profile_switch_with_same_serial_renews_revisions_but_unrelated_props_do_not() {
    let (card_device, node_device, authorization, _) = baseline();
    let opener = TestNodeOpener::new(&[(CARD_NODE, "/dev/zero"), (CAPTURE_NODE, "/dev/full")]);
    let proof = TestProof::holding_for(opener, WIREPLUMBER_PID, &[(CARD_NODE, &card_device)])
        .with_holding_for(PIPEWIRE_PID, &[(CAPTURE_NODE, &node_device)])
        .with_pid(PIPEWIRE_PID, 0, 0, CaptureStreamState::Running);
    let pids = [PIPEWIRE_PID, WIREPLUMBER_PID];
    let build = |graph: &GraphModel| {
        build_proven_binding(
            GROUP,
            BACKEND,
            &authorization,
            &grants(),
            graph,
            &pids,
            &proof,
        )
        .expect("real graph binding")
    };
    let base_graph = GraphModel::from_objects(&real_pwdump_graph(
        "output:analog-stereo+input:analog-stereo",
        "Internal Audio",
    ));
    let (base, _) = build(&base_graph);

    let renamed_graph = GraphModel::from_objects(&real_pwdump_graph(
        "output:analog-stereo+input:analog-stereo",
        "Renamed Audio",
    ));
    let (renamed, _) = build(&renamed_graph);
    assert_eq!(
        renamed.cards[0].profile_revision,
        base.cards[0].profile_revision
    );
    assert_eq!(
        renamed.inputs[0].profile_revision,
        base.inputs[0].profile_revision
    );

    let switched_graph =
        GraphModel::from_objects(&real_pwdump_graph("pro-audio", "Internal Audio"));
    let (switched, _) = build(&switched_graph);
    assert_eq!(switched.cards[0].serial, 42);
    assert_eq!(switched.inputs[0].serial, 47);
    assert_ne!(
        switched.cards[0].profile_revision,
        base.cards[0].profile_revision
    );
    assert_ne!(
        switched.inputs[0].profile_revision,
        base.inputs[0].profile_revision
    );
}

#[test]
fn protected_writes_round_trip_and_reject_writable_ancestors_or_symlinks() {
    let root = test_root("protected-write");
    let uid = current_uid();
    let gid = observer_gid();
    let grants_path = root.join("device-grants.json");
    let auth_path = root.join("authorization.json");
    let record = grants();
    let authorization = authorization_for(
        GRANT,
        INSTANCE,
        &host_identity("/dev/zero"),
        &host_identity("/dev/full"),
    );
    update_device_grants_and_authorization(
        &grants_path,
        &auth_path,
        uid,
        gid,
        &record,
        &authorization,
    )
    .expect("co-ordered write");
    assert_eq!(
        load_protected_device_grants_for_owner(&grants_path, uid).expect("read grants"),
        record
    );
    assert_eq!(
        load_protected_authorization(&auth_path, uid).expect("read authorization"),
        authorization
    );
    let grants_metadata = std::fs::metadata(&grants_path).unwrap();
    assert_eq!(grants_metadata.mode() & 0o777, 0o644);
    assert_eq!(grants_metadata.uid(), uid);
    assert_eq!(grants_metadata.gid(), unsafe { libc::getegid() });
    let auth_metadata = std::fs::metadata(&auth_path).unwrap();
    assert_eq!(auth_metadata.mode() & 0o777, 0o640);
    assert_eq!(auth_metadata.uid(), uid);
    assert_eq!(
        auth_metadata.gid(),
        gid,
        "the unprivileged observer group must own group-read access"
    );
    assert_eq!(
        DeviceGrantRecordDocument::from_record(&record)
            .expect("document")
            .to_bytes()
            .expect("bytes"),
        std::fs::read(&grants_path).unwrap()
    );

    let writable = root.join("writable");
    std::fs::create_dir(&writable).unwrap();
    std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o777)).unwrap();
    let weak = writable.join("authorization.json");
    assert!(publish_protected_authorization(&weak, uid, gid, &authorization).is_err());

    let link = root.join("link.json");
    std::os::unix::fs::symlink(&auth_path, &link).unwrap();
    assert!(lock_protected_directory(&link, uid, true).is_err());
    cleanup(&root);
}

#[test]
fn co_ordered_grant_replacement_holds_the_exclusive_lock_across_both_records() {
    let root = test_root("co-ordered");
    let uid = current_uid();
    let gid = observer_gid();
    let grants_dir = root.join("grants");
    let auth_dir = root.join("authorization");
    std::fs::create_dir_all(&grants_dir).unwrap();
    std::fs::create_dir_all(&auth_dir).unwrap();
    std::fs::set_permissions(&grants_dir, std::fs::Permissions::from_mode(0o750)).unwrap();
    std::fs::set_permissions(&auth_dir, std::fs::Permissions::from_mode(0o750)).unwrap();
    let grants_path = grants_dir.join("device-grants.json");
    let auth_path = auth_dir.join("authorization.json");
    let old_grants = grants();
    let old_auth = authorization_for(
        GRANT,
        INSTANCE,
        &host_identity("/dev/zero"),
        &host_identity("/dev/full"),
    );
    update_device_grants_and_authorization(
        &grants_path,
        &auth_path,
        uid,
        gid,
        &old_grants,
        &old_auth,
    )
    .expect("seed records");

    let card_device = host_identity("/dev/zero");
    let node_device = host_identity("/dev/full");
    let new_authorization = authorization_for(
        "88888888888888888888888888888888",
        "99999999999999999999999999999999",
        &card_device,
        &node_device,
    );
    let mut new_grants = old_grants.clone();
    new_grants.grants[0].grant = "88888888888888888888888888888888".into();
    new_grants.grants[0].device_instance = "99999999999999999999999999999999".into();

    let writer_lock = lock_protected_directory(&grants_path, uid, true).expect("exclusive lock");
    let barrier = Arc::new(Barrier::new(2));
    let reader_grants_path = grants_path.clone();
    let reader_auth_path = auth_path.clone();
    let reader_barrier = barrier.clone();
    let reader = std::thread::spawn(move || {
        reader_barrier.wait();
        // A grant authority readback takes the shared lock on the same
        // directory; it must observe the complete new pair, never a torn one.
        let shared =
            lock_protected_directory(&reader_grants_path, uid, false).expect("shared lock");
        let grants =
            load_protected_device_grants_for_owner(&reader_grants_path, uid).expect("read grants");
        let auth =
            load_protected_authorization(&reader_auth_path, uid).expect("read authorization");
        drop(shared);
        (grants, auth)
    });

    barrier.wait();
    std::thread::sleep(std::time::Duration::from_millis(60));
    write_device_grants_locked(&writer_lock, uid, &new_grants).expect("write grants");
    std::thread::sleep(std::time::Duration::from_millis(40));
    let auth_lock = lock_protected_directory(&auth_path, uid, true).expect("auth lock");
    write_authorization_locked(&auth_lock, uid, gid, &new_authorization)
        .expect("write authorization");
    let written_auth = std::fs::metadata(&auth_path).unwrap();
    assert_eq!(written_auth.mode() & 0o777, 0o640);
    assert_eq!(written_auth.uid(), uid);
    assert_eq!(written_auth.gid(), gid);
    drop(auth_lock);
    // Hold the exclusive lock a little longer so an unguarded reader would
    // have observed the torn intermediate pair.
    std::thread::sleep(std::time::Duration::from_millis(60));
    drop(writer_lock);

    let (seen_grants, seen_auth) = reader.join().expect("reader");
    assert_eq!(
        seen_grants, new_grants,
        "a shared-lock reader must not observe the record while the writer holds it"
    );
    assert_eq!(seen_auth, new_authorization);
    cleanup(&root);
}

#[test]
fn device_policy_grants_updates_revokes_and_revalidates_through_the_protocol() {
    let root = test_root("device-policy");
    let uid = current_uid();
    let gid = observer_gid();
    let grants_path = root.join("device-grants.json");
    let auth_path = root.join("authorization.json");
    let config =
        DevicePolicyConfig::new(&grants_path, &auth_path, GROUP, uid, gid).expect("config");
    let opener = TestNodeOpener::new(&[
        (CARD_NODE, "/dev/zero"),
        (CAPTURE_NODE, "/dev/full"),
        (LINE_NODE, "/dev/urandom"),
    ]);
    let probe = FixedCapabilityProbe::new(&[
        (CAPTURE_NODE, DeviceCapability::Microphone),
        (LINE_NODE, DeviceCapability::NonMicrophoneCapture),
    ]);
    let mut policy = DevicePolicy::start(
        config.clone(),
        Box::new(FixedIds::new(100)),
        Arc::new(opener),
        Arc::new(probe.clone()),
    )
    .expect("policy start");

    let granted = policy
        .grant(CaptureDeviceRequest {
            card_node: CARD_NODE.to_string(),
            inputs: vec![CaptureInputRequest {
                node_path: CAPTURE_NODE.to_string(),
                capability: DeviceCapability::Microphone,
            }],
        })
        .expect("grant");
    assert!(granted.grant.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(granted.inputs.len(), 1);
    assert!(granted.inputs[0].source.is_some());

    let stored_grants =
        load_protected_device_grants_for_owner(&grants_path, uid).expect("stored grants");
    assert_eq!(
        stored_grants.grant(&granted.grant).unwrap().device_instance,
        granted.device_instance
    );
    assert_eq!(
        stored_grants.grant(&granted.grant).unwrap().inputs[0].capability,
        DeviceCapability::Microphone
    );
    let stored_auth = load_protected_authorization(&auth_path, uid).expect("stored authorization");
    assert_eq!(stored_auth.entries.len(), 1);
    assert_eq!(stored_auth.entries[0].grant, granted.grant);
    assert_eq!(stored_auth.entries[0].card_node, CARD_NODE);
    assert_eq!(stored_auth.entries[0].inputs[0].node_path, CAPTURE_NODE);

    // Revoke removes the grant from both protected records.
    policy.revoke(&granted.grant).expect("revoke");
    assert!(load_protected_device_grants_for_owner(&grants_path, uid)
        .expect("grants")
        .grants
        .is_empty());
    assert!(load_protected_authorization(&auth_path, uid)
        .expect("authorization")
        .entries
        .is_empty());

    // Re-granting the same device allocates fresh identifiers; the revoked
    // grant does not come back.
    let regranted = policy
        .grant(CaptureDeviceRequest {
            card_node: CARD_NODE.to_string(),
            inputs: vec![CaptureInputRequest {
                node_path: LINE_NODE.to_string(),
                capability: DeviceCapability::NonMicrophoneCapture,
            }],
        })
        .expect("re-grant");
    assert_ne!(regranted.grant, granted.grant);
    assert_ne!(regranted.device_instance, granted.device_instance);
    assert_ne!(
        regranted.inputs[0].actual_input,
        granted.inputs[0].actual_input
    );
    assert_eq!(regranted.inputs[0].source, None);
    policy
        .revoke(&granted.grant)
        .expect("revoking old grant is a no-op");

    // Revalidation withdraws a grant whose node open proof is lost.
    drop(policy);
    let missing_opener = TestNodeOpener::new(&[(CARD_NODE, "/dev/zero")]);
    let mut reopened = DevicePolicy::start(
        config.clone(),
        Box::new(FixedIds::new(200)),
        Arc::new(missing_opener),
        Arc::new(probe),
    )
    .expect("policy restart");
    assert!(load_protected_device_grants_for_owner(&grants_path, uid)
        .expect("grants")
        .grants
        .is_empty());
    let withdrawn = reopened.revalidate().expect("revalidate");
    assert!(withdrawn.is_empty());
    cleanup(&root);
}

#[test]
fn device_policy_regrant_replaces_the_cards_grant_without_revoke() {
    const OTHER_CARD: &str = "/dev/snd/controlC1";
    const OTHER_CAPTURE: &str = "/dev/snd/pcmC1D0c";
    let root = test_root("device-policy-regrant");
    let uid = current_uid();
    let gid = observer_gid();
    let grants_path = root.join("device-grants.json");
    let auth_path = root.join("authorization.json");
    let config =
        DevicePolicyConfig::new(&grants_path, &auth_path, GROUP, uid, gid).expect("config");
    let opener = TestNodeOpener::new(&[
        (CARD_NODE, "/dev/zero"),
        (CAPTURE_NODE, "/dev/full"),
        (OTHER_CARD, "/dev/zero"),
        (OTHER_CAPTURE, "/dev/full"),
    ]);
    let probe = FixedCapabilityProbe::new(&[
        (CAPTURE_NODE, DeviceCapability::Microphone),
        (OTHER_CAPTURE, DeviceCapability::Microphone),
    ]);
    let mut policy = DevicePolicy::start(
        config,
        Box::new(FixedIds::new(1100)),
        Arc::new(opener),
        Arc::new(probe),
    )
    .expect("policy start");
    let request = CaptureDeviceRequest {
        card_node: CARD_NODE.to_string(),
        inputs: vec![CaptureInputRequest {
            node_path: CAPTURE_NODE.to_string(),
            capability: DeviceCapability::Microphone,
        }],
    };
    let first = policy.grant(request.clone()).expect("first grant");
    let other = policy
        .grant(CaptureDeviceRequest {
            card_node: OTHER_CARD.to_string(),
            inputs: vec![CaptureInputRequest {
                node_path: OTHER_CAPTURE.to_string(),
                capability: DeviceCapability::Microphone,
            }],
        })
        .expect("other card grant");

    let second = policy.grant(request).expect("re-grant without revoke");
    assert_ne!(second.grant, first.grant);
    assert_ne!(second.device_instance, first.device_instance);
    assert_ne!(second.inputs[0].actual_input, first.inputs[0].actual_input);

    let stored_grants =
        load_protected_device_grants_for_owner(&grants_path, uid).expect("stored grants");
    assert_eq!(stored_grants.grants.len(), 2);
    assert!(stored_grants.grant(&first.grant).is_none());
    assert_eq!(
        stored_grants.grant(&second.grant).unwrap().device_instance,
        second.device_instance
    );
    assert_eq!(
        stored_grants.grant(&other.grant).unwrap().device_instance,
        other.device_instance
    );
    let stored_auth = load_protected_authorization(&auth_path, uid).expect("stored authorization");
    assert_eq!(stored_auth.entries.len(), 2);
    let card_entry = stored_auth
        .entries
        .iter()
        .find(|entry| entry.card_node == CARD_NODE)
        .expect("card entry");
    assert_eq!(card_entry.grant, second.grant);
    assert_eq!(card_entry.device_instance, second.device_instance);
    assert_eq!(
        card_entry.inputs[0].actual_input,
        second.inputs[0].actual_input
    );
    let other_entry = stored_auth
        .entries
        .iter()
        .find(|entry| entry.card_node == OTHER_CARD)
        .expect("other card entry");
    assert_eq!(other_entry.grant, other.grant);

    let card_device = card_entry.card_device.clone();
    let capture_device = card_entry.inputs[0].node_device.clone();
    policy
        .revoke(&first.grant)
        .expect("revoking the replaced grant is a no-op");
    assert_eq!(policy.device_grants().grants.len(), 2);

    let graph = GraphModel::from_objects(&[
        card_json(CARD_NODE, 100, "output:analog-stereo"),
        node_json(200, "running", "Built-in Mic"),
        active_link_json(),
    ]);
    let proof = TestProof::holding(
        TestNodeOpener::new(&[
            (CARD_NODE, "/dev/zero"),
            (CAPTURE_NODE, "/dev/full"),
            (OTHER_CARD, "/dev/zero"),
            (OTHER_CAPTURE, "/dev/full"),
        ]),
        &[(CARD_NODE, &card_device), (CAPTURE_NODE, &capture_device)],
    )
    .with_pcm(0, 0, CaptureStreamState::Running);
    let (record, _) = build(&stored_auth, &stored_grants, &graph, &proof).expect("proven binding");
    assert_eq!(record.cards.len(), 1);
    assert_eq!(record.cards[0].grant, second.grant);
    assert_eq!(record.cards[0].device_instance, second.device_instance);
    assert_eq!(record.inputs.len(), 1);
    assert_eq!(record.inputs[0].actual_input, second.inputs[0].actual_input);
    assert_eq!(record.inputs[0].source, second.inputs[0].source);
    cleanup(&root);
}

#[test]
fn device_policy_rejects_requested_capability_contradicting_device_facts() {
    let root = test_root("device-policy-mismatch");
    let uid = current_uid();
    let gid = observer_gid();
    let grants_path = root.join("device-grants.json");
    let auth_path = root.join("authorization.json");
    let config =
        DevicePolicyConfig::new(&grants_path, &auth_path, GROUP, uid, gid).expect("config");
    let opener = TestNodeOpener::new(&[
        (CARD_NODE, "/dev/zero"),
        (CAPTURE_NODE, "/dev/full"),
        (LINE_NODE, "/dev/urandom"),
    ]);
    let probe = FixedCapabilityProbe::new(&[
        (CAPTURE_NODE, DeviceCapability::Microphone),
        (LINE_NODE, DeviceCapability::NonMicrophoneCapture),
    ]);
    let mut policy = DevicePolicy::start(
        config,
        Box::new(FixedIds::new(300)),
        Arc::new(opener),
        Arc::new(probe),
    )
    .expect("policy start");

    let microphone_as_line = policy
        .grant(CaptureDeviceRequest {
            card_node: CARD_NODE.to_string(),
            inputs: vec![CaptureInputRequest {
                node_path: CAPTURE_NODE.to_string(),
                capability: DeviceCapability::NonMicrophoneCapture,
            }],
        })
        .expect_err("a real microphone cannot be published as non-microphone");
    assert_eq!(microphone_as_line.code, "invalid_argument");
    assert!(!grants_path.exists());
    assert!(!auth_path.exists());

    let line_as_microphone = policy
        .grant(CaptureDeviceRequest {
            card_node: CARD_NODE.to_string(),
            inputs: vec![CaptureInputRequest {
                node_path: LINE_NODE.to_string(),
                capability: DeviceCapability::Microphone,
            }],
        })
        .expect_err("a line input cannot be published as a microphone");
    assert_eq!(line_as_microphone.code, "invalid_argument");
    assert!(!grants_path.exists());
    assert!(!auth_path.exists());
    cleanup(&root);
}

#[test]
fn device_policy_refuses_unproven_input_capability() {
    let root = test_root("device-policy-unproven-capability");
    let uid = current_uid();
    let gid = observer_gid();
    let grants_path = root.join("device-grants.json");
    let auth_path = root.join("authorization.json");
    let config =
        DevicePolicyConfig::new(&grants_path, &auth_path, GROUP, uid, gid).expect("config");
    let opener = TestNodeOpener::new(&[(CARD_NODE, "/dev/zero"), (CAPTURE_NODE, "/dev/full")]);
    let probe = FixedCapabilityProbe::new(&[]).unavailable(CAPTURE_NODE);
    let mut policy = DevicePolicy::start(
        config,
        Box::new(FixedIds::new(400)),
        Arc::new(opener),
        Arc::new(probe),
    )
    .expect("policy start");

    let error = policy
        .grant(CaptureDeviceRequest {
            card_node: CARD_NODE.to_string(),
            inputs: vec![CaptureInputRequest {
                node_path: CAPTURE_NODE.to_string(),
                capability: DeviceCapability::Microphone,
            }],
        })
        .expect_err("an unproven capability must not be published");
    assert_eq!(error.code, "authority_unavailable");
    assert!(!grants_path.exists());
    assert!(!auth_path.exists());
    cleanup(&root);
}

#[test]
fn device_policy_republishes_valid_grants_for_a_new_group_generation() {
    const NEW_GROUP: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    let root = test_root("device-policy-group-restart");
    let uid = current_uid();
    let gid = observer_gid();
    let grants_path = root.join("device-grants.json");
    let auth_path = root.join("authorization.json");
    let config =
        DevicePolicyConfig::new(&grants_path, &auth_path, GROUP, uid, gid).expect("config");
    let new_config =
        DevicePolicyConfig::new(&grants_path, &auth_path, NEW_GROUP, uid, gid).expect("new config");
    let opener = Arc::new(TestNodeOpener::new(&[
        (CARD_NODE, "/dev/zero"),
        (CAPTURE_NODE, "/dev/full"),
    ]));
    let probe = Arc::new(FixedCapabilityProbe::new(&[(
        CAPTURE_NODE,
        DeviceCapability::Microphone,
    )]));
    let mut policy = DevicePolicy::start(
        config,
        Box::new(FixedIds::new(500)),
        opener.clone(),
        probe.clone(),
    )
    .expect("policy start");
    let granted = policy
        .grant(CaptureDeviceRequest {
            card_node: CARD_NODE.to_string(),
            inputs: vec![CaptureInputRequest {
                node_path: CAPTURE_NODE.to_string(),
                capability: DeviceCapability::Microphone,
            }],
        })
        .expect("grant");
    assert_eq!(
        load_protected_authorization(&auth_path, uid)
            .expect("authorization")
            .group_generation,
        GROUP
    );
    drop(policy);

    let restarted = DevicePolicy::start(new_config, Box::new(FixedIds::new(600)), opener, probe)
        .expect("restart under a new group generation");
    let stored_grants =
        load_protected_device_grants_for_owner(&grants_path, uid).expect("stored grants");
    assert_eq!(stored_grants.grants.len(), 1);
    assert_eq!(stored_grants.grants[0].grant, granted.grant);
    let stored_authorization =
        load_protected_authorization(&auth_path, uid).expect("stored authorization");
    assert_eq!(stored_authorization.group_generation, NEW_GROUP);
    assert_eq!(stored_authorization.entries.len(), 1);
    assert_eq!(stored_authorization.entries[0].grant, granted.grant);
    assert_eq!(restarted.device_grants(), stored_grants);
    cleanup(&root);
}

#[test]
fn device_policy_start_withdraws_grants_when_capability_proof_is_lost() {
    let root = test_root("device-policy-capability-revalidation");
    let uid = current_uid();
    let gid = observer_gid();
    let grants_path = root.join("device-grants.json");
    let auth_path = root.join("authorization.json");
    let config =
        DevicePolicyConfig::new(&grants_path, &auth_path, GROUP, uid, gid).expect("config");
    let opener = Arc::new(TestNodeOpener::new(&[
        (CARD_NODE, "/dev/zero"),
        (CAPTURE_NODE, "/dev/full"),
    ]));
    let probe = Arc::new(FixedCapabilityProbe::new(&[(
        CAPTURE_NODE,
        DeviceCapability::Microphone,
    )]));
    let mut policy = DevicePolicy::start(
        config.clone(),
        Box::new(FixedIds::new(700)),
        opener.clone(),
        probe,
    )
    .expect("policy start");
    policy
        .grant(CaptureDeviceRequest {
            card_node: CARD_NODE.to_string(),
            inputs: vec![CaptureInputRequest {
                node_path: CAPTURE_NODE.to_string(),
                capability: DeviceCapability::Microphone,
            }],
        })
        .expect("grant");
    drop(policy);

    let lost_proof = Arc::new(FixedCapabilityProbe::new(&[]).unavailable(CAPTURE_NODE));
    let mut restarted =
        DevicePolicy::start(config, Box::new(FixedIds::new(800)), opener, lost_proof)
            .expect("restart with lost capability proof");
    assert!(load_protected_device_grants_for_owner(&grants_path, uid)
        .expect("grants")
        .grants
        .is_empty());
    assert!(load_protected_authorization(&auth_path, uid)
        .expect("authorization")
        .entries
        .is_empty());
    assert!(restarted.revalidate().expect("revalidate").is_empty());
    cleanup(&root);
}

#[test]
fn device_policy_start_keeps_occupied_capture_grant_without_rewriting() {
    let root = test_root("device-policy-occupied");
    let uid = current_uid();
    let gid = observer_gid();
    let grants_path = root.join("device-grants.json");
    let auth_path = root.join("authorization.json");
    let config =
        DevicePolicyConfig::new(&grants_path, &auth_path, GROUP, uid, gid).expect("config");
    let opener = TestNodeOpener::new(&[(CARD_NODE, "/dev/zero"), (CAPTURE_NODE, "/dev/full")])
        .with_busy_open(CAPTURE_NODE);
    assert!(
        opener.open_node(CAPTURE_NODE).is_err(),
        "the capture node must reject a blocking read-open while occupied"
    );
    let (card_reference, card_identity) = opener.inspect_node(CARD_NODE).expect("card identity");
    let (capture_reference, capture_identity) =
        opener.inspect_node(CAPTURE_NODE).expect("capture identity");
    drop(card_reference);
    drop(capture_reference);
    let grants = DeviceGrantsRecord {
        grants: vec![DeviceGrant {
            grant: GRANT.to_string(),
            device_instance: INSTANCE.to_string(),
            inputs: vec![DeviceInput {
                actual_input: INPUT.to_string(),
                capability: DeviceCapability::Microphone,
                source: Some(SOURCE.to_string()),
            }],
        }],
    };
    let authorization = BackendAuthorization {
        v: 1,
        group_generation: GROUP.to_string(),
        entries: vec![BackendAuthorizationEntry {
            grant: GRANT.to_string(),
            device_instance: INSTANCE.to_string(),
            card_node: CARD_NODE.to_string(),
            card_device: card_identity,
            inputs: vec![BackendAuthorizationInput {
                actual_input: INPUT.to_string(),
                node_path: CAPTURE_NODE.to_string(),
                node_device: capture_identity,
                direction: "capture".to_string(),
            }],
        }],
    };
    update_device_grants_and_authorization(
        &grants_path,
        &auth_path,
        uid,
        gid,
        &grants,
        &authorization,
    )
    .expect("publish protected records");
    let before_grants = std::fs::read(&grants_path).expect("read grants bytes");
    let before_auth = std::fs::read(&auth_path).expect("read authorization bytes");

    let policy = DevicePolicy::start(
        config.clone(),
        Box::new(FixedIds::new(900)),
        Arc::new(ReferenceNodeOpener { inner: opener }),
        Arc::new(FixedCapabilityProbe::new(&[(
            CAPTURE_NODE,
            DeviceCapability::Microphone,
        )])),
    )
    .expect("occupied node start");
    assert_eq!(policy.device_grants(), grants);
    assert_eq!(
        std::fs::read(&grants_path).expect("read grants bytes"),
        before_grants
    );
    assert_eq!(
        std::fs::read(&auth_path).expect("read authorization bytes"),
        before_auth
    );
    assert_eq!(load_device_grants(&config).expect("read-only list"), grants);
    assert_eq!(
        std::fs::read(&grants_path).expect("read grants bytes"),
        before_grants
    );
    assert_eq!(
        std::fs::read(&auth_path).expect("read authorization bytes"),
        before_auth
    );
    cleanup(&root);
}

#[test]
fn device_policy_list_loader_reads_without_revalidating_or_rewriting() {
    let root = test_root("device-policy-list-readonly");
    let uid = current_uid();
    let gid = observer_gid();
    let grants_path = root.join("device-grants.json");
    let auth_path = root.join("authorization.json");
    let config =
        DevicePolicyConfig::new(&grants_path, &auth_path, GROUP, uid, gid).expect("config");
    let (reference, identity) =
        KernelDeviceIdentity::from_path_reference("/dev/zero").expect("zero identity");
    drop(reference);
    let grants = DeviceGrantsRecord {
        grants: vec![DeviceGrant {
            grant: GRANT.to_string(),
            device_instance: INSTANCE.to_string(),
            inputs: vec![DeviceInput {
                actual_input: INPUT.to_string(),
                capability: DeviceCapability::Microphone,
                source: Some(SOURCE.to_string()),
            }],
        }],
    };
    let authorization = BackendAuthorization {
        v: 1,
        group_generation: GROUP.to_string(),
        entries: vec![BackendAuthorizationEntry {
            grant: GRANT.to_string(),
            device_instance: INSTANCE.to_string(),
            card_node: "/dev/snd/controlC9".to_string(),
            card_device: identity.clone(),
            inputs: vec![BackendAuthorizationInput {
                actual_input: INPUT.to_string(),
                node_path: "/dev/snd/pcmC9D9c".to_string(),
                node_device: identity,
                direction: "capture".to_string(),
            }],
        }],
    };
    update_device_grants_and_authorization(
        &grants_path,
        &auth_path,
        uid,
        gid,
        &grants,
        &authorization,
    )
    .expect("publish protected records");
    let before_grants = std::fs::read(&grants_path).expect("read grants bytes");
    let before_auth = std::fs::read(&auth_path).expect("read authorization bytes");

    let listed = load_device_grants(&config).expect("read-only list");
    assert_eq!(listed, grants);
    assert_eq!(
        std::fs::read(&grants_path).expect("read grants bytes"),
        before_grants
    );
    assert_eq!(
        std::fs::read(&auth_path).expect("read authorization bytes"),
        before_auth
    );
    cleanup(&root);
}

fn write_pcm_info(proc_root: &Path, card: u32, device: u32, stream: &str) {
    let directory = proc_root
        .join(format!("card{card}"))
        .join(format!("pcm{device}c"));
    std::fs::create_dir_all(&directory).expect("create PCM directory");
    std::fs::write(
        directory.join("info"),
        format!(
            "card: {card}\ndevice: {device}\nsubdevice: 0\nstream: {stream}\nid: Test\nname: Test\n"
        ),
    )
    .expect("write PCM info");
}

fn write_hda_codec(proc_root: &Path, card: u32, pins: &[(u32, &str, &str)]) {
    let directory = proc_root.join(format!("card{card}"));
    std::fs::create_dir_all(&directory).expect("create HDA card directory");
    let mut text = String::from("Codec: Fixture\n");
    for (index, (device, ctls, label)) in pins.iter().enumerate() {
        let default_word = (*device << 20) | 0x0003_0120;
        text.push_str(&format!(
            "Node 0x{:02x} [Pin Complex] wcaps 0x400181: Stereo\n  Pincap 0x0000001f: IN OUT HP Detect\n  Pin Default 0x{default_word:08x}: [Jack] {label} at Ext Rear\n  Pin-ctls: 0x20: {ctls}\n",
            0x10 + index
        ));
    }
    std::fs::write(directory.join("codec#0"), text).expect("write HDA codec");
}

fn usb_configuration(terminals: &[u16]) -> Vec<u8> {
    let mut body = vec![9, 0x04, 0, 0, 0, 0x01, 0x01, 0, 0];
    for (index, terminal) in terminals.iter().enumerate() {
        let mut descriptor = [0u8; 12];
        descriptor[0] = 12;
        descriptor[1] = 0x24;
        descriptor[2] = 0x02;
        descriptor[3] = (index as u8) + 1;
        descriptor[4..6].copy_from_slice(&terminal.to_le_bytes());
        body.extend_from_slice(&descriptor);
    }
    let total = (9 + body.len()) as u16;
    let mut bytes = vec![9, 0x02, total as u8, (total >> 8) as u8, 1, 1, 0, 0x80, 50];
    bytes.extend_from_slice(&body);
    bytes
}

fn write_usb_card_sysfs(sysfs_root: &Path, card: u32, descriptors: &[u8]) {
    let usb_device = sysfs_root.join("devices").join("usb1").join("1-1");
    let card_directory = usb_device
        .join("1-1:1.0")
        .join("sound")
        .join(format!("card{card}"));
    std::fs::create_dir_all(&card_directory).expect("create USB card directory");
    std::fs::write(usb_device.join("descriptors"), descriptors).expect("write USB descriptors");
    let class_directory = sysfs_root.join("class").join("sound");
    std::fs::create_dir_all(&class_directory).expect("create sound class directory");
    let link = class_directory.join(format!("card{card}"));
    if link.symlink_metadata().is_ok() {
        std::fs::remove_file(&link).expect("remove old card link");
    }
    std::os::unix::fs::symlink(&card_directory, &link).expect("link card into sound class");
}

#[test]
fn system_capability_probe_reads_hda_pin_device_facts_not_display_names() {
    let root = test_root("capability-hda");
    let proc_root = root.join("proc");
    let sysfs_root = root.join("sys");
    let probe = SystemInputCapabilityProbe::with_roots(&proc_root, &sysfs_root);
    write_pcm_info(&proc_root, 0, 0, "CAPTURE");

    write_hda_codec(&proc_root, 0, &[(0x0a, "IN", "Line In")]);
    assert_eq!(
        probe
            .prove_input_capability(CARD_NODE, CAPTURE_NODE)
            .expect("microphone pin"),
        DeviceCapability::Microphone
    );

    write_hda_codec(
        &proc_root,
        0,
        &[(0x08, "IN", "Mic"), (0x0f, "OUT", "Other")],
    );
    assert_eq!(
        probe
            .prove_input_capability(CARD_NODE, CAPTURE_NODE)
            .expect("line pin"),
        DeviceCapability::NonMicrophoneCapture
    );

    write_hda_codec(
        &proc_root,
        0,
        &[(0x0a, "IN", "Mic"), (0x08, "IN", "Line In")],
    );
    assert_eq!(
        probe
            .prove_input_capability(CARD_NODE, CAPTURE_NODE)
            .expect("microphone-capable card"),
        DeviceCapability::Microphone
    );

    write_hda_codec(&proc_root, 0, &[(0x0f, "IN", "Other")]);
    let unproven = probe
        .prove_input_capability(CARD_NODE, CAPTURE_NODE)
        .expect_err("an unknown input pin is not a positive proof");
    assert_eq!(unproven.code, "authority_unavailable");
    cleanup(&root);
}

#[test]
fn system_capability_probe_reads_usb_audio_input_terminals() {
    let root = test_root("capability-usb");
    let proc_root = root.join("proc");
    let sysfs_root = root.join("sys");
    let probe = SystemInputCapabilityProbe::with_roots(&proc_root, &sysfs_root);
    write_pcm_info(&proc_root, 0, 0, "CAPTURE");

    write_usb_card_sysfs(&sysfs_root, 0, &usb_configuration(&[0x0201]));
    assert_eq!(
        probe
            .prove_input_capability(CARD_NODE, CAPTURE_NODE)
            .expect("USB microphone terminal"),
        DeviceCapability::Microphone
    );

    write_usb_card_sysfs(&sysfs_root, 0, &usb_configuration(&[0x0603]));
    assert_eq!(
        probe
            .prove_input_capability(CARD_NODE, CAPTURE_NODE)
            .expect("USB line terminal"),
        DeviceCapability::NonMicrophoneCapture
    );

    write_usb_card_sysfs(&sysfs_root, 0, &usb_configuration(&[0x0600]));
    let unproven = probe
        .prove_input_capability(CARD_NODE, CAPTURE_NODE)
        .expect_err("an external input without a line proof is not a positive proof");
    assert_eq!(unproven.code, "authority_unavailable");
    cleanup(&root);
}

#[test]
fn system_capability_probe_fails_closed_on_missing_or_mismatched_pcm_info() {
    let root = test_root("capability-pcm-errors");
    let proc_root = root.join("proc");
    let sysfs_root = root.join("sys");
    let probe = SystemInputCapabilityProbe::with_roots(&proc_root, &sysfs_root);

    let missing = probe
        .prove_input_capability(CARD_NODE, CAPTURE_NODE)
        .expect_err("missing PCM info is unprovable");
    assert_eq!(missing.code, "authority_unavailable");

    write_pcm_info(&proc_root, 0, 0, "PLAYBACK");
    let playback = probe
        .prove_input_capability(CARD_NODE, CAPTURE_NODE)
        .expect_err("a playback PCM cannot prove capture capability");
    assert_eq!(playback.code, "invalid_argument");

    write_pcm_info(&proc_root, 0, 0, "CAPTURE");
    let unproven = probe
        .prove_input_capability(CARD_NODE, CAPTURE_NODE)
        .expect_err("a card without driver capability facts is unprovable");
    assert_eq!(unproven.code, "authority_unavailable");

    let wrong_card = probe
        .prove_input_capability("/dev/snd/controlC1", CAPTURE_NODE)
        .expect_err("a control node on another card is invalid");
    assert_eq!(wrong_card.code, "invalid_argument");
    cleanup(&root);
}
