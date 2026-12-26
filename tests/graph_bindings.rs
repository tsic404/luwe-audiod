//! Same-version fixtures for the managed graph binding production wiring:
//! object-level open proof, protected co-ordered device grant publication, and
//! the TC-R5-P positive/negative shapes.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};

use luwe_audiod::device_policy::{
    CaptureDeviceRequest, CaptureInputRequest, DevicePolicy, DevicePolicyConfig, IdSource,
};
use luwe_audiod::graph_bindings::{
    build_proven_binding, load_protected_authorization, load_protected_device_grants_for_owner,
    lock_protected_directory, publish_protected_authorization,
    update_device_grants_and_authorization, write_authorization_locked, write_device_grants_locked,
    BackendAuthorization, BackendAuthorizationEntry, BackendAuthorizationInput, CaptureStreamState,
    DeviceGrantRecordDocument, GraphModel, KernelDeviceIdentity, NodeOpener, ObjectOpenProof,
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
}

impl TestNodeOpener {
    fn new(entries: &[(&str, &str)]) -> Self {
        let mut map = BTreeMap::new();
        for (logical, host) in entries {
            map.insert((*logical).to_string(), ((*host).to_string(), None));
        }
        Self { map }
    }

    fn with_identity(mut self, logical: &str, identity: KernelDeviceIdentity) -> Self {
        if let Some(slot) = self.map.get_mut(logical) {
            slot.1 = Some(identity);
        }
        self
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
        let file = File::open(host).map_err(|error| {
            luwe_audiod::physical_gate::GateError::unavailable(format!(
                "host device {host} cannot be opened: {error}"
            ))
        })?;
        let identity = override_identity
            .clone()
            .unwrap_or_else(|| KernelDeviceIdentity::from_file(&file).expect("host identity"));
        Ok((file, identity))
    }
}

struct TestProof {
    opener: TestNodeOpener,
    held: BTreeSet<(String, KernelDeviceIdentity)>,
    pcm: BTreeMap<(u32, u32), CaptureStreamState>,
}

impl TestProof {
    fn holding(opener: TestNodeOpener, held: &[(&str, &KernelDeviceIdentity)]) -> Self {
        let held = held
            .iter()
            .map(|(path, identity)| ((*path).to_string(), (*identity).clone()))
            .collect();
        Self {
            opener,
            held,
            pcm: BTreeMap::new(),
        }
    }

    fn with_pcm(mut self, card: u32, device: u32, state: CaptureStreamState) -> Self {
        self.pcm.insert((card, device), state);
        self
    }
}

impl ObjectOpenProof for TestProof {
    fn open_node(
        &self,
        path: &str,
        expected: &KernelDeviceIdentity,
    ) -> Result<(File, KernelDeviceIdentity), luwe_audiod::physical_gate::GateError> {
        self.opener.verify_node(path, expected)
    }

    fn backend_holds_node(
        &self,
        _backend_pid: u32,
        path: &str,
        identity: &KernelDeviceIdentity,
    ) -> Result<bool, luwe_audiod::physical_gate::GateError> {
        Ok(self.held.contains(&(path.to_string(), identity.clone())))
    }

    fn capture_stream_state(
        &self,
        _backend_pid: u32,
        card: u32,
        device: u32,
    ) -> Result<CaptureStreamState, luwe_audiod::physical_gate::GateError> {
        Ok(self
            .pcm
            .get(&(card, device))
            .copied()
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

const CARD_NODE: &str = "/dev/snd/controlC0";
const CAPTURE_NODE: &str = "/dev/snd/pcmC0D0c";

fn card_json(path: &str, serial: u64, profile: &str) -> Json {
    json!({
        "id": 10,
        "type": "PipeWire:Interface:Device",
        "info": {
            "props": {
                "media.class": "Audio/Device",
                "device.path": path,
                "api.alsa.card": 0,
                "object.serial": serial,
                "device.description": "Internal Audio"
            },
            "params": {
                "Profile": [{"index": 1, "name": profile, "active": true}],
                "Props": [{"profile": profile}]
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
                "device.id": 10,
                "object.serial": serial,
                "api.alsa.card": 0,
                "api.alsa.device": 0,
                "api.alsa.pcm": "capture",
                "node.description": "Internal Mic",
                "node.nick": node_nick
            },
            "params": {
                "Profile": [{"index": 1, "name": "input:analog-stereo", "active": true}],
                "Props": [{"volume": 0.5, "mute": false, "profile": "input:analog-stereo"}]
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
    let authorization = authorization_for(GRANT, INSTANCE, &card_device, &node_device);
    let graph = GraphModel::from_objects(&[
        card_json(CARD_NODE, 100, "output:analog-stereo"),
        node_json(200, "running", "Built-in Mic"),
        active_link_json(),
    ]);
    (card_device, node_device, authorization, graph)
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
    build_proven_binding(GROUP, BACKEND, authorization, grants, graph, 4242, proof)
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

#[test]
fn protected_writes_round_trip_and_reject_writable_ancestors_or_symlinks() {
    let root = test_root("protected-write");
    let uid = current_uid();
    let grants_path = root.join("device-grants.json");
    let auth_path = root.join("authorization.json");
    let record = grants();
    let authorization = authorization_for(
        GRANT,
        INSTANCE,
        &host_identity("/dev/zero"),
        &host_identity("/dev/full"),
    );
    update_device_grants_and_authorization(&grants_path, &auth_path, uid, &record, &authorization)
        .expect("co-ordered write");
    assert_eq!(
        load_protected_device_grants_for_owner(&grants_path, uid).expect("read grants"),
        record
    );
    assert_eq!(
        load_protected_authorization(&auth_path, uid).expect("read authorization"),
        authorization
    );
    assert_eq!(
        std::fs::metadata(&grants_path).unwrap().mode() & 0o777,
        0o644
    );
    assert_eq!(std::fs::metadata(&auth_path).unwrap().mode() & 0o777, 0o640);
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
    assert!(publish_protected_authorization(&weak, uid, &authorization).is_err());

    let link = root.join("link.json");
    std::os::unix::fs::symlink(&auth_path, &link).unwrap();
    assert!(lock_protected_directory(&link, uid, true).is_err());
    cleanup(&root);
}

#[test]
fn co_ordered_grant_replacement_holds_the_exclusive_lock_across_both_records() {
    let root = test_root("co-ordered");
    let uid = current_uid();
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
    update_device_grants_and_authorization(&grants_path, &auth_path, uid, &old_grants, &old_auth)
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
    write_authorization_locked(&auth_lock, uid, &new_authorization).expect("write authorization");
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
    let grants_path = root.join("device-grants.json");
    let auth_path = root.join("authorization.json");
    let config = DevicePolicyConfig::new(&grants_path, &auth_path, GROUP, uid).expect("config");
    let opener = TestNodeOpener::new(&[(CARD_NODE, "/dev/zero"), (CAPTURE_NODE, "/dev/full")]);
    let mut policy = DevicePolicy::start(
        config.clone(),
        Box::new(FixedIds::new(100)),
        Arc::new(opener),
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
                node_path: CAPTURE_NODE.to_string(),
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
