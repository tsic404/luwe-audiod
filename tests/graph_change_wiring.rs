//! Real managed switch entry fixtures: production `SystemBackend::set_profile`
//! and `set_session_default` call `luwe-audio-graph-change` with the affected
//! card/input serials and never apply a graph write when the protected binding
//! record is missing or the seal entry refuses.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use luwe_audiod::adapters::{
    AudioGraphBackend, BackendError, CommandOutput, PipeWireCommandRunner, PipeWireTools,
    SystemBackend,
};
use luwe_audiod::graph_change::ManagedGraphChange;
use luwe_audiod::model::Direction;
use luwe_audiod::protocol::ERR_AUTHORITY_UNAVAILABLE;
use serde_json::{json, Value as Json};

const ENTRY: &str = "/usr/bin/luwe-audio-graph-change";
const GROUP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const GRANT: &str = "11111111111111111111111111111111";
const INSTANCE: &str = "22222222222222222222222222222222";
const INPUT: &str = "33333333333333333333333333333333";
const BINDING: &str = "44444444444444444444444444444444";

fn test_root(name: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join("graph-change-tests")
        .join(format!(
            "{name}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
    std::fs::create_dir_all(&root).unwrap();
    root
}

fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}

fn write_bindings(path: &Path) {
    let record = json!({
        "v": 1,
        "group_generation": GROUP,
        "registrar_generation": "cccccccccccccccccccccccccccccccc",
        "cards": [{
            "serial": 100,
            "grant": GRANT,
            "device_instance": INSTANCE,
            "binding_generation": BINDING
        }],
        "inputs": [{
            "serial": 200,
            "card_serial": 100,
            "actual_input": INPUT,
            "binding_generation": BINDING
        }]
    });
    std::fs::write(path, serde_json::to_vec_pretty(&record).unwrap()).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o640)).unwrap();
}

fn initial_objects() -> Vec<Json> {
    vec![
        json!({
            "id": 1,
            "type": "PipeWire:Interface:Metadata",
            "props": {"metadata.name": "settings", "object.serial": 1},
            "metadata": []
        }),
        json!({
            "id": 10,
            "type": "PipeWire:Interface:Device",
            "info": {
                "props": {
                    "media.class": "Audio/Device",
                    "device.api": "alsa",
                    "device.sysfs.path": "/devices/pci0000:00/0000:00:04.0/sound/card0",
                    "api.alsa.card": 0,
                    "api.alsa.path": "hw:0",
                    "object.serial": 100,
                    "device.description": "Internal Audio"
                },
                "params": {
                    "EnumProfile": [
                        {"index": 0, "name": "off"},
                        {"index": 1, "name": "output:analog-stereo"},
                        {"index": 2, "name": "pro-audio"}
                    ],
                    "Profile": [{"index": 1, "name": "output:analog-stereo", "save": false}]
                }
            }
        }),
        json!({
            "id": 21,
            "type": "PipeWire:Interface:Node",
            "info": {
                "state": "running",
                "props": {
                    "media.class": "Audio/Source",
                    "device.class": "sound",
                    "device.api": "alsa",
                    "device.id": 10,
                    "object.serial": 200,
                    "alsa.card": 0,
                    "alsa.device": 0,
                    "api.alsa.pcm.card": 0,
                    "api.alsa.pcm.stream": "capture",
                    "api.alsa.path": "front:0",
                    "device.profile.name": "analog-stereo",
                    "card.profile.device": 0,
                    "object.path": "alsa:acp:Intel:0:capture",
                    "node.name": "alsa_input.pci0.analog-stereo",
                    "node.description": "Internal Mic"
                },
                "params": {
                    "Props": [{"volume": 0.5, "mute": false}]
                }
            }
        }),
    ]
}

struct FakeState {
    objects: Vec<Json>,
    commands: Vec<(String, Vec<String>)>,
    events: Vec<String>,
    fail_entry: bool,
    fail_apply: bool,
}

struct FakePipeWire {
    state: Mutex<FakeState>,
}

impl FakePipeWire {
    fn new() -> Self {
        Self {
            state: Mutex::new(FakeState {
                objects: initial_objects(),
                commands: Vec::new(),
                events: Vec::new(),
                fail_entry: false,
                fail_apply: false,
            }),
        }
    }

    fn programs(&self) -> Vec<String> {
        self.state
            .lock()
            .unwrap()
            .commands
            .iter()
            .map(|(program, _)| program.clone())
            .collect()
    }

    fn events(&self) -> Vec<String> {
        self.state.lock().unwrap().events.clone()
    }

    fn active_profile_index(&self) -> Option<u64> {
        let state = self.state.lock().unwrap();
        let device = state
            .objects
            .iter()
            .find(|object| object["id"] == 10)
            .unwrap();
        device["info"]["params"]["Profile"]
            .as_array()
            .and_then(|entries| entries.first())
            .and_then(|entry| entry["index"].as_u64())
    }

    fn metadata_value(&self, key: &str) -> Option<String> {
        let state = self.state.lock().unwrap();
        let metadata = state
            .objects
            .iter()
            .find(|object| object["type"] == "PipeWire:Interface:Metadata")
            .unwrap();
        metadata["metadata"].as_array().and_then(|entries| {
            entries
                .iter()
                .find(|entry| entry["key"] == key)
                .and_then(|entry| entry["value"].as_str())
                .map(ToOwned::to_owned)
        })
    }
}

fn dispatch(state: &mut FakeState, program: &str, args: &[String]) -> CommandOutput {
    if program == ENTRY {
        let Some(separator) = args.iter().position(|arg| arg == "--") else {
            return CommandOutput {
                exit_code: 2,
                stdout: String::new(),
                stderr: "missing --".into(),
            };
        };
        let mut cards = String::new();
        let mut inputs = String::new();
        let mut index = 0;
        while index < separator {
            match args[index].as_str() {
                "--cards" => {
                    cards = args.get(index + 1).cloned().unwrap_or_default();
                    index += 1;
                }
                "--inputs" => {
                    inputs = args.get(index + 1).cloned().unwrap_or_default();
                    index += 1;
                }
                _ => {}
            }
            index += 1;
        }
        let apply = &args[separator + 1..];
        let apply_text = apply.join(" ");
        state.events.push(format!(
            "entry_start cards={cards} inputs={inputs} apply={apply_text}"
        ));
        if state.fail_entry {
            state.events.push("entry_rejected".into());
            return CommandOutput {
                exit_code: 1,
                stdout: String::new(),
                stderr: "change gate rejected the seal: unavailable".into(),
            };
        }
        let mut output = dispatch(state, &apply[0], &apply[1..]);
        if state.fail_apply && output.exit_code == 0 {
            output.exit_code = 1;
            output.stderr = "apply failed".into();
        }
        state
            .events
            .push(format!("entry_end exit={}", output.exit_code));
        return output;
    }
    match program {
        "pw-dump" => CommandOutput {
            exit_code: 0,
            stdout: serde_json::to_string(&state.objects).unwrap(),
            stderr: String::new(),
        },
        "pw-cli" => {
            if args.first().map(String::as_str) == Some("set-param")
                && args.get(2) == Some(&"Profile".to_string())
            {
                let device_id: u64 = args[1].parse().unwrap_or(0);
                let payload: Json =
                    serde_json::from_str(args.get(3).map(String::as_str).unwrap_or("{}"))
                        .unwrap_or(Json::Null);
                let profile_index = payload["index"].as_u64().unwrap_or(0);
                let profile_name = state
                    .objects
                    .iter()
                    .find(|object| object["id"] == device_id)
                    .and_then(|device| device["info"]["params"]["EnumProfile"].as_array())
                    .and_then(|profiles| {
                        profiles
                            .iter()
                            .find(|profile| profile["index"].as_u64() == Some(profile_index))
                            .and_then(|profile| profile["name"].as_str())
                            .map(ToOwned::to_owned)
                    })
                    .unwrap_or_else(|| format!("profile-{profile_index}"));
                if let Some(device) = state
                    .objects
                    .iter_mut()
                    .find(|object| object["id"] == device_id)
                {
                    device["info"]["params"]["Profile"] = json!([{
                        "index": profile_index,
                        "name": profile_name,
                        "save": false
                    }]);
                }
                state.events.push(format!(
                    "apply_profile device={device_id} index={profile_index}"
                ));
            }
            CommandOutput {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            }
        }
        "pw-metadata" => {
            if args.len() >= 5 {
                let key = args[3].clone();
                let value = args[4].clone();
                if let Some(metadata) = state
                    .objects
                    .iter_mut()
                    .find(|object| object["type"] == "PipeWire:Interface:Metadata")
                {
                    let entries = metadata["metadata"].as_array_mut().unwrap();
                    entries.retain(|entry| entry["key"] != key);
                    entries.push(
                        json!({"id": 1, "key": key, "value": value, "type": "Spa:String:JSON"}),
                    );
                }
                state
                    .events
                    .push(format!("apply_metadata key={} value={}", args[3], args[4]));
            }
            CommandOutput {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            }
        }
        _ => CommandOutput {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
        },
    }
}

impl PipeWireCommandRunner for FakePipeWire {
    fn run(
        &self,
        program: &str,
        args: &[String],
        _env: &BTreeMap<String, String>,
    ) -> Result<CommandOutput, BackendError> {
        let mut state = self.state.lock().unwrap();
        state.commands.push((program.to_string(), args.to_vec()));
        Ok(dispatch(&mut state, program, args))
    }
}

fn backend_with_change(runner: Arc<FakePipeWire>, bindings_path: &Path) -> SystemBackend {
    let change = ManagedGraphChange::for_test(ENTRY, bindings_path, current_uid());
    SystemBackend::with_runner(PipeWireTools::commands(), runner, None).with_managed_change(change)
}

#[test]
fn profile_switch_runs_the_managed_change_entry_before_the_profile_write() {
    let root = test_root("profile-positive");
    let bindings = root.join("graph-bindings.json");
    write_bindings(&bindings);
    let runner = Arc::new(FakePipeWire::new());
    let backend = backend_with_change(runner.clone(), &bindings);
    let graph = backend.read_graph().expect("read graph");
    let card = graph.cards[0].reference.clone();
    let target_profile = graph
        .profiles
        .iter()
        .find(|profile| profile.name == "pro-audio")
        .expect("pro-audio profile")
        .reference
        .clone();

    backend
        .set_profile(&card, &target_profile)
        .expect("managed profile switch");
    assert_eq!(runner.active_profile_index(), Some(2));
    let events = runner.events();
    assert_eq!(
        events,
        vec![
            "entry_start cards=100 inputs=200 apply=pw-cli set-param 10 Profile {\"index\":2}"
                .to_string(),
            "apply_profile device=10 index=2".to_string(),
            "entry_end exit=0".to_string(),
        ]
    );
    let programs = runner.programs();
    assert_eq!(
        programs,
        vec!["pw-dump", "pw-dump", ENTRY, "pw-dump"],
        "the profile write must be nested inside the change entry, not run directly"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn profile_switch_refuses_when_the_bindings_record_is_missing_or_malformed() {
    let root = test_root("profile-missing-record");
    let bindings = root.join("graph-bindings.json");
    let runner = Arc::new(FakePipeWire::new());
    let backend = backend_with_change(runner.clone(), &bindings);
    let graph = backend.read_graph().expect("read graph");
    let card = graph.cards[0].reference.clone();
    let target_profile = graph
        .profiles
        .iter()
        .find(|profile| profile.name == "pro-audio")
        .expect("profile")
        .reference
        .clone();

    let error = backend
        .set_profile(&card, &target_profile)
        .expect_err("missing record must refuse the change");
    assert_eq!(error.code, ERR_AUTHORITY_UNAVAILABLE);
    assert_eq!(
        runner.active_profile_index(),
        Some(1),
        "no profile write applied"
    );
    assert_eq!(
        runner.programs(),
        vec!["pw-dump", "pw-dump"],
        "no entry or pw-cli invoked"
    );

    // A malformed record fails closed the same way.
    std::fs::write(&bindings, b"{\"v\":1,\"cards\":[]}").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&bindings, std::fs::Permissions::from_mode(0o640)).unwrap();
    let error = backend
        .set_profile(&card, &target_profile)
        .expect_err("malformed record must refuse the change");
    assert_eq!(error.code, ERR_AUTHORITY_UNAVAILABLE);
    assert_eq!(runner.active_profile_index(), Some(1));
    assert_eq!(runner.programs(), vec!["pw-dump", "pw-dump", "pw-dump"]);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn profile_switch_keeps_the_old_profile_when_the_change_entry_rejects_the_seal() {
    let root = test_root("profile-rejected");
    let bindings = root.join("graph-bindings.json");
    write_bindings(&bindings);
    let runner = Arc::new(FakePipeWire::new());
    runner.state.lock().unwrap().fail_entry = true;
    let backend = backend_with_change(runner.clone(), &bindings);
    let graph = backend.read_graph().expect("read graph");
    let card = graph.cards[0].reference.clone();
    let target_profile = graph
        .profiles
        .iter()
        .find(|profile| profile.name == "pro-audio")
        .expect("profile")
        .reference
        .clone();

    assert!(backend.set_profile(&card, &target_profile).is_err());
    assert_eq!(runner.active_profile_index(), Some(1));
    assert_eq!(
        runner.events(),
        vec![
            "entry_start cards=100 inputs=200 apply=pw-cli set-param 10 Profile {\"index\":2}"
                .to_string(),
            "entry_rejected".to_string(),
        ]
    );
    assert_eq!(runner.programs(), vec!["pw-dump", "pw-dump", ENTRY]);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn session_default_capture_route_seals_endpoint_and_card_through_the_entry() {
    let root = test_root("session-route");
    let bindings = root.join("graph-bindings.json");
    write_bindings(&bindings);
    let runner = Arc::new(FakePipeWire::new());
    let backend = backend_with_change(runner.clone(), &bindings);
    let graph = backend.read_graph().expect("read graph");
    let capture = graph.capture_endpoints[0].reference.clone();

    let result = backend
        .set_session_default("route-1", Direction::Capture, &capture)
        .expect("session default");
    assert!(
        result.verified,
        "route readback confirmed: {}",
        result.evidence
    );
    let events = runner.events();
    assert_eq!(events.len(), 3, "events: {events:?}");
    assert!(
        events[0].starts_with(
            "entry_start cards=100 inputs=200 apply=pw-metadata -n settings 0 luwe.audio.route.route-1.capture "
        ),
        "events: {events:?}"
    );
    assert!(events[0].ends_with(" s"), "events: {events:?}");
    assert!(
        events[1].starts_with("apply_metadata key=luwe.audio.route.route-1.capture value="),
        "events: {events:?}"
    );
    assert_eq!(events[2], "entry_end exit=0");
    assert!(runner
        .metadata_value("luwe.audio.route.route-1.capture")
        .is_some());
    assert_eq!(
        runner.programs(),
        vec!["pw-dump", "pw-dump", ENTRY, "pw-dump"]
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn session_default_playback_route_uses_the_entry_with_no_affected_bindings() {
    let root = test_root("session-route-playback");
    let bindings = root.join("graph-bindings.json");
    write_bindings(&bindings);
    let runner = Arc::new(FakePipeWire::new());
    let backend = backend_with_change(runner.clone(), &bindings);
    let graph = backend.read_graph().expect("read graph");
    let capture = graph.capture_endpoints[0].reference.clone();

    let result = backend
        .set_session_default("route-2", Direction::Playback, &capture)
        .expect("session default");
    assert!(result.verified);
    let events = runner.events();
    assert!(
        events[0].starts_with("entry_start cards= inputs= apply=pw-metadata"),
        "playback route carries no capture bindings: {events:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn session_default_route_refuses_when_the_bindings_record_is_missing() {
    let root = test_root("session-route-missing");
    let bindings = root.join("graph-bindings.json");
    let runner = Arc::new(FakePipeWire::new());
    let backend = backend_with_change(runner.clone(), &bindings);
    let graph = backend.read_graph().expect("read graph");
    let capture = graph.capture_endpoints[0].reference.clone();

    assert!(backend
        .set_session_default("route-3", Direction::Capture, &capture)
        .is_err());
    assert!(runner.events().is_empty(), "no metadata write applied");
    assert_eq!(runner.programs(), vec!["pw-dump", "pw-dump"]);
    let _ = std::fs::remove_dir_all(&root);
}
