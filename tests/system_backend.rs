use std::collections::BTreeMap;
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use luwe_audiod::adapters::{
    AudioGraphBackend, BackendError, CommandOutput, MediaBridge, PipeWireCommandRunner,
    PipeWireMediaBridge, PipeWireTools, ProcessRunner, RecordingMediaBridge, SystemBackend,
};
use luwe_audiod::model::{Direction, StreamCategory};
use luwe_audiod::protocol::{Ref, ERR_AUTHORITY_UNAVAILABLE, ERR_CONFLICT, ERR_NOT_AVAILABLE};
use serde_json::{json, Value as Json};

fn expect_err<T: std::fmt::Debug>(result: Result<T, BackendError>, code: &str) -> BackendError {
    match result {
        Ok(value) => panic!("expected {code}, got success {value:?}"),
        Err(error) => {
            assert_eq!(error.code, code, "unexpected backend error: {error:?}");
            error
        }
    }
}

fn ok_output() -> CommandOutput {
    CommandOutput {
        exit_code: 0,
        stdout: String::new(),
        stderr: String::new(),
    }
}

fn err_output(detail: &str) -> CommandOutput {
    CommandOutput {
        exit_code: 1,
        stdout: String::new(),
        stderr: detail.to_string(),
    }
}

fn prop_value(props: &str, key: &str) -> Option<String> {
    let needle = format!("{key}=");
    let start = props.find(&needle)? + needle.len();
    let rest = &props[start..];
    let end = rest
        .find(|ch: char| ch.is_whitespace() || matches!(ch, '}' | ']'))
        .unwrap_or(rest.len());
    Some(rest[..end].to_string())
}

fn split_port_ref(value: &str) -> (String, String) {
    match value.split_once(':') {
        Some((node, port)) => (node.to_string(), port.to_string()),
        None => (value.to_string(), String::new()),
    }
}

struct FakeGraph {
    next_id: u64,
    objects: Vec<Json>,
    commands: Vec<(String, Vec<String>, BTreeMap<String, String>)>,
    fail_dump: Option<String>,
    invalid_dump_json: bool,
    ignore_link: bool,
    ignore_link_delete: bool,
    ignore_destroy: bool,
    ignore_hardware_write: bool,
    ignore_profile_write: bool,
    ignore_metadata_write: bool,
    fail_metadata_write: bool,
}

impl FakeGraph {
    fn new() -> Self {
        let objects = vec![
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
                        "device.name": "alsa_card.pci0",
                        "device.description": "Analog Stereo",
                        "object.serial": 100
                    },
                    "params": {
                        "EnumProfile": [
                            {"index": 0, "name": "off", "description": "Off"},
                            {"index": 1, "name": "output:analog-stereo", "description": "Analog Stereo Duplex"}
                        ],
                        "Profile": [{"index": 1, "name": "output:analog-stereo"}]
                    }
                }
            }),
            json!({
                "id": 20,
                "type": "PipeWire:Interface:Node",
                "info": {
                    "state": "suspended",
                    "props": {
                        "media.class": "Audio/Sink",
                        "node.name": "alsa_output.pci0.analog-stereo",
                        "node.description": "Speakers",
                        "device.id": 10,
                        "object.serial": 200
                    },
                    "params": {"Props": [{"volume": 0.75, "mute": false}]}
                }
            }),
            json!({
                "id": 22,
                "type": "PipeWire:Interface:Node",
                "info": {
                    "state": "suspended",
                    "props": {
                        "media.class": "Audio/Sink",
                        "node.name": "alsa_output.pci0.headphones",
                        "node.description": "Headphones",
                        "device.id": 10,
                        "object.serial": 202
                    },
                    "params": {"Props": [{"volume": 0.4, "mute": false}]}
                }
            }),
            json!({
                "id": 21,
                "type": "PipeWire:Interface:Node",
                "info": {
                    "state": "suspended",
                    "props": {
                        "media.class": "Audio/Source",
                        "node.name": "alsa_input.pci0.analog-stereo",
                        "node.description": "Internal Mic",
                        "device.id": 10,
                        "object.serial": 201
                    },
                    "params": {"Props": [{"volume": 0.5, "mute": false}]}
                }
            }),
            json!({
                "id": 30,
                "type": "PipeWire:Interface:Port",
                "info": {"props": {"node.id": 20, "port.id": 1, "port.name": "playback_FL", "port.direction": "in"}}
            }),
            json!({
                "id": 31,
                "type": "PipeWire:Interface:Port",
                "info": {"props": {"node.id": 20, "port.id": 2, "port.name": "monitor_FL", "port.direction": "out", "port.monitor": true}}
            }),
            json!({
                "id": 32,
                "type": "PipeWire:Interface:Port",
                "info": {"props": {"node.id": 22, "port.id": 1, "port.name": "playback_FL", "port.direction": "in"}}
            }),
            json!({
                "id": 33,
                "type": "PipeWire:Interface:Port",
                "info": {"props": {"node.id": 21, "port.id": 1, "port.name": "capture_FL", "port.direction": "out"}}
            }),
        ];
        Self {
            next_id: 1000,
            objects,
            commands: Vec::new(),
            fail_dump: None,
            invalid_dump_json: false,
            ignore_link: false,
            ignore_link_delete: false,
            ignore_destroy: false,
            ignore_hardware_write: false,
            ignore_profile_write: false,
            ignore_metadata_write: false,
            fail_metadata_write: false,
        }
    }

    fn alloc_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    fn node_id(&self, node_name: &str) -> Option<u64> {
        self.objects.iter().find_map(|obj| {
            if obj.get("type").and_then(Json::as_str) != Some("PipeWire:Interface:Node") {
                return None;
            }
            let name = obj
                .pointer("/info/props/node.name")
                .and_then(Json::as_str)?;
            (name == node_name).then(|| obj.get("id").and_then(Json::as_u64))?
        })
    }

    fn port_id(&self, node_id: u64, port_name: &str, direction: &str) -> Option<u64> {
        self.objects.iter().find_map(|obj| {
            if obj.get("type").and_then(Json::as_str) != Some("PipeWire:Interface:Port") {
                return None;
            }
            let props = obj.pointer("/info/props")?;
            let matches = props.get("node.id").and_then(Json::as_u64) == Some(node_id)
                && props.get("port.name").and_then(Json::as_str) == Some(port_name)
                && props.get("port.direction").and_then(Json::as_str) == Some(direction);
            matches.then(|| obj.get("id").and_then(Json::as_u64))?
        })
    }

    fn managed_node_ids(&self) -> Vec<u64> {
        self.objects
            .iter()
            .filter(|obj| {
                obj.get("type").and_then(Json::as_str) == Some("PipeWire:Interface:Node")
                    && obj
                        .pointer("/info/props/luwe.audiod.managed")
                        .and_then(Json::as_bool)
                        == Some(true)
            })
            .filter_map(|obj| obj.get("id").and_then(Json::as_u64))
            .collect()
    }

    fn link_count(&self) -> usize {
        self.objects
            .iter()
            .filter(|obj| obj.get("type").and_then(Json::as_str) == Some("PipeWire:Interface:Link"))
            .count()
    }

    fn metadata_value(&self, key: &str) -> Option<String> {
        self.objects
            .iter()
            .find(|obj| {
                obj.get("type").and_then(Json::as_str) == Some("PipeWire:Interface:Metadata")
            })
            .and_then(|obj| obj.get("metadata"))
            .and_then(Json::as_array)
            .and_then(|entries| {
                entries
                    .iter()
                    .find(|entry| entry.get("key").and_then(Json::as_str) == Some(key))
            })
            .and_then(|entry| entry.get("value"))
            .and_then(Json::as_str)
            .map(str::to_string)
    }

    fn create_node(&mut self, args: &[String]) -> CommandOutput {
        let props = args.get(2).cloned().unwrap_or_default();
        let node_name = prop_value(&props, "node.name").unwrap_or_default();
        let media_class = prop_value(&props, "media.class").unwrap_or_default();
        let managed = prop_value(&props, "luwe.audiod.managed").as_deref() == Some("true");
        let stream_id = prop_value(&props, "luwe.audiod.stream");
        let node_id = self.alloc_id();
        let mut node_props = serde_json::Map::new();
        node_props.insert("node.name".into(), json!(node_name));
        node_props.insert("media.class".into(), json!(media_class));
        node_props.insert("object.serial".into(), json!(node_id));
        if managed {
            node_props.insert("luwe.audiod.managed".into(), json!(true));
        }
        if let Some(stream_id) = stream_id {
            node_props.insert("luwe.audiod.stream".into(), json!(stream_id));
        }
        self.objects.push(json!({
            "id": node_id,
            "type": "PipeWire:Interface:Node",
            "info": {
                "state": "suspended",
                "props": node_props,
                "params": {"Props": [{"volume": 1.0, "mute": false}]}
            }
        }));
        let (direction, port_name) = if media_class == "Stream/Output/Audio" {
            ("out", "output_FL")
        } else {
            ("in", "input_FL")
        };
        let port_object_id = self.alloc_id();
        self.objects.push(json!({
            "id": port_object_id,
            "type": "PipeWire:Interface:Port",
            "info": {
                "props": {
                    "node.id": node_id,
                    "port.id": 1,
                    "port.name": port_name,
                    "port.direction": direction
                }
            }
        }));
        ok_output()
    }

    fn destroy_node(&mut self, args: &[String]) -> CommandOutput {
        if self.ignore_destroy {
            return ok_output();
        }
        let id = args
            .get(1)
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0);
        self.objects.retain(|obj| {
            if obj.get("id").and_then(Json::as_u64) == Some(id) {
                return false;
            }
            if obj.pointer("/info/props/node.id").and_then(Json::as_u64) == Some(id) {
                return false;
            }
            let output = obj.pointer("/info/output-node-id").and_then(Json::as_u64);
            let input = obj.pointer("/info/input-node-id").and_then(Json::as_u64);
            output != Some(id) && input != Some(id)
        });
        ok_output()
    }

    fn set_param(&mut self, args: &[String]) -> CommandOutput {
        let id = args
            .get(1)
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0);
        let param = args.get(2).map(String::as_str).unwrap_or("");
        let value: Json = serde_json::from_str(args.get(3).map(String::as_str).unwrap_or("{}"))
            .unwrap_or(Json::Null);
        match param {
            "Props" => {
                if !self.ignore_hardware_write {
                    if let Some(obj) = self
                        .objects
                        .iter_mut()
                        .find(|obj| obj.get("id").and_then(Json::as_u64) == Some(id))
                    {
                        if let Some(props) = obj
                            .pointer_mut("/info/params/Props/0")
                            .and_then(Json::as_object_mut)
                        {
                            if let Some(volume) = value.get("volume").and_then(Json::as_f64) {
                                props.insert("volume".into(), json!(volume));
                            }
                            if let Some(muted) = value.get("mute").and_then(Json::as_bool) {
                                props.insert("mute".into(), json!(muted));
                            }
                        }
                    }
                }
                ok_output()
            }
            "Profile" => {
                if !self.ignore_profile_write {
                    let index = value.get("index").cloned().unwrap_or(json!(0));
                    if let Some(obj) = self
                        .objects
                        .iter_mut()
                        .find(|obj| obj.get("id").and_then(Json::as_u64) == Some(id))
                    {
                        if let Some(params) = obj
                            .pointer_mut("/info/params")
                            .and_then(Json::as_object_mut)
                        {
                            params.insert("Profile".into(), json!([{"index": index}]));
                        }
                    }
                }
                ok_output()
            }
            _ => err_output("unsupported pw-cli param"),
        }
    }

    fn pw_link(&mut self, args: &[String]) -> CommandOutput {
        if args.first().map(String::as_str) == Some("-d") {
            let link_id = args
                .get(1)
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0);
            if !self.ignore_link_delete {
                self.objects.retain(|obj| {
                    !(obj.get("type").and_then(Json::as_str) == Some("PipeWire:Interface:Link")
                        && obj.get("id").and_then(Json::as_u64) == Some(link_id))
                });
            }
            return ok_output();
        }
        if self.ignore_link {
            return ok_output();
        }
        let (output_node, output_port) =
            split_port_ref(args.first().map(String::as_str).unwrap_or(""));
        let (input_node, input_port) =
            split_port_ref(args.get(1).map(String::as_str).unwrap_or(""));
        let Some(output_node_id) = self.node_id(&output_node) else {
            return err_output("unknown output node");
        };
        let Some(input_node_id) = self.node_id(&input_node) else {
            return err_output("unknown input node");
        };
        let Some(output_port_id) = self.port_id(output_node_id, &output_port, "out") else {
            return err_output("unknown output port");
        };
        let Some(input_port_id) = self.port_id(input_node_id, &input_port, "in") else {
            return err_output("unknown input port");
        };
        let link_id = self.alloc_id();
        self.objects.push(json!({
            "id": link_id,
            "type": "PipeWire:Interface:Link",
            "info": {
                "output-node-id": output_node_id,
                "output-port-id": output_port_id,
                "input-node-id": input_node_id,
                "input-port-id": input_port_id,
                "state": "active"
            }
        }));
        ok_output()
    }

    fn pw_metadata(&mut self, args: &[String]) -> CommandOutput {
        if self.fail_metadata_write {
            return err_output("metadata backend unavailable");
        }
        let key = args.get(3).cloned().unwrap_or_default();
        let value = args.get(4).cloned().unwrap_or_default();
        if !self.ignore_metadata_write {
            if let Some(obj) = self.objects.iter_mut().find(|obj| {
                obj.get("type").and_then(Json::as_str) == Some("PipeWire:Interface:Metadata")
            }) {
                let Some(entries) = obj.get_mut("metadata").and_then(Json::as_array_mut) else {
                    return err_output("missing metadata array");
                };
                if let Some(entry) = entries
                    .iter_mut()
                    .find(|entry| entry.get("key").and_then(Json::as_str) == Some(key.as_str()))
                {
                    entry["value"] = json!(value);
                } else {
                    entries.push(json!({
                        "subject": 0,
                        "key": key,
                        "type": "s",
                        "value": value
                    }));
                }
            }
        }
        ok_output()
    }
}

struct FakePipeWire {
    graph: Arc<Mutex<FakeGraph>>,
}

impl PipeWireCommandRunner for FakePipeWire {
    fn run(
        &self,
        program: &str,
        args: &[String],
        env: &BTreeMap<String, String>,
    ) -> Result<CommandOutput, BackendError> {
        let mut graph = self.graph.lock().unwrap();
        graph
            .commands
            .push((program.to_string(), args.to_vec(), env.clone()));
        match program {
            "pw-dump" => {
                if let Some(detail) = &graph.fail_dump {
                    return Ok(err_output(detail));
                }
                if graph.invalid_dump_json {
                    return Ok(CommandOutput {
                        exit_code: 0,
                        stdout: "{not json".into(),
                        stderr: String::new(),
                    });
                }
                let stdout = serde_json::to_string(&graph.objects)
                    .map_err(|error| BackendError::failed(error.to_string()))?;
                Ok(CommandOutput {
                    exit_code: 0,
                    stdout,
                    stderr: String::new(),
                })
            }
            "pw-cli" => Ok(match args.first().map(String::as_str) {
                Some("create-node") => graph.create_node(args),
                Some("destroy") => graph.destroy_node(args),
                Some("set-param") => graph.set_param(args),
                _ => err_output("unsupported pw-cli command"),
            }),
            "pw-link" => Ok(graph.pw_link(args)),
            "pw-metadata" => Ok(graph.pw_metadata(args)),
            _ => Ok(err_output("unexpected program")),
        }
    }
}

fn setup() -> (Arc<Mutex<FakeGraph>>, SystemBackend) {
    let graph = Arc::new(Mutex::new(FakeGraph::new()));
    let runner = Arc::new(FakePipeWire {
        graph: graph.clone(),
    });
    let backend = SystemBackend::with_runner(
        PipeWireTools::commands(),
        runner,
        Some(PathBuf::from("/run/luwe-audiod/pipewire")),
    );
    (graph, backend)
}

struct BlockingGraphCommandRunner {
    inner: Arc<FakePipeWire>,
    armed: Arc<AtomicBool>,
    program: &'static str,
    args_first: Option<&'static str>,
    delay: Duration,
    allow_before: usize,
    seen: std::sync::atomic::AtomicUsize,
}

impl PipeWireCommandRunner for BlockingGraphCommandRunner {
    fn run(
        &self,
        program: &str,
        args: &[String],
        env: &BTreeMap<String, String>,
    ) -> Result<CommandOutput, BackendError> {
        if self.armed.load(Ordering::SeqCst)
            && program == self.program
            && self.args_first.map_or(true, |first| {
                args.first().map(String::as_str) == Some(first)
            })
        {
            let index = self.seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if index >= self.allow_before {
                std::thread::sleep(self.delay);
            }
        }
        self.inner.run(program, args, env)
    }
}

fn blocking_backend(
    program: &'static str,
    args_first: Option<&'static str>,
    allow_before: usize,
    delay: Duration,
) -> (Arc<Mutex<FakeGraph>>, Arc<AtomicBool>, SystemBackend) {
    let graph = Arc::new(Mutex::new(FakeGraph::new()));
    let inner = Arc::new(FakePipeWire {
        graph: graph.clone(),
    });
    let armed = Arc::new(AtomicBool::new(false));
    let runner = Arc::new(BlockingGraphCommandRunner {
        inner,
        armed: armed.clone(),
        program,
        args_first,
        delay,
        allow_before,
        seen: std::sync::atomic::AtomicUsize::new(0),
    });
    let backend = SystemBackend::with_runner(
        PipeWireTools::commands(),
        runner,
        Some(PathBuf::from("/run/luwe-audiod/pipewire")),
    );
    (graph, armed, backend)
}

#[test]
fn system_backend_close_bounds_stuck_graph_commands_within_c_r5_window() {
    for (program, args_first, stage) in [
        ("pw-dump", None, "graph inventory"),
        ("pw-link", Some("-d"), "link removal"),
        ("pw-cli", Some("destroy"), "managed node destroy"),
    ] {
        let graph = Arc::new(Mutex::new(FakeGraph::new()));
        let inner = Arc::new(FakePipeWire {
            graph: graph.clone(),
        });
        let armed = Arc::new(AtomicBool::new(false));
        let runner = Arc::new(BlockingGraphCommandRunner {
            inner,
            armed: armed.clone(),
            program,
            args_first,
            delay: Duration::from_millis(1200),
            allow_before: 0,
            seen: std::sync::atomic::AtomicUsize::new(0),
        });
        let backend = SystemBackend::with_runner(
            PipeWireTools::commands(),
            runner,
            Some(PathBuf::from("/run/luwe-audiod/pipewire")),
        );
        let speakers = endpoint_ref(&backend, "sink-20");
        backend
            .open_stream("stream-stuck", &speakers, StreamCategory::Playback)
            .expect("open stream before arming stuck graph command");
        backend
            .commit_stream("stream-stuck")
            .expect("commit stream before arming stuck graph command");
        armed.store(true, Ordering::SeqCst);
        let started = Instant::now();
        let closed = backend
            .close_stream("stream-stuck")
            .expect("stuck graph command must return incomplete evidence instead of blocking");
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "{program} close command must stay inside the C-R5 window, took {elapsed:?}"
        );
        assert!(!closed.link_closed, "{program}: {}", closed.detail);
        assert!(!closed.buffered_closed, "{program}: {}", closed.detail);
        assert!(
            closed.detail.contains("quarantine required"),
            "{program} must require quarantine: {}",
            closed.detail
        );
        assert!(
            closed.detail.contains(stage),
            "{program} close evidence must name {stage}: {}",
            closed.detail
        );
    }
}

#[test]
fn system_backend_close_bounds_lagging_final_readback_within_c_r5_window() {
    let (graph, armed, backend) = blocking_backend("pw-dump", None, 1, Duration::from_millis(1200));
    let speakers = endpoint_ref(&backend, "sink-20");
    backend
        .open_stream("stream-final-readback", &speakers, StreamCategory::Playback)
        .expect("open stream before arming lagging readback");
    backend
        .commit_stream("stream-final-readback")
        .expect("commit stream before arming lagging readback");
    armed.store(true, Ordering::SeqCst);
    let started = Instant::now();
    let closed = backend
        .close_stream("stream-final-readback")
        .expect("lagging final readback must return incomplete evidence");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(500),
        "lagging final readback must stay inside the C-R5 window, took {elapsed:?}"
    );
    assert!(!closed.link_closed, "{}", closed.detail);
    assert!(!closed.buffered_closed, "{}", closed.detail);
    assert!(
        closed.detail.contains("final graph readback"),
        "evidence must name the lagging readback: {}",
        closed.detail
    );
    assert!(
        closed.detail.contains("quarantine required"),
        "lagging final readback must require quarantine: {}",
        closed.detail
    );
    assert!(
        graph.lock().unwrap().managed_node_ids().is_empty(),
        "the stream node removal was attempted before the lagging readback"
    );
}

#[test]
fn system_backend_restart_bounds_inventory_and_readback_within_c_r5_window() {
    for (allow_before, stage) in [(0, "initial inventory"), (1, "final readback")] {
        let (_graph, armed, backend) =
            blocking_backend("pw-dump", None, allow_before, Duration::from_millis(1200));
        let speakers = endpoint_ref(&backend, "sink-20");
        backend
            .open_stream("stream-restart-lag", &speakers, StreamCategory::Playback)
            .expect("open stream before arming lagging restart");
        backend
            .commit_stream("stream-restart-lag")
            .expect("commit stream before arming lagging restart");
        armed.store(true, Ordering::SeqCst);
        let started = Instant::now();
        let result = backend.restart();
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "{stage} during restart must stay inside the C-R5 window, took {elapsed:?}"
        );
        let error = expect_err(result, "authority_unavailable");
        assert!(
            error.detail.contains("deadline") || error.detail.contains("deadline exhausted"),
            "{stage} restart failure must report the bounded deadline: {}",
            error.detail
        );
        armed.store(false, Ordering::SeqCst);
        let closed = backend
            .close_stream("stream-restart-lag")
            .expect("stream close must still succeed after a failed restart");
        assert!(
            closed.link_closed && closed.buffered_closed,
            "{stage} failed restart must retain stream state for a verified close: {}",
            closed.detail
        );
    }
}

fn is_opaque_id(value: &str) -> bool {
    value.len() == 32 && value.chars().all(|ch| matches!(ch, '0'..='9' | 'a'..='f'))
}

fn endpoint_ref(backend: &SystemBackend, id: &str) -> Ref {
    let graph = backend.read_graph().unwrap();
    if id == "source-21" {
        return graph
            .capture_endpoints
            .into_iter()
            .find(|item| item.name == "Internal Mic")
            .map(|item| item.reference)
            .expect("capture endpoint ref");
    }
    graph
        .playback_endpoints
        .into_iter()
        .chain(graph.capture_endpoints.into_iter().map(|item| {
            luwe_audiod::model::PlaybackEndpoint {
                reference: item.reference,
                name: item.name,
                card: item.card,
                profile: item.profile,
                port: item.port,
                control_ref: item.control_ref,
                hardware_level: item.hardware_level,
                scope: item.scope,
                is_available: item.is_available,
            }
        }))
        .map(|item| item.reference)
        .find(|reference| reference.id == id)
        .expect("endpoint ref")
}

#[test]
fn system_backend_reads_graph_and_policy_metadata() {
    let (graph, backend) = setup();
    let snapshot = backend.read_graph().unwrap();
    assert_eq!(snapshot.cards.len(), 1);
    let card = &snapshot.cards[0];
    assert_eq!(card.reference.kind, "audio_card");
    assert!(is_opaque_id(&card.reference.id));
    assert_eq!(card.name, "Analog Stereo");
    assert!(is_opaque_id(&card.reference.generation));
    assert_eq!(card.hardware_generation, card.reference.generation);
    let active_profile = card.active_profile.as_ref().expect("active profile");
    assert_eq!(active_profile.kind, "audio_profile");
    assert!(is_opaque_id(&active_profile.id));
    assert_eq!(snapshot.profiles.len(), 2);
    let active = snapshot
        .profiles
        .iter()
        .find(|profile| profile.reference == *active_profile)
        .unwrap();
    assert_eq!(active.name, "Analog Stereo Duplex");
    assert_eq!(active.card, card.reference);
    assert_eq!(active.ports.len(), 3);
    assert_eq!(active.endpoints.len(), 3);

    let playback = snapshot
        .playback_endpoints
        .iter()
        .find(|endpoint| endpoint.name == "Speakers")
        .unwrap();
    assert_eq!(playback.reference.id, "sink-20");
    assert!(playback.reference.generation.ends_with("-p1"));
    assert_eq!(playback.card.as_ref().unwrap(), &card.reference);
    assert_eq!(playback.profile.as_ref().unwrap(), active_profile);
    assert_eq!(playback.port.as_ref().unwrap().id, "port-20-out");
    assert_eq!(playback.control_ref.as_ref().unwrap().id, "control-20");
    assert_eq!(playback.hardware_level.unwrap().percent, 75);
    assert!(!playback.hardware_level.unwrap().muted);
    assert_eq!(playback.scope.as_deref(), Some("system"));

    let capture = snapshot
        .capture_endpoints
        .iter()
        .find(|endpoint| endpoint.name == "Internal Mic")
        .unwrap();
    assert_eq!(capture.name, "Internal Mic");
    assert_eq!(capture.reference.kind, "capture_endpoint");
    assert!(is_opaque_id(&capture.reference.id));
    assert!(is_opaque_id(&capture.reference.generation));
    assert_eq!(capture.card.as_ref().unwrap(), &card.reference);
    assert_eq!(capture.hardware_level.unwrap().percent, 50);
    assert_eq!(capture.physical_blocked, None);
    assert!(!capture.is_capture_allowed);
    assert!(!capture.policy_blocked);

    assert_eq!(snapshot.monitor_endpoints.len(), 1);
    let monitor = &snapshot.monitor_endpoints[0];
    assert_eq!(monitor.reference.id, "monitor-20");
    assert_eq!(monitor.playback_endpoint.id, "sink-20");
    assert_eq!(monitor.audience, "");

    assert_eq!(snapshot.hardware_controls.len(), 3);
    let guard = graph.lock().unwrap();
    let dump_command = guard
        .commands
        .iter()
        .find(|(program, _, _)| program == "pw-dump")
        .expect("pw-dump command");
    assert_eq!(
        dump_command.2.get("XDG_RUNTIME_DIR").map(String::as_str),
        Some("/run/luwe-audiod/pipewire")
    );
    assert_eq!(
        dump_command
            .2
            .get("PIPEWIRE_RUNTIME_DIR")
            .map(String::as_str),
        Some("/run/luwe-audiod/pipewire")
    );
    assert_eq!(dump_command.2.get("LC_ALL").map(String::as_str), Some("C"));
}

#[test]
fn system_backend_parser_records_graph_provenance_and_placeholders() {
    let (_graph, backend) = setup();
    let snapshot = backend.read_graph().unwrap();
    let card = snapshot
        .cards
        .iter()
        .find(|item| item.name == "Analog Stereo")
        .expect("Analog Stereo card");
    let card_prov = snapshot
        .provenance_for(&card.reference)
        .expect("card provenance");
    assert_eq!(card_prov.serial, Some(100));
    assert!(card_prov.profile_confirmed);

    let playback = snapshot
        .playback_endpoints
        .iter()
        .find(|item| item.reference.id == "sink-20")
        .expect("sink-20");
    let playback_prov = snapshot
        .provenance_for(&playback.reference)
        .expect("playback provenance");
    assert_eq!(playback_prov.serial, Some(200));
    assert!(playback_prov.profile_confirmed);
    let control = playback.control_ref.as_ref().expect("sink-20 control");
    let control_prov = snapshot
        .provenance_for(control)
        .expect("control provenance");
    assert_eq!(control_prov.serial, Some(200));
    assert!(control_prov.profile_confirmed);

    let capture = snapshot
        .capture_endpoints
        .iter()
        .find(|item| item.name == "Internal Mic")
        .expect("Internal Mic capture");
    let capture_prov = snapshot
        .provenance_for(&capture.reference)
        .expect("capture provenance");
    assert_eq!(capture_prov.serial, Some(201));
    assert!(capture_prov.profile_confirmed);

    let monitor = snapshot
        .monitor_endpoints
        .iter()
        .find(|item| item.reference.id == "monitor-20")
        .expect("monitor-20");
    let monitor_prov = snapshot
        .provenance_for(&monitor.reference)
        .expect("monitor provenance");
    assert_eq!(monitor_prov.serial, Some(200));
    assert!(monitor_prov.profile_confirmed);

    // Missing object.serial falls back in the generation string, but the
    // parser must not report that fallback as a verified serial; missing
    // active Profile is an unconfirmed p0 placeholder.
    let (graph, backend) = setup();
    {
        let mut guard = graph.lock().unwrap();
        for obj in &mut guard.objects {
            let id = obj.get("id").and_then(Json::as_u64);
            if id == Some(10) {
                if let Some(props) = obj.pointer_mut("/info/props").and_then(Json::as_object_mut) {
                    props.remove("object.serial");
                }
                if let Some(params) = obj
                    .pointer_mut("/info/params")
                    .and_then(Json::as_object_mut)
                {
                    params.remove("Profile");
                }
            }
            if id == Some(20) {
                if let Some(props) = obj.pointer_mut("/info/props").and_then(Json::as_object_mut) {
                    props.remove("object.serial");
                }
            }
        }
    }
    let snapshot = backend.read_graph().unwrap();
    let card = snapshot
        .cards
        .iter()
        .find(|item| item.name == "Analog Stereo")
        .expect("fallback Analog Stereo card");
    let card_prov = snapshot
        .provenance_for(&card.reference)
        .expect("fallback card provenance");
    assert_eq!(card_prov.serial, None);
    assert!(!card_prov.profile_confirmed);
    let playback = snapshot
        .playback_endpoints
        .iter()
        .find(|item| item.reference.id == "sink-20")
        .expect("fallback sink-20");
    assert!(playback.reference.generation.ends_with("-p0"));
    let playback_prov = snapshot
        .provenance_for(&playback.reference)
        .expect("fallback playback provenance");
    assert_eq!(playback_prov.serial, None);
    assert!(!playback_prov.profile_confirmed);

    // A real active Profile at index 0 is confirmed even though its endpoint
    // generation also ends in --p0.
    let (graph, backend) = setup();
    {
        let mut guard = graph.lock().unwrap();
        for obj in &mut guard.objects {
            if obj.get("id").and_then(Json::as_u64) == Some(10) {
                if let Some(params) = obj
                    .pointer_mut("/info/params")
                    .and_then(Json::as_object_mut)
                {
                    params.insert("Profile".into(), json!([{"index": 0, "name": "off"}]));
                }
            }
        }
    }
    let snapshot = backend.read_graph().unwrap();
    let playback = snapshot
        .playback_endpoints
        .iter()
        .find(|item| item.reference.id == "sink-20")
        .expect("confirmed index-0 sink-20");
    assert!(playback.reference.generation.ends_with("-p0"));
    let playback_prov = snapshot
        .provenance_for(&playback.reference)
        .expect("confirmed index-0 playback provenance");
    assert_eq!(playback_prov.serial, Some(200));
    assert!(playback_prov.profile_confirmed);

    // Missing Profile only: identical serial and p0 generation, but the
    // provenance distinguishes the unconfirmed placeholder.
    let (graph, backend) = setup();
    {
        let mut guard = graph.lock().unwrap();
        for obj in &mut guard.objects {
            if obj.get("id").and_then(Json::as_u64) == Some(10) {
                if let Some(params) = obj
                    .pointer_mut("/info/params")
                    .and_then(Json::as_object_mut)
                {
                    params.remove("Profile");
                }
            }
        }
    }
    let snapshot = backend.read_graph().unwrap();
    let playback = snapshot
        .playback_endpoints
        .iter()
        .find(|item| item.reference.id == "sink-20")
        .expect("placeholder sink-20");
    assert!(playback.reference.generation.ends_with("-p0"));
    let playback_prov = snapshot
        .provenance_for(&playback.reference)
        .expect("placeholder playback provenance");
    assert_eq!(playback_prov.serial, Some(200));
    assert!(!playback_prov.profile_confirmed);
}

#[test]
fn system_backend_graph_parsing_separates_self_generated_from_incomplete_enumeration() {
    let (graph, backend) = setup();
    {
        let mut guard = graph.lock().unwrap();
        guard.objects.push(json!({
            "id": 40,
            "type": "PipeWire:Interface:Node",
            "info": {
                "state": "suspended",
                "props": {
                    "media.class": "Audio/Source/Virtual",
                    "node.name": "virtual_self_source",
                    "object.serial": 205,
                    "luwe.audiod.self_generated": true
                },
                "params": {}
            }
        }));
    }
    let snapshot = backend.read_graph().unwrap();
    assert!(snapshot.raw_enumeration_complete);
    let self_generated = snapshot
        .raw_nodes
        .iter()
        .find(|node| node.node_id == 40)
        .expect("self-generated raw node");
    assert!(
        self_generated.self_generated,
        "a complete graph with an unlinked, inputless software source is positive self-proof"
    );
    assert!(snapshot
        .capture_endpoints
        .iter()
        .any(|endpoint| endpoint.raw_node_id == Some(40) && endpoint.card.is_none()));

    let (graph, backend) = setup();
    {
        let mut guard = graph.lock().unwrap();
        guard.objects.push(json!({
            "id": 40,
            "type": "PipeWire:Interface:Node",
            "info": {
                "state": "suspended",
                "props": {
                    "media.class": "Audio/Source/Virtual",
                    "node.name": "virtual_unproven_source",
                    "object.serial": 205
                },
                "params": {}
            }
        }));
    }
    let snapshot = backend.read_graph().unwrap();
    let unproven = snapshot
        .raw_nodes
        .iter()
        .find(|node| node.node_id == 40)
        .expect("unproven raw node");
    assert!(
        !unproven.self_generated,
        "the same inputless shape without managed-graph provenance is not self-generated"
    );

    let (graph, backend) = setup();
    {
        let mut guard = graph.lock().unwrap();
        guard.objects.push(json!({
            "id": 40,
            "type": "PipeWire:Interface:Node",
            "info": {
                "state": "suspended",
                "props": {
                    "media.class": "Audio/Source/Virtual",
                    "node.name": "virtual_self_source",
                    "object.serial": 205,
                    "luwe.audiod.self_generated": true
                },
                "params": {}
            }
        }));
        guard.objects.push(json!({
            "id": 41,
            "type": "PipeWire:Interface:Port",
            "info": {
                "props": {
                    "node.id": 40,
                    "port.id": 1,
                    "port.name": "input_FL",
                    "port.direction": "in"
                }
            }
        }));
        guard.objects.push(json!({
            "id": 51,
            "type": "PipeWire:Interface:Link",
            "info": {
                "output-node-id": 21,
                "output-port-id": 33,
                "input-node-id": 40,
                "input-port-id": 41,
                "state": "active"
            }
        }));
    }
    let snapshot = backend.read_graph().unwrap();
    assert!(snapshot.raw_enumeration_complete);
    let linked = snapshot
        .raw_nodes
        .iter()
        .find(|node| node.node_id == 40)
        .expect("linked raw node");
    assert_eq!(linked.input_ports, 1);
    assert!(
        !linked.self_generated,
        "an external input link disqualifies a self-generated source marker"
    );

    let (graph, backend) = setup();
    {
        let mut guard = graph.lock().unwrap();
        guard.objects.push(json!({
            "id": 40,
            "type": "PipeWire:Interface:Node",
            "info": {
                "state": "suspended",
                "props": {
                    "media.class": "Audio/Source/Virtual",
                    "node.name": "virtual_self_source",
                    "object.serial": 205,
                    "luwe.audiod.self_generated": true
                },
                "params": {}
            }
        }));
        guard.objects.push(json!({
            "id": 41,
            "type": "PipeWire:Interface:Port",
            "info": {
                "props": {
                    "node.id": 40,
                    "port.id": 1,
                    "port.name": "input_FL",
                    "port.direction": "in"
                }
            }
        }));
        guard.objects.push(json!({
            "id": 51,
            "type": "PipeWire:Interface:Link",
            "info": {
                "output-node-id": 999,
                "output-port-id": 998,
                "input-node-id": 40,
                "input-port-id": 41,
                "state": "active"
            }
        }));
    }
    let snapshot = backend.read_graph().unwrap();
    assert!(
        !snapshot.raw_enumeration_complete,
        "an unenumerable link must not be mistaken for an empty input set"
    );
    assert!(snapshot.raw_nodes.iter().all(|node| !node.self_generated));
}

#[test]
fn system_backend_maps_pipewire_failures_to_authority_unavailable() {
    let (graph, backend) = setup();
    graph.lock().unwrap().fail_dump = Some("pipewire socket missing".into());
    let error = expect_err(backend.read_graph(), ERR_AUTHORITY_UNAVAILABLE);
    assert!(error.detail.contains("pipewire socket missing"));

    let (graph, backend) = setup();
    graph.lock().unwrap().invalid_dump_json = true;
    let error = expect_err(backend.read_graph(), ERR_AUTHORITY_UNAVAILABLE);
    assert!(error.detail.contains("invalid json"));

    let real_runner = SystemBackend::with_runner(
        PipeWireTools::commands(),
        Arc::new(ProcessRunner),
        Some(PathBuf::from("/nonexistent/luwe-audiod-pipewire-runtime")),
    );
    expect_err(real_runner.read_graph(), ERR_AUTHORITY_UNAVAILABLE);
}

#[test]
fn system_backend_opens_commits_switches_and_closes_media() {
    let (graph, backend) = setup();
    let speakers = endpoint_ref(&backend, "sink-20");
    let headphones = endpoint_ref(&backend, "sink-22");

    let handle = backend
        .open_stream("stream-1", &speakers, StreamCategory::Playback)
        .unwrap();
    assert_eq!(handle.link_id, "luwe-stream-stream-1");
    assert!(handle.evidence.contains("pw-cli created confined node"));
    let flags = unsafe { libc::fcntl(handle.fd.as_raw_fd(), libc::F_GETFD) };
    assert!(flags >= 0);
    assert_eq!(graph.lock().unwrap().managed_node_ids().len(), 1);
    assert_eq!(backend.read_graph().unwrap().playback_endpoints.len(), 2);

    let duplicate = expect_err(
        backend.open_stream("stream-1", &speakers, StreamCategory::Playback),
        ERR_CONFLICT,
    );
    assert!(duplicate.detail.contains("already open"));

    let committed = backend.commit_stream("stream-1").unwrap();
    assert!(committed.verified);
    assert!(committed.link_id.starts_with("pw-link-"));
    assert!(committed.evidence.contains("verified by pw-dump"));
    assert_eq!(graph.lock().unwrap().link_count(), 1);
    assert_eq!(
        graph
            .lock()
            .unwrap()
            .metadata_value("luwe.audio.stream.stream-1.route")
            .as_deref(),
        Some(format!("{}@{}", speakers.id, speakers.generation).as_str())
    );

    let switched = backend.switch_route("stream-1", &headphones).unwrap();
    assert!(switched.verified, "{}", switched.evidence);
    assert!(switched.evidence.contains("confirmed switched link"));
    assert_eq!(graph.lock().unwrap().link_count(), 1);
    assert_eq!(
        graph
            .lock()
            .unwrap()
            .metadata_value("luwe.audio.stream.stream-1.route")
            .as_deref(),
        Some(format!("{}@{}", headphones.id, headphones.generation).as_str())
    );

    let closed = backend.close_stream("stream-1").unwrap();
    assert!(closed.link_closed, "{}", closed.detail);
    assert!(closed.buffered_closed);
    assert!(closed.detail.contains("verified managed node"));
    let guard = graph.lock().unwrap();
    assert!(guard.managed_node_ids().is_empty());
    assert_eq!(guard.link_count(), 0);
    drop(guard);

    let already_closed = backend.close_stream("stream-1").unwrap();
    assert!(!already_closed.link_closed);
    assert!(already_closed.buffered_closed);
    assert!(already_closed.detail.contains("no managed system graph"));
}

#[test]
fn system_backend_commit_failure_is_not_reported_verified() {
    let (graph, backend) = setup();
    let speakers = endpoint_ref(&backend, "sink-20");
    backend
        .open_stream("stream-fail", &speakers, StreamCategory::Playback)
        .unwrap();
    graph.lock().unwrap().ignore_link = true;
    let error = expect_err(backend.commit_stream("stream-fail"), "failed");
    assert!(error.detail.contains("absent from pw-dump"));
    graph.lock().unwrap().ignore_link = false;
    let closed = backend.close_stream("stream-fail").unwrap();
    assert!(closed.link_closed);
    assert!(graph.lock().unwrap().managed_node_ids().is_empty());

    let unopened = backend.switch_route("missing", &speakers).unwrap();
    assert!(!unopened.verified);
}

#[test]
fn system_backend_commit_matches_link_ports_by_object_id_not_port_index() {
    let (graph, backend) = setup();
    let speakers = endpoint_ref(&backend, "sink-20");
    backend
        .open_stream("stream-object-id", &speakers, StreamCategory::Playback)
        .unwrap();

    {
        let mut guard = graph.lock().unwrap();
        // Real pw-dump gives every port a global object id while port.id is
        // only a node-local index; the fixture must keep those two apart.
        let sink_port = guard
            .objects
            .iter()
            .find(|obj| obj.get("id").and_then(Json::as_u64) == Some(30))
            .expect("sink playback port object");
        let port_object_id = sink_port.get("id").and_then(Json::as_u64).unwrap();
        let port_index = sink_port
            .pointer("/info/props/port.id")
            .and_then(Json::as_u64)
            .unwrap();
        assert_ne!(
            port_object_id, port_index,
            "fixture must keep port object id distinct from its node-local port.id"
        );
        // A second input port with a lower object id but a higher port.id
        // proves port selection still orders by the node-local port.id.
        guard.objects.push(json!({
            "id": 29,
            "type": "PipeWire:Interface:Port",
            "info": {"props": {"node.id": 20, "port.id": 9, "port.name": "playback_extra", "port.direction": "in"}}
        }));
    }

    let committed = backend
        .commit_stream("stream-object-id")
        .expect("commit must match link ports by object id, not by node-local port.id");
    assert!(
        committed.verified,
        "commit must match link ports by object id, not by node-local port.id: {}",
        committed.evidence
    );
    let guard = graph.lock().unwrap();
    let link = guard
        .objects
        .iter()
        .find(|obj| obj.get("type").and_then(Json::as_str) == Some("PipeWire:Interface:Link"))
        .expect("link object");
    assert_eq!(
        link.pointer("/info/input-port-id").and_then(Json::as_u64),
        Some(30),
        "port selection must still order by node-local port.id"
    );
    assert_eq!(
        link.pointer("/info/input-node-id").and_then(Json::as_u64),
        Some(20)
    );
    let output_node_id = link
        .pointer("/info/output-node-id")
        .and_then(Json::as_u64)
        .expect("output node id");
    let output_port_id = link
        .pointer("/info/output-port-id")
        .and_then(Json::as_u64)
        .expect("output port id");
    let output_port = guard
        .objects
        .iter()
        .find(|obj| obj.get("id").and_then(Json::as_u64) == Some(output_port_id))
        .expect("link output port must be a port object id");
    assert_eq!(
        output_port
            .pointer("/info/props/node.id")
            .and_then(Json::as_u64),
        Some(output_node_id)
    );
    assert_eq!(
        output_port
            .pointer("/info/props/port.id")
            .and_then(Json::as_u64),
        Some(1),
        "the stream output port's node-local port.id is not its object id"
    );
}

#[test]
fn system_backend_distributes_and_reads_back_session_and_privacy_policy() {
    let (graph, backend) = setup();
    let speakers = endpoint_ref(&backend, "sink-20");
    let capture = endpoint_ref(&backend, "source-21");

    let applied = backend
        .set_session_default("route-a", Direction::Playback, &speakers)
        .unwrap();
    assert!(applied.verified, "{}", applied.evidence);
    assert_eq!(applied.link_id, "session-default-route-a-playback");
    assert_eq!(
        graph
            .lock()
            .unwrap()
            .metadata_value("luwe.audio.route.route-a.playback")
            .as_deref(),
        Some(format!("{}@{}", speakers.id, speakers.generation).as_str())
    );

    graph.lock().unwrap().ignore_metadata_write = true;
    let unverified = backend
        .set_session_default("route-b", Direction::Playback, &speakers)
        .unwrap();
    assert!(!unverified.verified);
    assert!(unverified.evidence.contains("readback did not confirm"));
    graph.lock().unwrap().ignore_metadata_write = false;

    let blocked = backend.set_privacy_block(&capture, true).unwrap();
    assert!(blocked.policy_blocked);
    assert_eq!(blocked.physical_blocked, None);
    assert!(!blocked.capture_allowed);
    let snapshot = backend.read_graph().unwrap();
    let capture_state = snapshot
        .capture_endpoints
        .iter()
        .find(|endpoint| endpoint.reference == capture)
        .unwrap();
    assert!(capture_state.policy_blocked);
    assert_eq!(capture_state.physical_blocked, None);
    assert!(!capture_state.is_capture_allowed);
    assert_eq!(
        graph
            .lock()
            .unwrap()
            .metadata_value(&format!("luwe.audio.privacy.{}", capture.id))
            .as_deref(),
        Some("blocked")
    );

    let unblocked = backend.set_privacy_block(&capture, false).unwrap();
    assert!(!unblocked.policy_blocked);
    assert_eq!(unblocked.physical_blocked, None);
    assert!(!unblocked.capture_allowed);
    assert_eq!(
        graph
            .lock()
            .unwrap()
            .metadata_value(&format!("luwe.audio.privacy.{}", capture.id))
            .as_deref(),
        Some("open")
    );
}

#[test]
fn system_backend_writes_hardware_level_and_profile_with_readback() {
    let (graph, backend) = setup();
    let snapshot = backend.read_graph().unwrap();
    let card = snapshot.cards[0].reference.clone();
    let active_profile = snapshot.cards[0].active_profile.clone().unwrap();
    let off_profile = snapshot
        .profiles
        .iter()
        .find(|profile| profile.name == "Off")
        .unwrap()
        .reference
        .clone();
    let control = snapshot
        .playback_endpoints
        .iter()
        .find(|endpoint| endpoint.reference.id == "sink-20")
        .unwrap()
        .control_ref
        .clone()
        .unwrap();

    let percent = backend
        .set_hardware_level(&control, json!({"control_ref": control, "percent": 25}))
        .unwrap();
    assert_eq!(percent.reference, control);
    assert_eq!(percent.percent, 25);
    assert!(!percent.muted);
    let muted = backend
        .set_hardware_level(&control, json!({"control_ref": control, "muted": true}))
        .unwrap();
    assert_eq!(muted.percent, 25);
    assert!(muted.muted);
    let snapshot = backend.read_graph().unwrap();
    let level = snapshot
        .playback_endpoints
        .iter()
        .find(|endpoint| endpoint.reference.id == "sink-20")
        .unwrap()
        .hardware_level
        .unwrap();
    assert_eq!(level.percent, 25);
    assert!(level.muted);

    graph.lock().unwrap().ignore_hardware_write = true;
    let mismatch = expect_err(
        backend.set_hardware_level(&control, json!({"control_ref": control, "percent": 60})),
        "failed",
    );
    assert!(mismatch.detail.contains("readback mismatch"));
    graph.lock().unwrap().ignore_hardware_write = false;

    let switched = backend.set_profile(&card, &off_profile).unwrap();
    assert_eq!(
        switched.cards[0]
            .active_profile
            .as_ref()
            .map(|item| &item.id),
        Some(&off_profile.id)
    );
    let switched_sink = switched
        .playback_endpoints
        .iter()
        .find(|endpoint| endpoint.reference.id == "sink-20")
        .unwrap();
    assert!(switched_sink.reference.generation.ends_with("-p0"));
    assert_eq!(switched_sink.profile.as_ref(), Some(&off_profile));

    graph.lock().unwrap().ignore_profile_write = true;
    let mismatch = expect_err(backend.set_profile(&card, &active_profile), "failed");
    assert!(mismatch.detail.contains("profile readback mismatch"));
    graph.lock().unwrap().ignore_profile_write = false;

    let missing = Ref::new("audio_profile", "missing", "gen");
    expect_err(backend.set_profile(&card, &missing), ERR_NOT_AVAILABLE);
}

#[test]
fn system_backend_restart_closes_managed_nodes_and_returns_fresh_graph() {
    let (graph, backend) = setup();
    let speakers = endpoint_ref(&backend, "sink-20");
    backend
        .open_stream("stream-restart", &speakers, StreamCategory::Playback)
        .unwrap();
    backend.commit_stream("stream-restart").unwrap();
    assert_eq!(graph.lock().unwrap().managed_node_ids().len(), 1);
    assert_eq!(graph.lock().unwrap().link_count(), 1);

    let snapshot = backend.restart().unwrap();
    assert_eq!(snapshot.cards.len(), 1);
    assert_eq!(snapshot.playback_endpoints.len(), 2);
    assert!(graph.lock().unwrap().managed_node_ids().is_empty());
    assert_eq!(graph.lock().unwrap().link_count(), 0);

    let closed = backend.close_stream("stream-restart").unwrap();
    assert!(!closed.link_closed);
    assert!(closed.detail.contains("no managed system graph"));

    graph.lock().unwrap().ignore_destroy = true;
    backend
        .open_stream("stream-stuck", &speakers, StreamCategory::Playback)
        .unwrap();
    let error = expect_err(backend.restart(), "failed");
    assert!(error.detail.contains("remained after restart"));
}

#[test]
fn system_backend_rejects_unknown_endpoint_and_unsupported_hardware_shape() {
    let (_graph, backend) = setup();
    let missing = Ref::new("playback_endpoint", "sink-missing", "pw-missing");
    expect_err(
        backend.open_stream("stream-x", &missing, StreamCategory::Playback),
        ERR_NOT_AVAILABLE,
    );
    let stale = Ref::new("playback_endpoint", "sink-20", "stale-generation");
    expect_err(
        backend.open_stream("stream-y", &stale, StreamCategory::Playback),
        "stale_generation",
    );
}

fn wait_for_received(bridge: &RecordingMediaBridge, node_name: &str, expected: &[u8]) -> bool {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if bridge
            .received(node_name)
            .iter()
            .any(|item| item.as_slice() == expected)
        {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn recv_with_timeout(fd: i32, timeout: Duration) -> Vec<u8> {
    let mut poll_fd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let ready = unsafe { libc::poll(&mut poll_fd, 1, timeout.as_millis() as i32) };
    if ready <= 0 {
        return Vec::new();
    }
    let mut buffer = vec![0u8; 4096];
    let received = unsafe { libc::recv(fd, buffer.as_mut_ptr().cast(), buffer.len(), 0) };
    if received <= 0 {
        return Vec::new();
    }
    buffer.truncate(received as usize);
    buffer
}

#[test]
fn system_backend_switch_route_requires_old_link_removal_readback() {
    let (graph, backend) = setup();
    let speakers = endpoint_ref(&backend, "sink-20");
    let headphones = endpoint_ref(&backend, "sink-22");
    backend
        .open_stream("stream-switch", &speakers, StreamCategory::Playback)
        .unwrap();
    backend.commit_stream("stream-switch").unwrap();
    assert_eq!(graph.lock().unwrap().link_count(), 1);
    let original_route = format!("{}@{}", speakers.id, speakers.generation);
    assert_eq!(
        graph
            .lock()
            .unwrap()
            .metadata_value("luwe.audio.stream.stream-switch.route")
            .as_deref(),
        Some(original_route.as_str())
    );

    graph.lock().unwrap().ignore_link_delete = true;
    let blocked = backend.switch_route("stream-switch", &headphones).unwrap();
    assert!(!blocked.verified, "{}", blocked.evidence);
    assert!(blocked.evidence.contains("still present in pw-dump"));
    assert_eq!(
        graph.lock().unwrap().link_count(),
        1,
        "no new link may be created while the old link remains"
    );
    assert_eq!(
        graph
            .lock()
            .unwrap()
            .metadata_value("luwe.audio.stream.stream-switch.route")
            .as_deref(),
        Some(original_route.as_str()),
        "policy metadata may not advertise the new target"
    );
    let graph_guard = graph.lock().unwrap();
    let link = graph_guard
        .objects
        .iter()
        .find(|obj| obj.get("type").and_then(Json::as_str) == Some("PipeWire:Interface:Link"))
        .unwrap();
    assert_eq!(
        link.pointer("/info/input-node-id").and_then(Json::as_u64),
        Some(
            graph_guard
                .node_id("alsa_output.pci0.analog-stereo")
                .unwrap()
        )
    );
    drop(graph_guard);

    graph.lock().unwrap().ignore_link_delete = false;
    let switched = backend.switch_route("stream-switch", &headphones).unwrap();
    assert!(switched.verified, "{}", switched.evidence);
    assert_eq!(graph.lock().unwrap().link_count(), 1);
}

#[test]
fn system_backend_media_bridge_is_attached_per_direction_and_quiesces_after_close() {
    let (graph, backend) = setup();
    let bridge = backend.recording_bridge().expect("recording bridge");
    let speakers = endpoint_ref(&backend, "sink-20");
    let capture = endpoint_ref(&backend, "source-21");

    let playback = backend
        .open_stream("stream-play", &speakers, StreamCategory::Playback)
        .unwrap();
    backend.commit_stream("stream-play").unwrap();
    assert!(bridge
        .starts()
        .contains(&(StreamCategory::Playback, "luwe-stream-stream-play".into())));
    let input = b"client-playback-input";
    let sent = unsafe {
        libc::send(
            playback.fd.as_raw_fd(),
            input.as_ptr().cast(),
            input.len(),
            libc::MSG_NOSIGNAL,
        )
    };
    assert_eq!(sent as usize, input.len());
    assert!(
        wait_for_received(&bridge, "luwe-stream-stream-play", input),
        "client playback input must reach the graph through the media bridge"
    );
    let closed = backend.close_stream("stream-play").unwrap();
    assert!(closed.link_closed);
    assert!(closed.buffered_closed);
    assert_eq!(bridge.shutdowns(), 1);
    let after_close = unsafe {
        libc::send(
            playback.fd.as_raw_fd(),
            input.as_ptr().cast(),
            input.len(),
            libc::MSG_NOSIGNAL,
        )
    };
    assert!(
        after_close < 0,
        "closed media endpoint must reject new input"
    );

    let capture_handle = backend
        .open_stream("stream-cap", &capture, StreamCategory::Capture)
        .unwrap();
    backend.commit_stream("stream-cap").unwrap();
    assert!(bridge
        .starts()
        .contains(&(StreamCategory::Capture, "luwe-stream-stream-cap".into())));
    bridge
        .deliver("luwe-stream-stream-cap", b"graph-capture-output")
        .unwrap();
    assert_eq!(
        recv_with_timeout(capture_handle.fd.as_raw_fd(), Duration::from_secs(2)),
        b"graph-capture-output",
        "graph capture output must reach the client through the media bridge"
    );
    let closed = backend.close_stream("stream-cap").unwrap();
    assert!(closed.link_closed && closed.buffered_closed);
    assert_eq!(bridge.shutdowns(), 2);
    assert!(bridge.deliver("luwe-stream-stream-cap", b"late").is_err());
    assert!(recv_with_timeout(capture_handle.fd.as_raw_fd(), Duration::from_millis(50)).is_empty());
    assert_eq!(graph.lock().unwrap().link_count(), 0);
}

#[test]
fn system_backend_capture_delivers_a_full_pw_cat_block_over_the_bounded_channel() {
    use std::os::unix::fs::PermissionsExt;

    let root = std::env::temp_dir().join(format!(
        "luwe-audiod-pw-block-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).expect("create block temp dir");
    let script = root.join("fake-pw-cat-block");
    std::fs::write(
        &script,
        "#!/usr/bin/sh\n/usr/bin/dd if=/dev/zero bs=8192 count=1 2>/dev/null\nsleep 0.2\n",
    )
    .expect("write block fake pw-cat");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
        .expect("executable fake pw-cat");
    let graph = Arc::new(Mutex::new(FakeGraph::new()));
    let runner = Arc::new(FakePipeWire {
        graph: graph.clone(),
    });
    let mut tools = PipeWireTools::commands();
    tools.pw_cat = script.to_string_lossy().into_owned();
    let runtime_dir = Some(PathBuf::from("/run/luwe-audiod/pipewire"));
    let media = Arc::new(PipeWireMediaBridge::new(&tools, runtime_dir.clone(), None));
    let backend = SystemBackend::with_runner_and_media_bridge(tools, runner, runtime_dir, media);
    let capture = endpoint_ref(&backend, "source-21");
    let handle = backend
        .open_stream("stream-block", &capture, StreamCategory::Capture)
        .expect("open capture stream");
    backend
        .commit_stream("stream-block")
        .expect("commit capture stream");
    let mut received = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while received.len() < 8192 && Instant::now() < deadline {
        let chunk = recv_with_timeout(handle.fd.as_raw_fd(), Duration::from_millis(200));
        received.extend_from_slice(&chunk);
    }
    assert_eq!(
        received,
        vec![0u8; 8192],
        "a full 8192-byte pw-cat block must arrive over the bounded production media channel"
    );
    let _ = backend.close_stream("stream-block");
    drop(handle);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn system_backend_playback_rejects_an_oversize_message_and_delivers_an_allowed_block() {
    use std::os::unix::fs::PermissionsExt;

    let root = std::env::temp_dir().join(format!(
        "luwe-audiod-pw-playback-block-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).expect("create playback temp dir");
    let playback_file = root.join("playback.raw");
    let script = root.join("fake-pw-cat-playback");
    std::fs::write(
        &script,
        format!(
            "#!/usr/bin/sh\nexec /usr/bin/cat > '{}'\n",
            playback_file.display()
        ),
    )
    .expect("write playback fake pw-cat");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
        .expect("executable playback fake pw-cat");
    let graph = Arc::new(Mutex::new(FakeGraph::new()));
    let runner = Arc::new(FakePipeWire {
        graph: graph.clone(),
    });
    let mut tools = PipeWireTools::commands();
    tools.pw_cat = script.to_string_lossy().into_owned();
    let runtime_dir = Some(PathBuf::from("/run/luwe-audiod/pipewire"));
    let media = Arc::new(PipeWireMediaBridge::new(&tools, runtime_dir.clone(), None));
    let backend = SystemBackend::with_runner_and_media_bridge(tools, runner, runtime_dir, media);
    let speakers = endpoint_ref(&backend, "sink-20");
    let handle = backend
        .open_stream("stream-playback-block", &speakers, StreamCategory::Playback)
        .expect("open playback stream");
    backend
        .commit_stream("stream-playback-block")
        .expect("commit playback stream");

    let allowed: Vec<u8> = (0..8160).map(|index| (index % 251) as u8).collect();
    // SAFETY: handle.fd is the playback client socket owned by this test and
    // `allowed` is a valid buffer of the stated length.
    let sent = unsafe {
        libc::send(
            handle.fd.as_raw_fd(),
            allowed.as_ptr().cast(),
            allowed.len(),
            libc::MSG_NOSIGNAL,
        )
    };
    assert_eq!(
        sent as usize,
        allowed.len(),
        "a block within the playback channel limit must be sent whole"
    );

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if std::fs::read(&playback_file)
            .map(|bytes| bytes.len() >= allowed.len())
            .unwrap_or(false)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        std::fs::read(&playback_file).unwrap_or_default(),
        allowed,
        "the full allowed playback block must reach pw-cat intact"
    );

    let oversize = vec![0xffu8; 16384];
    // SAFETY: handle.fd is the playback client socket owned by this test and
    // `oversize` is a valid buffer of the stated length.
    let rejected = unsafe {
        libc::send(
            handle.fd.as_raw_fd(),
            oversize.as_ptr().cast(),
            oversize.len(),
            libc::MSG_NOSIGNAL,
        )
    };
    assert_eq!(
        rejected, -1,
        "a message larger than the pump buffer must be rejected"
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EMSGSIZE),
        "an oversize playback message must fail with EMSGSIZE, not be truncated"
    );
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(
        std::fs::read(&playback_file).unwrap_or_default(),
        allowed,
        "a rejected playback message must not deliver a truncated prefix"
    );

    let _ = backend.close_stream("stream-playback-block");
    drop(handle);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn pipewire_media_bridge_starts_pw_cat_and_reports_full_close_evidence() {
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;

    let root = std::env::temp_dir().join(format!(
        "luwe-audiod-pw-cat-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).expect("create bridge temp dir");
    let script = root.join("fake-pw-cat");
    std::fs::write(&script, "#!/usr/bin/sh\nexec /usr/bin/cat >/dev/null\n")
        .expect("write fake pw-cat");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
        .expect("executable fake pw-cat");
    let mut tools = PipeWireTools::commands();
    tools.pw_cat = script.to_string_lossy().into_owned();
    let bridge = PipeWireMediaBridge::new(
        &tools,
        Some(PathBuf::from("/run/luwe-audiod/pipewire")),
        None,
    );
    let (client, service) = UnixStream::pair().expect("media socket pair");
    let media_fd: OwnedFd = service.into();
    let session = bridge
        .start(StreamCategory::Playback, "luwe-stream-bridge", &media_fd)
        .expect("fake pw-cat starts through the media bridge");
    assert!(
        session.shutdown(),
        "clean shutdown must prove endpoint closed, child reaped and pump joined"
    );
    drop(client);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn pipewire_capture_pump_checks_submit_gate_before_each_sample() {
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;

    let root = std::env::temp_dir().join(format!(
        "luwe-audiod-pw-gate-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).expect("create bridge temp dir");
    let script = root.join("fake-pw-cat-gate");
    std::fs::write(
        &script,
        "#!/usr/bin/sh\nprintf 'first'\nsleep 0.15\nprintf 'second'\nsleep 0.15\n",
    )
    .expect("write gated fake pw-cat");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
        .expect("executable fake pw-cat");
    let mut tools = PipeWireTools::commands();
    tools.pw_cat = script.to_string_lossy().into_owned();
    let bridge = PipeWireMediaBridge::new(
        &tools,
        Some(PathBuf::from("/run/luwe-audiod/pipewire")),
        None,
    );

    let gate: luwe_audiod::adapters::MediaPumpSubmit = Arc::new(|_fd, bytes| {
        // Returning Sent without sending proves the pump itself has no send
        // path after the gate callback; only the callback commits bytes.
        luwe_audiod::adapters::MediaSubmitOutcome::Sent(bytes.len())
    });
    let (client, service) = UnixStream::pair().expect("media socket pair");
    let media_fd: OwnedFd = service.into();
    let session = bridge
        .start_with_gate(
            StreamCategory::Capture,
            "luwe-stream-gated-capture",
            &media_fd,
            Some(gate),
        )
        .expect("fake pw-cat starts through the gated media bridge");
    assert!(
        recv_with_timeout(client.as_raw_fd(), Duration::from_millis(500)).is_empty(),
        "the pump must not send captured bytes on its own after the gate callback"
    );
    assert!(session.shutdown());
    drop(client);

    let gate_calls = Arc::new(AtomicUsize::new(0));
    let gate: luwe_audiod::adapters::MediaPumpSubmit = Arc::new(move |fd, bytes| {
        if gate_calls.fetch_add(1, Ordering::SeqCst) == 0 {
            // SAFETY: fd is the media socket descriptor passed by the pump.
            let sent =
                unsafe { libc::send(fd, bytes.as_ptr().cast(), bytes.len(), libc::MSG_NOSIGNAL) };
            if sent == bytes.len() as isize {
                luwe_audiod::adapters::MediaSubmitOutcome::Sent(bytes.len())
            } else {
                luwe_audiod::adapters::MediaSubmitOutcome::Denied
            }
        } else {
            luwe_audiod::adapters::MediaSubmitOutcome::Denied
        }
    });
    let (client, service) = UnixStream::pair().expect("media socket pair");
    let media_fd: OwnedFd = service.into();
    let session = bridge
        .start_with_gate(
            StreamCategory::Capture,
            "luwe-stream-gated-capture",
            &media_fd,
            Some(gate),
        )
        .expect("fake pw-cat starts through the gated media bridge");
    assert_eq!(
        recv_with_timeout(client.as_raw_fd(), Duration::from_secs(2)),
        b"first",
        "an open gate callback commits the first sample"
    );
    assert!(
        recv_with_timeout(client.as_raw_fd(), Duration::from_millis(500)).is_empty(),
        "a gate that closes before committing the next sample sends no bytes"
    );
    assert!(session.shutdown());
    drop(client);

    let (client, service) = UnixStream::pair().expect("media socket pair");
    let media_fd: OwnedFd = service.into();
    let open_gate: luwe_audiod::adapters::MediaPumpSubmit = Arc::new(|fd, bytes| {
        // SAFETY: fd is the media socket descriptor passed by the pump.
        let sent =
            unsafe { libc::send(fd, bytes.as_ptr().cast(), bytes.len(), libc::MSG_NOSIGNAL) };
        if sent == bytes.len() as isize {
            luwe_audiod::adapters::MediaSubmitOutcome::Sent(bytes.len())
        } else {
            luwe_audiod::adapters::MediaSubmitOutcome::Denied
        }
    });
    let open_session = bridge
        .start_with_gate(
            StreamCategory::Capture,
            "luwe-stream-open-capture",
            &media_fd,
            Some(open_gate),
        )
        .expect("fake pw-cat starts through the open media bridge");
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut received = Vec::new();
    while received.len() < 10 && Instant::now() < deadline {
        let chunk = recv_with_timeout(client.as_raw_fd(), Duration::from_millis(200));
        received.extend_from_slice(&chunk);
    }
    assert_eq!(
        received, b"firstsecond",
        "the control run delivers both samples"
    );
    assert!(open_session.shutdown());
    drop(client);

    let _ = std::fs::remove_dir_all(&root);
}

struct HolderGuard(i32);

impl Drop for HolderGuard {
    fn drop(&mut self) {
        // SAFETY: best-effort cleanup of the test's holder process.
        let _ = unsafe { libc::kill(self.0, libc::SIGKILL) };
    }
}

struct LaggingBridgeFixture {
    root: PathBuf,
    holder: HolderGuard,
    graph: Arc<Mutex<FakeGraph>>,
    backend: SystemBackend,
    _handle: luwe_audiod::adapters::GraphHandle,
}

impl LaggingBridgeFixture {
    fn cleanup(self) {
        drop(self.holder);
        drop(self._handle);
        std::thread::sleep(Duration::from_millis(100));
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn lagging_bridge_fixture(label: &str, stream_id: &str) -> LaggingBridgeFixture {
    use std::os::unix::fs::PermissionsExt;

    let root = std::env::temp_dir().join(format!(
        "luwe-audiod-pw-cat-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).expect("create lag temp dir");
    let holder_file = root.join("holder.pid");
    let script = root.join("fake-pw-cat");
    let script_body = format!(
        "#!/usr/bin/sh\n(/usr/bin/sleep 2) &\necho $! > {}\nexec /usr/bin/sleep 30\n",
        holder_file.display()
    );
    std::fs::write(&script, script_body).expect("write lagging fake pw-cat");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
        .expect("executable lagging fake pw-cat");

    let graph = Arc::new(Mutex::new(FakeGraph::new()));
    let runner = Arc::new(FakePipeWire {
        graph: graph.clone(),
    });
    let mut tools = PipeWireTools::commands();
    tools.pw_cat = script.to_string_lossy().into_owned();
    let runtime_dir = Some(PathBuf::from("/run/luwe-audiod/pipewire"));
    let media = Arc::new(PipeWireMediaBridge::new(&tools, runtime_dir.clone(), None));
    let backend = SystemBackend::with_runner_and_media_bridge(tools, runner, runtime_dir, media);
    let capture = endpoint_ref(&backend, "source-21");
    let handle = backend
        .open_stream(stream_id, &capture, StreamCategory::Capture)
        .expect("open lagging capture stream");
    backend
        .commit_stream(stream_id)
        .expect("commit lagging capture stream");
    let wait_deadline = Instant::now() + Duration::from_secs(2);
    let holder_pid = loop {
        if let Ok(text) = std::fs::read_to_string(&holder_file) {
            if let Ok(pid) = text.trim().parse::<i32>() {
                break pid;
            }
        }
        assert!(
            Instant::now() < wait_deadline,
            "fake pw-cat did not record its output holder"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    LaggingBridgeFixture {
        root,
        holder: HolderGuard(holder_pid),
        graph,
        backend,
        _handle: handle,
    }
}

#[test]
fn system_backend_close_quarantines_lagging_bridge_within_c_r5_window() {
    let fixture = lagging_bridge_fixture("lag", "stream-lag");
    let started = Instant::now();
    let closed = fixture
        .backend
        .close_stream("stream-lag")
        .expect("close must return incomplete evidence instead of blocking");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(500),
        "close evidence must return inside the C-R5 window, took {elapsed:?}"
    );
    assert!(closed.link_closed, "{}", closed.detail);
    assert!(
        !closed.buffered_closed,
        "blocked capture pump must not be reported as buffered_closed: {}",
        closed.detail
    );
    assert!(
        closed.detail.contains("quarantine required"),
        "incomplete close evidence must require quarantine: {}",
        closed.detail
    );
    fixture.cleanup();
}

#[test]
fn system_backend_repeated_close_never_upgrades_bridge_failure_evidence() {
    let fixture = lagging_bridge_fixture("repeat", "stream-repeat");
    fixture.graph.lock().unwrap().fail_dump = Some("injected graph inventory failure".into());
    let first_started = Instant::now();
    let first = fixture
        .backend
        .close_stream("stream-repeat")
        .expect("first close must return incomplete evidence");
    assert!(
        first_started.elapsed() < Duration::from_millis(500),
        "first close must stay inside the C-R5 window"
    );
    assert!(!first.link_closed, "{}", first.detail);
    assert!(!first.buffered_closed, "{}", first.detail);
    assert!(
        first.detail.contains("graph inventory") && first.detail.contains("quarantine required"),
        "first close must report missing graph and buffer evidence: {}",
        first.detail
    );

    fixture.graph.lock().unwrap().fail_dump = None;
    let second_started = Instant::now();
    let second = fixture
        .backend
        .close_stream("stream-repeat")
        .expect("second close must return incomplete evidence");
    assert!(
        second_started.elapsed() < Duration::from_millis(500),
        "second close must stay inside the C-R5 window"
    );
    assert!(
        second.link_closed,
        "graph recovery should still remove the managed node: {}",
        second.detail
    );
    assert!(
        !second.buffered_closed,
        "the still-blocked bridge must not gain buffered_closed evidence on retry: {}",
        second.detail
    );
    assert!(
        second.detail.contains("quarantine required"),
        "retry with a blocked bridge must still require quarantine: {}",
        second.detail
    );
    let third = fixture
        .backend
        .close_stream("stream-repeat")
        .expect("third close must remain incomplete");
    assert!(
        !third.buffered_closed && third.detail.contains("quarantine required"),
        "repeated close must keep the bridge failure sticky: {}",
        third.detail
    );
    fixture.cleanup();
}
