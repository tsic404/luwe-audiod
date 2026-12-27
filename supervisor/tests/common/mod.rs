#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use luwe_audio_supervisor::config::{
    unit_cgroup_path, SupervisorConfig, AUDIOD_UNIT, FIXED_UNITS, GROUP_TARGET_UNIT,
};
use luwe_audio_supervisor::coordinator::{Coordinator, PeerCred};
use luwe_audio_supervisor::fixtures::{closed_substream, FakeKernelView, FakeSystemd, ManualClock};
use luwe_audio_supervisor::systemd::SystemdManager;
use serde_json::{json, Value as Json};

pub const BOOT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub const SUPERVISOR: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
pub const SUPERVISOR_NEXT: &str = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";

pub const AUDIOD_PID: u32 = 1000;
pub const PIPEWIRE_PID: u32 = 1001;
pub const WIREPLUMBER_PID: u32 = 1002;
pub const GRAPH_PID: u32 = 2000;

pub const CGROUP_AUDIOD: &str = "/luwe.slice/luwe-audio.slice/luwe-audiod.service";
pub const CGROUP_PIPEWIRE: &str = "/luwe.slice/luwe-audio.slice/luwe-audio-pipewire.service";
pub const CGROUP_WIREPLUMBER: &str = "/luwe.slice/luwe-audio.slice/luwe-audio-wireplumber.service";

static NEXT_ID: AtomicU64 = AtomicU64::new(0x1000);
static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

pub fn new_id() -> String {
    let value = NEXT_ID.fetch_add(1, Ordering::SeqCst);
    format!("{value:032x}")
}

pub fn cgroup_for(unit: &str) -> String {
    unit_cgroup_path(unit)
}

#[derive(Debug, Clone)]
pub struct Activation {
    pub audiod_invocation: String,
    pub pipewire_invocation: String,
    pub wireplumber_invocation: String,
}

pub struct Harness {
    pub root: PathBuf,
    pub config: SupervisorConfig,
    pub clock: Arc<ManualClock>,
    pub kernel: FakeKernelView,
    pub systemd: FakeSystemd,
}

impl Harness {
    pub fn new(label: &str) -> Self {
        let sequence = NEXT_DIR.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!(
            "luwe-supervisor-test-{}-{label}-{sequence}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("create test root");
        let clock = Arc::new(ManualClock::new(1_000_000_000_000));
        let kernel = FakeKernelView::new(BOOT, clock.clone());
        kernel.set_alsa(vec![
            closed_substream(0, 0, 0, "playback"),
            closed_substream(0, 0, 0, "capture"),
        ]);
        kernel.set_unix_sockets(Vec::new());
        let mut config =
            SupervisorConfig::for_test(root.clone(), BOOT.into(), SUPERVISOR.into(), 500, 900);
        config.policy.stop_window_ms = 40;
        config.policy.kill_window_ms = 20;
        config.policy.launch_window_ms = 100;
        config.policy.tick_interval_ms = 10;
        config.policy.monitor_interval_ms = 10;
        let systemd = FakeSystemd::new();
        Self {
            root,
            config,
            clock,
            kernel,
            systemd,
        }
    }

    pub fn coordinator(&self, config: &SupervisorConfig) -> Coordinator {
        Coordinator::new(
            config.clone(),
            Arc::new(self.kernel.clone()),
            Arc::new(self.systemd.clone()),
        )
        .expect("create coordinator")
    }

    pub fn audiod_peer(&self) -> PeerCred {
        PeerCred {
            pid: AUDIOD_PID,
            uid: self.config.audiod_uid,
            gid: self.config.audiod_gid,
        }
    }

    pub fn peer(&self, pid: u32, uid: u32) -> PeerCred {
        PeerCred {
            pid,
            uid,
            gid: self.config.audiod_gid,
        }
    }

    pub fn activate_group(&self, group: &str) -> Activation {
        self.activate_group_for(group, &self.config.supervisor_invocation)
    }

    pub fn activate_group_for(&self, group: &str, supervisor: &str) -> Activation {
        let activation = Activation {
            audiod_invocation: new_id(),
            pipewire_invocation: new_id(),
            wireplumber_invocation: new_id(),
        };
        let members = [
            (
                AUDIOD_UNIT,
                AUDIOD_PID,
                100,
                "luwe-audiod",
                CGROUP_AUDIOD,
                activation.audiod_invocation.as_str(),
            ),
            (
                "luwe-audio-pipewire.service",
                PIPEWIRE_PID,
                200,
                "pipewire",
                CGROUP_PIPEWIRE,
                activation.pipewire_invocation.as_str(),
            ),
            (
                "luwe-audio-wireplumber.service",
                WIREPLUMBER_PID,
                300,
                "wireplumber",
                CGROUP_WIREPLUMBER,
                activation.wireplumber_invocation.as_str(),
            ),
        ];
        for (unit, pid, start_time, comm, cgroup, invocation) in members {
            let mut env = BTreeMap::new();
            env.insert("INVOCATION_ID".to_string(), invocation.to_string());
            env.insert(
                "LUWE_AUDIOD_SUPERVISOR_GROUP".to_string(),
                group.to_string(),
            );
            if unit == AUDIOD_UNIT {
                env.insert(
                    "LUWE_AUDIOD_SUPERVISOR_SOCKET".to_string(),
                    self.config.socket_path.to_string_lossy().into_owned(),
                );
                env.insert(
                    "LUWE_AUDIOD_SUPERVISOR_UID".to_string(),
                    self.config.audiod_uid.to_string(),
                );
                env.insert(
                    "LUWE_AUDIOD_SUPERVISOR_INVOCATION".to_string(),
                    supervisor.to_string(),
                );
            }
            self.systemd.activate(unit, invocation, pid, cgroup);
            self.kernel.add_process(pid, start_time, comm, env, cgroup);
            self.kernel.set_cgroup(cgroup, 1, vec![pid]);
        }
        activation
    }

    pub fn launch(&self, coordinator: &mut Coordinator) -> String {
        coordinator.start().expect("start coordinator");
        let group = coordinator
            .record()
            .current_group
            .clone()
            .expect("candidate group");
        self.activate_group(&group);
        self.clock.advance_ms(20);
        coordinator.tick();
        assert_eq!(
            coordinator.lifecycle_name(),
            "active",
            "group should become active after all members start"
        );
        group
    }

    pub fn stop_group_units(&self) {
        self.stop_units(&[
            AUDIOD_UNIT,
            "luwe-audio-pipewire.service",
            "luwe-audio-wireplumber.service",
        ]);
        self.kernel.remove_process(AUDIOD_PID);
        self.kernel.remove_process(PIPEWIRE_PID);
        self.kernel.remove_process(WIREPLUMBER_PID);
        self.systemd.clear_jobs();
        self.kernel.set_alsa(vec![
            closed_substream(0, 0, 0, "playback"),
            closed_substream(0, 0, 0, "capture"),
        ]);
        self.kernel.set_unix_sockets(Vec::new());
    }

    pub fn stop_group_units_keeping_audiod(&self) {
        self.stop_units(&[
            AUDIOD_UNIT,
            "luwe-audio-pipewire.service",
            "luwe-audio-wireplumber.service",
        ]);
        self.kernel.remove_process(PIPEWIRE_PID);
        self.kernel.remove_process(WIREPLUMBER_PID);
        self.systemd.clear_jobs();
        self.kernel.set_alsa(vec![
            closed_substream(0, 0, 0, "playback"),
            closed_substream(0, 0, 0, "capture"),
        ]);
        self.kernel.set_unix_sockets(Vec::new());
    }

    pub fn stop_units(&self, units: &[&str]) {
        for unit in units {
            self.systemd.deactivate(unit);
            let cgroup = cgroup_for(unit);
            self.kernel.set_cgroup(&cgroup, 0, Vec::new());
        }
    }

    pub fn stop_and_remove_units(&self, units: &[&str]) {
        self.stop_units(units);
        for unit in units {
            let pid = match *unit {
                AUDIOD_UNIT => AUDIOD_PID,
                "luwe-audio-pipewire.service" => PIPEWIRE_PID,
                "luwe-audio-wireplumber.service" => WIREPLUMBER_PID,
                _ => continue,
            };
            self.kernel.remove_process(pid);
        }
    }

    pub fn process_env(
        &self,
        group: &str,
        supervisor: &str,
        invocation: &str,
    ) -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        env.insert("INVOCATION_ID".to_string(), invocation.to_string());
        env.insert(
            "LUWE_AUDIOD_SUPERVISOR_GROUP".to_string(),
            group.to_string(),
        );
        env.insert(
            "LUWE_AUDIOD_SUPERVISOR_SOCKET".to_string(),
            self.config.socket_path.to_string_lossy().into_owned(),
        );
        env.insert(
            "LUWE_AUDIOD_SUPERVISOR_UID".to_string(),
            self.config.audiod_uid.to_string(),
        );
        env.insert(
            "LUWE_AUDIOD_SUPERVISOR_INVOCATION".to_string(),
            supervisor.to_string(),
        );
        env
    }

    pub fn env_file_exists(&self) -> bool {
        self.config.env_file().exists()
    }

    pub fn record_path(&self) -> PathBuf {
        self.config.durable_dir.join("deployment.json")
    }

    pub fn current_group_env(&self) -> Option<String> {
        fs::read_to_string(self.config.env_file()).ok()
    }

    pub fn calls_matching(
        &self,
        predicate: impl Fn(&luwe_audio_supervisor::systemd::SystemdCall) -> bool,
    ) -> Vec<luwe_audio_supervisor::systemd::SystemdCall> {
        self.systemd
            .calls()
            .into_iter()
            .filter(|call| predicate(call))
            .collect()
    }

    pub fn current_invocation(&self, unit: &str) -> Option<String> {
        self.systemd
            .state()
            .units
            .get(unit)
            .and_then(|state| state.invocation_id.clone())
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

pub fn stop_request(id: &str, boot: &str, group: &str, reason: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "v": 1,
        "op": "StopGroup",
        "id": id,
        "boot": boot,
        "group": group,
        "reason": reason,
    }))
    .expect("serialize StopGroup")
}

pub fn stop_request_with_close_timing(
    id: &str,
    boot: &str,
    group: &str,
    reason: &str,
    issued_at_ns: u64,
    deadline_ns: u64,
) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "v": 1,
        "op": "StopGroup",
        "id": id,
        "boot": boot,
        "group": group,
        "reason": reason,
        "close_timing": {
            "issued_at_ns": issued_at_ns,
            "deadline_ns": deadline_ns,
        },
    }))
    .expect("serialize StopGroup with close timing")
}

pub fn admission_request(id: &str, boot: &str, group: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "v": 1,
        "op": "ReadAdmission",
        "id": id,
        "boot": boot,
        "group": group,
    }))
    .expect("serialize ReadAdmission")
}

pub fn parse_response(bytes: &[u8]) -> Json {
    serde_json::from_slice(bytes).expect("response is JSON")
}

pub fn assert_error(response: &Json, code: &str) {
    assert_eq!(response["v"], 1, "{response}");
    assert_eq!(response["status"], "error", "{response}");
    assert_eq!(response["code"], code, "{response}");
    assert!(
        response.get("group").is_none(),
        "error leaks group: {response}"
    );
    assert!(
        response.get("evidence").is_none(),
        "error leaks evidence: {response}"
    );
}

pub fn fixed_unit_stops(calls: &[luwe_audio_supervisor::systemd::SystemdCall]) -> Vec<String> {
    calls
        .iter()
        .filter_map(|call| match call {
            luwe_audio_supervisor::systemd::SystemdCall::Stop(unit)
                if FIXED_UNITS.contains(&unit.as_str()) =>
            {
                Some(unit.clone())
            }
            _ => None,
        })
        .collect()
}

pub fn fixed_unit_kills(
    calls: &[luwe_audio_supervisor::systemd::SystemdCall],
) -> Vec<(String, String)> {
    calls
        .iter()
        .filter_map(|call| match call {
            luwe_audio_supervisor::systemd::SystemdCall::Kill { unit, signal }
                if FIXED_UNITS.contains(&unit.as_str()) =>
            {
                Some((unit.clone(), signal.clone()))
            }
            _ => None,
        })
        .collect()
}

pub fn group_target_starts(calls: &[luwe_audio_supervisor::systemd::SystemdCall]) -> usize {
    calls
        .iter()
        .filter(|call| {
            matches!(call, luwe_audio_supervisor::systemd::SystemdCall::Start(unit) if unit == GROUP_TARGET_UNIT)
        })
        .count()
}

pub fn read_json(path: &std::path::Path) -> Json {
    serde_json::from_str(&fs::read_to_string(path).expect("read json file"))
        .expect("parse json file")
}

pub fn evidence_complete(path: &std::path::Path) -> bool {
    read_json(path)["complete"].as_bool().unwrap_or(false)
}

pub fn write_last_launch_marker(config: &SupervisorConfig) {
    luwe_audio_supervisor::record::write_durable_last_launch_boot(
        &config.durable_dir,
        &config.boot_id,
    )
    .expect("write durable marker");
}

pub fn unit_started_this_boot(systemd: &FakeSystemd, unit: &str) -> bool {
    systemd
        .unit_was_started_this_boot(unit)
        .expect("read started_this_boot")
}
