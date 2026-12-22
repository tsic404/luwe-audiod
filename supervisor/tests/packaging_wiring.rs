use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use luwe_audio_supervisor::config::{
    DEFAULT_DURABLE_DIR, DEFAULT_PIPEWIRE_RUNTIME_DIR, DEFAULT_ROOT, DEFAULT_STOP_WINDOW_MS,
};

fn systemd_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("packaging")
        .join("systemd")
}

fn read_unit(relative: &str) -> String {
    let path = systemd_dir().join(relative);
    fs::read_to_string(&path)
        .unwrap_or_else(|error| format!("cannot read {}: {error}", path.display()))
}

#[derive(Default)]
struct UnitFile {
    sections: BTreeMap<String, Vec<(String, String)>>,
}

impl UnitFile {
    fn parse(text: &str) -> Self {
        let mut sections: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
        let mut current = String::new();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                current = line[1..line.len() - 1].to_string();
                sections.entry(current.clone()).or_default();
                continue;
            }
            if let Some((key, value)) = line.split_once('=') {
                sections
                    .entry(current.clone())
                    .or_default()
                    .push((key.trim().to_string(), value.trim().to_string()));
            }
        }
        Self { sections }
    }

    fn has(&self, section: &str, key: &str, value: &str) -> bool {
        self.sections
            .get(section)
            .map(|entries| {
                entries
                    .iter()
                    .any(|(entry_key, entry_value)| entry_key == key && entry_value == value)
            })
            .unwrap_or(false)
    }

    fn values(&self, section: &str, key: &str) -> Vec<String> {
        self.sections
            .get(section)
            .map(|entries| {
                entries
                    .iter()
                    .filter(|(entry_key, _)| entry_key == key)
                    .map(|(_, value)| value.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn contains_word(&self, section: &str, key: &str, word: &str) -> bool {
        self.values(section, key)
            .iter()
            .any(|value| value.split_whitespace().any(|item| item == word))
    }
}

#[test]
fn supervisor_unit_runs_outside_the_failure_group_and_owns_the_private_state() {
    let unit = UnitFile::parse(&read_unit("luwe-audio-supervisor.service"));
    assert!(unit.has("Service", "Type", "simple"));
    assert!(unit.has("Service", "User", "root"));
    assert!(unit.has("Service", "ExecStart", "/usr/bin/luwe-audio-supervisor"));
    assert!(unit.has("Service", "Restart", "no"));
    assert!(unit.has("Service", "KillMode", "control-group"));
    assert!(unit.has("Service", "RuntimeDirectory", "luwe/audio-supervisor"));
    assert!(unit.has("Service", "RuntimeDirectoryPreserve", "yes"));
    assert!(unit.has("Service", "StateDirectory", "luwe/audio-supervisor"));
    assert!(unit.has("Service", "ProtectSystem", "strict"));
    assert!(unit.has("Service", "NoNewPrivileges", "yes"));
    assert!(unit.contains_word("Service", "ReadWritePaths", "/run/luwe/audio-supervisor"));
    assert!(unit.contains_word(
        "Service",
        "ReadWritePaths",
        "/var/lib/luwe/audio-supervisor"
    ));
    assert!(unit.has("Install", "WantedBy", "multi-user.target"));
    assert!(
        unit.values("Unit", "Slice").is_empty() && unit.values("Service", "Slice").is_empty(),
        "supervisor must stay outside luwe-audio.slice"
    );
}

#[test]
fn fixed_members_are_confined_to_the_slice_and_refuse_manual_start() {
    let members = [
        "luwe-audio-pipewire.service",
        "luwe-audio-wireplumber.service",
    ];
    for name in members {
        let unit = UnitFile::parse(&read_unit(name));
        assert!(
            !unit.contains_word("Unit", "PartOf", "luwe-audio-supervisor.service"),
            "{name} must not propagate supervisor restarts"
        );
        assert!(
            unit.contains_word("Unit", "PartOf", "luwe-audio-group.target"),
            "{name}"
        );
        assert!(
            unit.contains_word("Unit", "BindsTo", "luwe-audio-supervisor.service"),
            "{name} must stop when the supervisor dies"
        );
        assert!(unit.has("Unit", "RefuseManualStart", "yes"), "{name}");
        assert!(
            unit.has(
                "Unit",
                "ConditionPathExists",
                "/run/luwe/audio-supervisor/current-group.env"
            ),
            "{name}"
        );
        assert!(
            unit.contains_word("Unit", "BindsTo", "luwe-audiod.service"),
            "{name}"
        );
        assert!(
            unit.has(
                "Service",
                "Environment",
                &format!("PIPEWIRE_RUNTIME_DIR={DEFAULT_PIPEWIRE_RUNTIME_DIR}")
            ),
            "{name}"
        );
        assert!(
            unit.has(
                "Service",
                "Environment",
                &format!("XDG_RUNTIME_DIR={DEFAULT_PIPEWIRE_RUNTIME_DIR}")
            ),
            "{name}"
        );
        assert!(
            unit.contains_word("Unit", "After", "luwe-audiod.service"),
            "{name}"
        );
        assert!(unit.has("Service", "Slice", "luwe-audio.slice"), "{name}");
        assert!(
            unit.has(
                "Service",
                "EnvironmentFile",
                "/run/luwe/audio-supervisor/current-group.env"
            ),
            "{name}"
        );
        assert!(unit.has("Service", "Restart", "no"), "{name}");
        assert!(unit.has("Service", "KillMode", "control-group"), "{name}");
        assert!(unit.has("Service", "SendSIGKILL", "yes"), "{name}");
        assert_eq!(
            parse_seconds_ms(&unit.values("Service", "TimeoutStopSec")[0]),
            DEFAULT_STOP_WINDOW_MS,
            "{name}"
        );
        assert!(unit.has("Service", "User", "luwe-audiod"), "{name}");
        assert!(unit.has("Service", "Group", "luwe-audiod"), "{name}");
        assert!(
            unit.values("Install", "WantedBy").is_empty(),
            "{name} must not be enabled independently"
        );
    }
    let pipewire = UnitFile::parse(&read_unit("luwe-audio-pipewire.service"));
    assert!(pipewire.has("Service", "ExecStart", "/usr/bin/pipewire"));
    let wireplumber = UnitFile::parse(&read_unit("luwe-audio-wireplumber.service"));
    assert!(wireplumber.has("Service", "ExecStart", "/usr/bin/wireplumber"));
    assert!(wireplumber.contains_word("Unit", "After", "luwe-audio-pipewire.service"));
}

#[test]
fn audiod_drop_in_disables_single_member_restart_and_enablement() {
    let unit = UnitFile::parse(&read_unit(
        "luwe-audiod.service.d/10-luwe-audio-managed.conf",
    ));
    assert!(
        !unit.contains_word("Unit", "PartOf", "luwe-audio-supervisor.service"),
        "audiod must not propagate supervisor restarts"
    );
    assert!(
        unit.contains_word("Unit", "BindsTo", "luwe-audio-supervisor.service"),
        "audiod must stop when the supervisor dies"
    );
    assert!(
        unit.contains_word("Unit", "PartOf", "luwe-audio-group.target"),
        "audiod must stop when the group target stops"
    );
    assert!(unit.has("Unit", "RefuseManualStart", "yes"));
    assert!(unit.has(
        "Unit",
        "ConditionPathExists",
        "/run/luwe/audio-supervisor/current-group.env"
    ));
    assert!(unit.contains_word("Unit", "After", "luwe-audio-supervisor.service"));
    assert!(unit.has("Service", "Slice", "luwe-audio.slice"));
    assert!(unit.has("Service", "Restart", "no"));
    assert!(unit.has("Service", "KillMode", "control-group"));
    assert!(unit.has("Service", "SendSIGKILL", "yes"));
    assert_eq!(
        parse_seconds_ms(&unit.values("Service", "TimeoutStopSec")[0]),
        DEFAULT_STOP_WINDOW_MS
    );
    assert!(unit.has(
        "Service",
        "Environment",
        &format!("LUWE_AUDIOD_PIPEWIRE_RUNTIME_DIR={DEFAULT_PIPEWIRE_RUNTIME_DIR}")
    ));
    assert!(unit.has(
        "Service",
        "Environment",
        &format!("PIPEWIRE_RUNTIME_DIR={DEFAULT_PIPEWIRE_RUNTIME_DIR}")
    ));
    assert!(unit.has(
        "Service",
        "Environment",
        &format!("XDG_RUNTIME_DIR={DEFAULT_PIPEWIRE_RUNTIME_DIR}")
    ));
    assert!(unit.has(
        "Service",
        "EnvironmentFile",
        "/run/luwe/audio-supervisor/current-group.env"
    ));
    assert_eq!(
        unit.values("Install", "WantedBy"),
        vec![String::new()],
        "the drop-in must clear the main unit's WantedBy enablement"
    );
}

#[test]
fn group_target_wires_all_three_members_and_requires_the_supervisor() {
    let unit = UnitFile::parse(&read_unit("luwe-audio-group.target"));
    assert!(unit.contains_word("Unit", "Requires", "luwe-audio-supervisor.service"));
    assert!(unit.contains_word("Unit", "BindsTo", "luwe-audio-supervisor.service"));
    assert!(!unit.contains_word("Unit", "PartOf", "luwe-audio-supervisor.service"));
    for member in [
        "luwe-audiod.service",
        "luwe-audio-pipewire.service",
        "luwe-audio-wireplumber.service",
    ] {
        assert!(unit.contains_word("Unit", "Requires", member), "{member}");
        assert!(unit.contains_word("Unit", "After", member), "{member}");
    }
    assert!(unit.has(
        "Unit",
        "ConditionPathExists",
        "/run/luwe/audio-supervisor/current-group.env"
    ));
    assert!(unit.values("Install", "WantedBy").is_empty());
}

fn parse_seconds_ms(value: &str) -> u64 {
    let value = value.trim();
    if let Some(seconds) = value.strip_suffix('s') {
        seconds.parse::<u64>().expect("seconds") * 1000
    } else if let Some(millis) = value.strip_suffix("ms") {
        millis.parse::<u64>().expect("milliseconds")
    } else {
        panic!("unsupported duration {value}");
    }
}

#[test]
fn runtime_scripts_default_to_the_real_slice_hierarchy_and_durable_record() {
    let observe = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("fixtures/audio-restart/observe-cgroups.sh"),
    )
    .expect("observe-cgroups.sh");
    assert!(observe.contains("/sys/fs/cgroup/luwe.slice/luwe-audio.slice"));

    let audit = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("fixtures/audio-restart/supervisor-request-audit.sh"),
    )
    .expect("supervisor-request-audit.sh");
    assert!(audit.contains(&format!("{DEFAULT_DURABLE_DIR}/deployment.json")));
    assert!(audit.contains("stop.request_id"));
    assert!(audit.contains("admission.request_id"));

    let record = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("fixtures/audio-restart/read-supervisor-record.sh"),
    )
    .expect("read-supervisor-record.sh");
    assert!(record.contains(&format!("{DEFAULT_DURABLE_DIR}/deployment.json")));
    assert!(record.contains(&format!("{DEFAULT_ROOT}/launch/current.json")));

    let listeners = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("fixtures/audio-restart/observe-listeners.sh"),
    )
    .expect("observe-listeners.sh");
    assert!(listeners.contains("/proc/net/unix"));
    assert!(listeners.contains("managed"));
    assert!(listeners.contains("/proc/[0-9]*"));
}

#[test]
fn slice_exists_and_no_socket_activation_units_are_shipped() {
    let slice = UnitFile::parse(&read_unit("luwe-audio.slice"));
    assert!(!slice.sections.is_empty());
    assert!(slice.sections.contains_key("Slice"));

    let mut stack = vec![systemd_dir()];
    while let Some(directory) = stack.pop() {
        for entry in fs::read_dir(&directory).expect("read packaging/systemd") {
            let entry = entry.expect("directory entry");
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let name = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("");
                assert!(
                    !name.ends_with(".socket"),
                    "socket activation unit is forbidden: {}",
                    path.display()
                );
            }
        }
    }
}
