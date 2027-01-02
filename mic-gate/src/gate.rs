use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path};

use crate::config::GateSpec;
use crate::protocol::GateState;

const MAX_GATE_ATTRIBUTE_BYTES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateObservation {
    Open,
    Blocked,
    Unreadable,
}

pub trait PhysicalGate: Send + Sync {
    fn read(&self, spec: &GateSpec) -> GateObservation;
}

pub fn aggregate_gate_observations(observations: &[GateObservation]) -> GateState {
    if observations.is_empty() {
        return GateState::Unknown;
    }
    if observations.contains(&GateObservation::Blocked) {
        return GateState::Blocked;
    }
    if observations
        .iter()
        .all(|observation| *observation == GateObservation::Open)
    {
        return GateState::Open;
    }
    GateState::Unknown
}

/// Only read-only hardware/firmware attributes can serve as gate proof; ALSA
/// sound attributes, virtual devices and user-writable locations are excluded.
pub fn is_allowed_hardware_gate_path(path: &str) -> bool {
    if path.is_empty() || path.len() > 256 || path.chars().any(|ch| ch.is_control()) {
        return false;
    }
    let parsed = Path::new(path);
    if !parsed.is_absolute() {
        return false;
    }
    for component in parsed.components() {
        match component {
            Component::RootDir | Component::Normal(_) => {}
            _ => return false,
        }
    }
    if !(path.starts_with("/sys/devices/") || path.starts_with("/sys/bus/")) {
        return false;
    }
    if path.starts_with("/sys/devices/virtual/") {
        return false;
    }
    !parsed
        .components()
        .any(|component| matches!(component, Component::Normal(part) if part == "sound"))
}

pub struct SystemGateReader;

impl PhysicalGate for SystemGateReader {
    fn read(&self, spec: &GateSpec) -> GateObservation {
        match spec {
            GateSpec::None => GateObservation::Unreadable,
            GateSpec::Sysfs {
                path,
                open,
                blocked,
            } => {
                if !is_allowed_hardware_gate_path(path) {
                    return GateObservation::Unreadable;
                }
                read_gate_attribute(Path::new(path), open, blocked)
            }
        }
    }
}

pub fn read_gate_attribute(path: &Path, open: &str, blocked: &str) -> GateObservation {
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        Err(_) => return GateObservation::Unreadable,
    };
    let metadata = match file.metadata() {
        Ok(metadata) => metadata,
        Err(_) => return GateObservation::Unreadable,
    };
    if !metadata.file_type().is_file() {
        return GateObservation::Unreadable;
    }
    let mut raw = Vec::new();
    let mut reader = file.take(MAX_GATE_ATTRIBUTE_BYTES as u64);
    if reader.read_to_end(&mut raw).is_err() {
        return GateObservation::Unreadable;
    }
    let text = match std::str::from_utf8(&raw) {
        Ok(text) => text.trim(),
        Err(_) => return GateObservation::Unreadable,
    };
    if text == open {
        GateObservation::Open
    } else if text == blocked {
        GateObservation::Blocked
    } else {
        GateObservation::Unreadable
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "luwe-mic-gate-gate-{}-{name}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn any_blocked_gate_blocks_and_any_unreadable_makes_state_unknown() {
        use GateObservation::{Blocked, Open, Unreadable};
        assert_eq!(aggregate_gate_observations(&[]), GateState::Unknown);
        assert_eq!(aggregate_gate_observations(&[Open, Open]), GateState::Open);
        assert_eq!(
            aggregate_gate_observations(&[Open, Blocked]),
            GateState::Blocked
        );
        assert_eq!(
            aggregate_gate_observations(&[Blocked, Unreadable]),
            GateState::Blocked
        );
        assert_eq!(
            aggregate_gate_observations(&[Open, Unreadable]),
            GateState::Unknown
        );
        assert_eq!(
            aggregate_gate_observations(&[Unreadable]),
            GateState::Unknown
        );
    }

    #[test]
    fn unwired_gate_never_reports_open_or_blocked() {
        let reader = SystemGateReader;
        assert_eq!(reader.read(&GateSpec::None), GateObservation::Unreadable);
        assert_eq!(
            aggregate_gate_observations(&[reader.read(&GateSpec::None)]),
            GateState::Unknown
        );
    }

    #[test]
    fn gate_path_policy_rejects_sound_virtual_and_non_sys_paths() {
        assert!(is_allowed_hardware_gate_path(
            "/sys/devices/platform/luwe-mic-switch/state"
        ));
        assert!(is_allowed_hardware_gate_path(
            "/sys/bus/wmi/devices/1234/state"
        ));
        for path in [
            "/sys/devices/pci0000:00/0000:00:1f.3/sound/card0/switch",
            "/sys/devices/virtual/misc/micmute",
            "/sys/class/sound/card0/switch",
            "/proc/asound/card0/codec#0",
            "/dev/snd/controlC0",
            "/sys/devices/platform/../tmp/state",
            "relative/state",
        ] {
            assert!(!is_allowed_hardware_gate_path(path), "path {path} accepted");
        }
    }

    #[test]
    fn attribute_reader_distinguishes_tokens_and_fails_closed_on_other_values() {
        let dir = temp_dir("tokens");
        let state = dir.join("state");
        assert_eq!(
            read_gate_attribute(&state, "0", "1"),
            GateObservation::Unreadable
        );
        fs::write(&state, "0\n").expect("write");
        assert_eq!(read_gate_attribute(&state, "0", "1"), GateObservation::Open);
        fs::write(&state, "1\n").expect("write");
        assert_eq!(
            read_gate_attribute(&state, "0", "1"),
            GateObservation::Blocked
        );
        fs::write(&state, "2\n").expect("write");
        assert_eq!(
            read_gate_attribute(&state, "0", "1"),
            GateObservation::Unreadable
        );
        fs::write(&state, " 0 \n").expect("write");
        assert_eq!(read_gate_attribute(&state, "0", "1"), GateObservation::Open);
        let link = dir.join("link");
        std::os::unix::fs::symlink(&state, &link).expect("symlink");
        assert_eq!(
            read_gate_attribute(&link, "0", "1"),
            GateObservation::Unreadable
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
