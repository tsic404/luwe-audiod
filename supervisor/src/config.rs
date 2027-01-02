use std::ffi::CString;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

pub const FIXED_UNITS: [&str; 3] = [
    "luwe-audiod.service",
    "luwe-audio-pipewire.service",
    "luwe-audio-wireplumber.service",
];
pub const AUDIOD_UNIT: &str = "luwe-audiod.service";
pub const AUDIO_SLICE: &str = "luwe-audio.slice";
/// systemd derives the parent slice from the dash in `luwe-audio.slice`, so
/// the real cgroup hierarchy is `/luwe.slice/luwe-audio.slice/<unit>`.
pub const AUDIO_SLICE_CGROUP_ROOT: &str = "/luwe.slice/luwe-audio.slice";
pub const GROUP_TARGET_UNIT: &str = "luwe-audio-group.target";

pub const DEFAULT_ROOT: &str = "/run/luwe/audio-supervisor";
pub const DEFAULT_SOCKET_PATH: &str = "/run/luwe/audio-supervisor/control.sock";
pub const DEFAULT_DURABLE_DIR: &str = "/var/lib/luwe/audio-supervisor";
pub const DEFAULT_CONFIG_PATH: &str = "/etc/luwe/audio-supervisor.json";
pub const DEFAULT_AUDIOD_USER: &str = "luwe-audiod";
pub const DEFAULT_AUDIOD_SOCKET: &str = "/run/luwe-audiod/control.sock";
pub const DEFAULT_ROLE_SOCKET: &str = "/run/luwe-audiod/role.sock";
pub const DEFAULT_PIPEWIRE_RUNTIME_DIR: &str = "/run/luwe-audio";
pub const DEFAULT_EXTERNAL_SUBSTITUTE_UNITS: [&str; 6] = [
    "pipewire.service",
    "pipewire.socket",
    "pipewire-pulse.service",
    "pipewire-pulse.socket",
    "wireplumber.service",
    "wireplumber.socket",
];

pub const DEFAULT_STOP_WINDOW_MS: u64 = 1000;
pub const DEFAULT_KILL_WINDOW_MS: u64 = 500;
pub const DEFAULT_QUARANTINE_WINDOW_MS: u64 = 500;
pub const DEFAULT_LAUNCH_WINDOW_MS: u64 = 3000;
pub const DEFAULT_TICK_INTERVAL_MS: u64 = 50;
pub const DEFAULT_MONITOR_INTERVAL_MS: u64 = 250;
pub const MAX_STOP_WINDOW_MS: u64 = 5_000;
pub const MAX_KILL_WINDOW_MS: u64 = 2_000;
/// C-R5 caps accounting and isolation at 500 ms. Declared stop and kill
/// windows may only shorten the quarantine deadline, never extend it.
pub const MAX_QUARANTINE_WINDOW_MS: u64 = 500;
/// Once closure has been proven within the C-R5 deadline, the full evidence
/// capture (including the all-process descriptor scan) may finish without
/// turning the completed stop into quarantine. This bounds that capture;
/// evidence that is still incomplete afterwards quarantines.
pub const STOP_EVIDENCE_CAPTURE_BUDGET_MS: u64 = 5_000;
pub const MAX_LAUNCH_WINDOW_MS: u64 = 30_000;
pub const MAX_TICK_INTERVAL_MS: u64 = 1000;
pub const MAX_MONITOR_INTERVAL_MS: u64 = 2_000;

pub fn unit_cgroup_path(unit: &str) -> String {
    format!("{AUDIO_SLICE_CGROUP_ROOT}/{unit}")
}

pub fn is_fixed_unit_cgroup(cgroup: &str, unit: &str) -> bool {
    cgroup == unit_cgroup_path(unit)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceConfirmationPolicy {
    #[serde(default)]
    pub require_authority_confirmation: bool,
    #[serde(default)]
    pub confirmation_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KillDispositionPolicy {
    #[serde(default)]
    pub disposition_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default = "default_stop_window_ms")]
    pub stop_window_ms: u64,
    #[serde(default = "default_kill_window_ms")]
    pub kill_window_ms: u64,
    #[serde(default = "default_quarantine_window_ms")]
    pub quarantine_window_ms: u64,
    #[serde(default = "default_launch_window_ms")]
    pub launch_window_ms: u64,
    #[serde(default = "default_tick_interval_ms")]
    pub tick_interval_ms: u64,
    #[serde(default = "default_monitor_interval_ms")]
    pub monitor_interval_ms: u64,
    #[serde(default = "default_managed_endpoints")]
    pub managed_endpoints: Vec<PathBuf>,
    #[serde(default)]
    pub external_substitute_units: Vec<String>,
    #[serde(default = "default_cold_start_journal_check")]
    pub cold_start_journal_check: bool,
    #[serde(default)]
    pub device_confirmation: DeviceConfirmationPolicy,
    #[serde(default)]
    pub kill_disposition: KillDispositionPolicy,
}

fn default_stop_window_ms() -> u64 {
    DEFAULT_STOP_WINDOW_MS
}

fn default_kill_window_ms() -> u64 {
    DEFAULT_KILL_WINDOW_MS
}

fn default_quarantine_window_ms() -> u64 {
    DEFAULT_QUARANTINE_WINDOW_MS
}

fn default_launch_window_ms() -> u64 {
    DEFAULT_LAUNCH_WINDOW_MS
}

fn default_tick_interval_ms() -> u64 {
    DEFAULT_TICK_INTERVAL_MS
}

fn default_monitor_interval_ms() -> u64 {
    DEFAULT_MONITOR_INTERVAL_MS
}

fn default_cold_start_journal_check() -> bool {
    true
}

fn default_external_substitute_units() -> Vec<String> {
    DEFAULT_EXTERNAL_SUBSTITUTE_UNITS
        .iter()
        .map(|unit| (*unit).to_string())
        .collect()
}

fn default_managed_endpoints() -> Vec<PathBuf> {
    vec![
        PathBuf::from(DEFAULT_AUDIOD_SOCKET),
        PathBuf::from(DEFAULT_ROLE_SOCKET),
        PathBuf::from(DEFAULT_PIPEWIRE_RUNTIME_DIR).join("pipewire-0"),
        PathBuf::from(DEFAULT_PIPEWIRE_RUNTIME_DIR).join("pipewire-0-manager"),
    ]
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            stop_window_ms: DEFAULT_STOP_WINDOW_MS,
            kill_window_ms: DEFAULT_KILL_WINDOW_MS,
            quarantine_window_ms: DEFAULT_QUARANTINE_WINDOW_MS,
            launch_window_ms: DEFAULT_LAUNCH_WINDOW_MS,
            tick_interval_ms: DEFAULT_TICK_INTERVAL_MS,
            monitor_interval_ms: DEFAULT_MONITOR_INTERVAL_MS,
            managed_endpoints: default_managed_endpoints(),
            external_substitute_units: default_external_substitute_units(),
            cold_start_journal_check: true,
            device_confirmation: DeviceConfirmationPolicy::default(),
            kill_disposition: KillDispositionPolicy::default(),
        }
    }
}

impl Policy {
    pub fn validate(&self) -> Result<(), String> {
        if self.stop_window_ms == 0 || self.stop_window_ms > MAX_STOP_WINDOW_MS {
            return Err(format!(
                "stop_window_ms must be within 1..={MAX_STOP_WINDOW_MS}"
            ));
        }
        if self.kill_window_ms == 0 || self.kill_window_ms > MAX_KILL_WINDOW_MS {
            return Err(format!(
                "kill_window_ms must be within 1..={MAX_KILL_WINDOW_MS}"
            ));
        }
        if self.quarantine_window_ms == 0 || self.quarantine_window_ms > MAX_QUARANTINE_WINDOW_MS {
            return Err(format!(
                "quarantine_window_ms must be within 1..={MAX_QUARANTINE_WINDOW_MS}"
            ));
        }
        if self.launch_window_ms == 0 || self.launch_window_ms > MAX_LAUNCH_WINDOW_MS {
            return Err(format!(
                "launch_window_ms must be within 1..={MAX_LAUNCH_WINDOW_MS}"
            ));
        }
        if self.tick_interval_ms == 0 || self.tick_interval_ms > MAX_TICK_INTERVAL_MS {
            return Err(format!(
                "tick_interval_ms must be within 1..={MAX_TICK_INTERVAL_MS}"
            ));
        }
        if self.monitor_interval_ms == 0 || self.monitor_interval_ms > MAX_MONITOR_INTERVAL_MS {
            return Err(format!(
                "monitor_interval_ms must be within 1..={MAX_MONITOR_INTERVAL_MS}"
            ));
        }
        if self
            .managed_endpoints
            .iter()
            .any(|path| !path.is_absolute() || path.as_os_str().is_empty())
        {
            return Err("managed_endpoints must be absolute paths".into());
        }
        if !self.cold_start_journal_check {
            return Err("cold_start_journal_check must stay enabled for managed cold start".into());
        }
        if self.external_substitute_units.is_empty() {
            return Err(
                "external_substitute_units must list the known legacy audio entry units".into(),
            );
        }
        for unit in &self.external_substitute_units {
            if unit.is_empty() || unit.contains('/') || FIXED_UNITS.contains(&unit.as_str()) {
                return Err(format!(
                    "external_substitute_units contains invalid fixed/candidate unit {unit:?}"
                ));
            }
        }
        if let Some(path) = &self.device_confirmation.confirmation_path {
            if !path.is_absolute() {
                return Err("device confirmation path must be absolute".into());
            }
        }
        if let Some(path) = &self.kill_disposition.disposition_path {
            if !path.is_absolute() {
                return Err("kill disposition path must be absolute".into());
            }
        }
        Ok(())
    }

    pub fn stop_window(&self) -> Duration {
        Duration::from_millis(self.stop_window_ms)
    }

    pub fn kill_window(&self) -> Duration {
        Duration::from_millis(self.kill_window_ms)
    }

    pub fn quarantine_window(&self) -> Duration {
        Duration::from_millis(self.quarantine_window_ms)
    }

    /// The independent C-R5 quarantine deadline. It never follows the sum of
    /// the declared stop and kill windows beyond the 500 ms cap, and the
    /// configured value or declared windows can only make it earlier.
    pub fn quarantine_deadline_window_ms(&self) -> u64 {
        self.quarantine_window_ms
            .min(MAX_QUARANTINE_WINDOW_MS)
            .min(self.stop_window_ms.saturating_add(self.kill_window_ms))
    }

    /// The C-R5 accounting window measured from the authoritative close time.
    /// The configured bound may only shorten the frozen 500 ms limit.
    pub fn c_r5_window_ms(&self) -> u64 {
        self.quarantine_window_ms.min(MAX_QUARANTINE_WINDOW_MS)
    }

    pub fn launch_window(&self) -> Duration {
        Duration::from_millis(self.launch_window_ms)
    }

    pub fn tick_interval(&self) -> Duration {
        Duration::from_millis(self.tick_interval_ms)
    }

    pub fn monitor_interval(&self) -> Duration {
        Duration::from_millis(self.monitor_interval_ms)
    }
}

#[derive(Debug, Clone)]
pub struct SupervisorConfig {
    pub root: PathBuf,
    pub durable_dir: PathBuf,
    pub socket_path: PathBuf,
    pub boot_id: String,
    pub supervisor_invocation: String,
    pub supervisor_pid: u32,
    pub supervisor_start_time: u64,
    pub audiod_uid: u32,
    pub audiod_gid: u32,
    pub policy: Policy,
    #[doc(hidden)]
    pub epoch_write_failure: Option<Arc<AtomicBool>>,
}

impl SupervisorConfig {
    pub fn production() -> Result<Self, String> {
        let boot_id = crate::kernel::read_kernel_boot_id(Path::new("/"))?;
        let supervisor_invocation = std::env::var("INVOCATION_ID")
            .map_err(|_| "INVOCATION_ID is required for the managed supervisor".to_string())?;
        let supervisor_invocation = supervisor_invocation.trim().to_ascii_lowercase();
        if !crate::protocol::valid_opaque_id(&supervisor_invocation) {
            return Err("INVOCATION_ID must be 32 lowercase hexadecimal characters".to_string());
        }
        let (audiod_uid, audiod_gid) = lookup_user(DEFAULT_AUDIOD_USER)?;
        let supervisor_pid = std::process::id();
        let supervisor_start_time =
            crate::kernel::read_process_start_time(Path::new("/"), supervisor_pid)
                .ok_or_else(|| "supervisor process start time is unavailable".to_string())?;
        let policy = load_policy(Path::new(DEFAULT_CONFIG_PATH))?;
        let config = Self {
            root: PathBuf::from(DEFAULT_ROOT),
            durable_dir: PathBuf::from(DEFAULT_DURABLE_DIR),
            socket_path: PathBuf::from(DEFAULT_SOCKET_PATH),
            boot_id,
            supervisor_invocation,
            supervisor_pid,
            supervisor_start_time,
            audiod_uid,
            audiod_gid,
            policy,
            epoch_write_failure: None,
        };
        config.validate()?;
        Ok(config)
    }

    pub fn for_test(
        root: PathBuf,
        boot_id: String,
        supervisor_invocation: String,
        supervisor_pid: u32,
        supervisor_start_time: u64,
    ) -> Self {
        let socket_path = root.join("control.sock");
        let durable_dir = root.join("durable");
        let policy = Policy {
            managed_endpoints: vec![
                root.join("control.sock"),
                root.join("role.sock"),
                root.join("pipewire-0"),
            ],
            ..Policy::default()
        };
        // SAFETY: geteuid/getegid have no preconditions and read only process credentials.
        let (audiod_uid, audiod_gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        Self {
            root,
            durable_dir,
            socket_path,
            boot_id,
            supervisor_invocation,
            supervisor_pid,
            supervisor_start_time,
            audiod_uid,
            audiod_gid,
            policy,
            epoch_write_failure: None,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if !crate::protocol::valid_opaque_id(&self.boot_id) {
            return Err("boot id must be 32 lowercase hexadecimal characters".into());
        }
        if !crate::protocol::valid_opaque_id(&self.supervisor_invocation) {
            return Err("supervisor invocation must be 32 lowercase hexadecimal characters".into());
        }
        if !self.root.is_absolute() || !self.socket_path.is_absolute() {
            return Err("supervisor root and socket path must be absolute".into());
        }
        if !self.socket_path.starts_with(&self.root) {
            return Err("supervisor socket must live under the protected runtime root".into());
        }
        self.policy.validate()
    }

    pub fn evidence_dir(&self) -> PathBuf {
        self.root.join("evidence")
    }

    pub fn launch_dir(&self) -> PathBuf {
        self.root.join("launch")
    }

    pub fn launch_file(&self) -> PathBuf {
        self.launch_dir().join("current.json")
    }

    pub fn env_file(&self) -> PathBuf {
        self.root.join("current-group.env")
    }
}

fn load_policy(path: &Path) -> Result<Policy, String> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Policy::default()),
        Err(error) => return Err(format!("cannot inspect {}: {error}", path.display())),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(format!(
            "{} must be a regular root-owned policy file",
            path.display()
        ));
    }
    if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(format!(
            "{} must be owned by root and not group/world writable",
            path.display()
        ));
    }
    let raw = fs::read_to_string(path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let policy: Policy = serde_json::from_str(&raw)
        .map_err(|error| format!("invalid policy in {}: {error}", path.display()))?;
    policy.validate()?;
    Ok(policy)
}

fn lookup_user(name: &str) -> Result<(u32, u32), String> {
    let c_name = CString::new(name).map_err(|_| "audiod user name contains NUL".to_string())?;
    // SAFETY: getpwnam returns a pointer into libc-owned storage; we copy the
    // two scalar fields immediately and never retain the pointer.
    let entry = unsafe { libc::getpwnam(c_name.as_ptr()) };
    if entry.is_null() {
        return Err(format!("service account {name} does not exist"));
    }
    // SAFETY: entry is non-null and points to a valid passwd record.
    let uid = unsafe { (*entry).pw_uid };
    // SAFETY: same record; pw_gid is a scalar field.
    let gid = unsafe { (*entry).pw_gid };
    Ok((uid, gid))
}
