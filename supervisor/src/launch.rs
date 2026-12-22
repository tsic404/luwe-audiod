//! Candidate generation launch artifacts: the per-generation environment file
//! consumed by the three member units and the maintainer-readable launch
//! record. Everything lives under the protected runtime root.

use std::fs;
use std::io::Read;

use serde::Serialize;

use crate::config::{SupervisorConfig, DEFAULT_PIPEWIRE_RUNTIME_DIR, GROUP_TARGET_UNIT};
use crate::protocol::valid_opaque_id;
use crate::record::write_private_atomic;

pub fn random_hex_16() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    let mut file = fs::File::open("/dev/urandom")
        .map_err(|error| format!("cannot open /dev/urandom: {error}"))?;
    file.read_exact(&mut bytes)
        .map_err(|error| format!("cannot read /dev/urandom: {error}"))?;
    let mut value = String::with_capacity(32);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut value, "{byte:02x}");
    }
    if !valid_opaque_id(&value) {
        return Err("generated group identifier is malformed".into());
    }
    Ok(value)
}

pub fn write_launch_env(config: &SupervisorConfig, group: &str) -> Result<(), String> {
    let mut content = String::new();
    content.push_str(&format!("LUWE_AUDIOD_SUPERVISOR_GROUP={group}\n"));
    content.push_str(&format!(
        "LUWE_AUDIOD_SUPERVISOR_SOCKET={}\n",
        config.socket_path.display()
    ));
    // SAFETY: geteuid has no preconditions and reads only process credentials.
    let supervisor_uid = unsafe { libc::geteuid() };
    content.push_str(&format!("LUWE_AUDIOD_SUPERVISOR_UID={supervisor_uid}\n"));
    content.push_str(&format!(
        "LUWE_AUDIOD_SUPERVISOR_INVOCATION={}\n",
        config.supervisor_invocation
    ));
    content.push_str(&format!(
        "LUWE_AUDIOD_PIPEWIRE_RUNTIME_DIR={DEFAULT_PIPEWIRE_RUNTIME_DIR}\n"
    ));
    content.push_str(&format!(
        "PIPEWIRE_RUNTIME_DIR={DEFAULT_PIPEWIRE_RUNTIME_DIR}\n"
    ));
    content.push_str(&format!("XDG_RUNTIME_DIR={DEFAULT_PIPEWIRE_RUNTIME_DIR}\n"));
    write_private_atomic(&config.env_file(), content.as_bytes())
}

pub fn remove_launch_env(config: &SupervisorConfig) -> Result<(), String> {
    match fs::remove_file(config.env_file()) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "cannot remove {}: {error}",
            config.env_file().display()
        )),
    }
}

#[derive(Debug, Serialize)]
pub struct LaunchRecord<'a> {
    pub boot: &'a str,
    pub supervisor: &'a str,
    pub group: &'a str,
    pub previous_group: Option<&'a str>,
    pub cold_start: bool,
    pub started_at_ns: u64,
    pub start_unit: &'a str,
    pub units: &'a [&'a str],
    pub stop_window_ms: u64,
    pub kill_window_ms: u64,
    pub socket_path: String,
}

pub fn write_launch_record(
    config: &SupervisorConfig,
    record: &LaunchRecord<'_>,
) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(record)
        .map_err(|error| format!("cannot serialize launch record: {error}"))?;
    write_private_atomic(&config.launch_file(), &bytes)
}

pub fn group_target_unit() -> &'static str {
    GROUP_TARGET_UNIT
}
