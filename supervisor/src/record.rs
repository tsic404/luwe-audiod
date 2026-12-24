use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::FIXED_UNITS;

pub const RECORD_VERSION: u32 = 1;
pub const MAX_REQUEST_AUDIT: usize = 256;
pub const STATE_DIR_MODE: u32 = 0o700;
pub const STATE_FILE_MODE: u32 = 0o600;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SupervisorRecord {
    pub version: u32,
    pub boot: String,
    pub supervisor: String,
    pub sequence: u64,
    pub current_group: Option<String>,
    pub previous_group: Option<String>,
    pub cold_start: bool,
    pub phase: String,
    pub groups: Vec<GroupRecord>,
    pub requests: Vec<RequestAudit>,
    pub record_lost: bool,
    #[serde(default)]
    pub quarantine_reasons: Vec<String>,
    #[serde(default)]
    pub last_evidence: Option<EvidenceRefs>,
    pub updated_at_ns: u64,
}

impl SupervisorRecord {
    pub fn new(boot: &str, supervisor: &str, now_ns: u64) -> Self {
        Self {
            version: RECORD_VERSION,
            boot: boot.to_string(),
            supervisor: supervisor.to_string(),
            sequence: 0,
            current_group: None,
            previous_group: None,
            cold_start: false,
            phase: "reconciling".into(),
            groups: Vec::new(),
            requests: Vec::new(),
            record_lost: false,
            quarantine_reasons: Vec::new(),
            last_evidence: None,
            updated_at_ns: now_ns,
        }
    }

    pub fn last_group(&self) -> Option<&GroupRecord> {
        self.groups.last()
    }

    pub fn last_group_mut(&mut self) -> Option<&mut GroupRecord> {
        self.groups.last_mut()
    }

    pub fn group(&self, group: &str) -> Option<&GroupRecord> {
        self.groups.iter().find(|entry| entry.group == group)
    }

    pub fn group_mut(&mut self, group: &str) -> Option<&mut GroupRecord> {
        self.groups.iter_mut().find(|entry| entry.group == group)
    }

    pub fn record_request(&mut self, audit: RequestAudit) {
        self.requests.push(audit);
        if self.requests.len() > MAX_REQUEST_AUDIT {
            let excess = self.requests.len() - MAX_REQUEST_AUDIT;
            self.requests.drain(0..excess);
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GroupRecord {
    pub group: String,
    pub supervisor: String,
    pub created_at_ns: u64,
    pub previous_group: Option<String>,
    pub phase: String,
    pub members: Vec<MemberRecord>,
    pub granted_devices: Vec<DeviceRecord>,
    pub channels: Vec<ChannelRecord>,
    pub in_flight_jobs: Vec<crate::systemd::JobEntry>,
    pub admission: Option<AdmissionRecord>,
    pub stop: Option<StopRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery: Option<RecoveryRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kill_disposition: Option<KillDispositionRecord>,
    pub last_evidence: Option<EvidenceRefs>,
    pub notes: Vec<String>,
    pub updated_at_ns: u64,
}

impl GroupRecord {
    pub fn new(group: &str, supervisor: &str, previous_group: Option<&str>, now_ns: u64) -> Self {
        Self {
            group: group.to_string(),
            supervisor: supervisor.to_string(),
            created_at_ns: now_ns,
            previous_group: previous_group.map(str::to_string),
            phase: "starting".into(),
            members: FIXED_UNITS
                .iter()
                .map(|unit| MemberRecord::new(unit))
                .collect(),
            granted_devices: Vec::new(),
            channels: Vec::new(),
            in_flight_jobs: Vec::new(),
            admission: None,
            stop: None,
            recovery: None,
            kill_disposition: None,
            last_evidence: None,
            notes: Vec::new(),
            updated_at_ns: now_ns,
        }
    }

    pub fn member(&self, unit: &str) -> Option<&MemberRecord> {
        self.members.iter().find(|entry| entry.unit == unit)
    }

    pub fn member_mut(&mut self, unit: &str) -> Option<&mut MemberRecord> {
        self.members.iter_mut().find(|entry| entry.unit == unit)
    }

    pub fn add_device(&mut self, device: DeviceRecord) -> bool {
        if self
            .granted_devices
            .iter()
            .any(|item| item.node == device.node && item.direction == device.direction)
        {
            return false;
        }
        self.granted_devices.push(device);
        true
    }

    pub fn add_channel(&mut self, channel: ChannelRecord) -> bool {
        if self.channels.iter().any(|item| {
            item.kind == channel.kind && item.path == channel.path && item.inode == channel.inode
        }) {
            return false;
        }
        self.channels.push(channel);
        true
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemberRecord {
    pub unit: String,
    pub started: bool,
    pub invocation: Option<String>,
    pub main_pid: u32,
    pub main_start_time: u64,
    pub cgroup: Option<String>,
    pub exec_main_start_monotonic: u64,
    pub captured_at_ns: u64,
}

impl MemberRecord {
    pub fn new(unit: &str) -> Self {
        Self {
            unit: unit.to_string(),
            started: false,
            invocation: None,
            main_pid: 0,
            main_start_time: 0,
            cgroup: None,
            exec_main_start_monotonic: 0,
            captured_at_ns: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceRecord {
    pub node: String,
    pub card: u32,
    pub pcm: u32,
    pub sub: u32,
    pub direction: String,
    pub aliases: Vec<String>,
    pub first_seen_ns: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChannelRecord {
    pub kind: String,
    pub path: Option<String>,
    pub inode: Option<u64>,
    pub first_seen_ns: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StopRecord {
    pub request_id: String,
    pub reason: String,
    pub caller_pid: u32,
    pub caller_uid: u32,
    pub caller_start_time: u64,
    pub accepted_at_ns: u64,
    pub status: String,
    pub stage: String,
    pub stop_window_ms: u64,
    pub kill_window_ms: u64,
    pub supervisor: String,
    pub result_reasons: Vec<String>,
    #[serde(default)]
    pub kill_round: u32,
    #[serde(default)]
    pub timing: StopTimingRecord,
    #[serde(default)]
    pub kill_attempts: Vec<KillAttemptRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CloseTimingRecord {
    pub issued_at_ns: u64,
    pub deadline_ns: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StopTimingRecord {
    pub first_registered_at_ns: u64,
    pub stop_deadline_ns: u64,
    pub deployment_window_end_ns: u64,
    pub close_issued_at_ns: Option<u64>,
    pub close_source: String,
    #[serde(default)]
    pub first_close_proven: bool,
    pub reported_close_timing: Option<CloseTimingRecord>,
    pub close_timing_status: String,
    #[serde(default)]
    pub c_r5_deadline_ns: Option<u64>,
    pub effective_kill_deadline_ns: Option<u64>,
    #[serde(default)]
    pub accounting_deadline_ns: u64,
}

impl Default for StopTimingRecord {
    fn default() -> Self {
        Self {
            first_registered_at_ns: 0,
            stop_deadline_ns: 0,
            deployment_window_end_ns: 0,
            close_issued_at_ns: None,
            close_source: "missing".into(),
            first_close_proven: false,
            reported_close_timing: None,
            close_timing_status: "missing".into(),
            c_r5_deadline_ns: None,
            effective_kill_deadline_ns: None,
            accounting_deadline_ns: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KillAttemptRecord {
    #[serde(default)]
    pub attempt_id: String,
    pub request_id: String,
    pub unit: String,
    pub invocation_id: Option<String>,
    pub signal: String,
    pub effective_kill_deadline_ns: Option<u64>,
    pub outcome: crate::systemd::KillOutcome,
    pub reason: Option<String>,
    #[serde(default)]
    pub send_stage: String,
    #[serde(default)]
    pub write_started_at_ns: Option<u64>,
    #[serde(default)]
    pub write_completed_at_ns: Option<u64>,
    #[serde(default)]
    pub bytes_written: usize,
    #[serde(default)]
    pub reply_observed_at_ns: Option<u64>,
    #[serde(default)]
    pub validation_completed_at_ns: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoveryRecord {
    pub supervisor: String,
    pub started_at_ns: u64,
    pub status: String,
    pub stage: String,
    pub reasons: Vec<String>,
    pub evidence: Option<EvidenceRefs>,
    pub updated_at_ns: u64,
    #[serde(default)]
    pub kill_round: u32,
    #[serde(default)]
    pub timing: Option<StopTimingRecord>,
    #[serde(default)]
    pub kill_attempts: Vec<KillAttemptRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KillDispositionRecord {
    pub source: String,
    pub boot: String,
    pub group: String,
    pub observed_at_ns: u64,
    pub all_requests_disposed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdmissionRecord {
    pub request_id: String,
    pub verified_at_ns: u64,
    pub supervisor: String,
    pub evidence: EvidenceRefs,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvidenceRefs {
    pub previous_group: Option<String>,
    pub members: String,
    pub devices: String,
    pub connections: String,
    pub observed_at_ns: u64,
}

impl EvidenceRefs {
    pub fn to_wire(&self) -> crate::protocol::EvidenceWire {
        crate::protocol::EvidenceWire {
            previous_group: self.previous_group.clone(),
            members: self.members.clone(),
            devices: self.devices.clone(),
            connections: self.connections.clone(),
            observed_at_ns: self.observed_at_ns,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RequestAudit {
    pub request_id: String,
    pub op: String,
    pub boot: String,
    pub supervisor: String,
    pub caller_pid: u32,
    pub caller_uid: u32,
    pub caller_start_time: u64,
    pub group: String,
    pub received_at_ns: u64,
    pub outcome: String,
    pub detail: Option<String>,
}

#[derive(Debug)]
pub struct LoadedRecord {
    pub record: SupervisorRecord,
    pub existed: bool,
    pub corrupt: bool,
    pub other_boot: bool,
}

#[derive(Debug, Clone)]
pub struct RecordStore {
    dir: PathBuf,
    boot: String,
}

impl RecordStore {
    pub fn new(dir: PathBuf, boot: &str) -> Self {
        Self {
            dir,
            boot: boot.to_string(),
        }
    }

    pub fn path(&self) -> PathBuf {
        self.dir.join("deployment.json")
    }

    pub fn load(&self, supervisor: &str, now_ns: u64) -> Result<LoadedRecord, String> {
        let path = self.path();
        let raw = match fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(LoadedRecord {
                    record: SupervisorRecord::new(&self.boot, supervisor, now_ns),
                    existed: false,
                    corrupt: false,
                    other_boot: false,
                });
            }
            Err(error) => {
                return Err(format!("cannot read {}: {error}", path.display()));
            }
        };
        let record: SupervisorRecord = match serde_json::from_str(&raw) {
            Ok(record) => record,
            Err(_) => {
                let quarantine = self.dir.join(format!("deployment.corrupt.{now_ns}.json"));
                let _ = fs::rename(&path, quarantine);
                return Ok(LoadedRecord {
                    record: SupervisorRecord::new(&self.boot, supervisor, now_ns),
                    existed: true,
                    corrupt: true,
                    other_boot: false,
                });
            }
        };
        if record.version != RECORD_VERSION || record.boot != self.boot {
            let stale = self
                .dir
                .join(format!("deployment.old-boot.{}.json", record.boot));
            let _ = fs::rename(&path, stale);
            return Ok(LoadedRecord {
                record: SupervisorRecord::new(&self.boot, supervisor, now_ns),
                existed: true,
                corrupt: false,
                other_boot: true,
            });
        }
        Ok(LoadedRecord {
            record,
            existed: true,
            corrupt: false,
            other_boot: false,
        })
    }

    pub fn save(&self, record: &SupervisorRecord) -> Result<(), String> {
        ensure_private_dir(&self.dir)?;
        write_private_atomic(
            &self.path(),
            &serde_json::to_vec_pretty(record)
                .map_err(|error| format!("cannot serialize deployment record: {error}"))?,
        )
    }
}

pub fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|error| format!("cannot create {}: {error}", dir.display()))?;
    fs::set_permissions(dir, fs::Permissions::from_mode(STATE_DIR_MODE))
        .map_err(|error| format!("cannot protect {}: {error}", dir.display()))
}

pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
    let tmp = parent.join(format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("state"),
        std::process::id()
    ));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(STATE_FILE_MODE)
        .open(&tmp)
        .map_err(|error| format!("cannot create {}: {error}", tmp.display()))?;
    file.write_all(bytes)
        .map_err(|error| format!("cannot write {}: {error}", tmp.display()))?;
    file.sync_all()
        .map_err(|error| format!("cannot sync {}: {error}", tmp.display()))?;
    drop(file);
    fs::set_permissions(&tmp, fs::Permissions::from_mode(STATE_FILE_MODE))
        .map_err(|error| format!("cannot protect {}: {error}", tmp.display()))?;
    fs::rename(&tmp, path)
        .map_err(|error| format!("cannot replace {}: {error}", path.display()))?;
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DurableLaunchMarker {
    Absent,
    Recorded(String),
    Unreadable(String),
}

pub fn read_durable_last_launch_boot(durable_dir: &Path) -> DurableLaunchMarker {
    let path = durable_dir.join("last-launch-boot");
    let raw = match fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return DurableLaunchMarker::Absent;
        }
        Err(error) => {
            return DurableLaunchMarker::Unreadable(format!(
                "cannot read {}: {error}",
                path.display()
            ));
        }
    };
    let value = raw.trim().to_ascii_lowercase();
    if crate::protocol::valid_opaque_id(&value) {
        DurableLaunchMarker::Recorded(value)
    } else {
        DurableLaunchMarker::Unreadable(format!(
            "{} does not contain a 32-character lowercase hex boot id",
            path.display()
        ))
    }
}

pub fn write_durable_last_launch_boot(durable_dir: &Path, boot: &str) -> Result<(), String> {
    ensure_private_dir(durable_dir)?;
    write_private_atomic(
        &durable_dir.join("last-launch-boot"),
        format!("{boot}\n").as_bytes(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "luwe-audio-supervisor-record-{label}-{}-{stamp}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn saves_and_loads_boot_scoped_record_with_private_permissions() {
        let root = temp_dir("roundtrip");
        let boot = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let store = RecordStore::new(root.join("state"), boot);
        let mut record = SupervisorRecord::new(boot, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 10);
        record.groups.push(GroupRecord::new(
            "cccccccccccccccccccccccccccccccc",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            None,
            10,
        ));
        store.save(&record).expect("save");
        let loaded = store.load("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 20).unwrap();
        assert!(loaded.existed);
        assert!(!loaded.corrupt);
        assert_eq!(loaded.record.groups.len(), 1);
        let metadata = fs::metadata(store.path()).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn corrupt_or_foreign_boot_record_is_not_trusted() {
        let root = temp_dir("corrupt");
        let boot = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let store = RecordStore::new(root.join("state"), boot);
        ensure_private_dir(&root.join("state")).unwrap();
        fs::write(store.path(), b"{not-json").unwrap();
        let loaded = store.load("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 20).unwrap();
        assert!(loaded.corrupt);
        assert!(loaded.record.groups.is_empty());
        assert!(fs::read_dir(root.join("state"))
            .unwrap()
            .filter_map(Result::ok)
            .any(|entry| entry.file_name().to_string_lossy().contains("corrupt")));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn group_device_and_channel_snapshots_deduplicate() {
        let mut group = GroupRecord::new(
            "cccccccccccccccccccccccccccccccc",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            None,
            10,
        );
        let device = DeviceRecord {
            node: "/dev/snd/pcmC0D0p".into(),
            card: 0,
            pcm: 0,
            sub: 0,
            direction: "playback".into(),
            aliases: vec![],
            first_seen_ns: 1,
        };
        assert!(group.add_device(device.clone()));
        assert!(!group.add_device(device));
        let channel = ChannelRecord {
            kind: "listener".into(),
            path: Some("/run/luwe-audiod/control.sock".into()),
            inode: Some(42),
            first_seen_ns: 1,
        };
        assert!(group.add_channel(channel.clone()));
        assert!(!group.add_channel(channel));
    }

    #[test]
    fn durable_last_launch_marker_roundtrips() {
        let root = temp_dir("durable");
        let boot = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assert_eq!(
            read_durable_last_launch_boot(&root),
            DurableLaunchMarker::Absent
        );
        write_durable_last_launch_boot(&root, boot).unwrap();
        assert_eq!(
            read_durable_last_launch_boot(&root),
            DurableLaunchMarker::Recorded(boot.to_string())
        );
        fs::write(root.join("last-launch-boot"), b"not-a-boot\n").unwrap();
        assert!(matches!(
            read_durable_last_launch_boot(&root),
            DurableLaunchMarker::Unreadable(_)
        ));
        let _ = fs::remove_dir_all(&root);
    }
}
