//! Stable evidence locations and human-readable diagnostics for authorized
//! maintainers. Evidence files are private to the protected system deployment
//! (root-owned, mode 0600) and are referenced by absolute path from
//! `ReadAdmission.evidence`.

use std::path::PathBuf;

use crate::config::SupervisorConfig;
use crate::record::{EvidenceRefs, SupervisorRecord};

pub const EVIDENCE_MEMBERS: &str = "members.json";
pub const EVIDENCE_DEVICES: &str = "devices.json";
pub const EVIDENCE_CONNECTIONS: &str = "connections.json";

pub fn evidence_directory(
    config: &SupervisorConfig,
    previous_group: Option<&str>,
    candidate_group: &str,
) -> PathBuf {
    config
        .evidence_dir()
        .join(previous_group.unwrap_or("cold"))
        .join(candidate_group)
}

pub fn evidence_reference_paths(
    config: &SupervisorConfig,
    previous_group: Option<&str>,
    candidate_group: &str,
) -> (PathBuf, PathBuf, PathBuf) {
    let directory = evidence_directory(config, previous_group, candidate_group);
    (
        directory.join(EVIDENCE_MEMBERS),
        directory.join(EVIDENCE_DEVICES),
        directory.join(EVIDENCE_CONNECTIONS),
    )
}

pub fn reference_string(path: &std::path::Path) -> String {
    path.to_string_lossy().into_owned()
}

pub fn evidence_refs(
    config: &SupervisorConfig,
    previous_group: Option<&str>,
    candidate_group: &str,
    observed_at_ns: u64,
) -> EvidenceRefs {
    let (members, devices, connections) =
        evidence_reference_paths(config, previous_group, candidate_group);
    EvidenceRefs {
        previous_group: previous_group.map(str::to_string),
        members: reference_string(&members),
        devices: reference_string(&devices),
        connections: reference_string(&connections),
        observed_at_ns,
    }
}

pub fn record_status(record: &SupervisorRecord) -> serde_json::Value {
    serde_json::json!({
        "boot": record.boot,
        "supervisor": record.supervisor,
        "phase": record.phase,
        "current_group": record.current_group,
        "previous_group": record.previous_group,
        "cold_start": record.cold_start,
        "record_lost": record.record_lost,
        "quarantine_reasons": record.quarantine_reasons,
        "last_evidence": record.last_evidence,
        "updated_at_ns": record.updated_at_ns,
    })
}
