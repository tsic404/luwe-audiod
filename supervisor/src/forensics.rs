//! Fresh, independent evidence for the three admission categories.
//!
//! Nothing here trusts a previous graph snapshot or audiod self-report: every
//! observation is read from systemd, the kernel cgroup/procfs interfaces, the
//! ALSA substream status files or a deployment-owned confirmation file at the
//! moment a candidate group is about to be started.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::config::{
    is_fixed_unit_cgroup, unit_cgroup_path, Policy, SupervisorConfig, FIXED_UNITS,
};
use crate::diagnostics;
use crate::kernel::{AlsaSubstream, FdEntry, KernelView, UnixSocket};
use crate::record::{ensure_private_dir, write_private_atomic, EvidenceRefs, GroupRecord};
use crate::systemd::{JobEntry, SystemdManager, UnitState};
use crate::systemd::{
    COLD_START_JOURNAL_BATCH_TIMEOUT, COLD_START_JOURNAL_BUDGET, COLD_START_JOURNAL_PROBE_TIMEOUT,
    STOP_JOURNAL_PROBE_TIMEOUT,
};

pub const EVIDENCE_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceEnvelope<T> {
    pub version: u32,
    pub category: String,
    pub boot: String,
    pub previous_group: Option<String>,
    pub candidate_group: Option<String>,
    pub source: Vec<String>,
    pub covered: Vec<String>,
    pub complete: bool,
    pub reasons: Vec<String>,
    pub observed_at_ns: u64,
    pub observations: Vec<T>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemberEvidence {
    pub unit: String,
    pub recorded_started: bool,
    pub recorded_invocation: Option<String>,
    pub recorded_cgroup: Option<String>,
    pub active_state: String,
    pub sub_state: String,
    pub result: String,
    pub n_restarts: u32,
    pub current_invocation: Option<String>,
    pub last_invocation: Option<String>,
    pub main_pid: u32,
    pub exec_main_start_monotonic: u64,
    pub terminated: bool,
    pub never_started: bool,
    pub started_this_boot: bool,
    pub cgroup_path: Option<String>,
    pub cgroup_populated: Option<u64>,
    pub cgroup_procs: Vec<u32>,
    pub jobs: Vec<JobEntry>,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FdHolder {
    pub pid: u32,
    pub target: String,
    pub cgroup: Option<String>,
    pub start_time: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorityConfirmation {
    pub source: String,
    pub boot: String,
    pub previous_group: Option<String>,
    pub all_handles_closed: bool,
    pub copies_reclaimed: bool,
    pub close_stops_immediately: bool,
    pub observed_at_ns: u64,
}

/// Process attributes read once with the descriptor table, so evidence
/// builders never re-read process metadata for each matching holder.
#[derive(Debug, Clone)]
pub struct PidObservation {
    pub cgroup: Option<String>,
    pub start_time: Option<u64>,
}

/// Device-authority confirmation read once as part of the bounded closure
/// snapshot; writing evidence only serializes this already-judged fact.
#[derive(Debug, Clone)]
pub struct ConfirmationObservation {
    pub confirmation: Option<AuthorityConfirmation>,
    pub reason: Option<String>,
    pub covered: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceEvidence {
    pub node: String,
    pub aliases: Vec<String>,
    pub card: u32,
    pub pcm: u32,
    pub sub: u32,
    pub direction: String,
    pub recorded: bool,
    pub present: bool,
    pub state: Option<String>,
    pub owner_pid: Option<u32>,
    pub closed: Option<bool>,
    pub open_fd_holders: Vec<FdHolder>,
    pub authority_confirmation: Option<AuthorityConfirmation>,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelEvidence {
    pub kind: String,
    pub path: Option<String>,
    pub inode: Option<u64>,
    pub socket_present: bool,
    pub listening: bool,
    pub fd_holders: Vec<FdHolder>,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointEvidence {
    pub kind: String,
    pub path: String,
    pub sockets: Vec<UnixSocket>,
    pub reasons: Vec<String>,
}

pub type CgroupObservation = (Result<Option<u64>, String>, Result<Vec<u32>, String>);

#[derive(Debug, Clone)]
pub struct SystemSnapshot {
    pub boot: String,
    pub captured_at_ns: u64,
    pub units: BTreeMap<String, Result<UnitState, String>>,
    pub jobs: Result<Vec<JobEntry>, String>,
    pub started_this_boot: BTreeMap<String, Result<bool, String>>,
    pub journal_activity: BTreeMap<String, Result<bool, String>>,
    pub cold_start_journal_unattributed: bool,
    pub last_invocations: BTreeMap<String, Option<String>>,
    pub cgroups: BTreeMap<String, CgroupObservation>,
    pub alsa: Result<Vec<AlsaSubstream>, String>,
    pub alsa_owner_cgroups: BTreeMap<u32, Option<String>>,
    pub unix_sockets: Result<Vec<UnixSocket>, String>,
    pub pid_fds: BTreeMap<u32, Result<Vec<FdEntry>, String>>,
    pub pid_meta: BTreeMap<u32, PidObservation>,
    pub pid_fds_scanned: bool,
    pub confirmation: Option<ConfirmationObservation>,
}

impl SystemSnapshot {
    pub fn capture(
        config: &SupervisorConfig,
        kernel: &dyn KernelView,
        systemd: &dyn SystemdManager,
        recorded_cgroups: &[String],
    ) -> Result<Self, String> {
        let mut snapshot =
            Self::capture_state(config, kernel, systemd, recorded_cgroups, true, None)?;
        snapshot.complete_closure(config, kernel, systemd, true, None)?;
        Ok(snapshot)
    }

    /// Reads the manager and cgroup state that drives stop issuance and
    /// member verification. Closure-only facts (ALSA, unix sockets,
    /// descriptor holders and journal history for unstarted members) are
    /// added by `complete_closure` on the deciding tick, so a single set of
    /// manager reads serves both the stop decision and its evidence.
    fn capture_state(
        config: &SupervisorConfig,
        kernel: &dyn KernelView,
        systemd: &dyn SystemdManager,
        recorded_cgroups: &[String],
        cold_start: bool,
        prefetched_units: Option<&BTreeMap<String, Result<UnitState, String>>>,
    ) -> Result<Self, String> {
        let boot = kernel.boot_id()?;
        if boot != config.boot_id {
            return Err(format!(
                "kernel boot id {boot} does not match supervisor boot {}",
                config.boot_id
            ));
        }
        let mut unit_names: Vec<String> = FIXED_UNITS.iter().map(|unit| unit.to_string()).collect();
        if cold_start {
            for unit in &config.policy.external_substitute_units {
                if !unit_names.contains(unit) {
                    unit_names.push(unit.clone());
                }
            }
        }
        let mut units = BTreeMap::new();
        let mut started_this_boot = BTreeMap::new();
        let mut last_invocations = BTreeMap::new();
        let mut cgroup_paths: BTreeSet<String> = recorded_cgroups.iter().cloned().collect();
        for unit in FIXED_UNITS {
            cgroup_paths.insert(unit_cgroup_path(unit));
        }
        let shown_units = match prefetched_units {
            Some(units) => units.clone(),
            None => systemd.show_units(&unit_names),
        };
        for unit in &unit_names {
            let shown = shown_units
                .get(unit)
                .cloned()
                .unwrap_or_else(|| Err(format!("systemd state was not captured for {unit}")));
            if let Ok(state) = &shown {
                if !state.control_group.is_empty() {
                    cgroup_paths.insert(state.control_group.clone());
                }
            }
            let last_invocation = systemd.last_invocation_id(unit);
            let started = if last_invocation.is_some() {
                Ok(true)
            } else {
                match &shown {
                    Ok(state) => Ok(state.was_started_this_boot()),
                    Err(error) => Err(error.clone()),
                }
            };
            units.insert(unit.clone(), shown);
            started_this_boot.insert(unit.clone(), started);
            last_invocations.insert(unit.clone(), last_invocation);
        }
        let jobs = systemd.list_jobs();
        let mut cgroups = BTreeMap::new();
        for path in cgroup_paths {
            let populated = kernel.cgroup_populated(&path);
            let procs = kernel.cgroup_procs(&path);
            cgroups.insert(path, (populated, procs));
        }
        Ok(Self {
            boot,
            captured_at_ns: kernel.monotonic_now_ns(),
            units,
            jobs,
            started_this_boot,
            journal_activity: BTreeMap::new(),
            cold_start_journal_unattributed: false,
            last_invocations,
            cgroups,
            alsa: Ok(Vec::new()),
            alsa_owner_cgroups: BTreeMap::new(),
            unix_sockets: Ok(Vec::new()),
            pid_fds: BTreeMap::new(),
            pid_meta: BTreeMap::new(),
            pid_fds_scanned: false,
            confirmation: None,
        })
    }

    /// Adds the closure-only facts to an existing state snapshot without
    /// repeating any manager or cgroup read. Every decision-bearing fact is
    /// captured here within the caller's deadline; only evidence
    /// serialization runs afterwards.
    fn complete_closure(
        &mut self,
        config: &SupervisorConfig,
        kernel: &dyn KernelView,
        systemd: &dyn SystemdManager,
        cold_start: bool,
        previous: Option<&GroupRecord>,
    ) -> Result<(), String> {
        if config.policy.cold_start_journal_check {
            let journal_units: Vec<String> = if cold_start {
                self.units.keys().cloned().collect()
            } else {
                self.units
                    .keys()
                    .filter(|unit| !matches!(self.started_this_boot.get(*unit), Some(Ok(true))))
                    .cloned()
                    .collect()
            };
            if cold_start {
                self.probe_cold_start_journal(systemd, &journal_units);
            } else {
                for unit in journal_units {
                    let probe =
                        systemd.unit_has_journal_activity_within(&unit, STOP_JOURNAL_PROBE_TIMEOUT);
                    self.journal_activity.insert(unit, probe);
                }
            }
        }
        self.alsa = kernel.alsa_substreams();
        self.alsa_owner_cgroups = match &self.alsa {
            Ok(substreams) => substreams
                .iter()
                .filter_map(|substream| {
                    substream
                        .owner_pid
                        .map(|pid| (pid, kernel.process_cgroup(pid)))
                })
                .collect(),
            Err(_) => BTreeMap::new(),
        };
        self.unix_sockets = kernel.unix_sockets();
        let scan = capture_pid_fds(kernel)?;
        self.pid_fds = scan.fds;
        self.pid_meta = scan.meta;
        self.pid_fds_scanned = true;
        self.confirmation = previous.map(|group| capture_confirmation(config, group));
        self.captured_at_ns = kernel.monotonic_now_ns();
        Ok(())
    }

    fn probe_cold_start_journal(&mut self, systemd: &dyn SystemdManager, units: &[String]) {
        self.probe_cold_start_journal_with_limits(
            systemd,
            units,
            COLD_START_JOURNAL_BATCH_TIMEOUT,
            COLD_START_JOURNAL_PROBE_TIMEOUT,
            COLD_START_JOURNAL_BUDGET,
        );
    }

    fn probe_cold_start_journal_with_limits(
        &mut self,
        systemd: &dyn SystemdManager,
        units: &[String],
        batch_timeout: Duration,
        probe_timeout: Duration,
        budget: Duration,
    ) {
        let probe = probe_cold_start_journal_with_limits(
            systemd,
            units,
            batch_timeout,
            probe_timeout,
            budget,
        );
        self.journal_activity = probe.results;
        self.cold_start_journal_unattributed = probe.batch_activity_unattributed;
    }

    fn cgroup_empty(&self, path: &str) -> Result<bool, String> {
        let Some((populated, procs)) = self.cgroups.get(path) else {
            return Err(format!("cgroup {path} was not observed"));
        };
        let populated = populated.clone()?;
        let procs = procs.clone()?;
        Ok(populated.map(|value| value == 0).unwrap_or(true) && procs.is_empty())
    }
}

fn cold_start_journal_budget_reason(unit: &str, budget: Duration) -> String {
    format!(
        "cold-start journal probe budget of {} ms exhausted before {unit}; journalctl --boot did not answer within the cold-cache budget",
        budget.as_millis()
    )
}

#[derive(Debug, Default)]
struct ColdStartJournalProbe {
    results: BTreeMap<String, Result<bool, String>>,
    batch_activity_unattributed: bool,
}

fn cold_start_journal_late_reason(unit: &str, timeout: Duration, budget: Duration) -> String {
    format!(
        "cold-start journal probe for {unit} returned after its {} ms allocation or the shared {} ms budget; late clean evidence cannot prove this boot clean",
        timeout.as_millis(),
        budget.as_millis()
    )
}

/// Cold-start journal probes share one absolute budget from before the batch
/// call. Batch activity is authoritative; per-unit fallback only attributes
/// it and can never downgrade a positive batch to clean after rotation.
fn probe_cold_start_journal_with_limits(
    systemd: &dyn SystemdManager,
    units: &[String],
    batch_timeout: Duration,
    probe_timeout: Duration,
    budget: Duration,
) -> ColdStartJournalProbe {
    let mut results = BTreeMap::new();
    if units.is_empty() {
        return ColdStartJournalProbe {
            results,
            batch_activity_unattributed: false,
        };
    }
    let started = Instant::now();
    let remaining = || budget.saturating_sub(started.elapsed());
    let batch_limit = batch_timeout.min(remaining());
    let batch_started = Instant::now();
    let batch = if batch_limit.is_zero() {
        Err(cold_start_journal_budget_reason("the batch query", budget))
    } else {
        systemd.journal_activity_any(units, batch_limit)
    };
    let batch_late = batch_started.elapsed() >= batch_limit || started.elapsed() >= budget;
    let batch_positive = matches!(&batch, Ok(Some(true)));
    let probe_one = |unit: &String, results: &mut BTreeMap<String, Result<bool, String>>| {
        let timeout = probe_timeout.min(remaining());
        if timeout.is_zero() {
            results.insert(
                unit.clone(),
                Err(cold_start_journal_budget_reason(unit, budget)),
            );
            return;
        }
        let probe_started = Instant::now();
        let probe = systemd.unit_has_journal_activity_within(unit, timeout);
        let late = probe_started.elapsed() >= timeout || started.elapsed() >= budget;
        let probe = if late && probe.is_ok() {
            Err(cold_start_journal_late_reason(unit, timeout, budget))
        } else {
            probe
        };
        results.insert(unit.clone(), probe);
    };
    match &batch {
        Ok(Some(false)) => {
            if batch_late {
                let reason = if started.elapsed() >= budget {
                    cold_start_journal_budget_reason("the batch query", budget)
                } else {
                    cold_start_journal_late_reason("the batch query", batch_limit, budget)
                };
                for unit in units {
                    results.insert(unit.clone(), Err(reason.clone()));
                }
            } else {
                for unit in units {
                    results.insert(unit.clone(), Ok(false));
                }
            }
        }
        Ok(Some(true)) => {
            if batch_late {
                let reason = if started.elapsed() >= budget {
                    cold_start_journal_budget_reason("the batch query", budget)
                } else {
                    cold_start_journal_late_reason("the batch query", batch_limit, budget)
                };
                for unit in units {
                    results.insert(unit.clone(), Err(reason.clone()));
                }
            } else {
                for unit in units {
                    probe_one(unit, &mut results);
                }
            }
        }
        Ok(None) => {
            for unit in units {
                probe_one(unit, &mut results);
            }
        }
        Err(error) => {
            for unit in units {
                results.insert(
                    unit.clone(),
                    Err(format!(
                        "cold-start journal probe failed: {error}; verify systemd-journald and run `journalctl --boot --unit={unit}`"
                    )),
                );
            }
        }
    }
    let batch_activity_unattributed =
        batch_positive && !batch_late && !results.values().any(|result| matches!(result, Ok(true)));
    ColdStartJournalProbe {
        results,
        batch_activity_unattributed,
    }
}

struct DescriptorScan {
    fds: BTreeMap<u32, Result<Vec<FdEntry>, String>>,
    meta: BTreeMap<u32, PidObservation>,
}

/// The all-process descriptor scan uses a fixed worker count so the C-R5
/// unit timing model is reproducible independently of host CPU count. Four
/// workers match the QA-calibrated 4-vCPU measurement and keep the
/// decision-bearing readback bounded.
const DESCRIPTOR_SCAN_WORKERS: usize = 4;

fn capture_pid_fds(kernel: &dyn KernelView) -> Result<DescriptorScan, String> {
    let pids = kernel.all_pids()?;
    let workers = DESCRIPTOR_SCAN_WORKERS.min(pids.len().max(1));
    if workers <= 1 {
        let mut fds = BTreeMap::new();
        let mut meta = BTreeMap::new();
        for pid in pids {
            let observed = kernel.process_fds(pid);
            if observed.is_ok() {
                meta.insert(
                    pid,
                    PidObservation {
                        cgroup: kernel.process_cgroup(pid),
                        start_time: kernel.process_start_time(pid),
                    },
                );
            }
            fds.insert(pid, observed);
        }
        return Ok(DescriptorScan { fds, meta });
    }
    let next = AtomicUsize::new(0);
    let mut collected = Vec::with_capacity(pids.len());
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let pids = &pids;
            let next = &next;
            handles.push(scope.spawn(move || {
                let mut local = Vec::new();
                loop {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    if index >= pids.len() {
                        break;
                    }
                    let pid = pids[index];
                    let observed = kernel.process_fds(pid);
                    let meta = observed.as_ref().ok().map(|_| PidObservation {
                        cgroup: kernel.process_cgroup(pid),
                        start_time: kernel.process_start_time(pid),
                    });
                    local.push((pid, observed, meta));
                }
                local
            }));
        }
        for handle in handles {
            collected.extend(
                handle
                    .join()
                    .expect("process descriptor scan worker panicked"),
            );
        }
    });
    collected.sort_by_key(|(pid, _, _)| *pid);
    let mut fds = BTreeMap::new();
    let mut meta = BTreeMap::new();
    for (pid, observed, observation) in collected {
        if let Some(observation) = observation {
            meta.insert(pid, observation);
        }
        fds.insert(pid, observed);
    }
    Ok(DescriptorScan { fds, meta })
}

#[derive(Debug, Clone)]
pub struct AdmissionEvidenceOutcome {
    pub complete: bool,
    pub reasons: Vec<String>,
    pub refs: EvidenceRefs,
    pub snapshot: SystemSnapshot,
}

#[derive(Debug, Clone)]
pub struct StopClosureProbe {
    pub reasons: Vec<String>,
    pub observed_at_ns: u64,
}

impl StopClosureProbe {
    pub fn is_clear(&self) -> bool {
        self.reasons.is_empty()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfirmationFile {
    source: String,
    boot: String,
    previous_group: Option<String>,
    all_handles_closed: bool,
    copies_reclaimed: bool,
    close_stops_immediately: bool,
    observed_at_ns: u64,
}

fn recorded_cgroups(previous: Option<&GroupRecord>) -> Vec<String> {
    previous
        .map(|group| {
            group
                .members
                .iter()
                .filter_map(|member| member.cgroup.clone())
                .collect()
        })
        .unwrap_or_default()
}

/// Captures the manager and cgroup state that drives stop issuance and
/// per-member verification without scanning descriptor holders yet.
pub fn capture_stop_state(
    config: &SupervisorConfig,
    kernel: &dyn KernelView,
    systemd: &dyn SystemdManager,
    previous: Option<&GroupRecord>,
) -> Result<SystemSnapshot, String> {
    let recorded = recorded_cgroups(previous);
    SystemSnapshot::capture_state(config, kernel, systemd, &recorded, previous.is_none(), None)
}

/// Batched unit observation reused by the stop-issuance pass so verification
/// and `StopUnit` do not wait for job and cgroup reads.
pub fn capture_unit_states(
    systemd: &dyn SystemdManager,
    units: &[String],
) -> BTreeMap<String, Result<UnitState, String>> {
    systemd.show_units(units)
}

pub fn capture_stop_state_with_units(
    config: &SupervisorConfig,
    kernel: &dyn KernelView,
    systemd: &dyn SystemdManager,
    previous: Option<&GroupRecord>,
    units: &BTreeMap<String, Result<UnitState, String>>,
) -> Result<SystemSnapshot, String> {
    let recorded = recorded_cgroups(previous);
    SystemSnapshot::capture_state(
        config,
        kernel,
        systemd,
        &recorded,
        previous.is_none(),
        Some(units),
    )
}

/// Extends an existing state snapshot with the decision-bearing closure
/// facts (journal history for unstarted members, ALSA substreams, unix
/// sockets and open-descriptor holders).
pub fn complete_stop_closure(
    snapshot: &mut SystemSnapshot,
    config: &SupervisorConfig,
    kernel: &dyn KernelView,
    systemd: &dyn SystemdManager,
    previous: Option<&GroupRecord>,
) -> Result<(), String> {
    snapshot.complete_closure(config, kernel, systemd, previous.is_none(), previous)
}

pub fn capture_stop_snapshot(
    config: &SupervisorConfig,
    kernel: &dyn KernelView,
    systemd: &dyn SystemdManager,
    previous: Option<&GroupRecord>,
) -> Result<SystemSnapshot, String> {
    let mut snapshot = capture_stop_state(config, kernel, systemd, previous)?;
    complete_stop_closure(&mut snapshot, config, kernel, systemd, previous)?;
    Ok(snapshot)
}

pub fn collect_admission_evidence_from_snapshot(
    config: &SupervisorConfig,
    snapshot: &SystemSnapshot,
    previous: Option<&GroupRecord>,
    candidate_group: &str,
) -> Result<AdmissionEvidenceOutcome, String> {
    write_admission_evidence(config, snapshot, previous, candidate_group)
}

pub fn collect_admission_evidence(
    config: &SupervisorConfig,
    kernel: &dyn KernelView,
    systemd: &dyn SystemdManager,
    previous: Option<&GroupRecord>,
    candidate_group: &str,
) -> Result<AdmissionEvidenceOutcome, String> {
    let snapshot = capture_stop_snapshot(config, kernel, systemd, previous)?;
    collect_admission_evidence_from_snapshot(config, &snapshot, previous, candidate_group)
}

/// Samples the state that can prove the old failure group is closed: unit
/// termination and invocation pairing, recursive cgroup emptiness, ALSA
/// substream state, the kernel unix-socket table and the open-descriptor
/// holders that could still reference old devices or sockets, plus journal
/// history for any member that was never recorded as started. Every
/// decision-bearing fact must come from this single snapshot within the
/// C-R5 quarantine deadline.
pub fn probe_stop_closure(
    config: &SupervisorConfig,
    kernel: &dyn KernelView,
    systemd: &dyn SystemdManager,
    previous: &GroupRecord,
) -> Result<StopClosureProbe, String> {
    let snapshot = capture_stop_snapshot(config, kernel, systemd, Some(previous))?;
    Ok(probe_stop_closure_from_snapshot(
        config, &snapshot, previous,
    ))
}

pub fn probe_stop_closure_from_snapshot(
    config: &SupervisorConfig,
    snapshot: &SystemSnapshot,
    previous: &GroupRecord,
) -> StopClosureProbe {
    let (_, member_reasons, _, _) = build_members(config, snapshot, Some(previous));
    let (_, device_reasons, _, _) = build_devices(config, snapshot, Some(previous));
    let (_, connection_reasons, _, _) = build_connections(config, snapshot, Some(previous));
    let mut reasons = Vec::new();
    reasons.extend(member_reasons);
    reasons.extend(device_reasons);
    reasons.extend(connection_reasons);
    reasons.retain(|reason| !reason.is_empty());
    reasons.sort();
    reasons.dedup();
    StopClosureProbe {
        reasons,
        observed_at_ns: snapshot.captured_at_ns,
    }
}

fn write_admission_evidence(
    config: &SupervisorConfig,
    snapshot: &SystemSnapshot,
    previous: Option<&GroupRecord>,
    candidate_group: &str,
) -> Result<AdmissionEvidenceOutcome, String> {
    let (members_complete, member_reasons, member_observations, members_covered) =
        build_members(config, snapshot, previous);
    let (devices_complete, device_reasons, device_observations, devices_covered) =
        build_devices(config, snapshot, previous);
    let (connections_complete, connection_reasons, connection_observations, connections_covered) =
        build_connections(config, snapshot, previous);
    let mut reasons = Vec::new();
    reasons.extend(member_reasons.iter().cloned());
    reasons.extend(device_reasons.iter().cloned());
    reasons.extend(connection_reasons.iter().cloned());
    reasons.retain(|reason| !reason.is_empty());
    reasons.dedup();

    let previous_group = previous.map(|group| group.group.clone());
    let directory =
        diagnostics::evidence_directory(config, previous_group.as_deref(), candidate_group);
    let (members_path, devices_path, connections_path) =
        diagnostics::evidence_reference_paths(config, previous_group.as_deref(), candidate_group);
    let observed_at_ns = snapshot.captured_at_ns;
    write_evidence(
        &directory,
        &members_path,
        &EvidenceEnvelope {
            version: EVIDENCE_VERSION,
            category: "members".into(),
            boot: snapshot.boot.clone(),
            previous_group: previous_group.clone(),
            candidate_group: Some(candidate_group.to_string()),
            source: vec![
                "systemd:Show".into(),
                "systemd:ListJobs".into(),
                "kernel:/sys/fs/cgroup".into(),
            ],
            covered: members_covered,
            complete: members_complete,
            reasons: member_reasons,
            observed_at_ns,
            observations: member_observations,
        },
    )?;
    write_evidence(
        &directory,
        &devices_path,
        &EvidenceEnvelope {
            version: EVIDENCE_VERSION,
            category: "devices".into(),
            boot: snapshot.boot.clone(),
            previous_group: previous_group.clone(),
            candidate_group: Some(candidate_group.to_string()),
            source: vec![
                "kernel:/proc/asound/card*/pcm*/sub*/status".into(),
                "kernel:/proc/<pid>/fd".into(),
                "deployment:device-confirmation".into(),
            ],
            covered: devices_covered,
            complete: devices_complete,
            reasons: device_reasons,
            observed_at_ns,
            observations: device_observations,
        },
    )?;
    write_evidence(
        &directory,
        &connections_path,
        &EvidenceEnvelope {
            version: EVIDENCE_VERSION,
            category: "connections".into(),
            boot: snapshot.boot.clone(),
            previous_group: previous_group.clone(),
            candidate_group: Some(candidate_group.to_string()),
            source: vec![
                "kernel:/proc/net/unix".into(),
                "kernel:/proc/<pid>/fd".into(),
            ],
            covered: connections_covered,
            complete: connections_complete,
            reasons: connection_reasons,
            observed_at_ns,
            observations: connection_observations,
        },
    )?;

    let refs = diagnostics::evidence_refs(
        config,
        previous_group.as_deref(),
        candidate_group,
        observed_at_ns,
    );
    let complete =
        members_complete && devices_complete && connections_complete && reasons.is_empty();
    Ok(AdmissionEvidenceOutcome {
        complete,
        reasons,
        refs,
        snapshot: snapshot.clone(),
    })
}

fn write_evidence<T: Serialize>(
    directory: &Path,
    path: &Path,
    envelope: &EvidenceEnvelope<T>,
) -> Result<(), String> {
    ensure_private_dir(directory)?;
    let bytes = serde_json::to_vec_pretty(envelope)
        .map_err(|error| format!("cannot serialize evidence {}: {error}", path.display()))?;
    write_private_atomic(path, &bytes)
}

fn build_members(
    config: &SupervisorConfig,
    snapshot: &SystemSnapshot,
    previous: Option<&GroupRecord>,
) -> (bool, Vec<String>, Vec<MemberEvidence>, Vec<String>) {
    let mut reasons = Vec::new();
    let mut observations = Vec::new();
    let mut covered = vec!["snapshot:group-socket-inodes".to_string()];
    if previous.is_none() && snapshot.cold_start_journal_unattributed {
        reasons.push(
            "cold start rejected: journal batch observed activity in this boot but per-unit probes could not attribute it"
                .to_string(),
        );
    }
    if let Err(error) = &snapshot.jobs {
        reasons.push(format!("systemd jobs unavailable: {error}"));
    }
    let mut units: Vec<String> = FIXED_UNITS.iter().map(|unit| unit.to_string()).collect();
    if previous.is_none() {
        for unit in &config.policy.external_substitute_units {
            if !units.contains(unit) {
                units.push(unit.clone());
            }
        }
    }
    for unit in &units {
        let is_fixed = FIXED_UNITS.contains(&unit.as_str());
        let recorded = if is_fixed {
            previous.and_then(|group| group.member(unit))
        } else {
            None
        };
        if is_fixed && previous.is_some() && recorded.is_none() {
            reasons.push(format!(
                "protected record for previous group has no member entry for {unit}"
            ));
        }
        let state = match snapshot.units.get(unit) {
            Some(Ok(state)) => state.clone(),
            Some(Err(error)) => {
                reasons.push(format!("systemd state unavailable for {unit}: {error}"));
                UnitState::empty(unit)
            }
            None => {
                reasons.push(format!("systemd state was not captured for {unit}"));
                UnitState::empty(unit)
            }
        };
        let jobs: Vec<JobEntry> = match &snapshot.jobs {
            Ok(jobs) => jobs
                .iter()
                .filter(|job| job.unit == *unit)
                .cloned()
                .collect(),
            Err(_) => Vec::new(),
        };
        let started_this_boot = match snapshot.started_this_boot.get(unit) {
            Some(Ok(value)) => *value,
            Some(Err(error)) => {
                reasons.push(format!("cannot read start history for {unit}: {error}"));
                true
            }
            None => true,
        };
        let journal_activity = snapshot.journal_activity.get(unit).cloned();
        let last_invocation = snapshot.last_invocations.get(unit).cloned().flatten();
        let canonical = if is_fixed {
            unit_cgroup_path(unit)
        } else {
            String::new()
        };
        let mut unit_reasons = Vec::new();
        let mut never_started = false;
        let mut cgroup_path: Option<String> = None;
        let mut cgroup_populated: Option<u64> = None;
        let mut cgroup_procs: Vec<u32> = Vec::new();

        if let Some(recorded) = recorded {
            if recorded.started {
                let expected = recorded.invocation.as_deref();
                let current = state.invocation_id.as_deref();
                if expected.is_none()
                    || !expected
                        .map(crate::protocol::valid_opaque_id)
                        .unwrap_or(false)
                {
                    unit_reasons.push(format!(
                        "recorded invocation for {unit} is missing or malformed"
                    ));
                }
                if !state.is_terminated() {
                    unit_reasons.push(format!(
                        "unit {unit} is not terminated (ActiveState={}, SubState={}, MainPID={})",
                        state.active_state, state.sub_state, state.main_pid
                    ));
                }
                if let (Some(expected), Some(current)) = (expected, current) {
                    if expected != current {
                        unit_reasons.push(format!(
                            "unit {unit} carries invocation {current}, expected {expected}"
                        ));
                    }
                }
                let paired = current.or(last_invocation.as_deref());
                if expected.is_some() && paired != expected {
                    unit_reasons.push(format!(
                        "unit {unit} has no invocation pairing matching recorded invocation"
                    ));
                }
                if !started_this_boot {
                    unit_reasons.push(format!(
                        "system manager reports {unit} was never started this boot"
                    ));
                }
                if let Some(recorded_cgroup) = &recorded.cgroup {
                    if !is_fixed_unit_cgroup(recorded_cgroup, unit) {
                        unit_reasons.push(format!(
                            "recorded cgroup {recorded_cgroup} for {unit} is not the real slice path {canonical}"
                        ));
                    }
                }
                if !state.control_group.is_empty()
                    && recorded.cgroup.as_deref() != Some(state.control_group.as_str())
                {
                    unit_reasons.push(format!(
                        "unit {unit} now reports cgroup {}, recorded {:?}",
                        state.control_group, recorded.cgroup
                    ));
                }
                let path = recorded.cgroup.clone().unwrap_or_else(|| canonical.clone());
                cgroup_path = Some(path.clone());
                match snapshot.cgroups.get(&path) {
                    Some((populated, procs)) => match (populated, procs) {
                        (Ok(populated), Ok(procs)) => {
                            cgroup_populated = *populated;
                            cgroup_procs = procs.clone();
                            if populated.map(|value| value > 0).unwrap_or(false) {
                                unit_reasons.push(format!(
                                    "cgroup {path} for {unit} is still populated ({populated:?})"
                                ));
                            }
                            if !procs.is_empty() {
                                unit_reasons.push(format!(
                                    "cgroup {path} for {unit} still lists processes {procs:?}"
                                ));
                            }
                        }
                        (Err(error), _) | (_, Err(error)) => unit_reasons
                            .push(format!("cannot read cgroup {path} for {unit}: {error}")),
                    },
                    None => unit_reasons.push(format!("cgroup {path} was not observed for {unit}")),
                }
                if recorded.cgroup.is_none() {
                    unit_reasons.push(format!(
                        "protected record for started member {unit} has no cgroup"
                    ));
                }
                if !jobs.is_empty() {
                    unit_reasons.push(format!(
                        "systemd still has in-flight jobs for {unit}: {jobs:?}"
                    ));
                }
            } else if state.is_never_started() && !started_this_boot && jobs.is_empty() {
                match &journal_activity {
                    Some(Ok(false)) => {}
                    Some(Ok(true)) => {
                        unit_reasons.push(format!("journal shows activity for {unit} in this boot"))
                    }
                    Some(Err(error)) => {
                        unit_reasons.push(format!("journal probe for {unit} failed: {error}"))
                    }
                    None => unit_reasons.push(format!(
                        "journal probe for {unit} failed: journal activity was not captured"
                    )),
                }
                never_started = true;
                cgroup_path = Some(canonical.clone());
                if let Some((populated, procs)) = snapshot.cgroups.get(&canonical) {
                    match (populated, procs) {
                        (Ok(populated), Ok(procs)) => {
                            cgroup_populated = *populated;
                            cgroup_procs = procs.clone();
                            if populated.map(|value| value > 0).unwrap_or(false)
                                || !procs.is_empty()
                            {
                                unit_reasons.push(format!(
                                    "cgroup {canonical} for unstarted {unit} is not empty"
                                ));
                            }
                        }
                        (Err(error), _) | (_, Err(error)) => unit_reasons.push(format!(
                            "cannot read cgroup {canonical} for {unit}: {error}"
                        )),
                    }
                }
            } else if failed_activation_without_main_process(&state, &jobs) {
                let empty = match snapshot.cgroup_empty(&canonical) {
                    Ok(empty) => empty,
                    Err(error) => {
                        unit_reasons.push(error);
                        false
                    }
                };
                if !empty {
                    unit_reasons.push(format!(
                        "failed activation for {unit} left a populated cgroup {canonical}"
                    ));
                }
                cgroup_path = Some(canonical.clone());
                if let Some((Ok(populated), Ok(procs))) = snapshot.cgroups.get(&canonical) {
                    cgroup_populated = *populated;
                    cgroup_procs = procs.clone();
                }
            } else {
                unit_reasons.push(format!(
                    "unstarted member {unit} cannot be proven unused or terminated (ActiveState={}, SubState={}, Result={}, started_this_boot={started_this_boot})",
                    state.active_state, state.sub_state, state.result
                ));
            }
        } else {
            // Cold start: no protected group record exists for this boot.
            if !state.is_never_started() {
                unit_reasons.push(format!(
                    "cold start rejected: {unit} is not never-started (ActiveState={}, SubState={})",
                    state.active_state, state.sub_state
                ));
            }
            if started_this_boot {
                unit_reasons.push(format!(
                    "cold start rejected: system manager reports {unit} was started this boot"
                ));
            }
            if !jobs.is_empty() {
                unit_reasons.push(format!(
                    "cold start rejected: in-flight jobs exist for {unit}: {jobs:?}"
                ));
            }
            match &journal_activity {
                Some(Ok(false)) => {}
                Some(Ok(true)) => unit_reasons.push(format!(
                    "cold start rejected: journal shows activity for {unit} in this boot"
                )),
                Some(Err(error)) => unit_reasons.push(format!(
                    "cold start rejected: journal probe for {unit} failed: {error}"
                )),
                None => unit_reasons.push(format!(
                    "cold start rejected: journal probe for {unit} failed: journal activity was not captured"
                )),
            }
            if is_fixed {
                let empty = match snapshot.cgroup_empty(&canonical) {
                    Ok(empty) => empty,
                    Err(error) => {
                        unit_reasons.push(error);
                        false
                    }
                };
                if !empty {
                    unit_reasons.push(format!(
                        "cold start rejected: cgroup {canonical} for {unit} is not empty"
                    ));
                }
                cgroup_path = Some(canonical.clone());
                if let Some((Ok(populated), Ok(procs))) = snapshot.cgroups.get(&canonical) {
                    cgroup_populated = *populated;
                    cgroup_procs = procs.clone();
                }
            } else if !state.control_group.is_empty() {
                let cgroup = state.control_group.clone();
                let empty = match snapshot.cgroup_empty(&cgroup) {
                    Ok(empty) => empty,
                    Err(error) => {
                        unit_reasons.push(error);
                        false
                    }
                };
                if !empty {
                    unit_reasons.push(format!(
                        "cold start rejected: cgroup {cgroup} for {unit} is not empty"
                    ));
                }
                cgroup_path = Some(cgroup.clone());
                if let Some((Ok(populated), Ok(procs))) = snapshot.cgroups.get(&cgroup) {
                    cgroup_populated = *populated;
                    cgroup_procs = procs.clone();
                }
            }
            never_started = state.is_never_started() && !started_this_boot && jobs.is_empty();
        }

        covered.push(unit.clone());
        if let Some(path) = &cgroup_path {
            covered.push(path.clone());
        }
        if !unit_reasons.is_empty() {
            reasons.extend(unit_reasons.iter().cloned());
        }
        observations.push(MemberEvidence {
            unit: unit.clone(),
            recorded_started: recorded.map(|member| member.started).unwrap_or(false),
            recorded_invocation: recorded.and_then(|member| member.invocation.clone()),
            recorded_cgroup: recorded.and_then(|member| member.cgroup.clone()),
            active_state: state.active_state.clone(),
            sub_state: state.sub_state.clone(),
            result: state.result.clone(),
            n_restarts: state.n_restarts,
            current_invocation: state.invocation_id.clone(),
            last_invocation,
            main_pid: state.main_pid,
            exec_main_start_monotonic: state.exec_main_start_monotonic,
            terminated: state.is_terminated(),
            never_started,
            started_this_boot,
            cgroup_path,
            cgroup_populated,
            cgroup_procs,
            jobs,
            reasons: unit_reasons,
        });
    }
    (reasons.is_empty(), reasons, observations, covered)
}

fn failed_activation_without_main_process(state: &UnitState, jobs: &[JobEntry]) -> bool {
    state.active_state == "failed"
        && state.sub_state == "failed"
        && state.result != "success"
        && state.main_pid == 0
        && state.exec_main_start_monotonic == 0
        && state.control_group.is_empty()
        && jobs.is_empty()
}

fn collect_fd_holders(
    snapshot: &SystemSnapshot,
    mut matches: impl FnMut(&str) -> bool,
) -> (Vec<FdHolder>, Vec<String>) {
    let mut holders = Vec::new();
    let mut reasons = Vec::new();
    if !snapshot.pid_fds_scanned {
        reasons.push(
            "cannot prove absence of open descriptors: process descriptor scan was not collected"
                .to_string(),
        );
        return (holders, reasons);
    }
    for (pid, fds) in &snapshot.pid_fds {
        match fds {
            Ok(fds) => {
                let Some(meta) = snapshot.pid_meta.get(pid) else {
                    reasons.push(format!(
                        "cannot prove absence of open descriptors: process metadata for /proc/{pid} was not collected"
                    ));
                    continue;
                };
                for fd in fds {
                    if matches(&fd.target) {
                        holders.push(FdHolder {
                            pid: *pid,
                            target: fd.target.clone(),
                            cgroup: meta.cgroup.clone(),
                            start_time: meta.start_time,
                        });
                    }
                }
            }
            Err(error) => reasons.push(format!(
                "cannot prove absence of open descriptors: /proc/{pid}/fd unreadable: {error}"
            )),
        }
    }
    (holders, reasons)
}

pub fn device_aliases(card: u32, pcm: u32, direction: &str) -> Vec<String> {
    let marker = if direction == "playback" { 'p' } else { 'c' };
    vec![
        format!("hw:{card},{pcm}"),
        format!("pcmC{card}D{pcm}{marker}"),
        format!("/proc/asound/card{card}/pcm{pcm}{marker}"),
    ]
}

fn direction_marker(direction: &str) -> Option<char> {
    match direction {
        "playback" => Some('p'),
        "capture" => Some('c'),
        _ => None,
    }
}

fn parse_pcm_target(target: &str) -> Option<(u32, u32, char)> {
    let target = target.strip_suffix(" (deleted)").unwrap_or(target);
    let index = target.find("pcmC")?;
    let rest = &target[index + 4..];
    let separator = rest.find('D')?;
    let card = rest[..separator].parse::<u32>().ok()?;
    let after_d = &rest[separator + 1..];
    let digits: String = after_d
        .chars()
        .take_while(|ch| ch.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        return None;
    }
    let pcm = digits.parse::<u32>().ok()?;
    let marker = after_d.chars().nth(digits.len())?;
    if marker != 'p' && marker != 'c' {
        return None;
    }
    Some((card, pcm, marker))
}

fn device_matches_fd_target(device: &crate::record::DeviceRecord, target: &str) -> bool {
    let clean = target.strip_suffix(" (deleted)").unwrap_or(target);
    if clean == device.node
        || device
            .aliases
            .iter()
            .any(|alias| clean == alias || clean.ends_with(&format!("/{alias}")))
    {
        return true;
    }
    let Some((card, pcm, marker)) = parse_pcm_target(clean) else {
        return false;
    };
    Some(marker) == direction_marker(&device.direction) && card == device.card && pcm == device.pcm
}

fn is_alsa_target(target: &str) -> bool {
    target.starts_with("/dev/snd/pcm") || parse_pcm_target(target).is_some()
}

fn substream_matches_fd(substream: &AlsaSubstream, target: &str) -> bool {
    let clean = target.strip_suffix(" (deleted)").unwrap_or(target);
    if clean == substream.node {
        return true;
    }
    match parse_pcm_target(clean) {
        Some((card, pcm, marker)) => {
            card == substream.card
                && pcm == substream.pcm
                && direction_marker(&substream.direction) == Some(marker)
        }
        None => false,
    }
}

fn build_devices(
    config: &SupervisorConfig,
    snapshot: &SystemSnapshot,
    previous: Option<&GroupRecord>,
) -> (bool, Vec<String>, Vec<DeviceEvidence>, Vec<String>) {
    let mut reasons = Vec::new();
    let mut observations = Vec::new();
    let mut covered = vec![
        "/proc/asound".to_string(),
        "/proc/<pid>/fd:/dev/snd/pcm*+aliases".to_string(),
    ];
    let (holders, holder_reasons) = collect_fd_holders(snapshot, is_alsa_target);
    reasons.extend(holder_reasons);
    let substreams = match &snapshot.alsa {
        Ok(substreams) => substreams.clone(),
        Err(error) => {
            reasons.push(format!("ALSA substream status unavailable: {error}"));
            Vec::new()
        }
    };
    let old_cgroups: BTreeSet<String> = previous
        .map(|group| {
            let mut paths: BTreeSet<String> = group
                .members
                .iter()
                .filter_map(|member| member.cgroup.clone())
                .collect();
            for unit in FIXED_UNITS {
                paths.insert(unit_cgroup_path(unit));
            }
            paths
        })
        .unwrap_or_default();

    let confirmation = if previous.is_some() {
        if config
            .policy
            .device_confirmation
            .require_authority_confirmation
        {
            match &snapshot.confirmation {
                Some(observation) => {
                    if let Some(path) = &observation.covered {
                        covered.push(path.clone());
                    }
                    if let Some(reason) = &observation.reason {
                        reasons.push(reason.clone());
                    }
                    observation.confirmation.clone()
                }
                None => {
                    reasons.push(
                        "device authority confirmation was not captured in the closure snapshot"
                            .into(),
                    );
                    None
                }
            }
        } else {
            covered.push("kernel:/proc/asound/.../status:closed-substream".to_string());
            None
        }
    } else {
        None
    };

    if let Some(previous) = previous {
        for device in &previous.granted_devices {
            let mut device_reasons = Vec::new();
            covered.push(device.node.clone());
            let substream = substreams.iter().find(|substream| {
                substream.card == device.card
                    && substream.pcm == device.pcm
                    && substream.sub == device.sub
                    && substream.direction == device.direction
            });
            let holders_for_device: Vec<FdHolder> = holders
                .iter()
                .filter(|holder| device_matches_fd_target(device, &holder.target))
                .cloned()
                .collect();
            if !holders_for_device.is_empty() {
                device_reasons.push(format!(
                    "old handles or copies still reference {}: {holders_for_device:?}",
                    device.node,
                ));
            }
            if let Some(substream) = substream {
                if !substream.is_closed() {
                    device_reasons.push(format!(
                        "ALSA substream {} is still {} (owner_pid={:?})",
                        substream.node, substream.state, substream.owner_pid
                    ));
                }
                if substream.owner_pid.is_some() {
                    device_reasons.push(format!(
                        "ALSA substream {} still reports owner_pid={:?}",
                        substream.node, substream.owner_pid
                    ));
                }
            } else {
                let affirmative = confirmation
                    .as_ref()
                    .map(|item| {
                        item.all_handles_closed
                            && item.copies_reclaimed
                            && item.close_stops_immediately
                    })
                    .unwrap_or(false);
                if !affirmative {
                    device_reasons.push(format!(
                        "recorded ALSA substream for {} (card {} pcm {} sub {} {}) is missing from /proc/asound and no affirmative device authority confirmation proves closure",
                        device.node, device.card, device.pcm, device.sub, device.direction
                    ));
                }
            }
            if let Some(confirmation) = &confirmation {
                if !confirmation.all_handles_closed
                    || !confirmation.copies_reclaimed
                    || !confirmation.close_stops_immediately
                {
                    device_reasons.push(format!(
                        "device authority confirmation for {} is not affirmative",
                        device.node
                    ));
                }
            }
            if !device_reasons.is_empty() {
                reasons.extend(device_reasons.iter().cloned());
            }
            observations.push(DeviceEvidence {
                node: device.node.clone(),
                aliases: device.aliases.clone(),
                card: device.card,
                pcm: device.pcm,
                sub: device.sub,
                direction: device.direction.clone(),
                recorded: true,
                present: substream.is_some(),
                state: substream.map(|item| item.state.clone()),
                owner_pid: substream.and_then(|item| item.owner_pid),
                closed: substream.map(AlsaSubstream::is_closed),
                open_fd_holders: holders_for_device,
                authority_confirmation: confirmation.clone(),
                reasons: device_reasons,
            });
        }
        for substream in &substreams {
            if substream.is_closed() {
                continue;
            }
            let owner_in_old_group = substream
                .owner_pid
                .and_then(|pid| snapshot.alsa_owner_cgroups.get(&pid))
                .and_then(|cgroup| cgroup.as_ref())
                .map(|cgroup| old_cgroups.contains(cgroup))
                .unwrap_or(false);
            if owner_in_old_group {
                reasons.push(format!(
                    "ALSA substream {} is still {} with owner_pid {:?} inside the old failure group",
                    substream.node, substream.state, substream.owner_pid
                ));
            }
        }
        for holder in &holders {
            if holder
                .cgroup
                .as_ref()
                .map(|cgroup| old_cgroups.contains(cgroup))
                .unwrap_or(false)
            {
                reasons.push(format!(
                    "process {} in old cgroup {:?} still holds {}",
                    holder.pid, holder.cgroup, holder.target
                ));
            }
        }
    } else {
        for substream in &substreams {
            let mut device_reasons = Vec::new();
            covered.push(substream.node.clone());
            if !substream.is_closed() {
                device_reasons.push(format!(
                    "cold start rejected: ALSA substream {} is {} (owner_pid={:?})",
                    substream.node, substream.state, substream.owner_pid
                ));
            }
            if substream.owner_pid.is_some() {
                device_reasons.push(format!(
                    "cold start rejected: ALSA substream {} reports owner_pid={:?}",
                    substream.node, substream.owner_pid
                ));
            }
            if !device_reasons.is_empty() {
                reasons.extend(device_reasons.iter().cloned());
            }
            observations.push(DeviceEvidence {
                node: substream.node.clone(),
                aliases: device_aliases(substream.card, substream.pcm, &substream.direction),
                card: substream.card,
                pcm: substream.pcm,
                sub: substream.sub,
                direction: substream.direction.clone(),
                recorded: false,
                present: true,
                state: Some(substream.state.clone()),
                owner_pid: substream.owner_pid,
                closed: Some(substream.is_closed()),
                open_fd_holders: holders
                    .iter()
                    .filter(|holder| substream_matches_fd(substream, &holder.target))
                    .cloned()
                    .collect(),
                authority_confirmation: None,
                reasons: device_reasons,
            });
        }
        if !holders.is_empty() {
            reasons.push(format!(
                "cold start rejected: open /dev/snd/pcm descriptors remain: {holders:?}"
            ));
        }
    }
    reasons.sort();
    reasons.dedup();
    (reasons.is_empty(), reasons, observations, covered)
}

fn capture_confirmation(
    config: &SupervisorConfig,
    previous: &GroupRecord,
) -> ConfirmationObservation {
    if !config
        .policy
        .device_confirmation
        .require_authority_confirmation
    {
        return ConfirmationObservation {
            confirmation: None,
            reason: None,
            covered: Some("kernel:/proc/asound/.../status:closed-substream".to_string()),
        };
    }
    let mut covered = Vec::new();
    let (confirmation, reason) = load_confirmation(config, previous, &mut covered);
    ConfirmationObservation {
        confirmation,
        reason,
        covered: covered.last().cloned(),
    }
}

fn load_confirmation(
    config: &SupervisorConfig,
    previous: &GroupRecord,
    covered: &mut Vec<String>,
) -> (Option<AuthorityConfirmation>, Option<String>) {
    let Some(path) = &config.policy.device_confirmation.confirmation_path else {
        return (
            None,
            Some(
                "device authority confirmation is required but no confirmation_path is configured"
                    .into(),
            ),
        );
    };
    covered.push(path.display().to_string());
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(error) => {
            return (
                None,
                Some(format!(
                    "device authority confirmation {} is unreadable: {error}",
                    path.display()
                )),
            );
        }
    };
    let parsed: ConfirmationFile = match serde_json::from_str(&raw) {
        Ok(parsed) => parsed,
        Err(error) => {
            return (
                None,
                Some(format!(
                    "device authority confirmation {} is malformed: {error}",
                    path.display()
                )),
            );
        }
    };
    let confirmation = AuthorityConfirmation {
        source: parsed.source,
        boot: parsed.boot,
        previous_group: parsed.previous_group,
        all_handles_closed: parsed.all_handles_closed,
        copies_reclaimed: parsed.copies_reclaimed,
        close_stops_immediately: parsed.close_stops_immediately,
        observed_at_ns: parsed.observed_at_ns,
    };
    if confirmation.boot != config.boot_id {
        return (
            Some(confirmation),
            Some("device authority confirmation is for a different boot".into()),
        );
    }
    if confirmation.previous_group.as_deref() != Some(previous.group.as_str()) {
        return (
            Some(confirmation),
            Some("device authority confirmation names a different previous group".into()),
        );
    }
    if confirmation.observed_at_ns < previous.created_at_ns {
        return (
            Some(confirmation),
            Some("device authority confirmation predates the previous group".into()),
        );
    }
    (Some(confirmation), None)
}

fn build_connections(
    config: &SupervisorConfig,
    snapshot: &SystemSnapshot,
    previous: Option<&GroupRecord>,
) -> (bool, Vec<String>, Vec<EndpointEvidence>, Vec<String>) {
    let mut reasons = Vec::new();
    let mut observations = Vec::new();
    let mut covered = Vec::new();
    let sockets = match &snapshot.unix_sockets {
        Ok(sockets) => sockets.clone(),
        Err(error) => {
            reasons.push(format!("unix socket table unavailable: {error}"));
            Vec::new()
        }
    };
    let (socket_holders, holder_reasons) =
        collect_fd_holders(snapshot, |target| target.starts_with("socket:["));
    reasons.extend(holder_reasons);
    let mut holders_by_inode: BTreeMap<u64, Vec<FdHolder>> = BTreeMap::new();
    for holder in &socket_holders {
        if let Some(inode) = parse_socket_inode(&holder.target) {
            holders_by_inode
                .entry(inode)
                .or_default()
                .push(holder.clone());
        }
    }
    let endpoints: Vec<String> = config
        .policy
        .managed_endpoints
        .iter()
        .map(|path| path.to_string_lossy().into_owned())
        .collect();
    for endpoint in &endpoints {
        covered.push(endpoint.clone());
        let matching: Vec<UnixSocket> = sockets
            .iter()
            .filter(|socket| socket.path.as_deref() == Some(endpoint.as_str()))
            .cloned()
            .collect();
        let mut endpoint_reasons = Vec::new();
        if !matching.is_empty() {
            endpoint_reasons.push(format!(
                "managed endpoint {endpoint} still has bound sockets: {matching:?}"
            ));
        }
        if !endpoint_reasons.is_empty() {
            reasons.extend(endpoint_reasons.iter().cloned());
        }
        observations.push(EndpointEvidence {
            kind: "managed_endpoint".into(),
            path: endpoint.clone(),
            sockets: matching,
            reasons: endpoint_reasons,
        });
    }

    if let Some(previous) = previous {
        for channel in &previous.channels {
            let mut channel_reasons = Vec::new();
            let listener_channel = channel.kind == "listener";
            let table_entry = channel
                .inode
                .and_then(|inode| sockets.iter().find(|socket| socket.inode == Some(inode)));
            let holders = channel
                .inode
                .and_then(|inode| holders_by_inode.get(&inode))
                .cloned()
                .unwrap_or_default();
            if channel.inode.is_none() {
                channel_reasons.push(format!(
                    "recorded {} channel for {:?} has no socket identity",
                    channel.kind, channel.path
                ));
            }
            if let Some(entry) = table_entry {
                let subject = if listener_channel {
                    "old listener socket"
                } else {
                    "old server/bridge socket"
                };
                channel_reasons.push(format!(
                    "{subject} inode {:?} is still present in /proc/net/unix ({entry:?})",
                    channel.inode
                ));
            }
            if !holders.is_empty() {
                let subject = if listener_channel {
                    "old listener socket inode"
                } else {
                    "old server/bridge socket inode"
                };
                channel_reasons.push(format!(
                    "{subject} {:?} is still held by processes: {holders:?}",
                    channel.inode
                ));
            }
            if let Some(path) = &channel.path {
                if let Some(listener) = sockets.iter().find(|socket| {
                    socket.path.as_deref() == Some(path.as_str()) && socket.is_listening()
                }) {
                    let subject = if listener_channel {
                        "old endpoint path"
                    } else {
                        "old server socket path"
                    };
                    channel_reasons.push(format!(
                        "{subject} {path} has a listening socket (inode {:?})",
                        listener.inode
                    ));
                }
            }
            if !channel_reasons.is_empty() {
                reasons.extend(channel_reasons.iter().cloned());
            }
            observations.push(EndpointEvidence {
                kind: channel.kind.clone(),
                path: channel
                    .path
                    .clone()
                    .unwrap_or_else(|| format!("inode:{:?}", channel.inode)),
                sockets: table_entry.cloned().into_iter().collect(),
                reasons: channel_reasons,
            });
        }
    }
    reasons.sort();
    reasons.dedup();
    (reasons.is_empty(), reasons, observations, covered)
}

fn parse_socket_inode(target: &str) -> Option<u64> {
    target
        .strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse::<u64>()
        .ok()
}

/// Lightweight freshness recheck used on every `ReadAdmission`. It proves the
/// old units, cgroups, listeners and ALSA substreams are still clear without
/// rescanning every process descriptor table.
pub fn verify_previous_still_clear(
    config: &SupervisorConfig,
    kernel: &dyn KernelView,
    systemd: &dyn SystemdManager,
    previous: Option<&GroupRecord>,
) -> Vec<String> {
    let mut reasons = Vec::new();
    let jobs = match systemd.list_jobs() {
        Ok(jobs) => jobs,
        Err(error) => {
            reasons.push(format!(
                "systemd jobs unavailable during admission: {error}"
            ));
            Vec::new()
        }
    };
    for unit in FIXED_UNITS {
        if let Some(job) = jobs.iter().find(|job| job.unit == unit) {
            reasons.push(format!(
                "in-flight job for {unit} appeared during admission: {job:?}"
            ));
        }
        let state = match systemd.show_unit(unit) {
            Ok(state) => state,
            Err(error) => {
                reasons.push(format!("systemd state unavailable for {unit}: {error}"));
                continue;
            }
        };
        let recorded = previous.and_then(|group| group.member(unit));
        if let Some(recorded) = recorded {
            if recorded.started {
                if !state.is_terminated() {
                    reasons.push(format!("old unit {unit} became active during admission"));
                }
                if let Some(current) = &state.invocation_id {
                    if Some(current.as_str()) != recorded.invocation.as_deref() {
                        reasons.push(format!("old unit {unit} now carries invocation {current}"));
                    }
                }
                if let Some(cgroup) = &recorded.cgroup {
                    match kernel.cgroup_populated(cgroup) {
                        Ok(None) | Ok(Some(0)) => {}
                        Ok(Some(value)) => reasons.push(format!(
                            "old cgroup {cgroup} for {unit} became populated ({value})"
                        )),
                        Err(error) => reasons.push(format!(
                            "cannot recheck old cgroup {cgroup} for {unit}: {error}"
                        )),
                    }
                }
            } else if !state.is_never_started()
                && !failed_activation_without_main_process(&state, &jobs)
            {
                reasons.push(format!(
                    "old unstarted unit {unit} changed state during admission"
                ));
            }
        } else if !state.is_never_started()
            && !failed_activation_without_main_process(&state, &jobs)
        {
            reasons.push(format!(
                "cold-start unit {unit} is no longer never-started during admission"
            ));
        }
    }
    match kernel.unix_sockets() {
        Ok(sockets) => {
            for endpoint in &config.policy.managed_endpoints {
                let endpoint = endpoint.to_string_lossy();
                if sockets
                    .iter()
                    .any(|socket| socket.path.as_deref() == Some(endpoint.as_ref()))
                {
                    reasons.push(format!(
                        "managed endpoint {endpoint} reappeared during admission"
                    ));
                }
            }
            if let Some(previous) = previous {
                for channel in &previous.channels {
                    if let Some(inode) = channel.inode {
                        if sockets.iter().any(|socket| socket.inode == Some(inode)) {
                            reasons.push(format!(
                                "old socket inode {inode} reappeared during admission"
                            ));
                        }
                    }
                    if let Some(path) = &channel.path {
                        if sockets.iter().any(|socket| {
                            socket.path.as_deref() == Some(path.as_str()) && socket.is_listening()
                        }) {
                            reasons.push(format!(
                                "old endpoint {path} has a listener during admission"
                            ));
                        }
                    }
                }
            }
        }
        Err(error) => reasons.push(format!(
            "unix socket table unavailable during admission: {error}"
        )),
    }
    match kernel.alsa_substreams() {
        Ok(substreams) => {
            for substream in &substreams {
                if substream.is_closed() && substream.owner_pid.is_none() {
                    continue;
                }
                let recorded_device = previous
                    .map(|group| {
                        group.granted_devices.iter().any(|device| {
                            device.card == substream.card
                                && device.pcm == substream.pcm
                                && device.sub == substream.sub
                                && device.direction == substream.direction
                        })
                    })
                    .unwrap_or(false);
                if recorded_device || previous.is_none() {
                    reasons.push(format!(
                        "ALSA substream {} is no longer closed during admission ({})",
                        substream.node, substream.state
                    ));
                }
            }
        }
        Err(error) => reasons.push(format!(
            "ALSA substream status unavailable during admission: {error}"
        )),
    }
    reasons
}

/// Re-reads the three protected evidence artifacts for a candidate and proves
/// they are still intact, complete, and bound to this boot, predecessor and
/// candidate generation. Called on every `ReadAdmission` so a repeated read is
/// a fresh verdict rather than a cached response, without re-interpreting
/// unit names that the new generation has legitimately reused.
pub fn verify_evidence_artifacts(
    config: &SupervisorConfig,
    candidate_group: &str,
    refs: &EvidenceRefs,
) -> Vec<String> {
    let mut reasons = Vec::new();
    let entries = [
        ("members", &refs.members),
        ("devices", &refs.devices),
        ("connections", &refs.connections),
    ];
    for (category, reference) in entries {
        let path = Path::new(reference);
        let raw = match fs::read_to_string(path) {
            Ok(raw) => raw,
            Err(error) => {
                reasons.push(format!(
                    "{category} evidence {} is unreadable: {error}",
                    path.display()
                ));
                continue;
            }
        };
        let value: serde_json::Value = match serde_json::from_str(&raw) {
            Ok(value) => value,
            Err(error) => {
                reasons.push(format!(
                    "{category} evidence {} is malformed: {error}",
                    path.display()
                ));
                continue;
            }
        };
        if value.get("category").and_then(|item| item.as_str()) != Some(category) {
            reasons.push(format!("{category} evidence carries the wrong category"));
        }
        if value.get("boot").and_then(|item| item.as_str()) != Some(config.boot_id.as_str()) {
            reasons.push(format!("{category} evidence belongs to a different boot"));
        }
        let recorded_previous = match value.get("previous_group") {
            Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(value)) => Some(value.clone()),
            _ => {
                reasons.push(format!(
                    "{category} evidence has a malformed previous_group"
                ));
                None
            }
        };
        if recorded_previous != refs.previous_group {
            reasons.push(format!(
                "{category} evidence names a different previous group"
            ));
        }
        if value.get("candidate_group").and_then(|item| item.as_str()) != Some(candidate_group) {
            reasons.push(format!(
                "{category} evidence is not bound to the candidate group"
            ));
        }
        if value.get("complete").and_then(|item| item.as_bool()) != Some(true) {
            reasons.push(format!("{category} evidence is not complete"));
        }
        if value.get("observed_at_ns").and_then(|item| item.as_u64()) != Some(refs.observed_at_ns) {
            reasons.push(format!("{category} evidence observation time changed"));
        }
    }
    reasons
}

pub fn describe_managed_endpoints(policy: &Policy) -> Vec<String> {
    policy
        .managed_endpoints
        .iter()
        .map(|path| path.to_string_lossy().into_owned())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SupervisorConfig;
    use crate::fixtures::{
        active_unit, anonymous_socket, client_socket, closed_substream, listener_socket,
        open_substream, FakeKernelView, FakeSystemd, ManualClock,
    };
    use crate::protocol::valid_opaque_id;
    use crate::record::{ChannelRecord, DeviceRecord, GroupRecord, MemberRecord};
    use std::sync::Arc;

    const BOOT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SUPERVISOR: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const OLD_GROUP: &str = "cccccccccccccccccccccccccccccccc";
    const NEW_GROUP: &str = "dddddddddddddddddddddddddddddddd";
    const INV_AUDIOD: &str = "11111111111111111111111111111111";
    const INV_PIPEWIRE: &str = "22222222222222222222222222222222";
    const INV_WIREPLUMBER: &str = "33333333333333333333333333333333";

    struct Fixture {
        root: std::path::PathBuf,
        config: SupervisorConfig,
        clock: Arc<ManualClock>,
        kernel: FakeKernelView,
        systemd: FakeSystemd,
    }

    fn fixture(label: &str) -> Fixture {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "luwe-audio-supervisor-forensics-{label}-{}-{stamp}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let clock = Arc::new(ManualClock::new(1_000_000_000));
        let config = SupervisorConfig::for_test(
            root.clone(),
            BOOT.into(),
            SUPERVISOR.into(),
            std::process::id(),
            10,
        );
        let kernel = FakeKernelView::new(BOOT, clock.clone());
        let systemd = FakeSystemd::new();
        Fixture {
            root,
            config,
            clock,
            kernel,
            systemd,
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn recorded_group() -> GroupRecord {
        let mut group = GroupRecord::new(OLD_GROUP, SUPERVISOR, None, 500);
        let specs = [
            ("luwe-audiod.service", INV_AUDIOD, 100),
            ("luwe-audio-pipewire.service", INV_PIPEWIRE, 101),
            ("luwe-audio-wireplumber.service", INV_WIREPLUMBER, 102),
        ];
        for (unit, invocation, pid) in specs {
            let member = group.member_mut(unit).unwrap();
            member.started = true;
            member.invocation = Some(invocation.to_string());
            member.main_pid = pid;
            member.main_start_time = 50;
            member.cgroup = Some(unit_cgroup_path(unit));
            member.exec_main_start_monotonic = 100;
            member.captured_at_ns = 600;
        }
        group.phase = "stopping".into();
        group
    }

    fn stopped_units(fixture: &Fixture) {
        for (unit, invocation, _) in [
            ("luwe-audiod.service", INV_AUDIOD, 100u32),
            ("luwe-audio-pipewire.service", INV_PIPEWIRE, 101),
            ("luwe-audio-wireplumber.service", INV_WIREPLUMBER, 102),
        ] {
            fixture
                .systemd
                .activate(unit, invocation, 100, &unit_cgroup_path(unit));
            fixture.systemd.deactivate(unit);
            fixture
                .kernel
                .set_cgroup(&unit_cgroup_path(unit), 0, vec![]);
        }
        fixture.systemd.clear_jobs();
    }

    #[test]
    fn warm_evidence_is_complete_only_when_all_three_categories_are_clear() {
        let fixture = fixture("warm-clear");
        let mut group = recorded_group();
        group.add_device(DeviceRecord {
            node: "/dev/snd/pcmC0D0p".into(),
            card: 0,
            pcm: 0,
            sub: 0,
            direction: "playback".into(),
            aliases: vec!["hw:0,0".into()],
            first_seen_ns: 700,
        });
        group.add_channel(ChannelRecord {
            kind: "listener".into(),
            path: Some("/run/luwe-audiod/control.sock".into()),
            inode: Some(9001),
            first_seen_ns: 700,
        });
        stopped_units(&fixture);
        fixture
            .kernel
            .set_alsa(vec![closed_substream(0, 0, 0, "playback")]);
        fixture
            .kernel
            .set_unix_sockets(vec![client_socket(9002, "")]);

        let outcome = collect_admission_evidence(
            &fixture.config,
            &fixture.kernel,
            &fixture.systemd,
            Some(&group),
            NEW_GROUP,
        )
        .expect("evidence");
        assert!(outcome.complete, "reasons: {:?}", outcome.reasons);
        assert_eq!(outcome.refs.previous_group.as_deref(), Some(OLD_GROUP));
        assert!(valid_opaque_id(NEW_GROUP));
        for reference in [
            &outcome.refs.members,
            &outcome.refs.devices,
            &outcome.refs.connections,
        ] {
            let path = std::path::Path::new(reference);
            assert!(path.exists(), "{} must exist", path.display());
            let value: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
            assert_eq!(value["boot"], BOOT);
            assert_eq!(value["previous_group"], OLD_GROUP);
            assert_eq!(value["candidate_group"], NEW_GROUP);
            assert_eq!(value["complete"], true);
            assert_eq!(value["observed_at_ns"], outcome.snapshot.captured_at_ns);
        }
        let devices: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&outcome.refs.devices).unwrap()).unwrap();
        assert_eq!(devices["observations"][0]["closed"], true);
    }

    #[test]
    fn warm_evidence_rejects_residual_members_devices_and_connections() {
        // Residual member cgroup.
        let fixture = fixture("warm-residual");
        let group = recorded_group();
        stopped_units(&fixture);
        fixture.kernel.set_cgroup(
            &unit_cgroup_path("luwe-audio-wireplumber.service"),
            1,
            vec![321],
        );
        fixture
            .kernel
            .set_alsa(vec![closed_substream(0, 0, 0, "playback")]);
        fixture.kernel.set_unix_sockets(vec![]);
        let outcome = collect_admission_evidence(
            &fixture.config,
            &fixture.kernel,
            &fixture.systemd,
            Some(&group),
            NEW_GROUP,
        )
        .unwrap();
        assert!(!outcome.complete);
        assert!(outcome
            .reasons
            .iter()
            .any(|reason| reason.contains("still populated")));

        // Open PCM and fd copy.
        let fixture = self::fixture("warm-device");
        let mut group = recorded_group();
        group.add_device(DeviceRecord {
            node: "/dev/snd/pcmC0D0p".into(),
            card: 0,
            pcm: 0,
            sub: 0,
            direction: "playback".into(),
            aliases: vec![],
            first_seen_ns: 700,
        });
        stopped_units(&fixture);
        fixture
            .kernel
            .set_alsa(vec![open_substream(0, 0, 0, "playback", 500)]);
        fixture.kernel.add_process(
            500,
            77,
            "pw-cat",
            BTreeMap::new(),
            "/system.slice/escaped.scope",
        );
        fixture
            .kernel
            .set_process_fds(500, vec!["/dev/snd/pcmC0D0p".into()]);
        fixture.kernel.set_unix_sockets(vec![]);
        let outcome = collect_admission_evidence(
            &fixture.config,
            &fixture.kernel,
            &fixture.systemd,
            Some(&group),
            NEW_GROUP,
        )
        .unwrap();
        assert!(!outcome.complete);
        assert!(outcome
            .reasons
            .iter()
            .any(|reason| reason.contains("still RUNNING")));
        assert!(outcome
            .reasons
            .iter()
            .any(|reason| reason.contains("old handles or copies")));

        // Residual listener and old socket holder.
        let fixture = self::fixture("warm-connection");
        let mut group = recorded_group();
        let endpoint = fixture.config.policy.managed_endpoints[0]
            .to_string_lossy()
            .into_owned();
        group.add_channel(ChannelRecord {
            kind: "listener".into(),
            path: Some(endpoint.clone()),
            inode: Some(9001),
            first_seen_ns: 700,
        });
        stopped_units(&fixture);
        fixture
            .kernel
            .set_alsa(vec![closed_substream(0, 0, 0, "playback")]);
        fixture
            .kernel
            .set_unix_sockets(vec![listener_socket(9001, &endpoint)]);
        fixture.kernel.add_process(
            600,
            88,
            "wireplumber",
            BTreeMap::new(),
            "/system.slice/escaped.scope",
        );
        fixture
            .kernel
            .set_process_fds(600, vec!["socket:[9001]".into()]);
        let outcome = collect_admission_evidence(
            &fixture.config,
            &fixture.kernel,
            &fixture.systemd,
            Some(&group),
            NEW_GROUP,
        )
        .unwrap();
        assert!(!outcome.complete);
        assert!(outcome
            .reasons
            .iter()
            .any(|reason| reason.contains("still held by processes")));
        assert!(outcome
            .reasons
            .iter()
            .any(|reason| reason.contains("managed endpoint")));
    }

    #[test]
    fn warm_evidence_requires_matching_invocation_and_job_free_units() {
        let fixture = fixture("warm-invocation");
        let group = recorded_group();
        stopped_units(&fixture);
        fixture.kernel.set_alsa(vec![]);
        fixture.kernel.set_unix_sockets(vec![]);
        fixture.systemd.state().last_invocations.insert(
            "luwe-audiod.service".into(),
            "99999999999999999999999999999999".into(),
        );
        fixture.systemd.set_jobs(vec![crate::fixtures::job(
            "luwe-audio-pipewire.service",
            "start",
            "running",
        )]);
        let outcome = collect_admission_evidence(
            &fixture.config,
            &fixture.kernel,
            &fixture.systemd,
            Some(&group),
            NEW_GROUP,
        )
        .unwrap();
        assert!(!outcome.complete);
        assert!(outcome
            .reasons
            .iter()
            .any(|reason| reason.contains("invocation pairing")));
        assert!(outcome
            .reasons
            .iter()
            .any(|reason| reason.contains("in-flight jobs")));
    }

    #[test]
    fn cold_start_requires_never_started_units_and_no_residue() {
        let fixture = fixture("cold-clear");
        fixture
            .kernel
            .set_alsa(vec![closed_substream(0, 0, 0, "playback")]);
        fixture.kernel.set_unix_sockets(vec![]);
        let outcome = collect_admission_evidence(
            &fixture.config,
            &fixture.kernel,
            &fixture.systemd,
            None,
            NEW_GROUP,
        )
        .expect("cold evidence");
        assert!(outcome.complete, "reasons: {:?}", outcome.reasons);
        assert_eq!(outcome.refs.previous_group, None);
        let members: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&outcome.refs.members).unwrap()).unwrap();
        assert_eq!(members["previous_group"], serde_json::Value::Null);
        assert_eq!(members["candidate_group"], NEW_GROUP);
        assert_eq!(members["complete"], true);

        // Same-boot start residue or open device blocks cold start.
        let fixture = self::fixture("cold-residue");
        fixture.systemd.activate(
            "luwe-audio-pipewire.service",
            INV_PIPEWIRE,
            200,
            &unit_cgroup_path("luwe-audio-pipewire.service"),
        );
        fixture.systemd.deactivate("luwe-audio-pipewire.service");
        fixture
            .kernel
            .set_alsa(vec![open_substream(0, 0, 0, "playback", 200)]);
        fixture
            .kernel
            .set_unix_sockets(vec![listener_socket(77, "/run/luwe-audiod/role.sock")]);
        let outcome = collect_admission_evidence(
            &fixture.config,
            &fixture.kernel,
            &fixture.systemd,
            None,
            NEW_GROUP,
        )
        .unwrap();
        assert!(!outcome.complete);
        assert!(outcome
            .reasons
            .iter()
            .any(|reason| reason.contains("cold start rejected")));
    }

    #[test]
    fn device_confirmation_policy_requires_matching_affirmative_file() {
        let fixture = fixture("confirmation");
        let mut group = recorded_group();
        group.add_device(DeviceRecord {
            node: "/dev/snd/pcmC0D0p".into(),
            card: 0,
            pcm: 0,
            sub: 0,
            direction: "playback".into(),
            aliases: vec![],
            first_seen_ns: 700,
        });
        stopped_units(&fixture);
        fixture
            .kernel
            .set_alsa(vec![closed_substream(0, 0, 0, "playback")]);
        fixture.kernel.set_unix_sockets(vec![]);
        let mut config = fixture.config.clone();
        let confirmation_path = fixture.root.join("confirmation.json");
        config
            .policy
            .device_confirmation
            .require_authority_confirmation = true;
        config.policy.device_confirmation.confirmation_path = Some(confirmation_path.clone());
        let outcome = collect_admission_evidence(
            &config,
            &fixture.kernel,
            &fixture.systemd,
            Some(&group),
            NEW_GROUP,
        )
        .unwrap();
        assert!(!outcome.complete);
        assert!(outcome
            .reasons
            .iter()
            .any(|reason| reason.contains("unreadable")));

        std::fs::write(
            &confirmation_path,
            serde_json::to_vec(&serde_json::json!({
                "source": "alsa-driver:test",
                "boot": BOOT,
                "previous_group": OLD_GROUP,
                "all_handles_closed": true,
                "copies_reclaimed": true,
                "close_stops_immediately": true,
                "observed_at_ns": 1_500_000_000u64
            }))
            .unwrap(),
        )
        .unwrap();
        let outcome = collect_admission_evidence(
            &config,
            &fixture.kernel,
            &fixture.systemd,
            Some(&group),
            NEW_GROUP,
        )
        .unwrap();
        assert!(outcome.complete, "reasons: {:?}", outcome.reasons);
    }

    #[test]
    fn freshness_recheck_detects_resurrected_old_members_and_listeners() {
        let fixture = fixture("freshness");
        let mut group = recorded_group();
        group.add_channel(ChannelRecord {
            kind: "listener".into(),
            path: Some("/run/luwe-audiod/control.sock".into()),
            inode: Some(9001),
            first_seen_ns: 700,
        });
        stopped_units(&fixture);
        fixture.kernel.set_alsa(vec![]);
        fixture.kernel.set_unix_sockets(vec![]);
        assert!(verify_previous_still_clear(
            &fixture.config,
            &fixture.kernel,
            &fixture.systemd,
            Some(&group)
        )
        .is_empty());
        fixture.systemd.activate(
            "luwe-audio-pipewire.service",
            INV_PIPEWIRE,
            300,
            &unit_cgroup_path("luwe-audio-pipewire.service"),
        );
        fixture
            .kernel
            .set_unix_sockets(vec![listener_socket(9001, "/run/luwe-audiod/control.sock")]);
        let reasons = verify_previous_still_clear(
            &fixture.config,
            &fixture.kernel,
            &fixture.systemd,
            Some(&group),
        );
        assert!(reasons
            .iter()
            .any(|reason| reason.contains("became active")));
        assert!(reasons.iter().any(|reason| reason.contains("reappeared")));
    }

    #[test]
    fn recorded_member_without_start_cannot_be_claimed_stopped_after_start() {
        let fixture = fixture("unstarted");
        let mut group = GroupRecord::new(OLD_GROUP, SUPERVISOR, None, 500);
        for unit in FIXED_UNITS {
            group.members.push(MemberRecord::new(unit));
        }
        fixture.kernel.set_alsa(vec![]);
        fixture.kernel.set_unix_sockets(vec![]);
        fixture.systemd.activate(
            "luwe-audiod.service",
            INV_AUDIOD,
            100,
            &unit_cgroup_path("luwe-audiod.service"),
        );
        fixture.systemd.deactivate("luwe-audiod.service");
        fixture
            .kernel
            .set_cgroup(&unit_cgroup_path("luwe-audiod.service"), 0, vec![]);
        let outcome = collect_admission_evidence(
            &fixture.config,
            &fixture.kernel,
            &fixture.systemd,
            Some(&group),
            NEW_GROUP,
        )
        .unwrap();
        assert!(!outcome.complete);
        assert!(outcome
            .reasons
            .iter()
            .any(|reason| reason.contains("unstarted member")));
    }

    #[test]
    fn failed_activation_without_main_process_is_evidence_of_no_running_instance() {
        let fixture = fixture("failed-activation");
        let mut group = recorded_group();
        group
            .member_mut("luwe-audio-pipewire.service")
            .unwrap()
            .started = false;
        group
            .member_mut("luwe-audio-pipewire.service")
            .unwrap()
            .invocation = None;
        group
            .member_mut("luwe-audio-pipewire.service")
            .unwrap()
            .cgroup = None;
        stopped_units(&fixture);
        fixture
            .systemd
            .fail_activation("luwe-audio-pipewire.service", "exit-code");
        fixture.kernel.set_alsa(vec![]);
        fixture.kernel.set_unix_sockets(vec![]);
        let outcome = collect_admission_evidence(
            &fixture.config,
            &fixture.kernel,
            &fixture.systemd,
            Some(&group),
            NEW_GROUP,
        )
        .unwrap();
        assert!(outcome.complete, "reasons: {:?}", outcome.reasons);
    }

    #[test]
    fn active_unit_state_prevents_stopped_evidence() {
        let fixture = fixture("active");
        let group = recorded_group();
        fixture.kernel.set_alsa(vec![]);
        fixture.kernel.set_unix_sockets(vec![]);
        fixture.systemd.set_unit(active_unit(
            "luwe-audiod.service",
            INV_AUDIOD,
            100,
            &unit_cgroup_path("luwe-audiod.service"),
        ));
        let outcome = collect_admission_evidence(
            &fixture.config,
            &fixture.kernel,
            &fixture.systemd,
            Some(&group),
            NEW_GROUP,
        )
        .unwrap();
        assert!(!outcome.complete);
        assert!(outcome
            .reasons
            .iter()
            .any(|reason| reason.contains("not terminated")));
    }

    #[test]
    fn snapshot_timestamp_uses_monotonic_clock() {
        let fixture = fixture("clock");
        fixture.clock.set(4_242_000_000);
        fixture.kernel.set_alsa(vec![]);
        fixture.kernel.set_unix_sockets(vec![]);
        let outcome = collect_admission_evidence(
            &fixture.config,
            &fixture.kernel,
            &fixture.systemd,
            None,
            NEW_GROUP,
        )
        .unwrap();
        assert_eq!(outcome.refs.observed_at_ns, 4_242_000_000);
    }

    #[test]
    fn recorded_device_with_missing_substream_requires_affirmative_confirmation() {
        let fixture = fixture("missing-substream");
        let mut group = recorded_group();
        group.add_device(DeviceRecord {
            node: "/dev/snd/pcmC0D0p".into(),
            card: 0,
            pcm: 0,
            sub: 0,
            direction: "playback".into(),
            aliases: vec!["hw:0,0".into()],
            first_seen_ns: 700,
        });
        stopped_units(&fixture);
        fixture.kernel.set_alsa(vec![]);
        fixture.kernel.set_unix_sockets(vec![]);
        let outcome = collect_admission_evidence(
            &fixture.config,
            &fixture.kernel,
            &fixture.systemd,
            Some(&group),
            NEW_GROUP,
        )
        .unwrap();
        assert!(!outcome.complete);
        assert!(outcome
            .reasons
            .iter()
            .any(|reason| reason.contains("missing from /proc/asound")));

        let mut config = fixture.config.clone();
        let confirmation_path = fixture.root.join("confirmation.json");
        config
            .policy
            .device_confirmation
            .require_authority_confirmation = true;
        config.policy.device_confirmation.confirmation_path = Some(confirmation_path.clone());
        std::fs::write(
            &confirmation_path,
            serde_json::to_vec(&serde_json::json!({
                "source": "alsa-driver:test",
                "boot": BOOT,
                "previous_group": OLD_GROUP,
                "all_handles_closed": true,
                "copies_reclaimed": true,
                "close_stops_immediately": true,
                "observed_at_ns": 1_500_000_000u64
            }))
            .unwrap(),
        )
        .unwrap();
        let outcome = collect_admission_evidence(
            &config,
            &fixture.kernel,
            &fixture.systemd,
            Some(&group),
            NEW_GROUP,
        )
        .unwrap();
        assert!(outcome.complete, "reasons: {:?}", outcome.reasons);
    }

    #[test]
    fn recorded_device_holder_matches_aliases_and_direction() {
        let fixture = fixture("alias-holder");
        let mut group = recorded_group();
        group.add_device(DeviceRecord {
            node: "/dev/snd/pcmC0D0p".into(),
            card: 0,
            pcm: 0,
            sub: 0,
            direction: "playback".into(),
            aliases: vec!["hw:0,0".into()],
            first_seen_ns: 700,
        });
        stopped_units(&fixture);
        fixture
            .kernel
            .set_alsa(vec![closed_substream(0, 0, 0, "playback")]);
        fixture.kernel.set_unix_sockets(vec![]);
        fixture.kernel.add_process(
            700,
            99,
            "leaked-pw-cat",
            BTreeMap::new(),
            "/system.slice/escaped.scope",
        );
        fixture.kernel.set_process_fds(
            700,
            vec!["/dev/snd/by-path/pci-0000:00:1f.3-pcmC0D0p".into()],
        );
        let outcome = collect_admission_evidence(
            &fixture.config,
            &fixture.kernel,
            &fixture.systemd,
            Some(&group),
            NEW_GROUP,
        )
        .unwrap();
        assert!(!outcome.complete);
        assert!(outcome
            .reasons
            .iter()
            .any(|reason| reason.contains("old handles or copies")));

        fixture.kernel.set_process_fds(
            700,
            vec!["/dev/snd/by-path/pci-0000:00:1f.3-pcmC0D0c".into()],
        );
        let outcome = collect_admission_evidence(
            &fixture.config,
            &fixture.kernel,
            &fixture.systemd,
            Some(&group),
            NEW_GROUP,
        )
        .unwrap();
        assert!(outcome.complete, "reasons: {:?}", outcome.reasons);
    }

    #[test]
    fn listener_removed_but_server_copy_remaining_blocks_connections_evidence() {
        let fixture = fixture("server-copy");
        let mut group = recorded_group();
        let endpoint = "/run/luwe-audiod/control.sock";
        group.add_channel(ChannelRecord {
            kind: "listener".into(),
            path: Some(endpoint.into()),
            inode: Some(9001),
            first_seen_ns: 700,
        });
        group.add_channel(ChannelRecord {
            kind: "group_socket".into(),
            path: None,
            inode: Some(9003),
            first_seen_ns: 700,
        });
        stopped_units(&fixture);
        fixture
            .kernel
            .set_alsa(vec![closed_substream(0, 0, 0, "playback")]);
        fixture
            .kernel
            .set_unix_sockets(vec![anonymous_socket(9003)]);
        fixture.kernel.add_process(
            800,
            101,
            "leaked-bridge",
            BTreeMap::new(),
            "/system.slice/escaped.scope",
        );
        fixture
            .kernel
            .set_process_fds(800, vec!["socket:[9003]".into()]);
        let outcome = collect_admission_evidence(
            &fixture.config,
            &fixture.kernel,
            &fixture.systemd,
            Some(&group),
            NEW_GROUP,
        )
        .unwrap();
        assert!(!outcome.complete);
        assert!(outcome
            .reasons
            .iter()
            .any(|reason| reason.contains("server/bridge socket")));

        fixture
            .kernel
            .set_unix_sockets(vec![client_socket(9002, "")]);
        fixture
            .kernel
            .set_process_fds(800, vec!["socket:[9002]".into()]);
        let outcome = collect_admission_evidence(
            &fixture.config,
            &fixture.kernel,
            &fixture.systemd,
            Some(&group),
            NEW_GROUP,
        )
        .unwrap();
        assert!(outcome.complete, "reasons: {:?}", outcome.reasons);
    }

    #[test]
    fn cold_start_rejects_unavailable_journal_and_declared_legacy_entries() {
        let defaults = crate::config::Policy::default();
        assert!(defaults.cold_start_journal_check);
        assert!(defaults
            .external_substitute_units
            .iter()
            .any(|unit| unit == "pipewire.service"));

        let fixture = fixture("cold-journal-error");
        fixture.kernel.set_alsa(vec![]);
        fixture.kernel.set_unix_sockets(vec![]);
        fixture.systemd.fail_journal_probe("pipewire.service");
        let outcome = collect_admission_evidence(
            &fixture.config,
            &fixture.kernel,
            &fixture.systemd,
            None,
            NEW_GROUP,
        )
        .unwrap();
        assert!(!outcome.complete);
        assert!(outcome
            .reasons
            .iter()
            .any(|reason| reason.contains("journal probe")));

        let fixture = self::fixture("cold-legacy-entry");
        fixture.kernel.set_alsa(vec![]);
        fixture.kernel.set_unix_sockets(vec![]);
        fixture.systemd.activate(
            "wireplumber.service",
            "99999999999999999999999999999999",
            404,
            "/system.slice/wireplumber.service",
        );
        let outcome = collect_admission_evidence(
            &fixture.config,
            &fixture.kernel,
            &fixture.systemd,
            None,
            NEW_GROUP,
        )
        .unwrap();
        assert!(!outcome.complete);
        assert!(outcome
            .reasons
            .iter()
            .any(|reason| reason.contains("wireplumber.service")));
    }

    #[test]
    fn recorded_legacy_cgroup_path_is_rejected() {
        let fixture = fixture("legacy-cgroup");
        let mut group = recorded_group();
        group.member_mut("luwe-audiod.service").unwrap().cgroup =
            Some("/luwe-audio.slice/luwe-audiod.service".into());
        stopped_units(&fixture);
        fixture.kernel.set_alsa(vec![]);
        fixture.kernel.set_unix_sockets(vec![]);
        let outcome = collect_admission_evidence(
            &fixture.config,
            &fixture.kernel,
            &fixture.systemd,
            Some(&group),
            NEW_GROUP,
        )
        .unwrap();
        assert!(!outcome.complete);
        assert!(outcome
            .reasons
            .iter()
            .any(|reason| reason.contains("not the real slice path")));
    }

    #[test]
    fn closure_probe_detects_residual_descriptor_holder() {
        let fixture = fixture("probe-residual-holder");
        let mut group = recorded_group();
        group.add_device(DeviceRecord {
            node: "/dev/snd/pcmC0D0p".into(),
            card: 0,
            pcm: 0,
            sub: 0,
            direction: "playback".into(),
            aliases: vec!["hw:0,0".into()],
            first_seen_ns: 700,
        });
        stopped_units(&fixture);
        fixture.kernel.set_alsa(vec![
            closed_substream(0, 0, 0, "playback"),
            closed_substream(0, 0, 0, "capture"),
        ]);
        fixture.kernel.set_unix_sockets(vec![]);
        fixture.kernel.add_process(
            4000,
            550,
            "holder",
            std::collections::BTreeMap::new(),
            "/user.slice/holder.scope",
        );
        fixture
            .kernel
            .set_process_fds(4000, vec!["/dev/snd/pcmC0D0p".into()]);

        let probe = probe_stop_closure(&fixture.config, &fixture.kernel, &fixture.systemd, &group)
            .expect("probe");
        assert!(!probe.is_clear(), "reasons: {:?}", probe.reasons);
        assert!(
            probe
                .reasons
                .iter()
                .any(|reason| reason
                    .contains("old handles or copies still reference /dev/snd/pcmC0D0p")),
            "{:?}",
            probe.reasons
        );
    }

    fn unstarted_member_group() -> GroupRecord {
        let mut group = recorded_group();
        let member = group
            .member_mut("luwe-audio-wireplumber.service")
            .expect("member");
        *member = MemberRecord::new("luwe-audio-wireplumber.service");
        group
    }

    fn stopped_two_members(fixture: &Fixture) {
        for (unit, invocation) in [
            ("luwe-audiod.service", INV_AUDIOD),
            ("luwe-audio-pipewire.service", INV_PIPEWIRE),
        ] {
            fixture
                .systemd
                .activate(unit, invocation, 100, &unit_cgroup_path(unit));
            fixture.systemd.deactivate(unit);
            fixture
                .kernel
                .set_cgroup(&unit_cgroup_path(unit), 0, vec![]);
        }
        fixture.systemd.clear_jobs();
        fixture.kernel.set_alsa(vec![
            closed_substream(0, 0, 0, "playback"),
            closed_substream(0, 0, 0, "capture"),
        ]);
        fixture.kernel.set_unix_sockets(vec![]);
    }

    #[test]
    fn closure_probe_requires_journal_history_for_unrecorded_member() {
        let fixture = fixture("probe-unstarted-journal");
        let group = unstarted_member_group();
        stopped_two_members(&fixture);

        // The unrecorded member is proven unused without any historical
        // activity: closure is affirmative.
        let probe = probe_stop_closure(&fixture.config, &fixture.kernel, &fixture.systemd, &group)
            .expect("probe");
        assert!(probe.is_clear(), "reasons: {:?}", probe.reasons);

        // A unit with journal activity in this boot is a start the protected
        // record cannot account for: it must fail the closure probe.
        fixture
            .systemd
            .mark_journal_activity("luwe-audio-wireplumber.service");
        let probe = probe_stop_closure(&fixture.config, &fixture.kernel, &fixture.systemd, &group)
            .expect("probe");
        assert!(!probe.is_clear(), "reasons: {:?}", probe.reasons);
        assert!(
            probe.reasons.iter().any(|reason| reason
                .contains("journal shows activity for luwe-audio-wireplumber.service")),
            "{:?}",
            probe.reasons
        );
    }

    #[test]
    fn closure_probe_treats_blocked_journal_readback_for_unrecorded_member_as_missing() {
        let fixture = fixture("probe-unstarted-journal-error");
        let group = unstarted_member_group();
        stopped_two_members(&fixture);
        fixture
            .systemd
            .fail_journal_probe("luwe-audio-wireplumber.service");

        let probe = probe_stop_closure(&fixture.config, &fixture.kernel, &fixture.systemd, &group)
            .expect("probe");
        assert!(!probe.is_clear(), "reasons: {:?}", probe.reasons);
        assert!(
            probe
                .reasons
                .iter()
                .any(|reason| reason
                    .contains("journal probe for luwe-audio-wireplumber.service failed")),
            "{:?}",
            probe.reasons
        );
    }

    struct RecordingJournal {
        inner: FakeSystemd,
        probes: std::sync::Mutex<Vec<(String, std::time::Duration)>>,
    }

    impl RecordingJournal {
        fn new(inner: FakeSystemd) -> Self {
            Self {
                inner,
                probes: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn probes(&self) -> Vec<(String, std::time::Duration)> {
            self.probes.lock().unwrap().clone()
        }
    }

    impl crate::systemd::SystemdManager for RecordingJournal {
        fn show_unit(&self, unit: &str) -> Result<UnitState, String> {
            self.inner.show_unit(unit)
        }

        fn list_jobs(&self) -> Result<Vec<crate::systemd::JobEntry>, String> {
            self.inner.list_jobs()
        }

        fn start_unit(&self, unit: &str) -> Result<(), String> {
            self.inner.start_unit(unit)
        }

        fn stop_unit(&self, unit: &str) -> Result<(), String> {
            self.inner.stop_unit(unit)
        }

        fn kill_unit(&self, unit: &str, signal: &str) -> Result<(), String> {
            self.inner.kill_unit(unit, signal)
        }

        fn unit_was_started_this_boot(&self, unit: &str) -> Result<bool, String> {
            self.inner.unit_was_started_this_boot(unit)
        }

        fn unit_has_journal_activity(&self, unit: &str) -> Result<bool, String> {
            self.inner.unit_has_journal_activity(unit)
        }

        fn unit_has_journal_activity_within(
            &self,
            unit: &str,
            timeout: std::time::Duration,
        ) -> Result<bool, String> {
            self.probes
                .lock()
                .unwrap()
                .push((unit.to_string(), timeout));
            self.inner.unit_has_journal_activity(unit)
        }

        fn last_invocation_id(&self, unit: &str) -> Option<String> {
            self.inner.last_invocation_id(unit)
        }
    }

    #[test]
    fn cold_start_and_stop_closure_use_separate_journal_budgets() {
        let cold = fixture("journal-budget-cold");
        cold.kernel.set_alsa(vec![]);
        cold.kernel.set_unix_sockets(vec![]);
        let manager = RecordingJournal::new(cold.systemd.clone());
        let outcome =
            collect_admission_evidence(&cold.config, &cold.kernel, &manager, None, NEW_GROUP)
                .unwrap();
        assert!(outcome.complete, "reasons: {:?}", outcome.reasons);
        let probes = manager.probes();
        assert_eq!(
            probes.len(),
            FIXED_UNITS.len() + cold.config.policy.external_substitute_units.len()
        );
        assert!(probes
            .iter()
            .all(|(_, timeout)| *timeout == COLD_START_JOURNAL_PROBE_TIMEOUT));
        assert!(probes
            .iter()
            .all(|(_, timeout)| *timeout > STOP_JOURNAL_PROBE_TIMEOUT));

        let stopped = fixture("journal-budget-stop");
        let group = unstarted_member_group();
        stopped_two_members(&stopped);
        let manager = RecordingJournal::new(stopped.systemd.clone());
        let probe =
            probe_stop_closure(&stopped.config, &stopped.kernel, &manager, &group).expect("probe");
        assert!(probe.is_clear(), "reasons: {:?}", probe.reasons);
        let probes = manager.probes();
        assert_eq!(probes.len(), 1, "{probes:?}");
        assert_eq!(probes[0].0, "luwe-audio-wireplumber.service");
        assert_eq!(probes[0].1, STOP_JOURNAL_PROBE_TIMEOUT);
    }

    struct BatchRecordingJournal {
        inner: FakeSystemd,
        batch: Result<Option<bool>, String>,
        batch_delay: Duration,
        probe_delay: Duration,
        batch_calls: std::sync::Mutex<usize>,
        batch_timeouts: std::sync::Mutex<Vec<Duration>>,
        probes: std::sync::Mutex<Vec<(String, std::time::Duration)>>,
    }

    impl BatchRecordingJournal {
        fn new(inner: FakeSystemd, batch: Result<Option<bool>, String>) -> Self {
            Self::new_slow(inner, batch, Duration::ZERO, Duration::ZERO)
        }

        fn new_slow(
            inner: FakeSystemd,
            batch: Result<Option<bool>, String>,
            batch_delay: Duration,
            probe_delay: Duration,
        ) -> Self {
            Self {
                inner,
                batch,
                batch_delay,
                probe_delay,
                batch_calls: std::sync::Mutex::new(0),
                batch_timeouts: std::sync::Mutex::new(Vec::new()),
                probes: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn batch_calls(&self) -> usize {
            *self.batch_calls.lock().unwrap()
        }

        fn batch_timeouts(&self) -> Vec<Duration> {
            self.batch_timeouts.lock().unwrap().clone()
        }

        fn probes(&self) -> Vec<(String, std::time::Duration)> {
            self.probes.lock().unwrap().clone()
        }
    }

    impl crate::systemd::SystemdManager for BatchRecordingJournal {
        fn show_unit(&self, unit: &str) -> Result<UnitState, String> {
            self.inner.show_unit(unit)
        }

        fn list_jobs(&self) -> Result<Vec<crate::systemd::JobEntry>, String> {
            self.inner.list_jobs()
        }

        fn start_unit(&self, unit: &str) -> Result<(), String> {
            self.inner.start_unit(unit)
        }

        fn stop_unit(&self, unit: &str) -> Result<(), String> {
            self.inner.stop_unit(unit)
        }

        fn kill_unit(&self, unit: &str, signal: &str) -> Result<(), String> {
            self.inner.kill_unit(unit, signal)
        }

        fn unit_was_started_this_boot(&self, unit: &str) -> Result<bool, String> {
            self.inner.unit_was_started_this_boot(unit)
        }

        fn unit_has_journal_activity(&self, unit: &str) -> Result<bool, String> {
            self.inner.unit_has_journal_activity(unit)
        }

        fn journal_activity_any(
            &self,
            _units: &[String],
            timeout: std::time::Duration,
        ) -> Result<Option<bool>, String> {
            *self.batch_calls.lock().unwrap() += 1;
            self.batch_timeouts.lock().unwrap().push(timeout);
            if !self.batch_delay.is_zero() {
                std::thread::sleep(self.batch_delay);
            }
            self.batch.clone()
        }

        fn unit_has_journal_activity_within(
            &self,
            unit: &str,
            timeout: std::time::Duration,
        ) -> Result<bool, String> {
            self.probes
                .lock()
                .unwrap()
                .push((unit.to_string(), timeout));
            if !self.probe_delay.is_zero() {
                if self.probe_delay > timeout {
                    std::thread::sleep(timeout);
                    return Err(format!(
                        "journal probe for {unit} timed out after {}ms",
                        timeout.as_millis()
                    ));
                }
                std::thread::sleep(self.probe_delay);
                return Ok(true);
            }
            self.inner.unit_has_journal_activity(unit)
        }

        fn last_invocation_id(&self, unit: &str) -> Option<String> {
            self.inner.last_invocation_id(unit)
        }
    }

    #[test]
    fn cold_start_journal_batch_accepts_clean_and_rejects_active_with_diagnostics() {
        let blocked = fixture("journal-batch-blocked");
        blocked.kernel.set_alsa(vec![]);
        blocked.kernel.set_unix_sockets(vec![]);
        let manager = BatchRecordingJournal::new(blocked.systemd.clone(), Ok(Some(true)));
        blocked.systemd.mark_journal_activity("pipewire.service");
        let outcome =
            collect_admission_evidence(&blocked.config, &blocked.kernel, &manager, None, NEW_GROUP)
                .unwrap();
        assert!(!outcome.complete);
        assert!(
            outcome
                .reasons
                .iter()
                .any(|reason| reason.contains("journal shows activity for pipewire.service")),
            "{:?}",
            outcome.reasons
        );
        assert_eq!(manager.batch_calls(), 1);
        assert!(manager
            .probes()
            .iter()
            .all(|(_, timeout)| *timeout == COLD_START_JOURNAL_PROBE_TIMEOUT));

        let failed = fixture("journal-batch-failed");
        failed.kernel.set_alsa(vec![]);
        failed.kernel.set_unix_sockets(vec![]);
        let manager = BatchRecordingJournal::new(
            failed.systemd.clone(),
            Err("journalctl timed out after 15000ms".into()),
        );
        let outcome =
            collect_admission_evidence(&failed.config, &failed.kernel, &manager, None, NEW_GROUP)
                .unwrap();
        assert!(!outcome.complete);
        assert!(
            outcome
                .reasons
                .iter()
                .any(|reason| reason.contains("cold-start journal probe failed")
                    && reason.contains("systemd-journald")),
            "{:?}",
            outcome.reasons
        );
        assert!(manager.probes().is_empty());

        let clear = fixture("journal-batch-clear");
        clear.kernel.set_alsa(vec![]);
        clear.kernel.set_unix_sockets(vec![]);
        let manager = BatchRecordingJournal::new(clear.systemd.clone(), Ok(Some(false)));
        let outcome =
            collect_admission_evidence(&clear.config, &clear.kernel, &manager, None, NEW_GROUP)
                .unwrap();
        assert!(outcome.complete, "reasons: {:?}", outcome.reasons);
        assert_eq!(manager.batch_calls(), 1);
        assert!(manager.probes().is_empty());
    }

    #[test]
    fn cold_start_journal_batch_activity_is_not_downgraded_by_empty_unit_probes() {
        let fixture = fixture("journal-batch-rotated");
        fixture.kernel.set_alsa(vec![]);
        fixture.kernel.set_unix_sockets(vec![]);
        let manager = BatchRecordingJournal::new(fixture.systemd.clone(), Ok(Some(true)));
        let outcome =
            collect_admission_evidence(&fixture.config, &fixture.kernel, &manager, None, NEW_GROUP)
                .unwrap();
        assert!(
            !outcome.complete,
            "batch activity must reject even when every per-unit probe rotated clean"
        );
        assert!(
            outcome
                .reasons
                .iter()
                .any(|reason| reason.contains("journal batch observed activity")
                    && reason.contains("could not attribute it")),
            "{:?}",
            outcome.reasons
        );
        assert!(
            !outcome
                .reasons
                .iter()
                .any(|reason| reason.contains("journal shows activity for")),
            "clean per-unit readbacks must not be rewritten as activity for every unit: {:?}",
            outcome.reasons
        );
        assert_eq!(manager.batch_calls(), 1);
        assert!(!manager.probes().is_empty());
    }

    #[test]
    fn cold_start_journal_fallback_uses_the_remaining_batch_budget() {
        let inner = FakeSystemd::new();
        let budget = Duration::from_millis(160);
        let manager = BatchRecordingJournal::new_slow(
            inner,
            Ok(Some(true)),
            Duration::from_millis(110),
            Duration::from_millis(300),
        );
        let units = vec!["a.service".to_string(), "b.service".to_string()];
        let started = Instant::now();
        let probe = probe_cold_start_journal_with_limits(
            &manager,
            &units,
            Duration::from_millis(200),
            Duration::from_millis(100),
            budget,
        );
        let results = &probe.results;
        let elapsed = started.elapsed();
        assert!(
            elapsed < budget + Duration::from_millis(80),
            "batch plus fallback exceeded the shared budget: {elapsed:?}"
        );
        assert!(
            results.values().all(|result| result.is_err()),
            "{results:?}"
        );
        assert!(
            results
                .get("b.service")
                .map(|result| match result {
                    Err(error) => error.contains("budget of 160 ms exhausted"),
                    Ok(_) => false,
                })
                .unwrap_or(false),
            "{results:?}"
        );
        let batch_timeouts = manager.batch_timeouts();
        assert_eq!(batch_timeouts.len(), 1);
        assert!(
            batch_timeouts[0] <= budget,
            "batch must be bounded by the shared budget: {batch_timeouts:?}"
        );
        let probes = manager.probes();
        assert_eq!(probes.len(), 1, "{probes:?}");
        assert!(
            probes[0].1 < Duration::from_millis(100),
            "per-unit probe must only receive the remaining budget: {probes:?}"
        );
    }

    struct ScriptedJournal {
        inner: FakeSystemd,
        batch: Result<Option<bool>, String>,
        batch_delay: Duration,
        late_probe_at: Option<usize>,
        late_probe_delay: Duration,
        probe_calls: std::sync::Mutex<usize>,
    }

    impl ScriptedJournal {
        fn new(
            inner: FakeSystemd,
            batch: Result<Option<bool>, String>,
            batch_delay: Duration,
            late_probe_at: Option<usize>,
            late_probe_delay: Duration,
        ) -> Self {
            Self {
                inner,
                batch,
                batch_delay,
                late_probe_at,
                late_probe_delay,
                probe_calls: std::sync::Mutex::new(0),
            }
        }
    }

    impl crate::systemd::SystemdManager for ScriptedJournal {
        fn show_unit(&self, unit: &str) -> Result<UnitState, String> {
            self.inner.show_unit(unit)
        }

        fn list_jobs(&self) -> Result<Vec<crate::systemd::JobEntry>, String> {
            self.inner.list_jobs()
        }

        fn start_unit(&self, unit: &str) -> Result<(), String> {
            self.inner.start_unit(unit)
        }

        fn stop_unit(&self, unit: &str) -> Result<(), String> {
            self.inner.stop_unit(unit)
        }

        fn kill_unit(&self, unit: &str, signal: &str) -> Result<(), String> {
            self.inner.kill_unit(unit, signal)
        }

        fn unit_was_started_this_boot(&self, unit: &str) -> Result<bool, String> {
            self.inner.unit_was_started_this_boot(unit)
        }

        fn unit_has_journal_activity(&self, unit: &str) -> Result<bool, String> {
            self.inner.unit_has_journal_activity(unit)
        }

        fn journal_activity_any(
            &self,
            _units: &[String],
            _timeout: std::time::Duration,
        ) -> Result<Option<bool>, String> {
            if !self.batch_delay.is_zero() {
                std::thread::sleep(self.batch_delay);
            }
            self.batch.clone()
        }

        fn unit_has_journal_activity_within(
            &self,
            unit: &str,
            _timeout: std::time::Duration,
        ) -> Result<bool, String> {
            let mut calls = self.probe_calls.lock().unwrap();
            let index = *calls;
            *calls += 1;
            if self.late_probe_at == Some(index) {
                std::thread::sleep(self.late_probe_delay);
                return Ok(false);
            }
            self.inner.unit_has_journal_activity(unit)
        }

        fn last_invocation_id(&self, unit: &str) -> Option<String> {
            self.inner.last_invocation_id(unit)
        }
    }

    fn cold_start_outcome_with_journal(
        fixture: &Fixture,
        manager: &dyn crate::systemd::SystemdManager,
        batch_timeout: Duration,
        probe_timeout: Duration,
        budget: Duration,
    ) -> AdmissionEvidenceOutcome {
        let mut snapshot = SystemSnapshot::capture_state(
            &fixture.config,
            &fixture.kernel,
            &fixture.systemd,
            &[],
            true,
            None,
        )
        .unwrap();
        snapshot.alsa = Ok(vec![]);
        snapshot.alsa_owner_cgroups = BTreeMap::new();
        snapshot.unix_sockets = Ok(vec![]);
        snapshot.pid_fds = BTreeMap::new();
        snapshot.pid_meta = BTreeMap::new();
        snapshot.pid_fds_scanned = true;
        snapshot.confirmation = None;
        let units: Vec<String> = snapshot.units.keys().cloned().collect();
        snapshot.probe_cold_start_journal_with_limits(
            manager,
            &units,
            batch_timeout,
            probe_timeout,
            budget,
        );
        write_admission_evidence(&fixture.config, &snapshot, None, NEW_GROUP).unwrap()
    }

    #[test]
    fn cold_start_rejects_late_clean_batch_even_when_other_evidence_is_clean() {
        let fixture = fixture("journal-late-clean-batch");
        let manager = ScriptedJournal::new(
            fixture.systemd.clone(),
            Ok(Some(false)),
            Duration::from_millis(80),
            None,
            Duration::ZERO,
        );
        let outcome = cold_start_outcome_with_journal(
            &fixture,
            &manager,
            Duration::from_millis(30),
            Duration::from_millis(30),
            Duration::from_millis(200),
        );
        assert!(
            !outcome.complete,
            "a clean batch answer after its deadline must not admit a cold start"
        );
        assert!(
            outcome
                .reasons
                .iter()
                .any(|reason| reason.contains("late clean evidence")),
            "{:?}",
            outcome.reasons
        );
    }

    #[test]
    fn cold_start_rejects_late_clean_final_unit_probe_even_when_other_evidence_is_clean() {
        let fixture = fixture("journal-late-clean-probe");
        let unit_count = FIXED_UNITS.len() + fixture.config.policy.external_substitute_units.len();
        let manager = ScriptedJournal::new(
            fixture.systemd.clone(),
            Ok(None),
            Duration::ZERO,
            Some(unit_count - 1),
            Duration::from_millis(80),
        );
        let outcome = cold_start_outcome_with_journal(
            &fixture,
            &manager,
            Duration::from_millis(30),
            Duration::from_millis(30),
            Duration::from_millis(200),
        );
        assert!(
            !outcome.complete,
            "a late clean final single-unit answer must not admit a cold start"
        );
        assert!(
            outcome
                .reasons
                .iter()
                .any(|reason| reason.contains("late clean evidence")),
            "{:?}",
            outcome.reasons
        );
    }
}
