//! Serial coordinator for the LUWE system audio failure group.
//!
//! One instance owns the protected deployment record for the current boot. It
//! starts at most one candidate group per supervisor invocation, monitors the
//! fixed members, accepts `StopGroup`, and only admits a candidate after fresh
//! member/device/connection evidence for the previous generation is complete.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::admission_members::{
    start_ticks_to_ns, AdmissionMemberInstance, AdmissionMembersProjection,
    AdmissionMembersPublisher, PIPEWIRE_UNIT, WIREPLUMBER_UNIT,
};
use crate::config::{
    is_fixed_unit_cgroup, unit_cgroup_path, SupervisorConfig, AUDIOD_UNIT, FIXED_UNITS,
    GROUP_TARGET_UNIT, STOP_EVIDENCE_CAPTURE_BUDGET_MS,
};
use crate::forensics;
use crate::kernel::KernelView;
use crate::launch;
use crate::protocol::{
    accepted_response, blocked_response, parse_request, response_error, valid_opaque_id,
    verified_response, CloseTiming, Request, ERR_AUTHORITY_UNAVAILABLE, ERR_CONFLICT,
    ERR_NOT_AUTHORIZED, ERR_STALE_GENERATION, ERR_UNAUTHENTICATED,
};
use crate::record::{
    ensure_private_dir, read_durable_last_launch_boot, write_durable_last_launch_boot,
    AdmissionRecord, ChannelRecord, CloseTimingRecord, DeviceRecord, DurableLaunchMarker,
    EvidenceRefs, GroupRecord, KillAttemptRecord, KillDispositionRecord, MemberRecord, RecordStore,
    RecoveryRecord, RequestAudit, StopRecord, StopTimingRecord, SupervisorRecord,
};
use crate::systemd::{JobEntry, KillOutcome, KillSubmission, SystemdManager, UnitState};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCred {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lifecycle {
    Reconcile,
    Launching,
    Active,
    Stopping,
    Stopped,
    Quarantined,
}

#[derive(Debug, Clone)]
struct LaunchState {
    group: String,
    deadline_ns: u64,
}

#[derive(Debug, Clone)]
struct StopState {
    group: String,
    request_id: String,
    stop_deadline_ns: u64,
    quarantine_deadline_ns: u64,
    effective_kill_deadline_ns: Option<u64>,
    timing: StopTimingRecord,
    quarantine_window_ms: u64,
    stop_issued: bool,
    allow_supervisor_first_close: bool,
    stopped_units: BTreeSet<String>,
    kill_issued: bool,
    kill_round: u32,
    substitution: bool,
    closure_proven: bool,
    last_evidence_ns: Option<u64>,
    relaunch_after_stop: bool,
    shutdown: bool,
    recovery: bool,
}

#[derive(Debug, Clone, Default)]
struct AdoptionOutcome {
    substitution: bool,
    pending: BTreeSet<String>,
}

#[derive(Debug, Clone)]
struct WatchdogJob {
    group: String,
    request_id: String,
    members: Vec<MemberRecord>,
    stop_deadline_ns: u64,
    quarantine_deadline_ns: u64,
    effective_kill_deadline_ns: Option<u64>,
    timing: StopTimingRecord,
    quarantine_window_ms: u64,
    kill_dispatched: bool,
    kill_round: u32,
    recovery: bool,
}

#[derive(Debug, Clone)]
struct SystemCloseAnchor {
    close_issued_at_ns: u64,
    source: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KillPhase {
    Pending,
    Running,
    Done,
}

fn quarantine_deadline_reason(quarantine_window_ms: u64) -> String {
    format!(
        "quarantine deadline ({quarantine_window_ms} ms) expired before closure evidence could be collected"
    )
}

fn evidence_capture_timeout_reason() -> String {
    format!(
        "stop evidence capture did not complete within {STOP_EVIDENCE_CAPTURE_BUDGET_MS} ms after closure was proven"
    )
}

fn window_ns(milliseconds: u64) -> u64 {
    milliseconds.saturating_mul(1_000_000)
}

fn ensure_recovery<'a>(
    entry: &'a mut GroupRecord,
    supervisor: &str,
    now: u64,
) -> &'a mut RecoveryRecord {
    entry.recovery.get_or_insert_with(|| RecoveryRecord {
        supervisor: supervisor.to_string(),
        started_at_ns: now,
        status: "reconciling".into(),
        stage: "reconcile".into(),
        reasons: Vec::new(),
        evidence: None,
        updated_at_ns: now,
        kill_round: 0,
        timing: None,
        kill_attempts: Vec::new(),
    })
}

fn has_possible_kill_request(round: u32, attempts: &[KillAttemptRecord]) -> bool {
    if round > 0 && attempts.is_empty() {
        return true;
    }
    attempts.iter().any(|attempt| {
        matches!(
            attempt.outcome,
            KillOutcome::Pending | KillOutcome::Committed | KillOutcome::Unconfirmed
        ) || attempt.bytes_written > 0
    })
}

fn group_has_possible_kill_request(group: &GroupRecord) -> bool {
    let stop = group
        .stop
        .as_ref()
        .map(|stop| has_possible_kill_request(stop.kill_round, &stop.kill_attempts))
        .unwrap_or(false);
    let recovery = group
        .recovery
        .as_ref()
        .map(|recovery| has_possible_kill_request(recovery.kill_round, &recovery.kill_attempts))
        .unwrap_or(false);
    stop || recovery
}

struct KillJournal<'a> {
    store: &'a RecordStore,
    config: &'a SupervisorConfig,
    write_lock: &'a Mutex<()>,
}

impl KillJournal<'_> {
    fn update_group(
        &self,
        group: &str,
        now: u64,
        update: impl FnOnce(&mut GroupRecord, &str, u64),
    ) -> Result<(), String> {
        let write_lock = self.write_lock;
        let _guard = write_lock.lock().unwrap_or_else(|error| error.into_inner());
        let loaded = self.store.load(&self.config.supervisor_invocation, now)?;
        if loaded.corrupt || loaded.other_boot {
            return Err("protected deployment record is unavailable".into());
        }
        let mut record = loaded.record;
        let supervisor = self.config.supervisor_invocation.clone();
        let entry = record
            .group_mut(group)
            .ok_or_else(|| format!("group {group} is missing from the protected record"))?;
        update(entry, &supervisor, now);
        entry.updated_at_ns = now;
        record.updated_at_ns = now;
        self.store.save(&record)
    }

    fn persist_round(
        &self,
        group: &str,
        recovery: bool,
        round: u32,
        now: u64,
    ) -> Result<(), String> {
        self.update_group(group, now, |entry, supervisor, now| {
            if recovery {
                let record = ensure_recovery(entry, supervisor, now);
                if record.kill_round < round {
                    record.kill_round = round;
                }
                record.updated_at_ns = now;
            } else if let Some(stop) = entry.stop.as_mut() {
                if stop.kill_round < round {
                    stop.kill_round = round;
                }
            }
        })
    }

    fn persist_attempt(
        &self,
        group: &str,
        recovery: bool,
        attempt: &KillAttemptRecord,
        now: u64,
    ) -> Result<(), String> {
        self.update_group(group, now, |entry, supervisor, now| {
            if recovery {
                let record = ensure_recovery(entry, supervisor, now);
                merge_kill_attempts(&mut record.kill_attempts, std::slice::from_ref(attempt));
                record.updated_at_ns = now;
            } else if let Some(stop) = entry.stop.as_mut() {
                merge_kill_attempts(&mut stop.kill_attempts, std::slice::from_ref(attempt));
            }
        })
    }
}

fn merge_kill_attempts(target: &mut Vec<KillAttemptRecord>, incoming: &[KillAttemptRecord]) {
    for attempt in incoming {
        if let Some(existing) = target
            .iter_mut()
            .find(|item| !item.attempt_id.is_empty() && item.attempt_id == attempt.attempt_id)
        {
            if existing.outcome == KillOutcome::Pending || attempt.outcome != KillOutcome::Pending {
                *existing = attempt.clone();
            }
            continue;
        }
        if !target.contains(attempt) {
            target.push(attempt.clone());
        }
    }
}

fn append_attempts_to_group(
    entry: &mut GroupRecord,
    recovery: bool,
    attempts: &[KillAttemptRecord],
    supervisor: &str,
    now: u64,
) {
    if attempts.is_empty() {
        return;
    }
    if recovery {
        let record = entry.recovery.get_or_insert_with(|| RecoveryRecord {
            supervisor: supervisor.to_string(),
            started_at_ns: now,
            status: "reconciling".into(),
            stage: "reconcile".into(),
            reasons: Vec::new(),
            evidence: None,
            updated_at_ns: now,
            kill_round: 0,
            timing: None,
            kill_attempts: Vec::new(),
        });
        merge_kill_attempts(&mut record.kill_attempts, attempts);
        record.updated_at_ns = now;
    } else if let Some(stop) = entry.stop.as_mut() {
        merge_kill_attempts(&mut stop.kill_attempts, attempts);
    }
    entry.updated_at_ns = now;
}

fn build_stop_timing(
    config: &SupervisorConfig,
    group_created_at_ns: u64,
    first_registered_at_ns: u64,
    origin: &StopOrigin,
    anchor: Option<&SystemCloseAnchor>,
) -> StopTimingRecord {
    let stop_deadline_ns =
        first_registered_at_ns.saturating_add(window_ns(config.policy.stop_window_ms));
    let deployment_window_end_ns =
        stop_deadline_ns.saturating_add(window_ns(config.policy.kill_window_ms));
    let cap_ns = window_ns(config.policy.c_r5_window_ms());
    let conservative_accounting = first_registered_at_ns
        .saturating_add(cap_ns)
        .min(deployment_window_end_ns);
    let mut timing = StopTimingRecord {
        first_registered_at_ns,
        stop_deadline_ns,
        deployment_window_end_ns,
        close_issued_at_ns: None,
        close_source: "unproven".into(),
        first_close_proven: false,
        reported_close_timing: None,
        close_timing_status: "missing".into(),
        c_r5_deadline_ns: None,
        effective_kill_deadline_ns: None,
        accounting_deadline_ns: conservative_accounting,
    };
    match origin {
        StopOrigin::Request { close_timing, .. } => match *close_timing {
            CloseTiming::Missing => {
                timing.close_timing_status = "missing".into();
            }
            CloseTiming::Invalid => {
                timing.close_timing_status = "invalid".into();
            }
            CloseTiming::Valid {
                issued_at_ns,
                deadline_ns,
            } => {
                timing.reported_close_timing = Some(CloseTimingRecord {
                    issued_at_ns,
                    deadline_ns,
                });
                let validation = if issued_at_ns < group_created_at_ns {
                    Err("issued_at_ns precedes group creation")
                } else if issued_at_ns > first_registered_at_ns {
                    Err("issued_at_ns is later than stop registration")
                } else if deadline_ns < issued_at_ns {
                    Err("deadline_ns precedes issued_at_ns")
                } else if deadline_ns > issued_at_ns.saturating_add(cap_ns) {
                    Err("deadline_ns exceeds issued_at_ns plus the verified C-R5 window")
                } else {
                    Ok(())
                };
                match validation {
                    Ok(()) => {
                        let effective = deadline_ns.min(deployment_window_end_ns);
                        timing.close_issued_at_ns = Some(issued_at_ns);
                        timing.close_source = "audiod_close_timing".into();
                        timing.first_close_proven = true;
                        timing.close_timing_status = "accepted".into();
                        timing.c_r5_deadline_ns = Some(deadline_ns);
                        timing.effective_kill_deadline_ns = Some(effective);
                    }
                    Err(reason) => {
                        timing.close_timing_status = format!("rejected: {reason}");
                    }
                }
            }
        },
        StopOrigin::Synthetic { .. } => match anchor {
            Some(anchor)
                if anchor.close_issued_at_ns >= group_created_at_ns
                    && anchor.close_issued_at_ns <= first_registered_at_ns =>
            {
                let c_r5 = anchor.close_issued_at_ns.saturating_add(cap_ns);
                timing.close_issued_at_ns = Some(anchor.close_issued_at_ns);
                timing.close_source = anchor.source.clone();
                timing.close_timing_status =
                    "observed_exit_timestamp_not_proven_first_close".into();
                timing.c_r5_deadline_ns = Some(c_r5);
                timing.effective_kill_deadline_ns = Some(c_r5.min(deployment_window_end_ns));
            }
            Some(_) => {
                timing.close_timing_status = "synthetic_anchor_rejected".into();
            }
            None => {
                timing.close_timing_status = "unproven_first_close".into();
            }
        },
    }
    timing
}

fn legacy_stop_timing(config: &SupervisorConfig, accepted_at_ns: u64) -> StopTimingRecord {
    let stop_deadline_ns = accepted_at_ns.saturating_add(window_ns(config.policy.stop_window_ms));
    let deployment_window_end_ns =
        stop_deadline_ns.saturating_add(window_ns(config.policy.kill_window_ms));
    let cap_ns = window_ns(config.policy.c_r5_window_ms());
    StopTimingRecord {
        first_registered_at_ns: accepted_at_ns,
        stop_deadline_ns,
        deployment_window_end_ns,
        close_issued_at_ns: None,
        close_source: "unproven".into(),
        first_close_proven: false,
        reported_close_timing: None,
        close_timing_status: "legacy_missing".into(),
        c_r5_deadline_ns: None,
        effective_kill_deadline_ns: None,
        accounting_deadline_ns: accepted_at_ns
            .saturating_add(cap_ns)
            .min(deployment_window_end_ns),
    }
}

fn record_supervisor_first_close(
    config: &SupervisorConfig,
    timing: &mut StopTimingRecord,
    close_issued_at_ns: u64,
) {
    if timing.first_close_proven || timing.close_issued_at_ns.is_some() {
        return;
    }
    let c_r5 = close_issued_at_ns.saturating_add(window_ns(config.policy.c_r5_window_ms()));
    let effective = c_r5.min(timing.deployment_window_end_ns);
    timing.close_issued_at_ns = Some(close_issued_at_ns);
    timing.close_source = "supervisor_stop_unit".into();
    timing.first_close_proven = true;
    timing.close_timing_status = "supervisor_first_close_recorded".into();
    timing.c_r5_deadline_ns = Some(c_r5);
    timing.effective_kill_deadline_ns = Some(effective);
}

fn close_timing_matches(recorded: &StopTimingRecord, incoming: CloseTiming) -> bool {
    match incoming {
        CloseTiming::Missing => recorded.close_timing_status == "missing",
        CloseTiming::Invalid => recorded.close_timing_status == "invalid",
        CloseTiming::Valid {
            issued_at_ns,
            deadline_ns,
        } => recorded
            .reported_close_timing
            .as_ref()
            .map(|timing| timing.issued_at_ns == issued_at_ns && timing.deadline_ns == deadline_ns)
            .unwrap_or(false),
    }
}

fn exit_anchor_for_member(
    member: &MemberRecord,
    state: &UnitState,
    group_created_at_ns: u64,
    now_ns: u64,
) -> Option<SystemCloseAnchor> {
    let recorded = member.invocation.as_deref()?;
    if state.invocation_id.as_deref() != Some(recorded) {
        return None;
    }
    if state.exec_main_exit_monotonic == 0 {
        return None;
    }
    let exit_ns = state.exec_main_exit_monotonic.saturating_mul(1_000);
    if exit_ns < group_created_at_ns || exit_ns > now_ns {
        return None;
    }
    Some(SystemCloseAnchor {
        close_issued_at_ns: exit_ns,
        source: "systemd_exec_main_exit".into(),
    })
}

#[derive(Debug, Clone, Copy)]
struct DeadlineState {
    closure_proven: bool,
    evidence_deadline_ns: Option<u64>,
    expired: bool,
}

struct WatchdogShared {
    job: Mutex<Option<WatchdogJob>>,
    cancelled: AtomicBool,
    kill_phase: Mutex<KillPhase>,
    kill_cond: Condvar,
    kill_generation: AtomicU64,
    deadline: Mutex<DeadlineState>,
    reasons: Mutex<Vec<String>>,
    kill_attempts: Mutex<Vec<KillAttemptRecord>>,
    store: RecordStore,
    config: SupervisorConfig,
    kernel: Arc<dyn KernelView>,
    systemd: Arc<dyn SystemdManager>,
    write_lock: Arc<Mutex<()>>,
}

impl WatchdogShared {
    fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    fn current_job(&self) -> Option<WatchdogJob> {
        self.job.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn try_claim_kill(&self) -> bool {
        let mut phase = self.kill_phase.lock().unwrap_or_else(|e| e.into_inner());
        if *phase == KillPhase::Pending {
            *phase = KillPhase::Running;
            true
        } else {
            false
        }
    }

    fn complete_kill(&self, generation: u64, extra: Vec<String>, attempts: Vec<KillAttemptRecord>) {
        // An outstanding kill worker from a previous stop must not mutate
        // the state of a later stop or a cancelled job.
        if self.cancelled() || generation != self.kill_generation.load(Ordering::SeqCst) {
            return;
        }
        if !attempts.is_empty() {
            merge_kill_attempts(
                &mut self.kill_attempts.lock().unwrap_or_else(|e| e.into_inner()),
                &attempts,
            );
        }
        if !extra.is_empty() {
            self.reasons
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .extend(extra);
        }
        let mut phase = self.kill_phase.lock().unwrap_or_else(|e| e.into_inner());
        *phase = KillPhase::Done;
        self.kill_cond.notify_all();
    }

    fn wait_kill_done(&self, timeout: Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        let mut phase = self.kill_phase.lock().unwrap_or_else(|e| e.into_inner());
        while *phase != KillPhase::Done {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return false;
            }
            let (guard, _) = self
                .kill_cond
                .wait_timeout(phase, remaining)
                .unwrap_or_else(|e| e.into_inner());
            phase = guard;
        }
        true
    }

    fn take_reasons(&self) -> Vec<String> {
        std::mem::take(&mut self.reasons.lock().unwrap_or_else(|e| e.into_inner()))
    }

    fn take_kill_attempts(&self) -> Vec<KillAttemptRecord> {
        std::mem::take(&mut self.kill_attempts.lock().unwrap_or_else(|e| e.into_inner()))
    }

    fn mark_kill_dispatched(&self, round: u32) -> Option<WatchdogJob> {
        let mut guard = self.job.lock().unwrap_or_else(|e| e.into_inner());
        let job = guard.as_mut()?;
        job.kill_dispatched = true;
        if job.kill_round < round {
            job.kill_round = round;
        }
        Some(job.clone())
    }

    fn update_timing(
        &self,
        group: &str,
        timing: StopTimingRecord,
        effective_kill_deadline_ns: Option<u64>,
        quarantine_deadline_ns: u64,
    ) {
        let mut guard = self.job.lock().unwrap_or_else(|e| e.into_inner());
        let Some(job) = guard.as_mut() else {
            return;
        };
        if job.group != group {
            return;
        }
        job.timing = timing;
        job.effective_kill_deadline_ns = effective_kill_deadline_ns;
        job.quarantine_deadline_ns = quarantine_deadline_ns;
    }

    fn closure_proven(&self) -> bool {
        self.deadline
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .closure_proven
    }

    fn is_expired(&self) -> bool {
        self.deadline
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .expired
    }

    fn deadline_passed(&self, now: u64, quarantine_deadline_ns: u64, closure_proven: bool) -> bool {
        let state = self.deadline.lock().unwrap_or_else(|e| e.into_inner());
        if state.expired {
            return true;
        }
        if state.closure_proven || closure_proven {
            return state
                .evidence_deadline_ns
                .map(|deadline| now > deadline)
                .unwrap_or(true);
        }
        now > quarantine_deadline_ns
    }

    fn deadline_reached(
        &self,
        now: u64,
        quarantine_deadline_ns: u64,
        closure_proven: bool,
    ) -> bool {
        let state = self.deadline.lock().unwrap_or_else(|e| e.into_inner());
        if state.expired {
            return true;
        }
        if state.closure_proven || closure_proven {
            return state
                .evidence_deadline_ns
                .map(|deadline| now >= deadline)
                .unwrap_or(true);
        }
        now >= quarantine_deadline_ns
    }

    fn prove_closure(&self, now: u64, budget_ns: u64) -> bool {
        let Some(job) = self.current_job() else {
            return false;
        };
        let mut state = self.deadline.lock().unwrap_or_else(|e| e.into_inner());
        if state.expired {
            return false;
        }
        if state.closure_proven {
            return true;
        }
        if now > job.quarantine_deadline_ns {
            return false;
        }
        state.closure_proven = true;
        state.evidence_deadline_ns = Some(now.saturating_add(budget_ns));
        true
    }

    fn expire_if_due(&self, now: u64) {
        self.expire(now, false);
    }

    /// Used right before the watchdog exits its loop: at the exact deadline
    /// the terminal quarantine verdict must still be persisted.
    fn expire_before_exit(&self, now: u64) {
        self.expire(now, true);
    }

    fn expire(&self, now: u64, include_deadline_equality: bool) {
        let Some(job) = self.current_job() else {
            return;
        };
        let reason = {
            let mut state = self.deadline.lock().unwrap_or_else(|e| e.into_inner());
            if state.expired {
                return;
            }
            let reason = if state.closure_proven {
                match state.evidence_deadline_ns {
                    Some(deadline) if now > deadline => evidence_capture_timeout_reason(),
                    _ => return,
                }
            } else {
                let due = if include_deadline_equality {
                    now >= job.quarantine_deadline_ns
                } else {
                    now > job.quarantine_deadline_ns
                };
                if !due {
                    return;
                }
                quarantine_deadline_reason(job.quarantine_window_ms)
            };
            state.expired = true;
            reason
        };
        self.persist_expired(&job.group, job.recovery, &reason);
    }

    fn persist_expired(&self, group: &str, recovery: bool, reason: &str) {
        self.reasons
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(reason.to_string());
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        if self.cancelled() {
            return;
        }
        let now = self.kernel.monotonic_now_ns();
        let Ok(loaded) = self.store.load(&self.config.supervisor_invocation, now) else {
            return;
        };
        if loaded.corrupt || loaded.other_boot {
            return;
        }
        let mut record = loaded.record;
        record.phase = "quarantined".into();
        record.current_group = None;
        if !record.quarantine_reasons.iter().any(|item| item == reason) {
            record.quarantine_reasons.push(reason.to_string());
        }
        let supervisor = self.config.supervisor_invocation.clone();
        let attempts = self
            .kill_attempts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(entry) = record.group_mut(group) {
            if recovery {
                let entry_recovery = entry.recovery.get_or_insert_with(|| RecoveryRecord {
                    supervisor,
                    started_at_ns: now,
                    status: "quarantined".into(),
                    stage: "watchdog_deadline".into(),
                    reasons: Vec::new(),
                    evidence: None,
                    updated_at_ns: now,
                    kill_round: 0,
                    timing: None,
                    kill_attempts: Vec::new(),
                });
                entry_recovery.status = "quarantined".into();
                entry_recovery.stage = "watchdog_deadline".into();
                if !entry_recovery.reasons.iter().any(|item| item == reason) {
                    entry_recovery.reasons.push(reason.to_string());
                }
                entry_recovery.updated_at_ns = now;
                merge_kill_attempts(&mut entry_recovery.kill_attempts, &attempts);
                entry.updated_at_ns = now;
            } else {
                entry.phase = "quarantined".into();
                entry.updated_at_ns = now;
                if let Some(stop) = entry.stop.as_mut() {
                    stop.status = "quarantined".into();
                    stop.stage = "watchdog_deadline".into();
                    if !stop.result_reasons.iter().any(|item| item == reason) {
                        stop.result_reasons.push(reason.to_string());
                    }
                    merge_kill_attempts(&mut stop.kill_attempts, &attempts);
                }
                entry.notes.push(reason.to_string());
            }
        }
        record.updated_at_ns = now;
        let _ = self.store.save(&record);
    }
}

struct StopWatchdog {
    shared: Arc<WatchdogShared>,
    thread: Option<JoinHandle<()>>,
}

impl StopWatchdog {
    fn new(shared: Arc<WatchdogShared>) -> Self {
        Self {
            shared,
            thread: None,
        }
    }

    fn arm(&mut self, job: WatchdogJob) {
        self.shared.kill_generation.fetch_add(1, Ordering::SeqCst);
        *self.shared.job.lock().unwrap_or_else(|e| e.into_inner()) = Some(job);
        *self
            .shared
            .kill_phase
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = KillPhase::Pending;
        *self
            .shared
            .deadline
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = DeadlineState {
            closure_proven: false,
            evidence_deadline_ns: None,
            expired: false,
        };
        self.shared.cancelled.store(false, Ordering::SeqCst);
        self.shared
            .reasons
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.shared
            .kill_attempts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        if self.thread.is_some() {
            return;
        }
        let shared = self.shared.clone();
        self.thread = Some(thread::spawn(move || watchdog_loop(shared)));
    }

    fn update_members(&self, group: &str, members: Vec<MemberRecord>) {
        let mut guard = self.shared.job.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(job) = guard.as_mut() {
            if job.group == group {
                job.members = members;
            }
        }
    }

    fn mark_kill_dispatched(&self, round: u32) -> Option<WatchdogJob> {
        self.shared.mark_kill_dispatched(round)
    }

    fn update_timing(
        &self,
        group: &str,
        timing: StopTimingRecord,
        effective_kill_deadline_ns: Option<u64>,
        quarantine_deadline_ns: u64,
    ) {
        self.shared.update_timing(
            group,
            timing,
            effective_kill_deadline_ns,
            quarantine_deadline_ns,
        );
    }

    fn finish(&mut self) {
        self.shared.cancelled.store(true, Ordering::SeqCst);
        self.shared.kill_generation.fetch_add(1, Ordering::SeqCst);
        self.shared.kill_cond.notify_all();
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        *self.shared.job.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn try_claim_kill(&self) -> bool {
        self.shared.try_claim_kill()
    }

    fn complete_kill(&self, extra: Vec<String>, attempts: Vec<KillAttemptRecord>) {
        let generation = self.shared.kill_generation.load(Ordering::SeqCst);
        self.shared.complete_kill(generation, extra, attempts);
    }

    fn wait_kill_done(&self, timeout: Duration) -> bool {
        self.shared.wait_kill_done(timeout)
    }

    fn take_reasons(&self) -> Vec<String> {
        self.shared.take_reasons()
    }

    fn take_kill_attempts(&self) -> Vec<KillAttemptRecord> {
        self.shared.take_kill_attempts()
    }

    fn prove_closure(&self, now_ns: u64) -> bool {
        self.shared.prove_closure(
            now_ns,
            STOP_EVIDENCE_CAPTURE_BUDGET_MS.saturating_mul(1_000_000),
        )
    }

    fn is_expired(&self) -> bool {
        self.shared.is_expired()
    }

    fn deadline_passed(&self, now: u64, quarantine_deadline_ns: u64, closure_proven: bool) -> bool {
        self.shared
            .deadline_passed(now, quarantine_deadline_ns, closure_proven)
    }

    fn deadline_reached(
        &self,
        now: u64,
        quarantine_deadline_ns: u64,
        closure_proven: bool,
    ) -> bool {
        self.shared
            .deadline_reached(now, quarantine_deadline_ns, closure_proven)
    }
}

impl Drop for StopWatchdog {
    fn drop(&mut self) {
        self.finish();
    }
}

fn watchdog_loop(shared: Arc<WatchdogShared>) {
    loop {
        if shared.cancelled() {
            break;
        }
        let Some(job) = shared.current_job() else {
            break;
        };
        let now = shared.kernel.monotonic_now_ns();
        if now >= job.stop_deadline_ns
            && !shared.closure_proven()
            && !job.kill_dispatched
            && shared.try_claim_kill()
        {
            // Run the per-member manager calls in their own worker so a slow
            // or blocked kill cannot keep this loop from persisting the
            // C-R5 quarantine deadline.
            let generation = shared.kill_generation.load(Ordering::SeqCst);
            let round = job.kill_round.saturating_add(1);
            let kill_job = shared.mark_kill_dispatched(round).unwrap_or_else(|| {
                let mut updated = job.clone();
                updated.kill_dispatched = true;
                updated.kill_round = round;
                updated
            });
            let kill_shared = shared.clone();
            let sampled_now = now;
            thread::spawn(move || {
                let (reasons, attempts) =
                    perform_watchdog_kill(&kill_job, &kill_shared, sampled_now);
                kill_shared.complete_kill(generation, reasons, attempts);
            });
        }
        // Re-sample after dispatch; the deadline check must not reuse a
        // timestamp sampled before the kill escalation was handed off.
        let now = shared.kernel.monotonic_now_ns();
        shared.expire_if_due(now);
        // Quarantine records the C-R5 verdict but does not cancel the
        // declared stop/kill window: verified lingering members must still
        // be killed before the absolute kill deadline, and never after it.
        if !shared.closure_proven() && now >= job.quarantine_deadline_ns {
            shared.expire_before_exit(now);
            if shared.is_expired() {
                break;
            }
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn perform_watchdog_kill(
    job: &WatchdogJob,
    shared: &WatchdogShared,
    now: u64,
) -> (Vec<String>, Vec<KillAttemptRecord>) {
    let journal = KillJournal {
        store: &shared.store,
        config: &shared.config,
        write_lock: &shared.write_lock,
    };
    let round = job.kill_round.max(1);
    if let Err(error) = journal.persist_round(&job.group, job.recovery, round, now) {
        return (
            vec![format!("cannot persist kill round intent: {error}")],
            Vec::new(),
        );
    }
    kill_verified_members(
        shared.kernel.as_ref(),
        shared.systemd.as_ref(),
        &journal,
        &KillRound {
            group_id: &job.group,
            recovery: job.recovery,
            members: &job.members,
            timing: &job.timing,
            request_id: &job.request_id,
            effective_kill_deadline_ns: job.effective_kill_deadline_ns,
            round,
            sampled_now: now,
        },
    )
}

struct KillRound<'a> {
    group_id: &'a str,
    recovery: bool,
    members: &'a [MemberRecord],
    timing: &'a StopTimingRecord,
    request_id: &'a str,
    effective_kill_deadline_ns: Option<u64>,
    round: u32,
    sampled_now: u64,
}

fn kill_verified_members(
    kernel: &dyn KernelView,
    systemd: &dyn SystemdManager,
    journal: &KillJournal<'_>,
    round: &KillRound<'_>,
) -> (Vec<String>, Vec<KillAttemptRecord>) {
    let KillRound {
        group_id,
        recovery,
        members,
        timing,
        request_id,
        effective_kill_deadline_ns,
        round,
        sampled_now,
    } = *round;
    let mut reasons = Vec::new();
    let mut attempts = Vec::new();
    let scope = if recovery { "recovery" } else { "stop" };
    for member in members {
        if !member.started {
            continue;
        }
        let attempt_id = format!(
            "{group_id}:{scope}:{round}:{}:{}",
            member.unit,
            member.invocation.as_deref().unwrap_or("missing")
        );
        let make_attempt = |submission: KillSubmission| {
            kill_attempt_record(
                &attempt_id,
                request_id,
                member,
                effective_kill_deadline_ns,
                submission,
            )
        };
        let invocation_id = member.invocation.clone();
        if invocation_id.is_none() {
            let submission = KillSubmission::not_issued("recorded invocation is missing");
            submit_kill_attempt(
                journal,
                group_id,
                recovery,
                &mut attempts,
                &mut reasons,
                make_attempt(submission),
                sampled_now,
            );
            continue;
        }
        let recorded = member.invocation.as_deref().expect("checked above");
        let Some(deadline_ns) = effective_kill_deadline_ns else {
            let submission = KillSubmission::not_issued(format!(
                "verified kill deadline is unavailable ({}); first close is not proven",
                timing.close_timing_status
            ));
            submit_kill_attempt(
                journal,
                group_id,
                recovery,
                &mut attempts,
                &mut reasons,
                make_attempt(submission),
                sampled_now,
            );
            continue;
        };
        if kernel.monotonic_now_ns() >= deadline_ns {
            let submission = KillSubmission::expired(
                "verified deadline expired before any KillUnit byte was written",
            );
            submit_kill_attempt(
                journal,
                group_id,
                recovery,
                &mut attempts,
                &mut reasons,
                make_attempt(submission),
                kernel.monotonic_now_ns(),
            );
            continue;
        }
        let state = match systemd.show_unit(&member.unit) {
            Ok(state) => state,
            Err(error) => {
                let submission = KillSubmission::not_issued(format!(
                    "cannot verify target before SIGKILL: {error}"
                ));
                submit_kill_attempt(
                    journal,
                    group_id,
                    recovery,
                    &mut attempts,
                    &mut reasons,
                    make_attempt(submission),
                    kernel.monotonic_now_ns(),
                );
                continue;
            }
        };
        if kernel.monotonic_now_ns() >= deadline_ns {
            let submission =
                KillSubmission::expired("verified deadline expired while verifying the target");
            submit_kill_attempt(
                journal,
                group_id,
                recovery,
                &mut attempts,
                &mut reasons,
                make_attempt(submission),
                kernel.monotonic_now_ns(),
            );
            continue;
        }
        if state.invocation_id.as_deref() != Some(recorded) {
            let submission = KillSubmission::not_issued(format!(
                "current invocation {:?} does not match recorded {recorded}",
                state.invocation_id
            ));
            submit_kill_attempt(
                journal,
                group_id,
                recovery,
                &mut attempts,
                &mut reasons,
                make_attempt(submission),
                kernel.monotonic_now_ns(),
            );
            continue;
        }
        if !state.control_group.is_empty()
            && member.cgroup.as_deref() != Some(state.control_group.as_str())
        {
            let submission = KillSubmission::not_issued(format!(
                "cgroup {} does not match recorded {:?}",
                state.control_group, member.cgroup
            ));
            submit_kill_attempt(
                journal,
                group_id,
                recovery,
                &mut attempts,
                &mut reasons,
                make_attempt(submission),
                kernel.monotonic_now_ns(),
            );
            continue;
        }
        let cgroup = member
            .cgroup
            .clone()
            .unwrap_or_else(|| unit_cgroup_path(&member.unit));
        let populated = kernel.cgroup_populated(&cgroup).ok().flatten().unwrap_or(1);
        if state.is_terminated() && populated == 0 {
            let submission = KillSubmission::not_issued(
                "target was already terminated before SIGKILL; no kill request was written",
            );
            submit_kill_attempt(
                journal,
                group_id,
                recovery,
                &mut attempts,
                &mut reasons,
                make_attempt(submission),
                kernel.monotonic_now_ns(),
            );
            continue;
        }
        let pending = make_attempt(KillSubmission {
            outcome: KillOutcome::Pending,
            reason: None,
            send_stage: "not_started".into(),
            ..KillSubmission::default()
        });
        merge_kill_attempts(&mut attempts, std::slice::from_ref(&pending));
        if let Err(error) =
            journal.persist_attempt(group_id, recovery, &pending, kernel.monotonic_now_ns())
        {
            let submission = KillSubmission::not_issued(format!(
                "cannot persist kill intent before sending: {error}"
            ));
            submit_kill_attempt(
                journal,
                group_id,
                recovery,
                &mut attempts,
                &mut reasons,
                make_attempt(submission),
                kernel.monotonic_now_ns(),
            );
            continue;
        }
        let now_ns = || kernel.monotonic_now_ns();
        let submission =
            systemd.kill_unit_within(&member.unit, "SIGKILL", Some(deadline_ns), &now_ns);
        submit_kill_attempt(
            journal,
            group_id,
            recovery,
            &mut attempts,
            &mut reasons,
            make_attempt(submission),
            kernel.monotonic_now_ns(),
        );
    }
    (reasons, attempts)
}

fn submit_kill_attempt(
    journal: &KillJournal<'_>,
    group_id: &str,
    recovery: bool,
    attempts: &mut Vec<KillAttemptRecord>,
    reasons: &mut Vec<String>,
    attempt: KillAttemptRecord,
    now_ns: u64,
) {
    let reason_text = match attempt.outcome {
        KillOutcome::Committed | KillOutcome::Pending => None,
        KillOutcome::Expired => Some(format!(
            "stop/kill window expired before SIGKILL for {} was committed",
            attempt.unit
        )),
        KillOutcome::NotIssued => Some(format!(
            "SIGKILL for {} was not issued: {}",
            attempt.unit,
            attempt.reason.clone().unwrap_or_default()
        )),
        KillOutcome::Unconfirmed => Some(format!(
            "SIGKILL for {} was not confirmed within the kill window: {}",
            attempt.unit,
            attempt.reason.clone().unwrap_or_default()
        )),
    };
    if let Some(reason) = reason_text {
        if !reasons.contains(&reason) {
            reasons.push(reason);
        }
    }
    merge_kill_attempts(attempts, std::slice::from_ref(&attempt));
    if let Err(error) = journal.persist_attempt(group_id, recovery, &attempt, now_ns) {
        reasons.push(format!(
            "cannot persist kill diagnostic for {}: {error}",
            attempt.unit
        ));
    }
}

fn kill_attempt_record(
    attempt_id: &str,
    request_id: &str,
    member: &MemberRecord,
    effective_kill_deadline_ns: Option<u64>,
    submission: KillSubmission,
) -> KillAttemptRecord {
    KillAttemptRecord {
        attempt_id: attempt_id.to_string(),
        request_id: request_id.to_string(),
        unit: member.unit.clone(),
        invocation_id: member.invocation.clone(),
        signal: "SIGKILL".into(),
        effective_kill_deadline_ns,
        outcome: submission.outcome,
        reason: submission.reason,
        send_stage: submission.send_stage,
        write_started_at_ns: submission.write_started_at_ns,
        write_completed_at_ns: submission.write_completed_at_ns,
        bytes_written: submission.bytes_written,
        reply_observed_at_ns: submission.reply_observed_at_ns,
        validation_completed_at_ns: submission.validation_completed_at_ns,
    }
}
#[derive(Debug, Clone)]
enum StopOrigin {
    Request {
        request_id: String,
        reason: String,
        caller_pid: u32,
        caller_uid: u32,
        caller_start_time: u64,
        close_timing: CloseTiming,
    },
    Synthetic {
        reason: String,
    },
}

impl StopOrigin {
    fn allows_supervisor_first_close(&self) -> bool {
        matches!(self, StopOrigin::Synthetic { reason } if reason == "authority_lost")
    }
}

#[derive(Debug, Clone)]
enum CallerKind {
    CandidateAudiod { group: String },
    PastAudiod,
}

#[derive(Debug, Clone)]
struct Caller {
    kind: CallerKind,
    pid: u32,
    uid: u32,
    start_time: u64,
}

pub struct Coordinator {
    config: SupervisorConfig,
    kernel: Arc<dyn KernelView>,
    systemd: Arc<dyn SystemdManager>,
    store: RecordStore,
    write_lock: Arc<Mutex<()>>,
    record: SupervisorRecord,
    lifecycle: Lifecycle,
    launch: Option<LaunchState>,
    stop: Option<StopState>,
    watchdog: StopWatchdog,
    startup_seal_error: Option<String>,
    next_monitor_ns: u64,
    started: bool,
    shutting_down: bool,
    admission_members: AdmissionMembersPublisher,
}

impl Coordinator {
    pub fn new(
        config: SupervisorConfig,
        kernel: Arc<dyn KernelView>,
        systemd: Arc<dyn SystemdManager>,
    ) -> Result<Self, String> {
        config.validate()?;
        ensure_private_dir(&config.durable_dir)?;
        ensure_private_dir(&config.evidence_dir())?;
        ensure_private_dir(&config.launch_dir())?;
        let store = RecordStore::new(config.durable_dir.clone(), &config.boot_id);
        let write_lock = Arc::new(Mutex::new(()));
        let watchdog_shared = Arc::new(WatchdogShared {
            job: Mutex::new(None),
            cancelled: AtomicBool::new(false),
            kill_phase: Mutex::new(KillPhase::Pending),
            kill_cond: Condvar::new(),
            kill_generation: AtomicU64::new(0),
            deadline: Mutex::new(DeadlineState {
                closure_proven: false,
                evidence_deadline_ns: None,
                expired: false,
            }),
            reasons: Mutex::new(Vec::new()),
            kill_attempts: Mutex::new(Vec::new()),
            store: store.clone(),
            config: config.clone(),
            kernel: kernel.clone(),
            systemd: systemd.clone(),
            write_lock: write_lock.clone(),
        });
        let now = kernel.monotonic_now_ns();
        let loaded = store.load(&config.supervisor_invocation, now)?;
        let same_boot_history = (loaded.existed && !loaded.other_boot)
            || matches!(
                read_durable_last_launch_boot(&config.durable_dir),
                DurableLaunchMarker::Recorded(boot) if boot == config.boot_id
            );
        let admission_members = AdmissionMembersPublisher::new(
            config.root.clone(),
            !same_boot_history,
            config.audiod_gid,
            config.epoch_write_failure.clone(),
        );
        if let Some(error) = admission_members.failure() {
            eprintln!("luwe-audio-supervisor: admission member projection unavailable: {error}");
        }
        let mut record = loaded.record;
        record.supervisor = config.supervisor_invocation.clone();
        if loaded.corrupt {
            record.record_lost = true;
            record.phase = "quarantined".into();
            record.quarantine_reasons.push(
                "protected deployment record was corrupt; old objects cannot be assumed absent"
                    .to_string(),
            );
        }
        let startup_seal_error = launch::remove_launch_env(&config).err();
        Ok(Self {
            config,
            kernel,
            systemd,
            store,
            write_lock,
            record,
            lifecycle: Lifecycle::Reconcile,
            launch: None,
            stop: None,
            watchdog: StopWatchdog::new(watchdog_shared),
            startup_seal_error,
            next_monitor_ns: now,
            started: false,
            shutting_down: false,
            admission_members,
        })
    }

    pub fn record(&self) -> &SupervisorRecord {
        &self.record
    }

    pub fn config(&self) -> &SupervisorConfig {
        &self.config
    }

    pub fn lifecycle_name(&self) -> &'static str {
        match self.lifecycle {
            Lifecycle::Reconcile => "reconcile",
            Lifecycle::Launching => "launching",
            Lifecycle::Active => "active",
            Lifecycle::Stopping => "stopping",
            Lifecycle::Stopped => "stopped",
            Lifecycle::Quarantined => "quarantined",
        }
    }

    pub fn is_active_group(&self) -> bool {
        self.lifecycle == Lifecycle::Active
    }

    pub fn start(&mut self) -> Result<(), String> {
        if self.started {
            return Ok(());
        }
        self.started = true;
        if let Err(error) = launch::remove_launch_env(&self.config) {
            self.quarantine_record(vec![format!(
                "cannot seal the stale member start gate at supervisor startup: {error}"
            )])?;
            return Ok(());
        }
        if let Some(error) = self.startup_seal_error.take() {
            self.quarantine_record(vec![format!(
                "cannot seal the stale member start gate at supervisor startup: {error}"
            )])?;
            return Ok(());
        }
        if self.record.record_lost {
            self.quarantine_record(vec![
                "protected deployment record is lost or corrupt; refusing cold start".to_string(),
            ])?;
            return Ok(());
        }
        let now = self.now_ns();
        if let Some(latest) = self.record.groups.last().cloned() {
            let stopped_with_evidence = latest.phase == "stopped"
                && latest.last_evidence.is_some()
                && latest
                    .stop
                    .as_ref()
                    .map(|stop| stop.status == "stopped")
                    .unwrap_or(true);
            if stopped_with_evidence {
                self.record.previous_group = Some(latest.group.clone());
                return self.prepare_candidate(Some(latest.group));
            }
            let settled_quarantine = latest.phase == "quarantined"
                || latest
                    .stop
                    .as_ref()
                    .map(|stop| stop.status == "quarantined")
                    .unwrap_or(false);
            if settled_quarantine {
                let reason = latest
                    .stop
                    .as_ref()
                    .map(|stop| stop.reason.clone())
                    .unwrap_or_else(|| "authority_lost".into());
                return self.begin_stop_with_anchor(
                    StopOrigin::Synthetic { reason },
                    true,
                    now,
                    Some(latest.group),
                    None,
                );
            }
            // Reconcile a group left behind by a previous supervisor instance:
            // stop it first, collect fresh evidence, then only launch a new
            // generation if that evidence is complete.
            self.record.current_group = Some(latest.group.clone());
            self.begin_stop_with_anchor(
                StopOrigin::Synthetic {
                    reason: latest
                        .stop
                        .as_ref()
                        .map(|stop| stop.reason.clone())
                        .unwrap_or_else(|| "authority_lost".into()),
                },
                true,
                now,
                None,
                None,
            )?;
            return Ok(());
        }
        // No group recorded for this boot: cold start is legal only if no
        // launch was recorded for this boot and no member/external residue is
        // present. The durable marker is written before any start job, so a
        // lost record after a launch is never mistaken for a cold start.
        match read_durable_last_launch_boot(&self.config.durable_dir) {
            DurableLaunchMarker::Recorded(boot) if boot == self.config.boot_id => {
                self.quarantine_record(vec![
                    "durable launch marker records a launch in this boot; record loss is not a cold start"
                        .to_string(),
                ])?;
                return Ok(());
            }
            DurableLaunchMarker::Unreadable(reason) => {
                self.quarantine_record(vec![format!(
                    "durable launch marker is unreadable or malformed; cannot prove a cold start: {reason}"
                )])?;
                return Ok(());
            }
            DurableLaunchMarker::Recorded(_) | DurableLaunchMarker::Absent => {}
        }
        self.prepare_candidate(None)
    }

    fn prepare_candidate(&mut self, previous: Option<String>) -> Result<(), String> {
        if let Err(error) = self.invalidate_admission_members() {
            self.quarantine_record(vec![format!(
                "cannot invalidate admission member projection before preparing a candidate: {error}"
            )])?;
            return Ok(());
        }
        let candidate = launch::random_hex_16()?;
        let previous_record = previous
            .as_deref()
            .and_then(|group| self.record.group(group))
            .cloned();
        let outcome = match forensics::collect_admission_evidence(
            &self.config,
            self.kernel.as_ref(),
            self.systemd.as_ref(),
            previous_record.as_ref(),
            &candidate,
        ) {
            Ok(outcome) => outcome,
            Err(error) => {
                self.quarantine_record(vec![format!(
                    "cannot collect admission evidence: {error}"
                )])?;
                return Ok(());
            }
        };
        self.record.last_evidence = Some(outcome.refs.clone());
        if !outcome.complete {
            let reasons = if outcome.reasons.is_empty() {
                vec!["admission evidence is incomplete".to_string()]
            } else {
                outcome.reasons
            };
            self.quarantine_record(reasons)?;
            return Ok(());
        }
        // Recheck immediately before starting the candidate: between evidence
        // capture and the first member start no old member may restart, take
        // authority or reattach.
        let recheck = forensics::verify_previous_still_clear(
            &self.config,
            self.kernel.as_ref(),
            self.systemd.as_ref(),
            previous_record.as_ref(),
        );
        if !recheck.is_empty() {
            self.quarantine_record(recheck)?;
            return Ok(());
        }
        let now = self.now_ns();
        if let Err(reasons) = self.resolve_old_kill_dispositions(now) {
            self.quarantine_record(reasons)?;
            return Ok(());
        }
        let mut group = GroupRecord::new(
            &candidate,
            &self.config.supervisor_invocation,
            previous.as_deref(),
            now,
        );
        group.last_evidence = Some(outcome.refs);
        group.phase = "starting".into();
        self.record.groups.push(group);
        self.record.current_group = Some(candidate.clone());
        self.record.previous_group = previous.clone();
        self.record.cold_start = previous.is_none();
        self.record.phase = "starting".into();
        self.record.quarantine_reasons.clear();
        self.save()?;

        let gate_result =
            write_durable_last_launch_boot(&self.config.durable_dir, &self.config.boot_id)
                .and_then(|()| launch::write_launch_env(&self.config, &candidate))
                .and_then(|()| {
                    launch::write_launch_record(
                        &self.config,
                        &launch::LaunchRecord {
                            boot: &self.config.boot_id,
                            supervisor: &self.config.supervisor_invocation,
                            group: &candidate,
                            previous_group: previous.as_deref(),
                            cold_start: previous.is_none(),
                            started_at_ns: now,
                            start_unit: GROUP_TARGET_UNIT,
                            units: &FIXED_UNITS,
                            stop_window_ms: self.config.policy.stop_window_ms,
                            kill_window_ms: self.config.policy.kill_window_ms,
                            socket_path: self.config.socket_path.to_string_lossy().into_owned(),
                        },
                    )
                });
        if let Err(error) = gate_result {
            self.fail_closed(format!("cannot prepare candidate launch gate: {error}"));
            return Ok(());
        }
        self.launch = Some(LaunchState {
            group: candidate.clone(),
            deadline_ns: now.saturating_add(self.config.policy.launch_window_ms * 1_000_000),
        });
        self.lifecycle = Lifecycle::Launching;
        self.next_monitor_ns = now;
        if let Err(error) = self.systemd.start_unit(GROUP_TARGET_UNIT) {
            self.record_group_note(
                &candidate,
                format!("start of {GROUP_TARGET_UNIT} failed: {error}"),
            );
            self.begin_stop(
                StopOrigin::Synthetic {
                    reason: "graph_failed".into(),
                },
                false,
                now,
            )?;
        }
        Ok(())
    }

    fn quarantine_record(&mut self, reasons: Vec<String>) -> Result<(), String> {
        let _ = self.invalidate_admission_members();
        self.lifecycle = Lifecycle::Quarantined;
        self.record.phase = "quarantined".into();
        self.record.quarantine_reasons = reasons;
        self.record.current_group = None;
        self.save()
    }

    fn record_group_note(&mut self, group: &str, note: String) {
        if let Some(entry) = self.record.group_mut(group) {
            entry.notes.push(note);
        }
    }

    fn disposition_is_valid(
        &self,
        group: &GroupRecord,
        disposition: &KillDispositionRecord,
    ) -> bool {
        !disposition.source.trim().is_empty()
            && disposition.boot == self.config.boot_id
            && disposition.group == group.group
            && disposition.all_requests_disposed
            && disposition.observed_at_ns >= group.created_at_ns
    }

    fn read_kill_disposition(
        &self,
        group: &GroupRecord,
    ) -> Result<Option<KillDispositionRecord>, String> {
        let Some(path) = &self.config.policy.kill_disposition.disposition_path else {
            return Ok(None);
        };
        let raw = fs::read_to_string(path)
            .map_err(|error| format!("cannot read kill disposition {}: {error}", path.display()))?;
        let disposition: KillDispositionRecord = serde_json::from_str(&raw)
            .map_err(|error| format!("malformed kill disposition {}: {error}", path.display()))?;
        if disposition.boot != self.config.boot_id {
            return Err("kill disposition is for a different boot".into());
        }
        if disposition.group != group.group {
            return Err("kill disposition names a different group".into());
        }
        if disposition.source.trim().is_empty() {
            return Err("kill disposition has no authoritative source".into());
        }
        if disposition.observed_at_ns < group.created_at_ns {
            return Err("kill disposition predates the recorded group".into());
        }
        if !disposition.all_requests_disposed {
            return Err("kill disposition does not prove all old requests were disposed".into());
        }
        Ok(Some(disposition))
    }

    fn resolve_old_kill_dispositions(&mut self, now: u64) -> Result<(), Vec<String>> {
        let group_ids: Vec<String> = self
            .record
            .groups
            .iter()
            .filter(|group| group_has_possible_kill_request(group))
            .map(|group| group.group.clone())
            .collect();
        let mut reasons = Vec::new();
        let mut changed = false;
        for group_id in group_ids {
            let Some(group) = self.record.group(&group_id).cloned() else {
                continue;
            };
            if group
                .kill_disposition
                .as_ref()
                .map(|disposition| self.disposition_is_valid(&group, disposition))
                .unwrap_or(false)
            {
                continue;
            }
            match self.read_kill_disposition(&group) {
                Ok(Some(disposition)) => {
                    if let Some(entry) = self.record.group_mut(&group_id) {
                        entry.kill_disposition = Some(disposition);
                        entry.updated_at_ns = now;
                        changed = true;
                    }
                }
                Ok(None) => reasons.push(format!(
                    "old KillUnit requests for group {group_id} are not proven disposed: no authoritative disposition evidence is configured"
                )),
                Err(error) => reasons.push(format!(
                    "old KillUnit requests for group {group_id} are not proven disposed: {error}"
                )),
            }
        }
        if changed {
            self.record.updated_at_ns = now;
            let _ = self.save();
        }
        if reasons.is_empty() {
            Ok(())
        } else {
            Err(reasons)
        }
    }

    fn record_group_note_once(&mut self, group: &str, note: String) {
        if let Some(entry) = self.record.group_mut(group) {
            if !entry.notes.contains(&note) {
                entry.notes.push(note);
            }
        }
    }

    pub fn tick(&mut self) {
        if !self.started {
            return;
        }
        let now = self.now_ns();
        match self.lifecycle {
            Lifecycle::Launching => self.tick_launch(now),
            Lifecycle::Active => {
                if now >= self.next_monitor_ns {
                    self.next_monitor_ns =
                        now.saturating_add(self.config.policy.monitor_interval_ms * 1_000_000);
                    self.monitor_active(now);
                }
            }
            Lifecycle::Stopping => self.tick_stop(),
            Lifecycle::Reconcile | Lifecycle::Stopped | Lifecycle::Quarantined => {}
        }
    }

    fn tick_launch(&mut self, now: u64) {
        let Some(launch) = self.launch.clone() else {
            return;
        };
        let group_id = launch.group.clone();
        let Some(group_snapshot) = self.record.group(&group_id).cloned() else {
            return;
        };
        let jobs = match self.systemd.list_jobs() {
            Ok(jobs) => jobs,
            Err(_) => {
                let _ = self.begin_stop(
                    StopOrigin::Synthetic {
                        reason: "authority_lost".into(),
                    },
                    false,
                    now,
                );
                return;
            }
        };
        let mut changed = false;
        let mut failed = false;
        let mut failure_anchor: Option<SystemCloseAnchor> = None;
        let mut active_count = 0usize;
        let mut unit_states = BTreeMap::new();
        for unit in FIXED_UNITS {
            let state = match self.systemd.show_unit(unit) {
                Ok(state) => state,
                Err(_) => {
                    failed = true;
                    break;
                }
            };
            unit_states.insert(unit.to_string(), state.clone());
            let member = group_snapshot
                .member(unit)
                .cloned()
                .unwrap_or_else(|| MemberRecord::new(unit));
            let mut env_pending = false;
            if let Some(invocation) = state
                .invocation_id
                .clone()
                .filter(|value| valid_opaque_id(value))
            {
                if member.started && member.invocation.as_deref() != Some(invocation.as_str()) {
                    failed = true;
                    break;
                }
                if !state.control_group.is_empty()
                    && !is_fixed_unit_cgroup(&state.control_group, unit)
                {
                    failed = true;
                    break;
                }
                if !member.started
                    && state.main_pid > 0
                    && !self.process_matches_member_env(state.main_pid, &group_id, &invocation)
                {
                    // The unit may be between fork and exec; `/proc/<pid>/environ`
                    // does not carry the unit environment until exec completes.
                    // Keep waiting for the exact invocation/group environment
                    // instead of failing the launch on that transient window.
                    env_pending = true;
                }
                if !env_pending && (member.started || state.main_pid > 0) {
                    let main_start_time = if state.main_pid > 0 {
                        self.kernel.process_start_time(state.main_pid).unwrap_or(0)
                    } else {
                        0
                    };
                    let cgroup = if !state.control_group.is_empty() {
                        Some(state.control_group.clone())
                    } else {
                        None
                    };
                    let updated = MemberRecord {
                        unit: unit.to_string(),
                        started: true,
                        invocation: Some(invocation),
                        main_pid: state.main_pid,
                        main_start_time: if state.main_pid > 0 {
                            main_start_time
                        } else {
                            member.main_start_time
                        },
                        cgroup: cgroup.or(member.cgroup.clone()),
                        exec_main_start_monotonic: state.exec_main_start_monotonic,
                        captured_at_ns: now,
                    };
                    if updated != member {
                        if let Some(entry) = self.record.group_mut(&group_id) {
                            if let Some(slot) = entry.member_mut(unit) {
                                *slot = updated.clone();
                            }
                        }
                        changed = true;
                    }
                }
            }
            if state.active_state == "failed" {
                failure_anchor =
                    exit_anchor_for_member(&member, &state, group_snapshot.created_at_ns, now);
                failed = true;
                break;
            }
            if state.is_active() && !env_pending {
                active_count += 1;
            } else if member.started && state.is_terminated() {
                failure_anchor =
                    exit_anchor_for_member(&member, &state, group_snapshot.created_at_ns, now);
                failed = true;
                break;
            }
        }
        if changed {
            if let Err(error) = self.save() {
                eprintln!("luwe-audio-supervisor: cannot persist launch progress: {error}");
            }
        }
        if failed {
            let _ = self.begin_stop_with_anchor(
                StopOrigin::Synthetic {
                    reason: "graph_failed".into(),
                },
                false,
                now,
                None,
                failure_anchor,
            );
            return;
        }
        if active_count == FIXED_UNITS.len() && !jobs.iter().any(|job| is_fixed_unit(&job.unit)) {
            let group = self.record.group(&group_id).cloned();
            let ready = group
                .as_ref()
                .map(|group| {
                    FIXED_UNITS
                        .iter()
                        .all(|unit| group.member(unit).map(member_ready).unwrap_or(false))
                })
                .unwrap_or(false);
            if ready {
                if let Some(entry) = self.record.group_mut(&group_id) {
                    entry.phase = "active".into();
                    entry.updated_at_ns = now;
                }
                self.record.phase = "active".into();
                self.lifecycle = Lifecycle::Active;
                self.launch = None;
                self.next_monitor_ns = now;
                if let Err(error) = self.save() {
                    eprintln!("luwe-audio-supervisor: cannot persist active group: {error}");
                }
                self.snapshot_active_objects(now);
                self.seal_admission_members(&group_id, &unit_states);
                return;
            }
        }
        if now >= launch.deadline_ns {
            let _ = self.begin_stop(
                StopOrigin::Synthetic {
                    reason: "graph_failed".into(),
                },
                false,
                now,
            );
        }
    }

    fn monitor_active(&mut self, now: u64) {
        let Some(group_id) = self.record.current_group.clone() else {
            return;
        };
        let Some(group) = self.record.group(&group_id).cloned() else {
            return;
        };
        let jobs = match self.systemd.list_jobs() {
            Ok(jobs) => jobs,
            Err(error) => {
                self.record_group_note(&group_id, format!("systemd jobs unavailable: {error}"));
                let _ = self.begin_stop(
                    StopOrigin::Synthetic {
                        reason: "authority_lost".into(),
                    },
                    false,
                    now,
                );
                return;
            }
        };
        if jobs.iter().any(|job| is_fixed_unit(&job.unit)) {
            let _ = self.begin_stop(
                StopOrigin::Synthetic {
                    reason: "graph_failed".into(),
                },
                false,
                now,
            );
            return;
        }
        for unit in FIXED_UNITS {
            let member = group
                .member(unit)
                .cloned()
                .unwrap_or_else(|| MemberRecord::new(unit));
            let state = match self.systemd.show_unit(unit) {
                Ok(state) => state,
                Err(_) => {
                    let _ = self.begin_stop(
                        StopOrigin::Synthetic {
                            reason: "authority_lost".into(),
                        },
                        false,
                        now,
                    );
                    return;
                }
            };
            if !member.started {
                if !state.is_never_started() {
                    let _ = self.begin_stop(
                        StopOrigin::Synthetic {
                            reason: "graph_failed".into(),
                        },
                        false,
                        now,
                    );
                    return;
                }
                continue;
            }
            if !state.is_active()
                || state.invocation_id != member.invocation
                || (member.main_pid > 0 && state.main_pid != member.main_pid)
                || (!state.control_group.is_empty()
                    && member.cgroup.as_deref() != Some(state.control_group.as_str()))
            {
                let anchor = exit_anchor_for_member(&member, &state, group.created_at_ns, now);
                let _ = self.begin_stop_with_anchor(
                    StopOrigin::Synthetic {
                        reason: "graph_failed".into(),
                    },
                    false,
                    now,
                    None,
                    anchor,
                );
                return;
            }
            if member.main_pid > 0
                && self.kernel.process_start_time(member.main_pid) != Some(member.main_start_time)
            {
                let _ = self.begin_stop(
                    StopOrigin::Synthetic {
                        reason: "graph_failed".into(),
                    },
                    false,
                    now,
                );
                return;
            }
            if let Some(cgroup) = &member.cgroup {
                match self.kernel.cgroup_populated(cgroup) {
                    Ok(Some(0)) | Ok(None) => {
                        let _ = self.begin_stop(
                            StopOrigin::Synthetic {
                                reason: "graph_failed".into(),
                            },
                            false,
                            now,
                        );
                        return;
                    }
                    Ok(Some(_)) => {}
                    Err(_) => {
                        let _ = self.begin_stop(
                            StopOrigin::Synthetic {
                                reason: "authority_lost".into(),
                            },
                            false,
                            now,
                        );
                        return;
                    }
                }
            }
        }
        self.snapshot_active_objects(now);
    }

    fn snapshot_active_objects(&mut self, now: u64) {
        let Some(group_id) = self.record.current_group.clone() else {
            return;
        };
        let mut changed = false;
        if let Ok(substreams) = self.kernel.alsa_substreams() {
            for substream in substreams {
                if substream.is_closed() && substream.owner_pid.is_none() {
                    continue;
                }
                let device = DeviceRecord {
                    node: substream.node.clone(),
                    card: substream.card,
                    pcm: substream.pcm,
                    sub: substream.sub,
                    direction: substream.direction.clone(),
                    aliases: forensics::device_aliases(
                        substream.card,
                        substream.pcm,
                        &substream.direction,
                    ),
                    first_seen_ns: now,
                };
                if let Some(group) = self.record.group_mut(&group_id) {
                    if group.add_device(device) {
                        group.updated_at_ns = now;
                        changed = true;
                    }
                }
            }
        }
        if let Ok(sockets) = self.kernel.unix_sockets() {
            let mut live_channels: Vec<ChannelRecord> = Vec::new();
            let managed: Vec<String> = self
                .config
                .policy
                .managed_endpoints
                .iter()
                .map(|path| path.to_string_lossy().into_owned())
                .collect();
            for socket in &sockets {
                if socket.is_listening() {
                    let Some(path) = socket.path.clone() else {
                        continue;
                    };
                    let managed_path = managed.contains(&path)
                        || path.starts_with("/run/luwe-audiod/")
                        || path.starts_with("/run/luwe-audio/");
                    if !managed_path {
                        continue;
                    }
                    live_channels.push(ChannelRecord {
                        kind: "listener".into(),
                        path: Some(path),
                        inode: socket.inode,
                        first_seen_ns: now,
                    });
                }
            }
            let mut group_cgroups: BTreeSet<String> = BTreeSet::new();
            if let Some(group) = self.record.group(&group_id) {
                for member in &group.members {
                    if let Some(cgroup) = &member.cgroup {
                        group_cgroups.insert(cgroup.clone());
                    }
                }
            }
            for unit in FIXED_UNITS {
                group_cgroups.insert(unit_cgroup_path(unit));
            }
            let mut group_pids: BTreeSet<u32> = BTreeSet::new();
            let mut group_scan_complete = true;
            for cgroup in &group_cgroups {
                match self.kernel.cgroup_procs(cgroup) {
                    Ok(procs) => group_pids.extend(procs),
                    Err(_) => group_scan_complete = false,
                }
            }
            match self.kernel.all_pids() {
                Ok(pids) => {
                    for pid in pids {
                        if let Some(cgroup) = self.kernel.process_cgroup(pid) {
                            if group_cgroups.contains(&cgroup) {
                                group_pids.insert(pid);
                            }
                        }
                    }
                }
                Err(_) => group_scan_complete = false,
            }
            for pid in group_pids {
                let fds = match self.kernel.process_fds(pid) {
                    Ok(fds) => fds,
                    Err(_) => {
                        group_scan_complete = false;
                        continue;
                    }
                };
                for fd in fds {
                    let Some(inode) = parse_socket_inode(&fd.target) else {
                        continue;
                    };
                    let Some(socket) = sockets.iter().find(|item| item.inode == Some(inode)) else {
                        continue;
                    };
                    live_channels.push(ChannelRecord {
                        kind: "group_socket".into(),
                        path: socket.path.clone(),
                        inode: Some(inode),
                        first_seen_ns: now,
                    });
                }
            }
            if let Some(group) = self.record.group_mut(&group_id) {
                // Keep the protected record bounded to channels that still
                // exist. Ephemeral client connections disappear on their own;
                // retaining them forever made long-lived groups serialize and
                // prove tens of thousands of dead sockets at every save and
                // stop. Remove a recorded channel only when every observation
                // that could prove it closed succeeded: its inode is absent
                // from the socket table, its path is absent, and the group
                // descriptor scan completed. Items still present in the
                // socket table or unverifiable this round stay recorded for
                // closure evidence.
                if group_scan_complete {
                    let before = group.channels.len();
                    group.channels.retain(|existing| {
                        if existing.inode.is_none() {
                            return true;
                        }
                        let inode_present = existing
                            .inode
                            .map(|inode| sockets.iter().any(|socket| socket.inode == Some(inode)))
                            .unwrap_or(false);
                        let path_present = existing
                            .path
                            .as_deref()
                            .map(|path| {
                                sockets
                                    .iter()
                                    .any(|socket| socket.path.as_deref() == Some(path))
                            })
                            .unwrap_or(false);
                        let still_live = live_channels.iter().any(|live| {
                            live.kind == existing.kind
                                && live.path == existing.path
                                && live.inode == existing.inode
                        });
                        inode_present || path_present || still_live
                    });
                    if group.channels.len() != before {
                        changed = true;
                    }
                }
                for channel in live_channels {
                    if group.add_channel(channel) {
                        changed = true;
                    }
                }
                if changed {
                    group.updated_at_ns = now;
                }
            }
        }
        if changed {
            if let Err(error) = self.save() {
                eprintln!("luwe-audio-supervisor: cannot persist active snapshots: {error}");
            }
        }
    }

    fn begin_stop(
        &mut self,
        origin: StopOrigin,
        relaunch_after_stop: bool,
        now: u64,
    ) -> Result<(), String> {
        self.begin_stop_with_anchor(origin, relaunch_after_stop, now, None, None)
    }

    fn begin_stop_with_anchor(
        &mut self,
        origin: StopOrigin,
        relaunch_after_stop: bool,
        now: u64,
        recovery_group: Option<String>,
        anchor: Option<SystemCloseAnchor>,
    ) -> Result<(), String> {
        self.begin_stop_inner(origin, relaunch_after_stop, now, recovery_group, anchor)
    }

    fn begin_stop_inner(
        &mut self,
        origin: StopOrigin,
        relaunch_after_stop: bool,
        now: u64,
        recovery_group: Option<String>,
        anchor: Option<SystemCloseAnchor>,
    ) -> Result<(), String> {
        let admission_invalidation_failed = self.invalidate_admission_members().is_err();
        let mut relaunch_after_stop = relaunch_after_stop;
        if admission_invalidation_failed {
            relaunch_after_stop = false;
        }
        let recovery = recovery_group.is_some();
        let group_id = match recovery_group {
            Some(group_id) => group_id,
            None => match self
                .record
                .current_group
                .clone()
                .or_else(|| self.record.groups.last().map(|group| group.group.clone()))
            {
                Some(group_id) => group_id,
                None => {
                    self.lifecycle = Lifecycle::Stopped;
                    return Ok(());
                }
            },
        };
        let Some(group) = self.record.group(&group_id).cloned() else {
            self.lifecycle = Lifecycle::Stopped;
            return Ok(());
        };
        if admission_invalidation_failed {
            self.record_group_note(
                &group_id,
                "admission member projection invalidation failed; new generation disabled".into(),
            );
        }
        if !recovery
            && (group.phase == "stopped" || (group.phase == "quarantined" && !relaunch_after_stop))
        {
            self.lifecycle = if group.phase == "stopped" {
                Lifecycle::Stopped
            } else {
                Lifecycle::Quarantined
            };
            return Ok(());
        }
        // Seal the member start gate before any manager I/O or durable
        // registration; a failed seal must never produce an accepted stop.
        if let Err(error) = launch::remove_launch_env(&self.config) {
            let reason = format!("cannot seal the member start gate: {error}");
            self.fail_closed(reason.clone());
            return Err(reason);
        }
        let previous_record = self.record.clone();
        let previous_lifecycle = self.lifecycle;
        let startup_reconciliation = self.lifecycle == Lifecycle::Reconcile;
        let prior_stop = group.stop.clone();
        let prior_recovery = group.recovery.clone();
        let prior_stop_round = prior_stop
            .as_ref()
            .map(|stop| {
                if has_possible_kill_request(stop.kill_round, &stop.kill_attempts) {
                    stop.kill_round.max(1)
                } else {
                    stop.kill_round
                }
            })
            .unwrap_or(0);
        let prior_recovery_round = prior_recovery
            .as_ref()
            .map(|recovery| {
                if has_possible_kill_request(recovery.kill_round, &recovery.kill_attempts) {
                    recovery.kill_round.max(1)
                } else {
                    recovery.kill_round
                }
            })
            .unwrap_or(0);
        let prior_kill_round = prior_stop_round.max(prior_recovery_round);
        let kill_already_dispatched = prior_kill_round > 0
            || prior_stop
                .as_ref()
                .map(|stop| has_possible_kill_request(stop.kill_round, &stop.kill_attempts))
                .unwrap_or(false)
            || prior_recovery
                .as_ref()
                .map(|recovery| {
                    has_possible_kill_request(recovery.kill_round, &recovery.kill_attempts)
                })
                .unwrap_or(false);
        let allow_supervisor_first_close = !recovery
            && !startup_reconciliation
            && prior_stop.is_none()
            && origin.allows_supervisor_first_close();
        let prior_recovery_attempts = prior_recovery
            .as_ref()
            .map(|recovery| recovery.kill_attempts.clone())
            .unwrap_or_default();
        let timing = if let Some(prior) = &prior_stop {
            if prior.timing.first_registered_at_ns > 0 {
                prior.timing.clone()
            } else {
                legacy_stop_timing(&self.config, prior.accepted_at_ns)
            }
        } else {
            build_stop_timing(
                &self.config,
                group.created_at_ns,
                now,
                &origin,
                anchor.as_ref(),
            )
        };
        if recovery {
            // Recovery reconciliation is recorded independently: the original
            // request's stop verdict and reasons stay untouched.
            let supervisor = self.config.supervisor_invocation.clone();
            if let Some(entry) = self.record.group_mut(&group_id) {
                entry.recovery = Some(RecoveryRecord {
                    supervisor,
                    started_at_ns: now,
                    status: "reconciling".into(),
                    stage: "reconcile".into(),
                    reasons: Vec::new(),
                    evidence: None,
                    updated_at_ns: now,
                    kill_round: prior_recovery_round,
                    timing: Some(timing.clone()),
                    kill_attempts: prior_recovery_attempts,
                });
                entry.updated_at_ns = now;
            }
        } else {
            let existing_stop = group.stop.clone();
            let stop_record = match existing_stop {
                Some(mut stop) => {
                    if stop.status == "accepted" {
                        stop.stage = "reconcile".into();
                    }
                    stop
                }
                None => {
                    let (
                        request_id,
                        reason,
                        caller_pid,
                        caller_uid,
                        caller_start_time,
                        status,
                        stage,
                    ) = match &origin {
                        StopOrigin::Request {
                            request_id,
                            reason,
                            caller_pid,
                            caller_uid,
                            caller_start_time,
                            close_timing: _,
                        } => (
                            request_id.clone(),
                            reason.clone(),
                            *caller_pid,
                            *caller_uid,
                            *caller_start_time,
                            "accepted".to_string(),
                            "accepted".to_string(),
                        ),
                        StopOrigin::Synthetic { reason } => (
                            String::new(),
                            reason.clone(),
                            self.config.supervisor_pid,
                            // SAFETY: geteuid reads only process credentials.
                            unsafe { libc::geteuid() },
                            self.config.supervisor_start_time,
                            "stopping".to_string(),
                            "accepted".to_string(),
                        ),
                    };
                    StopRecord {
                        request_id,
                        reason,
                        caller_pid,
                        caller_uid,
                        caller_start_time,
                        accepted_at_ns: now,
                        status,
                        stage,
                        stop_window_ms: self.config.policy.stop_window_ms,
                        kill_window_ms: self.config.policy.kill_window_ms,
                        supervisor: self.config.supervisor_invocation.clone(),
                        result_reasons: Vec::new(),
                        kill_round: 0,
                        timing: timing.clone(),
                        kill_attempts: Vec::new(),
                    }
                }
            };
            let request_audit = match &origin {
                StopOrigin::Request {
                    request_id,
                    reason,
                    caller_pid,
                    caller_uid,
                    caller_start_time,
                    close_timing: _,
                } => Some(RequestAudit {
                    request_id: request_id.clone(),
                    op: "StopGroup".into(),
                    boot: self.config.boot_id.clone(),
                    supervisor: self.config.supervisor_invocation.clone(),
                    caller_pid: *caller_pid,
                    caller_uid: *caller_uid,
                    caller_start_time: *caller_start_time,
                    group: group_id.clone(),
                    received_at_ns: now,
                    outcome: "accepted".into(),
                    detail: Some(reason.clone()),
                }),
                StopOrigin::Synthetic { .. } => None,
            };
            if let Some(entry) = self.record.group_mut(&group_id) {
                entry.stop = Some(stop_record);
                entry.phase = "stopping".into();
                entry.updated_at_ns = now;
            }
            if let Some(audit) = request_audit {
                self.record.record_request(audit);
            }
        }
        self.record.phase = "stopping".into();
        self.record.current_group = Some(group_id.clone());
        self.launch = None;
        let quarantine_window_ms = self.config.policy.quarantine_deadline_window_ms();
        let (stop_deadline_ns, quarantine_deadline_ns, effective_kill_deadline_ns) = if recovery {
            // Recovery reconciliation gets a fresh evidence window so residue
            // that has since cleared can settle, but it must never grant a
            // new kill send budget for the already-registered stop.
            (
                now.saturating_add(window_ns(self.config.policy.stop_window_ms)),
                now.saturating_add(window_ns(quarantine_window_ms)),
                timing.effective_kill_deadline_ns,
            )
        } else {
            (
                timing.stop_deadline_ns,
                timing
                    .c_r5_deadline_ns
                    .map(|deadline| deadline.min(timing.deployment_window_end_ns))
                    .unwrap_or(timing.accounting_deadline_ns),
                timing.effective_kill_deadline_ns,
            )
        };
        let request_id = self
            .record
            .group(&group_id)
            .and_then(|entry| entry.stop.as_ref())
            .map(|stop| stop.request_id.clone())
            .unwrap_or_default();
        self.stop = Some(StopState {
            group: group_id.clone(),
            request_id: request_id.clone(),
            stop_deadline_ns,
            quarantine_deadline_ns,
            effective_kill_deadline_ns,
            timing: timing.clone(),
            quarantine_window_ms,
            stop_issued: false,
            allow_supervisor_first_close,
            stopped_units: BTreeSet::new(),
            kill_issued: kill_already_dispatched,
            kill_round: prior_kill_round,
            substitution: false,
            closure_proven: false,
            last_evidence_ns: None,
            relaunch_after_stop,
            shutdown: self.shutting_down,
            recovery,
        });
        self.lifecycle = Lifecycle::Stopping;
        if let Err(error) = self.save() {
            self.record = previous_record;
            self.lifecycle = previous_lifecycle;
            self.stop = None;
            let reason = format!("cannot persist stop registration: {error}");
            self.fail_closed(reason.clone());
            return Err(reason);
        }
        let members = self
            .record
            .group(&group_id)
            .map(|entry| entry.members.clone())
            .unwrap_or_default();
        self.watchdog.arm(WatchdogJob {
            group: group_id,
            request_id,
            members,
            stop_deadline_ns,
            quarantine_deadline_ns,
            effective_kill_deadline_ns,
            timing,
            quarantine_window_ms,
            kill_dispatched: kill_already_dispatched,
            kill_round: prior_kill_round,
            recovery,
        });
        Ok(())
    }

    fn fail_closed(&mut self, reason: String) {
        let _ = self.invalidate_admission_members();
        let recovery_group = self
            .stop
            .as_ref()
            .filter(|stop| stop.recovery)
            .map(|stop| stop.group.clone());
        self.lifecycle = Lifecycle::Quarantined;
        self.launch = None;
        self.stop = None;
        self.watchdog.finish();
        let now = self.now_ns();
        let supervisor = self.config.supervisor_invocation.clone();
        if let Some(group_id) = self.record.current_group.clone() {
            if let Some(entry) = self.record.group_mut(&group_id) {
                if recovery_group.as_deref() == Some(group_id.as_str()) {
                    let recovery = entry.recovery.get_or_insert_with(|| RecoveryRecord {
                        supervisor,
                        started_at_ns: now,
                        status: "quarantined".into(),
                        stage: "final".into(),
                        reasons: Vec::new(),
                        evidence: None,
                        updated_at_ns: now,
                        kill_round: 0,
                        timing: None,
                        kill_attempts: Vec::new(),
                    });
                    recovery.status = "quarantined".into();
                    recovery.stage = "final".into();
                    if !recovery.reasons.contains(&reason) {
                        recovery.reasons.push(reason.clone());
                    }
                    recovery.updated_at_ns = now;
                    entry.updated_at_ns = now;
                } else {
                    entry.phase = "quarantined".into();
                    entry.notes.push(reason.clone());
                    entry.updated_at_ns = now;
                    if let Some(stop) = entry.stop.as_mut() {
                        if stop.status == "accepted" {
                            stop.status = "quarantined".into();
                        }
                    }
                }
            }
        }
        self.record.phase = "quarantined".into();
        self.record.current_group = None;
        if !self.record.quarantine_reasons.contains(&reason) {
            self.record.quarantine_reasons.push(reason);
        }
        let _ = self.save();
    }

    fn adopt_active_members_for_stop(
        &mut self,
        group_id: &str,
        units: &BTreeMap<String, Result<UnitState, String>>,
        now: u64,
    ) -> AdoptionOutcome {
        let mut outcome = AdoptionOutcome::default();
        for unit in FIXED_UNITS {
            let state = match units.get(unit) {
                Some(Ok(state)) => state.clone(),
                _ => {
                    outcome.substitution = true;
                    continue;
                }
            };
            let existing = self
                .record
                .group(group_id)
                .and_then(|group| group.member(unit))
                .cloned();
            let Some(member) = existing else {
                continue;
            };
            let invocation = state
                .invocation_id
                .clone()
                .filter(|value| valid_opaque_id(value));
            if member.started {
                let paired = invocation.is_some() && member.invocation == invocation;
                if !paired
                    && (!state.is_terminated()
                        || !state.control_group.is_empty()
                        || state.main_pid > 0)
                {
                    outcome.substitution = true;
                }
                continue;
            }
            if state.is_terminated() {
                continue;
            }
            let Some(invocation) = invocation else {
                if state.main_pid == 0
                    && matches!(state.active_state.as_str(), "activating" | "reloading")
                {
                    outcome.pending.insert(unit.to_string());
                } else {
                    outcome.substitution = true;
                }
                continue;
            };
            if !is_fixed_unit_cgroup(&state.control_group, unit) {
                outcome.substitution = true;
                continue;
            }
            if state.main_pid == 0 {
                outcome.pending.insert(unit.to_string());
                continue;
            }
            if !self.process_matches_member_env(state.main_pid, group_id, &invocation) {
                // Retry until the unit's exec has installed the group
                // environment; never adopt or stop it on a mismatch.
                outcome.pending.insert(unit.to_string());
                continue;
            }
            let main_start_time = if state.main_pid > 0 {
                self.kernel.process_start_time(state.main_pid).unwrap_or(0)
            } else {
                member.main_start_time
            };
            let updated = MemberRecord {
                unit: unit.to_string(),
                started: true,
                invocation: Some(invocation),
                main_pid: state.main_pid,
                main_start_time,
                cgroup: if state.control_group.is_empty() {
                    member.cgroup.clone()
                } else {
                    Some(state.control_group.clone())
                },
                exec_main_start_monotonic: state.exec_main_start_monotonic,
                captured_at_ns: now,
            };
            if updated != member {
                if let Some(entry) = self.record.group_mut(group_id) {
                    if let Some(slot) = entry.member_mut(unit) {
                        *slot = updated;
                    }
                }
            }
        }
        outcome
    }

    fn verify_and_stop_members(
        &mut self,
        stop: &mut StopState,
        group: &GroupRecord,
        units: &BTreeMap<String, Result<UnitState, String>>,
        adoption_pending: &BTreeSet<String>,
        now: u64,
    ) {
        let mut pending = !adoption_pending.is_empty();
        let mut to_stop: Vec<String> = Vec::new();
        for unit in FIXED_UNITS {
            let member = group
                .member(unit)
                .cloned()
                .unwrap_or_else(|| MemberRecord::new(unit));
            match units.get(unit) {
                Some(Ok(state)) => {
                    let active = !state.is_terminated()
                        || !state.control_group.is_empty()
                        || state.main_pid > 0;
                    if !member.started {
                        if active {
                            pending = true;
                            self.record_group_note_once(
                                &stop.group,
                                format!("refusing to stop unrecorded active instance of {unit}"),
                            );
                        }
                        continue;
                    }
                    let cgroup_paired = state.control_group.is_empty()
                        || member.cgroup.as_deref() == Some(state.control_group.as_str());
                    let paired = member.invocation.is_some()
                        && member.invocation == state.invocation_id
                        && cgroup_paired;
                    if paired {
                        if active && !stop.stopped_units.contains(unit) {
                            to_stop.push((*unit).to_string());
                        }
                    } else if active {
                        stop.substitution = true;
                        self.record_group_note(
                            &stop.group,
                            format!(
                                "refusing to stop {unit}: current invocation {:?} does not match recorded {:?}",
                                state.invocation_id, member.invocation
                            ),
                        );
                    }
                }
                Some(Err(error)) => {
                    stop.substitution = true;
                    self.record_group_note(
                        &stop.group,
                        format!("cannot verify {unit} before stopping: {error}"),
                    );
                }
                None => {
                    stop.substitution = true;
                    self.record_group_note(
                        &stop.group,
                        format!(
                            "cannot verify {unit} before stopping: systemd state was not captured"
                        ),
                    );
                }
            }
        }
        let mut issued_any = false;
        let mut issued_at_ns = now;
        if !to_stop.is_empty() {
            issued_at_ns = self.now_ns();
            let results = self.systemd.stop_units(&to_stop);
            for (unit, result) in results {
                match result {
                    Ok(()) => {
                        stop.stopped_units.insert(unit);
                        issued_any = true;
                    }
                    Err(error) => {
                        stop.substitution = true;
                        pending = true;
                        self.record_group_note(
                            &stop.group,
                            format!("cannot issue StopUnit for {unit}: {error}"),
                        );
                    }
                }
            }
        }
        if issued_any && stop.allow_supervisor_first_close {
            let before = stop.timing.clone();
            record_supervisor_first_close(&self.config, &mut stop.timing, issued_at_ns);
            if stop.timing != before {
                stop.effective_kill_deadline_ns = stop.timing.effective_kill_deadline_ns;
                if let Some(c_r5_deadline_ns) = stop.timing.c_r5_deadline_ns {
                    stop.quarantine_deadline_ns =
                        c_r5_deadline_ns.min(stop.timing.deployment_window_end_ns);
                }
                self.sync_stop_timing(stop, issued_at_ns);
                self.watchdog.update_timing(
                    &stop.group,
                    stop.timing.clone(),
                    stop.effective_kill_deadline_ns,
                    stop.quarantine_deadline_ns,
                );
            }
        }
        if !pending {
            stop.stop_issued = true;
            self.record_stop_stage(stop, "stop_issued", now);
        }
    }

    fn sync_stop_timing(&mut self, stop: &StopState, now: u64) {
        if let Some(entry) = self.record.group_mut(&stop.group) {
            if stop.recovery {
                if let Some(recovery) = entry.recovery.as_mut() {
                    recovery.timing = Some(stop.timing.clone());
                    recovery.updated_at_ns = now;
                }
            } else if let Some(record) = entry.stop.as_mut() {
                record.timing = stop.timing.clone();
            }
            entry.updated_at_ns = now;
        }
    }

    fn quarantine_deadline_passed(&self, stop: &StopState, now: u64) -> bool {
        self.watchdog
            .deadline_passed(now, stop.quarantine_deadline_ns, stop.closure_proven)
    }

    fn quarantine_deadline_reached(&self, stop: &StopState, now: u64) -> bool {
        self.watchdog
            .deadline_reached(now, stop.quarantine_deadline_ns, stop.closure_proven)
    }

    fn record_stop_stage(&mut self, stop: &StopState, stage: &str, now: u64) {
        if let Some(entry) = self.record.group_mut(&stop.group) {
            if stop.recovery {
                if let Some(recovery) = entry.recovery.as_mut() {
                    recovery.stage = stage.to_string();
                    recovery.updated_at_ns = now;
                }
            } else if let Some(record) = entry.stop.as_mut() {
                record.stage = stage.to_string();
            }
        }
    }

    fn finish_quarantine(&mut self, stop: &StopState, group: GroupRecord) {
        let reasons = self.quarantine_reasons(stop);
        self.finalize_stop(stop, group, reasons);
    }

    fn finish_quarantine_with_snapshot(
        &mut self,
        stop: &StopState,
        group: GroupRecord,
        snapshot: forensics::SystemSnapshot,
    ) {
        let reasons = self.quarantine_reasons(stop);
        self.finalize_stop_with_evidence(stop, group, reasons, Some(snapshot));
    }

    fn quarantine_reasons(&self, stop: &StopState) -> Vec<String> {
        let mut reasons = self.watchdog.take_reasons();
        let reason = if stop.closure_proven {
            evidence_capture_timeout_reason()
        } else {
            quarantine_deadline_reason(stop.quarantine_window_ms)
        };
        if !reasons.contains(&reason) {
            reasons.push(reason);
        }
        reasons
    }

    fn tick_stop(&mut self) {
        let Some(mut stop) = self.stop.clone() else {
            return;
        };
        let Some(mut group) = self.record.group(&stop.group).cloned() else {
            self.lifecycle = Lifecycle::Stopped;
            return;
        };
        self.drain_watchdog_attempts(&stop.group, stop.recovery);
        self.sync_stop_kill_round(&mut stop);
        let mut now = self.now_ns();
        if stop.stop_issued && self.quarantine_deadline_passed(&stop, now) {
            self.finish_quarantine(&stop, group);
            return;
        }
        // Verify and stop the fixed members before collecting job, cgroup or
        // closure evidence. Adoption and verification share one batched unit
        // read, and the group record is re-read after adoption so a member
        // adopted on this tick is stopped on this tick instead of the next.
        let mut prefetched_units = None;
        let mut adoption_pending: BTreeSet<String> = BTreeSet::new();
        if !stop.stop_issued {
            let unit_names: Vec<String> =
                FIXED_UNITS.iter().map(|unit| (*unit).to_string()).collect();
            let units = forensics::capture_unit_states(self.systemd.as_ref(), &unit_names);
            now = self.now_ns();
            let adoption = self.adopt_active_members_for_stop(&stop.group, &units, now);
            adoption_pending = adoption.pending;
            if adoption.substitution {
                stop.substitution = true;
            }
            if let Some(fresh) = self.record.group(&stop.group).cloned() {
                group = fresh;
            }
            self.verify_and_stop_members(&mut stop, &group, &units, &adoption_pending, now);
            self.stop = Some(stop.clone());
            let members = group.members.clone();
            self.watchdog.update_members(&stop.group, members);
            if let Err(error) = self.save_stop_progress(&stop) {
                eprintln!("luwe-audio-supervisor: cannot persist stop issuance: {error}");
            }
            now = self.now_ns();
            if self.quarantine_deadline_passed(&stop, now) {
                self.finish_quarantine(&stop, group);
                return;
            }
            prefetched_units = Some(units);
        }
        // One set of manager reads drives stop issuance, member verification
        // and the closure decision; the closure-only facts (ALSA, sockets,
        // descriptor holders and journal history for unstarted members) are
        // added on the deciding tick and reused for the evidence files.
        let snapshot = match prefetched_units.as_ref() {
            Some(units) => forensics::capture_stop_state_with_units(
                &self.config,
                self.kernel.as_ref(),
                self.systemd.as_ref(),
                Some(&group),
                units,
            ),
            None => forensics::capture_stop_state(
                &self.config,
                self.kernel.as_ref(),
                self.systemd.as_ref(),
                Some(&group),
            ),
        };
        let mut base = match snapshot {
            Ok(snapshot) => snapshot,
            Err(error) => {
                let mut reasons = vec![format!("cannot observe stop state: {error}")];
                now = self.now_ns();
                if self.quarantine_deadline_passed(&stop, now) {
                    reasons.extend(self.watchdog.take_reasons());
                    self.finalize_stop(&stop, group, reasons);
                } else {
                    self.stop = Some(stop);
                }
                return;
            }
        };
        now = self.now_ns();
        if self.quarantine_deadline_passed(&stop, now) {
            self.finish_quarantine_with_snapshot(&stop, group, base);
            return;
        }
        let mut all_stopped = base.jobs.is_ok();
        let mut stop_reasons = Vec::new();
        if let Err(error) = &base.jobs {
            stop_reasons.push(format!(
                "systemd jobs unavailable; cannot prove absence of jobs: {error}"
            ));
        }
        for unit in FIXED_UNITS {
            let member = group
                .member(unit)
                .cloned()
                .unwrap_or_else(|| MemberRecord::new(unit));
            let unit_jobs: Vec<JobEntry> = base
                .jobs
                .as_ref()
                .map(|jobs| {
                    jobs.iter()
                        .filter(|job| job.unit == unit)
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            if !unit_jobs.is_empty() {
                all_stopped = false;
            }
            let state = match base.units.get(unit) {
                Some(Ok(state)) => state.clone(),
                Some(Err(error)) => {
                    all_stopped = false;
                    stop_reasons.push(format!("systemd state unavailable for {unit}: {error}"));
                    continue;
                }
                None => {
                    all_stopped = false;
                    stop_reasons.push(format!("systemd state was not captured for {unit}"));
                    continue;
                }
            };
            if member.started {
                match (member.invocation.as_deref(), state.invocation_id.as_deref()) {
                    (Some(recorded), Some(current)) if recorded == current => {}
                    (Some(recorded), Some(current)) => {
                        stop.substitution = true;
                        stop_reasons.push(format!(
                            "unit {unit} invocation changed from {recorded} to {current}"
                        ));
                    }
                    (Some(recorded), None)
                        if !state.is_terminated()
                            || !state.control_group.is_empty()
                            || state.main_pid > 0 =>
                    {
                        stop.substitution = true;
                        stop_reasons.push(format!(
                            "unit {unit} is still running without its recorded invocation {recorded}"
                        ));
                    }
                    (None, _) => {
                        stop.substitution = true;
                        stop_reasons.push(format!("unit {unit} has no recorded invocation"));
                    }
                    _ => {}
                }
                if !state.control_group.is_empty()
                    && member.cgroup.as_deref() != Some(state.control_group.as_str())
                {
                    stop.substitution = true;
                    stop_reasons.push(format!(
                        "unit {unit} now reports cgroup {} instead of recorded {:?}",
                        state.control_group, member.cgroup
                    ));
                }
                if !state.is_terminated() {
                    all_stopped = false;
                }
                let cgroup = member
                    .cgroup
                    .clone()
                    .unwrap_or_else(|| unit_cgroup_path(unit));
                let observation = base.cgroups.get(&cgroup).cloned().unwrap_or_else(|| {
                    let error = format!("cgroup {cgroup} was not observed");
                    (Err(error.clone()), Err(error))
                });
                match observation.0 {
                    Ok(None) | Ok(Some(0)) => {}
                    Ok(Some(_)) => {
                        all_stopped = false;
                        stop_reasons.push(format!("cgroup {cgroup} for {unit} is still populated"));
                    }
                    Err(error) => {
                        all_stopped = false;
                        stop_reasons.push(format!("cannot read cgroup {cgroup}: {error}"));
                    }
                }
                match observation.1 {
                    Ok(procs) if procs.is_empty() => {}
                    Ok(procs) => {
                        all_stopped = false;
                        stop_reasons.push(format!(
                            "cgroup {cgroup} for {unit} still lists processes {procs:?}"
                        ));
                    }
                    Err(error) => {
                        all_stopped = false;
                        stop_reasons
                            .push(format!("cannot list cgroup {cgroup} processes: {error}"));
                    }
                }
            } else if state.is_active() {
                if !adoption_pending.contains(unit) {
                    stop.substitution = true;
                }
                stop_reasons.push(format!(
                    "unrecorded active instance of {unit} cannot be safely stopped"
                ));
                all_stopped = false;
            } else if state.is_never_started() && unit_jobs.is_empty() {
                // Never started and no job remains: nothing to stop.
            } else if failed_activation(&state, &unit_jobs) {
                let canonical = unit_cgroup_path(unit);
                let populated = base
                    .cgroups
                    .get(&canonical)
                    .map(|observation| observation.0.clone())
                    .unwrap_or_else(|| Err(format!("cgroup {canonical} was not observed")));
                match populated {
                    Ok(None) | Ok(Some(0)) => {}
                    _ => {
                        all_stopped = false;
                        stop_reasons.push(format!(
                            "failed activation of {unit} left cgroup {canonical} populated"
                        ));
                    }
                }
            } else {
                all_stopped = false;
            }
        }

        now = self.now_ns();
        if self.quarantine_deadline_passed(&stop, now) {
            self.finish_quarantine(&stop, group);
            return;
        }
        stop_reasons.extend(self.watchdog.take_reasons());
        stop_reasons.sort();
        stop_reasons.dedup();
        let expired = self.quarantine_deadline_passed(&stop, now);
        if stop.substitution {
            if now >= stop.stop_deadline_ns || expired {
                self.finalize_stop(&stop, group, stop_reasons);
            } else {
                self.stop = Some(stop);
            }
            return;
        }

        if all_stopped {
            let closure = forensics::complete_stop_closure(
                &mut base,
                &self.config,
                self.kernel.as_ref(),
                self.systemd.as_ref(),
                Some(&group),
            );
            now = self.now_ns();
            match closure {
                Ok(()) => {
                    let snapshot = base;
                    if self.quarantine_deadline_passed(&stop, now) {
                        self.finish_quarantine_with_snapshot(&stop, group, snapshot);
                        return;
                    }
                    let probe = forensics::probe_stop_closure_from_snapshot(
                        &self.config,
                        &snapshot,
                        &group,
                    );
                    if probe.is_clear() {
                        // Every decision-bearing closure fact (units, jobs,
                        // cgroups, journal history for unstarted members,
                        // ALSA substreams and owner cgroups, unix sockets,
                        // open descriptor holders with process metadata, and
                        // any authority confirmation) has been proven from
                        // one snapshot. Judge the completed decision against
                        // the absolute C-R5 deadline with a fresh clock before
                        // switching to the evidence-serialization budget.
                        now = self.now_ns();
                        if self.quarantine_deadline_passed(&stop, now) {
                            self.finish_quarantine_with_snapshot(&stop, group, snapshot);
                            return;
                        }
                        if !self.watchdog.prove_closure(now) {
                            self.finish_quarantine_with_snapshot(&stop, group, snapshot);
                            return;
                        }
                        stop.closure_proven = true;
                        if let Some(entry) = self.stop.as_mut() {
                            entry.closure_proven = true;
                        }
                        let _ = self.watchdog.take_reasons();
                        self.finalize_stop_with_evidence(&stop, group, Vec::new(), Some(snapshot));
                        return;
                    }
                    stop.last_evidence_ns = Some(now);
                    stop_reasons.extend(probe.reasons);
                    stop_reasons.sort();
                    stop_reasons.dedup();
                    if let Some(entry) = self.record.group_mut(&stop.group) {
                        entry.notes.push(format!(
                            "stop evidence still incomplete: {:?}",
                            stop_reasons
                        ));
                    }
                    if self.quarantine_deadline_reached(&stop, now) {
                        self.finalize_stop_with_evidence(
                            &stop,
                            group,
                            stop_reasons,
                            Some(snapshot),
                        );
                        return;
                    }
                }
                Err(error) => {
                    stop.last_evidence_ns = Some(now);
                    stop_reasons.push(format!("cannot probe stop closure: {error}"));
                    if self.quarantine_deadline_reached(&stop, now) {
                        self.finalize_stop_with_evidence(&stop, group, stop_reasons, Some(base));
                        return;
                    }
                }
            }
        } else if now >= stop.stop_deadline_ns && !stop.kill_issued && stop.kill_round == 0 {
            let mut kill_issued_now = false;
            if self.watchdog.try_claim_kill() {
                let round = stop.kill_round.saturating_add(1);
                let journal = KillJournal {
                    store: &self.store,
                    config: &self.config,
                    write_lock: &self.write_lock,
                };
                if let Err(error) = journal.persist_round(&stop.group, stop.recovery, round, now) {
                    let reason = format!("cannot persist kill round intent: {error}");
                    self.watchdog.complete_kill(vec![reason], Vec::new());
                    stop.kill_issued = true;
                    if let Err(error) = self.save_stop_progress(&stop) {
                        eprintln!(
                            "luwe-audio-supervisor: cannot persist failed kill round: {error}"
                        );
                    }
                    self.stop = Some(stop);
                    return;
                }
                let _ = self.watchdog.mark_kill_dispatched(round);
                let (extra, attempts) = kill_verified_members(
                    self.kernel.as_ref(),
                    self.systemd.as_ref(),
                    &journal,
                    &KillRound {
                        group_id: &stop.group,
                        recovery: stop.recovery,
                        members: &group.members,
                        timing: &stop.timing,
                        request_id: &stop.request_id,
                        effective_kill_deadline_ns: stop.effective_kill_deadline_ns,
                        round,
                        sampled_now: now,
                    },
                );
                self.record_kill_attempts_now(&stop.group, stop.recovery, attempts.clone());
                self.watchdog.complete_kill(extra, attempts);
                stop.kill_round = round;
                kill_issued_now = true;
            } else if self.watchdog.wait_kill_done(Duration::from_millis(1_000)) {
                stop.kill_round = stop.kill_round.max(1);
                kill_issued_now = true;
            }
            if kill_issued_now {
                stop.kill_issued = true;
                now = self.now_ns();
                if self.quarantine_deadline_passed(&stop, now) {
                    self.drain_watchdog_attempts(&stop.group, stop.recovery);
                    self.finish_quarantine_with_snapshot(&stop, group, base);
                    return;
                }
                self.record_stop_stage(&stop, "kill_issued", now);
                if let Err(error) = self.save_stop_progress(&stop) {
                    eprintln!("luwe-audio-supervisor: cannot persist kill stage: {error}");
                }
            }
        }
        now = self.now_ns();
        if expired || self.quarantine_deadline_passed(&stop, now) {
            self.drain_watchdog_attempts(&stop.group, stop.recovery);
            stop_reasons.extend(self.watchdog.take_reasons());
            self.finalize_stop(&stop, group, stop_reasons);
            return;
        }
        self.stop = Some(stop);
    }

    fn persist_quarantined(
        &mut self,
        stop: &StopState,
        reasons: &[String],
        refs: Option<&EvidenceRefs>,
    ) {
        let _ = self.invalidate_admission_members();
        self.drain_watchdog_attempts(&stop.group, stop.recovery);
        let now = self.now_ns();
        let mut reasons = reasons.to_vec();
        reasons.sort();
        reasons.dedup();
        if let Some(refs) = refs {
            self.record.last_evidence = Some(refs.clone());
        }
        let supervisor = self.config.supervisor_invocation.clone();
        if let Some(entry) = self.record.group_mut(&stop.group) {
            if stop.recovery {
                let recovery = entry.recovery.get_or_insert_with(|| RecoveryRecord {
                    supervisor,
                    started_at_ns: now,
                    status: "quarantined".into(),
                    stage: "final".into(),
                    reasons: Vec::new(),
                    evidence: None,
                    updated_at_ns: now,
                    kill_round: 0,
                    timing: None,
                    kill_attempts: Vec::new(),
                });
                recovery.status = "quarantined".into();
                recovery.stage = "final".into();
                recovery.reasons = reasons.clone();
                if let Some(refs) = refs {
                    recovery.evidence = Some(refs.clone());
                }
                recovery.updated_at_ns = now;
                entry.updated_at_ns = now;
            } else {
                entry.phase = "quarantined".into();
                entry.updated_at_ns = now;
                if let Some(refs) = refs {
                    entry.last_evidence = Some(refs.clone());
                }
                if let Some(record) = entry.stop.as_mut() {
                    record.status = "quarantined".into();
                    record.stage = "final".into();
                    record.result_reasons = reasons.clone();
                }
                for reason in &reasons {
                    if !entry.notes.contains(reason) {
                        entry.notes.push(reason.clone());
                    }
                }
            }
        }
        self.record.phase = "quarantined".into();
        self.record.current_group = None;
        self.record.quarantine_reasons = reasons;
        self.lifecycle = Lifecycle::Quarantined;
        if let Err(error) = self.save() {
            eprintln!("luwe-audio-supervisor: cannot persist quarantined state: {error}");
        }
    }

    fn finalize_stop(&mut self, stop: &StopState, group: GroupRecord, reasons: Vec<String>) {
        self.finalize_stop_with_evidence(stop, group, reasons, None);
    }

    fn finalize_stop_with_evidence(
        &mut self,
        stop: &StopState,
        group: GroupRecord,
        mut reasons: Vec<String>,
        reusable_snapshot: Option<forensics::SystemSnapshot>,
    ) {
        self.drain_watchdog_attempts(&stop.group, stop.recovery);
        let deadline_reason = quarantine_deadline_reason(stop.quarantine_window_ms);
        let evidence_reason = evidence_capture_timeout_reason();
        let mark_expired = |reasons: &mut Vec<String>, closure_proven: bool| {
            if closure_proven {
                if !reasons.contains(&evidence_reason) {
                    reasons.push(evidence_reason.clone());
                }
            } else if !reasons.contains(&deadline_reason) {
                reasons.push(deadline_reason.clone());
            }
        };
        let expired_at_entry = self.quarantine_deadline_passed(stop, self.now_ns());
        if expired_at_entry {
            mark_expired(&mut reasons, stop.closure_proven);
        }
        // The quarantine record must be durable before any blocking forensics
        // call or watchdog cancellation can delay it.
        if !reasons.is_empty() {
            self.persist_quarantined(stop, &reasons, None);
            if stop.closure_proven {
                self.watchdog.finish();
            }
        }
        if let Err(error) = launch::remove_launch_env(&self.config) {
            reasons.push(format!("cannot seal the member start gate: {error}"));
            self.persist_quarantined(stop, &reasons, None);
            if stop.closure_proven {
                self.watchdog.finish();
            }
        }
        let diag_candidate = launch::random_hex_16()
            .unwrap_or_else(|_| "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".to_string());
        let outcome = match reusable_snapshot {
            Some(snapshot) => forensics::collect_admission_evidence_from_snapshot(
                &self.config,
                &snapshot,
                Some(&group),
                &diag_candidate,
            ),
            None => forensics::collect_admission_evidence(
                &self.config,
                self.kernel.as_ref(),
                self.systemd.as_ref(),
                Some(&group),
                &diag_candidate,
            ),
        };
        let (complete, refs) = match outcome {
            Ok(outcome) => {
                if !outcome.complete {
                    reasons.extend(outcome.reasons);
                }
                (outcome.complete, Some(outcome.refs))
            }
            Err(error) => {
                reasons.push(format!("cannot collect stop evidence: {error}"));
                (false, None)
            }
        };
        let now = self.now_ns();
        let expired_after_forensics = self.quarantine_deadline_passed(stop, now);
        if expired_after_forensics {
            mark_expired(&mut reasons, stop.closure_proven);
        }
        reasons.sort();
        reasons.dedup();
        let complete = complete && reasons.is_empty();
        if complete {
            // Judge the terminal state against the absolute deadline instead
            // of the watchdog's expired flag: the flag may still be unset
            // when this thread observes completion after the budget.
            if self.quarantine_deadline_passed(stop, self.now_ns()) {
                mark_expired(&mut reasons, stop.closure_proven);
                self.persist_quarantined(stop, &reasons, refs.as_ref());
                self.watchdog.finish();
                self.stop = None;
                return;
            }
            // Cancel the watchdog before writing `stopped`, then re-check
            // against the absolute deadline in case it passed during join or
            // the watchdog recorded a quarantine while evidence was collected.
            self.watchdog.finish();
            let now = self.now_ns();
            let expired_after_finish = self.quarantine_deadline_passed(stop, now);
            if expired_after_finish {
                mark_expired(&mut reasons, stop.closure_proven);
                self.persist_quarantined(stop, &reasons, refs.as_ref());
                self.stop = None;
                return;
            }
            if let Some(refs) = &refs {
                self.record.last_evidence = Some(refs.clone());
            }
            let supervisor = self.config.supervisor_invocation.clone();
            if let Some(entry) = self.record.group_mut(&stop.group) {
                if stop.recovery {
                    let recovery = entry.recovery.get_or_insert_with(|| RecoveryRecord {
                        supervisor,
                        started_at_ns: now,
                        status: "completed".into(),
                        stage: "final".into(),
                        reasons: Vec::new(),
                        evidence: None,
                        updated_at_ns: now,
                        kill_round: 0,
                        timing: None,
                        kill_attempts: Vec::new(),
                    });
                    recovery.status = "completed".into();
                    recovery.stage = "final".into();
                    recovery.reasons = Vec::new();
                    if let Some(refs) = &refs {
                        recovery.evidence = Some(refs.clone());
                        entry.last_evidence = Some(refs.clone());
                    }
                    recovery.updated_at_ns = now;
                    entry.updated_at_ns = now;
                } else {
                    entry.phase = "stopped".into();
                    entry.updated_at_ns = now;
                    if let Some(refs) = &refs {
                        entry.last_evidence = Some(refs.clone());
                    }
                    if let Some(record) = entry.stop.as_mut() {
                        record.status = "stopped".into();
                        record.stage = "final".into();
                        record.result_reasons = Vec::new();
                    }
                }
            }
            self.record.phase = "stopped".into();
            self.record.current_group = None;
            self.record.quarantine_reasons = Vec::new();
            self.record.previous_group = Some(stop.group.clone());
            if let Err(error) = self.save() {
                eprintln!("luwe-audio-supervisor: cannot persist final stop state: {error}");
            }
            self.stop = None;
            self.lifecycle = Lifecycle::Stopped;
            if stop.relaunch_after_stop && !self.shutting_down && !stop.shutdown {
                let _ = self.prepare_candidate(Some(stop.group.clone()));
            }
        } else {
            self.persist_quarantined(stop, &reasons, refs.as_ref());
            if stop.closure_proven {
                self.watchdog.finish();
            }
            self.stop = None;
        }
    }

    pub fn handle_shutdown(&mut self) {
        if self.shutting_down {
            return;
        }
        self.shutting_down = true;
        match self.lifecycle {
            Lifecycle::Launching | Lifecycle::Active => {
                let now = self.now_ns();
                let _ = self.begin_stop(
                    StopOrigin::Synthetic {
                        reason: "authority_lost".into(),
                    },
                    false,
                    now,
                );
                if let Some(stop) = self.stop.as_mut() {
                    stop.shutdown = true;
                }
            }
            Lifecycle::Stopping => {
                if let Some(stop) = self.stop.as_mut() {
                    stop.shutdown = true;
                    stop.relaunch_after_stop = false;
                }
            }
            Lifecycle::Reconcile | Lifecycle::Stopped | Lifecycle::Quarantined => {}
        }
    }

    pub fn shutdown_complete(&self) -> bool {
        if !self.shutting_down {
            return false;
        }
        matches!(
            self.lifecycle,
            Lifecycle::Reconcile | Lifecycle::Stopped | Lifecycle::Quarantined
        )
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down
    }

    pub fn handle_request(
        &mut self,
        packet: &[u8],
        peer: PeerCred,
        message: Option<PeerCred>,
    ) -> Vec<u8> {
        let request = match parse_request(packet) {
            Ok(request) => request,
            Err(failure) => return failure.response,
        };
        let now = self.now_ns();
        let caller = match self.authenticate(peer, message, now) {
            Ok(caller) => caller,
            Err(code) => {
                self.audit(&request, peer, 0, "error", Some(code.to_string()));
                return response_error(&request, code, None);
            }
        };
        if request.boot() != self.config.boot_id {
            self.audit(
                &request,
                peer,
                caller.start_time,
                "error",
                Some(ERR_STALE_GENERATION.into()),
            );
            return response_error(&request, ERR_STALE_GENERATION, None);
        }
        match &request {
            Request::StopGroup { .. } => self.handle_stop_group(&request, &caller, now),
            Request::ReadAdmission { .. } => self.handle_read_admission(&request, &caller, now),
        }
    }

    fn authenticate(
        &mut self,
        peer: PeerCred,
        message: Option<PeerCred>,
        now: u64,
    ) -> Result<Caller, &'static str> {
        let Some(message) = message else {
            return Err(ERR_UNAUTHENTICATED);
        };
        if peer.uid != self.config.audiod_uid {
            return Err(ERR_UNAUTHENTICATED);
        }
        let Some(start_time) = self.kernel.process_start_time(peer.pid) else {
            return Err(ERR_UNAUTHENTICATED);
        };
        if message.pid != peer.pid || message.uid != peer.uid {
            return Err(ERR_UNAUTHENTICATED);
        }
        if self.kernel.process_start_time(message.pid) != Some(start_time) {
            return Err(ERR_UNAUTHENTICATED);
        }
        let env = self.kernel.process_environ(peer.pid).unwrap_or_default();
        let invocation = env
            .get("INVOCATION_ID")
            .cloned()
            .filter(|value| valid_opaque_id(value));
        let group_env = env
            .get("LUWE_AUDIOD_SUPERVISOR_GROUP")
            .cloned()
            .filter(|value| valid_opaque_id(value));
        let cgroup = self.kernel.process_cgroup(peer.pid);
        let live_audiod =
            self.live_audiod_identity(peer.pid, invocation.as_deref(), cgroup.as_deref());

        let candidate_id = self.record.current_group.clone();
        if let Some(candidate_id) = &candidate_id {
            let candidate = self.record.group(candidate_id).cloned();
            if let Some(group) = candidate {
                let recorded = group
                    .member(AUDIOD_UNIT)
                    .cloned()
                    .unwrap_or_else(|| MemberRecord::new(AUDIOD_UNIT));
                let recorded_match = recorded.started
                    && recorded.invocation == invocation
                    && recorded.main_pid == peer.pid
                    && recorded.main_start_time == start_time
                    && recorded.cgroup.as_deref() == cgroup.as_deref()
                    && cgroup
                        .as_deref()
                        .map(|value| is_fixed_unit_cgroup(value, AUDIOD_UNIT))
                        .unwrap_or(false);
                if recorded_match {
                    if group_env.as_deref() != Some(candidate_id.as_str()) {
                        return Err(ERR_STALE_GENERATION);
                    }
                    return Ok(Caller {
                        kind: CallerKind::CandidateAudiod {
                            group: candidate_id.clone(),
                        },
                        pid: peer.pid,
                        uid: peer.uid,
                        start_time,
                    });
                }
                if live_audiod {
                    if recorded.started {
                        self.note_substitution(
                            candidate_id,
                            AUDIOD_UNIT,
                            format!(
                                "recorded invocation {:?} was replaced by pid {} invocation {:?}",
                                recorded.invocation, peer.pid, invocation
                            ),
                            now,
                        );
                        return Err(ERR_STALE_GENERATION);
                    }
                    if group.phase == "starting"
                        && group_env.as_deref() == Some(candidate_id.as_str())
                    {
                        if let Some(member) = self
                            .record
                            .group_mut(candidate_id)
                            .and_then(|group| group.member_mut(AUDIOD_UNIT))
                        {
                            member.started = true;
                            member.invocation = invocation.clone();
                            member.main_pid = peer.pid;
                            member.main_start_time = start_time;
                            member.cgroup = cgroup.clone();
                            member.captured_at_ns = now;
                        }
                        let _ = self.save();
                        return Ok(Caller {
                            kind: CallerKind::CandidateAudiod {
                                group: candidate_id.clone(),
                            },
                            pid: peer.pid,
                            uid: peer.uid,
                            start_time,
                        });
                    }
                    self.note_substitution(
                        candidate_id,
                        AUDIOD_UNIT,
                        format!(
                            "unrecorded same-name audiod appeared while group phase is {}",
                            group.phase
                        ),
                        now,
                    );
                    return Err(ERR_STALE_GENERATION);
                }
            }
        }

        let past = self.record.groups.iter().rev().find(|group| {
            Some(group.group.as_str()) != candidate_id.as_deref()
                && group
                    .member(AUDIOD_UNIT)
                    .map(|member| {
                        member.started
                            && member.invocation == invocation
                            && member.main_pid == peer.pid
                            && member.main_start_time == start_time
                            && member.cgroup.as_deref() == cgroup.as_deref()
                    })
                    .unwrap_or(false)
        });
        if past.is_some() {
            return Ok(Caller {
                kind: CallerKind::PastAudiod,
                pid: peer.pid,
                uid: peer.uid,
                start_time,
            });
        }
        if live_audiod {
            return Err(ERR_STALE_GENERATION);
        }
        Err(ERR_NOT_AUTHORIZED)
    }

    fn live_audiod_identity(
        &self,
        pid: u32,
        invocation: Option<&str>,
        cgroup: Option<&str>,
    ) -> bool {
        let Some(invocation) = invocation else {
            return false;
        };
        let Some(cgroup) = cgroup else {
            return false;
        };
        let Ok(state) = self.systemd.show_unit(AUDIOD_UNIT) else {
            return false;
        };
        state.is_active()
            && state.main_pid == pid
            && state.invocation_id.as_deref() == Some(invocation)
            && state.control_group == cgroup
            && is_fixed_unit_cgroup(&state.control_group, AUDIOD_UNIT)
    }

    fn note_substitution(&mut self, group_id: &str, unit: &str, detail: String, now: u64) {
        let note = format!("same-name substitution for {unit}: {detail}");
        self.record_group_note(group_id, note.clone());
        if self.lifecycle == Lifecycle::Stopping {
            let recovering = self
                .stop
                .as_ref()
                .map(|stop| stop.recovery)
                .unwrap_or(false);
            if let Some(stop) = self.stop.as_mut() {
                stop.substitution = true;
            }
            if let Some(entry) = self.record.group_mut(group_id) {
                if recovering {
                    if let Some(recovery) = entry.recovery.as_mut() {
                        if !recovery.reasons.contains(&note) {
                            recovery.reasons.push(note);
                        }
                    }
                } else if let Some(record) = entry.stop.as_mut() {
                    record.result_reasons.push(note);
                }
            }
            let _ = self.save();
            return;
        }
        if matches!(self.lifecycle, Lifecycle::Launching | Lifecycle::Active) {
            let _ = self.begin_stop(
                StopOrigin::Synthetic {
                    reason: "graph_failed".into(),
                },
                false,
                now,
            );
            if let Some(stop) = self.stop.as_mut() {
                stop.substitution = true;
            }
            if let Some(entry) = self.record.group_mut(group_id) {
                if let Some(record) = entry.stop.as_mut() {
                    record.result_reasons.push(note);
                }
            }
            let _ = self.save();
        }
    }

    fn handle_stop_group(&mut self, request: &Request, caller: &Caller, now: u64) -> Vec<u8> {
        let _ = now;
        // Registration timing starts when this authenticated request is
        // actually registered, not before credential and generation checks.
        let now = self.now_ns();
        let Request::StopGroup {
            id,
            boot,
            group,
            reason,
            close_timing,
        } = request
        else {
            unreachable!("caller matched StopGroup");
        };
        // Replay and conflict detection are keyed by the authenticated request
        // id, independent of whether the generation has already finished.
        let existing = self.record.groups.iter().find_map(|entry| {
            entry
                .stop
                .as_ref()
                .filter(|stop| !stop.request_id.is_empty() && stop.request_id == *id)
                .map(|stop| (entry.group.clone(), stop.clone()))
        });
        if let Some((recorded_group, stop)) = existing {
            if stop.supervisor != self.config.supervisor_invocation {
                self.audit(
                    request,
                    peer_from(caller),
                    caller.start_time,
                    "error",
                    Some(ERR_STALE_GENERATION.into()),
                );
                return response_error(request, ERR_STALE_GENERATION, None);
            }
            let same_caller = stop.caller_pid == caller.pid
                && stop.caller_uid == caller.uid
                && stop.caller_start_time == caller.start_time;
            if same_caller
                && recorded_group == *group
                && stop.reason == reason.as_str()
                && *boot == self.config.boot_id
                && close_timing_matches(&stop.timing, *close_timing)
            {
                self.audit(
                    request,
                    peer_from(caller),
                    caller.start_time,
                    "replayed",
                    None,
                );
                return accepted_response(
                    request,
                    &self.config.boot_id,
                    &recorded_group,
                    &stop.supervisor,
                );
            }
            self.audit(
                request,
                peer_from(caller),
                caller.start_time,
                "conflict",
                None,
            );
            let _ = self.save();
            return response_error(request, ERR_CONFLICT, None);
        }

        let caller_group = match &caller.kind {
            CallerKind::CandidateAudiod { group } => group.clone(),
            CallerKind::PastAudiod => {
                self.audit(
                    request,
                    peer_from(caller),
                    caller.start_time,
                    "error",
                    Some(ERR_STALE_GENERATION.into()),
                );
                return response_error(request, ERR_STALE_GENERATION, None);
            }
        };
        if *group != caller_group
            || self.record.current_group.as_deref() != Some(caller_group.as_str())
        {
            self.audit(
                request,
                peer_from(caller),
                caller.start_time,
                "error",
                Some(ERR_STALE_GENERATION.into()),
            );
            return response_error(request, ERR_STALE_GENERATION, None);
        }
        let Some(entry) = self.record.group(&caller_group).cloned() else {
            return response_error(request, ERR_STALE_GENERATION, None);
        };
        if entry.stop.is_some() || !matches!(entry.phase.as_str(), "starting" | "active") {
            self.audit(
                request,
                peer_from(caller),
                caller.start_time,
                "conflict",
                None,
            );
            let _ = self.save();
            return response_error(request, ERR_CONFLICT, None);
        }
        let origin = StopOrigin::Request {
            request_id: id.clone(),
            reason: reason.as_str().to_string(),
            caller_pid: caller.pid,
            caller_uid: caller.uid,
            caller_start_time: caller.start_time,
            close_timing: *close_timing,
        };
        if let Err(error) = self.begin_stop(origin, false, now) {
            self.audit(
                request,
                peer_from(caller),
                caller.start_time,
                "error",
                Some(ERR_AUTHORITY_UNAVAILABLE.into()),
            );
            let _ = self.save();
            eprintln!("luwe-audio-supervisor: cannot accept StopGroup: {error}");
            return response_error(request, ERR_AUTHORITY_UNAVAILABLE, None);
        }
        accepted_response(
            request,
            &self.config.boot_id,
            &caller_group,
            &self.config.supervisor_invocation,
        )
    }

    fn handle_read_admission(&mut self, request: &Request, caller: &Caller, now: u64) -> Vec<u8> {
        let Request::ReadAdmission { group, .. } = request else {
            unreachable!("caller matched ReadAdmission");
        };
        let caller_group = match &caller.kind {
            CallerKind::CandidateAudiod { group } => group.clone(),
            CallerKind::PastAudiod => {
                self.audit(
                    request,
                    peer_from(caller),
                    caller.start_time,
                    "error",
                    Some(ERR_STALE_GENERATION.into()),
                );
                return response_error(request, ERR_STALE_GENERATION, None);
            }
        };
        if *group != caller_group
            || self.record.current_group.as_deref() != Some(caller_group.as_str())
        {
            self.audit(
                request,
                peer_from(caller),
                caller.start_time,
                "error",
                Some(ERR_STALE_GENERATION.into()),
            );
            return response_error(request, ERR_STALE_GENERATION, None);
        }
        let Some(entry) = self.record.group(&caller_group).cloned() else {
            return response_error(request, ERR_STALE_GENERATION, None);
        };
        if entry.phase == "stopping" {
            self.audit(
                request,
                peer_from(caller),
                caller.start_time,
                "blocked",
                Some("stopping".into()),
            );
            let _ = self.save();
            return blocked_response(
                request,
                &self.config.boot_id,
                &caller_group,
                &self.config.supervisor_invocation,
            );
        }
        if !matches!(entry.phase.as_str(), "starting" | "active") {
            self.audit(
                request,
                peer_from(caller),
                caller.start_time,
                "error",
                Some(ERR_STALE_GENERATION.into()),
            );
            return response_error(request, ERR_STALE_GENERATION, None);
        }
        let mut reasons = Vec::new();
        let Some(evidence) = entry.last_evidence.clone() else {
            reasons.push("admission evidence missing from protected record".to_string());
            self.audit(
                request,
                peer_from(caller),
                caller.start_time,
                "blocked",
                Some(reasons.join("; ")),
            );
            let response = blocked_response(
                request,
                &self.config.boot_id,
                &caller_group,
                &self.config.supervisor_invocation,
            );
            self.block_candidate(&caller_group, reasons, now);
            return response;
        };
        if evidence.previous_group.as_deref() == Some(caller_group.as_str()) {
            reasons.push(
                "admission evidence names the candidate group as its own predecessor".to_string(),
            );
        }
        if let Some(previous) = evidence.previous_group.as_deref() {
            if self.record.group(previous).is_none() {
                reasons.push(
                    "protected record no longer contains the previous group referenced by evidence"
                        .to_string(),
                );
            }
        }
        reasons.extend(forensics::verify_evidence_artifacts(
            &self.config,
            &caller_group,
            &evidence,
        ));
        if !reasons.is_empty() {
            reasons.sort();
            reasons.dedup();
            self.audit(
                request,
                peer_from(caller),
                caller.start_time,
                "blocked",
                Some(reasons.join("; ")),
            );
            let response = blocked_response(
                request,
                &self.config.boot_id,
                &caller_group,
                &self.config.supervisor_invocation,
            );
            self.block_candidate(&caller_group, reasons, now);
            return response;
        }
        if let Some(entry) = self.record.group_mut(&caller_group) {
            entry.admission = Some(AdmissionRecord {
                request_id: request.id().to_string(),
                verified_at_ns: now,
                supervisor: self.config.supervisor_invocation.clone(),
                evidence: evidence.clone(),
            });
        }
        self.audit(
            request,
            peer_from(caller),
            caller.start_time,
            "verified",
            None,
        );
        if let Err(error) = self.save() {
            eprintln!("luwe-audio-supervisor: cannot persist admission verdict: {error}");
        }
        verified_response(
            request,
            &self.config.boot_id,
            &caller_group,
            &self.config.supervisor_invocation,
            &evidence.to_wire(),
        )
    }

    fn block_candidate(&mut self, group: &str, reasons: Vec<String>, now: u64) {
        if let Some(entry) = self.record.group_mut(group) {
            entry.notes.extend(reasons);
        }
        let _ = self.begin_stop(
            StopOrigin::Synthetic {
                reason: "authority_lost".into(),
            },
            false,
            now,
        );
    }

    fn audit(
        &mut self,
        request: &Request,
        peer: PeerCred,
        start_time: u64,
        outcome: &str,
        detail: Option<String>,
    ) {
        let now = self.now_ns();
        self.record.record_request(RequestAudit {
            request_id: request.id().to_string(),
            op: request.op().to_string(),
            boot: self.config.boot_id.clone(),
            supervisor: self.config.supervisor_invocation.clone(),
            caller_pid: peer.pid,
            caller_uid: peer.uid,
            caller_start_time: start_time,
            group: request.group().to_string(),
            received_at_ns: now,
            outcome: outcome.to_string(),
            detail,
        });
    }

    fn save(&mut self) -> Result<(), String> {
        let write_lock = self.write_lock.clone();
        let _guard = write_lock.lock().unwrap_or_else(|error| error.into_inner());
        // The watchdog may have already persisted the terminal quarantine
        // verdict from its own snapshot while this coordinator still holds
        // the older stopping state in memory. Never let a later audit,
        // conflict, replacement note or progress write roll that terminal
        // verdict back to a non-quarantined state.
        if self.watchdog.is_expired() && self.record.phase != "quarantined" {
            return Ok(());
        }
        self.merge_persisted_kill_attempts();
        self.record.updated_at_ns = self.now_ns();
        self.store.save(&self.record)
    }

    /// Persist stop progress under the same write lock the watchdog uses for
    /// its terminal verdict. Once the watchdog has expired this stop, only
    /// terminal or evidence writes may touch the record; a late StopUnit
    /// return must never roll a persisted quarantine back to stopping.
    fn save_stop_progress(&mut self, stop: &StopState) -> Result<(), String> {
        let write_lock = self.write_lock.clone();
        let _guard = write_lock.lock().unwrap_or_else(|error| error.into_inner());
        let now = self.now_ns();
        if self.watchdog.is_expired() || self.quarantine_deadline_passed(stop, now) {
            return Ok(());
        }
        self.merge_persisted_kill_attempts();
        self.record.updated_at_ns = now;
        self.store.save(&self.record)
    }

    fn record_kill_attempts_now(
        &mut self,
        group: &str,
        recovery: bool,
        attempts: Vec<KillAttemptRecord>,
    ) {
        let now = self.now_ns();
        let supervisor = self.config.supervisor_invocation.clone();
        if let Some(entry) = self.record.group_mut(group) {
            append_attempts_to_group(entry, recovery, &attempts, &supervisor, now);
        }
    }

    fn drain_watchdog_attempts(&mut self, group: &str, recovery: bool) {
        let attempts = self.watchdog.take_kill_attempts();
        if attempts.is_empty() {
            return;
        }
        self.record_kill_attempts_now(group, recovery, attempts);
    }

    fn sync_stop_kill_round(&self, stop: &mut StopState) {
        let round = self
            .record
            .group(&stop.group)
            .map(|entry| {
                let stop_round = entry.stop.as_ref().map(|stop| stop.kill_round).unwrap_or(0);
                let recovery_round = entry
                    .recovery
                    .as_ref()
                    .map(|recovery| recovery.kill_round)
                    .unwrap_or(0);
                stop_round.max(recovery_round)
            })
            .unwrap_or(0);
        if round > stop.kill_round {
            stop.kill_round = round;
        }
    }

    fn merge_persisted_kill_attempts(&mut self) {
        let now = self.now_ns();
        let Ok(loaded) = self.store.load(&self.config.supervisor_invocation, now) else {
            return;
        };
        if loaded.corrupt || loaded.other_boot {
            return;
        }
        for disk_group in &loaded.record.groups {
            let stop_attempts = disk_group
                .stop
                .as_ref()
                .map(|stop| stop.kill_attempts.clone())
                .unwrap_or_default();
            let recovery_attempts = disk_group
                .recovery
                .as_ref()
                .map(|recovery| recovery.kill_attempts.clone())
                .unwrap_or_default();
            let stop_round = disk_group
                .stop
                .as_ref()
                .map(|stop| stop.kill_round)
                .unwrap_or(0);
            let recovery_round = disk_group
                .recovery
                .as_ref()
                .map(|recovery| recovery.kill_round)
                .unwrap_or(0);
            if let Some(entry) = self.record.group_mut(&disk_group.group) {
                if let Some(stop) = entry.stop.as_mut() {
                    stop.kill_round = stop.kill_round.max(stop_round);
                    merge_kill_attempts(&mut stop.kill_attempts, &stop_attempts);
                }
                if let Some(recovery) = entry.recovery.as_mut() {
                    recovery.kill_round = recovery.kill_round.max(recovery_round);
                    merge_kill_attempts(&mut recovery.kill_attempts, &recovery_attempts);
                }
            }
        }
    }

    fn process_matches_member_env(&self, pid: u32, group: &str, invocation: &str) -> bool {
        let Some(env) = self.kernel.process_environ(pid) else {
            return false;
        };
        env.get("INVOCATION_ID").map(String::as_str) == Some(invocation)
            && env.get("LUWE_AUDIOD_SUPERVISOR_GROUP").map(String::as_str) == Some(group)
    }

    fn invalidate_admission_members(&mut self) -> Result<(), String> {
        match self.admission_members.invalidate() {
            Ok(()) => Ok(()),
            Err(error) => {
                eprintln!(
                    "luwe-audio-supervisor: cannot invalidate admission member projection: {error}"
                );
                Err(error)
            }
        }
    }

    fn confirm_admission_member(
        &self,
        group: &GroupRecord,
        unit: &str,
        state: &UnitState,
    ) -> Result<AdmissionMemberInstance, String> {
        if state.unit != unit || !state.is_active() || state.main_pid == 0 {
            return Err(format!(
                "admission member {unit} is not the active manager instance for its unit"
            ));
        }
        let invocation = state
            .invocation_id
            .as_deref()
            .filter(|value| valid_opaque_id(value))
            .ok_or_else(|| format!("admission member {unit} has no valid invocation id"))?;
        if !is_fixed_unit_cgroup(&state.control_group, unit) {
            return Err(format!(
                "admission member {unit} is outside its fixed cgroup"
            ));
        }
        let member = group
            .member(unit)
            .ok_or_else(|| format!("admission member {unit} is absent from the group record"))?;
        if !member.started
            || member.invocation.as_deref() != Some(invocation)
            || member.main_pid != state.main_pid
            || member.cgroup.as_deref() != Some(state.control_group.as_str())
        {
            return Err(format!(
                "admission member {unit} no longer matches the recorded launch instance"
            ));
        }
        let start_ticks = self
            .kernel
            .process_start_time(state.main_pid)
            .filter(|value| *value > 0)
            .ok_or_else(|| format!("admission member {unit} process start time is unavailable"))?;
        if start_ticks != member.main_start_time {
            return Err(format!("admission member {unit} process instance changed"));
        }
        let cgroup = self
            .kernel
            .process_cgroup(state.main_pid)
            .ok_or_else(|| format!("admission member {unit} cgroup membership is unavailable"))?;
        if cgroup != state.control_group {
            return Err(format!("admission member {unit} cgroup membership changed"));
        }
        if !self.process_matches_member_env(state.main_pid, &group.group, invocation) {
            return Err(format!(
                "admission member {unit} does not carry this group's managed launch environment"
            ));
        }
        let cgroup_id = self
            .kernel
            .cgroup_id(&state.control_group)?
            .filter(|value| *value != 0)
            .ok_or_else(|| format!("admission member {unit} cgroup instance is unavailable"))?;
        let start_ns = start_ticks_to_ns(start_ticks)?;
        Ok(AdmissionMemberInstance {
            unit: unit.to_string(),
            invocation_id: invocation.to_string(),
            main_pid: state.main_pid,
            start_ns,
            cgroup: state.control_group.clone(),
            cgroup_id,
        })
    }

    fn seal_admission_members(
        &mut self,
        group_id: &str,
        unit_states: &BTreeMap<String, UnitState>,
    ) {
        if let Some(failure) = self.admission_members.failure() {
            eprintln!("luwe-audio-supervisor: cannot seal admission member projection: {failure}");
            return;
        }
        if self
            .admission_members
            .published()
            .map(|projection| projection.group == group_id)
            .unwrap_or(false)
        {
            return;
        }
        let Some(group) = self.record.group(group_id).cloned() else {
            return;
        };
        let mut members = BTreeMap::new();
        for unit in [AUDIOD_UNIT, WIREPLUMBER_UNIT, PIPEWIRE_UNIT] {
            let Some(state) = unit_states.get(unit) else {
                eprintln!(
                    "luwe-audio-supervisor: cannot seal admission member projection: {unit} state is missing"
                );
                return;
            };
            match self.confirm_admission_member(&group, unit, state) {
                Ok(instance) => {
                    members.insert(unit, instance);
                }
                Err(error) => {
                    eprintln!(
                        "luwe-audio-supervisor: cannot seal admission member projection: {error}"
                    );
                    return;
                }
            }
        }
        let (Some(audiod), Some(wireplumber), Some(pipewire)) = (
            members.remove(AUDIOD_UNIT),
            members.remove(WIREPLUMBER_UNIT),
            members.remove(PIPEWIRE_UNIT),
        ) else {
            return;
        };
        let projection = AdmissionMembersProjection {
            v: crate::admission_members::ADMISSION_MEMBERS_VERSION,
            boot: self.config.boot_id.clone(),
            group: group_id.to_string(),
            supervisor: self.config.supervisor_invocation.clone(),
            epoch: 0,
            audiod,
            wireplumber,
            pipewire,
        };
        match self.admission_members.publish(projection) {
            Ok(_) => {}
            Err(error) => {
                eprintln!(
                    "luwe-audio-supervisor: cannot publish admission member projection: {error}"
                );
            }
        }
    }

    fn now_ns(&self) -> u64 {
        self.kernel.monotonic_now_ns()
    }
}

fn peer_from(caller: &Caller) -> PeerCred {
    PeerCred {
        pid: caller.pid,
        uid: caller.uid,
        gid: 0,
    }
}

fn is_fixed_unit(unit: &str) -> bool {
    FIXED_UNITS.contains(&unit)
}

fn member_ready(member: &MemberRecord) -> bool {
    member.started
        && member.invocation.is_some()
        && member.main_pid > 0
        && member.main_start_time > 0
        && member
            .cgroup
            .as_deref()
            .map(|cgroup| is_fixed_unit_cgroup(cgroup, &member.unit))
            .unwrap_or(false)
}

fn parse_socket_inode(target: &str) -> Option<u64> {
    target
        .strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse::<u64>()
        .ok()
}

fn failed_activation(state: &UnitState, jobs: &[JobEntry]) -> bool {
    state.active_state == "failed"
        && state.sub_state == "failed"
        && state.result != "success"
        && state.main_pid == 0
        && state.exec_main_start_monotonic == 0
        && state.control_group.is_empty()
        && jobs.is_empty()
}
