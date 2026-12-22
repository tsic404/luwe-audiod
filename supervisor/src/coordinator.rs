//! Serial coordinator for the LUWE system audio failure group.
//!
//! One instance owns the protected deployment record for the current boot. It
//! starts at most one candidate group per supervisor invocation, monitors the
//! fixed members, accepts `StopGroup`, and only admits a candidate after fresh
//! member/device/connection evidence for the previous generation is complete.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::config::{
    is_fixed_unit_cgroup, unit_cgroup_path, SupervisorConfig, AUDIOD_UNIT, FIXED_UNITS,
    GROUP_TARGET_UNIT, STOP_EVIDENCE_CAPTURE_BUDGET_MS,
};
use crate::forensics;
use crate::kernel::KernelView;
use crate::launch;
use crate::protocol::{
    accepted_response, blocked_response, parse_request, response_error, valid_opaque_id,
    verified_response, Request, ERR_AUTHORITY_UNAVAILABLE, ERR_CONFLICT, ERR_NOT_AUTHORIZED,
    ERR_STALE_GENERATION, ERR_UNAUTHENTICATED,
};
use crate::record::{
    ensure_private_dir, read_durable_last_launch_boot, write_durable_last_launch_boot,
    AdmissionRecord, ChannelRecord, DeviceRecord, DurableLaunchMarker, EvidenceRefs, GroupRecord,
    MemberRecord, RecordStore, RecoveryRecord, RequestAudit, StopRecord, SupervisorRecord,
};
use crate::systemd::{JobEntry, SystemdManager, UnitState};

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
    stop_deadline_ns: u64,
    quarantine_deadline_ns: u64,
    quarantine_window_ms: u64,
    stop_issued: bool,
    kill_issued: bool,
    substitution: bool,
    adopt_members: bool,
    closure_proven: bool,
    last_evidence_ns: Option<u64>,
    relaunch_after_stop: bool,
    shutdown: bool,
    recovery: bool,
}

#[derive(Debug, Clone)]
struct WatchdogJob {
    group: String,
    members: Vec<MemberRecord>,
    stop_deadline_ns: u64,
    quarantine_deadline_ns: u64,
    quarantine_window_ms: u64,
    recovery: bool,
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

    fn complete_kill(&self, generation: u64, extra: Vec<String>) {
        // An outstanding kill worker from a previous stop must not mutate
        // the state of a later stop or a cancelled job.
        if self.cancelled() || generation != self.kill_generation.load(Ordering::SeqCst) {
            return;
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

    fn closure_proven(&self) -> bool {
        self.deadline
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .closure_proven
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
                if now <= job.quarantine_deadline_ns {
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
                });
                entry_recovery.status = "quarantined".into();
                entry_recovery.stage = "watchdog_deadline".into();
                if !entry_recovery.reasons.iter().any(|item| item == reason) {
                    entry_recovery.reasons.push(reason.to_string());
                }
                entry_recovery.updated_at_ns = now;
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

    fn complete_kill(&self, extra: Vec<String>) {
        let generation = self.shared.kill_generation.load(Ordering::SeqCst);
        self.shared.complete_kill(generation, extra);
    }

    fn wait_kill_done(&self, timeout: Duration) -> bool {
        self.shared.wait_kill_done(timeout)
    }

    fn take_reasons(&self) -> Vec<String> {
        self.shared.take_reasons()
    }

    fn prove_closure(&self, now_ns: u64) -> bool {
        self.shared.prove_closure(
            now_ns,
            STOP_EVIDENCE_CAPTURE_BUDGET_MS.saturating_mul(1_000_000),
        )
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
        if now >= job.stop_deadline_ns && !shared.closure_proven() && shared.try_claim_kill() {
            // Run the per-member manager calls in their own worker so a slow
            // or blocked kill cannot keep this loop from persisting the
            // C-R5 quarantine deadline.
            let generation = shared.kill_generation.load(Ordering::SeqCst);
            let kill_shared = shared.clone();
            let kill_job = job.clone();
            thread::spawn(move || {
                let reasons = perform_watchdog_kill(&kill_job, &kill_shared);
                kill_shared.complete_kill(generation, reasons);
            });
        }
        // Re-sample after dispatch; the deadline check must not reuse a
        // timestamp sampled before the kill escalation was handed off.
        let now = shared.kernel.monotonic_now_ns();
        shared.expire_if_due(now);
        thread::sleep(Duration::from_millis(5));
    }
}

fn perform_watchdog_kill(job: &WatchdogJob, shared: &WatchdogShared) -> Vec<String> {
    kill_verified_members(
        shared.kernel.as_ref(),
        shared.systemd.as_ref(),
        &job.members,
    )
}

fn kill_verified_members(
    kernel: &dyn KernelView,
    systemd: &dyn SystemdManager,
    members: &[MemberRecord],
) -> Vec<String> {
    let mut reasons = Vec::new();
    for member in members {
        if !member.started {
            continue;
        }
        let Some(recorded) = member.invocation.as_deref() else {
            reasons.push(format!(
                "refusing SIGKILL for {}: recorded invocation is missing",
                member.unit
            ));
            continue;
        };
        let state = match systemd.show_unit(&member.unit) {
            Ok(state) => state,
            Err(error) => {
                reasons.push(format!(
                    "cannot verify {} before SIGKILL: {error}",
                    member.unit
                ));
                continue;
            }
        };
        if state.invocation_id.as_deref() != Some(recorded) {
            reasons.push(format!(
                "refusing SIGKILL for {}: current invocation {:?} does not match recorded {recorded}",
                member.unit, state.invocation_id
            ));
            continue;
        }
        if !state.control_group.is_empty()
            && member.cgroup.as_deref() != Some(state.control_group.as_str())
        {
            reasons.push(format!(
                "refusing SIGKILL for {}: cgroup {} does not match recorded {:?}",
                member.unit, state.control_group, member.cgroup
            ));
            continue;
        }
        let cgroup = member
            .cgroup
            .clone()
            .unwrap_or_else(|| unit_cgroup_path(&member.unit));
        let populated = kernel.cgroup_populated(&cgroup).ok().flatten().unwrap_or(1);
        if !state.is_terminated() || populated > 0 {
            if let Err(error) = systemd.kill_unit(&member.unit, "SIGKILL") {
                reasons.push(format!("SIGKILL for {} failed: {error}", member.unit));
            }
        }
    }
    reasons
}
#[derive(Debug, Clone)]
enum StopOrigin {
    Request {
        request_id: String,
        reason: String,
        caller_pid: u32,
        caller_uid: u32,
        caller_start_time: u64,
    },
    Synthetic {
        reason: String,
    },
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
            store: store.clone(),
            config: config.clone(),
            kernel: kernel.clone(),
            systemd: systemd.clone(),
            write_lock: write_lock.clone(),
        });
        let now = kernel.monotonic_now_ns();
        let loaded = store.load(&config.supervisor_invocation, now)?;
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
                return self.begin_stop_inner(
                    StopOrigin::Synthetic { reason },
                    true,
                    now,
                    Some(latest.group),
                );
            }
            // Reconcile a group left behind by a previous supervisor instance:
            // stop it first, collect fresh evidence, then only launch a new
            // generation if that evidence is complete.
            self.record.current_group = Some(latest.group.clone());
            self.begin_stop_inner(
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
        let mut active_count = 0usize;
        for unit in FIXED_UNITS {
            let state = match self.systemd.show_unit(unit) {
                Ok(state) => state,
                Err(_) => {
                    failed = true;
                    break;
                }
            };
            let member = group_snapshot
                .member(unit)
                .cloned()
                .unwrap_or_else(|| MemberRecord::new(unit));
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
                    failed = true;
                    break;
                }
                if member.started || state.main_pid > 0 {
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
                failed = true;
                break;
            }
            if state.is_active() {
                active_count += 1;
            } else if member.started && state.is_terminated() {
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
            let _ = self.begin_stop(
                StopOrigin::Synthetic {
                    reason: "graph_failed".into(),
                },
                false,
                now,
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
                let _ = self.begin_stop(
                    StopOrigin::Synthetic {
                        reason: "graph_failed".into(),
                    },
                    false,
                    now,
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
                    let channel = ChannelRecord {
                        kind: "listener".into(),
                        path: Some(path),
                        inode: socket.inode,
                        first_seen_ns: now,
                    };
                    if let Some(group) = self.record.group_mut(&group_id) {
                        if group.add_channel(channel) {
                            group.updated_at_ns = now;
                            changed = true;
                        }
                    }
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
            for cgroup in &group_cgroups {
                if let Ok(procs) = self.kernel.cgroup_procs(cgroup) {
                    group_pids.extend(procs);
                }
            }
            if let Ok(pids) = self.kernel.all_pids() {
                for pid in pids {
                    if let Some(cgroup) = self.kernel.process_cgroup(pid) {
                        if group_cgroups.contains(&cgroup) {
                            group_pids.insert(pid);
                        }
                    }
                }
            }
            for pid in group_pids {
                let Ok(fds) = self.kernel.process_fds(pid) else {
                    continue;
                };
                for fd in fds {
                    let Some(inode) = parse_socket_inode(&fd.target) else {
                        continue;
                    };
                    let Some(socket) = sockets.iter().find(|item| item.inode == Some(inode)) else {
                        continue;
                    };
                    let channel = ChannelRecord {
                        kind: "group_socket".into(),
                        path: socket.path.clone(),
                        inode: Some(inode),
                        first_seen_ns: now,
                    };
                    if let Some(group) = self.record.group_mut(&group_id) {
                        if group.add_channel(channel) {
                            group.updated_at_ns = now;
                            changed = true;
                        }
                    }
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
        self.begin_stop_inner(origin, relaunch_after_stop, now, None)
    }

    fn begin_stop_inner(
        &mut self,
        origin: StopOrigin,
        relaunch_after_stop: bool,
        now: u64,
        recovery_group: Option<String>,
    ) -> Result<(), String> {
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
        let adopt_members = !recovery && group.phase == "starting";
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
        let stop_deadline_ns = now.saturating_add(self.config.policy.stop_window_ms * 1_000_000);
        let quarantine_window_ms = self.config.policy.quarantine_deadline_window_ms();
        let quarantine_deadline_ns =
            now.saturating_add(quarantine_window_ms.saturating_mul(1_000_000));
        self.stop = Some(StopState {
            group: group_id.clone(),
            stop_deadline_ns,
            quarantine_deadline_ns,
            quarantine_window_ms,
            stop_issued: false,
            kill_issued: false,
            substitution: false,
            adopt_members,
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
            members,
            stop_deadline_ns,
            quarantine_deadline_ns,
            quarantine_window_ms,
            recovery,
        });
        Ok(())
    }

    fn fail_closed(&mut self, reason: String) {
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

    fn adopt_active_members_for_stop(&mut self, group_id: &str, now: u64) -> bool {
        let mut substitution = false;
        for unit in FIXED_UNITS {
            let state = match self.systemd.show_unit(unit) {
                Ok(state) => state,
                Err(_) => {
                    substitution = true;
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
                    substitution = true;
                }
                continue;
            }
            if !state.is_active() {
                continue;
            }
            let Some(invocation) = invocation else {
                substitution = true;
                continue;
            };
            if !is_fixed_unit_cgroup(&state.control_group, unit)
                || state.main_pid == 0
                || !self.process_matches_member_env(state.main_pid, group_id, &invocation)
            {
                substitution = true;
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
        substitution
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
        let Some(group) = self.record.group(&stop.group).cloned() else {
            self.lifecycle = Lifecycle::Stopped;
            return;
        };
        let mut now = self.now_ns();
        if self.quarantine_deadline_passed(&stop, now) {
            self.finish_quarantine(&stop, group);
            return;
        }
        if stop.adopt_members {
            if self.adopt_active_members_for_stop(&stop.group, now) {
                stop.substitution = true;
            }
            now = self.now_ns();
            if self.quarantine_deadline_passed(&stop, now) {
                self.finish_quarantine(&stop, group);
                return;
            }
            stop.adopt_members = false;
            if let Some(entry) = self.stop.as_mut() {
                entry.adopt_members = false;
                if stop.substitution {
                    entry.substitution = true;
                }
            }
            let members = self
                .record
                .group(&stop.group)
                .map(|entry| entry.members.clone())
                .unwrap_or_default();
            self.watchdog.update_members(&stop.group, members);
            let _ = self.save();
        }
        now = self.now_ns();
        if self.quarantine_deadline_passed(&stop, now) {
            self.finish_quarantine(&stop, group);
            return;
        }
        // One set of manager reads drives stop issuance, member verification
        // and the closure decision; the closure-only facts (ALSA, sockets,
        // descriptor holders and journal history for unstarted members) are
        // added on the deciding tick and reused for the evidence files.
        let mut base = match forensics::capture_stop_state(
            &self.config,
            self.kernel.as_ref(),
            self.systemd.as_ref(),
            Some(&group),
        ) {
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
        if !stop.stop_issued {
            for unit in FIXED_UNITS {
                let member = group
                    .member(unit)
                    .cloned()
                    .unwrap_or_else(|| MemberRecord::new(unit));
                match base.units.get(unit) {
                    Some(Ok(state)) => {
                        let active = !state.is_terminated()
                            || !state.control_group.is_empty()
                            || state.main_pid > 0;
                        if !member.started {
                            if active {
                                stop.substitution = true;
                                self.record_group_note(
                                    &stop.group,
                                    format!(
                                        "refusing to stop unrecorded active instance of {unit}"
                                    ),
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
                            if active {
                                let _ = self.systemd.stop_unit(unit);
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
                            format!("cannot verify {unit} before stopping: systemd state was not captured"),
                        );
                    }
                }
            }
            stop.stop_issued = true;
            now = self.now_ns();
            if self.quarantine_deadline_passed(&stop, now) {
                self.finish_quarantine_with_snapshot(&stop, group, base);
                return;
            }
            self.record_stop_stage(&stop, "stop_issued", now);
            if let Err(error) = self.save() {
                eprintln!("luwe-audio-supervisor: cannot persist stop stage: {error}");
            }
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
                stop.substitution = true;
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
        } else if now >= stop.stop_deadline_ns && !stop.kill_issued {
            let mut kill_issued_now = false;
            if self.watchdog.try_claim_kill() {
                let extra = kill_verified_members(
                    self.kernel.as_ref(),
                    self.systemd.as_ref(),
                    &group.members,
                );
                self.watchdog.complete_kill(extra);
                kill_issued_now = true;
            } else if self.watchdog.wait_kill_done(Duration::from_millis(1_000)) {
                kill_issued_now = true;
            }
            if kill_issued_now {
                stop.kill_issued = true;
                now = self.now_ns();
                if self.quarantine_deadline_passed(&stop, now) {
                    self.finish_quarantine_with_snapshot(&stop, group, base);
                    return;
                }
                self.record_stop_stage(&stop, "kill_issued", now);
                if let Err(error) = self.save() {
                    eprintln!("luwe-audio-supervisor: cannot persist kill stage: {error}");
                }
            }
        }

        now = self.now_ns();
        if expired || self.quarantine_deadline_passed(&stop, now) {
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
            self.watchdog.finish();
        }
        if let Err(error) = launch::remove_launch_env(&self.config) {
            reasons.push(format!("cannot seal the member start gate: {error}"));
            self.persist_quarantined(stop, &reasons, None);
            self.watchdog.finish();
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
            self.watchdog.finish();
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
        let Request::StopGroup {
            id,
            boot,
            group,
            reason,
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
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        self.record.updated_at_ns = self.now_ns();
        self.store.save(&self.record)
    }

    fn process_matches_member_env(&self, pid: u32, group: &str, invocation: &str) -> bool {
        let Some(env) = self.kernel.process_environ(pid) else {
            return false;
        };
        env.get("INVOCATION_ID").map(String::as_str) == Some(invocation)
            && env.get("LUWE_AUDIOD_SUPERVISOR_GROUP").map(String::as_str) == Some(group)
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
