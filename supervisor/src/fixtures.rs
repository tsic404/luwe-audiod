//! Deterministic observation fixtures for unit tests and the T-level
//! supervision rounds. The fake manager, kernel view and clock are independent
//! of the coordinator: tests must drive them explicitly, so a coordinator
//! cannot mark a group admitted or stopped without the matching observations.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::kernel::{AlsaSubstream, FdEntry, KernelView, UnixSocket};
use crate::systemd::{JobEntry, SystemdCall, SystemdManager, UnitState};

pub struct ManualClock {
    now_ns: AtomicU64,
}

impl ManualClock {
    pub fn new(now_ns: u64) -> Self {
        Self {
            now_ns: AtomicU64::new(now_ns),
        }
    }

    pub fn now_ns(&self) -> u64 {
        self.now_ns.load(Ordering::SeqCst)
    }

    pub fn set(&self, now_ns: u64) {
        self.now_ns.store(now_ns, Ordering::SeqCst);
    }

    pub fn advance_ms(&self, milliseconds: u64) {
        let delta = milliseconds.saturating_mul(1_000_000);
        self.now_ns.fetch_add(delta, Ordering::SeqCst);
    }

    pub fn advance_ns(&self, nanoseconds: u64) {
        self.now_ns.fetch_add(nanoseconds, Ordering::SeqCst);
    }
}

#[derive(Debug, Clone)]
pub struct FakeProcess {
    pub start_time: u64,
    pub comm: String,
    pub env: BTreeMap<String, String>,
    pub cgroup: String,
    pub fds: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct FakeCgroup {
    pub populated: u64,
    pub procs: Vec<u32>,
    pub id: u64,
}

pub struct FakeKernel {
    pub boot_id: String,
    pub processes: BTreeMap<u32, FakeProcess>,
    pub cgroups: BTreeMap<String, FakeCgroup>,
    pub alsa: Vec<AlsaSubstream>,
    pub unix_sockets: Vec<UnixSocket>,
    pub unreadable_fd_pids: BTreeSet<u32>,
    pub next_cgroup_id: u64,
}

#[derive(Clone)]
pub struct FakeKernelView {
    inner: Arc<Mutex<FakeKernel>>,
    clock: Arc<ManualClock>,
}

impl FakeKernelView {
    pub fn new(boot_id: impl Into<String>, clock: Arc<ManualClock>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(FakeKernel {
                boot_id: boot_id.into(),
                processes: BTreeMap::new(),
                cgroups: BTreeMap::new(),
                alsa: Vec::new(),
                unix_sockets: Vec::new(),
                unreadable_fd_pids: BTreeSet::new(),
                next_cgroup_id: 1,
            })),
            clock,
        }
    }

    pub fn state(&self) -> MutexGuard<'_, FakeKernel> {
        self.inner.lock().expect("fake kernel lock")
    }

    pub fn add_process(
        &self,
        pid: u32,
        start_time: u64,
        comm: &str,
        env: BTreeMap<String, String>,
        cgroup: &str,
    ) {
        self.state().processes.insert(
            pid,
            FakeProcess {
                start_time,
                comm: comm.to_string(),
                env,
                cgroup: cgroup.to_string(),
                fds: Vec::new(),
            },
        );
    }

    pub fn set_process_fds(&self, pid: u32, fds: Vec<String>) {
        if let Some(process) = self.state().processes.get_mut(&pid) {
            process.fds = fds;
        }
    }

    pub fn remove_process(&self, pid: u32) {
        self.state().processes.remove(&pid);
    }

    pub fn set_cgroup(&self, path: &str, populated: u64, procs: Vec<u32>) {
        let mut state = self.state();
        let id = state
            .cgroups
            .get(path)
            .map(|entry| entry.id)
            .unwrap_or_else(|| {
                let id = state.next_cgroup_id;
                state.next_cgroup_id = state.next_cgroup_id.wrapping_add(1).max(1);
                id
            });
        state.cgroups.insert(
            path.to_string(),
            FakeCgroup {
                populated,
                procs,
                id,
            },
        );
    }

    pub fn remove_cgroup(&self, path: &str) {
        self.state().cgroups.remove(path);
    }

    pub fn set_alsa(&self, substreams: Vec<AlsaSubstream>) {
        self.state().alsa = substreams;
    }

    pub fn set_unix_sockets(&self, sockets: Vec<UnixSocket>) {
        self.state().unix_sockets = sockets;
    }
}

impl KernelView for FakeKernelView {
    fn boot_id(&self) -> Result<String, String> {
        Ok(self.state().boot_id.clone())
    }

    fn monotonic_now_ns(&self) -> u64 {
        self.clock.now_ns()
    }

    fn process_start_time(&self, pid: u32) -> Option<u64> {
        self.state()
            .processes
            .get(&pid)
            .map(|entry| entry.start_time)
    }

    fn process_comm(&self, pid: u32) -> Option<String> {
        self.state()
            .processes
            .get(&pid)
            .map(|entry| entry.comm.clone())
    }

    fn process_environ(&self, pid: u32) -> Option<BTreeMap<String, String>> {
        self.state()
            .processes
            .get(&pid)
            .map(|entry| entry.env.clone())
    }

    fn process_cgroup(&self, pid: u32) -> Option<String> {
        self.state()
            .processes
            .get(&pid)
            .map(|entry| entry.cgroup.clone())
    }

    fn all_pids(&self) -> Result<Vec<u32>, String> {
        Ok(self.state().processes.keys().copied().collect())
    }

    fn cgroup_populated(&self, cgroup: &str) -> Result<Option<u64>, String> {
        Ok(self
            .state()
            .cgroups
            .get(cgroup)
            .map(|entry| entry.populated))
    }

    fn cgroup_procs(&self, cgroup: &str) -> Result<Vec<u32>, String> {
        Ok(self
            .state()
            .cgroups
            .get(cgroup)
            .map(|entry| entry.procs.clone())
            .unwrap_or_default())
    }

    fn cgroup_id(&self, cgroup: &str) -> Result<Option<u64>, String> {
        Ok(self.state().cgroups.get(cgroup).map(|entry| entry.id))
    }

    fn alsa_substreams(&self) -> Result<Vec<AlsaSubstream>, String> {
        Ok(self.state().alsa.clone())
    }

    fn process_fds(&self, pid: u32) -> Result<Vec<FdEntry>, String> {
        let state = self.state();
        if state.unreadable_fd_pids.contains(&pid) {
            return Err(format!("cannot read /proc/{pid}/fd: permission denied"));
        }
        Ok(state
            .processes
            .get(&pid)
            .map(|entry| {
                entry
                    .fds
                    .iter()
                    .map(|target| FdEntry {
                        target: target.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default())
    }

    fn unix_sockets(&self) -> Result<Vec<UnixSocket>, String> {
        Ok(self.state().unix_sockets.clone())
    }
}

#[derive(Default)]
pub struct FakeSystemdState {
    pub units: BTreeMap<String, UnitState>,
    pub jobs: Vec<JobEntry>,
    pub started_this_boot: BTreeSet<String>,
    pub journal_activity: BTreeSet<String>,
    pub journal_errors: BTreeSet<String>,
    pub last_invocations: BTreeMap<String, String>,
    pub calls: Vec<SystemdCall>,
}

#[derive(Clone, Default)]
pub struct FakeSystemd {
    inner: Arc<Mutex<FakeSystemdState>>,
}

impl FakeSystemd {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn state(&self) -> MutexGuard<'_, FakeSystemdState> {
        self.inner.lock().expect("fake systemd lock")
    }

    pub fn set_unit(&self, state: UnitState) {
        self.state().units.insert(state.unit.clone(), state);
    }

    pub fn activate(&self, unit: &str, invocation: &str, main_pid: u32, cgroup: &str) {
        let mut state = self.state();
        state.started_this_boot.insert(unit.to_string());
        state
            .last_invocations
            .insert(unit.to_string(), invocation.to_string());
        state.units.insert(
            unit.to_string(),
            active_unit(unit, invocation, main_pid, cgroup),
        );
    }

    pub fn deactivate(&self, unit: &str) {
        let mut state = self.state();
        let invocation = state
            .units
            .get(unit)
            .and_then(|previous| previous.invocation_id.clone());
        if let Some(invocation) = invocation {
            state.started_this_boot.insert(unit.to_string());
            state.last_invocations.insert(unit.to_string(), invocation);
        }
        state.units.insert(unit.to_string(), inactive_unit(unit));
    }

    pub fn fail_activation(&self, unit: &str, result: &str) {
        let mut state = self.state();
        state.started_this_boot.insert(unit.to_string());
        let mut unit_state = inactive_unit(unit);
        unit_state.active_state = "failed".into();
        unit_state.sub_state = "failed".into();
        unit_state.result = result.to_string();
        state.units.insert(unit.to_string(), unit_state);
    }

    pub fn set_jobs(&self, jobs: Vec<JobEntry>) {
        self.state().jobs = jobs;
    }

    pub fn clear_jobs(&self) {
        self.state().jobs.clear();
    }

    pub fn mark_journal_activity(&self, unit: &str) {
        self.state().journal_activity.insert(unit.to_string());
    }

    pub fn fail_journal_probe(&self, unit: &str) {
        self.state().journal_errors.insert(unit.to_string());
    }

    pub fn take_calls(&self) -> Vec<SystemdCall> {
        std::mem::take(&mut self.state().calls)
    }

    pub fn calls(&self) -> Vec<SystemdCall> {
        self.state().calls.clone()
    }
}

impl SystemdManager for FakeSystemd {
    fn show_unit(&self, unit: &str) -> Result<UnitState, String> {
        Ok(self
            .state()
            .units
            .get(unit)
            .cloned()
            .unwrap_or_else(|| inactive_unit(unit)))
    }

    fn list_jobs(&self) -> Result<Vec<JobEntry>, String> {
        Ok(self.state().jobs.clone())
    }

    fn start_unit(&self, unit: &str) -> Result<(), String> {
        self.state()
            .calls
            .push(SystemdCall::Start(unit.to_string()));
        Ok(())
    }

    fn stop_unit(&self, unit: &str) -> Result<(), String> {
        self.state().calls.push(SystemdCall::Stop(unit.to_string()));
        Ok(())
    }

    fn kill_unit(&self, unit: &str, signal: &str) -> Result<(), String> {
        self.state().calls.push(SystemdCall::Kill {
            unit: unit.to_string(),
            signal: signal.to_string(),
        });
        Ok(())
    }

    fn unit_was_started_this_boot(&self, unit: &str) -> Result<bool, String> {
        let state = self.state();
        if state.started_this_boot.contains(unit) {
            return Ok(true);
        }
        Ok(state
            .units
            .get(unit)
            .map(UnitState::was_started_this_boot)
            .unwrap_or(false))
    }

    fn unit_has_journal_activity(&self, unit: &str) -> Result<bool, String> {
        let state = self.state();
        if state.journal_errors.contains(unit) {
            return Err(format!("journal probe unavailable for {unit}"));
        }
        Ok(state.journal_activity.contains(unit))
    }

    fn last_invocation_id(&self, unit: &str) -> Option<String> {
        let state = self.state();
        state.last_invocations.get(unit).cloned().or_else(|| {
            state
                .units
                .get(unit)
                .and_then(|unit_state| unit_state.invocation_id.clone())
        })
    }
}

pub fn active_unit(unit: &str, invocation: &str, main_pid: u32, cgroup: &str) -> UnitState {
    UnitState {
        unit: unit.to_string(),
        invocation_id: Some(invocation.to_string()),
        active_state: "active".into(),
        sub_state: "running".into(),
        main_pid,
        control_group: cgroup.to_string(),
        result: "success".into(),
        n_restarts: 0,
        exec_main_start_monotonic: 1_000,
        active_enter_monotonic: 1_100,
        exec_main_exit_monotonic: 0,
    }
}

pub fn inactive_unit(unit: &str) -> UnitState {
    UnitState {
        unit: unit.to_string(),
        invocation_id: None,
        active_state: "inactive".into(),
        sub_state: "dead".into(),
        main_pid: 0,
        control_group: String::new(),
        result: "success".into(),
        n_restarts: 0,
        exec_main_start_monotonic: 0,
        active_enter_monotonic: 0,
        exec_main_exit_monotonic: 0,
    }
}

pub fn closed_substream(card: u32, pcm: u32, sub: u32, direction: &str) -> AlsaSubstream {
    let marker = if direction == "playback" { 'p' } else { 'c' };
    AlsaSubstream {
        card,
        pcm,
        sub,
        direction: direction.to_string(),
        node: format!("/dev/snd/pcmC{card}D{pcm}{marker}"),
        state: "CLOSED".into(),
        owner_pid: None,
        delay: Some(0),
        avail: Some(0),
        status_path: format!("/proc/asound/card{card}/pcm{pcm}{marker}/sub{sub}/status"),
    }
}

pub fn open_substream(
    card: u32,
    pcm: u32,
    sub: u32,
    direction: &str,
    owner_pid: u32,
) -> AlsaSubstream {
    let mut substream = closed_substream(card, pcm, sub, direction);
    substream.state = "RUNNING".into();
    substream.owner_pid = Some(owner_pid);
    substream
}

pub fn listener_socket(inode: u64, path: &str) -> UnixSocket {
    UnixSocket {
        inode: Some(inode),
        flags: 0x1_0000,
        socket_type: "0005".into(),
        state: "01".into(),
        path: Some(path.to_string()),
    }
}

pub fn client_socket(inode: u64, path: &str) -> UnixSocket {
    UnixSocket {
        inode: Some(inode),
        flags: 0,
        socket_type: "0005".into(),
        state: "03".into(),
        path: Some(path.to_string()),
    }
}

pub fn anonymous_socket(inode: u64) -> UnixSocket {
    UnixSocket {
        inode: Some(inode),
        flags: 0,
        socket_type: "0005".into(),
        state: "03".into(),
        path: None,
    }
}

pub fn job(unit: &str, kind: &str, state: &str) -> JobEntry {
    JobEntry {
        job: 7,
        unit: unit.to_string(),
        kind: kind.to_string(),
        state: state.to_string(),
    }
}
