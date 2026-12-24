use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Command, Stdio};
#[cfg(test)]
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::systemd_bus::{
    signal_number, KillExchange, KillExchangeOutcome, ManagerConnection, PeerIdentity,
};

const SHOW_PROPERTIES: &str = "Id,InvocationID,ActiveState,SubState,MainPID,ControlGroup,Result,NRestarts,ExecMainStartTimestampMonotonic,ActiveEnterTimestampMonotonic,ExecMainExitTimestampMonotonic";
const SYSTEMCTL_TIMEOUT: Duration = Duration::from_millis(300);
/// Stop closure probes stay inside the C-R5 500 ms accounting deadline.
pub const STOP_JOURNAL_PROBE_TIMEOUT: Duration = Duration::from_millis(500);
/// Cold-start admission is not a C-R5 stop window: the first journal query on
/// a cold boot scans the persisted journal and can take several seconds.
pub const COLD_START_JOURNAL_BATCH_TIMEOUT: Duration = Duration::from_millis(15_000);
pub const COLD_START_JOURNAL_PROBE_TIMEOUT: Duration = Duration::from_millis(5_000);
pub const COLD_START_JOURNAL_BUDGET: Duration = Duration::from_millis(20_000);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitState {
    pub unit: String,
    pub invocation_id: Option<String>,
    pub active_state: String,
    pub sub_state: String,
    pub main_pid: u32,
    pub control_group: String,
    pub result: String,
    pub n_restarts: u32,
    pub exec_main_start_monotonic: u64,
    pub active_enter_monotonic: u64,
    /// systemd reports monotonic timestamps in microseconds since boot.
    pub exec_main_exit_monotonic: u64,
}

impl UnitState {
    pub fn empty(unit: &str) -> Self {
        Self {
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

    pub fn is_active(&self) -> bool {
        self.active_state == "active"
    }

    pub fn is_terminated(&self) -> bool {
        matches!(self.active_state.as_str(), "inactive" | "failed")
            && matches!(self.sub_state.as_str(), "dead" | "failed")
            && self.main_pid == 0
    }

    pub fn is_never_started(&self) -> bool {
        self.active_state == "inactive"
            && self.sub_state == "dead"
            && self.invocation_id.is_none()
            && self.control_group.is_empty()
            && self.main_pid == 0
            && self.n_restarts == 0
            && self.result == "success"
            && self.exec_main_start_monotonic == 0
            && self.active_enter_monotonic == 0
    }

    pub fn was_started_this_boot(&self) -> bool {
        self.invocation_id.is_some()
            || self.active_enter_monotonic > 0
            || self.exec_main_start_monotonic > 0
            || self.active_state != "inactive"
            || self.result != "success"
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobEntry {
    pub job: u64,
    pub unit: String,
    pub kind: String,
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SystemdCall {
    Start(String),
    Stop(String),
    Kill { unit: String, signal: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KillOutcome {
    Pending,
    Committed,
    Expired,
    Unconfirmed,
    NotIssued,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillSubmission {
    pub outcome: KillOutcome,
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

impl Default for KillSubmission {
    fn default() -> Self {
        Self {
            outcome: KillOutcome::NotIssued,
            reason: None,
            send_stage: "not_started".into(),
            write_started_at_ns: None,
            write_completed_at_ns: None,
            bytes_written: 0,
            reply_observed_at_ns: None,
            validation_completed_at_ns: None,
        }
    }
}

impl KillSubmission {
    pub fn committed(send_stage: impl Into<String>, completed_at_ns: u64) -> Self {
        Self {
            outcome: KillOutcome::Committed,
            reason: None,
            send_stage: send_stage.into(),
            write_started_at_ns: Some(completed_at_ns),
            write_completed_at_ns: Some(completed_at_ns),
            bytes_written: 0,
            reply_observed_at_ns: Some(completed_at_ns),
            validation_completed_at_ns: Some(completed_at_ns),
        }
    }

    pub fn expired(reason: impl Into<String>) -> Self {
        Self {
            outcome: KillOutcome::Expired,
            reason: Some(reason.into()),
            ..Self::default()
        }
    }

    pub fn unconfirmed(reason: impl Into<String>) -> Self {
        Self {
            outcome: KillOutcome::Unconfirmed,
            reason: Some(reason.into()),
            ..Self::default()
        }
    }

    pub fn not_issued(reason: impl Into<String>) -> Self {
        Self {
            outcome: KillOutcome::NotIssued,
            reason: Some(reason.into()),
            ..Self::default()
        }
    }
}

impl From<KillExchange> for KillSubmission {
    fn from(exchange: KillExchange) -> Self {
        Self {
            outcome: match exchange.outcome {
                KillExchangeOutcome::Committed => KillOutcome::Committed,
                KillExchangeOutcome::Expired => KillOutcome::Expired,
                KillExchangeOutcome::Unconfirmed => KillOutcome::Unconfirmed,
                KillExchangeOutcome::NotIssued => KillOutcome::NotIssued,
            },
            reason: exchange.reason,
            send_stage: exchange.send_stage.to_string(),
            write_started_at_ns: exchange.write_started_at_ns,
            write_completed_at_ns: exchange.write_completed_at_ns,
            bytes_written: exchange.bytes_written,
            reply_observed_at_ns: exchange.reply_observed_at_ns,
            validation_completed_at_ns: exchange.validation_completed_at_ns,
        }
    }
}

pub trait SystemdManager: Send + Sync {
    fn show_unit(&self, unit: &str) -> Result<UnitState, String>;
    fn show_units(&self, units: &[String]) -> BTreeMap<String, Result<UnitState, String>> {
        units
            .iter()
            .map(|unit| (unit.clone(), self.show_unit(unit)))
            .collect()
    }
    fn list_jobs(&self) -> Result<Vec<JobEntry>, String>;
    fn start_unit(&self, unit: &str) -> Result<(), String>;
    fn stop_unit(&self, unit: &str) -> Result<(), String>;
    fn stop_units(&self, units: &[String]) -> Vec<(String, Result<(), String>)> {
        units
            .iter()
            .map(|unit| (unit.clone(), self.stop_unit(unit)))
            .collect()
    }
    fn kill_unit(&self, unit: &str, signal: &str) -> Result<(), String>;
    /// Submit a signal during the verified absolute kill window. The four
    /// outcomes are exclusive: `Committed` requires a complete in-window frame
    /// write and an in-window valid success reply from the authenticated
    /// manager; `Expired` requires a verified deadline and zero written bytes;
    /// `Unconfirmed` covers any attempt that may have sent bytes without an
    /// in-window confirmation; `NotIssued` covers an unverified target or
    /// deadline before any byte was written.
    fn kill_unit_within(
        &self,
        unit: &str,
        signal: &str,
        deadline_ns: Option<u64>,
        now_ns: &dyn Fn() -> u64,
    ) -> KillSubmission {
        let Some(deadline_ns) = deadline_ns else {
            return KillSubmission::not_issued("verified kill deadline is unavailable");
        };
        if now_ns() >= deadline_ns {
            return KillSubmission::expired(
                "verified deadline expired before the first KillUnit byte was written",
            );
        }
        match self.kill_unit(unit, signal) {
            Ok(()) => KillSubmission::committed("manager_call", now_ns()),
            Err(error) => KillSubmission::unconfirmed(error),
        }
    }
    fn unit_was_started_this_boot(&self, unit: &str) -> Result<bool, String>;
    fn unit_has_journal_activity(&self, unit: &str) -> Result<bool, String>;
    /// Cold-start fast path: answers whether any of `units` has journal
    /// activity in this boot without repeating the journal scan per unit.
    /// `Ok(None)` falls back to per-unit probes.
    fn journal_activity_any(
        &self,
        units: &[String],
        timeout: Duration,
    ) -> Result<Option<bool>, String> {
        let _ = (units, timeout);
        Ok(None)
    }
    fn unit_has_journal_activity_within(
        &self,
        unit: &str,
        timeout: Duration,
    ) -> Result<bool, String> {
        let _ = timeout;
        self.unit_has_journal_activity(unit)
    }
    fn last_invocation_id(&self, unit: &str) -> Option<String>;
}

#[derive(Debug, Clone)]
pub struct SystemctlManager {
    binary: String,
    journalctl: String,
    runtime_dir: String,
    systemd_socket: PathBuf,
    peer_identity: PeerIdentity,
    #[cfg(test)]
    before_kill_send: Option<BeforeKillSend>,
}

#[cfg(test)]
#[derive(Clone)]
struct BeforeKillSend(Arc<dyn Fn(Duration) + Send + Sync>);

#[cfg(test)]
impl std::fmt::Debug for BeforeKillSend {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("BeforeKillSend")
    }
}

impl SystemctlManager {
    pub fn production() -> Self {
        Self {
            binary: "systemctl".to_string(),
            journalctl: "journalctl".to_string(),
            runtime_dir: "/run/systemd/units".to_string(),
            systemd_socket: PathBuf::from("/run/systemd/private"),
            peer_identity: PeerIdentity::systemd_manager(),
            #[cfg(test)]
            before_kill_send: None,
        }
    }

    pub fn for_test(binary: impl Into<String>, runtime_dir: impl Into<String>) -> Self {
        Self::for_test_with_journalctl(binary, "journalctl", runtime_dir)
    }

    pub fn for_test_with_journalctl(
        binary: impl Into<String>,
        journalctl: impl Into<String>,
        runtime_dir: impl Into<String>,
    ) -> Self {
        Self {
            binary: binary.into(),
            journalctl: journalctl.into(),
            runtime_dir: runtime_dir.into(),
            systemd_socket: PathBuf::from("/run/systemd/private"),
            peer_identity: PeerIdentity::systemd_manager(),
            #[cfg(test)]
            before_kill_send: None,
        }
    }

    fn run(&self, args: &[&str]) -> Result<String, String> {
        run_bounded(&self.binary, args, SYSTEMCTL_TIMEOUT)
    }

    #[cfg(test)]
    fn with_kill_channel(
        mut self,
        systemd_socket: impl Into<PathBuf>,
        peer_identity: PeerIdentity,
        before_kill_send: impl Fn(Duration) + Send + Sync + 'static,
    ) -> Self {
        self.systemd_socket = systemd_socket.into();
        self.peer_identity = peer_identity;
        self.before_kill_send = Some(BeforeKillSend(Arc::new(before_kill_send)));
        self
    }

    fn before_kill_send(&self, remaining: Duration) {
        #[cfg(test)]
        if let Some(hook) = &self.before_kill_send {
            (hook.0)(remaining);
        }
        #[cfg(not(test))]
        let _ = remaining;
    }
}

fn run_bounded(program: &str, args: &[&str], timeout: Duration) -> Result<String, String> {
    if timeout.is_zero() {
        return Err(format!("{program} {args:?} timed out after {timeout:?}"));
    }
    let deadline = Instant::now() + timeout;
    let mut child = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("cannot run {program}: {error}"))?;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                if Instant::now() >= deadline {
                    let _ = child.wait();
                    return Err(format!("{program} {args:?} timed out after {timeout:?}"));
                }
                break;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("{program} {args:?} timed out after {timeout:?}"));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{program} wait failed: {error}"));
            }
        }
    }
    let output = child
        .wait_with_output()
        .map_err(|error| format!("cannot collect {program} output: {error}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("{program} {:?} failed: {}", args, stderr.trim()));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

impl SystemdManager for SystemctlManager {
    fn show_unit(&self, unit: &str) -> Result<UnitState, String> {
        let output = self.run(&[
            "show",
            &format!("--property={SHOW_PROPERTIES}"),
            "--no-pager",
            "--",
            unit,
        ])?;
        parse_unit_show(unit, &output)
    }

    fn show_units(&self, units: &[String]) -> BTreeMap<String, Result<UnitState, String>> {
        if units.is_empty() {
            return BTreeMap::new();
        }
        let property = format!("--property={SHOW_PROPERTIES}");
        let mut args: Vec<&str> = vec!["show", &property, "--no-pager", "--"];
        args.extend(units.iter().map(String::as_str));
        match self.run(&args) {
            Ok(output) => parse_unit_shows(units, &output),
            Err(error) => units
                .iter()
                .map(|unit| (unit.clone(), Err(error.clone())))
                .collect(),
        }
    }

    fn list_jobs(&self) -> Result<Vec<JobEntry>, String> {
        let output = self.run(&["list-jobs", "--no-legend", "--no-pager"])?;
        parse_jobs(&output)
    }

    fn start_unit(&self, unit: &str) -> Result<(), String> {
        self.run(&["--no-block", "start", "--", unit]).map(|_| ())
    }

    fn stop_unit(&self, unit: &str) -> Result<(), String> {
        self.run(&["--no-block", "stop", "--", unit]).map(|_| ())
    }

    fn stop_units(&self, units: &[String]) -> Vec<(String, Result<(), String>)> {
        if units.is_empty() {
            return Vec::new();
        }
        let mut args: Vec<&str> = vec!["--no-block", "stop", "--"];
        args.extend(units.iter().map(String::as_str));
        match self.run(&args) {
            Ok(_) => units.iter().map(|unit| (unit.clone(), Ok(()))).collect(),
            Err(error) => units
                .iter()
                .map(|unit| (unit.clone(), Err(error.clone())))
                .collect(),
        }
    }

    fn kill_unit(&self, unit: &str, signal: &str) -> Result<(), String> {
        self.run(&[
            "--no-block",
            "kill",
            "--kill-whom=all",
            &format!("--signal={signal}"),
            "--",
            unit,
        ])
        .map(|_| ())
    }

    fn kill_unit_within(
        &self,
        unit: &str,
        signal: &str,
        deadline_ns: Option<u64>,
        now_ns: &dyn Fn() -> u64,
    ) -> KillSubmission {
        let Some(deadline_ns) = deadline_ns else {
            return KillSubmission::not_issued("verified kill deadline is unavailable");
        };
        if now_ns() >= deadline_ns {
            return KillSubmission::expired(
                "verified deadline expired before the first KillUnit byte was written",
            );
        }
        let signal = match signal_number(signal) {
            Ok(signal) => signal,
            Err(error) => return KillSubmission::not_issued(error),
        };
        let mut connection = match ManagerConnection::connect(
            &self.systemd_socket,
            SYSTEMCTL_TIMEOUT,
            &self.peer_identity,
        ) {
            Ok(connection) => connection,
            Err(error) => {
                return KillSubmission::not_issued(format!(
                    "cannot open systemd manager channel for {unit}: {error}"
                ))
            }
        };
        let prepared = connection.prepare_kill_unit(unit, signal);
        if now_ns() >= deadline_ns {
            return KillSubmission::expired(
                "verified deadline expired before the first KillUnit byte was written",
            );
        }
        let remaining_ns = deadline_ns.saturating_sub(now_ns());
        self.before_kill_send(Duration::from_nanos(remaining_ns));
        match connection.submit_prepared_kill(&prepared, deadline_ns, now_ns) {
            Ok(exchange) => KillSubmission::from(exchange),
            Err(error) => KillSubmission::not_issued(format!(
                "cannot prepare the non-blocking KillUnit channel for {unit}: {error}"
            )),
        }
    }

    fn unit_was_started_this_boot(&self, unit: &str) -> Result<bool, String> {
        if self.last_invocation_id(unit).is_some() {
            return Ok(true);
        }
        let state = self.show_unit(unit)?;
        Ok(state.was_started_this_boot())
    }

    fn unit_has_journal_activity(&self, unit: &str) -> Result<bool, String> {
        self.unit_has_journal_activity_within(unit, STOP_JOURNAL_PROBE_TIMEOUT)
    }

    fn journal_activity_any(
        &self,
        units: &[String],
        timeout: Duration,
    ) -> Result<Option<bool>, String> {
        if units.is_empty() {
            return Ok(Some(false));
        }
        let mut args: Vec<String> = vec![
            "--boot".into(),
            "--lines=1".into(),
            "--no-pager".into(),
            "--quiet".into(),
            "--output=json".into(),
        ];
        for unit in units {
            args.push(format!("--unit={unit}"));
        }
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let output = run_bounded(&self.journalctl, &arg_refs, timeout)?;
        Ok(Some(journal_output_has_entry(&output)?))
    }

    fn unit_has_journal_activity_within(
        &self,
        unit: &str,
        timeout: Duration,
    ) -> Result<bool, String> {
        let output = run_bounded(
            &self.journalctl,
            &[
                "--boot",
                "--lines=1",
                "--no-pager",
                "--quiet",
                "--output=json",
                &format!("--unit={unit}"),
            ],
            timeout,
        )?;
        journal_output_has_entry(&output)
    }

    fn last_invocation_id(&self, unit: &str) -> Option<String> {
        let link = std::path::Path::new(&self.runtime_dir).join(format!("invocation:{unit}"));
        let target = std::fs::read_link(link).ok()?;
        let value = target.to_str()?.to_ascii_lowercase();
        if crate::protocol::valid_opaque_id(&value) {
            Some(value)
        } else {
            None
        }
    }
}

fn journal_output_has_entry(raw: &str) -> Result<bool, String> {
    let mut found = false;
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let value: serde_json::Value = serde_json::from_str(line)
            .map_err(|error| format!("journalctl json output was malformed: {error}"))?;
        let object = value
            .as_object()
            .ok_or_else(|| "journalctl json output was not an entry object".to_string())?;
        if !object.contains_key("__REALTIME_TIMESTAMP") {
            return Err("journalctl json entry is missing __REALTIME_TIMESTAMP".to_string());
        }
        found = true;
    }
    Ok(found)
}

pub fn parse_unit_show(unit: &str, raw: &str) -> Result<UnitState, String> {
    let mut fields = BTreeMap::new();
    for line in raw.lines() {
        if let Some((key, value)) = line.split_once('=') {
            fields.insert(key.trim().to_string(), value.trim().to_string());
        }
    }
    let invocation = fields
        .get("InvocationID")
        .filter(|value| !value.is_empty())
        .cloned();
    if let Some(invocation) = &invocation {
        if !crate::protocol::valid_opaque_id(invocation) {
            return Err(format!(
                "unit {unit} reported invalid InvocationID {invocation:?}"
            ));
        }
    }
    let parse_u32 = |key: &str| -> Result<u32, String> {
        let value = fields.get(key).map(String::as_str).unwrap_or("0");
        value
            .parse::<u32>()
            .map_err(|_| format!("unit {unit} reported invalid {key} {value:?}"))
    };
    let parse_u64 = |key: &str| -> Result<u64, String> {
        let value = fields.get(key).map(String::as_str).unwrap_or("0");
        value
            .parse::<u64>()
            .map_err(|_| format!("unit {unit} reported invalid {key} {value:?}"))
    };
    let active_state = fields
        .get("ActiveState")
        .cloned()
        .ok_or_else(|| format!("unit {unit} response is missing ActiveState"))?;
    let sub_state = fields
        .get("SubState")
        .cloned()
        .ok_or_else(|| format!("unit {unit} response is missing SubState"))?;
    Ok(UnitState {
        unit: fields
            .get("Id")
            .cloned()
            .unwrap_or_else(|| unit.to_string()),
        invocation_id: invocation,
        active_state,
        sub_state,
        main_pid: parse_u32("MainPID")?,
        control_group: fields.get("ControlGroup").cloned().unwrap_or_default(),
        result: fields.get("Result").cloned().unwrap_or_default(),
        n_restarts: parse_u32("NRestarts")?,
        exec_main_start_monotonic: parse_u64("ExecMainStartTimestampMonotonic")?,
        active_enter_monotonic: parse_u64("ActiveEnterTimestampMonotonic")?,
        exec_main_exit_monotonic: parse_u64("ExecMainExitTimestampMonotonic")?,
    })
}

pub fn parse_unit_shows(
    units: &[String],
    raw: &str,
) -> BTreeMap<String, Result<UnitState, String>> {
    let mut parsed = BTreeMap::new();
    for block in raw.split("\n\n") {
        let block = block.trim_matches('\n');
        if block.trim().is_empty() {
            continue;
        }
        let Some(id) = block
            .lines()
            .find_map(|line| line.strip_prefix("Id="))
            .map(str::trim)
            .filter(|value| !value.is_empty())
        else {
            continue;
        };
        parsed.insert(id.to_string(), parse_unit_show(id, block));
    }
    let mut out = BTreeMap::new();
    for unit in units {
        let value = parsed
            .remove(unit)
            .unwrap_or_else(|| Err(format!("systemd show output did not include {unit}")));
        out.insert(unit.clone(), value);
    }
    out
}

pub fn parse_jobs(raw: &str) -> Result<Vec<JobEntry>, String> {
    let mut jobs = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("No jobs") {
            continue;
        }
        let fields: Vec<&str> = trimmed.split_whitespace().collect();
        if fields.len() < 4 {
            return Err(format!("malformed systemd job line {trimmed:?}"));
        }
        let job = fields[0]
            .parse::<u64>()
            .map_err(|_| format!("malformed systemd job id in {trimmed:?}"))?;
        jobs.push(JobEntry {
            job,
            unit: fields[1].to_string(),
            kind: fields[2].to_string(),
            state: fields[3].to_string(),
        });
    }
    Ok(jobs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_active_unit_show_output() {
        let raw = "Id=luwe-audiod.service\n\
ActiveState=active\n\
SubState=running\n\
ActiveEnterTimestampMonotonic=120457880\n\
InvocationID=41a8632d93e249cb8585893dfb1079f0\n\
MainPID=610\n\
ExecMainStartTimestampMonotonic=120169600\n\
ControlGroup=/luwe.slice/luwe-audio.slice/luwe-audiod.service\n\
Result=success\n\
NRestarts=0\n";
        let state = parse_unit_show("luwe-audiod.service", raw).expect("unit state");
        assert!(state.is_active());
        assert!(!state.is_terminated());
        assert!(!state.is_never_started());
        assert_eq!(state.main_pid, 610);
        assert_eq!(
            state.control_group,
            "/luwe.slice/luwe-audio.slice/luwe-audiod.service"
        );
        assert_eq!(
            state.invocation_id.as_deref(),
            Some("41a8632d93e249cb8585893dfb1079f0")
        );
    }

    #[test]
    fn parses_stopped_and_never_started_unit_states() {
        let stopped = "Id=luwe-audiod.service\nActiveState=inactive\nSubState=dead\nInvocationID=\nMainPID=0\nControlGroup=\nResult=success\nNRestarts=0\nExecMainStartTimestampMonotonic=0\nActiveEnterTimestampMonotonic=0\n";
        let state = parse_unit_show("luwe-audiod.service", stopped).unwrap();
        assert!(state.is_terminated());
        assert!(state.is_never_started());
        let failed = stopped.replace("Result=success", "Result=exit-code");
        let state = parse_unit_show("luwe-audiod.service", &failed).unwrap();
        assert!(!state.is_never_started());
    }

    #[test]
    fn rejects_invalid_invocation_id() {
        let raw =
            "Id=luwe-audiod.service\nActiveState=active\nSubState=running\nInvocationID=not-hex\n";
        assert!(parse_unit_show("luwe-audiod.service", raw).is_err());
    }

    #[test]
    fn parses_job_list() {
        let raw = "123 luwe-audiod.service start running\n456 luwe-audiod.service stop waiting\n";
        let jobs = parse_jobs(raw).unwrap();
        assert_eq!(jobs.len(), 2);
        assert_eq!(jobs[0].job, 123);
        assert_eq!(jobs[0].kind, "start");
        assert_eq!(jobs[1].state, "waiting");
        assert!(parse_jobs("No jobs running.\n").unwrap().is_empty());
    }

    #[test]
    fn parses_batched_unit_show_output_by_id() {
        let units = vec![
            "luwe-audiod.service".to_string(),
            "luwe-audio-pipewire.service".to_string(),
        ];
        let raw = "Id=luwe-audiod.service\nActiveState=active\nSubState=running\nMainPID=610\nControlGroup=/luwe.slice/luwe-audio.slice/luwe-audiod.service\nResult=success\nInvocationID=41a8632d93e249cb8585893dfb1079f0\n\nId=luwe-audio-pipewire.service\nActiveState=inactive\nSubState=dead\nMainPID=0\nControlGroup=\nResult=success\nInvocationID=\n";
        let parsed = parse_unit_shows(&units, raw);
        let audiod = parsed
            .get("luwe-audiod.service")
            .unwrap()
            .as_ref()
            .expect("audiod state");
        assert_eq!(audiod.main_pid, 610);
        let pipewire = parsed
            .get("luwe-audio-pipewire.service")
            .unwrap()
            .as_ref()
            .expect("pipewire state");
        assert!(pipewire.is_never_started());

        let missing = parse_unit_shows(&["missing.service".to_string()], raw);
        let error = missing
            .get("missing.service")
            .unwrap()
            .as_ref()
            .expect_err("missing unit must be reported");
        assert!(error.contains("did not include missing.service"), "{error}");
    }

    #[test]
    fn bounded_command_kills_hung_manager_and_reports_timeout() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "luwe-audio-supervisor-systemd-timeout-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("hung-systemctl");
        std::fs::write(&script, "#!/bin/sh\nsleep 5\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let manager = SystemctlManager::for_test(script.to_string_lossy(), dir.to_string_lossy());
        let started = Instant::now();
        let error = manager
            .show_unit("luwe-audiod.service")
            .expect_err("hung manager must time out");
        assert!(error.contains("timed out"), "{error}");
        assert!(started.elapsed() < Duration::from_secs(2));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cold_start_journal_budget_survives_a_cold_cache_past_the_stop_timeout() {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(STOP_JOURNAL_PROBE_TIMEOUT, Duration::from_millis(500));
        assert_eq!(
            COLD_START_JOURNAL_PROBE_TIMEOUT,
            Duration::from_millis(5_000)
        );
        assert_eq!(
            COLD_START_JOURNAL_BATCH_TIMEOUT,
            Duration::from_millis(15_000)
        );
        assert!(COLD_START_JOURNAL_BUDGET >= COLD_START_JOURNAL_PROBE_TIMEOUT);

        let dir = std::env::temp_dir().join(format!(
            "luwe-audio-supervisor-journal-cold-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("cold-journalctl");
        std::fs::write(&script, "#!/bin/sh\nsleep 0.55\nexit 0\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let manager = SystemctlManager::for_test_with_journalctl(
            "systemctl",
            script.to_string_lossy(),
            dir.to_string_lossy(),
        );

        let probe = manager.unit_has_journal_activity_within(
            "luwe-audio-pipewire.service",
            COLD_START_JOURNAL_PROBE_TIMEOUT,
        );
        assert!(probe.is_ok(), "{probe:?}");

        let stop_error = manager
            .unit_has_journal_activity_within(
                "luwe-audio-pipewire.service",
                STOP_JOURNAL_PROBE_TIMEOUT,
            )
            .expect_err("the stop-path probe must stay inside the C-R5 500 ms budget");
        assert!(stop_error.contains("timed out after 500ms"), "{stop_error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn batches_all_journal_units_into_one_cold_start_scan() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "luwe-audio-supervisor-journal-batch-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("journal.log");
        let script = dir.join("journalctl");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\necho \"$*\" >> \"{}\"\ncase \" $* \" in\n  *\" --output=cat \"*) exit 0 ;;\n  *\" --output=json \"*) printf '{{\"__REALTIME_TIMESTAMP\":\"1798106531000000\",\"_HOSTNAME\":\"audio-d\"}}\\n' ;;\n  *) exit 1 ;;\nesac\n",
                log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let manager = SystemctlManager::for_test_with_journalctl(
            "systemctl",
            script.to_string_lossy(),
            dir.to_string_lossy(),
        );
        let units = vec!["a.service".to_string(), "b.service".to_string()];
        let result = manager
            .journal_activity_any(&units, COLD_START_JOURNAL_BATCH_TIMEOUT)
            .expect("batched probe");
        assert_eq!(
            result,
            Some(true),
            "the merged tail entry has no MESSAGE, but its timestamp proves history"
        );
        let calls = std::fs::read_to_string(&log).unwrap();
        assert_eq!(calls.lines().count(), 1, "{calls}");
        assert!(
            calls.contains("--unit=a.service --unit=b.service"),
            "{calls}"
        );
        assert!(calls.contains("--output=json"), "{calls}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn journal_probes_judge_entries_not_message_text() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "luwe-audio-supervisor-journal-entry-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("journalctl");
        std::fs::write(
            &script,
            "#!/bin/sh\nprintf '{\"__REALTIME_TIMESTAMP\":\"1798106531000000\"}\\n'\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let manager = SystemctlManager::for_test_with_journalctl(
            "systemctl",
            script.to_string_lossy(),
            dir.to_string_lossy(),
        );
        assert!(manager
            .unit_has_journal_activity_within(
                "luwe-audio-pipewire.service",
                COLD_START_JOURNAL_PROBE_TIMEOUT,
            )
            .expect("single-unit probe"));

        std::fs::write(&script, "#!/bin/sh\nexit 0\n").unwrap();
        assert!(!manager
            .unit_has_journal_activity_within(
                "luwe-audio-pipewire.service",
                COLD_START_JOURNAL_PROBE_TIMEOUT,
            )
            .expect("empty journal output"));

        std::fs::write(&script, "#!/bin/sh\nprintf 'not json\\n'\n").unwrap();
        let error = manager
            .unit_has_journal_activity_within(
                "luwe-audio-pipewire.service",
                COLD_START_JOURNAL_PROBE_TIMEOUT,
            )
            .expect_err("malformed journal output must fail closed");
        assert!(error.contains("malformed"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn batches_show_and_stop_calls_into_one_manager_invocation() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "luwe-audio-supervisor-systemd-batch-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("calls.log");
        let script = dir.join("systemctl");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\necho \"$*\" >> \"{}\"\ncase \"$1\" in\n  show)\n    printf 'Id=a.service\\nActiveState=inactive\\nSubState=dead\\n\\nId=b.service\\nActiveState=inactive\\nSubState=dead\\n'\n    ;;\nesac\nexit 0\n",
                log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let manager = SystemctlManager::for_test(script.to_string_lossy(), dir.to_string_lossy());
        let units = vec!["a.service".to_string(), "b.service".to_string()];

        let shown = manager.show_units(&units);
        assert!(shown.values().all(|value| value.is_ok()));
        let stopped = manager.stop_units(&units);
        assert!(stopped.iter().all(|(_, result)| result.is_ok()));

        let calls = std::fs::read_to_string(&log).unwrap();
        let lines: Vec<&str> = calls.lines().collect();
        assert_eq!(lines.len(), 2, "{calls}");
        assert!(
            lines[0].contains("show") && lines[0].ends_with("a.service b.service"),
            "{calls}"
        );
        assert!(
            lines[1].contains("--no-block stop") && lines[1].ends_with("a.service b.service"),
            "{calls}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Condvar, Mutex};
    use std::thread;

    use crate::fixtures::ManualClock;

    #[derive(Debug, Clone)]
    struct ReceivedKill {
        received_at_ns: u64,
        unit: String,
        whom: String,
        signal: i32,
    }

    struct SendGate {
        state: Mutex<(bool, bool)>,
        wake: Condvar,
    }

    impl SendGate {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                state: Mutex::new((false, false)),
                wake: Condvar::new(),
            })
        }

        fn block(&self) {
            let mut state = self.state.lock().unwrap();
            *state = (true, false);
        }

        fn enter_and_wait(&self) {
            let mut state = self.state.lock().unwrap();
            if !state.0 {
                return;
            }
            state.1 = true;
            self.wake.notify_all();
            while state.0 {
                state = self.wake.wait(state).unwrap();
            }
        }

        fn wait_entered(&self, timeout: Duration) {
            let deadline = Instant::now() + timeout;
            let mut state = self.state.lock().unwrap();
            while !state.1 {
                let remaining = deadline.saturating_duration_since(Instant::now());
                assert!(
                    !remaining.is_zero(),
                    "kill adapter did not reach the send gate"
                );
                let (guard, _) = self.wake.wait_timeout(state, remaining).unwrap();
                state = guard;
            }
        }

        fn unblock(&self) {
            let mut state = self.state.lock().unwrap();
            state.0 = false;
            self.wake.notify_all();
        }
    }

    #[derive(Clone, Copy)]
    enum ReplyMode {
        Valid,
        MalformedSignature,
        WrongSender,
        MissingSender,
        WrongSerial,
    }

    struct FakeManagerSocket {
        path: PathBuf,
        received: Arc<Mutex<Vec<ReceivedKill>>>,
        closed: mpsc::Receiver<()>,
        stop: Arc<AtomicBool>,
    }

    impl FakeManagerSocket {
        fn start(label: &str, clock: Arc<ManualClock>) -> Self {
            Self::start_with_mode(label, clock, ReplyMode::Valid)
        }

        fn start_with_mode(label: &str, clock: Arc<ManualClock>, mode: ReplyMode) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "luwe-audio-supervisor-manager-{}-{label}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("private");
            let listener = UnixListener::bind(&path).unwrap();
            listener.set_nonblocking(true).unwrap();
            let received = Arc::new(Mutex::new(Vec::new()));
            let (closed_tx, closed_rx) = mpsc::channel();
            let stop = Arc::new(AtomicBool::new(false));
            {
                let received = received.clone();
                let stop = stop.clone();
                thread::spawn(move || {
                    while !stop.load(Ordering::SeqCst) {
                        match listener.accept() {
                            Ok((stream, _)) => {
                                let _ = stream.set_nonblocking(false);
                                handle_manager_connection(stream, &clock, &received, mode);
                                let _ = closed_tx.send(());
                            }
                            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(2));
                            }
                            Err(_) => break,
                        }
                    }
                });
            }
            Self {
                path,
                received,
                closed: closed_rx,
                stop,
            }
        }

        fn path(&self) -> PathBuf {
            self.path.clone()
        }

        fn wait_closed(&self, timeout: Duration) {
            self.closed
                .recv_timeout(timeout)
                .expect("manager connection did not close");
        }

        fn received(&self) -> Vec<ReceivedKill> {
            self.received.lock().unwrap().clone()
        }
    }

    impl Drop for FakeManagerSocket {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(dir) = self.path.parent() {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }

    fn handle_manager_connection(
        mut stream: std::os::unix::net::UnixStream,
        clock: &ManualClock,
        received: &Mutex<Vec<ReceivedKill>>,
        mode: ReplyMode,
    ) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
        let mut nul = [0u8; 1];
        if stream.read_exact(&mut nul).is_err() || nul[0] != 0 {
            return;
        }
        if read_until_newline(&mut stream).is_none() {
            return;
        }
        if stream
            .write_all(b"OK 00000000000000000000000000000000\r\n")
            .is_err()
        {
            return;
        }
        if read_until_newline(&mut stream).is_none() {
            return;
        }
        loop {
            let Some(message) = read_test_message(&mut stream) else {
                return;
            };
            let Some(kill) = parse_test_kill(&message, clock.now_ns()) else {
                continue;
            };
            received.lock().unwrap().push(kill);
            let request_serial =
                u32::from_le_bytes([message[8], message[9], message[10], message[11]]);
            if stream.write_all(&test_reply(mode, request_serial)).is_err() {
                return;
            }
        }
    }

    fn read_until_newline(stream: &mut std::os::unix::net::UnixStream) -> Option<String> {
        let mut bytes = Vec::new();
        let mut byte = [0u8; 1];
        while bytes.len() < 256 {
            stream.read_exact(&mut byte).ok()?;
            bytes.push(byte[0]);
            if byte[0] == b'\n' {
                return String::from_utf8(bytes).ok();
            }
        }
        None
    }

    fn read_test_message(stream: &mut std::os::unix::net::UnixStream) -> Option<Vec<u8>> {
        let mut header = [0u8; 16];
        if stream.read_exact(&mut header).is_err() {
            return None;
        }
        let body_len = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
        let fields_len =
            u32::from_le_bytes([header[12], header[13], header[14], header[15]]) as usize;
        let body_start = (16 + fields_len + 7) & !7;
        let mut message = vec![0u8; body_start + body_len];
        message[..16].copy_from_slice(&header);
        stream.read_exact(&mut message[16..]).ok()?;
        Some(message)
    }

    fn parse_test_kill(message: &[u8], received_at_ns: u64) -> Option<ReceivedKill> {
        let body_start = (16
            + u32::from_le_bytes([message[12], message[13], message[14], message[15]]) as usize
            + 7)
            & !7;
        let mut cursor = body_start;
        let unit = read_test_string(message, &mut cursor)?;
        let whom = read_test_string(message, &mut cursor)?;
        while cursor % 4 != 0 {
            cursor += 1;
        }
        let signal = i32::from_le_bytes(message.get(cursor..cursor + 4)?.try_into().ok()?);
        if unit.is_empty() {
            return None;
        }
        Some(ReceivedKill {
            received_at_ns,
            unit,
            whom,
            signal,
        })
    }

    fn read_test_string(message: &[u8], cursor: &mut usize) -> Option<String> {
        while *cursor % 4 != 0 {
            *cursor += 1;
        }
        let len = u32::from_le_bytes(message.get(*cursor..*cursor + 4)?.try_into().ok()?) as usize;
        *cursor += 4;
        let value = message.get(*cursor..*cursor + len)?;
        *cursor += len + 1;
        String::from_utf8(value.to_vec()).ok()
    }

    fn align_test_field(fields: &mut Vec<u8>, alignment: usize) {
        while (16 + fields.len()) % alignment != 0 {
            fields.push(0);
        }
    }

    fn push_test_string_field(fields: &mut Vec<u8>, code: u8, value: &str) {
        align_test_field(fields, 8);
        fields.extend([code, 1, b's', 0]);
        align_test_field(fields, 4);
        fields.extend((value.len() as u32).to_le_bytes());
        fields.extend(value.as_bytes());
        fields.push(0);
    }

    fn push_test_u32_field(fields: &mut Vec<u8>, code: u8, value: u32) {
        align_test_field(fields, 8);
        fields.extend([code, 1, b'u', 0]);
        align_test_field(fields, 4);
        fields.extend(value.to_le_bytes());
    }

    fn push_test_signature_field(fields: &mut Vec<u8>, signature: &str) {
        align_test_field(fields, 8);
        fields.extend([8, 1, b'g', 0, signature.len() as u8]);
        fields.extend(signature.as_bytes());
        fields.push(0);
    }

    fn test_method_return(
        reply_serial: u32,
        sender: Option<&str>,
        signature: Option<&str>,
        body: &[u8],
    ) -> Vec<u8> {
        let mut fields = Vec::new();
        push_test_u32_field(&mut fields, 5, reply_serial);
        if let Some(sender) = sender {
            push_test_string_field(&mut fields, 7, sender);
        }
        if let Some(signature) = signature {
            push_test_signature_field(&mut fields, signature);
        }
        let body_start = (16 + fields.len() + 7) & !7;
        let mut message = Vec::with_capacity(body_start + body.len());
        message.extend(b"l\x02\x00\x01");
        message.extend((body.len() as u32).to_le_bytes());
        message.extend(1u32.to_le_bytes());
        message.extend((fields.len() as u32).to_le_bytes());
        message.extend(fields);
        while message.len() < body_start {
            message.push(0);
        }
        message.extend(body);
        message
    }

    fn test_reply(mode: ReplyMode, request_serial: u32) -> Vec<u8> {
        match mode {
            ReplyMode::Valid => test_method_return(
                request_serial,
                Some("org.freedesktop.systemd1"),
                Some(""),
                &[],
            ),
            ReplyMode::MalformedSignature => test_method_return(
                request_serial,
                Some("org.freedesktop.systemd1"),
                Some("s"),
                b"\x04\x00\x00\x00oops\0",
            ),
            ReplyMode::WrongSender => {
                test_method_return(request_serial, Some("org.example.other"), Some(""), &[])
            }
            ReplyMode::MissingSender => test_method_return(request_serial, None, Some(""), &[]),
            ReplyMode::WrongSerial => test_method_return(
                request_serial.wrapping_add(1),
                Some("org.freedesktop.systemd1"),
                Some(""),
                &[],
            ),
        }
    }

    #[test]
    fn kill_unit_within_rejects_submission_that_expires_after_the_post_check_stall() {
        let clock = Arc::new(ManualClock::new(1_000_000_000));
        let server = FakeManagerSocket::start("kill-expired", clock.clone());
        let gate = SendGate::new();
        gate.block();
        let observed_remaining = Arc::new(Mutex::new(None));
        let recorded_remaining = observed_remaining.clone();
        let deadline_ns = clock.now_ns() + 100_000_000;
        let manager = SystemctlManager::for_test("true", "/unused").with_kill_channel(
            server.path(),
            PeerIdentity::current_process(),
            {
                let gate = gate.clone();
                move |remaining| {
                    *recorded_remaining.lock().unwrap() = Some(remaining);
                    gate.enter_and_wait();
                }
            },
        );
        let worker_clock = clock.clone();
        let (done_tx, done_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            let result = manager.kill_unit_within(
                "luwe-audiod.service",
                "SIGKILL",
                Some(deadline_ns),
                &|| worker_clock.now_ns(),
            );
            let _ = done_tx.send(());
            result
        });
        gate.wait_entered(Duration::from_secs(2));
        assert_eq!(
            *observed_remaining.lock().unwrap(),
            Some(Duration::from_millis(100)),
            "the gate must be reached after the post-connect deadline check passed and the write timeout was armed"
        );
        clock.set(deadline_ns + 1_000_000);
        gate.unblock();
        let result = worker.join().unwrap();
        done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("explicit worker-finished signal");
        server.wait_closed(Duration::from_secs(2));
        let received = server.received();
        assert!(
            received.is_empty(),
            "a kill whose send boundary passed the original deadline must not emit KillUnit: {received:?}"
        );
        assert_eq!(result.outcome, KillOutcome::Expired);
        assert_eq!(result.bytes_written, 0);
    }

    #[test]
    fn kill_unit_within_sends_kill_unit_before_the_deadline() {
        let clock = Arc::new(ManualClock::new(1_000_000_000));
        let server = FakeManagerSocket::start("kill-in-window", clock.clone());
        let gate = SendGate::new();
        gate.block();
        let deadline_ns = clock.now_ns() + 100_000_000;
        let manager = SystemctlManager::for_test("true", "/unused").with_kill_channel(
            server.path(),
            PeerIdentity::current_process(),
            {
                let gate = gate.clone();
                move |_| gate.enter_and_wait()
            },
        );
        let worker_clock = clock.clone();
        let worker = thread::spawn(move || {
            manager.kill_unit_within("luwe-audiod.service", "SIGKILL", Some(deadline_ns), &|| {
                worker_clock.now_ns()
            })
        });
        gate.wait_entered(Duration::from_secs(2));
        gate.unblock();
        assert_eq!(worker.join().unwrap().outcome, KillOutcome::Committed);
        server.wait_closed(Duration::from_secs(2));
        let received = server.received();
        assert_eq!(received.len(), 1, "{received:?}");
        assert_eq!(received[0].unit, "luwe-audiod.service");
        assert_eq!(received[0].whom, "all");
        assert_eq!(received[0].signal, 9);
        assert!(
            received[0].received_at_ns < deadline_ns,
            "an in-window kill must reach the manager before the original deadline: {:?}",
            received[0]
        );
    }

    #[test]
    fn kill_unit_within_sends_inside_a_tight_window_after_the_post_check_stall() {
        let clock = Arc::new(ManualClock::new(1_000_000_000));
        let server = FakeManagerSocket::start("kill-near-deadline", clock.clone());
        let gate = SendGate::new();
        gate.block();
        let observed_remaining = Arc::new(Mutex::new(None));
        let recorded_remaining = observed_remaining.clone();
        let deadline_ns = clock.now_ns() + 100_000_000;
        let manager = SystemctlManager::for_test("true", "/unused").with_kill_channel(
            server.path(),
            PeerIdentity::current_process(),
            {
                let gate = gate.clone();
                move |remaining| {
                    *recorded_remaining.lock().unwrap() = Some(remaining);
                    gate.enter_and_wait();
                }
            },
        );
        let worker_clock = clock.clone();
        let worker = thread::spawn(move || {
            manager.kill_unit_within("luwe-audiod.service", "SIGKILL", Some(deadline_ns), &|| {
                worker_clock.now_ns()
            })
        });
        gate.wait_entered(Duration::from_secs(2));
        assert_eq!(
            *observed_remaining.lock().unwrap(),
            Some(Duration::from_millis(100))
        );
        clock.set(deadline_ns - 5_000_000);
        gate.unblock();
        assert_eq!(worker.join().unwrap().outcome, KillOutcome::Committed);
        server.wait_closed(Duration::from_secs(2));
        let received = server.received();
        assert_eq!(received.len(), 1, "{received:?}");
        assert_eq!(received[0].received_at_ns, deadline_ns - 5_000_000);
        assert!(received[0].received_at_ns < deadline_ns);
    }

    #[test]
    fn kill_unit_within_rejects_peer_that_is_not_the_systemd_manager() {
        let clock = Arc::new(ManualClock::new(1_000_000_000));
        let server = FakeManagerSocket::start("kill-untrusted-peer", clock.clone());
        let deadline_ns = clock.now_ns() + 100_000_000;
        let manager = SystemctlManager::for_test("true", "/unused").with_kill_channel(
            server.path(),
            PeerIdentity::systemd_manager(),
            |_| {},
        );
        let result =
            manager.kill_unit_within("luwe-audiod.service", "SIGKILL", Some(deadline_ns), &|| {
                clock.now_ns()
            });
        assert_eq!(result.outcome, KillOutcome::NotIssued);
        let error = result.reason.unwrap_or_default();
        assert!(error.contains("peer"), "{error}");
        server.wait_closed(Duration::from_secs(2));
        assert!(
            server.received().is_empty(),
            "untrusted peer must receive no KillUnit"
        );
    }

    #[test]
    fn kill_unit_within_rejects_peer_with_the_wrong_process_name() {
        let clock = Arc::new(ManualClock::new(1_000_000_000));
        let server = FakeManagerSocket::start("kill-wrong-peer-comm", clock.clone());
        let deadline_ns = clock.now_ns() + 100_000_000;
        let expected = PeerIdentity {
            uid: unsafe { libc::geteuid() },
            pid: std::process::id() as i32,
            comm: "systemd".to_string(),
        };
        let manager = SystemctlManager::for_test("true", "/unused").with_kill_channel(
            server.path(),
            expected,
            |_| {},
        );
        let result =
            manager.kill_unit_within("luwe-audiod.service", "SIGKILL", Some(deadline_ns), &|| {
                clock.now_ns()
            });
        assert_eq!(result.outcome, KillOutcome::NotIssued);
        let error = result.reason.unwrap_or_default();
        assert!(error.contains("comm"), "{error}");
        server.wait_closed(Duration::from_secs(2));
        assert!(server.received().is_empty());
    }

    #[test]
    fn kill_unit_within_rejects_malformed_method_return_replies() {
        let cases = [
            (ReplyMode::MalformedSignature, "return signature"),
            (ReplyMode::WrongSender, "sender"),
            (ReplyMode::MissingSender, "sender"),
            (ReplyMode::WrongSerial, "reply serial"),
        ];
        for (index, (mode, expected)) in cases.into_iter().enumerate() {
            let clock = Arc::new(ManualClock::new(1_000_000_000));
            let server = FakeManagerSocket::start_with_mode(
                &format!("kill-malformed-{index}"),
                clock.clone(),
                mode,
            );
            let deadline_ns = clock.now_ns() + 100_000_000;
            let manager = SystemctlManager::for_test("true", "/unused").with_kill_channel(
                server.path(),
                PeerIdentity::current_process(),
                |_| {},
            );
            let result = manager.kill_unit_within(
                "luwe-audiod.service",
                "SIGKILL",
                Some(deadline_ns),
                &|| clock.now_ns(),
            );
            match result.outcome {
                KillOutcome::Committed => {
                    panic!("a malformed success reply must not be reported as Committed")
                }
                KillOutcome::Expired => {
                    panic!("a sent request with a malformed reply is unconfirmed, not Expired")
                }
                KillOutcome::NotIssued => {
                    panic!("case {index}: kill was issued but reported NotIssued")
                }
                KillOutcome::Unconfirmed => {
                    let error = result.reason.unwrap_or_default();
                    assert!(error.contains(expected), "case {index}: {error}");
                }
                KillOutcome::Pending => {
                    panic!("case {index}: a completed exchange must not report Pending")
                }
            }
            server.wait_closed(Duration::from_secs(2));
            assert_eq!(server.received().len(), 1);
        }
    }

    #[test]
    fn kill_unit_without_a_verified_deadline_is_not_issued() {
        let clock = ManualClock::new(1_000_000_000);
        let manager = SystemctlManager::for_test("true", "/unused");
        let result =
            manager.kill_unit_within("luwe-audiod.service", "SIGKILL", None, &|| clock.now_ns());
        assert_eq!(result.outcome, KillOutcome::NotIssued);
        assert_eq!(result.bytes_written, 0);
        assert!(result
            .reason
            .unwrap_or_default()
            .contains("deadline is unavailable"));
    }
}
