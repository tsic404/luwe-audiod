use std::collections::BTreeMap;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

const SHOW_PROPERTIES: &str = "Id,InvocationID,ActiveState,SubState,MainPID,ControlGroup,Result,NRestarts,ExecMainStartTimestampMonotonic,ActiveEnterTimestampMonotonic";
const SYSTEMCTL_TIMEOUT: Duration = Duration::from_millis(300);
const JOURNAL_PROBE_TIMEOUT: Duration = Duration::from_millis(500);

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

pub trait SystemdManager: Send + Sync {
    fn show_unit(&self, unit: &str) -> Result<UnitState, String>;
    fn list_jobs(&self) -> Result<Vec<JobEntry>, String>;
    fn start_unit(&self, unit: &str) -> Result<(), String>;
    fn stop_unit(&self, unit: &str) -> Result<(), String>;
    fn kill_unit(&self, unit: &str, signal: &str) -> Result<(), String>;
    fn unit_was_started_this_boot(&self, unit: &str) -> Result<bool, String>;
    fn unit_has_journal_activity(&self, unit: &str) -> Result<bool, String>;
    fn last_invocation_id(&self, unit: &str) -> Option<String>;
}

#[derive(Debug, Clone)]
pub struct SystemctlManager {
    binary: String,
    runtime_dir: String,
}

impl SystemctlManager {
    pub fn production() -> Self {
        Self {
            binary: "systemctl".to_string(),
            runtime_dir: "/run/systemd/units".to_string(),
        }
    }

    pub fn for_test(binary: impl Into<String>, runtime_dir: impl Into<String>) -> Self {
        Self {
            binary: binary.into(),
            runtime_dir: runtime_dir.into(),
        }
    }

    fn run(&self, args: &[&str]) -> Result<String, String> {
        run_bounded(&self.binary, args, SYSTEMCTL_TIMEOUT)
    }
}

fn run_bounded(program: &str, args: &[&str], timeout: Duration) -> Result<String, String> {
    let mut child = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("cannot run {program}: {error}"))?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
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

    fn unit_was_started_this_boot(&self, unit: &str) -> Result<bool, String> {
        if self.last_invocation_id(unit).is_some() {
            return Ok(true);
        }
        let state = self.show_unit(unit)?;
        Ok(state.was_started_this_boot())
    }

    fn unit_has_journal_activity(&self, unit: &str) -> Result<bool, String> {
        let output = run_bounded(
            "journalctl",
            &[
                "--boot",
                "--lines=1",
                "--no-pager",
                "--quiet",
                "--output=cat",
                &format!("--unit={unit}"),
            ],
            JOURNAL_PROBE_TIMEOUT,
        )?;
        Ok(!output.trim().is_empty())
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
    })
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
}
