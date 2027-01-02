use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::ids::OpaqueId;

const SYSTEMCTL_TIMEOUT_MS: u64 = 500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitInstance {
    pub invocation_id: Option<OpaqueId>,
    pub main_pid: u32,
    pub is_active: bool,
}

impl UnitInstance {
    pub fn active_generation(&self) -> Option<OpaqueId> {
        if self.is_active {
            self.invocation_id
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceError(pub String);

impl std::fmt::Display for InstanceError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "system manager instance lookup failed: {}",
            self.0
        )
    }
}

impl std::error::Error for InstanceError {}

pub trait SystemManager: Send + Sync {
    fn unit_instance(&self, unit: &str) -> Result<UnitInstance, InstanceError>;
}

pub struct SystemdManager {
    timeout: Duration,
}

impl SystemdManager {
    pub fn new() -> Self {
        Self {
            timeout: Duration::from_millis(SYSTEMCTL_TIMEOUT_MS),
        }
    }
}

impl Default for SystemdManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemManager for SystemdManager {
    fn unit_instance(&self, unit: &str) -> Result<UnitInstance, InstanceError> {
        let mut child = Command::new("systemctl")
            .args([
                "show",
                "-p",
                "InvocationID",
                "-p",
                "MainPID",
                "-p",
                "ActiveState",
                "--",
                unit,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| InstanceError(format!("cannot start systemctl: {err}")))?;
        let deadline = Instant::now() + self.timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(InstanceError(format!(
                            "systemctl show for {unit} timed out"
                        )));
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(InstanceError(format!("systemctl wait failed: {err}")));
                }
            }
        };
        let mut output = String::new();
        if let Some(mut stdout) = child.stdout.take() {
            use std::io::Read;
            stdout
                .read_to_string(&mut output)
                .map_err(|err| InstanceError(format!("systemctl output unreadable: {err}")))?;
        }
        if !status.success() {
            return Err(InstanceError(format!(
                "systemctl show for {unit} exited with {status}"
            )));
        }
        parse_show_output(&output)
    }
}

pub fn parse_show_output(output: &str) -> Result<UnitInstance, InstanceError> {
    let mut invocation = None;
    let mut main_pid = None;
    let mut active_state = None;
    for line in output.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key {
            "InvocationID" => invocation = Some(value.trim()),
            "MainPID" => main_pid = Some(value.trim()),
            "ActiveState" => active_state = Some(value.trim()),
            _ => {}
        }
    }
    let main_pid = main_pid
        .ok_or_else(|| InstanceError("systemctl output is missing MainPID".into()))?
        .parse::<u32>()
        .map_err(|_| InstanceError("MainPID is not an integer".into()))?;
    let active_state = active_state
        .ok_or_else(|| InstanceError("systemctl output is missing ActiveState".into()))?;
    let invocation = match invocation {
        Some(text) if !text.is_empty() => Some(
            OpaqueId::parse(text)
                .map_err(|_| InstanceError("InvocationID is not 32 lowercase hex".into()))?,
        ),
        _ => None,
    };
    Ok(UnitInstance {
        invocation_id: invocation,
        main_pid,
        is_active: active_state == "active",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_active_unit_instance_with_invocation_and_main_pid() {
        let output =
            "InvocationID=00112233445566778899aabbccddeeff\nMainPID=4242\nActiveState=active\n";
        let instance = parse_show_output(output).expect("parse");
        assert!(instance.is_active);
        assert_eq!(instance.main_pid, 4242);
        assert_eq!(
            instance.active_generation().expect("generation").to_hex(),
            "00112233445566778899aabbccddeeff"
        );
    }

    #[test]
    fn inactive_unit_has_no_active_generation() {
        let output = "InvocationID=\nMainPID=0\nActiveState=inactive\n";
        let instance = parse_show_output(output).expect("parse");
        assert!(!instance.is_active);
        assert_eq!(instance.active_generation(), None);
        assert_eq!(instance.main_pid, 0);
    }

    #[test]
    fn rejects_empty_or_malformed_invocation_and_missing_fields() {
        assert!(parse_show_output("InvocationID=zz\nMainPID=1\nActiveState=active\n").is_err());
        assert!(parse_show_output(
            "InvocationID=00112233445566778899aabbccddeeff\nActiveState=active\n"
        )
        .is_err());
        assert!(parse_show_output("MainPID=1\n").is_err());
    }
}
