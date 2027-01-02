use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::Duration;

/// Kernel-bound identity of one live process instance. A pidfd stays bound to
/// the original process even if its numeric PID is later reused.
pub struct ProcessBinding {
    pid: u32,
    pidfd: OwnedFd,
}

pub fn bind_process(pid: u32) -> io::Result<ProcessBinding> {
    if pid == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "process id must be positive",
        ));
    }
    let raw_fd =
        unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0 as libc::c_uint) };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let pidfd = unsafe { OwnedFd::from_raw_fd(raw_fd as RawFd) };
    Ok(ProcessBinding { pid, pidfd })
}

/// Read the parent PID from `/proc/<pid>/stat` for a direct child of a trusted
/// service unit. The process must still be alive and bound separately.
pub fn process_parent_pid(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after_comm = stat.rfind(')')?;
    let rest = stat.get(after_comm + 2..)?;
    rest.split_whitespace().nth(1)?.parse::<u32>().ok()
}

impl ProcessBinding {
    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn raw_fd(&self) -> RawFd {
        self.pidfd.as_raw_fd()
    }

    pub fn is_alive(&self) -> bool {
        self.is_alive_after(Duration::ZERO)
    }

    /// Exit state and descriptor teardown can become visible to a concurrent
    /// poll in separate steps; give the kernel a brief grace period before
    /// classifying a peer socket close as an intentional peer close.
    pub fn is_alive_after(&self, grace: Duration) -> bool {
        let timeout_ms = grace.as_millis().min(i32::MAX as u128) as i32;
        let mut poll_entry = libc::pollfd {
            fd: self.raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let result = unsafe { libc::poll(&mut poll_entry, 1, timeout_ms) };
        result == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    #[test]
    fn binding_reports_child_alive_then_dead_after_exit() {
        let mut child = Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep");
        let binding = bind_process(child.id()).expect("bind child");
        assert_eq!(binding.pid(), child.id());
        assert!(binding.is_alive());
        child.kill().expect("kill child");
        child.wait().expect("wait child");
        assert!(!binding.is_alive(), "exited process must not look alive");
    }

    #[test]
    fn binding_rejects_zero_and_nonexistent_pid() {
        assert!(bind_process(0).is_err());
        assert!(bind_process(u32::MAX).is_err());
    }

    #[test]
    fn process_parent_pid_reports_the_direct_parent() {
        let mut child = Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep");
        assert_eq!(process_parent_pid(child.id()), Some(std::process::id()));
        child.kill().expect("kill child");
        child.wait().expect("wait child");
        assert_eq!(process_parent_pid(child.id()), None);
    }
}
