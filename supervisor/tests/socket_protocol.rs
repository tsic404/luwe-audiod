mod common;

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use common::*;
use luwe_audio_supervisor::config::AUDIOD_UNIT;
use luwe_audio_supervisor::kernel::read_process_start_time;
use luwe_audio_supervisor::protocol::{ERR_INVALID_ARGUMENT, ERR_STALE_GENERATION};
use luwe_audio_supervisor::runtime::Runtime;
use luwe_audio_supervisor::server::SocketServer;
use serde_json::Value as Json;

struct SeqPacketClient {
    fd: OwnedFd,
}

impl SeqPacketClient {
    fn connect(path: &Path) -> Self {
        let bytes = path.as_os_str().as_bytes();
        // SAFETY: socket(2) with fixed AF_UNIX / SOCK_SEQPACKET constants.
        let raw =
            unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
        assert!(raw >= 0, "socket failed: {}", io::Error::last_os_error());
        // SAFETY: raw is a fresh descriptor owned by this client.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let enable: libc::c_int = 1;
        // SAFETY: valid fd and scalar option value.
        let rc = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PASSCRED,
                (&enable as *const libc::c_int).cast(),
                std::mem::size_of_val(&enable) as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0, "SO_PASSCRED failed: {}", io::Error::last_os_error());
        let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        address.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (slot, byte) in address.sun_path.iter_mut().zip(bytes) {
            *slot = *byte as libc::c_char;
        }
        let address_len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1)
            as libc::socklen_t;
        // SAFETY: address contains the NUL-terminated path and matching length.
        let rc = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&address as *const libc::sockaddr_un).cast(),
                address_len,
            )
        };
        assert_eq!(rc, 0, "connect failed: {}", io::Error::last_os_error());
        Self { fd }
    }

    fn send(&self, payload: &[u8]) {
        // SAFETY: payload is a valid buffer and fd is a connected socket.
        let sent = unsafe {
            libc::send(
                self.fd.as_raw_fd(),
                payload.as_ptr().cast(),
                payload.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        assert_eq!(
            sent as usize,
            payload.len(),
            "send failed: {}",
            io::Error::last_os_error()
        );
    }

    fn recv(&self, timeout: Duration) -> (Vec<u8>, Option<(u32, u32, u32)>) {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for supervisor reply"
            );
            let mut poll_fd = libc::pollfd {
                fd: self.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let millis = remaining.as_millis().min(i32::MAX as u128) as libc::c_int;
            // SAFETY: poll_fd is one valid pollfd structure.
            let ready = unsafe { libc::poll(&mut poll_fd, 1, millis) };
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                panic!("poll failed: {error}");
            }
            if ready == 0 {
                continue;
            }
            break;
        }
        let mut buffer = vec![0u8; 64 * 1024 + 1];
        let mut iov = libc::iovec {
            iov_base: buffer.as_mut_ptr().cast(),
            iov_len: buffer.len(),
        };
        let mut control = [0u64; 16];
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = &mut iov;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = std::mem::size_of_val(&control) as _;
        // SAFETY: message, iov and control are valid for the duration of the call.
        let received = unsafe { libc::recvmsg(self.fd.as_raw_fd(), &mut message, 0) };
        if received < 0 {
            panic!("recvmsg failed: {}", io::Error::last_os_error());
        }
        assert!(received > 0, "supervisor closed the connection");
        buffer.truncate(received as usize);
        let mut credentials = None;
        // SAFETY: cmsg pointers are validated by CMSG_FIRSTHDR / CMSG_NXTHDR.
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&message);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::SOL_SOCKET
                    && (*cmsg).cmsg_type == libc::SCM_CREDENTIALS
                {
                    let data = libc::CMSG_DATA(cmsg) as *const libc::ucred;
                    if !data.is_null() {
                        let ucred = *data;
                        credentials = Some((ucred.pid as u32, ucred.uid, ucred.gid));
                    }
                }
                cmsg = libc::CMSG_NXTHDR(&message, cmsg);
            }
        }
        (buffer, credentials)
    }

    fn call(&self, payload: &[u8]) -> (Json, Option<(u32, u32, u32)>) {
        self.send(payload);
        let (bytes, credentials) = self.recv(Duration::from_secs(2));
        (parse_response(&bytes), credentials)
    }
}

fn read_deployment_record(
    config: &luwe_audio_supervisor::config::SupervisorConfig,
) -> Option<Json> {
    let path = config.durable_dir.join("deployment.json");
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

#[test]
fn seqpacket_control_socket_serves_v1_requests_with_kernel_credentials() {
    let h = Harness::new("socket");
    let mut config = h.config.clone();
    // The supervisor's own control socket is not a managed audio endpoint;
    // production defaults exclude it as well.
    config.policy.managed_endpoints = vec![
        config.root.join("role.sock"),
        config.root.join("pipewire-0"),
    ];
    let mut coordinator = h.coordinator(&config);
    coordinator.start().expect("start coordinator");
    let group = coordinator
        .record()
        .current_group
        .clone()
        .expect("candidate group");

    let pid = std::process::id();
    let start_time = read_process_start_time(Path::new("/"), pid).expect("process start time");
    let audiod_invocation = new_id();
    let audiod_env = h.process_env(&group, SUPERVISOR, &audiod_invocation);
    h.systemd
        .activate(AUDIOD_UNIT, &audiod_invocation, pid, CGROUP_AUDIOD);
    h.kernel
        .add_process(pid, start_time, "luwe-audiod", audiod_env, CGROUP_AUDIOD);
    h.kernel.set_cgroup(CGROUP_AUDIOD, 1, vec![pid]);

    let pipewire_invocation = new_id();
    let mut pipewire_env = BTreeMap::new();
    pipewire_env.insert("INVOCATION_ID".to_string(), pipewire_invocation.clone());
    pipewire_env.insert("LUWE_AUDIOD_SUPERVISOR_GROUP".to_string(), group.clone());
    h.systemd.activate(
        "luwe-audio-pipewire.service",
        &pipewire_invocation,
        PIPEWIRE_PID,
        CGROUP_PIPEWIRE,
    );
    h.kernel
        .add_process(PIPEWIRE_PID, 200, "pipewire", pipewire_env, CGROUP_PIPEWIRE);
    h.kernel.set_cgroup(CGROUP_PIPEWIRE, 1, vec![PIPEWIRE_PID]);

    let wireplumber_invocation = new_id();
    let mut wireplumber_env = BTreeMap::new();
    wireplumber_env.insert("INVOCATION_ID".to_string(), wireplumber_invocation.clone());
    wireplumber_env.insert("LUWE_AUDIOD_SUPERVISOR_GROUP".to_string(), group.clone());
    h.systemd.activate(
        "luwe-audio-wireplumber.service",
        &wireplumber_invocation,
        WIREPLUMBER_PID,
        CGROUP_WIREPLUMBER,
    );
    h.kernel.add_process(
        WIREPLUMBER_PID,
        300,
        "wireplumber",
        wireplumber_env,
        CGROUP_WIREPLUMBER,
    );
    h.kernel
        .set_cgroup(CGROUP_WIREPLUMBER, 1, vec![WIREPLUMBER_PID]);

    h.clock.advance_ms(20);
    coordinator.tick();
    assert_eq!(coordinator.lifecycle_name(), "active");

    let server = SocketServer::bind(&config).expect("bind control socket");
    let stop_flag = Arc::new(AtomicBool::new(false));
    let thread_flag = stop_flag.clone();
    let runtime = Runtime::new(coordinator, server, Duration::from_millis(5));
    let runtime_handle = thread::spawn(move || runtime.run_with_flag(Some(thread_flag)));

    let read_id = new_id();
    let client = SeqPacketClient::connect(&config.socket_path);
    let (response, credentials) = client.call(&admission_request(&read_id, BOOT, &group));
    assert_eq!(response["v"], 1, "{response}");
    assert_eq!(response["op"], "ReadAdmission");
    assert_eq!(response["id"], read_id);
    assert_eq!(response["boot"], BOOT);
    assert_eq!(response["group"], group);
    assert_eq!(response["supervisor"], SUPERVISOR);
    assert_eq!(response["status"], "verified");
    assert!(response["evidence"]["previous_group"].is_null());
    let (cred_pid, cred_uid, _cred_gid) = credentials.expect("SCM_CREDENTIALS on reply");
    assert_eq!(cred_pid, pid);
    assert_eq!(cred_uid, config.audiod_uid);
    for field in ["members", "devices", "connections"] {
        assert!(Path::new(response["evidence"][field].as_str().unwrap()).exists());
    }

    let (wrong_boot, _) = client.call(&admission_request(
        &new_id(),
        "ffffffffffffffffffffffffffffffff",
        &group,
    ));
    assert_error(&wrong_boot, ERR_STALE_GENERATION);

    let (wrong_group, _) = client.call(&admission_request(
        &new_id(),
        BOOT,
        "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
    ));
    assert_error(&wrong_group, ERR_STALE_GENERATION);

    let (malformed, _) = client.call(b"{");
    assert_error(&malformed, ERR_INVALID_ARGUMENT);

    let stop_id = new_id();
    let stop_client = SeqPacketClient::connect(&config.socket_path);
    let (accepted, stop_credentials) =
        stop_client.call(&stop_request(&stop_id, BOOT, &group, "close_unproven"));
    assert_eq!(accepted["status"], "accepted", "{accepted}");
    assert_eq!(accepted["id"], stop_id);
    assert_eq!(accepted["group"], group);
    assert_eq!(accepted["supervisor"], SUPERVISOR);
    assert!(stop_credentials.is_some());
    assert!(!config.env_file().exists(), "start path must be sealed");

    let deadline = Instant::now() + Duration::from_secs(2);
    while fixed_unit_stops(&h.systemd.calls()).len() < 3 {
        assert!(Instant::now() < deadline, "StopUnit calls were not issued");
        thread::sleep(Duration::from_millis(5));
    }

    h.stop_group_units_keeping_audiod();
    // Stay inside the declared stop window so closure evidence can still
    // produce a normal `stopped` result rather than quarantine.
    h.clock.advance_ms(20);
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(record) = read_deployment_record(&config) {
            if record["phase"] == "stopped" {
                assert_eq!(record["previous_group"], group);
                assert_eq!(record["boot"], BOOT);
                assert_eq!(record["supervisor"], SUPERVISOR);
                let entry = record["groups"]
                    .as_array()
                    .and_then(|groups| groups.iter().find(|entry| entry["group"] == group))
                    .expect("group record");
                assert_eq!(entry["phase"], "stopped");
                assert_eq!(entry["stop"]["status"], "stopped");
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "deployment record did not reach stopped"
        );
        thread::sleep(Duration::from_millis(5));
    }

    let record_path = config.durable_dir.join("deployment.json");
    let state_mode = fs::metadata(&config.durable_dir)
        .expect("durable dir metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(state_mode, 0o700);
    let record_mode = fs::metadata(&record_path)
        .expect("record metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(record_mode, 0o600);

    let replay_client = SeqPacketClient::connect(&config.socket_path);
    let (replay, _) = replay_client.call(&stop_request(&stop_id, BOOT, &group, "close_unproven"));
    assert_eq!(replay["status"], "accepted", "{replay}");
    assert_eq!(replay["id"], stop_id);

    let (new_stop, _) =
        replay_client.call(&stop_request(&new_id(), BOOT, &group, "close_unproven"));
    assert_error(&new_stop, ERR_STALE_GENERATION);

    let (late_admission, _) = replay_client.call(&admission_request(&new_id(), BOOT, &group));
    assert_error(&late_admission, ERR_STALE_GENERATION);

    stop_flag.store(true, Ordering::SeqCst);
    runtime_handle
        .join()
        .expect("runtime thread")
        .expect("runtime shutdown");
}
