//! Private `SOCK_SEQPACKET` control endpoint. The accepted connection is
//! authenticated with `SO_PEERCRED`; every datagram is additionally checked
//! against kernel-attached `SCM_CREDENTIALS` by the coordinator.

use std::ffi::CString;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::config::SupervisorConfig;
use crate::coordinator::PeerCred;
use crate::protocol::{error_response, ERR_INVALID_ARGUMENT, MAX_DATAGRAM_BYTES};

const ACCEPT_POLL_MS: i32 = 200;
const CONNECTION_POLL_MS: i32 = 200;
const MAX_SOCKET_PATH_BYTES: usize = 107;

pub struct IncomingRequest {
    pub payload: Vec<u8>,
    pub peer: PeerCred,
    pub message_cred: Option<PeerCred>,
    pub reply: SyncSender<Vec<u8>>,
}

pub struct SocketServer {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    listener_handle: Option<JoinHandle<()>>,
    events: Receiver<IncomingRequest>,
}

impl SocketServer {
    pub fn bind(config: &SupervisorConfig) -> Result<Self, String> {
        let path = config.socket_path.clone();
        prepare_socket_path(&path, config)?;
        let bytes = path.as_os_str().as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_SOCKET_PATH_BYTES || bytes.contains(&0) {
            return Err(format!("invalid supervisor socket path {}", path.display()));
        }
        // SAFETY: socket(2) with fixed AF_UNIX / SOCK_SEQPACKET constants.
        let raw =
            unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
        if raw < 0 {
            return Err(format!(
                "cannot create supervisor socket: {}",
                io::Error::last_os_error()
            ));
        }
        // SAFETY: raw is a fresh descriptor owned by this function.
        let listener = unsafe { OwnedFd::from_raw_fd(raw) };
        set_socket_int(listener.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PASSCRED, 1)?;
        let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        address.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (slot, byte) in address.sun_path.iter_mut().zip(bytes) {
            *slot = *byte as libc::c_char;
        }
        let address_len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1)
            as libc::socklen_t;
        // SAFETY: address contains the NUL-terminated path and matching length.
        let bound = unsafe {
            libc::bind(
                listener.as_raw_fd(),
                (&address as *const libc::sockaddr_un).cast(),
                address_len,
            )
        };
        if bound != 0 {
            return Err(format!(
                "cannot bind supervisor socket {}: {}",
                path.display(),
                io::Error::last_os_error()
            ));
        }
        protect_socket(&path, config.audiod_gid)?;
        // SAFETY: listener is a bound AF_UNIX socket.
        let listening = unsafe { libc::listen(listener.as_raw_fd(), 64) };
        if listening != 0 {
            let _ = fs::remove_file(&path);
            return Err(format!(
                "cannot listen on supervisor socket {}: {}",
                path.display(),
                io::Error::last_os_error()
            ));
        }
        let (tx, rx) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let listener_handle = thread::Builder::new()
            .name("luwe-audio-supervisor-accept".into())
            .spawn(move || accept_loop(listener, tx, stop_thread))
            .map_err(|error| format!("cannot spawn supervisor acceptor: {error}"))?;
        Ok(Self {
            path,
            stop,
            listener_handle: Some(listener_handle),
            events: rx,
        })
    }

    pub fn recv_timeout(&self, timeout: Duration) -> Option<IncomingRequest> {
        match self.events.recv_timeout(timeout) {
            Ok(event) => Some(event),
            Err(RecvTimeoutError::Timeout) | Err(RecvTimeoutError::Disconnected) => None,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.listener_handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for SocketServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn accept_loop(listener: OwnedFd, tx: Sender<IncomingRequest>, stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::SeqCst) {
        let mut poll_fd = libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll_fd is one valid pollfd structure.
        let ready = unsafe { libc::poll(&mut poll_fd, 1, ACCEPT_POLL_MS) };
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if ready == 0 {
            continue;
        }
        // SAFETY: listener is a listening AF_UNIX socket; null address pointers
        // are valid for accept4 when the peer address is not needed.
        let client = unsafe {
            libc::accept4(
                listener.as_raw_fd(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC,
            )
        };
        if client < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted
                || error.kind() == io::ErrorKind::WouldBlock
            {
                continue;
            }
            break;
        }
        // SAFETY: client is a fresh descriptor owned by this thread.
        let client_fd = unsafe { OwnedFd::from_raw_fd(client) };
        let Ok(peer) = peer_cred(client_fd.as_raw_fd()) else {
            continue;
        };
        let tx = tx.clone();
        let stop = stop.clone();
        let _ = thread::Builder::new()
            .name("luwe-audio-supervisor-conn".into())
            .spawn(move || serve_connection(client_fd, peer, tx, stop));
    }
}

fn serve_connection(
    fd: OwnedFd,
    peer: PeerCred,
    tx: Sender<IncomingRequest>,
    stop: Arc<AtomicBool>,
) {
    if set_socket_int(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PASSCRED, 1).is_err() {
        return;
    }
    let mut buffer = vec![0u8; MAX_DATAGRAM_BYTES + 1];
    while !stop.load(Ordering::SeqCst) {
        let mut poll_fd = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll_fd is one valid pollfd structure.
        let ready = unsafe { libc::poll(&mut poll_fd, 1, CONNECTION_POLL_MS) };
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if ready == 0 {
            continue;
        }
        match recv_packet(fd.as_raw_fd(), &mut buffer) {
            Ok(Some((length, credentials, truncated))) => {
                if truncated {
                    let response = error_response(
                        None,
                        None,
                        ERR_INVALID_ARGUMENT,
                        Some("datagram exceeds maximum size"),
                    );
                    if send_packet(fd.as_raw_fd(), &response).is_err() {
                        break;
                    }
                    continue;
                }
                let (reply_tx, reply_rx) = mpsc::sync_channel(1);
                let event = IncomingRequest {
                    payload: buffer[..length].to_vec(),
                    peer,
                    message_cred: credentials,
                    reply: reply_tx,
                };
                if tx.send(event).is_err() {
                    break;
                }
                match reply_rx.recv_timeout(Duration::from_secs(2)) {
                    Ok(response) => {
                        if send_packet(fd.as_raw_fd(), &response).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            Ok(None) => break,
            Err(error) => {
                if error.kind() == io::ErrorKind::Interrupted
                    || error.kind() == io::ErrorKind::WouldBlock
                {
                    continue;
                }
                break;
            }
        }
    }
}

fn recv_packet(
    fd: RawFd,
    buffer: &mut [u8],
) -> io::Result<Option<(usize, Option<PeerCred>, bool)>> {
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
    let received = unsafe { libc::recvmsg(fd, &mut message, 0) };
    if received < 0 {
        return Err(io::Error::last_os_error());
    }
    if received == 0 {
        return Ok(None);
    }
    let truncated = message.msg_flags & libc::MSG_TRUNC != 0;
    let mut credentials = None;
    // SAFETY: cmsg pointers are validated by CMSG_FIRSTHDR / CMSG_NXTHDR over
    // the control buffer populated by the kernel.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&message);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_CREDENTIALS
            {
                let data = libc::CMSG_DATA(cmsg) as *const libc::ucred;
                if !data.is_null() {
                    let ucred = *data;
                    if ucred.pid > 0 {
                        credentials = Some(PeerCred {
                            pid: ucred.pid as u32,
                            uid: ucred.uid,
                            gid: ucred.gid,
                        });
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&message, cmsg);
        }
    }
    Ok(Some((received as usize, credentials, truncated)))
}

fn send_packet(fd: RawFd, payload: &[u8]) -> io::Result<()> {
    // SAFETY: payload is a valid buffer and fd is an open connected socket.
    let sent = unsafe {
        libc::send(
            fd,
            payload.as_ptr().cast(),
            payload.len(),
            libc::MSG_NOSIGNAL,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    if sent as usize != payload.len() {
        return Err(io::Error::other("short datagram send"));
    }
    Ok(())
}

fn set_socket_int(
    fd: RawFd,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> Result<(), String> {
    // SAFETY: value is a valid c_int and fd is an open socket descriptor.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&value as *const libc::c_int).cast(),
            std::mem::size_of_val(&value) as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(format!(
            "setsockopt({level}, {name}) failed: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn peer_cred(fd: RawFd) -> Result<PeerCred, String> {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: credentials and length are valid writable buffers.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut length,
        )
    };
    if rc != 0 || credentials.pid <= 0 {
        return Err("SO_PEERCRED is unavailable".into());
    }
    Ok(PeerCred {
        pid: credentials.pid as u32,
        uid: credentials.uid,
        gid: credentials.gid,
    })
}

fn prepare_socket_path(path: &Path, config: &SupervisorConfig) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
    // SAFETY: geteuid has no preconditions and reads only process credentials.
    let euid = unsafe { libc::geteuid() };
    if euid == 0 {
        fs::set_permissions(parent, fs::Permissions::from_mode(0o750))
            .map_err(|error| format!("cannot protect {}: {error}", parent.display()))?;
        chown_path(parent, 0, config.audiod_gid)?;
    } else {
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
            .map_err(|error| format!("cannot protect {}: {error}", parent.display()))?;
    }
    if fs::symlink_metadata(path).is_ok() {
        if probe_existing_listener(path)? {
            return Err(format!(
                "another supervisor is already listening on {}",
                path.display()
            ));
        }
        fs::remove_file(path)
            .map_err(|error| format!("cannot remove stale socket {}: {error}", path.display()))?;
    }
    Ok(())
}

fn protect_socket(path: &Path, audiod_gid: u32) -> Result<(), String> {
    // SAFETY: geteuid has no preconditions and reads only process credentials.
    let euid = unsafe { libc::geteuid() };
    if euid == 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o660))
            .map_err(|error| format!("cannot protect {}: {error}", path.display()))?;
        chown_path(path, 0, audiod_gid)?;
    } else {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|error| format!("cannot protect {}: {error}", path.display()))?;
    }
    Ok(())
}

fn chown_path(path: &Path, uid: u32, gid: u32) -> Result<(), String> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("{} contains NUL", path.display()))?;
    // SAFETY: c_path is a valid NUL-terminated path.
    let rc = unsafe { libc::chown(c_path.as_ptr(), uid, gid) };
    if rc != 0 {
        return Err(format!(
            "cannot chown {} to {uid}:{gid}: {}",
            path.display(),
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn probe_existing_listener(path: &Path) -> Result<bool, String> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.len() > MAX_SOCKET_PATH_BYTES || bytes.contains(&0) {
        return Err(format!("invalid socket path {}", path.display()));
    }
    // SAFETY: socket(2) with fixed AF_UNIX / SOCK_SEQPACKET constants.
    let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(format!(
            "cannot create probe socket: {}",
            io::Error::last_os_error()
        ));
    }
    // SAFETY: raw is a fresh descriptor owned by this function.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (slot, byte) in address.sun_path.iter_mut().zip(bytes) {
        *slot = *byte as libc::c_char;
    }
    let address_len =
        (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1) as libc::socklen_t;
    // SAFETY: address contains the NUL-terminated path and matching length.
    let rc = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&address as *const libc::sockaddr_un).cast(),
            address_len,
        )
    };
    if rc == 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::ECONNREFUSED) | Some(libc::ENOENT) => Ok(false),
        _ => Err(format!(
            "cannot probe existing socket {}: {error}",
            path.display()
        )),
    }
}
