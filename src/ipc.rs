//! Authenticated local Unix-socket control plane (SO_PEERCRED, live process
//! instance, 4-byte length framing, one-shot SCM_RIGHTS media handles).

use std::collections::VecDeque;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Value as Json};

use crate::audio::AudioAuthority;
use crate::identity::{process_start_time, PeerIdentity, RoleIssuer, SessionDirectory};
use crate::model::BindingMode;
use crate::protocol::{
    AcquireParams, BusSender, Context, ExecuteParams, ProcessRef, ProtocolError, Ref,
    ReleaseParams, Request, Response, RoleRecord, RouteDelegationOffer, RouteDelegationRequest,
    ERR_INVALID_ARGUMENT, ERR_NOT_AUTHORIZED, ERR_UNAUTHENTICATED, ERR_UNSUPPORTED,
    METHOD_ACQUIRE_DELEGATED_ROUTE, METHOD_CANCEL_ROUTE_DELEGATION, METHOD_FINISH_ROUTE_DELEGATION,
    METHOD_GET_ROUTE_DELEGATION, METHOD_PREPARE_ROUTE_DELEGATION, METHOD_REGISTER_ROUTE_DELEGATE,
    METHOD_REGISTER_ROUTE_REQUEST, METHOD_TAKE_MEDIA_HANDLE,
};

const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
const MAX_FDS: usize = 4;
const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Kernel credentials delivered with one Unix-socket frame via SCM_CREDENTIALS
/// when the receiving socket has SO_PASSCRED enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageCredentials {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

pub trait PeerAuthenticator: Send + Sync {
    fn authenticate(
        &self,
        connection_index: usize,
        stream: &UnixStream,
    ) -> Result<PeerIdentity, ProtocolError>;

    /// Verifies the kernel credentials attached to one received frame match
    /// the fixed connection subject. Comparing the sender pid and process
    /// start time rejects frames sent after the socket was inherited or
    /// forwarded to another process.
    fn verify_message(
        &self,
        _connection_index: usize,
        peer: &PeerIdentity,
        credentials: Option<MessageCredentials>,
    ) -> Result<(), ProtocolError> {
        let credentials = credentials.ok_or_else(|| ProtocolError::new(ERR_UNAUTHENTICATED))?;
        if credentials.pid != peer.pid || credentials.uid != peer.uid {
            return Err(ProtocolError::new(ERR_UNAUTHENTICATED));
        }
        let start_time = process_start_time(credentials.pid)
            .ok_or_else(|| ProtocolError::new(ERR_UNAUTHENTICATED))?;
        if start_time != peer.start_time {
            return Err(ProtocolError::new(ERR_UNAUTHENTICATED));
        }
        Ok(())
    }
}

/// Production peer identity: kernel SO_PEERCRED plus the process start time so
/// a recycled PID cannot inherit a previous login or role.
pub struct SoPeerCredAuthenticator;

impl PeerAuthenticator for SoPeerCredAuthenticator {
    fn authenticate(
        &self,
        _connection_index: usize,
        stream: &UnixStream,
    ) -> Result<PeerIdentity, ProtocolError> {
        let fd = stream.as_raw_fd();
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: `cred` and `len` are valid writable buffers for SO_PEERCRED.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        if rc != 0 || cred.pid <= 0 {
            return Err(ProtocolError::new(ERR_UNAUTHENTICATED));
        }
        let pid = cred.pid as u32;
        let start_time =
            process_start_time(pid).ok_or_else(|| ProtocolError::new(ERR_UNAUTHENTICATED))?;
        Ok(PeerIdentity {
            pid,
            uid: cred.uid,
            start_time,
        })
    }
}

/// Fixture authenticator used by dual-session tests to provide two explicit
/// UID/session identities over real Unix sockets.
pub struct QueueAuthenticator {
    pending: Mutex<VecDeque<PeerIdentity>>,
}

impl QueueAuthenticator {
    pub fn new(identities: Vec<PeerIdentity>) -> Self {
        Self {
            pending: Mutex::new(identities.into()),
        }
    }
}

impl PeerAuthenticator for QueueAuthenticator {
    fn authenticate(
        &self,
        _connection_index: usize,
        _stream: &UnixStream,
    ) -> Result<PeerIdentity, ProtocolError> {
        self.pending
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| ProtocolError::new(ERR_UNAUTHENTICATED))
    }

    fn verify_message(
        &self,
        _connection_index: usize,
        _peer: &PeerIdentity,
        credentials: Option<MessageCredentials>,
    ) -> Result<(), ProtocolError> {
        // Fixture identities simulate other UIDs and PIDs over a real socket,
        // so only require that the kernel attached per-frame credentials.
        match credentials {
            Some(_) => Ok(()),
            None => Err(ProtocolError::new(ERR_UNAUTHENTICATED)),
        }
    }
}

#[derive(Debug)]
pub struct IpcError {
    pub detail: String,
}

impl IpcError {
    fn new(detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for IpcError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.detail)
    }
}

impl std::error::Error for IpcError {}

pub fn send_message(
    stream: &mut UnixStream,
    payload: &[u8],
    fds: &[RawFd],
) -> Result<(), IpcError> {
    send_message_inner(stream, payload, fds, false)
}

/// Non-blocking frame send used for media descriptor delivery while holding
/// the gate. A short or would-block write fails the delivery instead of
/// waiting past the evidence deadline; the caller closes the connection.
pub fn send_message_nonblocking(
    stream: &mut UnixStream,
    payload: &[u8],
    fds: &[RawFd],
) -> Result<(), IpcError> {
    send_message_inner(stream, payload, fds, true)
}

fn send_message_inner(
    stream: &mut UnixStream,
    payload: &[u8],
    fds: &[RawFd],
    nonblocking: bool,
) -> Result<(), IpcError> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(IpcError::new("frame too large"));
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);

    let mut iov = libc::iovec {
        iov_base: frame.as_ptr() as *mut libc::c_void,
        iov_len: frame.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    let mut control = [0u64; 16];
    if !fds.is_empty() {
        // SAFETY: control buffer is aligned and large enough for MAX_FDS descriptors.
        let space = unsafe { libc::CMSG_SPACE((fds.len() * 4) as u32) } as usize;
        if space > control.len() * 8 {
            return Err(IpcError::new("control buffer too small"));
        }
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = space;
        // SAFETY: msg_control points to a valid sized control buffer.
        let header = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        if header.is_null() {
            return Err(IpcError::new("no control header"));
        }
        // SAFETY: header was returned by CMSG_FIRSTHDR.
        unsafe {
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len = libc::CMSG_LEN(std::mem::size_of_val(fds) as u32) as _;
            let data = libc::CMSG_DATA(header);
            std::ptr::copy_nonoverlapping(
                fds.as_ptr().cast::<u8>(),
                data,
                std::mem::size_of_val(fds),
            );
        }
    }
    // SAFETY: msg points to the initialized iovec and optional control buffer.
    let flags = libc::MSG_NOSIGNAL | if nonblocking { libc::MSG_DONTWAIT } else { 0 };
    let sent = unsafe { libc::sendmsg(stream.as_raw_fd(), &msg, flags) };
    if sent < 0 {
        if nonblocking {
            let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if code == libc::EAGAIN || code == libc::EWOULDBLOCK {
                return Err(IpcError::new("sendmsg would block"));
            }
        }
        return Err(IpcError::new("sendmsg failed"));
    }
    let sent = sent as usize;
    if sent < frame.len() {
        if nonblocking {
            return Err(IpcError::new("sendmsg completed a partial frame"));
        }
        stream
            .write_all(&frame[sent..])
            .map_err(|error| IpcError::new(format!("write failed: {error}")))?;
    }
    Ok(())
}

pub struct ReceivedMessage {
    pub body: Vec<u8>,
    pub fds: Vec<OwnedFd>,
    pub credentials: Option<MessageCredentials>,
    pub body_credentials: Option<MessageCredentials>,
    pub credentials_conflict: bool,
}

struct ReceivedChunk {
    bytes: usize,
    fds: Vec<OwnedFd>,
    credentials: Option<MessageCredentials>,
}

fn recv_chunk(fd: RawFd, buffer: &mut [u8]) -> Result<ReceivedChunk, IpcError> {
    loop {
        let mut iov = libc::iovec {
            iov_base: buffer.as_mut_ptr().cast(),
            iov_len: buffer.len(),
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        let mut control = [0u64; 32];
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = control.len() * 8;
        // SAFETY: msg points to valid buffer and control storage.
        let received = unsafe { libc::recvmsg(fd, &mut msg, 0) };
        if received < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(IpcError::new(format!("recvmsg failed: {error}")));
        }
        if received == 0 {
            return Err(IpcError::new("connection closed"));
        }
        if msg.msg_flags & libc::MSG_CTRUNC != 0 {
            return Err(IpcError::new("control message truncated"));
        }
        let mut fds = Vec::new();
        let mut credentials = None;
        // SAFETY: msg_control points to the valid control buffer filled by recvmsg.
        unsafe {
            let mut header_ptr = libc::CMSG_FIRSTHDR(&msg);
            while !header_ptr.is_null() {
                if (*header_ptr).cmsg_level == libc::SOL_SOCKET {
                    match (*header_ptr).cmsg_type {
                        libc::SCM_RIGHTS => {
                            let data = libc::CMSG_DATA(header_ptr);
                            let bytes =
                                (*header_ptr).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                            let count = bytes / std::mem::size_of::<RawFd>();
                            if count > MAX_FDS {
                                return Err(IpcError::new("too many fds"));
                            }
                            for index in 0..count {
                                let raw = std::ptr::read_unaligned(data.cast::<RawFd>().add(index));
                                fds.push(OwnedFd::from_raw_fd(raw));
                            }
                        }
                        libc::SCM_CREDENTIALS => {
                            let expected =
                                libc::CMSG_LEN(std::mem::size_of::<libc::ucred>() as u32) as usize;
                            if (*header_ptr).cmsg_len as usize >= expected {
                                let data = libc::CMSG_DATA(header_ptr).cast::<libc::ucred>();
                                let raw = std::ptr::read_unaligned(data);
                                if raw.pid > 0 {
                                    credentials = Some(MessageCredentials {
                                        pid: raw.pid as u32,
                                        uid: raw.uid,
                                        gid: raw.gid,
                                    });
                                }
                            }
                        }
                        _ => {}
                    }
                }
                header_ptr = libc::CMSG_NXTHDR(&msg, header_ptr);
            }
        }
        return Ok(ReceivedChunk {
            bytes: received as usize,
            fds,
            credentials,
        });
    }
}

pub fn recv_message(stream: &mut UnixStream) -> Result<ReceivedMessage, IpcError> {
    let fd = stream.as_raw_fd();
    let mut header = [0u8; 4];
    let head = recv_chunk(fd, &mut header)?;
    if head.bytes != 4 {
        return Err(IpcError::new("short frame header"));
    }
    let length = u32::from_be_bytes(header) as usize;
    if length > MAX_FRAME_BYTES {
        return Err(IpcError::new("frame too large"));
    }
    let mut body = vec![0u8; length];
    let mut fds = head.fds;
    let mut body_credentials = None;
    let mut credentials_conflict = false;
    let mut offset = 0;
    while offset < length {
        let chunk = recv_chunk(fd, &mut body[offset..])?;
        if !chunk.fds.is_empty() {
            fds.extend(chunk.fds);
            if fds.len() > MAX_FDS {
                return Err(IpcError::new("too many fds"));
            }
        }
        if let Some(credentials) = chunk.credentials {
            match body_credentials {
                None => body_credentials = Some(credentials),
                Some(previous) if previous != credentials => credentials_conflict = true,
                Some(_) => {}
            }
        }
        offset += chunk.bytes;
    }
    if let (Some(header_credentials), Some(body_credentials)) = (head.credentials, body_credentials)
    {
        if header_credentials != body_credentials {
            credentials_conflict = true;
        }
    }
    Ok(ReceivedMessage {
        body,
        fds,
        credentials: head.credentials,
        body_credentials,
        credentials_conflict,
    })
}

pub struct ReceivedDatagram {
    pub body: Vec<u8>,
    pub credentials: Option<MessageCredentials>,
    pub closed: bool,
}

/// Waits for and receives one datagram from a SEQPACKET media endpoint,
/// returning the kernel credentials attached to that exact message.
pub fn recv_datagram(fd: RawFd, timeout: Duration) -> Result<ReceivedDatagram, IpcError> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(IpcError::new("media datagram timeout"));
        }
        let mut poll_fd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let millis = remaining.as_millis().min(i32::MAX as u128) as libc::c_int;
        // SAFETY: poll_fd is a valid single pollfd structure.
        let ready = unsafe { libc::poll(&mut poll_fd, 1, millis) };
        if ready < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(IpcError::new(format!("media poll failed: {error}")));
        }
        if ready == 0 {
            continue;
        }
        let mut buffer = vec![0u8; 64 * 1024];
        let mut iov = libc::iovec {
            iov_base: buffer.as_mut_ptr().cast(),
            iov_len: buffer.len(),
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        let mut control = [0u64; 32];
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = control.len() * 8;
        // SAFETY: msg points to valid buffer and control storage.
        let received = unsafe { libc::recvmsg(fd, &mut msg, 0) };
        if received < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if error.kind() == std::io::ErrorKind::WouldBlock {
                continue;
            }
            return Err(IpcError::new(format!("media recvmsg failed: {error}")));
        }
        if received == 0 {
            return Ok(ReceivedDatagram {
                body: Vec::new(),
                credentials: None,
                closed: true,
            });
        }
        if msg.msg_flags & libc::MSG_CTRUNC != 0 {
            return Err(IpcError::new("media control message truncated"));
        }
        if msg.msg_flags & libc::MSG_TRUNC != 0 {
            return Err(IpcError::new("media datagram truncated"));
        }
        buffer.truncate(received as usize);
        let mut credentials = None;
        // SAFETY: msg_control points to control data filled by recvmsg.
        unsafe {
            let mut header_ptr = libc::CMSG_FIRSTHDR(&msg);
            while !header_ptr.is_null() {
                if (*header_ptr).cmsg_level == libc::SOL_SOCKET
                    && (*header_ptr).cmsg_type == libc::SCM_CREDENTIALS
                {
                    let expected =
                        libc::CMSG_LEN(std::mem::size_of::<libc::ucred>() as u32) as usize;
                    if (*header_ptr).cmsg_len as usize >= expected {
                        let data = libc::CMSG_DATA(header_ptr).cast::<libc::ucred>();
                        let raw = std::ptr::read_unaligned(data);
                        if raw.pid > 0 {
                            credentials = Some(MessageCredentials {
                                pid: raw.pid as u32,
                                uid: raw.uid,
                                gid: raw.gid,
                            });
                        }
                    }
                }
                header_ptr = libc::CMSG_NXTHDR(&msg, header_ptr);
            }
        }
        return Ok(ReceivedDatagram {
            body: buffer,
            credentials,
            closed: false,
        });
    }
}

pub fn send_datagram(fd: RawFd, payload: &[u8]) -> Result<(), IpcError> {
    // SAFETY: fd is an open socket and payload is a valid readable buffer.
    let sent = unsafe {
        libc::send(
            fd,
            payload.as_ptr().cast(),
            payload.len(),
            libc::MSG_NOSIGNAL,
        )
    };
    if sent < 0 {
        return Err(IpcError::new("send datagram failed"));
    }
    if sent as usize != payload.len() {
        return Err(IpcError::new("short datagram send"));
    }
    Ok(())
}

fn verify_received_message(
    authenticator: &dyn PeerAuthenticator,
    connection_index: usize,
    peer: &PeerIdentity,
    message: &ReceivedMessage,
) -> Result<(), ProtocolError> {
    if message.credentials_conflict {
        return Err(ProtocolError::new(ERR_UNAUTHENTICATED));
    }
    authenticator.verify_message(connection_index, peer, message.credentials)?;
    if let Some(body_credentials) = message.body_credentials {
        authenticator.verify_message(connection_index, peer, Some(body_credentials))?;
    }
    Ok(())
}

fn enable_passcred(stream: &UnixStream) -> Result<(), IpcError> {
    let enable: libc::c_int = 1;
    // SAFETY: `enable` is a valid c_int for SO_PASSCRED.
    let rc = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PASSCRED,
            (&enable as *const libc::c_int).cast(),
            std::mem::size_of_val(&enable) as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(IpcError::new("SO_PASSCRED failed"));
    }
    Ok(())
}

pub struct ServerHandle {
    pub socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

/// Immediate listener seal shared with the system supervisor. Sealing stops
/// the accept loop and unlinks the socket path without waiting for the accept
/// thread to join, so a stop request closes the entry point before any
/// `StopGroup` handshake or driver wait.
#[derive(Clone)]
pub struct ServerSeal {
    stop: Arc<AtomicBool>,
    socket_path: PathBuf,
}

impl ServerSeal {
    pub fn seal(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl ServerHandle {
    pub fn seal_token(&self) -> ServerSeal {
        ServerSeal {
            stop: self.stop.clone(),
            socket_path: self.socket_path.clone(),
        }
    }

    pub fn seal(&self) {
        self.seal_token().seal();
    }

    pub fn stop(mut self) {
        self.seal();
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.seal();
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

pub fn spawn_control_server(
    authority: Arc<AudioAuthority>,
    socket_path: &Path,
    authenticator: Arc<dyn PeerAuthenticator>,
    directory: Arc<dyn SessionDirectory>,
) -> Result<ServerHandle, IpcError> {
    let listener = bind_listener(socket_path)?;
    listener
        .set_nonblocking(true)
        .map_err(|error| IpcError::new(error.to_string()))?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = stop.clone();
    let path = socket_path.to_path_buf();
    let join = thread::spawn(move || {
        let mut connection_index = 0usize;
        while !stop_thread.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    connection_index += 1;
                    let authority = authority.clone();
                    let authenticator = authenticator.clone();
                    let directory = directory.clone();
                    let index = connection_index;
                    thread::spawn(move || {
                        handle_control_connection(
                            stream,
                            index,
                            authority,
                            authenticator,
                            directory,
                        );
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(ACCEPT_POLL_INTERVAL);
                }
                Err(_) => break,
            }
        }
    });
    Ok(ServerHandle {
        socket_path: path,
        stop,
        join: Some(join),
    })
}

pub fn spawn_role_server(
    authority: Arc<AudioAuthority>,
    socket_path: &Path,
    authenticator: Arc<dyn PeerAuthenticator>,
    role_issuer: Arc<dyn RoleIssuer>,
) -> Result<ServerHandle, IpcError> {
    let listener = bind_listener(socket_path)?;
    listener
        .set_nonblocking(true)
        .map_err(|error| IpcError::new(error.to_string()))?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = stop.clone();
    let path = socket_path.to_path_buf();
    let join = thread::spawn(move || {
        let mut connection_index = 0usize;
        while !stop_thread.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    connection_index += 1;
                    let authority = authority.clone();
                    let authenticator = authenticator.clone();
                    let role_issuer = role_issuer.clone();
                    let index = connection_index;
                    thread::spawn(move || {
                        handle_role_connection(
                            stream,
                            index,
                            authority,
                            authenticator,
                            role_issuer,
                        );
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(ACCEPT_POLL_INTERVAL);
                }
                Err(_) => break,
            }
        }
    });
    Ok(ServerHandle {
        socket_path: path,
        stop,
        join: Some(join),
    })
}

fn bind_listener(socket_path: &Path) -> Result<UnixListener, IpcError> {
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| IpcError::new(error.to_string()))?;
    }
    let listener =
        UnixListener::bind(socket_path).map_err(|error| IpcError::new(error.to_string()))?;
    let enable: libc::c_int = 1;
    // SAFETY: `enable` is a valid c_int for SO_PASSCRED on the listener, and
    // accepted sockets inherit the option before any frame can arrive.
    let rc = unsafe {
        libc::setsockopt(
            listener.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PASSCRED,
            (&enable as *const libc::c_int).cast(),
            std::mem::size_of_val(&enable) as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(IpcError::new("SO_PASSCRED failed"));
    }
    Ok(listener)
}

fn handle_control_connection(
    mut stream: UnixStream,
    connection_index: usize,
    authority: Arc<AudioAuthority>,
    authenticator: Arc<dyn PeerAuthenticator>,
    directory: Arc<dyn SessionDirectory>,
) {
    if enable_passcred(&stream).is_err() {
        return;
    }
    // A stalled client must not hold the generation gate forever while the
    // `SCM_RIGHTS` delivery is serialized with a seal.
    let _ = stream.set_write_timeout(Some(Duration::from_millis(100)));
    let peer = match authenticator.authenticate(connection_index, &stream) {
        Ok(peer) => peer,
        Err(_) => {
            let response = Response::err(0, ProtocolError::new(ERR_UNAUTHENTICATED));
            let bytes = serde_json::to_vec(&response).unwrap_or_default();
            let _ = send_message(&mut stream, &bytes, &[]);
            return;
        }
    };
    let context = directory.resolve(&peer);
    let conn_id = authority.register_connection(peer.clone(), context);
    loop {
        let message = match recv_message(&mut stream) {
            Ok(message) => message,
            Err(_) => break,
        };
        if let Err(error) =
            verify_received_message(&*authenticator, connection_index, &peer, &message)
        {
            let response = Response::err(0, error);
            let bytes = serde_json::to_vec(&response).unwrap_or_default();
            let _ = send_message(&mut stream, &bytes, &[]);
            break;
        }
        drop(message.fds);
        let body = message.body;
        let request: Request = match serde_json::from_slice(&body) {
            Ok(request) => request,
            Err(_) => {
                let response = Response::err(0, ProtocolError::new(ERR_INVALID_ARGUMENT));
                let bytes = serde_json::to_vec(&response).unwrap_or_default();
                let _ = send_message(&mut stream, &bytes, &[]);
                continue;
            }
        };
        let media_offer = if request.method == METHOD_TAKE_MEDIA_HANDLE {
            request
                .params
                .get("media_offer")
                .and_then(Json::as_str)
                .map(str::to_string)
        } else {
            None
        };
        let (response, fd) = dispatch_control(&authority, conn_id, request);
        let fd_list = fd
            .as_ref()
            .map(|item| item.as_raw_fd())
            .into_iter()
            .collect::<Vec<_>>();
        if fd_list.is_empty() {
            let bytes = serde_json::to_vec(&response).unwrap_or_default();
            if send_message(&mut stream, &bytes, &[]).is_err() {
                break;
            }
            continue;
        }
        let bytes = serde_json::to_vec(&response).unwrap_or_default();
        match deliver_media_fd_response(&authority, media_offer.as_deref(), || {
            send_message_nonblocking(&mut stream, &bytes, &fd_list)
        }) {
            FdDelivery::Sent => {}
            FdDelivery::Disconnected => break,
            FdDelivery::Sealed(error) => {
                let response = Response::err(response.id, error);
                let bytes = serde_json::to_vec(&response).unwrap_or_default();
                if send_message(&mut stream, &bytes, &[]).is_err() {
                    break;
                }
            }
        }
    }
    authority.disconnect_connection(conn_id);
}

enum FdDelivery {
    Sent,
    Disconnected,
    Sealed(ProtocolError),
}

/// Runs the actual `SCM_RIGHTS` write while the generation gate is locked, so
/// a seal linearizes either before the write (and refuses it) or after it
/// (and shuts the service-side descriptor); there is no check-then-send
/// window between the gate and the kernel transfer.
fn deliver_media_fd_response(
    authority: &AudioAuthority,
    offer_id: Option<&str>,
    write: impl FnOnce() -> Result<(), IpcError>,
) -> FdDelivery {
    match authority.with_media_send_gate(offer_id, write) {
        Ok(Ok(())) => FdDelivery::Sent,
        Ok(Err(_)) => FdDelivery::Disconnected,
        Err(error) => FdDelivery::Sealed(error),
    }
}

fn dispatch_control(
    authority: &AudioAuthority,
    conn_id: u64,
    request: Request,
) -> (Response, Option<OwnedFd>) {
    let id = request.id;
    let result: Result<(Json, Option<OwnedFd>), ProtocolError> = match request.method.as_str() {
        "negotiate" => {
            let major = request
                .params
                .get("major")
                .and_then(Json::as_u64)
                .and_then(|value| u16::try_from(value).ok());
            match major {
                Some(major) => authority
                    .negotiate(major)
                    .map(|result| (to_json(result), None)),
                None => Err(ProtocolError::new(ERR_INVALID_ARGUMENT)),
            }
        }
        "read" => {
            let filter: Result<Option<Ref>, ProtocolError> = match request.params.get("filter") {
                Some(value) if !value.is_null() => parse::<Ref>(value.clone()).map(Some),
                _ => Ok(None),
            };
            filter.and_then(|filter| {
                authority
                    .read(conn_id, filter.as_ref())
                    .map(|readback| (to_json(readback), None))
            })
        }
        "subscribe" => {
            let cursor = request.params.get("cursor").and_then(Json::as_str);
            authority
                .subscribe(conn_id, cursor)
                .map(|(record, readback)| {
                    (json!({"subscription": record, "readback": readback}), None)
                })
        }
        "reserve_request_id" => authority
            .reserve_request_id(conn_id)
            .map(|request_id| (json!({"request_id": request_id}), None)),
        "acquire" => parse::<AcquireParams>(request.params)
            .and_then(|params| authority.acquire(conn_id, params))
            .map(|result| (to_json(result), None)),
        "execute" => parse::<ExecuteParams>(request.params)
            .and_then(|params| authority.execute(conn_id, params))
            .map(|result| (result, None)),
        "release" => parse::<ReleaseParams>(request.params)
            .and_then(|params| authority.release(conn_id, params))
            .map(|result| (result, None)),
        "take_media_handle" => {
            let offer = request
                .params
                .get("media_offer")
                .and_then(Json::as_str)
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT));
            match offer {
                Ok(offer) => authority
                    .take_media_handle(conn_id, offer)
                    .map(|(result, fd)| (result, Some(fd))),
                Err(error) => Err(error),
            }
        }
        "confirm_media" => {
            let offer = request
                .params
                .get("media_offer")
                .and_then(Json::as_str)
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT));
            match offer {
                Ok(offer) => authority
                    .confirm_media(conn_id, offer)
                    .map(|result| (result, None)),
                Err(error) => Err(error),
            }
        }
        METHOD_REGISTER_ROUTE_DELEGATE => request
            .params
            .get("context")
            .cloned()
            .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))
            .and_then(parse::<Context>)
            .and_then(|context| authority.register_route_delegate(conn_id, context))
            .map(|result| (to_json(result), None)),
        METHOD_REGISTER_ROUTE_REQUEST => {
            let sender = request
                .params
                .get("sender")
                .cloned()
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))
                .and_then(parse::<BusSender>);
            let delegation = request
                .params
                .get("request")
                .cloned()
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))
                .and_then(parse::<RouteDelegationRequest>);
            match (sender, delegation) {
                (Ok(sender), Ok(delegation)) => authority
                    .register_route_request(conn_id, sender, delegation)
                    .map(|result| (result, None)),
                (Err(error), _) | (_, Err(error)) => Err(error),
            }
        }
        METHOD_GET_ROUTE_DELEGATION => {
            let sender = request
                .params
                .get("sender")
                .cloned()
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))
                .and_then(parse::<BusSender>);
            let request_id = request
                .params
                .get("request_id")
                .and_then(Json::as_str)
                .map(str::to_string)
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT));
            match (sender, request_id) {
                (Ok(sender), Ok(request_id)) => authority
                    .get_route_delegation(conn_id, &sender, &request_id)
                    .map(|offer| (to_json(offer), None)),
                (Err(error), _) | (_, Err(error)) => Err(error),
            }
        }
        METHOD_PREPARE_ROUTE_DELEGATION => {
            let offer = request
                .params
                .get("offer")
                .cloned()
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))
                .and_then(parse::<RouteDelegationOffer>);
            let delegation = request
                .params
                .get("request")
                .cloned()
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))
                .and_then(parse::<RouteDelegationRequest>);
            match (offer, delegation) {
                (Ok(offer), Ok(delegation)) => authority
                    .prepare_route_delegation(conn_id, &offer, &delegation)
                    .map(|result| (to_json(result), None)),
                (Err(error), _) | (_, Err(error)) => Err(error),
            }
        }
        METHOD_FINISH_ROUTE_DELEGATION => {
            let request_id = request
                .params
                .get("request_id")
                .and_then(Json::as_str)
                .map(str::to_string)
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT));
            let decision = request
                .params
                .get("decision")
                .and_then(Json::as_str)
                .map(str::to_string)
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT));
            match (request_id, decision) {
                (Ok(request_id), Ok(decision)) => authority
                    .finish_route_delegation(conn_id, &request_id, &decision)
                    .map(|result| (result, None)),
                (Err(error), _) | (_, Err(error)) => Err(error),
            }
        }
        METHOD_ACQUIRE_DELEGATED_ROUTE => {
            let offer = request
                .params
                .get("offer")
                .cloned()
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))
                .and_then(parse::<RouteDelegationOffer>);
            let delegation = request
                .params
                .get("request")
                .cloned()
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))
                .and_then(parse::<RouteDelegationRequest>);
            let origin_process = request
                .params
                .get("origin_process")
                .cloned()
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))
                .and_then(parse::<ProcessRef>);
            match (offer, delegation, origin_process) {
                (Ok(offer), Ok(delegation), Ok(origin_process)) => authority
                    .acquire_delegated_route(conn_id, &offer, &delegation, &origin_process)
                    .map(|result| (to_json(result), None)),
                (Err(error), _, _) | (_, Err(error), _) | (_, _, Err(error)) => Err(error),
            }
        }
        METHOD_CANCEL_ROUTE_DELEGATION => {
            let offer = request
                .params
                .get("offer")
                .cloned()
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))
                .and_then(parse::<RouteDelegationOffer>);
            let origin_process = request
                .params
                .get("origin_process")
                .cloned()
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))
                .and_then(parse::<ProcessRef>);
            match (offer, origin_process) {
                (Ok(offer), Ok(origin_process)) => authority
                    .cancel_route_delegation(conn_id, &offer, &origin_process)
                    .map(|result| (result, None)),
                (Err(error), _) | (_, Err(error)) => Err(error),
            }
        }
        _ => Err(ProtocolError::new(ERR_UNSUPPORTED)),
    };
    match result {
        Ok((value, fd)) => (Response::ok(id, value), fd),
        Err(error) => (Response::err(id, error), None),
    }
}

fn handle_role_connection(
    mut stream: UnixStream,
    connection_index: usize,
    authority: Arc<AudioAuthority>,
    authenticator: Arc<dyn PeerAuthenticator>,
    role_issuer: Arc<dyn RoleIssuer>,
) {
    if enable_passcred(&stream).is_err() {
        return;
    }
    let peer = match authenticator.authenticate(connection_index, &stream) {
        Ok(peer) => peer,
        Err(_) => return,
    };
    if !role_issuer.authorizes(&peer) {
        let response = Response::err(0, ProtocolError::new(ERR_NOT_AUTHORIZED));
        let bytes = serde_json::to_vec(&response).unwrap_or_default();
        let _ = send_message(&mut stream, &bytes, &[]);
        return;
    }
    loop {
        let message = match recv_message(&mut stream) {
            Ok(message) => message,
            Err(_) => break,
        };
        if let Err(error) =
            verify_received_message(&*authenticator, connection_index, &peer, &message)
        {
            let response = Response::err(0, error);
            let bytes = serde_json::to_vec(&response).unwrap_or_default();
            let _ = send_message(&mut stream, &bytes, &[]);
            break;
        }
        drop(message.fds);
        let body = message.body;
        let request: Request = match serde_json::from_slice(&body) {
            Ok(request) => request,
            Err(_) => continue,
        };
        let id = request.id;
        let result: Result<Json, ProtocolError> = match request.method.as_str() {
            "register_role" => request
                .params
                .get("record")
                .cloned()
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))
                .and_then(parse::<RoleRecord>)
                .and_then(|record| authority.register_role(record, &peer))
                .map(to_json),
            "revoke_role" => request
                .params
                .get("role_instance")
                .and_then(Json::as_str)
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))
                .map(|instance| json!({"revoked": authority.revoke_role(instance)})),
            "install_binding" => {
                let seat = request
                    .params
                    .get("seat")
                    .cloned()
                    .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))
                    .and_then(parse::<Ref>);
                let resource = request
                    .params
                    .get("resource")
                    .cloned()
                    .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))
                    .and_then(parse::<Ref>);
                let mode = request
                    .params
                    .get("mode")
                    .and_then(Json::as_str)
                    .and_then(BindingMode::parse)
                    .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT));
                match (seat, resource, mode) {
                    (Ok(seat), Ok(resource), Ok(mode)) => {
                        authority.install_binding(seat, resource, mode).map(to_json)
                    }
                    (Err(error), _, _) | (_, Err(error), _) | (_, _, Err(error)) => Err(error),
                }
            }
            "revoke_binding" => request
                .params
                .get("binding")
                .cloned()
                .ok_or_else(|| ProtocolError::new(ERR_INVALID_ARGUMENT))
                .and_then(parse::<Ref>)
                .and_then(|binding| authority.revoke_binding(&binding))
                .map(to_json),
            _ => Err(ProtocolError::new(ERR_UNSUPPORTED)),
        };
        let response = match result {
            Ok(value) => Response::ok(id, value),
            Err(error) => Response::err(id, error),
        };
        let bytes = serde_json::to_vec(&response).unwrap_or_default();
        if send_message(&mut stream, &bytes, &[]).is_err() {
            break;
        }
    }
}

fn parse<T: DeserializeOwned>(value: Json) -> Result<T, ProtocolError> {
    serde_json::from_value(value).map_err(|_| ProtocolError::new(ERR_INVALID_ARGUMENT))
}

fn to_json<T: Serialize>(value: T) -> Json {
    serde_json::to_value(value).unwrap_or(Json::Null)
}

/// Test helper to build a role record.
pub fn role_record(
    role: &str,
    uid: u32,
    process: crate::protocol::ProcessRef,
    login: Option<Ref>,
    context: Option<crate::protocol::Context>,
    expires_at_ns: u64,
) -> RoleRecord {
    RoleRecord {
        role: role.to_string(),
        uid,
        process,
        launch_generation: "launch-1".into(),
        issuer_generation: "issuer-1".into(),
        expires_at_ns,
        login,
        context,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::{FixtureBackend, GraphSnapshot, SharedBackend};
    use crate::identity::{ClosedRoleIssuer, ManualClock, ProcLiveness};
    use crate::supervisor::{SupervisorClient, SupervisorConfig};
    use std::sync::atomic::AtomicBool;

    fn authority_with_open_gate() -> Arc<AudioAuthority> {
        let backend: SharedBackend = Arc::new(FixtureBackend::new(GraphSnapshot::empty()));
        let authority = Arc::new(AudioAuthority::new(
            backend,
            Arc::new(ManualClock::new(1)),
            Arc::new(ProcLiveness),
            GraphSnapshot::empty(),
            true,
            Arc::new(ClosedRoleIssuer),
        ));
        let client = SupervisorClient::new(SupervisorConfig {
            socket_path: PathBuf::from("/nonexistent/luwe-audio-supervisor/control.sock"),
            boot_id: "a".repeat(32),
            group: "b".repeat(32),
            process: current_process_ref_for_test(),
            uid: unsafe { libc::geteuid() },
            invocation_id: Some("c".repeat(32)),
            expected_supervisor_uid: Some(unsafe { libc::geteuid() }),
            expected_supervisor_invocation: Some("d".repeat(32)),
            call_timeout: Duration::from_millis(50),
        });
        authority.set_supervisor(Arc::new(client));
        authority.mark_admission_open_for_test();
        authority
    }

    fn current_process_ref_for_test() -> ProcessRef {
        crate::identity::current_process_ref().expect("current process identity")
    }

    #[test]
    fn media_fd_write_holds_the_generation_gate_until_the_send_returns() {
        let authority = authority_with_open_gate();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let seal_done = Arc::new(AtomicBool::new(false));
        let sender = thread::spawn({
            let authority = authority.clone();
            move || {
                deliver_media_fd_response(&authority, None, || {
                    entered_tx.send(()).expect("signal blocked write");
                    release_rx.recv().expect("wait for write release");
                    Ok(())
                })
            }
        });
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the media fd write must start");
        let sealing = thread::spawn({
            let authority = authority.clone();
            let seal_done = seal_done.clone();
            move || {
                authority.begin_local_seal("seal during media fd write");
                seal_done.store(true, Ordering::SeqCst);
            }
        });
        thread::sleep(Duration::from_millis(50));
        assert!(
            !seal_done.load(Ordering::SeqCst),
            "a seal must not interleave between the gate check and the SCM_RIGHTS write"
        );
        release_tx.send(()).expect("release the media fd write");
        assert!(
            matches!(sender.join().expect("sender thread"), FdDelivery::Sent),
            "an open generation must deliver the media fd"
        );
        sealing.join().expect("seal thread");
        assert!(
            authority.effects_sealed(),
            "the seal must complete once the SCM_RIGHTS write is done"
        );
    }

    #[test]
    fn media_fd_write_never_reaches_the_socket_after_the_generation_is_sealed() {
        let authority = authority_with_open_gate();
        authority.begin_local_seal("sealed before media fd delivery");
        let called = AtomicBool::new(false);
        let outcome = deliver_media_fd_response(&authority, None, || {
            called.store(true, Ordering::SeqCst);
            Ok(())
        });
        assert!(
            !called.load(Ordering::SeqCst),
            "a sealed generation must not run the SCM_RIGHTS write"
        );
        match outcome {
            FdDelivery::Sealed(error) => {
                assert_eq!(error.code, crate::protocol::ERR_AUTHORITY_UNAVAILABLE)
            }
            _ => panic!("a sealed generation must refuse the media fd delivery"),
        }
    }
}
