use std::ffi::CString;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use crate::protocol::MAX_PACKET_BYTES;

pub const SOCKET_FILE_MODE: u32 = 0o660;
pub const SOCKET_DIRECTORY_MODE: u32 = 0o710;
const LISTEN_BACKLOG: i32 = 64;
const SEND_TIMEOUT_MS: u64 = 100;
const MAX_UNIX_SOCKET_PATH_BYTES: usize = 107;
const CONTROL_BUFFER_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCredentials {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

pub fn message_subject_matches(
    connection_peer: &PeerCredentials,
    message_credentials: Option<&PeerCredentials>,
) -> bool {
    message_credentials == Some(connection_peer)
}

#[derive(Debug)]
pub struct ReceivedPacket {
    pub payload: Vec<u8>,
    pub credentials: Option<PeerCredentials>,
    pub fds: Vec<OwnedFd>,
}

#[derive(Debug)]
pub enum RecvOutcome {
    Packet(ReceivedPacket),
    WouldBlock,
    Closed,
}

pub fn bind_seqpacket_listener(path: &Path, group: &str) -> io::Result<OwnedFd> {
    let path_bytes = path.as_os_str().as_bytes();
    if path_bytes.is_empty()
        || path_bytes.len() > MAX_UNIX_SOCKET_PATH_BYTES
        || path_bytes.contains(&0)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket path length is invalid for AF_UNIX",
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "socket path has no parent"))?;
    let parent_meta = std::fs::symlink_metadata(parent)?;
    if !parent_meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket parent is not a directory",
        ));
    }
    let effective_uid = unsafe { libc::geteuid() };
    if parent_meta.mode() & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "socket parent directory is group- or world-writable",
        ));
    }
    if parent_meta.uid() != effective_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "socket parent directory must be owned by the publisher",
        ));
    }
    let group_id = lookup_group_id(group)?;
    let parent_bytes = parent.as_os_str().as_bytes();
    let parent_c = CString::new(parent_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "socket parent contains NUL"))?;
    let dir_chown = unsafe { libc::chown(parent_c.as_ptr(), libc::uid_t::MAX, group_id) };
    if dir_chown != 0 {
        return Err(io::Error::last_os_error());
    }
    std::fs::set_permissions(
        parent,
        std::fs::Permissions::from_mode(SOCKET_DIRECTORY_MODE),
    )?;
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.file_type().is_socket() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "socket path exists and is not a socket",
                ));
            }
            if metadata.uid() != effective_uid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "existing socket is owned by another user",
                ));
            }
            if is_listener_alive(path)? {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "another publisher is already serving this socket",
                ));
            }
            std::fs::remove_file(path)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let raw_fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let mut address: libc::sockaddr_un = unsafe { zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (slot, byte) in address.sun_path.iter_mut().zip(path_bytes.iter()) {
        *slot = *byte as libc::c_char;
    }
    let address_length = sockaddr_length(&address, path_bytes.len());
    let bind_result = unsafe {
        libc::bind(
            owned.as_raw_fd(),
            &address as *const libc::sockaddr_un as *const libc::sockaddr,
            address_length,
        )
    };
    if bind_result != 0 {
        return Err(io::Error::last_os_error());
    }
    let path_c = CString::new(path_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "socket path contains NUL"))?;
    let chown_result = unsafe { libc::chown(path_c.as_ptr(), libc::uid_t::MAX, group_id) };
    if chown_result != 0 {
        let error = io::Error::last_os_error();
        let _ = std::fs::remove_file(path);
        return Err(error);
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(SOCKET_FILE_MODE))?;
    let passcred: libc::c_int = 1;
    let passcred_result = unsafe {
        libc::setsockopt(
            owned.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PASSCRED,
            &passcred as *const libc::c_int as *const libc::c_void,
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if passcred_result != 0 {
        let error = io::Error::last_os_error();
        let _ = std::fs::remove_file(path);
        return Err(error);
    }
    let listen_result = unsafe { libc::listen(owned.as_raw_fd(), LISTEN_BACKLOG) };
    if listen_result != 0 {
        let error = io::Error::last_os_error();
        let _ = std::fs::remove_file(path);
        return Err(error);
    }
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_socket()
        || metadata.uid() != effective_uid
        || metadata.gid() != group_id
        || metadata.mode() & 0o7777 != SOCKET_FILE_MODE
    {
        let _ = std::fs::remove_file(path);
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "published socket does not match protected ownership or mode",
        ));
    }
    let parent_metadata = std::fs::symlink_metadata(parent)?;
    if parent_metadata.uid() != effective_uid
        || parent_metadata.gid() != group_id
        || parent_metadata.mode() & 0o7777 != SOCKET_DIRECTORY_MODE
    {
        let _ = std::fs::remove_file(path);
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "socket directory does not grant only the consumer group traversal",
        ));
    }
    Ok(owned)
}

fn sockaddr_length(address: &libc::sockaddr_un, path_len: usize) -> libc::socklen_t {
    let base = (&address.sun_path as *const _ as usize) - (address as *const _ as usize);
    (base + path_len + 1) as libc::socklen_t
}

fn is_listener_alive(path: &Path) -> io::Result<bool> {
    let raw_fd =
        unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let bytes = path.as_os_str().as_bytes();
    let mut address: libc::sockaddr_un = unsafe { zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (slot, byte) in address.sun_path.iter_mut().zip(bytes.iter()) {
        *slot = *byte as libc::c_char;
    }
    let length = sockaddr_length(&address, bytes.len());
    let result = unsafe {
        libc::connect(
            owned.as_raw_fd(),
            &address as *const libc::sockaddr_un as *const libc::sockaddr,
            length,
        )
    };
    if result == 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::ECONNREFUSED) | Some(libc::ENOENT) => Ok(false),
        _ => Err(error),
    }
}

fn lookup_group_id(group: &str) -> io::Result<u32> {
    let name = CString::new(group)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "group name contains NUL"))?;
    let entry = unsafe { libc::getgrnam(name.as_ptr()) };
    if entry.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("group {group} does not exist"),
        ));
    }
    let group_id = unsafe { (*entry).gr_gid };
    Ok(group_id)
}

pub fn connect_seqpacket(path: &Path) -> io::Result<OwnedFd> {
    let path_bytes = path.as_os_str().as_bytes();
    if path_bytes.is_empty()
        || path_bytes.len() > MAX_UNIX_SOCKET_PATH_BYTES
        || path_bytes.contains(&0)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket path length is invalid for AF_UNIX",
        ));
    }
    let raw_fd =
        unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let mut address: libc::sockaddr_un = unsafe { zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (slot, byte) in address.sun_path.iter_mut().zip(path_bytes.iter()) {
        *slot = *byte as libc::c_char;
    }
    let length = sockaddr_length(&address, path_bytes.len());
    let result = unsafe {
        libc::connect(
            owned.as_raw_fd(),
            &address as *const libc::sockaddr_un as *const libc::sockaddr,
            length,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    set_send_timeout(owned.as_raw_fd(), Duration::from_millis(SEND_TIMEOUT_MS))?;
    Ok(owned)
}

pub fn enable_passcred(fd: RawFd) -> io::Result<()> {
    let passcred: libc::c_int = 1;
    let result = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PASSCRED,
            &passcred as *const libc::c_int as *const libc::c_void,
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn peer_credentials(fd: RawFd) -> io::Result<PeerCredentials> {
    let mut credentials: libc::ucred = unsafe { zeroed() };
    let mut credentials_length = size_of::<libc::ucred>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut credentials as *mut libc::ucred as *mut libc::c_void,
            &mut credentials_length,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(PeerCredentials {
        pid: credentials.pid.max(0) as u32,
        uid: credentials.uid,
        gid: credentials.gid,
    })
}

/// Client-side verification of a protected SOCK_SEQPACKET endpoint: the path
/// is the socket owned by the configured authority uid and group with mode
/// 0660, inside a 0710 directory owned by the same identity.
pub fn verify_protected_socket(
    path: &Path,
    expected_owner_uid: u32,
    group: &str,
) -> io::Result<()> {
    let group_id = lookup_group_id(group)?;
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "protected endpoint is not a socket",
        ));
    }
    if metadata.uid() != expected_owner_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "protected socket owner does not match the configured authority",
        ));
    }
    if metadata.gid() != group_id || metadata.mode() & 0o7777 != SOCKET_FILE_MODE {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "protected socket group or mode does not match 0660",
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "socket path has no parent"))?;
    let parent_metadata = std::fs::symlink_metadata(parent)?;
    if !parent_metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "protected socket parent is not a directory",
        ));
    }
    if parent_metadata.uid() != expected_owner_uid
        || parent_metadata.gid() != group_id
        || parent_metadata.mode() & 0o7777 != SOCKET_DIRECTORY_MODE
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "protected socket directory owner, group or 0710 mode does not match",
        ));
    }
    Ok(())
}

pub fn accept_peer(listener: &OwnedFd) -> io::Result<(OwnedFd, PeerCredentials)> {
    let mut address: libc::sockaddr_un = unsafe { zeroed() };
    let mut length = size_of::<libc::sockaddr_un>() as libc::socklen_t;
    let raw_fd = unsafe {
        libc::accept4(
            listener.as_raw_fd(),
            &mut address as *mut libc::sockaddr_un as *mut libc::sockaddr,
            &mut length,
            libc::SOCK_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    set_send_timeout(owned.as_raw_fd(), Duration::from_millis(SEND_TIMEOUT_MS))?;
    let peer = peer_credentials(owned.as_raw_fd())?;
    Ok((owned, peer))
}

fn set_send_timeout(fd: RawFd, timeout: Duration) -> io::Result<()> {
    let value = libc::timeval {
        tv_sec: timeout.as_secs() as libc::time_t,
        tv_usec: timeout.subsec_micros() as libc::suseconds_t,
    };
    let result = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            &value as *const libc::timeval as *const libc::c_void,
            size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[repr(C, align(8))]
struct ControlBuffer([u8; CONTROL_BUFFER_BYTES]);

pub fn recv_packet(fd: RawFd) -> io::Result<RecvOutcome> {
    recv_packet_with_limit(fd, MAX_PACKET_BYTES)
}

pub fn recv_packet_with_limit(fd: RawFd, max_bytes: usize) -> io::Result<RecvOutcome> {
    let mut payload = vec![0u8; max_bytes + 1];
    let mut iovec = libc::iovec {
        iov_base: payload.as_mut_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    let mut control = ControlBuffer([0u8; CONTROL_BUFFER_BYTES]);
    let mut header: libc::msghdr = unsafe { zeroed() };
    header.msg_iov = &mut iovec;
    header.msg_iovlen = 1;
    header.msg_control = control.0.as_mut_ptr() as *mut libc::c_void;
    header.msg_controllen = control.0.len();
    let received =
        unsafe { libc::recvmsg(fd, &mut header, libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC) };
    if received < 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::WouldBlock {
            return Ok(RecvOutcome::WouldBlock);
        }
        if error.kind() == io::ErrorKind::Interrupted {
            return recv_packet_with_limit(fd, max_bytes);
        }
        return Err(error);
    }
    // The kernel already installed any delivered descriptors in this process;
    // take ownership of them before any early return so rejection paths close
    // them instead of leaking the publisher's descriptor table.
    let (credentials, fds) = parse_control_messages(&header);
    if received == 0 {
        return Ok(RecvOutcome::Closed);
    }
    if header.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "packet exceeded the size or control message limit",
        ));
    }
    payload.truncate(received as usize);
    Ok(RecvOutcome::Packet(ReceivedPacket {
        payload,
        credentials,
        fds,
    }))
}

fn parse_control_messages(header: &libc::msghdr) -> (Option<PeerCredentials>, Vec<OwnedFd>) {
    let mut credentials = None;
    let mut fds = Vec::new();
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(header);
        while !cmsg.is_null() {
            let cmsg_ref = &*cmsg;
            if cmsg_ref.cmsg_level == libc::SOL_SOCKET {
                match cmsg_ref.cmsg_type {
                    libc::SCM_CREDENTIALS => {
                        let minimum = libc::CMSG_LEN(size_of::<libc::ucred>() as u32) as usize;
                        if (cmsg_ref.cmsg_len as usize) >= minimum {
                            let data = libc::CMSG_DATA(cmsg);
                            let mut cred: libc::ucred = zeroed();
                            std::ptr::copy_nonoverlapping(
                                data,
                                &mut cred as *mut libc::ucred as *mut u8,
                                size_of::<libc::ucred>(),
                            );
                            credentials = Some(PeerCredentials {
                                pid: cred.pid.max(0) as u32,
                                uid: cred.uid,
                                gid: cred.gid,
                            });
                        }
                    }
                    libc::SCM_RIGHTS => {
                        let header_len = libc::CMSG_LEN(0) as usize;
                        let data = libc::CMSG_DATA(cmsg);
                        let data_len = (cmsg_ref.cmsg_len as usize).saturating_sub(header_len);
                        let count = data_len / size_of::<libc::c_int>();
                        for index in 0..count {
                            let mut raw_fd: libc::c_int = -1;
                            std::ptr::copy_nonoverlapping(
                                data.add(index * size_of::<libc::c_int>()),
                                &mut raw_fd as *mut libc::c_int as *mut u8,
                                size_of::<libc::c_int>(),
                            );
                            if raw_fd >= 0 {
                                fds.push(OwnedFd::from_raw_fd(raw_fd));
                            }
                        }
                    }
                    _ => {}
                }
            }
            cmsg = libc::CMSG_NXTHDR(header, cmsg);
        }
    }
    (credentials, fds)
}

pub fn send_packet(fd: RawFd, payload: &[u8]) -> io::Result<()> {
    let sent = unsafe {
        libc::send(
            fd,
            payload.as_ptr() as *const libc::c_void,
            payload.len(),
            libc::MSG_NOSIGNAL,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    if sent as usize != payload.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "seqpacket send was truncated",
        ));
    }
    Ok(())
}

pub fn poll_fds(fds: &mut [libc::pollfd], timeout_ms: i32) -> io::Result<usize> {
    let result = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout_ms) };
    if result < 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            return Ok(0);
        }
        return Err(error);
    }
    Ok(result as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn temp_dir(_name: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "lmg-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn current_group_name() -> String {
        let group_id = unsafe { libc::getegid() };
        let entry = unsafe { libc::getgrgid(group_id) };
        assert!(!entry.is_null());
        let name = unsafe { std::ffi::CStr::from_ptr((*entry).gr_name) };
        name.to_string_lossy().into_owned()
    }

    #[test]
    fn message_subject_requires_exact_fixed_connection_peer() {
        let peer = PeerCredentials {
            pid: 100,
            uid: 1000,
            gid: 1000,
        };
        assert!(message_subject_matches(&peer, Some(&peer)));
        assert!(!message_subject_matches(&peer, None));
        for changed in [
            PeerCredentials { pid: 101, ..peer },
            PeerCredentials { uid: 1001, ..peer },
            PeerCredentials { gid: 1001, ..peer },
        ] {
            assert!(!message_subject_matches(&peer, Some(&changed)));
        }
    }

    #[test]
    fn listener_rejects_live_duplicate_and_replaces_stale_socket_file() {
        let dir = temp_dir("listener");
        let path = dir.join("control.sock");
        let group = current_group_name();
        let listener = bind_seqpacket_listener(&path, &group).expect("bind");
        let metadata = fs::symlink_metadata(&path).expect("socket metadata");
        assert!(metadata.file_type().is_socket());
        assert_eq!(metadata.mode() & 0o7777, 0o660);
        let directory_metadata = fs::symlink_metadata(&dir).expect("directory metadata");
        assert_eq!(directory_metadata.mode() & 0o7777, 0o710);
        assert_eq!(directory_metadata.uid(), unsafe { libc::geteuid() });
        assert_eq!(directory_metadata.gid(), metadata.gid());
        let duplicate = bind_seqpacket_listener(&path, &group);
        assert!(matches!(
            duplicate,
            Err(error) if error.kind() == io::ErrorKind::AddrInUse
        ));
        drop(listener);
        let rebound = bind_seqpacket_listener(&path, &group).expect("replace stale socket");
        drop(rebound);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejected_packets_release_delivered_descriptors() {
        let mut pipe_descriptors = [0 as libc::c_int; 2];
        assert_eq!(
            unsafe { libc::pipe2(pipe_descriptors.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        let mut pipe_stat: libc::stat = unsafe { zeroed() };
        assert_eq!(
            unsafe { libc::fstat(pipe_descriptors[0], &mut pipe_stat) },
            0
        );
        let pipe_inode = pipe_stat.st_ino as u64;
        let baseline = open_descriptors_for_inode(pipe_inode);
        assert_eq!(baseline, 2, "one read and one write descriptor");

        let mut sockets = [0 as libc::c_int; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                    0,
                    sockets.as_mut_ptr(),
                )
            },
            0
        );
        send_descriptor(sockets[0], &[], pipe_descriptors[0]);
        assert!(matches!(
            recv_packet(sockets[1]).expect("receive zero-length packet"),
            RecvOutcome::Closed
        ));
        assert_eq!(
            open_descriptors_for_inode(pipe_inode),
            baseline,
            "zero-length rejection leaked a delivered descriptor"
        );

        let oversized = vec![b'x'; MAX_PACKET_BYTES + 8];
        send_descriptor(sockets[0], &oversized, pipe_descriptors[0]);
        assert!(recv_packet(sockets[1]).is_err());
        assert_eq!(
            open_descriptors_for_inode(pipe_inode),
            baseline,
            "oversized rejection leaked a delivered descriptor"
        );

        send_descriptor(sockets[0], b"{}", pipe_descriptors[0]);
        match recv_packet(sockets[1]).expect("receive packet with descriptor") {
            RecvOutcome::Packet(packet) => {
                assert_eq!(packet.fds.len(), 1);
                assert_eq!(open_descriptors_for_inode(pipe_inode), baseline + 1);
            }
            other => panic!("expected packet with descriptor, got {other:?}"),
        }
        assert_eq!(open_descriptors_for_inode(pipe_inode), baseline);

        unsafe {
            libc::close(sockets[0]);
            libc::close(sockets[1]);
            libc::close(pipe_descriptors[0]);
            libc::close(pipe_descriptors[1]);
        }
    }

    #[test]
    fn listener_rejects_non_socket_paths_and_writable_parent_directories() {
        let dir = temp_dir("guard");
        let file_path = dir.join("not-a-socket");
        fs::write(&file_path, b"x").expect("write");
        assert!(bind_seqpacket_listener(&file_path, &current_group_name()).is_err());

        let open_dir = temp_dir("open-parent");
        fs::set_permissions(&open_dir, fs::Permissions::from_mode(0o777)).expect("mode");
        assert!(
            bind_seqpacket_listener(&open_dir.join("control.sock"), &current_group_name()).is_err()
        );
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&open_dir);
    }

    fn send_descriptor(socket: RawFd, payload: &[u8], descriptor: RawFd) {
        let mut iovec = libc::iovec {
            iov_base: payload.as_ptr() as *mut libc::c_void,
            iov_len: payload.len(),
        };
        let mut control = [0u8; 64];
        let mut header: libc::msghdr = unsafe { zeroed() };
        header.msg_iov = &mut iovec;
        header.msg_iovlen = 1;
        let space = unsafe { libc::CMSG_SPACE(size_of::<libc::c_int>() as u32) as usize };
        assert!(space <= control.len());
        header.msg_control = control.as_mut_ptr() as *mut libc::c_void;
        header.msg_controllen = space;
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&header);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<libc::c_int>() as u32) as usize;
            let data = libc::CMSG_DATA(cmsg);
            std::ptr::copy_nonoverlapping(
                &descriptor as *const libc::c_int as *const u8,
                data,
                size_of::<libc::c_int>(),
            );
        }
        let sent = unsafe { libc::sendmsg(socket, &header, libc::MSG_NOSIGNAL) };
        assert!(
            sent >= 0,
            "sendmsg failed: {}",
            std::io::Error::last_os_error()
        );
    }

    fn open_descriptors_for_inode(inode: u64) -> usize {
        let target = format!("pipe:[{inode}]");
        let mut count = 0;
        let entries = fs::read_dir("/proc/self/fd").expect("read fd table");
        for entry in entries.flatten() {
            if let Ok(link) = fs::read_link(entry.path()) {
                if link.to_string_lossy() == target {
                    count += 1;
                }
            }
        }
        count
    }
}
