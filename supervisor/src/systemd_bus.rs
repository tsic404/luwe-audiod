//! Minimal D-Bus client for the systemd manager's `KillUnit` method on the
//! private manager socket. Only the fixed framing needed to submit one kill
//! and read its reply is implemented.

use std::io::{Read, Write};
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

const HEADER_LEN: usize = 16;
const TYPE_METHOD_CALL: u8 = 1;
const TYPE_METHOD_RETURN: u8 = 2;
const TYPE_ERROR: u8 = 3;
const TYPE_SIGNAL: u8 = 4;
const PROTOCOL_VERSION: u8 = 1;
const FIELD_PATH: u8 = 1;
const FIELD_INTERFACE: u8 = 2;
const FIELD_MEMBER: u8 = 3;
const FIELD_ERROR_NAME: u8 = 4;
const FIELD_REPLY_SERIAL: u8 = 5;
const FIELD_DESTINATION: u8 = 6;
const FIELD_SENDER: u8 = 7;
const FIELD_SIGNATURE: u8 = 8;
const FIELD_UNIX_FDS: u8 = 9;
const SYSTEMD_MANAGER_PATH: &str = "/org/freedesktop/systemd1";
const SYSTEMD_MANAGER_INTERFACE: &str = "org.freedesktop.systemd1.Manager";
const SYSTEMD_DESTINATION: &str = "org.freedesktop.systemd1";
const KILL_UNIT_SIGNATURE: &str = "ssi";
const KILL_WHOM_ALL: &str = "all";
const MAX_AUTH_LINE: usize = 256;
const MAX_MESSAGE_LEN: usize = 64 * 1024;
const POLL_SLICE: Duration = Duration::from_millis(5);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PeerIdentity {
    pub(crate) uid: u32,
    pub(crate) pid: i32,
    pub(crate) comm: String,
}

impl PeerIdentity {
    pub(crate) fn systemd_manager() -> Self {
        Self {
            uid: 0,
            pid: 1,
            comm: "systemd".to_string(),
        }
    }

    #[cfg(test)]
    pub(crate) fn current_process() -> Self {
        let comm = std::fs::read_to_string("/proc/self/comm")
            .map(|value| value.trim_end_matches('\n').to_string())
            .unwrap_or_default();
        // SAFETY: geteuid reads only process credentials and has no preconditions.
        Self {
            uid: unsafe { libc::geteuid() },
            pid: std::process::id() as i32,
            comm,
        }
    }
}

pub(crate) struct ManagerConnection {
    stream: UnixStream,
    next_serial: u32,
}

pub(crate) struct PreparedKillUnit {
    pub(crate) serial: u32,
    message: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KillExchangeOutcome {
    Committed,
    Expired,
    Unconfirmed,
    NotIssued,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KillExchange {
    pub(crate) outcome: KillExchangeOutcome,
    pub(crate) reason: Option<String>,
    pub(crate) send_stage: &'static str,
    pub(crate) write_started_at_ns: Option<u64>,
    pub(crate) write_completed_at_ns: Option<u64>,
    pub(crate) bytes_written: usize,
    pub(crate) reply_observed_at_ns: Option<u64>,
    pub(crate) validation_completed_at_ns: Option<u64>,
}

impl KillExchange {
    fn new() -> Self {
        Self {
            outcome: KillExchangeOutcome::Unconfirmed,
            reason: None,
            send_stage: "not_started",
            write_started_at_ns: None,
            write_completed_at_ns: None,
            bytes_written: 0,
            reply_observed_at_ns: None,
            validation_completed_at_ns: None,
        }
    }
}

pub(crate) trait KillChannel {
    fn wait_writable(&mut self, timeout: Duration) -> Result<bool, String>;
    fn wait_readable(&mut self, timeout: Duration) -> Result<bool, String>;
    fn send_chunk(&mut self, bytes: &[u8]) -> std::io::Result<usize>;
    fn recv_chunk(&mut self, buf: &mut [u8]) -> std::io::Result<usize>;
    fn close(&mut self);
}

struct UnixKillChannel<'a> {
    stream: &'a UnixStream,
    closed: bool,
}

impl<'a> UnixKillChannel<'a> {
    fn new(stream: &'a UnixStream) -> Result<Self, String> {
        let fd = stream.as_raw_fd();
        // SAFETY: fd is an open socket descriptor.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(format!(
                "cannot read systemd manager socket flags: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: fd is open and O_NONBLOCK is a valid status flag.
        let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        if rc < 0 {
            return Err(format!(
                "cannot make systemd manager socket non-blocking: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(Self {
            stream,
            closed: false,
        })
    }

    fn fd(&self) -> RawFd {
        self.stream.as_raw_fd()
    }
}

impl KillChannel for UnixKillChannel<'_> {
    fn wait_writable(&mut self, timeout: Duration) -> Result<bool, String> {
        poll_fd(self.fd(), libc::POLLOUT, timeout)
    }

    fn wait_readable(&mut self, timeout: Duration) -> Result<bool, String> {
        poll_fd(self.fd(), libc::POLLIN, timeout)
    }

    fn send_chunk(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        // SAFETY: bytes is a valid buffer and fd is an open socket.
        let rc = unsafe {
            libc::send(
                self.fd(),
                bytes.as_ptr().cast(),
                bytes.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        if rc < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(rc as usize)
        }
    }

    fn recv_chunk(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        // SAFETY: buf is a valid writable buffer and fd is an open socket.
        let rc = unsafe { libc::recv(self.fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if rc < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(rc as usize)
        }
    }

    fn close(&mut self) {
        if !self.closed {
            // SAFETY: shutting down an open descriptor reports nothing needed here.
            let _ = unsafe { libc::shutdown(self.fd(), libc::SHUT_RDWR) };
            self.closed = true;
        }
    }
}

fn poll_fd(fd: RawFd, events: libc::c_short, timeout: Duration) -> Result<bool, String> {
    let mut millis = timeout.as_millis().min(i32::MAX as u128) as i32;
    if !timeout.is_zero() && millis == 0 {
        millis = 1;
    }
    loop {
        let mut poll_fd = libc::pollfd {
            fd,
            events,
            revents: 0,
        };
        // SAFETY: poll_fd is one valid pollfd structure.
        let rc = unsafe { libc::poll(&mut poll_fd, 1, millis) };
        if rc < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("systemd manager socket poll failed: {error}"));
        }
        return Ok(rc > 0 && (poll_fd.revents & (events | libc::POLLERR | libc::POLLHUP)) != 0);
    }
}

impl ManagerConnection {
    pub(crate) fn connect(
        path: &Path,
        timeout: Duration,
        expected_peer: &PeerIdentity,
    ) -> Result<Self, String> {
        let mut stream = UnixStream::connect(path).map_err(|error| {
            format!(
                "cannot connect to systemd manager socket {}: {error}",
                path.display()
            )
        })?;
        verify_peer(&stream, expected_peer)?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|error| format!("cannot bound systemd manager reads: {error}"))?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|error| format!("cannot bound systemd manager writes: {error}"))?;
        authenticate(&mut stream)?;
        Ok(Self {
            stream,
            next_serial: 1,
        })
    }

    pub(crate) fn prepare_kill_unit(&mut self, unit: &str, signal: i32) -> PreparedKillUnit {
        let serial = self.next_serial;
        self.next_serial = self.next_serial.wrapping_add(1).max(1);
        PreparedKillUnit {
            serial,
            message: encode_kill_unit(serial, unit, KILL_WHOM_ALL, signal),
        }
    }

    pub(crate) fn submit_prepared_kill(
        &mut self,
        prepared: &PreparedKillUnit,
        deadline_ns: u64,
        now_ns: &dyn Fn() -> u64,
    ) -> Result<KillExchange, String> {
        let channel = UnixKillChannel::new(&self.stream)?;
        Ok(exchange_prepared_kill::<UnixKillChannel<'_>>(
            channel,
            prepared,
            deadline_ns,
            now_ns,
        ))
    }
}

pub(crate) fn exchange_prepared_kill<C: KillChannel>(
    mut channel: C,
    prepared: &PreparedKillUnit,
    deadline_ns: u64,
    now_ns: &dyn Fn() -> u64,
) -> KillExchange {
    let mut report = KillExchange::new();
    let mut offset = 0usize;
    while offset < prepared.message.len() {
        // The sample used to decide whether a byte may be written is also the
        // recorded send start; a later sample must never observe expiry and
        // still proceed with the same write.
        let sampled_at_ns = now_ns();
        if sampled_at_ns >= deadline_ns {
            abandon_after_deadline(&mut report, offset, &mut channel);
            return report;
        }
        if report.write_started_at_ns.is_none() {
            report.write_started_at_ns = Some(sampled_at_ns);
        }
        report.send_stage = "writing";
        match channel.send_chunk(&prepared.message[offset..]) {
            Ok(0) => {
                report.reason = Some(format!("KillUnit send made no progress at byte {offset}"));
                report.outcome = if offset == 0 {
                    KillExchangeOutcome::NotIssued
                } else {
                    KillExchangeOutcome::Unconfirmed
                };
                report.bytes_written = offset;
                channel.close();
                return report;
            }
            Ok(written) => {
                offset += written.min(prepared.message.len() - offset);
                report.bytes_written = offset;
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                // Non-blocking sends never wait for writability past the
                // verified deadline; each short poll is followed by a fresh
                // deadline check before any continuation write.
                let remaining_ns = deadline_ns.saturating_sub(now_ns());
                if remaining_ns == 0 {
                    abandon_after_deadline(&mut report, offset, &mut channel);
                    return report;
                }
                let slice = Duration::from_nanos(remaining_ns).min(POLL_SLICE);
                if let Err(error) = channel.wait_writable(slice) {
                    report.reason = Some(format!(
                        "KillUnit send could not wait for writability at byte {offset}: {error}"
                    ));
                    report.outcome = if offset == 0 {
                        KillExchangeOutcome::NotIssued
                    } else {
                        KillExchangeOutcome::Unconfirmed
                    };
                    report.bytes_written = offset;
                    channel.close();
                    return report;
                }
            }
            Err(error) => {
                report.reason = Some(format!("KillUnit send failed at byte {offset}: {error}"));
                report.outcome = if offset == 0 {
                    KillExchangeOutcome::NotIssued
                } else {
                    KillExchangeOutcome::Unconfirmed
                };
                report.bytes_written = offset;
                channel.close();
                return report;
            }
        }
    }
    report.bytes_written = prepared.message.len();
    let write_completed_at_ns = now_ns();
    report.write_completed_at_ns = Some(write_completed_at_ns);
    report.send_stage = "written";
    if write_completed_at_ns >= deadline_ns {
        report.outcome = KillExchangeOutcome::Unconfirmed;
        report.reason = Some(
            "the complete KillUnit frame was written at or after the verified deadline".into(),
        );
        channel.close();
        return report;
    }
    report.send_stage = "awaiting_reply";
    for _ in 0..4 {
        let message = match read_message_before(&mut channel, deadline_ns, now_ns) {
            Ok(message) => message,
            Err(ReadFailure::Deadline) => {
                report.outcome = KillExchangeOutcome::Unconfirmed;
                report.reason =
                    Some("no KillUnit reply was confirmed before the verified deadline".into());
                channel.close();
                return report;
            }
            Err(ReadFailure::Io(error)) => {
                report.outcome = KillExchangeOutcome::Unconfirmed;
                report.reason = Some(format!("cannot read KillUnit reply: {error}"));
                channel.close();
                return report;
            }
        };
        let observed_at_ns = now_ns();
        let parsed = parse_reply(&message, prepared.serial);
        if matches!(&parsed, Ok(None)) {
            if observed_at_ns >= deadline_ns {
                report.outcome = KillExchangeOutcome::Unconfirmed;
                report.reason = Some(
                    "only non-reply manager frames were observed before the verified deadline"
                        .into(),
                );
                channel.close();
                return report;
            }
            report.send_stage = "skipped_signal";
            continue;
        }
        if observed_at_ns >= deadline_ns {
            report.reply_observed_at_ns = Some(observed_at_ns);
            report.outcome = KillExchangeOutcome::Unconfirmed;
            report.reason =
                Some("KillUnit reply was observed at or after the verified deadline".into());
            channel.close();
            return report;
        }
        match parsed {
            Ok(Some(Ok(()))) => {
                report.reply_observed_at_ns = Some(observed_at_ns);
                let validated_at_ns = now_ns();
                report.validation_completed_at_ns = Some(validated_at_ns);
                if validated_at_ns < deadline_ns {
                    report.outcome = KillExchangeOutcome::Committed;
                    report.reason = None;
                    report.send_stage = "validated";
                } else {
                    report.outcome = KillExchangeOutcome::Unconfirmed;
                    report.reason = Some(
                        "KillUnit reply validation completed at or after the verified deadline"
                            .into(),
                    );
                }
                channel.close();
                return report;
            }
            Ok(Some(Err(error))) => {
                report.reply_observed_at_ns = Some(observed_at_ns);
                report.validation_completed_at_ns = Some(now_ns());
                report.outcome = KillExchangeOutcome::Unconfirmed;
                report.reason = Some(format!("systemd manager rejected KillUnit: {error}"));
                channel.close();
                return report;
            }
            Ok(None) => unreachable!("signals were handled above"),
            Err(error) => {
                report.reply_observed_at_ns = Some(observed_at_ns);
                report.validation_completed_at_ns = Some(now_ns());
                report.outcome = KillExchangeOutcome::Unconfirmed;
                report.reason = Some(format!("systemd manager reply was invalid: {error}"));
                channel.close();
                return report;
            }
        }
    }
    report.outcome = KillExchangeOutcome::Unconfirmed;
    report.reason = Some(format!(
        "systemd manager did not reply to KillUnit with serial {}",
        prepared.serial
    ));
    channel.close();
    report
}

fn abandon_after_deadline<C: KillChannel>(
    report: &mut KillExchange,
    written: usize,
    channel: &mut C,
) {
    report.bytes_written = written;
    if written == 0 {
        report.outcome = KillExchangeOutcome::Expired;
        report.reason =
            Some("verified deadline expired before any KillUnit byte was written".into());
    } else {
        report.outcome = KillExchangeOutcome::Unconfirmed;
        report.reason = Some(format!(
            "abandoned a partial KillUnit frame ({written} bytes written) after the verified deadline"
        ));
        report.send_stage = "partially_written";
    }
    channel.close();
}

fn verify_peer(stream: &UnixStream, expected: &PeerIdentity) -> Result<(), String> {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the stream fd is valid and SO_PEERCRED writes one ucred into the
    // provided buffer.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut credentials as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(format!(
            "cannot read systemd manager peer credentials: {}",
            std::io::Error::last_os_error()
        ));
    }
    if len as usize != std::mem::size_of::<libc::ucred>() {
        return Err(format!(
            "systemd manager peer credentials had unexpected length {len}"
        ));
    }
    if credentials.uid != expected.uid || credentials.pid != expected.pid {
        return Err(format!(
            "refusing systemd manager socket peer uid={} pid={}; expected uid={} pid={}",
            credentials.uid, credentials.pid, expected.uid, expected.pid
        ));
    }
    let comm_path = format!("/proc/{}/comm", credentials.pid);
    let comm = std::fs::read_to_string(&comm_path).map_err(|error| {
        format!("cannot verify systemd manager peer identity via {comm_path}: {error}")
    })?;
    let comm = comm.trim_end_matches('\n');
    if comm != expected.comm {
        return Err(format!(
            "refusing systemd manager socket peer comm {comm:?}; expected {:?}",
            expected.comm
        ));
    }
    Ok(())
}

pub(crate) fn signal_number(signal: &str) -> Result<i32, String> {
    match signal {
        "SIGHUP" => Ok(1),
        "SIGINT" => Ok(2),
        "SIGQUIT" => Ok(3),
        "SIGKILL" => Ok(9),
        "SIGTERM" => Ok(15),
        other => other
            .parse::<i32>()
            .map_err(|_| format!("unsupported signal for KillUnit: {other}")),
    }
}

fn authenticate(stream: &mut UnixStream) -> Result<(), String> {
    stream
        .write_all(&[0])
        .map_err(|error| format!("cannot start systemd manager authentication: {error}"))?;
    // SAFETY: geteuid reads only process credentials and has no preconditions.
    let uid = unsafe { libc::geteuid() }.to_string();
    let mut request = String::from("AUTH EXTERNAL ");
    for byte in uid.bytes() {
        request.push_str(&format!("{byte:02x}"));
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .map_err(|error| format!("cannot send systemd manager authentication: {error}"))?;
    let response = read_line(stream)?;
    if !response.starts_with("OK ") {
        return Err(format!(
            "systemd manager rejected external authentication: {}",
            response.trim()
        ));
    }
    stream
        .write_all(b"BEGIN\r\n")
        .map_err(|error| format!("cannot finish systemd manager authentication: {error}"))
}

fn read_line(stream: &mut UnixStream) -> Result<String, String> {
    let mut bytes = Vec::new();
    let mut byte = [0u8; 1];
    while bytes.len() < MAX_AUTH_LINE {
        stream.read_exact(&mut byte).map_err(|error| {
            format!("cannot read systemd manager authentication reply: {error}")
        })?;
        bytes.push(byte[0]);
        if byte[0] == b'\n' {
            return String::from_utf8(bytes)
                .map_err(|error| format!("systemd manager auth reply was not UTF-8: {error}"));
        }
    }
    Err("systemd manager authentication reply was too long".into())
}

fn encode_kill_unit(serial: u32, unit: &str, whom: &str, signal: i32) -> Vec<u8> {
    let mut fields = Vec::new();
    push_string_field(&mut fields, FIELD_PATH, "o", SYSTEMD_MANAGER_PATH);
    push_string_field(&mut fields, FIELD_INTERFACE, "s", SYSTEMD_MANAGER_INTERFACE);
    push_string_field(&mut fields, FIELD_MEMBER, "s", "KillUnit");
    push_string_field(&mut fields, FIELD_DESTINATION, "s", SYSTEMD_DESTINATION);
    push_signature_field(&mut fields, KILL_UNIT_SIGNATURE);

    let mut body = Vec::new();
    encode_string(&mut body, unit);
    encode_string(&mut body, whom);
    while body.len() % 4 != 0 {
        body.push(0);
    }
    body.extend_from_slice(&signal.to_le_bytes());

    let mut message = Vec::with_capacity(HEADER_LEN + fields.len() + 8 + body.len());
    message.push(b'l');
    message.push(TYPE_METHOD_CALL);
    message.push(0);
    message.push(PROTOCOL_VERSION);
    message.extend_from_slice(&(body.len() as u32).to_le_bytes());
    message.extend_from_slice(&serial.to_le_bytes());
    message.extend_from_slice(&(fields.len() as u32).to_le_bytes());
    message.extend_from_slice(&fields);
    while message.len() % 8 != 0 {
        message.push(0);
    }
    message.extend_from_slice(&body);
    message
}

fn push_string_field(fields: &mut Vec<u8>, code: u8, signature: &str, value: &str) {
    align_bytes(fields, HEADER_LEN, 8);
    fields.push(code);
    fields.push(signature.len() as u8);
    fields.extend_from_slice(signature.as_bytes());
    fields.push(0);
    align_bytes(fields, HEADER_LEN, 4);
    encode_string(fields, value);
}

fn push_signature_field(fields: &mut Vec<u8>, signature: &str) {
    align_bytes(fields, HEADER_LEN, 8);
    fields.push(FIELD_SIGNATURE);
    fields.push(1);
    fields.push(b'g');
    fields.push(0);
    fields.push(signature.len() as u8);
    fields.extend_from_slice(signature.as_bytes());
    fields.push(0);
}

fn encode_string(out: &mut Vec<u8>, value: &str) {
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out.extend_from_slice(&(value.len() as u32).to_le_bytes());
    out.extend_from_slice(value.as_bytes());
    out.push(0);
}

fn align_bytes(bytes: &mut Vec<u8>, base: usize, alignment: usize) {
    while (base + bytes.len()) % alignment != 0 {
        bytes.push(0);
    }
}

fn align_up(value: usize, alignment: usize) -> usize {
    (value + alignment - 1) & !(alignment - 1)
}

#[derive(Clone, Copy)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    fn parse(byte: u8) -> Result<Self, String> {
        match byte {
            b'l' => Ok(Self::Little),
            b'B' => Ok(Self::Big),
            other => Err(format!("unknown D-Bus byte order 0x{other:02x}")),
        }
    }

    fn u32(self, bytes: [u8; 4]) -> u32 {
        match self {
            Self::Little => u32::from_le_bytes(bytes),
            Self::Big => u32::from_be_bytes(bytes),
        }
    }
}

enum ReadFailure {
    Deadline,
    Io(String),
}

fn read_exact_before<C: KillChannel>(
    channel: &mut C,
    buf: &mut [u8],
    deadline_ns: u64,
    now_ns: &dyn Fn() -> u64,
) -> Result<(), ReadFailure> {
    let mut filled = 0usize;
    while filled < buf.len() {
        if now_ns() >= deadline_ns {
            return Err(ReadFailure::Deadline);
        }
        match channel.recv_chunk(&mut buf[filled..]) {
            Ok(0) => {
                return Err(ReadFailure::Io(
                    "systemd manager closed the connection before the reply completed".into(),
                ))
            }
            Ok(read) => filled += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                let remaining_ns = deadline_ns.saturating_sub(now_ns());
                if remaining_ns == 0 {
                    return Err(ReadFailure::Deadline);
                }
                let slice = Duration::from_nanos(remaining_ns).min(POLL_SLICE);
                channel.wait_readable(slice).map_err(ReadFailure::Io)?;
            }
            Err(error) => {
                return Err(ReadFailure::Io(format!(
                    "cannot read systemd manager reply: {error}"
                )))
            }
        }
    }
    Ok(())
}

fn read_message_before<C: KillChannel>(
    channel: &mut C,
    deadline_ns: u64,
    now_ns: &dyn Fn() -> u64,
) -> Result<Vec<u8>, ReadFailure> {
    let mut header = [0u8; HEADER_LEN];
    read_exact_before(channel, &mut header, deadline_ns, now_ns)?;
    let endian = Endian::parse(header[0]).map_err(ReadFailure::Io)?;
    let body_len = endian.u32([header[4], header[5], header[6], header[7]]) as usize;
    let fields_len = endian.u32([header[12], header[13], header[14], header[15]]) as usize;
    let fields_end = HEADER_LEN
        .checked_add(fields_len)
        .ok_or_else(|| ReadFailure::Io("systemd manager reply header length overflowed".into()))?;
    let body_start = align_up(fields_end, 8);
    let total = body_start
        .checked_add(body_len)
        .ok_or_else(|| ReadFailure::Io("systemd manager reply length overflowed".into()))?;
    if total > MAX_MESSAGE_LEN {
        return Err(ReadFailure::Io(format!(
            "systemd manager reply was too large: {total} bytes"
        )));
    }
    let mut message = vec![0u8; total];
    message[..HEADER_LEN].copy_from_slice(&header);
    read_exact_before(channel, &mut message[HEADER_LEN..], deadline_ns, now_ns)?;
    Ok(message)
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8], pos: usize) -> Self {
        Self { bytes, pos }
    }

    fn align(&mut self, alignment: usize) {
        self.pos = align_up(self.pos, alignment);
    }

    fn u8(&mut self) -> Result<u8, String> {
        let value = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| "D-Bus message ended before a byte".to_string())?;
        self.pos += 1;
        Ok(value)
    }

    fn bytes(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "D-Bus message length overflowed".to_string())?;
        let value = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| "D-Bus message ended before a field".to_string())?;
        self.pos = end;
        Ok(value)
    }

    fn u32(&mut self, endian: Endian) -> Result<u32, String> {
        let raw = self.bytes(4)?;
        Ok(endian.u32([raw[0], raw[1], raw[2], raw[3]]))
    }

    fn string(&mut self, endian: Endian) -> Result<String, String> {
        self.align(4);
        let len = self.u32(endian)? as usize;
        let value = self.bytes(len)?;
        if self.u8()? != 0 {
            return Err("D-Bus string was not NUL-terminated".into());
        }
        String::from_utf8(value.to_vec())
            .map_err(|error| format!("D-Bus string was not UTF-8: {error}"))
    }
}

#[derive(Default)]
struct ReplyHeaderFields {
    error_name: Option<String>,
    reply_serial: Option<u32>,
    sender: Option<String>,
    signature: Option<String>,
    seen: u16,
}

fn parse_reply(message: &[u8], expected_serial: u32) -> Result<Option<Result<(), String>>, String> {
    let endian = Endian::parse(message[0])?;
    let message_type = message[1];
    let body_len = endian.u32([message[4], message[5], message[6], message[7]]) as usize;
    let fields_len = endian.u32([message[12], message[13], message[14], message[15]]) as usize;
    let fields_end = HEADER_LEN
        .checked_add(fields_len)
        .ok_or_else(|| "D-Bus header length overflowed".to_string())?;
    let body_start = align_up(fields_end, 8);
    let message_end = body_start
        .checked_add(body_len)
        .ok_or_else(|| "D-Bus message length overflowed".to_string())?;
    if message.len() < message_end {
        return Err("systemd manager reply was shorter than its header declared".into());
    }
    if fields_end > message.len() {
        return Err("systemd manager reply header fields exceed the message".into());
    }
    if message[3] != PROTOCOL_VERSION {
        return Err(format!(
            "systemd manager reply used unsupported D-Bus protocol version {}",
            message[3]
        ));
    }
    let fields = parse_header_fields(message, fields_end, endian)?;
    match message_type {
        TYPE_METHOD_RETURN => match fields.reply_serial {
            Some(serial) if serial == expected_serial => {
                validate_method_return(&fields, body_len)?;
                Ok(Some(Ok(())))
            }
            Some(serial) => Err(format!(
                "KillUnit method return had reply serial {serial}, expected {expected_serial}"
            )),
            None => Err("KillUnit method return was missing its reply serial".into()),
        },
        TYPE_ERROR => match fields.reply_serial {
            Some(serial) if serial == expected_serial => {
                let error = validate_error_reply(
                    &fields,
                    message,
                    body_start,
                    message_end,
                    body_len,
                    endian,
                )?;
                Ok(Some(Err(error)))
            }
            Some(serial) => Err(format!(
                "systemd manager returned an error reply for serial {serial}, expected {expected_serial}"
            )),
            None => Err("systemd manager error reply was missing its reply serial".into()),
        },
        TYPE_SIGNAL => Ok(None),
        other => Err(format!(
            "unexpected D-Bus message type {other} from systemd manager"
        )),
    }
}

fn parse_header_fields(
    message: &[u8],
    fields_end: usize,
    endian: Endian,
) -> Result<ReplyHeaderFields, String> {
    // The cursor is bounded by the declared header field area so a malformed
    // field can never read into header padding or the message body.
    let mut cursor = Cursor::new(&message[..fields_end], HEADER_LEN);
    let mut fields = ReplyHeaderFields::default();
    while cursor.pos < fields_end {
        cursor.align(8);
        if cursor.pos >= fields_end {
            break;
        }
        let code = cursor.u8()?;
        let sig_len = cursor.u8()? as usize;
        let field_signature = cursor.bytes(sig_len)?.to_vec();
        if cursor.u8()? != 0 {
            return Err("D-Bus header field signature was not NUL-terminated".into());
        }
        if field_signature.len() != 1 {
            return Err(format!(
                "D-Bus header field {code} had a malformed signature"
            ));
        }
        let expected_type = match code {
            FIELD_PATH => b'o',
            FIELD_INTERFACE | FIELD_MEMBER | FIELD_ERROR_NAME | FIELD_DESTINATION
            | FIELD_SENDER => b's',
            FIELD_REPLY_SERIAL | FIELD_UNIX_FDS => b'u',
            FIELD_SIGNATURE => b'g',
            _ => return Err(format!("unknown D-Bus header field {code}")),
        };
        if field_signature[0] != expected_type {
            return Err(format!(
                "D-Bus header field {code} had signature '{}' instead of '{}'",
                char::from(field_signature[0]),
                char::from(expected_type)
            ));
        }
        let bit = 1u16 << code;
        if fields.seen & bit != 0 {
            return Err(format!("duplicate D-Bus header field {code}"));
        }
        fields.seen |= bit;
        match expected_type {
            b's' | b'o' => {
                let value = cursor.string(endian)?;
                match code {
                    FIELD_ERROR_NAME => fields.error_name = Some(value),
                    FIELD_SENDER => fields.sender = Some(value),
                    _ => {}
                }
            }
            b'g' => {
                let len = cursor.u8()? as usize;
                let raw = cursor.bytes(len)?.to_vec();
                if cursor.u8()? != 0 {
                    return Err("D-Bus signature header field was not NUL-terminated".into());
                }
                fields.signature = Some(String::from_utf8_lossy(&raw).into_owned());
            }
            b'u' => {
                cursor.align(4);
                let value = cursor.u32(endian)?;
                if code == FIELD_REPLY_SERIAL {
                    fields.reply_serial = Some(value);
                }
            }
            _ => unreachable!(),
        }
    }
    Ok(fields)
}

fn validate_method_return(fields: &ReplyHeaderFields, body_len: usize) -> Result<(), String> {
    let allowed = (1u16 << FIELD_REPLY_SERIAL) | (1u16 << FIELD_SENDER) | (1u16 << FIELD_SIGNATURE);
    if fields.seen & !allowed != 0 {
        return Err("KillUnit method return carried unexpected header fields".into());
    }
    if fields.error_name.is_some() {
        return Err("KillUnit method return carried an error name".into());
    }
    if fields.sender.as_deref() != Some(SYSTEMD_DESTINATION) {
        return Err(format!(
            "KillUnit method return sender {:?} does not match {:?}",
            fields.sender, SYSTEMD_DESTINATION
        ));
    }
    if let Some(signature) = &fields.signature {
        if !signature.is_empty() {
            return Err(format!(
                "KillUnit method return must not carry a return signature, got {signature:?}"
            ));
        }
    }
    if body_len != 0 {
        return Err(format!(
            "KillUnit method return must not carry a body, got {body_len} bytes"
        ));
    }
    Ok(())
}

fn validate_error_reply(
    fields: &ReplyHeaderFields,
    message: &[u8],
    body_start: usize,
    message_end: usize,
    body_len: usize,
    endian: Endian,
) -> Result<String, String> {
    let allowed = (1u16 << FIELD_ERROR_NAME)
        | (1u16 << FIELD_REPLY_SERIAL)
        | (1u16 << FIELD_SENDER)
        | (1u16 << FIELD_SIGNATURE);
    if fields.seen & !allowed != 0 {
        return Err("KillUnit error reply carried unexpected header fields".into());
    }
    if fields.sender.as_deref() != Some(SYSTEMD_DESTINATION) {
        return Err(format!(
            "KillUnit error reply sender {:?} does not match {:?}",
            fields.sender, SYSTEMD_DESTINATION
        ));
    }
    let name = match &fields.error_name {
        Some(name) if !name.is_empty() => name.clone(),
        _ => return Err("KillUnit error reply was missing its error name".into()),
    };
    match (&fields.signature, body_len) {
        (Some(signature), 0) if signature.is_empty() => Ok(format!("KillUnit failed: {name}")),
        (None, 0) => Ok(format!("KillUnit failed: {name}")),
        (Some(signature), body_len) if signature == "s" && body_len > 0 => {
            let mut body = Cursor::new(&message[body_start..message_end], 0);
            let detail = body
                .string(endian)
                .map_err(|error| format!("malformed KillUnit error detail: {error}"))?;
            Ok(format!("KillUnit failed: {name}: {detail}"))
        }
        (signature, body_len) => Err(format!(
            "KillUnit error reply signature {signature:?} does not match body length {body_len}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::io::ErrorKind;
    use std::sync::{Arc, Mutex};

    use crate::fixtures::ManualClock;

    fn push_u32_field(fields: &mut Vec<u8>, code: u8, value: u32) {
        align_bytes(fields, HEADER_LEN, 8);
        fields.extend([code, 1, b'u', 0]);
        align_bytes(fields, HEADER_LEN, 4);
        fields.extend_from_slice(&value.to_le_bytes());
    }

    fn test_method_return(
        reply_serial: u32,
        sender: Option<&str>,
        signature: Option<&str>,
        body: &[u8],
    ) -> Vec<u8> {
        let mut fields = Vec::new();
        push_u32_field(&mut fields, FIELD_REPLY_SERIAL, reply_serial);
        if let Some(sender) = sender {
            push_string_field(&mut fields, FIELD_SENDER, "s", sender);
        }
        if let Some(signature) = signature {
            push_signature_field(&mut fields, signature);
        }
        let body_start = align_up(HEADER_LEN + fields.len(), 8);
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

    fn valid_reply(reply_serial: u32) -> Vec<u8> {
        test_method_return(reply_serial, Some(SYSTEMD_DESTINATION), Some(""), &[])
    }

    fn signal_frame(serial: u32) -> Vec<u8> {
        let mut message = Vec::with_capacity(HEADER_LEN);
        message.extend(b"l\x04\x00\x01");
        message.extend(0u32.to_le_bytes());
        message.extend(serial.to_le_bytes());
        message.extend(0u32.to_le_bytes());
        message
    }

    fn prepared(serial: u32) -> PreparedKillUnit {
        PreparedKillUnit {
            serial,
            message: encode_kill_unit(serial, "luwe-audiod.service", KILL_WHOM_ALL, 9),
        }
    }

    struct SequenceClock {
        values: Mutex<VecDeque<u64>>,
        fallback: u64,
    }

    impl SequenceClock {
        fn new(values: impl IntoIterator<Item = u64>, fallback: u64) -> Self {
            Self {
                values: Mutex::new(values.into_iter().collect()),
                fallback,
            }
        }

        fn now_ns(&self) -> u64 {
            self.values
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(self.fallback)
        }
    }

    #[derive(Clone)]
    enum SendStep {
        Bytes(usize, Option<u64>),
        WouldBlock(Option<u64>),
    }

    #[derive(Default)]
    struct ScriptedState {
        send_steps: VecDeque<SendStep>,
        send_calls: usize,
        recv_calls: usize,
        recv_bytes: Vec<u8>,
        recv_clock_after_complete: Option<u64>,
        closed: bool,
    }

    struct ScriptedChannel {
        state: Arc<Mutex<ScriptedState>>,
        clock: Arc<ManualClock>,
    }

    impl ScriptedChannel {
        fn new(
            clock: Arc<ManualClock>,
            send_steps: Vec<SendStep>,
            reply: Vec<u8>,
            recv_clock_after_complete: Option<u64>,
        ) -> (Self, Arc<Mutex<ScriptedState>>) {
            let state = Arc::new(Mutex::new(ScriptedState {
                send_steps: send_steps.into(),
                recv_bytes: reply,
                recv_clock_after_complete,
                ..ScriptedState::default()
            }));
            (
                Self {
                    state: state.clone(),
                    clock,
                },
                state,
            )
        }
    }

    impl KillChannel for ScriptedChannel {
        fn wait_writable(&mut self, timeout: Duration) -> Result<bool, String> {
            let _ = timeout;
            Ok(false)
        }

        fn wait_readable(&mut self, timeout: Duration) -> Result<bool, String> {
            let _ = timeout;
            Ok(false)
        }

        fn send_chunk(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let mut state = self.state.lock().unwrap();
            state.send_calls += 1;
            let step = state
                .send_steps
                .pop_front()
                .unwrap_or(SendStep::Bytes(bytes.len(), None));
            let (result, clock_after) = match step {
                SendStep::Bytes(count, clock_after) => (Ok(count.min(bytes.len())), clock_after),
                SendStep::WouldBlock(clock_after) => (
                    Err(std::io::Error::from(ErrorKind::WouldBlock)),
                    clock_after,
                ),
            };
            drop(state);
            if let Some(clock_after) = clock_after {
                self.clock.set(clock_after);
            }
            result
        }

        fn recv_chunk(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let mut state = self.state.lock().unwrap();
            state.recv_calls += 1;
            let count = state.recv_bytes.len().min(buf.len());
            buf[..count].copy_from_slice(&state.recv_bytes[..count]);
            state.recv_bytes.drain(..count);
            let clock_after = if state.recv_bytes.is_empty() {
                state.recv_clock_after_complete.take()
            } else {
                None
            };
            drop(state);
            if let Some(clock_after) = clock_after {
                self.clock.set(clock_after);
            }
            Ok(count)
        }

        fn close(&mut self) {
            self.state.lock().unwrap().closed = true;
        }
    }

    #[test]
    fn kill_unit_method_call_matches_the_systemd_manager_wire_format() {
        let message = encode_kill_unit(1, "luwe-audiod.service", "all", 9);
        let expected = [
            0x6c, 0x01, 0x00, 0x01, 0x24, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xa1, 0x00,
            0x00, 0x00, 0x01, 0x01, 0x6f, 0x00, 0x19, 0x00, 0x00, 0x00, 0x2f, 0x6f, 0x72, 0x67,
            0x2f, 0x66, 0x72, 0x65, 0x65, 0x64, 0x65, 0x73, 0x6b, 0x74, 0x6f, 0x70, 0x2f, 0x73,
            0x79, 0x73, 0x74, 0x65, 0x6d, 0x64, 0x31, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x02, 0x01, 0x73, 0x00, 0x20, 0x00, 0x00, 0x00, 0x6f, 0x72, 0x67, 0x2e, 0x66, 0x72,
            0x65, 0x65, 0x64, 0x65, 0x73, 0x6b, 0x74, 0x6f, 0x70, 0x2e, 0x73, 0x79, 0x73, 0x74,
            0x65, 0x6d, 0x64, 0x31, 0x2e, 0x4d, 0x61, 0x6e, 0x61, 0x67, 0x65, 0x72, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x01, 0x73, 0x00, 0x08, 0x00, 0x00, 0x00,
            0x4b, 0x69, 0x6c, 0x6c, 0x55, 0x6e, 0x69, 0x74, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x06, 0x01, 0x73, 0x00, 0x18, 0x00, 0x00, 0x00, 0x6f, 0x72, 0x67, 0x2e,
            0x66, 0x72, 0x65, 0x65, 0x64, 0x65, 0x73, 0x6b, 0x74, 0x6f, 0x70, 0x2e, 0x73, 0x79,
            0x73, 0x74, 0x65, 0x6d, 0x64, 0x31, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x08, 0x01, 0x67, 0x00, 0x03, 0x73, 0x73, 0x69, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x13, 0x00, 0x00, 0x00, 0x6c, 0x75, 0x77, 0x65, 0x2d, 0x61, 0x75, 0x64,
            0x69, 0x6f, 0x64, 0x2e, 0x73, 0x65, 0x72, 0x76, 0x69, 0x63, 0x65, 0x00, 0x03, 0x00,
            0x00, 0x00, 0x61, 0x6c, 0x6c, 0x00, 0x09, 0x00, 0x00, 0x00,
        ];
        assert_eq!(message, expected);
    }

    #[test]
    fn first_write_at_the_deadline_is_expired_with_zero_bytes() {
        let clock = Arc::new(ManualClock::new(1_000_000_000));
        let deadline_ns = clock.now_ns();
        let (channel, state) = ScriptedChannel::new(clock.clone(), Vec::new(), Vec::new(), None);
        let exchange =
            exchange_prepared_kill(channel, &prepared(7), deadline_ns, &|| clock.now_ns());
        assert_eq!(exchange.outcome, KillExchangeOutcome::Expired);
        assert_eq!(exchange.bytes_written, 0);
        assert!(exchange.write_started_at_ns.is_none());
        assert!(state.lock().unwrap().closed);
        assert_eq!(state.lock().unwrap().send_calls, 0);
    }

    #[test]
    fn write_start_record_shares_the_send_decision_sample() {
        let deadline_ns = 100_000_000;
        let prepared = prepared(7);
        let expected_bytes = prepared.message.len();
        let clock = SequenceClock::new(
            [deadline_ns - 20, deadline_ns - 10, deadline_ns + 10],
            deadline_ns + 20,
        );
        let dummy_clock = Arc::new(ManualClock::new(0));
        let (channel, state) = ScriptedChannel::new(
            dummy_clock,
            vec![SendStep::Bytes(usize::MAX, None)],
            Vec::new(),
            None,
        );
        let exchange = exchange_prepared_kill(channel, &prepared, deadline_ns, &|| clock.now_ns());
        assert_eq!(exchange.write_started_at_ns, Some(deadline_ns - 20));
        assert!(
            exchange.write_started_at_ns.unwrap() < deadline_ns,
            "the recorded write start must be strictly inside the deadline"
        );
        assert_eq!(exchange.bytes_written, expected_bytes);
        assert_eq!(state.lock().unwrap().send_calls, 1);
        assert!(state.lock().unwrap().closed);
    }

    #[test]
    fn blocked_first_write_observes_the_deadline_without_sending_bytes() {
        let clock = Arc::new(ManualClock::new(1_000_000_000));
        let deadline_ns = clock.now_ns() + 100_000_000;
        let (channel, state) = ScriptedChannel::new(
            clock.clone(),
            vec![SendStep::WouldBlock(Some(deadline_ns))],
            Vec::new(),
            None,
        );
        let exchange =
            exchange_prepared_kill(channel, &prepared(7), deadline_ns, &|| clock.now_ns());
        assert_eq!(exchange.outcome, KillExchangeOutcome::Expired);
        assert_eq!(exchange.bytes_written, 0);
        assert_eq!(state.lock().unwrap().send_calls, 1);
        assert!(state.lock().unwrap().closed);
    }

    #[test]
    fn partial_frame_then_deadline_abandons_without_continuing() {
        let clock = Arc::new(ManualClock::new(1_000_000_000));
        let deadline_ns = clock.now_ns() + 100_000_000;
        let (channel, state) = ScriptedChannel::new(
            clock.clone(),
            vec![SendStep::Bytes(5, Some(deadline_ns))],
            Vec::new(),
            None,
        );
        let exchange =
            exchange_prepared_kill(channel, &prepared(7), deadline_ns, &|| clock.now_ns());
        assert_eq!(exchange.outcome, KillExchangeOutcome::Unconfirmed);
        assert_eq!(exchange.bytes_written, 5);
        assert_eq!(exchange.send_stage, "partially_written");
        let state = state.lock().unwrap();
        assert_eq!(
            state.send_calls, 1,
            "the partial frame must not be continued"
        );
        assert!(state.closed);
        assert_eq!(state.recv_calls, 0);
    }

    #[test]
    fn complete_frame_written_at_the_deadline_is_unconfirmed() {
        let clock = Arc::new(ManualClock::new(1_000_000_000));
        let deadline_ns = clock.now_ns() + 100_000_000;
        let prepared = prepared(7);
        let (channel, state) = ScriptedChannel::new(
            clock.clone(),
            vec![SendStep::Bytes(usize::MAX, Some(deadline_ns))],
            valid_reply(prepared.serial),
            None,
        );
        let exchange = exchange_prepared_kill(channel, &prepared, deadline_ns, &|| clock.now_ns());
        assert_eq!(exchange.outcome, KillExchangeOutcome::Unconfirmed);
        assert_eq!(exchange.write_completed_at_ns, Some(deadline_ns));
        assert_eq!(state.lock().unwrap().recv_calls, 0);
        assert!(state.lock().unwrap().closed);
    }

    #[test]
    fn in_window_frame_and_valid_reply_commit_only_before_the_deadline() {
        let clock = Arc::new(ManualClock::new(1_000_000_000));
        let deadline_ns = clock.now_ns() + 100_000_000;
        let prepared = prepared(7);
        let (channel, state) = ScriptedChannel::new(
            clock.clone(),
            vec![SendStep::Bytes(usize::MAX, Some(deadline_ns - 90_000_000))],
            valid_reply(prepared.serial),
            Some(deadline_ns - 80_000_000),
        );
        let exchange = exchange_prepared_kill(channel, &prepared, deadline_ns, &|| clock.now_ns());
        assert_eq!(exchange.outcome, KillExchangeOutcome::Committed);
        assert_eq!(
            exchange.write_completed_at_ns,
            Some(deadline_ns - 90_000_000)
        );
        assert_eq!(
            exchange.reply_observed_at_ns,
            Some(deadline_ns - 80_000_000)
        );
        assert_eq!(
            exchange.validation_completed_at_ns,
            Some(deadline_ns - 80_000_000)
        );
        let state = state.lock().unwrap();
        assert!(state.closed);
        assert_eq!(state.send_calls, 1);
    }

    #[test]
    fn valid_reply_observed_at_the_deadline_is_unconfirmed_and_not_retried() {
        let clock = Arc::new(ManualClock::new(1_000_000_000));
        let deadline_ns = clock.now_ns() + 100_000_000;
        let prepared = prepared(7);
        let (channel, state) = ScriptedChannel::new(
            clock.clone(),
            vec![SendStep::Bytes(usize::MAX, Some(deadline_ns - 50_000_000))],
            valid_reply(prepared.serial),
            Some(deadline_ns),
        );
        let exchange = exchange_prepared_kill(channel, &prepared, deadline_ns, &|| clock.now_ns());
        assert_eq!(exchange.outcome, KillExchangeOutcome::Unconfirmed);
        assert_eq!(exchange.reply_observed_at_ns, Some(deadline_ns));
        assert!(exchange.reason.unwrap_or_default().contains("deadline"));
        let state = state.lock().unwrap();
        assert_eq!(
            state.recv_calls, 2,
            "a late reply must not trigger a second message read"
        );
        assert!(state.closed);
    }

    #[test]
    fn reply_observed_at_the_deadline_is_unconfirmed_before_validation() {
        let deadline_ns = 100_000_000;
        let prepared = prepared(7);
        let (channel, state) = ScriptedChannel::new(
            Arc::new(ManualClock::new(0)),
            vec![SendStep::Bytes(usize::MAX, None)],
            valid_reply(prepared.serial),
            None,
        );
        let clock = SequenceClock::new(
            [
                deadline_ns - 90,
                deadline_ns - 90,
                deadline_ns - 80,
                deadline_ns - 70,
                deadline_ns,
                deadline_ns - 1,
            ],
            deadline_ns + 10,
        );
        let exchange = exchange_prepared_kill(channel, &prepared, deadline_ns, &|| clock.now_ns());
        assert_eq!(exchange.reply_observed_at_ns, Some(deadline_ns));
        assert_eq!(
            exchange.validation_completed_at_ns, None,
            "a reply observed at the deadline must not enter validation"
        );
        assert_eq!(exchange.outcome, KillExchangeOutcome::Unconfirmed);
        assert!(state.lock().unwrap().closed);
    }

    #[test]
    fn reply_observed_before_deadline_but_validation_at_the_deadline_is_unconfirmed() {
        let deadline_ns = 100_000_000;
        let prepared = prepared(7);
        let (channel, state) = ScriptedChannel::new(
            Arc::new(ManualClock::new(0)),
            vec![SendStep::Bytes(usize::MAX, None)],
            valid_reply(prepared.serial),
            None,
        );
        let clock = SequenceClock::new(
            [
                deadline_ns - 90,
                deadline_ns - 90,
                deadline_ns - 80,
                deadline_ns - 70,
                deadline_ns - 60,
                deadline_ns,
            ],
            deadline_ns + 10,
        );
        let exchange = exchange_prepared_kill(channel, &prepared, deadline_ns, &|| clock.now_ns());
        assert_eq!(exchange.reply_observed_at_ns, Some(deadline_ns - 60));
        assert_eq!(exchange.validation_completed_at_ns, Some(deadline_ns));
        assert_eq!(exchange.outcome, KillExchangeOutcome::Unconfirmed);
        assert!(exchange.reason.unwrap_or_default().contains("validation"));
        assert!(state.lock().unwrap().closed);
    }

    #[test]
    fn skipped_signal_frames_do_not_populate_reply_observation() {
        let deadline_ns = 100_000_000;
        let prepared = prepared(7);
        let mut frames = signal_frame(1);
        frames.extend(valid_reply(prepared.serial));
        let clock = Arc::new(ManualClock::new(deadline_ns - 90));
        let reply_observed_at_ns = deadline_ns - 30;
        let (channel, _state) = ScriptedChannel::new(
            clock.clone(),
            vec![SendStep::Bytes(usize::MAX, None)],
            frames,
            Some(reply_observed_at_ns),
        );
        let exchange = exchange_prepared_kill(channel, &prepared, deadline_ns, &|| clock.now_ns());
        assert_eq!(exchange.outcome, KillExchangeOutcome::Committed);
        assert_eq!(
            exchange.reply_observed_at_ns,
            Some(reply_observed_at_ns),
            "a skipped signal frame is not a reply observation"
        );

        let clock = Arc::new(ManualClock::new(deadline_ns - 90));
        let (channel, _state) = ScriptedChannel::new(
            clock.clone(),
            vec![SendStep::Bytes(usize::MAX, None)],
            signal_frame(2),
            Some(deadline_ns),
        );
        let exchange = exchange_prepared_kill(channel, &prepared, deadline_ns, &|| clock.now_ns());
        assert_eq!(exchange.outcome, KillExchangeOutcome::Unconfirmed);
        assert!(
            exchange.reply_observed_at_ns.is_none(),
            "non-reply frames must leave the reply observation missing"
        );
        assert!(exchange.reason.unwrap_or_default().contains("non-reply"));

        let clock = SequenceClock::new(
            [
                deadline_ns - 90,
                deadline_ns - 90,
                deadline_ns - 80,
                deadline_ns - 60,
                deadline_ns,
            ],
            deadline_ns + 10,
        );
        let (channel, _state) = ScriptedChannel::new(
            Arc::new(ManualClock::new(0)),
            vec![SendStep::Bytes(usize::MAX, None)],
            signal_frame(3),
            None,
        );
        let exchange = exchange_prepared_kill(channel, &prepared, deadline_ns, &|| clock.now_ns());
        assert_eq!(exchange.outcome, KillExchangeOutcome::Unconfirmed);
        assert!(
            exchange.reply_observed_at_ns.is_none(),
            "an in-window signal frame followed by no reply must leave reply observation missing"
        );
    }

    #[test]
    fn header_fields_cannot_read_into_padding_or_body() {
        let reply_serial = 11;
        let mut message = test_method_return(reply_serial, Some(SYSTEMD_DESTINATION), None, &[]);
        let fields_len =
            u32::from_le_bytes([message[12], message[13], message[14], message[15]]) as usize;
        assert!(fields_len > 16);
        let truncated = (fields_len - 16) as u32;
        message[12..16].copy_from_slice(&truncated.to_le_bytes());

        let error = parse_reply(&message, reply_serial)
            .expect_err("a field crossing the declared field area must be rejected");
        assert!(
            error.contains("ended before a field") || error.contains("header field"),
            "{error}"
        );

        let clock = Arc::new(ManualClock::new(1_000_000_000));
        let deadline_ns = clock.now_ns() + 100_000_000;
        let prepared = prepared(reply_serial);
        let (channel, state) = ScriptedChannel::new(
            clock.clone(),
            vec![SendStep::Bytes(usize::MAX, Some(deadline_ns - 50_000_000))],
            message,
            Some(deadline_ns - 40_000_000),
        );
        let exchange = exchange_prepared_kill(channel, &prepared, deadline_ns, &|| clock.now_ns());
        assert_eq!(exchange.outcome, KillExchangeOutcome::Unconfirmed);
        assert!(exchange
            .validation_completed_at_ns
            .map(|completed| completed < deadline_ns)
            .unwrap_or(false));
        assert_eq!(state.lock().unwrap().recv_calls, 2);
        assert!(state.lock().unwrap().closed);
    }
}
