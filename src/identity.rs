//! Peer identity: SO_PEERCRED, live process instance and deterministic time.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::ipc::MessageCredentials;
use crate::protocol::{Context, ProcessRef, ProtocolError, ERR_UNAUTHENTICATED};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerIdentity {
    pub pid: u32,
    pub uid: u32,
    pub start_time: u64,
}

impl PeerIdentity {
    pub fn process(&self) -> ProcessRef {
        ProcessRef {
            pid: self.pid,
            start_time: self.start_time,
        }
    }
}

pub trait Clock: Send + Sync {
    fn now_ns(&self) -> u64;
}

pub struct MonotonicClock {
    fallback_origin: std::time::Instant,
}

impl Default for MonotonicClock {
    fn default() -> Self {
        Self {
            fallback_origin: std::time::Instant::now(),
        }
    }
}

impl MonotonicClock {
    pub fn new() -> Self {
        Self::default()
    }

    fn fallback_ns(&self) -> u64 {
        self.fallback_origin.elapsed().as_nanos() as u64
    }
}

impl Clock for MonotonicClock {
    fn now_ns(&self) -> u64 {
        if let Ok(text) = fs::read_to_string("/proc/uptime") {
            if let Some(seconds) = text
                .split_whitespace()
                .next()
                .and_then(|part| part.parse::<f64>().ok())
            {
                return (seconds * 1_000_000_000.0) as u64;
            }
        }
        self.fallback_ns()
    }
}

/// Controllable clock for deterministic lease, deadline and expiry tests.
#[derive(Default)]
pub struct ManualClock {
    now_ns: Mutex<u64>,
}

impl ManualClock {
    pub fn new(now_ns: u64) -> Self {
        Self {
            now_ns: Mutex::new(now_ns),
        }
    }

    pub fn advance(&self, delta_ns: u64) {
        *self.now_ns.lock().unwrap() += delta_ns;
    }

    pub fn set(&self, now_ns: u64) {
        *self.now_ns.lock().unwrap() = now_ns;
    }
}

impl Clock for ManualClock {
    fn now_ns(&self) -> u64 {
        *self.now_ns.lock().unwrap()
    }
}

pub trait ProcessLiveness: Send + Sync {
    fn is_alive(&self, process: &ProcessRef) -> bool;

    /// Verifies that kernel-attached sender credentials describe the exact
    /// process instance. A start time that cannot be read fails closed.
    fn verify_credentials(
        &self,
        process: &ProcessRef,
        uid: u32,
        credentials: &MessageCredentials,
    ) -> bool;
}

/// Production liveness: compare the kernel start time so a recycled PID never
/// inherits an old role record or stream.
pub struct ProcLiveness;

impl ProcessLiveness for ProcLiveness {
    fn is_alive(&self, process: &ProcessRef) -> bool {
        process_start_time(process.pid)
            .map(|start| start == process.start_time)
            .unwrap_or(false)
    }

    fn verify_credentials(
        &self,
        process: &ProcessRef,
        uid: u32,
        credentials: &MessageCredentials,
    ) -> bool {
        credentials.pid == process.pid
            && credentials.uid == uid
            && process_start_time(credentials.pid) == Some(process.start_time)
    }
}

pub fn process_start_time(pid: u32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let close = stat.rfind(')')?;
    let mut fields = stat.get(close + 2..)?.split_whitespace();
    fields.nth(19)?.parse().ok()
}

pub fn current_process_ref() -> Result<ProcessRef, ProtocolError> {
    let pid = std::process::id();
    let start_time =
        process_start_time(pid).ok_or_else(|| ProtocolError::new(ERR_UNAUTHENTICATED))?;
    Ok(ProcessRef { pid, start_time })
}

/// Trusted mapping from a live peer process to its current login/domain/seat/attachment.
pub trait SessionDirectory: Send + Sync {
    fn resolve(&self, peer: &PeerIdentity) -> Option<Context>;
}

/// Authorizes the authenticated peer allowed to issue role records over the
/// private role socket.
pub trait RoleIssuer: Send + Sync {
    fn authorizes(&self, issuer: &PeerIdentity) -> bool;
}

/// Deployment-configured allowlist from `LUWE_AUDIOD_TRUSTED_ROLE_UIDS`.
pub struct TrustedUidRoleIssuer {
    uids: BTreeSet<u32>,
}

impl TrustedUidRoleIssuer {
    pub fn new(uids: impl IntoIterator<Item = u32>) -> Self {
        Self {
            uids: uids.into_iter().collect(),
        }
    }
}

impl RoleIssuer for TrustedUidRoleIssuer {
    fn authorizes(&self, issuer: &PeerIdentity) -> bool {
        self.uids.contains(&issuer.uid)
    }
}

/// Default role issuer: accepts no issuer, so role registration stays closed
/// until a deployment supplies a trusted issuer configuration.
pub struct ClosedRoleIssuer;

impl RoleIssuer for ClosedRoleIssuer {
    fn authorizes(&self, _issuer: &PeerIdentity) -> bool {
        false
    }
}

pub struct EmptyDirectory;

impl SessionDirectory for EmptyDirectory {
    fn resolve(&self, _peer: &PeerIdentity) -> Option<Context> {
        None
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SessionDirectoryEntry {
    pub peer: PeerIdentity,
    pub context: Context,
}

/// Trusted session directory backed by a deployment-owned directory of JSON
/// entries. Each entry maps one live peer process instance to its current
/// login/domain/seat/attachment context. Ownership, permissions, file type and
/// context shape are revalidated on every resolve; any unreadable, insecure or
/// ambiguous entry fails closed instead of guessing a session.
pub struct FileSessionDirectory {
    root: PathBuf,
    owner_uid: u32,
}

impl FileSessionDirectory {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, String> {
        let root = root.into();
        let directory = Self {
            root,
            owner_uid: current_effective_uid(),
        };
        directory
            .verify_root()
            .map_err(|error| format!("session directory {}: {error}", directory.root.display()))?;
        fs::read_dir(&directory.root).map_err(|error| {
            format!(
                "session directory {} is not readable: {error}",
                directory.root.display()
            )
        })?;
        Ok(directory)
    }

    fn verify_trusted_owner_and_mode(
        path: &Path,
        owner_uid: u32,
        kind: &str,
    ) -> Result<(), String> {
        let metadata = fs::symlink_metadata(path).map_err(|error| error.to_string())?;
        if metadata.uid() != 0 && metadata.uid() != owner_uid {
            return Err(format!(
                "{kind} {} is not owned by root or the service user",
                path.display()
            ));
        }
        if metadata.mode() & 0o022 != 0 {
            return Err(format!(
                "{kind} {} must not be group- or world-writable",
                path.display()
            ));
        }
        Ok(())
    }

    fn verify_root(&self) -> Result<(), String> {
        let metadata = fs::symlink_metadata(&self.root).map_err(|error| error.to_string())?;
        if !metadata.file_type().is_dir() {
            return Err("not a directory".into());
        }
        Self::verify_trusted_owner_and_mode(&self.root, self.owner_uid, "directory")
    }

    fn load_entries(&self) -> Result<Vec<SessionDirectoryEntry>, String> {
        self.verify_root()?;
        let mut entries = Vec::new();
        for item in fs::read_dir(&self.root).map_err(|error| error.to_string())? {
            let path = item.map_err(|error| error.to_string())?.path();
            if path.extension().and_then(|value| value.to_str()) != Some("json") {
                continue;
            }
            let metadata = fs::symlink_metadata(&path).map_err(|error| error.to_string())?;
            if !metadata.file_type().is_file() {
                return Err(format!("entry {} is not a regular file", path.display()));
            }
            Self::verify_trusted_owner_and_mode(&path, self.owner_uid, "entry")?;
            let bytes = fs::read(&path).map_err(|error| error.to_string())?;
            let entry: SessionDirectoryEntry = serde_json::from_slice(&bytes)
                .map_err(|error| format!("entry {} is invalid: {error}", path.display()))?;
            if !valid_session_context(&entry.context) {
                return Err(format!("entry {} has an invalid context", path.display()));
            }
            entries.push(entry);
        }
        Ok(entries)
    }
}

impl SessionDirectory for FileSessionDirectory {
    fn resolve(&self, peer: &PeerIdentity) -> Option<Context> {
        let entries = self.load_entries().ok()?;
        let mut matches = entries
            .into_iter()
            .filter(|entry| entry.peer == *peer)
            .map(|entry| entry.context);
        let first = matches.next()?;
        if matches.any(|other| other != first) {
            return None;
        }
        Some(first)
    }
}

fn current_effective_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and only reads the process creds.
    unsafe { libc::geteuid() }
}

fn valid_session_context(context: &Context) -> bool {
    !context.login.id.is_empty()
        && !context.login.generation.is_empty()
        && !context.domain.id.is_empty()
        && !context.domain.generation.is_empty()
        && context
            .seat
            .as_ref()
            .map(|seat| !seat.id.is_empty() && !seat.generation.is_empty())
            .unwrap_or(false)
        && context
            .attachment_generation
            .as_ref()
            .map(|generation| !generation.is_empty())
            .unwrap_or(false)
        && context.scope.is_none()
}

#[derive(Default)]
pub struct StaticDirectory {
    entries: Mutex<Vec<(PeerIdentity, Context)>>,
}

impl StaticDirectory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, peer: PeerIdentity, context: Context) {
        self.entries.lock().unwrap().push((peer, context));
    }
}

impl SessionDirectory for StaticDirectory {
    fn resolve(&self, peer: &PeerIdentity) -> Option<Context> {
        self.entries
            .lock()
            .unwrap()
            .iter()
            .find(|(candidate, _)| candidate == peer)
            .map(|(_, context)| context.clone())
    }
}
