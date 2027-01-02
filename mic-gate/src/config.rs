use std::collections::BTreeMap;
use std::ffi::CString;
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::gate::is_allowed_hardware_gate_path;
use crate::ids::OpaqueId;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/luwe/audio-mic-gate.json";
pub const DEFAULT_GRANTS_PATH: &str = "/var/lib/luwe-audio-grant/catalog.json";
pub const DEFAULT_CATALOG_SOCKET_PATH: &str = "/run/luwe/audio-grant/catalog.sock";
pub const DEFAULT_AUTHORITY_CONFIG_PATH: &str = "/etc/luwe/audio-grant-authority.json";
pub const DEFAULT_DEVICE_GRANTS_PATH: &str = "/etc/luwe/audio-device-grants.json";
pub const DEFAULT_GRAPH_BINDINGS_PATH: &str = "/run/luwe/audio-graph/bindings.json";
pub const DEFAULT_REGISTRAR_CONFIG_PATH: &str = "/etc/luwe/audio-graph-registrar.json";
pub const DEFAULT_PRODUCER_CONFIG_PATH: &str = "/etc/luwe/audio-graph-producer.json";
pub const DEFAULT_BACKEND_SOCKET_PATH: &str = "/run/luwe/audio-graph-backend/backend.sock";
pub const DEFAULT_CHANGE_GATE_PATH: &str = "/run/luwe/audio-graph-producer/change.sock";
pub const DEFAULT_BACKEND_AUTHORIZATION_PATH: &str = "/run/luwe/audio-device/authorization.json";
pub const DEFAULT_GRAPH_PROBE_COMMAND: &str = "/usr/bin/pw-dump";
pub const DEFAULT_PIPEWIRE_RUNTIME_DIR: &str = "/run/luwe-audio";
pub const MAX_CONFIG_BYTES: usize = 256 * 1024;
const MAX_UNIX_SOCKET_PATH_BYTES: usize = 107;
const MAX_FILE_PATH_BYTES: usize = 256;
const MAX_TOKEN_BYTES: usize = 64;
const MAX_GROUP_NAME_BYTES: usize = 64;
const MAX_UNIT_NAME_BYTES: usize = 255;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeploymentConfig {
    pub socket: SocketConfig,
    pub authority: AuthorityConfig,
    pub publisher: PublisherIdentity,
    pub consumer: ConsumerIdentity,
    pub catalog: CatalogConfig,
    pub max_age_ns: u64,
    pub refresh_ns: u64,
    pub grants_path: String,
    pub sources: Vec<SourceGates>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogAuthorityIdentity {
    pub unit: String,
    pub uid: u32,
}

/// Publisher-side view of the grant catalog exchange: where the authority
/// socket lives and which system service instance owns it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogConfig {
    pub socket: SocketConfig,
    pub authority: CatalogAuthorityIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SocketConfig {
    pub path: String,
    pub group: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityConfig {
    pub unit: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublisherIdentity {
    pub uid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsumerIdentity {
    pub unit: String,
    pub uid: u32,
}

/// Static physical gate wiring for one actual microphone source. Current card
/// and endpoint generations live in the protected grant record, never here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceGates {
    pub source: OpaqueId,
    pub gates: Vec<GateSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum GateSpec {
    None,
    Sysfs {
        path: String,
        open: String,
        blocked: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityIdentity {
    pub unit: String,
    pub uid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerIdentity {
    pub unit: String,
    pub uid: u32,
}

/// Protected deployment configuration for the managed audio device grant
/// authority: its own system service identity, the two authenticated peers,
/// the writable catalog copy and the read-only managed device grant record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityDeploymentConfig {
    pub socket: SocketConfig,
    pub authority: AuthorityIdentity,
    pub audiod: PeerIdentity,
    pub publisher: PeerIdentity,
    pub registrar: PeerIdentity,
    pub grants_path: String,
    pub device_grants_path: String,
    pub graph_bindings_path: String,
}

/// Protected deployment configuration for the managed audio graph binding
/// registrar carried by the managed WirePlumber graph generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrarDeploymentConfig {
    pub registrar: PeerIdentity,
    pub backend: PeerIdentity,
    pub graph_bindings_path: String,
    pub device_grants_path: String,
    pub observation_max_age_ns: u64,
    pub backend_socket: SocketConfig,
}

/// Protected deployment configuration for the managed graph producer carried
/// by the managed PipeWire backend generation. The producer opens the granted
/// ALSA nodes, reads the actual PipeWire graph and reports proven bindings to
/// the registrar over the protected backend socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProducerDeploymentConfig {
    pub producer: PeerIdentity,
    pub pipewire: PeerIdentity,
    pub audiod: PeerIdentity,
    pub registrar: PeerIdentity,
    pub backend_socket: SocketConfig,
    pub change_gate: SocketConfig,
    pub pipewire_runtime_dir: String,
    pub graph_probe_command: String,
    pub graph_probe_timeout_ms: u64,
    pub device_grants_path: String,
    pub graph_bindings_path: String,
    pub backend_authorization_path: String,
}

/// Owner policy for protected directories above the direct parent.
///
/// Production accepts only root or the expected protected owner. The owner of
/// a higher ancestor can rename or delete entries in its own directory even
/// when no group or world write bit is set, so a directory owned by another
/// identity is never a protected path component. Integration fixtures that
/// run inside an unprivileged user namespace cannot observe the initial
/// namespace's host root; only those fixtures use the explicit
/// `UserNamespaceTest` policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AncestorOwnerPolicy {
    Production,
    UserNamespaceTest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    Io(String),
    NotRegularFile,
    WrongOwner { expected: u32, actual: u32 },
    ParentWrongOwner { expected: u32, actual: u32 },
    WritableByOthers(u32),
    TooLarge,
    Json(String),
    Invalid { field: &'static str, reason: String },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Io(message) => write!(formatter, "protected file read failed: {message}"),
            ConfigError::NotRegularFile => {
                formatter.write_str("protected file must be a regular file, not a symlink or directory")
            }
            ConfigError::WrongOwner { expected, actual } => write!(
                formatter,
                "protected file must be owned by uid {expected}, found uid {actual}"
            ),
            ConfigError::ParentWrongOwner { expected, actual } => write!(
                formatter,
                "protected file parent directory must be owned by uid {expected}, found uid {actual}"
            ),
            ConfigError::WritableByOthers(mode) => write!(
                formatter,
                "protected file must not be group- or world-writable (mode {mode:04o})"
            ),
            ConfigError::TooLarge => formatter.write_str("protected file exceeds the size limit"),
            ConfigError::Json(message) => write!(formatter, "config JSON is invalid: {message}"),
            ConfigError::Invalid { field, reason } => {
                write!(formatter, "config field {field} is invalid: {reason}")
            }
        }
    }
}

impl std::error::Error for ConfigError {}

fn invalid(field: &'static str, reason: impl Into<String>) -> ConfigError {
    ConfigError::Invalid {
        field,
        reason: reason.into(),
    }
}

impl DeploymentConfig {
    pub fn from_json(bytes: &[u8]) -> Result<Self, ConfigError> {
        let config: Self =
            serde_json::from_slice(bytes).map_err(|err| ConfigError::Json(err.to_string()))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_socket_path(&self.socket.path)?;
        validate_group_name(&self.socket.group)?;
        validate_unit_name("authority.unit", &self.authority.unit)?;
        validate_unit_name("consumer.unit", &self.consumer.unit)?;
        validate_socket_path(&self.catalog.socket.path)?;
        validate_group_name(&self.catalog.socket.group)?;
        validate_unit_name("catalog.authority.unit", &self.catalog.authority.unit)?;
        if self.publisher.uid == self.consumer.uid {
            return Err(invalid(
                "publisher.uid",
                "publisher and consumer must be distinct system identities",
            ));
        }
        if self.catalog.authority.uid == self.publisher.uid
            || self.catalog.authority.uid == self.consumer.uid
        {
            return Err(invalid(
                "catalog.authority.uid",
                "the grant authority must be a distinct system identity from publisher and consumer",
            ));
        }
        if self.catalog.authority.unit == self.authority.unit
            || self.catalog.authority.unit == self.consumer.unit
        {
            return Err(invalid(
                "catalog.authority.unit",
                "the grant authority must be a distinct service unit from publisher and consumer",
            ));
        }
        if self.catalog.socket.path == self.socket.path {
            return Err(invalid(
                "catalog.socket.path",
                "must not share the gate control socket path",
            ));
        }
        if self.max_age_ns == 0 {
            return Err(invalid("max_age_ns", "must be a positive integer"));
        }
        if self.refresh_ns == 0 || self.refresh_ns > self.max_age_ns / 2 {
            return Err(invalid(
                "refresh_ns",
                "must be positive and at most half of max_age_ns so refresh completes before expiry",
            ));
        }
        validate_file_path("grants_path", &self.grants_path)?;
        if self.grants_path == self.socket.path || self.grants_path == self.catalog.socket.path {
            return Err(invalid(
                "grants_path",
                "must not share a control or catalog socket path",
            ));
        }
        let mut seen_sources: BTreeMap<OpaqueId, ()> = BTreeMap::new();
        for (index, source) in self.sources.iter().enumerate() {
            let label = format!("sources[{index}]");
            if seen_sources.insert(source.source, ()).is_some() {
                return Err(invalid(
                    "sources",
                    format!("{label}.source is listed more than once"),
                ));
            }
            if source.gates.is_empty() {
                return Err(invalid(
                    "sources",
                    format!("{label}.gates must not be empty"),
                ));
            }
            let mut seen_gates = BTreeMap::new();
            for gate in &source.gates {
                validate_gate(gate)?;
                if seen_gates.insert(gate, ()).is_some() {
                    return Err(invalid(
                        "sources",
                        format!("{label}.gates contains a duplicate physical gate"),
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn source_gates(&self, source: OpaqueId) -> Option<&[GateSpec]> {
        self.sources
            .iter()
            .find(|entry| entry.source == source)
            .map(|entry| entry.gates.as_slice())
    }
}

impl AuthorityDeploymentConfig {
    pub fn from_json(bytes: &[u8]) -> Result<Self, ConfigError> {
        let config: Self =
            serde_json::from_slice(bytes).map_err(|err| ConfigError::Json(err.to_string()))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_socket_path(&self.socket.path)?;
        validate_group_name(&self.socket.group)?;
        validate_unit_name("authority.unit", &self.authority.unit)?;
        validate_unit_name("audiod.unit", &self.audiod.unit)?;
        validate_unit_name("publisher.unit", &self.publisher.unit)?;
        validate_unit_name("registrar.unit", &self.registrar.unit)?;
        if self.authority.unit == self.audiod.unit
            || self.authority.unit == self.publisher.unit
            || self.authority.unit == self.registrar.unit
            || self.audiod.unit == self.publisher.unit
            || self.audiod.unit == self.registrar.unit
            || self.publisher.unit == self.registrar.unit
        {
            return Err(invalid(
                "authority.unit",
                "authority, audiod, publisher and registrar must be distinct service units",
            ));
        }
        if self.authority.uid == self.audiod.uid
            || self.authority.uid == self.publisher.uid
            || self.authority.uid == self.registrar.uid
            || self.audiod.uid == self.publisher.uid
            || self.audiod.uid == self.registrar.uid
            || self.publisher.uid == self.registrar.uid
        {
            return Err(invalid(
                "authority.uid",
                "authority, audiod, publisher and registrar must have distinct system identities",
            ));
        }
        validate_file_path("grants_path", &self.grants_path)?;
        validate_file_path("device_grants_path", &self.device_grants_path)?;
        validate_run_file_path("graph_bindings_path", &self.graph_bindings_path)?;
        let paths = [
            normalized_path(&self.socket.path),
            normalized_path(&self.grants_path),
            normalized_path(&self.device_grants_path),
            normalized_path(&self.graph_bindings_path),
        ];
        if has_duplicate_paths(&paths) {
            return Err(invalid(
                "grants_path",
                "grants_path, device_grants_path, graph_bindings_path and the exchange socket path must differ",
            ));
        }
        Ok(())
    }
}

impl RegistrarDeploymentConfig {
    pub fn from_json(bytes: &[u8]) -> Result<Self, ConfigError> {
        let config: Self =
            serde_json::from_slice(bytes).map_err(|err| ConfigError::Json(err.to_string()))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_unit_name("registrar.unit", &self.registrar.unit)?;
        validate_unit_name("backend.unit", &self.backend.unit)?;
        if self.registrar.unit == self.backend.unit {
            return Err(invalid(
                "registrar.unit",
                "registrar and backend must be distinct service units",
            ));
        }
        if self.registrar.uid == self.backend.uid {
            return Err(invalid(
                "registrar.uid",
                "registrar and backend must have distinct system identities",
            ));
        }
        validate_run_file_path("graph_bindings_path", &self.graph_bindings_path)?;
        validate_run_socket_path("backend_socket.path", &self.backend_socket.path)?;
        validate_group_name(&self.backend_socket.group)?;
        validate_file_path("device_grants_path", &self.device_grants_path)?;
        if self.observation_max_age_ns == 0 {
            return Err(invalid(
                "observation_max_age_ns",
                "must be a positive observation freshness deadline",
            ));
        }
        let paths = [
            normalized_path(&self.graph_bindings_path),
            normalized_path(&self.backend_socket.path),
            normalized_path(&self.device_grants_path),
        ];
        if has_duplicate_paths(&paths) {
            return Err(invalid(
                "graph_bindings_path",
                "graph_bindings_path, backend_socket.path and device_grants_path must differ",
            ));
        }
        Ok(())
    }
}

impl ProducerDeploymentConfig {
    pub fn from_json(bytes: &[u8]) -> Result<Self, ConfigError> {
        let config: Self =
            serde_json::from_slice(bytes).map_err(|err| ConfigError::Json(err.to_string()))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_unit_name("producer.unit", &self.producer.unit)?;
        validate_unit_name("pipewire.unit", &self.pipewire.unit)?;
        validate_unit_name("audiod.unit", &self.audiod.unit)?;
        validate_unit_name("registrar.unit", &self.registrar.unit)?;
        if self.producer.unit == self.registrar.unit
            || self.pipewire.unit == self.registrar.unit
            || self.audiod.unit == self.registrar.unit
        {
            return Err(invalid(
                "producer.unit",
                "producer, pipewire, audiod and registrar must be distinct service units",
            ));
        }
        if self.producer.unit == self.pipewire.unit || self.producer.unit == self.audiod.unit {
            return Err(invalid(
                "producer.unit",
                "the producer unit must be distinct from pipewire and audiod",
            ));
        }
        if self.producer.uid != self.pipewire.uid || self.producer.uid != self.audiod.uid {
            return Err(invalid(
                "producer.uid",
                "the producer is carried by the managed audio backend identity",
            ));
        }
        if self.registrar.uid == self.producer.uid {
            return Err(invalid(
                "registrar.uid",
                "registrar and producer must have distinct system identities",
            ));
        }
        validate_run_socket_path("backend_socket.path", &self.backend_socket.path)?;
        validate_run_socket_path("change_gate.path", &self.change_gate.path)?;
        validate_group_name(&self.backend_socket.group)?;
        validate_group_name(&self.change_gate.group)?;
        validate_run_directory_path("pipewire_runtime_dir", &self.pipewire_runtime_dir)?;
        validate_program_path("graph_probe_command", &self.graph_probe_command)?;
        if self.graph_probe_timeout_ms == 0 {
            return Err(invalid(
                "graph_probe_timeout_ms",
                "must be a positive probe failure deadline",
            ));
        }
        validate_file_path("device_grants_path", &self.device_grants_path)?;
        validate_run_file_path("graph_bindings_path", &self.graph_bindings_path)?;
        validate_file_path(
            "backend_authorization_path",
            &self.backend_authorization_path,
        )?;
        let paths = [
            normalized_path(&self.backend_socket.path),
            normalized_path(&self.change_gate.path),
            normalized_path(&self.device_grants_path),
            normalized_path(&self.graph_bindings_path),
            normalized_path(&self.backend_authorization_path),
        ];
        if has_duplicate_paths(&paths) {
            return Err(invalid(
                "backend_authorization_path",
                "backend_socket, change_gate, device_grants_path, graph_bindings_path and backend_authorization_path must differ",
            ));
        }
        Ok(())
    }
}

fn validate_socket_path(path: &str) -> Result<(), ConfigError> {
    validate_absolute_normal_path("socket.path", path, MAX_UNIX_SOCKET_PATH_BYTES)?;
    for forbidden in ["/proc/", "/sys/", "/dev/"] {
        if path.starts_with(forbidden) {
            return Err(invalid(
                "socket.path",
                "must not live on a kernel pseudo filesystem",
            ));
        }
    }
    if Path::new(path).parent().is_none() {
        return Err(invalid(
            "socket.path",
            "must name a file inside a directory",
        ));
    }
    Ok(())
}

fn validate_file_path(field: &'static str, path: &str) -> Result<(), ConfigError> {
    validate_absolute_normal_path(field, path, MAX_FILE_PATH_BYTES)?;
    for forbidden in ["/proc/", "/sys/", "/dev/"] {
        if path.starts_with(forbidden) {
            return Err(invalid(
                field,
                "must not live on a kernel pseudo filesystem",
            ));
        }
    }
    if Path::new(path).parent().is_none() {
        return Err(invalid(field, "must name a file inside a directory"));
    }
    Ok(())
}

fn validate_program_path(field: &'static str, path: &str) -> Result<(), ConfigError> {
    validate_file_path(field, path)?;
    Ok(())
}

fn validate_run_directory_path(field: &'static str, path: &str) -> Result<(), ConfigError> {
    validate_absolute_normal_path(field, path, MAX_FILE_PATH_BYTES)?;
    for forbidden in ["/proc/", "/sys/", "/dev/"] {
        if path.starts_with(forbidden) {
            return Err(invalid(
                field,
                "must not live on a kernel pseudo filesystem",
            ));
        }
    }
    if !path.starts_with("/run/") {
        return Err(invalid(field, "must be an absolute path under /run"));
    }
    Ok(())
}

/// The graph binding record is a runtime-only protected path: it must live
/// directly under `/run` and has no built-in default.
fn validate_run_file_path(field: &'static str, path: &str) -> Result<(), ConfigError> {
    validate_file_path(field, path)?;
    if !path.starts_with("/run/") {
        return Err(invalid(field, "must be an absolute path under /run"));
    }
    Ok(())
}

fn validate_run_socket_path(field: &'static str, path: &str) -> Result<(), ConfigError> {
    validate_socket_path(path)?;
    if !path.starts_with("/run/") {
        return Err(invalid(field, "must be an absolute path under /run"));
    }
    Ok(())
}

fn normalized_path(path: &str) -> PathBuf {
    Path::new(path).components().collect()
}

fn has_duplicate_paths(paths: &[PathBuf]) -> bool {
    for (index, path) in paths.iter().enumerate() {
        if paths[..index].iter().any(|earlier| earlier == path) {
            return true;
        }
    }
    false
}

fn is_canonical_absolute_path(path: &Path) -> bool {
    let bytes = path.as_os_str().as_bytes();
    if bytes.len() < 2 || bytes[0] != b'/' || bytes[bytes.len() - 1] == b'/' {
        return false;
    }
    bytes[1..]
        .split(|byte| *byte == b'/')
        .all(|segment| !segment.is_empty() && segment != b"." && segment != b"..")
}

fn validate_absolute_normal_path(
    field: &'static str,
    path: &str,
    max_bytes: usize,
) -> Result<(), ConfigError> {
    if path.is_empty() || path.len() > max_bytes {
        return Err(invalid(
            field,
            format!("must be non-empty and at most {max_bytes} bytes"),
        ));
    }
    if path.chars().any(|ch| ch.is_control()) {
        return Err(invalid(field, "must not contain control characters"));
    }
    let parsed = Path::new(path);
    if !parsed.is_absolute() {
        return Err(invalid(field, "must be an absolute path"));
    }
    for component in parsed.components() {
        match component {
            Component::RootDir | Component::Normal(_) => {}
            _ => {
                return Err(invalid(
                    field,
                    "must not contain relative or parent directory components",
                ))
            }
        }
    }
    if !is_canonical_absolute_path(parsed) {
        return Err(invalid(
            field,
            "must be a normalized path without duplicate separators, '.' segments or a trailing separator",
        ));
    }
    Ok(())
}

fn validate_group_name(group: &str) -> Result<(), ConfigError> {
    if group.is_empty()
        || group.len() > MAX_GROUP_NAME_BYTES
        || !group
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
    {
        return Err(invalid(
            "socket.group",
            "must be a valid group name without whitespace or path separators",
        ));
    }
    Ok(())
}

fn validate_unit_name(field: &'static str, unit: &str) -> Result<(), ConfigError> {
    if unit.is_empty()
        || unit.len() > MAX_UNIT_NAME_BYTES
        || !unit.ends_with(".service")
        || !unit.chars().all(|ch| {
            ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '@' | ':' | '\\')
        })
    {
        return Err(invalid(
            field,
            "must be a systemd service unit name ending in .service",
        ));
    }
    Ok(())
}

fn validate_gate(gate: &GateSpec) -> Result<(), ConfigError> {
    match gate {
        GateSpec::None => Ok(()),
        GateSpec::Sysfs {
            path,
            open,
            blocked,
        } => {
            validate_absolute_normal_path("sources.gates.path", path, 256)?;
            if !is_allowed_hardware_gate_path(path) {
                return Err(invalid(
                    "sources.gates.path",
                    "must be a read-only hardware/firmware attribute under /sys/devices or /sys/bus, not a sound, virtual or user path",
                ));
            }
            validate_token("sources.gates.open", open)?;
            validate_token("sources.gates.blocked", blocked)?;
            if open == blocked {
                return Err(invalid(
                    "sources.gates.blocked",
                    "open and blocked tokens must differ",
                ));
            }
            Ok(())
        }
    }
}

fn validate_token(field: &'static str, token: &str) -> Result<(), ConfigError> {
    if token.is_empty()
        || token.len() > MAX_TOKEN_BYTES
        || token != token.trim()
        || token
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(invalid(
            field,
            "must be one non-empty token without surrounding whitespace",
        ));
    }
    Ok(())
}

fn io_error(error: io::Error) -> ConfigError {
    ConfigError::Io(error.to_string())
}

fn c_name(name: &std::ffi::OsStr) -> Result<CString, ConfigError> {
    CString::new(name.as_bytes())
        .map_err(|_| ConfigError::Io("protected path contains a NUL byte".into()))
}

fn fstat_metadata(fd: &OwnedFd) -> Result<libc::stat, ConfigError> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) } != 0 {
        return Err(io_error(io::Error::last_os_error()));
    }
    Ok(stat)
}

fn ancestor_owner_allowed(uid: u32, expected_owner_uid: u32, policy: AncestorOwnerPolicy) -> bool {
    if uid == 0 || uid == expected_owner_uid {
        return true;
    }
    policy == AncestorOwnerPolicy::UserNamespaceTest && uid == 65_534
}

fn verify_directory_fd(
    fd: &OwnedFd,
    expected_owner_uid: u32,
    direct_parent: bool,
    policy: AncestorOwnerPolicy,
) -> Result<(), ConfigError> {
    let stat = fstat_metadata(fd)?;
    if stat.st_mode & libc::S_IFMT != libc::S_IFDIR {
        return Err(ConfigError::Io(
            "protected path component is not a directory".into(),
        ));
    }
    let mode = stat.st_mode & 0o7777;
    let uid = stat.st_uid;
    if direct_parent {
        if uid != expected_owner_uid {
            return Err(ConfigError::ParentWrongOwner {
                expected: expected_owner_uid,
                actual: uid,
            });
        }
    } else {
        // A higher ancestor owned by any other identity can rename or delete
        // our entry in its directory, even when it has no group/world write
        // bit. Only root, the expected protected owner, or an explicit
        // user-namespace test fixture may own an ancestor.
        if !ancestor_owner_allowed(uid, expected_owner_uid, policy) {
            return Err(ConfigError::ParentWrongOwner {
                expected: expected_owner_uid,
                actual: uid,
            });
        }
    }
    // A sticky higher ancestor such as /tmp lets only the owner of an entry
    // replace it, so it remains safe even when writable by others.
    let sticky_ancestor = !direct_parent && mode & 0o1000 != 0;
    if mode & 0o022 != 0 && !sticky_ancestor {
        return Err(ConfigError::WritableByOthers(mode));
    }
    Ok(())
}

fn open_root_directory() -> Result<OwnedFd, ConfigError> {
    let raw = unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(io_error(io::Error::last_os_error()));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// Walk every component of the protected path from `/` without following
/// symlinks, verify that each ancestor is a real protected directory, and
/// return the verified parent directory descriptor plus the final file name.
pub(crate) fn open_verified_parent_with_policy(
    path: &Path,
    expected_owner_uid: u32,
    policy: AncestorOwnerPolicy,
) -> Result<(OwnedFd, CString), ConfigError> {
    if !path.is_absolute() || !is_canonical_absolute_path(path) {
        return Err(ConfigError::Io(
            "protected path must be absolute and normalized".into(),
        ));
    }
    let mut names = Vec::new();
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => names.push(name),
            _ => {
                return Err(ConfigError::Io(
                    "protected path must be normalized without relative components".into(),
                ))
            }
        }
    }
    let Some((file_name, directories)) = names.split_last() else {
        return Err(ConfigError::Io(
            "protected path must name a file inside a directory".into(),
        ));
    };
    let file_name = c_name(file_name)?;
    let mut current = open_root_directory()?;
    verify_directory_fd(&current, expected_owner_uid, directories.is_empty(), policy)?;
    for (index, directory) in directories.iter().enumerate() {
        let name = c_name(directory)?;
        let raw = unsafe {
            libc::openat(
                current.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(io_error(io::Error::last_os_error()));
        }
        let next = unsafe { OwnedFd::from_raw_fd(raw) };
        verify_directory_fd(
            &next,
            expected_owner_uid,
            index + 1 == directories.len(),
            policy,
        )?;
        current = next;
    }
    Ok((current, file_name))
}

pub(crate) fn read_protected_bytes(
    path: &Path,
    expected_owner_uid: u32,
) -> Result<Vec<u8>, ConfigError> {
    read_protected_bytes_with_policy(path, expected_owner_uid, AncestorOwnerPolicy::Production)
}

pub(crate) fn read_protected_bytes_if_exists(
    path: &Path,
    expected_owner_uid: u32,
) -> Result<Option<Vec<u8>>, ConfigError> {
    read_protected_bytes_inner(
        path,
        expected_owner_uid,
        AncestorOwnerPolicy::Production,
        true,
    )
}

pub(crate) fn read_protected_bytes_with_policy(
    path: &Path,
    expected_owner_uid: u32,
    policy: AncestorOwnerPolicy,
) -> Result<Vec<u8>, ConfigError> {
    read_protected_bytes_inner(path, expected_owner_uid, policy, false)
        .map(|bytes| bytes.expect("required protected file bytes"))
}

fn read_protected_bytes_inner(
    path: &Path,
    expected_owner_uid: u32,
    policy: AncestorOwnerPolicy,
    allow_missing: bool,
) -> Result<Option<Vec<u8>>, ConfigError> {
    let (parent, file_name) = open_verified_parent_with_policy(path, expected_owner_uid, policy)?;
    let raw = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            file_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        let error = io::Error::last_os_error();
        if allow_missing && error.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(io_error(error));
    }
    let file = unsafe { File::from_raw_fd(raw) };
    let metadata = file.metadata().map_err(io_error)?;
    if !metadata.file_type().is_file() {
        return Err(ConfigError::NotRegularFile);
    }
    let stat = fstat_metadata(&OwnedFd::from(file.try_clone().map_err(io_error)?))?;
    if stat.st_uid != expected_owner_uid {
        return Err(ConfigError::WrongOwner {
            expected: expected_owner_uid,
            actual: stat.st_uid,
        });
    }
    let mode = stat.st_mode & 0o7777;
    if mode & 0o022 != 0 {
        return Err(ConfigError::WritableByOthers(mode));
    }
    let mut bytes = Vec::new();
    file.take((MAX_CONFIG_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(io_error)?;
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::TooLarge);
    }
    Ok(Some(bytes))
}

fn existing_target_is_protected_regular(
    parent: &OwnedFd,
    file_name: &CString,
) -> Result<bool, ConfigError> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    let result = unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            file_name.as_ptr(),
            &mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result != 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::NotFound {
            return Ok(false);
        }
        return Err(io_error(error));
    }
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(ConfigError::NotRegularFile);
    }
    Ok(true)
}

static TEMPORARY_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Atomically replace a protected file using directory-relative operations on
/// the fully verified path chain, so an ancestor or target replacement cannot
/// redirect the write.
pub(crate) fn write_protected_file(
    path: &Path,
    expected_owner_uid: u32,
    mode: u32,
    payload: &[u8],
) -> Result<(), ConfigError> {
    write_protected_file_with_policy(
        path,
        expected_owner_uid,
        mode,
        payload,
        AncestorOwnerPolicy::Production,
    )
}

pub(crate) fn write_protected_file_with_policy(
    path: &Path,
    expected_owner_uid: u32,
    mode: u32,
    payload: &[u8],
    policy: AncestorOwnerPolicy,
) -> Result<(), ConfigError> {
    let (parent, file_name) = open_verified_parent_with_policy(path, expected_owner_uid, policy)?;
    existing_target_is_protected_regular(&parent, &file_name)?;
    let file_name_text = file_name
        .to_str()
        .map_err(|_| ConfigError::Io("protected file name is not UTF-8".into()))?;
    let nonce = TEMPORARY_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temporary_name = format!(".{file_name_text}.tmp-{}-{nonce}", std::process::id());
    let temporary = CString::new(temporary_name)
        .map_err(|_| ConfigError::Io("temporary protected file name contains NUL".into()))?;
    let raw = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            temporary.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode as libc::c_uint,
        )
    };
    if raw < 0 {
        return Err(io_error(io::Error::last_os_error()));
    }
    let mut file = unsafe { File::from_raw_fd(raw) };
    let result = (|| -> Result<(), ConfigError> {
        use std::io::Write;
        file.write_all(payload).map_err(io_error)?;
        file.sync_all().map_err(io_error)?;
        if unsafe { libc::fchmod(file.as_raw_fd(), mode as libc::mode_t) } != 0 {
            return Err(io_error(io::Error::last_os_error()));
        }
        let stat = fstat_metadata(&OwnedFd::from(file.try_clone().map_err(io_error)?))?;
        if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
            return Err(ConfigError::NotRegularFile);
        }
        if stat.st_uid != expected_owner_uid {
            return Err(ConfigError::WrongOwner {
                expected: expected_owner_uid,
                actual: stat.st_uid,
            });
        }
        if unsafe {
            libc::renameat(
                parent.as_raw_fd(),
                temporary.as_ptr(),
                parent.as_raw_fd(),
                file_name.as_ptr(),
            )
        } != 0
        {
            return Err(io_error(io::Error::last_os_error()));
        }
        if unsafe { libc::fsync(parent.as_raw_fd()) } != 0 {
            return Err(io_error(io::Error::last_os_error()));
        }
        Ok(())
    })();
    if result.is_err() {
        unsafe {
            libc::unlinkat(parent.as_raw_fd(), temporary.as_ptr(), 0);
        }
    }
    result
}

/// Remove a protected file without following symlinks. A missing file is
/// already fail-closed and is not an error.
pub(crate) fn remove_protected_file(
    path: &Path,
    expected_owner_uid: u32,
) -> Result<(), ConfigError> {
    remove_protected_file_with_policy(path, expected_owner_uid, AncestorOwnerPolicy::Production)
}

pub(crate) fn remove_protected_file_with_policy(
    path: &Path,
    expected_owner_uid: u32,
    policy: AncestorOwnerPolicy,
) -> Result<(), ConfigError> {
    let (parent, file_name) = open_verified_parent_with_policy(path, expected_owner_uid, policy)?;
    if !existing_target_is_protected_regular(&parent, &file_name)? {
        return Ok(());
    }
    if unsafe { libc::unlinkat(parent.as_raw_fd(), file_name.as_ptr(), 0) } != 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::NotFound {
            return Ok(());
        }
        return Err(io_error(error));
    }
    if unsafe { libc::fsync(parent.as_raw_fd()) } != 0 {
        return Err(io_error(io::Error::last_os_error()));
    }
    Ok(())
}

pub fn load_protected_config(
    path: &Path,
    expected_owner_uid: u32,
) -> Result<DeploymentConfig, ConfigError> {
    let bytes = read_protected_bytes(path, expected_owner_uid)?;
    DeploymentConfig::from_json(&bytes)
}

pub trait ConfigSource: Send {
    fn load(&mut self) -> Result<DeploymentConfig, ConfigError>;

    fn watch_path(&self) -> Option<&Path> {
        None
    }
}

pub struct ProtectedFileConfig {
    path: PathBuf,
    expected_owner_uid: u32,
}

impl ProtectedFileConfig {
    pub fn new(path: impl Into<PathBuf>, expected_owner_uid: u32) -> Self {
        Self {
            path: path.into(),
            expected_owner_uid,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl ConfigSource for ProtectedFileConfig {
    fn load(&mut self) -> Result<DeploymentConfig, ConfigError> {
        load_protected_config(&self.path, self.expected_owner_uid)
    }

    fn watch_path(&self) -> Option<&Path> {
        Some(&self.path)
    }
}

pub fn load_protected_authority_config(
    path: &Path,
    expected_owner_uid: u32,
) -> Result<AuthorityDeploymentConfig, ConfigError> {
    let bytes = read_protected_bytes(path, expected_owner_uid)?;
    AuthorityDeploymentConfig::from_json(&bytes)
}

pub fn load_protected_registrar_config(
    path: &Path,
    expected_owner_uid: u32,
) -> Result<RegistrarDeploymentConfig, ConfigError> {
    let bytes = read_protected_bytes(path, expected_owner_uid)?;
    RegistrarDeploymentConfig::from_json(&bytes)
}

pub fn load_protected_producer_config(
    path: &Path,
    expected_owner_uid: u32,
) -> Result<ProducerDeploymentConfig, ConfigError> {
    let bytes = read_protected_bytes(path, expected_owner_uid)?;
    ProducerDeploymentConfig::from_json(&bytes)
}

pub trait RegistrarConfigSource: Send {
    fn load(&mut self) -> Result<RegistrarDeploymentConfig, ConfigError>;

    fn watch_path(&self) -> Option<&Path> {
        None
    }
}

pub struct ProtectedFileRegistrarConfig {
    path: PathBuf,
    expected_owner_uid: u32,
}

impl ProtectedFileRegistrarConfig {
    pub fn new(path: impl Into<PathBuf>, expected_owner_uid: u32) -> Self {
        Self {
            path: path.into(),
            expected_owner_uid,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl RegistrarConfigSource for ProtectedFileRegistrarConfig {
    fn load(&mut self) -> Result<RegistrarDeploymentConfig, ConfigError> {
        load_protected_registrar_config(&self.path, self.expected_owner_uid)
    }

    fn watch_path(&self) -> Option<&Path> {
        Some(&self.path)
    }
}

pub trait AuthorityConfigSource: Send {
    fn load(&mut self) -> Result<AuthorityDeploymentConfig, ConfigError>;

    fn watch_path(&self) -> Option<&Path> {
        None
    }
}

pub struct ProtectedFileAuthorityConfig {
    path: PathBuf,
    expected_owner_uid: u32,
}

impl ProtectedFileAuthorityConfig {
    pub fn new(path: impl Into<PathBuf>, expected_owner_uid: u32) -> Self {
        Self {
            path: path.into(),
            expected_owner_uid,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl AuthorityConfigSource for ProtectedFileAuthorityConfig {
    fn load(&mut self) -> Result<AuthorityDeploymentConfig, ConfigError> {
        load_protected_authority_config(&self.path, self.expected_owner_uid)
    }

    fn watch_path(&self) -> Option<&Path> {
        Some(&self.path)
    }
}

pub fn sample_config_json() -> String {
    let config = DeploymentConfig {
        socket: SocketConfig {
            path: "/run/luwe/audio-mic-gate/control.sock".into(),
            group: "luwe-audiod".into(),
        },
        authority: AuthorityConfig {
            unit: "luwe-audio-mic-gate.service".into(),
        },
        publisher: PublisherIdentity { uid: 1001 },
        consumer: ConsumerIdentity {
            unit: "luwe-audiod.service".into(),
            uid: 1002,
        },
        catalog: CatalogConfig {
            socket: SocketConfig {
                path: DEFAULT_CATALOG_SOCKET_PATH.into(),
                group: "luwe-audiod".into(),
            },
            authority: CatalogAuthorityIdentity {
                unit: "luwe-audio-grant-authority.service".into(),
                uid: 1003,
            },
        },
        max_age_ns: 2_000_000_000,
        refresh_ns: 500_000_000,
        grants_path: DEFAULT_GRANTS_PATH.into(),
        sources: vec![SourceGates {
            source: OpaqueId::parse("00112233445566778899aabbccddeeff").expect("source"),
            gates: vec![GateSpec::None],
        }],
    };
    serde_json::to_string_pretty(&config).expect("sample config serializes")
}

pub fn sample_authority_config_json() -> String {
    let config = AuthorityDeploymentConfig {
        socket: SocketConfig {
            path: DEFAULT_CATALOG_SOCKET_PATH.into(),
            group: "luwe-audiod".into(),
        },
        authority: AuthorityIdentity {
            unit: "luwe-audio-grant-authority.service".into(),
            uid: 1003,
        },
        audiod: PeerIdentity {
            unit: "luwe-audiod.service".into(),
            uid: 1002,
        },
        publisher: PeerIdentity {
            unit: "luwe-audio-mic-gate.service".into(),
            uid: 1001,
        },
        registrar: PeerIdentity {
            unit: "luwe-audio-graph-registrar.service".into(),
            uid: 1004,
        },
        grants_path: DEFAULT_GRANTS_PATH.into(),
        device_grants_path: DEFAULT_DEVICE_GRANTS_PATH.into(),
        graph_bindings_path: DEFAULT_GRAPH_BINDINGS_PATH.into(),
    };
    serde_json::to_string_pretty(&config).expect("sample authority config serializes")
}

pub fn sample_registrar_config_json() -> String {
    let config = RegistrarDeploymentConfig {
        registrar: PeerIdentity {
            unit: "luwe-audio-graph-registrar.service".into(),
            uid: 1004,
        },
        backend: PeerIdentity {
            unit: "luwe-audio-graph-observer.service".into(),
            uid: 1002,
        },
        graph_bindings_path: DEFAULT_GRAPH_BINDINGS_PATH.into(),
        device_grants_path: DEFAULT_DEVICE_GRANTS_PATH.into(),
        observation_max_age_ns: 1_000_000_000,
        backend_socket: SocketConfig {
            path: DEFAULT_BACKEND_SOCKET_PATH.into(),
            group: "luwe-audiod".into(),
        },
    };
    serde_json::to_string_pretty(&config).expect("sample registrar config serializes")
}

pub fn sample_producer_config_json() -> String {
    let config = ProducerDeploymentConfig {
        producer: PeerIdentity {
            unit: "luwe-audio-graph-observer.service".into(),
            uid: 1002,
        },
        pipewire: PeerIdentity {
            unit: "luwe-audio-pipewire.service".into(),
            uid: 1002,
        },
        audiod: PeerIdentity {
            unit: "luwe-audiod.service".into(),
            uid: 1002,
        },
        registrar: PeerIdentity {
            unit: "luwe-audio-graph-registrar.service".into(),
            uid: 1004,
        },
        backend_socket: SocketConfig {
            path: DEFAULT_BACKEND_SOCKET_PATH.into(),
            group: "luwe-audiod".into(),
        },
        change_gate: SocketConfig {
            path: DEFAULT_CHANGE_GATE_PATH.into(),
            group: "luwe-audiod".into(),
        },
        pipewire_runtime_dir: DEFAULT_PIPEWIRE_RUNTIME_DIR.into(),
        graph_probe_command: DEFAULT_GRAPH_PROBE_COMMAND.into(),
        graph_probe_timeout_ms: 2_000,
        device_grants_path: DEFAULT_DEVICE_GRANTS_PATH.into(),
        graph_bindings_path: DEFAULT_GRAPH_BINDINGS_PATH.into(),
        backend_authorization_path: DEFAULT_BACKEND_AUTHORIZATION_PATH.into(),
    };
    serde_json::to_string_pretty(&config).expect("sample producer config serializes")
}

pub fn socket_path(config: &DeploymentConfig) -> PathBuf {
    PathBuf::from(&config.socket.path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn valid_config() -> DeploymentConfig {
        DeploymentConfig::from_json(sample_config_json().as_bytes()).expect("sample config")
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "luwe-mic-gate-cfg-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        fs::create_dir_all(&dir).expect("temp dir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("mode");
        dir
    }

    #[test]
    fn sample_config_is_valid_and_has_no_implicit_fields() {
        let config = valid_config();
        assert_eq!(config.max_age_ns, 2_000_000_000);
        assert_eq!(config.sources.len(), 1);
        assert_eq!(config.grants_path, DEFAULT_GRANTS_PATH);
        let value = serde_json::to_value(&config).expect("json");
        let object = value.as_object().expect("object");
        assert_eq!(object.len(), 9);
        assert!(object.contains_key("catalog"));
        assert!(object.contains_key("grants_path"));
        assert!(object.contains_key("max_age_ns"));
        assert!(object.contains_key("refresh_ns"));
        assert!(object.contains_key("sources"));
    }

    #[test]
    fn catalog_identity_and_socket_must_be_distinct_from_gate_peers() {
        let mut config = valid_config();
        config.catalog.authority.uid = config.consumer.uid;
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.catalog.authority.unit = config.authority.unit.clone();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.catalog.socket.path = config.socket.path.clone();
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.grants_path = config.catalog.socket.path.clone();
        assert!(config.validate().is_err());
    }

    #[test]
    fn authority_config_requires_distinct_unit_and_uid_identities() {
        let config =
            AuthorityDeploymentConfig::from_json(sample_authority_config_json().as_bytes())
                .expect("sample authority config");
        assert_eq!(config.socket.path, DEFAULT_CATALOG_SOCKET_PATH);
        assert_eq!(config.grants_path, DEFAULT_GRANTS_PATH);
        assert_eq!(config.device_grants_path, DEFAULT_DEVICE_GRANTS_PATH);
        assert_eq!(config.graph_bindings_path, DEFAULT_GRAPH_BINDINGS_PATH);
        assert_eq!(config.registrar.unit, "luwe-audio-graph-registrar.service");

        let mut same_uid = config.clone();
        same_uid.publisher.uid = same_uid.audiod.uid;
        assert!(same_uid.validate().is_err());

        let mut same_unit = config.clone();
        same_unit.audiod.unit = same_unit.publisher.unit.clone();
        assert!(same_unit.validate().is_err());

        let mut same_registrar_uid = config.clone();
        same_registrar_uid.registrar.uid = same_registrar_uid.audiod.uid;
        assert!(same_registrar_uid.validate().is_err());

        let mut same_registrar_unit = config.clone();
        same_registrar_unit.registrar.unit = same_registrar_unit.publisher.unit.clone();
        assert!(same_registrar_unit.validate().is_err());

        let mut outside_run = config.clone();
        outside_run.graph_bindings_path = "/var/lib/luwe/audio-graph/bindings.json".into();
        assert!(outside_run.validate().is_err());

        let mut colliding_paths = config;
        colliding_paths.grants_path = colliding_paths.device_grants_path.clone();
        assert!(colliding_paths.validate().is_err());
        let mut colliding_bindings =
            AuthorityDeploymentConfig::from_json(sample_authority_config_json().as_bytes())
                .expect("sample authority config");
        colliding_bindings.graph_bindings_path = colliding_bindings.grants_path.clone();
        assert!(colliding_bindings.validate().is_err());
    }

    #[test]
    fn registrar_config_requires_distinct_identities_and_protected_run_paths() {
        let config =
            RegistrarDeploymentConfig::from_json(sample_registrar_config_json().as_bytes())
                .expect("sample registrar config");
        assert_eq!(config.registrar.unit, "luwe-audio-graph-registrar.service");
        assert_eq!(config.backend.unit, "luwe-audio-graph-observer.service");
        assert_eq!(config.graph_bindings_path, DEFAULT_GRAPH_BINDINGS_PATH);
        assert_eq!(config.backend_socket.path, DEFAULT_BACKEND_SOCKET_PATH);
        assert_eq!(config.backend_socket.group, "luwe-audiod");
        assert_eq!(config.device_grants_path, DEFAULT_DEVICE_GRANTS_PATH);

        let mut same_uid = config.clone();
        same_uid.backend.uid = same_uid.registrar.uid;
        assert!(same_uid.validate().is_err());

        let mut same_unit = config.clone();
        same_unit.backend.unit = same_unit.registrar.unit.clone();
        assert!(same_unit.validate().is_err());

        let mut outside_run = config.clone();
        outside_run.graph_bindings_path = "/etc/luwe/audio-graph.json".into();
        assert!(outside_run.validate().is_err());

        let mut outside_run_source = config.clone();
        outside_run_source.backend_socket.path = "/tmp/backend.sock".into();
        assert!(outside_run_source.validate().is_err());

        let mut colliding = config;
        colliding.graph_bindings_path = colliding.backend_socket.path.clone();
        assert!(colliding.validate().is_err());
    }

    #[test]
    fn paths_must_be_canonical_and_mutual_exclusion_uses_normalized_aliases() {
        for alias in [
            "/run//luwe/audio-graph/bindings.json",
            "/run/./luwe/audio-graph/bindings.json",
            "/run/luwe/audio-graph/./bindings.json",
            "/run/luwe/audio-graph/bindings.json/",
        ] {
            let mut config = valid_config();
            config.grants_path = alias.into();
            assert!(
                config.validate().is_err(),
                "non-canonical path {alias} was accepted"
            );
        }

        let mut config =
            RegistrarDeploymentConfig::from_json(sample_registrar_config_json().as_bytes())
                .expect("sample registrar config");
        config.backend_socket.path = "/run/luwe/audio-graph/./backend.sock".into();
        assert!(config.validate().is_err());

        let mut config =
            AuthorityDeploymentConfig::from_json(sample_authority_config_json().as_bytes())
                .expect("sample authority config");
        config.device_grants_path = "/etc/luwe/../luwe/audio-device-grants.json".into();
        assert!(config.validate().is_err());
    }

    #[test]
    fn config_requires_positive_age_and_refresh_at_most_half_of_it() {
        let mut config = valid_config();
        config.max_age_ns = 0;
        assert!(config.validate().is_err());
        config.max_age_ns = 1_000;
        config.refresh_ns = 501;
        assert!(config.validate().is_err());
        config.refresh_ns = 0;
        assert!(config.validate().is_err());
        config.refresh_ns = 500;
        config.validate().expect("half of max_age_ns is accepted");
    }

    #[test]
    fn config_rejects_pseudo_filesystem_and_relative_paths() {
        for path in [
            "/proc/control.sock",
            "/sys/control.sock",
            "/dev/shm/control.sock",
            "relative.sock",
            "/run/luwe/../tmp/control.sock",
        ] {
            let mut config = valid_config();
            config.socket.path = path.into();
            assert!(config.validate().is_err(), "socket path {path} accepted");
        }
        for path in [
            "/proc/grants.json",
            "/sys/grants.json",
            "/dev/shm/grants.json",
            "grants.json",
        ] {
            let mut config = valid_config();
            config.grants_path = path.into();
            assert!(config.validate().is_err(), "grants path {path} accepted");
        }
        let mut config = valid_config();
        config.grants_path = config.socket.path.clone();
        assert!(config.validate().is_err());
    }

    #[test]
    fn config_rejects_missing_or_extra_fields() {
        for field in ["max_age_ns", "grants_path", "sources"] {
            let mut value = serde_json::to_value(valid_config()).expect("json");
            value.as_object_mut().expect("object").remove(field);
            assert!(
                DeploymentConfig::from_json(&serde_json::to_vec(&value).expect("json")).is_err(),
                "missing {field} accepted"
            );
        }
        let mut value = serde_json::to_value(valid_config()).expect("json");
        value["defaults"] = serde_json::json!({"state": "open"});
        assert!(DeploymentConfig::from_json(&serde_json::to_vec(&value).expect("json")).is_err());
    }

    #[test]
    fn config_rejects_same_identity_for_publisher_and_consumer() {
        let mut config = valid_config();
        config.consumer.uid = config.publisher.uid;
        assert!(config.validate().is_err());
    }

    #[test]
    fn config_rejects_alsa_sound_tree_and_virtual_gate_paths() {
        for path in [
            "/sys/class/sound/card0/controlC0",
            "/sys/devices/pci0000:00/0000:00:1f.3/sound/card0/mute",
            "/sys/devices/virtual/misc/micmute",
            "/proc/asound/card0/switch",
            "/dev/snd/controlC0",
        ] {
            let mut config = valid_config();
            config.sources[0].gates = vec![GateSpec::Sysfs {
                path: path.into(),
                open: "0".into(),
                blocked: "1".into(),
            }];
            assert!(config.validate().is_err(), "gate path {path} was accepted");
        }
    }

    #[test]
    fn config_rejects_duplicate_sources_gates_and_equal_tokens() {
        let mut config = valid_config();
        config.sources.push(config.sources[0].clone());
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.sources[0].gates = vec![GateSpec::None, GateSpec::None];
        assert!(config.validate().is_err());

        let mut config = valid_config();
        config.sources[0].gates = vec![GateSpec::Sysfs {
            path: "/sys/devices/platform/luwe-mic-switch/state".into(),
            open: "1".into(),
            blocked: "1".into(),
        }];
        assert!(config.validate().is_err());
    }

    #[test]
    fn source_gates_lookup_returns_every_gate_for_the_source_only() {
        let mut config = valid_config();
        let other_source = OpaqueId::parse("11112233445566778899aabbccddeeff").expect("source");
        config.sources[0].gates = vec![
            GateSpec::None,
            GateSpec::Sysfs {
                path: "/sys/devices/platform/luwe-mic-switch/state".into(),
                open: "0".into(),
                blocked: "1".into(),
            },
        ];
        config.sources.push(SourceGates {
            source: other_source,
            gates: vec![GateSpec::None],
        });
        config.validate().expect("multiple sources");
        let source = config.sources[0].source;
        let gates = config.source_gates(source).expect("gates");
        assert_eq!(gates.len(), 2);
        assert_eq!(
            config.source_gates(other_source),
            Some(&[GateSpec::None][..])
        );
        let unknown = OpaqueId::parse("22223333445566778899aabbccddeeff").expect("source");
        assert_eq!(config.source_gates(unknown), None);
    }

    #[test]
    fn protected_config_file_checks_owner_mode_parent_and_symlinks() {
        let dir = temp_dir("protected");
        let path = dir.join("config.json");
        fs::write(&path, sample_config_json()).expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("mode");
        let owner = fs::metadata(&path).expect("metadata").uid();
        load_protected_config(&path, owner).expect("protected config");
        assert!(matches!(
            load_protected_config(&path, owner + 1),
            Err(ConfigError::WrongOwner { .. }) | Err(ConfigError::ParentWrongOwner { .. })
        ));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o664)).expect("mode");
        assert!(matches!(
            load_protected_config(&path, owner),
            Err(ConfigError::WritableByOthers(_))
        ));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("mode");
        let link = dir.join("link.json");
        std::os::unix::fs::symlink(&path, &link).expect("symlink");
        assert!(matches!(
            load_protected_config(&link, owner),
            Err(ConfigError::Io(_)) | Err(ConfigError::NotRegularFile)
        ));
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).expect("mode");
        assert!(matches!(
            load_protected_config(&path, owner),
            Err(ConfigError::WritableByOthers(_))
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn protected_read_and_write_reject_ancestor_symlinks_and_writable_ancestors() {
        let dir = temp_dir("ancestors");
        let nested = dir.join("protected");
        fs::create_dir_all(&nested).expect("nested");
        fs::set_permissions(&nested, fs::Permissions::from_mode(0o750)).expect("nested mode");
        let target = nested.join("record.json");
        fs::write(&target, sample_config_json()).expect("write");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).expect("file mode");
        let owner = fs::metadata(&nested).expect("metadata").uid();
        load_protected_config(&target, owner).expect("normal chain");
        write_protected_file(&target, owner, 0o644, sample_config_json().as_bytes())
            .expect("normal write");

        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).expect("writable ancestor");
        assert!(matches!(
            load_protected_config(&target, owner),
            Err(ConfigError::WritableByOthers(_))
        ));
        assert!(write_protected_file(&target, owner, 0o644, b"{}").is_err());
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("restore dir");

        let linked = dir.join("linked");
        std::os::unix::fs::symlink(&nested, &linked).expect("ancestor symlink");
        assert!(load_protected_config(&linked.join("record.json"), owner).is_err());
        assert!(write_protected_file(&linked.join("record.json"), owner, 0o644, b"{}").is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unauthorized_higher_ancestor_owner_is_rejected_without_group_or_world_write() {
        let dir = temp_dir("unowned-ancestor");
        let owner = fs::metadata(&dir).expect("metadata").uid();
        let metadata = fs::metadata(&dir).expect("metadata");
        assert_eq!(
            metadata.mode() & 0o022,
            0,
            "fixture has no group/world write"
        );
        assert_ne!(metadata.uid(), 0, "fixture ancestor is unprivileged");
        let raw = unsafe {
            libc::open(
                c_path(&dir).as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        assert!(raw >= 0, "open fixture directory");
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // The directory has owner write and no group/world write, yet its
        // owner is not the expected protected owner: the owner can still
        // rename or delete entries, so production must reject the chain.
        let expected = owner.wrapping_add(1);
        assert!(matches!(
            verify_directory_fd(&fd, expected, false, AncestorOwnerPolicy::Production),
            Err(ConfigError::ParentWrongOwner { expected: actual_expected, actual })
                if actual_expected == expected && actual == owner
        ));
        // The user-namespace test policy is the only one that accepts the
        // overflow owner; it must not change the production decision above.
        assert!(
            verify_directory_fd(&fd, expected, false, AncestorOwnerPolicy::UserNamespaceTest)
                .is_err()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn production_rejects_uid_65534_ancestor_and_only_explicit_test_policy_accepts_it() {
        let expected = 1000;
        assert!(ancestor_owner_allowed(
            0,
            expected,
            AncestorOwnerPolicy::Production
        ));
        assert!(ancestor_owner_allowed(
            expected,
            expected,
            AncestorOwnerPolicy::Production
        ));
        assert!(
            !ancestor_owner_allowed(65_534, expected, AncestorOwnerPolicy::Production),
            "production must reject an ancestor owned by the old UID 65534 exception"
        );
        assert!(
            ancestor_owner_allowed(65_534, expected, AncestorOwnerPolicy::UserNamespaceTest),
            "only the explicit user-namespace test policy accepts UID 65534"
        );
        assert!(
            !ancestor_owner_allowed(65_533, expected, AncestorOwnerPolicy::UserNamespaceTest),
            "the test policy must not accept other unprivileged ancestor owners"
        );
    }

    fn c_path(path: &Path) -> CString {
        use std::os::unix::ffi::OsStrExt;
        CString::new(path.as_os_str().as_bytes()).expect("path")
    }
}
