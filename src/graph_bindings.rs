//! Managed graph bindings: the protected records, the kernel device identity
//! behind an actual open, the object-level evidence the managed PipeWire
//! backend derives from the real graph, and the co-ordered writer protocol the
//! M-R1 device policy uses.
//!
//! `luwe-audiod` reads the device grant and graph binding records; the M-R1
//! device policy is their only production writer. Every replacement or removal
//! of `device_grants_path` takes the exclusive directory lock the grant
//! authority's registration commit excludes against, so a legal withdrawal
//! cannot interleave between the authority's final readback and its commit.
//!
//! The evidence builder signs a graph object only when that object is actually
//! opened and used by the managed backend: the node's `object.serial` must be
//! unique, its real parent `device.id` must be the authorized card object, and
//! it must be running or linked. Device numbers, node paths, inodes, the
//! backend fd table and the kernel PCM owner corroborate the open but never
//! replace that object association.

use std::collections::BTreeSet;
use std::ffi::{CString, OsStr, OsString};
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as Json};
use sha2::{Digest, Sha256};

use crate::physical_gate::{
    ensure_hex32, exact_object, is_hex32, parse_unique_json, read_protected_bytes,
    read_protected_bytes_for_writer, required_array, required_hex, required_str, required_u64,
    DeviceCapability, DeviceGrantsRecord, GateError, GraphBindingsRecord,
};

pub const GRAPH_BINDING_VERSION: u64 = 1;
pub const DEVICE_GRANT_RECORD_VERSION: u64 = 1;
pub const AUTHORIZATION_RECORD_VERSION: u64 = 1;
pub const PROVEN_BINDING_RECORD_VERSION: u64 = 1;
pub const DEVICE_GRANT_FILE_MODE: u32 = 0o644;
pub const AUTHORIZATION_FILE_MODE: u32 = 0o640;
pub const PRODUCER_CONFIG_FILE_MODE: u32 = 0o644;
pub const PRODUCER_OBSERVE_INTERVAL_MS: u64 = 100;

/// Allocate one 128-bit opaque identifier.
pub fn random_hex32() -> String {
    let mut bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
    let mut hex = String::with_capacity(32);
    for byte in bytes {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}
pub const MAX_GRAPH_PROBE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_RECORD_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_PRODUCER_CONFIG_PATH: &str = "/etc/luwe/audio-graph-producer.json";
pub const DEFAULT_CHANGE_ENTRY_PATH: &str = "/usr/bin/luwe-audio-graph-change";

/// Kernel identity of one character device node. The managed backend derives
/// it from `fstat` on the opened descriptor and the kernel
/// `/sys/dev/char/<major>:<minor>` instance path, never from graph attributes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KernelDeviceIdentity {
    pub major: u32,
    pub minor: u32,
    pub sysfs_path: String,
    pub node_inode: u64,
}

impl KernelDeviceIdentity {
    pub fn from_file(file: &File) -> Result<Self, GateError> {
        let metadata = file
            .metadata()
            .map_err(|error| GateError::unavailable(format!("device stat failed: {error}")))?;
        if !metadata.file_type().is_char_device() {
            return Err(GateError::invalid("granted node is not a character device"));
        }
        let rdev = metadata.rdev();
        let major = libc::major(rdev);
        let minor = libc::minor(rdev);
        let canonical =
            std::fs::canonicalize(format!("/sys/dev/char/{major}:{minor}")).map_err(|error| {
                GateError::unavailable(format!("kernel device identity unavailable: {error}"))
            })?;
        let Some(sysfs_path) = canonical.to_str().map(ToOwned::to_owned) else {
            return Err(GateError::invalid("kernel device identity is not UTF-8"));
        };
        if !sysfs_path.starts_with("/sys/devices/") {
            return Err(GateError::invalid(
                "kernel device identity is not a real /sys/devices instance",
            ));
        }
        Ok(Self {
            major,
            minor,
            sysfs_path,
            node_inode: metadata.ino(),
        })
    }

    /// Inspect a node's kernel identity through an `O_PATH` descriptor.
    ///
    /// The managed observer must not open the ALSA driver itself: an active
    /// capture substream owned by PipeWire answers a second open with `EBUSY`,
    /// and the unprivileged observer has no raw device read grant. `O_PATH`
    /// still pins the lifecycle inode and character-device identity, while the
    /// backend's own fd table and live PCM substream prove the actual open.
    pub fn from_path_reference(path: &str) -> Result<(File, Self), GateError> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|error| {
                GateError::unavailable(format!(
                    "granted node {path} cannot be inspected without following links: {error}"
                ))
            })?;
        let identity = Self::from_file(&file)?;
        Ok((file, identity))
    }

    pub fn validate(&self, field: &str) -> Result<(), GateError> {
        let parsed = Path::new(&self.sysfs_path);
        let canonical = parsed.is_absolute()
            && parsed
                .components()
                .all(|component| matches!(component, Component::RootDir | Component::Normal(_)))
            && self.sysfs_path.starts_with("/sys/devices/");
        if !canonical {
            return Err(GateError::invalid(format!(
                "{field}.sysfs_path must be a canonical kernel device instance path under /sys/devices"
            )));
        }
        if self.node_inode == 0 {
            return Err(GateError::invalid(format!(
                "{field}.node_inode must name the opened device node's lifecycle inode"
            )));
        }
        Ok(())
    }

    pub fn from_json(value: &Json, label: &str) -> Result<Self, GateError> {
        let object = exact_object(
            value,
            &["major", "minor", "sysfs_path", "node_inode"],
            label,
        )?;
        let identity = Self {
            major: required_u64(object, "major", label)?
                .try_into()
                .map_err(|_| GateError::invalid(format!("{label}.major must fit in u32")))?,
            minor: required_u64(object, "minor", label)?
                .try_into()
                .map_err(|_| GateError::invalid(format!("{label}.minor must fit in u32")))?,
            sysfs_path: required_str(object, "sysfs_path", label)?,
            node_inode: required_u64(object, "node_inode", label)?,
        };
        identity.validate(label)?;
        Ok(identity)
    }
}

/// The node-identity boundary: production pins the real character device with
/// an `O_PATH|O_NOFOLLOW` reference; tests inject the same kernel identity facts
/// for synthetic ALSA node paths. Pinning the node proves its lifecycle inode
/// and device identity without opening the ALSA driver, so an occupied capture
/// PCM does not turn a still-valid grant into a lost-proof result.
pub trait NodeOpener: Send + Sync {
    fn open_node(&self, path: &str) -> Result<(File, KernelDeviceIdentity), GateError>;

    fn verify_node(
        &self,
        path: &str,
        expected: &KernelDeviceIdentity,
    ) -> Result<(File, KernelDeviceIdentity), GateError> {
        let (file, identity) = self.open_node(path)?;
        if &identity != expected {
            return Err(GateError::invalid(format!(
                "the kernel identity of {path} is not the granted device instance"
            )));
        }
        Ok((file, identity))
    }
}

/// Production opener: an `O_PATH | O_NOFOLLOW | O_CLOEXEC` reference plus
/// `fstat` and `/sys/dev/char` identity. The returned descriptor keeps the
/// inspected node pinned while the identity is checked; the managed backend
/// separately proves the actual open and use.
pub struct SystemNodeOpener;

impl NodeOpener for SystemNodeOpener {
    fn open_node(&self, path: &str) -> Result<(File, KernelDeviceIdentity), GateError> {
        KernelDeviceIdentity::from_path_reference(path)
    }
}

/// Inspect the node through `O_PATH|O_NOFOLLOW` and prove the complete kernel
/// identity.
pub fn open_checked_node(
    path: &str,
    expected: &KernelDeviceIdentity,
) -> Result<(File, KernelDeviceIdentity), GateError> {
    SystemNodeOpener.verify_node(path, expected)
}

fn parse_alsa_control_node(path: &str) -> Option<u32> {
    let name = Path::new(path).file_name()?.to_str()?;
    let rest = name.strip_prefix("controlC")?;
    rest.parse::<u32>().ok()
}

fn parse_alsa_capture_node(path: &str) -> Option<(u32, u32)> {
    let name = Path::new(path).file_name()?.to_str()?;
    let rest = name.strip_prefix("pcmC")?;
    let (card_text, rest) = rest.split_once('D')?;
    let card = card_text.parse::<u32>().ok()?;
    let device_text = rest.strip_suffix('c')?;
    let device = device_text.parse::<u32>().ok()?;
    Some((card, device))
}

fn validate_device_node_path(path: &str, field: &str) -> Result<(), GateError> {
    let parsed = Path::new(path);
    if !parsed.is_absolute()
        || path.contains("//")
        || parsed
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(GateError::invalid(format!(
            "{field} must be an absolute normalized device node path"
        )));
    }
    Ok(())
}

/// The protected M-R1 authorization result handed to the managed graph backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendAuthorizationInput {
    pub actual_input: String,
    pub node_path: String,
    pub node_device: KernelDeviceIdentity,
    pub direction: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendAuthorizationEntry {
    pub grant: String,
    pub device_instance: String,
    pub card_node: String,
    pub card_device: KernelDeviceIdentity,
    pub inputs: Vec<BackendAuthorizationInput>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendAuthorization {
    pub v: u64,
    pub group_generation: String,
    pub entries: Vec<BackendAuthorizationEntry>,
}

impl BackendAuthorization {
    pub fn empty(group_generation: &str) -> Result<Self, GateError> {
        let authorization = Self {
            v: AUTHORIZATION_RECORD_VERSION,
            group_generation: ensure_hex32(group_generation, "authorization.group_generation")?,
            entries: Vec::new(),
        };
        authorization.validate()?;
        Ok(authorization)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, GateError> {
        let value = parse_unique_json(bytes)?;
        let object = exact_object(
            &value,
            &["v", "group_generation", "entries"],
            "authorization",
        )?;
        if required_u64(object, "v", "authorization")? != AUTHORIZATION_RECORD_VERSION {
            return Err(GateError::invalid("authorization.v must be 1"));
        }
        let group_generation = ensure_hex32(
            &required_str(object, "group_generation", "authorization")?,
            "authorization.group_generation",
        )?;
        let mut entries = Vec::new();
        let mut seen_grants = BTreeSet::new();
        let mut seen_instances = BTreeSet::new();
        let mut seen_inputs = BTreeSet::new();
        for (index, raw) in required_array(object, "entries", "authorization")?
            .iter()
            .enumerate()
        {
            let label = format!("authorization.entries[{index}]");
            let entry_object = exact_object(
                raw,
                &[
                    "grant",
                    "device_instance",
                    "card_node",
                    "card_device",
                    "inputs",
                ],
                &label,
            )?;
            let grant = required_hex(entry_object, "grant", &label)?;
            let device_instance = required_hex(entry_object, "device_instance", &label)?;
            if !seen_grants.insert(grant.clone()) {
                return Err(GateError::invalid(format!("{label}.grant is repeated")));
            }
            if !seen_instances.insert(device_instance.clone()) {
                return Err(GateError::invalid(format!(
                    "{label}.device_instance is repeated"
                )));
            }
            let card_node = required_str(entry_object, "card_node", &label)?;
            validate_device_node_path(&card_node, &format!("{label}.card_node"))?;
            let card_device = KernelDeviceIdentity::from_json(
                required(entry_object, "card_device", &label)?,
                &format!("{label}.card_device"),
            )?;
            let mut inputs = Vec::new();
            for (input_index, raw_input) in required_array(entry_object, "inputs", &label)?
                .iter()
                .enumerate()
            {
                let input_label = format!("{label}.inputs[{input_index}]");
                let input_object = exact_object(
                    raw_input,
                    &["actual_input", "node_path", "node_device", "direction"],
                    &input_label,
                )?;
                let actual_input = required_hex(input_object, "actual_input", &input_label)?;
                if !seen_inputs.insert(actual_input.clone()) {
                    return Err(GateError::invalid(format!(
                        "{input_label}.actual_input is repeated"
                    )));
                }
                let node_path = required_str(input_object, "node_path", &input_label)?;
                validate_device_node_path(&node_path, &format!("{input_label}.node_path"))?;
                let node_device = KernelDeviceIdentity::from_json(
                    required(input_object, "node_device", &input_label)?,
                    &format!("{input_label}.node_device"),
                )?;
                let direction = required_str(input_object, "direction", &input_label)?;
                if direction != "capture" {
                    return Err(GateError::invalid(format!(
                        "{input_label}.direction must be capture"
                    )));
                }
                let Some((card, _)) = parse_alsa_capture_node(&node_path) else {
                    return Err(GateError::invalid(format!(
                        "{input_label}.node_path must name an ALSA capture node"
                    )));
                };
                let Some(card_index) = parse_alsa_control_node(&card_node) else {
                    return Err(GateError::invalid(format!(
                        "{label}.card_node must name an ALSA control node"
                    )));
                };
                if card != card_index {
                    return Err(GateError::invalid(format!(
                        "{input_label}.node_path is on another ALSA card than the grant card"
                    )));
                }
                inputs.push(BackendAuthorizationInput {
                    actual_input,
                    node_path,
                    node_device,
                    direction,
                });
            }
            entries.push(BackendAuthorizationEntry {
                grant,
                device_instance,
                card_node,
                card_device,
                inputs,
            });
        }
        let authorization = Self {
            v: AUTHORIZATION_RECORD_VERSION,
            group_generation,
            entries,
        };
        authorization.validate()?;
        Ok(authorization)
    }

    pub fn validate(&self) -> Result<(), GateError> {
        if self.v != AUTHORIZATION_RECORD_VERSION {
            return Err(GateError::invalid("authorization.v must be 1"));
        }
        ensure_hex32(&self.group_generation, "authorization.group_generation")?;
        let mut grants = BTreeSet::new();
        let mut instances = BTreeSet::new();
        let mut inputs = BTreeSet::new();
        for (index, entry) in self.entries.iter().enumerate() {
            let label = format!("authorization.entries[{index}]");
            ensure_hex32(&entry.grant, &format!("{label}.grant"))?;
            ensure_hex32(&entry.device_instance, &format!("{label}.device_instance"))?;
            if !grants.insert(entry.grant.clone()) {
                return Err(GateError::invalid(format!("{label}.grant is repeated")));
            }
            if !instances.insert(entry.device_instance.clone()) {
                return Err(GateError::invalid(format!(
                    "{label}.device_instance is repeated"
                )));
            }
            validate_device_node_path(&entry.card_node, &format!("{label}.card_node"))?;
            entry
                .card_device
                .validate(&format!("{label}.card_device"))?;
            let Some(card_index) = parse_alsa_control_node(&entry.card_node) else {
                return Err(GateError::invalid(format!(
                    "{label}.card_node must name an ALSA control node"
                )));
            };
            for (input_index, input) in entry.inputs.iter().enumerate() {
                let input_label = format!("{label}.inputs[{input_index}]");
                ensure_hex32(&input.actual_input, &format!("{input_label}.actual_input"))?;
                if !inputs.insert(input.actual_input.clone()) {
                    return Err(GateError::invalid(format!(
                        "{input_label}.actual_input is repeated"
                    )));
                }
                validate_device_node_path(&input.node_path, &format!("{input_label}.node_path"))?;
                input
                    .node_device
                    .validate(&format!("{input_label}.node_device"))?;
                if input.direction != "capture" {
                    return Err(GateError::invalid(format!(
                        "{input_label}.direction must be capture"
                    )));
                }
                let Some((card, _)) = parse_alsa_capture_node(&input.node_path) else {
                    return Err(GateError::invalid(format!(
                        "{input_label}.node_path must name an ALSA capture node"
                    )));
                };
                if card != card_index {
                    return Err(GateError::invalid(format!(
                        "{input_label}.node_path is on another ALSA card than the grant card"
                    )));
                }
            }
        }
        Ok(())
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, GateError> {
        self.validate()?;
        let mut payload = serde_json::to_vec_pretty(self).map_err(|error| {
            GateError::invalid(format!("authorization does not serialize: {error}"))
        })?;
        payload.push(b'\n');
        Ok(payload)
    }
}

fn required<'a>(
    object: &'a Map<String, Json>,
    key: &str,
    label: &str,
) -> Result<&'a Json, GateError> {
    object
        .get(key)
        .ok_or_else(|| GateError::invalid(format!("{label}.{key} is required")))
}

/// The current managed device grant record as serialized for `device_grants_path`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceGrantRecordDocument {
    pub v: u64,
    pub grants: Vec<DeviceGrantEntryDocument>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceGrantEntryDocument {
    pub grant: String,
    pub device_instance: String,
    pub inputs: Vec<DeviceGrantInputDocument>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceGrantInputDocument {
    pub actual_input: String,
    pub capability: String,
    pub source: Option<String>,
}

impl DeviceGrantRecordDocument {
    pub fn from_record(record: &DeviceGrantsRecord) -> Result<Self, GateError> {
        let document = Self {
            v: DEVICE_GRANT_RECORD_VERSION,
            grants: record
                .grants
                .iter()
                .map(|grant| DeviceGrantEntryDocument {
                    grant: grant.grant.clone(),
                    device_instance: grant.device_instance.clone(),
                    inputs: grant
                        .inputs
                        .iter()
                        .map(|input| DeviceGrantInputDocument {
                            actual_input: input.actual_input.clone(),
                            capability: input.capability.as_str().to_string(),
                            source: input.source.clone(),
                        })
                        .collect(),
                })
                .collect(),
        };
        document.validate()?;
        Ok(document)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, GateError> {
        let mut payload = serde_json::to_vec_pretty(self).map_err(|error| {
            GateError::invalid(format!("device grants do not serialize: {error}"))
        })?;
        payload.push(b'\n');
        Ok(payload)
    }

    /// Re-parse through the reader's schema so a writer cannot publish a record
    /// the grant authority and audiod would reject.
    pub fn validate(&self) -> Result<(), GateError> {
        let bytes = serde_json::to_vec(self).map_err(|error| {
            GateError::invalid(format!("device grants do not serialize: {error}"))
        })?;
        DeviceGrantsRecord::from_bytes(&bytes)?;
        Ok(())
    }
}

/// A proven binding observation: the object-level evidence the managed backend
/// reports to the registrar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvenCardBinding {
    pub serial: u64,
    pub grant: String,
    pub device_instance: String,
    pub profile_revision: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvenInputBinding {
    pub serial: u64,
    pub card_serial: u64,
    pub actual_input: String,
    pub direction: String,
    pub source: Option<String>,
    pub profile_revision: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvenBindingRecord {
    pub v: u64,
    pub group_generation: String,
    pub backend_generation: String,
    pub cards: Vec<ProvenCardBinding>,
    pub inputs: Vec<ProvenInputBinding>,
}

impl ProvenBindingRecord {
    pub fn empty(group_generation: &str, backend_generation: &str) -> Result<Self, GateError> {
        let record = Self {
            v: PROVEN_BINDING_RECORD_VERSION,
            group_generation: ensure_hex32(group_generation, "proven.group_generation")?,
            backend_generation: ensure_hex32(backend_generation, "proven.backend_generation")?,
            cards: Vec::new(),
            inputs: Vec::new(),
        };
        record.validate()?;
        Ok(record)
    }

    pub fn validate(&self) -> Result<(), GateError> {
        if self.v != PROVEN_BINDING_RECORD_VERSION {
            return Err(GateError::invalid("proven.v must be 1"));
        }
        ensure_hex32(&self.group_generation, "proven.group_generation")?;
        ensure_hex32(&self.backend_generation, "proven.backend_generation")?;
        let mut card_serials = BTreeSet::new();
        let mut grants = BTreeSet::new();
        let mut devices = BTreeSet::new();
        for (index, card) in self.cards.iter().enumerate() {
            let label = format!("proven.cards[{index}]");
            if !card_serials.insert(card.serial) {
                return Err(GateError::invalid(format!("{label}.serial is repeated")));
            }
            if !grants.insert(card.grant.clone()) {
                return Err(GateError::invalid(format!("{label}.grant is repeated")));
            }
            if !devices.insert(card.device_instance.clone()) {
                return Err(GateError::invalid(format!(
                    "{label}.device_instance is repeated"
                )));
            }
            ensure_hex32(&card.grant, &format!("{label}.grant"))?;
            ensure_hex32(&card.device_instance, &format!("{label}.device_instance"))?;
            ensure_hex32(&card.profile_revision, &format!("{label}.profile_revision"))?;
        }
        let mut input_serials = BTreeSet::new();
        let mut actual_inputs = BTreeSet::new();
        for (index, input) in self.inputs.iter().enumerate() {
            let label = format!("proven.inputs[{index}]");
            if input_serials.contains(&input.serial) || card_serials.contains(&input.serial) {
                return Err(GateError::invalid(format!(
                    "{label}.serial collides with another reported object"
                )));
            }
            input_serials.insert(input.serial);
            if !card_serials.contains(&input.card_serial) {
                return Err(GateError::invalid(format!(
                    "{label}.card_serial does not name a reported card"
                )));
            }
            if !actual_inputs.insert(input.actual_input.clone()) {
                return Err(GateError::invalid(format!(
                    "{label}.actual_input is repeated"
                )));
            }
            ensure_hex32(&input.actual_input, &format!("{label}.actual_input"))?;
            if input.direction != "capture" {
                return Err(GateError::invalid(format!(
                    "{label}.direction must be capture"
                )));
            }
            if let Some(source) = &input.source {
                ensure_hex32(source, &format!("{label}.source"))?;
            }
            ensure_hex32(
                &input.profile_revision,
                &format!("{label}.profile_revision"),
            )?;
        }
        Ok(())
    }

    /// The backend channel frame handed to the registrar.
    pub fn to_request_bytes(&self) -> Result<Vec<u8>, GateError> {
        self.validate()?;
        let mut value = serde_json::to_value(self).map_err(|error| {
            GateError::invalid(format!("observation does not serialize: {error}"))
        })?;
        value
            .as_object_mut()
            .expect("record is an object")
            .insert("op".into(), Json::String("observe".into()));
        serde_json::to_vec(&value)
            .map_err(|error| GateError::invalid(format!("observation does not serialize: {error}")))
    }
}

/// The observable PipeWire graph the backend proof uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphDeviceObject {
    pub id: u64,
    pub serial: u64,
    pub sysfs_path: Option<String>,
    pub alsa_card: Option<u32>,
    pub alsa_path: Option<String>,
    pub profile_names: Vec<String>,
    pub profile_facts: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphNodeObject {
    pub id: u64,
    pub serial: u64,
    pub media_class: Option<String>,
    pub device_id: Option<u64>,
    pub alsa_card: Option<u32>,
    pub alsa_device: Option<u32>,
    pub alsa_pcm: Option<String>,
    pub alsa_path: Option<String>,
    pub profile_name: Option<String>,
    pub card_profile_device: Option<u32>,
    pub object_path: Option<String>,
    pub state: Option<String>,
    pub active_link: bool,
    pub profile_names: Vec<String>,
    pub profile_facts: Vec<u8>,
}

/// The processed graph snapshot: the objects the backend can prove and the
/// active links that show an object is really carrying samples.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphModel {
    pub devices: Vec<GraphDeviceObject>,
    pub nodes: Vec<GraphNodeObject>,
    pub duplicate_serials: BTreeSet<u64>,
}

impl GraphModel {
    pub fn from_objects(objects: &[Json]) -> Self {
        let mut active_links: BTreeSet<u64> = BTreeSet::new();
        for object in objects {
            let Some(type_name) = object.get("type").and_then(Json::as_str) else {
                continue;
            };
            if type_name != "PipeWire:Interface:Link" {
                continue;
            }
            let info = object.get("info").and_then(Json::as_object);
            let state = info
                .and_then(|info| info.get("state"))
                .and_then(Json::as_str);
            if state != Some("active") {
                continue;
            }
            for key in ["output-node-id", "input-node-id"] {
                if let Some(node_id) = info.and_then(|info| info.get(key)).and_then(Json::as_u64) {
                    active_links.insert(node_id);
                }
            }
        }

        let mut devices = Vec::new();
        let mut nodes = Vec::new();
        let mut serial_counts: std::collections::BTreeMap<u64, usize> =
            std::collections::BTreeMap::new();
        let empty_props = Json::Object(Map::new());
        for object in objects {
            let Some(type_name) = object.get("type").and_then(Json::as_str) else {
                continue;
            };
            let is_device = type_name == "PipeWire:Interface:Device";
            let is_node = type_name == "PipeWire:Interface:Node";
            if !is_device && !is_node {
                continue;
            }
            let Some(id) = object.get("id").and_then(Json::as_u64) else {
                continue;
            };
            let props = object_props(object, &empty_props);
            let Some(serial) = prop_u64(props, "object.serial") else {
                continue;
            };
            *serial_counts.entry(serial).or_insert(0) += 1;
            let params = object
                .get("info")
                .and_then(Json::as_object)
                .and_then(|info| info.get("params"));
            let profile_names = profile_names(params);
            let props_profile = props_profile(params);
            if is_device {
                let sysfs_path = prop_string(props, "device.sysfs.path")
                    .map(|path| normalize_graph_sysfs_path(&path));
                let alsa_card =
                    prop_u32(props, "api.alsa.card").or_else(|| prop_u32(props, "alsa.card"));
                let alsa_path = prop_string(props, "api.alsa.path");
                let profile_facts = device_profile_facts(
                    sysfs_path.as_deref(),
                    alsa_card,
                    alsa_path.as_deref(),
                    &profile_names,
                    props_profile.as_deref(),
                );
                devices.push(GraphDeviceObject {
                    id,
                    serial,
                    sysfs_path,
                    alsa_card,
                    alsa_path,
                    profile_names,
                    profile_facts,
                });
            } else {
                let node_state_prop = prop_string(props, "node.state");
                let state = object
                    .get("info")
                    .and_then(Json::as_object)
                    .and_then(|info| info.get("state"))
                    .and_then(Json::as_str)
                    .map(ToOwned::to_owned)
                    .or(node_state_prop);
                let media_class = prop_string(props, "media.class");
                let device_id = prop_u64(props, "device.id");
                let alsa_card =
                    prop_u32(props, "api.alsa.pcm.card").or_else(|| prop_u32(props, "alsa.card"));
                let alsa_device = prop_u32(props, "alsa.device");
                let alsa_pcm = prop_string(props, "api.alsa.pcm.stream");
                let alsa_path = prop_string(props, "api.alsa.path");
                let profile_name = prop_string(props, "device.profile.name");
                let card_profile_device = prop_u32(props, "card.profile.device");
                let object_path = prop_string(props, "object.path");
                let profile_facts = node_profile_facts(
                    media_class.as_deref(),
                    device_id,
                    alsa_card,
                    alsa_device,
                    alsa_pcm.as_deref(),
                    alsa_path.as_deref(),
                    profile_name.as_deref(),
                    card_profile_device,
                    object_path.as_deref(),
                    &profile_names,
                    props_profile.as_deref(),
                );
                nodes.push(GraphNodeObject {
                    id,
                    serial,
                    media_class,
                    device_id,
                    alsa_card,
                    alsa_device,
                    alsa_pcm,
                    alsa_path,
                    profile_name,
                    card_profile_device,
                    object_path,
                    state,
                    active_link: active_links.contains(&id),
                    profile_names,
                    profile_facts,
                });
            }
        }
        devices.sort_by_key(|device| device.serial);
        nodes.sort_by_key(|node| node.serial);
        let duplicate_serials = serial_counts
            .into_iter()
            .filter(|(_, count)| *count > 1)
            .map(|(serial, _)| serial)
            .collect();
        Self {
            devices,
            nodes,
            duplicate_serials,
        }
    }

    pub fn from_probe(bytes: &[u8]) -> Result<Self, GateError> {
        if bytes.len() > MAX_GRAPH_PROBE_BYTES {
            return Err(GateError::invalid(
                "graph probe output exceeds the size limit",
            ));
        }
        let value: Json = serde_json::from_slice(bytes).map_err(|error| {
            GateError::invalid(format!("graph probe output is not JSON: {error}"))
        })?;
        let Some(objects) = value.as_array() else {
            return Err(GateError::invalid(
                "graph probe output must be a JSON array",
            ));
        };
        Ok(Self::from_objects(objects))
    }
}

fn object_props<'a>(object: &'a Json, empty: &'a Json) -> &'a Json {
    object
        .get("info")
        .and_then(Json::as_object)
        .and_then(|info| info.get("props"))
        .or_else(|| object.get("props"))
        .unwrap_or(empty)
}

fn prop_u64(props: &Json, key: &str) -> Option<u64> {
    match props.get(key) {
        Some(Json::Number(number)) => number.as_u64(),
        Some(Json::String(text)) => text.parse().ok(),
        _ => None,
    }
}

fn prop_u32(props: &Json, key: &str) -> Option<u32> {
    prop_u64(props, key).and_then(|value| u32::try_from(value).ok())
}

fn prop_string(props: &Json, key: &str) -> Option<String> {
    props.get(key).and_then(Json::as_str).map(ToOwned::to_owned)
}

fn normalize_graph_sysfs_path(path: &str) -> String {
    if path.starts_with("/sys/") {
        path.to_string()
    } else if path.starts_with('/') {
        format!("/sys{path}")
    } else {
        path.to_string()
    }
}

/// Active profile names only: the profile list is a graph property the server
/// owns, and an unrelated property change must not alter the revision.
fn profile_names(params: Option<&Json>) -> Vec<String> {
    let Some(params) = params.and_then(Json::as_object) else {
        return Vec::new();
    };
    let Some(entries) = params.get("Profile").and_then(Json::as_array) else {
        return Vec::new();
    };
    let active: Vec<&Json> = entries
        .iter()
        .filter(|entry| entry.get("active").and_then(Json::as_bool) == Some(true))
        .collect();
    let chosen: Vec<&Json> = if active.is_empty() {
        entries.iter().collect()
    } else {
        active
    };
    let mut names = Vec::with_capacity(chosen.len());
    for entry in chosen {
        if let Some(name) = entry.get("name").and_then(Json::as_str) {
            names.push(name.to_string());
        }
    }
    names.sort();
    names.dedup();
    names
}

fn props_profile(params: Option<&Json>) -> Option<String> {
    let params = params.and_then(Json::as_object)?;
    let props = params.get("Props").and_then(Json::as_array)?;
    for entry in props {
        if let Some(profile) = entry.get("profile").and_then(Json::as_str) {
            return Some(profile.to_string());
        }
    }
    None
}

fn canonical_profile_facts(parts: &[Json]) -> Vec<u8> {
    serde_json::to_vec(&parts).unwrap_or_default()
}

fn device_profile_facts(
    sysfs_path: Option<&str>,
    alsa_card: Option<u32>,
    alsa_path: Option<&str>,
    profile_names: &[String],
    props_profile: Option<&str>,
) -> Vec<u8> {
    canonical_profile_facts(&[serde_json::json!({
        "kind": "card",
        "sysfs_path": sysfs_path,
        "alsa_card": alsa_card,
        "alsa_path": alsa_path,
        "profiles": profile_names,
        "props_profile": props_profile,
    })])
}

#[allow(clippy::too_many_arguments)]
fn node_profile_facts(
    media_class: Option<&str>,
    device_id: Option<u64>,
    alsa_card: Option<u32>,
    alsa_device: Option<u32>,
    alsa_pcm: Option<&str>,
    alsa_path: Option<&str>,
    profile_name: Option<&str>,
    card_profile_device: Option<u32>,
    object_path: Option<&str>,
    profile_names: &[String],
    props_profile: Option<&str>,
) -> Vec<u8> {
    canonical_profile_facts(&[serde_json::json!({
        "kind": "input",
        "media_class": media_class,
        "device_id": device_id,
        "alsa_card": alsa_card,
        "alsa_device": alsa_device,
        "alsa_pcm": alsa_pcm,
        "alsa_path": alsa_path,
        "profile_name": profile_name,
        "card_profile_device": card_profile_device,
        "object_path": object_path,
        "profiles": profile_names,
        "props_profile": props_profile,
    })])
}

/// The kernel corroboration boundary. Production reads the real node identity,
/// process fd table and PCM state; tests inject the same facts. The object
/// association itself is decided by `build_proven_binding` from the graph,
/// never by this trait.
pub trait ObjectOpenProof: Send + Sync {
    /// Return the granted node's kernel identity without acquiring driver
    /// access, so a backend-held active PCM is not rejected as busy.
    fn prove_node(
        &self,
        path: &str,
        expected: &KernelDeviceIdentity,
    ) -> Result<(File, KernelDeviceIdentity), GateError>;

    /// Whether the managed backend process holds a descriptor for the exact
    /// node identity (path link target plus `/proc/<pid>/fdinfo` inode).
    fn backend_holds_node(
        &self,
        backend_pids: &[u32],
        path: &str,
        identity: &KernelDeviceIdentity,
    ) -> Result<bool, GateError>;

    /// The kernel ALSA capture substream state owned by the backend process.
    fn capture_stream_state(
        &self,
        backend_pids: &[u32],
        card: u32,
        device: u32,
    ) -> Result<CaptureStreamState, GateError>;
}

/// Kernel PCM substream states that still hold the open. `CLOSED` and a
/// missing substream withdraw proof; every other live state only corroborates
/// the object-level association and never decides it on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureStreamState {
    Missing,
    Closed,
    Open,
    Setup,
    Prepared,
    Running,
    Paused,
    Xrun,
    Suspended,
}

impl CaptureStreamState {
    pub fn parse(text: &str) -> Self {
        match text.trim().to_ascii_uppercase().as_str() {
            "OPEN" => Self::Open,
            "SETUP" => Self::Setup,
            "PREPARED" => Self::Prepared,
            "RUNNING" => Self::Running,
            "PAUSED" => Self::Paused,
            "XRUN" => Self::Xrun,
            "SUSPENDED" => Self::Suspended,
            _ => Self::Closed,
        }
    }

    /// A live capture stream: opened and not closed. `SUSPENDED` still holds
    /// the kernel open but is not a used stream, so it does not corroborate.
    pub fn is_live(self) -> bool {
        matches!(
            self,
            Self::Open | Self::Setup | Self::Prepared | Self::Running | Self::Paused | Self::Xrun
        )
    }
}

/// Production proof: the backend's own `/proc` fd table and the kernel ALSA
/// substream state. These corroborate the object association, never replace it.
pub struct SystemObjectOpenProof;

impl ObjectOpenProof for SystemObjectOpenProof {
    fn prove_node(
        &self,
        path: &str,
        expected: &KernelDeviceIdentity,
    ) -> Result<(File, KernelDeviceIdentity), GateError> {
        let (file, identity) = KernelDeviceIdentity::from_path_reference(path)?;
        if &identity != expected {
            return Err(GateError::invalid(format!(
                "the kernel identity of {path} is not the granted device instance"
            )));
        }
        Ok((file, identity))
    }

    fn backend_holds_node(
        &self,
        backend_pids: &[u32],
        path: &str,
        identity: &KernelDeviceIdentity,
    ) -> Result<bool, GateError> {
        for backend_pid in backend_pids {
            let fd_dir = PathBuf::from(format!("/proc/{backend_pid}/fd"));
            let entries = match std::fs::read_dir(&fd_dir) {
                Ok(entries) => entries,
                Err(_) => continue,
            };
            for entry in entries.flatten() {
                let Ok(target) = std::fs::read_link(entry.path()) else {
                    continue;
                };
                if target != Path::new(path) {
                    continue;
                }
                let fd_name = entry.file_name();
                let fdinfo = PathBuf::from(format!(
                    "/proc/{backend_pid}/fdinfo/{}",
                    fd_name.to_string_lossy()
                ));
                let Ok(info) = std::fs::read_to_string(&fdinfo) else {
                    continue;
                };
                let inode = info.lines().find_map(|line| {
                    let (key, value) = line.split_once(':')?;
                    (key.trim() == "ino")
                        .then(|| value.trim().parse::<u64>().ok())
                        .flatten()
                });
                if inode == Some(identity.node_inode) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn capture_stream_state(
        &self,
        backend_pids: &[u32],
        card: u32,
        device: u32,
    ) -> Result<CaptureStreamState, GateError> {
        let dir = PathBuf::from("/proc")
            .join("asound")
            .join(format!("card{card}"))
            .join(format!("pcm{device}c"));
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => return Ok(CaptureStreamState::Missing),
        };
        let mut best = CaptureStreamState::Missing;
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(ToOwned::to_owned) else {
                continue;
            };
            if !name.starts_with("sub") {
                continue;
            }
            let Ok(status) = std::fs::read_to_string(entry.path().join("status")) else {
                continue;
            };
            let mut state = CaptureStreamState::Closed;
            let mut owner = None;
            for line in status.lines() {
                let Some((key, value)) = line.split_once(':') else {
                    continue;
                };
                match key.trim() {
                    "state" => state = CaptureStreamState::parse(value),
                    "owner_pid" => owner = value.trim().parse::<u32>().ok(),
                    _ => {}
                }
            }
            if owner.is_some_and(|owner| backend_pids.contains(&owner)) && state.is_live() {
                return Ok(state);
            }
            if owner.is_some_and(|owner| backend_pids.contains(&owner)) {
                best = state;
            }
        }
        Ok(best)
    }
}

/// Build the object-level observation: only a card or input whose graph object
/// actually carries the granted open is registered.
pub fn build_proven_binding(
    group_generation: &str,
    backend_generation: &str,
    authorization: &BackendAuthorization,
    grants: &DeviceGrantsRecord,
    graph: &GraphModel,
    backend_pids: &[u32],
    proof: &dyn ObjectOpenProof,
) -> Result<(ProvenBindingRecord, Vec<File>), GateError> {
    ensure_hex32(group_generation, "group_generation")?;
    ensure_hex32(backend_generation, "backend_generation")?;
    let mut used_serials: BTreeSet<u64> = BTreeSet::new();
    let mut cards = Vec::new();
    let mut inputs = Vec::new();
    let mut held_fds = Vec::new();

    // A proven card or input emission never depends on a duplicate server
    // object: two objects claiming one serial cannot establish continuity.
    for entry in &authorization.entries {
        let Some(grant) = grants.grant(&entry.grant) else {
            continue;
        };
        if grant.device_instance != entry.device_instance {
            continue;
        }
        let Some(card_index) = parse_alsa_control_node(&entry.card_node) else {
            continue;
        };
        let Some((card_file, card_identity)) =
            proof.prove_node(&entry.card_node, &entry.card_device).ok()
        else {
            continue;
        };
        if card_identity != entry.card_device {
            continue;
        }
        if !proof.backend_holds_node(backend_pids, &entry.card_node, &card_identity)? {
            continue;
        }
        let expected_sysfs = card_sysfs_directory(&entry.card_device.sysfs_path);
        let matching_devices: Vec<&GraphDeviceObject> = graph
            .devices
            .iter()
            .filter(|device| {
                device
                    .sysfs_path
                    .as_deref()
                    .is_some_and(|path| Some(path) == expected_sysfs.as_deref())
                    && device.alsa_card == Some(card_index)
                    && !device.profile_names.is_empty()
            })
            .collect();
        if matching_devices.len() != 1 {
            continue;
        }
        let device = matching_devices.first().copied().expect("one device");
        if graph.duplicate_serials.contains(&device.serial) {
            continue;
        }
        if !used_serials.insert(device.serial) {
            continue;
        }

        let mut matched_inputs: Vec<(
            &BackendAuthorizationInput,
            &GraphNodeObject,
            Option<String>,
            File,
        )> = Vec::new();
        for input in &entry.inputs {
            let Some(grant_input) = grant.input(&input.actual_input) else {
                continue;
            };
            let expected_source = match grant_input.capability {
                DeviceCapability::Microphone => match &grant_input.source {
                    Some(source) if is_hex32(source) => Some(source.clone()),
                    _ => continue,
                },
                DeviceCapability::NonMicrophoneCapture => {
                    if grant_input.source.is_some() {
                        continue;
                    }
                    None
                }
            };
            let Some((input_card, input_device)) = parse_alsa_capture_node(&input.node_path) else {
                continue;
            };
            if input_card != card_index {
                continue;
            }
            let Some((input_file, input_identity)) =
                proof.prove_node(&input.node_path, &input.node_device).ok()
            else {
                continue;
            };
            if input_identity != input.node_device {
                continue;
            }
            if !proof.backend_holds_node(backend_pids, &input.node_path, &input_identity)? {
                continue;
            }
            // PCM state only corroborates a live open; a closed or suspended
            // substream withdraws the input even when the object claims a link.
            let pcm_state = proof.capture_stream_state(backend_pids, input_card, input_device)?;
            if !pcm_state.is_live() {
                continue;
            }
            let matching_nodes: Vec<&GraphNodeObject> = graph
                .nodes
                .iter()
                .filter(|node| {
                    node.media_class
                        .as_deref()
                        .is_some_and(|class| class.starts_with("Audio/Source"))
                        && node.device_id == Some(device.id)
                        && node.alsa_card == Some(input_card)
                        && node.alsa_device == Some(input_device)
                        && node.alsa_pcm.as_deref() == Some("capture")
                })
                .collect();
            if matching_nodes.len() != 1 {
                continue;
            }
            let node = matching_nodes.first().copied().expect("one node");
            if graph.duplicate_serials.contains(&node.serial) || !used_serials.insert(node.serial) {
                continue;
            }
            if !object_uses_open(node) {
                continue;
            }
            matched_inputs.push((input, node, expected_source, input_file));
        }

        let mut card_revision_parts: Vec<&[u8]> = vec![&device.profile_facts];
        for (_, node, _, _) in &matched_inputs {
            card_revision_parts.push(&node.profile_facts);
        }
        let card_revision = revision_digest(&card_revision_parts);
        for (input, node, source, input_file) in matched_inputs {
            let input_revision = revision_digest(&[card_revision.as_bytes(), &node.profile_facts]);
            held_fds.push(input_file);
            inputs.push(ProvenInputBinding {
                serial: node.serial,
                card_serial: device.serial,
                actual_input: input.actual_input.clone(),
                direction: "capture".to_string(),
                source,
                profile_revision: input_revision,
            });
        }
        held_fds.push(card_file);
        cards.push(ProvenCardBinding {
            serial: device.serial,
            grant: entry.grant.clone(),
            device_instance: entry.device_instance.clone(),
            profile_revision: card_revision,
        });
    }

    cards.sort_by_key(|card| card.serial);
    inputs.sort_by_key(|input| input.serial);
    let record = ProvenBindingRecord {
        v: PROVEN_BINDING_RECORD_VERSION,
        group_generation: group_generation.to_string(),
        backend_generation: backend_generation.to_string(),
        cards,
        inputs,
    };
    record.validate()?;
    Ok((record, held_fds))
}

/// An object only signs when it is actually open and used: a running node or a
/// linked idle node. Suspended, errored or merely describing attributes never
/// signs, even while the backend process holds the device descriptor.
fn object_uses_open(node: &GraphNodeObject) -> bool {
    match node.state.as_deref() {
        Some("running") => true,
        Some("idle") => node.active_link,
        _ => false,
    }
}

fn card_sysfs_directory(node_sysfs_path: &str) -> Option<String> {
    let parent = Path::new(node_sysfs_path).parent()?;
    let name = parent.file_name()?.to_str()?;
    if name.starts_with("card") {
        Some(parent.to_string_lossy().into_owned())
    } else {
        None
    }
}

fn revision_digest(parts: &[&[u8]]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(32);
    for byte in &digest[..16] {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

/// Read the protected graph binding record through the registrar's writer
/// identity so a symlinked, mis-owned or insecure path never reaches a change.
pub fn load_graph_bindings_record(
    path: &Path,
    writer_uid: Option<u32>,
) -> Result<GraphBindingsRecord, GateError> {
    let bytes = match writer_uid {
        Some(uid) => read_protected_bytes_for_writer(path, uid)?,
        None => read_protected_bytes(path)?,
    };
    GraphBindingsRecord::from_bytes(&bytes)
}

/// An exclusive or shared advisory lock on a verified protected parent
/// directory. The grant authority holds the shared lock across its final
/// readback and commit; the M-R1 device policy takes the exclusive lock for
/// every replacement or removal.
pub struct ProtectedDirectoryLock {
    directory: OwnedFd,
    file_name: CString,
}

impl ProtectedDirectoryLock {
    pub fn directory_fd(&self) -> RawFd {
        self.directory.as_raw_fd()
    }

    pub fn file_name(&self) -> &CString {
        &self.file_name
    }

    /// Atomically replace the locked file inside this already verified and
    /// exclusively held directory.
    pub fn write_locked(
        &self,
        expected_owner_uid: u32,
        group_gid: Option<u32>,
        mode: u32,
        payload: &[u8],
    ) -> Result<(), GateError> {
        write_protected_in_directory(
            self.directory_fd(),
            &self.file_name,
            mode,
            expected_owner_uid,
            group_gid,
            payload,
        )
    }

    /// Atomically replace another file in the same held directory, so a pair
    /// of records sharing one parent stays under a single exclusive lock.
    pub fn write_sibling_locked(
        &self,
        file_name: &CString,
        expected_owner_uid: u32,
        group_gid: Option<u32>,
        mode: u32,
        payload: &[u8],
    ) -> Result<(), GateError> {
        write_protected_in_directory(
            self.directory_fd(),
            file_name,
            mode,
            expected_owner_uid,
            group_gid,
            payload,
        )
    }
}

/// Walk the path from `/` with `O_NOFOLLOW` and lock the verified parent
/// directory. Every component must be a non-group/world-writable directory
/// owned by root or the expected protected owner; symlinked or non-canonical
/// paths are rejected.
pub fn lock_protected_directory(
    path: &Path,
    expected_owner_uid: u32,
    exclusive: bool,
) -> Result<ProtectedDirectoryLock, GateError> {
    let (file_name, directories) = split_protected_path(path)?;
    let mut directory = File::open("/").map_err(|error| {
        GateError::unavailable(format!("root directory is unavailable: {error}"))
    })?;
    verify_protected_directory(&directory, expected_owner_uid)?;
    for name in &directories {
        let next = open_protected_directory_component(&directory, name)?;
        verify_protected_directory(&next, expected_owner_uid)?;
        directory = next;
    }
    let operation = if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    };
    loop {
        // SAFETY: directory is an open directory descriptor.
        if unsafe { libc::flock(directory.as_raw_fd(), operation) } == 0 {
            let file_name = CString::new(file_name.as_bytes())
                .map_err(|_| GateError::invalid("protected path contains NUL"))?;
            // The locked file itself must never be a symlink: a writer must
            // replace the protected entry, not follow a link to another file.
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: directory is an open directory fd, file_name is a NUL
            // terminated C string and stat is writable.
            let rc = unsafe {
                libc::fstatat(
                    directory.as_raw_fd(),
                    file_name.as_ptr(),
                    &mut stat,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if rc == 0 && (stat.st_mode & libc::S_IFMT) == libc::S_IFLNK {
                return Err(GateError::invalid(
                    "protected path must not be a symbolic link",
                ));
            }
            return Ok(ProtectedDirectoryLock {
                directory: OwnedFd::from(directory),
                file_name,
            });
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(GateError::unavailable(format!(
            "protected directory lock failed: {error}"
        )));
    }
}

fn split_protected_path(path: &Path) -> Result<(OsString, Vec<OsString>), GateError> {
    if !path.is_absolute() {
        return Err(GateError::invalid("protected path must be absolute"));
    }
    let mut names = Vec::new();
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => names.push(name.to_os_string()),
            _ => {
                return Err(GateError::invalid(
                    "protected path must be absolute and normalized",
                ))
            }
        }
    }
    let Some((file_name, directories)) = names.split_last() else {
        return Err(GateError::invalid("protected path must name a file"));
    };
    if file_name.is_empty() {
        return Err(GateError::invalid("protected path must name a file"));
    }
    Ok((file_name.clone(), directories.to_vec()))
}

fn open_protected_directory_component(parent: &File, name: &OsStr) -> Result<File, GateError> {
    let name = CString::new(name.as_bytes())
        .map_err(|_| GateError::invalid("protected path contains NUL"))?;
    // SAFETY: parent is an open directory descriptor and name is a C string.
    let raw = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(GateError::unavailable(format!(
            "protected path component cannot be opened without following links: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: raw is a fresh descriptor returned by openat.
    Ok(unsafe { File::from_raw_fd(raw) })
}

fn verify_protected_directory(directory: &File, expected_owner_uid: u32) -> Result<(), GateError> {
    let metadata = directory.metadata().map_err(|error| {
        GateError::unavailable(format!("protected directory metadata unavailable: {error}"))
    })?;
    if !metadata.file_type().is_dir() || metadata.mode() & 0o022 != 0 {
        return Err(GateError::invalid(
            "protected directory is group- or world-writable or not a directory",
        ));
    }
    if metadata.uid() != 0 && metadata.uid() != expected_owner_uid {
        return Err(GateError::invalid(format!(
            "a protected path ancestor is owned by {} instead of root or the declared writer",
            metadata.uid()
        )));
    }
    Ok(())
}

/// Atomically replace a protected file inside an already verified directory.
fn write_protected_in_directory(
    directory_fd: RawFd,
    file_name: &CString,
    mode: u32,
    expected_owner_uid: u32,
    group_gid: Option<u32>,
    payload: &[u8],
) -> Result<(), GateError> {
    let file_name_text = file_name.to_str().unwrap_or("protected");
    let nonce = ATOMIC_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temporary_name = format!(".{file_name_text}.tmp-{}-{}", std::process::id(), nonce);
    let temporary = CString::new(temporary_name)
        .map_err(|_| GateError::invalid("protected file name contains NUL"))?;
    // SAFETY: directory_fd is an open directory and temporary is a C string.
    let raw = unsafe {
        libc::openat(
            directory_fd,
            temporary.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode as libc::mode_t,
        )
    };
    if raw < 0 {
        return Err(GateError::unavailable(format!(
            "protected file write failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: raw is a fresh descriptor returned by openat.
    let mut file = unsafe { File::from_raw_fd(raw) };
    let result = (|| -> Result<(), GateError> {
        file.write_all(payload)
            .map_err(|error| GateError::unavailable(format!("protected write failed: {error}")))?;
        file.sync_all().map_err(|error| {
            GateError::unavailable(format!("protected write sync failed: {error}"))
        })?;
        if let Some(gid) = group_gid {
            // The record owner is root, but the protected reader is the
            // unprivileged observer group. Change only the group so the reader
            // can traverse and read while the file stays root-owned and not
            // writable by its group.
            // SAFETY: file is an open descriptor and -1 leaves the uid intact.
            if unsafe { libc::fchown(file.as_raw_fd(), u32::MAX, gid as libc::gid_t) } != 0 {
                return Err(GateError::unavailable(format!(
                    "protected file group change failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
        }
        // SAFETY: file is an open descriptor.
        if unsafe { libc::fchmod(file.as_raw_fd(), mode as libc::mode_t) } != 0 {
            return Err(GateError::unavailable(format!(
                "protected file mode change failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let metadata = file.metadata().map_err(|error| {
            GateError::unavailable(format!("protected file metadata unavailable: {error}"))
        })?;
        if !metadata.file_type().is_file()
            || metadata.uid() != expected_owner_uid
            || group_gid.is_some_and(|gid| metadata.gid() != gid)
            || metadata.mode() & 0o022 != 0
            || metadata.mode() & 0o111 != 0
        {
            return Err(GateError::invalid(
                "the written file is not a protected regular file for the declared writer",
            ));
        }
        // SAFETY: both paths are directory-relative C strings on the same
        // verified directory descriptor.
        if unsafe {
            libc::renameat(
                directory_fd,
                temporary.as_ptr(),
                directory_fd,
                file_name.as_ptr(),
            )
        } != 0
        {
            return Err(GateError::unavailable(format!(
                "protected file replacement failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: directory_fd is an open directory.
        if unsafe { libc::fsync(directory_fd) } != 0 {
            return Err(GateError::unavailable(format!(
                "protected directory sync failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(())
    })();
    if result.is_err() {
        // SAFETY: directory_fd is an open directory and temporary is a C string.
        unsafe { libc::unlinkat(directory_fd, temporary.as_ptr(), 0) };
    }
    result
}

static ATOMIC_COUNTER: AtomicU64 = AtomicU64::new(0);

fn remove_protected_in_directory(directory: &ProtectedDirectoryLock) -> Result<(), GateError> {
    let directory_fd = directory.directory_fd();
    // SAFETY: directory_fd is an open directory and file_name is a C string.
    if unsafe { libc::unlinkat(directory_fd, directory.file_name().as_ptr(), 0) } != 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::NotFound {
            return Err(GateError::unavailable(format!(
                "protected file removal failed: {error}"
            )));
        }
    }
    // SAFETY: directory_fd is an open directory.
    if unsafe { libc::fsync(directory_fd) } != 0 {
        return Err(GateError::unavailable(format!(
            "protected directory sync failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// Atomically replace the protected current device grant record. The caller
/// must hold the exclusive lock on the record's directory when this replacement
/// must be ordered against the grant authority's registration commit.
pub fn write_protected_device_grants(
    path: &Path,
    expected_owner_uid: u32,
    record: &DeviceGrantsRecord,
) -> Result<(), GateError> {
    let lock = lock_protected_directory(path, expected_owner_uid, true)?;
    write_device_grants_locked(&lock, expected_owner_uid, record)
}

pub fn write_device_grants_locked(
    lock: &ProtectedDirectoryLock,
    expected_owner_uid: u32,
    record: &DeviceGrantsRecord,
) -> Result<(), GateError> {
    let document = DeviceGrantRecordDocument::from_record(record)?;
    let payload = document.to_bytes()?;
    lock.write_locked(expected_owner_uid, None, DEVICE_GRANT_FILE_MODE, &payload)
}

/// Remove the protected current device grant record under the exclusive lock,
/// so a withdrawal is ordered after the grant authority's commit.
pub fn remove_protected_device_grants(
    path: &Path,
    expected_owner_uid: u32,
) -> Result<(), GateError> {
    let lock = lock_protected_directory(path, expected_owner_uid, true)?;
    remove_protected_in_directory(&lock)
}

/// Publish the protected M-R1 authorization result the managed backend reads.
pub fn publish_protected_authorization(
    path: &Path,
    expected_owner_uid: u32,
    authorization_gid: u32,
    authorization: &BackendAuthorization,
) -> Result<(), GateError> {
    let payload = authorization.to_bytes()?;
    let lock = lock_protected_directory(path, expected_owner_uid, true)?;
    lock.write_locked(
        expected_owner_uid,
        Some(authorization_gid),
        AUTHORIZATION_FILE_MODE,
        &payload,
    )
}

pub fn write_authorization_locked(
    lock: &ProtectedDirectoryLock,
    expected_owner_uid: u32,
    authorization_gid: u32,
    authorization: &BackendAuthorization,
) -> Result<(), GateError> {
    let payload = authorization.to_bytes()?;
    lock.write_locked(
        expected_owner_uid,
        Some(authorization_gid),
        AUTHORIZATION_FILE_MODE,
        &payload,
    )
}

/// Remove the protected authorization result.
pub fn remove_protected_authorization(
    path: &Path,
    expected_owner_uid: u32,
) -> Result<(), GateError> {
    let lock = lock_protected_directory(path, expected_owner_uid, true)?;
    remove_protected_in_directory(&lock)
}

/// Atomically replace both records the M-R1 device policy owns, holding the
/// exclusive lock on the device grant directory across the whole pair so the
/// grant authority's shared-lock readback sees either the old or the new
/// grant facts, never a half-updated pair.
pub fn update_device_grants_and_authorization(
    device_grants_path: &Path,
    backend_authorization_path: &Path,
    expected_owner_uid: u32,
    authorization_gid: u32,
    grants: &DeviceGrantsRecord,
    authorization: &BackendAuthorization,
) -> Result<(), GateError> {
    let grants_lock = lock_protected_directory(device_grants_path, expected_owner_uid, true)?;
    if device_grants_path.parent() == backend_authorization_path.parent() {
        let document = DeviceGrantRecordDocument::from_record(grants)?;
        grants_lock.write_locked(
            expected_owner_uid,
            None,
            DEVICE_GRANT_FILE_MODE,
            &document.to_bytes()?,
        )?;
        let Some(authorization_name) = backend_authorization_path.file_name() else {
            return Err(GateError::invalid(
                "backend_authorization_path has no file name",
            ));
        };
        let authorization_name = CString::new(authorization_name.as_bytes())
            .map_err(|_| GateError::invalid("protected path contains NUL"))?;
        grants_lock.write_sibling_locked(
            &authorization_name,
            expected_owner_uid,
            Some(authorization_gid),
            AUTHORIZATION_FILE_MODE,
            &authorization.to_bytes()?,
        )?;
    } else {
        let authorization_lock =
            lock_protected_directory(backend_authorization_path, expected_owner_uid, true)?;
        write_device_grants_locked(&grants_lock, expected_owner_uid, grants)?;
        write_authorization_locked(
            &authorization_lock,
            expected_owner_uid,
            authorization_gid,
            authorization,
        )?;
    }
    let grants_readback = read_protected_bytes_for_writer(device_grants_path, expected_owner_uid)?;
    if DeviceGrantsRecord::from_bytes(&grants_readback)? != *grants {
        return Err(GateError::unavailable(
            "the protected device grant record readback does not match the update",
        ));
    }
    let authorization_readback =
        read_protected_bytes_for_writer(backend_authorization_path, expected_owner_uid)?;
    if BackendAuthorization::from_bytes(&authorization_readback)? != *authorization {
        return Err(GateError::unavailable(
            "the protected authorization result readback does not match the update",
        ));
    }
    Ok(())
}

/// Read a protected authorization result through the backend identity that
/// reads it.
pub fn load_protected_authorization(
    path: &Path,
    reader_uid: u32,
) -> Result<BackendAuthorization, GateError> {
    let bytes = read_protected_bytes_for_writer(path, reader_uid)?;
    BackendAuthorization::from_bytes(&bytes)
}

/// Read the protected current device grant record.
pub fn load_protected_device_grants(path: &Path) -> Result<DeviceGrantsRecord, GateError> {
    let bytes = read_protected_bytes(path)?;
    DeviceGrantsRecord::from_bytes(&bytes)
}

/// Read the protected current device grant record through the identity that
/// owns it (root in production, the test identity in protected fixtures).
pub fn load_protected_device_grants_for_owner(
    path: &Path,
    owner_uid: u32,
) -> Result<DeviceGrantsRecord, GateError> {
    let bytes = read_protected_bytes_for_writer(path, owner_uid)?;
    DeviceGrantsRecord::from_bytes(&bytes)
}

/// Read a protected producer/registrar deployment configuration document.
pub fn read_protected_config(path: &Path) -> Result<Vec<u8>, GateError> {
    read_protected_bytes(path)
}

/// The managed graph binding deployment configuration. It is the same
/// protected record the `luwe-audio-graph-change` entry and the registrar use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerIdentity {
    pub unit: String,
    pub uid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SocketSpec {
    pub path: String,
    pub group: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProducerDeploymentConfig {
    pub producer: PeerIdentity,
    pub pipewire: PeerIdentity,
    pub audiod: PeerIdentity,
    pub registrar: PeerIdentity,
    pub backend_socket: SocketSpec,
    pub change_gate: SocketSpec,
    pub pipewire_runtime_dir: String,
    pub graph_probe_command: String,
    pub graph_probe_timeout_ms: u64,
    pub device_grants_path: String,
    pub graph_bindings_path: String,
    pub backend_authorization_path: String,
}

impl ProducerDeploymentConfig {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, GateError> {
        let value = parse_unique_json(bytes)?;
        let config: Self = serde_json::from_value(value).map_err(|error| {
            GateError::invalid(format!("producer configuration is invalid: {error}"))
        })?;
        config.validate()?;
        Ok(config)
    }

    pub fn load(path: &Path) -> Result<Self, GateError> {
        Self::from_bytes(&read_protected_config(path)?)
    }

    pub fn validate(&self) -> Result<(), GateError> {
        for (label, peer) in [
            ("producer", &self.producer),
            ("pipewire", &self.pipewire),
            ("audiod", &self.audiod),
            ("registrar", &self.registrar),
        ] {
            if !is_service_unit(&peer.unit) || peer.uid == 0 {
                return Err(GateError::invalid(format!(
                    "{label} must name a systemd service unit and a non-root uid"
                )));
            }
        }
        if self.producer.unit == self.registrar.unit
            || self.pipewire.unit == self.registrar.unit
            || self.audiod.unit == self.registrar.unit
            || self.producer.unit == self.pipewire.unit
            || self.producer.unit == self.audiod.unit
        {
            return Err(GateError::invalid(
                "producer, pipewire, audiod and registrar must be distinct service units",
            ));
        }
        if self.producer.uid != self.pipewire.uid || self.producer.uid != self.audiod.uid {
            return Err(GateError::invalid(
                "the observer unit must run with the managed audio backend identity",
            ));
        }
        if self.registrar.uid == self.producer.uid {
            return Err(GateError::invalid(
                "registrar and observer must have distinct system identities",
            ));
        }
        for (label, socket) in [
            ("backend_socket", &self.backend_socket),
            ("change_gate", &self.change_gate),
        ] {
            validate_protected_path(&socket.path, &format!("{label}.path"))?;
            if !socket.path.starts_with("/run/") {
                return Err(GateError::invalid(format!(
                    "{label}.path must be under /run"
                )));
            }
            if !is_group_name(&socket.group) {
                return Err(GateError::invalid(format!(
                    "{label}.group must be an existing group name"
                )));
            }
        }
        validate_protected_path(&self.pipewire_runtime_dir, "pipewire_runtime_dir")?;
        if !self.pipewire_runtime_dir.starts_with("/run/") {
            return Err(GateError::invalid(
                "pipewire_runtime_dir must be under /run",
            ));
        }
        validate_protected_path(&self.graph_probe_command, "graph_probe_command")?;
        if self.graph_probe_timeout_ms == 0 {
            return Err(GateError::invalid(
                "graph_probe_timeout_ms must be a positive probe failure deadline",
            ));
        }
        validate_protected_path(&self.device_grants_path, "device_grants_path")?;
        validate_protected_path(
            &self.backend_authorization_path,
            "backend_authorization_path",
        )?;
        validate_protected_path(&self.graph_bindings_path, "graph_bindings_path")?;
        if !self.graph_bindings_path.starts_with("/run/") {
            return Err(GateError::invalid("graph_bindings_path must be under /run"));
        }
        let distinct = [
            &self.backend_socket.path,
            &self.change_gate.path,
            &self.device_grants_path,
            &self.graph_bindings_path,
            &self.backend_authorization_path,
        ];
        for (index, value) in distinct.iter().enumerate() {
            if distinct[index + 1..].iter().any(|other| other == value) {
                return Err(GateError::invalid(
                    "backend_socket, change_gate, device_grants_path, graph_bindings_path and backend_authorization_path must differ",
                ));
            }
        }
        Ok(())
    }
}

fn is_service_unit(text: &str) -> bool {
    !text.is_empty()
        && text.ends_with(".service")
        && text.len() <= 255
        && !text.chars().any(|ch| ch.is_whitespace() || ch.is_control())
}

fn is_group_name(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 64
        && text
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
}

fn validate_protected_path(path: &str, field: &str) -> Result<(), GateError> {
    if path.is_empty() || path.len() > 256 || path.chars().any(char::is_control) {
        return Err(GateError::invalid(format!(
            "{field} must be a non-empty path without control characters"
        )));
    }
    let parsed = Path::new(path);
    if !parsed.is_absolute()
        || path.contains("//")
        || path.ends_with('/')
        || parsed
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(GateError::invalid(format!(
            "{field} must be an absolute normalized path"
        )));
    }
    for forbidden in ["/proc/", "/sys/", "/dev/"] {
        if path.starts_with(forbidden) {
            return Err(GateError::invalid(format!(
                "{field} must not live on a kernel pseudo filesystem"
            )));
        }
    }
    if parsed.parent().is_none() {
        return Err(GateError::invalid(format!(
            "{field} must name a file inside a directory"
        )));
    }
    Ok(())
}
