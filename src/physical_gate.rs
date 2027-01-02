//! Managed audio grant catalog (v2), graph bindings and physical gate consumption.
//!
//! `luwe-audiod` only reads protected deployment records, submits graph
//! candidates to the grant authority, checks the returned snapshot against the
//! actual graph and records, and consumes v1 gate state for catalog-issued
//! hardware microphone endpoints. It never reads ALSA/firmware and never writes
//! the catalog or graph bindings records.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as Json};

use crate::adapters::GraphSnapshot;
use crate::identity::Clock;
use crate::model::{AudioCard, CaptureEndpoint};
use crate::protocol::Ref;
use crate::supervisor::valid_opaque_id;

pub const EXCHANGE_VERSION: u64 = 2;
pub const GATE_PROTOCOL_VERSION: u64 = 1;
pub const DEVICE_GRANT_VERSION: u64 = 1;
pub const GRAPH_BINDING_VERSION: u64 = 1;
pub const MAX_PACKET_BYTES: usize = 1024 * 1024;
pub const MAX_RECORD_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_AUTHORITY_CONFIG_PATH: &str = "/etc/luwe/audio-grant-authority.json";
pub const DEFAULT_GATE_CONFIG_PATH: &str = "/etc/luwe/audio-mic-gate.json";
pub const WIREPLUMBER_UNIT: &str = "luwe-audio-wireplumber.service";
pub const PIPEWIRE_UNIT: &str = "luwe-audio-pipewire.service";
pub const ADMISSION_MEMBERS_PATH: &str = "/run/luwe/audio-supervisor/admission-members.json";
pub const ADMISSION_MEMBERS_EPOCH_PATH: &str = "/run/luwe/audio-supervisor/admission-members.epoch";
pub const AUDIO_CGROUP_PREFIX: &str = "/luwe.slice/luwe-audio.slice/";
pub const ADMISSION_MEMBERS_VERSION: u64 = 1;
const MAX_DIAGNOSTIC_CANDIDATES: usize = 64;
const MAX_DIAGNOSTIC_KEY_EVENTS: usize = 256;
const MAX_DIAGNOSTIC_LOSSES: usize = 128;
const MAX_UPSTREAM_COMPARISONS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PhysicalGateApplicability {
    Applicable,
    NotApplicable,
    Unknown,
}

impl PhysicalGateApplicability {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Applicable => "applicable",
            Self::NotApplicable => "not_applicable",
            Self::Unknown => "unknown",
        }
    }
}

pub fn endpoint_is_capture_allowed(
    policy_blocked: bool,
    physical_blocked: Option<bool>,
    applicability: Option<PhysicalGateApplicability>,
) -> bool {
    if policy_blocked {
        return false;
    }
    match applicability {
        Some(PhysicalGateApplicability::NotApplicable) => true,
        Some(PhysicalGateApplicability::Applicable) => physical_blocked == Some(false),
        Some(PhysicalGateApplicability::Unknown) => false,
        None => physical_blocked == Some(false),
    }
}

pub fn gate_status_current_for(
    statuses: &BTreeMap<String, EndpointGateStatus>,
    endpoint_id: &str,
    now: u64,
    max_age_ns: u64,
) -> bool {
    let Some(status) = statuses.get(endpoint_id) else {
        return false;
    };
    match status.applicability {
        PhysicalGateApplicability::NotApplicable => true,
        PhysicalGateApplicability::Unknown => false,
        PhysicalGateApplicability::Applicable => {
            if !status.upstream_microphones.is_empty() {
                return match status.hardware_gate {
                    Some(true) => status.upstream_microphones.iter().any(|upstream| {
                        statuses
                            .get(&upstream.id)
                            .map(|item| {
                                item.applicability == PhysicalGateApplicability::Applicable
                                    && item.hardware_gate == Some(true)
                                    && gate_status_current_for(
                                        statuses,
                                        &upstream.id,
                                        now,
                                        max_age_ns,
                                    )
                            })
                            .unwrap_or(false)
                    }),
                    Some(false) => status.upstream_microphones.iter().all(|upstream| {
                        statuses
                            .get(&upstream.id)
                            .map(|item| {
                                item.applicability == PhysicalGateApplicability::Applicable
                                    && item.hardware_gate == Some(false)
                                    && gate_status_current_for(
                                        statuses,
                                        &upstream.id,
                                        now,
                                        max_age_ns,
                                    )
                            })
                            .unwrap_or(false)
                    }),
                    None => false,
                };
            }
            match status.observed_at_ns {
                Some(observed) if max_age_ns > 0 && now >= observed => now - observed < max_age_ns,
                _ => false,
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateError {
    pub code: &'static str,
    pub detail: String,
}

impl GateError {
    pub fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }

    pub fn invalid(detail: impl Into<String>) -> Self {
        Self::new("invalid_argument", detail)
    }

    pub fn unavailable(detail: impl Into<String>) -> Self {
        Self::new("authority_unavailable", detail)
    }
}

impl std::fmt::Display for GateError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for GateError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedFileStamp {
    pub device: u64,
    pub inode: u64,
    pub size: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub ctime_sec: i64,
    pub ctime_nsec: i64,
}

impl ProtectedFileStamp {
    fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.size(),
            mtime_sec: metadata.mtime(),
            mtime_nsec: metadata.mtime_nsec(),
            ctime_sec: metadata.ctime(),
            ctime_nsec: metadata.ctime_nsec(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordObservationStamp {
    Unversioned,
    Generation(u64),
    File {
        stamp: ProtectedFileStamp,
        writer_uid: Option<u32>,
        require_parent_owner: bool,
    },
}

impl RecordObservationStamp {
    pub fn is_unversioned(&self) -> bool {
        matches!(self, Self::Unversioned)
    }
}

pub fn is_hex32(value: &str) -> bool {
    valid_opaque_id(value)
}

pub fn ensure_hex32(value: &str, field: &str) -> Result<String, GateError> {
    if is_hex32(value) {
        Ok(value.to_string())
    } else {
        Err(GateError::invalid(format!(
            "{field} must be 32 lowercase hex characters"
        )))
    }
}

pub fn parse_unique_json(bytes: &[u8]) -> Result<Json, GateError> {
    let text =
        std::str::from_utf8(bytes).map_err(|_| GateError::invalid("document is not UTF-8"))?;
    serde_json::from_str::<UniqueValue>(text)
        .map(|unique| unique.0)
        .map_err(|_| GateError::invalid("document is not valid JSON without duplicate keys"))
}

struct UniqueValue(Json);

impl<'de> Deserialize<'de> for UniqueValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct UniqueVisitor;

        impl<'de> Visitor<'de> for UniqueVisitor {
            type Value = UniqueValue;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON value without duplicate object keys")
            }

            fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
                Ok(UniqueValue(Json::Bool(value)))
            }

            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
                Ok(UniqueValue(Json::Number(value.into())))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
                Ok(UniqueValue(Json::Number(value.into())))
            }

            fn visit_f64<E: de::Error>(self, value: f64) -> Result<Self::Value, E> {
                serde_json::Number::from_f64(value)
                    .map(|number| UniqueValue(Json::Number(number)))
                    .ok_or_else(|| E::custom("non-finite number"))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(UniqueValue(Json::String(value.to_string())))
            }

            fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(UniqueValue(Json::String(value)))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(UniqueValue(Json::Null))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(UniqueValue(Json::Null))
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(element) = sequence.next_element::<UniqueValue>()? {
                    values.push(element.0);
                }
                Ok(UniqueValue(Json::Array(values)))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
                let mut object = Map::new();
                while let Some(key) = access.next_key::<String>()? {
                    if object.contains_key(&key) {
                        return Err(de::Error::custom("duplicate object key"));
                    }
                    let value = access.next_value::<UniqueValue>()?;
                    object.insert(key, value.0);
                }
                Ok(UniqueValue(Json::Object(object)))
            }
        }

        deserializer.deserialize_any(UniqueVisitor)
    }
}

pub fn exact_object<'a>(
    value: &'a Json,
    keys: &[&str],
    label: &str,
) -> Result<&'a Map<String, Json>, GateError> {
    let object = value
        .as_object()
        .ok_or_else(|| GateError::invalid(format!("{label} must be a JSON object")))?;
    if object.len() != keys.len() || !keys.iter().all(|key| object.contains_key(*key)) {
        return Err(GateError::invalid(format!(
            "{label} field set does not match the schema"
        )));
    }
    Ok(object)
}

pub(crate) fn exact_object_with_optional<'a>(
    value: &'a Json,
    required_keys: &[&str],
    optional_keys: &[&str],
    label: &str,
) -> Result<&'a Map<String, Json>, GateError> {
    let object = value
        .as_object()
        .ok_or_else(|| GateError::invalid(format!("{label} must be a JSON object")))?;
    if !required_keys.iter().all(|key| object.contains_key(*key))
        || object.keys().any(|key| {
            !required_keys.contains(&key.as_str()) && !optional_keys.contains(&key.as_str())
        })
    {
        return Err(GateError::invalid(format!(
            "{label} field set does not match the schema"
        )));
    }
    Ok(object)
}

pub(crate) fn required<'a>(
    object: &'a Map<String, Json>,
    key: &str,
    label: &str,
) -> Result<&'a Json, GateError> {
    object
        .get(key)
        .ok_or_else(|| GateError::invalid(format!("{label}.{key} is required")))
}

pub(crate) fn required_str(
    object: &Map<String, Json>,
    key: &str,
    label: &str,
) -> Result<String, GateError> {
    required(object, key, label)?
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| GateError::invalid(format!("{label}.{key} must be a string")))
}

pub(crate) fn required_hex(
    object: &Map<String, Json>,
    key: &str,
    label: &str,
) -> Result<String, GateError> {
    let value = required_str(object, key, label)?;
    ensure_hex32(&value, &format!("{label}.{key}"))
}

pub(crate) fn required_u64(
    object: &Map<String, Json>,
    key: &str,
    label: &str,
) -> Result<u64, GateError> {
    required(object, key, label)?
        .as_u64()
        .ok_or_else(|| GateError::invalid(format!("{label}.{key} must be an unsigned integer")))
}

pub(crate) fn required_array<'a>(
    object: &'a Map<String, Json>,
    key: &str,
    label: &str,
) -> Result<&'a Vec<Json>, GateError> {
    required(object, key, label)?
        .as_array()
        .ok_or_else(|| GateError::invalid(format!("{label}.{key} must be an array")))
}

pub(crate) fn required_nullable_str(
    object: &Map<String, Json>,
    key: &str,
    label: &str,
) -> Result<Option<String>, GateError> {
    let value = required(object, key, label)?;
    match value {
        Json::Null => Ok(None),
        Json::String(text) => Ok(Some(text.clone())),
        _ => Err(GateError::invalid(format!(
            "{label}.{key} must be a string or null"
        ))),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct GraphKey {
    pub group_generation: String,
    pub instance: String,
}

impl GraphKey {
    pub fn new(group_generation: &str, instance: &str) -> Self {
        Self {
            group_generation: group_generation.to_string(),
            instance: instance.to_string(),
        }
    }

    pub fn parse(value: &Json, label: &str) -> Result<Self, GateError> {
        let object = exact_object(value, &["group_generation", "instance"], label)?;
        Ok(Self {
            group_generation: required_hex(object, "group_generation", label)?,
            instance: required_hex(object, "instance", label)?,
        })
    }

    pub fn to_json(&self) -> Json {
        serde_json::json!({
            "group_generation": self.group_generation,
            "instance": self.instance,
        })
    }
}

pub fn parse_ref_value(value: &Json, expected_kind: &str, label: &str) -> Result<Ref, GateError> {
    let object = exact_object(value, &["kind", "id", "generation"], label)?;
    let kind = required_str(object, "kind", label)?;
    if kind != expected_kind {
        return Err(GateError::invalid(format!(
            "{label}.kind must be {expected_kind}"
        )));
    }
    let id = required_hex(object, "id", label)?;
    let generation = required_hex(object, "generation", label)?;
    Ok(Ref::new(&kind, &id, &generation))
}

fn ref_to_json(reference: &Ref) -> Json {
    serde_json::json!({
        "kind": reference.kind,
        "id": reference.id,
        "generation": reference.generation,
    })
}

pub fn valid_ref(reference: &Ref, expected_kind: &str) -> bool {
    reference.kind == expected_kind && is_hex32(&reference.id) && is_hex32(&reference.generation)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceCapability {
    Microphone,
    NonMicrophoneCapture,
}

impl DeviceCapability {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "microphone" => Some(Self::Microphone),
            "non_microphone_capture" => Some(Self::NonMicrophoneCapture),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Microphone => "microphone",
            Self::NonMicrophoneCapture => "non_microphone_capture",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInput {
    pub actual_input: String,
    pub capability: DeviceCapability,
    pub source: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceGrant {
    pub grant: String,
    pub device_instance: String,
    pub inputs: Vec<DeviceInput>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceGrantsRecord {
    pub grants: Vec<DeviceGrant>,
}

impl DeviceGrantsRecord {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, GateError> {
        let value = parse_unique_json(bytes)?;
        let object = exact_object(&value, &["v", "grants"], "device_grants")?;
        if required_u64(object, "v", "device_grants")? != DEVICE_GRANT_VERSION {
            return Err(GateError::invalid("device_grants.v must be 1"));
        }
        let mut grants = Vec::new();
        let mut seen_grants = BTreeSet::new();
        let mut seen_devices = BTreeSet::new();
        let mut seen_inputs = BTreeSet::new();
        for (index, raw) in required_array(object, "grants", "device_grants")?
            .iter()
            .enumerate()
        {
            let label = format!("device_grants.grants[{index}]");
            let grant_obj = exact_object(raw, &["grant", "device_instance", "inputs"], &label)?;
            let grant = required_hex(grant_obj, "grant", &label)?;
            let device_instance = required_hex(grant_obj, "device_instance", &label)?;
            if !seen_grants.insert(grant.clone()) {
                return Err(GateError::invalid(format!("{label}.grant is repeated")));
            }
            if !seen_devices.insert(device_instance.clone()) {
                return Err(GateError::invalid(format!(
                    "{label}.device_instance is repeated"
                )));
            }
            let mut inputs = Vec::new();
            for (input_index, raw_input) in required_array(grant_obj, "inputs", &label)?
                .iter()
                .enumerate()
            {
                let input_label = format!("{label}.inputs[{input_index}]");
                let input_obj = exact_object(
                    raw_input,
                    &["actual_input", "capability", "source"],
                    &input_label,
                )?;
                let actual_input = required_hex(input_obj, "actual_input", &input_label)?;
                if !seen_inputs.insert(actual_input.clone()) {
                    return Err(GateError::invalid(format!(
                        "{input_label}.actual_input is not globally unique"
                    )));
                }
                let capability_text = required_str(input_obj, "capability", &input_label)?;
                let capability = DeviceCapability::parse(&capability_text).ok_or_else(|| {
                    GateError::invalid(format!("{input_label}.capability is unsupported"))
                })?;
                let source = match required_nullable_str(input_obj, "source", &input_label)? {
                    Some(source) => Some(ensure_hex32(&source, &format!("{input_label}.source"))?),
                    None => None,
                };
                match capability {
                    DeviceCapability::Microphone if source.is_none() => {
                        return Err(GateError::invalid(format!(
                            "{input_label}.source must be non-null for microphone"
                        )));
                    }
                    DeviceCapability::NonMicrophoneCapture if source.is_some() => {
                        return Err(GateError::invalid(format!(
                            "{input_label}.source must be null for non_microphone_capture"
                        )));
                    }
                    _ => {}
                }
                inputs.push(DeviceInput {
                    actual_input,
                    capability,
                    source,
                });
            }
            grants.push(DeviceGrant {
                grant,
                device_instance,
                inputs,
            });
        }
        Ok(Self { grants })
    }

    pub fn grant(&self, grant: &str) -> Option<&DeviceGrant> {
        self.grants.iter().find(|item| item.grant == grant)
    }
}

impl DeviceGrant {
    pub fn input(&self, actual_input: &str) -> Option<&DeviceInput> {
        self.inputs
            .iter()
            .find(|input| input.actual_input == actual_input)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindingCard {
    pub serial: u64,
    pub grant: String,
    pub device_instance: String,
    pub binding_generation: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindingInput {
    pub serial: u64,
    pub card_serial: u64,
    pub actual_input: String,
    pub binding_generation: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphBindingsRecord {
    pub group_generation: String,
    pub registrar_generation: String,
    pub cards: Vec<BindingCard>,
    pub inputs: Vec<BindingInput>,
}

impl GraphBindingsRecord {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, GateError> {
        let value = parse_unique_json(bytes)?;
        let object = exact_object(
            &value,
            &[
                "v",
                "group_generation",
                "registrar_generation",
                "cards",
                "inputs",
            ],
            "graph_bindings",
        )?;
        if required_u64(object, "v", "graph_bindings")? != GRAPH_BINDING_VERSION {
            return Err(GateError::invalid("graph_bindings.v must be 1"));
        }
        let group_generation = required_hex(object, "group_generation", "graph_bindings")?;
        let registrar_generation = required_hex(object, "registrar_generation", "graph_bindings")?;
        let mut cards = Vec::new();
        let mut inputs = Vec::new();
        let mut seen_serials = BTreeSet::new();
        let mut seen_card_serials = BTreeSet::new();
        let mut seen_grants = BTreeSet::new();
        let mut seen_devices = BTreeSet::new();
        let mut seen_actual_inputs = BTreeSet::new();
        for (index, raw) in required_array(object, "cards", "graph_bindings")?
            .iter()
            .enumerate()
        {
            let label = format!("graph_bindings.cards[{index}]");
            let card = exact_object(
                raw,
                &["serial", "grant", "device_instance", "binding_generation"],
                &label,
            )?;
            let serial = required_u64(card, "serial", &label)?;
            if !seen_card_serials.insert(serial) || !seen_serials.insert(serial) {
                return Err(GateError::invalid(format!("{label}.serial is repeated")));
            }
            let grant = required_hex(card, "grant", &label)?;
            let device_instance = required_hex(card, "device_instance", &label)?;
            if !seen_grants.insert(grant.clone()) {
                return Err(GateError::invalid(format!("{label}.grant is repeated")));
            }
            if !seen_devices.insert(device_instance.clone()) {
                return Err(GateError::invalid(format!(
                    "{label}.device_instance is repeated"
                )));
            }
            cards.push(BindingCard {
                serial,
                grant,
                device_instance,
                binding_generation: required_hex(card, "binding_generation", &label)?,
            });
        }
        for (index, raw) in required_array(object, "inputs", "graph_bindings")?
            .iter()
            .enumerate()
        {
            let label = format!("graph_bindings.inputs[{index}]");
            let input = exact_object(
                raw,
                &[
                    "serial",
                    "card_serial",
                    "actual_input",
                    "binding_generation",
                ],
                &label,
            )?;
            let serial = required_u64(input, "serial", &label)?;
            if !seen_serials.insert(serial) {
                return Err(GateError::invalid(format!(
                    "{label}.serial collides with another card or input"
                )));
            }
            let card_serial = required_u64(input, "card_serial", &label)?;
            if !seen_card_serials.contains(&card_serial) {
                return Err(GateError::invalid(format!(
                    "{label}.card_serial does not name a current card binding"
                )));
            }
            let actual_input = required_hex(input, "actual_input", &label)?;
            if !seen_actual_inputs.insert(actual_input.clone()) {
                return Err(GateError::invalid(format!(
                    "{label}.actual_input is repeated"
                )));
            }
            inputs.push(BindingInput {
                serial,
                card_serial,
                actual_input,
                binding_generation: required_hex(input, "binding_generation", &label)?,
            });
        }
        Ok(Self {
            group_generation,
            registrar_generation,
            cards,
            inputs,
        })
    }

    pub fn card_by_serial(&self, serial: u64) -> Option<&BindingCard> {
        self.cards.iter().find(|card| card.serial == serial)
    }

    pub fn input_by_serial(&self, serial: u64) -> Option<&BindingInput> {
        self.inputs.iter().find(|input| input.serial == serial)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogEndpointKind {
    HardwareMicrophone,
    HardwareNonMicrophone,
    Software,
}

impl CatalogEndpointKind {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "hardware_microphone" => Some(Self::HardwareMicrophone),
            "hardware_non_microphone" => Some(Self::HardwareNonMicrophone),
            "software" => Some(Self::Software),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::HardwareMicrophone => "hardware_microphone",
            Self::HardwareNonMicrophone => "hardware_non_microphone",
            Self::Software => "software",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogCard {
    pub card_ref: Ref,
    pub graph_card: GraphKey,
    pub grant: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogEndpoint {
    pub endpoint_ref: Ref,
    pub graph_endpoint: GraphKey,
    pub kind: CatalogEndpointKind,
    pub card_ref: Option<Ref>,
    pub graph_card: Option<GraphKey>,
    pub source: Option<String>,
    pub upstream_microphones: Vec<Ref>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogSnapshot {
    pub group_generation: String,
    pub graph_revision: u64,
    pub revision: u64,
    pub cards: Vec<CatalogCard>,
    pub endpoints: Vec<CatalogEndpoint>,
}

impl CatalogSnapshot {
    pub fn from_json(value: &Json) -> Result<Self, GateError> {
        let object = exact_object(
            value,
            &[
                "group_generation",
                "graph_revision",
                "revision",
                "cards",
                "endpoints",
            ],
            "snapshot",
        )?;
        let group_generation = required_hex(object, "group_generation", "snapshot")?;
        let graph_revision = required_u64(object, "graph_revision", "snapshot")?;
        let revision = required_u64(object, "revision", "snapshot")?;
        let mut cards = Vec::new();
        let mut endpoints = Vec::new();
        let mut card_refs = BTreeMap::new();
        let mut card_ids = BTreeSet::new();
        let mut endpoint_refs = BTreeMap::new();
        let mut endpoint_ids = BTreeSet::new();
        let mut instances = BTreeSet::new();
        for (index, raw) in required_array(object, "cards", "snapshot")?
            .iter()
            .enumerate()
        {
            let label = format!("snapshot.cards[{index}]");
            let card = exact_object(raw, &["card_ref", "graph_card", "grant"], &label)?;
            let card_ref =
                parse_ref_value(required(card, "card_ref", &label)?, "audio_card", &label)?;
            let graph_card = GraphKey::parse(required(card, "graph_card", &label)?, &label)?;
            if graph_card.group_generation != group_generation {
                return Err(GateError::invalid(format!(
                    "{label}.graph_card must use the snapshot group_generation"
                )));
            }
            if !card_ids.insert(card_ref.id.clone()) {
                return Err(GateError::invalid(format!(
                    "{label}.card_ref.id is repeated"
                )));
            }
            if card_refs
                .insert(card_ref.clone(), graph_card.clone())
                .is_some()
            {
                return Err(GateError::invalid(format!("{label}.card_ref is repeated")));
            }
            if !instances.insert(graph_card.instance.clone()) {
                return Err(GateError::invalid(format!(
                    "{label}.graph_card.instance collides with another object"
                )));
            }
            cards.push(CatalogCard {
                card_ref,
                graph_card,
                grant: required_hex(card, "grant", &label)?,
            });
        }
        for (index, raw) in required_array(object, "endpoints", "snapshot")?
            .iter()
            .enumerate()
        {
            let label = format!("snapshot.endpoints[{index}]");
            let endpoint = exact_object(
                raw,
                &[
                    "endpoint_ref",
                    "graph_endpoint",
                    "kind",
                    "card_ref",
                    "graph_card",
                    "source",
                    "upstream_microphones",
                ],
                &label,
            )?;
            let endpoint_ref = parse_ref_value(
                required(endpoint, "endpoint_ref", &label)?,
                "capture_endpoint",
                &label,
            )?;
            let graph_endpoint =
                GraphKey::parse(required(endpoint, "graph_endpoint", &label)?, &label)?;
            if graph_endpoint.group_generation != group_generation {
                return Err(GateError::invalid(format!(
                    "{label}.graph_endpoint must use the snapshot group_generation"
                )));
            }
            if !endpoint_ids.insert(endpoint_ref.id.clone()) {
                return Err(GateError::invalid(format!(
                    "{label}.endpoint_ref.id is repeated"
                )));
            }
            if endpoint_refs.insert(endpoint_ref.clone(), index).is_some() {
                return Err(GateError::invalid(format!(
                    "{label}.endpoint_ref is repeated"
                )));
            }
            if !instances.insert(graph_endpoint.instance.clone()) {
                return Err(GateError::invalid(format!(
                    "{label}.graph_endpoint.instance collides with another object"
                )));
            }
            let kind_text = required_str(endpoint, "kind", &label)?;
            let kind = CatalogEndpointKind::parse(&kind_text)
                .ok_or_else(|| GateError::invalid(format!("{label}.kind is unsupported")))?;
            let card_ref = match required(endpoint, "card_ref", &label)? {
                Json::Null => None,
                value => Some(parse_ref_value(value, "audio_card", &label)?),
            };
            let graph_card = match required(endpoint, "graph_card", &label)? {
                Json::Null => None,
                value => Some(GraphKey::parse(value, &label)?),
            };
            let source = match required_nullable_str(endpoint, "source", &label)? {
                Some(source) => Some(ensure_hex32(&source, &format!("{label}.source"))?),
                None => None,
            };
            let mut upstream_microphones = Vec::new();
            for (upstream_index, raw_upstream) in
                required_array(endpoint, "upstream_microphones", &label)?
                    .iter()
                    .enumerate()
            {
                let upstream_label = format!("{label}.upstream_microphones[{upstream_index}]");
                upstream_microphones.push(parse_ref_value(
                    raw_upstream,
                    "capture_endpoint",
                    &upstream_label,
                )?);
            }
            endpoints.push(CatalogEndpoint {
                endpoint_ref,
                graph_endpoint,
                kind,
                card_ref,
                graph_card,
                source,
                upstream_microphones,
            });
        }
        for endpoint in &endpoints {
            let label = "snapshot.endpoints";
            match endpoint.kind {
                CatalogEndpointKind::HardwareMicrophone
                | CatalogEndpointKind::HardwareNonMicrophone => {
                    let Some(card_ref) = endpoint.card_ref.as_ref() else {
                        return Err(GateError::invalid(format!(
                            "{label}.card_ref must not be null for a hardware endpoint"
                        )));
                    };
                    let Some(graph_card) = endpoint.graph_card.as_ref() else {
                        return Err(GateError::invalid(format!(
                            "{label}.graph_card must not be null for a hardware endpoint"
                        )));
                    };
                    let Some(card_graph_card) = card_refs.get(card_ref) else {
                        return Err(GateError::invalid(format!(
                            "{label}.card_ref does not name a current card entry"
                        )));
                    };
                    if card_graph_card != graph_card {
                        return Err(GateError::invalid(format!(
                            "{label}.graph_card does not match the card entry"
                        )));
                    }
                    if !endpoint.upstream_microphones.is_empty() {
                        return Err(GateError::invalid(format!(
                            "{label}.upstream_microphones must be empty for a hardware endpoint"
                        )));
                    }
                    match endpoint.kind {
                        CatalogEndpointKind::HardwareMicrophone if endpoint.source.is_none() => {
                            return Err(GateError::invalid(format!(
                                "{label}.source must not be null for hardware_microphone"
                            )));
                        }
                        CatalogEndpointKind::HardwareNonMicrophone if endpoint.source.is_some() => {
                            return Err(GateError::invalid(format!(
                                "{label}.source must be null for hardware_non_microphone"
                            )));
                        }
                        _ => {}
                    }
                }
                CatalogEndpointKind::Software => {
                    if endpoint.card_ref.is_some()
                        || endpoint.graph_card.is_some()
                        || endpoint.source.is_some()
                    {
                        return Err(GateError::invalid(format!(
                            "{label} software endpoint must have null card_ref, graph_card and source"
                        )));
                    }
                    let mut seen = BTreeSet::new();
                    for upstream in &endpoint.upstream_microphones {
                        if !seen.insert(upstream.clone()) {
                            return Err(GateError::invalid(format!(
                                "{label}.upstream_microphones repeats a reference"
                            )));
                        }
                        let Some(index) = endpoint_refs.get(upstream) else {
                            return Err(GateError::invalid(format!(
                                "{label}.upstream_microphones names a reference outside this snapshot"
                            )));
                        };
                        if endpoints[*index].kind != CatalogEndpointKind::HardwareMicrophone {
                            return Err(GateError::invalid(format!(
                                "{label}.upstream_microphones must name hardware_microphone endpoints"
                            )));
                        }
                    }
                }
            }
        }
        Ok(Self {
            group_generation,
            graph_revision,
            revision,
            cards,
            endpoints,
        })
    }

    pub fn endpoint_for(&self, reference: &Ref) -> Option<&CatalogEndpoint> {
        self.endpoints
            .iter()
            .find(|endpoint| &endpoint.endpoint_ref == reference)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CandidateCard {
    pub graph_card: GraphKey,
    pub grant: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CandidateHardwareEndpoint {
    pub graph_endpoint: GraphKey,
    pub graph_card: GraphKey,
    pub actual_input: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CandidateUpstreamInput {
    pub actual_input: String,
    pub source: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CandidateSoftwareEndpoint {
    pub graph_endpoint: GraphKey,
    pub endpoint_ref: Ref,
    pub upstream_inputs: Vec<CandidateUpstreamInput>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Candidate {
    pub group_generation: String,
    pub graph_revision: u64,
    pub cards: Vec<CandidateCard>,
    pub hardware_endpoints: Vec<CandidateHardwareEndpoint>,
    pub software_endpoints: Vec<CandidateSoftwareEndpoint>,
}

impl Candidate {
    pub fn validate(&self) -> Result<(), GateError> {
        ensure_hex32(&self.group_generation, "candidate.group_generation")?;
        let mut card_keys = BTreeSet::new();
        let mut grants = BTreeSet::new();
        let mut instances = BTreeSet::new();
        for card in &self.cards {
            if card.graph_card.group_generation != self.group_generation {
                return Err(GateError::invalid(
                    "candidate card graph key has a different group_generation",
                ));
            }
            if !card_keys.insert(card.graph_card.clone()) {
                return Err(GateError::invalid("candidate card graph key is repeated"));
            }
            if !instances.insert(card.graph_card.instance.clone()) {
                return Err(GateError::invalid(
                    "candidate graph key instance is not unique",
                ));
            }
            ensure_hex32(&card.grant, "candidate card grant")?;
            if !grants.insert(card.grant.clone()) {
                return Err(GateError::invalid("candidate card grant is repeated"));
            }
        }
        let mut inputs = BTreeSet::new();
        for endpoint in &self.hardware_endpoints {
            if endpoint.graph_endpoint.group_generation != self.group_generation
                || endpoint.graph_card.group_generation != self.group_generation
            {
                return Err(GateError::invalid(
                    "candidate hardware endpoint graph key has a different group_generation",
                ));
            }
            if !card_keys.contains(&endpoint.graph_card) {
                return Err(GateError::invalid(
                    "candidate hardware endpoint graph_card does not match a candidate card",
                ));
            }
            if !instances.insert(endpoint.graph_endpoint.instance.clone()) {
                return Err(GateError::invalid(
                    "candidate graph key instance is not unique",
                ));
            }
            ensure_hex32(&endpoint.actual_input, "candidate actual_input")?;
            if !inputs.insert(endpoint.actual_input.clone()) {
                return Err(GateError::invalid("candidate actual_input is not unique"));
            }
        }
        let mut software_refs = BTreeSet::new();
        let mut software_ids = BTreeSet::new();
        for endpoint in &self.software_endpoints {
            if endpoint.graph_endpoint.group_generation != self.group_generation {
                return Err(GateError::invalid(
                    "candidate software endpoint graph key has a different group_generation",
                ));
            }
            if !valid_ref(&endpoint.endpoint_ref, "capture_endpoint") {
                return Err(GateError::invalid(
                    "candidate software endpoint_ref is invalid",
                ));
            }
            if !software_refs.insert(endpoint.endpoint_ref.clone()) {
                return Err(GateError::invalid(
                    "candidate software endpoint_ref is repeated",
                ));
            }
            if !software_ids.insert(endpoint.endpoint_ref.id.clone()) {
                return Err(GateError::invalid(
                    "candidate software endpoint_ref.id is repeated",
                ));
            }
            if !instances.insert(endpoint.graph_endpoint.instance.clone()) {
                return Err(GateError::invalid(
                    "candidate graph key instance is not unique",
                ));
            }
            let mut upstream = BTreeSet::new();
            for input in &endpoint.upstream_inputs {
                ensure_hex32(&input.actual_input, "candidate upstream actual_input")?;
                if let Some(source) = &input.source {
                    ensure_hex32(source, "candidate upstream source")?;
                }
                if !upstream.insert(input.actual_input.clone()) {
                    return Err(GateError::invalid(
                        "candidate upstream actual_input is repeated",
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn to_request_json(&self, request_id: &str) -> Result<Vec<u8>, GateError> {
        self.validate()?;
        ensure_hex32(request_id, "candidate id")?;
        let cards: Vec<Json> = self
            .cards
            .iter()
            .map(|card| {
                serde_json::json!({
                    "graph_card": card.graph_card.to_json(),
                    "grant": card.grant,
                })
            })
            .collect();
        let hardware_endpoints: Vec<Json> = self
            .hardware_endpoints
            .iter()
            .map(|endpoint| {
                serde_json::json!({
                    "graph_endpoint": endpoint.graph_endpoint.to_json(),
                    "graph_card": endpoint.graph_card.to_json(),
                    "actual_input": endpoint.actual_input,
                })
            })
            .collect();
        let software_endpoints: Vec<Json> = self
            .software_endpoints
            .iter()
            .map(|endpoint| {
                let upstream_inputs: Vec<Json> = endpoint
                    .upstream_inputs
                    .iter()
                    .map(|input| {
                        serde_json::json!({
                            "actual_input": input.actual_input,
                            "source": input.source,
                        })
                    })
                    .collect();
                serde_json::json!({
                    "graph_endpoint": endpoint.graph_endpoint.to_json(),
                    "endpoint_ref": ref_to_json(&endpoint.endpoint_ref),
                    "upstream_inputs": upstream_inputs,
                })
            })
            .collect();
        let value = serde_json::json!({
            "v": EXCHANGE_VERSION,
            "op": "candidate",
            "id": request_id,
            "group_generation": self.group_generation,
            "graph_revision": self.graph_revision,
            "cards": cards,
            "hardware_endpoints": hardware_endpoints,
            "software_endpoints": software_endpoints,
        });
        serde_json::to_vec(&value).map_err(|error| GateError::invalid(error.to_string()))
    }
}

pub enum ExchangeReply {
    Snapshot {
        id: String,
        snapshot: CatalogSnapshot,
    },
    Error {
        id: Option<String>,
        code: String,
    },
}

pub fn parse_exchange_reply(bytes: &[u8]) -> Result<ExchangeReply, GateError> {
    let value = parse_unique_json(bytes)?;
    let Some(object) = value.as_object() else {
        return Err(GateError::invalid("exchange reply must be an object"));
    };
    if required_u64(object, "v", "exchange reply")? != EXCHANGE_VERSION {
        return Err(GateError::invalid("exchange reply version must be 2"));
    }
    let op = required_str(object, "op", "exchange reply")?;
    match op.as_str() {
        "snapshot" => {
            exact_object(&value, &["v", "op", "id", "snapshot"], "exchange snapshot")?;
            let id = required_hex(object, "id", "exchange snapshot")?;
            let snapshot =
                CatalogSnapshot::from_json(required(object, "snapshot", "exchange snapshot")?)?;
            Ok(ExchangeReply::Snapshot { id, snapshot })
        }
        "error" => {
            exact_object(&value, &["v", "op", "id", "code"], "exchange error")?;
            let id = match required(object, "id", "exchange error")? {
                Json::Null => None,
                Json::String(text) => Some(ensure_hex32(text, "exchange error id")?),
                _ => {
                    return Err(GateError::invalid(
                        "exchange error id must be a string or null",
                    ))
                }
            };
            let code = required_str(object, "code", "exchange error")?;
            Ok(ExchangeReply::Error { id, code })
        }
        _ => Err(GateError::invalid("exchange reply op is unsupported")),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum GateState {
    Open,
    Blocked,
    Unknown,
}

impl GateState {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "open" => Some(Self::Open),
            "blocked" => Some(Self::Blocked),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Blocked => "blocked",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateTarget {
    pub card: Ref,
    pub endpoint: Ref,
    pub source: String,
}

impl GateTarget {
    pub fn to_json(&self) -> Json {
        serde_json::json!({
            "v": GATE_PROTOCOL_VERSION,
            "op": "watch",
            "card": ref_to_json(&self.card),
            "endpoint": ref_to_json(&self.endpoint),
            "source": self.source,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, GateError> {
        if !valid_ref(&self.card, "audio_card")
            || !valid_ref(&self.endpoint, "capture_endpoint")
            || !is_hex32(&self.source)
        {
            return Err(GateError::invalid("gate watch target is not well formed"));
        }
        serde_json::to_vec(&self.to_json()).map_err(|error| GateError::invalid(error.to_string()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatePacket {
    pub card: Ref,
    pub endpoint: Ref,
    pub source: String,
    pub publisher_generation: String,
    pub sequence: u64,
    pub observed_at_ns: u64,
    pub state: GateState,
}

pub fn parse_state_packet(bytes: &[u8]) -> Result<StatePacket, GateError> {
    let value = parse_unique_json(bytes)?;
    let object = exact_object(
        &value,
        &[
            "v",
            "op",
            "card",
            "endpoint",
            "source",
            "publisher_generation",
            "sequence",
            "observed_at_ns",
            "state",
        ],
        "state packet",
    )?;
    if required_u64(object, "v", "state packet")? != GATE_PROTOCOL_VERSION {
        return Err(GateError::invalid("state packet version must be 1"));
    }
    if required_str(object, "op", "state packet")? != "state" {
        return Err(GateError::invalid("state packet op must be state"));
    }
    let card = parse_ref_value(
        required(object, "card", "state packet")?,
        "audio_card",
        "state packet",
    )?;
    let endpoint = parse_ref_value(
        required(object, "endpoint", "state packet")?,
        "capture_endpoint",
        "state packet",
    )?;
    let source = required_hex(object, "source", "state packet")?;
    let publisher_generation = required_hex(object, "publisher_generation", "state packet")?;
    let sequence = required_u64(object, "sequence", "state packet")?;
    let observed_at_ns = required_u64(object, "observed_at_ns", "state packet")?;
    let state_text = required_str(object, "state", "state packet")?;
    let state = GateState::parse(&state_text)
        .ok_or_else(|| GateError::invalid("state packet state is unsupported"))?;
    Ok(StatePacket {
        card,
        endpoint,
        source,
        publisher_generation,
        sequence,
        observed_at_ns,
        state,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitInstance {
    pub unit: String,
    pub active: bool,
    pub invocation_id: Option<String>,
    pub main_pid: Option<u32>,
    pub exec_main_start_monotonic_ns: Option<u64>,
}

impl UnitInstance {
    pub fn active_generation(&self) -> Option<&str> {
        if self.active {
            self.invocation_id.as_deref().filter(|id| is_hex32(id))
        } else {
            None
        }
    }
}

pub trait SystemManagerProbe: Send + Sync {
    fn unit_instance(&self, unit: &str) -> Result<UnitInstance, GateError>;

    fn unit_instance_fresh(&self, unit: &str) -> Result<UnitInstance, GateError> {
        self.unit_instance(unit)
    }

    fn unit_effective_uid(&self, unit: &str) -> Result<Option<u32>, GateError> {
        let instance = self.unit_instance_fresh(unit)?;
        Ok(instance.main_pid.and_then(process_effective_uid))
    }
}

fn process_effective_uid(pid: u32) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let line = status.lines().find(|line| line.starts_with("Uid:"))?;
    line.split_whitespace().nth(2)?.parse::<u32>().ok()
}

fn open_no_follow_component(
    dir: RawFd,
    name: &std::ffi::OsStr,
    directory: bool,
) -> Result<OwnedFd, GateError> {
    let name = std::ffi::CString::new(name.as_bytes())
        .map_err(|_| GateError::invalid("protected path contains NUL"))?;
    let flags = libc::O_RDONLY
        | libc::O_CLOEXEC
        | libc::O_NOFOLLOW
        | if directory { libc::O_DIRECTORY } else { 0 };
    // SAFETY: dir is an open directory descriptor and name is a valid C string.
    let raw = unsafe { libc::openat(dir, name.as_ptr(), flags) };
    if raw < 0 {
        let error = std::io::Error::last_os_error();
        return Err(GateError::unavailable(format!(
            "protected path component {} cannot be opened without following links: {error}",
            name.to_string_lossy()
        )));
    }
    // SAFETY: raw is a fresh descriptor returned by openat.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

fn protected_file_metadata(fd: RawFd, path: &Path) -> Result<std::fs::Metadata, GateError> {
    // SAFETY: fd is an open descriptor; dup makes a fresh descriptor owned by
    // the temporary File used only for metadata.
    let duplicated = unsafe { libc::dup(fd) };
    if duplicated < 0 {
        return Err(GateError::unavailable(format!(
            "{} metadata unavailable: {}",
            path.display(),
            std::io::Error::last_os_error()
        )));
    }
    let file = std::fs::File::from(
        // SAFETY: duplicated is a fresh descriptor returned by dup.
        unsafe { OwnedFd::from_raw_fd(duplicated) },
    );
    file.metadata().map_err(|error| {
        GateError::unavailable(format!("{} metadata unavailable: {error}", path.display()))
    })
}

fn open_protected_file(
    path: &Path,
    expected_writer_uid: Option<u32>,
    require_parent_owner: bool,
) -> Result<(std::fs::File, std::fs::Metadata, u32), GateError> {
    if !path.is_absolute() {
        return Err(GateError::invalid(format!(
            "{} must be an absolute path",
            path.display()
        )));
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(GateError::invalid(format!(
            "{} must be normalized",
            path.display()
        )));
    }
    let components: Vec<std::ffi::OsString> = path
        .components()
        .filter_map(|component| match component {
            Component::RootDir => None,
            Component::Normal(name) => Some(name.to_os_string()),
            _ => None,
        })
        .collect();
    if components.is_empty() {
        return Err(GateError::invalid(format!(
            "{} names no protected file",
            path.display()
        )));
    }
    let root = std::fs::File::open("/").map_err(|error| {
        GateError::unavailable(format!("root directory is unavailable: {error}"))
    })?;
    let mut directory = root;
    let mut directory_uid = 0u32;
    directory.metadata().map_err(|error| {
        GateError::unavailable(format!("root directory metadata unavailable: {error}"))
    })?;
    let last_index = components.len() - 1;
    let mut parent_uid = 0u32;
    for (index, name) in components.iter().enumerate() {
        let last = index == last_index;
        let opened = open_no_follow_component(directory.as_raw_fd(), name, !last)?;
        let opened_metadata = protected_file_metadata(opened.as_raw_fd(), path)?;
        if !last {
            let allowed_owner =
                opened_metadata.uid() == 0 || expected_writer_uid == Some(opened_metadata.uid());
            if !opened_metadata.file_type().is_dir()
                || opened_metadata.mode() & 0o022 != 0
                || !allowed_owner
            {
                return Err(GateError::invalid(format!(
                    "{} has an unsafe directory component {}",
                    path.display(),
                    name.to_string_lossy()
                )));
            }
            directory_uid = opened_metadata.uid();
            parent_uid = directory_uid;
            directory = std::fs::File::from(opened);
        } else {
            let file_uid = opened_metadata.uid();
            let allowed_uid = expected_writer_uid.unwrap_or_default();
            if require_parent_owner
                && expected_writer_uid.is_some()
                && expected_writer_uid != Some(0)
                && parent_uid != allowed_uid
            {
                return Err(GateError::invalid(format!(
                    "{} parent directory is not owned by the declared writer",
                    path.display()
                )));
            }
            if !opened_metadata.file_type().is_file()
                || opened_metadata.mode() & 0o022 != 0
                || opened_metadata.mode() & 0o111 != 0
                || opened_metadata.size() as usize > MAX_RECORD_BYTES
                || file_uid != allowed_uid
            {
                return Err(GateError::invalid(format!(
                    "{} is not a protected regular file for the declared writer",
                    path.display()
                )));
            }
            return Ok((std::fs::File::from(opened), opened_metadata, directory_uid));
        }
    }
    Err(GateError::invalid(format!(
        "{} has no regular file component",
        path.display()
    )))
}

fn read_protected_file_bytes(
    path: &Path,
    expected_writer_uid: Option<u32>,
    require_parent_owner: bool,
) -> Result<Vec<u8>, GateError> {
    let (file, _metadata, _) =
        open_protected_file(path, expected_writer_uid, require_parent_owner)?;
    let mut bytes = Vec::new();
    file.take(MAX_RECORD_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            GateError::unavailable(format!("{} cannot be read: {error}", path.display()))
        })?;
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(GateError::invalid(format!(
            "{} exceeds the record size limit",
            path.display()
        )));
    }
    Ok(bytes)
}

fn read_protected_file_bytes_stamped(
    path: &Path,
    expected_writer_uid: Option<u32>,
    require_parent_owner: bool,
) -> Result<(Vec<u8>, ProtectedFileStamp), GateError> {
    let (file, metadata, _) = open_protected_file(path, expected_writer_uid, require_parent_owner)?;
    let stamp = ProtectedFileStamp::from_metadata(&metadata);
    let mut bytes = Vec::new();
    file.take(MAX_RECORD_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            GateError::unavailable(format!("{} cannot be read: {error}", path.display()))
        })?;
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(GateError::invalid(format!(
            "{} exceeds the record size limit",
            path.display()
        )));
    }
    Ok((bytes, stamp))
}

fn verify_protected_file_stamp(
    path: &Path,
    expected_writer_uid: Option<u32>,
    require_parent_owner: bool,
    expected: &ProtectedFileStamp,
) -> Result<(), GateError> {
    let (_file, metadata, _) =
        open_protected_file(path, expected_writer_uid, require_parent_owner)?;
    if &ProtectedFileStamp::from_metadata(&metadata) != expected {
        return Err(GateError::unavailable(format!(
            "{} changed after the admission observation",
            path.display()
        )));
    }
    Ok(())
}

pub fn read_protected_bytes(path: &Path) -> Result<Vec<u8>, GateError> {
    read_protected_file_bytes(path, None, false)
}

pub fn read_protected_bytes_for_writer(path: &Path, writer_uid: u32) -> Result<Vec<u8>, GateError> {
    read_protected_file_bytes(path, Some(writer_uid), false)
}

pub fn read_protected_bytes_for_owned_parent(
    path: &Path,
    writer_uid: u32,
) -> Result<Vec<u8>, GateError> {
    read_protected_file_bytes(path, Some(writer_uid), true)
}

pub fn normalize_run_path(path: &str, field: &str) -> Result<PathBuf, GateError> {
    if !path.starts_with("/run/") {
        return Err(GateError::invalid(format!(
            "{field} must be an absolute path under /run"
        )));
    }
    let value = PathBuf::from(path);
    if value
        .components()
        .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(GateError::invalid(format!("{field} must be normalized")));
    }
    Ok(value)
}

fn parse_path_string(
    object: &Map<String, Json>,
    key: &str,
    label: &str,
) -> Result<PathBuf, GateError> {
    let text = required_str(object, key, label)?;
    if text.is_empty() || !text.starts_with('/') || text.contains("//") {
        return Err(GateError::invalid(format!(
            "{label}.{key} must be an absolute normalized path"
        )));
    }
    if Path::new(&text)
        .components()
        .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(GateError::invalid(format!(
            "{label}.{key} must be normalized"
        )));
    }
    Ok(PathBuf::from(text))
}

fn parse_unit_label(value: &Json, label: &str) -> Result<String, GateError> {
    let text = value
        .as_str()
        .ok_or_else(|| GateError::invalid(format!("{label} must be a string")))?;
    if text.is_empty()
        || !text.ends_with(".service")
        || text.len() > 255
        || text.chars().any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(GateError::invalid(format!(
            "{label} must be a systemd .service unit name"
        )));
    }
    Ok(text.to_string())
}

fn parse_uid(value: &Json, label: &str) -> Result<u32, GateError> {
    let raw = value
        .as_u64()
        .ok_or_else(|| GateError::invalid(format!("{label} must be an unsigned integer")))?;
    u32::try_from(raw).map_err(|_| GateError::invalid(format!("{label} exceeds u32")))
}

fn require_distinct<T: PartialEq + std::fmt::Debug>(
    values: &[T],
    label: &str,
) -> Result<(), GateError> {
    for (index, value) in values.iter().enumerate() {
        if values[index + 1..].iter().any(|other| other == value) {
            return Err(GateError::invalid(format!(
                "{label} must be distinct (repeated {value:?})"
            )));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityDeploymentConfig {
    pub socket_path: PathBuf,
    pub socket_group: String,
    pub authority_unit: String,
    pub authority_uid: u32,
    pub audiod_unit: String,
    pub audiod_uid: u32,
    pub publisher_unit: String,
    pub publisher_uid: u32,
    pub registrar_unit: Option<String>,
    pub registrar_uid: Option<u32>,
    pub grants_path: PathBuf,
    pub device_grants_path: PathBuf,
    pub graph_bindings_path: PathBuf,
    pub graph_bindings_configured: bool,
}

impl AuthorityDeploymentConfig {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, GateError> {
        Self::from_bytes_inner(bytes, false)
    }

    fn from_bytes_inner(bytes: &[u8], allow_missing_bindings: bool) -> Result<Self, GateError> {
        let value = parse_unique_json(bytes)?;
        let object = exact_object_with_optional(
            &value,
            &[
                "socket",
                "authority",
                "audiod",
                "publisher",
                "grants_path",
                "device_grants_path",
            ],
            &["graph_bindings_path", "registrar"],
            "authority_config",
        )?;
        if !allow_missing_bindings && !object.contains_key("graph_bindings_path") {
            return Err(GateError::invalid(
                "authority_config field set does not match the schema",
            ));
        }
        let socket = exact_object(
            required(object, "socket", "authority_config")?,
            &["path", "group"],
            "authority_config.socket",
        )?;
        let socket_path = parse_path_string(socket, "path", "authority_config.socket")?;
        let socket_group = required_str(socket, "group", "authority_config.socket")?;
        let authority = exact_object(
            required(object, "authority", "authority_config")?,
            &["unit", "uid"],
            "authority_config.authority",
        )?;
        let audiod = exact_object(
            required(object, "audiod", "authority_config")?,
            &["unit", "uid"],
            "authority_config.audiod",
        )?;
        let publisher = exact_object(
            required(object, "publisher", "authority_config")?,
            &["unit", "uid"],
            "authority_config.publisher",
        )?;
        let authority_unit = parse_unit_label(
            required(authority, "unit", "authority_config.authority")?,
            "authority_config.authority.unit",
        )?;
        let authority_uid = parse_uid(
            required(authority, "uid", "authority_config.authority")?,
            "authority_config.authority.uid",
        )?;
        let audiod_unit = parse_unit_label(
            required(audiod, "unit", "authority_config.audiod")?,
            "authority_config.audiod.unit",
        )?;
        let audiod_uid = parse_uid(
            required(audiod, "uid", "authority_config.audiod")?,
            "authority_config.audiod.uid",
        )?;
        let publisher_unit = parse_unit_label(
            required(publisher, "unit", "authority_config.publisher")?,
            "authority_config.publisher.unit",
        )?;
        let publisher_uid = parse_uid(
            required(publisher, "uid", "authority_config.publisher")?,
            "authority_config.publisher.uid",
        )?;
        let (registrar_unit, registrar_uid) = if let Some(registrar) = object.get("registrar") {
            let registrar =
                exact_object(registrar, &["unit", "uid"], "authority_config.registrar")?;
            (
                Some(parse_unit_label(
                    required(registrar, "unit", "authority_config.registrar")?,
                    "authority_config.registrar.unit",
                )?),
                Some(parse_uid(
                    required(registrar, "uid", "authority_config.registrar")?,
                    "authority_config.registrar.uid",
                )?),
            )
        } else {
            (None, None)
        };
        let grants_path = parse_path_string(object, "grants_path", "authority_config")?;
        let device_grants_path =
            parse_path_string(object, "device_grants_path", "authority_config")?;
        let (graph_bindings_path, graph_bindings_configured) =
            if object.contains_key("graph_bindings_path") {
                (
                    normalize_run_path(
                        &required_str(object, "graph_bindings_path", "authority_config")?,
                        "graph_bindings_path",
                    )?,
                    true,
                )
            } else {
                (PathBuf::new(), false)
            };
        require_distinct(
            &[
                authority_unit.clone(),
                audiod_unit.clone(),
                publisher_unit.clone(),
                registrar_unit.clone().unwrap_or_default(),
            ],
            "authority_config units",
        )?;
        require_distinct(
            &[
                authority_uid,
                audiod_uid,
                publisher_uid,
                registrar_uid.unwrap_or(0),
            ],
            "authority_config uids",
        )?;
        require_distinct(
            &[
                socket_path.clone(),
                grants_path.clone(),
                device_grants_path.clone(),
                graph_bindings_path.clone(),
            ],
            "authority_config paths",
        )?;
        Ok(Self {
            socket_path,
            socket_group,
            authority_unit,
            authority_uid,
            audiod_unit,
            audiod_uid,
            publisher_unit,
            publisher_uid,
            registrar_unit,
            registrar_uid,
            grants_path,
            device_grants_path,
            graph_bindings_path,
            graph_bindings_configured,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateDeploymentConfig {
    pub socket_path: PathBuf,
    pub socket_group: String,
    pub publisher_unit: String,
    pub publisher_uid: u32,
    pub consumer_unit: String,
    pub consumer_uid: u32,
    pub max_age_ns: u64,
    pub refresh_ns: u64,
    pub grants_path: PathBuf,
    pub catalog_socket_path: PathBuf,
    pub catalog_socket_group: String,
    pub catalog_authority_unit: String,
    pub catalog_authority_uid: u32,
}

impl GateDeploymentConfig {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, GateError> {
        let value = parse_unique_json(bytes)?;
        let object = exact_object(
            &value,
            &[
                "socket",
                "authority",
                "publisher",
                "consumer",
                "catalog",
                "max_age_ns",
                "refresh_ns",
                "grants_path",
                "sources",
            ],
            "gate_config",
        )?;
        let socket = exact_object(
            required(object, "socket", "gate_config")?,
            &["path", "group"],
            "gate_config.socket",
        )?;
        let socket_path = parse_path_string(socket, "path", "gate_config.socket")?;
        let socket_group = required_str(socket, "group", "gate_config.socket")?;
        let authority = exact_object(
            required(object, "authority", "gate_config")?,
            &["unit"],
            "gate_config.authority",
        )?;
        let publisher_unit = parse_unit_label(
            required(authority, "unit", "gate_config.authority")?,
            "gate_config.authority.unit",
        )?;
        let publisher = exact_object(
            required(object, "publisher", "gate_config")?,
            &["uid"],
            "gate_config.publisher",
        )?;
        let publisher_uid = parse_uid(
            required(publisher, "uid", "gate_config.publisher")?,
            "gate_config.publisher.uid",
        )?;
        let consumer = exact_object(
            required(object, "consumer", "gate_config")?,
            &["unit", "uid"],
            "gate_config.consumer",
        )?;
        let consumer_unit = parse_unit_label(
            required(consumer, "unit", "gate_config.consumer")?,
            "gate_config.consumer.unit",
        )?;
        let consumer_uid = parse_uid(
            required(consumer, "uid", "gate_config.consumer")?,
            "gate_config.consumer.uid",
        )?;
        let catalog = exact_object(
            required(object, "catalog", "gate_config")?,
            &["socket", "authority"],
            "gate_config.catalog",
        )?;
        let catalog_socket = exact_object(
            required(catalog, "socket", "gate_config.catalog")?,
            &["path", "group"],
            "gate_config.catalog.socket",
        )?;
        let catalog_socket_path =
            parse_path_string(catalog_socket, "path", "gate_config.catalog.socket")?;
        let catalog_socket_group =
            required_str(catalog_socket, "group", "gate_config.catalog.socket")?;
        let catalog_authority = exact_object(
            required(catalog, "authority", "gate_config.catalog")?,
            &["unit", "uid"],
            "gate_config.catalog.authority",
        )?;
        let catalog_authority_unit = parse_unit_label(
            required(catalog_authority, "unit", "gate_config.catalog.authority")?,
            "gate_config.catalog.authority.unit",
        )?;
        let catalog_authority_uid = parse_uid(
            required(catalog_authority, "uid", "gate_config.catalog.authority")?,
            "gate_config.catalog.authority.uid",
        )?;
        let max_age_ns = required_u64(object, "max_age_ns", "gate_config")?;
        let refresh_ns = required_u64(object, "refresh_ns", "gate_config")?;
        if max_age_ns == 0 || refresh_ns == 0 || refresh_ns > max_age_ns / 2 {
            return Err(GateError::invalid(
                "gate_config refresh_ns must be positive and at most half of max_age_ns",
            ));
        }
        let grants_path = parse_path_string(object, "grants_path", "gate_config")?;
        for (index, source) in required_array(object, "sources", "gate_config")?
            .iter()
            .enumerate()
        {
            let label = format!("gate_config.sources[{index}]");
            let source = exact_object(source, &["source", "gates"], &label)?;
            required_hex(source, "source", &label)?;
            if required_array(source, "gates", &label)?.is_empty() {
                return Err(GateError::invalid(format!(
                    "{label}.gates must not be empty"
                )));
            }
        }
        require_distinct(
            &[publisher_uid, consumer_uid, catalog_authority_uid],
            "gate_config uids",
        )?;
        require_distinct(
            &[
                publisher_unit.clone(),
                consumer_unit.clone(),
                catalog_authority_unit.clone(),
            ],
            "gate_config units",
        )?;
        require_distinct(
            &[
                socket_path.clone(),
                catalog_socket_path.clone(),
                grants_path.clone(),
            ],
            "gate_config paths",
        )?;
        Ok(Self {
            socket_path,
            socket_group,
            publisher_unit,
            publisher_uid,
            consumer_unit,
            consumer_uid,
            max_age_ns,
            refresh_ns,
            grants_path,
            catalog_socket_path,
            catalog_socket_group,
            catalog_authority_unit,
            catalog_authority_uid,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhysicalGateConfig {
    pub authority: AuthorityDeploymentConfig,
    pub gate: GateDeploymentConfig,
    pub registrar_unit: String,
    pub registrar_uid: Option<u32>,
}

impl PhysicalGateConfig {
    pub fn from_bytes(authority_bytes: &[u8], gate_bytes: &[u8]) -> Result<Self, GateError> {
        Self::from_bytes_inner(authority_bytes, gate_bytes, false)
    }

    fn from_bytes_inner(
        authority_bytes: &[u8],
        gate_bytes: &[u8],
        allow_missing_bindings: bool,
    ) -> Result<Self, GateError> {
        let authority =
            AuthorityDeploymentConfig::from_bytes_inner(authority_bytes, allow_missing_bindings)?;
        let gate = GateDeploymentConfig::from_bytes(gate_bytes)?;
        if authority.authority_unit != gate.catalog_authority_unit
            || authority.authority_uid != gate.catalog_authority_uid
        {
            return Err(GateError::invalid(
                "authority and gate deployment configs disagree on the catalog authority identity",
            ));
        }
        if authority.publisher_unit != gate.publisher_unit
            || authority.publisher_uid != gate.publisher_uid
        {
            return Err(GateError::invalid(
                "authority and gate deployment configs disagree on the gate publisher identity",
            ));
        }
        if authority.audiod_unit != gate.consumer_unit || authority.audiod_uid != gate.consumer_uid
        {
            return Err(GateError::invalid(
                "authority and gate deployment configs disagree on the audiod identity",
            ));
        }
        if authority.grants_path != gate.grants_path
            || authority.socket_path != gate.catalog_socket_path
        {
            return Err(GateError::invalid(
                "authority and gate deployment configs disagree on catalog paths",
            ));
        }
        let registrar_unit = authority
            .registrar_unit
            .clone()
            .unwrap_or_else(|| WIREPLUMBER_UNIT.to_string());
        let registrar_uid = authority.registrar_uid;
        Ok(Self {
            authority,
            gate,
            registrar_unit,
            registrar_uid,
        })
    }

    pub fn from_paths(authority_path: &Path, gate_path: &Path) -> Result<Self, GateError> {
        let authority_bytes = read_protected_bytes(authority_path)?;
        let gate_bytes = read_protected_bytes(gate_path)?;
        Self::from_bytes_inner(&authority_bytes, &gate_bytes, true)
    }
}

pub trait ProtectedRecordSource: Send + Sync {
    fn device_grants(&self) -> Result<DeviceGrantsRecord, GateError>;
    fn graph_bindings(&self) -> Result<GraphBindingsRecord, GateError>;
    fn graph_bindings_checked(
        &self,
        _writer_uid: Option<u32>,
    ) -> Result<GraphBindingsRecord, GateError> {
        self.graph_bindings()
    }
    fn catalog_snapshot(&self) -> Result<CatalogSnapshot, GateError> {
        Err(GateError::unavailable(
            "the protected catalog copy is not configured",
        ))
    }

    fn device_grants_stamped(
        &self,
    ) -> Result<(DeviceGrantsRecord, RecordObservationStamp), GateError> {
        Ok((self.device_grants()?, RecordObservationStamp::Unversioned))
    }

    fn graph_bindings_checked_stamped(
        &self,
        writer_uid: Option<u32>,
    ) -> Result<(GraphBindingsRecord, RecordObservationStamp), GateError> {
        Ok((
            self.graph_bindings_checked(writer_uid)?,
            RecordObservationStamp::Unversioned,
        ))
    }

    fn catalog_snapshot_stamped(
        &self,
    ) -> Result<(CatalogSnapshot, RecordObservationStamp), GateError> {
        Ok((
            self.catalog_snapshot()?,
            RecordObservationStamp::Unversioned,
        ))
    }

    /// Opens the protected-record observation window before the final
    /// readback. Implementations backed by kernel notifications arm their
    /// watches here so any later replacement is visible at the commit
    /// boundary rather than through sequential stamp reads.
    fn begin_record_window(&self) -> Result<(), GateError> {
        Ok(())
    }

    /// Synchronously rejects the observation when any protected record
    /// changed after `begin_record_window`. A single non-blocking drain of
    /// the kernel event queue is the publication boundary proof.
    fn verify_record_window(&self) -> Result<(), GateError> {
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordStamps {
    pub device: RecordObservationStamp,
    pub bindings: RecordObservationStamp,
    pub catalog: RecordObservationStamp,
}

pub struct FileRecordSource {
    pub device_grants_path: PathBuf,
    pub graph_bindings_path: PathBuf,
    pub grants_path: Option<PathBuf>,
    pub authority_uid: Option<u32>,
    watch: Mutex<Option<ProtectedRecordWatch>>,
}

impl FileRecordSource {
    pub fn new(
        device_grants_path: PathBuf,
        graph_bindings_path: PathBuf,
        grants_path: Option<PathBuf>,
        authority_uid: Option<u32>,
    ) -> Self {
        Self {
            device_grants_path,
            graph_bindings_path,
            grants_path,
            authority_uid,
            watch: Mutex::new(None),
        }
    }

    fn watched_paths(&self) -> Vec<&Path> {
        let mut paths = Vec::new();
        if !self.device_grants_path.as_os_str().is_empty() {
            paths.push(self.device_grants_path.as_path());
        }
        if !self.graph_bindings_path.as_os_str().is_empty() {
            paths.push(self.graph_bindings_path.as_path());
        }
        if let Some(path) = self.grants_path.as_ref() {
            if !path.as_os_str().is_empty() {
                paths.push(path.as_path());
            }
        }
        paths.push(Path::new(ADMISSION_MEMBERS_PATH));
        paths.push(Path::new(ADMISSION_MEMBERS_EPOCH_PATH));
        paths
    }
}

impl ProtectedRecordSource for FileRecordSource {
    fn device_grants(&self) -> Result<DeviceGrantsRecord, GateError> {
        self.device_grants_stamped().map(|(record, _)| record)
    }

    fn graph_bindings(&self) -> Result<GraphBindingsRecord, GateError> {
        Err(GateError::unavailable(
            "graph bindings require the live registrar writer identity",
        ))
    }

    fn graph_bindings_checked(
        &self,
        writer_uid: Option<u32>,
    ) -> Result<GraphBindingsRecord, GateError> {
        self.graph_bindings_checked_stamped(writer_uid)
            .map(|(record, _)| record)
    }

    fn catalog_snapshot(&self) -> Result<CatalogSnapshot, GateError> {
        self.catalog_snapshot_stamped()
            .map(|(snapshot, _)| snapshot)
    }

    fn device_grants_stamped(
        &self,
    ) -> Result<(DeviceGrantsRecord, RecordObservationStamp), GateError> {
        if self.device_grants_path.as_os_str().is_empty() {
            return Err(GateError::unavailable(
                "device_grants_path is not configured",
            ));
        }
        // The protected deployment record declares no separate device-policy
        // writer identity, so only a root-owned, link-free path is accepted;
        // a non-root writer cannot be verified without inventing a field.
        let (bytes, stamp) =
            read_protected_file_bytes_stamped(&self.device_grants_path, None, false)?;
        Ok((
            DeviceGrantsRecord::from_bytes(&bytes)?,
            RecordObservationStamp::File {
                stamp,
                writer_uid: None,
                require_parent_owner: false,
            },
        ))
    }

    fn graph_bindings_checked_stamped(
        &self,
        writer_uid: Option<u32>,
    ) -> Result<(GraphBindingsRecord, RecordObservationStamp), GateError> {
        if self.graph_bindings_path.as_os_str().is_empty() {
            return Err(GateError::unavailable(
                "graph_bindings_path is not configured",
            ));
        }
        let writer_uid = writer_uid.ok_or_else(|| {
            GateError::unavailable(
                "graph bindings writer identity is unavailable from the registrar unit",
            )
        })?;
        let (bytes, stamp) =
            read_protected_file_bytes_stamped(&self.graph_bindings_path, Some(writer_uid), false)?;
        Ok((
            GraphBindingsRecord::from_bytes(&bytes)?,
            RecordObservationStamp::File {
                stamp,
                writer_uid: Some(writer_uid),
                require_parent_owner: false,
            },
        ))
    }

    fn catalog_snapshot_stamped(
        &self,
    ) -> Result<(CatalogSnapshot, RecordObservationStamp), GateError> {
        let path = self.grants_path.as_ref().ok_or_else(|| {
            GateError::unavailable("the protected catalog copy is not configured")
        })?;
        let authority_uid = self.authority_uid.ok_or_else(|| {
            GateError::unavailable(
                "the catalog copy writer identity is unavailable from the deployment record",
            )
        })?;
        let (bytes, stamp) = read_protected_file_bytes_stamped(path, Some(authority_uid), true)?;
        let value = parse_unique_json(&bytes)?;
        let snapshot = CatalogSnapshot::from_json(&value)?;
        Ok((
            snapshot,
            RecordObservationStamp::File {
                stamp,
                writer_uid: Some(authority_uid),
                require_parent_owner: true,
            },
        ))
    }

    fn begin_record_window(&self) -> Result<(), GateError> {
        let watch = ProtectedRecordWatch::arm(&self.watched_paths())?;
        let _ = watch.drain()?;
        *self.watch.lock().unwrap() = Some(watch);
        Ok(())
    }

    fn verify_record_window(&self) -> Result<(), GateError> {
        let mut guard = self.watch.lock().unwrap();
        let Some(watch) = guard.as_ref() else {
            return Err(GateError::unavailable(
                "the protected record observation window was not opened",
            ));
        };
        match watch.drain() {
            Ok(false) => Ok(()),
            Ok(true) => {
                *guard = None;
                Err(GateError::unavailable(
                    "a protected record changed after the final observation",
                ))
            }
            Err(error) => {
                *guard = None;
                Err(error)
            }
        }
    }
}

struct ProtectedRecordWatch {
    descriptor: OwnedFd,
    directory_targets: BTreeMap<i32, Vec<Vec<u8>>>,
    file_targets: BTreeSet<i32>,
}

impl ProtectedRecordWatch {
    fn arm(paths: &[&Path]) -> Result<Self, GateError> {
        if paths.is_empty() {
            return Err(GateError::unavailable(
                "no protected record paths are configured for observation",
            ));
        }
        // SAFETY: inotify_init1 has no pointer arguments and returns a fresh
        // descriptor or -1.
        let raw = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if raw < 0 {
            return Err(GateError::unavailable(format!(
                "protected record watch unavailable: {}",
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: raw is a fresh descriptor returned by inotify_init1.
        let descriptor = unsafe { OwnedFd::from_raw_fd(raw) };
        let directory_mask = libc::IN_CLOSE_WRITE
            | libc::IN_MODIFY
            | libc::IN_ATTRIB
            | libc::IN_MOVED_TO
            | libc::IN_MOVED_FROM
            | libc::IN_CREATE
            | libc::IN_DELETE
            | libc::IN_DELETE_SELF
            | libc::IN_MOVE_SELF
            | libc::IN_ONLYDIR;
        let file_mask = libc::IN_CLOSE_WRITE
            | libc::IN_MODIFY
            | libc::IN_ATTRIB
            | libc::IN_DELETE_SELF
            | libc::IN_MOVE_SELF;
        let mut directory_targets: BTreeMap<i32, Vec<Vec<u8>>> = BTreeMap::new();
        let mut file_targets = BTreeSet::new();
        for path in paths {
            let parent = path.parent().ok_or_else(|| {
                GateError::invalid(format!(
                    "protected record {} has no parent directory",
                    path.display()
                ))
            })?;
            let name = path.file_name().ok_or_else(|| {
                GateError::invalid(format!(
                    "protected record {} has no file name",
                    path.display()
                ))
            })?;
            let parent_c = CString::new(parent.as_os_str().as_bytes())
                .map_err(|_| GateError::invalid("protected record path contains NUL"))?;
            // SAFETY: descriptor is an inotify descriptor and parent_c is a
            // valid NUL-terminated path; the mask contains only valid flags.
            let directory_wd = unsafe {
                libc::inotify_add_watch(descriptor.as_raw_fd(), parent_c.as_ptr(), directory_mask)
            };
            if directory_wd < 0 {
                return Err(GateError::unavailable(format!(
                    "protected record directory {} cannot be watched: {}",
                    parent.display(),
                    std::io::Error::last_os_error()
                )));
            }
            directory_targets
                .entry(directory_wd)
                .or_default()
                .push(name.as_bytes().to_vec());
            let file_c = CString::new(path.as_os_str().as_bytes())
                .map_err(|_| GateError::invalid("protected record path contains NUL"))?;
            // SAFETY: descriptor is an inotify descriptor and file_c is a
            // valid NUL-terminated path; the mask contains only valid flags.
            let file_wd = unsafe {
                libc::inotify_add_watch(descriptor.as_raw_fd(), file_c.as_ptr(), file_mask)
            };
            if file_wd >= 0 {
                file_targets.insert(file_wd);
            } else {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::ENOENT) {
                    return Err(GateError::unavailable(format!(
                        "protected record {} cannot be watched: {error}",
                        path.display()
                    )));
                }
            }
        }
        Ok(Self {
            descriptor,
            directory_targets,
            file_targets,
        })
    }

    fn drain(&self) -> Result<bool, GateError> {
        let mut changed = false;
        let mut buffer = [0u8; 8192];
        loop {
            // SAFETY: descriptor is an inotify descriptor and buffer is a
            // valid writable slice for the requested length.
            let read = unsafe {
                libc::read(
                    self.descriptor.as_raw_fd(),
                    buffer.as_mut_ptr().cast::<libc::c_void>(),
                    buffer.len(),
                )
            };
            if read < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::WouldBlock {
                    return Ok(changed);
                }
                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(GateError::unavailable(format!(
                    "protected record watch read failed: {error}"
                )));
            }
            if read == 0 {
                return Ok(changed);
            }
            let bytes = &buffer[..read as usize];
            let mut offset = 0usize;
            while offset + 16 <= bytes.len() {
                let wd = i32::from_ne_bytes([
                    bytes[offset],
                    bytes[offset + 1],
                    bytes[offset + 2],
                    bytes[offset + 3],
                ]);
                let mask = u32::from_ne_bytes([
                    bytes[offset + 4],
                    bytes[offset + 5],
                    bytes[offset + 6],
                    bytes[offset + 7],
                ]);
                let len = u32::from_ne_bytes([
                    bytes[offset + 12],
                    bytes[offset + 13],
                    bytes[offset + 14],
                    bytes[offset + 15],
                ]) as usize;
                let end = offset + 16 + len;
                if end > bytes.len() {
                    return Err(GateError::unavailable(
                        "protected record watch returned a truncated event",
                    ));
                }
                let mut name = &bytes[offset + 16..end];
                if let Some(position) = name.iter().position(|byte| *byte == 0) {
                    name = &name[..position];
                }
                if mask & libc::IN_Q_OVERFLOW != 0 {
                    return Err(GateError::unavailable("protected record watch overflowed"));
                }
                if self.file_targets.contains(&wd) {
                    if mask
                        & (libc::IN_MODIFY
                            | libc::IN_CLOSE_WRITE
                            | libc::IN_ATTRIB
                            | libc::IN_DELETE_SELF
                            | libc::IN_MOVE_SELF
                            | libc::IN_IGNORED)
                        != 0
                    {
                        changed = true;
                    }
                } else if let Some(targets) = self.directory_targets.get(&wd) {
                    let directory_changed = mask
                        & (libc::IN_DELETE_SELF
                            | libc::IN_MOVE_SELF
                            | libc::IN_IGNORED
                            | libc::IN_UNMOUNT)
                        != 0;
                    let target_changed = !name.is_empty()
                        && targets.iter().any(|target| target.as_slice() == name)
                        && mask
                            & (libc::IN_MODIFY
                                | libc::IN_CLOSE_WRITE
                                | libc::IN_ATTRIB
                                | libc::IN_MOVED_TO
                                | libc::IN_MOVED_FROM
                                | libc::IN_CREATE
                                | libc::IN_DELETE)
                            != 0;
                    if directory_changed || target_changed {
                        changed = true;
                    }
                } else {
                    changed = true;
                }
                offset = end;
            }
        }
    }
}

fn validate_normalized_cgroup_path(text: &str, label: &str) -> Result<String, GateError> {
    if !text.starts_with('/')
        || text.contains("//")
        || text.ends_with('/')
        || Path::new(text)
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
        || !text.starts_with(AUDIO_CGROUP_PREFIX)
    {
        return Err(GateError::invalid(format!(
            "{label} must be a canonical absolute cgroup v2 path under {AUDIO_CGROUP_PREFIX}"
        )));
    }
    Ok(text.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionMemberInstance {
    pub unit: String,
    pub invocation_id: String,
    pub main_pid: u32,
    pub start_ns: u64,
    pub cgroup: String,
    pub cgroup_id: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionMembersProjection {
    pub v: u64,
    pub boot: String,
    pub group: String,
    pub supervisor: String,
    pub epoch: u64,
    pub audiod: AdmissionMemberInstance,
    pub wireplumber: AdmissionMemberInstance,
    pub pipewire: AdmissionMemberInstance,
}

impl AdmissionMembersProjection {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, GateError> {
        let value = parse_unique_json(bytes)?;
        let object = exact_object(
            &value,
            &[
                "v",
                "boot",
                "group",
                "supervisor",
                "epoch",
                "audiod",
                "wireplumber",
                "pipewire",
            ],
            "admission_members",
        )?;
        if required_u64(object, "v", "admission_members")? != ADMISSION_MEMBERS_VERSION {
            return Err(GateError::invalid("admission_members.v must be 1"));
        }
        let boot = required_hex(object, "boot", "admission_members")?;
        let group = required_hex(object, "group", "admission_members")?;
        let supervisor = required_hex(object, "supervisor", "admission_members")?;
        let epoch = required_u64(object, "epoch", "admission_members")?;
        if epoch == 0 || epoch % 2 != 0 {
            return Err(GateError::invalid(
                "admission_members.epoch must be a nonzero even uint64",
            ));
        }
        let audiod = parse_admission_member(object, "audiod")?;
        let wireplumber = parse_admission_member(object, "wireplumber")?;
        let pipewire = parse_admission_member(object, "pipewire")?;
        require_distinct(
            &[
                audiod.unit.clone(),
                wireplumber.unit.clone(),
                pipewire.unit.clone(),
            ],
            "admission_members units",
        )?;
        Ok(Self {
            v: ADMISSION_MEMBERS_VERSION,
            boot,
            group,
            supervisor,
            epoch,
            audiod,
            wireplumber,
            pipewire,
        })
    }
}

fn parse_admission_member(
    object: &Map<String, Json>,
    field: &str,
) -> Result<AdmissionMemberInstance, GateError> {
    let label = format!("admission_members.{field}");
    let raw = required(object, field, "admission_members")?;
    let member = exact_object(
        raw,
        &[
            "unit",
            "invocation_id",
            "main_pid",
            "start_ns",
            "cgroup",
            "cgroup_id",
        ],
        &label,
    )?;
    let unit = parse_unit_label(required(member, "unit", &label)?, &format!("{label}.unit"))?;
    let invocation_id = required_hex(member, "invocation_id", &label)?;
    let main_pid_u64 = required_u64(member, "main_pid", &label)?;
    let main_pid = u32::try_from(main_pid_u64)
        .ok()
        .filter(|pid| *pid > 0)
        .ok_or_else(|| GateError::invalid(format!("{label}.main_pid must be a positive uint32")))?;
    let start_ns = required_u64(member, "start_ns", &label)?;
    let cgroup_text = required_str(member, "cgroup", &label)?;
    let cgroup = validate_normalized_cgroup_path(&cgroup_text, &format!("{label}.cgroup"))?;
    let cgroup_id = required_u64(member, "cgroup_id", &label)?;
    if cgroup_id == 0 {
        return Err(GateError::invalid(format!(
            "{label}.cgroup_id must be nonzero"
        )));
    }
    Ok(AdmissionMemberInstance {
        unit,
        invocation_id,
        main_pid,
        start_ns,
        cgroup,
        cgroup_id,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionMemberProcess {
    pub pid: u32,
    pub start_ticks: u64,
    pub cgroup: String,
    pub cgroup_id: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionMembersProof {
    pub projection: AdmissionMembersProjection,
    pub members_stamp: ProtectedFileStamp,
    pub epoch_stamp: ProtectedFileStamp,
    pub audiod_process: AdmissionMemberProcess,
    pub wireplumber_process: AdmissionMemberProcess,
    pub pipewire_process: AdmissionMemberProcess,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionMembersSnapshot {
    pub proof: AdmissionMembersProof,
}

pub trait AdmissionMembersSource: Send + Sync {
    fn read(&self) -> Result<AdmissionMembersSnapshot, GateError>;
    fn verify_instance(
        &self,
        member: &AdmissionMemberInstance,
        expected_unit: &str,
    ) -> Result<AdmissionMemberProcess, GateError>;
    /// Verifies the certified member processes, their cgroups and the actual
    /// private graph peer without reading the authoritative epoch.
    fn verify_live(&self, proof: &AdmissionMembersProof) -> Result<(), GateError>;
    /// Atomically reads the authoritative epoch read port and confirms it is
    /// still the same valid epoch. Callers use this read as the final
    /// commit-point judgment, after all other external readbacks.
    fn verify_epoch(&self, proof: &AdmissionMembersProof) -> Result<(), GateError>;
    fn verify_current(&self, proof: &AdmissionMembersProof) -> Result<(), GateError> {
        self.verify_live(proof)?;
        self.verify_epoch(proof)
    }
}

fn read_epoch_file(path: &Path, writer_uid: u32) -> Result<(u64, ProtectedFileStamp), GateError> {
    let (bytes, stamp) = read_protected_file_bytes_stamped(path, Some(writer_uid), true)?;
    if bytes.len() != 8 {
        return Err(GateError::invalid(format!(
            "{} must contain exactly 8 little-endian bytes",
            path.display()
        )));
    }
    let value = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    if value == 0 || value % 2 != 0 {
        return Err(GateError::invalid(format!(
            "{} must contain a nonzero even epoch",
            path.display()
        )));
    }
    Ok((value, stamp))
}

fn clock_ticks_per_second() -> Result<u64, GateError> {
    // SAFETY: sysconf has no pointer arguments and _SC_CLK_TCK is a valid name.
    let value = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if value <= 0 {
        return Err(GateError::unavailable(
            "the kernel clock tick rate is unavailable",
        ));
    }
    Ok(value as u64)
}

pub fn start_ticks_to_ns(ticks: u64, ticks_per_second: u64) -> Result<u64, GateError> {
    if ticks_per_second == 0 {
        return Err(GateError::invalid("clock tick rate must be nonzero"));
    }
    let value = (ticks as u128).saturating_mul(1_000_000_000u128) / (ticks_per_second as u128);
    u64::try_from(value)
        .map_err(|_| GateError::invalid("process start time exceeds uint64 nanoseconds"))
}

/// Binds the private graph socket that `pw-dump` and the media bridge use to
/// the certified PipeWire process instance. The kernel descriptor table of
/// the certified PID must hold the listening socket inode behind the exact
/// configured endpoint.
pub fn verify_pipewire_graph_peer(socket_path: &Path, pid: u32) -> Result<(), GateError> {
    let metadata = std::fs::symlink_metadata(socket_path).map_err(|error| {
        GateError::unavailable(format!(
            "private PipeWire graph socket {} is unavailable: {error}",
            socket_path.display()
        ))
    })?;
    if !metadata.file_type().is_socket() {
        return Err(GateError::unavailable(format!(
            "private PipeWire graph endpoint {} is not a protected Unix socket",
            socket_path.display()
        )));
    }
    let expected_uid = process_effective_uid(pid).ok_or_else(|| {
        GateError::unavailable(format!(
            "the certified PipeWire process {pid} has no readable effective uid"
        ))
    })?;
    if metadata.uid() != expected_uid {
        return Err(GateError::unavailable(
            "the private PipeWire graph socket owner does not match the certified PipeWire process",
        ));
    }
    if let Some(parent) = socket_path.parent() {
        let parent_metadata = std::fs::symlink_metadata(parent).map_err(|error| {
            GateError::unavailable(format!(
                "private PipeWire graph directory {} is unavailable: {error}",
                parent.display()
            ))
        })?;
        if !parent_metadata.file_type().is_dir() || parent_metadata.mode() & 0o022 != 0 {
            return Err(GateError::unavailable(
                "the private PipeWire graph directory is not a protected directory",
            ));
        }
    }
    let socket_path_text = socket_path.to_str().ok_or_else(|| {
        GateError::unavailable("the private PipeWire graph socket path is not UTF-8")
    })?;
    let table = std::fs::read_to_string("/proc/net/unix").map_err(|error| {
        GateError::unavailable(format!(
            "the kernel Unix socket table is unreadable: {error}"
        ))
    })?;
    let mut listening_inodes = BTreeSet::new();
    for line in table.lines().skip(1) {
        let columns: Vec<&str> = line.split_whitespace().collect();
        if columns.len() < 8 {
            continue;
        }
        let flags = u32::from_str_radix(columns[3], 16).unwrap_or(0);
        let socket_type = u32::from_str_radix(columns[4], 16).unwrap_or(0);
        let Ok(inode) = columns[6].parse::<u64>() else {
            continue;
        };
        if flags & 0x0001_0000 == 0 || socket_type != 1 {
            continue;
        }
        if columns[7..].join(" ") == socket_path_text {
            listening_inodes.insert(inode);
        }
    }
    if listening_inodes.is_empty() {
        return Err(GateError::unavailable(format!(
            "no listening Unix socket is bound to {}",
            socket_path.display()
        )));
    }
    let entries = std::fs::read_dir(format!("/proc/{pid}/fd")).map_err(|error| {
        GateError::unavailable(format!(
            "the certified PipeWire process descriptors are unreadable: {error}"
        ))
    })?;
    let mut held = BTreeSet::new();
    for entry in entries {
        let entry = entry.map_err(|error| {
            GateError::unavailable(format!(
                "the certified PipeWire process descriptor entry is unreadable: {error}"
            ))
        })?;
        if let Ok(target) = std::fs::read_link(entry.path()) {
            let text = target.to_string_lossy();
            if let Some(inner) = text
                .strip_prefix("socket:[")
                .and_then(|value| value.strip_suffix(']'))
            {
                if let Ok(inode) = inner.parse::<u64>() {
                    held.insert(inode);
                }
            }
        }
    }
    if !listening_inodes.is_subset(&held) {
        return Err(GateError::unavailable(
            "the private PipeWire graph socket is not held by the certified PipeWire process",
        ));
    }
    Ok(())
}

pub struct FileAdmissionMemberSource {
    probe: Arc<dyn SystemManagerProbe>,
    writer_uid: u32,
    pipewire_socket: Option<PathBuf>,
}

impl FileAdmissionMemberSource {
    pub fn new(probe: Arc<dyn SystemManagerProbe>, pipewire_socket: Option<PathBuf>) -> Self {
        Self {
            probe,
            writer_uid: 0,
            pipewire_socket,
        }
    }

    fn verify_process(
        &self,
        member: &AdmissionMemberInstance,
        expected_unit: &str,
    ) -> Result<AdmissionMemberProcess, GateError> {
        if member.unit != expected_unit {
            return Err(GateError::unavailable(format!(
                "admission member unit {} does not match the fixed unit {expected_unit}",
                member.unit
            )));
        }
        let instance = self.probe.unit_instance_fresh(expected_unit)?;
        if instance.active_generation() != Some(member.invocation_id.as_str())
            || instance.main_pid != Some(member.main_pid)
        {
            return Err(GateError::unavailable(format!(
                "admission member {expected_unit} does not match the live manager instance"
            )));
        }
        let ticks_per_second = clock_ticks_per_second()?;
        let start_ticks = process_start_time(member.main_pid)
            .map_err(|_| GateError::unavailable("member process start time is unavailable"))?;
        if start_ticks_to_ns(start_ticks, ticks_per_second)? != member.start_ns {
            return Err(GateError::unavailable(format!(
                "admission member {expected_unit} process start time does not match"
            )));
        }
        let cgroup_contents = std::fs::read_to_string(format!("/proc/{}/cgroup", member.main_pid))
            .map_err(|error| {
                GateError::unavailable(format!(
                    "admission member {expected_unit} cgroup is unavailable: {error}"
                ))
            })?;
        let mut cgroup_path = None;
        for line in cgroup_contents.lines() {
            if let Some(path) = line.strip_prefix("0::") {
                if cgroup_path.is_some() {
                    return Err(GateError::invalid("member cgroup v2 record is ambiguous"));
                }
                cgroup_path = Some(path.to_string());
            }
        }
        let cgroup_path = cgroup_path.ok_or_else(|| {
            GateError::unavailable(format!(
                "admission member {expected_unit} has no cgroup v2 membership"
            ))
        })?;
        validate_normalized_cgroup_path(&cgroup_path, "admission_member.cgroup")?;
        if cgroup_path != member.cgroup {
            return Err(GateError::unavailable(format!(
                "admission member {expected_unit} cgroup does not match"
            )));
        }
        let cgroup_metadata =
            std::fs::metadata(format!("/sys/fs/cgroup{cgroup_path}")).map_err(|error| {
                GateError::unavailable(format!(
                    "admission member {expected_unit} cgroup metadata is unavailable: {error}"
                ))
            })?;
        if cgroup_metadata.ino() != member.cgroup_id {
            return Err(GateError::unavailable(format!(
                "admission member {expected_unit} cgroup_id does not match"
            )));
        }
        if expected_unit == PIPEWIRE_UNIT {
            let socket = self.pipewire_socket.as_deref().ok_or_else(|| {
                GateError::unavailable("the private PipeWire graph socket path is not configured")
            })?;
            verify_pipewire_graph_peer(socket, member.main_pid)?;
        }
        Ok(AdmissionMemberProcess {
            pid: member.main_pid,
            start_ticks,
            cgroup: cgroup_path,
            cgroup_id: member.cgroup_id,
        })
    }
}

impl AdmissionMembersSource for FileAdmissionMemberSource {
    fn read(&self) -> Result<AdmissionMembersSnapshot, GateError> {
        let writer_uid = self.writer_uid;
        let (bytes, members_stamp) = read_protected_file_bytes_stamped(
            Path::new(ADMISSION_MEMBERS_PATH),
            Some(writer_uid),
            true,
        )?;
        let projection = AdmissionMembersProjection::from_bytes(&bytes)?;
        let audiod_process = self.verify_process(&projection.audiod, &projection.audiod.unit)?;
        let wireplumber_process =
            self.verify_process(&projection.wireplumber, &projection.wireplumber.unit)?;
        let pipewire_process =
            self.verify_process(&projection.pipewire, &projection.pipewire.unit)?;
        let (epoch_value, epoch_stamp) =
            read_epoch_file(Path::new(ADMISSION_MEMBERS_EPOCH_PATH), writer_uid)?;
        if epoch_value != projection.epoch {
            return Err(GateError::unavailable(
                "admission_members.epoch does not match the authoritative epoch file",
            ));
        }
        Ok(AdmissionMembersSnapshot {
            proof: AdmissionMembersProof {
                projection,
                members_stamp,
                epoch_stamp,
                audiod_process,
                wireplumber_process,
                pipewire_process,
            },
        })
    }

    fn verify_instance(
        &self,
        member: &AdmissionMemberInstance,
        expected_unit: &str,
    ) -> Result<AdmissionMemberProcess, GateError> {
        self.verify_process(member, expected_unit)
    }

    fn verify_live(&self, proof: &AdmissionMembersProof) -> Result<(), GateError> {
        verify_protected_file_stamp(
            Path::new(ADMISSION_MEMBERS_PATH),
            Some(self.writer_uid),
            true,
            &proof.members_stamp,
        )?;
        let ticks_per_second = clock_ticks_per_second()?;
        for (member, process) in [
            (&proof.projection.audiod, &proof.audiod_process),
            (&proof.projection.wireplumber, &proof.wireplumber_process),
            (&proof.projection.pipewire, &proof.pipewire_process),
        ] {
            let current_ticks = process_start_time(member.main_pid).map_err(|_| {
                GateError::unavailable(format!(
                    "admission member {} is no longer alive",
                    member.unit
                ))
            })?;
            if current_ticks != process.start_ticks
                || start_ticks_to_ns(current_ticks, ticks_per_second)? != member.start_ns
            {
                return Err(GateError::unavailable(format!(
                    "admission member {} process instance changed",
                    member.unit
                )));
            }
            let cgroup_contents =
                std::fs::read_to_string(format!("/proc/{}/cgroup", member.main_pid)).map_err(
                    |_| {
                        GateError::unavailable(format!(
                            "admission member {} cgroup is unavailable",
                            member.unit
                        ))
                    },
                )?;
            let matches = cgroup_contents
                .lines()
                .filter_map(|line| line.strip_prefix("0::"))
                .eq(std::iter::once(process.cgroup.as_str()));
            let cgroup_metadata = std::fs::metadata(format!("/sys/fs/cgroup{}", member.cgroup))
                .map_err(|_| {
                    GateError::unavailable(format!(
                        "admission member {} cgroup instance is unavailable",
                        member.unit
                    ))
                })?;
            if !matches
                || process.cgroup_id != member.cgroup_id
                || cgroup_metadata.ino() != member.cgroup_id
            {
                return Err(GateError::unavailable(format!(
                    "admission member {} cgroup instance changed",
                    member.unit
                )));
            }
        }
        let socket = self.pipewire_socket.as_deref().ok_or_else(|| {
            GateError::unavailable("the private PipeWire graph socket path is not configured")
        })?;
        verify_pipewire_graph_peer(socket, proof.projection.pipewire.main_pid)?;
        Ok(())
    }

    fn verify_epoch(&self, proof: &AdmissionMembersProof) -> Result<(), GateError> {
        let (epoch, stamp) =
            read_epoch_file(Path::new(ADMISSION_MEMBERS_EPOCH_PATH), self.writer_uid)?;
        if stamp != proof.epoch_stamp || epoch != proof.projection.epoch {
            return Err(GateError::unavailable(
                "the authoritative admission epoch was revoked or advanced",
            ));
        }
        Ok(())
    }
}

pub struct BoottimeClock;

impl crate::identity::Clock for BoottimeClock {
    fn now_ns(&self) -> u64 {
        let mut timespec = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: clock_gettime with CLOCK_BOOTTIME and a valid timespec pointer.
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut timespec) };
        if rc != 0 || timespec.tv_sec < 0 || timespec.tv_nsec < 0 {
            return 0;
        }
        (timespec.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(timespec.tv_nsec as u64)
    }
}

/// Production system-manager probe backed by `systemctl show` with a short
/// cache so a 50 ms driver does not spawn four processes per tick.
pub struct SystemctlProbe {
    cache: std::sync::Mutex<BTreeMap<String, (std::time::Instant, UnitInstance)>>,
    ttl: Duration,
}

impl Default for SystemctlProbe {
    fn default() -> Self {
        Self {
            cache: std::sync::Mutex::new(BTreeMap::new()),
            ttl: Duration::from_millis(250),
        }
    }
}

impl SystemManagerProbe for SystemctlProbe {
    fn unit_instance(&self, unit: &str) -> Result<UnitInstance, GateError> {
        if let Ok(cache) = self.cache.lock() {
            if let Some((at, instance)) = cache.get(unit) {
                if at.elapsed() < self.ttl {
                    return Ok(instance.clone());
                }
            }
        }
        self.unit_instance_fresh(unit)
    }

    fn unit_instance_fresh(&self, unit: &str) -> Result<UnitInstance, GateError> {
        let output = run_systemctl_show(unit)?;
        let mut active_state = None;
        let mut invocation_id = None;
        let mut main_pid = None;
        let mut exec_main_start_monotonic_ns = None;
        for line in output.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim();
            match key.trim() {
                "ActiveState" => active_state = Some(value.to_string()),
                "InvocationID" if !value.is_empty() => {
                    if is_hex32(value) {
                        invocation_id = Some(value.to_string());
                    }
                }
                "MainPID" => main_pid = value.parse::<u32>().ok(),
                "ExecMainStartTimestampMonotonic" => {
                    exec_main_start_monotonic_ns = value
                        .parse::<u64>()
                        .ok()
                        .and_then(|micros| micros.checked_mul(1_000));
                }
                _ => {}
            }
        }
        let instance = UnitInstance {
            unit: unit.to_string(),
            active: active_state.as_deref() == Some("active"),
            invocation_id,
            main_pid,
            exec_main_start_monotonic_ns,
        };
        if let Ok(mut cache) = self.cache.lock() {
            cache.insert(
                unit.to_string(),
                (std::time::Instant::now(), instance.clone()),
            );
        }
        Ok(instance)
    }
}

fn run_systemctl_show(unit: &str) -> Result<String, GateError> {
    use std::process::{Command, Stdio};
    let mut child = Command::new("systemctl")
        .args([
            "show",
            "--property=ActiveState",
            "--property=InvocationID",
            "--property=MainPID",
            "--property=ExecMainStartTimestampMonotonic",
            "--",
            unit,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| {
            GateError::unavailable(format!("systemctl is unavailable for {unit}: {error}"))
        })?;
    let deadline = std::time::Instant::now() + Duration::from_millis(750);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let output = child.wait_with_output().map_err(|error| {
                    GateError::unavailable(format!("systemctl output failed for {unit}: {error}"))
                })?;
                if !status.success() {
                    return Err(GateError::unavailable(format!(
                        "systemctl show {unit} exited {}",
                        status.code().unwrap_or(-1)
                    )));
                }
                return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
            }
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(GateError::unavailable(format!(
                    "systemctl show {unit} timed out"
                )));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(GateError::unavailable(format!(
                    "systemctl wait failed for {unit}: {error}"
                )));
            }
        }
    }
}

pub fn group_gid(name: &str) -> Result<u32, GateError> {
    let c_name =
        std::ffi::CString::new(name).map_err(|_| GateError::invalid("group name contains NUL"))?;
    // SAFETY: getgrnam_r with valid pointers and buffers.
    unsafe {
        let mut grp: libc::group = std::mem::zeroed();
        let mut result: *mut libc::group = std::ptr::null_mut();
        let mut buffer = vec![0u8; 4096];
        let rc = libc::getgrnam_r(
            c_name.as_ptr(),
            &mut grp,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        );
        if rc != 0 || result.is_null() {
            return Err(GateError::invalid(format!("group {name} does not exist")));
        }
        Ok(grp.gr_gid)
    }
}

pub fn process_start_time(pid: u32) -> Result<u64, GateError> {
    crate::identity::process_start_time(pid)
        .ok_or_else(|| GateError::unavailable(format!("process {pid} start time is unavailable")))
}

pub fn verify_protected_socket(
    path: &Path,
    expected_owner_uid: u32,
    expected_group: &str,
    expected_mode: u32,
    directory_mode: Option<u32>,
) -> Result<(), GateError> {
    let canonical = std::fs::canonicalize(path).map_err(|error| {
        GateError::unavailable(format!("socket {} is unavailable: {error}", path.display()))
    })?;
    if canonical != path {
        return Err(GateError::invalid(format!(
            "socket {} must not traverse a symlink",
            path.display()
        )));
    }
    let expected_gid = group_gid(expected_group)?;
    let metadata = std::fs::symlink_metadata(path).map_err(|error| {
        GateError::unavailable(format!(
            "socket {} metadata failed: {error}",
            path.display()
        ))
    })?;
    use std::os::unix::fs::FileTypeExt;
    if !metadata.file_type().is_socket() {
        return Err(GateError::invalid(format!(
            "{} must be a Unix socket",
            path.display()
        )));
    }
    if metadata.uid() != expected_owner_uid
        || metadata.gid() != expected_gid
        || metadata.mode() & 0o7777 != expected_mode
    {
        return Err(GateError::invalid(format!(
            "socket {} ownership/mode does not match the protected config",
            path.display()
        )));
    }
    let parent = path
        .parent()
        .ok_or_else(|| GateError::invalid(format!("socket {} has no parent", path.display())))?;
    let parent_metadata = std::fs::symlink_metadata(parent).map_err(|error| {
        GateError::unavailable(format!(
            "socket directory {} metadata failed: {error}",
            parent.display()
        ))
    })?;
    if !parent_metadata.file_type().is_dir()
        || parent_metadata.uid() != expected_owner_uid
        || parent_metadata.gid() != expected_gid
        || parent_metadata.mode() & 0o7777 != directory_mode.unwrap_or(0o710)
    {
        return Err(GateError::invalid(format!(
            "socket directory {} ownership/mode does not match the protected config",
            parent.display()
        )));
    }
    Ok(())
}

pub trait IdGenerator: Send + Sync {
    fn next(&self) -> String;
}

#[derive(Default)]
pub struct RandomIdGenerator;

impl IdGenerator for RandomIdGenerator {
    fn next(&self) -> String {
        crate::lease::reference_id()
    }
}

pub struct SequenceIdGenerator {
    next: std::sync::atomic::AtomicU64,
}

impl Default for SequenceIdGenerator {
    fn default() -> Self {
        Self {
            next: std::sync::atomic::AtomicU64::new(1),
        }
    }
}

impl IdGenerator for SequenceIdGenerator {
    fn next(&self) -> String {
        let value = self.next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        format!("{value:032x}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EndpointGateStatus {
    pub endpoint_ref: Ref,
    pub applicability: PhysicalGateApplicability,
    pub hardware_gate: Option<bool>,
    pub upstream_microphones: Vec<Ref>,
    pub state: Option<GateState>,
    pub publisher_generation: Option<String>,
    pub sequence: Option<u64>,
    pub observed_at_ns: Option<u64>,
    pub subscription: String,
    pub loss_reason: Option<String>,
    pub loss_at_ns: Option<u64>,
}

impl EndpointGateStatus {
    pub fn unknown(
        endpoint_ref: Ref,
        upstream_microphones: Vec<Ref>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            endpoint_ref,
            applicability: PhysicalGateApplicability::Unknown,
            hardware_gate: None,
            upstream_microphones,
            state: None,
            publisher_generation: None,
            sequence: None,
            observed_at_ns: None,
            subscription: "lost".into(),
            loss_reason: Some(reason.into()),
            loss_at_ns: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GateCandidateRecord {
    pub request_id: Option<String>,
    pub group_generation: String,
    pub graph_revision: u64,
    pub catalog_revision: Option<u64>,
    pub result: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GateLossRecord {
    pub reason: String,
    pub at_ns: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GraphKeyEvent {
    pub kind: String,
    pub instance: String,
    pub action: String,
    pub at_ns: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpstreamComparison {
    pub endpoint_ref: Ref,
    pub local_microphones: Vec<Ref>,
    pub catalog_microphones: Vec<Ref>,
    pub matched: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct GateDiagnostics {
    pub candidates: Vec<GateCandidateRecord>,
    pub key_events: Vec<GraphKeyEvent>,
    pub losses: Vec<GateLossRecord>,
    pub upstream_comparisons: Vec<UpstreamComparison>,
    pub binding_generations: BTreeMap<String, String>,
    pub registrar_generation: Option<String>,
    pub last_snapshot_revision: Option<u64>,
    pub statuses: BTreeMap<String, EndpointGateStatus>,
}

#[derive(Debug, Clone)]
pub struct GateSubscriptionState {
    pub target: GateTarget,
    pub handle: Option<u64>,
    pub sequence: u64,
    pub last_observed_at_ns: Option<u64>,
    pub state: Option<GateState>,
    pub evidence_observed_at_ns: Option<u64>,
    pub publisher_generation: Option<String>,
    pub watch_sent_at_ns: u64,
    pub watch_publisher_generation: Option<String>,
    pub loss_reason: Option<String>,
    pub loss_at_ns: Option<u64>,
}

impl GateSubscriptionState {
    fn new(target: GateTarget, now_ns: u64) -> Self {
        Self {
            target,
            handle: None,
            sequence: 0,
            last_observed_at_ns: None,
            state: None,
            evidence_observed_at_ns: None,
            publisher_generation: None,
            watch_sent_at_ns: now_ns,
            watch_publisher_generation: None,
            loss_reason: Some("not_connected".into()),
            loss_at_ns: None,
        }
    }

    pub fn mark_loss(&mut self, reason: impl Into<String>, now_ns: u64) {
        self.state = None;
        self.evidence_observed_at_ns = None;
        self.loss_reason = Some(reason.into());
        self.loss_at_ns = Some(now_ns);
    }

    pub fn accept_packet(
        &mut self,
        packet: &StatePacket,
        now_ns: u64,
        active_publisher_generation: Option<&str>,
        max_age_ns: u64,
    ) -> Result<(), String> {
        if packet.card != self.target.card
            || packet.endpoint != self.target.endpoint
            || packet.source != self.target.source
        {
            self.mark_loss("target_mismatch", now_ns);
            return Err("target_mismatch".into());
        }
        let Some(active_generation) = active_publisher_generation else {
            self.mark_loss("publisher_unavailable", now_ns);
            return Err("publisher_unavailable".into());
        };
        if packet.publisher_generation != active_generation {
            self.mark_loss("publisher_generation_mismatch", now_ns);
            return Err("publisher_generation_mismatch".into());
        }
        let expected_sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| "sequence_overflow".to_string())?;
        if packet.sequence != expected_sequence {
            self.mark_loss("sequence_mismatch", now_ns);
            return Err("sequence_mismatch".into());
        }
        if packet.observed_at_ns < self.watch_sent_at_ns
            || packet.observed_at_ns > now_ns
            || self
                .last_observed_at_ns
                .map(|last| packet.observed_at_ns < last)
                .unwrap_or(false)
        {
            self.mark_loss("invalid_observed_at_ns", now_ns);
            return Err("invalid_observed_at_ns".into());
        }
        if now_ns.saturating_sub(packet.observed_at_ns) >= max_age_ns {
            self.mark_loss("evidence_expired", now_ns);
            return Err("evidence_expired".into());
        }
        self.sequence = packet.sequence;
        self.last_observed_at_ns = Some(packet.observed_at_ns);
        self.publisher_generation = Some(packet.publisher_generation.clone());
        match packet.state {
            GateState::Unknown => {
                self.state = Some(GateState::Unknown);
                self.evidence_observed_at_ns = None;
                self.loss_reason = Some("state_unknown".into());
                self.loss_at_ns = Some(now_ns);
                Ok(())
            }
            GateState::Open | GateState::Blocked => {
                self.state = Some(packet.state);
                self.evidence_observed_at_ns = Some(packet.observed_at_ns);
                self.loss_reason = None;
                self.loss_at_ns = None;
                Ok(())
            }
        }
    }

    pub fn expire(
        &mut self,
        now_ns: u64,
        active_publisher_generation: Option<&str>,
        max_age_ns: u64,
    ) {
        let Some(state) = self.state else {
            if self.loss_reason.is_none() {
                self.mark_loss("no_evidence", now_ns);
            }
            return;
        };
        if !matches!(state, GateState::Open | GateState::Blocked) {
            self.evidence_observed_at_ns = None;
            return;
        }
        let Some(active_generation) = active_publisher_generation else {
            self.mark_loss("publisher_unavailable", now_ns);
            return;
        };
        if self.publisher_generation.as_deref() != Some(active_generation) {
            self.mark_loss("publisher_generation_changed", now_ns);
            return;
        }
        match self.evidence_observed_at_ns {
            Some(observed) if now_ns >= observed && now_ns - observed < max_age_ns => {}
            Some(_) => self.mark_loss("evidence_expired", now_ns),
            None => self.mark_loss("no_evidence", now_ns),
        }
    }

    pub fn valid_state(
        &mut self,
        now_ns: u64,
        active_publisher_generation: Option<&str>,
        max_age_ns: u64,
    ) -> Option<GateState> {
        self.expire(now_ns, active_publisher_generation, max_age_ns);
        if self.evidence_observed_at_ns.is_none() || self.loss_reason.is_some() {
            return None;
        }
        match self.state {
            Some(GateState::Open) => Some(GateState::Open),
            Some(GateState::Blocked) => Some(GateState::Blocked),
            _ => None,
        }
    }
}

#[derive(Clone)]
pub struct GraphKeyAllocator {
    group_generation: Option<String>,
    active: BTreeMap<(String, String), GraphKey>,
    retired_instances: BTreeSet<String>,
    ids: std::sync::Arc<dyn IdGenerator>,
}

impl GraphKeyAllocator {
    pub fn new(ids: std::sync::Arc<dyn IdGenerator>) -> Self {
        Self {
            group_generation: None,
            active: BTreeMap::new(),
            retired_instances: BTreeSet::new(),
            ids,
        }
    }

    pub fn sync_group(&mut self, group_generation: &str) {
        if self.group_generation.as_deref() != Some(group_generation) {
            for key in self.active.values() {
                self.retired_instances.insert(key.instance.clone());
            }
            self.active.clear();
            self.group_generation = Some(group_generation.to_string());
        }
    }

    pub fn key_for(
        &mut self,
        kind: &str,
        raw_ref: &Ref,
        serial: Option<u64>,
        group_generation: &str,
    ) -> GraphKey {
        self.sync_group(group_generation);
        let identity = match serial {
            Some(serial) => format!("serial:{serial}"),
            None => format!("ref:{}:{}", raw_ref.kind, raw_ref.id),
        };
        let slot = (kind.to_string(), identity);
        if let Some(key) = self.active.get(&slot) {
            return key.clone();
        }
        let instance = loop {
            let candidate = self.ids.next();
            if is_hex32(&candidate) && !self.retired_instances.contains(&candidate) {
                break candidate;
            }
        };
        let key = GraphKey {
            group_generation: group_generation.to_string(),
            instance: instance.clone(),
        };
        self.active.insert(slot, key.clone());
        key
    }

    fn fresh_key_for(
        &mut self,
        kind: &str,
        raw_ref: &Ref,
        group_generation: &str,
    ) -> (GraphKey, Option<String>) {
        self.sync_group(group_generation);
        let slot = (
            kind.to_string(),
            format!("ref:{}:{}", raw_ref.kind, raw_ref.id),
        );
        let retired = self.active.remove(&slot).map(|old| {
            self.retired_instances.insert(old.instance.clone());
            old.instance
        });
        let instance = loop {
            let candidate = self.ids.next();
            if is_hex32(&candidate) && !self.retired_instances.contains(&candidate) {
                break candidate;
            }
        };
        let key = GraphKey {
            group_generation: group_generation.to_string(),
            instance: instance.clone(),
        };
        self.active.insert(slot, key.clone());
        (key, retired)
    }

    pub fn retire_absent(&mut self, present: &BTreeSet<(String, String)>) -> Vec<String> {
        let mut retired = Vec::new();
        let keys: Vec<(String, String)> = self.active.keys().cloned().collect();
        for slot in keys {
            if !present.contains(&slot) {
                if let Some(key) = self.active.remove(&slot) {
                    self.retired_instances.insert(key.instance.clone());
                    retired.push(key.instance);
                }
            }
        }
        retired
    }
}

#[derive(Debug, Clone)]
pub struct LocalCard {
    pub raw_ref: Ref,
    pub raw_serial: u64,
    pub graph_key: GraphKey,
    pub grant: String,
    pub device_instance: String,
    pub binding_generation: String,
}

#[derive(Debug, Clone)]
pub struct LocalHardwareEndpoint {
    pub raw_ref: Ref,
    pub raw_node_id: Option<u64>,
    pub raw_serial: u64,
    pub graph_key: GraphKey,
    pub graph_card: GraphKey,
    pub raw_card_ref: Ref,
    pub actual_input: String,
    pub capability: DeviceCapability,
    pub source: Option<String>,
    pub binding_generation: String,
    pub card_grant: String,
    pub card_device_instance: String,
    pub card_binding_generation: String,
}

#[derive(Debug, Clone)]
pub struct SoftwareRefState {
    pub reference: Ref,
    pub relation_fingerprint: String,
}

#[derive(Debug, Clone)]
pub struct LocalSoftwareEndpoint {
    pub raw_ref: Ref,
    pub raw_node_id: Option<u64>,
    pub graph_key: GraphKey,
    pub endpoint_ref: Ref,
    pub upstream_inputs: Vec<CandidateUpstreamInput>,
    pub upstream_graph_keys: Vec<GraphKey>,
    pub relation_fingerprint: String,
    pub complete: bool,
    pub loss_reason: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct LocalPlan {
    pub cards: Vec<LocalCard>,
    pub hardware: Vec<LocalHardwareEndpoint>,
    pub software: Vec<LocalSoftwareEndpoint>,
    pub invalid_cards: Vec<Ref>,
    pub invalid_hardware: Vec<Ref>,
    pub incomplete_software: Vec<Ref>,
    pub binding_loss: Option<String>,
    pub object_fingerprints: BTreeMap<GraphKey, String>,
    pub object_refs: BTreeMap<GraphKey, Ref>,
    pub software_observations: BTreeMap<(String, String), SoftwareRefState>,
    pub retired_instances: Vec<String>,
}

fn raw_identity(kind: &str, reference: &Ref, serial: Option<u64>) -> (String, String) {
    (
        kind.to_string(),
        match serial {
            Some(serial) => format!("serial:{serial}"),
            None => format!("ref:{}:{}", reference.kind, reference.id),
        },
    )
}

pub fn raw_graph_fingerprint(raw: &GraphSnapshot) -> String {
    let mut cards: Vec<Json> = raw
        .cards
        .iter()
        .map(|card| {
            serde_json::json!({
                "reference": ref_to_json(&card.reference),
                "name": card.name,
                "active_profile": card.active_profile.as_ref().map(ref_to_json),
                "hardware_generation": card.hardware_generation,
                "raw_serial": card.raw_serial,
            })
        })
        .collect();
    cards.sort_by_key(|value| value.to_string());
    let mut capture: Vec<Json> = raw
        .capture_endpoints
        .iter()
        .map(|endpoint| {
            serde_json::json!({
                "reference": ref_to_json(&endpoint.reference),
                "name": endpoint.name,
                "card": endpoint.card.as_ref().map(ref_to_json),
                "profile": endpoint.profile.as_ref().map(ref_to_json),
                "raw_serial": endpoint.raw_serial,
                "raw_node_id": endpoint.raw_node_id,
                "is_available": endpoint.is_available,
            })
        })
        .collect();
    capture.sort_by_key(|value| value.to_string());
    let mut nodes: Vec<Json> = raw
        .raw_nodes
        .iter()
        .map(|node| {
            serde_json::json!({
                "node_id": node.node_id,
                "media_class": node.media_class,
                "device_id": node.device_id,
                "serial": node.serial,
                "input_ports": node.input_ports,
                "output_ports": node.output_ports,
                "self_generated": node.self_generated,
            })
        })
        .collect();
    nodes.sort_by_key(|value| value.to_string());
    let mut links: Vec<Json> = raw
        .raw_links
        .iter()
        .map(|link| {
            serde_json::json!({
                "output_node_id": link.output_node_id,
                "output_port_id": link.output_port_id,
                "input_node_id": link.input_node_id,
                "input_port_id": link.input_port_id,
            })
        })
        .collect();
    links.sort_by_key(|value| value.to_string());
    let mut profiles: Vec<Json> = raw
        .profiles
        .iter()
        .map(|profile| {
            serde_json::json!({
                "reference": ref_to_json(&profile.reference),
                "card": ref_to_json(&profile.card),
                "name": profile.name,
            })
        })
        .collect();
    profiles.sort_by_key(|value| value.to_string());
    let mut ports: Vec<Json> = raw
        .ports
        .iter()
        .map(|port| serde_json::to_value(port).unwrap_or(Json::Null))
        .collect();
    ports.sort_by_key(|value| value.to_string());
    let mut playback: Vec<Json> = raw
        .playback_endpoints
        .iter()
        .map(|endpoint| serde_json::to_value(endpoint).unwrap_or(Json::Null))
        .collect();
    playback.sort_by_key(|value| value.to_string());
    let mut monitor: Vec<Json> = raw
        .monitor_endpoints
        .iter()
        .map(|endpoint| serde_json::to_value(endpoint).unwrap_or(Json::Null))
        .collect();
    monitor.sort_by_key(|value| value.to_string());
    let mut controls: Vec<Json> = raw
        .hardware_controls
        .iter()
        .map(|control| serde_json::to_value(control).unwrap_or(Json::Null))
        .collect();
    controls.sort_by_key(|value| value.to_string());
    serde_json::json!({
        "cards": cards,
        "profiles": profiles,
        "ports": ports,
        "playback_endpoints": playback,
        "capture_endpoints": capture,
        "monitor_endpoints": monitor,
        "hardware_controls": controls,
        "raw_nodes": nodes,
        "raw_links": links,
        "raw_enumeration_complete": raw.raw_enumeration_complete,
    })
    .to_string()
}

pub fn records_fingerprint(device: &DeviceGrantsRecord, bindings: &GraphBindingsRecord) -> String {
    let grants: Vec<Json> = device
        .grants
        .iter()
        .map(|grant| {
            let inputs: Vec<Json> = grant
                .inputs
                .iter()
                .map(|input| {
                    serde_json::json!({
                        "actual_input": input.actual_input,
                        "capability": input.capability.as_str(),
                        "source": input.source,
                    })
                })
                .collect();
            serde_json::json!({
                "grant": grant.grant,
                "device_instance": grant.device_instance,
                "inputs": inputs,
            })
        })
        .collect();
    let cards: Vec<Json> = bindings
        .cards
        .iter()
        .map(|card| {
            serde_json::json!({
                "serial": card.serial,
                "grant": card.grant,
                "device_instance": card.device_instance,
                "binding_generation": card.binding_generation,
            })
        })
        .collect();
    let inputs: Vec<Json> = bindings
        .inputs
        .iter()
        .map(|input| {
            serde_json::json!({
                "serial": input.serial,
                "card_serial": input.card_serial,
                "actual_input": input.actual_input,
                "binding_generation": input.binding_generation,
            })
        })
        .collect();
    serde_json::json!({
        "device_grants": grants,
        "graph_bindings": {
            "group_generation": bindings.group_generation,
            "registrar_generation": bindings.registrar_generation,
            "cards": cards,
            "inputs": inputs,
        }
    })
    .to_string()
}

#[allow(clippy::too_many_arguments)]
fn trace_software_upstream<'a>(
    node_id: u64,
    nodes: &BTreeMap<u64, crate::adapters::RawGraphNode>,
    incoming: &BTreeMap<u64, Vec<(u64, u64)>>,
    hardware_by_node: &BTreeMap<u64, &'a LocalHardwareEndpoint>,
    all_hardware_nodes: &BTreeSet<u64>,
    visited: &mut BTreeSet<u64>,
    terminals: &mut Vec<&'a LocalHardwareEndpoint>,
    trace_tokens: &mut Vec<String>,
) -> Result<(), String> {
    if let Some(hardware) = hardware_by_node.get(&node_id) {
        trace_tokens.push(format!(
            "hardware:{}:{}:{}:{}:{}:{}:{}:{}:{}",
            hardware.graph_key.instance,
            hardware.graph_card.instance,
            hardware.card_grant,
            hardware.card_device_instance,
            hardware.card_binding_generation,
            hardware.binding_generation,
            hardware.actual_input,
            hardware.capability.as_str(),
            hardware.source.as_deref().unwrap_or("null")
        ));
        terminals.push(*hardware);
        return Ok(());
    }
    if all_hardware_nodes.contains(&node_id) {
        return Err("unmapped_hardware_endpoint".into());
    }
    if !visited.insert(node_id) {
        return Err("cycle".into());
    }
    let Some(node) = nodes.get(&node_id) else {
        return Err("unmapped_node".into());
    };
    trace_tokens.push(format!(
        "node:{}:{}:{}",
        node.node_id,
        node.serial
            .map(|serial| serial.to_string())
            .unwrap_or_else(|| "none".into()),
        node.media_class
    ));
    let links = incoming.get(&node_id).cloned().unwrap_or_default();
    if node.input_ports == 0 && !links.is_empty() {
        return Err("inconsistent_input_links".into());
    }
    if node.input_ports == 0 {
        if node.self_generated && node.device_id.is_none() {
            visited.remove(&node_id);
            return Ok(());
        }
        return Err("unproven_terminal".into());
    }
    if node.device_id.is_some()
        && matches!(
            node.media_class.as_str(),
            "Audio/Source" | "Audio/Source/Virtual" | "Audio/Input"
        )
    {
        return Err("unmapped_hardware_input".into());
    }
    if links.is_empty() {
        return Err("unlinked_input".into());
    }
    let linked_ports: BTreeSet<u64> = links.iter().map(|(_, port)| *port).collect();
    if linked_ports.len() < node.input_ports as usize {
        return Err("partial_input_links".into());
    }
    for (output_node, _) in links {
        trace_tokens.push(format!("link:{}:{}", output_node, node_id));
        trace_software_upstream(
            output_node,
            nodes,
            incoming,
            hardware_by_node,
            all_hardware_nodes,
            visited,
            terminals,
            trace_tokens,
        )?;
    }
    visited.remove(&node_id);
    Ok(())
}

type CaptureKeys = (
    BTreeMap<Ref, GraphKey>,
    BTreeMap<Ref, GraphKey>,
    BTreeSet<(String, String)>,
    Vec<String>,
);

fn capture_keys_for(
    allocator: &mut GraphKeyAllocator,
    raw: &GraphSnapshot,
    group_generation: &str,
) -> CaptureKeys {
    let mut card_keys = BTreeMap::new();
    let mut capture_keys = BTreeMap::new();
    let mut present = BTreeSet::new();
    let mut retired_instances = Vec::new();
    for card in &raw.cards {
        let slot = raw_identity("card", &card.reference, card.raw_serial);
        present.insert(slot);
        let key = allocator.key_for("card", &card.reference, card.raw_serial, group_generation);
        card_keys.insert(card.reference.clone(), key);
    }
    for endpoint in &raw.capture_endpoints {
        let kind = if endpoint.card.is_some() {
            "hardware_endpoint"
        } else {
            "software_endpoint"
        };
        let slot = raw_identity(kind, &endpoint.reference, endpoint.raw_serial);
        present.insert(slot);
        let key = if kind == "software_endpoint" && endpoint.raw_serial.is_none() {
            let (key, retired) =
                allocator.fresh_key_for(kind, &endpoint.reference, group_generation);
            if let Some(instance) = retired {
                retired_instances.push(instance);
            }
            key
        } else {
            allocator.key_for(
                kind,
                &endpoint.reference,
                endpoint.raw_serial,
                group_generation,
            )
        };
        capture_keys.insert(endpoint.reference.clone(), key);
    }
    (card_keys, capture_keys, present, retired_instances)
}

pub fn build_local_plan(
    raw: &GraphSnapshot,
    device: &DeviceGrantsRecord,
    bindings: &GraphBindingsRecord,
    group_generation: &str,
    allocator: &mut GraphKeyAllocator,
    software_refs: &mut BTreeMap<GraphKey, SoftwareRefState>,
    ids: &dyn IdGenerator,
) -> LocalPlan {
    allocator.sync_group(group_generation);
    let (card_keys, capture_keys, present, mut retired_instances) =
        capture_keys_for(allocator, raw, group_generation);
    retired_instances.extend(allocator.retire_absent(&present));

    let mut plan = LocalPlan {
        retired_instances,
        ..LocalPlan::default()
    };
    let mut local_cards_by_raw: BTreeMap<Ref, LocalCard> = BTreeMap::new();
    for card in &raw.cards {
        let Some(graph_key) = card_keys.get(&card.reference).cloned() else {
            continue;
        };
        let Some(raw_serial) = card.raw_serial else {
            plan.invalid_cards.push(card.reference.clone());
            continue;
        };
        let Some(binding) = bindings.card_by_serial(raw_serial) else {
            plan.invalid_cards.push(card.reference.clone());
            continue;
        };
        let Some(device_grant) = device.grant(&binding.grant) else {
            plan.invalid_cards.push(card.reference.clone());
            continue;
        };
        if device_grant.device_instance != binding.device_instance {
            plan.invalid_cards.push(card.reference.clone());
            continue;
        }
        let local = LocalCard {
            raw_ref: card.reference.clone(),
            raw_serial,
            graph_key: graph_key.clone(),
            grant: binding.grant.clone(),
            device_instance: binding.device_instance.clone(),
            binding_generation: binding.binding_generation.clone(),
        };
        plan.object_fingerprints.insert(
            graph_key,
            format!(
                "card:{}:{}:{}",
                local.grant, local.device_instance, local.binding_generation
            ),
        );
        local_cards_by_raw.insert(card.reference.clone(), local.clone());
        plan.cards.push(local);
    }

    let mut hardware_by_node: BTreeMap<u64, &LocalHardwareEndpoint> = BTreeMap::new();
    let mut all_hardware_nodes = BTreeSet::new();
    let mut hardware_candidates: Vec<LocalHardwareEndpoint> = Vec::new();
    for endpoint in &raw.capture_endpoints {
        if endpoint.card.is_none() {
            continue;
        }
        if let Some(node_id) = endpoint.raw_node_id {
            all_hardware_nodes.insert(node_id);
        }
        let Some(graph_key) = capture_keys.get(&endpoint.reference).cloned() else {
            continue;
        };
        let Some(raw_card_ref) = endpoint.card.clone() else {
            continue;
        };
        let Some(parent_card) = local_cards_by_raw.get(&raw_card_ref) else {
            plan.invalid_hardware.push(endpoint.reference.clone());
            continue;
        };
        let Some(raw_serial) = endpoint.raw_serial else {
            plan.invalid_hardware.push(endpoint.reference.clone());
            continue;
        };
        let Some(binding) = bindings.input_by_serial(raw_serial) else {
            plan.invalid_hardware.push(endpoint.reference.clone());
            continue;
        };
        if binding.card_serial != parent_card.raw_serial {
            plan.invalid_hardware.push(endpoint.reference.clone());
            continue;
        }
        let Some(card_binding) = bindings.card_by_serial(parent_card.raw_serial) else {
            plan.invalid_hardware.push(endpoint.reference.clone());
            continue;
        };
        if card_binding.grant != parent_card.grant
            || card_binding.device_instance != parent_card.device_instance
        {
            plan.invalid_hardware.push(endpoint.reference.clone());
            continue;
        }
        let Some(device_grant) = device.grant(&parent_card.grant) else {
            plan.invalid_hardware.push(endpoint.reference.clone());
            continue;
        };
        let Some(input) = device_grant.input(&binding.actual_input) else {
            plan.invalid_hardware.push(endpoint.reference.clone());
            continue;
        };
        if input.source.is_some() != (input.capability == DeviceCapability::Microphone) {
            plan.invalid_hardware.push(endpoint.reference.clone());
            continue;
        }
        let local = LocalHardwareEndpoint {
            raw_ref: endpoint.reference.clone(),
            raw_node_id: endpoint.raw_node_id,
            raw_serial,
            graph_key: graph_key.clone(),
            graph_card: parent_card.graph_key.clone(),
            raw_card_ref,
            actual_input: input.actual_input.clone(),
            capability: input.capability,
            source: input.source.clone(),
            binding_generation: binding.binding_generation.clone(),
            card_grant: parent_card.grant.clone(),
            card_device_instance: parent_card.device_instance.clone(),
            card_binding_generation: parent_card.binding_generation.clone(),
        };
        plan.object_fingerprints.insert(
            graph_key,
            format!(
                "hw:{}:{}:{}:{}:{}:{}:{}:{}",
                local.card_grant,
                local.card_device_instance,
                local.card_binding_generation,
                local.binding_generation,
                local.actual_input,
                local.capability.as_str(),
                local.source.as_deref().unwrap_or("null"),
                local
                    .raw_node_id
                    .map(|id| id.to_string())
                    .unwrap_or_else(|| "none".into()),
            ),
        );
        hardware_candidates.push(local);
    }
    for endpoint in &hardware_candidates {
        if let Some(node_id) = endpoint.raw_node_id {
            hardware_by_node.insert(node_id, endpoint);
        }
    }

    let nodes: BTreeMap<u64, crate::adapters::RawGraphNode> = raw
        .raw_nodes
        .iter()
        .map(|node| (node.node_id, node.clone()))
        .collect();
    let mut incoming: BTreeMap<u64, Vec<(u64, u64)>> = BTreeMap::new();
    for link in &raw.raw_links {
        incoming
            .entry(link.input_node_id)
            .or_default()
            .push((link.output_node_id, link.input_port_id));
    }
    let mut active_software_keys = BTreeSet::new();
    for endpoint in &raw.capture_endpoints {
        if endpoint.card.is_some() {
            continue;
        }
        let Some(graph_key) = capture_keys.get(&endpoint.reference).cloned() else {
            continue;
        };
        active_software_keys.insert(graph_key.clone());
        let mut terminals = Vec::new();
        let mut visited = BTreeSet::new();
        let mut trace_tokens = Vec::new();
        let trace_result = if !raw.raw_enumeration_complete {
            Err("incomplete_graph_enumeration".into())
        } else {
            match endpoint.raw_node_id {
                Some(node_id) => trace_software_upstream(
                    node_id,
                    &nodes,
                    &incoming,
                    &hardware_by_node,
                    &all_hardware_nodes,
                    &mut visited,
                    &mut terminals,
                    &mut trace_tokens,
                ),
                None => Err("missing_node_id".into()),
            }
        };
        let mut loss_reason = trace_result.err();
        let mut upstream_inputs = Vec::new();
        let mut upstream_graph_keys = Vec::new();
        if loss_reason.is_none() {
            let mut by_actual_input: BTreeMap<String, (Option<String>, GraphKey)> = BTreeMap::new();
            for hardware in terminals {
                match by_actual_input.get(&hardware.actual_input) {
                    Some((source, _)) if *source != hardware.source => {
                        loss_reason = Some("conflicting_upstream_input".into());
                        break;
                    }
                    Some(_) => {}
                    None => {
                        by_actual_input.insert(
                            hardware.actual_input.clone(),
                            (hardware.source.clone(), hardware.graph_key.clone()),
                        );
                    }
                }
            }
            if loss_reason.is_none() {
                for (actual_input, (source, graph_key)) in by_actual_input {
                    upstream_inputs.push(CandidateUpstreamInput {
                        actual_input,
                        source,
                    });
                    upstream_graph_keys.push(graph_key);
                }
            }
        }
        let relation_fingerprint = if let Some(reason) = &loss_reason {
            format!(
                "incomplete:{reason}:{}",
                trace_tokens
                    .iter()
                    .filter(|token| token.starts_with("hardware:"))
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(",")
            )
        } else {
            let mut parts = trace_tokens;
            parts.sort();
            format!(
                "complete:{}:{}",
                parts.join(","),
                upstream_inputs
                    .iter()
                    .map(|input| format!(
                        "{}:{}",
                        input.actual_input,
                        input.source.as_deref().unwrap_or("null")
                    ))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        };
        let endpoint_ref = match software_refs.get(&graph_key) {
            Some(existing) if existing.relation_fingerprint == relation_fingerprint => {
                existing.reference.clone()
            }
            Some(existing) => {
                let generation = ids.next();
                Ref::new("capture_endpoint", &existing.reference.id, &generation)
            }
            None => Ref::new("capture_endpoint", &ids.next(), &ids.next()),
        };
        software_refs.insert(
            graph_key.clone(),
            SoftwareRefState {
                reference: endpoint_ref.clone(),
                relation_fingerprint: relation_fingerprint.clone(),
            },
        );
        plan.object_fingerprints
            .insert(graph_key.clone(), format!("sw:{relation_fingerprint}"));
        plan.object_refs
            .insert(graph_key.clone(), endpoint_ref.clone());
        plan.software.push(LocalSoftwareEndpoint {
            raw_ref: endpoint.reference.clone(),
            raw_node_id: endpoint.raw_node_id,
            graph_key,
            endpoint_ref,
            upstream_inputs,
            upstream_graph_keys,
            relation_fingerprint,
            complete: loss_reason.is_none(),
            loss_reason,
        });
    }
    software_refs.retain(|key, _| active_software_keys.contains(key));
    plan.hardware = hardware_candidates;
    plan
}

fn plan_failure(plan: &LocalPlan) -> Option<String> {
    if let Some(loss) = &plan.binding_loss {
        return Some(loss.clone());
    }
    if let Some(reference) = plan.invalid_cards.first() {
        return Some(format!("unproven_card_binding:{}", reference.id));
    }
    if let Some(reference) = plan.invalid_hardware.first() {
        return Some(format!("unproven_hardware_binding:{}", reference.id));
    }
    if let Some(reference) = plan.incomplete_software.first() {
        return Some(format!("incomplete_software_upstream:{}", reference.id));
    }
    for endpoint in &plan.software {
        if !endpoint.complete {
            return Some(format!(
                "incomplete_software_upstream:{}:{}",
                endpoint.raw_ref.id,
                endpoint.loss_reason.as_deref().unwrap_or("incomplete")
            ));
        }
    }
    None
}

fn candidate_from_plan(plan: &LocalPlan, group_generation: &str, graph_revision: u64) -> Candidate {
    Candidate {
        group_generation: group_generation.to_string(),
        graph_revision,
        cards: plan
            .cards
            .iter()
            .map(|card| CandidateCard {
                graph_card: card.graph_key.clone(),
                grant: card.grant.clone(),
            })
            .collect(),
        hardware_endpoints: plan
            .hardware
            .iter()
            .map(|endpoint| CandidateHardwareEndpoint {
                graph_endpoint: endpoint.graph_key.clone(),
                graph_card: endpoint.graph_card.clone(),
                actual_input: endpoint.actual_input.clone(),
            })
            .collect(),
        software_endpoints: plan
            .software
            .iter()
            .map(|endpoint| CandidateSoftwareEndpoint {
                graph_endpoint: endpoint.graph_key.clone(),
                endpoint_ref: endpoint.endpoint_ref.clone(),
                upstream_inputs: endpoint.upstream_inputs.clone(),
            })
            .collect(),
    }
}

fn candidate_content_fingerprint(candidate: &Candidate) -> String {
    let mut value = serde_json::to_value(candidate).unwrap_or(Json::Null);
    if let Some(object) = value.as_object_mut() {
        object.remove("graph_revision");
    }
    serde_json::to_string(&value).unwrap_or_default()
}

fn catalog_card_by_graph_key(snapshot: &CatalogSnapshot) -> BTreeMap<GraphKey, &CatalogCard> {
    snapshot
        .cards
        .iter()
        .map(|card| (card.graph_card.clone(), card))
        .collect()
}

fn verify_snapshot_against_plan(
    plan: &LocalPlan,
    snapshot: &CatalogSnapshot,
    group_generation: &str,
    graph_revision: u64,
) -> Result<(), GateError> {
    if snapshot.group_generation != group_generation {
        return Err(GateError::unavailable(
            "catalog snapshot group_generation does not match the verified group",
        ));
    }
    if snapshot.graph_revision != graph_revision {
        return Err(GateError::unavailable(
            "catalog snapshot graph_revision does not match the submitted candidate",
        ));
    }
    let catalog_cards = catalog_card_by_graph_key(snapshot);
    if catalog_cards.len() != plan.cards.len() {
        return Err(GateError::unavailable(
            "catalog card table does not match the locally proven card set",
        ));
    }
    for local in &plan.cards {
        let Some(catalog) = catalog_cards.get(&local.graph_key) else {
            return Err(GateError::unavailable(
                "catalog card table omits a locally proven card graph key",
            ));
        };
        if catalog.grant != local.grant {
            return Err(GateError::unavailable(
                "catalog card grant does not match the locally proven grant",
            ));
        }
    }
    let mut catalog_hardware: BTreeMap<GraphKey, &CatalogEndpoint> = BTreeMap::new();
    let mut catalog_software: BTreeMap<GraphKey, &CatalogEndpoint> = BTreeMap::new();
    for endpoint in &snapshot.endpoints {
        match endpoint.kind {
            CatalogEndpointKind::HardwareMicrophone
            | CatalogEndpointKind::HardwareNonMicrophone => {
                catalog_hardware.insert(endpoint.graph_endpoint.clone(), endpoint);
            }
            CatalogEndpointKind::Software => {
                catalog_software.insert(endpoint.graph_endpoint.clone(), endpoint);
            }
        }
    }
    if catalog_hardware.len() != plan.hardware.len()
        || catalog_software.len() != plan.software.len()
    {
        return Err(GateError::unavailable(
            "catalog endpoint table does not match the locally proven endpoint set",
        ));
    }
    for local in &plan.hardware {
        let Some(catalog) = catalog_hardware.get(&local.graph_key) else {
            return Err(GateError::unavailable(
                "catalog endpoint table omits a locally proven hardware endpoint",
            ));
        };
        let expected_kind = match local.capability {
            DeviceCapability::Microphone => CatalogEndpointKind::HardwareMicrophone,
            DeviceCapability::NonMicrophoneCapture => CatalogEndpointKind::HardwareNonMicrophone,
        };
        if catalog.kind != expected_kind {
            return Err(GateError::unavailable(
                "catalog hardware endpoint kind does not match the device capability",
            ));
        }
        let Some(card) = catalog_cards.get(&local.graph_card) else {
            return Err(GateError::unavailable(
                "catalog hardware endpoint names an unknown card graph key",
            ));
        };
        if catalog.card_ref.as_ref() != Some(&card.card_ref)
            || catalog.graph_card.as_ref() != Some(&local.graph_card)
        {
            return Err(GateError::unavailable(
                "catalog hardware endpoint card mapping does not match the local parent card",
            ));
        }
        if catalog.source != local.source {
            return Err(GateError::unavailable(
                "catalog hardware endpoint source does not match the proven device source",
            ));
        }
        if !catalog.upstream_microphones.is_empty() {
            return Err(GateError::unavailable(
                "catalog hardware endpoint must not list upstream microphones",
            ));
        }
    }
    for local in &plan.software {
        let Some(catalog) = catalog_software.get(&local.graph_key) else {
            return Err(GateError::unavailable(
                "catalog endpoint table omits a locally proven software endpoint",
            ));
        };
        if catalog.kind != CatalogEndpointKind::Software {
            return Err(GateError::unavailable(
                "catalog software endpoint has the wrong kind",
            ));
        }
        if catalog.endpoint_ref != local.endpoint_ref {
            return Err(GateError::unavailable(
                "catalog software endpoint_ref does not match the locally assigned Ref",
            ));
        }
        if catalog.card_ref.is_some() || catalog.graph_card.is_some() || catalog.source.is_some() {
            return Err(GateError::unavailable(
                "catalog software endpoint must have null card, graph card and source",
            ));
        }
        if !local.complete {
            return Err(GateError::unavailable(
                "catalog contains a software endpoint whose local upstream trace is incomplete",
            ));
        }
        let mut expected = BTreeSet::new();
        for graph_key in &local.upstream_graph_keys {
            let Some(hardware) = catalog_hardware.get(graph_key) else {
                return Err(GateError::unavailable(
                    "local software upstream does not resolve to a hardware catalog endpoint",
                ));
            };
            if hardware.kind == CatalogEndpointKind::HardwareMicrophone {
                expected.insert(hardware.endpoint_ref.clone());
            }
        }
        let declared: BTreeSet<Ref> = catalog.upstream_microphones.iter().cloned().collect();
        if declared.len() != catalog.upstream_microphones.len() || declared != expected {
            return Err(GateError::unavailable(
                "catalog upstream_microphones does not equal the locally computed trace",
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct AdmittedGate {
    pub group_generation: String,
    pub graph_revision: u64,
    pub catalog_revision: u64,
    pub snapshot: CatalogSnapshot,
    pub card_refs: BTreeMap<String, Ref>,
    pub capture_refs: BTreeMap<String, Ref>,
    pub card_public_to_raw: BTreeMap<String, Ref>,
    pub capture_public_to_raw: BTreeMap<String, Ref>,
    pub applicability: BTreeMap<String, PhysicalGateApplicability>,
    pub upstream_microphones: BTreeMap<String, Vec<Ref>>,
    pub hardware_targets: BTreeMap<String, GateTarget>,
    pub statuses: BTreeMap<String, EndpointGateStatus>,
    pub candidate: Candidate,
    pub raw_graph_fingerprint: String,
    pub records_fingerprint: String,
    pub registrar_generation: String,
    pub registrar_main_pid: Option<u32>,
    pub authority_generation: String,
    pub authority_main_pid: Option<u32>,
    pub plan: LocalPlan,
    pub verified_raw: GraphSnapshot,
}

fn lineage_node_token(node: &crate::adapters::RawGraphNode) -> String {
    format!(
        "node:{}:{}:{}:{}:{}:{}:{}",
        node.node_id,
        node.serial
            .map(|v| v.to_string())
            .unwrap_or_else(|| "none".into()),
        node.media_class,
        node.device_id
            .map(|v| v.to_string())
            .unwrap_or_else(|| "none".into()),
        node.input_ports,
        node.output_ports,
        node.self_generated
    )
}

fn trace_capture_lineage(
    node_id: u64,
    nodes: &BTreeMap<u64, crate::adapters::RawGraphNode>,
    incoming: &BTreeMap<u64, Vec<(u64, u64)>>,
    hardware_by_node: &BTreeMap<u64, String>,
    all_hardware_nodes: &BTreeSet<u64>,
    visited: &mut BTreeSet<u64>,
    tokens: &mut Vec<String>,
) -> Result<(), String> {
    if let Some(hardware) = hardware_by_node.get(&node_id) {
        if let Some(node) = nodes.get(&node_id) {
            tokens.push(lineage_node_token(node));
        }
        tokens.push(hardware.clone());
        return Ok(());
    }
    if all_hardware_nodes.contains(&node_id) {
        return Err("unmapped_hardware_endpoint".into());
    }
    if !visited.insert(node_id) {
        return Err("cycle".into());
    }
    let Some(node) = nodes.get(&node_id) else {
        return Err("unmapped_node".into());
    };
    tokens.push(lineage_node_token(node));
    let links = incoming.get(&node_id).cloned().unwrap_or_default();
    if node.input_ports == 0 && !links.is_empty() {
        return Err("inconsistent_input_links".into());
    }
    if node.input_ports == 0 {
        if node.self_generated && node.device_id.is_none() {
            visited.remove(&node_id);
            return Ok(());
        }
        return Err("unproven_terminal".into());
    }
    if links.is_empty() {
        return Err("unlinked_input".into());
    }
    let linked_ports: BTreeSet<u64> = links.iter().map(|(_, port)| *port).collect();
    if linked_ports.len() < node.input_ports as usize {
        return Err("partial_input_links".into());
    }
    for (output_node, _) in links {
        tokens.push(format!("link:{}:{}", output_node, node_id));
        trace_capture_lineage(
            output_node,
            nodes,
            incoming,
            hardware_by_node,
            all_hardware_nodes,
            visited,
            tokens,
        )?;
    }
    visited.remove(&node_id);
    Ok(())
}

fn capture_lineage_fingerprints(
    admitted: &AdmittedGate,
    raw: &GraphSnapshot,
) -> BTreeMap<String, String> {
    let raw_endpoints: BTreeMap<String, &CaptureEndpoint> = raw
        .capture_endpoints
        .iter()
        .map(|endpoint| (endpoint.reference.id.clone(), endpoint))
        .collect();
    let raw_cards: BTreeMap<String, &AudioCard> = raw
        .cards
        .iter()
        .map(|card| (card.reference.id.clone(), card))
        .collect();
    let nodes: BTreeMap<u64, crate::adapters::RawGraphNode> = raw
        .raw_nodes
        .iter()
        .map(|node| (node.node_id, node.clone()))
        .collect();
    let mut incoming: BTreeMap<u64, Vec<(u64, u64)>> = BTreeMap::new();
    for link in &raw.raw_links {
        incoming
            .entry(link.input_node_id)
            .or_default()
            .push((link.output_node_id, link.input_port_id));
    }
    let mut hardware_by_node: BTreeMap<u64, String> = BTreeMap::new();
    let mut all_hardware_nodes = BTreeSet::new();
    for endpoint in &raw.capture_endpoints {
        if endpoint.card.is_none() {
            continue;
        }
        if let Some(node_id) = endpoint.raw_node_id {
            all_hardware_nodes.insert(node_id);
        }
        let Some(node_id) = endpoint.raw_node_id else {
            continue;
        };
        let card_token = endpoint
            .card
            .as_ref()
            .and_then(|card| raw_cards.get(&card.id))
            .map(|card| {
                format!(
                    "card:{}:{}:{}",
                    card.reference.id,
                    card.reference.generation,
                    card.raw_serial.unwrap_or(0)
                )
            })
            .unwrap_or_else(|| "card:missing".into());
        hardware_by_node.insert(
            node_id,
            format!(
                "hardware:{}:{}:{}:{}",
                endpoint.reference.id,
                endpoint.reference.generation,
                endpoint
                    .raw_serial
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "none".into()),
                card_token
            ),
        );
    }
    let endpoint_public_id: BTreeMap<GraphKey, String> = admitted
        .snapshot
        .endpoints
        .iter()
        .map(|endpoint| {
            (
                endpoint.graph_endpoint.clone(),
                endpoint.endpoint_ref.id.clone(),
            )
        })
        .collect();
    let mut fingerprints = BTreeMap::new();
    for hardware in &admitted.plan.hardware {
        let Some(public_id) = endpoint_public_id.get(&hardware.graph_key) else {
            continue;
        };
        let fingerprint = match raw_endpoints.get(&hardware.raw_ref.id) {
            Some(endpoint) => {
                let car = raw_cards
                    .get(&hardware.raw_card_ref.id)
                    .map(|card| {
                        format!(
                            "card:{}:{}:{}",
                            card.reference.id,
                            card.reference.generation,
                            card.raw_serial.unwrap_or(0)
                        )
                    })
                    .unwrap_or_else(|| "card:missing".into());
                let node = endpoint
                    .raw_node_id
                    .and_then(|id| nodes.get(&id))
                    .map(lineage_node_token)
                    .unwrap_or_else(|| "node:missing".into());
                let incoming_links = endpoint
                    .raw_node_id
                    .and_then(|id| incoming.get(&id).cloned())
                    .unwrap_or_default();
                format!(
                    "ep:{}:{}:{}:{}:{}:{}:{:?}",
                    endpoint.reference.id,
                    endpoint.reference.generation,
                    endpoint
                        .raw_serial
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "none".into()),
                    hardware.raw_ref.generation,
                    car,
                    node,
                    incoming_links
                )
            }
            None => "missing_endpoint".into(),
        };
        fingerprints.insert(public_id.clone(), fingerprint);
    }
    for software in &admitted.plan.software {
        let public_id = software.endpoint_ref.id.clone();
        let fingerprint = match raw_endpoints.get(&software.raw_ref.id) {
            Some(endpoint)
                if endpoint.reference == software.raw_ref
                    && endpoint.raw_node_id == software.raw_node_id =>
            {
                let Some(node_id) = endpoint.raw_node_id else {
                    fingerprints.insert(public_id, "missing_node".into());
                    continue;
                };
                let mut tokens = vec![format!(
                    "endpoint:{}:{}:{}:{}",
                    endpoint.reference.id,
                    endpoint.reference.generation,
                    endpoint
                        .raw_serial
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "none".into()),
                    node_id
                )];
                let mut visited = BTreeSet::new();
                let trace = trace_capture_lineage(
                    node_id,
                    &nodes,
                    &incoming,
                    &hardware_by_node,
                    &all_hardware_nodes,
                    &mut visited,
                    &mut tokens,
                );
                match trace {
                    Ok(()) => {
                        tokens.sort();
                        tokens.join("|")
                    }
                    Err(reason) => format!("incomplete:{}:{}", reason, tokens.join("|")),
                }
            }
            _ => "missing_endpoint_changed".into(),
        };
        fingerprints.insert(public_id, fingerprint);
    }
    fingerprints
}

/// Returns the published capture endpoint ids whose actual capture path
/// (endpoint identity, parent card, node and upstream closure) changed in the
/// new raw graph. Unrelated nodes and links downstream of a capture source do
/// not affect the result.
pub fn affected_capture_endpoints(
    admitted: &AdmittedGate,
    raw: &GraphSnapshot,
) -> BTreeSet<String> {
    let old = capture_lineage_fingerprints(admitted, &admitted.verified_raw);
    let new = capture_lineage_fingerprints(admitted, raw);
    old.into_iter()
        .filter(|(id, fingerprint)| new.get(id) != Some(fingerprint))
        .map(|(id, _)| id)
        .collect()
}

#[derive(Debug, Clone, Default)]
pub struct GatePoll {
    pub statuses: BTreeMap<String, EndpointGateStatus>,
    pub lost_endpoints: Vec<(Ref, String)>,
    pub admission_lost: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberInstance {
    pub generation: String,
    pub main_pid: Option<u32>,
    pub start_ns: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionBinding {
    pub group_generation: String,
    pub supervisor: String,
    pub observed_at_ns: u64,
    pub previous_group: Option<String>,
    pub members: String,
    pub devices: String,
    pub connections: String,
    pub registrar: Option<MemberInstance>,
    pub authority: Option<MemberInstance>,
}

#[derive(Debug, Clone)]
struct RegistrarIdentity {
    generation: String,
    main_pid: Option<u32>,
    uid: Option<u32>,
    start_ns: Option<u64>,
}

struct AdmissionExternalObservation {
    raw: GraphSnapshot,
    device: DeviceGrantsRecord,
    bindings: GraphBindingsRecord,
    catalog: CatalogSnapshot,
    records_stamps: RecordStamps,
    registrar: RegistrarIdentity,
    authority_generation: String,
    authority_main_pid: Option<u32>,
    authority_start_ns: Option<u64>,
    publisher_generation: Option<String>,
    member_epoch: Option<u64>,
}

impl AdmissionExternalObservation {
    fn version(&self, group_generation: &str) -> AdmissionExternalVersion {
        AdmissionExternalVersion {
            group_generation: group_generation.to_string(),
            raw_graph_fingerprint: raw_graph_fingerprint(&self.raw),
            records_fingerprint: records_fingerprint(&self.device, &self.bindings),
            records_stamps: self.records_stamps.clone(),
            catalog_revision: self.catalog.revision,
            catalog_graph_revision: self.catalog.graph_revision,
            registrar_generation: self.registrar.generation.clone(),
            registrar_main_pid: self.registrar.main_pid,
            authority_generation: self.authority_generation.clone(),
            authority_main_pid: self.authority_main_pid,
            authority_start_ns: self.authority_start_ns,
            publisher_generation: self.publisher_generation.clone(),
            member_epoch: self.member_epoch,
        }
    }
}

struct AdmissionExpected<'a> {
    group_generation: &'a str,
    raw_graph_fingerprint: &'a str,
    records_fingerprint: &'a str,
    registrar_generation: &'a str,
    registrar_main_pid: Option<u32>,
    authority_generation: &'a str,
    authority_main_pid: Option<u32>,
    catalog: &'a CatalogSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AdmissionExternalVersion {
    group_generation: String,
    raw_graph_fingerprint: String,
    records_fingerprint: String,
    records_stamps: RecordStamps,
    catalog_revision: u64,
    catalog_graph_revision: u64,
    registrar_generation: String,
    registrar_main_pid: Option<u32>,
    authority_generation: String,
    authority_main_pid: Option<u32>,
    authority_start_ns: Option<u64>,
    publisher_generation: Option<String>,
    member_epoch: Option<u64>,
}

#[derive(Debug, Clone)]
struct PublishedObject {
    reference: Ref,
    fingerprint: String,
}

#[derive(Debug, Clone, Default)]
struct RefHistory {
    published: BTreeMap<GraphKey, PublishedObject>,
    used_refs: BTreeMap<GraphKey, BTreeSet<(String, String, String)>>,
    used_generations: BTreeMap<GraphKey, BTreeSet<(String, String)>>,
    ref_owners: BTreeMap<(String, String, String), GraphKey>,
    id_owners: BTreeMap<(String, String), GraphKey>,
    retired_keys: BTreeSet<GraphKey>,
}

impl RefHistory {
    fn verify_snapshot(
        &self,
        plan: &LocalPlan,
        snapshot: &CatalogSnapshot,
    ) -> Result<(), GateError> {
        for card in &snapshot.cards {
            self.verify_object(&card.graph_card, &card.card_ref, plan)?;
        }
        for endpoint in &snapshot.endpoints {
            self.verify_object(&endpoint.graph_endpoint, &endpoint.endpoint_ref, plan)?;
        }
        Ok(())
    }

    fn verify_object(
        &self,
        graph_key: &GraphKey,
        reference: &Ref,
        plan: &LocalPlan,
    ) -> Result<(), GateError> {
        if self.retired_keys.contains(graph_key) {
            return Err(GateError::unavailable("catalog reused a retired graph key"));
        }
        let id_slot = (reference.kind.clone(), reference.id.clone());
        if let Some(owner) = self.id_owners.get(&id_slot) {
            if owner != graph_key {
                return Err(GateError::unavailable(
                    "catalog mapped a previously published Ref id to another graph key",
                ));
            }
        }
        let ref_slot = (
            reference.kind.clone(),
            reference.id.clone(),
            reference.generation.clone(),
        );
        if let Some(owner) = self.ref_owners.get(&ref_slot) {
            if owner != graph_key {
                return Err(GateError::unavailable(
                    "catalog mapped a previously published Ref to another graph key",
                ));
            }
        }
        if let Some(previous) = self.published.get(graph_key) {
            let Some(previous_fingerprint) = plan.object_fingerprints.get(graph_key) else {
                return Ok(());
            };
            let same_fingerprint = previous.fingerprint == *previous_fingerprint;
            if same_fingerprint {
                if previous.reference != *reference {
                    return Err(GateError::unavailable(
                        "catalog changed a Ref without a proven object change",
                    ));
                }
            } else {
                let slot = (
                    reference.kind.clone(),
                    reference.id.clone(),
                    reference.generation.clone(),
                );
                if self
                    .used_refs
                    .get(graph_key)
                    .map(|used| used.contains(&slot))
                    .unwrap_or(false)
                    || self
                        .used_generations
                        .get(graph_key)
                        .map(|used| {
                            used.contains(&(reference.kind.clone(), reference.generation.clone()))
                        })
                        .unwrap_or(false)
                {
                    return Err(GateError::unavailable(
                        "catalog reused a previously used Ref id or generation for this graph key after a binding change",
                    ));
                }
                if previous.reference.generation == reference.generation {
                    return Err(GateError::unavailable(
                        "catalog reused a Ref generation after the object binding changed",
                    ));
                }
            }
        }
        Ok(())
    }

    fn record(&mut self, plan: &LocalPlan, snapshot: &CatalogSnapshot) {
        let mut current_keys = BTreeSet::new();
        for card in &snapshot.cards {
            current_keys.insert(card.graph_card.clone());
            self.record_object(
                &card.graph_card,
                &card.card_ref,
                plan.object_fingerprints
                    .get(&card.graph_card)
                    .cloned()
                    .unwrap_or_default(),
            );
        }
        for endpoint in &snapshot.endpoints {
            current_keys.insert(endpoint.graph_endpoint.clone());
            self.record_object(
                &endpoint.graph_endpoint,
                &endpoint.endpoint_ref,
                plan.object_fingerprints
                    .get(&endpoint.graph_endpoint)
                    .cloned()
                    .unwrap_or_default(),
            );
        }
        for key in self.published.keys() {
            if !current_keys.contains(key) {
                self.retired_keys.insert(key.clone());
            }
        }
    }

    fn record_object(&mut self, graph_key: &GraphKey, reference: &Ref, fingerprint: String) {
        self.published.insert(
            graph_key.clone(),
            PublishedObject {
                reference: reference.clone(),
                fingerprint,
            },
        );
        self.used_refs
            .entry(graph_key.clone())
            .or_default()
            .insert((
                reference.kind.clone(),
                reference.id.clone(),
                reference.generation.clone(),
            ));
        self.used_generations
            .entry(graph_key.clone())
            .or_default()
            .insert((reference.kind.clone(), reference.generation.clone()));
        self.ref_owners.insert(
            (
                reference.kind.clone(),
                reference.id.clone(),
                reference.generation.clone(),
            ),
            graph_key.clone(),
        );
        self.id_owners.insert(
            (reference.kind.clone(), reference.id.clone()),
            graph_key.clone(),
        );
    }
}

pub trait GateSubscriptionHandle: Send {
    fn publisher_generation(&self) -> Option<String>;
    fn send_watch(&mut self, target: &GateTarget) -> Result<(), GateError>;
    fn poll_state(&mut self, timeout: Duration) -> Result<Option<StatePacket>, GateError>;
}

enum PublishedExchangeProof {
    Current,
    ScopedLoss(BTreeSet<String>),
    FullLoss,
}

pub trait GateTransport: Send + Sync {
    fn submit_candidate(
        &self,
        request: &[u8],
        expected_id: &str,
        expected_group: &str,
        expected_graph_revision: u64,
    ) -> Result<CatalogSnapshot, GateError>;
    fn open_gate(&self, target: &GateTarget) -> Result<Box<dyn GateSubscriptionHandle>, GateError>;
    /// Performs an authenticated contemporary catalog readback over the
    /// directory exchange. The authority must answer the candidate replay with
    /// a current snapshot (or a well-formed stale-revision rejection when a
    /// newer revision is already accepted); merely accepting the connection is
    /// not a contemporary answer.
    fn verify_online(
        &self,
        request: &[u8],
        expected_id: &str,
        expected_group: &str,
        expected_graph_revision: u64,
    ) -> Result<ExchangeReadback, GateError> {
        let _ = (
            request,
            expected_id,
            expected_group,
            expected_graph_revision,
        );
        Err(GateError::unavailable(
            "the directory exchange provides no contemporary catalog readback",
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExchangeReadback {
    Current(CatalogSnapshot),
    StaleRevision,
}

struct SubscriptionSlot {
    target: GateTarget,
    state: GateSubscriptionState,
    handle: Option<Box<dyn GateSubscriptionHandle>>,
    publisher_generation: Option<String>,
}

struct RuntimeInner {
    allocator: GraphKeyAllocator,
    software_refs: BTreeMap<GraphKey, SoftwareRefState>,
    graph_revision: u64,
    last_submission: Option<(String, u64)>,
    pending: Option<AdmittedGate>,
    pending_submission: Option<(String, u64)>,
    pending_request_id: Option<String>,
    pending_confirmation: Option<PublicationConfirmation>,
    admission: Option<AdmissionBinding>,
    member_proof: Option<AdmissionMembersProof>,
    last_member_epoch: Option<u64>,
    last_accepted_exchange: Option<(Candidate, CatalogSnapshot)>,
    media_hold: bool,
    media_hold_seq: Option<u64>,
    next_media_hold_seq: u64,
    history: RefHistory,
    admitted: Option<AdmittedGate>,
    invalidated: BTreeMap<String, GateLossRecord>,
    subscriptions: BTreeMap<String, SubscriptionSlot>,
    diagnostics: GateDiagnostics,
    reported_active: BTreeSet<(String, String)>,
}

/// External confirmation token produced by the final co-ordered readback. The
/// publication point consumes this token so an older or unconfirmed pending
/// admission cannot be committed after a newer graph revision or external
/// evidence generation was observed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationConfirmation {
    request_id: String,
    group_generation: String,
    graph_revision: u64,
    catalog_revision: u64,
    raw_graph_fingerprint: String,
    records_fingerprint: String,
    records_stamps: RecordStamps,
    registrar_generation: String,
    authority_generation: String,
    admission: Option<AdmissionBinding>,
    member_epoch: Option<u64>,
    external_version: AdmissionExternalVersion,
}

pub struct PhysicalGateRuntime {
    config: PhysicalGateConfig,
    probe: Arc<dyn SystemManagerProbe>,
    records: Arc<dyn ProtectedRecordSource>,
    admission_members: Mutex<Option<Arc<dyn AdmissionMembersSource>>>,
    transport: Arc<dyn GateTransport>,
    clock: Arc<dyn Clock>,
    ids: Arc<dyn IdGenerator>,
    inner: Mutex<RuntimeInner>,
    admit_lock: Mutex<()>,
}

impl PhysicalGateRuntime {
    pub fn new(
        config: PhysicalGateConfig,
        probe: Arc<dyn SystemManagerProbe>,
        records: Arc<dyn ProtectedRecordSource>,
        transport: Arc<dyn GateTransport>,
        clock: Arc<dyn Clock>,
        ids: Arc<dyn IdGenerator>,
    ) -> Self {
        let allocator = GraphKeyAllocator::new(ids.clone());
        Self {
            config,
            probe,
            records,
            admission_members: Mutex::new(None),
            transport,
            clock,
            ids,
            admit_lock: Mutex::new(()),
            inner: Mutex::new(RuntimeInner {
                allocator,
                software_refs: BTreeMap::new(),
                graph_revision: 0,
                last_submission: None,
                pending: None,
                pending_submission: None,
                pending_request_id: None,
                pending_confirmation: None,
                admission: None,
                member_proof: None,
                last_member_epoch: None,
                last_accepted_exchange: None,
                media_hold: false,
                media_hold_seq: None,
                next_media_hold_seq: 0,
                history: RefHistory::default(),
                admitted: None,
                invalidated: BTreeMap::new(),
                subscriptions: BTreeMap::new(),
                diagnostics: GateDiagnostics::default(),
                reported_active: BTreeSet::new(),
            }),
        }
    }

    pub fn config(&self) -> &PhysicalGateConfig {
        &self.config
    }

    pub fn max_age_ns(&self) -> u64 {
        self.config.gate.max_age_ns
    }

    pub fn admitted(&self) -> Option<AdmittedGate> {
        self.inner.lock().unwrap().admitted.clone()
    }

    pub fn abort_pending_admission(&self, reason: &str) {
        let now_ns = self.now_ns().unwrap_or(0);
        let mut inner = self.inner.lock().unwrap();
        inner.last_submission = None;
        inner.pending = None;
        inner.pending_submission = None;
        inner.pending_request_id = None;
        inner.pending_confirmation = None;
        let _ = self.invalidate(&mut inner, reason, now_ns);
    }

    /// Drops a pending admission whose local preparation raced with an
    /// unrelated `State` change. Unlike `abort_pending_admission`, this proves
    /// nothing about the already published gate: its subscriptions and live
    /// capture paths remain in force until their own evidence is lost.
    pub fn drop_pending_admission(&self, reason: &str) {
        let now_ns = self.now_ns().unwrap_or(0);
        let mut inner = self.inner.lock().unwrap();
        inner.last_submission = None;
        inner.pending = None;
        inner.pending_submission = None;
        inner.pending_request_id = None;
        inner.pending_confirmation = None;
        Self::push_loss(&mut inner, reason, now_ns);
    }

    /// Records a newly observed actual graph at a short, I/O-free boundary.
    /// A driver refresh can therefore revoke a pending confirmation token
    /// before it waits on the publication lock, even while a final readback
    /// is still blocked on external I/O.
    pub fn observe_external_graph(&self, raw: &GraphSnapshot, now_ns: u64) {
        let fingerprint = raw_graph_fingerprint(raw);
        let mut inner = self.inner.lock().unwrap();
        let pending_mismatch = inner
            .pending
            .as_ref()
            .map(|pending| pending.raw_graph_fingerprint != fingerprint)
            .unwrap_or(false);
        if pending_mismatch {
            inner.last_submission = None;
            inner.pending = None;
            inner.pending_submission = None;
            inner.pending_request_id = None;
            inner.pending_confirmation = None;
            Self::push_loss(
                &mut inner,
                "external_graph_changed_during_admission",
                now_ns,
            );
        }
        let published_mismatch = inner
            .admitted
            .as_ref()
            .map(|admitted| admitted.raw_graph_fingerprint != fingerprint)
            .unwrap_or(false);
        if published_mismatch {
            let admitted = inner.admitted.clone();
            if let Some(admitted) = admitted {
                let affected = affected_capture_endpoints(&admitted, raw);
                if !affected.is_empty() {
                    self.mark_invalidated(&mut inner, &affected, "external_graph_changed", now_ns);
                }
            }
        }
    }

    pub fn diagnostics(&self) -> GateDiagnostics {
        self.inner.lock().unwrap().diagnostics.clone()
    }

    pub fn set_admission_members_source(&self, source: Option<Arc<dyn AdmissionMembersSource>>) {
        *self.admission_members.lock().unwrap() = source;
    }

    pub fn has_admission_members_source(&self) -> bool {
        self.admission_members.lock().unwrap().is_some()
    }

    pub fn set_admission_binding(&self, binding: Option<AdmissionBinding>) {
        let mut inner = self.inner.lock().unwrap();
        if binding.is_none() {
            inner.member_proof = None;
            inner.last_member_epoch = None;
        }
        inner.admission = binding;
    }

    fn admission_members_source(&self) -> Option<Arc<dyn AdmissionMembersSource>> {
        self.admission_members.lock().unwrap().clone()
    }

    fn verify_member_live_value(
        &self,
        proof: Option<&AdmissionMembersProof>,
    ) -> Result<(), GateError> {
        let source = self.admission_members_source();
        match (source, proof) {
            (None, None) => Ok(()),
            (Some(_), None) => Err(GateError::unavailable(
                "the admission member projection has not been verified for this admission",
            )),
            (None, Some(_)) => Err(GateError::unavailable(
                "the protected admission member source is unavailable",
            )),
            (Some(source), Some(proof)) => source.verify_live(proof),
        }
    }

    fn verify_member_epoch_value(
        &self,
        proof: Option<&AdmissionMembersProof>,
    ) -> Result<Option<u64>, GateError> {
        let source = self.admission_members_source();
        match (source, proof) {
            (None, None) => Ok(None),
            (Some(_), None) => Err(GateError::unavailable(
                "the admission member projection has not been verified for this admission",
            )),
            (None, Some(_)) => Err(GateError::unavailable(
                "the protected admission member source is unavailable",
            )),
            (Some(source), Some(proof)) => {
                source.verify_epoch(proof)?;
                Ok(Some(proof.projection.epoch))
            }
        }
    }

    fn verify_member_proof_value(
        &self,
        proof: Option<&AdmissionMembersProof>,
    ) -> Result<Option<u64>, GateError> {
        self.verify_member_live_value(proof)?;
        self.verify_member_epoch_value(proof)
    }

    fn verify_member_proof_current(&self) -> Result<Option<u64>, GateError> {
        let proof = self.inner.lock().unwrap().member_proof.clone();
        self.verify_member_proof_value(proof.as_ref())
    }

    fn raise_media_hold(&self) -> u64 {
        let mut inner = self.inner.lock().unwrap();
        inner.next_media_hold_seq = inner.next_media_hold_seq.saturating_add(1);
        let seq = inner.next_media_hold_seq;
        inner.media_hold = true;
        inner.media_hold_seq = Some(seq);
        seq
    }

    fn clear_media_hold_if(
        inner: &mut RuntimeInner,
        hold_seq_at_start: Option<u64>,
        own_hold: Option<u64>,
    ) {
        if inner.media_hold_seq == hold_seq_at_start
            || (own_hold.is_some() && inner.media_hold_seq == own_hold)
        {
            inner.media_hold = false;
            inner.media_hold_seq = None;
        }
    }

    fn validate_member_projection(
        &self,
        binding: &AdmissionBinding,
        expected_boot: &str,
        snapshot: &AdmissionMembersSnapshot,
    ) -> Result<(), GateError> {
        let projection = &snapshot.proof.projection;
        if projection.v != ADMISSION_MEMBERS_VERSION {
            return Err(GateError::unavailable(
                "the protected admission member projection has an unsupported version",
            ));
        }
        if projection.epoch == 0 || projection.epoch % 2 != 0 {
            return Err(GateError::unavailable(
                "the protected admission member projection has an invalid epoch",
            ));
        }
        if projection.boot != expected_boot {
            return Err(GateError::unavailable(
                "the protected admission member projection names another boot",
            ));
        }
        let kernel_boot = crate::supervisor::read_boot_id()
            .map_err(|_| GateError::unavailable("the kernel boot id is unavailable"))?;
        if projection.boot != kernel_boot {
            return Err(GateError::unavailable(
                "the protected admission member projection does not match this kernel boot",
            ));
        }
        if projection.group != binding.group_generation
            || projection.supervisor != binding.supervisor
        {
            return Err(GateError::unavailable(
                "the protected admission member projection belongs to another admission",
            ));
        }
        if projection.audiod.unit != self.config.authority.audiod_unit {
            return Err(GateError::unavailable(
                "the protected admission member projection names a different audiod unit",
            ));
        }
        if projection.wireplumber.unit != WIREPLUMBER_UNIT
            || projection.pipewire.unit != PIPEWIRE_UNIT
        {
            return Err(GateError::unavailable(
                "the protected admission member projection names a different fixed unit",
            ));
        }
        if projection.audiod.main_pid != std::process::id() {
            return Err(GateError::unavailable(
                "the protected admission member projection does not name this audiod process",
            ));
        }
        Ok(())
    }

    /// Binds a verified supervisor admission to the protected same-admission
    /// member projection. The projection and authoritative `epoch` must match
    /// the verified receipt and the live manager/kernel instances.
    pub fn bind_admission_members(
        &self,
        mut binding: AdmissionBinding,
        expected_boot: &str,
    ) -> Result<AdmissionBinding, GateError> {
        let source = self.admission_members_source().ok_or_else(|| {
            GateError::unavailable(
                "the protected admission member projection is not wired for this deployment",
            )
        })?;
        let snapshot = source.read()?;
        let proof = snapshot.proof.clone();
        let projection = &proof.projection;
        self.validate_member_projection(&binding, expected_boot, &snapshot)?;
        let registrar_identity = self.registrar_identity(true)?;
        if self.config.registrar_unit == WIREPLUMBER_UNIT
            && (registrar_identity.generation != projection.wireplumber.invocation_id
                || registrar_identity.main_pid != Some(projection.wireplumber.main_pid))
        {
            return Err(GateError::unavailable(
                "the live registrar does not match the protected admission member projection",
            ));
        }
        binding.registrar = Some(MemberInstance {
            generation: registrar_identity.generation.clone(),
            main_pid: registrar_identity.main_pid,
            start_ns: registrar_identity.start_ns,
        });
        let (existing_admission, existing_member_proof) = {
            let inner = self.inner.lock().unwrap();
            (inner.admission.clone(), inner.member_proof.clone())
        };
        if let Some(existing_proof) = &existing_member_proof {
            let same_round = existing_proof.projection.boot == projection.boot
                && existing_proof.projection.group == projection.group
                && existing_proof.projection.supervisor == projection.supervisor;
            if same_round && existing_proof != &proof {
                return Err(GateError::unavailable(
                    "the protected admission member projection changed within the same admission",
                ));
            }
        }
        if let Some(existing) = existing_admission {
            let same = existing.group_generation == binding.group_generation
                && existing.supervisor == binding.supervisor
                && existing.observed_at_ns == binding.observed_at_ns
                && existing.previous_group == binding.previous_group
                && existing.members == binding.members
                && existing.devices == binding.devices
                && existing.connections == binding.connections;
            if same {
                if let Some(existing_proof) = existing_member_proof {
                    if existing_proof != proof {
                        return Err(GateError::unavailable(
                            "the protected admission member projection changed within the same admission",
                        ));
                    }
                }
            }
        }
        {
            let inner = self.inner.lock().unwrap();
            if let Some(existing_proof) = &inner.member_proof {
                let same_round = existing_proof.projection.boot == projection.boot
                    && existing_proof.projection.group == projection.group
                    && existing_proof.projection.supervisor == projection.supervisor;
                if !same_round && projection.epoch <= existing_proof.projection.epoch {
                    return Err(GateError::unavailable(
                        "a later admission must use a strictly newer protected member epoch",
                    ));
                }
            }
            if let Some(last_epoch) = inner.last_member_epoch {
                let existing_epoch = inner
                    .member_proof
                    .as_ref()
                    .map(|item| item.projection.epoch)
                    .unwrap_or(last_epoch);
                if projection.epoch < existing_epoch
                    || (projection.epoch == existing_epoch
                        && inner
                            .member_proof
                            .as_ref()
                            .map(|item| item.projection != *projection)
                            .unwrap_or(false))
                {
                    return Err(GateError::unavailable(
                        "the protected member epoch was reused or rolled back",
                    ));
                }
            }
        }
        if binding.authority.is_none() {
            let (authority_generation, authority_main_pid, authority_start_ns) =
                self.authority_identity(true)?;
            binding.authority = Some(MemberInstance {
                generation: authority_generation,
                main_pid: authority_main_pid,
                start_ns: authority_start_ns,
            });
        }
        let epoch = projection.epoch;
        let mut inner = self.inner.lock().unwrap();
        inner.admission = Some(binding.clone());
        inner.member_proof = Some(proof);
        inner.last_member_epoch = Some(epoch);
        Ok(binding)
    }

    /// Binds a verified supervisor admission to the actual member instances
    /// observed together with that verdict. Re-reading the same admission
    /// evidence keeps the originally bound member instances, so a later
    /// replacement instance cannot rebind itself by starting after
    /// `observed_at_ns`.
    pub fn bind_verified_admission(
        &self,
        mut binding: AdmissionBinding,
    ) -> Result<AdmissionBinding, GateError> {
        let has_member_source = self.admission_members_source().is_some();
        {
            let inner = self.inner.lock().unwrap();
            if let Some(existing) = &inner.admission {
                let same = existing.group_generation == binding.group_generation
                    && existing.supervisor == binding.supervisor
                    && existing.observed_at_ns == binding.observed_at_ns
                    && existing.previous_group == binding.previous_group
                    && existing.members == binding.members
                    && existing.devices == binding.devices
                    && existing.connections == binding.connections;
                if same && existing.registrar.is_some() && !has_member_source {
                    binding.registrar = existing.registrar.clone();
                    if existing.authority.is_some() {
                        binding.authority = existing.authority.clone();
                    }
                }
            }
        }
        if binding.registrar.is_none() {
            return Err(GateError::unavailable(
                "the admission evidence does not carry a verified graph registrar member instance",
            ));
        }
        if binding.authority.is_none() {
            let (authority_generation, authority_main_pid, authority_start_ns) =
                self.authority_identity(true)?;
            binding.authority = Some(MemberInstance {
                generation: authority_generation,
                main_pid: authority_main_pid,
                start_ns: authority_start_ns,
            });
        }
        let mut inner = self.inner.lock().unwrap();
        inner.admission = Some(binding.clone());
        Ok(binding)
    }

    fn media_allowed(
        &self,
        inner: &RuntimeInner,
        max_age_ns: u64,
        endpoint: &Ref,
        now_ns: u64,
    ) -> bool {
        if inner.media_hold {
            return false;
        }
        let Some(admitted) = inner.admitted.as_ref() else {
            return false;
        };
        let Some(status) = admitted.statuses.get(&endpoint.id) else {
            return false;
        };
        if status.endpoint_ref != *endpoint {
            return false;
        }
        let physical = match status.applicability {
            PhysicalGateApplicability::Applicable => status.hardware_gate,
            _ => None,
        };
        gate_status_current_for(&admitted.statuses, &endpoint.id, now_ns, max_age_ns)
            && endpoint_is_capture_allowed(false, physical, Some(status.applicability))
            && self
                .verify_member_proof_value(inner.member_proof.as_ref())
                .is_ok()
    }

    /// Terminal check of the published evidence. The authoritative member
    /// epoch and the held member instances are re-read as the commit-point
    /// judgment so an exited/replaced member or supervisor revocation blocks
    /// the next sample even before the next poll tick.
    pub fn media_submit_allowed(&self, endpoint: &Ref, now_ns: u64) -> bool {
        let inner = self.inner.lock().unwrap();
        self.media_allowed(&inner, self.config.gate.max_age_ns, endpoint, now_ns)
    }

    /// Atomically re-checks the published evidence with a clock read at the
    /// terminal point and runs `action` while holding the admission lock, so
    /// neither a revocation, a Ref rotation nor an expiry can interleave
    /// between the check and the non-blocking media commit.
    pub fn commit_media_action<T>(
        &self,
        endpoint: &Ref,
        action: impl FnOnce() -> T,
    ) -> Result<T, GateError> {
        let inner = self.inner.lock().unwrap();
        let now_ns = self.now_ns()?;
        if !self.media_allowed(&inner, self.config.gate.max_age_ns, endpoint, now_ns) {
            return Err(GateError::unavailable(
                "capture physical gate is not current at the media commit point",
            ));
        }
        Ok(action())
    }

    /// Marks only the named published endpoints unknown so a runtime sample
    /// submission is denied before the graph refresh applies its state loss.
    pub fn invalidate_endpoints(&self, endpoint_ids: &BTreeSet<String>, reason: &str, now_ns: u64) {
        let mut inner = self.inner.lock().unwrap();
        let Some(admitted) = inner.admitted.as_ref() else {
            return;
        };
        let mut updated = admitted.clone();
        let mut changed = false;
        for endpoint_id in endpoint_ids {
            if let Some(status) = updated.statuses.get_mut(endpoint_id) {
                let mut lost = EndpointGateStatus::unknown(
                    status.endpoint_ref.clone(),
                    status.upstream_microphones.clone(),
                    reason.to_string(),
                );
                lost.loss_at_ns = Some(now_ns);
                *status = lost;
                changed = true;
            }
            inner
                .invalidated
                .entry(endpoint_id.clone())
                .or_insert_with(|| GateLossRecord {
                    reason: reason.to_string(),
                    at_ns: now_ns,
                });
            inner.subscriptions.remove(endpoint_id);
        }
        if changed {
            inner.diagnostics.statuses = updated.statuses.clone();
            inner.admitted = Some(updated);
            inner.last_submission = None;
        }
    }

    /// Opens or reuses gate subscriptions for a pending admission before the
    /// short commit gate. Any failure to publish afterwards clears them.
    pub fn prepare_pending_subscriptions(
        &self,
        admitted: &AdmittedGate,
        now_ns: u64,
    ) -> Result<(), GateError> {
        let to_open: Vec<(String, GateTarget)> = {
            let mut inner = self.inner.lock().unwrap();
            if inner.graph_revision != admitted.graph_revision
                || inner
                    .pending
                    .as_ref()
                    .map(|pending| pending.snapshot != admitted.snapshot)
                    .unwrap_or(true)
            {
                return Err(GateError::unavailable(
                    "the pending admission changed before subscriptions were prepared",
                ));
            }
            for endpoint in &admitted.snapshot.endpoints {
                inner.invalidated.remove(&endpoint.endpoint_ref.id);
            }
            let desired = &admitted.hardware_targets;
            let keys: Vec<String> = inner.subscriptions.keys().cloned().collect();
            for key in keys {
                let keep = desired
                    .get(&key)
                    .map(|target| {
                        inner
                            .subscriptions
                            .get(&key)
                            .map(|slot| &slot.target == target && slot.handle.is_some())
                            .unwrap_or(false)
                    })
                    .unwrap_or(false);
                if !keep {
                    inner.subscriptions.remove(&key);
                }
            }
            desired
                .iter()
                .filter(|(endpoint_id, _)| {
                    !inner.invalidated.contains_key(*endpoint_id)
                        && !inner.subscriptions.contains_key(*endpoint_id)
                })
                .map(|(endpoint_id, target)| (endpoint_id.clone(), target.clone()))
                .collect()
        };

        let mut opened: Vec<(String, SubscriptionSlot)> = Vec::new();
        for (endpoint_id, target) in to_open {
            let mut slot = SubscriptionSlot {
                target: target.clone(),
                state: GateSubscriptionState::new(target.clone(), now_ns),
                handle: None,
                publisher_generation: None,
            };
            match self.transport.open_gate(&target) {
                Ok(mut handle) => {
                    let generation = handle.publisher_generation();
                    let watch_at_ns = match self.now_ns() {
                        Ok(value) => value,
                        Err(_) => {
                            slot.state.mark_loss("clock_unavailable", now_ns);
                            opened.push((endpoint_id, slot));
                            continue;
                        }
                    };
                    slot.state.watch_sent_at_ns = watch_at_ns;
                    match handle.send_watch(&target) {
                        Ok(()) => {
                            slot.publisher_generation = generation;
                            slot.handle = Some(handle);
                            slot.state.loss_reason = Some("awaiting_evidence".into());
                        }
                        Err(error) => slot
                            .state
                            .mark_loss(format!("watch_failed:{}", error.detail), now_ns),
                    }
                }
                Err(error) => slot
                    .state
                    .mark_loss(format!("subscription_failed:{}", error.detail), now_ns),
            }
            opened.push((endpoint_id, slot));
        }

        let mut inner = self.inner.lock().unwrap();
        if inner.graph_revision != admitted.graph_revision
            || inner
                .pending
                .as_ref()
                .map(|pending| pending.snapshot != admitted.snapshot)
                .unwrap_or(true)
        {
            return Err(GateError::unavailable(
                "the pending admission changed while subscriptions were prepared",
            ));
        }
        for (endpoint_id, slot) in opened {
            if inner.invalidated.contains_key(&endpoint_id) {
                continue;
            }
            if inner.subscriptions.contains_key(&endpoint_id) {
                continue;
            }
            inner.subscriptions.insert(endpoint_id, slot);
        }
        Ok(())
    }

    /// Commits the pending admission at the co-ordered publication point.
    /// Callers must already hold the commit gate that guards the `State` swap.
    pub fn publish_pending_admission(
        &self,
        admitted: &AdmittedGate,
        confirmation: &PublicationConfirmation,
        now_ns: u64,
    ) -> Result<AdmittedGate, GateError> {
        let mut inner = self.inner.lock().unwrap();

        // Every non-epoch external fact is read first: live member
        // instances, the actual private graph peer, and the protected record
        // observation window. The authoritative epoch read is the final
        // commit-point readback; only a non-blocking drain of the already
        // open kernel watch queue and the in-memory publication follow it.
        if let Err(error) = self.verify_member_live_value(inner.member_proof.as_ref()) {
            Self::clear_pending_admission(&mut inner);
            return Err(error);
        }
        let proof_epoch = inner
            .member_proof
            .as_ref()
            .map(|proof| proof.projection.epoch);
        let matches = inner.graph_revision == admitted.graph_revision
            && inner.graph_revision == confirmation.graph_revision
            && confirmation.group_generation == admitted.group_generation
            && confirmation.catalog_revision == admitted.catalog_revision
            && confirmation.raw_graph_fingerprint == admitted.raw_graph_fingerprint
            && confirmation.records_fingerprint == admitted.records_fingerprint
            && confirmation.records_stamps == confirmation.external_version.records_stamps
            && confirmation.registrar_generation == admitted.registrar_generation
            && confirmation.authority_generation == admitted.authority_generation
            && proof_epoch == confirmation.member_epoch
            && confirmation.external_version.group_generation == admitted.group_generation
            && confirmation.external_version.raw_graph_fingerprint
                == admitted.raw_graph_fingerprint
            && confirmation.external_version.records_fingerprint == admitted.records_fingerprint
            && confirmation.external_version.catalog_revision == admitted.catalog_revision
            && confirmation.external_version.catalog_graph_revision == admitted.graph_revision
            && confirmation.external_version.registrar_generation == admitted.registrar_generation
            && confirmation.external_version.registrar_main_pid == admitted.registrar_main_pid
            && confirmation.external_version.authority_generation == admitted.authority_generation
            && confirmation.external_version.authority_main_pid == admitted.authority_main_pid
            && confirmation.admission == inner.admission
            && confirmation.member_epoch == confirmation.external_version.member_epoch
            && inner.pending_confirmation.as_ref() == Some(confirmation)
            && inner
                .pending
                .as_ref()
                .map(|pending| {
                    pending.graph_revision == admitted.graph_revision
                        && pending.snapshot == admitted.snapshot
                        && pending.candidate == admitted.candidate
                        && pending.statuses == admitted.statuses
                        && pending.raw_graph_fingerprint == admitted.raw_graph_fingerprint
                        && pending.records_fingerprint == admitted.records_fingerprint
                })
                .unwrap_or(false);
        if !matches {
            Self::clear_pending_admission(&mut inner);
            return Err(GateError::unavailable(
                "the pending admission confirmation is no longer current at publication",
            ));
        }
        let current_members = match self.verify_member_epoch_value(inner.member_proof.as_ref()) {
            Ok(value) => value,
            Err(error) => {
                Self::clear_pending_admission(&mut inner);
                return Err(error);
            }
        };
        if let Err(error) = self.records.verify_record_window() {
            Self::clear_pending_admission(&mut inner);
            return Err(error);
        }
        if current_members != confirmation.member_epoch {
            Self::clear_pending_admission(&mut inner);
            return Err(GateError::unavailable(
                "the admission member epoch changed at the publication point",
            ));
        }
        self.publish_admission(&mut inner, admitted, now_ns, confirmation);
        inner
            .admitted
            .clone()
            .ok_or_else(|| GateError::unavailable("the admission was not published"))
    }

    fn clear_pending_admission(inner: &mut RuntimeInner) {
        inner.last_submission = None;
        inner.pending = None;
        inner.pending_submission = None;
        inner.pending_request_id = None;
        inner.pending_confirmation = None;
    }

    pub fn now_ns(&self) -> Result<u64, GateError> {
        let now = self.clock.now_ns();
        if now == 0 {
            Err(GateError::unavailable(
                "CLOCK_BOOTTIME is unavailable for physical gate evidence",
            ))
        } else {
            Ok(now)
        }
    }

    fn registrar_identity(&self, fresh: bool) -> Result<RegistrarIdentity, GateError> {
        let instance = if fresh {
            self.probe.unit_instance_fresh(&self.config.registrar_unit)
        } else {
            self.probe.unit_instance(&self.config.registrar_unit)
        }
        .map_err(|error| {
            GateError::unavailable(format!(
                "graph registrar unit {} is unavailable: {}",
                self.config.registrar_unit, error.detail
            ))
        })?;
        let generation = instance
            .active_generation()
            .map(str::to_string)
            .ok_or_else(|| {
                GateError::unavailable(format!(
                    "graph registrar unit {} has no active InvocationID",
                    self.config.registrar_unit
                ))
            })?;
        let uid = instance.main_pid.and_then(process_effective_uid);
        if let Some(expected_uid) = self.config.registrar_uid {
            if uid != Some(expected_uid) {
                return Err(GateError::unavailable(format!(
                    "graph registrar unit {} is not running as the configured uid {expected_uid}",
                    self.config.registrar_unit
                )));
            }
        }
        Ok(RegistrarIdentity {
            generation,
            main_pid: instance.main_pid,
            uid,
            start_ns: instance.exec_main_start_monotonic_ns,
        })
    }

    fn authority_identity(
        &self,
        fresh: bool,
    ) -> Result<(String, Option<u32>, Option<u64>), GateError> {
        let unit = &self.config.authority.authority_unit;
        let instance = if fresh {
            self.probe.unit_instance_fresh(unit)
        } else {
            self.probe.unit_instance(unit)
        }
        .map_err(|error| {
            GateError::unavailable(format!(
                "grant authority unit {unit} is unavailable: {}",
                error.detail
            ))
        })?;
        let generation = instance
            .active_generation()
            .map(str::to_string)
            .ok_or_else(|| {
                GateError::unavailable(format!(
                    "grant authority unit {unit} has no active InvocationID"
                ))
            })?;
        Ok((
            generation,
            instance.main_pid,
            instance.exec_main_start_monotonic_ns,
        ))
    }

    fn check_registrar_admission(
        binding: Option<&AdmissionBinding>,
        group_generation: &str,
        registrar: &RegistrarIdentity,
    ) -> Result<(), GateError> {
        let Some(binding) = binding else {
            return Ok(());
        };
        if binding.group_generation != group_generation {
            return Err(GateError::unavailable(
                "the supervisor admission binding names a different group",
            ));
        }
        if !is_hex32(&binding.supervisor)
            || binding.observed_at_ns == 0
            || binding.members.trim().is_empty()
            || binding.devices.trim().is_empty()
            || binding.connections.trim().is_empty()
        {
            return Err(GateError::unavailable(
                "the supervisor admission evidence is incomplete",
            ));
        }
        if binding.previous_group.as_deref() == Some(group_generation) {
            return Err(GateError::unavailable(
                "the supervisor admission evidence names the candidate as its own predecessor",
            ));
        }
        let Some(start_ns) = registrar.start_ns else {
            return Err(GateError::unavailable(
                "the registrar instance start time is unavailable for the admission binding",
            ));
        };
        if start_ns < binding.observed_at_ns {
            return Err(GateError::unavailable(
                "the live registrar instance predates the supervisor admission evidence",
            ));
        }
        let Some(expected) = &binding.registrar else {
            return Err(GateError::unavailable(
                "the admission binding does not carry a verified graph registrar member instance",
            ));
        };
        if expected.generation != registrar.generation
            || expected.main_pid != registrar.main_pid
            || expected.start_ns != Some(start_ns)
        {
            return Err(GateError::unavailable(
                "the live graph registrar instance is not a member bound to this admission",
            ));
        }
        Ok(())
    }

    fn check_authority_admission(
        binding: Option<&AdmissionBinding>,
        generation: &str,
        main_pid: Option<u32>,
        start_ns: Option<u64>,
    ) -> Result<(), GateError> {
        let Some(binding) = binding else {
            return Ok(());
        };
        if let Some(expected) = &binding.authority {
            if expected.generation != generation
                || expected.main_pid != main_pid
                || expected.start_ns != start_ns
            {
                return Err(GateError::unavailable(
                    "the live grant authority instance is not a member bound to this admission",
                ));
            }
        }
        Ok(())
    }

    fn check_member_proof_binding(
        &self,
        binding: &AdmissionBinding,
        group_generation: &str,
    ) -> Result<(), GateError> {
        let proof = self.inner.lock().unwrap().member_proof.clone();
        match (self.admission_members_source(), proof) {
            (None, None) => Ok(()),
            (Some(_), None) => Err(GateError::unavailable(
                "the protected same-admission member proof is missing",
            )),
            (None, Some(_)) => Err(GateError::unavailable(
                "the protected same-admission member source is unavailable",
            )),
            (Some(source), Some(proof)) => {
                source.verify_current(&proof)?;
                let projection = &proof.projection;
                if projection.group != group_generation
                    || projection.supervisor != binding.supervisor
                    || projection.audiod.main_pid != std::process::id()
                {
                    return Err(GateError::unavailable(
                        "the protected admission member proof belongs to another admission",
                    ));
                }
                let Some(registrar) = &binding.registrar else {
                    return Err(GateError::unavailable(
                        "the admission binding has no verified graph registrar member",
                    ));
                };
                let live = self.registrar_identity(true)?;
                if registrar.generation != live.generation || registrar.main_pid != live.main_pid {
                    return Err(GateError::unavailable(
                        "the graph registrar does not match the protected admission member proof",
                    ));
                }
                if projection.wireplumber.unit != WIREPLUMBER_UNIT
                    || projection.pipewire.unit != PIPEWIRE_UNIT
                {
                    return Err(GateError::unavailable(
                        "the protected admission member proof names a different fixed unit",
                    ));
                }
                Ok(())
            }
        }
    }

    fn confirm_exchange_snapshot(
        &self,
        candidate: &Candidate,
        snapshot: &CatalogSnapshot,
        group_generation: &str,
        graph_revision: u64,
    ) -> Result<(), GateError> {
        let request_id = self.ids.next();
        ensure_hex32(&request_id, "catalog readback request id")?;
        let request = candidate.to_request_json(&request_id)?;
        match self.transport.verify_online(
            &request,
            &request_id,
            group_generation,
            graph_revision,
        )? {
            ExchangeReadback::Current(current) => {
                if current != *snapshot {
                    return Err(GateError::unavailable(
                        "the directory authority returned a different catalog proof for this revision",
                    ));
                }
                Ok(())
            }
            ExchangeReadback::StaleRevision => Err(GateError::unavailable(
                "the directory authority accepted a newer graph revision; this confirmation is late",
            )),
        }
    }

    fn verify_exchange_publication(
        &self,
        admitted: &AdmittedGate,
    ) -> Result<(PublishedExchangeProof, Option<u64>), GateError> {
        let request_id = self.ids.next();
        ensure_hex32(&request_id, "catalog readback request id")?;
        let request = admitted.candidate.to_request_json(&request_id)?;
        match self.transport.verify_online(
            &request,
            &request_id,
            &admitted.group_generation,
            admitted.graph_revision,
        )? {
            ExchangeReadback::Current(snapshot) => {
                if snapshot == admitted.snapshot {
                    return Ok((PublishedExchangeProof::Current, None));
                }
                if snapshot.group_generation != admitted.group_generation {
                    return Ok((PublishedExchangeProof::FullLoss, None));
                }
                let proof = match Self::affected_by_catalog(admitted, &snapshot) {
                    Ok(affected) if affected.is_empty() => PublishedExchangeProof::Current,
                    Ok(affected) => PublishedExchangeProof::ScopedLoss(affected),
                    Err(_) => PublishedExchangeProof::FullLoss,
                };
                Ok((proof, None))
            }
            ExchangeReadback::StaleRevision => {
                // Stop every published capture path from committing media
                // before any second online readback. The next request can only
                // replay an already-accepted candidate idempotently; an
                // unaccepted revision must never be written as a probe.
                let hold_seq = self.raise_media_hold();
                Ok((self.reverify_accepted_exchange(admitted), Some(hold_seq)))
            }
        }
    }

    fn reverify_accepted_exchange(&self, admitted: &AdmittedGate) -> PublishedExchangeProof {
        let accepted = self.inner.lock().unwrap().last_accepted_exchange.clone();
        let Some((candidate, snapshot)) = accepted else {
            return PublishedExchangeProof::FullLoss;
        };
        if snapshot == admitted.snapshot
            || snapshot.group_generation != admitted.group_generation
            || snapshot.graph_revision <= admitted.graph_revision
        {
            return PublishedExchangeProof::FullLoss;
        }
        let request_id = self.ids.next();
        if ensure_hex32(&request_id, "catalog readback id").is_err() {
            return PublishedExchangeProof::FullLoss;
        }
        let request = match candidate.to_request_json(&request_id) {
            Ok(request) => request,
            Err(_) => return PublishedExchangeProof::FullLoss,
        };
        match self.transport.verify_online(
            &request,
            &request_id,
            &admitted.group_generation,
            snapshot.graph_revision,
        ) {
            Ok(ExchangeReadback::Current(confirmed)) if confirmed == snapshot => {
                if confirmed == admitted.snapshot {
                    PublishedExchangeProof::Current
                } else {
                    match Self::affected_by_catalog(admitted, &confirmed) {
                        Ok(affected) if affected.is_empty() => PublishedExchangeProof::Current,
                        Ok(affected) => PublishedExchangeProof::ScopedLoss(affected),
                        Err(_) => PublishedExchangeProof::FullLoss,
                    }
                }
            }
            _ => PublishedExchangeProof::FullLoss,
        }
    }

    fn active_publisher_generation_fresh(&self) -> Option<String> {
        self.probe
            .unit_instance_fresh(&self.config.gate.publisher_unit)
            .ok()
            .and_then(|instance| instance.active_generation().map(str::to_string))
    }

    fn push_candidate(inner: &mut RuntimeInner, record: GateCandidateRecord) {
        inner.diagnostics.candidates.push(record);
        let len = inner.diagnostics.candidates.len();
        if len > MAX_DIAGNOSTIC_CANDIDATES {
            inner
                .diagnostics
                .candidates
                .drain(..len - MAX_DIAGNOSTIC_CANDIDATES);
        }
    }

    fn push_loss(inner: &mut RuntimeInner, reason: &str, now_ns: u64) {
        inner.diagnostics.losses.push(GateLossRecord {
            reason: reason.to_string(),
            at_ns: now_ns,
        });
        let len = inner.diagnostics.losses.len();
        if len > MAX_DIAGNOSTIC_LOSSES {
            inner
                .diagnostics
                .losses
                .drain(..len - MAX_DIAGNOSTIC_LOSSES);
        }
    }

    fn push_key_event(inner: &mut RuntimeInner, event: GraphKeyEvent) {
        let slot = (event.kind.clone(), event.instance.clone());
        if event.action == "active" && !inner.reported_active.insert(slot) {
            return;
        }
        inner.diagnostics.key_events.push(event);
        let len = inner.diagnostics.key_events.len();
        if len > MAX_DIAGNOSTIC_KEY_EVENTS {
            inner
                .diagnostics
                .key_events
                .drain(..len - MAX_DIAGNOSTIC_KEY_EVENTS);
        }
    }

    fn invalidate(&self, inner: &mut RuntimeInner, reason: &str, now_ns: u64) -> GatePoll {
        let lost_endpoints = inner
            .admitted
            .as_ref()
            .map(|admitted| {
                admitted
                    .snapshot
                    .endpoints
                    .iter()
                    .map(|endpoint| (endpoint.endpoint_ref.clone(), reason.to_string()))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        inner.subscriptions.clear();
        inner.invalidated.clear();
        inner.media_hold = false;
        inner.media_hold_seq = None;
        inner.last_submission = None;
        inner.pending = None;
        inner.pending_submission = None;
        inner.pending_request_id = None;
        inner.pending_confirmation = None;
        Self::push_loss(inner, reason, now_ns);
        let statuses = inner
            .admitted
            .take()
            .map(|admitted| unknown_statuses(&admitted.snapshot, reason))
            .unwrap_or_default();
        inner.diagnostics.statuses = statuses.clone();
        GatePoll {
            statuses,
            lost_endpoints,
            admission_lost: Some(reason.to_string()),
        }
    }

    pub fn admit(
        &self,
        raw: &GraphSnapshot,
        group_generation: &str,
    ) -> Result<AdmittedGate, GateError> {
        let raw_copy = raw.clone();
        self.admit_with_reader(move || Ok(raw_copy.clone()), group_generation)
    }

    pub fn admit_with_reader<F>(
        &self,
        mut reader: F,
        group_generation: &str,
    ) -> Result<AdmittedGate, GateError>
    where
        F: FnMut() -> Result<GraphSnapshot, GateError>,
    {
        ensure_hex32(group_generation, "group_generation")?;
        let now_ns = self.now_ns()?;
        let _admit = self.admit_lock.lock().unwrap();
        let diagnostics_before = self.inner.lock().unwrap().diagnostics.candidates.len();
        let mut observed_raw: Option<GraphSnapshot> = None;
        let result = self.admit_inner(&mut reader, group_generation, now_ns, &mut observed_raw);
        if let Err(error) = &result {
            let mut inner = self.inner.lock().unwrap();
            if inner.diagnostics.candidates.len() == diagnostics_before {
                let graph_revision = inner.graph_revision;
                Self::push_candidate(
                    &mut inner,
                    GateCandidateRecord {
                        request_id: None,
                        group_generation: group_generation.to_string(),
                        graph_revision,
                        catalog_revision: None,
                        result: format!("rejected:{}:{}", error.code, error.detail),
                    },
                );
            }
            drop(inner);
            self.reject_pending_and_scope_published(
                &format!("admission_failed:{}:{}", error.code, error.detail),
                now_ns,
                observed_raw.as_ref(),
            );
        }
        result
    }

    /// Clears a rejected or stale pending admission and revokes only the
    /// published capture paths whose own proof actually changed. A candidate
    /// that fails confirmation never revokes a still-proven independent path.
    fn reject_pending_and_scope_published(
        &self,
        reason: &str,
        now_ns: u64,
        observed_raw: Option<&GraphSnapshot>,
    ) {
        let (published, had_pending, hold_seq_at_start) = {
            let mut inner = self.inner.lock().unwrap();
            let published = inner.admitted.clone();
            let had_pending = inner.pending.is_some();
            let hold_seq_at_start = inner.media_hold_seq;
            inner.last_submission = None;
            inner.pending = None;
            inner.pending_submission = None;
            inner.pending_request_id = None;
            inner.pending_confirmation = None;
            match published.as_ref() {
                Some(published) => {
                    let keys: Vec<String> = inner.subscriptions.keys().cloned().collect();
                    for key in keys {
                        let keep = published
                            .hardware_targets
                            .get(&key)
                            .map(|target| {
                                inner
                                    .subscriptions
                                    .get(&key)
                                    .map(|slot| &slot.target == target)
                                    .unwrap_or(false)
                            })
                            .unwrap_or(false);
                        if !keep {
                            inner.subscriptions.remove(&key);
                        }
                    }
                }
                None => inner.subscriptions.clear(),
            }
            (published, had_pending, hold_seq_at_start)
        };
        let Some(published) = published else {
            let mut inner = self.inner.lock().unwrap();
            if had_pending {
                Self::push_loss(&mut inner, &format!("admission_failed:{reason}"), now_ns);
            }
            return;
        };
        let mut affected: BTreeSet<String> = BTreeSet::new();
        let mut full_loss = false;

        if let Some(raw) = observed_raw {
            if raw_graph_fingerprint(raw) != published.raw_graph_fingerprint {
                affected.extend(affected_capture_endpoints(&published, raw));
            }
        }

        let binding = self.inner.lock().unwrap().admission.clone();
        match self.registrar_identity(true) {
            Ok(registrar) => {
                if Self::check_registrar_admission(
                    binding.as_ref(),
                    &published.group_generation,
                    &registrar,
                )
                .is_err()
                    || registrar.generation != published.registrar_generation
                    || registrar.main_pid != published.registrar_main_pid
                {
                    full_loss = true;
                } else {
                    match (
                        self.records.device_grants(),
                        self.records.graph_bindings_checked(registrar.uid),
                    ) {
                        (Ok(device), Ok(bindings)) => {
                            if bindings.group_generation != published.group_generation
                                || bindings.registrar_generation != published.registrar_generation
                            {
                                full_loss = true;
                            } else {
                                affected.extend(Self::affected_by_records(
                                    &published, &device, &bindings,
                                ));
                            }
                        }
                        _ => full_loss = true,
                    }
                }
            }
            Err(_) => full_loss = true,
        }

        if !full_loss {
            match self.authority_identity(true) {
                Ok((generation, main_pid, start_ns)) => {
                    if Self::check_authority_admission(
                        binding.as_ref(),
                        &generation,
                        main_pid,
                        start_ns,
                    )
                    .is_err()
                        || start_ns.is_none()
                        || generation != published.authority_generation
                        || main_pid != published.authority_main_pid
                    {
                        full_loss = true;
                    }
                }
                Err(_) => full_loss = true,
            }
        }

        if !full_loss {
            match self.records.catalog_snapshot() {
                Ok(copy) if copy == published.snapshot => {}
                Ok(copy) => match Self::affected_by_catalog(&published, &copy) {
                    Ok(more) => affected.extend(more),
                    Err(_) => full_loss = true,
                },
                Err(_) => full_loss = true,
            }
        }

        let mut own_hold = None;
        if !full_loss {
            match self.verify_exchange_publication(&published) {
                Ok((PublishedExchangeProof::Current, hold)) => own_hold = hold,
                Ok((PublishedExchangeProof::ScopedLoss(ids), hold)) => {
                    own_hold = hold;
                    affected.extend(ids);
                }
                Ok((PublishedExchangeProof::FullLoss, hold)) => {
                    own_hold = hold;
                    full_loss = true;
                }
                Err(_) => full_loss = true,
            }
        }

        let mut inner = self.inner.lock().unwrap();
        let same_published = inner
            .admitted
            .as_ref()
            .map(|current| {
                current.graph_revision == published.graph_revision
                    && current.group_generation == published.group_generation
            })
            .unwrap_or(false);
        if !same_published {
            return;
        }
        if full_loss {
            let _ = self.invalidate(&mut inner, reason, now_ns);
        } else {
            if !affected.is_empty() {
                self.mark_invalidated(&mut inner, &affected, reason, now_ns);
            } else {
                Self::push_loss(&mut inner, &format!("candidate_rejected:{reason}"), now_ns);
            }
            Self::clear_media_hold_if(&mut inner, hold_seq_at_start, own_hold);
        }
    }

    fn admit_inner<F>(
        &self,
        reader: &mut F,
        group_generation: &str,
        _now_ns: u64,
        observed_raw: &mut Option<GraphSnapshot>,
    ) -> Result<AdmittedGate, GateError>
    where
        F: FnMut() -> Result<GraphSnapshot, GateError>,
    {
        let raw = reader()?;
        *observed_raw = Some(raw.clone());
        let device = self.records.device_grants()?;
        let registrar = self.registrar_identity(true)?;
        let registrar_generation = registrar.generation.clone();
        let registrar_main_pid = registrar.main_pid;
        let registrar_uid = registrar.uid;
        let binding = self.inner.lock().unwrap().admission.clone();
        Self::check_registrar_admission(binding.as_ref(), group_generation, &registrar)?;
        if let Some(binding) = binding.as_ref() {
            self.check_member_proof_binding(binding, group_generation)?;
        }
        let bindings = self.records.graph_bindings_checked(registrar_uid)?;
        if device.grants.is_empty() {
            return Err(GateError::unavailable(
                "the current managed device grant record is empty",
            ));
        }
        if bindings.group_generation != group_generation {
            return Err(GateError::unavailable(
                "graph binding record group_generation is not the verified current group",
            ));
        }
        if bindings.registrar_generation != registrar_generation {
            return Err(GateError::unavailable(
                "graph binding record registrar_generation is not the live registrar instance",
            ));
        }
        let (authority_generation, authority_main_pid, authority_start_ns) =
            self.authority_identity(true)?;
        if authority_start_ns.is_none() {
            return Err(GateError::unavailable(
                "the grant authority instance start time is unavailable",
            ));
        }
        Self::check_authority_admission(
            binding.as_ref(),
            &authority_generation,
            authority_main_pid,
            authority_start_ns,
        )?;
        let raw_fingerprint = raw_graph_fingerprint(&raw);
        let records_fp = records_fingerprint(&device, &bindings);
        let (plan, candidate, revision, request_id, request, submission_fingerprint) = {
            let mut inner = self.inner.lock().unwrap();
            let RuntimeInner {
                allocator,
                software_refs,
                ..
            } = &mut *inner;
            let plan = build_local_plan(
                &raw,
                &device,
                &bindings,
                group_generation,
                allocator,
                software_refs,
                &*self.ids,
            );
            if let Some(loss) = plan_failure(&plan) {
                let graph_revision = inner.graph_revision;
                Self::push_candidate(
                    &mut inner,
                    GateCandidateRecord {
                        request_id: None,
                        group_generation: group_generation.to_string(),
                        graph_revision,
                        catalog_revision: None,
                        result: format!("rejected:unavailable:{loss}"),
                    },
                );
                return Err(GateError::unavailable(loss));
            }
            let candidate_preview = candidate_from_plan(&plan, group_generation, 0);
            let candidate_fingerprint = candidate_content_fingerprint(&candidate_preview);
            let submission_fingerprint =
                format!("{raw_fingerprint}:{records_fp}:{candidate_fingerprint}");
            let revision = match &inner.last_submission {
                Some((fingerprint, revision)) if fingerprint == &submission_fingerprint => {
                    *revision
                }
                _ => inner
                    .graph_revision
                    .checked_add(1)
                    .ok_or_else(|| GateError::unavailable("graph_revision overflow"))?,
            };
            let candidate = candidate_from_plan(&plan, group_generation, revision);
            candidate.validate()?;
            let request_id = self.ids.next();
            ensure_hex32(&request_id, "candidate request id")?;
            let request = candidate.to_request_json(&request_id)?;
            inner.graph_revision = revision;
            (
                plan,
                candidate,
                revision,
                request_id,
                request,
                submission_fingerprint,
            )
        };

        let snapshot =
            match self
                .transport
                .submit_candidate(&request, &request_id, group_generation, revision)
            {
                Ok(snapshot) => snapshot,
                Err(error) => {
                    let mut inner = self.inner.lock().unwrap();
                    inner.last_submission = None;
                    Self::push_candidate(
                        &mut inner,
                        GateCandidateRecord {
                            request_id: Some(request_id),
                            group_generation: group_generation.to_string(),
                            graph_revision: revision,
                            catalog_revision: None,
                            result: format!("rejected:{}:{}", error.code, error.detail),
                        },
                    );
                    return Err(error);
                }
            };
        self.inner.lock().unwrap().last_accepted_exchange =
            Some((candidate.clone(), snapshot.clone()));
        if let Err(error) =
            verify_snapshot_against_plan(&plan, &snapshot, group_generation, revision)
        {
            let mut inner = self.inner.lock().unwrap();
            inner.last_submission = None;
            Self::push_candidate(
                &mut inner,
                GateCandidateRecord {
                    request_id: Some(request_id),
                    group_generation: group_generation.to_string(),
                    graph_revision: revision,
                    catalog_revision: Some(snapshot.revision),
                    result: format!("snapshot_mismatch:{}", error.detail),
                },
            );
            return Err(error);
        }
        let copy = self.records.catalog_snapshot()?;
        if copy != snapshot {
            return Err(GateError::unavailable(
                "the protected catalog copy does not equal the accepted snapshot",
            ));
        }
        self.confirm_exchange_snapshot(&candidate, &snapshot, group_generation, revision)?;
        // Co-ordered admission readback: re-read the actual graph, both
        // protected records, the registrar and the directory authority, and
        // require an authenticated contemporary catalog answer.
        let observation =
            self.observe_external_admission(reader, binding.as_ref(), group_generation)?;
        let raw_after = observation.raw.clone();
        *observed_raw = Some(raw_after.clone());
        let expected = AdmissionExpected {
            group_generation,
            raw_graph_fingerprint: &raw_fingerprint,
            records_fingerprint: &records_fp,
            registrar_generation: &registrar_generation,
            registrar_main_pid,
            authority_generation: &authority_generation,
            authority_main_pid,
            catalog: &snapshot,
        };
        Self::validate_external_admission_observation(&expected, &observation)?;
        self.inner
            .lock()
            .unwrap()
            .history
            .verify_snapshot(&plan, &snapshot)?;

        let catalog_cards = catalog_card_by_graph_key(&snapshot);
        let mut card_refs = BTreeMap::new();
        let mut card_public_to_raw = BTreeMap::new();
        for local in &plan.cards {
            let catalog = catalog_cards.get(&local.graph_key).ok_or_else(|| {
                GateError::unavailable("catalog card mapping disappeared at admission")
            })?;
            card_refs.insert(local.raw_ref.id.clone(), catalog.card_ref.clone());
            card_public_to_raw.insert(catalog.card_ref.id.clone(), local.raw_ref.clone());
        }

        let mut capture_refs = BTreeMap::new();
        let mut capture_public_to_raw = BTreeMap::new();
        let mut hardware_by_key: BTreeMap<GraphKey, &CatalogEndpoint> = BTreeMap::new();
        let mut software_by_key: BTreeMap<GraphKey, &CatalogEndpoint> = BTreeMap::new();
        for endpoint in &snapshot.endpoints {
            match endpoint.kind {
                CatalogEndpointKind::Software => {
                    software_by_key.insert(endpoint.graph_endpoint.clone(), endpoint);
                }
                _ => {
                    hardware_by_key.insert(endpoint.graph_endpoint.clone(), endpoint);
                }
            }
        }
        for local in &plan.hardware {
            let catalog = hardware_by_key.get(&local.graph_key).ok_or_else(|| {
                GateError::unavailable("catalog hardware mapping disappeared at admission")
            })?;
            capture_refs.insert(local.raw_ref.id.clone(), catalog.endpoint_ref.clone());
            capture_public_to_raw.insert(catalog.endpoint_ref.id.clone(), local.raw_ref.clone());
        }
        for local in &plan.software {
            let catalog = software_by_key.get(&local.graph_key).ok_or_else(|| {
                GateError::unavailable("catalog software mapping disappeared at admission")
            })?;
            capture_refs.insert(local.raw_ref.id.clone(), catalog.endpoint_ref.clone());
            capture_public_to_raw.insert(catalog.endpoint_ref.id.clone(), local.raw_ref.clone());
        }

        let mut hardware_targets = BTreeMap::new();
        let mut applicability = BTreeMap::new();
        let mut upstream_microphones = BTreeMap::new();
        for endpoint in &snapshot.endpoints {
            match endpoint.kind {
                CatalogEndpointKind::HardwareMicrophone => {
                    let card = endpoint
                        .card_ref
                        .as_ref()
                        .and_then(|reference| {
                            snapshot
                                .cards
                                .iter()
                                .find(|card| &card.card_ref == reference)
                        })
                        .ok_or_else(|| {
                            GateError::unavailable(
                                "hardware microphone endpoint has no current card entry",
                            )
                        })?;
                    let source = endpoint.source.clone().ok_or_else(|| {
                        GateError::unavailable("hardware microphone endpoint has no proven source")
                    })?;
                    hardware_targets.insert(
                        endpoint.endpoint_ref.id.clone(),
                        GateTarget {
                            card: card.card_ref.clone(),
                            endpoint: endpoint.endpoint_ref.clone(),
                            source,
                        },
                    );
                    applicability.insert(
                        endpoint.endpoint_ref.id.clone(),
                        PhysicalGateApplicability::Unknown,
                    );
                }
                CatalogEndpointKind::HardwareNonMicrophone => {
                    applicability.insert(
                        endpoint.endpoint_ref.id.clone(),
                        PhysicalGateApplicability::NotApplicable,
                    );
                }
                CatalogEndpointKind::Software => {
                    upstream_microphones.insert(
                        endpoint.endpoint_ref.id.clone(),
                        endpoint.upstream_microphones.clone(),
                    );
                    let application = if endpoint.upstream_microphones.is_empty() {
                        PhysicalGateApplicability::NotApplicable
                    } else {
                        PhysicalGateApplicability::Unknown
                    };
                    applicability.insert(endpoint.endpoint_ref.id.clone(), application);
                }
            }
        }

        let admitted = AdmittedGate {
            group_generation: group_generation.to_string(),
            graph_revision: revision,
            catalog_revision: snapshot.revision,
            snapshot: snapshot.clone(),
            card_refs,
            capture_refs,
            card_public_to_raw,
            capture_public_to_raw,
            applicability,
            upstream_microphones,
            hardware_targets,
            statuses: BTreeMap::new(),
            candidate: candidate.clone(),
            raw_graph_fingerprint: raw_fingerprint,
            records_fingerprint: records_fp,
            registrar_generation: registrar_generation.clone(),
            registrar_main_pid,
            authority_generation: authority_generation.clone(),
            authority_main_pid,
            plan: plan.clone(),
            verified_raw: raw_after,
        };

        // The verified candidate is only a pending admission until the
        // co-ordered publication point commits it under `State` and the commit
        // gate. Pumps and polls observe the published `admitted` slot only.
        let mut inner = self.inner.lock().unwrap();
        if inner.graph_revision != revision {
            return Err(GateError::unavailable(
                "a newer candidate replaced this admission before it could be staged",
            ));
        }
        inner.pending = Some(admitted.clone());
        inner.pending_submission = Some((submission_fingerprint, revision));
        inner.pending_request_id = Some(request_id);
        inner.pending_confirmation = None;
        Ok(admitted)
    }

    /// Commits a verified pending admission at the publication point. This is
    /// a short, I/O-free operation; it must be called under the same commit gate
    /// that guards the `State` swap so no concurrent seal can interleave.
    fn publish_admission(
        &self,
        inner: &mut RuntimeInner,
        admitted: &AdmittedGate,
        now_ns: u64,
        confirmation: &PublicationConfirmation,
    ) {
        let Some((submission_fingerprint, revision)) = inner.pending_submission.clone() else {
            return;
        };
        if inner.pending_confirmation.as_ref() != Some(confirmation) {
            return;
        }
        let statuses = admitted.statuses.clone();
        let admitted = admitted.clone();
        Self::push_candidate(
            inner,
            GateCandidateRecord {
                request_id: inner.pending_request_id.clone(),
                group_generation: admitted.group_generation.clone(),
                graph_revision: revision,
                catalog_revision: Some(admitted.catalog_revision),
                result: "admitted".into(),
            },
        );
        inner.diagnostics.registrar_generation = Some(admitted.registrar_generation.clone());
        inner.diagnostics.last_snapshot_revision = Some(admitted.catalog_revision);
        inner.diagnostics.statuses = statuses.clone();
        inner.diagnostics.binding_generations.clear();
        for card in &admitted.plan.cards {
            inner.diagnostics.binding_generations.insert(
                format!("card:{}", card.raw_serial),
                card.binding_generation.clone(),
            );
        }
        for input in &admitted.plan.hardware {
            inner.diagnostics.binding_generations.insert(
                format!("input:{}", input.raw_serial),
                input.binding_generation.clone(),
            );
        }
        for instance in &admitted.plan.retired_instances {
            Self::push_key_event(
                inner,
                GraphKeyEvent {
                    kind: "graph_key".into(),
                    instance: instance.clone(),
                    action: "retired".into(),
                    at_ns: now_ns,
                },
            );
        }
        for card in &admitted.plan.cards {
            Self::push_key_event(
                inner,
                GraphKeyEvent {
                    kind: "card".into(),
                    instance: card.graph_key.instance.clone(),
                    action: "active".into(),
                    at_ns: now_ns,
                },
            );
        }
        for endpoint in &admitted.plan.hardware {
            Self::push_key_event(
                inner,
                GraphKeyEvent {
                    kind: "hardware_endpoint".into(),
                    instance: endpoint.graph_key.instance.clone(),
                    action: "active".into(),
                    at_ns: now_ns,
                },
            );
        }
        for endpoint in &admitted.plan.software {
            Self::push_key_event(
                inner,
                GraphKeyEvent {
                    kind: "software_endpoint".into(),
                    instance: endpoint.graph_key.instance.clone(),
                    action: "active".into(),
                    at_ns: now_ns,
                },
            );
        }
        let hardware_by_key: BTreeMap<GraphKey, &CatalogEndpoint> = admitted
            .snapshot
            .endpoints
            .iter()
            .filter(|endpoint| endpoint.kind != CatalogEndpointKind::Software)
            .map(|endpoint| (endpoint.graph_endpoint.clone(), endpoint))
            .collect();
        inner.diagnostics.upstream_comparisons = admitted
            .snapshot
            .endpoints
            .iter()
            .filter(|endpoint| endpoint.kind == CatalogEndpointKind::Software)
            .map(|endpoint| {
                let local = admitted
                    .plan
                    .software
                    .iter()
                    .find(|software| software.endpoint_ref == endpoint.endpoint_ref)
                    .map(|software| {
                        let mut refs = BTreeSet::new();
                        for graph_key in &software.upstream_graph_keys {
                            if let Some(hardware) = hardware_by_key.get(graph_key) {
                                if hardware.kind == CatalogEndpointKind::HardwareMicrophone {
                                    refs.insert(hardware.endpoint_ref.clone());
                                }
                            }
                        }
                        refs.into_iter().collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                let declared: BTreeSet<Ref> =
                    endpoint.upstream_microphones.iter().cloned().collect();
                let local_set: BTreeSet<Ref> = local.iter().cloned().collect();
                UpstreamComparison {
                    endpoint_ref: endpoint.endpoint_ref.clone(),
                    local_microphones: local,
                    catalog_microphones: endpoint.upstream_microphones.clone(),
                    matched: local_set == declared,
                }
            })
            .collect();
        if inner.diagnostics.upstream_comparisons.len() > MAX_UPSTREAM_COMPARISONS {
            let excess = inner.diagnostics.upstream_comparisons.len() - MAX_UPSTREAM_COMPARISONS;
            inner.diagnostics.upstream_comparisons.drain(..excess);
        }
        inner.history.record(&admitted.plan, &admitted.snapshot);
        inner.invalidated.clear();
        inner.media_hold = false;
        inner.media_hold_seq = None;
        inner.last_submission = Some((submission_fingerprint.clone(), revision));
        inner.pending = None;
        inner.pending_submission = None;
        inner.pending_request_id = None;
        inner.pending_confirmation = None;
        inner.admitted = Some(admitted);
    }

    fn mark_invalidated(
        &self,
        inner: &mut RuntimeInner,
        endpoint_ids: &BTreeSet<String>,
        reason: &str,
        now_ns: u64,
    ) {
        if endpoint_ids.is_empty() {
            return;
        }
        let mut changed = false;
        for endpoint_id in endpoint_ids {
            if !inner.invalidated.contains_key(endpoint_id) {
                changed = true;
            }
            inner
                .invalidated
                .entry(endpoint_id.clone())
                .or_insert_with(|| GateLossRecord {
                    reason: reason.to_string(),
                    at_ns: now_ns,
                });
            inner.subscriptions.remove(endpoint_id);
        }
        if let Some(admitted) = inner.admitted.as_mut() {
            for endpoint_id in endpoint_ids {
                if let Some(status) = admitted.statuses.get_mut(endpoint_id) {
                    let mut lost = EndpointGateStatus::unknown(
                        status.endpoint_ref.clone(),
                        status.upstream_microphones.clone(),
                        reason.to_string(),
                    );
                    lost.loss_at_ns = Some(now_ns);
                    *status = lost;
                }
            }
        }
        if changed {
            inner.last_submission = None;
            Self::push_loss(inner, reason, now_ns);
        }
    }

    fn endpoint_id_for_graph_key(
        snapshot: &CatalogSnapshot,
        graph_key: &GraphKey,
        software: bool,
    ) -> Option<String> {
        snapshot
            .endpoints
            .iter()
            .find(|endpoint| {
                &endpoint.graph_endpoint == graph_key
                    && (endpoint.kind == CatalogEndpointKind::Software) == software
            })
            .map(|endpoint| endpoint.endpoint_ref.id.clone())
    }

    fn record_dependent_ids(admitted: &AdmittedGate) -> BTreeSet<String> {
        let mut ids = BTreeSet::new();
        for hardware in &admitted.plan.hardware {
            if let Some(id) =
                Self::endpoint_id_for_graph_key(&admitted.snapshot, &hardware.graph_key, false)
            {
                ids.insert(id);
            }
        }
        for software in &admitted.plan.software {
            if software.upstream_graph_keys.is_empty() {
                continue;
            }
            if let Some(id) =
                Self::endpoint_id_for_graph_key(&admitted.snapshot, &software.graph_key, true)
            {
                ids.insert(id);
            }
        }
        ids
    }

    fn affected_by_records(
        admitted: &AdmittedGate,
        device: &DeviceGrantsRecord,
        bindings: &GraphBindingsRecord,
    ) -> BTreeSet<String> {
        let mut affected_graph_keys = BTreeSet::new();
        for card in &admitted.plan.cards {
            let current = bindings
                .card_by_serial(card.raw_serial)
                .filter(|binding| {
                    binding.grant == card.grant
                        && binding.device_instance == card.device_instance
                        && binding.binding_generation == card.binding_generation
                })
                .and_then(|binding| device.grant(&binding.grant))
                .map(|grant| grant.device_instance == card.device_instance)
                .unwrap_or(false);
            if !current {
                affected_graph_keys.insert(card.graph_key.clone());
            }
        }
        for hardware in &admitted.plan.hardware {
            let parent = admitted
                .plan
                .cards
                .iter()
                .find(|card| card.graph_key == hardware.graph_card);
            let current = parent
                .map(|card| {
                    !affected_graph_keys.contains(&card.graph_key)
                        && bindings
                            .input_by_serial(hardware.raw_serial)
                            .map(|binding| {
                                binding.card_serial == card.raw_serial
                                    && binding.actual_input == hardware.actual_input
                                    && binding.binding_generation == hardware.binding_generation
                            })
                            .unwrap_or(false)
                        && device
                            .grant(&card.grant)
                            .and_then(|grant| grant.input(&hardware.actual_input))
                            .map(|input| {
                                input.capability == hardware.capability
                                    && input.source == hardware.source
                            })
                            .unwrap_or(false)
                })
                .unwrap_or(false);
            if !current {
                affected_graph_keys.insert(hardware.graph_key.clone());
            }
        }
        let mut ids = BTreeSet::new();
        for hardware in &admitted.plan.hardware {
            if affected_graph_keys.contains(&hardware.graph_key)
                || affected_graph_keys.contains(&hardware.graph_card)
            {
                if let Some(id) =
                    Self::endpoint_id_for_graph_key(&admitted.snapshot, &hardware.graph_key, false)
                {
                    ids.insert(id);
                }
            }
        }
        for software in &admitted.plan.software {
            if software
                .upstream_graph_keys
                .iter()
                .any(|key| affected_graph_keys.contains(key))
            {
                if let Some(id) =
                    Self::endpoint_id_for_graph_key(&admitted.snapshot, &software.graph_key, true)
                {
                    ids.insert(id);
                }
            }
        }
        ids
    }

    fn affected_by_catalog(
        admitted: &AdmittedGate,
        copy: &CatalogSnapshot,
    ) -> Result<BTreeSet<String>, String> {
        if copy.group_generation != admitted.group_generation {
            return Err("catalog_copy_group_changed".into());
        }
        let old_cards: BTreeMap<GraphKey, &CatalogCard> = admitted
            .snapshot
            .cards
            .iter()
            .map(|card| (card.graph_card.clone(), card))
            .collect();
        let new_cards: BTreeMap<GraphKey, &CatalogCard> = copy
            .cards
            .iter()
            .map(|card| (card.graph_card.clone(), card))
            .collect();
        let changed_cards: BTreeSet<GraphKey> = old_cards
            .iter()
            .filter(|(key, old)| new_cards.get(*key).copied() != Some(**old))
            .map(|(key, _)| key.clone())
            .chain(
                old_cards
                    .keys()
                    .filter(|key| !new_cards.contains_key(*key))
                    .cloned(),
            )
            .collect();
        let old_endpoints: BTreeMap<GraphKey, &CatalogEndpoint> = admitted
            .snapshot
            .endpoints
            .iter()
            .map(|endpoint| (endpoint.graph_endpoint.clone(), endpoint))
            .collect();
        let new_endpoints: BTreeMap<GraphKey, &CatalogEndpoint> = copy
            .endpoints
            .iter()
            .map(|endpoint| (endpoint.graph_endpoint.clone(), endpoint))
            .collect();
        let mut affected = BTreeSet::new();
        let mut changed_hardware_keys = BTreeSet::new();
        for (key, old) in &old_endpoints {
            let changed = new_endpoints.get(key).copied() != Some(*old);
            let card_changed = old
                .graph_card
                .as_ref()
                .map(|card| changed_cards.contains(card))
                .unwrap_or(false);
            if changed || card_changed {
                affected.insert(old.endpoint_ref.id.clone());
                if old.kind != CatalogEndpointKind::Software {
                    changed_hardware_keys.insert(key.clone());
                }
            }
        }
        for (key, old) in &old_endpoints {
            if old.kind != CatalogEndpointKind::Software {
                continue;
            }
            let dependent = admitted
                .plan
                .software
                .iter()
                .find(|software| &software.graph_key == key)
                .map(|software| {
                    software
                        .upstream_graph_keys
                        .iter()
                        .any(|upstream| changed_hardware_keys.contains(upstream))
                })
                .unwrap_or(false);
            if dependent {
                affected.insert(old.endpoint_ref.id.clone());
            }
        }
        Ok(affected)
    }

    pub fn prepare_admission_for_publication<F>(
        &self,
        admitted: &AdmittedGate,
        reader: &mut F,
        group_generation: &str,
    ) -> Result<(GraphSnapshot, AdmittedGate), GateError>
    where
        F: FnMut() -> Result<GraphSnapshot, GateError>,
    {
        let mut observed_raw: Option<GraphSnapshot> = None;
        let result =
            self.prepare_admission_inner(admitted, reader, group_generation, &mut observed_raw);
        if let Err(error) = &result {
            let now_ns = self.now_ns().unwrap_or(0);
            self.reject_pending_and_scope_published(
                &format!("admission_prepare_rejected:{}", error.detail),
                now_ns,
                observed_raw.as_ref(),
            );
        }
        result
    }

    fn prepare_admission_inner<F>(
        &self,
        admitted: &AdmittedGate,
        reader: &mut F,
        group_generation: &str,
        observed_raw: &mut Option<GraphSnapshot>,
    ) -> Result<(GraphSnapshot, AdmittedGate), GateError>
    where
        F: FnMut() -> Result<GraphSnapshot, GateError>,
    {
        let (binding, pending_matches) = {
            let inner = self.inner.lock().unwrap();
            let matches = inner.graph_revision == admitted.graph_revision
                && inner
                    .pending
                    .as_ref()
                    .map(|pending| {
                        pending.graph_revision == admitted.graph_revision
                            && pending.snapshot == admitted.snapshot
                    })
                    .unwrap_or(false);
            (inner.admission.clone(), matches)
        };
        if !pending_matches {
            return Err(GateError::unavailable(
                "a newer candidate replaced this pending admission before preparation",
            ));
        }
        self.confirm_exchange_snapshot(
            &admitted.candidate,
            &admitted.snapshot,
            group_generation,
            admitted.graph_revision,
        )?;
        let observation =
            self.observe_external_admission(reader, binding.as_ref(), group_generation)?;
        *observed_raw = Some(observation.raw.clone());
        let expected = AdmissionExpected {
            group_generation,
            raw_graph_fingerprint: &admitted.raw_graph_fingerprint,
            records_fingerprint: &admitted.records_fingerprint,
            registrar_generation: &admitted.registrar_generation,
            registrar_main_pid: admitted.registrar_main_pid,
            authority_generation: &admitted.authority_generation,
            authority_main_pid: admitted.authority_main_pid,
            catalog: &admitted.snapshot,
        };
        Self::validate_external_admission_observation(&expected, &observation)?;
        let raw_after = observation.raw;
        let active_publisher = observation.publisher_generation;
        // Subscription preparation is external I/O and runs before the final
        // co-ordered confirmation read.
        self.prepare_pending_subscriptions(admitted, self.now_ns()?)?;
        let now_ns = self.now_ns()?;
        let mut inner = self.inner.lock().unwrap();
        if inner.graph_revision != admitted.graph_revision
            || inner
                .pending
                .as_ref()
                .map(|pending| pending.snapshot != admitted.snapshot)
                .unwrap_or(true)
        {
            return Err(GateError::unavailable(
                "a newer candidate replaced this pending admission before publication",
            ));
        }
        let statuses = compute_statuses(
            &mut inner,
            &admitted.snapshot,
            &admitted.hardware_targets,
            active_publisher.as_deref(),
            now_ns,
            self.config.gate.max_age_ns,
        );
        if let Some(pending) = inner.pending.as_mut() {
            pending.statuses = statuses.clone();
        }
        let mut updated = admitted.clone();
        updated.statuses = statuses;
        Ok((raw_after, updated))
    }

    /// Final co-ordered external confirmation before publication. This is the
    /// last external read on the commit path; a returned token can be consumed
    /// exactly once by `publish_pending_admission`.
    pub fn confirm_admission_for_publication<F>(
        &self,
        admitted: &AdmittedGate,
        reader: &mut F,
        group_generation: &str,
    ) -> Result<(GraphSnapshot, PublicationConfirmation), GateError>
    where
        F: FnMut() -> Result<GraphSnapshot, GateError>,
    {
        let mut observed_raw: Option<GraphSnapshot> = None;
        let result =
            self.confirm_admission_inner(admitted, reader, group_generation, &mut observed_raw);
        if let Err(error) = &result {
            let now_ns = self.now_ns().unwrap_or(0);
            self.reject_pending_and_scope_published(
                &format!("admission_confirmation_rejected:{}", error.detail),
                now_ns,
                observed_raw.as_ref(),
            );
        }
        result
    }

    fn confirm_admission_inner<F>(
        &self,
        admitted: &AdmittedGate,
        reader: &mut F,
        group_generation: &str,
        observed_raw: &mut Option<GraphSnapshot>,
    ) -> Result<(GraphSnapshot, PublicationConfirmation), GateError>
    where
        F: FnMut() -> Result<GraphSnapshot, GateError>,
    {
        let (binding, pending_matches, already_confirmed) = {
            let inner = self.inner.lock().unwrap();
            let matches = inner.graph_revision == admitted.graph_revision
                && inner
                    .pending
                    .as_ref()
                    .map(|pending| {
                        pending.graph_revision == admitted.graph_revision
                            && pending.snapshot == admitted.snapshot
                    })
                    .unwrap_or(false);
            (
                inner.admission.clone(),
                matches,
                inner.pending_confirmation.is_some(),
            )
        };
        if !pending_matches || already_confirmed {
            return Err(GateError::unavailable(
                "the pending admission was replaced or already confirmed",
            ));
        }
        // The authenticated directory reply is followed by a double external
        // observation boundary: every manager probe runs before the graph and
        // protected-record reads, and the same full observation must be
        // stable across the boundary before the token is minted.
        self.confirm_exchange_snapshot(
            &admitted.candidate,
            &admitted.snapshot,
            group_generation,
            admitted.graph_revision,
        )?;
        let expected = AdmissionExpected {
            group_generation,
            raw_graph_fingerprint: &admitted.raw_graph_fingerprint,
            records_fingerprint: &admitted.records_fingerprint,
            registrar_generation: &admitted.registrar_generation,
            registrar_main_pid: admitted.registrar_main_pid,
            authority_generation: &admitted.authority_generation,
            authority_main_pid: admitted.authority_main_pid,
            catalog: &admitted.snapshot,
        };
        let first = self.observe_external_admission(reader, binding.as_ref(), group_generation)?;
        *observed_raw = Some(first.raw.clone());
        Self::validate_external_admission_observation(&expected, &first)?;
        let second = self.observe_external_admission(reader, binding.as_ref(), group_generation)?;
        *observed_raw = Some(second.raw.clone());
        Self::validate_external_admission_observation(&expected, &second)?;
        let external_version = second.version(group_generation);
        if first.version(group_generation) != external_version {
            return Err(GateError::unavailable(
                "external admission facts changed across the final confirmation boundary",
            ));
        }
        let member_epoch = self.verify_member_proof_current()?;
        if member_epoch != external_version.member_epoch {
            return Err(GateError::unavailable(
                "the protected admission epoch changed during final confirmation",
            ));
        }
        let active_publisher = second.publisher_generation;
        let raw_after = second.raw;
        let request_id = self.ids.next();
        ensure_hex32(&request_id, "publication confirmation id")?;
        let now_ns = self.now_ns()?;
        let mut inner = self.inner.lock().unwrap();
        if inner.graph_revision != admitted.graph_revision
            || inner.admission != binding
            || inner
                .pending
                .as_ref()
                .map(|pending| {
                    pending.graph_revision != admitted.graph_revision
                        || pending.snapshot != admitted.snapshot
                        || pending.candidate != admitted.candidate
                })
                .unwrap_or(true)
            || inner.pending_confirmation.is_some()
        {
            return Err(GateError::unavailable(
                "the pending admission changed during the final confirmation",
            ));
        }
        let statuses = compute_statuses(
            &mut inner,
            &admitted.snapshot,
            &admitted.hardware_targets,
            active_publisher.as_deref(),
            now_ns,
            self.config.gate.max_age_ns,
        );
        if statuses != admitted.statuses {
            return Err(GateError::unavailable(
                "gate evidence changed during the final admission confirmation",
            ));
        }
        let confirmation = PublicationConfirmation {
            request_id,
            group_generation: admitted.group_generation.clone(),
            graph_revision: admitted.graph_revision,
            catalog_revision: admitted.catalog_revision,
            raw_graph_fingerprint: admitted.raw_graph_fingerprint.clone(),
            records_fingerprint: admitted.records_fingerprint.clone(),
            records_stamps: second.records_stamps.clone(),
            registrar_generation: admitted.registrar_generation.clone(),
            authority_generation: admitted.authority_generation.clone(),
            admission: binding,
            member_epoch,
            external_version,
        };
        inner.pending_confirmation = Some(confirmation.clone());
        Ok((raw_after, confirmation))
    }

    fn endpoint_status_allowed(status: &EndpointGateStatus) -> bool {
        status.applicability == PhysicalGateApplicability::NotApplicable
            || (status.applicability == PhysicalGateApplicability::Applicable
                && status.hardware_gate == Some(false))
    }

    /// Recomputes the published statuses from the current in-memory
    /// subscription state. Called under the admission lock so a packet that
    /// closes or loses an endpoint is reflected in `admitted.statuses` before
    /// the next subscription's external I/O can start.
    fn refresh_published_statuses(
        &self,
        inner: &mut RuntimeInner,
        admitted: &AdmittedGate,
        active_publisher: Option<&str>,
        now_ns: u64,
    ) {
        let statuses = compute_statuses(
            inner,
            &admitted.snapshot,
            &admitted.hardware_targets,
            active_publisher,
            now_ns,
            self.config.gate.max_age_ns,
        );
        if let Some(current) = inner.admitted.as_mut() {
            if current.graph_revision == admitted.graph_revision
                && current.snapshot == admitted.snapshot
            {
                current.statuses = statuses.clone();
            }
        }
        inner.diagnostics.statuses = statuses;
    }

    /// Collects every mutable external fact used by the publication token.
    /// The manager probes run first so a blocking probe is always followed by
    /// a fresh graph and protected-record read rather than a previously read
    /// snapshot.
    fn observe_external_admission<F>(
        &self,
        reader: &mut F,
        binding: Option<&AdmissionBinding>,
        group_generation: &str,
    ) -> Result<AdmissionExternalObservation, GateError>
    where
        F: FnMut() -> Result<GraphSnapshot, GateError>,
    {
        self.records.begin_record_window()?;
        let publisher_generation = self.active_publisher_generation_fresh();
        let registrar = self.registrar_identity(true)?;
        Self::check_registrar_admission(binding, group_generation, &registrar)?;
        if let Some(binding) = binding {
            self.check_member_proof_binding(binding, group_generation)?;
        }
        let (authority_generation, authority_main_pid, authority_start_ns) =
            self.authority_identity(true)?;
        Self::check_authority_admission(
            binding,
            &authority_generation,
            authority_main_pid,
            authority_start_ns,
        )?;
        if authority_start_ns.is_none() {
            return Err(GateError::unavailable(
                "the directory authority instance start time is unavailable",
            ));
        }
        let raw = reader()?;
        let (bindings, bindings_stamp) =
            self.records.graph_bindings_checked_stamped(registrar.uid)?;
        let (device, device_stamp) = self.records.device_grants_stamped()?;
        let (catalog, catalog_stamp) = self.records.catalog_snapshot_stamped()?;
        let member_epoch = self.verify_member_proof_current()?;
        Ok(AdmissionExternalObservation {
            raw,
            device,
            bindings,
            catalog,
            records_stamps: RecordStamps {
                device: device_stamp,
                bindings: bindings_stamp,
                catalog: catalog_stamp,
            },
            registrar,
            authority_generation,
            authority_main_pid,
            authority_start_ns,
            publisher_generation,
            member_epoch,
        })
    }

    fn validate_external_admission_observation(
        expected: &AdmissionExpected<'_>,
        observation: &AdmissionExternalObservation,
    ) -> Result<(), GateError> {
        if raw_graph_fingerprint(&observation.raw) != expected.raw_graph_fingerprint {
            return Err(GateError::unavailable(
                "the actual graph changed before admission publication",
            ));
        }
        if observation.registrar.generation != expected.registrar_generation
            || observation.registrar.main_pid != expected.registrar_main_pid
        {
            return Err(GateError::unavailable(
                "the registrar instance changed before admission publication",
            ));
        }
        if records_fingerprint(&observation.device, &observation.bindings)
            != expected.records_fingerprint
        {
            return Err(GateError::unavailable(
                "protected records changed before admission publication",
            ));
        }
        if observation.authority_start_ns.is_none()
            || observation.authority_generation != expected.authority_generation
            || observation.authority_main_pid != expected.authority_main_pid
        {
            return Err(GateError::unavailable(
                "the directory authority changed before admission publication",
            ));
        }
        if observation.bindings.group_generation != expected.group_generation
            || observation.bindings.registrar_generation != observation.registrar.generation
        {
            return Err(GateError::unavailable(
                "the admitted group or registrar no longer matches the verified admission",
            ));
        }
        if observation.catalog != *expected.catalog {
            return Err(GateError::unavailable(
                "the protected catalog copy changed before admission publication",
            ));
        }
        Ok(())
    }

    pub fn poll(&self, _now_ns: u64) -> GatePoll {
        let initial_now = match self.now_ns() {
            Ok(now_ns) => now_ns,
            Err(error) => {
                let mut inner = self.inner.lock().unwrap();
                return self.invalidate(&mut inner, &error.detail, 0);
            }
        };
        let (admitted, binding, hold_seq_at_start) = {
            let inner = self.inner.lock().unwrap();
            (
                inner.admitted.clone(),
                inner.admission.clone(),
                inner.media_hold_seq,
            )
        };
        let Some(admitted) = admitted else {
            return GatePoll::default();
        };
        let initial_statuses = admitted.statuses.clone();
        let invalidate = |reason: &str| -> GatePoll {
            let mut inner = self.inner.lock().unwrap();
            let stamp = self.now_ns().unwrap_or(initial_now);
            self.invalidate(&mut inner, reason, stamp)
        };
        if let Err(error) = self.verify_member_proof_current() {
            return invalidate(&error.detail);
        }
        if let Some(binding) = binding.as_ref() {
            if let Err(error) = self.check_member_proof_binding(binding, &admitted.group_generation)
            {
                return invalidate(&error.detail);
            }
        }
        let registrar = match self.registrar_identity(true) {
            Ok(identity) => identity,
            Err(error) => {
                return invalidate(&format!("registrar_unavailable:{}", error.detail));
            }
        };
        if let Err(error) = Self::check_registrar_admission(
            binding.as_ref(),
            &admitted.group_generation,
            &registrar,
        ) {
            return invalidate(&error.detail);
        }
        if registrar.generation != admitted.registrar_generation
            || registrar.main_pid != admitted.registrar_main_pid
        {
            return invalidate("registrar_generation_changed");
        }
        match self.authority_identity(true) {
            Ok((generation, pid, start_ns)) => {
                if Self::check_authority_admission(binding.as_ref(), &generation, pid, start_ns)
                    .is_err()
                    || start_ns.is_none()
                    || generation != admitted.authority_generation
                    || pid != admitted.authority_main_pid
                {
                    return invalidate("catalog_authority_generation_changed");
                }
            }
            Err(error) => {
                return invalidate(&format!("catalog_authority_unavailable:{}", error.detail));
            }
        }
        let (exchange_loss, own_hold) = match self.verify_exchange_publication(&admitted) {
            Ok((PublishedExchangeProof::Current, hold)) => (None, hold),
            Ok((PublishedExchangeProof::ScopedLoss(ids), hold)) => (Some(ids), hold),
            Ok((PublishedExchangeProof::FullLoss, _)) | Err(_) => {
                return invalidate("catalog_exchange_unavailable");
            }
        };
        let record_loss: Vec<(BTreeSet<String>, &'static str)> = match (
            self.records.device_grants(),
            self.records.graph_bindings_checked(registrar.uid),
        ) {
            (Ok(device), Ok(bindings)) => {
                if bindings.group_generation != admitted.group_generation
                    || bindings.registrar_generation != admitted.registrar_generation
                {
                    vec![(
                        Self::record_dependent_ids(&admitted),
                        "protected_record_group_changed",
                    )]
                } else {
                    let affected = Self::affected_by_records(&admitted, &device, &bindings);
                    if affected.is_empty() {
                        Vec::new()
                    } else {
                        vec![(affected, "protected_record_changed")]
                    }
                }
            }
            _ => vec![(
                Self::record_dependent_ids(&admitted),
                "protected_record_unavailable",
            )],
        };
        let catalog_loss = match self.records.catalog_snapshot() {
            Ok(copy) if copy == admitted.snapshot => None,
            Ok(copy) => match Self::affected_by_catalog(&admitted, &copy) {
                Ok(affected) => Some(vec![(affected, "catalog_copy_changed".to_string())]),
                Err(reason) => Some(vec![(Self::record_dependent_ids(&admitted), reason)]),
            },
            Err(_) => Some(vec![(
                Self::record_dependent_ids(&admitted),
                "catalog_copy_changed".to_string(),
            )]),
        };
        let active_publisher = self.active_publisher_generation_fresh();
        {
            let mut inner = self.inner.lock().unwrap();
            let Some(current) = inner.admitted.as_ref() else {
                return GatePoll::default();
            };
            if current.graph_revision != admitted.graph_revision
                || current.snapshot != admitted.snapshot
            {
                return GatePoll::default();
            }
            let observation_now = match self.now_ns() {
                Ok(now) => now,
                Err(error) => {
                    return self.invalidate(&mut inner, &error.detail, initial_now);
                }
            };
            if active_publisher.is_none() {
                for slot in inner.subscriptions.values_mut() {
                    slot.handle = None;
                    slot.state
                        .mark_loss("publisher_unavailable", observation_now);
                }
            }
            for (affected, reason) in record_loss {
                self.mark_invalidated(&mut inner, &affected, reason, observation_now);
            }
            if let Some(losses) = catalog_loss {
                for (affected, reason) in losses {
                    self.mark_invalidated(&mut inner, &affected, reason.as_str(), observation_now);
                }
            }
            if let Some(affected) = exchange_loss {
                if !affected.is_empty() {
                    self.mark_invalidated(
                        &mut inner,
                        &affected,
                        "catalog_revision_stale",
                        observation_now,
                    );
                }
            }
            Self::clear_media_hold_if(&mut inner, hold_seq_at_start, own_hold);
            self.refresh_published_statuses(
                &mut inner,
                &admitted,
                active_publisher.as_deref(),
                observation_now,
            );
        }
        // Poll subscription sockets without holding the admission lock: a
        // blocking probe or receive must never delay an emergency seal or a
        // pump's terminal media commit.
        let subscribed: Vec<String> = self
            .inner
            .lock()
            .unwrap()
            .subscriptions
            .keys()
            .cloned()
            .collect();
        let mut clock_loss: Option<String> = None;
        for endpoint_id in subscribed {
            let handle = {
                let mut inner = self.inner.lock().unwrap();
                match inner.subscriptions.get_mut(&endpoint_id) {
                    Some(slot) => slot.handle.take(),
                    None => None,
                }
            };
            let Some(mut handle) = handle else {
                continue;
            };
            let polled = handle.poll_state(Duration::ZERO);
            let received_at = self.now_ns();
            let mut inner = self.inner.lock().unwrap();
            {
                let Some(slot) = inner.subscriptions.get_mut(&endpoint_id) else {
                    continue;
                };
                if slot.handle.is_some() {
                    continue;
                }
                match polled {
                    Ok(None) => {
                        slot.handle = Some(handle);
                        match received_at {
                            Ok(now) => slot.state.expire(
                                now,
                                active_publisher.as_deref(),
                                self.config.gate.max_age_ns,
                            ),
                            Err(error) => {
                                clock_loss = Some(error.detail.clone());
                                slot.state.mark_loss("clock_unavailable", initial_now);
                            }
                        }
                    }
                    Ok(Some(packet)) => match received_at {
                        Ok(received_at_ns) => {
                            let generation = slot
                                .publisher_generation
                                .clone()
                                .or_else(|| handle.publisher_generation());
                            slot.publisher_generation = generation;
                            if slot
                                .state
                                .accept_packet(
                                    &packet,
                                    received_at_ns,
                                    active_publisher.as_deref(),
                                    self.config.gate.max_age_ns,
                                )
                                .is_ok()
                            {
                                slot.handle = Some(handle);
                            }
                        }
                        Err(error) => {
                            clock_loss = Some(error.detail.clone());
                            slot.state.mark_loss("clock_unavailable", initial_now);
                        }
                    },
                    Err(error) => {
                        let stamp = received_at.as_ref().copied().unwrap_or(initial_now);
                        slot.state
                            .mark_loss(format!("gate_error:{}", error.detail), stamp);
                    }
                }
            }
            let refresh_now = match self.now_ns() {
                Ok(now) => now,
                Err(error) => {
                    return self.invalidate(&mut inner, &error.detail, initial_now);
                }
            };
            self.refresh_published_statuses(
                &mut inner,
                &admitted,
                active_publisher.as_deref(),
                refresh_now,
            );
        }
        if let Err(error) = self.verify_member_proof_current() {
            return invalidate(&error.detail);
        }
        let mut inner = self.inner.lock().unwrap();
        let Some(current) = inner.admitted.as_ref() else {
            return GatePoll::default();
        };
        if current.graph_revision != admitted.graph_revision
            || current.snapshot != admitted.snapshot
        {
            return GatePoll::default();
        }
        if let Some(reason) = clock_loss {
            let stamp = self.now_ns().unwrap_or(initial_now);
            return self.invalidate(&mut inner, &reason, stamp);
        }
        let projection_now = match self.now_ns() {
            Ok(now) => now,
            Err(error) => {
                let stamp = self.now_ns().unwrap_or(initial_now);
                return self.invalidate(&mut inner, &error.detail, stamp);
            }
        };
        let statuses = compute_statuses(
            &mut inner,
            &admitted.snapshot,
            &admitted.hardware_targets,
            active_publisher.as_deref(),
            projection_now,
            self.config.gate.max_age_ns,
        );
        let mut lost_endpoints = Vec::new();
        for (id, status) in &statuses {
            let was_allowed = initial_statuses
                .get(id)
                .map(Self::endpoint_status_allowed)
                .unwrap_or(false);
            if was_allowed && !Self::endpoint_status_allowed(status) {
                lost_endpoints.push((
                    status.endpoint_ref.clone(),
                    status
                        .loss_reason
                        .clone()
                        .unwrap_or_else(|| "gate_closed".into()),
                ));
            }
        }
        if let Some(admitted_mut) = inner.admitted.as_mut() {
            admitted_mut.statuses = statuses.clone();
        }
        inner.diagnostics.statuses = statuses.clone();
        if statuses != initial_statuses {
            Self::push_loss(&mut inner, "gate_status_changed", projection_now);
        }
        GatePoll {
            statuses,
            lost_endpoints,
            admission_lost: None,
        }
    }
}

fn unknown_statuses(
    snapshot: &CatalogSnapshot,
    reason: &str,
) -> BTreeMap<String, EndpointGateStatus> {
    snapshot
        .endpoints
        .iter()
        .map(|endpoint| {
            let upstream = if endpoint.kind == CatalogEndpointKind::Software {
                endpoint.upstream_microphones.clone()
            } else {
                Vec::new()
            };
            (
                endpoint.endpoint_ref.id.clone(),
                EndpointGateStatus::unknown(
                    endpoint.endpoint_ref.clone(),
                    upstream,
                    reason.to_string(),
                ),
            )
        })
        .collect()
}

fn compute_statuses(
    inner: &mut RuntimeInner,
    snapshot: &CatalogSnapshot,
    targets: &BTreeMap<String, GateTarget>,
    active_publisher: Option<&str>,
    now_ns: u64,
    max_age_ns: u64,
) -> BTreeMap<String, EndpointGateStatus> {
    let mut statuses: BTreeMap<String, EndpointGateStatus> = BTreeMap::new();
    for endpoint in &snapshot.endpoints {
        if endpoint.kind != CatalogEndpointKind::HardwareMicrophone {
            continue;
        }
        let id = endpoint.endpoint_ref.id.clone();
        if let Some(loss) = inner.invalidated.get(&id) {
            let mut status = EndpointGateStatus::unknown(
                endpoint.endpoint_ref.clone(),
                Vec::new(),
                loss.reason.clone(),
            );
            status.subscription = "lost".into();
            status.loss_at_ns = Some(loss.at_ns);
            statuses.insert(id, status);
            continue;
        }
        let mut status =
            EndpointGateStatus::unknown(endpoint.endpoint_ref.clone(), Vec::new(), "no_evidence");
        status.subscription = "watching".into();
        if let Some(slot) = inner.subscriptions.get_mut(&id) {
            let valid = slot.state.valid_state(now_ns, active_publisher, max_age_ns);
            status.publisher_generation = slot.state.publisher_generation.clone();
            status.sequence = if slot.state.sequence > 0 {
                Some(slot.state.sequence)
            } else {
                None
            };
            status.observed_at_ns = slot.state.evidence_observed_at_ns;
            status.loss_reason = slot.state.loss_reason.clone();
            status.loss_at_ns = slot.state.loss_at_ns;
            match valid {
                Some(GateState::Open) => {
                    status.applicability = PhysicalGateApplicability::Applicable;
                    status.hardware_gate = Some(false);
                    status.state = Some(GateState::Open);
                    status.loss_reason = None;
                }
                Some(GateState::Blocked) => {
                    status.applicability = PhysicalGateApplicability::Applicable;
                    status.hardware_gate = Some(true);
                    status.state = Some(GateState::Blocked);
                    status.loss_reason = None;
                }
                _ => {
                    if status.loss_reason.is_none() {
                        status.loss_reason = Some("no_evidence".into());
                    }
                    status.subscription = "lost".into();
                }
            }
        } else {
            status.subscription = if targets.contains_key(&id) {
                "lost".into()
            } else {
                "not_subscribed".into()
            };
            status.loss_reason = Some("subscription_missing".into());
        }
        statuses.insert(id, status);
    }
    for endpoint in &snapshot.endpoints {
        if endpoint.kind == CatalogEndpointKind::HardwareMicrophone {
            continue;
        }
        let id = endpoint.endpoint_ref.id.clone();
        if let Some(loss) = inner.invalidated.get(&id) {
            let upstream = if endpoint.kind == CatalogEndpointKind::Software {
                endpoint.upstream_microphones.clone()
            } else {
                Vec::new()
            };
            let mut status = EndpointGateStatus::unknown(
                endpoint.endpoint_ref.clone(),
                upstream,
                loss.reason.clone(),
            );
            status.loss_at_ns = Some(loss.at_ns);
            statuses.insert(id, status);
            continue;
        }
        let status = match endpoint.kind {
            CatalogEndpointKind::HardwareNonMicrophone => EndpointGateStatus {
                endpoint_ref: endpoint.endpoint_ref.clone(),
                applicability: PhysicalGateApplicability::NotApplicable,
                hardware_gate: None,
                upstream_microphones: Vec::new(),
                state: None,
                publisher_generation: None,
                sequence: None,
                observed_at_ns: None,
                subscription: "not_applicable".into(),
                loss_reason: None,
                loss_at_ns: None,
            },
            CatalogEndpointKind::Software => {
                if endpoint.upstream_microphones.is_empty() {
                    EndpointGateStatus {
                        endpoint_ref: endpoint.endpoint_ref.clone(),
                        applicability: PhysicalGateApplicability::NotApplicable,
                        hardware_gate: None,
                        upstream_microphones: Vec::new(),
                        state: None,
                        publisher_generation: None,
                        sequence: None,
                        observed_at_ns: None,
                        subscription: "not_applicable".into(),
                        loss_reason: None,
                        loss_at_ns: None,
                    }
                } else {
                    let mut blocked = false;
                    let mut unknown = false;
                    for reference in &endpoint.upstream_microphones {
                        match statuses.get(&reference.id) {
                            Some(upstream)
                                if upstream.applicability
                                    == PhysicalGateApplicability::Applicable =>
                            {
                                if upstream.hardware_gate == Some(true) {
                                    blocked = true;
                                } else if upstream.hardware_gate.is_none() {
                                    unknown = true;
                                }
                            }
                            _ => unknown = true,
                        }
                    }
                    if blocked {
                        EndpointGateStatus {
                            endpoint_ref: endpoint.endpoint_ref.clone(),
                            applicability: PhysicalGateApplicability::Applicable,
                            hardware_gate: Some(true),
                            upstream_microphones: endpoint.upstream_microphones.clone(),
                            state: None,
                            publisher_generation: None,
                            sequence: None,
                            observed_at_ns: None,
                            subscription: "upstream".into(),
                            loss_reason: None,
                            loss_at_ns: None,
                        }
                    } else if unknown {
                        let mut status = EndpointGateStatus::unknown(
                            endpoint.endpoint_ref.clone(),
                            endpoint.upstream_microphones.clone(),
                            "upstream_gate_unavailable",
                        );
                        status.subscription = "upstream".into();
                        status
                    } else {
                        EndpointGateStatus {
                            endpoint_ref: endpoint.endpoint_ref.clone(),
                            applicability: PhysicalGateApplicability::Applicable,
                            hardware_gate: Some(false),
                            upstream_microphones: endpoint.upstream_microphones.clone(),
                            state: None,
                            publisher_generation: None,
                            sequence: None,
                            observed_at_ns: None,
                            subscription: "upstream".into(),
                            loss_reason: None,
                            loss_at_ns: None,
                        }
                    }
                }
            }
            CatalogEndpointKind::HardwareMicrophone => unreachable!(),
        };
        statuses.insert(id, status);
    }
    statuses
}

fn static_error_code(code: &str) -> &'static str {
    match code {
        "invalid_argument" => "invalid_argument",
        "protocol_mismatch" => "protocol_mismatch",
        "unsupported" => "unsupported",
        "not_authorized" => "not_authorized",
        "stale_revision" => "stale_revision",
        "conflict" => "conflict",
        "authority_unavailable" => "authority_unavailable",
        _ => "authority_unavailable",
    }
}

pub(crate) fn socket_int(
    fd: RawFd,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> Result<(), GateError> {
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
        return Err(GateError::unavailable(format!(
            "setsockopt({level}, {name}) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

pub(crate) fn poll_fd(
    fd: RawFd,
    events: libc::c_short,
    timeout: Duration,
) -> Result<bool, GateError> {
    let millis = timeout.as_millis().min(i32::MAX as u128) as libc::c_int;
    let mut descriptor = libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    loop {
        // SAFETY: descriptor is one valid pollfd.
        let ready = unsafe { libc::poll(&mut descriptor, 1, millis) };
        if ready < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(GateError::unavailable(format!("poll failed: {error}")));
        }
        if ready == 0 {
            return Ok(false);
        }
        if descriptor.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return Err(GateError::unavailable("socket peer closed"));
        }
        return Ok(true);
    }
}

pub(crate) fn connect_seqpacket(
    path: &Path,
    expected_uid: u32,
    expected_pid: Option<u32>,
    timeout: Duration,
) -> Result<(OwnedFd, crate::identity::PeerIdentity), GateError> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.len() >= 108 || bytes.contains(&0) {
        return Err(GateError::invalid(format!(
            "invalid socket path {}",
            path.display()
        )));
    }
    // SAFETY: fixed AF_UNIX / SOCK_SEQPACKET socket creation.
    let raw = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if raw < 0 {
        return Err(GateError::unavailable(format!(
            "socket creation failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: raw is freshly owned.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    socket_int(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PASSCRED, 1)?;
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (slot, byte) in address.sun_path.iter_mut().zip(bytes) {
        *slot = *byte as libc::c_char;
    }
    let address_len =
        (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1) as libc::socklen_t;
    // SAFETY: address is a valid NUL-terminated sockaddr_un.
    let connected = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&address as *const libc::sockaddr_un).cast(),
            address_len,
        )
    };
    if connected != 0 {
        let error = std::io::Error::last_os_error();
        if matches!(
            error.raw_os_error(),
            Some(libc::EINPROGRESS) | Some(libc::EAGAIN)
        ) {
            if !poll_fd(fd.as_raw_fd(), libc::POLLOUT, timeout)? {
                return Err(GateError::unavailable("socket connect timed out"));
            }
            let mut socket_error: libc::c_int = 0;
            let mut length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY: socket_error and length are writable.
            let rc = unsafe {
                libc::getsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_ERROR,
                    (&mut socket_error as *mut libc::c_int).cast(),
                    &mut length,
                )
            };
            if rc != 0 || socket_error != 0 {
                return Err(GateError::unavailable(format!(
                    "socket connect failed: {}",
                    std::io::Error::from_raw_os_error(socket_error)
                )));
            }
        } else {
            return Err(GateError::unavailable(format!(
                "socket {} connect failed: {error}",
                path.display()
            )));
        }
    }
    // SAFETY: restore blocking mode; receives are bounded with poll.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if flags >= 0 {
        // SAFETY: fcntl on an open descriptor.
        unsafe {
            libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK);
        }
    }
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: credentials and length are writable.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut length,
        )
    };
    if rc != 0 || credentials.pid <= 0 {
        return Err(GateError::unavailable(
            "SO_PEERCRED is unavailable for the private socket",
        ));
    }
    if credentials.uid != expected_uid {
        return Err(GateError::invalid(format!(
            "socket peer uid {} does not match the configured uid {expected_uid}",
            credentials.uid
        )));
    }
    if let Some(expected_pid) = expected_pid {
        if credentials.pid as u32 != expected_pid {
            return Err(GateError::invalid(format!(
                "socket peer pid {} does not match the configured unit MainPID {expected_pid}",
                credentials.pid
            )));
        }
    }
    let start_time = process_start_time(credentials.pid as u32)?;
    Ok((
        fd,
        crate::identity::PeerIdentity {
            pid: credentials.pid as u32,
            uid: credentials.uid,
            start_time,
        },
    ))
}

pub(crate) fn send_seqpacket(fd: RawFd, payload: &[u8]) -> Result<(), GateError> {
    loop {
        // SAFETY: payload is valid for its length and fd is an open socket.
        let sent = unsafe {
            libc::send(
                fd,
                payload.as_ptr().cast(),
                payload.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        if sent < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if matches!(error.raw_os_error(), Some(libc::EAGAIN)) {
                poll_fd(fd, libc::POLLOUT, Duration::from_millis(250))?;
                continue;
            }
            return Err(GateError::unavailable(format!(
                "private socket send failed: {error}"
            )));
        }
        if sent as usize != payload.len() {
            return Err(GateError::unavailable("short private socket send"));
        }
        return Ok(());
    }
}

pub(crate) fn recv_seqpacket(
    fd: RawFd,
    timeout: Duration,
) -> Result<Option<(Vec<u8>, crate::ipc::MessageCredentials)>, GateError> {
    if !poll_fd(fd, libc::POLLIN, timeout)? {
        return Ok(None);
    }
    let mut buffer = vec![0u8; MAX_PACKET_BYTES];
    let mut control = [0u64; 32];
    loop {
        let mut iov = libc::iovec {
            iov_base: buffer.as_mut_ptr().cast(),
            iov_len: buffer.len(),
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = control.len() * 8;
        // SAFETY: msg points to valid buffer and control storage.
        let received = unsafe { libc::recvmsg(fd, &mut msg, 0) };
        if received < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(GateError::unavailable(format!(
                "private socket recvmsg failed: {error}"
            )));
        }
        if received == 0 {
            return Err(GateError::unavailable(
                "private socket peer closed without a packet",
            ));
        }
        if msg.msg_flags & libc::MSG_CTRUNC != 0 {
            return Err(GateError::invalid(
                "private socket control message was truncated",
            ));
        }
        if msg.msg_flags & libc::MSG_TRUNC != 0 {
            return Err(GateError::invalid(
                "private socket packet exceeded the size limit",
            ));
        }
        let mut credentials = None;
        let mut descriptors = Vec::new();
        // SAFETY: control buffer is valid and filled by recvmsg.
        unsafe {
            let mut header = libc::CMSG_FIRSTHDR(&msg);
            while !header.is_null() {
                if (*header).cmsg_level == libc::SOL_SOCKET {
                    match (*header).cmsg_type {
                        libc::SCM_CREDENTIALS => {
                            let needed =
                                libc::CMSG_LEN(std::mem::size_of::<libc::ucred>() as u32) as usize;
                            if (*header).cmsg_len as usize >= needed {
                                let data = libc::CMSG_DATA(header).cast::<libc::ucred>();
                                let raw = std::ptr::read_unaligned(data);
                                if raw.pid > 0 {
                                    credentials = Some(crate::ipc::MessageCredentials {
                                        pid: raw.pid as u32,
                                        uid: raw.uid,
                                        gid: raw.gid,
                                    });
                                }
                            }
                        }
                        libc::SCM_RIGHTS => {
                            let data = libc::CMSG_DATA(header);
                            let bytes = (*header).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                            let count = bytes / std::mem::size_of::<RawFd>();
                            for index in 0..count {
                                let raw = std::ptr::read_unaligned(data.cast::<RawFd>().add(index));
                                descriptors.push(OwnedFd::from_raw_fd(raw));
                            }
                        }
                        _ => {}
                    }
                }
                header = libc::CMSG_NXTHDR(&msg, header);
            }
        }
        if !descriptors.is_empty() {
            // Closing the delivered descriptors before rejection is mandatory.
            drop(descriptors);
            return Err(GateError::invalid(
                "private socket packet carried a file descriptor",
            ));
        }
        let Some(credentials) = credentials else {
            return Err(GateError::unavailable(
                "private socket packet is missing SCM_CREDENTIALS",
            ));
        };
        buffer.truncate(received as usize);
        return Ok(Some((buffer, credentials)));
    }
}

pub(crate) fn verify_message_credentials(
    peer: &crate::identity::PeerIdentity,
    credentials: &crate::ipc::MessageCredentials,
) -> Result<(), GateError> {
    if credentials.pid != peer.pid || credentials.uid != peer.uid {
        return Err(GateError::invalid(
            "private socket packet subject does not match the connection peer",
        ));
    }
    match process_start_time(credentials.pid) {
        Ok(start_time) if start_time == peer.start_time => Ok(()),
        _ => Err(GateError::invalid(
            "private socket packet process instance no longer matches the connection peer",
        )),
    }
}

fn active_unit_with_pid(
    probe: &dyn SystemManagerProbe,
    unit: &str,
) -> Result<(String, u32), GateError> {
    let instance = probe.unit_instance_fresh(unit)?;
    let generation = instance.active_generation().ok_or_else(|| {
        GateError::unavailable(format!(
            "unit {unit} is not active with a fresh InvocationID"
        ))
    })?;
    let main_pid = instance
        .main_pid
        .ok_or_else(|| GateError::unavailable(format!("unit {unit} has no MainPID")))?;
    Ok((generation.to_string(), main_pid))
}

fn confirm_unit_unchanged(
    probe: &dyn SystemManagerProbe,
    unit: &str,
    generation: &str,
    main_pid: u32,
) -> Result<(), GateError> {
    let (current_generation, current_pid) = active_unit_with_pid(probe, unit)?;
    if current_generation != generation || current_pid != main_pid {
        return Err(GateError::unavailable(format!(
            "unit {unit} instance changed during the private exchange"
        )));
    }
    Ok(())
}

pub struct SocketGateTransport {
    config: PhysicalGateConfig,
    probe: Arc<dyn SystemManagerProbe>,
}

impl SocketGateTransport {
    pub fn new(config: PhysicalGateConfig, probe: Arc<dyn SystemManagerProbe>) -> Self {
        Self { config, probe }
    }

    fn exchange(&self, request: &[u8]) -> Result<ExchangeReply, GateError> {
        let authority = &self.config.authority;
        self.verify_self()?;
        verify_protected_socket(
            &authority.socket_path,
            authority.authority_uid,
            &authority.socket_group,
            0o660,
            Some(0o710),
        )?;
        let (generation, main_pid) = active_unit_with_pid(&*self.probe, &authority.authority_unit)?;
        let (fd, peer) = connect_seqpacket(
            &authority.socket_path,
            authority.authority_uid,
            Some(main_pid),
            Duration::from_millis(250),
        )?;
        send_seqpacket(fd.as_raw_fd(), request)?;
        let Some((body, credentials)) = recv_seqpacket(fd.as_raw_fd(), Duration::from_millis(500))?
        else {
            return Err(GateError::unavailable(
                "grant authority did not answer the candidate within the deadline",
            ));
        };
        verify_message_credentials(&peer, &credentials)?;
        confirm_unit_unchanged(
            &*self.probe,
            &authority.authority_unit,
            &generation,
            main_pid,
        )?;
        parse_exchange_reply(&body)
    }

    fn verify_self(&self) -> Result<(), GateError> {
        let instance = self
            .probe
            .unit_instance_fresh(&self.config.authority.audiod_unit)?;
        let generation = instance.active_generation().ok_or_else(|| {
            GateError::unavailable("audiod unit is not active with a fresh InvocationID")
        })?;
        let main_pid = instance
            .main_pid
            .ok_or_else(|| GateError::unavailable("audiod unit has no MainPID"))?;
        if main_pid != std::process::id() {
            return Err(GateError::unavailable(format!(
                "audiod unit MainPID {main_pid} does not match this process {}",
                std::process::id()
            )));
        }
        // SAFETY: geteuid has no side effects and no pointer arguments.
        let euid = unsafe { libc::geteuid() };
        if euid != self.config.authority.audiod_uid {
            return Err(GateError::unavailable(format!(
                "audiod effective uid {euid} does not match the protected deployment uid {}",
                self.config.authority.audiod_uid
            )));
        }
        if generation.is_empty() {
            return Err(GateError::unavailable("audiod invocation is empty"));
        }
        Ok(())
    }
}

impl GateTransport for SocketGateTransport {
    fn submit_candidate(
        &self,
        request: &[u8],
        expected_id: &str,
        expected_group: &str,
        expected_graph_revision: u64,
    ) -> Result<CatalogSnapshot, GateError> {
        match self.exchange(request)? {
            ExchangeReply::Error { id, code } => {
                if let Some(id) = id {
                    if id != expected_id {
                        return Err(GateError::invalid(
                            "grant authority error response id does not match the candidate",
                        ));
                    }
                }
                Err(GateError::new(static_error_code(&code), code))
            }
            ExchangeReply::Snapshot { id, snapshot } => {
                if id != expected_id {
                    return Err(GateError::invalid(
                        "grant authority snapshot id does not match the candidate",
                    ));
                }
                if snapshot.group_generation != expected_group {
                    return Err(GateError::unavailable(
                        "grant authority snapshot group_generation does not match the candidate",
                    ));
                }
                if snapshot.graph_revision != expected_graph_revision {
                    return Err(GateError::unavailable(
                        "grant authority snapshot graph_revision does not match the candidate",
                    ));
                }
                Ok(snapshot)
            }
        }
    }

    fn open_gate(&self, target: &GateTarget) -> Result<Box<dyn GateSubscriptionHandle>, GateError> {
        let gate = &self.config.gate;
        self.verify_self()?;
        verify_protected_socket(
            &gate.socket_path,
            gate.publisher_uid,
            &gate.socket_group,
            0o660,
            Some(0o710),
        )?;
        let (generation, main_pid) = active_unit_with_pid(&*self.probe, &gate.publisher_unit)?;
        let (fd, peer) = connect_seqpacket(
            &gate.socket_path,
            gate.publisher_uid,
            Some(main_pid),
            Duration::from_millis(250),
        )?;
        Ok(Box::new(SocketGateSubscription {
            fd,
            peer,
            probe: self.probe.clone(),
            publisher_unit: gate.publisher_unit.clone(),
            publisher_generation: generation,
            publisher_main_pid: main_pid,
            target: target.clone(),
        }))
    }

    fn verify_online(
        &self,
        request: &[u8],
        expected_id: &str,
        expected_group: &str,
        expected_graph_revision: u64,
    ) -> Result<ExchangeReadback, GateError> {
        match self.exchange(request)? {
            ExchangeReply::Error { id, code } => exchange_error_readback(&id, &code, expected_id),
            ExchangeReply::Snapshot { id, snapshot } => {
                if id != expected_id {
                    return Err(GateError::invalid(
                        "grant authority snapshot id does not match the readback",
                    ));
                }
                if snapshot.group_generation != expected_group {
                    return Err(GateError::unavailable(
                        "grant authority snapshot group_generation does not match the readback",
                    ));
                }
                if snapshot.graph_revision != expected_graph_revision {
                    return Err(GateError::unavailable(
                        "grant authority snapshot graph_revision does not match the readback",
                    ));
                }
                Ok(ExchangeReadback::Current(snapshot))
            }
        }
    }
}

fn exchange_error_readback(
    id: &Option<String>,
    code: &str,
    expected_id: &str,
) -> Result<ExchangeReadback, GateError> {
    if let Some(id) = id {
        if id != expected_id {
            return Err(GateError::invalid(
                "grant authority error response id does not match the readback",
            ));
        }
    }
    if code == "stale_revision" {
        if id.as_deref() != Some(expected_id) {
            return Err(GateError::invalid(
                "grant authority stale revision error does not echo the readback id",
            ));
        }
        Ok(ExchangeReadback::StaleRevision)
    } else {
        Err(GateError::new(static_error_code(code), code))
    }
}

struct SocketGateSubscription {
    fd: OwnedFd,
    peer: crate::identity::PeerIdentity,
    probe: Arc<dyn SystemManagerProbe>,
    publisher_unit: String,
    publisher_generation: String,
    publisher_main_pid: u32,
    target: GateTarget,
}

impl GateSubscriptionHandle for SocketGateSubscription {
    fn publisher_generation(&self) -> Option<String> {
        Some(self.publisher_generation.clone())
    }

    fn send_watch(&mut self, target: &GateTarget) -> Result<(), GateError> {
        if target != &self.target {
            return Err(GateError::invalid(
                "gate subscription target does not match the opened connection",
            ));
        }
        let bytes = target.encode()?;
        send_seqpacket(self.fd.as_raw_fd(), &bytes)
    }

    fn poll_state(&mut self, timeout: Duration) -> Result<Option<StatePacket>, GateError> {
        confirm_unit_unchanged(
            &*self.probe,
            &self.publisher_unit,
            &self.publisher_generation,
            self.publisher_main_pid,
        )?;
        let Some((body, credentials)) = recv_seqpacket(self.fd.as_raw_fd(), timeout)? else {
            return Ok(None);
        };
        verify_message_credentials(&self.peer, &credentials)?;
        let packet = parse_state_packet(&body)?;
        Ok(Some(packet))
    }
}

#[cfg(test)]
mod deployment_config_tests {
    use super::*;

    fn authority_config(include_bindings: bool) -> Vec<u8> {
        let mut value = serde_json::json!({
            "socket": {"path": "/run/luwe-gate/authority.sock", "group": "luwe-audio"},
            "authority": {"unit": "luwe-audio-grant-authority.service", "uid": 1201},
            "audiod": {"unit": "luwe-audiod.service", "uid": 1202},
            "publisher": {"unit": "luwe-audio-mic-gate.service", "uid": 1203},
            "grants_path": "/run/luwe-gate/catalog.json",
            "device_grants_path": "/run/luwe-gate/device-grants.json"
        });
        if include_bindings {
            value["graph_bindings_path"] = serde_json::json!("/run/luwe-gate/graph-bindings.json");
        }
        serde_json::to_vec(&value).unwrap()
    }

    fn gate_config() -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "socket": {"path": "/run/luwe-gate/gate.sock", "group": "luwe-audio"},
            "authority": {"unit": "luwe-audio-mic-gate.service"},
            "publisher": {"uid": 1203},
            "consumer": {"unit": "luwe-audiod.service", "uid": 1202},
            "catalog": {
                "socket": {"path": "/run/luwe-gate/authority.sock", "group": "luwe-audio"},
                "authority": {"unit": "luwe-audio-grant-authority.service", "uid": 1201}
            },
            "max_age_ns": 1_000_000_000u64,
            "refresh_ns": 100_000_000u64,
            "grants_path": "/run/luwe-gate/catalog.json",
            "sources": [{"source": "44444444444444444444444444444444", "gates": [{"gate": "test"}]}]
        }))
        .unwrap()
    }

    #[test]
    fn startup_accepts_legacy_config_without_graph_bindings_but_strict_parse_rejects_it() {
        let authority = authority_config(false);
        let gate = gate_config();
        assert!(PhysicalGateConfig::from_bytes(&authority, &gate).is_err());
        let config = PhysicalGateConfig::from_bytes_inner(&authority, &gate, true)
            .expect("startup path tolerates a legacy config without graph bindings");
        assert!(!config.authority.graph_bindings_configured);
        assert_eq!(config.authority.graph_bindings_path, PathBuf::new());
        assert_eq!(config.registrar_unit, WIREPLUMBER_UNIT);
        assert_eq!(config.registrar_uid, None);

        let strict = PhysicalGateConfig::from_bytes(&authority_config(true), &gate)
            .expect("a configured bindings path parses strictly");
        assert!(strict.authority.graph_bindings_configured);
    }

    #[test]
    fn migrated_authority_and_gate_examples_use_the_standalone_registrar() {
        let authority = include_bytes!("../packaging/examples/audio-grant-authority.json");
        let gate = include_bytes!("../packaging/examples/audio-mic-gate.json");
        let config = PhysicalGateConfig::from_bytes(authority, gate)
            .expect("the migrated authority and mic-gate examples parse");
        assert_eq!(config.registrar_unit, "luwe-audio-graph-registrar.service");
        assert_eq!(config.registrar_uid, Some(904));
        assert!(config.authority.graph_bindings_configured);
        assert_eq!(
            config.authority.graph_bindings_path,
            PathBuf::from("/run/luwe/audio-graph/bindings.json")
        );
        assert_eq!(
            config.authority.socket_path,
            PathBuf::from("/run/luwe/audio-grant/catalog.sock")
        );
        assert_eq!(
            config.gate.socket_path,
            PathBuf::from("/run/luwe/audio-mic-gate/control.sock")
        );
    }

    #[test]
    fn stale_revision_error_requires_the_readback_id_echo() {
        let expected = "0123456789abcdef0123456789abcdef";
        let missing = exchange_error_readback(&None, "stale_revision", expected)
            .expect_err("a stale revision without an id echo is not a valid readback");
        assert!(
            missing.detail.contains("echo"),
            "unexpected error: {missing:?}"
        );
        let wrong = exchange_error_readback(
            &Some("ffffffffffffffffffffffffffffffff".to_string()),
            "stale_revision",
            expected,
        )
        .expect_err("a stale revision for another request id is not this readback");
        assert!(
            wrong.detail.contains("does not match"),
            "unexpected error: {wrong:?}"
        );
        let accepted =
            exchange_error_readback(&Some(expected.to_string()), "stale_revision", expected)
                .expect("an echoed stale revision is a valid negative readback");
        assert!(matches!(accepted, ExchangeReadback::StaleRevision));
    }
}

#[cfg(test)]
mod protected_record_watch_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn temp_record_dir(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "luwe-audiod-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    #[test]
    fn protected_record_watch_detects_changes_after_it_was_armed() {
        let root = temp_record_dir("record-watch");
        let grantees = root.join("device-grants.json");
        let bindings = root.join("graph-bindings.json");
        std::fs::write(&grantees, b"one").unwrap();
        std::fs::write(&bindings, b"two").unwrap();

        let watch = ProtectedRecordWatch::arm(&[grantees.as_path(), bindings.as_path()]).unwrap();
        assert!(!watch.drain().unwrap(), "freshly armed watch must be quiet");

        let unrelated = root.join("unrelated.json");
        std::fs::write(&unrelated, b"ignore").unwrap();
        assert!(
            !watch.drain().unwrap(),
            "an unrelated file must not revoke observed records"
        );

        std::fs::write(&bindings, b"changed in place").unwrap();
        assert!(
            watch.drain().unwrap(),
            "an in-place write must be observed at the publication boundary"
        );

        let replacement = root.join("replacement");
        std::fs::write(&replacement, b"atomic replacement").unwrap();
        let watch = ProtectedRecordWatch::arm(&[grantees.as_path(), bindings.as_path()]).unwrap();
        std::fs::rename(&replacement, &grantees).unwrap();
        assert!(
            watch.drain().unwrap(),
            "an atomic rename must be observed at the publication boundary"
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
