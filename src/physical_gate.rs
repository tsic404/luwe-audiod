//! Managed audio grant catalog (v2), graph bindings and physical gate consumption.
//!
//! `luwe-audiod` only reads protected deployment records, submits graph
//! candidates to the grant authority, checks the returned snapshot against the
//! actual graph and records, and consumes v1 gate state for catalog-issued
//! hardware microphone endpoints. It never reads ALSA/firmware and never writes
//! the catalog or graph bindings records.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as Json};

use crate::adapters::GraphSnapshot;
use crate::identity::Clock;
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
    for (index, name) in components.iter().enumerate() {
        let last = index == last_index;
        let opened = open_no_follow_component(directory.as_raw_fd(), name, !last)?;
        let opened_metadata = protected_file_metadata(opened.as_raw_fd(), path)?;
        if !last {
            if !opened_metadata.file_type().is_dir()
                || opened_metadata.mode() & 0o022 != 0
                || (opened_metadata.uid() != 0
                    && expected_writer_uid != Some(opened_metadata.uid()))
            {
                return Err(GateError::invalid(format!(
                    "{} has an unsafe directory component {}",
                    path.display(),
                    name.to_string_lossy()
                )));
            }
            directory_uid = opened_metadata.uid();
            directory = std::fs::File::from(opened);
        } else {
            let file_uid = opened_metadata.uid();
            let allowed_uid = match expected_writer_uid {
                Some(uid) => uid,
                None if file_uid == 0 || file_uid == directory_uid => file_uid,
                None => {
                    return Err(GateError::invalid(format!(
                        "{} owner is not root or its protected parent",
                        path.display()
                    )))
                }
            };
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
) -> Result<Vec<u8>, GateError> {
    let (file, _metadata, _) = open_protected_file(path, expected_writer_uid)?;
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

pub fn read_protected_bytes(path: &Path) -> Result<Vec<u8>, GateError> {
    read_protected_file_bytes(path, None)
}

pub fn read_protected_bytes_for_writer(path: &Path, writer_uid: u32) -> Result<Vec<u8>, GateError> {
    read_protected_file_bytes(path, Some(writer_uid))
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
        let object = if allow_missing_bindings {
            exact_object_with_optional(
                &value,
                &[
                    "socket",
                    "authority",
                    "audiod",
                    "publisher",
                    "grants_path",
                    "device_grants_path",
                ],
                &["graph_bindings_path"],
                "authority_config",
            )?
        } else {
            exact_object(
                &value,
                &[
                    "socket",
                    "authority",
                    "audiod",
                    "publisher",
                    "grants_path",
                    "device_grants_path",
                    "graph_bindings_path",
                ],
                "authority_config",
            )?
        };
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
            ],
            "authority_config units",
        )?;
        require_distinct(
            &[authority_uid, audiod_uid, publisher_uid],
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
        Ok(Self {
            authority,
            gate,
            registrar_unit: WIREPLUMBER_UNIT.to_string(),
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
}

pub struct FileRecordSource {
    pub device_grants_path: PathBuf,
    pub graph_bindings_path: PathBuf,
    pub grants_path: Option<PathBuf>,
}

impl ProtectedRecordSource for FileRecordSource {
    fn device_grants(&self) -> Result<DeviceGrantsRecord, GateError> {
        if self.device_grants_path.as_os_str().is_empty() {
            return Err(GateError::unavailable(
                "device_grants_path is not configured",
            ));
        }
        let bytes = read_protected_bytes(&self.device_grants_path)?;
        DeviceGrantsRecord::from_bytes(&bytes)
    }

    fn graph_bindings(&self) -> Result<GraphBindingsRecord, GateError> {
        if self.graph_bindings_path.as_os_str().is_empty() {
            return Err(GateError::unavailable(
                "graph_bindings_path is not configured",
            ));
        }
        let bytes = read_protected_bytes(&self.graph_bindings_path)?;
        GraphBindingsRecord::from_bytes(&bytes)
    }

    fn graph_bindings_checked(
        &self,
        writer_uid: Option<u32>,
    ) -> Result<GraphBindingsRecord, GateError> {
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
        let bytes = read_protected_bytes_for_writer(&self.graph_bindings_path, writer_uid)?;
        GraphBindingsRecord::from_bytes(&bytes)
    }

    fn catalog_snapshot(&self) -> Result<CatalogSnapshot, GateError> {
        let path = self.grants_path.as_ref().ok_or_else(|| {
            GateError::unavailable("the protected catalog copy is not configured")
        })?;
        let bytes = read_protected_bytes(path)?;
        let value = parse_unique_json(&bytes)?;
        CatalogSnapshot::from_json(&value)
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
                _ => {}
            }
        }
        let instance = UnitInstance {
            unit: unit.to_string(),
            active: active_state.as_deref() == Some("active"),
            invocation_id,
            main_pid,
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

fn verify_snapshot_ref_rotation(
    plan: &LocalPlan,
    snapshot: &CatalogSnapshot,
    previous: Option<&AdmittedGate>,
) -> Result<(), GateError> {
    let Some(previous) = previous else {
        return Ok(());
    };
    let old_cards: BTreeMap<GraphKey, &CatalogCard> = previous
        .snapshot
        .cards
        .iter()
        .map(|card| (card.graph_card.clone(), card))
        .collect();
    let new_cards = catalog_card_by_graph_key(snapshot);
    for local in &plan.cards {
        let Some(old) = old_cards.get(&local.graph_key) else {
            continue;
        };
        let Some(previous_fingerprint) = previous.plan.object_fingerprints.get(&local.graph_key)
        else {
            continue;
        };
        let Some(current_fingerprint) = plan.object_fingerprints.get(&local.graph_key) else {
            continue;
        };
        let Some(new) = new_cards.get(&local.graph_key) else {
            continue;
        };
        if previous_fingerprint == current_fingerprint {
            if old.card_ref != new.card_ref {
                return Err(GateError::unavailable(
                    "catalog changed a card Ref without a proven object change",
                ));
            }
        } else if old.card_ref.generation == new.card_ref.generation {
            return Err(GateError::unavailable(
                "catalog reused a card Ref generation after the object binding changed",
            ));
        }
    }
    let old_endpoints: BTreeMap<GraphKey, &CatalogEndpoint> = previous
        .snapshot
        .endpoints
        .iter()
        .map(|endpoint| (endpoint.graph_endpoint.clone(), endpoint))
        .collect();
    let new_endpoints: BTreeMap<GraphKey, &CatalogEndpoint> = snapshot
        .endpoints
        .iter()
        .map(|endpoint| (endpoint.graph_endpoint.clone(), endpoint))
        .collect();
    for (graph_key, _) in plan
        .hardware
        .iter()
        .map(|item| (&item.graph_key, &item.raw_ref))
        .chain(
            plan.software
                .iter()
                .map(|item| (&item.graph_key, &item.raw_ref)),
        )
    {
        let Some(old) = old_endpoints.get(graph_key) else {
            continue;
        };
        let Some(previous_fingerprint) = previous.plan.object_fingerprints.get(graph_key) else {
            continue;
        };
        let Some(current_fingerprint) = plan.object_fingerprints.get(graph_key) else {
            continue;
        };
        let Some(new) = new_endpoints.get(graph_key) else {
            continue;
        };
        if previous_fingerprint == current_fingerprint {
            if old.endpoint_ref != new.endpoint_ref {
                return Err(GateError::unavailable(
                    "catalog changed an endpoint Ref without a proven object change",
                ));
            }
        } else if old.endpoint_ref.generation == new.endpoint_ref.generation {
            return Err(GateError::unavailable(
                "catalog reused an endpoint Ref generation after the object binding changed",
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Default)]
pub struct GatePoll {
    pub statuses: BTreeMap<String, EndpointGateStatus>,
    pub lost_endpoints: Vec<(Ref, String)>,
    pub admission_lost: Option<String>,
}

pub trait GateSubscriptionHandle: Send {
    fn publisher_generation(&self) -> Option<String>;
    fn send_watch(&mut self, target: &GateTarget) -> Result<(), GateError>;
    fn poll_state(&mut self, timeout: Duration) -> Result<Option<StatePacket>, GateError>;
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
    admitted: Option<AdmittedGate>,
    invalidated: BTreeMap<String, GateLossRecord>,
    subscriptions: BTreeMap<String, SubscriptionSlot>,
    diagnostics: GateDiagnostics,
    reported_active: BTreeSet<(String, String)>,
}

pub struct PhysicalGateRuntime {
    config: PhysicalGateConfig,
    probe: Arc<dyn SystemManagerProbe>,
    records: Arc<dyn ProtectedRecordSource>,
    transport: Arc<dyn GateTransport>,
    clock: Arc<dyn Clock>,
    ids: Arc<dyn IdGenerator>,
    inner: Mutex<RuntimeInner>,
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
            transport,
            clock,
            ids,
            inner: Mutex::new(RuntimeInner {
                allocator,
                software_refs: BTreeMap::new(),
                graph_revision: 0,
                last_submission: None,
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
        let _ = self.invalidate(&mut inner, reason, now_ns);
    }

    pub fn diagnostics(&self) -> GateDiagnostics {
        self.inner.lock().unwrap().diagnostics.clone()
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

    fn registrar_identity(
        &self,
        fresh: bool,
    ) -> Result<(String, Option<u32>, Option<u32>), GateError> {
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
        Ok((generation, instance.main_pid, uid))
    }

    fn authority_identity(&self, fresh: bool) -> Result<(String, Option<u32>), GateError> {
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
        Ok((generation, instance.main_pid))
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
        inner.last_submission = None;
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
        let mut inner = self.inner.lock().unwrap();
        let diagnostics_before = inner.diagnostics.candidates.len();
        let result = self.admit_inner(&mut inner, &mut reader, group_generation, now_ns);
        if let Err(error) = &result {
            let graph_revision = inner.graph_revision;
            if inner.diagnostics.candidates.len() == diagnostics_before {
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
            self.invalidate_admission_failure(&mut inner, error, now_ns);
        }
        result
    }

    fn invalidate_admission_failure(
        &self,
        inner: &mut RuntimeInner,
        error: &GateError,
        now_ns: u64,
    ) {
        let Some(admitted) = inner.admitted.clone() else {
            Self::push_loss(inner, &format!("admission_failed:{}", error.code), now_ns);
            inner.last_submission = None;
            return;
        };
        if let Ok((_, _, registrar_uid)) = self.registrar_identity(true) {
            if let (Ok(device), Ok(bindings)) = (
                self.records.device_grants(),
                self.records.graph_bindings_checked(registrar_uid),
            ) {
                let affected = Self::affected_by_records(&admitted, &device, &bindings);
                if !affected.is_empty() {
                    self.mark_invalidated(
                        inner,
                        &affected,
                        &format!("admission_failed:{}", error.code),
                        now_ns,
                    );
                    return;
                }
            }
        }
        let _ = self.invalidate(inner, &format!("admission_failed:{}", error.code), now_ns);
    }

    fn admit_inner<F>(
        &self,
        inner: &mut RuntimeInner,
        reader: &mut F,
        group_generation: &str,
        now_ns: u64,
    ) -> Result<AdmittedGate, GateError>
    where
        F: FnMut() -> Result<GraphSnapshot, GateError>,
    {
        let raw = reader()?;
        let device = self.records.device_grants()?;
        let (registrar_generation, registrar_main_pid, registrar_uid) =
            self.registrar_identity(true)?;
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
        let (authority_generation, authority_main_pid) = self.authority_identity(true)?;
        let raw_fingerprint = raw_graph_fingerprint(&raw);
        let records_fp = records_fingerprint(&device, &bindings);
        let plan = build_local_plan(
            &raw,
            &device,
            &bindings,
            group_generation,
            &mut inner.allocator,
            &mut inner.software_refs,
            &*self.ids,
        );
        if let Some(loss) = plan_failure(&plan) {
            let graph_revision = inner.graph_revision;
            Self::push_candidate(
                inner,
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
            Some((fingerprint, revision)) if fingerprint == &submission_fingerprint => *revision,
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

        let snapshot =
            match self
                .transport
                .submit_candidate(&request, &request_id, group_generation, revision)
            {
                Ok(snapshot) => snapshot,
                Err(error) => {
                    inner.last_submission = None;
                    Self::push_candidate(
                        inner,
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
        if let Err(error) =
            verify_snapshot_against_plan(&plan, &snapshot, group_generation, revision)
        {
            inner.last_submission = None;
            Self::push_candidate(
                inner,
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
        // A verified snapshot is only reusable at this revision for the same
        // complete submission. Any failure after this point forces a higher
        // revision on the next candidate.
        inner.last_submission = Some((submission_fingerprint.clone(), revision));
        // Co-ordered admission point: re-read the actual graph, both protected
        // records, the registrar and the directory authority. Nothing adopted
        // from the reply survives a change observed here.
        let raw_after = reader()?;
        let (registrar_after, registrar_main_pid_after, registrar_uid_after) =
            self.registrar_identity(true)?;
        let device_after = self.records.device_grants()?;
        let bindings_after = self.records.graph_bindings_checked(registrar_uid_after)?;
        let (authority_after, authority_main_pid_after) = self.authority_identity(true)?;
        if raw_graph_fingerprint(&raw_after) != raw_fingerprint
            || records_fingerprint(&device_after, &bindings_after) != records_fp
            || registrar_after != registrar_generation
            || registrar_main_pid_after != registrar_main_pid
            || authority_after != authority_generation
            || authority_main_pid_after != authority_main_pid
        {
            return Err(GateError::unavailable(
                "graph, protected records, registrar or authority changed during admission validation",
            ));
        }
        verify_snapshot_ref_rotation(&plan, &snapshot, inner.admitted.as_ref())?;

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

        let mut admitted = AdmittedGate {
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

        self.reconcile_subscriptions(inner, &admitted, now_ns)?;
        let active_publisher = self.active_publisher_generation_fresh();
        let now_ns = self.now_ns()?;
        let statuses = compute_statuses(
            inner,
            &admitted.snapshot,
            &admitted.hardware_targets,
            active_publisher.as_deref(),
            now_ns,
            self.config.gate.max_age_ns,
        );
        admitted.statuses = statuses;
        Self::push_candidate(
            inner,
            GateCandidateRecord {
                request_id: Some(request_id),
                group_generation: group_generation.to_string(),
                graph_revision: revision,
                catalog_revision: Some(snapshot.revision),
                result: "admitted".into(),
            },
        );
        inner.diagnostics.registrar_generation = Some(registrar_generation);
        inner.diagnostics.last_snapshot_revision = Some(snapshot.revision);
        inner.diagnostics.statuses = admitted.statuses.clone();
        inner.diagnostics.binding_generations.clear();
        for card in &bindings.cards {
            inner.diagnostics.binding_generations.insert(
                format!("card:{}", card.serial),
                card.binding_generation.clone(),
            );
        }
        for input in &bindings.inputs {
            inner.diagnostics.binding_generations.insert(
                format!("input:{}", input.serial),
                input.binding_generation.clone(),
            );
        }
        for instance in &plan.retired_instances {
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
        for card in &plan.cards {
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
        for endpoint in &plan.hardware {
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
        for endpoint in &plan.software {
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
        inner.diagnostics.upstream_comparisons = snapshot
            .endpoints
            .iter()
            .filter(|endpoint| endpoint.kind == CatalogEndpointKind::Software)
            .map(|endpoint| {
                let local = plan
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
        inner.invalidated.clear();
        inner.admitted = Some(admitted.clone());
        Ok(admitted)
    }

    fn reconcile_subscriptions(
        &self,
        inner: &mut RuntimeInner,
        admitted: &AdmittedGate,
        now_ns: u64,
    ) -> Result<(), GateError> {
        let desired = &admitted.hardware_targets;
        let mut keys: Vec<String> = inner.subscriptions.keys().cloned().collect();
        for key in keys.drain(..) {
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
        for (endpoint_id, target) in desired {
            if inner.invalidated.contains_key(endpoint_id) {
                inner.subscriptions.remove(endpoint_id);
                continue;
            }
            if inner.subscriptions.contains_key(endpoint_id) {
                continue;
            }
            let mut slot = SubscriptionSlot {
                target: target.clone(),
                state: GateSubscriptionState::new(target.clone(), now_ns),
                handle: None,
                publisher_generation: None,
            };
            match self.transport.open_gate(target) {
                Ok(mut handle) => {
                    let generation = handle.publisher_generation();
                    let watch_at_ns = match self.now_ns() {
                        Ok(watch_at_ns) => watch_at_ns,
                        Err(_) => {
                            slot.state.mark_loss("clock_unavailable", now_ns);
                            inner.subscriptions.insert(endpoint_id.clone(), slot);
                            continue;
                        }
                    };
                    slot.state.watch_sent_at_ns = watch_at_ns;
                    match handle.send_watch(target) {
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
            inner.subscriptions.insert(endpoint_id.clone(), slot);
        }
        Ok(())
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
        for (key, old) in &old_endpoints {
            let changed = new_endpoints.get(key).copied() != Some(*old);
            let card_changed = old
                .graph_card
                .as_ref()
                .map(|card| changed_cards.contains(card))
                .unwrap_or(false);
            if changed || card_changed {
                affected.insert(old.endpoint_ref.id.clone());
            }
        }
        Ok(affected)
    }

    pub fn recheck_admission_for_commit<F>(
        &self,
        admitted: &AdmittedGate,
        reader: &mut F,
        group_generation: &str,
    ) -> Result<(GraphSnapshot, AdmittedGate), GateError>
    where
        F: FnMut() -> Result<GraphSnapshot, GateError>,
    {
        let now_ns = self.now_ns()?;
        let mut inner = self.inner.lock().unwrap();
        let check = |inner: &RuntimeInner| -> Result<(), GateError> {
            if inner.graph_revision != admitted.graph_revision
                || inner
                    .admitted
                    .as_ref()
                    .map(|current| current.snapshot != admitted.snapshot)
                    .unwrap_or(true)
            {
                return Err(GateError::unavailable(
                    "a newer candidate replaced this admission before publication",
                ));
            }
            Ok(())
        };
        if let Err(error) = check(&inner) {
            inner.last_submission = None;
            let _ = self.invalidate(&mut inner, &error.detail, now_ns);
            return Err(error);
        }
        let raw_after = match reader() {
            Ok(raw) => raw,
            Err(error) => {
                inner.last_submission = None;
                let _ = self.invalidate(&mut inner, &error.detail, now_ns);
                return Err(error);
            }
        };
        let result = (|| -> Result<(), GateError> {
            if raw_graph_fingerprint(&raw_after) != admitted.raw_graph_fingerprint {
                return Err(GateError::unavailable(
                    "the actual graph changed before admission publication",
                ));
            }
            let (registrar_generation, registrar_main_pid, registrar_uid) =
                self.registrar_identity(true)?;
            if registrar_generation != admitted.registrar_generation
                || registrar_main_pid != admitted.registrar_main_pid
            {
                return Err(GateError::unavailable(
                    "the registrar instance changed before admission publication",
                ));
            }
            let bindings = self.records.graph_bindings_checked(registrar_uid)?;
            let device = self.records.device_grants()?;
            if records_fingerprint(&device, &bindings) != admitted.records_fingerprint {
                return Err(GateError::unavailable(
                    "protected records changed before admission publication",
                ));
            }
            let (authority_generation, authority_main_pid) = self.authority_identity(true)?;
            if authority_generation != admitted.authority_generation
                || authority_main_pid != admitted.authority_main_pid
            {
                return Err(GateError::unavailable(
                    "the directory authority changed before admission publication",
                ));
            }
            if group_generation != admitted.group_generation
                || bindings.group_generation != group_generation
                || bindings.registrar_generation != registrar_generation
            {
                return Err(GateError::unavailable(
                    "the admitted group or registrar no longer matches the verified admission",
                ));
            }
            Ok(())
        })();
        if let Err(error) = result {
            inner.last_submission = None;
            let _ = self.invalidate(&mut inner, &error.detail, now_ns);
            return Err(error);
        }
        let active_publisher = self.active_publisher_generation_fresh();
        let now_ns = self.now_ns()?;
        let statuses = compute_statuses(
            &mut inner,
            &admitted.snapshot,
            &admitted.hardware_targets,
            active_publisher.as_deref(),
            now_ns,
            self.config.gate.max_age_ns,
        );
        let mut updated = admitted.clone();
        updated.statuses = statuses.clone();
        inner.diagnostics.statuses = statuses;
        inner.admitted = Some(updated.clone());
        Ok((raw_after, updated))
    }

    pub fn poll(&self, _now_ns: u64) -> GatePoll {
        let now_ns = match self.now_ns() {
            Ok(now_ns) => now_ns,
            Err(error) => {
                let mut inner = self.inner.lock().unwrap();
                return self.invalidate(&mut inner, &error.detail, 0);
            }
        };
        let mut inner = self.inner.lock().unwrap();
        let Some(admitted) = inner.admitted.clone() else {
            return GatePoll::default();
        };
        let (registrar_now, registrar_pid, registrar_uid) = match self.registrar_identity(true) {
            Ok(identity) => identity,
            Err(error) => {
                return self.invalidate(
                    &mut inner,
                    &format!("registrar_unavailable:{}", error.detail),
                    now_ns,
                );
            }
        };
        if registrar_now != admitted.registrar_generation
            || registrar_pid != admitted.registrar_main_pid
        {
            return self.invalidate(&mut inner, "registrar_generation_changed", now_ns);
        }
        match self.authority_identity(true) {
            Ok((generation, pid))
                if generation == admitted.authority_generation
                    && pid == admitted.authority_main_pid => {}
            Ok(_) => {
                return self.invalidate(&mut inner, "catalog_authority_generation_changed", now_ns);
            }
            Err(error) => {
                return self.invalidate(
                    &mut inner,
                    &format!("catalog_authority_unavailable:{}", error.detail),
                    now_ns,
                );
            }
        }
        match (
            self.records.device_grants(),
            self.records.graph_bindings_checked(registrar_uid),
        ) {
            (Ok(device), Ok(bindings)) => {
                if bindings.group_generation != admitted.group_generation
                    || bindings.registrar_generation != admitted.registrar_generation
                {
                    return self.invalidate(&mut inner, "protected_record_group_changed", now_ns);
                }
                let affected = Self::affected_by_records(&admitted, &device, &bindings);
                self.mark_invalidated(&mut inner, &affected, "protected_record_changed", now_ns);
            }
            _ => {
                let affected = Self::record_dependent_ids(&admitted);
                self.mark_invalidated(
                    &mut inner,
                    &affected,
                    "protected_record_unavailable",
                    now_ns,
                );
            }
        }
        let active_publisher = self.active_publisher_generation_fresh();
        if active_publisher.is_none() {
            for slot in inner.subscriptions.values_mut() {
                slot.handle = None;
                slot.state.mark_loss("publisher_unavailable", now_ns);
            }
        }
        let subscribed: Vec<String> = inner.subscriptions.keys().cloned().collect();
        for endpoint_id in subscribed {
            let result = {
                let slot = inner.subscriptions.get_mut(&endpoint_id).unwrap();
                match slot.handle.as_mut() {
                    None => Err("subscription_closed".to_string()),
                    Some(handle) => match handle.poll_state(Duration::ZERO) {
                        Ok(None) => {
                            slot.state.expire(
                                now_ns,
                                active_publisher.as_deref(),
                                self.config.gate.max_age_ns,
                            );
                            Ok(())
                        }
                        Ok(Some(packet)) => {
                            let received_at_ns = self.now_ns().unwrap_or(now_ns);
                            let generation = slot
                                .publisher_generation
                                .clone()
                                .or_else(|| handle.publisher_generation());
                            slot.publisher_generation = generation;
                            slot.state.accept_packet(
                                &packet,
                                received_at_ns,
                                active_publisher.as_deref(),
                                self.config.gate.max_age_ns,
                            )
                        }
                        Err(error) => {
                            slot.state
                                .mark_loss(format!("gate_error:{}", error.detail), now_ns);
                            Err("gate_error".into())
                        }
                    },
                }
            };
            if result.is_err() {
                if let Some(slot) = inner.subscriptions.get_mut(&endpoint_id) {
                    slot.handle = None;
                }
            }
        }
        match self.records.catalog_snapshot() {
            Ok(copy) if copy == admitted.snapshot => {}
            Ok(copy) => match Self::affected_by_catalog(&admitted, &copy) {
                Ok(affected) => {
                    self.mark_invalidated(&mut inner, &affected, "catalog_copy_changed", now_ns);
                }
                Err(reason) => {
                    return self.invalidate(&mut inner, &reason, now_ns);
                }
            },
            Err(_) => {
                return self.invalidate(&mut inner, "catalog_copy_changed", now_ns);
            }
        }
        let now_ns = match self.now_ns() {
            Ok(now_ns) => now_ns,
            Err(error) => {
                return self.invalidate(&mut inner, &error.detail, 0);
            }
        };
        let statuses = compute_statuses(
            &mut inner,
            &admitted.snapshot,
            &admitted.hardware_targets,
            active_publisher.as_deref(),
            now_ns,
            self.config.gate.max_age_ns,
        );
        let mut lost_endpoints = Vec::new();
        for (id, status) in &statuses {
            let was_allowed = admitted
                .statuses
                .get(id)
                .map(|previous| {
                    previous.applicability == PhysicalGateApplicability::NotApplicable
                        || (previous.applicability == PhysicalGateApplicability::Applicable
                            && previous.hardware_gate == Some(false))
                })
                .unwrap_or(false);
            let is_allowed = status.applicability == PhysicalGateApplicability::NotApplicable
                || (status.applicability == PhysicalGateApplicability::Applicable
                    && status.hardware_gate == Some(false));
            if was_allowed && !is_allowed {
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
        if statuses != admitted.statuses {
            Self::push_loss(&mut inner, "gate_status_changed", now_ns);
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
        match parse_exchange_reply(&body)? {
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

        let strict = PhysicalGateConfig::from_bytes(&authority_config(true), &gate)
            .expect("a configured bindings path parses strictly");
        assert!(strict.authority.graph_bindings_configured);
    }
}
