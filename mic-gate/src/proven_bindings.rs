use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::config::ConfigError;
use crate::device_grants::DeviceGrantRecord;
use crate::ids::OpaqueId;
use crate::strict_json::{has_object_record_shape, parse_unique_value, Nullable};

pub const PROVEN_BINDING_RECORD_VERSION: u64 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindingDirection {
    Playback,
    Capture,
}

/// A card object the managed PipeWire backend actually opened under one
/// current managed device grant. `profile_revision` is the backend's opaque
/// token for the active profile or actual hardware source; a switch that
/// keeps `object.serial` changes it so the registrar renews the binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvenCardBinding {
    pub serial: u64,
    pub grant: OpaqueId,
    pub device_instance: OpaqueId,
    pub profile_revision: OpaqueId,
}

/// A capture input object the backend actually opened for a proven card,
/// anchored to the granted actual input and its explicit source nullability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvenInputBinding {
    pub serial: u64,
    pub card_serial: u64,
    pub actual_input: OpaqueId,
    pub direction: BindingDirection,
    pub source: Nullable<OpaqueId>,
    pub profile_revision: OpaqueId,
}

/// The protected proven-binding observation the managed PipeWire backend hands
/// to the registrar. Names, ALSA card numbers and node numbers are not part of
/// the contract; continuity comes only from the granted identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvenBindingRecord {
    pub v: u64,
    pub group_generation: OpaqueId,
    pub backend_generation: OpaqueId,
    pub cards: Vec<ProvenCardBinding>,
    pub inputs: Vec<ProvenInputBinding>,
}

impl ProvenBindingRecord {
    pub fn from_json(bytes: &[u8]) -> Result<Self, ConfigError> {
        let value = parse_unique_value(bytes)
            .map_err(|error| ConfigError::Json(error.message().to_string()))?;
        Self::from_value(value)
    }

    pub fn from_value(value: serde_json::Value) -> Result<Self, ConfigError> {
        if !has_object_record_shape(&value, &["cards", "inputs"]) {
            return Err(ConfigError::Json(
                "proven binding observation must be a JSON object with object card and input entries"
                    .into(),
            ));
        }
        let record: Self =
            serde_json::from_value(value).map_err(|error| ConfigError::Json(error.to_string()))?;
        record.validate()?;
        Ok(record)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.v != PROVEN_BINDING_RECORD_VERSION {
            return Err(invalid(
                "v",
                format!("proven binding record version must be {PROVEN_BINDING_RECORD_VERSION}"),
            ));
        }
        let mut card_serials: BTreeSet<u64> = BTreeSet::new();
        let mut grants: BTreeSet<OpaqueId> = BTreeSet::new();
        let mut devices: BTreeSet<OpaqueId> = BTreeSet::new();
        for (index, card) in self.cards.iter().enumerate() {
            let label = "cards";
            if !card_serials.insert(card.serial) {
                return Err(invalid(label, format!("cards[{index}].serial is repeated")));
            }
            if !grants.insert(card.grant) {
                return Err(invalid(label, format!("cards[{index}].grant is repeated")));
            }
            if !devices.insert(card.device_instance) {
                return Err(invalid(
                    label,
                    format!("cards[{index}].device_instance is repeated"),
                ));
            }
        }
        let mut input_serials: BTreeSet<u64> = BTreeSet::new();
        let mut actual_inputs: BTreeSet<OpaqueId> = BTreeSet::new();
        for (index, input) in self.inputs.iter().enumerate() {
            let label = "inputs";
            if input_serials.contains(&input.serial) || card_serials.contains(&input.serial) {
                return Err(invalid(
                    label,
                    format!("inputs[{index}].serial is not unique across the server objects"),
                ));
            }
            input_serials.insert(input.serial);
            if !card_serials.contains(&input.card_serial) {
                return Err(invalid(
                    label,
                    format!("inputs[{index}].card_serial does not name a card observation"),
                ));
            }
            if !actual_inputs.insert(input.actual_input) {
                return Err(invalid(
                    label,
                    format!("inputs[{index}].actual_input is repeated"),
                ));
            }
            if input.direction != BindingDirection::Capture {
                return Err(invalid(
                    label,
                    format!("inputs[{index}].direction must be capture"),
                ));
            }
        }
        Ok(())
    }

    pub fn verify_against_device_grants(
        &self,
        device_grants: &DeviceGrantRecord,
    ) -> Result<(), ConfigError> {
        for (index, card) in self.cards.iter().enumerate() {
            let Some(grant) = device_grants.grant(card.grant) else {
                return Err(invalid(
                    "cards",
                    format!("cards[{index}].grant is not a current managed device grant"),
                ));
            };
            if grant.device_instance != card.device_instance {
                return Err(invalid(
                    "cards",
                    format!("cards[{index}].device_instance does not match the current grant"),
                ));
            }
        }
        for (index, input) in self.inputs.iter().enumerate() {
            let card = self
                .cards
                .iter()
                .find(|card| card.serial == input.card_serial)
                .ok_or_else(|| {
                    invalid(
                        "inputs",
                        format!("inputs[{index}].card_serial does not name a card observation"),
                    )
                })?;
            let Some(grant) = device_grants.grant(card.grant) else {
                return Err(invalid(
                    "inputs",
                    format!("inputs[{index}].card_serial parent grant is not current"),
                ));
            };
            let Some(proven_input) = grant.input(input.actual_input) else {
                return Err(invalid(
                    "inputs",
                    format!(
                        "inputs[{index}].actual_input does not belong to the parent card grant"
                    ),
                ));
            };
            if input.source.as_ref() != proven_input.source.as_ref() {
                return Err(invalid(
                    "inputs",
                    format!("inputs[{index}].source does not match the proven device source"),
                ));
            }
        }
        Ok(())
    }
}

fn invalid(field: &'static str, reason: impl Into<String>) -> ConfigError {
    ConfigError::Invalid {
        field,
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(text: &str) -> OpaqueId {
        OpaqueId::parse(text).expect("identifier")
    }

    const GROUP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const BACKEND: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const GRANT: &str = "11111111111111111111111111111111";
    const DEVICE: &str = "22222222222222222222222222222222";
    const INPUT: &str = "33333333333333333333333333333333";
    const SOURCE: &str = "44444444444444444444444444444444";
    const PROFILE: &str = "55555555555555555555555555555555";

    fn record() -> ProvenBindingRecord {
        ProvenBindingRecord {
            v: PROVEN_BINDING_RECORD_VERSION,
            group_generation: id(GROUP),
            backend_generation: id(BACKEND),
            cards: vec![ProvenCardBinding {
                serial: 100,
                grant: id(GRANT),
                device_instance: id(DEVICE),
                profile_revision: id(PROFILE),
            }],
            inputs: vec![ProvenInputBinding {
                serial: 200,
                card_serial: 100,
                actual_input: id(INPUT),
                direction: BindingDirection::Capture,
                source: Nullable(Some(id(SOURCE))),
                profile_revision: id(PROFILE),
            }],
        }
    }

    #[test]
    fn valid_observation_round_trips_and_rejects_extra_or_duplicate_fields() {
        let sample = record();
        sample.validate().expect("valid");
        let bytes = serde_json::to_vec(&sample).expect("json");
        assert_eq!(
            ProvenBindingRecord::from_json(&bytes).expect("decode"),
            sample
        );

        let mut value = serde_json::to_value(record()).expect("json");
        value["cards"][0]["name"] = serde_json::json!("same-name-card");
        assert!(
            ProvenBindingRecord::from_json(&serde_json::to_vec(&value).expect("json")).is_err()
        );

        let mut value = serde_json::to_value(record()).expect("json");
        value["inputs"][0]
            .as_object_mut()
            .expect("object")
            .remove("source");
        assert!(
            ProvenBindingRecord::from_json(&serde_json::to_vec(&value).expect("json")).is_err(),
            "omitted source was accepted"
        );

        let text = serde_json::to_string(&record()).expect("json");
        let duplicated = text.replacen("\"v\":1", "\"v\":1,\"v\":1", 1);
        assert!(ProvenBindingRecord::from_json(duplicated.as_bytes()).is_err());
    }

    #[test]
    fn direction_serial_uniqueness_and_parent_references_are_enforced() {
        let mut playback = record();
        playback.inputs[0].direction = BindingDirection::Playback;
        assert!(playback.validate().is_err());

        let mut duplicate_serial = record();
        duplicate_serial.inputs[0].serial = 100;
        assert!(duplicate_serial.validate().is_err());

        let mut missing_parent = record();
        missing_parent.inputs[0].card_serial = 999;
        assert!(missing_parent.validate().is_err());

        let mut wrong_source = record();
        wrong_source.inputs[0].source = Nullable(None);
        assert!(
            wrong_source.validate().is_ok(),
            "null source is schema-valid"
        );
    }

    #[test]
    fn source_must_match_the_grant_and_device_instances_are_checked() {
        let grants_path = std::env::temp_dir().join(format!(
            "luwe-pb-grants-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let raw = format!(
            r#"{{
              "v": 1,
              "grants": [
                {{
                  "grant": "{GRANT}",
                  "device_instance": "{DEVICE}",
                  "inputs": [
                    {{ "actual_input": "{INPUT}", "capability": "microphone", "source": "{SOURCE}" }}
                  ]
                }}
              ]
            }}"#
        );
        std::fs::write(&grants_path, raw).expect("write");
        let grants = DeviceGrantRecord::from_json(&std::fs::read(&grants_path).expect("read"))
            .expect("grants");
        let _ = std::fs::remove_file(&grants_path);

        record()
            .verify_against_device_grants(&grants)
            .expect("proven association");

        let mut wrong_source = record();
        wrong_source.inputs[0].source = Nullable(None);
        assert!(wrong_source.verify_against_device_grants(&grants).is_err());

        let mut wrong_instance = record();
        wrong_instance.cards[0].device_instance = id("99999999999999999999999999999999");
        assert!(wrong_instance
            .verify_against_device_grants(&grants)
            .is_err());
    }
}
