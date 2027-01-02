use std::collections::BTreeSet;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::{
    open_verified_parent_with_policy, read_protected_bytes, remove_protected_file,
    write_protected_file, write_protected_file_with_policy, AncestorOwnerPolicy, ConfigError,
};
use crate::device_grants::DeviceGrantRecord;
use crate::ids::OpaqueId;
use crate::strict_json::{has_object_record_shape, parse_unique_value};

pub const GRAPH_BINDING_RECORD_VERSION: u64 = 1;
pub const GRAPH_BINDINGS_FILE_MODE: u32 = 0o640;

/// One current card binding from the managed PipeWire server. `binding_generation`
/// changes whenever the binding or its actual source changes, including a
/// profile switch that keeps `object.serial`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphCardBinding {
    pub serial: u64,
    pub grant: OpaqueId,
    pub device_instance: OpaqueId,
    pub binding_generation: OpaqueId,
}

/// One current hardware capture input binding whose `card_serial` names its
/// real parent card binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphInputBinding {
    pub serial: u64,
    pub card_serial: u64,
    pub actual_input: OpaqueId,
    pub binding_generation: OpaqueId,
}

/// The v1 protected graph binding record written only by the managed graph
/// registrar at `graph_bindings_path`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphBindingRecord {
    pub v: u64,
    pub group_generation: OpaqueId,
    pub registrar_generation: OpaqueId,
    pub cards: Vec<GraphCardBinding>,
    pub inputs: Vec<GraphInputBinding>,
}

impl GraphBindingRecord {
    pub fn from_json(bytes: &[u8]) -> Result<Self, ConfigError> {
        let value = parse_unique_value(bytes)
            .map_err(|error| ConfigError::Json(error.message().to_string()))?;
        if !has_object_record_shape(&value, &["cards", "inputs"]) {
            return Err(ConfigError::Json(
                "graph binding record must be a JSON object with object card and input entries"
                    .into(),
            ));
        }
        let record: Self =
            serde_json::from_value(value).map_err(|error| ConfigError::Json(error.to_string()))?;
        record.validate()?;
        Ok(record)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.v != GRAPH_BINDING_RECORD_VERSION {
            return Err(invalid(
                "v",
                format!("graph binding record version must be {GRAPH_BINDING_RECORD_VERSION}"),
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
                    format!("inputs[{index}].card_serial does not name a card binding"),
                ));
            }
            if !actual_inputs.insert(input.actual_input) {
                return Err(invalid(
                    label,
                    format!("inputs[{index}].actual_input is repeated"),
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
                        format!("inputs[{index}].card_serial does not name a card binding"),
                    )
                })?;
            let Some(grant) = device_grants.grant(card.grant) else {
                return Err(invalid(
                    "inputs",
                    format!("inputs[{index}].card_serial parent grant is not current"),
                ));
            };
            if grant.input(input.actual_input).is_none() {
                return Err(invalid(
                    "inputs",
                    format!(
                        "inputs[{index}].actual_input does not belong to the parent card grant"
                    ),
                ));
            }
        }
        Ok(())
    }

    pub fn card(&self, serial: u64) -> Option<&GraphCardBinding> {
        self.cards.iter().find(|card| card.serial == serial)
    }

    pub fn card_for_grant_and_instance(
        &self,
        grant: OpaqueId,
        device_instance: OpaqueId,
    ) -> Option<&GraphCardBinding> {
        self.cards
            .iter()
            .find(|card| card.grant == grant && card.device_instance == device_instance)
    }

    pub fn input_for_card_and_actual_input(
        &self,
        card_serial: u64,
        actual_input: OpaqueId,
    ) -> Option<&GraphInputBinding> {
        self.inputs
            .iter()
            .find(|input| input.card_serial == card_serial && input.actual_input == actual_input)
    }
}

fn invalid(field: &'static str, reason: impl Into<String>) -> ConfigError {
    ConfigError::Invalid {
        field,
        reason: reason.into(),
    }
}

/// Read the protected graph binding record without following symlinks. The
/// record must belong to the registrar unit; readers only accept a complete
/// current record.
pub fn load_protected_graph_bindings(
    path: &Path,
    expected_owner_uid: u32,
) -> Result<GraphBindingRecord, ConfigError> {
    let bytes = read_protected_bytes(path, expected_owner_uid)?;
    GraphBindingRecord::from_json(&bytes)
}

/// Holds a shared (reader/commit) or exclusive (writer) advisory lock on the
/// verified protected parent directory. The registrar takes the exclusive
/// lock for every replacement or removal; the grant authority holds the
/// shared lock across its registration-point readback and commit so a
/// withdrawal or replacement cannot interleave between the final readback
/// and the committed snapshot.
pub struct GraphBindingsLock {
    _directory: OwnedFd,
}

pub fn lock_protected_graph_bindings(
    path: &Path,
    expected_owner_uid: u32,
    exclusive: bool,
) -> Result<GraphBindingsLock, ConfigError> {
    lock_protected_graph_bindings_with_policy(
        path,
        expected_owner_uid,
        exclusive,
        AncestorOwnerPolicy::Production,
    )
}

pub fn lock_protected_graph_bindings_with_policy(
    path: &Path,
    expected_owner_uid: u32,
    exclusive: bool,
    policy: AncestorOwnerPolicy,
) -> Result<GraphBindingsLock, ConfigError> {
    let (directory, _) = open_verified_parent_with_policy(path, expected_owner_uid, policy)?;
    let operation = if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    };
    loop {
        if unsafe { libc::flock(directory.as_raw_fd(), operation) } == 0 {
            return Ok(GraphBindingsLock {
                _directory: directory,
            });
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(ConfigError::Io(error.to_string()));
    }
}

/// Atomically replace the single protected graph binding record. Only the
/// registrar calls this; the containing directory must not be replaceable or
/// writable by another identity.
pub fn write_protected_graph_bindings(
    path: &Path,
    expected_owner_uid: u32,
    record: &GraphBindingRecord,
) -> Result<(), ConfigError> {
    record.validate()?;
    let mut payload =
        serde_json::to_vec_pretty(record).map_err(|error| ConfigError::Json(error.to_string()))?;
    payload.push(b'\n');
    let _lock = lock_protected_graph_bindings(path, expected_owner_uid, true)?;
    write_protected_file(path, expected_owner_uid, GRAPH_BINDINGS_FILE_MODE, &payload)
}

/// Remove the record after the registrar loses proof or withdraws bindings.
/// A missing file is already fail-closed and is not an error.
pub fn remove_protected_graph_bindings(
    path: &Path,
    expected_owner_uid: u32,
) -> Result<(), ConfigError> {
    let _lock = lock_protected_graph_bindings(path, expected_owner_uid, true)?;
    remove_protected_file(path, expected_owner_uid)
}

/// Integration fixtures running inside an unprivileged user namespace cannot
/// observe the initial namespace's host root. Production entry points always
/// use the strict owner policy; these helpers keep that test-only allowance
/// out of the production path.
#[doc(hidden)]
pub fn write_protected_graph_bindings_in_user_namespace(
    path: &Path,
    expected_owner_uid: u32,
    record: &GraphBindingRecord,
) -> Result<(), ConfigError> {
    record.validate()?;
    let mut payload =
        serde_json::to_vec_pretty(record).map_err(|error| ConfigError::Json(error.to_string()))?;
    payload.push(b'\n');
    let _lock = lock_protected_graph_bindings_with_policy(
        path,
        expected_owner_uid,
        true,
        AncestorOwnerPolicy::UserNamespaceTest,
    )?;
    write_protected_file_with_policy(
        path,
        expected_owner_uid,
        GRAPH_BINDINGS_FILE_MODE,
        &payload,
        AncestorOwnerPolicy::UserNamespaceTest,
    )
}

pub trait GraphBindingSource: Send {
    fn load(&mut self) -> Result<GraphBindingRecord, ConfigError>;
}

pub struct ProtectedFileGraphBindings {
    path: PathBuf,
    expected_owner_uid: u32,
}

impl ProtectedFileGraphBindings {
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

impl GraphBindingSource for ProtectedFileGraphBindings {
    fn load(&mut self) -> Result<GraphBindingRecord, ConfigError> {
        load_protected_graph_bindings(&self.path, self.expected_owner_uid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device_grants::DeviceGrantRecord;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::PathBuf;

    fn id(text: &str) -> OpaqueId {
        OpaqueId::parse(text).expect("identifier")
    }

    const GROUP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const REGISTRAR: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const GRANT: &str = "11111111111111111111111111111111";
    const GRANT2: &str = "22222222222222222222222222222222";
    const DEVICE: &str = "33333333333333333333333333333333";
    const DEVICE2: &str = "44444444444444444444444444444444";
    const INPUT: &str = "55555555555555555555555555555555";
    const INPUT2: &str = "66666666666666666666666666666666";
    const BINDING1: &str = "77777777777777777777777777777777";
    const BINDING2: &str = "88888888888888888888888888888888";

    fn device_grants() -> DeviceGrantRecord {
        let path = std::env::temp_dir().join(format!(
            "luwe-gb-grants-{}-{}.json",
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
                    {{ "actual_input": "{INPUT}", "capability": "microphone", "source": "{BINDING1}" }}
                  ]
                }},
                {{
                  "grant": "{GRANT2}",
                  "device_instance": "{DEVICE2}",
                  "inputs": [
                    {{ "actual_input": "{INPUT2}", "capability": "non_microphone_capture", "source": null }}
                  ]
                }}
              ]
            }}"#
        );
        std::fs::write(&path, raw).expect("write grants");
        let record =
            DeviceGrantRecord::from_json(&std::fs::read(&path).expect("read")).expect("grants");
        let _ = std::fs::remove_file(&path);
        record
    }

    fn record() -> GraphBindingRecord {
        GraphBindingRecord {
            v: GRAPH_BINDING_RECORD_VERSION,
            group_generation: id(GROUP),
            registrar_generation: id(REGISTRAR),
            cards: vec![
                GraphCardBinding {
                    serial: 100,
                    grant: id(GRANT),
                    device_instance: id(DEVICE),
                    binding_generation: id(BINDING1),
                },
                GraphCardBinding {
                    serial: 101,
                    grant: id(GRANT2),
                    device_instance: id(DEVICE2),
                    binding_generation: id(BINDING2),
                },
            ],
            inputs: vec![
                GraphInputBinding {
                    serial: 200,
                    card_serial: 100,
                    actual_input: id(INPUT),
                    binding_generation: id(BINDING1),
                },
                GraphInputBinding {
                    serial: 201,
                    card_serial: 101,
                    actual_input: id(INPUT2),
                    binding_generation: id(BINDING2),
                },
            ],
        }
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "luwe-gb-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        fs::create_dir_all(&dir).expect("temp dir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o750)).expect("mode");
        dir
    }

    #[test]
    fn valid_bindings_round_trip_and_verify_against_device_grants() {
        let sample = record();
        sample.validate().expect("valid");
        let bytes = serde_json::to_vec(&sample).expect("json");
        let decoded = GraphBindingRecord::from_json(&bytes).expect("decode");
        assert_eq!(decoded, sample);
        sample
            .verify_against_device_grants(&device_grants())
            .expect("grants match");
        assert_eq!(
            decoded
                .card_for_grant_and_instance(id(GRANT), id(DEVICE))
                .expect("card")
                .serial,
            100
        );
        assert!(decoded
            .input_for_card_and_actual_input(100, id(INPUT))
            .is_some());
        assert_eq!(
            decoded
                .input_for_card_and_actual_input(101, id(INPUT))
                .map(|input| input.serial),
            None,
            "an input must not resolve through another card"
        );
    }

    #[test]
    fn empty_tables_are_valid_and_prove_nothing() {
        let record = GraphBindingRecord {
            v: GRAPH_BINDING_RECORD_VERSION,
            group_generation: id(GROUP),
            registrar_generation: id(REGISTRAR),
            cards: Vec::new(),
            inputs: Vec::new(),
        };
        record.validate().expect("empty");
        record
            .verify_against_device_grants(&device_grants())
            .expect("empty");
        let bytes = serde_json::to_vec(&record).expect("json");
        assert_eq!(
            GraphBindingRecord::from_json(&bytes).expect("decode"),
            record
        );
    }

    #[test]
    fn missing_extra_and_duplicate_json_fields_are_rejected() {
        let mut value = serde_json::to_value(record()).expect("json");
        value.as_object_mut().expect("object").remove("inputs");
        assert!(GraphBindingRecord::from_json(&serde_json::to_vec(&value).expect("json")).is_err());

        let mut value = serde_json::to_value(record()).expect("json");
        value["defaults"] = serde_json::json!({});
        assert!(GraphBindingRecord::from_json(&serde_json::to_vec(&value).expect("json")).is_err());

        let mut value = serde_json::to_value(record()).expect("json");
        value["cards"][0]
            .as_object_mut()
            .expect("object")
            .remove("binding_generation");
        assert!(GraphBindingRecord::from_json(&serde_json::to_vec(&value).expect("json")).is_err());

        let text = serde_json::to_string(&record()).expect("json");
        let duplicated = text.replacen("\"v\":1", "\"v\":1,\"v\":1", 1);
        assert!(GraphBindingRecord::from_json(duplicated.as_bytes()).is_err());
        assert!(GraphBindingRecord::from_json(b"{\"v\":2}").is_err());
    }

    #[test]
    fn record_and_entries_reject_positional_arrays() {
        let value = serde_json::to_value(record()).expect("json");
        let top_level_array = serde_json::json!([
            value["v"],
            value["group_generation"],
            value["registrar_generation"],
            value["cards"],
            value["inputs"]
        ]);
        assert!(GraphBindingRecord::from_json(
            &serde_json::to_vec(&top_level_array).expect("json")
        )
        .is_err());

        let mut positional_card = value.clone();
        let card = positional_card["cards"][0]
            .as_object()
            .expect("card")
            .clone();
        positional_card["cards"][0] = serde_json::json!([
            card["serial"],
            card["grant"],
            card["device_instance"],
            card["binding_generation"]
        ]);
        assert!(GraphBindingRecord::from_json(
            &serde_json::to_vec(&positional_card).expect("json")
        )
        .is_err());

        let mut positional_input = value.clone();
        let input = positional_input["inputs"][0]
            .as_object()
            .expect("input")
            .clone();
        positional_input["inputs"][0] = serde_json::json!([
            input["serial"],
            input["card_serial"],
            input["actual_input"],
            input["binding_generation"]
        ]);
        assert!(GraphBindingRecord::from_json(
            &serde_json::to_vec(&positional_input).expect("json")
        )
        .is_err());

        let object = serde_json::to_vec(&value).expect("json");
        assert_eq!(
            GraphBindingRecord::from_json(&object).expect("object record"),
            record()
        );
    }

    #[test]
    fn serials_ids_and_hex_forms_must_be_unique_and_strict() {
        let mut duplicate_card_serial = record();
        duplicate_card_serial.cards[1].serial = 100;
        assert!(duplicate_card_serial.validate().is_err());

        let mut duplicate_grant = record();
        duplicate_grant.cards[1].grant = id(GRANT);
        assert!(duplicate_grant.validate().is_err());

        let mut duplicate_input_serial = record();
        duplicate_input_serial.inputs[1].serial = 200;
        assert!(duplicate_input_serial.validate().is_err());

        let mut input_serial_collides_with_card = record();
        input_serial_collides_with_card.inputs[0].serial = 100;
        assert!(input_serial_collides_with_card.validate().is_err());

        let mut missing_parent_card = record();
        missing_parent_card.inputs[0].card_serial = 999;
        assert!(missing_parent_card.validate().is_err());

        let mut duplicate_actual_input = record();
        duplicate_actual_input.inputs[1].actual_input = id(INPUT);
        assert!(duplicate_actual_input.validate().is_err());

        let mut value = serde_json::to_value(record()).expect("json");
        value["cards"][0]["grant"] = serde_json::json!("ABBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB");
        assert!(GraphBindingRecord::from_json(&serde_json::to_vec(&value).expect("json")).is_err());
        let mut value = serde_json::to_value(record()).expect("json");
        value["cards"][0]["serial"] = serde_json::json!(-1);
        assert!(GraphBindingRecord::from_json(&serde_json::to_vec(&value).expect("json")).is_err());
        let mut value = serde_json::to_value(record()).expect("json");
        value["cards"][0]["serial"] = serde_json::json!("100");
        assert!(GraphBindingRecord::from_json(&serde_json::to_vec(&value).expect("json")).is_err());
        let mut value = serde_json::to_value(record()).expect("json");
        value["cards"][0]["serial"] = serde_json::json!(100.0);
        assert!(
            GraphBindingRecord::from_json(&serde_json::to_vec(&value).expect("json")).is_err(),
            "non-integer serial was accepted"
        );
    }

    #[test]
    fn record_against_device_grants_rejects_wrong_instance_cross_card_and_unknown_grant() {
        let grants = device_grants();

        let mut wrong_instance = record();
        wrong_instance.cards[0].device_instance = id(DEVICE2);
        assert!(wrong_instance
            .verify_against_device_grants(&grants)
            .is_err());

        let mut cross_card = record();
        cross_card.inputs[0].card_serial = 101;
        assert!(cross_card.verify_against_device_grants(&grants).is_err());

        let mut unknown_grant = record();
        unknown_grant.cards[0].grant = id("99999999999999999999999999999999");
        assert!(unknown_grant.verify_against_device_grants(&grants).is_err());

        let mut unknown_input = record();
        unknown_input.inputs[0].actual_input = id("99999999999999999999999999999999");
        assert!(unknown_input.verify_against_device_grants(&grants).is_err());
    }

    #[test]
    fn protected_record_checks_owner_mode_parent_and_symlinks_on_write_and_read() {
        let dir = temp_dir("protected");
        let path = dir.join("bindings.json");
        let owner = fs::metadata(&dir).expect("metadata").uid();
        write_protected_graph_bindings(&path, owner, &record()).expect("write");
        assert_eq!(
            load_protected_graph_bindings(&path, owner).expect("load"),
            record()
        );
        assert_eq!(
            fs::metadata(&path).expect("metadata").mode() & 0o7777,
            GRAPH_BINDINGS_FILE_MODE
        );
        assert!(
            !load_protected_graph_bindings(&path, owner + 1).is_ok(),
            "a record owned by another identity must be rejected"
        );

        let link = dir.join("link.json");
        std::os::unix::fs::symlink(&path, &link).expect("symlink");
        assert!(load_protected_graph_bindings(&link, owner).is_err());
        assert!(write_protected_graph_bindings(&link, owner, &record()).is_err());
        assert!(remove_protected_graph_bindings(&link, owner).is_err());

        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).expect("mode");
        assert!(write_protected_graph_bindings(&path, owner, &record()).is_err());
        assert!(load_protected_graph_bindings(&path, owner).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn removing_a_missing_record_is_idempotent_and_replacing_is_atomic() {
        let dir = temp_dir("replace");
        let path = dir.join("bindings.json");
        let owner = fs::metadata(&dir).expect("metadata").uid();
        remove_protected_graph_bindings(&path, owner).expect("missing ok");
        write_protected_graph_bindings(&path, owner, &record()).expect("first");
        let mut next = record();
        next.cards[0].binding_generation = id("99999999999999999999999999999999");
        write_protected_graph_bindings(&path, owner, &next).expect("replace");
        assert_eq!(
            load_protected_graph_bindings(&path, owner).expect("load"),
            next
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
