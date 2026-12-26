//! The M-R1 audio device policy production entry: the only writer of the
//! protected device grant record and the backend authorization result.
//!
//! A grant allocates fresh `grant`, `device_instance`, `actual_input` and
//! microphone `source` identifiers and derives every node's kernel identity
//! from an actual open. Updates and revocations go through the co-ordered
//! protected write protocol: the device grant directory is held exclusively
//! across both record replacements, matching the shared lock the grant
//! authority takes on the same directory across its final readback and commit.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rand::rngs::OsRng;
use rand::RngCore;

use crate::graph_bindings::{
    load_protected_authorization, load_protected_device_grants_for_owner,
    update_device_grants_and_authorization, BackendAuthorization, BackendAuthorizationEntry,
    BackendAuthorizationInput, KernelDeviceIdentity, NodeOpener,
};
use crate::physical_gate::{
    ensure_hex32, is_hex32, DeviceCapability, DeviceGrant, DeviceGrantsRecord, DeviceInput,
    GateError,
};

/// A source of non-repeating 128-bit opaque identifiers. Production uses the
/// OS random generator; tests inject a deterministic sequence.
pub trait IdSource: Send {
    fn next_hex32(&mut self) -> String;
}

pub struct RandomIdSource;

impl IdSource for RandomIdSource {
    fn next_hex32(&mut self) -> String {
        let mut bytes = [0u8; 16];
        OsRng.fill_bytes(&mut bytes);
        let mut hex = String::with_capacity(32);
        for byte in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{byte:02x}");
        }
        hex
    }
}

/// Deployment paths and identities of the M-R1 device policy writer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicePolicyConfig {
    pub device_grants_path: PathBuf,
    pub backend_authorization_path: PathBuf,
    pub group_generation: String,
    pub owner_uid: u32,
}

impl DevicePolicyConfig {
    pub fn new(
        device_grants_path: impl Into<PathBuf>,
        backend_authorization_path: impl Into<PathBuf>,
        group_generation: &str,
        owner_uid: u32,
    ) -> Result<Self, GateError> {
        let config = Self {
            device_grants_path: device_grants_path.into(),
            backend_authorization_path: backend_authorization_path.into(),
            group_generation: ensure_hex32(group_generation, "group_generation")?,
            owner_uid,
        };
        if config.device_grants_path == config.backend_authorization_path {
            return Err(GateError::invalid(
                "device_grants_path and backend_authorization_path must differ",
            ));
        }
        Ok(config)
    }
}

/// One capture input requested from the device policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureInputRequest {
    pub node_path: String,
    pub capability: DeviceCapability,
}

/// The device policy's formal grant request for one ALSA card and its capture
/// inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureDeviceRequest {
    pub card_node: String,
    pub inputs: Vec<CaptureInputRequest>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantedInput {
    pub actual_input: String,
    pub capability: DeviceCapability,
    pub source: Option<String>,
    pub node_path: String,
}

/// The identifiers and open proof the M-R1 policy issued for one device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantedDevice {
    pub grant: String,
    pub device_instance: String,
    pub card_node: String,
    pub inputs: Vec<GrantedInput>,
}

#[derive(Clone, PartialEq, Eq)]
struct AuthorizedDevice {
    grant: String,
    device_instance: String,
    card_node: String,
    card_device: KernelDeviceIdentity,
    inputs: Vec<AuthorizedInput>,
}

#[derive(Clone, PartialEq, Eq)]
struct AuthorizedInput {
    actual_input: String,
    capability: DeviceCapability,
    source: Option<String>,
    node_path: String,
    node_device: KernelDeviceIdentity,
}

/// The M-R1 device policy. It owns the current in-memory grant facts that are
/// mirrored into the two protected records.
pub struct DevicePolicy {
    config: DevicePolicyConfig,
    ids: Box<dyn IdSource>,
    opener: Arc<dyn NodeOpener>,
    devices: Vec<AuthorizedDevice>,
}

impl DevicePolicy {
    /// Start from the protected records: re-open every granted node and keep
    /// only the entries whose kernel identity still proves the grant. A grant
    /// that lost its open proof is withdrawn on the spot.
    pub fn start(
        config: DevicePolicyConfig,
        ids: Box<dyn IdSource>,
        opener: Arc<dyn NodeOpener>,
    ) -> Result<Self, GateError> {
        let grants = match load_existing_grants(&config.device_grants_path, config.owner_uid)? {
            Some(grants) => grants,
            None => DeviceGrantsRecord { grants: Vec::new() },
        };
        let authorization = match load_existing_authorization(&config)? {
            Some(authorization) => authorization,
            None => BackendAuthorization::empty(&config.group_generation)?,
        };
        let had_authorization = !authorization.entries.is_empty();
        let mut by_grant: BTreeMap<String, BackendAuthorizationEntry> = authorization
            .entries
            .into_iter()
            .map(|entry| (entry.grant.clone(), entry))
            .collect();
        let mut devices = Vec::new();
        let mut dropped_any = false;
        for grant in &grants.grants {
            if let Some(entry) = by_grant.remove(&grant.grant) {
                if entry.device_instance != grant.device_instance {
                    dropped_any = true;
                    continue;
                }
                if let Some(device) = revalidate_entry(grant, &entry, opener.as_ref()) {
                    devices.push(device);
                } else {
                    dropped_any = true;
                }
            } else {
                dropped_any = true;
            }
        }
        if !by_grant.is_empty() {
            dropped_any = true;
        }
        if dropped_any && (!grants.grants.is_empty() || had_authorization) {
            let policy = Self {
                config,
                ids,
                opener,
                devices,
            };
            policy.publish()?;
            return Ok(policy);
        }
        Ok(Self {
            config,
            ids,
            opener,
            devices,
        })
    }

    pub fn device_grants(&self) -> DeviceGrantsRecord {
        DeviceGrantsRecord {
            grants: self
                .devices
                .iter()
                .map(|device| DeviceGrant {
                    grant: device.grant.clone(),
                    device_instance: device.device_instance.clone(),
                    inputs: device
                        .inputs
                        .iter()
                        .map(|input| DeviceInput {
                            actual_input: input.actual_input.clone(),
                            capability: input.capability,
                            source: input.source.clone(),
                        })
                        .collect(),
                })
                .collect(),
        }
    }

    pub fn authorization(&self) -> Result<BackendAuthorization, GateError> {
        BackendAuthorization::from_bytes(
            &serde_json::to_vec(&serde_json::json!({
                "v": 1,
                "group_generation": self.config.group_generation,
                "entries": self
                    .devices
                    .iter()
                    .map(|device| serde_json::json!({
                        "grant": device.grant,
                        "device_instance": device.device_instance,
                        "card_node": device.card_node,
                        "card_device": device.card_device,
                        "inputs": device.inputs.iter().map(|input| serde_json::json!({
                            "actual_input": input.actual_input,
                            "node_path": input.node_path,
                            "node_device": input.node_device,
                            "direction": "capture",
                        })).collect::<Vec<_>>(),
                    }))
                    .collect::<Vec<_>>(),
            }))
            .map_err(|error| {
                GateError::invalid(format!("authorization does not serialize: {error}"))
            })?,
        )
    }

    fn publish(&self) -> Result<(), GateError> {
        let grants = self.device_grants();
        let authorization = self.authorization()?;
        update_device_grants_and_authorization(
            &self.config.device_grants_path,
            &self.config.backend_authorization_path,
            self.config.owner_uid,
            &grants,
            &authorization,
        )
    }

    /// Grant one ALSA card and its capture inputs. Every node is opened now so
    /// the published identity is a real open proof, and the pair of protected
    /// records is replaced under the commit lock before the in-memory state
    /// changes.
    pub fn grant(&mut self, request: CaptureDeviceRequest) -> Result<GrantedDevice, GateError> {
        if request.inputs.is_empty() {
            return Err(GateError::invalid(
                "an M-R1 grant must name at least one capture input",
            ));
        }
        let card_index = parse_control_node(&request.card_node)?;
        let (card_file, card_device) = self.opener.open_node(&request.card_node)?;
        let mut inputs = Vec::new();
        let mut seen_paths = BTreeSet::new();
        for input in &request.inputs {
            if !seen_paths.insert(input.node_path.clone()) {
                return Err(GateError::invalid(
                    "a capture input node path is repeated in one grant",
                ));
            }
            let (card, device) = parse_capture_node(&input.node_path)?;
            if card != card_index {
                return Err(GateError::invalid(
                    "a capture input node is on another ALSA card than the control node",
                ));
            }
            let (_file, node_device) = self.opener.open_node(&input.node_path)?;
            let _ = device;
            let actual_input = self.allocate("actual_input")?;
            let source = match input.capability {
                DeviceCapability::Microphone => Some(self.allocate("source")?),
                DeviceCapability::NonMicrophoneCapture => None,
            };
            inputs.push(AuthorizedInput {
                actual_input,
                capability: input.capability,
                source,
                node_path: input.node_path.clone(),
                node_device,
            });
        }
        drop(card_file);

        let grant = self.allocate("grant")?;
        let device_instance = self.allocate("device_instance")?;
        let mut next = self.devices.clone();
        next.push(AuthorizedDevice {
            grant: grant.clone(),
            device_instance: device_instance.clone(),
            card_node: request.card_node.clone(),
            card_device,
            inputs: inputs.clone(),
        });
        let previous = std::mem::replace(&mut self.devices, next);
        if let Err(error) = self.publish() {
            self.devices = previous;
            return Err(error);
        }
        Ok(GrantedDevice {
            grant,
            device_instance,
            card_node: request.card_node,
            inputs: inputs
                .into_iter()
                .map(|input| GrantedInput {
                    actual_input: input.actual_input,
                    capability: input.capability,
                    source: input.source,
                    node_path: input.node_path,
                })
                .collect(),
        })
    }

    /// Revoke one grant and republish both protected records without it. A
    /// re-grant allocates new identifiers; the revoked grant is never revived.
    pub fn revoke(&mut self, grant: &str) -> Result<(), GateError> {
        ensure_hex32(grant, "grant")?;
        let Some(index) = self.devices.iter().position(|device| device.grant == grant) else {
            return Ok(());
        };
        let mut next = self.devices.clone();
        next.remove(index);
        let previous = std::mem::replace(&mut self.devices, next);
        if let Err(error) = self.publish() {
            self.devices = previous;
            return Err(error);
        }
        Ok(())
    }

    /// Re-open every granted node and withdraw any grant or input whose open
    /// proof no longer holds (unplugged device, recreated node inode, lost
    /// backend identity). Returns the withdrawn grant identifiers.
    pub fn revalidate(&mut self) -> Result<Vec<String>, GateError> {
        let mut next = Vec::new();
        let mut withdrawn = Vec::new();
        for device in &self.devices {
            let grant = DeviceGrant {
                grant: device.grant.clone(),
                device_instance: device.device_instance.clone(),
                inputs: device
                    .inputs
                    .iter()
                    .map(|input| DeviceInput {
                        actual_input: input.actual_input.clone(),
                        capability: input.capability,
                        source: input.source.clone(),
                    })
                    .collect(),
            };
            let entry = BackendAuthorizationEntry {
                grant: device.grant.clone(),
                device_instance: device.device_instance.clone(),
                card_node: device.card_node.clone(),
                card_device: device.card_device.clone(),
                inputs: device
                    .inputs
                    .iter()
                    .map(|input| BackendAuthorizationInput {
                        actual_input: input.actual_input.clone(),
                        node_path: input.node_path.clone(),
                        node_device: input.node_device.clone(),
                        direction: "capture".to_string(),
                    })
                    .collect(),
            };
            match revalidate_entry(&grant, &entry, self.opener.as_ref()) {
                Some(revalidated) => {
                    if revalidated.inputs.len() != device.inputs.len() {
                        withdrawn.push(device.grant.clone());
                    }
                    next.push(revalidated);
                }
                None => withdrawn.push(device.grant.clone()),
            }
        }
        if next != self.devices {
            let previous = std::mem::replace(&mut self.devices, next);
            if let Err(error) = self.publish() {
                self.devices = previous;
                return Err(error);
            }
        }
        Ok(withdrawn)
    }

    fn allocate(&mut self, label: &str) -> Result<String, GateError> {
        for _ in 0..64 {
            let candidate = self.ids.next_hex32();
            if !is_hex32(&candidate) {
                return Err(GateError::invalid(format!(
                    "identifier source produced a non-128-bit {label}"
                )));
            }
            let used = self.devices.iter().any(|device| {
                device.grant == candidate
                    || device.device_instance == candidate
                    || device.inputs.iter().any(|input| {
                        input.actual_input == candidate
                            || input.source.as_deref() == Some(&candidate)
                    })
            });
            if !used {
                return Ok(candidate);
            }
        }
        Err(GateError::unavailable(format!(
            "identifier source could not allocate a unique {label}"
        )))
    }
}

fn revalidate_entry(
    grant: &DeviceGrant,
    entry: &BackendAuthorizationEntry,
    opener: &dyn NodeOpener,
) -> Option<AuthorizedDevice> {
    if grant.grant != entry.grant || grant.device_instance != entry.device_instance {
        return None;
    }
    let (card_file, card_device) = opener
        .verify_node(&entry.card_node, &entry.card_device)
        .ok()?;
    drop(card_file);
    let mut inputs = Vec::new();
    for input in &entry.inputs {
        let Some(grant_input) = grant
            .inputs
            .iter()
            .find(|item| item.actual_input == input.actual_input)
        else {
            continue;
        };
        if input.direction != "capture" {
            continue;
        }
        if !source_matches(grant_input) {
            continue;
        }
        let Ok((_file, node_device)) = opener.verify_node(&input.node_path, &input.node_device)
        else {
            continue;
        };
        inputs.push(AuthorizedInput {
            actual_input: input.actual_input.clone(),
            capability: grant_input.capability,
            source: grant_input.source.clone(),
            node_path: input.node_path.clone(),
            node_device,
        });
    }
    if inputs.is_empty() {
        return None;
    }
    Some(AuthorizedDevice {
        grant: entry.grant.clone(),
        device_instance: entry.device_instance.clone(),
        card_node: entry.card_node.clone(),
        card_device,
        inputs,
    })
}

fn source_matches(input: &DeviceInput) -> bool {
    match input.capability {
        DeviceCapability::Microphone => input.source.as_deref().is_some_and(is_hex32),
        DeviceCapability::NonMicrophoneCapture => input.source.is_none(),
    }
}

fn parse_control_node(path: &str) -> Result<u32, GateError> {
    let Some(name) = Path::new(path).file_name().and_then(|name| name.to_str()) else {
        return Err(GateError::invalid(
            "the grant card node must name an ALSA control node",
        ));
    };
    let Some(rest) = name.strip_prefix("controlC") else {
        return Err(GateError::invalid(
            "the grant card node must name an ALSA control node",
        ));
    };
    rest.parse::<u32>()
        .map_err(|_| GateError::invalid("the grant card node number is not a u32"))
}

fn parse_capture_node(path: &str) -> Result<(u32, u32), GateError> {
    let Some(name) = Path::new(path).file_name().and_then(|name| name.to_str()) else {
        return Err(GateError::invalid(
            "a grant input must name an ALSA capture node",
        ));
    };
    let Some(rest) = name.strip_prefix("pcmC") else {
        return Err(GateError::invalid(
            "a grant input must name an ALSA capture node",
        ));
    };
    let Some((card_text, rest)) = rest.split_once('D') else {
        return Err(GateError::invalid(
            "a grant input must name an ALSA capture node",
        ));
    };
    let Some(device_text) = rest.strip_suffix('c') else {
        return Err(GateError::invalid(
            "a grant input must name an ALSA capture node",
        ));
    };
    let card = card_text
        .parse::<u32>()
        .map_err(|_| GateError::invalid("the capture node card number is not a u32"))?;
    let device = device_text
        .parse::<u32>()
        .map_err(|_| GateError::invalid("the capture node device number is not a u32"))?;
    Ok((card, device))
}

fn load_existing_grants(
    path: &Path,
    owner_uid: u32,
) -> Result<Option<DeviceGrantsRecord>, GateError> {
    match load_protected_device_grants_for_owner(path, owner_uid) {
        Ok(grants) => Ok(Some(grants)),
        Err(error) if error.code == "authority_unavailable" && !path.exists() => Ok(None),
        Err(error) => Err(error),
    }
}

fn load_existing_authorization(
    config: &DevicePolicyConfig,
) -> Result<Option<BackendAuthorization>, GateError> {
    match load_protected_authorization(&config.backend_authorization_path, config.owner_uid) {
        Ok(authorization) => Ok(Some(authorization)),
        Err(error)
            if error.code == "authority_unavailable"
                && !config.backend_authorization_path.exists() =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_policy_config_rejects_equal_records_and_bad_group() {
        assert!(DevicePolicyConfig::new(
            "/run/luwe/a.json",
            "/run/luwe/a.json",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            0
        )
        .is_err());
        assert!(
            DevicePolicyConfig::new("/run/luwe/a.json", "/run/luwe/b.json", "not-hex", 0).is_err()
        );
        let _ = ensure_hex32("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "group").unwrap();
    }
}
