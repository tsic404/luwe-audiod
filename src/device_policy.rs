//! The M-R1 audio device policy production entry: the only writer of the
//! protected device grant record and the backend authorization result.
//!
//! A grant allocates fresh `grant`, `device_instance`, `actual_input` and
//! microphone `source` identifiers and pins every node through an `O_PATH`
//! reference for its kernel identity. Updates and revocations go through the co-ordered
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
    pub authorization_gid: u32,
}

impl DevicePolicyConfig {
    pub fn new(
        device_grants_path: impl Into<PathBuf>,
        backend_authorization_path: impl Into<PathBuf>,
        group_generation: &str,
        owner_uid: u32,
        authorization_gid: u32,
    ) -> Result<Self, GateError> {
        let config = Self {
            device_grants_path: device_grants_path.into(),
            backend_authorization_path: backend_authorization_path.into(),
            group_generation: ensure_hex32(group_generation, "group_generation")?,
            owner_uid,
            authorization_gid,
        };
        if config.device_grants_path == config.backend_authorization_path {
            return Err(GateError::invalid(
                "device_grants_path and backend_authorization_path must differ",
            ));
        }
        Ok(config)
    }
}

/// The observer runs as the managed audio service account; its primary group
/// is the group allowed to read the protected authorization result.
pub fn primary_gid_for_uid(uid: u32) -> Result<u32, GateError> {
    let mut passwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buffer = vec![0 as libc::c_char; 64 * 1024];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: all pointers reference live buffers for the duration of the call.
    let status = unsafe {
        libc::getpwuid_r(
            uid as libc::uid_t,
            &mut passwd,
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut result,
        )
    };
    if status != 0 {
        return Err(GateError::unavailable(format!(
            "primary group lookup for uid {uid} failed: {}",
            std::io::Error::from_raw_os_error(status)
        )));
    }
    if result.is_null() {
        return Err(GateError::unavailable(format!(
            "managed audio account uid {uid} has no local passwd entry"
        )));
    }
    Ok(passwd.pw_gid)
}

/// Proves the actual capture category of an ALSA node from device and driver
/// facts. A caller-provided capability is only a request; it is never accepted
/// without this independent proof.
pub trait InputCapabilityProbe: Send + Sync {
    fn prove_input_capability(
        &self,
        card_node: &str,
        node_path: &str,
    ) -> Result<DeviceCapability, GateError>;
}

/// Production input-capability probe for the M-R1 device policy.
///
/// The classification comes from the kernel driver's own device description:
/// HDA codec pin-default device types and USB Audio input-terminal types.
/// Display names, mute state and card defaults are never used. A device whose
/// driver does not positively prove a category fails closed.
pub struct SystemInputCapabilityProbe {
    proc_asound_root: PathBuf,
    sysfs_root: PathBuf,
}

impl SystemInputCapabilityProbe {
    pub fn new() -> Self {
        Self {
            proc_asound_root: PathBuf::from("/proc/asound"),
            sysfs_root: PathBuf::from("/sys"),
        }
    }

    pub fn with_roots(
        proc_asound_root: impl Into<PathBuf>,
        sysfs_root: impl Into<PathBuf>,
    ) -> Self {
        Self {
            proc_asound_root: proc_asound_root.into(),
            sysfs_root: sysfs_root.into(),
        }
    }
}

impl Default for SystemInputCapabilityProbe {
    fn default() -> Self {
        Self::new()
    }
}

impl InputCapabilityProbe for SystemInputCapabilityProbe {
    fn prove_input_capability(
        &self,
        card_node: &str,
        node_path: &str,
    ) -> Result<DeviceCapability, GateError> {
        let card = parse_control_node(card_node)?;
        let (node_card, pcm_device) = parse_capture_node(node_path)?;
        if node_card != card {
            return Err(GateError::invalid(
                "the capture node is on another ALSA card than the control node",
            ));
        }
        let card_dir = self.proc_asound_root.join(format!("card{card}"));
        let info_path = card_dir.join(format!("pcm{pcm_device}c")).join("info");
        let info = std::fs::read_to_string(&info_path).map_err(|error| {
            GateError::unavailable(format!(
                "ALSA capture PCM driver information for {node_path} is unavailable: {error}"
            ))
        })?;
        verify_pcm_info(&info, card, pcm_device)?;

        if let Some(capability) = hda_input_capability(&card_dir)? {
            return Ok(capability);
        }
        if let Some(capability) = self.usb_input_capability(card)? {
            return Ok(capability);
        }
        Err(GateError::unavailable(format!(
            "the device/driver facts do not positively prove the capture category of {node_path}"
        )))
    }
}

impl SystemInputCapabilityProbe {
    fn usb_input_capability(&self, card: u32) -> Result<Option<DeviceCapability>, GateError> {
        let card_path = self
            .sysfs_root
            .join("class")
            .join("sound")
            .join(format!("card{card}"));
        let Ok(canonical) = std::fs::canonicalize(&card_path) else {
            return Ok(None);
        };
        let Some(descriptors_path) = find_usb_descriptors(&canonical) else {
            return Ok(None);
        };
        let bytes = std::fs::read(&descriptors_path).map_err(|error| {
            GateError::unavailable(format!("USB audio descriptors are unreadable: {error}"))
        })?;
        let terminals = usb_audio_input_terminals(&bytes)?;
        if terminals.is_empty() {
            return Ok(None);
        }
        let mut saw_microphone = false;
        let mut saw_non_microphone = false;
        let mut saw_unknown = false;
        for terminal in terminals {
            match usb_terminal_capability(terminal) {
                Some(DeviceCapability::Microphone) => saw_microphone = true,
                Some(DeviceCapability::NonMicrophoneCapture) => saw_non_microphone = true,
                None => saw_unknown = true,
            }
        }
        if saw_microphone {
            return Ok(Some(DeviceCapability::Microphone));
        }
        if saw_unknown || !saw_non_microphone {
            return Err(GateError::unavailable(
                "the USB audio input terminals do not positively prove a non-microphone category",
            ));
        }
        Ok(Some(DeviceCapability::NonMicrophoneCapture))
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
    capability_probe: Arc<dyn InputCapabilityProbe>,
    devices: Vec<AuthorizedDevice>,
}

impl DevicePolicy {
    /// Start from the protected records: re-prove every granted node's kernel
    /// identity through an `O_PATH` reference, re-prove each input's capability
    /// from device/driver facts and keep only entries whose proof still holds.
    /// An occupied capture PCM still has a valid kernel identity, so a managed
    /// backend holding the device does not withdraw its grant. A group-generation
    /// change republishes the surviving grants under the current generation so
    /// the graph observer can recover them after a managed group restart.
    pub fn start(
        config: DevicePolicyConfig,
        ids: Box<dyn IdSource>,
        opener: Arc<dyn NodeOpener>,
        capability_probe: Arc<dyn InputCapabilityProbe>,
    ) -> Result<Self, GateError> {
        let grants = match load_existing_grants(&config.device_grants_path, config.owner_uid)? {
            Some(grants) => grants,
            None => DeviceGrantsRecord { grants: Vec::new() },
        };
        let existing_authorization = load_existing_authorization(&config)?;
        let group_changed = existing_authorization
            .as_ref()
            .is_some_and(|authorization| authorization.group_generation != config.group_generation);
        let authorization = match existing_authorization {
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
                if let Some(device) =
                    revalidate_entry(grant, &entry, opener.as_ref(), capability_probe.as_ref())
                {
                    if device.inputs.len() != grant.inputs.len() {
                        dropped_any = true;
                    }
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
        if group_changed || (dropped_any && (!grants.grants.is_empty() || had_authorization)) {
            let policy = Self {
                config,
                ids,
                opener,
                capability_probe,
                devices,
            };
            policy.publish()?;
            return Ok(policy);
        }
        Ok(Self {
            config,
            ids,
            opener,
            capability_probe,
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
            self.config.authorization_gid,
            &grants,
            &authorization,
        )
    }

    /// Grant one ALSA card and its capture inputs. Every node is pinned now
    /// through an `O_PATH|O_NOFOLLOW` reference so its kernel identity can be
    /// proven without opening the ALSA driver, and each requested capability
    /// must be positively proven by the actual device/driver facts before the
    /// pair of protected records is replaced under the commit lock. A card
    /// carries at most one current grant: granting the same card again
    /// replaces its previous grant with fresh identifiers instead of keeping
    /// both live, so the newer grant can become the proven binding.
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
            let proven = self
                .capability_probe
                .prove_input_capability(&request.card_node, &input.node_path)?;
            if proven != input.capability {
                return Err(GateError::invalid(format!(
                    "the device/driver facts prove {} for {}, not the requested {}",
                    proven.as_str(),
                    input.node_path,
                    input.capability.as_str()
                )));
            }
            let actual_input = self.allocate("actual_input")?;
            let source = match proven {
                DeviceCapability::Microphone => Some(self.allocate("source")?),
                DeviceCapability::NonMicrophoneCapture => None,
            };
            inputs.push(AuthorizedInput {
                actual_input,
                capability: proven,
                source,
                node_path: input.node_path.clone(),
                node_device,
            });
        }
        drop(card_file);

        let grant = self.allocate("grant")?;
        let device_instance = self.allocate("device_instance")?;
        let mut next: Vec<AuthorizedDevice> = self
            .devices
            .iter()
            .filter(|device| parse_control_node(&device.card_node).ok() != Some(card_index))
            .cloned()
            .collect();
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

    /// Re-prove every granted node's kernel identity and capability and
    /// withdraw any grant or input whose proof no longer holds (unplugged
    /// device, recreated node inode, lost capability proof). An occupied
    /// capture PCM retains its identity proof. Returns the withdrawn grant
    /// identifiers.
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
            match revalidate_entry(
                &grant,
                &entry,
                self.opener.as_ref(),
                self.capability_probe.as_ref(),
            ) {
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
    capability_probe: &dyn InputCapabilityProbe,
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
        let Ok(proven) =
            capability_probe.prove_input_capability(&entry.card_node, &input.node_path)
        else {
            continue;
        };
        if proven != grant_input.capability {
            continue;
        }
        inputs.push(AuthorizedInput {
            actual_input: input.actual_input.clone(),
            capability: proven,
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

fn verify_pcm_info(info: &str, card: u32, device: u32) -> Result<(), GateError> {
    let mut info_card = None;
    let mut info_device = None;
    let mut info_stream = None;
    for line in info.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "card" => info_card = value.parse::<u32>().ok(),
            "device" => info_device = value.parse::<u32>().ok(),
            "stream" => info_stream = Some(value),
            _ => {}
        }
    }
    if info_card != Some(card) || info_device != Some(device) {
        return Err(GateError::invalid(format!(
            "the ALSA PCM driver facts do not describe card {card} device {device}"
        )));
    }
    if info_stream != Some("CAPTURE") {
        return Err(GateError::invalid(
            "the ALSA PCM driver facts do not name a CAPTURE stream",
        ));
    }
    Ok(())
}

fn hda_input_capability(card_dir: &Path) -> Result<Option<DeviceCapability>, GateError> {
    let entries = match std::fs::read_dir(card_dir) {
        Ok(entries) => entries,
        Err(error) => {
            return Err(GateError::unavailable(format!(
                "ALSA card driver information is unavailable: {error}"
            )))
        }
    };
    let mut codec_files = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name.to_str().is_some_and(|name| name.starts_with("codec#")) {
            codec_files.push(entry.path());
        }
    }
    if codec_files.is_empty() {
        return Ok(None);
    }
    let mut saw_input_pin = false;
    let mut saw_microphone = false;
    let mut saw_non_microphone = false;
    let mut saw_unknown = false;
    for path in codec_files {
        let text = std::fs::read_to_string(&path).map_err(|error| {
            GateError::unavailable(format!(
                "HDA codec driver information {} is unreadable: {error}",
                path.display()
            ))
        })?;
        for pin in hda_input_pins(&text) {
            saw_input_pin = true;
            match pin.and_then(hda_pin_capability) {
                Some(DeviceCapability::Microphone) => saw_microphone = true,
                Some(DeviceCapability::NonMicrophoneCapture) => saw_non_microphone = true,
                None => saw_unknown = true,
            }
        }
    }
    if !saw_input_pin {
        return Ok(None);
    }
    if saw_microphone {
        return Ok(Some(DeviceCapability::Microphone));
    }
    if saw_unknown || !saw_non_microphone {
        return Err(GateError::unavailable(
            "the HDA codec input pins do not positively prove a non-microphone category",
        ));
    }
    Ok(Some(DeviceCapability::NonMicrophoneCapture))
}

fn hda_input_pins(text: &str) -> Vec<Option<u32>> {
    let mut pins = Vec::new();
    let mut in_pin = false;
    let mut has_input_capability = false;
    let mut configured_as_output = false;
    let mut default_device = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Node ") {
            if in_pin && has_input_capability && !configured_as_output {
                pins.push(default_device);
            }
            in_pin = trimmed.contains("[Pin Complex]");
            has_input_capability = false;
            configured_as_output = false;
            default_device = None;
            continue;
        }
        if !in_pin {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("Pincap ") {
            if let Some((_, tokens)) = rest.split_once(':') {
                has_input_capability = tokens.split_whitespace().any(|token| token == "IN");
            }
        } else if let Some(rest) = trimmed.strip_prefix("Pin-ctls:") {
            configured_as_output = rest
                .split_once(':')
                .map(|(_, tokens)| {
                    let mut has_in = false;
                    let mut has_out = false;
                    for token in tokens.split_whitespace() {
                        has_in |= token == "IN";
                        has_out |= token == "OUT";
                    }
                    has_out && !has_in
                })
                .unwrap_or(false);
        } else if let Some(rest) = trimmed.strip_prefix("Pin Default ") {
            if let Some(hex) = rest.strip_prefix("0x") {
                let hex = hex.split(':').next().unwrap_or(hex).trim();
                if let Ok(word) = u32::from_str_radix(hex, 16) {
                    default_device = Some((word >> 20) & 0xf);
                }
            }
        }
    }
    if in_pin && has_input_capability && !configured_as_output {
        pins.push(default_device);
    }
    pins
}

fn hda_pin_capability(device: u32) -> Option<DeviceCapability> {
    match device {
        0x0a | 0x0b => Some(DeviceCapability::Microphone),
        0x03 | 0x08 | 0x09 | 0x0c | 0x0d => Some(DeviceCapability::NonMicrophoneCapture),
        _ => None,
    }
}

fn find_usb_descriptors(card_path: &Path) -> Option<PathBuf> {
    let mut current = Some(card_path);
    for _ in 0..6 {
        let directory = current?;
        let candidate = directory.join("descriptors");
        if candidate.is_file() {
            return Some(candidate);
        }
        current = directory.parent();
    }
    None
}

fn usb_audio_input_terminals(bytes: &[u8]) -> Result<Vec<u16>, GateError> {
    let mut terminals = Vec::new();
    let mut in_audio_control = false;
    let mut offset = 0;
    while offset < bytes.len() {
        if bytes.len() - offset < 2 {
            return Err(GateError::unavailable("truncated USB descriptor"));
        }
        let length = bytes[offset] as usize;
        let descriptor_type = bytes[offset + 1];
        if length < 2 || offset + length > bytes.len() {
            return Err(GateError::unavailable("malformed USB descriptor length"));
        }
        let body = &bytes[offset..offset + length];
        match descriptor_type {
            0x02 => in_audio_control = false,
            0x04 if length >= 9 => {
                in_audio_control = body[5] == 0x01 && body[6] == 0x01;
            }
            0x24 if in_audio_control && length >= 6 && body[2] == 0x02 => {
                let terminal_type = u16::from_le_bytes([body[4], body[5]]);
                if !(0x0100..=0x01ff).contains(&terminal_type) {
                    terminals.push(terminal_type);
                }
            }
            _ => {}
        }
        offset += length;
    }
    Ok(terminals)
}

fn usb_terminal_capability(terminal: u16) -> Option<DeviceCapability> {
    match terminal {
        0x0201..=0x0206 | 0x0401..=0x0405 => Some(DeviceCapability::Microphone),
        0x0602..=0x0607 | 0x0700..=0x07ff => Some(DeviceCapability::NonMicrophoneCapture),
        _ => None,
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

/// Read the protected device grant record without revalidating or replacing
/// it. The read-only `list` command uses this so a query cannot withdraw
/// grants before the caller sees them.
pub fn load_device_grants(config: &DevicePolicyConfig) -> Result<DeviceGrantsRecord, GateError> {
    Ok(
        load_existing_grants(&config.device_grants_path, config.owner_uid)?
            .unwrap_or(DeviceGrantsRecord { grants: Vec::new() }),
    )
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
            0,
            1
        )
        .is_err());
        assert!(
            DevicePolicyConfig::new("/run/luwe/a.json", "/run/luwe/b.json", "not-hex", 0, 1)
                .is_err()
        );
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        assert_eq!(primary_gid_for_uid(uid).expect("current account"), gid);
        let _ = ensure_hex32("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "group").unwrap();
    }
}
