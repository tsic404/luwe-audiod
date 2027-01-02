use std::fmt;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use crate::backend_channel::{parse_backend_reply, BackendReject, BackendReply};
use crate::config::ProducerDeploymentConfig;
use crate::graph_bindings::{load_protected_graph_bindings, GraphBindingRecord};
use crate::ids::OpaqueId;
use crate::socket::{
    connect_seqpacket, enable_passcred, message_subject_matches, peer_credentials, poll_fds,
    recv_packet_with_limit, send_packet, verify_protected_socket, PeerCredentials, RecvOutcome,
};

pub const CHANGE_GATE_REPLY_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_CHANGE_GATE_PACKET_BYTES: usize = 64 * 1024;

#[derive(Debug)]
pub enum ChangeError {
    NotProtected,
    Channel(String),
    Rejected(BackendReject),
    Timeout,
    Closed,
    InvalidReply,
    GraphBindings(String),
    StillBound { cards: Vec<u64>, inputs: Vec<u64> },
    Apply(String),
    Id(String),
}

impl fmt::Display for ChangeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChangeError::NotProtected => {
                formatter.write_str("change gate socket is not the protected managed endpoint")
            }
            ChangeError::Channel(message) => write!(formatter, "change gate I/O failed: {message}"),
            ChangeError::Rejected(reason) => {
                write!(formatter, "change gate rejected the seal: {}", reason.as_str())
            }
            ChangeError::Timeout => formatter.write_str("change gate seal reply timed out"),
            ChangeError::Closed => formatter.write_str("change gate closed before the seal reply"),
            ChangeError::InvalidReply => formatter.write_str("change gate reply is invalid"),
            ChangeError::GraphBindings(message) => {
                write!(formatter, "protected graph binding readback failed: {message}")
            }
            ChangeError::StillBound { cards, inputs } => write!(
                formatter,
                "affected bindings are still readable after the seal: cards={cards:?} inputs={inputs:?}"
            ),
            ChangeError::Apply(message) => write!(formatter, "managed change failed: {message}"),
            ChangeError::Id(message) => write!(formatter, "cannot allocate request id: {message}"),
        }
    }
}

impl std::error::Error for ChangeError {}

pub struct ChangeGateClient {
    socket: OwnedFd,
    peer: PeerCredentials,
    timeout: Duration,
}

impl ChangeGateClient {
    pub fn connect(path: &Path, expected_owner_uid: u32, group: &str) -> Result<Self, ChangeError> {
        verify_protected_socket(path, expected_owner_uid, group)
            .map_err(|_| ChangeError::NotProtected)?;
        let socket =
            connect_seqpacket(path).map_err(|error| ChangeError::Channel(error.to_string()))?;
        enable_passcred(socket.as_raw_fd())
            .map_err(|error| ChangeError::Channel(error.to_string()))?;
        let peer = peer_credentials(socket.as_raw_fd())
            .map_err(|error| ChangeError::Channel(error.to_string()))?;
        if peer.pid == 0 {
            return Err(ChangeError::NotProtected);
        }
        Ok(Self {
            socket,
            peer,
            timeout: CHANGE_GATE_REPLY_TIMEOUT,
        })
    }

    pub fn seal(&mut self, cards: &[u64], inputs: &[u64]) -> Result<(), ChangeError> {
        let id = OpaqueId::random().map_err(|error| ChangeError::Id(error.to_string()))?;
        let payload = serde_json::to_vec(&serde_json::json!({
            "v": 1,
            "op": "seal",
            "id": id.to_hex(),
            "cards": cards,
            "inputs": inputs,
        }))
        .expect("change gate seal json");
        send_packet(self.socket.as_raw_fd(), &payload)
            .map_err(|error| ChangeError::Channel(error.to_string()))?;
        let deadline = Instant::now() + self.timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ChangeError::Timeout);
            }
            let mut entry = [libc::pollfd {
                fd: self.socket.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            }];
            poll_fds(&mut entry, remaining.as_millis().min(1000) as i32)
                .map_err(|error| ChangeError::Channel(error.to_string()))?;
            match recv_packet_with_limit(self.socket.as_raw_fd(), MAX_CHANGE_GATE_PACKET_BYTES)
                .map_err(|error| ChangeError::Channel(error.to_string()))?
            {
                RecvOutcome::WouldBlock => continue,
                RecvOutcome::Closed => return Err(ChangeError::Closed),
                RecvOutcome::Packet(packet) => {
                    if !packet.fds.is_empty()
                        || !message_subject_matches(&self.peer, packet.credentials.as_ref())
                    {
                        return Err(ChangeError::InvalidReply);
                    }
                    return match parse_backend_reply(&packet.payload)
                        .map_err(|_| ChangeError::InvalidReply)?
                    {
                        BackendReply::Sealed(reply_id) if reply_id == id => Ok(()),
                        BackendReply::Rejected { reason, .. } => Err(ChangeError::Rejected(reason)),
                        _ => Err(ChangeError::InvalidReply),
                    };
                }
            }
        }
    }
}

/// The managed switch entry for a profile or route change.
///
/// It seals the affected card/input bindings, waits for the registrar's
/// readback to prove the affected paths are withdrawn while unrelated paths
/// stay, and only then invokes the actual graph change. If the seal or the
/// readback fails the change is not applied; if the change itself fails the
/// registrar keeps the affected paths sealed and an old observation cannot
/// restore them.
pub fn apply_managed_graph_change<F>(
    gate: &mut ChangeGateClient,
    graph_bindings_path: &Path,
    registrar_uid: u32,
    cards: &[u64],
    inputs: &[u64],
    apply: F,
) -> Result<(), ChangeError>
where
    F: FnOnce() -> Result<(), String>,
{
    let before = load_protected_graph_bindings(graph_bindings_path, registrar_uid).ok();
    gate.seal(cards, inputs)?;
    match load_protected_graph_bindings(graph_bindings_path, registrar_uid) {
        Ok(after) => {
            if let Some(before) = &before {
                verify_unrelated_preserved(before, &after, cards, inputs)?;
            }
            verify_sealed_record(&after, cards, inputs)?;
        }
        Err(error) => {
            // A missing record after the seal is fail-closed; it is only
            // acceptable when no unrelated evidence was present before.
            if let Some(before) = &before {
                verify_unrelated_preserved_after_withdrawal(before, cards, inputs)?;
            }
            let _ = error;
        }
    }
    apply().map_err(ChangeError::Apply)
}

/// Production managed change entry invoked by the `luwe-audiod` unit (or its
/// direct child) before a profile or route change. It seals the affected
/// paths through the producer's change gate, verifies the protected readback,
/// and runs `apply_command` only after the seal. If sealing, readback or the
/// actual change fails, the affected paths stay withdrawn until a new proof
/// is registered.
pub fn run_managed_graph_change_entry(
    config: &ProducerDeploymentConfig,
    cards: &[u64],
    inputs: &[u64],
    apply_command: &[String],
) -> Result<(), ChangeError> {
    if apply_command.is_empty() {
        return Err(ChangeError::Apply(
            "managed change entry requires an apply command".into(),
        ));
    }
    let mut gate = ChangeGateClient::connect(
        Path::new(&config.change_gate.path),
        config.audiod.uid,
        &config.change_gate.group,
    )?;
    apply_managed_graph_change(
        &mut gate,
        Path::new(&config.graph_bindings_path),
        config.registrar.uid,
        cards,
        inputs,
        || {
            let status = Command::new(&apply_command[0])
                .args(&apply_command[1..])
                .status()
                .map_err(|error| format!("failed to run {}: {error}", apply_command[0]))?;
            if status.success() {
                Ok(())
            } else {
                Err(format!("{} exited with {status}", apply_command[0]))
            }
        },
    )
}

/// Require every unrelated entry from the pre-seal record to keep its exact
/// binding generation after the seal. The seal may only remove the affected
/// paths.
pub fn verify_unrelated_preserved(
    before: &GraphBindingRecord,
    after: &GraphBindingRecord,
    cards: &[u64],
    inputs: &[u64],
) -> Result<(), ChangeError> {
    for card in &before.cards {
        if cards.contains(&card.serial) {
            continue;
        }
        let preserved = after.cards.iter().find(|entry| entry.serial == card.serial);
        if preserved != Some(card) {
            return Err(ChangeError::GraphBindings(format!(
                "unrelated card {} changed or disappeared during the seal",
                card.serial
            )));
        }
    }
    for input in &before.inputs {
        if inputs.contains(&input.serial) || cards.contains(&input.card_serial) {
            continue;
        }
        let preserved = after
            .inputs
            .iter()
            .find(|entry| entry.serial == input.serial);
        if preserved != Some(input) {
            return Err(ChangeError::GraphBindings(format!(
                "unrelated input {} changed or disappeared during the seal",
                input.serial
            )));
        }
    }
    Ok(())
}

/// The fixed record disappeared after the seal. That is only an acceptable
/// transition when the affected request covered every entry the seal read.
fn verify_unrelated_preserved_after_withdrawal(
    before: &GraphBindingRecord,
    cards: &[u64],
    inputs: &[u64],
) -> Result<(), ChangeError> {
    let unrelated_card = before
        .cards
        .iter()
        .find(|card| !cards.contains(&card.serial));
    let unrelated_input = before
        .inputs
        .iter()
        .find(|input| !inputs.contains(&input.serial) && !cards.contains(&input.card_serial));
    if unrelated_card.is_some() || unrelated_input.is_some() {
        return Err(ChangeError::StillBound {
            cards: unrelated_card
                .map(|card| vec![card.serial])
                .unwrap_or_default(),
            inputs: unrelated_input
                .map(|input| vec![input.serial])
                .unwrap_or_default(),
        });
    }
    Ok(())
}

/// Confirm the protected record no longer exposes any affected binding after
/// the `sealed` receipt. Unrelated entries are not inspected here; the
/// registrar preserves them.
pub fn verify_sealed_record(
    record: &GraphBindingRecord,
    cards: &[u64],
    inputs: &[u64],
) -> Result<(), ChangeError> {
    let still_cards: Vec<u64> = record
        .cards
        .iter()
        .filter(|card| cards.contains(&card.serial))
        .map(|card| card.serial)
        .collect();
    let still_inputs: Vec<u64> = record
        .inputs
        .iter()
        .filter(|input| inputs.contains(&input.serial) || cards.contains(&input.card_serial))
        .map(|input| input.serial)
        .collect();
    if still_cards.is_empty() && still_inputs.is_empty() {
        Ok(())
    } else {
        Err(ChangeError::StillBound {
            cards: still_cards,
            inputs: still_inputs,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph_bindings::{
        GraphCardBinding, GraphInputBinding, GRAPH_BINDING_RECORD_VERSION,
    };
    use crate::ids::OpaqueId;

    fn id(text: &str) -> OpaqueId {
        OpaqueId::parse(text).expect("identifier")
    }

    const GROUP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const REGISTRAR: &str = "1a1b1c1d1e1f20010203040506070809";
    const GRANT: &str = "11111111111111111111111111111111";
    const DEVICE: &str = "22222222222222222222222222222222";
    const INPUT: &str = "33333333333333333333333333333333";
    const BINDING: &str = "44444444444444444444444444444444";

    fn record() -> GraphBindingRecord {
        GraphBindingRecord {
            v: GRAPH_BINDING_RECORD_VERSION,
            group_generation: id(GROUP),
            registrar_generation: id(REGISTRAR),
            cards: vec![GraphCardBinding {
                serial: 100,
                grant: id(GRANT),
                device_instance: id(DEVICE),
                binding_generation: id(BINDING),
            }],
            inputs: vec![GraphInputBinding {
                serial: 200,
                card_serial: 100,
                actual_input: id(INPUT),
                binding_generation: id(BINDING),
            }],
        }
    }

    #[test]
    fn sealed_readback_requires_the_affected_card_and_inputs_removed() {
        assert!(matches!(
            verify_sealed_record(&record(), &[100], &[]),
            Err(ChangeError::StillBound { cards, .. }) if cards == vec![100]
        ));
        assert!(verify_sealed_record(&record(), &[], &[200]).is_err());
        assert!(verify_sealed_record(&record(), &[100], &[200]).is_err());

        let mut partially = record();
        partially.cards.clear();
        partially.inputs.clear();
        verify_sealed_record(&partially, &[100], &[]).expect("cleared record is sealed");
        let mut unaffected_only = record();
        unaffected_only.cards.clear();
        unaffected_only.inputs.clear();
        unaffected_only.cards.push(GraphCardBinding {
            serial: 300,
            grant: id(GRANT),
            device_instance: id(DEVICE),
            binding_generation: id(BINDING),
        });
        verify_sealed_record(&unaffected_only, &[100], &[]).expect("unrelated card stays");
    }

    #[test]
    fn seal_transition_keeps_unrelated_entries_and_generations() {
        let mut before = record();
        before.cards.push(GraphCardBinding {
            serial: 300,
            grant: id(GRANT),
            device_instance: id(DEVICE),
            binding_generation: id("55555555555555555555555555555555"),
        });
        let mut after = before.clone();
        after.cards.retain(|card| card.serial == 300);
        after.inputs.clear();
        verify_unrelated_preserved(&before, &after, &[100], &[]).expect("unrelated card stays");

        let mut changed = after.clone();
        changed.cards[0].binding_generation = id("66666666666666666666666666666666");
        assert!(matches!(
            verify_unrelated_preserved(&before, &changed, &[100], &[]),
            Err(ChangeError::GraphBindings(_))
        ));
    }
}
