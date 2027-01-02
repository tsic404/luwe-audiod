use std::collections::BTreeSet;
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::ids::OpaqueId;
use crate::proven_bindings::ProvenBindingRecord;
use crate::socket::{
    connect_seqpacket, enable_passcred, message_subject_matches, peer_credentials, poll_fds,
    recv_packet_with_limit, send_packet, verify_protected_socket, PeerCredentials, RecvOutcome,
};
use crate::strict_json::{has_object_record_shape, parse_unique_value, unique_object};

pub const BACKEND_CHANNEL_VERSION: u64 = 1;
pub const MAX_BACKEND_PACKET_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendSealRequest {
    pub id: OpaqueId,
    pub group_generation: OpaqueId,
    pub backend_generation: OpaqueId,
    pub cards: Vec<u64>,
    pub inputs: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendRequest {
    Observe(ProvenBindingRecord),
    Seal(BackendSealRequest),
    Unavailable {
        group_generation: OpaqueId,
        backend_generation: OpaqueId,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendReject {
    InvalidArgument,
    NotAuthorized,
    GroupGenerationMismatch,
    BackendInstanceChanged,
    UnprovenAssociation,
    Unavailable,
}

impl BackendReject {
    pub fn as_str(self) -> &'static str {
        match self {
            BackendReject::InvalidArgument => "invalid_argument",
            BackendReject::NotAuthorized => "not_authorized",
            BackendReject::GroupGenerationMismatch => "group_generation_mismatch",
            BackendReject::BackendInstanceChanged => "backend_instance_changed",
            BackendReject::UnprovenAssociation => "unproven_association",
            BackendReject::Unavailable => "unavailable",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "invalid_argument" => Some(BackendReject::InvalidArgument),
            "not_authorized" => Some(BackendReject::NotAuthorized),
            "group_generation_mismatch" => Some(BackendReject::GroupGenerationMismatch),
            "backend_instance_changed" => Some(BackendReject::BackendInstanceChanged),
            "unproven_association" => Some(BackendReject::UnprovenAssociation),
            "unavailable" => Some(BackendReject::Unavailable),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendReply {
    Observed,
    Withdrawn,
    Sealed(OpaqueId),
    Rejected {
        id: Option<OpaqueId>,
        reason: BackendReject,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendParseError {
    Malformed,
    InvalidArgument,
}

fn id_from_value(value: &Value, field: &'static str) -> Result<OpaqueId, BackendParseError> {
    let text = value.as_str().ok_or(BackendParseError::InvalidArgument)?;
    OpaqueId::parse(text).map_err(|_| {
        let _ = field;
        BackendParseError::InvalidArgument
    })
}

fn u64_list(value: &Value) -> Result<Vec<u64>, BackendParseError> {
    let items = value.as_array().ok_or(BackendParseError::InvalidArgument)?;
    let mut seen = BTreeSet::new();
    let mut result = Vec::with_capacity(items.len());
    for item in items {
        let number = item.as_u64().ok_or(BackendParseError::InvalidArgument)?;
        if !seen.insert(number) {
            return Err(BackendParseError::InvalidArgument);
        }
        result.push(number);
    }
    Ok(result)
}

pub fn parse_backend_request(bytes: &[u8]) -> Result<BackendRequest, BackendParseError> {
    let value = parse_unique_value(bytes).map_err(|_| BackendParseError::Malformed)?;
    let object = value
        .as_object()
        .ok_or(BackendParseError::InvalidArgument)?;
    let version = object
        .get("v")
        .and_then(Value::as_u64)
        .ok_or(BackendParseError::InvalidArgument)?;
    if version != BACKEND_CHANNEL_VERSION {
        return Err(BackendParseError::InvalidArgument);
    }
    let operation = object
        .get("op")
        .and_then(Value::as_str)
        .ok_or(BackendParseError::InvalidArgument)?;
    match operation {
        "observe" => parse_observe(&value),
        "seal" => parse_seal(&value),
        "unavailable" => parse_unavailable(&value),
        _ => Err(BackendParseError::InvalidArgument),
    }
}

fn parse_observe(value: &Value) -> Result<BackendRequest, BackendParseError> {
    let keys = [
        "v",
        "op",
        "group_generation",
        "backend_generation",
        "cards",
        "inputs",
    ];
    if unique_object(value, &keys).is_none()
        || !has_object_record_shape(value, &["cards", "inputs"])
    {
        return Err(BackendParseError::InvalidArgument);
    }
    let mut record_value = value.clone();
    record_value
        .as_object_mut()
        .expect("checked object")
        .remove("op");
    let record = ProvenBindingRecord::from_value(record_value)
        .map_err(|_| BackendParseError::InvalidArgument)?;
    Ok(BackendRequest::Observe(record))
}

fn parse_seal(value: &Value) -> Result<BackendRequest, BackendParseError> {
    let keys = [
        "v",
        "op",
        "id",
        "group_generation",
        "backend_generation",
        "cards",
        "inputs",
    ];
    let object = unique_object(value, &keys).ok_or(BackendParseError::InvalidArgument)?;
    let id = id_from_value(&object["id"], "id")?;
    let group_generation = id_from_value(&object["group_generation"], "group_generation")?;
    let backend_generation = id_from_value(&object["backend_generation"], "backend_generation")?;
    let cards = u64_list(&object["cards"])?;
    let inputs = u64_list(&object["inputs"])?;
    Ok(BackendRequest::Seal(BackendSealRequest {
        id,
        group_generation,
        backend_generation,
        cards,
        inputs,
    }))
}

fn parse_unavailable(value: &Value) -> Result<BackendRequest, BackendParseError> {
    let keys = ["v", "op", "group_generation", "backend_generation"];
    let object = unique_object(value, &keys).ok_or(BackendParseError::InvalidArgument)?;
    let group_generation = id_from_value(&object["group_generation"], "group_generation")?;
    let backend_generation = id_from_value(&object["backend_generation"], "backend_generation")?;
    Ok(BackendRequest::Unavailable {
        group_generation,
        backend_generation,
    })
}

pub fn encode_observe_request(record: &ProvenBindingRecord) -> Vec<u8> {
    let mut value = serde_json::to_value(record).expect("proven binding serializes");
    let object = value.as_object_mut().expect("record is an object");
    object.insert("op".into(), Value::String("observe".into()));
    serde_json::to_vec(&value).expect("json serializes")
}

pub fn encode_seal_request(request: &BackendSealRequest) -> Vec<u8> {
    let value = json!({
        "v": BACKEND_CHANNEL_VERSION,
        "op": "seal",
        "id": request.id.to_hex(),
        "group_generation": request.group_generation.to_hex(),
        "backend_generation": request.backend_generation.to_hex(),
        "cards": request.cards,
        "inputs": request.inputs,
    });
    serde_json::to_vec(&value).expect("json serializes")
}

pub fn encode_unavailable_request(
    group_generation: OpaqueId,
    backend_generation: OpaqueId,
) -> Vec<u8> {
    let value = json!({
        "v": BACKEND_CHANNEL_VERSION,
        "op": "unavailable",
        "group_generation": group_generation.to_hex(),
        "backend_generation": backend_generation.to_hex(),
    });
    serde_json::to_vec(&value).expect("json serializes")
}

/// The managed graph change path asks the producer to seal affected bindings
/// before applying a profile or source change. The producer fills in the
/// current group/backend generations when forwarding the request to the
/// registrar.
pub fn parse_change_gate_seal(
    bytes: &[u8],
) -> Result<(OpaqueId, Vec<u64>, Vec<u64>), BackendParseError> {
    let value = parse_unique_value(bytes).map_err(|_| BackendParseError::Malformed)?;
    let object = unique_object(&value, &["v", "op", "id", "cards", "inputs"])
        .ok_or(BackendParseError::InvalidArgument)?;
    if object.get("v").and_then(Value::as_u64) != Some(BACKEND_CHANNEL_VERSION)
        || object.get("op").and_then(Value::as_str) != Some("seal")
    {
        return Err(BackendParseError::InvalidArgument);
    }
    let id = id_from_value(&object["id"], "id")?;
    let cards = u64_list(&object["cards"])?;
    let inputs = u64_list(&object["inputs"])?;
    Ok((id, cards, inputs))
}

pub fn encode_backend_reply(reply: &BackendReply) -> Vec<u8> {
    let value = match reply {
        BackendReply::Observed => json!({
            "v": BACKEND_CHANNEL_VERSION,
            "op": "observed",
        }),
        BackendReply::Withdrawn => json!({
            "v": BACKEND_CHANNEL_VERSION,
            "op": "withdrawn",
        }),
        BackendReply::Sealed(id) => json!({
            "v": BACKEND_CHANNEL_VERSION,
            "op": "sealed",
            "id": id.to_hex(),
        }),
        BackendReply::Rejected { id, reason } => {
            let mut value = serde_json::Map::new();
            value.insert("v".into(), json!(BACKEND_CHANNEL_VERSION));
            value.insert("op".into(), json!("rejected"));
            if let Some(id) = id {
                value.insert("id".into(), json!(id.to_hex()));
            }
            value.insert("reason".into(), json!(reason.as_str()));
            Value::Object(value)
        }
    };
    serde_json::to_vec(&value).expect("json serializes")
}

pub fn parse_backend_reply(bytes: &[u8]) -> Result<BackendReply, BackendParseError> {
    let value = parse_unique_value(bytes).map_err(|_| BackendParseError::Malformed)?;
    let object = value
        .as_object()
        .ok_or(BackendParseError::InvalidArgument)?;
    if object.get("v").and_then(Value::as_u64) != Some(BACKEND_CHANNEL_VERSION) {
        return Err(BackendParseError::InvalidArgument);
    }
    match object.get("op").and_then(Value::as_str) {
        Some("observed") => {
            unique_object(&value, &["v", "op"]).ok_or(BackendParseError::InvalidArgument)?;
            Ok(BackendReply::Observed)
        }
        Some("withdrawn") => {
            unique_object(&value, &["v", "op"]).ok_or(BackendParseError::InvalidArgument)?;
            Ok(BackendReply::Withdrawn)
        }
        Some("sealed") => {
            let object = unique_object(&value, &["v", "op", "id"])
                .ok_or(BackendParseError::InvalidArgument)?;
            Ok(BackendReply::Sealed(id_from_value(&object["id"], "id")?))
        }
        Some("rejected") => {
            let allowed = if object.contains_key("id") {
                vec!["v", "op", "id", "reason"]
            } else {
                vec!["v", "op", "reason"]
            };
            let object =
                unique_object(&value, &allowed).ok_or(BackendParseError::InvalidArgument)?;
            let reason = object
                .get("reason")
                .and_then(Value::as_str)
                .and_then(BackendReject::parse)
                .ok_or(BackendParseError::InvalidArgument)?;
            let id = match object.get("id") {
                Some(value) => Some(id_from_value(value, "id")?),
                None => None,
            };
            Ok(BackendReply::Rejected { id, reason })
        }
        _ => Err(BackendParseError::InvalidArgument),
    }
}

const BACKEND_CLIENT_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug)]
pub enum BackendClientError {
    Io(String),
    NotProtected,
    Rejected(BackendReject),
    InvalidReply,
    Timeout,
    Closed,
}

impl std::fmt::Display for BackendClientError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BackendClientError::Io(message) => {
                write!(formatter, "backend channel I/O failed: {message}")
            }
            BackendClientError::NotProtected => {
                formatter.write_str("backend channel peer does not match the registrar identity")
            }
            BackendClientError::Rejected(reason) => {
                write!(formatter, "backend request rejected: {}", reason.as_str())
            }
            BackendClientError::InvalidReply => formatter.write_str("backend reply is invalid"),
            BackendClientError::Timeout => formatter.write_str("backend reply timed out"),
            BackendClientError::Closed => formatter.write_str("backend channel closed"),
        }
    }
}

impl std::error::Error for BackendClientError {}

pub struct BackendClient {
    socket: OwnedFd,
    peer: PeerCredentials,
    timeout: Duration,
}

impl BackendClient {
    pub fn connect(
        path: &std::path::Path,
        expected_registrar_uid: u32,
        group: &str,
    ) -> Result<Self, BackendClientError> {
        verify_protected_socket(path, expected_registrar_uid, group)
            .map_err(|_| BackendClientError::NotProtected)?;
        let socket =
            connect_seqpacket(path).map_err(|error| BackendClientError::Io(error.to_string()))?;
        enable_passcred(socket.as_raw_fd())
            .map_err(|error| BackendClientError::Io(error.to_string()))?;
        let peer = peer_credentials(socket.as_raw_fd())
            .map_err(|error| BackendClientError::Io(error.to_string()))?;
        if peer.uid != expected_registrar_uid || peer.pid == 0 {
            return Err(BackendClientError::NotProtected);
        }
        Ok(Self {
            socket,
            peer,
            timeout: BACKEND_CLIENT_TIMEOUT,
        })
    }

    pub fn peer(&self) -> PeerCredentials {
        self.peer
    }

    pub fn request(&mut self, payload: &[u8]) -> Result<BackendReply, BackendClientError> {
        send_packet(self.socket.as_raw_fd(), payload)
            .map_err(|error| BackendClientError::Io(error.to_string()))?;
        let deadline = Instant::now() + self.timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(BackendClientError::Timeout);
            }
            let mut poll_entry = [libc::pollfd {
                fd: self.socket.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            }];
            poll_fds(&mut poll_entry, remaining.as_millis().min(1000) as i32)
                .map_err(|error| BackendClientError::Io(error.to_string()))?;
            match recv_packet_with_limit(self.socket.as_raw_fd(), MAX_BACKEND_PACKET_BYTES)
                .map_err(|error| BackendClientError::Io(error.to_string()))?
            {
                RecvOutcome::WouldBlock => continue,
                RecvOutcome::Closed => return Err(BackendClientError::Closed),
                RecvOutcome::Packet(packet) => {
                    if !packet.fds.is_empty()
                        || !message_subject_matches(&self.peer, packet.credentials.as_ref())
                    {
                        return Err(BackendClientError::InvalidReply);
                    }
                    return match parse_backend_reply(&packet.payload)
                        .map_err(|_| BackendClientError::InvalidReply)?
                    {
                        BackendReply::Rejected { reason, .. } => {
                            Err(BackendClientError::Rejected(reason))
                        }
                        reply => Ok(reply),
                    };
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proven_bindings::{BindingDirection, ProvenCardBinding, ProvenInputBinding};
    use crate::strict_json::Nullable;

    fn id(text: &str) -> OpaqueId {
        OpaqueId::parse(text).expect("id")
    }

    const GROUP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const BACKEND: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const REQUEST: &str = "cccccccccccccccccccccccccccccccc";
    const GRANT: &str = "11111111111111111111111111111111";
    const DEVICE: &str = "22222222222222222222222222222222";
    const INPUT: &str = "33333333333333333333333333333333";
    const SOURCE: &str = "44444444444444444444444444444444";
    const PROFILE: &str = "55555555555555555555555555555555";

    fn observation() -> ProvenBindingRecord {
        ProvenBindingRecord {
            v: 1,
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
    fn observe_and_seal_requests_round_trip_strictly() {
        let record = observation();
        assert_eq!(
            parse_backend_request(&encode_observe_request(&record)).expect("observe"),
            BackendRequest::Observe(record)
        );
        let seal = BackendSealRequest {
            id: id(REQUEST),
            group_generation: id(GROUP),
            backend_generation: id(BACKEND),
            cards: vec![100],
            inputs: Vec::new(),
        };
        assert_eq!(
            parse_backend_request(&encode_seal_request(&seal)).expect("seal"),
            BackendRequest::Seal(seal)
        );

        let mut value = serde_json::to_value(observation()).expect("json");
        value["op"] = serde_json::json!("observe");
        value["cards"][0]["name"] = serde_json::json!("same-name-card");
        assert!(parse_backend_request(&serde_json::to_vec(&value).expect("json")).is_err());

        let duplicate = br#"{"v":1,"op":"seal","id":"cccccccccccccccccccccccccccccccc","group_generation":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","backend_generation":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","cards":[100],"cards":[100],"inputs":[]}"#;
        assert!(parse_backend_request(duplicate).is_err());
        let duplicate_serial = br#"{"v":1,"op":"seal","id":"cccccccccccccccccccccccccccccccc","group_generation":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","backend_generation":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","cards":[100,100],"inputs":[]}"#;
        assert!(parse_backend_request(duplicate_serial).is_err());
    }

    #[test]
    fn replies_round_trip_and_reject_extra_fields() {
        let id = id(REQUEST);
        for reply in [
            BackendReply::Observed,
            BackendReply::Withdrawn,
            BackendReply::Sealed(id),
            BackendReply::Rejected {
                id: Some(id),
                reason: BackendReject::UnprovenAssociation,
            },
            BackendReply::Rejected {
                id: None,
                reason: BackendReject::InvalidArgument,
            },
        ] {
            assert_eq!(
                parse_backend_reply(&encode_backend_reply(&reply)).expect("reply"),
                reply
            );
        }
        let mut value = serde_json::to_value(json!({
            "v": 1,
            "op": "observed",
        }))
        .expect("json");
        value["extra"] = json!(true);
        assert!(parse_backend_reply(&serde_json::to_vec(&value).expect("json")).is_err());
    }
}
