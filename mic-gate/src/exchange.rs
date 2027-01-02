use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::catalog::{Candidate, CatalogSnapshot};
use crate::ids::OpaqueId;
use crate::strict_json::{parse_unique_value, Nullable};

pub const EXCHANGE_VERSION: u64 = 2;
pub const MAX_EXCHANGE_PACKET_BYTES: usize = 1024 * 1024;

pub const OP_CANDIDATE: &str = "candidate";
pub const OP_SUBSCRIBE: &str = "subscribe";
pub const OP_SNAPSHOT: &str = "snapshot";
pub const OP_ERROR: &str = "error";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidArgument,
    NotAuthorized,
    StaleRevision,
    Conflict,
    Unsupported,
    ProtocolMismatch,
    AuthorityUnavailable,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorCode::InvalidArgument => "invalid_argument",
            ErrorCode::NotAuthorized => "not_authorized",
            ErrorCode::StaleRevision => "stale_revision",
            ErrorCode::Conflict => "conflict",
            ErrorCode::Unsupported => "unsupported",
            ErrorCode::ProtocolMismatch => "protocol_mismatch",
            ErrorCode::AuthorityUnavailable => "authority_unavailable",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateRequest {
    pub id: OpaqueId,
    pub candidate: Candidate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscribeRequest {
    pub id: OpaqueId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotMessage {
    pub id: OpaqueId,
    pub snapshot: CatalogSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorMessage {
    pub id: Option<OpaqueId>,
    pub code: ErrorCode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientMessage {
    Candidate(CandidateRequest),
    Subscribe(SubscribeRequest),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerMessage {
    Snapshot(SnapshotMessage),
    Error(ErrorMessage),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageError {
    pub code: ErrorCode,
    pub id: Option<OpaqueId>,
    pub fatal: bool,
}

impl MessageError {
    fn new(code: ErrorCode, id: Option<OpaqueId>, fatal: bool) -> Self {
        Self { code, id, fatal }
    }

    fn fatal(code: ErrorCode, id: Option<OpaqueId>) -> Self {
        Self::new(code, id, true)
    }

    fn recoverable(code: ErrorCode, id: Option<OpaqueId>) -> Self {
        Self::new(code, id, false)
    }
}

pub fn parse_client_message(bytes: &[u8]) -> Result<ClientMessage, MessageError> {
    let value = parse_unique_value(bytes)
        .map_err(|_| MessageError::fatal(ErrorCode::InvalidArgument, None))?;
    let Value::Object(object) = value else {
        return Err(MessageError::fatal(ErrorCode::InvalidArgument, None));
    };
    let id = extract_id(&object);
    let version = match object.get("v").and_then(Value::as_u64) {
        Some(version) => version,
        None => return Err(MessageError::recoverable(ErrorCode::InvalidArgument, id)),
    };
    if version != EXCHANGE_VERSION {
        return Err(MessageError::recoverable(ErrorCode::ProtocolMismatch, id));
    }
    let operation = match object.get("op").and_then(Value::as_str) {
        Some(operation) => operation,
        None => return Err(MessageError::recoverable(ErrorCode::InvalidArgument, id)),
    };
    let Some(id) = id else {
        return Err(MessageError::fatal(ErrorCode::InvalidArgument, None));
    };
    let mut remaining = object.clone();
    remaining.remove("v");
    remaining.remove("op");
    remaining.remove("id");
    match operation {
        OP_CANDIDATE => {
            let candidate: Candidate = serde_json::from_value(Value::Object(remaining))
                .map_err(|_| MessageError::recoverable(ErrorCode::InvalidArgument, Some(id)))?;
            candidate
                .validate_shape()
                .map_err(|_| MessageError::recoverable(ErrorCode::InvalidArgument, Some(id)))?;
            Ok(ClientMessage::Candidate(CandidateRequest { id, candidate }))
        }
        OP_SUBSCRIBE => {
            if !remaining.is_empty() {
                return Err(MessageError::recoverable(
                    ErrorCode::InvalidArgument,
                    Some(id),
                ));
            }
            Ok(ClientMessage::Subscribe(SubscribeRequest { id }))
        }
        _ => Err(MessageError::recoverable(ErrorCode::Unsupported, Some(id))),
    }
}

pub fn parse_server_message(bytes: &[u8]) -> Result<ServerMessage, String> {
    let value = parse_unique_value(bytes).map_err(|error| error.message().to_string())?;
    let Value::Object(mut object) = value else {
        return Err("server message must be a JSON object".into());
    };
    let version = object
        .get("v")
        .and_then(Value::as_u64)
        .ok_or_else(|| "server message is missing v".to_string())?;
    if version != EXCHANGE_VERSION {
        return Err("server message has an unsupported exchange version".into());
    }
    let operation = object
        .get("op")
        .and_then(Value::as_str)
        .ok_or_else(|| "server message is missing op".to_string())?;
    match operation {
        OP_SNAPSHOT => {
            if object.len() != 4 || !object.contains_key("id") || !object.contains_key("snapshot") {
                return Err("snapshot message field set does not match the schema".into());
            }
            let id = extract_id(&object)
                .ok_or_else(|| "snapshot message has no request id".to_string())?;
            let snapshot_value = object
                .remove("snapshot")
                .ok_or_else(|| "snapshot message is missing snapshot".to_string())?;
            let snapshot: CatalogSnapshot = serde_json::from_value(snapshot_value)
                .map_err(|error| format!("snapshot payload is invalid: {error}"))?;
            Ok(ServerMessage::Snapshot(SnapshotMessage { id, snapshot }))
        }
        OP_ERROR => {
            if object.len() != 4 || !object.contains_key("id") || !object.contains_key("code") {
                return Err("error message field set does not match the schema".into());
            }
            let id = match object.get("id") {
                Some(Value::Null) => None,
                Some(Value::String(text)) => Some(
                    OpaqueId::parse(text)
                        .map_err(|_| "error message id must be null or 32 lowercase hex")?,
                ),
                Some(_) => return Err("error message id must be null or 32 lowercase hex".into()),
                None => return Err("error message is missing id".into()),
            };
            let code_value = object
                .get("code")
                .cloned()
                .ok_or_else(|| "error message is missing code".to_string())?;
            let code: ErrorCode = serde_json::from_value(code_value)
                .map_err(|_| "error message code is unsupported".to_string())?;
            Ok(ServerMessage::Error(ErrorMessage { id, code }))
        }
        _ => Err("server message has an unsupported op".into()),
    }
}

#[derive(Serialize)]
struct CandidateWire<'a> {
    v: u64,
    op: &'static str,
    id: OpaqueId,
    #[serde(flatten)]
    candidate: &'a Candidate,
}

#[derive(Serialize)]
struct SubscribeWire {
    v: u64,
    op: &'static str,
    id: OpaqueId,
}

#[derive(Serialize)]
struct SnapshotWire<'a> {
    v: u64,
    op: &'static str,
    id: OpaqueId,
    snapshot: &'a CatalogSnapshot,
}

#[derive(Serialize)]
struct ErrorWire {
    v: u64,
    op: &'static str,
    id: Nullable<OpaqueId>,
    code: ErrorCode,
}

pub fn encode_candidate(request: &CandidateRequest) -> Vec<u8> {
    serde_json::to_vec(&CandidateWire {
        v: EXCHANGE_VERSION,
        op: OP_CANDIDATE,
        id: request.id,
        candidate: &request.candidate,
    })
    .expect("candidate message serializes")
}

pub fn encode_subscribe(request: &SubscribeRequest) -> Vec<u8> {
    serde_json::to_vec(&SubscribeWire {
        v: EXCHANGE_VERSION,
        op: OP_SUBSCRIBE,
        id: request.id,
    })
    .expect("subscribe message serializes")
}

pub fn encode_snapshot(message: &SnapshotMessage) -> Vec<u8> {
    serde_json::to_vec(&SnapshotWire {
        v: EXCHANGE_VERSION,
        op: OP_SNAPSHOT,
        id: message.id,
        snapshot: &message.snapshot,
    })
    .expect("snapshot message serializes")
}

pub fn encode_error(message: &ErrorMessage) -> Vec<u8> {
    serde_json::to_vec(&ErrorWire {
        v: EXCHANGE_VERSION,
        op: OP_ERROR,
        id: Nullable(message.id),
        code: message.code,
    })
    .expect("error message serializes")
}

fn extract_id(object: &serde_json::Map<String, Value>) -> Option<OpaqueId> {
    object
        .get("id")
        .and_then(Value::as_str)
        .and_then(|text| OpaqueId::parse(text).ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{Candidate, CandidateCard, CandidateHardwareEndpoint, GraphKey};

    fn id(text: &str) -> OpaqueId {
        OpaqueId::parse(text).expect("identifier")
    }

    fn candidate() -> Candidate {
        Candidate {
            group_generation: id("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            graph_revision: 4,
            cards: vec![CandidateCard {
                graph_card: GraphKey {
                    group_generation: id("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                    instance: id("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
                },
                grant: id("cccccccccccccccccccccccccccccccc"),
            }],
            hardware_endpoints: vec![CandidateHardwareEndpoint {
                graph_endpoint: GraphKey {
                    group_generation: id("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                    instance: id("dddddddddddddddddddddddddddddddd"),
                },
                graph_card: GraphKey {
                    group_generation: id("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                    instance: id("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
                },
                actual_input: id("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"),
            }],
            software_endpoints: Vec::new(),
        }
    }

    #[test]
    fn candidate_round_trip_uses_exact_v2_envelope_and_payload_fields() {
        let request = CandidateRequest {
            id: id("11111111111111111111111111111111"),
            candidate: candidate(),
        };
        let bytes = encode_candidate(&request);
        assert_eq!(
            parse_client_message(&bytes),
            Ok(ClientMessage::Candidate(request))
        );
        let value: Value = serde_json::from_slice(&bytes).expect("json");
        let object = value.as_object().expect("object");
        assert_eq!(object["v"], 2);
        assert_eq!(object["op"], "candidate");
        assert!(object.contains_key("cards"));
        assert!(object.contains_key("hardware_endpoints"));
        assert!(object.contains_key("software_endpoints"));
    }

    #[test]
    fn subscribe_round_trips_and_rejects_extra_fields() {
        let request = SubscribeRequest {
            id: id("22222222222222222222222222222222"),
        };
        let bytes = encode_subscribe(&request);
        assert_eq!(
            parse_client_message(&bytes),
            Ok(ClientMessage::Subscribe(request))
        );
        let mut value: Value = serde_json::from_slice(&bytes).expect("json");
        value["extra"] = Value::Array(Vec::new());
        let error = parse_client_message(&serde_json::to_vec(&value).expect("json"))
            .expect_err("extra field");
        assert_eq!(error.code, ErrorCode::InvalidArgument);
        assert!(!error.fatal);
    }

    #[test]
    fn client_parser_reports_version_operation_and_shape_errors() {
        let request = CandidateRequest {
            id: id("33333333333333333333333333333333"),
            candidate: candidate(),
        };
        let mut value: Value = serde_json::from_slice(&encode_candidate(&request)).expect("json");
        value["v"] = Value::from(1);
        let error =
            parse_client_message(&serde_json::to_vec(&value).expect("json")).expect_err("v1");
        assert_eq!(error.code, ErrorCode::ProtocolMismatch);
        assert_eq!(error.id, Some(request.id));

        let mut value: Value = serde_json::from_slice(&encode_candidate(&request)).expect("json");
        value["op"] = Value::String("watch".into());
        let error =
            parse_client_message(&serde_json::to_vec(&value).expect("json")).expect_err("op");
        assert_eq!(error.code, ErrorCode::Unsupported);

        let mut value: Value = serde_json::from_slice(&encode_candidate(&request)).expect("json");
        value["cards"][0]
            .as_object_mut()
            .expect("object")
            .remove("grant");
        let error =
            parse_client_message(&serde_json::to_vec(&value).expect("json")).expect_err("shape");
        assert_eq!(error.code, ErrorCode::InvalidArgument);
    }

    #[test]
    fn duplicate_keys_and_non_object_packets_are_fatal() {
        let request = CandidateRequest {
            id: id("44444444444444444444444444444444"),
            candidate: candidate(),
        };
        let text = String::from_utf8(encode_candidate(&request)).expect("utf8");
        let duplicated = text.replacen(
            "\"graph_revision\":4",
            "\"graph_revision\":4,\"graph_revision\":5",
            1,
        );
        let error = parse_client_message(duplicated.as_bytes()).expect_err("duplicate");
        assert!(error.fatal);
        let error = parse_client_message(b"[]").expect_err("array");
        assert!(error.fatal);
    }

    #[test]
    fn server_snapshot_and_error_messages_round_trip() {
        let snapshot = CatalogSnapshot {
            group_generation: id("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            graph_revision: 1,
            revision: 2,
            cards: Vec::new(),
            endpoints: Vec::new(),
        };
        let message = SnapshotMessage {
            id: id("55555555555555555555555555555555"),
            snapshot,
        };
        assert_eq!(
            parse_server_message(&encode_snapshot(&message)),
            Ok(ServerMessage::Snapshot(message))
        );
        let error = ErrorMessage {
            id: None,
            code: ErrorCode::InvalidArgument,
        };
        assert_eq!(
            parse_server_message(&encode_error(&error)),
            Ok(ServerMessage::Error(error))
        );
        let error = ErrorMessage {
            id: Some(id("66666666666666666666666666666666")),
            code: ErrorCode::NotAuthorized,
        };
        assert_eq!(
            parse_server_message(&encode_error(&error)),
            Ok(ServerMessage::Error(error))
        );
    }

    #[test]
    fn snapshot_parser_rejects_wrong_op_and_missing_snapshot_column() {
        let error = serde_json::json!({
            "v": 2,
            "op": "error",
            "id": null,
            "code": "invalid_argument"
        });
        assert!(parse_server_message(&serde_json::to_vec(&error).expect("json")).is_ok());
        let bad_snapshot = serde_json::json!({
            "v": 2,
            "op": "snapshot",
            "id": "77777777777777777777777777777777",
            "snapshot": {
                "group_generation": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "graph_revision": 1,
                "revision": 1,
                "cards": [],
                "endpoints": [{
                    "endpoint_ref": {"kind":"capture_endpoint","id":"11111111111111111111111111111111","generation":"22222222222222222222222222222222"},
                    "graph_endpoint": {"group_generation":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","instance":"33333333333333333333333333333333"},
                    "kind": "software",
                    "card_ref": null,
                    "graph_card": null,
                    "source": null
                }]
            }
        });
        assert!(parse_server_message(&serde_json::to_vec(&bad_snapshot).expect("json")).is_err());
    }
}
