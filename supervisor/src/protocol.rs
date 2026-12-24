use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as Json};

pub const PROTOCOL_VERSION: u64 = 1;
pub const OP_STOP_GROUP: &str = "StopGroup";
pub const OP_READ_ADMISSION: &str = "ReadAdmission";

pub const ERR_INVALID_ARGUMENT: &str = "invalid_argument";
pub const ERR_UNAUTHENTICATED: &str = "unauthenticated";
pub const ERR_NOT_AUTHORIZED: &str = "not_authorized";
pub const ERR_STALE_GENERATION: &str = "stale_generation";
pub const ERR_CONFLICT: &str = "conflict";
pub const ERR_AUTHORITY_UNAVAILABLE: &str = "authority_unavailable";

pub const MAX_DATAGRAM_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    CloseUnproven,
    GraphFailed,
    AuthorityLost,
}

impl StopReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CloseUnproven => "close_unproven",
            Self::GraphFailed => "graph_failed",
            Self::AuthorityLost => "authority_lost",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "close_unproven" => Some(Self::CloseUnproven),
            "graph_failed" => Some(Self::GraphFailed),
            "authority_lost" => Some(Self::AuthorityLost),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    StopGroup {
        id: String,
        boot: String,
        group: String,
        reason: StopReason,
        close_timing: CloseTiming,
    },
    ReadAdmission {
        id: String,
        boot: String,
        group: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseTiming {
    Missing,
    Invalid,
    Valid { issued_at_ns: u64, deadline_ns: u64 },
}

impl CloseTiming {
    pub fn as_record(self) -> Option<(u64, u64)> {
        match self {
            Self::Valid {
                issued_at_ns,
                deadline_ns,
            } => Some((issued_at_ns, deadline_ns)),
            _ => None,
        }
    }
}

impl Request {
    pub fn id(&self) -> &str {
        match self {
            Self::StopGroup { id, .. } | Self::ReadAdmission { id, .. } => id,
        }
    }

    pub fn boot(&self) -> &str {
        match self {
            Self::StopGroup { boot, .. } | Self::ReadAdmission { boot, .. } => boot,
        }
    }

    pub fn group(&self) -> &str {
        match self {
            Self::StopGroup { group, .. } | Self::ReadAdmission { group, .. } => group,
        }
    }

    pub fn op(&self) -> &'static str {
        match self {
            Self::StopGroup { .. } => OP_STOP_GROUP,
            Self::ReadAdmission { .. } => OP_READ_ADMISSION,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceWire {
    pub previous_group: Option<String>,
    pub members: String,
    pub devices: String,
    pub connections: String,
    pub observed_at_ns: u64,
}

pub fn valid_opaque_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[derive(Debug)]
pub struct ParseFailure {
    pub response: Vec<u8>,
    pub code: &'static str,
}

pub fn parse_request(packet: &[u8]) -> Result<Request, ParseFailure> {
    let value: Json = match serde_json::from_slice(packet) {
        Ok(value) => value,
        Err(_) => return Err(invalid(None, None, "request is not valid UTF-8 JSON")),
    };
    let object = match value.as_object() {
        Some(object) => object,
        None => return Err(invalid(None, None, "request must be a JSON object")),
    };
    let op = object.get("op").and_then(Json::as_str);
    let id = object.get("id").and_then(Json::as_str);
    let echo_id = id.filter(|value| valid_opaque_id(value));

    if object.get("v").and_then(Json::as_u64) != Some(PROTOCOL_VERSION) {
        return Err(invalid(op, echo_id, "protocol version must be 1"));
    }
    let Some(op) = op else {
        return Err(invalid(None, echo_id, "op is required"));
    };
    let op = match op {
        OP_STOP_GROUP => OP_STOP_GROUP,
        OP_READ_ADMISSION => OP_READ_ADMISSION,
        _ => return Err(invalid(Some(op), echo_id, "unknown op")),
    };
    let Some(id) = echo_id else {
        return Err(invalid(
            Some(op),
            None,
            "id must be 32 lowercase hex characters",
        ));
    };
    let id = id.to_string();

    match op {
        OP_STOP_GROUP => {
            require_fields_with_optional(
                object,
                &["v", "op", "id", "boot", "group", "reason"],
                &["close_timing"],
                op,
                &id,
            )?;
            let boot = require_opaque(object, "boot", op, &id)?;
            let group = require_opaque(object, "group", op, &id)?;
            let reason_text = require_string(object, "reason", op, &id)?;
            let Some(reason) = StopReason::parse(reason_text) else {
                return Err(invalid(Some(op), Some(&id), "unknown stop reason"));
            };
            let close_timing = parse_close_timing(object.get("close_timing"));
            Ok(Request::StopGroup {
                id,
                boot,
                group,
                reason,
                close_timing,
            })
        }
        OP_READ_ADMISSION => {
            require_fields(object, &["v", "op", "id", "boot", "group"], op, &id)?;
            let boot = require_opaque(object, "boot", op, &id)?;
            let group = require_opaque(object, "group", op, &id)?;
            Ok(Request::ReadAdmission { id, boot, group })
        }
        _ => unreachable!("op was matched above"),
    }
}

fn require_fields(
    object: &Map<String, Json>,
    expected: &[&str],
    op: &str,
    id: &str,
) -> Result<(), ParseFailure> {
    if object.len() != expected.len() || expected.iter().any(|key| !object.contains_key(*key)) {
        return Err(invalid(
            Some(op),
            Some(id),
            "request has missing or unexpected fields",
        ));
    }
    Ok(())
}

fn require_fields_with_optional(
    object: &Map<String, Json>,
    required: &[&str],
    optional: &[&str],
    op: &str,
    id: &str,
) -> Result<(), ParseFailure> {
    if required.iter().any(|key| !object.contains_key(*key))
        || object
            .keys()
            .any(|key| !required.contains(&key.as_str()) && !optional.contains(&key.as_str()))
    {
        return Err(invalid(
            Some(op),
            Some(id),
            "request has missing or unexpected fields",
        ));
    }
    Ok(())
}

fn parse_close_timing(value: Option<&Json>) -> CloseTiming {
    let Some(value) = value else {
        return CloseTiming::Missing;
    };
    let Some(object) = value.as_object() else {
        return CloseTiming::Invalid;
    };
    if object.len() != 2 {
        return CloseTiming::Invalid;
    }
    let Some(issued_at_ns) = object.get("issued_at_ns").and_then(Json::as_u64) else {
        return CloseTiming::Invalid;
    };
    let Some(deadline_ns) = object.get("deadline_ns").and_then(Json::as_u64) else {
        return CloseTiming::Invalid;
    };
    CloseTiming::Valid {
        issued_at_ns,
        deadline_ns,
    }
}

fn require_string<'a>(
    object: &'a Map<String, Json>,
    name: &str,
    op: &str,
    id: &str,
) -> Result<&'a str, ParseFailure> {
    object
        .get(name)
        .and_then(Json::as_str)
        .ok_or_else(|| invalid(Some(op), Some(id), &format!("{name} must be a string")))
}

fn require_opaque(
    object: &Map<String, Json>,
    name: &str,
    op: &str,
    id: &str,
) -> Result<String, ParseFailure> {
    let value = require_string(object, name, op, id)?;
    if !valid_opaque_id(value) {
        return Err(invalid(
            Some(op),
            Some(id),
            &format!("{name} must be 32 lowercase hex characters"),
        ));
    }
    Ok(value.to_string())
}

fn invalid(op: Option<&str>, id: Option<&str>, detail: &str) -> ParseFailure {
    ParseFailure {
        response: error_response(op, id, ERR_INVALID_ARGUMENT, Some(detail)),
        code: ERR_INVALID_ARGUMENT,
    }
}

pub fn error_response(
    op: Option<&str>,
    id: Option<&str>,
    code: &str,
    detail: Option<&str>,
) -> Vec<u8> {
    let mut object = Map::new();
    object.insert("v".into(), Json::from(PROTOCOL_VERSION));
    if let Some(op) = op {
        object.insert("op".into(), Json::from(op));
    }
    if let Some(id) = id {
        object.insert("id".into(), Json::from(id));
    }
    object.insert("status".into(), Json::from("error"));
    object.insert("code".into(), Json::from(code));
    if let Some(detail) = detail {
        object.insert("detail".into(), Json::from(detail));
    }
    serde_json::to_vec(&Json::Object(object)).expect("error response serialization")
}

pub fn accepted_response(request: &Request, boot: &str, group: &str, supervisor: &str) -> Vec<u8> {
    let mut object = Map::new();
    object.insert("v".into(), Json::from(PROTOCOL_VERSION));
    object.insert("op".into(), Json::from(OP_STOP_GROUP));
    object.insert("id".into(), Json::from(request.id()));
    object.insert("boot".into(), Json::from(boot));
    object.insert("group".into(), Json::from(group));
    object.insert("supervisor".into(), Json::from(supervisor));
    object.insert("status".into(), Json::from("accepted"));
    serde_json::to_vec(&Json::Object(object)).expect("accepted response serialization")
}

pub fn verified_response(
    request: &Request,
    boot: &str,
    group: &str,
    supervisor: &str,
    evidence: &EvidenceWire,
) -> Vec<u8> {
    let mut object = Map::new();
    object.insert("v".into(), Json::from(PROTOCOL_VERSION));
    object.insert("op".into(), Json::from(OP_READ_ADMISSION));
    object.insert("id".into(), Json::from(request.id()));
    object.insert("boot".into(), Json::from(boot));
    object.insert("group".into(), Json::from(group));
    object.insert("supervisor".into(), Json::from(supervisor));
    object.insert("status".into(), Json::from("verified"));
    object.insert(
        "evidence".into(),
        serde_json::to_value(evidence).expect("evidence serialization"),
    );
    serde_json::to_vec(&Json::Object(object)).expect("verified response serialization")
}

pub fn blocked_response(request: &Request, boot: &str, group: &str, supervisor: &str) -> Vec<u8> {
    let mut object = Map::new();
    object.insert("v".into(), Json::from(PROTOCOL_VERSION));
    object.insert("op".into(), Json::from(OP_READ_ADMISSION));
    object.insert("id".into(), Json::from(request.id()));
    object.insert("boot".into(), Json::from(boot));
    object.insert("group".into(), Json::from(group));
    object.insert("supervisor".into(), Json::from(supervisor));
    object.insert("status".into(), Json::from("blocked"));
    object.insert("code".into(), Json::from(ERR_AUTHORITY_UNAVAILABLE));
    serde_json::to_vec(&Json::Object(object)).expect("blocked response serialization")
}

pub fn response_error(request: &Request, code: &str, detail: Option<&str>) -> Vec<u8> {
    error_response(Some(request.op()), Some(request.id()), code, detail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_roundtrip_accepts_frozen_shapes() {
        let stop = br#"{"v":1,"op":"StopGroup","id":"11111111111111111111111111111111","boot":"22222222222222222222222222222222","group":"33333333333333333333333333333333","reason":"close_unproven"}"#;
        let parsed = parse_request(stop).expect("valid StopGroup");
        assert_eq!(
            parsed,
            Request::StopGroup {
                id: "11111111111111111111111111111111".into(),
                boot: "22222222222222222222222222222222".into(),
                group: "33333333333333333333333333333333".into(),
                reason: StopReason::CloseUnproven,
                close_timing: CloseTiming::Missing,
            }
        );
        let admission = br#"{"v":1,"op":"ReadAdmission","id":"11111111111111111111111111111111","boot":"22222222222222222222222222222222","group":"33333333333333333333333333333333"}"#;
        assert_eq!(
            parse_request(admission).expect("valid ReadAdmission").op(),
            OP_READ_ADMISSION
        );
    }

    #[test]
    fn malformed_wrong_version_and_extra_fields_are_invalid_argument() {
        let cases: &[&[u8]] = &[
            b"not json",
            br#"[]"#,
            br#"{"v":2,"op":"StopGroup","id":"11111111111111111111111111111111","boot":"22222222222222222222222222222222","group":"33333333333333333333333333333333","reason":"close_unproven"}"#,
            br#"{"v":1,"op":"StopGroup","id":"bad","boot":"22222222222222222222222222222222","group":"33333333333333333333333333333333","reason":"close_unproven"}"#,
            br#"{"v":1,"op":"StopGroup","id":"11111111111111111111111111111111","boot":"22222222222222222222222222222222","group":"33333333333333333333333333333333","reason":"close_unproven","unit":"x.service"}"#,
            br#"{"v":1,"op":"ReadAdmission","id":"11111111111111111111111111111111","boot":"22222222222222222222222222222222","group":"33333333333333333333333333333333","reason":"close_unproven"}"#,
        ];
        for packet in cases {
            let failure = parse_request(packet).expect_err("must be rejected");
            assert_eq!(failure.code, ERR_INVALID_ARGUMENT);
            let value: Json = serde_json::from_slice(&failure.response).unwrap();
            assert_eq!(value["v"], 1);
            assert_eq!(value["status"], "error");
            assert_eq!(value["code"], ERR_INVALID_ARGUMENT);
            assert!(value.get("group").is_none());
            assert!(value.get("evidence").is_none());
        }
    }

    #[test]
    fn stop_group_close_timing_is_optional_and_bad_shapes_do_not_reject_takeover() {
        let base = r#"{"v":1,"op":"StopGroup","id":"11111111111111111111111111111111","boot":"22222222222222222222222222222222","group":"33333333333333333333333333333333","reason":"close_unproven""#;
        let missing = parse_request(format!("{base}}}").as_bytes()).expect("missing close timing");
        assert_eq!(
            missing,
            Request::StopGroup {
                id: "11111111111111111111111111111111".into(),
                boot: "22222222222222222222222222222222".into(),
                group: "33333333333333333333333333333333".into(),
                reason: StopReason::CloseUnproven,
                close_timing: CloseTiming::Missing,
            }
        );
        let valid = parse_request(
            format!(r#"{base},"close_timing":{{"issued_at_ns":100,"deadline_ns":600}}}}"#)
                .as_bytes(),
        )
        .expect("valid close timing");
        assert_eq!(
            valid,
            Request::StopGroup {
                id: "11111111111111111111111111111111".into(),
                boot: "22222222222222222222222222222222".into(),
                group: "33333333333333333333333333333333".into(),
                reason: StopReason::CloseUnproven,
                close_timing: CloseTiming::Valid {
                    issued_at_ns: 100,
                    deadline_ns: 600,
                },
            }
        );
        let invalid_shapes = [
            format!(r#"{base},"close_timing":null}}"#),
            format!(r#"{base},"close_timing":{{}}}}"#),
            format!(r#"{base},"close_timing":{{"issued_at_ns":100}}}}"#),
            format!(
                r#"{base},"close_timing":{{"issued_at_ns":100,"deadline_ns":600,"extra":1}}}}"#
            ),
            format!(r#"{base},"close_timing":{{"issued_at_ns":-1,"deadline_ns":600}}}}"#),
            format!(r#"{base},"close_timing":{{"issued_at_ns":"100","deadline_ns":600}}}}"#),
        ];
        for payload in invalid_shapes {
            let parsed = parse_request(payload.as_bytes()).expect("takeover must still parse");
            assert!(
                matches!(
                    parsed,
                    Request::StopGroup {
                        close_timing: CloseTiming::Invalid,
                        ..
                    }
                ),
                "unexpected parse for {payload}: {parsed:?}"
            );
        }
    }

    #[test]
    fn narrow_identifier_validation_rejects_uppercase_and_long_values() {
        assert!(valid_opaque_id("0123456789abcdef0123456789abcdef"));
        assert!(!valid_opaque_id("0123456789ABCDEF0123456789abcdef"));
        assert!(!valid_opaque_id("0123456789abcdef"));
        assert!(!valid_opaque_id("0123456789abcdef0123456789abcdef0"));
    }

    #[test]
    fn error_response_echoes_only_parseable_identifiers() {
        let failure =
            parse_request(b"{\"v\":1,\"op\":\"ReadAdmission\",\"id\":\"zz\"}").unwrap_err();
        let value: Json = serde_json::from_slice(&failure.response).unwrap();
        assert_eq!(value["op"], "ReadAdmission");
        assert!(value.get("id").is_none());
        let failure = parse_request(b"\"text\"").unwrap_err();
        let value: Json = serde_json::from_slice(&failure.response).unwrap();
        assert!(value.get("op").is_none());
        assert!(value.get("id").is_none());
    }
}
