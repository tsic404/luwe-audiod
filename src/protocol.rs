//! Wire vocabulary for the C-R2 local control socket and the private role channel.

use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use crate::{PROTOCOL_MAJOR, PROTOCOL_MINOR};

pub const METHOD_NEGOTIATE: &str = "negotiate";
pub const METHOD_READ: &str = "read";
pub const METHOD_SUBSCRIBE: &str = "subscribe";
pub const METHOD_RESERVE_REQUEST_ID: &str = "reserve_request_id";
pub const METHOD_ACQUIRE: &str = "acquire";
pub const METHOD_EXECUTE: &str = "execute";
pub const METHOD_RELEASE: &str = "release";
pub const METHOD_CREATE_STREAM: &str = "create_stream";
pub const METHOD_AUTHORIZE_ROUTE_ENDPOINT: &str = "authorize_route_endpoint";
pub const METHOD_ROUTE: &str = "route";
pub const METHOD_OPEN_PLAYBACK: &str = "open_playback";
pub const METHOD_OPEN_CAPTURE: &str = "open_capture";
pub const METHOD_OPEN_MONITOR: &str = "open_monitor";
pub const METHOD_TAKE_MEDIA_HANDLE: &str = "take_media_handle";
pub const METHOD_CONFIRM_MEDIA: &str = "confirm_media";
pub const METHOD_STOP_MEDIA: &str = "stop_media";
pub const METHOD_CLOSE_STREAM: &str = "close_stream";
pub const METHOD_SET_SESSION_ROUTE: &str = "set_session_route";
pub const METHOD_SET_STREAM_LEVEL: &str = "set_stream_level";
pub const METHOD_SET_HARDWARE_LEVEL: &str = "set_hardware_level";
pub const METHOD_SET_PROFILE: &str = "set_profile";
pub const METHOD_SET_PRIVACY_BLOCK: &str = "set_privacy_block";
pub const METHOD_REGISTER_ROLE: &str = "register_role";
pub const METHOD_REVOKE_ROLE: &str = "revoke_role";
pub const METHOD_REGISTER_ROUTE_DELEGATE: &str = "register_route_delegate";
pub const METHOD_REGISTER_ROUTE_REQUEST: &str = "register_route_request";
pub const METHOD_GET_ROUTE_DELEGATION: &str = "get_route_delegation";
pub const METHOD_PREPARE_ROUTE_DELEGATION: &str = "prepare_route_delegation";
pub const METHOD_FINISH_ROUTE_DELEGATION: &str = "finish_route_delegation";
pub const METHOD_ACQUIRE_DELEGATED_ROUTE: &str = "acquire_delegated_route";
pub const METHOD_CANCEL_ROUTE_DELEGATION: &str = "cancel_route_delegation";

pub const CAPABILITY_ROUTE_DELEGATION_V1: &str = "audio.route_delegation_v1";

/// C-R2-L order-1 error names.
pub const ERR_PROTOCOL_MISMATCH: &str = "protocol_mismatch";
pub const ERR_INVALID_ARGUMENT: &str = "invalid_argument";
pub const ERR_UNSUPPORTED: &str = "unsupported";
pub const ERR_UNAUTHENTICATED: &str = "unauthenticated";
pub const ERR_NOT_AVAILABLE: &str = "not_available";
pub const ERR_REQUEST_EXPIRED: &str = "request_expired";
pub const ERR_STALE_GENERATION: &str = "stale_generation";
pub const ERR_NOT_AUTHORIZED: &str = "not_authorized";
pub const ERR_AUTHORITY_UNAVAILABLE: &str = "authority_unavailable";
pub const ERR_NOT_READY: &str = "not_ready";
pub const ERR_MANAGED: &str = "managed";
pub const ERR_REVOKED: &str = "revoked";
pub const ERR_EXPIRED: &str = "expired";
pub const ERR_STALE_REVISION: &str = "stale_revision";
pub const ERR_CONFLICT: &str = "conflict";
pub const ERR_RESOURCE_LIMIT: &str = "resource_limit";
pub const ERR_RESYNC_REQUIRED: &str = "resync_required";
pub const ERR_TARGET_GONE: &str = "target_gone";

pub const DEFAULT_TTL_MS: u32 = 30_000;
pub const MAX_TTL_MS: u32 = 30_000;
pub const REQUEST_ID_TTL_NS: u64 = 30 * 1_000_000_000;
pub const MEDIA_OFFER_TTL_NS: u64 = 5 * 1_000_000_000;
pub const RESULT_RETENTION_NS: u64 = 10 * 60 * 1_000_000_000;
pub const ROLE_DEADLINE_MAX_NS: u64 = 300 * 1_000_000_000;
pub const ROUTE_DELEGATION_WINDOW_NS: u64 = 5 * 1_000_000_000;
pub const ROUTE_DELEGATION_TTL_NS: u64 = 30 * 1_000_000_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ref {
    pub kind: String,
    pub id: String,
    pub generation: String,
}

impl Ref {
    pub fn new(kind: &str, id: &str, generation: &str) -> Self {
        Self {
            kind: kind.to_string(),
            id: id.to_string(),
            generation: generation.to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtocolError {
    pub code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl ProtocolError {
    pub fn new(code: &str) -> Self {
        Self {
            code: code.to_string(),
            detail: None,
        }
    }

    pub fn with_detail(code: &str, detail: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            detail: Some(detail.into()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    pub id: u64,
    pub method: String,
    #[serde(default)]
    pub params: Json,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Response {
    pub id: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Json>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ProtocolError>,
}

impl Response {
    pub fn ok(id: u64, result: Json) -> Self {
        Self {
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: u64, error: ProtocolError) -> Self {
        Self {
            id,
            result: None,
            error: Some(error),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NegotiateResult {
    pub major: u16,
    pub minor: u16,
    pub authority_generation: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
}

impl NegotiateResult {
    pub fn current(authority_generation: String) -> Self {
        Self {
            major: PROTOCOL_MAJOR,
            minor: PROTOCOL_MINOR,
            authority_generation,
            capabilities: vec![CAPABILITY_ROUTE_DELEGATION_V1.to_string()],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Meta {
    pub request_id: String,
    pub authority_generation: String,
    pub context: Context,
    pub expected_revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Context {
    pub login: Ref,
    pub domain: Ref,
    pub seat: Option<Ref>,
    pub attachment_generation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<Ref>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcquireParams {
    pub target: Ref,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binding: Option<Ref>,
    pub action: String,
    pub context: Context,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub intent: Option<Json>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcquireResult {
    pub lease: Ref,
    pub capability: String,
    pub expires_at_ns: u64,
    pub gate_id: String,
    pub revocation_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecuteParams {
    pub meta: Meta,
    pub target: Ref,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binding: Option<Ref>,
    pub lease: Ref,
    pub capability: String,
    pub revocation_epoch: u64,
    pub action: String,
    #[serde(default)]
    pub payload: Json,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseParams {
    pub lease: Ref,
    pub capability: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteParams {
    pub target: Ref,
    pub binding: Ref,
    pub endpoint: Ref,
    pub endpoint_lease: Ref,
    pub endpoint_capability: String,
    pub endpoint_epoch: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub follow_route: Option<Ref>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRouteParams {
    pub meta: Meta,
    pub target: Ref,
    pub binding: Ref,
    pub payload: SessionRoutePayload,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionRoutePayload {
    pub direction: String,
    pub endpoint: Ref,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoleRecord {
    pub role: String,
    pub uid: u32,
    pub process: ProcessRef,
    pub launch_generation: String,
    pub issuer_generation: String,
    pub expires_at_ns: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub login: Option<Ref>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<Context>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash, Default)]
pub struct ProcessRef {
    pub pid: u32,
    pub start_time: u64,
}

/// Authenticated C-96 sender observed by Services on one bus instance. The
/// service only uses it to reject stale or second senders; it never relies on
/// display names, PIDs or environment claims as role proof.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BusSender {
    pub bus_instance: String,
    pub unique_name: String,
    pub uid: u32,
    pub process: ProcessRef,
    pub login_generation: String,
}

/// Complete original C-96 request copied into the delegated handoff. It carries
/// no offer, delegate or role proof on the C-96 wire.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RouteDelegationRequest {
    pub request_id: String,
    pub context: Context,
    pub target: Ref,
    pub binding: Ref,
    pub intent: Json,
    pub authority_generation: String,
    pub expected_revision: u64,
}

/// Offer returned by GetRouteDelegation/PrepareRouteDelegation. `delegate` is
/// the private proxy registration reference; the original client never gets
/// role or capability material beyond this opaque handoff reference.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RouteDelegationOffer {
    pub request_id: String,
    pub delegate: Ref,
    pub context: Context,
    pub target: Ref,
    pub binding: Ref,
    pub intent: Json,
    pub authority_generation: String,
    pub expected_revision: u64,
    pub accept_by_ns: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegisterRouteDelegateResult {
    pub delegate: Ref,
    pub expires_at_ns: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrepareRouteDelegationResult {
    pub request_id: String,
    pub prepared_until_ns: u64,
}

pub fn parse_u32(value: Option<&Json>, name: &str) -> Result<u32, ProtocolError> {
    value
        .and_then(Json::as_u64)
        .and_then(|raw| u32::try_from(raw).ok())
        .ok_or_else(|| {
            ProtocolError::with_detail(ERR_INVALID_ARGUMENT, format!("{name} must be u32"))
        })
}

pub fn parse_u64(value: Option<&Json>, name: &str) -> Result<u64, ProtocolError> {
    value.and_then(Json::as_u64).ok_or_else(|| {
        ProtocolError::with_detail(ERR_INVALID_ARGUMENT, format!("{name} must be u64"))
    })
}

pub fn parse_str<'a>(value: Option<&'a Json>, name: &str) -> Result<&'a str, ProtocolError> {
    value.and_then(Json::as_str).ok_or_else(|| {
        ProtocolError::with_detail(ERR_INVALID_ARGUMENT, format!("{name} must be string"))
    })
}
