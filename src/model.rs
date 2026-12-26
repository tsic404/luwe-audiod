//! Authoritative audio objects, stream state and C-R5 readback records.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use crate::physical_gate::PhysicalGateApplicability;
use crate::protocol::{
    BusSender, Context, ProcessRef, Ref, RouteDelegationOffer, RouteDelegationRequest,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Playback,
    Capture,
}

impl Direction {
    pub fn as_str(self) -> &'static str {
        match self {
            Direction::Playback => "playback",
            Direction::Capture => "capture",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "playback" => Some(Direction::Playback),
            "capture" => Some(Direction::Capture),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamCategory {
    Playback,
    Capture,
    Monitor,
}

impl StreamCategory {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "playback" => Some(StreamCategory::Playback),
            "capture" => Some(StreamCategory::Capture),
            "monitor" => Some(StreamCategory::Monitor),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            StreamCategory::Playback => "playback",
            StreamCategory::Capture => "capture",
            StreamCategory::Monitor => "monitor",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindingMode {
    ExclusiveCard,
    SharedEndpoint,
    StreamRoute,
}

impl BindingMode {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "exclusive_card" => Some(BindingMode::ExclusiveCard),
            "shared_endpoint" => Some(BindingMode::SharedEndpoint),
            "stream_route" => Some(BindingMode::StreamRoute),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            BindingMode::ExclusiveCard => "exclusive_card",
            BindingMode::SharedEndpoint => "shared_endpoint",
            BindingMode::StreamRoute => "stream_route",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindingState {
    Pending,
    Active,
    Revoking,
    Retired,
    Quarantined,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseState {
    Issued,
    Effective,
    Revoked,
    Expired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamState {
    Created,
    Routed,
    Active,
    Stopped,
    Suspended,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AudioCard {
    pub reference: Ref,
    pub name: String,
    pub active_profile: Option<Ref>,
    pub hardware_generation: String,
    #[serde(skip)]
    pub raw_serial: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AudioProfile {
    pub reference: Ref,
    pub name: String,
    pub card: Ref,
    pub ports: Vec<Ref>,
    pub endpoints: Vec<Ref>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AudioPort {
    pub reference: Ref,
    pub name: String,
    pub card: Ref,
    pub direction: Direction,
    pub is_available: bool,
    pub profiles: Vec<Ref>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareLevel {
    pub percent: u8,
    pub muted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlaybackEndpoint {
    pub reference: Ref,
    pub name: String,
    pub card: Option<Ref>,
    pub profile: Option<Ref>,
    pub port: Option<Ref>,
    pub control_ref: Option<Ref>,
    pub hardware_level: Option<HardwareLevel>,
    pub scope: Option<String>,
    pub is_available: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureEndpoint {
    pub reference: Ref,
    pub name: String,
    pub card: Option<Ref>,
    pub profile: Option<Ref>,
    pub port: Option<Ref>,
    pub control_ref: Option<Ref>,
    pub hardware_level: Option<HardwareLevel>,
    pub scope: Option<String>,
    pub is_available: bool,
    pub policy_blocked: bool,
    pub physical_blocked: Option<bool>,
    pub is_capture_allowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub physical_gate_applicability: Option<PhysicalGateApplicability>,
    #[serde(skip)]
    pub raw_serial: Option<u64>,
    #[serde(skip)]
    pub raw_node_id: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorEndpoint {
    pub reference: Ref,
    pub name: String,
    pub playback_endpoint: Ref,
    pub audience: String,
    pub is_available: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AudioStream {
    pub reference: Ref,
    #[serde(skip_serializing)]
    pub creator_uid: u32,
    #[serde(skip_serializing)]
    pub creator_process: ProcessRef,
    #[serde(skip_serializing)]
    pub creator_connection: u64,
    #[serde(skip_serializing)]
    pub level_grants: Vec<u64>,
    pub context: Context,
    pub category: StreamCategory,
    pub state: StreamState,
    pub endpoint: Option<Ref>,
    pub endpoint_binding: Option<Ref>,
    pub follow_route: Option<Ref>,
    pub level: StreamLevel,
    pub open_lease: Option<Ref>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StreamLevel {
    pub percent: u8,
    pub muted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRoute {
    pub reference: Ref,
    pub context: Context,
    pub direction: Direction,
    pub endpoint: Option<Ref>,
    pub binding: Option<Ref>,
    pub audience_revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Binding {
    pub reference: Ref,
    pub seat: Option<Ref>,
    pub resource: Ref,
    pub mode: BindingMode,
    pub state: BindingState,
    pub audience_revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Lease {
    pub reference: Ref,
    pub connection_id: u64,
    pub role_instance: Option<String>,
    pub binding: Option<Ref>,
    pub target: Ref,
    pub action: String,
    pub capability: String,
    pub gate_id: String,
    pub revocation_epoch: u64,
    pub issued_at_ns: u64,
    pub expires_at_ns: u64,
    pub state: LeaseState,
    pub intent: Option<Json>,
    #[serde(default)]
    pub origin_connection_id: Option<u64>,
    #[serde(default)]
    pub origin_uid: Option<u32>,
    #[serde(default)]
    pub origin_process: Option<ProcessRef>,
    #[serde(default)]
    pub origin_context: Option<Context>,
    #[serde(default)]
    pub delegate: Option<Ref>,
    #[serde(default)]
    pub delegated_request_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoleInstance {
    pub role: String,
    pub uid: u32,
    pub process: ProcessRef,
    pub launch_generation: String,
    pub issuer_generation: String,
    pub context: Option<Context>,
    pub expires_at_ns: u64,
    pub reference: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaOffer {
    pub offer: String,
    pub connection_id: u64,
    pub stream: Ref,
    pub lease: Ref,
    pub expires_at_ns: u64,
    pub accepted: bool,
    pub consumed: bool,
    pub confirmed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestRecord {
    pub request_id: String,
    pub connection_id: u64,
    pub authority_generation: String,
    pub params_fingerprint: String,
    pub result: Json,
    pub created_at_ns: u64,
    pub expires_at_ns: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Readback {
    pub revision: u64,
    pub observed_at_ns: u64,
    pub cards: BTreeMap<String, AudioCard>,
    pub profiles: BTreeMap<String, AudioProfile>,
    pub ports: BTreeMap<String, AudioPort>,
    pub playback_endpoints: BTreeMap<String, PlaybackEndpoint>,
    pub capture_endpoints: BTreeMap<String, CaptureEndpoint>,
    pub monitor_endpoints: BTreeMap<String, MonitorEndpoint>,
    pub streams: BTreeMap<String, AudioStream>,
    pub session_routes: BTreeMap<String, SessionRoute>,
    pub bindings: BTreeMap<String, Binding>,
    #[serde(default)]
    pub available_actions: BTreeMap<String, Vec<String>>,
}

impl Readback {
    pub fn empty(revision: u64, observed_at_ns: u64) -> Self {
        Self {
            revision,
            observed_at_ns,
            cards: BTreeMap::new(),
            profiles: BTreeMap::new(),
            ports: BTreeMap::new(),
            playback_endpoints: BTreeMap::new(),
            capture_endpoints: BTreeMap::new(),
            monitor_endpoints: BTreeMap::new(),
            streams: BTreeMap::new(),
            session_routes: BTreeMap::new(),
            bindings: BTreeMap::new(),
            available_actions: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareControl {
    pub reference: Ref,
    pub percent: u8,
    pub muted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteDelegate {
    pub reference: Ref,
    pub connection_id: u64,
    pub proxy_role_instance: String,
    pub proxy_uid: u32,
    pub proxy_process: ProcessRef,
    pub context: Context,
    pub registered_at_ns: u64,
    pub expires_at_ns: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DelegationState {
    Received,
    Offered,
    Prepared,
    Confirmed,
    Declined,
    Cancelled,
    Redeemed,
}

impl DelegationState {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            DelegationState::Declined | DelegationState::Cancelled | DelegationState::Redeemed
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreparedHandoff {
    pub connection_id: u64,
    pub role_instance: String,
    pub uid: u32,
    pub process: ProcessRef,
    pub prepared_until_ns: u64,
    pub offer_fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteRequestRecord {
    pub request: RouteDelegationRequest,
    pub sender: BusSender,
    pub offer: Option<RouteDelegationOffer>,
    pub state: DelegationState,
    pub decision: Option<String>,
    pub receipt: Option<Json>,
    pub received_at_ns: u64,
    pub accept_by_ns: u64,
    pub prepared: Option<PreparedHandoff>,
    pub redeemed_lease: Option<Ref>,
    #[serde(default)]
    pub executed_request_id: Option<String>,
    pub created_at_ns: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteCancelRecord {
    pub request_id: String,
    pub offer_fingerprint: String,
    pub delegate: Ref,
    pub connection_id: u64,
    pub context: Context,
    pub origin_process: ProcessRef,
    pub expires_at_ns: u64,
    pub created_at_ns: u64,
}
