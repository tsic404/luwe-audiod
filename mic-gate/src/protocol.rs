use serde::Serialize;
use serde_json::{Map, Value};

use crate::ids::{OpaqueId, Reference, AUDIO_CARD_KIND, CAPTURE_ENDPOINT_KIND};
use crate::strict_json::{parse_unique_value, StrictJsonError};

pub const PROTOCOL_VERSION: u64 = 1;
pub const MAX_PACKET_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GateState {
    Open,
    Blocked,
    Unknown,
}

impl GateState {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "open" => Some(GateState::Open),
            "blocked" => Some(GateState::Blocked),
            "unknown" => Some(GateState::Unknown),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            GateState::Open => "open",
            GateState::Blocked => "blocked",
            GateState::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedWatch {
    pub card: Reference,
    pub endpoint: Reference,
    pub source: OpaqueId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolError {
    NotUtf8,
    MalformedJson,
    NotObject,
    FieldSet,
    Version,
    Operation,
    Reference,
    Source,
    State,
}

impl std::fmt::Display for ProtocolError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = match self {
            ProtocolError::NotUtf8 => "packet is not UTF-8",
            ProtocolError::MalformedJson => "packet is not a JSON object",
            ProtocolError::NotObject => "packet must be a JSON object",
            ProtocolError::FieldSet => "packet field set does not match the v1 schema",
            ProtocolError::Version => "unsupported protocol version",
            ProtocolError::Operation => "unsupported or mismatched operation",
            ProtocolError::Reference => "invalid object reference",
            ProtocolError::Source => "invalid source identifier",
            ProtocolError::State => "invalid gate state",
        };
        formatter.write_str(label)
    }
}

impl std::error::Error for ProtocolError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatePacket {
    pub card: Reference,
    pub endpoint: Reference,
    pub source: OpaqueId,
    pub publisher_generation: OpaqueId,
    pub sequence: u64,
    pub observed_at_ns: u64,
    pub state: GateState,
}

#[derive(Serialize)]
enum WatchOp {
    #[serde(rename = "watch")]
    Watch,
}

#[derive(Serialize)]
enum StateOp {
    #[serde(rename = "state")]
    State,
}

#[derive(Serialize)]
struct WatchWire<'a> {
    v: u64,
    op: WatchOp,
    card: &'a Reference,
    endpoint: &'a Reference,
    source: OpaqueId,
}

#[derive(Serialize)]
struct StateWire<'a> {
    v: u64,
    op: StateOp,
    card: &'a Reference,
    endpoint: &'a Reference,
    source: OpaqueId,
    publisher_generation: OpaqueId,
    sequence: u64,
    observed_at_ns: u64,
    state: GateState,
}

pub fn encode_watch(watch: &ParsedWatch) -> Vec<u8> {
    let wire = WatchWire {
        v: PROTOCOL_VERSION,
        op: WatchOp::Watch,
        card: &watch.card,
        endpoint: &watch.endpoint,
        source: watch.source,
    };
    serde_json::to_vec(&wire).expect("watch packet serializes")
}

pub fn parse_watch(bytes: &[u8]) -> Result<ParsedWatch, ProtocolError> {
    let text = std::str::from_utf8(bytes).map_err(|_| ProtocolError::NotUtf8)?;
    let value = parse_strict_json(text)?;
    let object = strict_object(&value, &["v", "op", "card", "endpoint", "source"])?;
    if object.get("v").and_then(Value::as_u64) != Some(PROTOCOL_VERSION) {
        return Err(ProtocolError::Version);
    }
    if object.get("op").and_then(Value::as_str) != Some("watch") {
        return Err(ProtocolError::Operation);
    }
    let card = parse_reference(
        object.get("card").ok_or(ProtocolError::Reference)?,
        AUDIO_CARD_KIND,
    )?;
    let endpoint = parse_reference(
        object.get("endpoint").ok_or(ProtocolError::Reference)?,
        CAPTURE_ENDPOINT_KIND,
    )?;
    let source = object
        .get("source")
        .and_then(Value::as_str)
        .ok_or(ProtocolError::Source)
        .and_then(|text| OpaqueId::parse(text).map_err(|_| ProtocolError::Source))?;
    Ok(ParsedWatch {
        card,
        endpoint,
        source,
    })
}

impl StatePacket {
    pub fn to_json_bytes(&self) -> Vec<u8> {
        let wire = StateWire {
            v: PROTOCOL_VERSION,
            op: StateOp::State,
            card: &self.card,
            endpoint: &self.endpoint,
            source: self.source,
            publisher_generation: self.publisher_generation,
            sequence: self.sequence,
            observed_at_ns: self.observed_at_ns,
            state: self.state,
        };
        serde_json::to_vec(&wire).expect("state packet serializes")
    }
}

pub fn parse_state(bytes: &[u8]) -> Result<StatePacket, ProtocolError> {
    let text = std::str::from_utf8(bytes).map_err(|_| ProtocolError::NotUtf8)?;
    let value = parse_strict_json(text)?;
    let object = strict_object(
        &value,
        &[
            "v",
            "op",
            "card",
            "endpoint",
            "source",
            "publisher_generation",
            "sequence",
            "observed_at_ns",
            "state",
        ],
    )?;
    if object.get("v").and_then(Value::as_u64) != Some(PROTOCOL_VERSION) {
        return Err(ProtocolError::Version);
    }
    if object.get("op").and_then(Value::as_str) != Some("state") {
        return Err(ProtocolError::Operation);
    }
    let card = parse_reference(
        object.get("card").ok_or(ProtocolError::Reference)?,
        AUDIO_CARD_KIND,
    )?;
    let endpoint = parse_reference(
        object.get("endpoint").ok_or(ProtocolError::Reference)?,
        CAPTURE_ENDPOINT_KIND,
    )?;
    let source = parse_opaque(object.get("source"), ProtocolError::Source)?;
    let publisher_generation =
        parse_opaque(object.get("publisher_generation"), ProtocolError::Source)?;
    let sequence = object
        .get("sequence")
        .and_then(Value::as_u64)
        .ok_or(ProtocolError::State)?;
    let observed_at_ns = object
        .get("observed_at_ns")
        .and_then(Value::as_u64)
        .ok_or(ProtocolError::State)?;
    let state = object
        .get("state")
        .and_then(Value::as_str)
        .and_then(GateState::parse)
        .ok_or(ProtocolError::State)?;
    Ok(StatePacket {
        card,
        endpoint,
        source,
        publisher_generation,
        sequence,
        observed_at_ns,
        state,
    })
}

fn parse_opaque(value: Option<&Value>, error: ProtocolError) -> Result<OpaqueId, ProtocolError> {
    value
        .and_then(Value::as_str)
        .ok_or(error)
        .and_then(|text| OpaqueId::parse(text).map_err(|_| error))
}

fn strict_object<'a>(
    value: &'a Value,
    keys: &[&str],
) -> Result<&'a Map<String, Value>, ProtocolError> {
    let object = value.as_object().ok_or(ProtocolError::NotObject)?;
    if object.len() != keys.len() || !keys.iter().all(|key| object.contains_key(*key)) {
        return Err(ProtocolError::FieldSet);
    }
    Ok(object)
}

fn parse_strict_json(text: &str) -> Result<Value, ProtocolError> {
    parse_unique_value(text.as_bytes()).map_err(|error| match error {
        StrictJsonError::NotUtf8 => ProtocolError::NotUtf8,
        StrictJsonError::Malformed => ProtocolError::MalformedJson,
    })
}

fn parse_reference(value: &Value, expected_kind: &str) -> Result<Reference, ProtocolError> {
    let object = strict_object(value, &["kind", "id", "generation"])
        .map_err(|_| ProtocolError::Reference)?;
    let kind = object
        .get("kind")
        .and_then(Value::as_str)
        .ok_or(ProtocolError::Reference)?;
    let id = parse_opaque(object.get("id"), ProtocolError::Reference)?;
    let generation = parse_opaque(object.get("generation"), ProtocolError::Reference)?;
    if kind != expected_kind {
        return Err(ProtocolError::Reference);
    }
    let reference = Reference {
        kind: kind.to_string(),
        id,
        generation,
    };
    if !reference.is_well_formed() {
        return Err(ProtocolError::Reference);
    }
    Ok(reference)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CARD_ID: &str = "0102030405060708090a0b0c0d0e0f10";
    const CARD_GENERATION: &str = "2122232425262728292a2b2c2d2e2f30";
    const ENDPOINT_ID: &str = "1112131415161718191a1b1c1d1e1f20";
    const ENDPOINT_GENERATION: &str = "3132333435363738393a3b3c3d3e3f40";
    const SOURCE: &str = "00112233445566778899aabbccddeeff";

    fn id(text: &str) -> OpaqueId {
        OpaqueId::parse(text).expect("identifier")
    }

    fn reference_card() -> Reference {
        Reference::audio_card(id(CARD_ID), id(CARD_GENERATION))
    }

    fn reference_endpoint() -> Reference {
        Reference::capture_endpoint(id(ENDPOINT_ID), id(ENDPOINT_GENERATION))
    }

    fn sample_watch() -> ParsedWatch {
        ParsedWatch {
            card: reference_card(),
            endpoint: reference_endpoint(),
            source: id(SOURCE),
        }
    }

    #[test]
    fn watch_round_trip_uses_exact_v1_field_set() {
        let watch = sample_watch();
        let bytes = encode_watch(&watch);
        let value: Value = serde_json::from_slice(&bytes).expect("json");
        let mut keys: Vec<&str> = value
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, ["card", "endpoint", "op", "source", "v"]);
        assert_eq!(parse_watch(&bytes), Ok(watch));
    }

    #[test]
    fn watch_rejects_missing_extra_and_wrong_typed_fields() {
        let base: Value = serde_json::from_slice(&encode_watch(&sample_watch())).expect("json");
        let mut extra = base.clone();
        extra["state"] = Value::String("open".into());
        assert!(parse_watch(&serde_json::to_vec(&extra).expect("json")).is_err());

        let mut missing = base.clone();
        missing.as_object_mut().expect("object").remove("source");
        assert!(parse_watch(&serde_json::to_vec(&missing).expect("json")).is_err());

        let mut version = base.clone();
        version["v"] = Value::from(2);
        assert_eq!(
            parse_watch(&serde_json::to_vec(&version).expect("json")),
            Err(ProtocolError::Version)
        );

        let mut operation = base.clone();
        operation["op"] = Value::String("open".into());
        assert_eq!(
            parse_watch(&serde_json::to_vec(&operation).expect("json")),
            Err(ProtocolError::Operation)
        );

        let mut wrong_kind = base.clone();
        wrong_kind["card"]["kind"] = Value::String("capture_endpoint".into());
        assert_eq!(
            parse_watch(&serde_json::to_vec(&wrong_kind).expect("json")),
            Err(ProtocolError::Reference)
        );
    }

    #[test]
    fn watch_rejects_noncanonical_source_and_extra_reference_fields() {
        let mut watch = sample_watch();
        watch.source = OpaqueId::from_bytes([0xab; 16]);
        let mut value: Value = serde_json::from_slice(&encode_watch(&watch)).expect("json");
        value["source"] = Value::String("AB".repeat(16));
        assert_eq!(
            parse_watch(&serde_json::to_vec(&value).expect("json")),
            Err(ProtocolError::Source)
        );

        let watch = sample_watch();
        let mut value: Value = serde_json::from_slice(&encode_watch(&watch)).expect("json");
        value["card"]["name"] = Value::String("PCH".into());
        assert_eq!(
            parse_watch(&serde_json::to_vec(&value).expect("json")),
            Err(ProtocolError::Reference)
        );
    }

    #[test]
    fn watch_rejects_non_utf8_and_non_object_packets() {
        assert_eq!(parse_watch(&[0xff, 0xfe]), Err(ProtocolError::NotUtf8));
        assert_eq!(parse_watch(b"[1,2,3]"), Err(ProtocolError::NotObject));
        assert_eq!(parse_watch(b"{\"v\":1"), Err(ProtocolError::MalformedJson));
    }

    #[test]
    fn state_packet_serializes_exact_fields_and_round_trips() {
        let packet = StatePacket {
            card: reference_card(),
            endpoint: reference_endpoint(),
            source: id(SOURCE),
            publisher_generation: OpaqueId::parse("ffeeddccbbaa99887766554433221100")
                .expect("generation"),
            sequence: 7,
            observed_at_ns: 123_456_789,
            state: GateState::Unknown,
        };
        let bytes = packet.to_json_bytes();
        let value: Value = serde_json::from_slice(&bytes).expect("json");
        let object = value.as_object().expect("object");
        assert_eq!(object.len(), 9);
        assert_eq!(object["v"], 1);
        assert_eq!(object["op"], "state");
        assert_eq!(object["state"], "unknown");
        assert_eq!(parse_state(&bytes), Ok(packet));
    }

    #[test]
    fn state_parser_rejects_unsupported_state_and_missing_sequence() {
        let packet = StatePacket {
            card: reference_card(),
            endpoint: reference_endpoint(),
            source: OpaqueId::from_bytes([1; 16]),
            publisher_generation: OpaqueId::from_bytes([2; 16]),
            sequence: 1,
            observed_at_ns: 10,
            state: GateState::Open,
        };
        let mut value: Value = serde_json::from_slice(&packet.to_json_bytes()).expect("json");
        value["state"] = Value::String("muted".into());
        assert_eq!(
            parse_state(&serde_json::to_vec(&value).expect("json")),
            Err(ProtocolError::State)
        );
        let mut value: Value = serde_json::from_slice(&packet.to_json_bytes()).expect("json");
        value.as_object_mut().expect("object").remove("sequence");
        assert_eq!(
            parse_state(&serde_json::to_vec(&value).expect("json")),
            Err(ProtocolError::FieldSet)
        );
    }

    #[test]
    fn duplicate_object_keys_are_rejected_as_malformed() {
        let watch = String::from_utf8(encode_watch(&sample_watch())).expect("utf8");
        let duplicated_watch = watch.replacen(
            "\"source\":\"00112233445566778899aabbccddeeff\"",
            "\"source\":\"00112233445566778899aabbccddeeff\",\"source\":\"00112233445566778899aabbccddeeff\"",
            1,
        );
        assert_eq!(
            parse_watch(duplicated_watch.as_bytes()),
            Err(ProtocolError::MalformedJson)
        );

        let packet = StatePacket {
            card: reference_card(),
            endpoint: reference_endpoint(),
            source: OpaqueId::from_bytes([1; 16]),
            publisher_generation: OpaqueId::from_bytes([2; 16]),
            sequence: 1,
            observed_at_ns: 10,
            state: GateState::Open,
        };
        let encoded = String::from_utf8(packet.to_json_bytes()).expect("utf8");
        let duplicated_state = encoded.replacen(
            "\"state\":\"open\"",
            "\"state\":\"open\",\"state\":\"blocked\"",
            1,
        );
        assert_eq!(
            parse_state(duplicated_state.as_bytes()),
            Err(ProtocolError::MalformedJson)
        );
    }

    #[test]
    fn watch_and_state_reject_non_128_bit_reference_parts() {
        let mut value: Value =
            serde_json::from_slice(&encode_watch(&sample_watch())).expect("json");
        value["card"]["id"] = Value::String("card-58".into());
        assert_eq!(
            parse_watch(&serde_json::to_vec(&value).expect("json")),
            Err(ProtocolError::Reference)
        );
        let mut value: Value =
            serde_json::from_slice(&encode_watch(&sample_watch())).expect("json");
        value["endpoint"]["generation"] = Value::String("pw-62-5-p1".into());
        assert_eq!(
            parse_watch(&serde_json::to_vec(&value).expect("json")),
            Err(ProtocolError::Reference)
        );
        let mut value: Value =
            serde_json::from_slice(&encode_watch(&sample_watch())).expect("json");
        value["card"]["id"] = Value::String("A".repeat(32));
        assert_eq!(
            parse_watch(&serde_json::to_vec(&value).expect("json")),
            Err(ProtocolError::Reference)
        );

        let packet = StatePacket {
            card: reference_card(),
            endpoint: reference_endpoint(),
            source: id(SOURCE),
            publisher_generation: OpaqueId::from_bytes([2; 16]),
            sequence: 1,
            observed_at_ns: 10,
            state: GateState::Open,
        };
        let mut value: Value = serde_json::from_slice(&packet.to_json_bytes()).expect("json");
        value["endpoint"]["generation"] = Value::String("pw-62-5-p1".into());
        assert_eq!(
            parse_state(&serde_json::to_vec(&value).expect("json")),
            Err(ProtocolError::Reference)
        );
    }
}
