use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::ids::{OpaqueId, Reference, AUDIO_CARD_KIND, CAPTURE_ENDPOINT_KIND};
use crate::strict_json::{parse_unique_value, Nullable};

pub const HARDWARE_MICROPHONE_KIND: &str = "hardware_microphone";
pub const HARDWARE_NON_MICROPHONE_KIND: &str = "hardware_non_microphone";
pub const SOFTWARE_KIND: &str = "software";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogError {
    Json(String),
    Invalid { field: &'static str, reason: String },
}

impl fmt::Display for CatalogError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CatalogError::Json(message) => write!(formatter, "catalog JSON is invalid: {message}"),
            CatalogError::Invalid { field, reason } => {
                write!(formatter, "catalog field {field} is invalid: {reason}")
            }
        }
    }
}

impl std::error::Error for CatalogError {}

fn invalid(field: &'static str, reason: impl Into<String>) -> CatalogError {
    CatalogError::Invalid {
        field,
        reason: reason.into(),
    }
}

/// Private graph key shared between audiod and the grant authority. The group
/// generation is the verified C-R5-S/E group; `instance` is allocated by
/// audiod for one object instance and is not reused within the group.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphKey {
    pub group_generation: OpaqueId,
    pub instance: OpaqueId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointKind {
    HardwareMicrophone,
    HardwareNonMicrophone,
    Software,
}

impl EndpointKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EndpointKind::HardwareMicrophone => HARDWARE_MICROPHONE_KIND,
            EndpointKind::HardwareNonMicrophone => HARDWARE_NON_MICROPHONE_KIND,
            EndpointKind::Software => SOFTWARE_KIND,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CardEntry {
    pub card_ref: Reference,
    pub graph_card: GraphKey,
    pub grant: OpaqueId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointEntry {
    pub endpoint_ref: Reference,
    pub graph_endpoint: GraphKey,
    pub kind: EndpointKind,
    pub card_ref: Nullable<Reference>,
    pub graph_card: Nullable<GraphKey>,
    pub source: Nullable<OpaqueId>,
    pub upstream_microphones: Vec<Reference>,
}

/// The v2 grant catalog snapshot. It is the value stored at `grants_path` and
/// the value returned in `snapshot` exchange messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogSnapshot {
    pub group_generation: OpaqueId,
    pub graph_revision: u64,
    pub revision: u64,
    pub cards: Vec<CardEntry>,
    pub endpoints: Vec<EndpointEntry>,
}

impl CatalogSnapshot {
    pub fn from_json(bytes: &[u8]) -> Result<Self, CatalogError> {
        let value = parse_unique_value(bytes)
            .map_err(|error| CatalogError::Json(error.message().to_string()))?;
        let snapshot: Self =
            serde_json::from_value(value).map_err(|error| CatalogError::Json(error.to_string()))?;
        snapshot.validate()?;
        Ok(snapshot)
    }

    pub fn validate(&self) -> Result<(), CatalogError> {
        let mut card_refs: BTreeMap<&Reference, &CardEntry> = BTreeMap::new();
        let mut card_ids: BTreeSet<OpaqueId> = BTreeSet::new();
        let mut graph_instances: BTreeMap<OpaqueId, &'static str> = BTreeMap::new();
        for (index, card) in self.cards.iter().enumerate() {
            let label = "cards";
            if card.card_ref.kind != AUDIO_CARD_KIND {
                return Err(invalid(
                    label,
                    format!("cards[{index}].card_ref must be an {AUDIO_CARD_KIND} reference"),
                ));
            }
            if card.graph_card.group_generation != self.group_generation {
                return Err(invalid(
                    label,
                    format!("cards[{index}].graph_card must use the snapshot group_generation"),
                ));
            }
            if card_refs.insert(&card.card_ref, card).is_some() {
                return Err(invalid(
                    label,
                    format!("cards[{index}].card_ref is repeated"),
                ));
            }
            if !card_ids.insert(card.card_ref.id) {
                return Err(invalid(
                    label,
                    format!("cards[{index}].card_ref.id is repeated with another generation"),
                ));
            }
            if graph_instances
                .insert(card.graph_card.instance, "card")
                .is_some()
            {
                return Err(invalid(
                    label,
                    format!("cards[{index}].graph_card.instance collides with another object"),
                ));
            }
        }

        let mut endpoint_refs: BTreeMap<&Reference, &EndpointEntry> = BTreeMap::new();
        let mut endpoint_ids: BTreeSet<OpaqueId> = BTreeSet::new();
        for (index, endpoint) in self.endpoints.iter().enumerate() {
            let label = "endpoints";
            if endpoint.endpoint_ref.kind != CAPTURE_ENDPOINT_KIND {
                return Err(invalid(
                    label,
                    format!(
                        "endpoints[{index}].endpoint_ref must be a {CAPTURE_ENDPOINT_KIND} reference"
                    ),
                ));
            }
            if endpoint.graph_endpoint.group_generation != self.group_generation {
                return Err(invalid(
                    label,
                    format!(
                        "endpoints[{index}].graph_endpoint must use the snapshot group_generation"
                    ),
                ));
            }
            if endpoint_refs
                .insert(&endpoint.endpoint_ref, endpoint)
                .is_some()
            {
                return Err(invalid(
                    label,
                    format!("endpoints[{index}].endpoint_ref is repeated"),
                ));
            }
            if !endpoint_ids.insert(endpoint.endpoint_ref.id) {
                return Err(invalid(
                    label,
                    format!(
                        "endpoints[{index}].endpoint_ref.id is repeated with another generation"
                    ),
                ));
            }
            if graph_instances
                .insert(endpoint.graph_endpoint.instance, "endpoint")
                .is_some()
            {
                return Err(invalid(
                    label,
                    format!(
                        "endpoints[{index}].graph_endpoint.instance collides with another object"
                    ),
                ));
            }
        }

        for (index, endpoint) in self.endpoints.iter().enumerate() {
            let label = "endpoints";
            match endpoint.kind {
                EndpointKind::HardwareMicrophone | EndpointKind::HardwareNonMicrophone => {
                    let Some(card_ref) = endpoint.card_ref.as_ref() else {
                        return Err(invalid(
                            label,
                            format!("endpoints[{index}].card_ref must not be null for a hardware endpoint"),
                        ));
                    };
                    let Some(graph_card) = endpoint.graph_card.as_ref() else {
                        return Err(invalid(
                            label,
                            format!("endpoints[{index}].graph_card must not be null for a hardware endpoint"),
                        ));
                    };
                    let Some(card) = card_refs.get(card_ref) else {
                        return Err(invalid(
                            label,
                            format!(
                                "endpoints[{index}].card_ref does not name a current card entry"
                            ),
                        ));
                    };
                    if &card.graph_card != graph_card {
                        return Err(invalid(
                            label,
                            format!(
                                "endpoints[{index}].graph_card does not match the card entry graph_card"
                            ),
                        ));
                    }
                    if !endpoint.upstream_microphones.is_empty() {
                        return Err(invalid(
                            label,
                            format!(
                                "endpoints[{index}].upstream_microphones must be empty for a hardware endpoint"
                            ),
                        ));
                    }
                    match endpoint.kind {
                        EndpointKind::HardwareMicrophone => {
                            if endpoint.source.is_none() {
                                return Err(invalid(
                                    label,
                                    format!(
                                        "endpoints[{index}].source must not be null for {HARDWARE_MICROPHONE_KIND}"
                                    ),
                                ));
                            }
                        }
                        EndpointKind::HardwareNonMicrophone => {
                            if !endpoint.source.is_none() {
                                return Err(invalid(
                                    label,
                                    format!(
                                        "endpoints[{index}].source must be null for {HARDWARE_NON_MICROPHONE_KIND}"
                                    ),
                                ));
                            }
                        }
                        EndpointKind::Software => {}
                    }
                }
                EndpointKind::Software => {
                    if !endpoint.card_ref.is_none() {
                        return Err(invalid(
                            label,
                            format!("endpoints[{index}].card_ref must be null for {SOFTWARE_KIND}"),
                        ));
                    }
                    if !endpoint.graph_card.is_none() {
                        return Err(invalid(
                            label,
                            format!(
                                "endpoints[{index}].graph_card must be null for {SOFTWARE_KIND}"
                            ),
                        ));
                    }
                    if !endpoint.source.is_none() {
                        return Err(invalid(
                            label,
                            format!("endpoints[{index}].source must be null for {SOFTWARE_KIND}"),
                        ));
                    }
                    let mut seen: BTreeSet<&Reference> = BTreeSet::new();
                    for upstream in &endpoint.upstream_microphones {
                        if upstream.kind != CAPTURE_ENDPOINT_KIND {
                            return Err(invalid(
                                label,
                                format!(
                                    "endpoints[{index}].upstream_microphones must contain {CAPTURE_ENDPOINT_KIND} references"
                                ),
                            ));
                        }
                        if !seen.insert(upstream) {
                            return Err(invalid(
                                label,
                                format!(
                                    "endpoints[{index}].upstream_microphones repeats a reference"
                                ),
                            ));
                        }
                        let Some(target) = endpoint_refs.get(upstream) else {
                            return Err(invalid(
                                label,
                                format!(
                                    "endpoints[{index}].upstream_microphones names a reference outside this snapshot"
                                ),
                            ));
                        };
                        if target.kind != EndpointKind::HardwareMicrophone {
                            return Err(invalid(
                                label,
                                format!(
                                    "endpoints[{index}].upstream_microphones must name {HARDWARE_MICROPHONE_KIND} endpoints"
                                ),
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    pub fn card_for(&self, card_ref: &Reference) -> Option<&CardEntry> {
        self.cards.iter().find(|card| &card.card_ref == card_ref)
    }

    pub fn endpoint_for(&self, endpoint_ref: &Reference) -> Option<&EndpointEntry> {
        self.endpoints
            .iter()
            .find(|endpoint| &endpoint.endpoint_ref == endpoint_ref)
    }

    pub fn hardware_microphone_for(&self, endpoint_ref: &Reference) -> Option<&EndpointEntry> {
        self.endpoint_for(endpoint_ref)
            .filter(|endpoint| endpoint.kind == EndpointKind::HardwareMicrophone)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateCard {
    pub graph_card: GraphKey,
    pub grant: OpaqueId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateHardwareEndpoint {
    pub graph_endpoint: GraphKey,
    pub graph_card: GraphKey,
    pub actual_input: OpaqueId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateUpstreamInput {
    pub actual_input: OpaqueId,
    pub source: Nullable<OpaqueId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateSoftwareEndpoint {
    pub graph_endpoint: GraphKey,
    pub endpoint_ref: Reference,
    pub upstream_inputs: Vec<CandidateUpstreamInput>,
}

/// The payload audiod submits on the exchange channel. Candidate claims are
/// verified against the managed device grants before anything is registered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    pub group_generation: OpaqueId,
    pub graph_revision: u64,
    pub cards: Vec<CandidateCard>,
    pub hardware_endpoints: Vec<CandidateHardwareEndpoint>,
    pub software_endpoints: Vec<CandidateSoftwareEndpoint>,
}

impl Candidate {
    pub fn from_json(bytes: &[u8]) -> Result<Self, CatalogError> {
        let value = parse_unique_value(bytes)
            .map_err(|error| CatalogError::Json(error.message().to_string()))?;
        let candidate: Self =
            serde_json::from_value(value).map_err(|error| CatalogError::Json(error.to_string()))?;
        candidate.validate_shape()?;
        Ok(candidate)
    }

    pub fn validate_shape(&self) -> Result<(), CatalogError> {
        let mut card_graph_keys: BTreeMap<&GraphKey, &CandidateCard> = BTreeMap::new();
        let mut grants: BTreeSet<OpaqueId> = BTreeSet::new();
        let mut all_graph_instances: BTreeMap<OpaqueId, &'static str> = BTreeMap::new();
        for (index, card) in self.cards.iter().enumerate() {
            let label = "cards";
            if card.graph_card.group_generation != self.group_generation {
                return Err(invalid(
                    label,
                    format!("cards[{index}].graph_card must use the candidate group_generation"),
                ));
            }
            if card_graph_keys.insert(&card.graph_card, card).is_some() {
                return Err(invalid(
                    label,
                    format!("cards[{index}].graph_card is repeated"),
                ));
            }
            if all_graph_instances
                .insert(card.graph_card.instance, "card")
                .is_some()
            {
                return Err(invalid(
                    label,
                    format!("cards[{index}].graph_card.instance is not unique"),
                ));
            }
            if !grants.insert(card.grant) {
                return Err(invalid(label, format!("cards[{index}].grant is repeated")));
            }
        }

        let mut hardware_inputs: BTreeSet<OpaqueId> = BTreeSet::new();
        for (index, endpoint) in self.hardware_endpoints.iter().enumerate() {
            let label = "hardware_endpoints";
            if endpoint.graph_endpoint.group_generation != self.group_generation {
                return Err(invalid(
                    label,
                    format!(
                        "hardware_endpoints[{index}].graph_endpoint must use the candidate group_generation"
                    ),
                ));
            }
            if endpoint.graph_card.group_generation != self.group_generation {
                return Err(invalid(
                    label,
                    format!(
                        "hardware_endpoints[{index}].graph_card must use the candidate group_generation"
                    ),
                ));
            }
            if !card_graph_keys.contains_key(&endpoint.graph_card) {
                return Err(invalid(
                    label,
                    format!(
                        "hardware_endpoints[{index}].graph_card does not match a candidate card"
                    ),
                ));
            }
            if all_graph_instances
                .insert(endpoint.graph_endpoint.instance, "hardware endpoint")
                .is_some()
            {
                return Err(invalid(
                    label,
                    format!("hardware_endpoints[{index}].graph_endpoint.instance is not unique"),
                ));
            }
            if !hardware_inputs.insert(endpoint.actual_input) {
                return Err(invalid(
                    label,
                    format!("hardware_endpoints[{index}].actual_input is not unique"),
                ));
            }
        }

        let mut software_refs: BTreeSet<&Reference> = BTreeSet::new();
        let mut software_ids: BTreeSet<OpaqueId> = BTreeSet::new();
        for (index, endpoint) in self.software_endpoints.iter().enumerate() {
            let label = "software_endpoints";
            if endpoint.graph_endpoint.group_generation != self.group_generation {
                return Err(invalid(
                    label,
                    format!(
                        "software_endpoints[{index}].graph_endpoint must use the candidate group_generation"
                    ),
                ));
            }
            if endpoint.endpoint_ref.kind != CAPTURE_ENDPOINT_KIND {
                return Err(invalid(
                    label,
                    format!(
                        "software_endpoints[{index}].endpoint_ref must be a {CAPTURE_ENDPOINT_KIND} reference"
                    ),
                ));
            }
            if !software_refs.insert(&endpoint.endpoint_ref) {
                return Err(invalid(
                    label,
                    format!("software_endpoints[{index}].endpoint_ref is repeated"),
                ));
            }
            if !software_ids.insert(endpoint.endpoint_ref.id) {
                return Err(invalid(
                    label,
                    format!(
                        "software_endpoints[{index}].endpoint_ref.id is repeated with another generation"
                    ),
                ));
            }
            if all_graph_instances
                .insert(endpoint.graph_endpoint.instance, "software endpoint")
                .is_some()
            {
                return Err(invalid(
                    label,
                    format!("software_endpoints[{index}].graph_endpoint.instance is not unique"),
                ));
            }
            let mut upstream_inputs: BTreeSet<OpaqueId> = BTreeSet::new();
            for (edge_index, edge) in endpoint.upstream_inputs.iter().enumerate() {
                if !upstream_inputs.insert(edge.actual_input) {
                    return Err(invalid(
                        label,
                        format!(
                            "software_endpoints[{index}].upstream_inputs[{edge_index}].actual_input is repeated"
                        ),
                    ));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(text: &str) -> OpaqueId {
        OpaqueId::parse(text).expect("identifier")
    }

    const GROUP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const CARD: &str = "0102030405060708090a0b0c0d0e0f10";
    const CARD_ID: &str = "11111111111111111111111111111111";
    const CARD_GEN: &str = "22222222222222222222222222222222";
    const MIC_ENDPOINT: &str = "33333333333333333333333333333333";
    const MIC_ID: &str = "44444444444444444444444444444444";
    const MIC_GEN: &str = "55555555555555555555555555555555";
    const LINE_ENDPOINT: &str = "66666666666666666666666666666666";
    const LINE_ID: &str = "77777777777777777777777777777777";
    const LINE_GEN: &str = "88888888888888888888888888888888";
    const SOFTWARE_ENDPOINT: &str = "99999999999999999999999999999999";
    const SOFTWARE_ENDPOINT_ID: &str = "abababababababababababababababab";
    const SOFTWARE_ENDPOINT_GEN: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
    const GRANT: &str = "efefefefefefefefefefefefefefefef";
    const SOURCE: &str = "10101010101010101010101010101010";

    fn graph_key(instance: &str) -> GraphKey {
        GraphKey {
            group_generation: id(GROUP),
            instance: id(instance),
        }
    }

    fn card_entry() -> CardEntry {
        CardEntry {
            card_ref: Reference::audio_card(id(CARD_ID), id(CARD_GEN)),
            graph_card: graph_key(CARD),
            grant: id(GRANT),
        }
    }

    fn mic_endpoint() -> EndpointEntry {
        EndpointEntry {
            endpoint_ref: Reference::capture_endpoint(id(MIC_ID), id(MIC_GEN)),
            graph_endpoint: graph_key(MIC_ENDPOINT),
            kind: EndpointKind::HardwareMicrophone,
            card_ref: Nullable(Some(Reference::audio_card(id(CARD_ID), id(CARD_GEN)))),
            graph_card: Nullable(Some(graph_key(CARD))),
            source: Nullable(Some(id(SOURCE))),
            upstream_microphones: Vec::new(),
        }
    }

    fn line_endpoint() -> EndpointEntry {
        EndpointEntry {
            endpoint_ref: Reference::capture_endpoint(id(LINE_ID), id(LINE_GEN)),
            graph_endpoint: graph_key(LINE_ENDPOINT),
            kind: EndpointKind::HardwareNonMicrophone,
            card_ref: Nullable(Some(Reference::audio_card(id(CARD_ID), id(CARD_GEN)))),
            graph_card: Nullable(Some(graph_key(CARD))),
            source: Nullable(None),
            upstream_microphones: Vec::new(),
        }
    }

    fn snapshot() -> CatalogSnapshot {
        CatalogSnapshot {
            group_generation: id(GROUP),
            graph_revision: 3,
            revision: 5,
            cards: vec![card_entry()],
            endpoints: vec![mic_endpoint(), line_endpoint(), software_endpoint()],
        }
    }

    fn software_endpoint() -> EndpointEntry {
        EndpointEntry {
            endpoint_ref: Reference::capture_endpoint(
                id(SOFTWARE_ENDPOINT_ID),
                id(SOFTWARE_ENDPOINT_GEN),
            ),
            graph_endpoint: graph_key(SOFTWARE_ENDPOINT),
            kind: EndpointKind::Software,
            card_ref: Nullable(None),
            graph_card: Nullable(None),
            source: Nullable(None),
            upstream_microphones: vec![Reference::capture_endpoint(id(MIC_ID), id(MIC_GEN))],
        }
    }

    #[test]
    fn valid_snapshot_with_all_three_kinds_round_trips_and_validates() {
        let snapshot = snapshot();
        snapshot.validate().expect("valid snapshot");
        let bytes = serde_json::to_vec(&snapshot).expect("json");
        let decoded = CatalogSnapshot::from_json(&bytes).expect("decode");
        assert_eq!(decoded, snapshot);
    }

    #[test]
    fn missing_required_and_unknown_fields_are_rejected() {
        let mut value = serde_json::to_value(snapshot()).expect("json");
        value.as_object_mut().expect("object").remove("endpoints");
        assert!(CatalogSnapshot::from_json(&serde_json::to_vec(&value).expect("json")).is_err());

        let mut value = serde_json::to_value(snapshot()).expect("json");
        value["defaults"] = serde_json::json!({"state": "open"});
        assert!(CatalogSnapshot::from_json(&serde_json::to_vec(&value).expect("json")).is_err());

        let mut value = serde_json::to_value(snapshot()).expect("json");
        value["endpoints"][2]
            .as_object_mut()
            .expect("object")
            .remove("card_ref");
        assert!(
            CatalogSnapshot::from_json(&serde_json::to_vec(&value).expect("json")).is_err(),
            "omitted nullable field was accepted"
        );
    }

    #[test]
    fn v1_grant_record_is_not_a_v2_catalog() {
        let v1 = br#"{"v":1,"grants":[]}"#;
        assert!(CatalogSnapshot::from_json(v1).is_err());
    }

    #[test]
    fn duplicate_json_keys_are_rejected() {
        let raw = br#"{"group_generation":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","group_generation":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","graph_revision":1,"revision":1,"cards":[],"endpoints":[]}"#;
        assert!(matches!(
            CatalogSnapshot::from_json(raw),
            Err(CatalogError::Json(_))
        ));
    }

    #[test]
    fn kind_specific_null_and_upstream_rules_are_enforced() {
        let mut mic_null_source = snapshot();
        mic_null_source.endpoints[0].source = Nullable(None);
        assert!(mic_null_source.validate().is_err());

        let mut mic_upstream = snapshot();
        mic_upstream.endpoints[0].upstream_microphones =
            vec![Reference::capture_endpoint(id(MIC_ID), id(MIC_GEN))];
        assert!(mic_upstream.validate().is_err());

        let mut line_source = snapshot();
        line_source.endpoints[1].source = Nullable(Some(id(SOURCE)));
        assert!(line_source.validate().is_err());

        let mut line_upstream = snapshot();
        line_upstream.endpoints[1].upstream_microphones =
            vec![Reference::capture_endpoint(id(MIC_ID), id(MIC_GEN))];
        assert!(line_upstream.validate().is_err());

        let mut software_card = snapshot();
        software_card.endpoints[2].card_ref =
            Nullable(Some(Reference::audio_card(id(CARD_ID), id(CARD_GEN))));
        assert!(software_card.validate().is_err());

        let mut software_source = snapshot();
        software_source.endpoints[2].source = Nullable(Some(id(SOURCE)));
        assert!(software_source.validate().is_err());

        let mut software_non_mic = snapshot();
        software_non_mic.endpoints[2].upstream_microphones =
            vec![Reference::capture_endpoint(id(LINE_ID), id(LINE_GEN))];
        assert!(software_non_mic.validate().is_err());
    }

    #[test]
    fn duplicate_refs_and_cross_object_graph_instances_are_rejected() {
        let mut duplicate_card = snapshot();
        duplicate_card.cards.push(card_entry());
        assert!(duplicate_card.validate().is_err());

        let mut duplicate_endpoint = snapshot();
        duplicate_endpoint.endpoints.push(mic_endpoint());
        assert!(duplicate_endpoint.validate().is_err());

        let mut cross_instance = snapshot();
        cross_instance.endpoints[0].graph_endpoint = graph_key(CARD);
        cross_instance.endpoints[0].graph_endpoint.group_generation = id(GROUP);
        assert!(cross_instance.validate().is_err());

        let mut duplicate_upstream = snapshot();
        let mic = Reference::capture_endpoint(id(MIC_ID), id(MIC_GEN));
        duplicate_upstream.endpoints[2].upstream_microphones = vec![mic.clone(), mic];
        assert!(duplicate_upstream.validate().is_err());
    }

    #[test]
    fn hardware_endpoint_must_reference_a_current_card_entry_and_graph_key() {
        let mut missing_card = snapshot();
        missing_card.cards.clear();
        assert!(missing_card.validate().is_err());

        let mut wrong_graph = snapshot();
        wrong_graph.endpoints[0].graph_card =
            Nullable(Some(graph_key("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")));
        assert!(wrong_graph.validate().is_err());
    }
}
