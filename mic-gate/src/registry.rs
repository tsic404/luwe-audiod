use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::catalog::{
    Candidate, CardEntry, CatalogSnapshot, EndpointEntry, EndpointKind, GraphKey,
};
use crate::device_grants::{DeviceGrantRecord, InputCapability};
use crate::graph_bindings::GraphBindingRecord;
use crate::ids::{IdGenerator, OpaqueId, Reference};
use crate::strict_json::Nullable;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistrationError {
    InvalidArgument(String),
    NotAuthorized(String),
    StaleRevision,
    Conflict(String),
    Exhausted,
}

impl fmt::Display for RegistrationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegistrationError::InvalidArgument(reason) => {
                write!(formatter, "invalid candidate: {reason}")
            }
            RegistrationError::NotAuthorized(reason) => {
                write!(formatter, "candidate is not provable: {reason}")
            }
            RegistrationError::StaleRevision => {
                formatter.write_str("candidate graph revision is stale")
            }
            RegistrationError::Conflict(reason) => {
                write!(formatter, "candidate conflicts: {reason}")
            }
            RegistrationError::Exhausted => {
                formatter.write_str("authority could not allocate a fresh identifier")
            }
        }
    }
}

impl std::error::Error for RegistrationError {}

pub struct SubmissionPlan {
    pub snapshot: CatalogSnapshot,
    pub bindings: ResolvedBindings,
    commit: Option<CommitState>,
}

impl SubmissionPlan {
    pub fn is_idempotent(&self) -> bool {
        self.commit.is_none()
    }
}

struct CommitState {
    snapshot: CatalogSnapshot,
    last_candidate: Candidate,
    last_graph_revision: u64,
    last_audiod_generation: OpaqueId,
    used_values: BTreeSet<OpaqueId>,
    software_identities: BTreeMap<OpaqueId, SoftwareIdentity>,
    card_facts: BTreeMap<GraphKey, CardBindingFact>,
    input_facts: BTreeMap<GraphKey, InputBindingFact>,
    software_upstreams: BTreeMap<GraphKey, BTreeSet<SoftwareUpstreamFact>>,
    retired_card_refs: BTreeMap<GraphKey, Reference>,
    retired_endpoint_refs: BTreeMap<GraphKey, Reference>,
}

/// The current graph binding facts the authority verified for one candidate
/// object. The facts include `binding_generation`, so a profile or source
/// switch that keeps `object.serial` still renews the affected C-R2 Ref.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardBindingFact {
    pub serial: u64,
    pub grant: OpaqueId,
    pub device_instance: OpaqueId,
    pub binding_generation: OpaqueId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputBindingFact {
    pub serial: u64,
    pub card_serial: u64,
    pub actual_input: OpaqueId,
    pub capability: InputCapability,
    pub source: Nullable<OpaqueId>,
    pub binding_generation: OpaqueId,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ResolvedBindings {
    pub cards: BTreeMap<GraphKey, CardBindingFact>,
    pub inputs: BTreeMap<GraphKey, InputBindingFact>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SoftwareIdentity {
    graph_endpoint: GraphKey,
    generations: BTreeSet<OpaqueId>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(crate) struct SoftwareUpstreamFact {
    actual_input: OpaqueId,
    source: Option<OpaqueId>,
    endpoint_ref: Reference,
    input_binding_generation: OpaqueId,
    card_binding_generation: OpaqueId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindingInvalidation {
    Unchanged,
    Reduced(CatalogSnapshot),
    Withdrawn,
}

/// Authoritative bookkeeping that must survive a grant-authority process
/// restart. The audiod admission Ref history is strict: an object with an
/// unchanged binding fingerprint must keep the exact same C-R2 Ref after the
/// authority unit is replaced, while changed bindings must still get a fresh
/// generation. Keeping this state protected makes that continuity explicit
/// instead of relying on an in-memory registry that is rebuilt empty on restart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AuthorityRegistryState {
    pub v: u32,
    pub snapshot: Option<CatalogSnapshot>,
    pub snapshot_current: bool,
    pub software_evidence_live: bool,
    pub last_revision: u64,
    pub last_candidate: Option<Candidate>,
    pub last_audiod_generation: Option<OpaqueId>,
    pub last_graph_revision: Option<u64>,
    pub used_values: Vec<OpaqueId>,
    pub software_identities: Vec<(OpaqueId, SoftwareIdentity)>,
    pub card_facts: Vec<(GraphKey, CardBindingFact)>,
    pub input_facts: Vec<(GraphKey, InputBindingFact)>,
    pub software_upstreams: Vec<(GraphKey, Vec<SoftwareUpstreamFact>)>,
    pub invalidated_software_generations: Vec<OpaqueId>,
    pub retired_card_refs: Vec<(GraphKey, Reference)>,
    pub retired_endpoint_refs: Vec<(GraphKey, Reference)>,
}

pub struct AuthorityRegistry {
    id_generator: Arc<dyn IdGenerator>,
    snapshot: Option<CatalogSnapshot>,
    last_revision: u64,
    last_candidate: Option<Candidate>,
    last_audiod_generation: Option<OpaqueId>,
    last_graph_revision: Option<u64>,
    used_values: BTreeSet<OpaqueId>,
    software_identities: BTreeMap<OpaqueId, SoftwareIdentity>,
    last_card_facts: BTreeMap<GraphKey, CardBindingFact>,
    last_input_facts: BTreeMap<GraphKey, InputBindingFact>,
    last_software_upstreams: BTreeMap<GraphKey, BTreeSet<SoftwareUpstreamFact>>,
    invalidated_software_generations: BTreeSet<OpaqueId>,
    retired_card_refs: BTreeMap<GraphKey, Reference>,
    retired_endpoint_refs: BTreeMap<GraphKey, Reference>,
    snapshot_current: bool,
    software_evidence_live: bool,
}

impl AuthorityRegistry {
    pub fn new(id_generator: Arc<dyn IdGenerator>) -> Self {
        Self {
            id_generator,
            snapshot: None,
            last_revision: 0,
            last_candidate: None,
            last_audiod_generation: None,
            last_graph_revision: None,
            used_values: BTreeSet::new(),
            software_identities: BTreeMap::new(),
            last_card_facts: BTreeMap::new(),
            last_input_facts: BTreeMap::new(),
            last_software_upstreams: BTreeMap::new(),
            invalidated_software_generations: BTreeSet::new(),
            retired_card_refs: BTreeMap::new(),
            retired_endpoint_refs: BTreeMap::new(),
            snapshot_current: false,
            software_evidence_live: true,
        }
    }

    pub fn current(&self) -> Option<&CatalogSnapshot> {
        if self.snapshot_current {
            self.snapshot.as_ref()
        } else {
            None
        }
    }

    pub fn withdraw(&mut self) -> Option<CatalogSnapshot> {
        if !self.snapshot_current {
            return None;
        }
        let Some(snapshot) = self.snapshot.clone() else {
            self.snapshot_current = false;
            return None;
        };
        self.last_candidate = None;
        self.retire_snapshot_evidence_for(&snapshot);
        // Hardware facts stay available so a later registration with the same
        // bindings keeps the same Ref; software evidence is explicitly dead so
        // a withdrawn software endpoint cannot resume its old Ref generation.
        self.snapshot_current = false;
        self.software_evidence_live = false;
        Some(snapshot)
    }

    /// Retire the evidence carried by the current snapshot so a later
    /// submission cannot re-accept the same card/endpoint/software
    /// generations. Every withdrawal path, including a full withdrawal after
    /// a card or software upstream loses proof, must keep these retirements.
    fn retire_snapshot_evidence(&mut self) {
        let Some(snapshot) = self.snapshot.clone() else {
            return;
        };
        self.retire_snapshot_evidence_for(&snapshot);
    }

    fn retire_snapshot_evidence_for(&mut self, snapshot: &CatalogSnapshot) {
        for card in &snapshot.cards {
            self.retired_card_refs
                .insert(card.graph_card.clone(), card.card_ref.clone());
        }
        for endpoint in &snapshot.endpoints {
            if endpoint.kind == EndpointKind::Software {
                self.invalidated_software_generations
                    .insert(endpoint.endpoint_ref.generation);
            } else {
                self.retired_endpoint_refs.insert(
                    endpoint.graph_endpoint.clone(),
                    endpoint.endpoint_ref.clone(),
                );
            }
        }
    }

    /// Stop serving catalog evidence whose card, input or software-upstream
    /// proof changed with a valid graph binding record, while keeping
    /// unrelated unchanged paths in the reduced snapshot.
    pub fn invalidate_affected_bindings(
        &mut self,
        device_grants: &DeviceGrantRecord,
        graph_bindings: &GraphBindingRecord,
    ) -> BindingInvalidation {
        if !self.snapshot_current {
            return BindingInvalidation::Unchanged;
        }
        let Some(snapshot) = self.snapshot.clone() else {
            return BindingInvalidation::Unchanged;
        };
        let mut affected_cards: BTreeSet<GraphKey> = BTreeSet::new();
        for card in &snapshot.cards {
            let current = self
                .last_card_facts
                .get(&card.graph_card)
                .is_some_and(|fact| {
                    device_grants
                        .grant(fact.grant)
                        .is_some_and(|grant| grant.device_instance == fact.device_instance)
                        && graph_bindings
                            .card_for_grant_and_instance(fact.grant, fact.device_instance)
                            .is_some_and(|binding| {
                                binding.serial == fact.serial
                                    && binding.binding_generation == fact.binding_generation
                            })
                });
            if !current {
                affected_cards.insert(card.graph_card.clone());
            }
        }
        let mut affected_endpoints: BTreeSet<GraphKey> = BTreeSet::new();
        let mut removed_hardware_refs: BTreeSet<Reference> = BTreeSet::new();
        for endpoint in &snapshot.endpoints {
            if endpoint.kind == EndpointKind::Software {
                continue;
            }
            let card_key = endpoint
                .graph_card
                .as_ref()
                .expect("hardware endpoint has a graph card");
            let current = !affected_cards.contains(card_key)
                && self.last_card_facts.get(card_key).is_some_and(|card_fact| {
                    self.last_input_facts
                        .get(&endpoint.graph_endpoint)
                        .is_some_and(|fact| {
                            card_fact.serial == fact.card_serial
                                && graph_bindings
                                    .input_for_card_and_actual_input(
                                        fact.card_serial,
                                        fact.actual_input,
                                    )
                                    .is_some_and(|binding| {
                                        binding.serial == fact.serial
                                            && binding.card_serial == fact.card_serial
                                            && binding.binding_generation == fact.binding_generation
                                    })
                        })
                });
            if !current {
                affected_endpoints.insert(endpoint.graph_endpoint.clone());
                removed_hardware_refs.insert(endpoint.endpoint_ref.clone());
            }
        }
        for endpoint in &snapshot.endpoints {
            if endpoint.kind != EndpointKind::Software {
                continue;
            }
            let removed = endpoint
                .upstream_microphones
                .iter()
                .any(|reference| removed_hardware_refs.contains(reference))
                || self
                    .last_software_upstreams
                    .get(&endpoint.graph_endpoint)
                    .is_some_and(|facts| {
                        facts
                            .iter()
                            .any(|fact| removed_hardware_refs.contains(&fact.endpoint_ref))
                    });
            if removed {
                affected_endpoints.insert(endpoint.graph_endpoint.clone());
            }
        }
        if affected_cards.is_empty() && affected_endpoints.is_empty() {
            return BindingInvalidation::Unchanged;
        }
        let mut retired_card_refs = self.retired_card_refs.clone();
        for card in &snapshot.cards {
            if affected_cards.contains(&card.graph_card) {
                retired_card_refs.insert(card.graph_card.clone(), card.card_ref.clone());
            }
        }
        let mut retired_endpoint_refs = self.retired_endpoint_refs.clone();
        let mut retired_software_identities: Vec<(OpaqueId, OpaqueId)> = Vec::new();
        for endpoint in &snapshot.endpoints {
            if !affected_endpoints.contains(&endpoint.graph_endpoint) {
                continue;
            }
            if endpoint.kind == EndpointKind::Software {
                retired_software_identities
                    .push((endpoint.endpoint_ref.id, endpoint.endpoint_ref.generation));
            } else {
                retired_endpoint_refs.insert(
                    endpoint.graph_endpoint.clone(),
                    endpoint.endpoint_ref.clone(),
                );
            }
        }
        let cards: Vec<CardEntry> = snapshot
            .cards
            .iter()
            .filter(|card| !affected_cards.contains(&card.graph_card))
            .cloned()
            .collect();
        let endpoints: Vec<EndpointEntry> = snapshot
            .endpoints
            .iter()
            .filter(|endpoint| !affected_endpoints.contains(&endpoint.graph_endpoint))
            .cloned()
            .collect();
        // Software endpoints that do not depend on any card keep their path:
        // the snapshot is withdrawn only when no valid object remains at all,
        // not merely because the last hardware card lost proof.
        if cards.is_empty() && endpoints.is_empty() {
            self.retire_snapshot_evidence();
            for (_, generation) in &retired_software_identities {
                self.invalidated_software_generations.insert(*generation);
            }
            return BindingInvalidation::Withdrawn;
        }
        let Some(revision) = self.last_revision.checked_add(1) else {
            self.retire_snapshot_evidence();
            for (_, generation) in &retired_software_identities {
                self.invalidated_software_generations.insert(*generation);
            }
            return BindingInvalidation::Withdrawn;
        };
        let reduced = CatalogSnapshot {
            group_generation: snapshot.group_generation,
            graph_revision: snapshot.graph_revision,
            revision,
            cards,
            endpoints,
        };
        if reduced.validate().is_err() {
            self.retire_snapshot_evidence();
            for (_, generation) in &retired_software_identities {
                self.invalidated_software_generations.insert(*generation);
            }
            return BindingInvalidation::Withdrawn;
        }
        for key in &affected_cards {
            self.last_card_facts.remove(key);
        }
        for key in &affected_endpoints {
            self.last_input_facts.remove(key);
            self.last_software_upstreams.remove(key);
        }
        for (_, generation) in retired_software_identities {
            self.invalidated_software_generations.insert(generation);
        }
        self.retired_card_refs = retired_card_refs;
        self.retired_endpoint_refs = retired_endpoint_refs;
        self.snapshot = Some(reduced.clone());
        self.last_revision = revision;
        self.last_candidate = None;
        BindingInvalidation::Reduced(reduced)
    }

    /// Resolve one candidate against the current device grants and graph
    /// bindings. Every candidate card needs a current card binding matching
    /// both its grant and that grant's device instance; every hardware capture
    /// endpoint needs a current input binding under that card. Any unproven
    /// object rejects the whole candidate.
    pub fn resolve_candidate_bindings(
        candidate: &Candidate,
        device_grants: &DeviceGrantRecord,
        graph_bindings: &GraphBindingRecord,
    ) -> Result<ResolvedBindings, RegistrationError> {
        if graph_bindings.group_generation != candidate.group_generation {
            return Err(RegistrationError::NotAuthorized(
                "graph bindings are not from the candidate group generation".into(),
            ));
        }
        let mut cards: BTreeMap<GraphKey, CardBindingFact> = BTreeMap::new();
        for candidate_card in &candidate.cards {
            let Some(device_grant) = device_grants.grant(candidate_card.grant) else {
                return Err(RegistrationError::NotAuthorized(format!(
                    "card grant {} is not a current managed device grant",
                    candidate_card.grant
                )));
            };
            let Some(binding) = graph_bindings
                .card_for_grant_and_instance(candidate_card.grant, device_grant.device_instance)
            else {
                return Err(RegistrationError::NotAuthorized(format!(
                    "no current card binding matches grant {} and its device instance",
                    candidate_card.grant
                )));
            };
            cards.insert(
                candidate_card.graph_card.clone(),
                CardBindingFact {
                    serial: binding.serial,
                    grant: binding.grant,
                    device_instance: binding.device_instance,
                    binding_generation: binding.binding_generation,
                },
            );
        }
        let mut inputs: BTreeMap<GraphKey, InputBindingFact> = BTreeMap::new();
        for endpoint in &candidate.hardware_endpoints {
            let Some(card_fact) = cards.get(&endpoint.graph_card) else {
                return Err(RegistrationError::InvalidArgument(
                    "hardware endpoint references a card outside the candidate".into(),
                ));
            };
            let Some(device_grant) = device_grants.grant(card_fact.grant) else {
                return Err(RegistrationError::NotAuthorized(format!(
                    "card grant {} is not current",
                    card_fact.grant
                )));
            };
            let Some(device_input) = device_grant.input(endpoint.actual_input) else {
                return Err(RegistrationError::NotAuthorized(format!(
                    "actual input {} is not proven by card grant {}",
                    endpoint.actual_input, card_fact.grant
                )));
            };
            let Some(binding) = graph_bindings
                .input_for_card_and_actual_input(card_fact.serial, endpoint.actual_input)
            else {
                return Err(RegistrationError::NotAuthorized(format!(
                    "no current input binding matches actual input {} under card serial {}",
                    endpoint.actual_input, card_fact.serial
                )));
            };
            inputs.insert(
                endpoint.graph_endpoint.clone(),
                InputBindingFact {
                    serial: binding.serial,
                    card_serial: binding.card_serial,
                    actual_input: binding.actual_input,
                    capability: device_input.capability,
                    source: device_input.source.clone(),
                    binding_generation: binding.binding_generation,
                },
            );
        }
        Ok(ResolvedBindings { cards, inputs })
    }

    /// Re-check the candidate's resolved graph bindings at the registration
    /// point. A binding change, withdrawal or group change between submission
    /// and registration must reject the old candidate instead of granting a
    /// stale receipt.
    pub fn confirm_candidate_bindings(
        candidate: &Candidate,
        expected: &ResolvedBindings,
        device_grants: &DeviceGrantRecord,
        graph_bindings: &GraphBindingRecord,
    ) -> Result<(), RegistrationError> {
        let resolved = Self::resolve_candidate_bindings(candidate, device_grants, graph_bindings)?;
        if &resolved != expected {
            return Err(RegistrationError::Conflict(
                "graph binding changed at the registration point; resubmit with a higher graph revision"
                    .into(),
            ));
        }
        Ok(())
    }

    pub fn plan_submission(
        &self,
        audiod_generation: OpaqueId,
        candidate: &Candidate,
        device_grants: &DeviceGrantRecord,
        graph_bindings: &GraphBindingRecord,
    ) -> Result<SubmissionPlan, RegistrationError> {
        candidate
            .validate_shape()
            .map_err(|error| RegistrationError::InvalidArgument(error.to_string()))?;

        let resolved = Self::resolve_candidate_bindings(candidate, device_grants, graph_bindings)?;
        let same_instance = self.last_audiod_generation == Some(audiod_generation);
        if same_instance {
            if let Some(last_revision) = self.last_graph_revision {
                if candidate.graph_revision < last_revision {
                    return Err(RegistrationError::StaleRevision);
                }
                if candidate.graph_revision == last_revision {
                    if !self.snapshot_current || self.snapshot.is_none() {
                        return Err(RegistrationError::Conflict(
                            "graph revision was withdrawn; resubmit with a higher graph revision"
                                .into(),
                        ));
                    }
                    let snapshot = self.snapshot.as_ref().expect("snapshot checked");
                    if self.last_candidate.as_ref() == Some(candidate) {
                        if self.last_card_facts != resolved.cards
                            || self.last_input_facts != resolved.inputs
                        {
                            return Err(RegistrationError::Conflict(
                                "graph binding generation changed; resubmit with a higher graph revision"
                                    .into(),
                            ));
                        }
                        return Ok(SubmissionPlan {
                            snapshot: snapshot.clone(),
                            bindings: resolved,
                            commit: None,
                        });
                    }
                    return Err(RegistrationError::Conflict(
                        "a different candidate already owns this graph revision".into(),
                    ));
                }
            }
        }

        let previous = if same_instance && self.software_evidence_live {
            self.snapshot.as_ref()
        } else {
            None
        };
        let mut used_values = self.used_values.clone();
        let mut software_identities = self.software_identities.clone();
        let mut software_upstreams = self.last_software_upstreams.clone();
        let next_revision = self
            .last_revision
            .checked_add(1)
            .ok_or(RegistrationError::Exhausted)?;

        let mut cards: Vec<CardEntry> = Vec::with_capacity(candidate.cards.len());
        let mut card_by_graph: BTreeMap<GraphKey, (Reference, OpaqueId)> = BTreeMap::new();
        for candidate_card in &candidate.cards {
            let current_fact = resolved
                .cards
                .get(&candidate_card.graph_card)
                .expect("candidate card bindings were resolved");
            let binding_unchanged =
                self.last_card_facts.get(&candidate_card.graph_card) == Some(current_fact);
            let previous_card = previous.and_then(|snapshot| {
                snapshot
                    .cards
                    .iter()
                    .find(|card| card.graph_card == candidate_card.graph_card)
            });
            let retired_card = self.retired_card_refs.get(&candidate_card.graph_card);
            let card_ref = match previous_card {
                Some(previous_card)
                    if binding_unchanged && previous_card.grant == candidate_card.grant =>
                {
                    previous_card.card_ref.clone()
                }
                Some(previous_card) => {
                    let generation = self.fresh_value(&mut used_values)?;
                    Reference::audio_card(previous_card.card_ref.id, generation)
                }
                None => match retired_card {
                    Some(retired) => {
                        let generation = self.fresh_value(&mut used_values)?;
                        Reference::audio_card(retired.id, generation)
                    }
                    None => {
                        let id = self.fresh_value(&mut used_values)?;
                        let generation = self.fresh_value(&mut used_values)?;
                        Reference::audio_card(id, generation)
                    }
                },
            };
            let entry = CardEntry {
                card_ref: card_ref.clone(),
                graph_card: candidate_card.graph_card.clone(),
                grant: candidate_card.grant,
            };
            card_by_graph.insert(entry.graph_card.clone(), (card_ref, candidate_card.grant));
            cards.push(entry);
        }

        #[derive(Clone)]
        struct ResolvedHardware {
            endpoint_ref: Reference,
            kind: EndpointKind,
            source: Option<OpaqueId>,
            input_binding_generation: OpaqueId,
            card_binding_generation: OpaqueId,
        }
        let mut endpoints: Vec<EndpointEntry> = Vec::new();
        let mut hardware_by_input: BTreeMap<OpaqueId, ResolvedHardware> = BTreeMap::new();

        for candidate_endpoint in &candidate.hardware_endpoints {
            let Some((card_ref, _)) = card_by_graph.get(&candidate_endpoint.graph_card).cloned()
            else {
                return Err(RegistrationError::InvalidArgument(
                    "hardware endpoint references a card outside the candidate".into(),
                ));
            };
            let current_card_fact = resolved
                .cards
                .get(&candidate_endpoint.graph_card)
                .expect("candidate card bindings were resolved");
            let current_input_fact = resolved
                .inputs
                .get(&candidate_endpoint.graph_endpoint)
                .expect("candidate input bindings were resolved");
            let binding_unchanged = self.last_card_facts.get(&candidate_endpoint.graph_card)
                == Some(current_card_fact)
                && self
                    .last_input_facts
                    .get(&candidate_endpoint.graph_endpoint)
                    == Some(current_input_fact);
            let (kind, source) = match current_input_fact.capability {
                InputCapability::Microphone => {
                    let Some(source) = current_input_fact.source.as_ref() else {
                        return Err(RegistrationError::NotAuthorized(
                            "microphone input has no current source".into(),
                        ));
                    };
                    (EndpointKind::HardwareMicrophone, Some(*source))
                }
                InputCapability::NonMicrophoneCapture => {
                    (EndpointKind::HardwareNonMicrophone, None)
                }
            };
            let previous_endpoint = previous.and_then(|snapshot| {
                snapshot.endpoints.iter().find(|endpoint| {
                    endpoint.graph_endpoint == candidate_endpoint.graph_endpoint
                        && endpoint.kind != EndpointKind::Software
                })
            });
            let retired_endpoint = self
                .retired_endpoint_refs
                .get(&candidate_endpoint.graph_endpoint);
            let endpoint_ref = match previous_endpoint {
                Some(previous_endpoint)
                    if previous_endpoint
                        .card_ref
                        .as_ref()
                        .map(|card_ref| card_ref.id)
                        == Some(card_ref.id) =>
                {
                    let unchanged = binding_unchanged
                        && previous_endpoint.card_ref.as_ref() == Some(&card_ref)
                        && previous_endpoint.graph_card.as_ref()
                            == Some(&candidate_endpoint.graph_card)
                        && previous_endpoint.kind == kind
                        && previous_endpoint.source.as_ref() == source.as_ref();
                    if unchanged {
                        previous_endpoint.endpoint_ref.clone()
                    } else {
                        let generation = self.fresh_value(&mut used_values)?;
                        Reference::capture_endpoint(previous_endpoint.endpoint_ref.id, generation)
                    }
                }
                _ => match retired_endpoint {
                    Some(retired) => {
                        let generation = self.fresh_value(&mut used_values)?;
                        Reference::capture_endpoint(retired.id, generation)
                    }
                    None => {
                        let id = self.fresh_value(&mut used_values)?;
                        let generation = self.fresh_value(&mut used_values)?;
                        Reference::capture_endpoint(id, generation)
                    }
                },
            };
            let resolved = ResolvedHardware {
                endpoint_ref: endpoint_ref.clone(),
                kind,
                source,
                input_binding_generation: current_input_fact.binding_generation,
                card_binding_generation: current_card_fact.binding_generation,
            };
            hardware_by_input.insert(candidate_endpoint.actual_input, resolved);
            endpoints.push(EndpointEntry {
                endpoint_ref,
                graph_endpoint: candidate_endpoint.graph_endpoint.clone(),
                kind,
                card_ref: Nullable(Some(card_ref)),
                graph_card: Nullable(Some(candidate_endpoint.graph_card.clone())),
                source: Nullable(source),
                upstream_microphones: Vec::new(),
            });
        }

        for candidate_endpoint in &candidate.software_endpoints {
            let mut upstream_microphones: BTreeSet<Reference> = BTreeSet::new();
            let mut upstream_facts: BTreeSet<SoftwareUpstreamFact> = BTreeSet::new();
            for edge in &candidate_endpoint.upstream_inputs {
                let Some(proven) = hardware_by_input.get(&edge.actual_input) else {
                    return Err(RegistrationError::NotAuthorized(format!(
                        "software upstream input {} has no proven hardware endpoint in this candidate",
                        edge.actual_input
                    )));
                };
                if edge.source.as_ref() != proven.source.as_ref() {
                    return Err(RegistrationError::NotAuthorized(format!(
                        "software upstream input {} source does not match the proven device source",
                        edge.actual_input
                    )));
                }
                if proven.kind == EndpointKind::HardwareMicrophone {
                    upstream_microphones.insert(proven.endpoint_ref.clone());
                }
                upstream_facts.insert(SoftwareUpstreamFact {
                    actual_input: edge.actual_input,
                    source: edge.source.as_ref().copied(),
                    endpoint_ref: proven.endpoint_ref.clone(),
                    input_binding_generation: proven.input_binding_generation,
                    card_binding_generation: proven.card_binding_generation,
                });
            }
            let upstream_microphones: Vec<Reference> = upstream_microphones.into_iter().collect();
            let upstream_changed = self
                .last_software_upstreams
                .get(&candidate_endpoint.graph_endpoint)
                != Some(&upstream_facts);
            let previous_software = previous.and_then(|snapshot| {
                snapshot.endpoints.iter().find(|endpoint| {
                    endpoint.graph_endpoint == candidate_endpoint.graph_endpoint
                        && endpoint.kind == EndpointKind::Software
                })
            });
            let endpoint_ref = match previous_software {
                Some(previous_software) => {
                    if candidate_endpoint.endpoint_ref.id != previous_software.endpoint_ref.id {
                        return Err(RegistrationError::Conflict(
                            "a software endpoint graph key must keep its endpoint_ref id".into(),
                        ));
                    }
                    if candidate_endpoint.endpoint_ref == previous_software.endpoint_ref {
                        if upstream_changed {
                            return Err(RegistrationError::Conflict(
                                "changed software upstream relation must use a new endpoint_ref generation"
                                    .into(),
                            ));
                        }
                        candidate_endpoint.endpoint_ref.clone()
                    } else {
                        if !upstream_changed {
                            return Err(RegistrationError::Conflict(
                                "unchanged software endpoint must keep its endpoint_ref".into(),
                            ));
                        }
                        if used_values.contains(&candidate_endpoint.endpoint_ref.generation) {
                            return Err(RegistrationError::Conflict(
                                "software endpoint generation was already used".into(),
                            ));
                        }
                        used_values.insert(candidate_endpoint.endpoint_ref.generation);
                        let identity = software_identities
                            .get_mut(&candidate_endpoint.endpoint_ref.id)
                            .ok_or_else(|| {
                                RegistrationError::Conflict(
                                    "software endpoint identity was not registered".into(),
                                )
                            })?;
                        if identity.graph_endpoint != candidate_endpoint.graph_endpoint {
                            return Err(RegistrationError::Conflict(
                                "software endpoint id is bound to another graph endpoint".into(),
                            ));
                        }
                        identity
                            .generations
                            .insert(candidate_endpoint.endpoint_ref.generation);
                        candidate_endpoint.endpoint_ref.clone()
                    }
                }
                None => {
                    let id = candidate_endpoint.endpoint_ref.id;
                    let generation = candidate_endpoint.endpoint_ref.generation;
                    if self.invalidated_software_generations.contains(&generation) {
                        return Err(RegistrationError::Conflict(
                            "software endpoint proof was withdrawn; use a fresh endpoint_ref generation"
                                .into(),
                        ));
                    }
                    if let Some(identity) = software_identities.get_mut(&id) {
                        if identity.graph_endpoint != candidate_endpoint.graph_endpoint {
                            return Err(RegistrationError::Conflict(
                                "software endpoint id is bound to another graph endpoint".into(),
                            ));
                        }
                        if !identity.generations.contains(&generation) {
                            if used_values.contains(&generation) {
                                return Err(RegistrationError::Conflict(
                                    "software endpoint generation was already used".into(),
                                ));
                            }
                            used_values.insert(generation);
                            identity.generations.insert(generation);
                        }
                    } else {
                        if used_values.contains(&id) || used_values.contains(&generation) {
                            return Err(RegistrationError::Conflict(
                                "new software endpoint must use a fresh endpoint_ref".into(),
                            ));
                        }
                        used_values.insert(id);
                        used_values.insert(generation);
                        software_identities.insert(
                            id,
                            SoftwareIdentity {
                                graph_endpoint: candidate_endpoint.graph_endpoint.clone(),
                                generations: BTreeSet::from([generation]),
                            },
                        );
                    }
                    candidate_endpoint.endpoint_ref.clone()
                }
            };
            software_upstreams.insert(candidate_endpoint.graph_endpoint.clone(), upstream_facts);
            endpoints.push(EndpointEntry {
                endpoint_ref,
                graph_endpoint: candidate_endpoint.graph_endpoint.clone(),
                kind: EndpointKind::Software,
                card_ref: Nullable(None),
                graph_card: Nullable(None),
                source: Nullable(None),
                upstream_microphones,
            });
        }

        let snapshot = CatalogSnapshot {
            group_generation: candidate.group_generation,
            graph_revision: candidate.graph_revision,
            revision: next_revision,
            cards,
            endpoints,
        };
        snapshot
            .validate()
            .map_err(|error| RegistrationError::Conflict(error.to_string()))?;
        let mut retired_card_refs = self.retired_card_refs.clone();
        for card in &snapshot.cards {
            retired_card_refs.remove(&card.graph_card);
        }
        let mut retired_endpoint_refs = self.retired_endpoint_refs.clone();
        for endpoint in &snapshot.endpoints {
            retired_endpoint_refs.remove(&endpoint.graph_endpoint);
        }

        Ok(SubmissionPlan {
            snapshot: snapshot.clone(),
            bindings: resolved.clone(),
            commit: Some(CommitState {
                snapshot,
                last_candidate: candidate.clone(),
                last_graph_revision: candidate.graph_revision,
                last_audiod_generation: audiod_generation,
                used_values,
                software_identities,
                card_facts: resolved.cards,
                input_facts: resolved.inputs,
                software_upstreams,
                retired_card_refs,
                retired_endpoint_refs,
            }),
        })
    }

    pub fn commit(&mut self, plan: SubmissionPlan) {
        let Some(state) = plan.commit else {
            return;
        };
        self.last_revision = state.snapshot.revision;
        self.snapshot = Some(state.snapshot);
        self.last_candidate = Some(state.last_candidate);
        self.last_graph_revision = Some(state.last_graph_revision);
        self.last_audiod_generation = Some(state.last_audiod_generation);
        self.used_values = state.used_values;
        self.software_identities = state.software_identities;
        self.last_card_facts = state.card_facts;
        self.last_input_facts = state.input_facts;
        self.last_software_upstreams = state.software_upstreams;
        self.retired_card_refs = state.retired_card_refs;
        self.retired_endpoint_refs = state.retired_endpoint_refs;
        self.snapshot_current = true;
        self.software_evidence_live = true;
    }

    pub(crate) fn to_persisted_state(&self) -> AuthorityRegistryState {
        AuthorityRegistryState {
            v: 1,
            snapshot: self.snapshot.clone(),
            snapshot_current: self.snapshot_current,
            software_evidence_live: self.software_evidence_live,
            last_revision: self.last_revision,
            last_candidate: self.last_candidate.clone(),
            last_audiod_generation: self.last_audiod_generation,
            last_graph_revision: self.last_graph_revision,
            used_values: self.used_values.iter().cloned().collect(),
            software_identities: self
                .software_identities
                .iter()
                .map(|(id, identity)| (*id, identity.clone()))
                .collect(),
            card_facts: self
                .last_card_facts
                .iter()
                .map(|(key, fact)| (key.clone(), fact.clone()))
                .collect(),
            input_facts: self
                .last_input_facts
                .iter()
                .map(|(key, fact)| (key.clone(), fact.clone()))
                .collect(),
            software_upstreams: self
                .last_software_upstreams
                .iter()
                .map(|(key, facts)| (key.clone(), facts.iter().cloned().collect()))
                .collect(),
            invalidated_software_generations: self
                .invalidated_software_generations
                .iter()
                .cloned()
                .collect(),
            retired_card_refs: self
                .retired_card_refs
                .iter()
                .map(|(key, reference)| (key.clone(), reference.clone()))
                .collect(),
            retired_endpoint_refs: self
                .retired_endpoint_refs
                .iter()
                .map(|(key, reference)| (key.clone(), reference.clone()))
                .collect(),
        }
    }

    pub(crate) fn from_persisted_state(
        state: AuthorityRegistryState,
        id_generator: Arc<dyn IdGenerator>,
    ) -> Result<Self, String> {
        if state.v != 1 {
            return Err(format!(
                "unsupported authority registry state version {}",
                state.v
            ));
        }
        if let Some(snapshot) = &state.snapshot {
            snapshot
                .validate()
                .map_err(|error| format!("invalid persisted catalog snapshot: {error}"))?;
        }
        let mut software_identities = BTreeMap::new();
        for (id, identity) in state.software_identities {
            if software_identities.insert(id, identity).is_some() {
                return Err("duplicate persisted software identity".into());
            }
        }
        let mut last_card_facts = BTreeMap::new();
        for (key, fact) in state.card_facts {
            if last_card_facts.insert(key, fact).is_some() {
                return Err("duplicate persisted card fact".into());
            }
        }
        let mut last_input_facts = BTreeMap::new();
        for (key, fact) in state.input_facts {
            if last_input_facts.insert(key, fact).is_some() {
                return Err("duplicate persisted input fact".into());
            }
        }
        let mut last_software_upstreams = BTreeMap::new();
        for (key, facts) in state.software_upstreams {
            if last_software_upstreams
                .insert(key, facts.into_iter().collect())
                .is_some()
            {
                return Err("duplicate persisted software upstream fact".into());
            }
        }
        let mut retired_card_refs = BTreeMap::new();
        for (key, reference) in state.retired_card_refs {
            if retired_card_refs.insert(key, reference).is_some() {
                return Err("duplicate persisted retired card Ref".into());
            }
        }
        let mut retired_endpoint_refs = BTreeMap::new();
        for (key, reference) in state.retired_endpoint_refs {
            if retired_endpoint_refs.insert(key, reference).is_some() {
                return Err("duplicate persisted retired endpoint Ref".into());
            }
        }
        Ok(Self {
            id_generator,
            snapshot: state.snapshot,
            // A replaced authority instance must not serve its predecessor's
            // catalog as current evidence until a fresh registration commits.
            snapshot_current: false,
            software_evidence_live: state.software_evidence_live,
            last_revision: state.last_revision,
            last_candidate: state.last_candidate,
            last_audiod_generation: state.last_audiod_generation,
            last_graph_revision: state.last_graph_revision,
            used_values: state.used_values.into_iter().collect(),
            software_identities,
            last_card_facts,
            last_input_facts,
            last_software_upstreams,
            invalidated_software_generations: state
                .invalidated_software_generations
                .into_iter()
                .collect(),
            retired_card_refs,
            retired_endpoint_refs,
        })
    }

    fn fresh_value(&self, used: &mut BTreeSet<OpaqueId>) -> Result<OpaqueId, RegistrationError> {
        for _ in 0..128 {
            let value = self
                .id_generator
                .next()
                .map_err(|_| RegistrationError::Exhausted)?;
            if !used.contains(&value) {
                used.insert(value);
                return Ok(value);
            }
        }
        Err(RegistrationError::Exhausted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{
        CandidateCard, CandidateHardwareEndpoint, CandidateSoftwareEndpoint, CandidateUpstreamInput,
    };
    use crate::device_grants::{DeviceGrant, DeviceInput};
    use crate::ids::IdError;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct SequenceIdGenerator {
        next: AtomicU64,
    }

    impl SequenceIdGenerator {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                next: AtomicU64::new(1),
            })
        }
    }

    impl IdGenerator for SequenceIdGenerator {
        fn next(&self) -> Result<OpaqueId, IdError> {
            let value = self.next.fetch_add(1, Ordering::SeqCst) as u8;
            Ok(OpaqueId::from_bytes([value; 16]))
        }
    }

    fn id(text: &str) -> OpaqueId {
        OpaqueId::parse(text).expect("identifier")
    }

    const GROUP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const GRANT1: &str = "11111111111111111111111111111111";
    const GRANT2: &str = "22222222222222222222222222222222";
    const DEVICE1: &str = "33333333333333333333333333333333";
    const DEVICE2: &str = "44444444444444444444444444444444";
    const INPUT_MIC1: &str = "55555555555555555555555555555555";
    const INPUT_LINE1: &str = "66666666666666666666666666666666";
    const INPUT_MIC2: &str = "77777777777777777777777777777777";
    const SOURCE1: &str = "88888888888888888888888888888888";
    const SOURCE2: &str = "99999999999999999999999999999999";
    const SOFTWARE_REF_ID: &str = "b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1";
    const SOFTWARE_REF_GEN: &str = "c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2";
    const SOFTWARE_REF2_ID: &str = "d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3";
    const SOFTWARE_REF2_GEN: &str = "e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4";

    fn graph_key(instance: &str) -> GraphKey {
        GraphKey {
            group_generation: id(GROUP),
            instance: id(instance),
        }
    }

    fn device_grants() -> DeviceGrantRecord {
        DeviceGrantRecord {
            v: 1,
            grants: vec![
                DeviceGrant {
                    grant: id(GRANT1),
                    device_instance: id(DEVICE1),
                    inputs: vec![
                        DeviceInput {
                            actual_input: id(INPUT_MIC1),
                            capability: InputCapability::Microphone,
                            source: Nullable(Some(id(SOURCE1))),
                        },
                        DeviceInput {
                            actual_input: id(INPUT_LINE1),
                            capability: InputCapability::NonMicrophoneCapture,
                            source: Nullable(None),
                        },
                    ],
                },
                DeviceGrant {
                    grant: id(GRANT2),
                    device_instance: id(DEVICE2),
                    inputs: vec![DeviceInput {
                        actual_input: id(INPUT_MIC2),
                        capability: InputCapability::Microphone,
                        source: Nullable(Some(id(SOURCE2))),
                    }],
                },
            ],
        }
    }

    fn graph_bindings() -> crate::graph_bindings::GraphBindingRecord {
        use crate::graph_bindings::{GraphCardBinding, GraphInputBinding};
        crate::graph_bindings::GraphBindingRecord {
            v: 1,
            group_generation: id(GROUP),
            registrar_generation: id("abababababababababababababababab"),
            cards: vec![
                GraphCardBinding {
                    serial: 100,
                    grant: id(GRANT1),
                    device_instance: id(DEVICE1),
                    binding_generation: id("0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a"),
                },
                GraphCardBinding {
                    serial: 101,
                    grant: id(GRANT2),
                    device_instance: id(DEVICE2),
                    binding_generation: id("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
                },
            ],
            inputs: vec![
                GraphInputBinding {
                    serial: 200,
                    card_serial: 100,
                    actual_input: id(INPUT_MIC1),
                    binding_generation: id("0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a"),
                },
                GraphInputBinding {
                    serial: 201,
                    card_serial: 100,
                    actual_input: id(INPUT_LINE1),
                    binding_generation: id("0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a"),
                },
                GraphInputBinding {
                    serial: 202,
                    card_serial: 101,
                    actual_input: id(INPUT_MIC2),
                    binding_generation: id("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
                },
            ],
        }
    }

    fn candidate(graph_revision: u64) -> Candidate {
        Candidate {
            group_generation: id(GROUP),
            graph_revision,
            cards: vec![
                CandidateCard {
                    graph_card: graph_key("00000000000000000000000000000061"),
                    grant: id(GRANT1),
                },
                CandidateCard {
                    graph_card: graph_key("00000000000000000000000000000062"),
                    grant: id(GRANT2),
                },
            ],
            hardware_endpoints: vec![
                CandidateHardwareEndpoint {
                    graph_endpoint: graph_key("00000000000000000000000000000071"),
                    graph_card: graph_key("00000000000000000000000000000061"),
                    actual_input: id(INPUT_MIC1),
                },
                CandidateHardwareEndpoint {
                    graph_endpoint: graph_key("00000000000000000000000000000072"),
                    graph_card: graph_key("00000000000000000000000000000061"),
                    actual_input: id(INPUT_LINE1),
                },
                CandidateHardwareEndpoint {
                    graph_endpoint: graph_key("00000000000000000000000000000073"),
                    graph_card: graph_key("00000000000000000000000000000062"),
                    actual_input: id(INPUT_MIC2),
                },
            ],
            software_endpoints: vec![
                CandidateSoftwareEndpoint {
                    graph_endpoint: graph_key("00000000000000000000000000000081"),
                    endpoint_ref: Reference::capture_endpoint(
                        id(SOFTWARE_REF_ID),
                        id(SOFTWARE_REF_GEN),
                    ),
                    upstream_inputs: vec![CandidateUpstreamInput {
                        actual_input: id(INPUT_MIC1),
                        source: Nullable(Some(id(SOURCE1))),
                    }],
                },
                CandidateSoftwareEndpoint {
                    graph_endpoint: graph_key("00000000000000000000000000000082"),
                    endpoint_ref: Reference::capture_endpoint(
                        id(SOFTWARE_REF2_ID),
                        id(SOFTWARE_REF2_GEN),
                    ),
                    upstream_inputs: Vec::new(),
                },
            ],
        }
    }

    fn registry() -> AuthorityRegistry {
        AuthorityRegistry::new(SequenceIdGenerator::new())
    }

    fn submit(
        registry: &mut AuthorityRegistry,
        audiod_generation: OpaqueId,
        candidate: &Candidate,
    ) -> Result<CatalogSnapshot, RegistrationError> {
        let plan = registry.plan_submission(
            audiod_generation,
            candidate,
            &device_grants(),
            &graph_bindings(),
        )?;
        let snapshot = plan.snapshot.clone();
        registry.commit(plan);
        Ok(snapshot)
    }

    #[test]
    fn first_candidate_classifies_kinds_and_builds_an_upstream_microphone_set() {
        let mut registry = registry();
        let audiod = id("abababababababababababababababab");
        let snapshot = submit(&mut registry, audiod, &candidate(1)).expect("accepted");
        snapshot.validate().expect("valid catalog");
        assert_eq!(snapshot.group_generation, id(GROUP));
        assert_eq!(snapshot.graph_revision, 1);
        assert_eq!(snapshot.revision, 1);
        assert_eq!(snapshot.cards.len(), 2);
        assert_eq!(snapshot.endpoints.len(), 5);

        let mic = snapshot
            .endpoints
            .iter()
            .find(|endpoint| {
                endpoint.graph_endpoint == graph_key("00000000000000000000000000000071")
            })
            .expect("mic endpoint");
        assert_eq!(mic.kind, EndpointKind::HardwareMicrophone);
        assert_eq!(mic.source.as_ref(), Some(&id(SOURCE1)));
        assert_eq!(
            mic.card_ref.as_ref().expect("card").id,
            snapshot.cards[0].card_ref.id
        );

        let line = snapshot
            .endpoints
            .iter()
            .find(|endpoint| {
                endpoint.graph_endpoint == graph_key("00000000000000000000000000000072")
            })
            .expect("line endpoint");
        assert_eq!(line.kind, EndpointKind::HardwareNonMicrophone);
        assert!(line.source.is_none());

        let software = snapshot
            .endpoints
            .iter()
            .find(|endpoint| {
                endpoint.graph_endpoint == graph_key("00000000000000000000000000000081")
            })
            .expect("software endpoint");
        assert_eq!(software.kind, EndpointKind::Software);
        assert_eq!(
            software.upstream_microphones,
            vec![mic.endpoint_ref.clone()]
        );
        assert!(software.card_ref.is_none());
        assert!(software.graph_card.is_none());
        assert!(software.source.is_none());

        let software_without_microphone = snapshot
            .endpoints
            .iter()
            .find(|endpoint| {
                endpoint.graph_endpoint == graph_key("00000000000000000000000000000082")
            })
            .expect("second software endpoint");
        assert!(software_without_microphone.upstream_microphones.is_empty());
    }

    #[test]
    fn retransmitting_the_same_candidate_is_idempotent_and_changed_content_conflicts() {
        let mut registry = registry();
        let audiod = id("abababababababababababababababab");
        let first = submit(&mut registry, audiod, &candidate(4)).expect("accepted");
        let same = registry
            .plan_submission(audiod, &candidate(4), &device_grants(), &graph_bindings())
            .expect("idempotent plan");
        assert!(same.is_idempotent());
        assert_eq!(same.snapshot, first);
        assert_eq!(registry.current().expect("current").revision, 1);

        let mut changed = candidate(4);
        changed.hardware_endpoints.pop();
        assert!(matches!(
            registry.plan_submission(audiod, &changed, &device_grants(), &graph_bindings()),
            Err(RegistrationError::Conflict(_))
        ));
        assert!(matches!(
            registry.plan_submission(audiod, &candidate(3), &device_grants(), &graph_bindings()),
            Err(RegistrationError::StaleRevision)
        ));
    }

    #[test]
    fn unchanged_objects_keep_refs_across_revisions_while_regrant_changes_generations() {
        let mut registry = registry();
        let audiod = id("abababababababababababababababab");
        let first = submit(&mut registry, audiod, &candidate(1)).expect("first");
        let second = submit(&mut registry, audiod, &candidate(2)).expect("second");
        assert_eq!(second.revision, 2);
        assert_eq!(first.cards, second.cards);
        assert_eq!(first.endpoints, second.endpoints);

        let mut regranted = device_grants();
        regranted.grants[0].grant = id("12121212121212121212121212121212");
        regranted.grants[0].inputs[0].source =
            Nullable(Some(id("89898989898989898989898989898989")));
        let mut regranted_bindings = graph_bindings();
        regranted_bindings.cards[0].grant = id("12121212121212121212121212121212");
        regranted_bindings.cards[0].binding_generation = id("0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c");
        regranted_bindings.inputs[0].binding_generation = id("0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c");
        regranted_bindings.inputs[1].binding_generation = id("0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c");
        let mut next = candidate(3);
        next.cards[0].grant = id("12121212121212121212121212121212");
        next.software_endpoints[0].upstream_inputs[0].source =
            Nullable(Some(id("89898989898989898989898989898989")));
        next.software_endpoints[0].endpoint_ref.generation = id("f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5");
        let plan = registry
            .plan_submission(audiod, &next, &regranted, &regranted_bindings)
            .expect("regrant plan");
        let third = plan.snapshot.clone();
        registry.commit(plan);
        assert_eq!(third.revision, 3);
        assert_eq!(third.cards[0].card_ref.id, first.cards[0].card_ref.id);
        assert_ne!(
            third.cards[0].card_ref.generation,
            first.cards[0].card_ref.generation
        );
        assert_eq!(
            third.endpoints[0].endpoint_ref.id,
            first.endpoints[0].endpoint_ref.id
        );
        assert_ne!(
            third.endpoints[0].endpoint_ref.generation,
            first.endpoints[0].endpoint_ref.generation
        );
        assert_eq!(
            third.endpoints[0].source.as_ref(),
            Some(&id("89898989898989898989898989898989"))
        );
    }

    #[test]
    fn rebuilt_graph_objects_get_new_refs_instead_of_reusing_retired_ones() {
        let mut registry = registry();
        let audiod = id("abababababababababababababababab");
        let first = submit(&mut registry, audiod, &candidate(1)).expect("first");
        let mut rebuilt = candidate(2);
        rebuilt.hardware_endpoints[0].graph_endpoint =
            graph_key("00000000000000000000000000000091");
        rebuilt.software_endpoints[0].endpoint_ref.generation =
            id("f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6");
        let second = submit(&mut registry, audiod, &rebuilt).expect("rebuilt");
        assert_ne!(
            first.endpoints[0].endpoint_ref.id,
            second.endpoints[0].endpoint_ref.id
        );
        assert_ne!(
            first.endpoints[0].endpoint_ref.generation,
            second.endpoints[0].endpoint_ref.generation
        );
    }

    #[test]
    fn unproven_grants_inputs_and_software_upstreams_are_rejected() {
        let registry = registry();
        let audiod = id("abababababababababababababababab");

        let mut unknown_grant = candidate(1);
        unknown_grant.cards[0].grant = id("f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0");
        assert!(matches!(
            registry.plan_submission(audiod, &unknown_grant, &device_grants(), &graph_bindings()),
            Err(RegistrationError::NotAuthorized(_))
        ));

        let mut input_from_other_grant = candidate(1);
        input_from_other_grant.hardware_endpoints[0].actual_input = id(INPUT_MIC2);
        input_from_other_grant.hardware_endpoints.pop();
        assert!(matches!(
            registry.plan_submission(
                audiod,
                &input_from_other_grant,
                &device_grants(),
                &graph_bindings()
            ),
            Err(RegistrationError::NotAuthorized(_))
        ));

        let mut software_without_hardware = candidate(1);
        software_without_hardware.software_endpoints[0].upstream_inputs[0].actual_input =
            id("f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1");
        assert!(matches!(
            registry.plan_submission(
                audiod,
                &software_without_hardware,
                &device_grants(),
                &graph_bindings()
            ),
            Err(RegistrationError::NotAuthorized(_))
        ));

        let mut software_wrong_source = candidate(1);
        software_wrong_source.software_endpoints[0].upstream_inputs[0].source =
            Nullable(Some(id(SOURCE2)));
        assert!(matches!(
            registry.plan_submission(
                audiod,
                &software_wrong_source,
                &device_grants(),
                &graph_bindings()
            ),
            Err(RegistrationError::NotAuthorized(_))
        ));
    }

    #[test]
    fn software_relation_changes_require_a_new_generation_and_new_objects_need_fresh_refs() {
        let mut registry = registry();
        let audiod = id("abababababababababababababababab");
        let first = submit(&mut registry, audiod, &candidate(1)).expect("first");

        let mut changed_relation = candidate(2);
        changed_relation.software_endpoints[0].upstream_inputs[0].actual_input = id(INPUT_LINE1);
        changed_relation.software_endpoints[0].upstream_inputs[0].source = Nullable(None);
        changed_relation.software_endpoints[0]
            .endpoint_ref
            .generation = id("c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3");
        let plan = registry
            .plan_submission(
                audiod,
                &changed_relation,
                &device_grants(),
                &graph_bindings(),
            )
            .expect("relation change with new generation");
        let second = plan.snapshot.clone();
        registry.commit(plan);
        assert_eq!(
            second.endpoints[3].endpoint_ref.id,
            first.endpoints[3].endpoint_ref.id
        );
        assert!(second.endpoints[3].upstream_microphones.is_empty());
        assert_ne!(
            second.endpoints[3].endpoint_ref.generation,
            first.endpoints[3].endpoint_ref.generation
        );

        let mut changed_without_generation = candidate(3);
        changed_without_generation.software_endpoints[0].endpoint_ref =
            first.endpoints[3].endpoint_ref.clone();
        changed_without_generation.software_endpoints[0].upstream_inputs[0].actual_input =
            id(INPUT_LINE1);
        changed_without_generation.software_endpoints[0].upstream_inputs[0].source = Nullable(None);
        assert!(matches!(
            registry.plan_submission(
                audiod,
                &changed_without_generation,
                &device_grants(),
                &graph_bindings()
            ),
            Err(RegistrationError::Conflict(_))
        ));

        let mut reused_ref = candidate(4);
        reused_ref.software_endpoints[0].graph_endpoint =
            graph_key("00000000000000000000000000000092");
        assert!(matches!(
            registry.plan_submission(audiod, &reused_ref, &device_grants(), &graph_bindings()),
            Err(RegistrationError::Conflict(_))
        ));
    }

    #[test]
    fn registration_point_recheck_rejects_binding_change_withdrawal_or_group_change() {
        let registry = registry();
        let audiod = id("abababababababababababababababab");
        let candidate = candidate(1);
        let plan = registry
            .plan_submission(audiod, &candidate, &device_grants(), &graph_bindings())
            .expect("plan");
        AuthorityRegistry::confirm_candidate_bindings(
            &candidate,
            &plan.bindings,
            &device_grants(),
            &graph_bindings(),
        )
        .expect("unchanged bindings stay valid at the registration point");

        let mut changed = graph_bindings();
        changed.cards[0].binding_generation = id("0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d");
        assert!(matches!(
            AuthorityRegistry::confirm_candidate_bindings(
                &candidate,
                &plan.bindings,
                &device_grants(),
                &changed
            ),
            Err(RegistrationError::Conflict(_))
        ));

        let mut withdrawn = graph_bindings();
        withdrawn.cards.clear();
        withdrawn.inputs.clear();
        assert!(matches!(
            AuthorityRegistry::confirm_candidate_bindings(
                &candidate,
                &plan.bindings,
                &device_grants(),
                &withdrawn
            ),
            Err(RegistrationError::NotAuthorized(_))
        ));

        let mut other_group = graph_bindings();
        other_group.group_generation = id("0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e");
        assert!(matches!(
            AuthorityRegistry::confirm_candidate_bindings(
                &candidate,
                &plan.bindings,
                &device_grants(),
                &other_group
            ),
            Err(RegistrationError::NotAuthorized(_))
        ));

        let mut changed_grant_facts = device_grants();
        changed_grant_facts.grants[0].inputs[0].capability = InputCapability::NonMicrophoneCapture;
        changed_grant_facts.grants[0].inputs[0].source = Nullable(None);
        assert!(matches!(
            AuthorityRegistry::confirm_candidate_bindings(
                &candidate,
                &plan.bindings,
                &changed_grant_facts,
                &graph_bindings()
            ),
            Err(RegistrationError::Conflict(_))
        ));
    }

    #[test]
    fn relation_change_from_empty_to_line_input_requires_a_new_software_generation() {
        let mut registry = registry();
        let audiod = id("abababababababababababababababab");
        let first = submit(&mut registry, audiod, &candidate(1)).expect("first");
        let unrelated = first
            .endpoints
            .iter()
            .find(|endpoint| {
                endpoint.graph_endpoint == graph_key("00000000000000000000000000000082")
            })
            .expect("software endpoint with no upstream");
        assert!(unrelated.upstream_microphones.is_empty());

        let mut changed_relation = candidate(2);
        changed_relation.software_endpoints[1].upstream_inputs =
            vec![crate::catalog::CandidateUpstreamInput {
                actual_input: id(INPUT_LINE1),
                source: Nullable(None),
            }];
        assert!(matches!(
            registry.plan_submission(
                audiod,
                &changed_relation,
                &device_grants(),
                &graph_bindings()
            ),
            Err(RegistrationError::Conflict(_))
        ));

        changed_relation.software_endpoints[1]
            .endpoint_ref
            .generation = id("f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7");
        let plan = registry
            .plan_submission(
                audiod,
                &changed_relation,
                &device_grants(),
                &graph_bindings(),
            )
            .expect("new generation for changed line upstream relation");
        let second = plan.snapshot.clone();
        registry.commit(plan);
        let renewed = second
            .endpoints
            .iter()
            .find(|endpoint| {
                endpoint.graph_endpoint == graph_key("00000000000000000000000000000082")
            })
            .expect("renewed software endpoint");
        assert!(renewed.upstream_microphones.is_empty());
        assert_ne!(
            renewed.endpoint_ref.generation,
            unrelated.endpoint_ref.generation
        );
    }

    #[test]
    fn invalidating_affected_bindings_keeps_unrelated_paths_and_retires_old_software_refs() {
        let mut registry = registry();
        let audiod = id("abababababababababababababababab");
        let first = submit(&mut registry, audiod, &candidate(1)).expect("first");
        let mut replaced = graph_bindings();
        replaced.cards[0].binding_generation = id("0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d");
        replaced.inputs[0].binding_generation = id("0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d");
        replaced.inputs[1].binding_generation = id("0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d");
        let invalidation = registry.invalidate_affected_bindings(&device_grants(), &replaced);
        let BindingInvalidation::Reduced(reduced) = invalidation else {
            panic!("expected reduced snapshot, got {invalidation:?}");
        };
        assert_eq!(reduced.revision, first.revision + 1);
        assert_eq!(reduced.cards.len(), 1);
        assert_eq!(reduced.cards[0].grant, id(GRANT2));
        assert!(reduced.endpoints.iter().all(|endpoint| {
            endpoint.graph_endpoint != graph_key("00000000000000000000000000000081")
                && endpoint.graph_card.as_ref()
                    != Some(&graph_key("00000000000000000000000000000061"))
        }));
        let surviving_software = reduced
            .endpoints
            .iter()
            .find(|endpoint| {
                endpoint.graph_endpoint == graph_key("00000000000000000000000000000082")
            })
            .expect("self-generated software endpoint survives unrelated card loss")
            .endpoint_ref
            .clone();
        let BindingInvalidation::Reduced(reduced_again) = registry.invalidate_affected_bindings(
            &device_grants(),
            &GraphBindingRecord {
                cards: Vec::new(),
                inputs: Vec::new(),
                ..replaced
            },
        ) else {
            panic!("a self-generated software endpoint must keep the reduced snapshot alive");
        };
        assert!(reduced_again.cards.is_empty());
        assert_eq!(reduced_again.endpoints.len(), 1);
        assert_eq!(
            reduced_again.endpoints[0].endpoint_ref, surviving_software,
            "an unrelated software source keeps its Ref when the last card loses proof"
        );
    }

    #[test]
    fn withdrawal_stops_using_the_snapshot_and_requires_a_new_registration() {
        let mut registry = registry();
        let audiod = id("abababababababababababababababab");
        let first = submit(&mut registry, audiod, &candidate(1)).expect("first");
        assert_eq!(registry.withdraw(), Some(first));
        assert!(registry.current().is_none());
        assert!(matches!(
            submit(&mut registry, audiod, &candidate(1)),
            Err(RegistrationError::Conflict(_))
        ));
        // The withdrawn software generations cannot be re-accepted after a
        // full withdrawal; a fresh generation is required.
        assert!(matches!(
            submit(&mut registry, audiod, &candidate(2)),
            Err(RegistrationError::Conflict(_))
        ));
        let mut renewed = candidate(2);
        renewed.software_endpoints[0].endpoint_ref.generation =
            id("a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1");
        renewed.software_endpoints[1].endpoint_ref.generation =
            id("a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2");
        let next = submit(&mut registry, audiod, &renewed).expect("re-register");
        assert_eq!(next.revision, 2);
        // Hardware identity survives a withdrawal so unchanged bindings keep
        // their Ref id while the generation is renewed.
        assert_eq!(
            next.cards[0].card_ref.id,
            id("01010101010101010101010101010101")
        );
        assert_ne!(
            next.cards[0].card_ref.generation,
            id("03030303030303030303030303030303")
        );
    }
}
