use crate::catalog::CatalogSnapshot;
use crate::clock::MonotonicClock;
use crate::config::{DeploymentConfig, GateSpec};
use crate::gate::{aggregate_gate_observations, PhysicalGate};
use crate::ids::{OpaqueId, Reference};
use crate::protocol::{GateState, ParsedWatch, StatePacket};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedGates {
    pub observed_at_ns: u64,
    pub observed_finished_ns: u64,
    pub state: GateState,
}

pub fn observe_gates(
    gates: &[GateSpec],
    gate: &dyn PhysicalGate,
    clock: &dyn MonotonicClock,
) -> Option<ObservedGates> {
    let observed_at_ns = clock.now_ns()?;
    let observations: Vec<_> = gates.iter().map(|spec| gate.read(spec)).collect();
    let observed_finished_ns = clock.now_ns()?;
    Some(ObservedGates {
        observed_at_ns,
        observed_finished_ns,
        state: aggregate_gate_observations(&observations),
    })
}

/// A watch resolves only when the current v2 catalog proves this exact card,
/// hardware microphone endpoint, source and card graph key, and the protected
/// static wiring defines the physical gates for that source.
pub fn resolve_endpoint_gates(
    config: &DeploymentConfig,
    catalog: &CatalogSnapshot,
    watch: &ParsedWatch,
) -> Option<Vec<GateSpec>> {
    let entry = catalog.hardware_microphone_for(&watch.endpoint)?;
    if entry.card_ref.as_ref() != Some(&watch.card) {
        return None;
    }
    let source = entry.source.as_ref()?;
    if *source != watch.source {
        return None;
    }
    let card = catalog.card_for(&watch.card)?;
    if entry.graph_card.as_ref() != Some(&card.graph_card) {
        return None;
    }
    config
        .source_gates(watch.source)
        .map(|gates| gates.to_vec())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubscriptionLimits {
    pub max_age_ns: u64,
    pub refresh_ns: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    ObservedBeforeWatch,
    InvalidObservation,
    EvidenceExpired,
    ClockRegression,
    SequenceExhausted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubscriptionStep {
    Idle,
    Publish(StatePacket),
    Close(CloseReason),
}

pub struct Subscription {
    card: Reference,
    endpoint: Reference,
    source: OpaqueId,
    max_age_ns: u64,
    refresh_ns: u64,
    publisher_generation: OpaqueId,
    sequence: u64,
    last_observed_ns: u64,
    last_state: GateState,
}

impl Subscription {
    pub fn begin(
        watch: ParsedWatch,
        limits: SubscriptionLimits,
        publisher_generation: OpaqueId,
        watch_received_at_ns: u64,
        observation: ObservedGates,
    ) -> Result<(Self, StatePacket), CloseReason> {
        validate_observation(
            Some(watch_received_at_ns),
            None,
            limits.max_age_ns,
            &observation,
        )?;
        let packet = StatePacket {
            card: watch.card.clone(),
            endpoint: watch.endpoint.clone(),
            source: watch.source,
            publisher_generation,
            sequence: 1,
            observed_at_ns: observation.observed_at_ns,
            state: observation.state,
        };
        let subscription = Self {
            card: watch.card,
            endpoint: watch.endpoint,
            source: watch.source,
            max_age_ns: limits.max_age_ns,
            refresh_ns: limits.refresh_ns,
            publisher_generation,
            sequence: 1,
            last_observed_ns: observation.observed_at_ns,
            last_state: observation.state,
        };
        Ok((subscription, packet))
    }

    pub fn advance(&mut self, now_ns: u64, observation: ObservedGates) -> SubscriptionStep {
        if now_ns < self.last_observed_ns {
            return SubscriptionStep::Close(CloseReason::ClockRegression);
        }
        if now_ns - self.last_observed_ns >= self.max_age_ns {
            return SubscriptionStep::Close(CloseReason::EvidenceExpired);
        }
        if observation.observed_finished_ns > now_ns {
            return SubscriptionStep::Close(CloseReason::InvalidObservation);
        }
        if let Err(reason) = validate_observation(
            None,
            Some(self.last_observed_ns),
            self.max_age_ns,
            &observation,
        ) {
            return SubscriptionStep::Close(reason);
        }
        let elapsed_since_last = now_ns - self.last_observed_ns;
        let should_publish =
            observation.state != self.last_state || elapsed_since_last >= self.refresh_ns;
        if !should_publish {
            return SubscriptionStep::Idle;
        }
        let Some(next_sequence) = self.sequence.checked_add(1) else {
            return SubscriptionStep::Close(CloseReason::SequenceExhausted);
        };
        self.sequence = next_sequence;
        self.last_observed_ns = observation.observed_at_ns;
        self.last_state = observation.state;
        SubscriptionStep::Publish(StatePacket {
            card: self.card.clone(),
            endpoint: self.endpoint.clone(),
            source: self.source,
            publisher_generation: self.publisher_generation,
            sequence: next_sequence,
            observed_at_ns: observation.observed_at_ns,
            state: observation.state,
        })
    }

    pub fn current_state(&self) -> GateState {
        self.last_state
    }
}

fn validate_observation(
    watch_received_at_ns: Option<u64>,
    previous_observed_ns: Option<u64>,
    max_age_ns: u64,
    observation: &ObservedGates,
) -> Result<(), CloseReason> {
    if observation.observed_finished_ns < observation.observed_at_ns {
        return Err(CloseReason::InvalidObservation);
    }
    if observation.observed_finished_ns - observation.observed_at_ns >= max_age_ns {
        return Err(CloseReason::EvidenceExpired);
    }
    if let Some(floor) = watch_received_at_ns {
        if observation.observed_at_ns < floor {
            return Err(CloseReason::ObservedBeforeWatch);
        }
    }
    if let Some(previous) = previous_observed_ns {
        if observation.observed_at_ns < previous {
            return Err(CloseReason::ClockRegression);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{CardEntry, EndpointEntry, EndpointKind, GraphKey};
    use crate::config::{sample_config_json, SourceGates};
    use crate::strict_json::Nullable;

    const CARD_ID: &str = "0102030405060708090a0b0c0d0e0f10";
    const CARD_GENERATION: &str = "2122232425262728292a2b2c2d2e2f30";
    const ENDPOINT_ID: &str = "1112131415161718191a1b1c1d1e1f20";
    const ENDPOINT_GENERATION: &str = "3132333435363738393a3b3c3d3e3f40";
    const SOURCE: &str = "00112233445566778899aabbccddeeff";

    fn id(text: &str) -> OpaqueId {
        OpaqueId::parse(text).expect("identifier")
    }

    fn watch() -> ParsedWatch {
        ParsedWatch {
            card: Reference::audio_card(id(CARD_ID), id(CARD_GENERATION)),
            endpoint: Reference::capture_endpoint(id(ENDPOINT_ID), id(ENDPOINT_GENERATION)),
            source: id(SOURCE),
        }
    }

    fn limits() -> SubscriptionLimits {
        SubscriptionLimits {
            max_age_ns: 1_000,
            refresh_ns: 400,
        }
    }

    fn generation() -> OpaqueId {
        id("ffeeddccbbaa99887766554433221100")
    }

    fn observation(at: u64, state: GateState) -> ObservedGates {
        ObservedGates {
            observed_at_ns: at,
            observed_finished_ns: at + 1,
            state,
        }
    }

    fn catalog() -> CatalogSnapshot {
        CatalogSnapshot {
            group_generation: id("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            graph_revision: 1,
            revision: 1,
            cards: vec![CardEntry {
                card_ref: Reference::audio_card(id(CARD_ID), id(CARD_GENERATION)),
                graph_card: GraphKey {
                    group_generation: id("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                    instance: id("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
                },
                grant: id("ffeeddccbbaa99887766554433221100"),
            }],
            endpoints: vec![EndpointEntry {
                endpoint_ref: Reference::capture_endpoint(id(ENDPOINT_ID), id(ENDPOINT_GENERATION)),
                graph_endpoint: GraphKey {
                    group_generation: id("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                    instance: id("cccccccccccccccccccccccccccccccc"),
                },
                kind: EndpointKind::HardwareMicrophone,
                card_ref: Nullable(Some(Reference::audio_card(
                    id(CARD_ID),
                    id(CARD_GENERATION),
                ))),
                graph_card: Nullable(Some(GraphKey {
                    group_generation: id("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                    instance: id("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
                })),
                source: Nullable(Some(id(SOURCE))),
                upstream_microphones: Vec::new(),
            }],
        }
    }

    #[test]
    fn resolving_requires_current_catalog_microphone_and_exact_target() {
        let mut config =
            DeploymentConfig::from_json(sample_config_json().as_bytes()).expect("config");
        config.sources = vec![SourceGates {
            source: id(SOURCE),
            gates: vec![GateSpec::None],
        }];
        let catalog = catalog();
        assert_eq!(
            resolve_endpoint_gates(&config, &catalog, &watch()),
            Some(vec![GateSpec::None])
        );

        let mut wrong_generation = watch();
        wrong_generation.endpoint.generation = id("3132333435363738393a3b3c3d3e3f41");
        assert!(resolve_endpoint_gates(&config, &catalog, &wrong_generation).is_none());

        let mut wrong_source = watch();
        wrong_source.source = id("11112233445566778899aabbccddeeff");
        assert!(resolve_endpoint_gates(&config, &catalog, &wrong_source).is_none());

        let mut unknown_card = watch();
        unknown_card.card =
            Reference::audio_card(id("5152535455565758595a5b5c5d5e5f60"), id(CARD_GENERATION));
        assert!(resolve_endpoint_gates(&config, &catalog, &unknown_card).is_none());

        let empty_catalog = CatalogSnapshot {
            group_generation: id("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            graph_revision: 1,
            revision: 1,
            cards: Vec::new(),
            endpoints: Vec::new(),
        };
        assert!(resolve_endpoint_gates(&config, &empty_catalog, &watch()).is_none());

        let mut software = catalog.clone();
        software.endpoints[0].kind = EndpointKind::Software;
        software.endpoints[0].card_ref = Nullable(None);
        software.endpoints[0].graph_card = Nullable(None);
        software.endpoints[0].source = Nullable(None);
        assert!(resolve_endpoint_gates(&config, &software, &watch()).is_none());
    }

    #[test]
    fn first_publication_uses_sequence_one_and_observed_time() {
        let (subscription, packet) = Subscription::begin(
            watch(),
            limits(),
            generation(),
            100,
            observation(150, GateState::Open),
        )
        .expect("begin");
        assert_eq!(subscription.current_state(), GateState::Open);
        assert_eq!(packet.sequence, 1);
        assert_eq!(packet.observed_at_ns, 150);
        assert_eq!(packet.state, GateState::Open);
        assert_eq!(packet.publisher_generation, generation());
    }

    #[test]
    fn observation_before_watch_is_rejected() {
        let result = Subscription::begin(
            watch(),
            limits(),
            generation(),
            200,
            observation(150, GateState::Open),
        );
        assert!(matches!(result, Err(CloseReason::ObservedBeforeWatch)));
    }

    #[test]
    fn unchanged_state_is_suppressed_until_refresh_deadline() {
        let (mut subscription, _) = Subscription::begin(
            watch(),
            limits(),
            generation(),
            100,
            observation(150, GateState::Open),
        )
        .expect("begin");
        assert_eq!(
            subscription.advance(300, observation(290, GateState::Open)),
            SubscriptionStep::Idle
        );
        let step = subscription.advance(550, observation(540, GateState::Open));
        match step {
            SubscriptionStep::Publish(packet) => {
                assert_eq!(packet.sequence, 2);
                assert_eq!(packet.observed_at_ns, 540);
            }
            other => panic!("expected refresh publication, got {other:?}"),
        }
    }

    #[test]
    fn state_change_is_published_before_refresh_deadline() {
        let (mut subscription, _) = Subscription::begin(
            watch(),
            limits(),
            generation(),
            100,
            observation(150, GateState::Open),
        )
        .expect("begin");
        let step = subscription.advance(200, observation(190, GateState::Blocked));
        match step {
            SubscriptionStep::Publish(packet) => {
                assert_eq!(packet.sequence, 2);
                assert_eq!(packet.state, GateState::Blocked);
            }
            other => panic!("expected change publication, got {other:?}"),
        }
    }

    #[test]
    fn unknown_is_published_immediately_and_recovery_needs_fresh_readback() {
        let (mut subscription, _) = Subscription::begin(
            watch(),
            limits(),
            generation(),
            100,
            observation(150, GateState::Open),
        )
        .expect("begin");
        match subscription.advance(200, observation(190, GateState::Unknown)) {
            SubscriptionStep::Publish(packet) => assert_eq!(packet.state, GateState::Unknown),
            other => panic!("expected unknown publication, got {other:?}"),
        }
        match subscription.advance(250, observation(240, GateState::Open)) {
            SubscriptionStep::Publish(packet) => {
                assert_eq!(packet.sequence, 3);
                assert_eq!(packet.observed_at_ns, 240);
            }
            other => panic!("expected recovered publication, got {other:?}"),
        }
    }

    #[test]
    fn expired_evidence_closes_instead_of_reusing_an_old_value() {
        let (mut subscription, _) = Subscription::begin(
            watch(),
            limits(),
            generation(),
            100,
            observation(150, GateState::Open),
        )
        .expect("begin");
        assert_eq!(
            subscription.advance(1_150, observation(1_140, GateState::Open)),
            SubscriptionStep::Close(CloseReason::EvidenceExpired)
        );
    }

    #[test]
    fn clock_regression_closes_the_connection() {
        let (mut subscription, _) = Subscription::begin(
            watch(),
            limits(),
            generation(),
            100,
            observation(150, GateState::Open),
        )
        .expect("begin");
        assert_eq!(
            subscription.advance(200, observation(140, GateState::Open)),
            SubscriptionStep::Close(CloseReason::ClockRegression)
        );
    }

    #[test]
    fn observation_slower_than_max_age_is_not_published() {
        let result = Subscription::begin(
            watch(),
            limits(),
            generation(),
            100,
            ObservedGates {
                observed_at_ns: 150,
                observed_finished_ns: 1_150,
                state: GateState::Open,
            },
        );
        assert!(matches!(result, Err(CloseReason::EvidenceExpired)));
    }
}
