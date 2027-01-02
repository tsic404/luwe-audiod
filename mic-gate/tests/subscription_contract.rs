mod common;

use std::sync::atomic::{AtomicU64, Ordering};

use common::*;
use luwe_audio_mic_gate::clock::MonotonicClock;
use luwe_audio_mic_gate::config::{DeploymentConfig, GateSpec, SourceGates};
use luwe_audio_mic_gate::gate::{GateObservation, PhysicalGate};
use luwe_audio_mic_gate::ids::Reference;
use luwe_audio_mic_gate::protocol::{GateState, ParsedWatch};
use luwe_audio_mic_gate::subscription::{
    observe_gates, resolve_endpoint_gates, CloseReason, Subscription, SubscriptionLimits,
    SubscriptionStep,
};

struct StepClock {
    now: AtomicU64,
    step_ns: u64,
}

impl StepClock {
    fn new(start: u64, step_ns: u64) -> Self {
        Self {
            now: AtomicU64::new(start),
            step_ns,
        }
    }

    fn read_time(&self) -> u64 {
        self.now.fetch_add(self.step_ns, Ordering::SeqCst)
    }
}

impl MonotonicClock for StepClock {
    fn now_ns(&self) -> Option<u64> {
        Some(self.read_time())
    }
}

struct CountingGate {
    observation: std::sync::Mutex<GateObservation>,
    reads: AtomicU64,
}

impl CountingGate {
    fn new(observation: GateObservation) -> Self {
        Self {
            observation: std::sync::Mutex::new(observation),
            reads: AtomicU64::new(0),
        }
    }

    fn set(&self, observation: GateObservation) {
        *self.observation.lock().expect("gate lock") = observation;
    }

    fn reads(&self) -> u64 {
        self.reads.load(Ordering::SeqCst)
    }
}

impl PhysicalGate for CountingGate {
    fn read(&self, _spec: &GateSpec) -> GateObservation {
        self.reads.fetch_add(1, Ordering::SeqCst);
        *self.observation.lock().expect("gate lock")
    }
}

fn config_with(sources: Vec<SourceGates>) -> DeploymentConfig {
    let mut config = standard_config_for_tests(sources);
    config.publisher.uid = 1001;
    config.consumer.uid = 1002;
    config
}

fn standard_config_for_tests(sources: Vec<SourceGates>) -> DeploymentConfig {
    let mut config = DeploymentConfig {
        socket: luwe_audio_mic_gate::config::SocketConfig {
            path: "/run/luwe/audio-mic-gate/control.sock".into(),
            group: "luwe-audiod".into(),
        },
        authority: luwe_audio_mic_gate::config::AuthorityConfig {
            unit: "luwe-audio-mic-gate.service".into(),
        },
        publisher: luwe_audio_mic_gate::config::PublisherIdentity { uid: 1001 },
        consumer: luwe_audio_mic_gate::config::ConsumerIdentity {
            unit: "luwe-audiod.service".into(),
            uid: 1002,
        },
        catalog: luwe_audio_mic_gate::config::CatalogConfig {
            socket: luwe_audio_mic_gate::config::SocketConfig {
                path: "/run/luwe/audio-grant/catalog.sock".into(),
                group: "luwe-audiod".into(),
            },
            authority: luwe_audio_mic_gate::config::CatalogAuthorityIdentity {
                unit: "luwe-audio-grant-authority.service".into(),
                uid: 1003,
            },
        },
        max_age_ns: 1_000,
        refresh_ns: 400,
        grants_path: "/var/lib/luwe-audio-grant/catalog.json".into(),
        sources,
    };
    config.publisher.uid = 1001;
    config.consumer.uid = 1002;
    config
}

#[test]
fn observe_gates_samples_before_and_after_a_fresh_read() {
    let gate = CountingGate::new(GateObservation::Open);
    let clock = StepClock::new(1_000, 25);
    let observation = observe_gates(&[sysfs_gate("a")], &gate, &clock).expect("observation");
    assert_eq!(observation.observed_at_ns, 1_000);
    assert_eq!(observation.observed_finished_ns, 1_025);
    assert_eq!(observation.state, GateState::Open);
    assert_eq!(gate.reads(), 1);
}

#[test]
fn slow_readback_past_max_age_is_rejected_before_publishing() {
    let catalog = standard_catalog();
    let watch = hardware_microphone_watch(&catalog, SOURCE_HEX);
    let gate = CountingGate::new(GateObservation::Open);
    let clock = StepClock::new(500, 1_200);
    let observation = observe_gates(&[sysfs_gate("a")], &gate, &clock).expect("observation");
    let result = Subscription::begin(
        watch,
        SubscriptionLimits {
            max_age_ns: 1_000,
            refresh_ns: 400,
        },
        id(PUBLISHER_GENERATION_HEX),
        500,
        observation,
    );
    assert!(matches!(result, Err(CloseReason::EvidenceExpired)));
}

#[test]
fn refresh_uses_a_new_readback_timestamp_instead_of_a_cached_time() {
    let catalog = standard_catalog();
    let watch = hardware_microphone_watch(&catalog, SOURCE_HEX);
    let gate = CountingGate::new(GateObservation::Open);
    let clock = StepClock::new(1_000, 10);
    let initial = observe_gates(&[sysfs_gate("a")], &gate, &clock).expect("observation");
    let (mut subscription, first) = Subscription::begin(
        watch,
        SubscriptionLimits {
            max_age_ns: 1_000,
            refresh_ns: 400,
        },
        id(PUBLISHER_GENERATION_HEX),
        1_000,
        initial,
    )
    .expect("begin");
    assert_eq!(first.sequence, 1);
    assert_eq!(first.observed_at_ns, 1_000);

    let early = observe_gates(&[sysfs_gate("a")], &gate, &clock).expect("observation");
    assert_eq!(
        subscription.advance(early.observed_finished_ns, early),
        SubscriptionStep::Idle
    );
    let refreshed = loop {
        let observation = observe_gates(&[sysfs_gate("a")], &gate, &clock).expect("observation");
        let now = observation.observed_finished_ns;
        match subscription.advance(now, observation) {
            SubscriptionStep::Idle => continue,
            SubscriptionStep::Publish(packet) => break packet,
            SubscriptionStep::Close(reason) => panic!("unexpected close: {reason:?}"),
        }
    };
    assert_eq!(refreshed.sequence, 2);
    assert_eq!(refreshed.state, GateState::Open);
    assert!(refreshed.observed_at_ns > first.observed_at_ns);
    assert!(gate.reads() >= 3);
}

#[test]
fn unreadable_gate_publishes_unknown_immediately_and_recovers_only_with_new_proof() {
    let catalog = standard_catalog();
    let watch = hardware_microphone_watch(&catalog, SOURCE_HEX);
    let gate = CountingGate::new(GateObservation::Open);
    let clock = StepClock::new(10_000, 5);
    let initial = observe_gates(&[sysfs_gate("a")], &gate, &clock).expect("observation");
    let (mut subscription, first) = Subscription::begin(
        watch,
        SubscriptionLimits {
            max_age_ns: 1_000,
            refresh_ns: 400,
        },
        id(PUBLISHER_GENERATION_HEX),
        10_000,
        initial,
    )
    .expect("begin");
    assert_eq!(first.state, GateState::Open);

    gate.set(GateObservation::Unreadable);
    let lost = observe_gates(&[sysfs_gate("a")], &gate, &clock).expect("observation");
    let now = lost.observed_finished_ns;
    let packet = match subscription.advance(now, lost) {
        SubscriptionStep::Publish(packet) => packet,
        other => panic!("expected immediate unknown publication, got {other:?}"),
    };
    assert_eq!(packet.state, GateState::Unknown);
    assert_eq!(packet.sequence, 2);

    gate.set(GateObservation::Open);
    let recovered = observe_gates(&[sysfs_gate("a")], &gate, &clock).expect("observation");
    let now = recovered.observed_finished_ns;
    let packet = match subscription.advance(now, recovered) {
        SubscriptionStep::Publish(packet) => packet,
        other => panic!("expected recovery publication, got {other:?}"),
    };
    assert_eq!(packet.state, GateState::Open);
    assert_eq!(packet.sequence, 3);
    assert!(packet.observed_at_ns > first.observed_at_ns);
}

#[test]
fn resolution_uses_current_catalog_and_static_source_wiring_only() {
    let sources = vec![
        source_gates(SOURCE_HEX, vec![sysfs_gate("a"), sysfs_gate("b")]),
        source_gates(OTHER_SOURCE_HEX, vec![sysfs_gate("c")]),
    ];
    let config = config_with(sources);
    config.validate().expect("config");
    let catalog = standard_catalog();
    let watch = hardware_microphone_watch(&catalog, SOURCE_HEX);
    let gates = resolve_endpoint_gates(&config, &catalog, &watch).expect("resolved");
    assert_eq!(gates.len(), 2);
    assert!(gates.contains(&sysfs_gate("a")));
    assert!(gates.contains(&sysfs_gate("b")));
    assert!(!gates.contains(&sysfs_gate("c")));

    let mut wrong_source = watch.clone();
    wrong_source.source = id(OTHER_SOURCE_HEX);
    assert!(resolve_endpoint_gates(&config, &catalog, &wrong_source).is_none());

    let mut wrong_generation = watch.clone();
    wrong_generation.endpoint.generation =
        luwe_audio_mic_gate::ids::OpaqueId::from_bytes([0x7a; 16]);
    assert!(resolve_endpoint_gates(&config, &catalog, &wrong_generation).is_none());

    let empty_catalog = luwe_audio_mic_gate::catalog::CatalogSnapshot {
        group_generation: id(GROUP_HEX),
        graph_revision: 1,
        revision: 1,
        cards: Vec::new(),
        endpoints: Vec::new(),
    };
    assert!(resolve_endpoint_gates(&config, &empty_catalog, &watch).is_none());

    let unwired_config = config_with(vec![]);
    assert!(resolve_endpoint_gates(&unwired_config, &catalog, &watch).is_none());

    let line_endpoint = catalog
        .endpoints
        .iter()
        .find(|endpoint| {
            endpoint.kind == luwe_audio_mic_gate::catalog::EndpointKind::HardwareNonMicrophone
        })
        .expect("line endpoint");
    let line_watch = ParsedWatch {
        card: line_endpoint.card_ref.as_ref().expect("card").clone(),
        endpoint: line_endpoint.endpoint_ref.clone(),
        source: id(SOURCE_HEX),
    };
    assert!(resolve_endpoint_gates(&config, &catalog, &line_watch).is_none());

    let software_endpoint = catalog
        .endpoints
        .iter()
        .find(|endpoint| endpoint.kind == luwe_audio_mic_gate::catalog::EndpointKind::Software)
        .expect("software endpoint");
    let software_watch = ParsedWatch {
        card: Reference::audio_card(id(CARD_GRAPH_INSTANCE), id(CARD_GRAPH_INSTANCE)),
        endpoint: software_endpoint.endpoint_ref.clone(),
        source: id(SOURCE_HEX),
    };
    assert!(resolve_endpoint_gates(&config, &catalog, &software_watch).is_none());
}

#[test]
fn unwired_gate_state_is_unknown_for_a_matched_endpoint() {
    let config = config_with(vec![source_gates(SOURCE_HEX, vec![GateSpec::None])]);
    let catalog = standard_catalog();
    let watch = hardware_microphone_watch(&catalog, SOURCE_HEX);
    let gates = resolve_endpoint_gates(&config, &catalog, &watch).expect("resolved");
    let gate = CountingGate::new(GateObservation::Unreadable);
    let clock = StepClock::new(1_000, 1);
    let observation = observe_gates(&gates, &gate, &clock).expect("observation");
    assert_eq!(observation.state, GateState::Unknown);
}
