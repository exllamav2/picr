use std::time::Duration;

use libp2p::futures::StreamExt;
use libp2p::swarm::{DialError, SwarmEvent, dummy};
use libp2p::{Multiaddr, PeerId, Swarm, SwarmBuilder, identity};
use picr_core::{Action, EventKind, Finding, PinPolicy};
use picr_libp2p::{GuardStats, PicrHandle, RefusedError, quic_transport};

/// `GuardStats` is non-exhaustive, so tests set fields on a default value.
fn guard_stats(set: impl FnOnce(&mut GuardStats)) -> GuardStats {
    let mut stats = GuardStats::default();
    set(&mut stats);
    stats
}

type TestSwarm = Swarm<dummy::Behaviour>;

const TIMEOUT: Duration = Duration::from_secs(10);

fn quic_swarm(keypair: identity::Keypair, handle: PicrHandle) -> TestSwarm {
    SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_other_transport(move |keypair| {
            quic_transport(libp2p::quic::Config::new(keypair), handle)
        })
        .expect("quic transport")
        .with_behaviour(|_| dummy::Behaviour)
        .expect("dummy behaviour")
        .build()
}

/// The default handle: QUIC sessions are observed under rule 8.
fn default_handle_with_policy(policy: PinPolicy) -> PicrHandle {
    PicrHandle::new(policy).expect("valid policy")
}

/// The explicit opt-out, which disables rule 8 enforcement on QUIC.
fn opted_out_handle() -> PicrHandle {
    PicrHandle::new(PinPolicy::default())
        .expect("valid policy")
        .with_observe_unguarded_transports(false)
}

async fn listen_addr(swarm: &mut TestSwarm) -> Multiaddr {
    swarm
        .listen_on(
            "/ip4/127.0.0.1/udp/0/quic-v1"
                .parse()
                .expect("listen multiaddr"),
        )
        .expect("start quic listener");
    tokio::time::timeout(TIMEOUT, async {
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
                return address;
            }
        }
    })
    .await
    .expect("listener did not start")
}

async fn connect(listener: &mut TestSwarm, dialer: &mut TestSwarm) {
    let address = listen_addr(listener).await;
    dialer.dial(address).expect("dial listener");
    let mut listener_connected = false;
    let mut dialer_connected = false;

    tokio::time::timeout(TIMEOUT, async {
        while !(listener_connected && dialer_connected) {
            tokio::select! {
                event = listener.select_next_some() => {
                    if matches!(event, SwarmEvent::ConnectionEstablished { .. }) {
                        listener_connected = true;
                    }
                }
                event = dialer.select_next_some() => {
                    if matches!(event, SwarmEvent::ConnectionEstablished { .. }) {
                        dialer_connected = true;
                    }
                }
            }
        }
    })
    .await
    .expect("connection was not established");
}

async fn dial_error_before_registration(
    listener: &mut TestSwarm,
    dialer: &mut TestSwarm,
) -> DialError {
    let address = listen_addr(listener).await;
    dialer.dial(address).expect("dial listener");

    tokio::time::timeout(TIMEOUT, async {
        loop {
            tokio::select! {
                _event = listener.select_next_some() => {}
                event = dialer.select_next_some() => {
                    match event {
                        SwarmEvent::ConnectionEstablished { .. } => {
                            panic!("refused QUIC connection was registered on the dialer")
                        }
                        SwarmEvent::OutgoingConnectionError { error, .. } => {
                            break error;
                        }
                        _ => {}
                    }
                }
            }
        }
    })
    .await
    .expect("dial did not fail")
}

fn assert_refused(error: &DialError, peer: PeerId, reason: &str) {
    let refused = RefusedError::find(error).unwrap_or_else(|| panic!("no refusal: {error:?}"));
    assert_eq!((refused.peer, &*refused.protocol), (peer, "quic-v1"));
    assert_eq!(
        refused.to_string(),
        format!("picr pin store refused session with {peer} negotiated as quic-v1: {reason}")
    );
}

fn assert_suite_unknown(events: &[picr_core::AuditEvent<PeerId>], peer: &PeerId) {
    assert!(
        events.iter().any(|event| {
            event.peer == *peer
                && event.suite.is_none()
                && matches!(
                    event.kind,
                    EventKind::Finding {
                        finding: Finding::SuiteUnknown,
                        action: Action::Log
                    }
                )
        }),
        "expected a logged SuiteUnknown event for {peer}, got {events:?}"
    );
}

fn assert_transport_unobserved(events: &[picr_core::AuditEvent<PeerId>], peer: &PeerId) {
    assert!(
        events.iter().any(|event| {
            event.peer == *peer && matches!(event.kind, EventKind::TransportUnobserved)
        }),
        "expected a TransportUnobserved event for {peer}, got {events:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn default_static_pin_refuses_quic_before_registration() {
    let listener_key = identity::Keypair::generate_ed25519();
    let dialer_key = identity::Keypair::generate_ed25519();
    let listener_peer = listener_key.public().to_peer_id();
    let listener_handle = default_handle_with_policy(PinPolicy::default());
    let dialer_handle = default_handle_with_policy(PinPolicy::default());
    assert!(dialer_handle.observe_unguarded_transports());
    dialer_handle
        .set_static_pin(listener_peer, 3)
        .expect("valid static pin");

    let mut listener = quic_swarm(listener_key, listener_handle);
    let mut dialer = quic_swarm(dialer_key, dialer_handle.clone());
    let error = dial_error_before_registration(&mut listener, &mut dialer).await;

    assert_refused(
        &error,
        listener_peer,
        "level 0 is below the static pin 3 (the transport cannot report its key exchange) \
         [BelowStaticPin]",
    );
    let events = dialer_handle.drain_events();
    assert!(
        events.iter().any(|event| {
            event.peer == listener_peer
                && matches!(
                    event.kind,
                    EventKind::Finding {
                        finding: Finding::BelowStaticPin {
                            pinned: 3,
                            actual: 0
                        },
                        action: Action::Refuse
                    }
                )
        }),
        "expected a refused BelowStaticPin event, got {events:?}"
    );
    assert_suite_unknown(&events, &listener_peer);
    assert_eq!(
        dialer_handle.stats(),
        guard_stats(|stats| {
            stats.refused = 1;
            stats.below_static_pin = 1;
            stats.suite_unknown = 1;
            stats.transport_unobserved = 1;
        })
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn default_global_floor_refuses_quic_before_registration() {
    let listener_key = identity::Keypair::generate_ed25519();
    let dialer_key = identity::Keypair::generate_ed25519();
    let listener_peer = listener_key.public().to_peer_id();
    let listener_handle = default_handle_with_policy(PinPolicy::default());
    let policy = PinPolicy {
        global_min_pq_level: 1,
        ..PinPolicy::default()
    };
    let dialer_handle = default_handle_with_policy(policy);

    let mut listener = quic_swarm(listener_key, listener_handle);
    let mut dialer = quic_swarm(dialer_key, dialer_handle.clone());
    let error = dial_error_before_registration(&mut listener, &mut dialer).await;

    assert_refused(
        &error,
        listener_peer,
        "level 0 is below the global floor 1 (the transport cannot report its key exchange) \
         [BelowGlobalFloor]",
    );
    let events = dialer_handle.drain_events();
    assert!(
        events.iter().any(|event| {
            event.peer == listener_peer
                && matches!(
                    event.kind,
                    EventKind::Finding {
                        finding: Finding::BelowGlobalFloor {
                            floor: 1,
                            actual: 0
                        },
                        action: Action::Refuse
                    }
                )
        }),
        "expected a refused BelowGlobalFloor event, got {events:?}"
    );
    assert_suite_unknown(&events, &listener_peer);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn default_floor_zero_accepts_and_logs_unknown() {
    let listener_key = identity::Keypair::generate_ed25519();
    let dialer_key = identity::Keypair::generate_ed25519();
    let listener_peer = listener_key.public().to_peer_id();
    let dialer_peer = dialer_key.public().to_peer_id();
    let listener_handle = default_handle_with_policy(PinPolicy::default());
    let dialer_handle = default_handle_with_policy(PinPolicy::default());

    let mut listener = quic_swarm(listener_key, listener_handle.clone());
    let mut dialer = quic_swarm(dialer_key, dialer_handle.clone());
    connect(&mut listener, &mut dialer).await;

    assert!(listener_handle.pin(&dialer_peer).is_none());
    assert!(dialer_handle.pin(&listener_peer).is_none());
    let listener_events = listener_handle.drain_events();
    let dialer_events = dialer_handle.drain_events();
    assert_eq!(listener_events.len(), 2, "listener observed twice");
    assert_eq!(dialer_events.len(), 2, "dialer observed twice");
    assert_suite_unknown(&listener_events, &dialer_peer);
    assert_suite_unknown(&dialer_events, &listener_peer);
    assert_transport_unobserved(&listener_events, &dialer_peer);
    assert_transport_unobserved(&dialer_events, &listener_peer);
    let expected = guard_stats(|stats| {
        stats.accepted = 1;
        stats.suite_unknown = 1;
        stats.transport_unobserved = 1;
    });
    assert_eq!(listener_handle.stats(), expected);
    assert_eq!(dialer_handle.stats(), expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn opt_out_disables_rule_8_and_accepts_without_calling_the_pin_store() {
    let listener_key = identity::Keypair::generate_ed25519();
    let dialer_key = identity::Keypair::generate_ed25519();
    let listener_peer = listener_key.public().to_peer_id();
    let listener_handle = opted_out_handle();
    let dialer_handle = opted_out_handle();
    assert!(!dialer_handle.observe_unguarded_transports());
    // A static pin would refuse an observed session; the opt-out must not apply it.
    dialer_handle
        .set_static_pin(listener_peer, 3)
        .expect("valid static pin");

    let mut listener = quic_swarm(listener_key, listener_handle.clone());
    let mut dialer = quic_swarm(dialer_key, dialer_handle.clone());
    connect(&mut listener, &mut dialer).await;

    assert!(
        listener_handle.drain_events().is_empty(),
        "listener pin store was called while observation was opted out"
    );
    assert!(
        dialer_handle.drain_events().is_empty(),
        "dialer pin store was called while observation was opted out"
    );
    assert_eq!(listener_handle.stats(), GuardStats::default());
    assert_eq!(dialer_handle.stats(), GuardStats::default());
}
