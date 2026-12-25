use std::error::Error;
use std::time::Duration;

use libp2p::futures::StreamExt;
use libp2p::swarm::{DialError, SwarmEvent, dummy};
use libp2p::{Multiaddr, PeerId, Swarm, SwarmBuilder, identity, tcp, yamux};
use picr_core::{Action, EventKind, Finding, PinPolicy, group};
use picr_libp2p::{
    Guard, GuardStats, ProtocolSuite, RefusedError, default_protocol_suite, noise_config,
    tls_config,
};

/// `GuardStats` is non-exhaustive, so tests set fields on a default value.
fn guard_stats(set: impl FnOnce(&mut GuardStats)) -> GuardStats {
    let mut stats = GuardStats::default();
    set(&mut stats);
    stats
}

type TestSwarm = Swarm<dummy::Behaviour>;

const TIMEOUT: Duration = Duration::from_secs(10);

fn noise_swarm(keypair: identity::Keypair, guard: Guard) -> TestSwarm {
    SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            move |keypair: &identity::Keypair| noise_config(keypair, guard.clone()),
            yamux::Config::default,
        )
        .expect("noise security config")
        .with_behaviour(|_| dummy::Behaviour)
        .expect("dummy behaviour")
        .build()
}

fn tls_swarm(keypair: identity::Keypair, guard: Guard) -> TestSwarm {
    SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            move |keypair: &identity::Keypair| tls_config(keypair, guard.clone()),
            yamux::Config::default,
        )
        .expect("tls security config")
        .with_behaviour(|_| dummy::Behaviour)
        .expect("dummy behaviour")
        .build()
}

fn combined_swarm(keypair: identity::Keypair, guard: Guard) -> TestSwarm {
    let tls_guard = guard.clone();
    let noise_guard = guard;
    SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            (
                move |keypair: &identity::Keypair| tls_config(keypair, tls_guard.clone()),
                move |keypair: &identity::Keypair| noise_config(keypair, noise_guard.clone()),
            ),
            yamux::Config::default,
        )
        .expect("combined security config")
        .with_behaviour(|_| dummy::Behaviour)
        .expect("dummy behaviour")
        .build()
}

/// Like `combined_swarm`, with the one call that wraps both protocols.
fn protected_swarm(keypair: identity::Keypair, guard: &Guard) -> TestSwarm {
    SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            guard.tls_and_noise(),
            yamux::Config::default,
        )
        .expect("security config")
        .with_behaviour(|_| dummy::Behaviour)
        .expect("dummy behaviour")
        .build()
}

fn strict_guard() -> Guard {
    let policy = PinPolicy {
        on_weakened: Action::Refuse,
        ..PinPolicy::default()
    };
    Guard::new(policy).expect("valid policy")
}

fn lenient_guard() -> Guard {
    Guard::new(PinPolicy::default()).expect("valid policy")
}

fn simulated_hybrid_noise(protocol_id: &str) -> ProtocolSuite {
    if protocol_id == "/noise" {
        ProtocolSuite::Fixed(group::X25519_MLKEM768)
    } else {
        default_protocol_suite(protocol_id)
    }
}

async fn listen_addr(swarm: &mut TestSwarm) -> Multiaddr {
    swarm
        .listen_on("/ip4/127.0.0.1/tcp/0".parse().expect("listen multiaddr"))
        .expect("start tcp listener");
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

async fn outgoing_error_while_driving(
    listener: &mut TestSwarm,
    dialer: &mut TestSwarm,
) -> DialError {
    tokio::time::timeout(TIMEOUT, async {
        loop {
            tokio::select! {
                _event = listener.select_next_some() => {}
                event = dialer.select_next_some() => {
                    match event {
                        SwarmEvent::OutgoingConnectionError { error, .. } => return error,
                        SwarmEvent::ConnectionEstablished { .. } => panic!("dialer registered a downgraded connection"),
                        _ => {}
                    }
                }
            }
        }
    })
    .await
    .expect("dial did not fail")
}

fn assert_refused(error: &(dyn Error + 'static), peer: PeerId) {
    let refused = RefusedError::find(error).unwrap_or_else(|| panic!("no refusal: {error:?}"));
    assert_eq!((refused.peer, &*refused.protocol), (peer, "/noise"));
    assert_eq!(
        refused.to_string(),
        format!(
            "picr pin store refused session with {peer} negotiated as /noise: \
             level 0 is below the learned pin 3 [SuiteWeakened]"
        )
    );
}

fn assert_weakened_refusal(guard: &Guard, peer: &PeerId) {
    let events = guard.drain_events();
    assert!(
        events.iter().any(|event| {
            event.peer == *peer
                && matches!(
                    event.kind,
                    EventKind::Finding {
                        finding: Finding::SuiteWeakened {
                            pinned: 3,
                            actual: 0
                        },
                        action: Action::Refuse
                    }
                )
        }),
        "expected a refused SuiteWeakened finding, got {events:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_plain_noise_connects_but_cannot_pin() {
    let listener_key = identity::Keypair::generate_ed25519();
    let dialer_key = identity::Keypair::generate_ed25519();
    let listener_peer = listener_key.public().to_peer_id();
    let dialer_peer = dialer_key.public().to_peer_id();
    let listener_guard = lenient_guard();
    let dialer_guard = lenient_guard();

    let mut listener = noise_swarm(listener_key, listener_guard.clone());
    let mut dialer = noise_swarm(dialer_key, dialer_guard.clone());
    connect(&mut listener, &mut dialer).await;

    assert!(listener_guard.pin(&dialer_peer).is_none());
    assert!(dialer_guard.pin(&listener_peer).is_none());
    assert_eq!(
        listener_guard.before_dial(&dialer_peer).required_pq_level,
        0
    );
    assert_eq!(
        listener_guard.stats(),
        guard_stats(|stats| {
            stats.accepted = 1;
        })
    );
    assert_eq!(
        dialer_guard.stats(),
        guard_stats(|stats| {
            stats.accepted = 1;
        })
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn noise_pin_lifecycle_with_simulated_suite_mapping() {
    // This test is deliberately a simulation. libp2p-noise 0.47.0 only
    // speaks classical /noise. The first mapping reports it as hybrid so
    // the pin-store lifecycle can be exercised through two real swarms.
    // The second mapping reports the same wire protocol as classical.
    // No hybrid Noise cryptography runs in either direction.
    let listener_key = identity::Keypair::generate_ed25519();
    let dialer_key = identity::Keypair::generate_ed25519();
    let listener_peer = listener_key.public().to_peer_id();
    let dialer_peer = dialer_key.public().to_peer_id();

    let listener_guard = lenient_guard().with_protocol_mapper(simulated_hybrid_noise);
    let dialer_guard_high = strict_guard().with_protocol_mapper(simulated_hybrid_noise);

    let mut listener = noise_swarm(listener_key.clone(), listener_guard.clone());
    let mut dialer = noise_swarm(dialer_key.clone(), dialer_guard_high.clone());
    connect(&mut listener, &mut dialer).await;

    let listener_pin = listener_guard
        .pin(&dialer_peer)
        .expect("listener learned pin");
    let dialer_pin = dialer_guard_high
        .pin(&listener_peer)
        .expect("dialer learned pin");
    assert_eq!(listener_pin.level, 3);
    assert_eq!(dialer_pin.level, 3);
    assert!(!dialer_pin.binding);
    assert_eq!(
        dialer_guard_high
            .before_dial(&listener_peer)
            .required_pq_level,
        3
    );
    assert!(
        !dialer_guard_high
            .before_dial(&listener_peer)
            .binding_expected
    );

    drop(listener);
    drop(dialer);

    // The shared store is retained, while this clone of the guard reports
    // plain /noise truthfully as X25519. This is the simulated lower suite.
    let dialer_guard_low = dialer_guard_high
        .clone()
        .with_protocol_mapper(default_protocol_suite);
    let mut listener = noise_swarm(listener_key, listener_guard);
    let mut dialer = noise_swarm(dialer_key, dialer_guard_low.clone());

    let address = listen_addr(&mut listener).await;
    dialer.dial(address).expect("dial listener");
    let error = outgoing_error_while_driving(&mut listener, &mut dialer).await;

    assert_refused(&error, listener_peer);
    assert_eq!(
        dialer_guard_low
            .pin(&listener_peer)
            .expect("refusal does not erase the pin")
            .level,
        3
    );
    assert_weakened_refusal(&dialer_guard_low, &listener_peer);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn combined_tls_noise_security_uses_wrapped_arms() {
    let listener_key = identity::Keypair::generate_ed25519();
    let dialer_key = identity::Keypair::generate_ed25519();
    let listener_peer = listener_key.public().to_peer_id();
    let dialer_peer = dialer_key.public().to_peer_id();
    let listener_guard = lenient_guard();
    let dialer_guard = lenient_guard();

    let mut listener = combined_swarm(listener_key, listener_guard.clone());
    let mut dialer = combined_swarm(dialer_key, dialer_guard.clone());
    connect(&mut listener, &mut dialer).await;

    // TLS is first in the security tuple, so these two hosts negotiate
    // /tls/1.0.0. The per-arm wrappers still share one pin store, and the
    // real TLS group is evidence on both sides.
    assert_eq!(
        listener_guard
            .pin(&dialer_peer)
            .expect("TLS evidence on listener")
            .level,
        3
    );
    assert_eq!(
        dialer_guard
            .pin(&listener_peer)
            .expect("TLS evidence on dialer")
            .level,
        3
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_tls_hybrid_pin_makes_later_plain_noise_refuse() {
    // Unlike the Noise simulation above, the first session is real evidence:
    // libp2p-tls uses rustls with X25519MLKEM768 preference. The second
    // session is real classical /noise. This is the cross-transport pin
    // behavior that keying by PeerId is meant to provide.
    let listener_key = identity::Keypair::generate_ed25519();
    let dialer_key = identity::Keypair::generate_ed25519();
    let listener_peer = listener_key.public().to_peer_id();
    let dialer_peer = dialer_key.public().to_peer_id();

    let listener_guard = lenient_guard();
    let dialer_guard = strict_guard();

    let mut listener = tls_swarm(listener_key.clone(), listener_guard.clone());
    let mut dialer = tls_swarm(dialer_key.clone(), dialer_guard.clone());
    connect(&mut listener, &mut dialer).await;

    let listener_pin = listener_guard
        .pin(&dialer_peer)
        .expect("TLS group should pin the listener store");
    let dialer_pin = dialer_guard
        .pin(&listener_peer)
        .expect("TLS group should pin the dialer store");
    assert_eq!(listener_pin.level, 3);
    assert_eq!(dialer_pin.level, 3);
    assert!(!dialer_pin.binding);

    drop(listener);
    drop(dialer);

    let mut listener = noise_swarm(listener_key, listener_guard);
    let mut dialer = noise_swarm(dialer_key, dialer_guard.clone());
    let address = listen_addr(&mut listener).await;
    dialer.dial(address).expect("dial listener");
    let error = outgoing_error_while_driving(&mut listener, &mut dialer).await;

    assert_refused(&error, listener_peer);
    assert_eq!(
        dialer_guard
            .pin(&listener_peer)
            .expect("refusal does not erase the pin")
            .level,
        3
    );
    assert_weakened_refusal(&dialer_guard, &listener_peer);
    assert_eq!(
        dialer_guard.stats(),
        guard_stats(|stats| {
            stats.accepted = 1;
            stats.refused = 1;
            stats.suite_weakened = 1;
        })
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listener_refuses_noise_before_registering_a_tls_pinned_dialer() {
    let listener_key = identity::Keypair::generate_ed25519();
    let dialer_key = identity::Keypair::generate_ed25519();
    let dialer_peer = dialer_key.public().to_peer_id();
    let guard = strict_guard();

    {
        let mut listener = tls_swarm(listener_key.clone(), guard.clone());
        let mut dialer = tls_swarm(dialer_key.clone(), lenient_guard());
        connect(&mut listener, &mut dialer).await;
    }
    let pin = guard.pin(&dialer_peer).expect("listener learned a TLS pin");
    assert_eq!(pin.level, 3);
    guard.drain_events();

    // Keep the same identities but give the dialer an empty store. Only
    // the listener can refuse this handshake because of a learned pin.
    let mut listener = noise_swarm(listener_key, guard.clone());
    let mut dialer = noise_swarm(dialer_key, lenient_guard());
    dialer
        .dial(listen_addr(&mut listener).await)
        .expect("dial listener");
    let error = tokio::time::timeout(TIMEOUT, async {
        loop {
            tokio::select! {
                _ = dialer.select_next_some() => {}
                event = listener.select_next_some() => match event {
                    SwarmEvent::IncomingConnectionError { error, .. } => break error,
                    SwarmEvent::ConnectionEstablished { .. } => panic!("listener registered a downgraded connection"),
                    _ => {}
                },
            }
        }
    })
    .await
    .expect("listener did not reject the connection");
    assert_refused(&error, dialer_peer);
    assert!(!listener.is_connected(&dialer_peer));
    assert_weakened_refusal(&guard, &dialer_peer);
    assert_eq!(guard.pin(&dialer_peer), Some(pin));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_call_guards_tls_and_noise() {
    let host_key = identity::Keypair::generate_ed25519();
    let peer_key = identity::Keypair::generate_ed25519();
    let peer = peer_key.public().to_peer_id();
    let guard = strict_guard();

    // Two such hosts choose TLS, so TLS comes first.
    let mut host = protected_swarm(host_key.clone(), &guard);
    let mut other = protected_swarm(peer_key.clone(), &lenient_guard());
    connect(&mut other, &mut host).await;
    assert_eq!(guard.pin(&peer).expect("a pin from TLS").level, 3);
    drop((host, other));
    guard.drain_events();

    // The same peer without TLS. An attacker who takes TLS out of the plaintext
    // negotiation leaves the host with the same choice.
    let mut host = protected_swarm(host_key, &guard);
    let mut other = noise_swarm(peer_key, lenient_guard());
    host.dial(listen_addr(&mut other).await).expect("dial");
    let error = outgoing_error_while_driving(&mut other, &mut host).await;
    assert_refused(&error, peer);
    assert_weakened_refusal(&guard, &peer);
    assert_eq!(
        guard.stats(),
        guard_stats(|stats| {
            stats.accepted = 1;
            stats.refused = 1;
            stats.suite_weakened = 1;
        })
    );
}
