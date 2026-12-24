use std::time::Duration;

use libp2p::futures::StreamExt;
use libp2p::swarm::{DialError, SwarmEvent, dummy};
use libp2p::{Multiaddr, PeerId, Swarm, SwarmBuilder, identity, tcp, yamux};
use picr_core::{Action, AuditEvent, EventKind, Finding, PinPolicy};
use picr_libp2p::{PicrHandle, RefusedError, noise_config, quic_transport, tls_config};

type TestSwarm = Swarm<dummy::Behaviour>;

const TIMEOUT: Duration = Duration::from_secs(10);

fn noise_swarm(keypair: identity::Keypair, handle: PicrHandle) -> TestSwarm {
    SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            move |keypair: &identity::Keypair| noise_config(keypair, handle.clone()),
            yamux::Config::default,
        )
        .expect("noise security config")
        .with_behaviour(|_| dummy::Behaviour)
        .expect("dummy behaviour")
        .build()
}

fn tls_swarm(keypair: identity::Keypair, handle: PicrHandle) -> TestSwarm {
    SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            move |keypair: &identity::Keypair| tls_config(keypair, handle.clone()),
            yamux::Config::default,
        )
        .expect("tls security config")
        .with_behaviour(|_| dummy::Behaviour)
        .expect("dummy behaviour")
        .build()
}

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

fn strict_handle() -> PicrHandle {
    PicrHandle::new(PinPolicy::enforce()).expect("valid policy")
}

fn default_handle() -> PicrHandle {
    PicrHandle::new(PinPolicy::default()).expect("valid policy")
}

fn report_only_handle() -> PicrHandle {
    PicrHandle::new(PinPolicy::report_only()).expect("valid policy")
}

async fn listen_addr(swarm: &mut TestSwarm, quic: bool) -> Multiaddr {
    let bind = if quic {
        "/ip4/127.0.0.1/udp/0/quic-v1"
    } else {
        "/ip4/127.0.0.1/tcp/0"
    };
    swarm
        .listen_on(bind.parse().expect("listen multiaddr"))
        .expect("start listener");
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

async fn connect(listener: &mut TestSwarm, dialer: &mut TestSwarm, quic: bool) {
    let address = listen_addr(listener, quic).await;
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
                    if let SwarmEvent::OutgoingConnectionError { error, .. } = event {
                        return error;
                    }
                }
            }
        }
    })
    .await
    .expect("dial did not fail")
}

fn events_for<'a>(
    events: &'a [AuditEvent<PeerId>],
    peer: &PeerId,
) -> impl Iterator<Item = &'a AuditEvent<PeerId>> {
    events.iter().filter(move |event| event.peer == *peer)
}

fn assert_suite_weakened(events: &[AuditEvent<PeerId>], peer: &PeerId, action: Action) {
    assert!(
        events_for(events, peer).any(|event| {
            matches!(
                event.kind,
                EventKind::Finding {
                    finding: Finding::SuiteWeakened {
                        pinned: 3,
                        actual: 0
                    },
                    action: event_action
                } if event_action == action
            )
        }),
        "expected a {action:?} SuiteWeakened finding for {peer}, got {events:?}"
    );
}

fn assert_no_suite_weakened(events: &[AuditEvent<PeerId>], peer: &PeerId) {
    assert!(
        !events_for(events, peer).any(|event| {
            matches!(
                event.kind,
                EventKind::Finding {
                    finding: Finding::SuiteWeakened { .. },
                    ..
                }
            )
        }),
        "unexpected SuiteWeakened finding for {peer}: {events:?}"
    );
}

fn assert_quic_unobserved(events: &[AuditEvent<PeerId>], peer: &PeerId) {
    assert!(
        events_for(events, peer).any(|event| {
            event.suite.is_none()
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
    assert!(
        events_for(events, peer).any(|event| matches!(event.kind, EventKind::TransportUnobserved)),
        "expected a TransportUnobserved event for {peer}, got {events:?}"
    );
}

fn assert_level_three_pin(handle: &PicrHandle, peer: &PeerId) {
    let pin = handle.pin(peer).expect("level 3 pin");
    assert_eq!(pin.level, 3);
    assert!(!pin.binding);
}

/// rust-libp2p cannot reproduce the first half of Go's QUIC-pin fallback
/// test: libp2p-quic 0.14 hides the inner quinn connection after
/// authentication, and quinn 0.11's group field is behind a private test-only
/// feature rather than a supported public connection API. PICR
/// therefore treats Rust QUIC as unobservable under rule 8. This negative
/// control is the honest Rust-specific precondition for every fallback
/// test below: a QUIC session must not silently create a level 3 pin.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_session_is_unobservable_and_later_tcp_noise_is_not_a_downgrade() {
    let listener_key = identity::Keypair::generate_ed25519();
    let dialer_key = identity::Keypair::generate_ed25519();
    let listener_peer = listener_key.public().to_peer_id();
    let dialer_peer = dialer_key.public().to_peer_id();
    let listener_handle = strict_handle();
    let dialer_handle = strict_handle();

    let mut listener = quic_swarm(listener_key.clone(), listener_handle.clone());
    let mut dialer = quic_swarm(dialer_key.clone(), dialer_handle.clone());
    connect(&mut listener, &mut dialer, true).await;

    assert!(listener_handle.pin(&dialer_peer).is_none());
    assert!(dialer_handle.pin(&listener_peer).is_none());
    assert_quic_unobserved(&listener_handle.drain_events(), &dialer_peer);
    assert_quic_unobserved(&dialer_handle.drain_events(), &listener_peer);

    drop(listener);
    drop(dialer);

    let mut listener = noise_swarm(listener_key, listener_handle);
    let mut dialer = noise_swarm(dialer_key, dialer_handle.clone());
    connect(&mut listener, &mut dialer, false).await;

    assert!(
        dialer_handle.pin(&listener_peer).is_none(),
        "unobservable QUIC must not create a pin that makes Noise a downgrade"
    );
    assert_no_suite_weakened(&dialer_handle.drain_events(), &listener_peer);
}

/// Real-transport analogue of Go's NoiseOnlyRefused case. The level 3 pin
/// comes from a real TCP/TLS X25519MLKEM768 session rather than QUIC
/// because Rust QUIC evidence is unavailable; the pin-store fallback
/// transition being tested is identical and uses real classical TCP/Noise.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_noise_fallback_after_hybrid_pin_is_refused_and_preserves_pin() {
    let listener_key = identity::Keypair::generate_ed25519();
    let dialer_key = identity::Keypair::generate_ed25519();
    let listener_peer = listener_key.public().to_peer_id();
    let listener_handle = default_handle();
    let dialer_handle = strict_handle();

    let mut listener = tls_swarm(listener_key.clone(), listener_handle);
    let mut dialer = tls_swarm(dialer_key.clone(), dialer_handle.clone());
    connect(&mut listener, &mut dialer, false).await;
    assert_level_three_pin(&dialer_handle, &listener_peer);
    let _ = dialer_handle.drain_events();

    drop(listener);
    drop(dialer);

    let mut listener = noise_swarm(listener_key, default_handle());
    let mut dialer = noise_swarm(dialer_key, dialer_handle.clone());
    let address = listen_addr(&mut listener, false).await;
    dialer.dial(address).expect("dial listener");
    let error = outgoing_error_while_driving(&mut listener, &mut dialer).await;

    let refused = RefusedError::find(&error).unwrap_or_else(|| panic!("no refusal: {error:?}"));
    assert_eq!(
        (refused.peer, &*refused.protocol),
        (listener_peer, "/noise")
    );
    assert_level_three_pin(&dialer_handle, &listener_peer);
    assert_suite_weakened(
        &dialer_handle.drain_events(),
        &listener_peer,
        Action::Refuse,
    );
}

/// Real-transport analogue of Go's TLSHybridAccepted case. Rust has no
/// second observable PQ transport to use as the fallback target, so the
/// acceptable path is another real TCP/TLS X25519MLKEM768 session. The test
/// proves that a session meeting the pinned level is accepted and leaves the
/// pin intact.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_tls_fallback_after_hybrid_pin_is_accepted_and_preserves_pin() {
    let listener_key = identity::Keypair::generate_ed25519();
    let dialer_key = identity::Keypair::generate_ed25519();
    let listener_peer = listener_key.public().to_peer_id();
    let listener_handle = default_handle();
    let dialer_handle = strict_handle();

    let mut listener = tls_swarm(listener_key.clone(), listener_handle);
    let mut dialer = tls_swarm(dialer_key.clone(), dialer_handle.clone());
    connect(&mut listener, &mut dialer, false).await;
    assert_level_three_pin(&dialer_handle, &listener_peer);
    let _ = dialer_handle.drain_events();

    drop(listener);
    drop(dialer);

    let mut listener = tls_swarm(listener_key, default_handle());
    let mut dialer = tls_swarm(dialer_key, dialer_handle.clone());
    connect(&mut listener, &mut dialer, false).await;

    assert_level_three_pin(&dialer_handle, &listener_peer);
    assert_no_suite_weakened(&dialer_handle.drain_events(), &listener_peer);
}

/// QUIC fallback after a learned pin is accepted because Rust QUIC is
/// unobservable evidence, not because it meets the pinned floor. This is the
/// sharp Rust/Go difference: Go can measure the QUIC group and enforce a
/// learned pin against it, while the Rust session neither reads nor writes
/// the learned record. Global floors and static pins would still refuse it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_fallback_after_hybrid_tls_pin_is_unobservable_and_preserves_pin() {
    let listener_key = identity::Keypair::generate_ed25519();
    let dialer_key = identity::Keypair::generate_ed25519();
    let listener_peer = listener_key.public().to_peer_id();
    let dialer_peer = dialer_key.public().to_peer_id();
    let listener_handle = default_handle();
    let dialer_handle = strict_handle();

    let mut listener = tls_swarm(listener_key.clone(), listener_handle.clone());
    let mut dialer = tls_swarm(dialer_key.clone(), dialer_handle.clone());
    connect(&mut listener, &mut dialer, false).await;
    assert_level_three_pin(&dialer_handle, &listener_peer);
    let _ = listener_handle.drain_events();
    let _ = dialer_handle.drain_events();

    drop(listener);
    drop(dialer);

    let mut listener = quic_swarm(listener_key, listener_handle.clone());
    let mut dialer = quic_swarm(dialer_key, dialer_handle.clone());
    connect(&mut listener, &mut dialer, true).await;

    assert_level_three_pin(&dialer_handle, &listener_peer);
    let dialer_events = dialer_handle.drain_events();
    assert_quic_unobserved(&dialer_events, &listener_peer);
    assert_no_suite_weakened(&dialer_events, &listener_peer);
    assert_level_three_pin(&listener_handle, &dialer_peer);
    let listener_events = listener_handle.drain_events();
    assert_quic_unobserved(&listener_events, &dialer_peer);
    assert_no_suite_weakened(&listener_events, &dialer_peer);
}

/// Real-transport analogue of Go's ReportOnlyAcceptsAndLogs case: the same
/// weakened TCP/Noise session is accepted under `PinPolicy::report_only`,
/// the finding is logged rather than refused, and the stronger pin is not
/// overwritten by the weaker session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn report_only_tcp_noise_fallback_is_accepted_logged_and_preserves_pin() {
    let listener_key = identity::Keypair::generate_ed25519();
    let dialer_key = identity::Keypair::generate_ed25519();
    let listener_peer = listener_key.public().to_peer_id();
    let listener_handle = default_handle();
    let dialer_handle = report_only_handle();

    let mut listener = tls_swarm(listener_key.clone(), listener_handle);
    let mut dialer = tls_swarm(dialer_key.clone(), dialer_handle.clone());
    connect(&mut listener, &mut dialer, false).await;
    assert_level_three_pin(&dialer_handle, &listener_peer);
    let _ = dialer_handle.drain_events();

    drop(listener);
    drop(dialer);

    let mut listener = noise_swarm(listener_key, default_handle());
    let mut dialer = noise_swarm(dialer_key, dialer_handle.clone());
    connect(&mut listener, &mut dialer, false).await;

    assert_level_three_pin(&dialer_handle, &listener_peer);
    assert_suite_weakened(&dialer_handle.drain_events(), &listener_peer, Action::Log);
}
