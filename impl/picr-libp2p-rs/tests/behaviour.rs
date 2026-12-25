//! `Behaviour` in complete hosts: it judges what no wrapper has judged, and only
//! that. The peers are stock libp2p nodes.

// The derive macro of libp2p gives this warning for the ping behaviour.
#![allow(unreachable_code)]

use std::collections::VecDeque;
use std::error::Error;
use std::future::Future;
use std::time::Duration;

use libp2p::core::upgrade::OutboundConnectionUpgrade;
use libp2p::futures::{AsyncReadExt, AsyncWriteExt, StreamExt};
use libp2p::identity::Keypair;
use libp2p::multiaddr::Protocol;
use libp2p::swarm::dial_opts::{DialOpts, PeerCondition};
use libp2p::swarm::{Config, NetworkBehaviour, SwarmEvent};
use libp2p::{
    Multiaddr, PeerId, Swarm, SwarmBuilder, connection_limits, noise, ping, quic, relay, tcp, tls,
    yamux,
};
use picr_core::{EventKind, PinPolicy};
use picr_libp2p::{Behaviour, Guard, GuardStats, RefusedError, quic_transport, tls_config};
use tokio::net::TcpStream;
use tokio_util::compat::TokioAsyncReadCompatExt;

const TIMEOUT: Duration = Duration::from_secs(20);

/// A host with the guard. Ping stands for the protocols of the application.
#[derive(NetworkBehaviour)]
#[behaviour(prelude = "libp2p::swarm::derive_prelude")]
struct App {
    picr: Behaviour,
    ping: ping::Behaviour,
}

type Host = Swarm<App>;
type Peer = Swarm<ping::Behaviour>;

fn app(guard: &Guard) -> App {
    App {
        picr: Behaviour::new(guard.clone()),
        ping: ping::Behaviour::default(),
    }
}

/// What the program of a host wraps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wrapped {
    /// Everything.
    All,
    /// TLS, but not the Noise beside it, and not QUIC.
    OnlyTls,
}

fn host(key: &Keypair, guard: &Guard, wrapped: Wrapped) -> Host {
    let builder = SwarmBuilder::with_existing_identity(key.clone()).with_tokio();
    match wrapped {
        Wrapped::All => builder
            .with_tcp(
                tcp::Config::default(),
                guard.tls_and_noise(),
                yamux::Config::default,
            )
            .expect("TCP")
            .with_other_transport(|key| quic_transport(quic::Config::new(key), guard.clone()))
            .expect("QUIC")
            .with_behaviour(|_| app(guard))
            .expect("behaviour")
            .build(),
        Wrapped::OnlyTls => builder
            .with_tcp(
                tcp::Config::default(),
                (
                    |key: &Keypair| tls_config(key, guard.clone()),
                    noise::Config::new,
                ),
                yamux::Config::default,
            )
            .expect("TCP")
            .with_quic()
            .with_behaviour(|_| app(guard))
            .expect("behaviour")
            .build(),
    }
}

/// What a peer speaks over TCP. It always has QUIC too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Speaks {
    Tls,
    Noise,
}

fn peer(key: &Keypair, speaks: Speaks) -> Peer {
    let builder = SwarmBuilder::with_existing_identity(key.clone()).with_tokio();
    let (tcp, yamux) = (tcp::Config::default(), yamux::Config::default);
    match speaks {
        Speaks::Tls => builder
            .with_tcp(tcp, tls::Config::new, yamux)
            .expect("TCP")
            .with_quic()
            .with_behaviour(|_| ping::Behaviour::default())
            .expect("behaviour")
            .build(),
        Speaks::Noise => builder
            .with_tcp(tcp, noise::Config::new, yamux)
            .expect("TCP")
            .with_quic()
            .with_behaviour(|_| ping::Behaviour::default())
            .expect("behaviour")
            .build(),
    }
}

async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(TIMEOUT, future)
        .await
        .unwrap_or_else(|_| panic!("{what} did not happen"))
}

async fn listen<B: NetworkBehaviour>(swarm: &mut Swarm<B>, address: &str) -> Multiaddr {
    swarm
        .listen_on(address.parse().expect("multiaddr"))
        .expect("listen");
    within("listening", async {
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
                return address;
            }
        }
    })
    .await
}

/// A dial that does not care whether there is a connection already.
fn anyway(peer: PeerId, address: Multiaddr) -> DialOpts {
    DialOpts::peer_id(peer)
        .condition(PeerCondition::Always)
        .addresses(vec![address])
        .build()
}

/// How a new connection between a host and a peer ends up at the host.
#[derive(Debug)]
enum Seen {
    /// The protocols of the application run.
    Works,
    Refused(RefusedError),
}

/// Make one more connection between both, and see what the host makes of it.
async fn connect(host: &mut Host, peer: &mut Peer, address: &str, host_dials: bool) -> Seen {
    let (host_id, peer_id) = (*host.local_peer_id(), *peer.local_peer_id());
    if host_dials {
        let address = listen(peer, address).await;
        host.dial(anyway(peer_id, address)).expect("dial");
    } else {
        let address = listen(host, address).await;
        peer.dial(anyway(host_id, address)).expect("dial");
    }
    let refused = |error: &(dyn Error + 'static)| {
        let refused = RefusedError::find(error).unwrap_or_else(|| panic!("{error:?}"));
        Seen::Refused(refused.clone())
    };
    let mut new = None;
    within("a result", async {
        loop {
            tokio::select! {
                _ = peer.select_next_some() => {}
                event = host.select_next_some() => match event {
                    SwarmEvent::ConnectionEstablished { connection_id, .. } => {
                        new = Some(connection_id);
                    }
                    SwarmEvent::Behaviour(AppEvent::Ping(ping))
                        if Some(ping.connection) == new && ping.result.is_ok() =>
                    {
                        return Seen::Works;
                    }
                    SwarmEvent::OutgoingConnectionError { error, .. } => return refused(&error),
                    SwarmEvent::IncomingConnectionError { error, .. } => return refused(&error),
                    _ => {}
                }
            }
        }
    })
    .await
}

fn guard() -> Guard {
    Guard::new(PinPolicy::default()).expect("valid policy")
}

/// The counters that are not zero.
fn assert_stats(guard: &Guard, set: impl FnOnce(&mut GuardStats)) {
    let mut stats = GuardStats::default();
    set(&mut stats);
    assert_eq!(guard.stats(), stats);
}

fn assert_refused(seen: Seen, peer: PeerId, protocol: &str, reason: &str) {
    let Seen::Refused(refused) = seen else {
        panic!("the host has let the connection in");
    };
    assert_eq!((refused.peer, &*refused.protocol), (peer, protocol));
    assert_eq!(
        refused.to_string(),
        format!("picr pin store refused session with {peer} negotiated as {protocol}: {reason}")
    );
}

/// Why the host refuses a pinned peer over a protocol that nobody wraps.
const STRIPPED: &str =
    "level 0 is below the learned pin 3 (no guard wraps its security protocol) [SuiteWeakened]";

const TCP: &str = "/ip4/127.0.0.1/tcp/0";
const QUIC: &str = "/ip4/127.0.0.1/udp/0/quic-v1";

/// The program wraps TLS and forgets Noise. An attacker who takes TLS out of the
/// plaintext negotiation leaves the host with the same choice as this peer, which
/// speaks no TLS any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forgotten_noise_is_held_against_the_pin() {
    for host_dials in [true, false] {
        // An open connection of the peer does not hide the new one.
        for keep in [true, false] {
            let (host_key, key) = (Keypair::generate_ed25519(), Keypair::generate_ed25519());
            let id = key.public().to_peer_id();
            let guard = guard();
            let mut host = host(&host_key, &guard, Wrapped::OnlyTls);
            let mut before = peer(&key, Speaks::Tls);
            let seen = connect(&mut host, &mut before, TCP, host_dials).await;
            assert!(matches!(seen, Seen::Works), "{seen:?}");
            let pin = guard.pin(&id).expect("a pin from TLS");
            assert_eq!(pin.level, 3);
            let before = keep.then_some(before);

            let mut after = peer(&key, Speaks::Noise);
            let seen = connect(&mut host, &mut after, TCP, host_dials).await;
            assert_refused(seen, id, "unknown", STRIPPED);
            assert_eq!(guard.pin(&id), Some(pin));
            assert_stats(&guard, |stats| {
                stats.accepted = 1;
                stats.refused = 1;
                stats.suite_unknown = 1;
                stats.suite_weakened = 1;
            });
            drop(before);
        }
    }
}

/// On first contact nothing can be wrong with a peer. It gets no pin either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forgotten_noise_of_a_new_peer_is_accepted_and_counted() {
    for host_dials in [true, false] {
        let key = Keypair::generate_ed25519();
        let id = key.public().to_peer_id();
        let guard = guard();
        let mut host = host(&Keypair::generate_ed25519(), &guard, Wrapped::OnlyTls);
        let mut peer = peer(&key, Speaks::Noise);
        let seen = connect(&mut host, &mut peer, TCP, host_dials).await;
        assert!(matches!(seen, Seen::Works), "{seen:?}");
        assert_eq!(guard.pin(&id), None);
        assert_stats(&guard, |stats| {
            stats.accepted = 1;
            stats.suite_unknown = 1;
        });
        let events = guard.drain_events();
        assert!(
            events
                .iter()
                .any(|event| event.kind == EventKind::Unauthenticated),
            "{events:?}"
        );
    }
}

/// `with_quic()` has no wrapper. The behaviour gives such a session to the pin
/// store as `quic_transport` does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_without_a_wrapper_is_judged() {
    let unseen = "level 0 is below the static pin 3 (the transport cannot report its key exchange)";
    for host_dials in [true, false] {
        // A static pin refuses it.
        let key = Keypair::generate_ed25519();
        let id = key.public().to_peer_id();
        let strict = guard();
        strict.set_static_pin(id, 3).expect("static pin");
        let host_key = Keypair::generate_ed25519();
        let mut refusing = host(&host_key, &strict, Wrapped::OnlyTls);
        let mut peer = peer(&key, Speaks::Tls);
        let seen = connect(&mut refusing, &mut peer, QUIC, host_dials).await;
        assert_refused(seen, id, "quic-v1", &format!("{unseen} [BelowStaticPin]"));
        assert_stats(&strict, |stats| {
            stats.refused = 1;
            stats.below_static_pin = 1;
            stats.suite_unknown = 1;
            stats.transport_unobserved = 1;
        });

        // A learned pin is neither read nor written.
        let learned = guard();
        let mut accepting = host(&host_key, &learned, Wrapped::OnlyTls);
        let seen = connect(&mut accepting, &mut peer, TCP, host_dials).await;
        assert!(matches!(seen, Seen::Works), "{seen:?}");
        let pin = learned.pin(&id).expect("a pin from TLS");
        let seen = connect(&mut accepting, &mut peer, QUIC, host_dials).await;
        assert!(matches!(seen, Seen::Works), "{seen:?}");
        assert_eq!(learned.pin(&id), Some(pin));
        assert_stats(&learned, |stats| {
            stats.accepted = 2;
            stats.suite_unknown = 1;
            stats.transport_unobserved = 1;
        });

        // A host can turn this off.
        let off = guard().with_observe_unguarded_transports(false);
        off.set_static_pin(id, 3).expect("static pin");
        let mut open = host(&host_key, &off, Wrapped::OnlyTls);
        let seen = connect(&mut open, &mut peer, QUIC, host_dials).await;
        assert!(matches!(seen, Seen::Works), "{seen:?}");
        assert_stats(&off, |_| {});
    }
}

/// Several connections with one peer at a time, and every one is judged once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wrapped_session_is_not_judged_again() {
    for host_dials in [true, false] {
        let guard = guard();
        let mut host = host(&Keypair::generate_ed25519(), &guard, Wrapped::All);
        let mut tls = peer(&Keypair::generate_ed25519(), Speaks::Tls);
        let mut noise = peer(&Keypair::generate_ed25519(), Speaks::Noise);
        for (speaks, address) in [
            (Speaks::Noise, TCP),
            (Speaks::Tls, TCP),
            (Speaks::Noise, QUIC),
            (Speaks::Tls, QUIC),
            (Speaks::Tls, TCP),
            (Speaks::Noise, TCP),
        ] {
            let peer = match speaks {
                Speaks::Tls => &mut tls,
                Speaks::Noise => &mut noise,
            };
            let seen = connect(&mut host, peer, address, host_dials).await;
            assert!(matches!(seen, Seen::Works), "{seen:?}");
        }
        assert_stats(&guard, |stats| {
            stats.accepted = 6;
            stats.suite_unknown = 2;
            stats.transport_unobserved = 2;
        });
    }
}

/// The security protocols of WebSocket and relayed connections have lists of
/// their own. The address of a relayed connection starts with the address of the
/// relay, here a QUIC one, which must not count.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn websocket_and_relayed_connections_are_judged_once() {
    #[derive(NetworkBehaviour)]
    #[behaviour(prelude = "libp2p::swarm::derive_prelude")]
    struct Relayed {
        picr: Behaviour,
        ping: ping::Behaviour,
        relay: relay::client::Behaviour,
    }

    async fn build(guard: &Guard, wrapped: bool) -> Swarm<Relayed> {
        let builder = SwarmBuilder::with_new_identity()
            .with_tokio()
            .with_quic()
            .with_dns()
            .expect("DNS");
        let behaviour = |_: &Keypair, relay| Relayed {
            picr: Behaviour::new(guard.clone()),
            ping: ping::Behaviour::default(),
            relay,
        };
        let yamux = yamux::Config::default;
        if wrapped {
            let builder = builder.with_websocket(guard.tls_and_noise(), yamux).await;
            builder
                .expect("WebSocket")
                .with_relay_client(guard.tls_and_noise(), yamux)
                .expect("relay")
                .with_behaviour(behaviour)
                .expect("behaviour")
                .build()
        } else {
            let builder = builder.with_websocket(noise::Config::new, yamux).await;
            builder
                .expect("WebSocket")
                .with_relay_client(noise::Config::new, yamux)
                .expect("relay")
                .with_behaviour(behaviour)
                .expect("behaviour")
                .build()
        }
    }

    let key = Keypair::generate_ed25519();
    let relay_id = key.public().to_peer_id();
    let mut relay = SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_quic()
        .with_behaviour(|_| {
            let mut relay = relay::Behaviour::new(relay_id, relay::Config::default());
            relay.set_status(Some(relay::Status::Enable));
            relay
        })
        .expect("behaviour")
        .build();
    let relay_address = listen(&mut relay, QUIC).await;
    relay.add_external_address(relay_address.clone());
    tokio::spawn(async move {
        loop {
            relay.select_next_some().await;
        }
    });

    for wrapped in [true, false] {
        let (guard_a, guard_b) = (guard(), guard());
        let mut a = build(&guard_a, wrapped).await;
        let mut b = build(&guard_b, wrapped).await;
        let (id_a, id_b) = (*a.local_peer_id(), *b.local_peer_id());
        let circuit = relay_address
            .clone()
            .with(Protocol::P2p(relay_id))
            .with(Protocol::P2pCircuit);
        // Both know the relay after this, over QUIC.
        let relayed = listen(&mut b, &circuit.to_string()).await;
        let websocket = listen(&mut b, "/ip4/127.0.0.1/tcp/0/ws").await;
        for address in [websocket, relayed] {
            a.dial(anyway(id_b, address)).expect("dial");
            let (mut at_a, mut at_b) = (false, false);
            within("a connection", async {
                while !(at_a && at_b) {
                    tokio::select! {
                        event = a.select_next_some() => {
                            assert!(
                                !matches!(event, SwarmEvent::OutgoingConnectionError { .. }),
                                "{event:?}"
                            );
                            at_a |= works(&event, id_b);
                        }
                        event = b.select_next_some() => at_b |= works(&event, id_a),
                    }
                }
            })
            .await;
            a.disconnect_peer_id(id_b).expect("connected");
            within("the end", async {
                while a.is_connected(&id_b) || b.is_connected(&id_a) {
                    tokio::select! {
                        _ = a.select_next_some() => {}
                        _ = b.select_next_some() => {}
                    }
                }
            })
            .await;
        }
        for guard in [&guard_a, &guard_b] {
            assert_stats(guard, |stats| {
                // Two sessions with the other host, one with the relay over QUIC.
                stats.accepted = 3;
                stats.transport_unobserved = 1;
                stats.suite_unknown = if wrapped { 1 } else { 3 };
            });
        }
    }

    fn works(event: &SwarmEvent<RelayedEvent>, peer: PeerId) -> bool {
        matches!(event, SwarmEvent::Behaviour(RelayedEvent::Ping(ping))
            if ping.peer == peer && ping.result.is_ok())
    }
}

/// Dial as `key` with TLS, and say nothing after the handshake. The listener has
/// judged the session then, but it has no connection yet.
async fn stalled(address: &Multiaddr, key: &Keypair) -> impl Sized + use<> {
    let port = address
        .iter()
        .find_map(|part| match part {
            Protocol::Tcp(port) => Some(port),
            _ => None,
        })
        .expect("a TCP address");
    let socket = TcpStream::connect(("127.0.0.1", port)).await.expect("TCP");
    let mut socket = socket.compat();
    let choice = b"\x13/multistream/1.0.0\n\x0b/tls/1.0.0\n";
    socket.write_all(choice).await.expect("write");
    let mut answer = [0; 32];
    socket.read_exact(&mut answer).await.expect("read");
    assert_eq!(answer, *choice);
    let tls = tls::Config::new(key).expect("TLS");
    tls.upgrade_outbound(socket, "/tls/1.0.0")
        .await
        .expect("handshake")
}

/// Run the host until `done`, but not longer.
async fn run_until(host: &mut Host, done: impl Fn(&Host) -> bool) {
    within("a change", async {
        while !done(host) {
            let _ = tokio::time::timeout(Duration::from_millis(5), host.select_next_some()).await;
        }
    })
    .await;
}

/// Somebody in the middle can hold a judged session open before the multiplexer
/// starts, for as long as the host waits. An unjudged connection does not get in
/// behind it. Nor does it when the session has died.
///
/// A host that dials does not wait for the multiplexer of the other side, so there
/// is no such session to hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_stalls_hides_nothing() {
    for alive in [true, false] {
        let key = Keypair::generate_ed25519();
        let id = key.public().to_peer_id();
        let guard = guard();
        let mut host = host(&Keypair::generate_ed25519(), &guard, Wrapped::OnlyTls);
        let host_id = *host.local_peer_id();
        let address = listen(&mut host, TCP).await;

        let mut dial = Box::pin(stalled(&address, &key));
        let mut session = within("the first session", async {
            loop {
                tokio::select! {
                    _ = host.select_next_some() => {}
                    session = &mut dial => return Some(session),
                }
            }
        })
        .await;
        run_until(&mut host, |_| guard.pin(&id).is_some()).await;
        if !alive {
            drop(session.take());
        }
        // The host learns that the other side says nothing, or has gone.
        let _ = tokio::time::timeout(Duration::from_millis(100), async {
            loop {
                host.select_next_some().await;
            }
        })
        .await;
        assert_eq!(host.network_info().num_peers(), 0);

        let mut peer = peer(&key, Speaks::Noise);
        peer.dial(anyway(host_id, address.clone())).expect("dial");
        let error = within("a refusal", async {
            loop {
                tokio::select! {
                    _ = peer.select_next_some() => {}
                    event = host.select_next_some() => match event {
                        SwarmEvent::IncomingConnectionError { error, .. } => {
                            // The session that died gives an error of its own.
                            if RefusedError::find(&error).is_some() {
                                return error;
                            }
                        }
                        SwarmEvent::ConnectionEstablished { .. } => panic!("let in"),
                        _ => {}
                    }
                }
            }
        })
        .await;
        let refused = RefusedError::find(&error).expect("a refusal").clone();
        assert_refused(Seen::Refused(refused), id, "unknown", STRIPPED);
        assert_stats(&guard, |stats| {
            stats.accepted = 1;
            stats.refused = 1;
            stats.suite_unknown = 1;
            stats.suite_weakened = 1;
        });
        drop(session);
    }
}

/// The host does not look at its connections until the guard has judged one.
async fn look_away_until_pinned(guard: &Guard, id: &PeerId) {
    within("the pin", async {
        while guard.pin(id).is_none() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
}

/// Two sessions with one peer are finished before the host looks at either. The
/// guard has judged one of them. Whatever the order, that one stays and the other
/// one goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_two_sessions_at_the_same_moment_the_judged_one_stays() {
    let mut let_in = [0; 4];
    for round in 0..40 {
        let (host_dials, judged_first) = (round % 2 == 0, round % 4 < 2);
        let key = Keypair::generate_ed25519();
        let id = key.public().to_peer_id();
        let guard = guard();
        let mut host = host(&Keypair::generate_ed25519(), &guard, Wrapped::OnlyTls);
        let host_id = *host.local_peer_id();
        let address = listen(&mut host, TCP).await;

        let mut tasks = Vec::new();
        for judged in [judged_first, !judged_first] {
            let speaks = if judged { Speaks::Tls } else { Speaks::Noise };
            let mut peer = peer(&key, speaks);
            if host_dials {
                let address = listen(&mut peer, TCP).await;
                host.dial(anyway(id, address)).expect("dial");
            } else {
                peer.dial(anyway(host_id, address.clone())).expect("dial");
            }
            // The unjudged peer runs until its connection is gone.
            let task = tokio::spawn(async move {
                while !matches!(
                    peer.select_next_some().await,
                    SwarmEvent::ConnectionClosed { .. }
                        | SwarmEvent::OutgoingConnectionError { .. }
                        | SwarmEvent::IncomingConnectionError { .. }
                ) {}
            });
            if !host_dials {
                within("a socket", async {
                    while !matches!(
                        host.select_next_some().await,
                        SwarmEvent::IncomingConnection { .. }
                    ) {}
                })
                .await;
            }
            if judged && judged_first {
                look_away_until_pinned(&guard, &id).await;
            }
            tasks.push((judged, task));
        }
        look_away_until_pinned(&guard, &id).await;
        tokio::time::sleep(Duration::from_millis(20)).await;

        tasks.sort_by_key(|(judged, _)| *judged);
        let [(_, unjudged), (_, judged)] = &mut tasks[..] else {
            unreachable!("two peers")
        };
        let mut refusals = Vec::new();
        within("the end of the unjudged connection", async {
            loop {
                tokio::select! {
                    biased;
                    event = host.select_next_some() => match event {
                        SwarmEvent::Behaviour(AppEvent::Picr(refused)) => {
                            let_in[round % 4] += 1;
                            refusals.push(refused);
                        }
                        SwarmEvent::OutgoingConnectionError { error, .. } => {
                            refusals.push(RefusedError::find(&error).expect("ours").clone());
                        }
                        SwarmEvent::IncomingConnectionError { error, .. } => {
                            refusals.push(RefusedError::find(&error).expect("ours").clone());
                        }
                        _ => {}
                    },
                    ended = &mut *unjudged => return ended.expect("the peer"),
                }
            }
        })
        .await;
        assert_eq!(refusals.len(), 1);
        let refused = Seen::Refused(refusals.remove(0));
        assert_refused(refused, id, "unknown", STRIPPED);
        assert!(!judged.is_finished() && host.is_connected(&id));
        assert_stats(&guard, |stats| {
            stats.accepted = 1;
            stats.refused = 1;
            stats.suite_unknown = 1;
            stats.suite_weakened = 1;
        });
        judged.abort();
    }
    println!("let in at first: {let_in:?} of 10 each");
    // Without such a round this tests less than it says.
    assert!(let_in.iter().sum::<i32>() > 0);
}

/// Many connections with one pinned peer that begin and end at the same time, on
/// both sides. A wrapper has judged every one, so none may be taken for an
/// unjudged one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_thousand_reconnects_are_never_mixed_up() {
    const ALL: usize = 500;
    const AT_ONCE: usize = 8;
    for executor in [true, false] {
        let guards = [guard(), guard()];
        let swarms = guards.each_ref().map(|guard| {
            SwarmBuilder::with_new_identity()
                .with_tokio()
                .with_tcp(
                    tcp::Config::default(),
                    guard.tls_and_noise(),
                    yamux::Config::default,
                )
                .expect("TCP")
                .with_behaviour(|_| app(guard))
                .expect("behaviour")
                .with_swarm_config(|config| {
                    if executor {
                        config
                    } else {
                        Config::without_executor()
                    }
                })
                .build()
        });
        let [mut a, mut b] = swarms;
        let id_b = *b.local_peer_id();
        let address = listen(&mut b, TCP).await;
        for _ in 0..AT_ONCE {
            a.dial(anyway(id_b, address.clone())).expect("dial");
        }
        let (mut left, mut ended, mut at_b) = (ALL - AT_ONCE, 0, 0);
        let mut open = VecDeque::new();
        within("the last connection", async {
            while ended < ALL {
                tokio::select! {
                    event = a.select_next_some() => match event {
                        SwarmEvent::ConnectionEstablished { connection_id, .. } => {
                            open.push_back(connection_id);
                            if left > 0 {
                                left -= 1;
                                a.dial(anyway(id_b, address.clone())).expect("dial");
                            }
                            // The oldest one ends while the next one starts.
                            while open.len() >= AT_ONCE || (left == 0 && !open.is_empty()) {
                                a.close_connection(open.pop_front().expect("one"));
                            }
                        }
                        SwarmEvent::ConnectionClosed { .. } => ended += 1,
                        SwarmEvent::OutgoingConnectionError { error, .. } => panic!("{error}"),
                        SwarmEvent::Behaviour(AppEvent::Picr(refused)) => panic!("{refused}"),
                        _ => {}
                    },
                    event = b.select_next_some() => match event {
                        SwarmEvent::ConnectionEstablished { connection_id, .. } => {
                            at_b += 1;
                            // This one ends before anything has happened on it.
                            if at_b % 3 == 0 {
                                b.close_connection(connection_id);
                            }
                        }
                        SwarmEvent::IncomingConnectionError { error, .. } => {
                            // The other side may have closed it already.
                            assert!(RefusedError::find(&error).is_none(), "{error:?}");
                        }
                        SwarmEvent::Behaviour(AppEvent::Picr(refused)) => panic!("{refused}"),
                        _ => {}
                    },
                }
            }
        })
        .await;
        let all = u64::try_from(ALL).unwrap();
        assert_stats(&guards[0], |stats| stats.accepted = all);
        let accepted = guards[1].stats().accepted;
        assert!(at_b <= accepted && accepted <= all, "{at_b} {accepted}");
        assert_stats(&guards[1], |stats| stats.accepted = accepted);
    }
}

/// Another behaviour can refuse a connection that this one has let in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_that_another_behaviour_denies_leaves_nothing_behind() {
    #[derive(NetworkBehaviour)]
    #[behaviour(prelude = "libp2p::swarm::derive_prelude")]
    struct Limited {
        picr: Behaviour,
        limits: connection_limits::Behaviour,
    }

    let key = Keypair::generate_ed25519();
    let id = key.public().to_peer_id();
    let guard = guard();
    let mut host = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            (
                |key: &Keypair| tls_config(key, guard.clone()),
                noise::Config::new,
            ),
            yamux::Config::default,
        )
        .expect("TCP")
        .with_behaviour(|_| Limited {
            picr: Behaviour::new(guard.clone()),
            limits: connection_limits::Behaviour::new(
                connection_limits::ConnectionLimits::default()
                    .with_max_established_incoming(Some(0)),
            ),
        })
        .expect("behaviour")
        .build();
    let host_id = *host.local_peer_id();
    let address = listen(&mut host, TCP).await;
    for (speaks, by_guard) in [
        (Speaks::Tls, false),
        (Speaks::Tls, false),
        (Speaks::Noise, true),
    ] {
        let mut peer = peer(&key, speaks);
        peer.dial(anyway(host_id, address.clone())).expect("dial");
        let error = within("a refusal", async {
            loop {
                tokio::select! {
                    _ = peer.select_next_some() => {}
                    event = host.select_next_some() => {
                        if let SwarmEvent::IncomingConnectionError { error, .. } = event {
                            return error;
                        }
                    }
                }
            }
        })
        .await;
        assert_eq!(RefusedError::find(&error).is_some(), by_guard, "{error:?}");
        // The host closes the connection in the background. Until then its session
        // counts as one that is being set up.
        let _ = tokio::time::timeout(Duration::from_millis(200), async {
            loop {
                tokio::select! {
                    _ = peer.select_next_some() => {}
                    _ = host.select_next_some() => {}
                }
            }
        })
        .await;
    }
    assert_eq!(guard.pin(&id).expect("a pin from TLS").level, 3);
}
