//! `Behaviour` in complete hosts: it judges what no wrapper has judged, and only
//! that. The peers are stock libp2p nodes.

// The derive macro of libp2p gives this warning for the ping behaviour.
#![allow(unreachable_code)]

use std::collections::VecDeque;
use std::convert::Infallible;
use std::error::Error;
use std::future::Future;
use std::io;
use std::num::NonZeroU8;
use std::pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use libp2p::core::UpgradeInfo;
use libp2p::core::upgrade::{InboundConnectionUpgrade, OutboundConnectionUpgrade};
use libp2p::futures::future::BoxFuture;
use libp2p::futures::task::{ArcWake, AtomicWaker, waker_ref};
use libp2p::futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, FutureExt, StreamExt};
use libp2p::identity::Keypair;
use libp2p::multiaddr::Protocol;
use libp2p::swarm::behaviour::toggle::Toggle;
use libp2p::swarm::dial_opts::{DialOpts, PeerCondition};
use libp2p::swarm::{Config, NetworkBehaviour, SwarmEvent};
use libp2p::{
    Multiaddr, PeerId, Swarm, SwarmBuilder, connection_limits, noise, ping, quic, relay, tcp, tls,
    yamux,
};
use picr_core::{EventKind, Pin, PinPolicy};
use picr_libp2p::{
    Behaviour, CheckedSecurity, Guard, GuardStats, RefusedError, quic_transport, security_config,
    tls_config,
};
use tokio::net::TcpStream;
use tokio_util::compat::TokioAsyncReadCompatExt;

const TIMEOUT: Duration = Duration::from_secs(20);

/// A host with the guard. Ping stands for the protocols of the application.
#[derive(NetworkBehaviour)]
#[behaviour(prelude = "libp2p::swarm::derive_prelude")]
struct App {
    picr: Behaviour,
    /// The same once more. Nearly every host leaves it out.
    again: Toggle<Behaviour>,
    ping: ping::Behaviour,
}

type Host = Swarm<App>;
type Peer = Swarm<ping::Behaviour>;

fn app(guard: &Guard) -> App {
    App {
        picr: Behaviour::new(guard.clone()),
        again: None.into(),
        ping: ping::Behaviour::default(),
    }
}

/// What the program of a host wraps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wrapped {
    /// Everything.
    All,
    /// The same with the negotiation check.
    Checked,
    /// The same with a second wrapper inside, which judges the sessions.
    Twice,
    /// TLS, but not the Noise beside it, and not QUIC.
    OnlyTls,
    /// TLS, with the negotiation check, and QUIC, but not the Noise.
    AllButNoise,
}

fn host(key: &Keypair, guard: &Guard, wrapped: Wrapped) -> Host {
    host_with(key, guard, wrapped, |config| config)
}

fn host_with(key: &Keypair, guard: &Guard, wrapped: Wrapped, config: fn(Config) -> Config) -> Host {
    let builder = SwarmBuilder::with_existing_identity(key.clone()).with_tokio();
    let (tcp, yamux) = (tcp::Config::default(), yamux::Config::default);
    let quic = |key: &Keypair| quic_transport(quic::Config::new(key), guard.clone());
    macro_rules! finish {
        ($builder:expr) => {
            $builder
                .with_behaviour(|_| app(guard))
                .expect("behaviour")
                .with_swarm_config(config)
                .build()
        };
    }
    match wrapped {
        Wrapped::All => finish!(
            builder
                .with_tcp(tcp, guard.tls_and_noise(), yamux)
                .expect("TCP")
                .with_other_transport(quic)
                .expect("QUIC")
        ),
        Wrapped::Checked => finish!(
            builder
                .with_tcp(tcp, |key: &_| security_config(key, guard.clone()), yamux)
                .expect("TCP")
                .with_other_transport(quic)
                .expect("QUIC")
        ),
        Wrapped::Twice => finish!(
            builder
                .with_tcp(
                    tcp,
                    |key: &_| {
                        let inner = guard.tls_and_noise()(key).expect("TLS and Noise");
                        CheckedSecurity::new(inner, guard.clone())
                    },
                    yamux
                )
                .expect("TCP")
                .with_other_transport(quic)
                .expect("QUIC")
        ),
        Wrapped::OnlyTls => finish!(
            builder
                .with_tcp(
                    tcp,
                    (|key: &_| tls_config(key, guard.clone()), noise::Config::new),
                    yamux
                )
                .expect("TCP")
                .with_quic()
        ),
        Wrapped::AllButNoise => finish!(
            builder
                .with_tcp(
                    tcp,
                    (
                        |key: &_| {
                            let tls = tls::Config::new(key).expect("TLS");
                            CheckedSecurity::new(tls, guard.clone())
                        },
                        noise::Config::new
                    ),
                    yamux
                )
                .expect("TCP")
                .with_other_transport(quic)
                .expect("QUIC")
        ),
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
    look(host, peer).await
}

/// What the host makes of the next connection.
async fn look(host: &mut Host, peer: &mut Peer) -> Seen {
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
const WEBSOCKET: &str = "/ip4/127.0.0.1/tcp/0/ws";

/// What the guard has learned from a session with the hybrid key exchange.
fn learned_pin() -> Pin {
    Pin {
        level: 3,
        binding: false,
        last_refreshed: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("after 1970")
            .as_secs(),
        last_suite: None,
    }
}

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

/// An open connection of the peer hides nothing, whatever has judged it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_connection_does_not_hide_a_new_one() {
    for (wrapped, first) in [
        (Wrapped::OnlyTls, TCP),
        (Wrapped::AllButNoise, TCP),
        (Wrapped::AllButNoise, QUIC),
    ] {
        for host_dials in [true, false] {
            let key = Keypair::generate_ed25519();
            let id = key.public().to_peer_id();
            let guard = guard();
            assert!(guard.restore_pin(id, learned_pin()));
            let mut host = host(&Keypair::generate_ed25519(), &guard, wrapped);
            let mut before = peer(&key, Speaks::Tls);
            let seen = connect(&mut host, &mut before, first, host_dials).await;
            assert!(matches!(seen, Seen::Works), "{wrapped:?} {first} {seen:?}");

            let mut after = peer(&key, Speaks::Noise);
            let seen = connect(&mut host, &mut after, TCP, host_dials).await;
            assert_refused(seen, id, "unknown", STRIPPED);
            assert!(host.is_connected(&id));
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
    for wrapped in [Wrapped::All, Wrapped::Checked, Wrapped::Twice] {
        for host_dials in [true, false] {
            let guard = guard();
            let mut host = host(&Keypair::generate_ed25519(), &guard, wrapped);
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
                assert!(matches!(seen, Seen::Works), "{wrapped:?} {seen:?}");
            }
            assert_stats(&guard, |stats| {
                stats.accepted = 6;
                stats.suite_unknown = 2;
                stats.transport_unobserved = 2;
                if wrapped != Wrapped::All {
                    stats.negotiation_absent = 4;
                }
            });
        }
    }
}

/// A library can bring the behaviour, and the program too. Neither of them takes a
/// judged connection for an unjudged one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_behaviour_can_be_there_twice() {
    for host_dials in [true, false] {
        let key = Keypair::generate_ed25519();
        let id = key.public().to_peer_id();
        let guard = guard();
        let mut host = host(&Keypair::generate_ed25519(), &guard, Wrapped::OnlyTls);
        host.behaviour_mut().again = Some(Behaviour::new(guard.clone())).into();

        let mut wrapped = peer(&key, Speaks::Tls);
        for accepted in 1..=3 {
            let seen = connect(&mut host, &mut wrapped, TCP, host_dials).await;
            assert!(matches!(seen, Seen::Works), "{seen:?}");
            assert_stats(&guard, |stats| stats.accepted = accepted);
        }
        let mut forgotten = peer(&key, Speaks::Noise);
        let seen = connect(&mut host, &mut forgotten, TCP, host_dials).await;
        assert_refused(seen, id, "unknown", STRIPPED);

        // What nobody has judged gets in only if both of them agree. So it counts twice.
        let mut stranger = peer(&Keypair::generate_ed25519(), Speaks::Noise);
        let seen = connect(&mut host, &mut stranger, TCP, host_dials).await;
        assert!(matches!(seen, Seen::Works), "{seen:?}");
        assert_stats(&guard, |stats| {
            stats.accepted = 3 + 2;
            stats.refused = 1;
            stats.suite_unknown = 1 + 2;
            stats.suite_weakened = 1;
        });
    }
}

#[derive(NetworkBehaviour)]
#[behaviour(prelude = "libp2p::swarm::derive_prelude")]
struct Relayed {
    picr: Behaviour,
    ping: ping::Behaviour,
    relay: relay::client::Behaviour,
}

/// A host for WebSocket and relayed connections. Each of the two has a list of
/// security protocols of its own. This one wraps both, or has a plain Noise in both.
async fn relayed_host(guard: &Guard, wrapped: bool) -> Swarm<Relayed> {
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

/// Start a relay that is reached over QUIC. Its address ends in `/p2p-circuit`.
async fn start_relay() -> Multiaddr {
    let key = Keypair::generate_ed25519();
    let id = key.public().to_peer_id();
    let mut relay = SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_quic()
        .with_behaviour(|_| {
            let mut relay = relay::Behaviour::new(id, relay::Config::default());
            relay.set_status(Some(relay::Status::Enable));
            relay
        })
        .expect("behaviour")
        .build();
    let address = listen(&mut relay, QUIC).await;
    relay.add_external_address(address.clone());
    tokio::spawn(async move {
        loop {
            relay.select_next_some().await;
        }
    });
    address.with(Protocol::P2p(id)).with(Protocol::P2pCircuit)
}

/// `a` dials `b`. The result is the refusal, or nothing if both can ping.
async fn meet(
    a: &mut Swarm<Relayed>,
    b: &mut Swarm<Relayed>,
    address: &Multiaddr,
) -> Option<RefusedError> {
    /// Whether this event is a ping from `peer`, or the refusal.
    fn look(event: SwarmEvent<RelayedEvent>, peer: PeerId) -> Result<bool, Box<RefusedError>> {
        // The other side only sees that the connection breaks.
        let find = |error: &(dyn Error + 'static)| {
            RefusedError::find(error).map_or(Ok(false), |refused| Err(Box::new(refused.clone())))
        };
        match event {
            SwarmEvent::Behaviour(RelayedEvent::Ping(ping)) => {
                Ok(ping.peer == peer && ping.result.is_ok())
            }
            SwarmEvent::Behaviour(RelayedEvent::Picr(refused)) => Err(Box::new(refused)),
            SwarmEvent::OutgoingConnectionError { error, .. } => find(&error),
            SwarmEvent::IncomingConnectionError { error, .. } => find(&error),
            _ => Ok(false),
        }
    }

    let (id_a, id_b) = (*a.local_peer_id(), *b.local_peer_id());
    a.dial(anyway(id_b, address.clone())).expect("dial");
    let (mut at_a, mut at_b) = (false, false);
    let refused = within("a result", async {
        while !(at_a && at_b) {
            let news = tokio::select! {
                event = a.select_next_some() => look(event, id_b).map(|ok| at_a |= ok),
                event = b.select_next_some() => look(event, id_a).map(|ok| at_b |= ok),
            };
            if let Err(refused) = news {
                return Some(*refused);
            }
        }
        None
    })
    .await;
    let _ = a.disconnect_peer_id(id_b);
    within("the end", async {
        while a.is_connected(&id_b) || b.is_connected(&id_a) {
            tokio::select! {
                _ = a.select_next_some() => {}
                _ = b.select_next_some() => {}
            }
        }
    })
    .await;
    refused
}

/// The address of a relayed connection starts with the address of the relay, here a
/// QUIC one, which must not count.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn websocket_and_relayed_connections_are_judged_once() {
    let relay = start_relay().await;
    for wrapped in [true, false] {
        let guards = [guard(), guard()];
        let mut a = relayed_host(&guards[0], wrapped).await;
        let mut b = relayed_host(&guards[1], wrapped).await;
        let relayed = listen(&mut b, &relay.to_string()).await;
        let websocket = listen(&mut b, WEBSOCKET).await;
        for address in [websocket, relayed] {
            assert!(meet(&mut a, &mut b, &address).await.is_none(), "{address}");
        }
        for guard in &guards {
            assert_stats(guard, |stats| {
                // Two sessions with the other host, one with the relay over QUIC.
                stats.accepted = 3;
                stats.transport_unobserved = 1;
                stats.suite_unknown = if wrapped { 1 } else { 3 };
            });
        }
    }
}

/// A program can wrap its TCP and forget the lists of the other two.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_forgotten_noise_of_websocket_or_a_relay_is_held_against_the_pin() {
    let relay = start_relay().await;
    for dialer_has_the_pin in [true, false] {
        let guards = [guard(), guard()];
        let mut a = relayed_host(&guards[0], false).await;
        let mut b = relayed_host(&guards[1], false).await;
        let relayed = listen(&mut b, &relay.to_string()).await;
        let websocket = listen(&mut b, WEBSOCKET).await;
        // A relay does not look at what follows it, and other peers can choose that.
        let crafted = relay
            .clone()
            .with(Protocol::Ip4([1, 1, 1, 1].into()))
            .with(Protocol::Udp(1))
            .with(Protocol::QuicV1)
            .with(Protocol::P2p(*b.local_peer_id()));

        let (guard, pinned) = if dialer_has_the_pin {
            (&guards[0], *b.local_peer_id())
        } else {
            (&guards[1], *a.local_peer_id())
        };
        assert!(guard.restore_pin(pinned, learned_pin()));
        for address in [&websocket, &relayed, &crafted] {
            let refused = meet(&mut a, &mut b, address).await.expect("a refusal");
            assert_refused(Seen::Refused(refused), pinned, "unknown", STRIPPED);
        }
        assert_stats(guard, |stats| {
            stats.accepted = 1;
            stats.transport_unobserved = 1;
            stats.refused = 3;
            stats.suite_weakened = 3;
            stats.suite_unknown = 4;
        });
    }
}

/// A security protocol like plaintext: it believes what the other side says about
/// itself.
#[derive(Clone)]
struct Claims(PeerId);

impl Claims {
    async fn exchange<C>(self, mut socket: C) -> io::Result<(PeerId, C)>
    where
        C: AsyncRead + AsyncWrite + Unpin,
    {
        let own = self.0.to_bytes();
        socket.write_all(&own).await?;
        socket.flush().await?;
        let mut other = vec![0; own.len()];
        socket.read_exact(&mut other).await?;
        Ok((PeerId::from_bytes(&other).expect("a peer"), socket))
    }
}

impl UpgradeInfo for Claims {
    type Info = &'static str;
    type InfoIter = std::iter::Once<Self::Info>;

    fn protocol_info(&self) -> Self::InfoIter {
        std::iter::once("/plaintext/2.0.0")
    }
}

impl<C> InboundConnectionUpgrade<C> for Claims
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Output = (PeerId, C);
    type Error = io::Error;
    type Future = BoxFuture<'static, io::Result<Self::Output>>;

    fn upgrade_inbound(self, socket: C, _: Self::Info) -> Self::Future {
        self.exchange(socket).boxed()
    }
}

impl<C> OutboundConnectionUpgrade<C> for Claims
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Output = (PeerId, C);
    type Error = io::Error;
    type Future = BoxFuture<'static, io::Result<Self::Output>>;

    fn upgrade_outbound(self, socket: C, _: Self::Info) -> Self::Future {
        self.exchange(socket).boxed()
    }
}

/// The program has left plaintext in beside its guarded TLS. An attacker without any
/// key says that it is a peer which the host knows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_protocol_that_proves_nothing_cannot_take_the_place_of_a_pinned_peer() {
    for host_dials in [true, false] {
        for static_pin in [true, false] {
            let victim = Keypair::generate_ed25519().public().to_peer_id();
            let guard = guard();
            if static_pin {
                guard.set_static_pin(victim, 3).expect("static pin");
            } else {
                assert!(guard.restore_pin(victim, learned_pin()));
            }
            let mut host = SwarmBuilder::with_new_identity()
                .with_tokio()
                .with_tcp(
                    tcp::Config::default(),
                    (
                        |key: &Keypair| tls_config(key, guard.clone()),
                        |key: &Keypair| Ok::<_, Infallible>(Claims(key.public().to_peer_id())),
                    ),
                    yamux::Config::default,
                )
                .expect("TCP")
                .with_behaviour(|_| app(&guard))
                .expect("behaviour")
                .build();
            let mut attacker = SwarmBuilder::with_new_identity()
                .with_tokio()
                .with_tcp(
                    tcp::Config::default(),
                    |_: &Keypair| Ok::<_, Infallible>(Claims(victim)),
                    yamux::Config::default,
                )
                .expect("TCP")
                .with_behaviour(|_| ping::Behaviour::default())
                .expect("behaviour")
                .build();
            if host_dials {
                let address = listen(&mut attacker, TCP).await;
                host.dial(anyway(victim, address)).expect("dial");
            } else {
                let address = listen(&mut host, TCP).await;
                let host_id = *host.local_peer_id();
                attacker.dial(anyway(host_id, address)).expect("dial");
            }
            let seen = look(&mut host, &mut attacker).await;
            let reason = if static_pin {
                "level 0 is below the static pin 3 (no guard wraps its security protocol) \
                 [BelowStaticPin]"
            } else {
                STRIPPED
            };
            assert_refused(seen, victim, "unknown", reason);
            assert!(!host.is_connected(&victim));
        }
    }
}

/// The TCP transport ignores all that comes before the last IP address. Another peer
/// can write a QUIC address there, and QUIC is not held against a learned pin.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_crafted_address_does_not_turn_tcp_into_quic() {
    let key = Keypair::generate_ed25519();
    let id = key.public().to_peer_id();
    let guard = guard();
    assert!(guard.restore_pin(id, learned_pin()));
    let mut host = host(&Keypair::generate_ed25519(), &guard, Wrapped::OnlyTls);
    let mut peer = peer(&key, Speaks::Noise);
    let address = listen(&mut peer, TCP).await;
    let crafted: Multiaddr = format!("/ip4/1.1.1.1/udp/1/quic-v1{address}")
        .parse()
        .expect("an address");
    host.dial(anyway(id, crafted)).expect("dial");
    let seen = look(&mut host, &mut peer).await;
    assert_refused(seen, id, "unknown", STRIPPED);
}

/// The documentation says that a wrapped transport is better, because the dial then
/// goes on with the next address.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_wrapped_transport_lets_a_dial_try_the_next_address() {
    for wrapped in [Wrapped::All, Wrapped::OnlyTls] {
        let key = Keypair::generate_ed25519();
        let id = key.public().to_peer_id();
        let guard = guard();
        guard.set_static_pin(id, 3).expect("static pin");
        let mut host = host(&Keypair::generate_ed25519(), &guard, wrapped);
        let mut peer = peer(&key, Speaks::Tls);
        let addresses = vec![listen(&mut peer, QUIC).await, listen(&mut peer, TCP).await];
        let dial = DialOpts::peer_id(id)
            .addresses(addresses)
            .override_dial_concurrency_factor(NonZeroU8::MIN)
            .build();
        host.dial(dial).expect("dial");
        let seen = look(&mut host, &mut peer).await;
        if wrapped == Wrapped::All {
            assert!(matches!(seen, Seen::Works), "{seen:?}");
        } else {
            let reason = "level 0 is below the static pin 3 (the transport cannot report its key \
                          exchange) [BelowStaticPin]";
            assert_refused(seen, id, "quic-v1", reason);
        }
    }
}

/// Dial as `key` with TLS, ask for a multiplexer that nobody has, and say nothing
/// more. The listener has judged the session then, but it has no connection yet.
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
    let (_, mut session) = tls
        .upgrade_outbound(socket, "/tls/1.0.0")
        .await
        .expect("handshake");
    let unknown = b"\x13/multistream/1.0.0\n\x06/none\n";
    session.write_all(unknown).await.expect("write");
    session.flush().await.expect("write");
    session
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
    for (wrapped, alive) in [
        (Wrapped::OnlyTls, true),
        (Wrapped::OnlyTls, false),
        (Wrapped::AllButNoise, true),
        (Wrapped::AllButNoise, false),
    ] {
        let key = Keypair::generate_ed25519();
        let id = key.public().to_peer_id();
        let guard = guard();
        let mut host = host(&Keypair::generate_ed25519(), &guard, wrapped);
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
            if wrapped == Wrapped::AllButNoise {
                stats.negotiation_absent = 1;
            }
        });
        drop(session);
    }
}

/// The host does not look at its connections until the guard has judged one.
async fn look_away_until_judged(guard: &Guard) {
    within("a judged session", async {
        while guard.stats().accepted == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
}

/// The refusal that an event of the host reports, and whether the host had let the
/// connection in at first.
fn refusal(event: SwarmEvent<AppEvent>) -> Option<(RefusedError, bool)> {
    let find = |error: &(dyn Error + 'static)| {
        let refused = RefusedError::find(error).unwrap_or_else(|| panic!("{error:?}"));
        Some((refused.clone(), false))
    };
    match event {
        SwarmEvent::Behaviour(AppEvent::Picr(refused)) => Some((refused, true)),
        SwarmEvent::OutgoingConnectionError { error, .. } => find(&error),
        SwarmEvent::IncomingConnectionError { error, .. } => find(&error),
        _ => None,
    }
}

/// Two sessions with one pinned peer are finished before the host looks at either. The
/// guard has judged one of them. Whatever the order, that one stays and the other one
/// goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_two_sessions_at_the_same_moment_the_judged_one_stays() {
    let mut let_in = [0; 4];
    for round in 0..40 {
        let (host_dials, judged_first) = (round % 2 == 0, round % 4 < 2);
        let key = Keypair::generate_ed25519();
        let id = key.public().to_peer_id();
        let guard = guard();
        // The pin is there from the start, so the unjudged session is never a first
        // contact, however fast it is.
        assert!(guard.restore_pin(id, learned_pin()));
        let mut host = host(&Keypair::generate_ed25519(), &guard, Wrapped::OnlyTls);
        let host_id = *host.local_peer_id();
        // A host that listens too would dial from the port of its listener, and not every
        // system allows that.
        let address = if host_dials {
            Multiaddr::empty()
        } else {
            listen(&mut host, TCP).await
        };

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
            tasks.push((judged, task));
            if host_dials && judged_first && judged {
                look_away_until_judged(&guard).await;
            }
        }
        let mut refusals = Vec::new();
        if !host_dials {
            // Both peers have their socket before the host takes the first one.
            tokio::time::sleep(Duration::from_millis(5)).await;
            within("two sockets", async {
                let mut sockets = 0;
                while sockets < 2 {
                    match host.select_next_some().await {
                        SwarmEvent::IncomingConnection { .. } => sockets += 1,
                        event => refusals.extend(refusal(event)),
                    }
                }
            })
            .await;
        }
        look_away_until_judged(&guard).await;
        tokio::time::sleep(Duration::from_millis(20)).await;

        tasks.sort_by_key(|(judged, _)| *judged);
        let [(_, unjudged), (_, judged)] = &mut tasks[..] else {
            unreachable!("two peers")
        };
        within("the end of the unjudged connection", async {
            let mut gone = false;
            while !gone || host.network_info().connection_counters().num_established() != 1 {
                tokio::select! {
                    biased;
                    event = host.select_next_some() => refusals.extend(refusal(event)),
                    ended = &mut *unjudged, if !gone => {
                        ended.expect("the peer");
                        gone = true;
                    }
                }
            }
        })
        .await;
        assert!(!judged.is_finished() && host.is_connected(&id));
        let [(refused, was_in)] = &refusals[..] else {
            panic!("not one refusal: {refusals:?}")
        };
        let_in[round % 4] += i32::from(*was_in);
        assert_refused(Seen::Refused(refused.clone()), id, "unknown", STRIPPED);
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
async fn reconnects_are_never_mixed_up() {
    const ALL: usize = 100;
    const AT_ONCE: usize = 8;
    for (wrapped, config) in [
        (Wrapped::All, (|config| config) as fn(Config) -> Config),
        (Wrapped::Checked, |config| config),
        // Without an executor, the swarm polls all connections itself.
        (Wrapped::Twice, |_| Config::without_executor()),
    ] {
        let guards = [guard(), guard()];
        let [mut a, mut b] = guards
            .each_ref()
            .map(|guard| host_with(&Keypair::generate_ed25519(), guard, wrapped, config));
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
        for guard in &guards {
            let GuardStats {
                accepted,
                negotiation_verified,
                ..
            } = guard.stats();
            assert!(at_b <= accepted && accepted <= 100, "{at_b} {accepted}");
            assert_stats(guard, |stats| {
                stats.accepted = accepted;
                stats.negotiation_verified = negotiation_verified;
            });
        }
        assert_eq!(guards[0].stats().accepted, 100);
    }
}

/// Yamux on a stream that it polls with a waker of its own, as mplex does.
#[derive(Clone, Default)]
struct OwnWaker(yamux::Config);

struct Detour<C> {
    stream: C,
    waiting: Arc<Waiting>,
}

#[derive(Default)]
struct Waiting(AtomicWaker);

impl ArcWake for Waiting {
    fn wake_by_ref(waiting: &Arc<Self>) {
        waiting.0.wake();
    }
}

impl<C: Unpin> Detour<C> {
    fn new(stream: C) -> Self {
        let waiting = Arc::default();
        Self { stream, waiting }
    }

    fn poll<T>(
        &mut self,
        cx: &Context<'_>,
        poll: impl FnOnce(pin::Pin<&mut C>, &mut Context<'_>) -> Poll<T>,
    ) -> Poll<T> {
        self.waiting.0.register(cx.waker());
        let waker = waker_ref(&self.waiting);
        poll(
            pin::Pin::new(&mut self.stream),
            &mut Context::from_waker(&waker),
        )
    }
}

impl<C: AsyncRead + Unpin> AsyncRead for Detour<C> {
    fn poll_read(
        mut self: pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.poll(cx, |stream, cx| stream.poll_read(cx, buf))
    }
}

impl<C: AsyncWrite + Unpin> AsyncWrite for Detour<C> {
    fn poll_write(
        mut self: pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll(cx, |stream, cx| stream.poll_write(cx, buf))
    }

    fn poll_flush(mut self: pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll(cx, |stream, cx| stream.poll_flush(cx))
    }

    fn poll_close(mut self: pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll(cx, |stream, cx| stream.poll_close(cx))
    }
}

impl UpgradeInfo for OwnWaker {
    type Info = <yamux::Config as UpgradeInfo>::Info;
    type InfoIter = <yamux::Config as UpgradeInfo>::InfoIter;

    fn protocol_info(&self) -> Self::InfoIter {
        self.0.protocol_info()
    }
}

impl<C> InboundConnectionUpgrade<C> for OwnWaker
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Output = <yamux::Config as InboundConnectionUpgrade<Detour<C>>>::Output;
    type Error = <yamux::Config as InboundConnectionUpgrade<Detour<C>>>::Error;
    type Future = <yamux::Config as InboundConnectionUpgrade<Detour<C>>>::Future;

    fn upgrade_inbound(self, socket: C, info: Self::Info) -> Self::Future {
        self.0.upgrade_inbound(Detour::new(socket), info)
    }
}

impl<C> OutboundConnectionUpgrade<C> for OwnWaker
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Output = <yamux::Config as OutboundConnectionUpgrade<Detour<C>>>::Output;
    type Error = <yamux::Config as OutboundConnectionUpgrade<Detour<C>>>::Error;
    type Future = <yamux::Config as OutboundConnectionUpgrade<Detour<C>>>::Future;

    fn upgrade_outbound(self, socket: C, info: Self::Info) -> Self::Future {
        self.0.upgrade_outbound(Detour::new(socket), info)
    }
}

/// The documentation says that the behaviour does not work with such a multiplexer.
/// It takes every connection for one that nobody has judged. So a peer without a pin
/// gets in, and a peer with one is refused, although its session was as strong as ever.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_multiplexer_with_a_waker_of_its_own_does_not_work() {
    for host_dials in [true, false] {
        for pinned in [false, true] {
            let key = Keypair::generate_ed25519();
            let id = key.public().to_peer_id();
            let guard = guard();
            let mut host = SwarmBuilder::with_new_identity()
                .with_tokio()
                .with_tcp(
                    tcp::Config::default(),
                    guard.tls_and_noise(),
                    OwnWaker::default,
                )
                .expect("TCP")
                .with_behaviour(|_| app(&guard))
                .expect("behaviour")
                .build();
            // Noise makes no pin. The first session with TLS makes one.
            let speaks = if pinned { Speaks::Tls } else { Speaks::Noise };
            let mut peer = peer(&key, speaks);
            if host_dials {
                let address = listen(&mut peer, TCP).await;
                host.dial(anyway(id, address)).expect("dial");
            } else {
                let address = listen(&mut host, TCP).await;
                let host_id = *host.local_peer_id();
                peer.dial(anyway(host_id, address)).expect("dial");
            }
            let mut refused = None;
            within("the second judgement", async {
                while guard.stats().suite_unknown == 0 || (pinned && refused.is_none()) {
                    tokio::select! {
                        _ = peer.select_next_some() => {}
                        event = host.select_next_some() => {
                            refused = refused.take().or(refusal(event));
                        }
                    }
                }
            })
            .await;
            if pinned {
                let (refused, was_in) = refused.expect("a refusal");
                assert!(was_in);
                assert_refused(Seen::Refused(refused), id, "unknown", STRIPPED);
            } else {
                assert!(host.is_connected(&id));
            }
            assert_stats(&guard, |stats| {
                stats.accepted = if pinned { 1 } else { 2 };
                stats.refused = u64::from(pinned);
                stats.suite_unknown = 1;
                stats.suite_weakened = u64::from(pinned);
            });
        }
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
