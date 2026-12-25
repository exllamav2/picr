use std::collections::{HashSet, VecDeque};
use std::task::{Context, Poll};

use libp2p::core::Endpoint;
use libp2p::core::transport::PortUse;
use libp2p::core::upgrade::DeniedUpgrade;
use libp2p::multiaddr::Protocol;
use libp2p::swarm::handler::ConnectionEvent;
use libp2p::swarm::{
    CloseConnection, ConnectionDenied, ConnectionHandler, ConnectionHandlerEvent, ConnectionId,
    FromSwarm, NetworkBehaviour, SubstreamProtocol, THandler, THandlerInEvent, THandlerOutEvent,
    ToSwarm,
};
use libp2p::{Multiaddr, PeerId};

use crate::guard::ADVICE_UNGUARDED;
use crate::marks::{Claim, Search};
use crate::{Guard, RefusedError};

/// A behaviour that judges the connections which no wrapped upgrade or transport
/// has judged.
///
/// Put it into the behaviour of the swarm, with the guard of the transports. It
/// finds what the program forgot to wrap:
///
/// - **QUIC, WebRTC and WebTransport** secure themselves and cannot say which key
///   exchange they used. Their sessions are unobservable: the global floor, the
///   static pin of the peer and `on_unknown_suite` apply, and the learned pin is
///   neither read nor written (spec section 7.2 rule 8).
/// - **Every other connection** comes from a security protocol that is not
///   wrapped. libp2p does not say which one ran, so it can be plaintext, which does
///   not prove who the peer is. Such a session counts as level 0 against every pin
///   of the peer that it claims, and it never changes a pin (spec section 7.6). The
///   log says once for each transport that such a connection was accepted.
///
/// A connection that the guard has judged already is not judged again.
///
/// ```
/// use libp2p::swarm::NetworkBehaviour;
/// use libp2p::{SwarmBuilder, ping, tcp, yamux};
/// use picr_libp2p::{Guard, picr_core::PinPolicy};
///
/// #[derive(NetworkBehaviour)]
/// struct MyBehaviour {
///     // The first field: libp2p asks the behaviours in this order.
///     picr: picr_libp2p::Behaviour,
///     ping: ping::Behaviour,
/// }
///
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let guard = Guard::new(PinPolicy::default())?;
/// let swarm = SwarmBuilder::with_new_identity()
///     .with_tokio()
///     .with_tcp(
///         tcp::Config::default(),
///         guard.tls_and_noise(),
///         yamux::Config::default,
///     )?
///     .with_behaviour(|_| MyBehaviour {
///         picr: picr_libp2p::Behaviour::new(guard.clone()),
///         ping: ping::Behaviour::default(),
///     })?
///     .build();
/// # drop(swarm);
/// # Ok(())
/// # }
/// ```
///
/// Nearly every refusal comes at once. The connection then never becomes part of the
/// swarm: no protocol handler runs, and the other behaviours only see a connection
/// that failed. The program gets a `DialError::Denied` or a `ListenError::Denied`, and
/// [`RefusedError::find`] finds the refusal in it. The first point below has the
/// exception.
///
/// # What it needs
///
/// **Yamux**, and an executor with one task for each connection, as `SwarmBuilder` has
/// it. It does not work with `libp2p-mplex`, or with any other multiplexer that polls
/// the connection with a waker of its own: it would refuse every peer that has a pin.
/// With such a multiplexer, leave the behaviour out and wrap every security protocol.
///
/// # What it cannot do
///
/// - **Two sessions with one peer at the same moment.** libp2p does not say which
///   of them became the connection. If the guard has judged one, and the other one
///   is finished before the first has its connection, this lets the other in. It
///   knows better as soon as the first connection runs. Then it judges the other
///   one, closes it if a pin or floor says so, and its event is the refusal.
///   Protocol handlers can run until then. A session that somebody holds open
///   before it is finished does not have this effect.
/// - **A swarm that stands still.** Swarms that share a guard share what it knows
///   about sessions. If one of them has a finished session and the program does not
///   poll that swarm, an unjudged connection with the same peer can stay open in
///   another one for all that time. So poll every swarm.
/// - **Another address.** A refusal here comes after the dial has chosen this
///   connection, so libp2p does not try the other addresses of the peer. A wrapped
///   upgrade refuses earlier.
/// - **`/dnsaddr` addresses.** They do not say which transport was used, whatever
///   follows the name. So a QUIC connection to such an address counts as one that is
///   not wrapped, unless it comes from [`quic_transport`](crate::quic_transport).
///
/// So wrap all you can, and let this find the rest.
pub struct Behaviour {
    guard: Guard,
    actions: VecDeque<ToSwarm<RefusedError, ()>>,
    /// The transports that the log has named.
    named: HashSet<&'static str>,
}

/// What the addresses of a connection say about its transport.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Transport {
    name: &'static str,
    secures_itself: bool,
}

impl Transport {
    /// Other peers can choose the address, and some transports ignore parts of it:
    /// TCP all that comes before the last IP address, a relay all that comes after
    /// `/p2p-circuit`. So only the last protocol counts, and a relayed connection
    /// never secures itself. Neither does one to a `/dnsaddr` name: it can lead to
    /// any transport, whatever the address says after the name.
    fn of(address: &Multiaddr) -> Self {
        let mut last = None;
        for protocol in address {
            match protocol {
                Protocol::P2p(_) | Protocol::Certhash(_) => {}
                Protocol::P2pCircuit | Protocol::Dnsaddr(_) => {
                    last = Some(protocol);
                    break;
                }
                _ => last = Some(protocol),
            }
        }
        Self {
            name: last.as_ref().map_or("unknown", Protocol::tag),
            secures_itself: matches!(
                last,
                Some(
                    Protocol::Quic
                        | Protocol::QuicV1
                        | Protocol::WebTransport
                        | Protocol::WebRTC
                        | Protocol::WebRTCDirect
                )
            ),
        }
    }
}

impl Behaviour {
    /// `guard` must be a clone of the guard that the transports of this swarm
    /// have. Make the behaviour before the swarm has connections.
    pub fn new(guard: Guard) -> Self {
        guard.marks().want();
        Self {
            guard,
            actions: VecDeque::new(),
            named: HashSet::new(),
        }
    }

    /// The guard that judges the connections.
    pub fn guard(&self) -> &Guard {
        &self.guard
    }

    fn connection(
        &mut self,
        peer: PeerId,
        transport: Transport,
    ) -> Result<Handler, ConnectionDenied> {
        // The guard can have judged this connection. Its handler finds out.
        if let Some(search) = self.guard.marks().search(peer) {
            return Ok(Handler(Some((search, transport))));
        }
        self.judge(peer, transport).map_err(ConnectionDenied::new)?;
        Ok(Handler(None))
    }

    #[allow(clippy::result_large_err)]
    fn judge(&mut self, peer: PeerId, transport: Transport) -> Result<(), RefusedError> {
        let Transport {
            name,
            secures_itself,
        } = transport;
        if secures_itself {
            if !self.guard.observe_unguarded_transports() {
                return Ok(());
            }
            let outcome = self.guard.observe_unobservable(&peer);
            return self.guard.check_verdict(peer, name.to_owned(), outcome);
        }
        self.guard.check_unguarded(peer)?;
        if self.named.insert(name) {
            tracing::warn!(
                transport = name,
                advice = ADVICE_UNGUARDED,
                "picr: no guard wraps the security protocol of a connection"
            );
        }
        Ok(())
    }
}

impl NetworkBehaviour for Behaviour {
    type ConnectionHandler = Handler;
    /// The refusal of a connection that was let in at first. The connection is
    /// closed.
    type ToSwarm = RefusedError;

    fn handle_established_inbound_connection(
        &mut self,
        _: ConnectionId,
        peer: PeerId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        let remote = Transport::of(remote_addr);
        let transport = if remote.secures_itself {
            remote
        } else {
            Transport::of(local_addr)
        };
        self.connection(peer, transport)
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: ConnectionId,
        peer: PeerId,
        addr: &Multiaddr,
        _: Endpoint,
        _: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.connection(peer, Transport::of(addr))
    }

    fn on_swarm_event(&mut self, _: FromSwarm) {}

    fn on_connection_handler_event(
        &mut self,
        peer_id: PeerId,
        connection: ConnectionId,
        Unjudged(transport): THandlerOutEvent<Self>,
    ) {
        if let Err(refused) = self.judge(peer_id, transport) {
            self.actions.push_back(ToSwarm::CloseConnection {
                peer_id,
                connection: CloseConnection::One(connection),
            });
            self.actions.push_back(ToSwarm::GenerateEvent(refused));
        }
    }

    fn poll(&mut self, _: &mut Context<'_>) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        self.actions.pop_front().map_or(Poll::Pending, Poll::Ready)
    }
}

/// The handler of a connection. It has no protocol. If the behaviour cannot say
/// whether the guard has judged this connection, the handler finds out.
#[derive(Debug)]
pub struct Handler(Option<(Search, Transport)>);

/// The guard has not judged this connection.
#[derive(Debug)]
pub struct Unjudged(Transport);

impl ConnectionHandler for Handler {
    /// The behaviour sends nothing. A type without values would give the program a
    /// warning about unreachable code in `#[derive(NetworkBehaviour)]`.
    type FromBehaviour = ();
    type ToBehaviour = Unjudged;
    type InboundProtocol = DeniedUpgrade;
    type OutboundProtocol = DeniedUpgrade;
    type InboundOpenInfo = ();
    type OutboundOpenInfo = ();

    fn listen_protocol(&self) -> SubstreamProtocol<Self::InboundProtocol> {
        SubstreamProtocol::new(DeniedUpgrade, ())
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<ConnectionHandlerEvent<Self::OutboundProtocol, (), Self::ToBehaviour>> {
        let Some((search, transport)) = &self.0 else {
            return Poll::Pending;
        };
        let (claim, transport) = (search.claim(cx.waker()), *transport);
        if claim == Claim::Later {
            return Poll::Pending;
        }
        self.0 = None;
        if claim == Claim::Judged {
            return Poll::Pending;
        }
        Poll::Ready(ConnectionHandlerEvent::NotifyBehaviour(Unjudged(transport)))
    }

    fn on_behaviour_event(&mut self, (): Self::FromBehaviour) {}

    fn on_connection_event(
        &mut self,
        _: ConnectionEvent<Self::InboundProtocol, Self::OutboundProtocol>,
    ) {
    }
}

#[cfg(test)]
mod tests {
    use picr_core::PinPolicy;

    use super::*;

    const TCP: Transport = Transport {
        name: "tcp",
        secures_itself: false,
    };

    /// A program that forgot to wrap a protocol learns it from the first connection,
    /// and not only when an attacker uses the hole.
    #[test]
    fn the_log_names_each_transport_that_nobody_wraps_once() {
        let (subscriber, lines) = crate::guard::testlog::capture();
        let _default = tracing::subscriber::set_default(subscriber);
        let guard = Guard::new(PinPolicy::default()).unwrap();
        let mut behaviour = Behaviour::new(guard);
        let line = |transport: &str| {
            format!(
                "WARN message=picr: no guard wraps the security protocol of a connection \
                 transport={transport:?} advice=\"wrap every security protocol, and leave out \
                 those that do not prove who the peer is, such as plaintext\""
            )
        };
        let ws = Transport { name: "ws", ..TCP };
        for transport in [TCP, ws, TCP, ws] {
            assert!(behaviour.judge(PeerId::random(), transport).is_ok());
        }
        assert_eq!(*lines.lock().unwrap(), [line("tcp"), line("ws")]);
    }

    /// The refusal has a line of its own, with the same advice.
    #[test]
    fn a_refused_connection_does_not_use_up_the_line_of_its_transport() {
        let (subscriber, lines) = crate::guard::testlog::capture();
        let _default = tracing::subscriber::set_default(subscriber);
        let guard = Guard::new(PinPolicy::default()).unwrap();
        let peer = PeerId::random();
        guard.set_static_pin(peer, 1).unwrap();
        let mut behaviour = Behaviour::new(guard);
        assert!(behaviour.judge(peer, TCP).is_err());
        assert!(behaviour.judge(PeerId::random(), TCP).is_ok());
        let lines = lines.lock().unwrap();
        assert!(lines[0].contains("picr: refused session"), "{lines:?}");
        assert!(lines[1].contains("picr: no guard wraps"), "{lines:?}");
        assert_eq!(lines.len(), 2);
    }

    #[test]
    fn only_the_last_protocol_of_an_address_names_the_transport() {
        let peer = PeerId::random();
        for (address, name, secures_itself) in [
            ("/ip4/1.2.3.4/tcp/1", "tcp", false),
            ("/ip4/1.2.3.4/tcp/1/p2p/PEER", "tcp", false),
            ("/ip6/::1/tcp/1/ws", "ws", false),
            ("/dns/example.com/tcp/1/tls/ws/p2p/PEER", "ws", false),
            ("/ip4/1.2.3.4/udp/1/quic-v1", "quic-v1", true),
            ("/dns/example.com/udp/1/quic-v1/p2p/PEER", "quic-v1", true),
            ("/ip4/1.2.3.4/udp/1/quic", "quic", true),
            ("/ip4/1.2.3.4/udp/1/webrtc-direct", "webrtc-direct", true),
            (
                "/ip4/1.2.3.4/udp/1/quic-v1/webtransport/certhash/uEiDDq4_xNyDorZBH3TlGazyJdOWSwvo4PUo5YHFMrvDE8g/p2p/PEER",
                "webtransport",
                true,
            ),
            // TCP ignores all that comes before the last IP address.
            ("/ip4/1.1.1.1/udp/1/quic-v1/ip4/1.2.3.4/tcp/1", "tcp", false),
            (
                "/ip4/1.1.1.1/udp/1/quic-v1/ip4/1.2.3.4/tcp/1/ws",
                "ws",
                false,
            ),
            // The relay is reached over QUIC, but the connection is not QUIC. The
            // relay ignores what follows.
            (
                "/ip4/1.2.3.4/udp/1/quic-v1/p2p/PEER/p2p-circuit",
                "p2p-circuit",
                false,
            ),
            (
                "/ip4/1.2.3.4/udp/1/quic-v1/p2p/PEER/p2p-circuit/p2p/PEER",
                "p2p-circuit",
                false,
            ),
            (
                "/ip4/1.2.3.4/tcp/1/p2p/PEER/p2p-circuit/ip4/1.2.3.4/udp/1/quic-v1/p2p/PEER",
                "p2p-circuit",
                false,
            ),
            // The name can stand for any transport.
            ("/dnsaddr/example.com/p2p/PEER", "dnsaddr", false),
            ("/dnsaddr/example.com/quic-v1/p2p/PEER", "dnsaddr", false),
            ("/dnsaddr/example.com/udp/1/quic-v1", "dnsaddr", false),
            ("/memory/1", "memory", false),
            ("/p2p/PEER", "unknown", false),
            ("", "unknown", false),
        ] {
            let address: Multiaddr = address
                .replace("PEER", &peer.to_string())
                .parse()
                .expect("an address");
            let expected = Transport {
                name,
                secures_itself,
            };
            assert_eq!(Transport::of(&address), expected, "{address}");
        }
    }

    /// `/dnsaddr/example.com/quic-v1` stands for the addresses of this name that end
    /// in `/quic-v1`. libp2p compares only bytes, and TCP port 52483 is the same two.
    #[test]
    fn a_name_with_quic_after_it_can_lead_to_tcp() {
        let tcp: Multiaddr = "/ip4/1.2.3.4/tcp/52483".parse().expect("an address");
        assert!(tcp.ends_with(&Protocol::QuicV1.into()));
    }
}
