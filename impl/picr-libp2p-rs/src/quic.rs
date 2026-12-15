use std::convert::Infallible;
use std::future::Future;

use libp2p::core::ConnectedPoint;
use libp2p::core::Transport;
use libp2p::multiaddr::Protocol;
use libp2p::{PeerId, quic as libp2p_quic};
use picr_core::Verdict;

use crate::{PicrError, PicrHandle};

/// The authenticated peer and multiplexed QUIC connection produced by the
/// guarded QUIC transport.
pub type QuicOutput = (PeerId, libp2p_quic::Connection);

/// Either the underlying QUIC transport error or a PICR policy refusal.
pub type QuicTransportError = either::Either<libp2p_quic::Error, PicrError<Infallible>>;

/// A QUIC transport that applies the shared pin store after QUIC has
/// authenticated the peer and before the swarm can register the connection.
///
/// quinn does not expose the negotiated TLS key-exchange group through a
/// stable public API, and libp2p-quic does not expose the inner quinn
/// connection. This transport therefore never guesses a suite. When the
/// handle's `observe_unguarded_transports` setting is enabled, which is the
/// default, each session is observed exactly once with `suite: None`, so
/// floors, static pins and `on_unknown_suite` apply. A `Refuse` verdict is
/// the transport upgrade error, so the connection object is dropped before
/// the swarm registers it. Disabling the setting is an explicit opt-out: the
/// pin store is not called and QUIC remains unguarded.
///
/// QUIC packets and stream bytes can reach the local QUIC stack before this
/// policy decision. The guarantee is refusal before normal libp2p swarm
/// registration and protocol-handler dispatch, not prevention of wire input.
pub fn quic_transport(
    config: libp2p_quic::Config,
    handle: PicrHandle,
) -> impl Transport<
    Output = QuicOutput,
    Error = QuicTransportError,
    Dial = impl Future<Output = Result<QuicOutput, QuicTransportError>> + Send + 'static,
    ListenerUpgrade = impl Future<Output = Result<QuicOutput, QuicTransportError>> + Send + 'static,
> + Send
+ Unpin
+ 'static {
    libp2p_quic::tokio::Transport::new(config).and_then(move |(peer, connection), endpoint| {
        let protocol = quic_protocol_id(&endpoint).to_owned();
        async move {
            if handle.observe_unguarded_transports() {
                let outcome = handle.observe_unknown_suite(&peer);
                if outcome.verdict == Verdict::Refuse {
                    return Err(PicrError::<Infallible>::Refused {
                        peer,
                        protocol,
                        outcome,
                    });
                }
            }
            Ok((peer, connection))
        }
    })
}

fn quic_protocol_id(endpoint: &ConnectedPoint) -> &'static str {
    let address = match endpoint {
        ConnectedPoint::Dialer { address, .. } => address,
        ConnectedPoint::Listener { send_back_addr, .. } => send_back_addr,
    };
    if address
        .iter()
        .any(|protocol| matches!(protocol, Protocol::Quic))
    {
        "/quic"
    } else {
        "/quic-v1"
    }
}
