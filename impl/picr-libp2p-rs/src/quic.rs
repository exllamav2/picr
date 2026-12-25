use libp2p::core::ConnectedPoint;
use libp2p::core::Transport;
use libp2p::multiaddr::Protocol;
use libp2p::{PeerId, quic as libp2p_quic};

use crate::transport::self_securing_transport_with_protocol;
use crate::{Guard, GuardError, GuardedConnection};

/// The authenticated peer and multiplexed QUIC connection produced by the
/// guarded QUIC transport.
pub type QuicOutput = (PeerId, GuardedConnection<libp2p_quic::Connection>);

/// A QUIC transport that applies the shared pin store after QUIC has
/// authenticated the peer and before the swarm can register the connection.
///
/// quinn does not expose the negotiated TLS key-exchange group through a
/// stable public API, and libp2p-quic does not expose the inner quinn
/// connection. This transport therefore never guesses a suite. When the
/// guard's `observe_unguarded_transports` setting is enabled, which is the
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
    guard: Guard,
) -> impl Transport<
    Output = QuicOutput,
    Error = GuardError<libp2p_quic::Error>,
    Dial = impl std::future::Future<Output = Result<QuicOutput, GuardError<libp2p_quic::Error>>>
           + Send
           + 'static,
    ListenerUpgrade = impl std::future::Future<
        Output = Result<QuicOutput, GuardError<libp2p_quic::Error>>,
    > + Send
                      + 'static,
> + Send
+ Unpin
+ 'static {
    self_securing_transport_with_protocol(
        libp2p_quic::tokio::Transport::new(config),
        guard,
        quic_protocol_id,
    )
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
        "quic"
    } else {
        "quic-v1"
    }
}
