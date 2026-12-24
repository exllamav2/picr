use std::convert::Infallible;
use std::error::Error;
use std::future::Future;

use libp2p::PeerId;
use libp2p::core::{ConnectedPoint, Transport};
use picr_core::Verdict;

use crate::{PicrError, PicrHandle};

/// Either the underlying self-securing transport error or a PICR policy
/// refusal.
pub type SelfSecuringTransportError<E> = either::Either<E, PicrError<Infallible>>;

/// Apply the shared pin store to any transport that authenticates the peer in
/// its own handshake but cannot report which key-exchange suite ran.
///
/// The wrapped transport output must be `(PeerId, connection)`. Observation
/// happens inside the transport upgrade, after authentication and before the
/// swarm can register the connection. Every session is observed exactly once
/// as unobservable when the handle's `observe_unguarded_transports` setting is
/// enabled (the default), so floors, static pins and `on_unknown_suite` apply.
/// A refusal is the transport upgrade error and drops the connection object.
/// Disabling the setting is an explicit opt-out: the pin store is not called.
///
/// `protocol_id` is only diagnostic text in the refusal error. Pass the
/// transport's libp2p protocol id, for example `webrtc-direct`.
///
/// Wire bytes can reach the local transport stack before this policy decision.
/// The guarantee is refusal before normal libp2p swarm registration and
/// protocol-handler dispatch, not prevention of wire input.
#[allow(clippy::type_complexity)]
pub fn self_securing_transport<T, C>(
    transport: T,
    handle: PicrHandle,
    protocol_id: &'static str,
) -> impl Transport<
    Output = (PeerId, C),
    Error = SelfSecuringTransportError<T::Error>,
    Dial = impl Future<Output = Result<(PeerId, C), SelfSecuringTransportError<T::Error>>>
           + Send
           + 'static,
    ListenerUpgrade = impl Future<Output = Result<(PeerId, C), SelfSecuringTransportError<T::Error>>>
                      + Send
                      + 'static,
> + Send
+ Unpin
+ 'static
where
    T: Transport<Output = (PeerId, C)> + Send + Unpin + 'static,
    T::Dial: Send + 'static,
    T::ListenerUpgrade: Send + 'static,
    T::Error: Error + Send + Sync + 'static,
    C: Send + 'static,
{
    self_securing_transport_with_protocol(transport, handle, move |_| protocol_id)
}

#[allow(clippy::type_complexity)]
pub(crate) fn self_securing_transport_with_protocol<T, C, P>(
    transport: T,
    handle: PicrHandle,
    protocol_id: P,
) -> impl Transport<
    Output = (PeerId, C),
    Error = SelfSecuringTransportError<T::Error>,
    Dial = impl Future<Output = Result<(PeerId, C), SelfSecuringTransportError<T::Error>>>
           + Send
           + 'static,
    ListenerUpgrade = impl Future<Output = Result<(PeerId, C), SelfSecuringTransportError<T::Error>>>
                      + Send
                      + 'static,
> + Send
+ Unpin
+ 'static
where
    T: Transport<Output = (PeerId, C)> + Send + Unpin + 'static,
    T::Dial: Send + 'static,
    T::ListenerUpgrade: Send + 'static,
    T::Error: Error + Send + Sync + 'static,
    C: Send + 'static,
    P: Fn(&ConnectedPoint) -> &'static str + Clone + Send + Sync + 'static,
{
    transport.and_then(move |(peer, connection), endpoint| {
        let protocol = protocol_id(&endpoint).to_owned();
        let handle = handle.clone();
        async move {
            if handle.observe_unguarded_transports() {
                let outcome = handle.observe_unobservable(&peer);
                if outcome.verdict == Verdict::Refuse {
                    handle.log_refused_session(peer, &protocol, &outcome);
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
