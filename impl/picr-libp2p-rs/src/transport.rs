use std::error::Error;
use std::future::Future;

use either::Either;
use libp2p::PeerId;
use libp2p::core::{ConnectedPoint, Transport};

use crate::{Guard, GuardError, GuardedConnection};

/// Apply the shared pin store to any transport that authenticates the peer in
/// its own handshake but cannot report which key-exchange suite ran.
///
/// The wrapped transport output must be `(PeerId, connection)`. Observation
/// happens inside the transport upgrade, after authentication and before the
/// swarm can register the connection. Every session is observed exactly once
/// as unobservable when the guard's `observe_unguarded_transports` setting is
/// enabled (the default), so floors, static pins and `on_unknown_suite` apply.
/// A refusal is the transport upgrade error and drops the connection object.
/// Disabling the setting is an explicit opt-out: the pin store is not called.
///
/// The connection comes back as a [`GuardedConnection`], which shows a
/// [`Behaviour`](crate::Behaviour) of the same guard that it has been judged.
///
/// `protocol_id` is the name of the transport in the refusal error and in the log,
/// for example `webrtc-direct`.
///
/// Wire bytes can reach the local transport stack before this policy decision.
/// The guarantee is refusal before normal libp2p swarm registration and
/// protocol-handler dispatch, not prevention of wire input.
#[allow(clippy::type_complexity)]
pub fn self_securing_transport<T, C>(
    transport: T,
    guard: Guard,
    protocol_id: &'static str,
) -> impl Transport<
    Output = (PeerId, GuardedConnection<C>),
    Error = GuardError<T::Error>,
    Dial = impl Future<Output = Result<(PeerId, GuardedConnection<C>), GuardError<T::Error>>>
           + Send
           + 'static,
    ListenerUpgrade = impl Future<Output = Result<(PeerId, GuardedConnection<C>), GuardError<T::Error>>>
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
    self_securing_transport_with_protocol(transport, guard, move |_| protocol_id)
}

#[allow(clippy::type_complexity)]
pub(crate) fn self_securing_transport_with_protocol<T, C, P>(
    transport: T,
    guard: Guard,
    protocol_id: P,
) -> impl Transport<
    Output = (PeerId, GuardedConnection<C>),
    Error = GuardError<T::Error>,
    Dial = impl Future<Output = Result<(PeerId, GuardedConnection<C>), GuardError<T::Error>>>
           + Send
           + 'static,
    ListenerUpgrade = impl Future<Output = Result<(PeerId, GuardedConnection<C>), GuardError<T::Error>>>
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
    transport
        .and_then(move |(peer, connection), endpoint| {
            let protocol = protocol_id(&endpoint).to_owned();
            let guard = guard.clone();
            async move {
                if guard.observe_unguarded_transports() {
                    let outcome = guard.observe_unobservable(&peer);
                    guard.check_verdict(peer, protocol, outcome)?;
                }
                let mark = guard.mark(peer);
                Ok((peer, GuardedConnection::new(connection, mark)))
            }
        })
        .map_err(|error| match error {
            Either::Left(error) => GuardError::Inner(error),
            Either::Right(refused) => GuardError::Refused(refused),
        })
}
