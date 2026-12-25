use libp2p::core::UpgradeInfo;
use libp2p::core::upgrade::{InboundConnectionUpgrade, OutboundConnectionUpgrade};
use libp2p::futures::future::BoxFuture;
use libp2p::futures::{AsyncRead, AsyncWrite, FutureExt};
use libp2p::{PeerId, identity, noise, tls};

use crate::{Guard, GuardError, GuardedStream, SecurityConfigError, SecurityPair, StreamEvidence};

/// Security upgrade wrapper inserted at the transport authenticate step.
///
/// The wrapper delegates protocol advertisement and the cryptographic
/// handshake to `inner`. After the inner upgrade authenticates a peer it
/// observes exactly one session in the shared pin store. A `Refuse`
/// verdict becomes an upgrade error, so neither the muxer nor any
/// application protocol receives the connection.
///
/// The returned stream carries a mark for `guard`. A nested wrapper using
/// the same guard sees the mark through `StreamEvidence::observed_by` and
/// does not count the same handshake again. Nesting different guards is not
/// idempotent and remains an expert configuration.
#[derive(Clone)]
pub struct GuardedSecurity<U> {
    inner: U,
    guard: Guard,
}

impl<U> GuardedSecurity<U> {
    /// Wrap `inner`, so that `guard` judges every session that it secures.
    pub fn new(inner: U, guard: Guard) -> Self {
        Self { inner, guard }
    }

    /// The wrapped security upgrade.
    pub fn inner(&self) -> &U {
        &self.inner
    }

    /// The guard that judges the sessions.
    pub fn guard(&self) -> &Guard {
        &self.guard
    }
}

impl<U> UpgradeInfo for GuardedSecurity<U>
where
    U: UpgradeInfo,
{
    type Info = U::Info;
    type InfoIter = U::InfoIter;

    fn protocol_info(&self) -> Self::InfoIter {
        self.inner.protocol_info()
    }
}

#[allow(clippy::result_large_err)]
fn finish<D, E>(
    peer: PeerId,
    stream: D,
    protocol: String,
    guard: Guard,
) -> Result<(PeerId, GuardedStream<D>), GuardError<E>>
where
    D: StreamEvidence,
{
    let id = guard.guard_id();
    let mut mark = None;
    if stream.observed_by() != Some(id) {
        let outcome = guard.observe(&peer, &protocol, &stream);
        guard
            .check_verdict(peer, protocol, outcome)
            .map_err(GuardError::Refused)?;
        mark = guard.mark(peer);
    }
    Ok((peer, GuardedStream::new(stream, id).marked(mark)))
}

impl<C, U, D, E> InboundConnectionUpgrade<C> for GuardedSecurity<U>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: InboundConnectionUpgrade<C, Output = (PeerId, D), Error = E> + Send + 'static,
    U::Future: Send + 'static,
    U::Info: Send + 'static,
    D: StreamEvidence + AsyncRead + AsyncWrite + Unpin + Send + 'static,
    E: Send + 'static,
{
    type Output = (PeerId, GuardedStream<D>);
    type Error = GuardError<E>;
    type Future = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn upgrade_inbound(self, socket: C, info: Self::Info) -> Self::Future {
        let protocol = info.as_ref().to_owned();
        let inner = self.inner;
        let guard = self.guard;
        async move {
            let (peer, stream) = inner
                .upgrade_inbound(socket, info)
                .await
                .map_err(GuardError::Inner)?;
            finish(peer, stream, protocol, guard)
        }
        .boxed()
    }
}

impl<C, U, D, E> OutboundConnectionUpgrade<C> for GuardedSecurity<U>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: OutboundConnectionUpgrade<C, Output = (PeerId, D), Error = E> + Send + 'static,
    U::Future: Send + 'static,
    U::Info: Send + 'static,
    D: StreamEvidence + AsyncRead + AsyncWrite + Unpin + Send + 'static,
    E: Send + 'static,
{
    type Output = (PeerId, GuardedStream<D>);
    type Error = GuardError<E>;
    type Future = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn upgrade_outbound(self, socket: C, info: Self::Info) -> Self::Future {
        let protocol = info.as_ref().to_owned();
        let inner = self.inner;
        let guard = self.guard;
        async move {
            let (peer, stream) = inner
                .upgrade_outbound(socket, info)
                .await
                .map_err(GuardError::Inner)?;
            finish(peer, stream, protocol, guard)
        }
        .boxed()
    }
}

impl Guard {
    /// TLS and then Noise, both judged by this guard.
    ///
    /// Pass it to each call of `SwarmBuilder` that takes a security upgrade:
    /// `with_tcp`, `with_websocket` and `with_relay_client`. It takes the place of
    /// `noise::Config::new` or `(tls::Config::new, noise::Config::new)`:
    ///
    /// ```
    /// use libp2p::{SwarmBuilder, tcp, yamux};
    /// use picr_libp2p::{Guard, picr_core::PinPolicy};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let guard = Guard::new(PinPolicy::default())?;
    /// let builder = SwarmBuilder::with_new_identity().with_tokio().with_tcp(
    ///     tcp::Config::default(),
    ///     guard.tls_and_noise(),
    ///     yamux::Config::default,
    /// )?;
    /// # let _ = builder;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The guard never sees a protocol that is not wrapped. With a plain Noise
    /// beside a wrapped TLS, an attacker in the middle can move a session to Noise,
    /// and no pin stops it. This wraps both, so neither can be forgotten.
    pub fn tls_and_noise(
        &self,
    ) -> impl Fn(
        &identity::Keypair,
    ) -> Result<
        GuardedSecurity<SecurityPair<tls::Config, noise::Config>>,
        SecurityConfigError,
    >
    + Clone
    + Send
    + Sync
    + 'static
    + use<> {
        let guard = self.clone();
        move |identity| {
            let tls = tls::Config::new(identity).map_err(SecurityConfigError::Tls)?;
            let noise = noise::Config::new(identity).map_err(SecurityConfigError::Noise)?;
            Ok(GuardedSecurity::new(
                SecurityPair::new(tls, noise),
                guard.clone(),
            ))
        }
    }
}

/// Convenience constructor for a wrapped Noise upgrade.
pub fn noise_config(
    identity: &libp2p::identity::Keypair,
    guard: Guard,
) -> Result<GuardedSecurity<noise::Config>, noise::Error> {
    Ok(GuardedSecurity::new(noise::Config::new(identity)?, guard))
}

/// Convenience constructor for a wrapped TLS upgrade.
pub fn tls_config(
    identity: &libp2p::identity::Keypair,
    guard: Guard,
) -> Result<GuardedSecurity<tls::Config>, tls::certificate::GenError> {
    Ok(GuardedSecurity::new(tls::Config::new(identity)?, guard))
}
