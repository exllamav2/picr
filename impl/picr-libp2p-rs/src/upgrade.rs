use libp2p::core::UpgradeInfo;
use libp2p::core::upgrade::{InboundConnectionUpgrade, OutboundConnectionUpgrade};
use libp2p::futures::future::BoxFuture;
use libp2p::futures::{AsyncRead, AsyncWrite, FutureExt};
use libp2p::{PeerId, noise, tls};

use crate::{GuardError, GuardedStream, PicrHandle, StreamEvidence};

/// Security upgrade wrapper inserted at the transport authenticate step.
///
/// The wrapper delegates protocol advertisement and the cryptographic
/// handshake to `inner`. After the inner upgrade authenticates a peer it
/// observes exactly one session in the shared pin store. A `Refuse`
/// verdict becomes an upgrade error, so neither the muxer nor any
/// application protocol receives the connection.
///
/// The returned stream carries a mark for `handle`. A nested wrapper using
/// the same handle sees the mark through `StreamEvidence::observed_by` and
/// does not count the same handshake again. Nesting different handles is not
/// idempotent and remains an expert configuration.
#[derive(Clone)]
pub struct PicrSecurity<U> {
    inner: U,
    handle: PicrHandle,
}

impl<U> PicrSecurity<U> {
    /// Wrap `inner`, so that `handle` judges every session that it secures.
    pub fn new(inner: U, handle: PicrHandle) -> Self {
        Self { inner, handle }
    }

    /// The wrapped security upgrade.
    pub fn inner(&self) -> &U {
        &self.inner
    }

    /// The handle that judges the sessions.
    pub fn handle(&self) -> &PicrHandle {
        &self.handle
    }
}

impl<U> UpgradeInfo for PicrSecurity<U>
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
    handle: PicrHandle,
) -> Result<(PeerId, GuardedStream<D>), GuardError<E>>
where
    D: StreamEvidence,
{
    let id = handle.guard_id();
    if stream.observed_by() != Some(id) {
        let outcome = handle.observe(&peer, &protocol, &stream);
        handle
            .check_verdict(peer, protocol, outcome)
            .map_err(GuardError::Refused)?;
    }
    Ok((peer, GuardedStream::new(stream, id)))
}

impl<C, U, D, E> InboundConnectionUpgrade<C> for PicrSecurity<U>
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
        let handle = self.handle;
        async move {
            let (peer, stream) = inner
                .upgrade_inbound(socket, info)
                .await
                .map_err(GuardError::Inner)?;
            finish(peer, stream, protocol, handle)
        }
        .boxed()
    }
}

impl<C, U, D, E> OutboundConnectionUpgrade<C> for PicrSecurity<U>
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
        let handle = self.handle;
        async move {
            let (peer, stream) = inner
                .upgrade_outbound(socket, info)
                .await
                .map_err(GuardError::Inner)?;
            finish(peer, stream, protocol, handle)
        }
        .boxed()
    }
}

/// Convenience constructor for a wrapped Noise upgrade.
pub fn noise_config(
    identity: &libp2p::identity::Keypair,
    handle: PicrHandle,
) -> Result<PicrSecurity<noise::Config>, noise::Error> {
    Ok(PicrSecurity::new(noise::Config::new(identity)?, handle))
}

/// Convenience constructor for a wrapped TLS upgrade.
pub fn tls_config(
    identity: &libp2p::identity::Keypair,
    handle: PicrHandle,
) -> Result<PicrSecurity<tls::Config>, tls::certificate::GenError> {
    Ok(PicrSecurity::new(tls::Config::new(identity)?, handle))
}
