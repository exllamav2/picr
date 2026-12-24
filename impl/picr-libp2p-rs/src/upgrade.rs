use std::error::Error;
use std::fmt;

use libp2p::core::UpgradeInfo;
use libp2p::core::upgrade::{InboundConnectionUpgrade, OutboundConnectionUpgrade};
use libp2p::futures::future::BoxFuture;
use libp2p::futures::{AsyncRead, AsyncWrite, FutureExt};
use libp2p::{PeerId, noise, tls};
use picr_core::{EventKind, Outcome, Verdict};

use crate::{GuardedStream, PicrHandle, StreamEvidence};

/// Error returned by a PICR-wrapped security upgrade.
#[derive(Debug)]
#[non_exhaustive]
pub enum PicrError<E> {
    /// The wrapped Noise or TLS upgrade failed.
    Inner(E),
    /// The pin store refused the authenticated session. The secured
    /// stream is dropped with this error, before muxer negotiation.
    Refused {
        /// The authenticated remote peer.
        peer: PeerId,
        /// The security protocol of the session.
        protocol: String,
        /// The findings and events of the session.
        outcome: Outcome<PeerId>,
    },
}

impl<E: fmt::Display> fmt::Display for PicrError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PicrError::Inner(error) => write!(f, "security upgrade failed: {error}"),
            PicrError::Refused {
                peer,
                protocol,
                outcome,
            } => {
                write!(
                    f,
                    "PICR pin store refused session with {peer} negotiated as {protocol}"
                )?;
                let mut first = true;
                for event in &outcome.events {
                    if let EventKind::Finding { finding, action } = event.kind {
                        if first {
                            write!(f, ": ")?;
                            first = false;
                        } else {
                            write!(f, ", ")?;
                        }
                        write!(f, "{finding:?} ({action:?})")?;
                    }
                }
                if first {
                    write!(f, ": policy refusal")?;
                }
                Ok(())
            }
        }
    }
}

impl<E> Error for PicrError<E>
where
    E: Error + 'static,
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            PicrError::Inner(error) => Some(error),
            PicrError::Refused { .. } => None,
        }
    }
}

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
) -> Result<(PeerId, GuardedStream<D>), PicrError<E>>
where
    D: StreamEvidence,
{
    let id = handle.guard_id();
    if stream.observed_by() != Some(id) {
        let outcome = handle.observe(&peer, &protocol, &stream);
        if outcome.verdict == Verdict::Refuse {
            handle.log_refused_session(peer, &protocol, &outcome);
            return Err(PicrError::Refused {
                peer,
                protocol,
                outcome,
            });
        }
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
    type Error = PicrError<E>;
    type Future = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn upgrade_inbound(self, socket: C, info: Self::Info) -> Self::Future {
        let protocol = info.as_ref().to_owned();
        let inner = self.inner;
        let handle = self.handle;
        async move {
            let (peer, stream) = inner
                .upgrade_inbound(socket, info)
                .await
                .map_err(PicrError::Inner)?;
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
    type Error = PicrError<E>;
    type Future = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn upgrade_outbound(self, socket: C, info: Self::Info) -> Self::Future {
        let protocol = info.as_ref().to_owned();
        let inner = self.inner;
        let handle = self.handle;
        async move {
            let (peer, stream) = inner
                .upgrade_outbound(socket, info)
                .await
                .map_err(PicrError::Inner)?;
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

#[cfg(test)]
mod tests {
    use picr_core::{Action, AuditEvent, EventKind, Finding};

    use super::*;

    #[test]
    fn refusal_error_names_findings() {
        let peer = PeerId::random();
        let outcome = Outcome {
            verdict: Verdict::Refuse,
            events: vec![AuditEvent {
                peer,
                time: 10,
                suite: Some(0x001d),
                binding_verified: false,
                kind: EventKind::Finding {
                    finding: Finding::SuiteWeakened {
                        pinned: 3,
                        actual: 0,
                    },
                    action: Action::Refuse,
                },
            }],
        };
        let error = PicrError::<std::io::Error>::Refused {
            peer,
            protocol: "/noise".to_owned(),
            outcome,
        };

        let text = error.to_string();
        assert!(text.contains("PICR pin store refused session"));
        assert!(text.contains("/noise"));
        assert!(text.contains("SuiteWeakened"));
        assert!(text.contains("Refuse"));
    }
}
