use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use libp2p::futures::future::Either;
use libp2p::futures::{AsyncRead, AsyncWrite};
use picr_core::SuiteId;

use crate::GuardId;

/// Evidence a secured stream can supply after authentication.
///
/// rust-libp2p does not expose the negotiated security protocol on its
/// stream types. The wrapper gets that protocol id from the upgrade
/// negotiation step instead. This trait exists for the one suite fact
/// that is only visible on the secured stream: the TLS key exchange
/// group. Implementations for custom stream types can report the same
/// fact when their security transport exposes it.
pub trait SessionEvidence {
    /// The negotiated TLS key exchange group as an IANA u16 codepoint,
    /// or None when the stream is not TLS or the stack cannot report it.
    fn tls_group(&self) -> Option<SuiteId> {
        None
    }

    /// The guard that already observed this session, if the stream carries
    /// that mark. Wrappers use this to make nesting with the same guard
    /// idempotent. A stream can carry only the outermost mark; nesting
    /// different guards is configuration for experts, not a multi-store
    /// session identity.
    fn observed_by(&self) -> Option<GuardId> {
        None
    }
}

/// A secured stream marked with the guard that observed its session.
///
/// The wrapper forwards I/O and suite evidence to `inner`. It exists so a
/// nested `PicrSecurity` or `CheckedSecurity` with the same handle can skip a
/// duplicate pin-store observation while preserving the original stream.
pub struct GuardedStream<D> {
    inner: D,
    observed_by: GuardId,
}

impl<D> GuardedStream<D> {
    pub(crate) fn new(inner: D, observed_by: GuardId) -> Self {
        Self { inner, observed_by }
    }

    /// The wrapped stream.
    pub fn get_ref(&self) -> &D {
        &self.inner
    }

    /// The wrapped stream, mutably.
    pub fn get_mut(&mut self) -> &mut D {
        &mut self.inner
    }

    /// Unwrap the stream. The observation mark belongs to this wrapper and
    /// is deliberately not applied to the unwrapped value.
    pub fn into_inner(self) -> D {
        self.inner
    }
}

impl<D> SessionEvidence for GuardedStream<D>
where
    D: SessionEvidence,
{
    fn tls_group(&self) -> Option<SuiteId> {
        self.inner.tls_group()
    }

    fn observed_by(&self) -> Option<GuardId> {
        Some(self.observed_by)
    }
}

impl<D> AsyncRead for GuardedStream<D>
where
    D: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<D> AsyncWrite for GuardedStream<D>
where
    D: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_close(cx)
    }
}

impl<T> SessionEvidence for libp2p::noise::Output<T> {}

impl<T> SessionEvidence for libp2p::tls::TlsStream<T> {
    fn tls_group(&self) -> Option<SuiteId> {
        self.get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|group| u16::from(group.name()))
    }
}

impl<A, B> SessionEvidence for Either<A, B>
where
    A: SessionEvidence,
    B: SessionEvidence,
{
    fn tls_group(&self) -> Option<SuiteId> {
        match self {
            Either::Left(stream) => stream.tls_group(),
            Either::Right(stream) => stream.tls_group(),
        }
    }

    fn observed_by(&self) -> Option<GuardId> {
        match self {
            Either::Left(stream) => stream.observed_by(),
            Either::Right(stream) => stream.observed_by(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Group(SuiteId);
    impl SessionEvidence for Group {
        fn tls_group(&self) -> Option<SuiteId> {
            Some(self.0)
        }
    }

    struct NoGroup;
    impl SessionEvidence for NoGroup {}

    #[test]
    fn either_delegates_tls_group() {
        assert_eq!(
            Either::<Group, NoGroup>::Left(Group(0x11ec)).tls_group(),
            Some(0x11ec)
        );
        assert_eq!(
            Either::<NoGroup, Group>::Right(Group(0x001d)).tls_group(),
            Some(0x001d)
        );
        assert_eq!(Either::<NoGroup, NoGroup>::Left(NoGroup).tls_group(), None);
    }
}
