use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use libp2p::core::muxing::{StreamMuxer, StreamMuxerEvent};
use libp2p::futures::future::Either;
use libp2p::futures::{AsyncRead, AsyncWrite};
use picr_core::SuiteId;

use crate::GuardId;
use crate::marks::StreamMark;

/// Evidence a secured stream can supply after authentication.
///
/// rust-libp2p does not expose the negotiated security protocol on its
/// stream types. The wrapper gets that protocol id from the upgrade
/// negotiation step instead. This trait exists for the one suite fact
/// that is only visible on the secured stream: the TLS key exchange
/// group. Implementations for custom stream types can report the same
/// fact when their security transport exposes it.
pub trait StreamEvidence {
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
/// nested `GuardedSecurity` or `CheckedSecurity` with the same guard can skip a
/// duplicate pin-store observation while preserving the original stream.
pub struct GuardedStream<D> {
    inner: D,
    observed_by: GuardId,
    /// Lets `Behaviour` find this session again. Only the wrapper that has
    /// judged it has one, and only in a host with that behaviour.
    mark: Option<StreamMark>,
}

impl<D> GuardedStream<D> {
    pub(crate) fn new(inner: D, observed_by: GuardId) -> Self {
        Self {
            inner,
            observed_by,
            mark: None,
        }
    }

    pub(crate) fn marked(self, mark: Option<StreamMark>) -> Self {
        Self { mark, ..self }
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
    /// is deliberately not applied to the unwrapped value. So a
    /// [`Behaviour`](crate::Behaviour) takes a connection over the unwrapped
    /// stream for one that no guard has judged.
    pub fn into_inner(self) -> D {
        self.inner
    }
}

impl<D> StreamEvidence for GuardedStream<D>
where
    D: StreamEvidence,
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
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        StreamMark::polled(&mut self.mark, cx, result.is_pending());
        result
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
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        StreamMark::polled(&mut self.mark, cx, result.is_pending());
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.inner).poll_flush(cx);
        StreamMark::polled(&mut self.mark, cx, result.is_pending());
        result
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.inner).poll_close(cx);
        StreamMark::polled(&mut self.mark, cx, result.is_pending());
        result
    }
}

/// A connection of a transport that secures itself, such as QUIC, after a guard
/// has judged it.
///
/// It only passes everything on to `inner`. It lets a
/// [`Behaviour`](crate::Behaviour) with the same guard see that this connection
/// has been judged.
#[derive(Debug)]
pub struct GuardedConnection<C> {
    inner: C,
    mark: Option<StreamMark>,
}

impl<C> GuardedConnection<C> {
    pub(crate) fn new(inner: C, mark: Option<StreamMark>) -> Self {
        Self { inner, mark }
    }

    /// The wrapped connection.
    pub fn get_ref(&self) -> &C {
        &self.inner
    }

    /// The wrapped connection, mutably.
    pub fn get_mut(&mut self) -> &mut C {
        &mut self.inner
    }

    /// Unwrap the connection. A [`Behaviour`](crate::Behaviour) then takes it for
    /// one that no guard has judged.
    pub fn into_inner(self) -> C {
        self.inner
    }
}

impl<C> StreamMuxer for GuardedConnection<C>
where
    C: StreamMuxer + Unpin,
{
    type Substream = C::Substream;
    type Error = C::Error;

    fn poll_inbound(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::Substream, Self::Error>> {
        let result = Pin::new(&mut self.inner).poll_inbound(cx);
        StreamMark::polled(&mut self.mark, cx, result.is_pending());
        result
    }

    fn poll_outbound(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::Substream, Self::Error>> {
        let result = Pin::new(&mut self.inner).poll_outbound(cx);
        StreamMark::polled(&mut self.mark, cx, result.is_pending());
        result
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        let result = Pin::new(&mut self.inner).poll_close(cx);
        StreamMark::polled(&mut self.mark, cx, result.is_pending());
        result
    }

    fn poll(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<StreamMuxerEvent, Self::Error>> {
        let result = Pin::new(&mut self.inner).poll(cx);
        StreamMark::polled(&mut self.mark, cx, result.is_pending());
        result
    }
}

impl<T> StreamEvidence for libp2p::noise::Output<T> {}

impl<T> StreamEvidence for libp2p::tls::TlsStream<T> {
    fn tls_group(&self) -> Option<SuiteId> {
        self.get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|group| u16::from(group.name()))
    }
}

impl<A, B> StreamEvidence for Either<A, B>
where
    A: StreamEvidence,
    B: StreamEvidence,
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
    impl StreamEvidence for Group {
        fn tls_group(&self) -> Option<SuiteId> {
            Some(self.0)
        }
    }

    struct NoGroup;
    impl StreamEvidence for NoGroup {}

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

    // Without the mark, a session of two protocols would be judged twice.
    #[test]
    fn either_keeps_the_mark_of_the_guard() {
        let guard = crate::Guard::new(picr_core::PinPolicy::default()).expect("valid policy");
        let id = guard.guard_id();
        let left = Either::<_, NoGroup>::Left(GuardedStream::new(NoGroup, id));
        let right = Either::<NoGroup, _>::Right(GuardedStream::new(NoGroup, id));
        assert_eq!(left.observed_by(), Some(id));
        assert_eq!(right.observed_by(), Some(id));
        assert_eq!(
            Either::<NoGroup, NoGroup>::Left(NoGroup).observed_by(),
            None
        );
    }

    /// Counts how often it is closed.
    struct Closing(u32);
    impl AsyncWrite for Closing {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.0 += 1;
            Poll::Ready(Ok(()))
        }
    }

    // A second guard around the first one needs the group of the session.
    #[test]
    fn a_guarded_stream_passes_on_the_group_and_the_close() {
        use libp2p::futures::{AsyncWriteExt, FutureExt};

        let guard = crate::Guard::new(picr_core::PinPolicy::default()).expect("valid policy");
        let stream = GuardedStream::new(Group(0x11ec), guard.guard_id());
        assert_eq!(stream.tls_group(), Some(0x11ec));
        assert_eq!(stream.observed_by(), Some(guard.guard_id()));

        let mut stream = GuardedStream::new(Closing(0), guard.guard_id());
        stream
            .close()
            .now_or_never()
            .expect("nothing to wait for")
            .expect("closed");
        assert_eq!(stream.get_ref().0, 1);
    }
}
