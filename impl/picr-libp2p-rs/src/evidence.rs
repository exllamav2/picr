use libp2p::futures::future::Either;
use picr_core::SuiteId;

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
