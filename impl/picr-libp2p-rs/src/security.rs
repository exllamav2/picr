//! EXPERIMENTAL. The security upgrade that runs the negotiation check of
//! `spec/bp-c-libp2p.md` (`negotiation.rs`). It is not normative.

use std::error::Error;
use std::fmt;
use std::io;
use std::sync::Arc;

use either::Either;
use libp2p::core::UpgradeInfo;
use libp2p::core::upgrade::{InboundConnectionUpgrade, OutboundConnectionUpgrade};
use libp2p::futures::future::{self, BoxFuture};
use libp2p::futures::{AsyncRead, AsyncWrite, FutureExt};
use libp2p::{PeerId, identity, noise, tls};

use crate::negotiation::{Exchange, ExchangeError, NegotiationCheck, Role};
use crate::{
    CheckedStream, Guard, GuardError, NegotiationError, NegotiationErrorKind, StreamEvidence,
};

/// Two security upgrades that are offered together. The first one is
/// preferred, so put post-quantum protocols first. Nest pairs for more than
/// two upgrades.
///
/// `CheckedSecurity` needs one upgrade that knows the complete list of
/// protocols. libp2p's own type for this is private.
#[derive(Clone, Debug)]
pub struct SecurityPair<A, B> {
    first: A,
    second: B,
}

impl<A, B> SecurityPair<A, B> {
    /// Offer `first` and `second`, in this order.
    pub fn new(first: A, second: B) -> Self {
        Self { first, second }
    }
}

impl<A, B> UpgradeInfo for SecurityPair<A, B>
where
    A: UpgradeInfo,
    B: UpgradeInfo,
{
    type Info = Either<A::Info, B::Info>;
    type InfoIter = Vec<Self::Info>;

    fn protocol_info(&self) -> Self::InfoIter {
        let first = self.first.protocol_info().into_iter().map(Either::Left);
        let second = self.second.protocol_info().into_iter().map(Either::Right);
        first.chain(second).collect()
    }
}

/// The output of a pair. The peer moves out of the stream's `Either`.
type PairOutput<TA, TB, EA, EB> = Result<(PeerId, future::Either<TA, TB>), Either<EA, EB>>;

fn first<TA, TB, EA, EB>(result: Result<(PeerId, TA), EA>) -> PairOutput<TA, TB, EA, EB> {
    result
        .map(|(peer, stream)| (peer, future::Either::Left(stream)))
        .map_err(Either::Left)
}

fn second<TA, TB, EA, EB>(result: Result<(PeerId, TB), EB>) -> PairOutput<TA, TB, EA, EB> {
    result
        .map(|(peer, stream)| (peer, future::Either::Right(stream)))
        .map_err(Either::Right)
}

impl<C, A, B, TA, TB, EA, EB> InboundConnectionUpgrade<C> for SecurityPair<A, B>
where
    A: InboundConnectionUpgrade<C, Output = (PeerId, TA), Error = EA>,
    A::Future: Send + 'static,
    B: InboundConnectionUpgrade<C, Output = (PeerId, TB), Error = EB>,
    B::Future: Send + 'static,
    TA: 'static,
    TB: 'static,
    EA: 'static,
    EB: 'static,
{
    type Output = (PeerId, future::Either<TA, TB>);
    type Error = Either<EA, EB>;
    type Future = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn upgrade_inbound(self, socket: C, info: Self::Info) -> Self::Future {
        match info {
            Either::Left(info) => self.first.upgrade_inbound(socket, info).map(first).boxed(),
            Either::Right(info) => self
                .second
                .upgrade_inbound(socket, info)
                .map(second)
                .boxed(),
        }
    }
}

impl<C, A, B, TA, TB, EA, EB> OutboundConnectionUpgrade<C> for SecurityPair<A, B>
where
    A: OutboundConnectionUpgrade<C, Output = (PeerId, TA), Error = EA>,
    A::Future: Send + 'static,
    B: OutboundConnectionUpgrade<C, Output = (PeerId, TB), Error = EB>,
    B::Future: Send + 'static,
    TA: 'static,
    TB: 'static,
    EA: 'static,
    EB: 'static,
{
    type Output = (PeerId, future::Either<TA, TB>);
    type Error = Either<EA, EB>;
    type Future = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn upgrade_outbound(self, socket: C, info: Self::Info) -> Self::Future {
        match info {
            Either::Left(info) => self.first.upgrade_outbound(socket, info).map(first).boxed(),
            Either::Right(info) => self
                .second
                .upgrade_outbound(socket, info)
                .map(second)
                .boxed(),
        }
    }
}

/// Error returned by `CheckedSecurity`.
#[derive(Debug)]
#[non_exhaustive]
pub enum CheckedSecurityError<E> {
    /// The handshake failed, or the pin store refused the session.
    Security(GuardError<E>),
    /// The negotiation check refused the connection.
    Negotiation(NegotiationError),
    /// The connection ended or failed during the negotiation check.
    Connection {
        /// The authenticated remote peer.
        peer: PeerId,
        /// Why the connection ended.
        error: io::Error,
    },
}

impl<E> fmt::Display for CheckedSecurityError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CheckedSecurityError::Security(error) => error.fmt(f),
            CheckedSecurityError::Negotiation(_) => {
                f.write_str("the negotiation check refused the connection")
            }
            CheckedSecurityError::Connection { peer, error } => {
                write!(f, "picr negotiation check with {peer}: {error}")
            }
        }
    }
}

impl<E> Error for CheckedSecurityError<E>
where
    E: Error + 'static,
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            // It has the text of this error, so its own source comes next.
            CheckedSecurityError::Security(error) => error.source(),
            CheckedSecurityError::Negotiation(error) => Some(error),
            CheckedSecurityError::Connection { error, .. } => Some(error),
        }
    }
}

/// `CheckedSecurity` cannot use the protocol list of an upgrade.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolListError(String);

impl fmt::Display for ProtocolListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "picr negotiation check: {}", self.0)
    }
}

impl Error for ProtocolListError {}

/// Security upgrade with the pin store and the negotiation check of
/// `spec/bp-c-libp2p.md`.
///
/// Like `GuardedSecurity`, it runs `inner` and then observes the session in the
/// pin store of `guard`. In between, it asks the peer inside the secured
/// channel which security protocols it was willing to use. When both peers run
/// the check, a connection fails if someone on the path changed their choice
/// between TLS and Noise, also on first contact. Peers that do not run the
/// check keep working. They are counted in `GuardStats::negotiation_absent`.
///
/// `inner` must be the whole security upgrade of the transport, for example a
/// `SecurityPair`. Do not wrap its parts in `GuardedSecurity`: the pin store
/// would then judge a session before the negotiation check.
///
/// The check has no timer of its own. It ends with the timeout of the
/// transport, like the handshake before it. `SwarmBuilder` sets one.
#[derive(Clone)]
pub struct CheckedSecurity<U: UpgradeInfo> {
    inner: U,
    /// What multistream-select uses. The check sends the same list.
    protocols: Vec<U::Info>,
    check: Arc<NegotiationCheck>,
    required: bool,
    guard: Guard,
}

impl<U> CheckedSecurity<U>
where
    U: UpgradeInfo,
{
    /// Fails when a protocol does not authenticate the peer, when a name does
    /// not fit in the message, or when a name is listed twice.
    pub fn new(inner: U, guard: Guard) -> Result<Self, ProtocolListError> {
        let protocols: Vec<U::Info> = inner.protocol_info().into_iter().collect();
        let names: Vec<String> = protocols
            .iter()
            .map(|protocol| protocol.as_ref().to_owned())
            .collect();
        // An attacker could steer both peers to plaintext and forge the lists.
        if names.iter().any(|name| name == "/plaintext/2.0.0") {
            return Err(ProtocolListError(
                "/plaintext/2.0.0 does not authenticate the peer".to_owned(),
            ));
        }
        let check = NegotiationCheck::new(names).map_err(ProtocolListError)?;
        Ok(Self {
            inner,
            protocols,
            check: Arc::new(check),
            required: false,
            guard,
        })
    }

    /// Refuse every peer that does not run the check. Use this only when all
    /// peers of this host run it.
    pub fn require_negotiation_check(mut self) -> Self {
        self.required = true;
        self
    }
}

impl<U> UpgradeInfo for CheckedSecurity<U>
where
    U: UpgradeInfo,
{
    type Info = U::Info;
    type InfoIter = Vec<U::Info>;

    fn protocol_info(&self) -> Self::InfoIter {
        self.protocols.clone()
    }
}

/// Decide on a session that the inner upgrade has authenticated. The
/// negotiation check comes first, so a session that was steered to another
/// protocol never reaches the pin store.
// The error is as large as `GuardError`, and a connection returns it once.
#[allow(clippy::result_large_err)]
async fn finish<D, E>(
    (peer, mut stream): (PeerId, D),
    ran: String,
    role: Role,
    check: Arc<NegotiationCheck>,
    required: bool,
    guard: Guard,
) -> Result<(PeerId, CheckedStream<D>), CheckedSecurityError<E>>
where
    D: StreamEvidence + AsyncRead + AsyncWrite + Unpin,
{
    let result = match check.exchange(&mut stream, role, &ran).await {
        Ok(Exchange::Absent { .. }) if required => {
            Err(ExchangeError::Refused(NegotiationErrorKind::Absent))
        }
        result => result,
    };
    guard.record_negotiation(&result);
    let exchange = result.map_err(|error| match error {
        ExchangeError::Refused(kind) => {
            let error = NegotiationError {
                peer,
                ran: ran.clone(),
                kind,
            };
            guard.log_refused_negotiation(&error);
            CheckedSecurityError::Negotiation(error)
        }
        ExchangeError::Connection(error) => CheckedSecurityError::Connection { peer, error },
    })?;
    let mut mark = None;
    if stream.observed_by() != Some(guard.guard_id()) {
        let outcome = guard.observe(&peer, &ran, &stream);
        guard
            .check_verdict(peer, ran, outcome)
            .map_err(|refused| CheckedSecurityError::Security(GuardError::Refused(refused)))?;
        mark = guard.mark(peer);
    }
    Ok((
        peer,
        CheckedStream::new(stream, exchange, Some(guard.guard_id())).marked(mark),
    ))
}

impl<C, U, D, E> InboundConnectionUpgrade<C> for CheckedSecurity<U>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: InboundConnectionUpgrade<C, Output = (PeerId, D), Error = E> + Send + 'static,
    U::Future: Send + 'static,
    U::Info: Send + 'static,
    D: StreamEvidence + AsyncRead + AsyncWrite + Unpin + Send + 'static,
    E: Send + 'static,
{
    type Output = (PeerId, CheckedStream<D>);
    type Error = CheckedSecurityError<E>;
    type Future = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn upgrade_inbound(self, socket: C, info: Self::Info) -> Self::Future {
        let ran = info.as_ref().to_owned();
        async move {
            let session = self
                .inner
                .upgrade_inbound(socket, info)
                .await
                .map_err(|error| CheckedSecurityError::Security(GuardError::Inner(error)))?;
            finish(
                session,
                ran,
                Role::Listener,
                self.check,
                self.required,
                self.guard,
            )
            .await
        }
        .boxed()
    }
}

impl<C, U, D, E> OutboundConnectionUpgrade<C> for CheckedSecurity<U>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: OutboundConnectionUpgrade<C, Output = (PeerId, D), Error = E> + Send + 'static,
    U::Future: Send + 'static,
    U::Info: Send + 'static,
    D: StreamEvidence + AsyncRead + AsyncWrite + Unpin + Send + 'static,
    E: Send + 'static,
{
    type Output = (PeerId, CheckedStream<D>);
    type Error = CheckedSecurityError<E>;
    type Future = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn upgrade_outbound(self, socket: C, info: Self::Info) -> Self::Future {
        let ran = info.as_ref().to_owned();
        async move {
            let session = self
                .inner
                .upgrade_outbound(socket, info)
                .await
                .map_err(|error| CheckedSecurityError::Security(GuardError::Inner(error)))?;
            finish(
                session,
                ran,
                Role::Dialer,
                self.check,
                self.required,
                self.guard,
            )
            .await
        }
        .boxed()
    }
}

/// Error returned by `security_config` and by [`Guard::tls_and_noise`].
#[derive(Debug)]
#[non_exhaustive]
pub enum SecurityConfigError {
    /// TLS cannot make its certificate.
    Tls(tls::certificate::GenError),
    /// Noise cannot use the identity key.
    Noise(noise::Error),
    /// The negotiation check cannot use the protocol list.
    Protocols(ProtocolListError),
}

impl fmt::Display for SecurityConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SecurityConfigError::Tls(error) => write!(f, "TLS configuration failed: {error}"),
            SecurityConfigError::Noise(error) => write!(f, "Noise configuration failed: {error}"),
            SecurityConfigError::Protocols(error) => error.fmt(f),
        }
    }
}

impl Error for SecurityConfigError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            SecurityConfigError::Tls(error) => Some(error),
            SecurityConfigError::Noise(error) => Some(error),
            SecurityConfigError::Protocols(_) => None,
        }
    }
}

/// TLS and then Noise, with the pin store of `guard` and the negotiation
/// check. This is the whole security upgrade of a transport.
pub fn security_config(
    identity: &identity::Keypair,
    guard: Guard,
) -> Result<CheckedSecurity<SecurityPair<tls::Config, noise::Config>>, SecurityConfigError> {
    let tls = tls::Config::new(identity).map_err(SecurityConfigError::Tls)?;
    let noise = noise::Config::new(identity).map_err(SecurityConfigError::Noise)?;
    CheckedSecurity::new(SecurityPair::new(tls, noise), guard)
        .map_err(SecurityConfigError::Protocols)
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use libp2p::futures::io::Cursor;
    use picr_core::PinPolicy;

    use super::*;
    use crate::guard::testlog::capture;

    impl StreamEvidence for Cursor<Vec<u8>> {}

    #[test]
    fn a_refused_check_is_logged() {
        let (subscriber, lines) = capture();
        let _default = tracing::subscriber::set_default(subscriber);
        let guard = Guard::new(PinPolicy::default()).expect("valid policy");
        let check = NegotiationCheck::new(vec!["/noise".to_owned()]).expect("a valid list");
        let peer = PeerId::random();

        // The first message of the peer is not the header of multistream-select.
        let session = (peer, Cursor::new(b"\x03hi\n".to_vec()));
        let result = finish::<_, Infallible>(
            session,
            "/noise".to_owned(),
            Role::Listener,
            Arc::new(check),
            false,
            guard,
        )
        .now_or_never()
        .expect("a recorded stream never waits");

        assert!(matches!(result, Err(CheckedSecurityError::Negotiation(_))));
        let lines = lines.lock().unwrap();
        assert_eq!(lines.len(), 1, "{lines:?}");
        for part in [
            "WARN",
            "message=picr: refused negotiation check",
            &peer.to_string(),
            "/noise",
            "the peer did not send a multistream-select header",
            "a reset does not help against a refused negotiation check",
        ] {
            assert!(lines[0].contains(part), "{part} missing in {}", lines[0]);
        }
    }
}
