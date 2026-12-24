//! The negotiation check of `spec/bp-c-libp2p.md` over real loopback TCP, with
//! real TLS and Noise handshakes and a real yamux session.

use std::error::Error;
use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use either::Either;
use libp2p::core::muxing::{StreamMuxerBox, StreamMuxerExt};
use libp2p::core::transport::{
    Boxed, DialOpts, ListenerId, PortUse, Transport, TransportError, TransportEvent,
};
use libp2p::core::upgrade::{
    InboundConnectionUpgrade, OutboundConnectionUpgrade, UpgradeInfo, Version,
};
use libp2p::core::{Endpoint, multiaddr::Protocol};
use libp2p::futures::future::BoxFuture;
use libp2p::futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, FutureExt, StreamExt};
use libp2p::identity::Keypair;
use libp2p::swarm::{DialError, ListenError, SwarmEvent, dummy};
use libp2p::{Multiaddr, PeerId, Swarm, SwarmBuilder, noise, tcp, tls, yamux};
use picr_core::PinPolicy;
use picr_libp2p::{
    CheckedSecurity, CheckedSecurityError, GuardStats, NegotiationError, NegotiationErrorKind,
    PicrHandle, PicrSecurity, SecurityPair, security_config,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

const TIMEOUT: Duration = Duration::from_secs(10);

const HEADER: &[u8] = b"\x13/multistream/1.0.0\n";
const NA: &[u8] = b"\x03na\n";
const TLS: &[u8] = b"\x0b/tls/1.0.0\n";
const NOISE: &[u8] = b"\x07/noise\n";

type Connection = (PeerId, StreamMuxerBox);

/// A TCP transport with yamux, as `SwarmBuilder` makes it.
macro_rules! transport {
    ($security:expr, $version:expr, $timeout:expr) => {
        tcp::tokio::Transport::new(tcp::Config::default())
            .upgrade($version)
            .authenticate($security)
            .multiplex(yamux::Config::default())
            .timeout($timeout)
            .boxed()
    };
    ($security:expr, $version:expr) => {
        transport!($security, $version, TIMEOUT)
    };
    ($security:expr) => {
        transport!($security, Version::V1Lazy)
    };
}

struct Peer {
    key: Keypair,
    id: PeerId,
    handle: PicrHandle,
}

impl Peer {
    fn new() -> Self {
        let key = Keypair::generate_ed25519();
        Self {
            id: key.public().to_peer_id(),
            key,
            handle: PicrHandle::new(PinPolicy::default()).expect("valid policy"),
        }
    }

    fn tls(&self) -> tls::Config {
        tls::Config::new(&self.key).expect("TLS config")
    }

    fn noise(&self) -> noise::Config {
        noise::Config::new(&self.key).expect("Noise config")
    }

    fn checked(&self) -> CheckedSecurity<SecurityPair<tls::Config, noise::Config>> {
        security_config(&self.key, self.handle.clone()).expect("the default list is valid")
    }

    fn checked_with<U: UpgradeInfo>(&self, inner: U) -> CheckedSecurity<U> {
        CheckedSecurity::new(inner, self.handle.clone()).expect("the list is valid")
    }

    /// The pin store without the check.
    fn unchecked(&self) -> PicrSecurity<SecurityPair<tls::Config, noise::Config>> {
        PicrSecurity::new(
            SecurityPair::new(self.tls(), self.noise()),
            self.handle.clone(),
        )
    }

    #[track_caller]
    fn assert_stats(&self, set: impl FnOnce(&mut GuardStats)) {
        let mut want = GuardStats::default();
        set(&mut want);
        assert_eq!(self.handle.stats(), want);
    }
}

async fn listen(transport: &mut Boxed<Connection>) -> Multiaddr {
    transport
        .listen_on(
            ListenerId::next(),
            "/ip4/127.0.0.1/tcp/0".parse().expect("multiaddr"),
        )
        .expect("listen");
    match transport.next().await {
        Some(TransportEvent::NewAddress { listen_addr, .. }) => listen_addr,
        event => panic!("no listen address: {event:?}"),
    }
}

/// Dial `address`, and accept one connection on `listener`.
async fn connect(
    dialer: &mut Boxed<Connection>,
    listener: &mut Boxed<Connection>,
    address: Multiaddr,
) -> (io::Result<Connection>, io::Result<Connection>) {
    let options = DialOpts {
        role: Endpoint::Dialer,
        port_use: PortUse::New,
    };
    let mut dial = dialer.dial(address, options).expect("dial");
    let mut accept = pin!(async {
        loop {
            if let Some(TransportEvent::Incoming { upgrade, .. }) = listener.next().await {
                return upgrade.await;
            }
        }
    });
    let (mut outbound, mut inbound) = (None, None);
    let both = poll_fn(|cx| {
        if outbound.is_none()
            && let Poll::Ready(result) = dial.poll_unpin(cx)
        {
            outbound = Some(result);
        }
        if inbound.is_none()
            && let Poll::Ready(result) = accept.as_mut().poll(cx)
        {
            inbound = Some(result);
        }
        if outbound.is_some() && inbound.is_some() {
            return Poll::Ready(());
        }
        // A `V1Lazy` dialer is done before it has sent its muxer proposal. The
        // proposal leaves when the connection is polled, as a host does.
        if let Some(Ok((_, muxer))) = &mut outbound {
            while let Poll::Ready(Ok(_)) = muxer.poll_unpin(cx) {}
        }
        Poll::Pending
    });
    tokio::time::timeout(2 * TIMEOUT, both)
        .await
        .expect("the peers did not finish");
    (
        outbound.expect("the dial finished"),
        inbound.expect("the accept finished"),
    )
}

/// Dial `listener` directly.
async fn connect_directly(
    mut dialer: Boxed<Connection>,
    mut listener: Boxed<Connection>,
) -> (io::Result<Connection>, io::Result<Connection>) {
    let address = listen(&mut listener).await;
    connect(&mut dialer, &mut listener, address).await
}

/// Dial `listener` through an attacker that removes TLS from the plaintext
/// negotiation.
async fn connect_through_attacker(
    mut dialer: Boxed<Connection>,
    mut listener: Boxed<Connection>,
) -> (io::Result<Connection>, io::Result<Connection>) {
    let address = strip_tls(listen(&mut listener).await).await;
    connect(&mut dialer, &mut listener, address).await
}

/// An attacker on the path to `target`. It returns the address to dial.
async fn strip_tls(target: Multiaddr) -> Multiaddr {
    let port = target
        .iter()
        .find_map(|part| match part {
            Protocol::Tcp(port) => Some(port),
            _ => None,
        })
        .expect("a TCP address");
    let target = SocketAddr::from(([127, 0, 0, 1], port));
    let attacker = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = attacker.local_addr().expect("local address");
    tokio::spawn(async move {
        while let Ok((dialer, _)) = attacker.accept().await {
            tokio::spawn(strip_one_connection(dialer, target));
        }
    });
    format!("/ip4/127.0.0.1/tcp/{}", address.port())
        .parse()
        .expect("multiaddr")
}

async fn strip_one_connection(mut dialer: TcpStream, target: SocketAddr) -> io::Result<()> {
    async fn expect(stream: &mut TcpStream, want: &[u8]) -> io::Result<()> {
        let mut got = vec![0; want.len()];
        stream.read_exact(&mut got).await?;
        assert_eq!(got, want, "the attacker did not expect this");
        Ok(())
    }

    // The dialer proposes TLS and learns that the listener has no TLS.
    expect(&mut dialer, HEADER).await?;
    expect(&mut dialer, TLS).await?;
    dialer.write_all(&[HEADER, NA].concat()).await?;
    expect(&mut dialer, NOISE).await?;
    // The listener only ever sees a proposal for Noise.
    let mut listener = TcpStream::connect(target).await?;
    listener.write_all(&[HEADER, NOISE].concat()).await?;
    expect(&mut listener, HEADER).await?;
    expect(&mut listener, NOISE).await?;
    dialer.write_all(NOISE).await?;
    // From here on, the attacker only forwards. It cannot read or change Noise.
    tokio::io::copy_bidirectional(&mut dialer, &mut listener).await?;
    Ok(())
}

/// Send application data over a yamux stream in both directions. `V1Lazy`
/// dialers finish the muxer negotiation only when they read.
async fn assert_echo(dialer: Connection, listener: Connection) {
    /// Muxed streams make progress only while the muxer is polled.
    async fn drive<T>(muxer: &mut StreamMuxerBox, work: impl Future<Output = T>) -> T {
        let mut work = pin!(work);
        poll_fn(|cx| {
            if let Poll::Ready(output) = work.as_mut().poll(cx) {
                return Poll::Ready(output);
            }
            while let Poll::Ready(event) = muxer.poll_unpin(cx) {
                event.expect("the muxer failed");
            }
            Poll::Pending
        })
        .await
    }

    let ((_, mut dialer), (_, mut listener)) = (dialer, listener);
    let ask = async {
        let mut stream = poll_fn(|cx| dialer.poll_outbound_unpin(cx))
            .await
            .expect("open a stream");
        drive(&mut dialer, async {
            stream.write_all(b"question").await.expect("write");
            stream.flush().await.expect("flush");
            let mut answer = [0; 6];
            stream.read_exact(&mut answer).await.expect("read");
            assert_eq!(&answer, b"answer");
        })
        .await;
    };
    let reply = async {
        let mut stream = poll_fn(|cx| listener.poll_inbound_unpin(cx))
            .await
            .expect("accept a stream");
        drive(&mut listener, async {
            let mut question = [0; 8];
            stream.read_exact(&mut question).await.expect("read");
            assert_eq!(&question, b"question");
            stream.write_all(b"answer").await.expect("write");
            stream.flush().await.expect("flush");
            // Keep the muxer running until the dialer has the answer.
            std::future::pending::<()>().await;
        })
        .await;
    };
    tokio::select! {
        () = ask => {}
        () = reply => unreachable!("the listener waits for the dialer"),
        () = tokio::time::sleep(TIMEOUT) => panic!("the application data did not arrive"),
    }
}

/// Look for an error of type `T` in the causes of a transport error.
fn find<T: Error + 'static>(error: &io::Error) -> Option<&T> {
    let mut next = error.get_ref().map(|error| error as &(dyn Error + 'static));
    while let Some(error) = next {
        if let Some(found) = error.downcast_ref() {
            return Some(found);
        }
        next = error.source();
    }
    None
}

#[track_caller]
fn assert_refused(
    result: io::Result<Connection>,
    peer: PeerId,
    ran: &str,
    kind: NegotiationErrorKind,
) {
    let error = result.expect_err("the connection was accepted");
    let refused: &NegotiationError = find(&error).unwrap_or_else(|| panic!("{error:?}"));
    assert_eq!(
        (refused.peer, refused.ran.as_str(), &refused.kind),
        (peer, ran, &kind)
    );
}

fn tls_expected() -> NegotiationErrorKind {
    NegotiationErrorKind::Mismatch {
        expected: "/tls/1.0.0".to_owned(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn honest_peers_are_verified() {
    for version in [Version::V1, Version::V1Lazy] {
        let (dialer, listener) = (Peer::new(), Peer::new());
        let (outbound, inbound) = connect_directly(
            transport!(dialer.checked(), version),
            transport!(listener.checked(), version),
        )
        .await;
        let (outbound, inbound) = (outbound.expect("outbound"), inbound.expect("inbound"));
        assert_eq!((outbound.0, inbound.0), (listener.id, dialer.id));
        assert_echo(outbound, inbound).await;
        for (local, remote) in [(&dialer, &listener), (&listener, &dialer)] {
            local.assert_stats(|stats| {
                stats.accepted = 1;
                stats.negotiation_verified = 1;
            });
            let pin = local.handle.pin(&remote.id).expect("TLS evidence");
            assert_eq!((pin.level, pin.binding), (3, false));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn different_honest_lists_are_verified() {
    // The dialer prefers Noise. Its order decides, not the strength.
    let (dialer, listener) = (Peer::new(), Peer::new());
    let noise_first = SecurityPair::new(dialer.noise(), dialer.tls());
    let (outbound, inbound) = connect_directly(
        transport!(dialer.checked_with(noise_first)),
        transport!(listener.checked()),
    )
    .await;
    assert_echo(outbound.expect("outbound"), inbound.expect("inbound")).await;
    // The dialer has no TLS, or the listener has none.
    let (outbound, inbound) = connect_directly(
        transport!(dialer.checked_with(dialer.noise())),
        transport!(listener.checked()),
    )
    .await;
    assert_echo(outbound.expect("outbound"), inbound.expect("inbound")).await;
    let (outbound, inbound) = connect_directly(
        transport!(dialer.checked()),
        transport!(listener.checked_with(listener.noise())),
    )
    .await;
    assert_echo(outbound.expect("outbound"), inbound.expect("inbound")).await;
    for peer in [&dialer, &listener] {
        peer.assert_stats(|stats| {
            stats.accepted = 3;
            stats.negotiation_verified = 3;
        });
        assert!(peer.handle.export_pins().is_empty());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn first_contact_attack_succeeds_without_the_check() {
    let (dialer, listener) = (Peer::new(), Peer::new());
    let (outbound, inbound) = connect_through_attacker(
        transport!(dialer.unchecked()),
        transport!(listener.unchecked()),
    )
    .await;
    assert_echo(outbound.expect("outbound"), inbound.expect("inbound")).await;
    // Both peers have TLS with X25519MLKEM768, but nothing noticed.
    for peer in [&dialer, &listener] {
        peer.assert_stats(|stats| stats.accepted = 1);
        assert!(peer.handle.export_pins().is_empty());
        assert!(peer.handle.drain_events().is_empty());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn first_contact_attack_is_refused_by_both_peers() {
    for version in [Version::V1, Version::V1Lazy] {
        let (dialer, listener) = (Peer::new(), Peer::new());
        let (outbound, inbound) = connect_through_attacker(
            transport!(dialer.checked(), version),
            transport!(listener.checked(), version),
        )
        .await;
        assert_refused(outbound, listener.id, "/noise", tls_expected());
        assert_refused(inbound, dialer.id, "/noise", tls_expected());
        for peer in [&dialer, &listener] {
            // The pin store never saw the session.
            peer.assert_stats(|stats| stats.negotiation_refused = 1);
            assert!(peer.handle.export_pins().is_empty());
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stock_peers_still_connect() {
    for version in [Version::V1, Version::V1Lazy] {
        let (checked, stock) = (Peer::new(), Peer::new());
        for (dialer, listener) in [
            (
                transport!(checked.checked(), version),
                transport!(stock.noise(), version),
            ),
            (
                transport!(checked.checked(), version),
                transport!(stock.tls(), version),
            ),
            (
                transport!(stock.tls(), version),
                transport!(checked.checked(), version),
            ),
            // Noise after TLS would be below the learned pin.
        ] {
            let (outbound, inbound) = connect_directly(dialer, listener).await;
            assert_echo(outbound.expect("outbound"), inbound.expect("inbound")).await;
        }
        checked.assert_stats(|stats| {
            stats.accepted = 3;
            stats.negotiation_absent = 3;
        });
        // The pin store reads the TLS group of an unaware peer as before.
        let pin = checked.handle.pin(&stock.id).expect("TLS evidence");
        assert_eq!(pin.level, 3);

        let (checked, stock) = (Peer::new(), Peer::new());
        let (outbound, inbound) = connect_directly(
            transport!(stock.noise(), version),
            transport!(checked.checked(), version),
        )
        .await;
        assert_echo(outbound.expect("outbound"), inbound.expect("inbound")).await;
        checked.assert_stats(|stats| {
            stats.accepted = 1;
            stats.negotiation_absent = 1;
        });
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn required_check_refuses_stock_peers() {
    let (checked, stock) = (Peer::new(), Peer::new());
    let required = || checked.checked().require_negotiation_check();
    let (outbound, _) =
        connect_directly(transport!(required()), transport!(stock.unchecked())).await;
    assert_refused(
        outbound,
        stock.id,
        "/tls/1.0.0",
        NegotiationErrorKind::Absent,
    );
    let (_, inbound) =
        connect_directly(transport!(stock.unchecked()), transport!(required())).await;
    assert_refused(
        inbound,
        stock.id,
        "/tls/1.0.0",
        NegotiationErrorKind::Absent,
    );
    checked.assert_stats(|stats| stats.negotiation_refused = 2);
    // Peers that run the check are not affected.
    let other = Peer::new();
    let (outbound, inbound) =
        connect_directly(transport!(required()), transport!(other.checked())).await;
    assert_echo(outbound.expect("outbound"), inbound.expect("inbound")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn learned_floor_still_refuses_a_peer_without_tls() {
    let (dialer, listener) = (Peer::new(), Peer::new());
    let (outbound, inbound) =
        connect_directly(transport!(dialer.checked()), transport!(listener.checked())).await;
    assert_echo(outbound.expect("outbound"), inbound.expect("inbound")).await;

    // The listener truthfully says that it has no TLS any more. That is an
    // honest negotiation, but it is below the pin.
    let (outbound, _) = connect_directly(
        transport!(dialer.checked()),
        transport!(listener.checked_with(listener.noise())),
    )
    .await;
    let error = outbound.expect_err("the connection was accepted");
    assert!(find::<NegotiationError>(&error).is_none());
    let text = format!("{error:?}");
    assert!(text.contains("SuiteWeakened"), "{text}");
    dialer.assert_stats(|stats| {
        stats.accepted = 1;
        stats.refused = 1;
        stats.suite_weakened = 1;
        stats.negotiation_verified = 2;
    });
    let pin = dialer.handle.pin(&listener.id).expect("the pin stays");
    assert_eq!(pin.level, 3);
}

/// A peer that completes the Noise handshake and sends `bytes`. Then it hangs
/// up, or waits until the other side closes the connection. It finishes with
/// an error.
#[derive(Clone)]
struct Scripted {
    noise: noise::Config,
    bytes: &'static [u8],
    hang_up: bool,
}

impl UpgradeInfo for Scripted {
    type Info = &'static str;
    type InfoIter = std::iter::Once<Self::Info>;

    fn protocol_info(&self) -> Self::InfoIter {
        self.noise.protocol_info()
    }
}

impl<C> InboundConnectionUpgrade<C> for Scripted
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Output = (PeerId, noise::Output<C>);
    type Error = noise::Error;
    type Future = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn upgrade_inbound(self, socket: C, info: Self::Info) -> Self::Future {
        async move {
            let session = self.noise.upgrade_inbound(socket, info).await?;
            play(session, self.bytes, self.hang_up).await
        }
        .boxed()
    }
}

impl<C> OutboundConnectionUpgrade<C> for Scripted
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Output = (PeerId, noise::Output<C>);
    type Error = noise::Error;
    type Future = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn upgrade_outbound(self, socket: C, info: Self::Info) -> Self::Future {
        async move {
            let session = self.noise.upgrade_outbound(socket, info).await?;
            play(session, self.bytes, self.hang_up).await
        }
        .boxed()
    }
}

async fn play<C>(
    (peer, mut stream): (PeerId, noise::Output<C>),
    bytes: &[u8],
    hang_up: bool,
) -> Result<(PeerId, noise::Output<C>), noise::Error>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(bytes).await?;
    stream.flush().await?;
    if !hang_up {
        stream.read_to_end(&mut Vec::new()).await?;
    }
    Err(io::Error::other(format!("the connection with {peer} is over")).into())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn broken_peers_are_refused_and_disconnected() {
    for (bytes, kind) in [
        (
            &b"\x13/multistream/1.0.0\n\x05what\n"[..],
            NegotiationErrorKind::Unexpected {
                detail: "the peer answered with neither its own list nor na",
            },
        ),
        (
            b"\x13/multistream/1.0.0\n\x27/picr/negotiation/0.1.0:listener:noise\n",
            NegotiationErrorKind::Malformed {
                detail: "protocol \"noise\" does not start with a slash and a name".to_owned(),
            },
        ),
    ] {
        let (checked, broken) = (Peer::new(), Peer::new());
        let script = Scripted {
            noise: broken.noise(),
            bytes,
            hang_up: false,
        };
        let (outbound, inbound) =
            connect_directly(transport!(checked.checked()), transport!(script)).await;
        assert_refused(outbound, broken.id, "/noise", kind);
        assert!(inbound.is_err(), "the broken peer kept its connection");
        checked.assert_stats(|stats| stats.negotiation_refused = 1);
    }

    let (checked, broken) = (Peer::new(), Peer::new());
    let script = Scripted {
        noise: broken.noise(),
        bytes: b"\x04GET \x00",
        hang_up: false,
    };
    let (outbound, inbound) =
        connect_directly(transport!(script), transport!(checked.checked())).await;
    let detail = "the frame does not end with a line feed";
    assert_refused(
        inbound,
        broken.id,
        "/noise",
        NegotiationErrorKind::Unexpected { detail },
    );
    assert!(outbound.is_err(), "the broken peer kept its connection");
    checked.assert_stats(|stats| stats.negotiation_refused = 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_peers_end_with_the_transport_timeout() {
    let short = Duration::from_millis(500);
    for bytes in [&b""[..], b"\x13/multistream/1.0.0\n\x30/picr"] {
        let (checked, stalled) = (Peer::new(), Peer::new());
        let script = || Scripted {
            noise: stalled.noise(),
            bytes,
            hang_up: false,
        };
        let started = tokio::time::Instant::now();
        let (outbound, inbound) = connect_directly(
            transport!(checked.checked(), Version::V1Lazy, short),
            transport!(script()),
        )
        .await;
        assert!(outbound.is_err() && inbound.is_err());
        let (outbound, inbound) = connect_directly(
            transport!(script()),
            transport!(checked.checked(), Version::V1Lazy, short),
        )
        .await;
        assert!(outbound.is_err() && inbound.is_err());
        // The stalled peer waits until the checked peer closes the connection.
        assert!(started.elapsed() < TIMEOUT, "the connection stayed open");
        // A timeout is a connection error, not a result of the check.
        checked.assert_stats(|_| {});
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_connection_is_not_a_refusal() {
    let (checked, lost) = (Peer::new(), Peer::new());
    let script = || Scripted {
        noise: lost.noise(),
        bytes: b"\x13/multistream/1.0.0\n\x30/picr",
        hang_up: true,
    };
    let (outbound, _) = connect_directly(transport!(checked.checked()), transport!(script())).await;
    let (_, inbound) = connect_directly(transport!(script()), transport!(checked.checked())).await;
    for result in [outbound, inbound] {
        let error = result.expect_err("the connection was accepted");
        assert!(find::<NegotiationError>(&error).is_none(), "{error:?}");
        let failed: &CheckedSecurityError<Either<tls::UpgradeError, noise::Error>> =
            find(&error).unwrap_or_else(|| panic!("{error:?}"));
        // The system decides whether a lost connection ends or is reset.
        let text = failed.to_string();
        let start = format!("picr negotiation check with {}: ", lost.id);
        assert!(text.starts_with(&start), "{text}");
    }
    checked.assert_stats(|_| {});
}

/// An upgrade that has a protocol list and nothing else.
struct Names(Vec<&'static str>);

impl UpgradeInfo for Names {
    type Info = &'static str;
    type InfoIter = Vec<&'static str>;

    fn protocol_info(&self) -> Self::InfoIter {
        self.0.clone()
    }
}

#[test]
fn unusable_protocol_lists_are_rejected() {
    let handle = PicrHandle::new(PinPolicy::default()).expect("valid policy");
    for (names, reason) in [
        (vec![], "the protocol list is empty"),
        (
            vec!["/tls/1.0.0", "/plaintext/2.0.0"],
            "/plaintext/2.0.0 does not authenticate the peer",
        ),
        (
            vec!["/noise", "/noise"],
            "protocol \"/noise\" is listed twice",
        ),
    ] {
        let error = CheckedSecurity::new(Names(names), handle.clone())
            .err()
            .expect("the list was accepted");
        assert_eq!(
            error.to_string(),
            format!("picr negotiation check: {reason}")
        );
    }
}

/// A complete host, as in the README.
fn swarm(peer: &Peer) -> Swarm<dummy::Behaviour> {
    let handle = peer.handle.clone();
    SwarmBuilder::with_existing_identity(peer.key.clone())
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            move |key: &Keypair| security_config(key, handle.clone()),
            yamux::Config::default,
        )
        .expect("security config")
        .with_behaviour(|_| dummy::Behaviour)
        .expect("behaviour")
        .build()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hosts_report_the_reason() {
    let (dialer, listener) = (Peer::new(), Peer::new());
    let (mut dialer_host, mut listener_host) = (swarm(&dialer), swarm(&listener));
    listener_host
        .listen_on("/ip4/127.0.0.1/tcp/0".parse().expect("multiaddr"))
        .expect("listen");
    let address = loop {
        if let SwarmEvent::NewListenAddr { address, .. } = listener_host.select_next_some().await {
            break address;
        }
    };

    // First contact through the attacker.
    dialer_host
        .dial(strip_tls(address.clone()).await)
        .expect("dial");
    let (mut outbound, mut inbound) = (None, None);
    let both = async {
        while outbound.is_none() || inbound.is_none() {
            tokio::select! {
                event = dialer_host.select_next_some() => match event {
                    SwarmEvent::OutgoingConnectionError { error, .. } => outbound = Some(error),
                    SwarmEvent::ConnectionEstablished { .. } => panic!("the dialer connected"),
                    _ => {}
                },
                event = listener_host.select_next_some() => match event {
                    SwarmEvent::IncomingConnectionError { error, .. } => inbound = Some(error),
                    SwarmEvent::ConnectionEstablished { .. } => panic!("the listener connected"),
                    _ => {}
                },
            }
        }
    };
    tokio::time::timeout(TIMEOUT, both).await.expect("refusals");
    let Some(DialError::Transport(errors)) = outbound else {
        panic!("{outbound:?}");
    };
    let [(_, TransportError::Other(error))] = &errors[..] else {
        panic!("{errors:?}");
    };
    let refused: &NegotiationError = find(error).unwrap_or_else(|| panic!("{error:?}"));
    assert_eq!(
        (refused.peer, &refused.kind),
        (listener.id, &tls_expected())
    );
    let Some(ListenError::Transport(TransportError::Other(error))) = &inbound else {
        panic!("{inbound:?}");
    };
    let refused: &NegotiationError = find(error).unwrap_or_else(|| panic!("{error:?}"));
    assert_eq!((refused.peer, &refused.kind), (dialer.id, &tls_expected()));

    // The same hosts connect when the attacker is gone.
    dialer_host.dial(address).expect("dial");
    let (mut dialed, mut accepted) = (false, false);
    let both = async {
        while !(dialed && accepted) {
            tokio::select! {
                event = dialer_host.select_next_some() => {
                    dialed |= matches!(event, SwarmEvent::ConnectionEstablished { .. });
                }
                event = listener_host.select_next_some() => {
                    accepted |= matches!(event, SwarmEvent::ConnectionEstablished { .. });
                }
            }
        }
    };
    tokio::time::timeout(TIMEOUT, both)
        .await
        .expect("a connection");
    for peer in [&dialer, &listener] {
        peer.assert_stats(|stats| {
            stats.accepted = 1;
            stats.negotiation_refused = 1;
            stats.negotiation_verified = 1;
        });
    }
}

fn nested_checked(peer: &Peer) -> CheckedSecurity<PicrSecurity<PicrSecurity<tls::Config>>> {
    let inner = PicrSecurity::new(
        PicrSecurity::new(peer.tls(), peer.handle.clone()),
        peer.handle.clone(),
    );
    CheckedSecurity::new(inner, peer.handle.clone()).expect("one valid TLS protocol")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nested_security_wrappers_count_real_tls_once() {
    let dialer = Peer::new();
    let listener = Peer::new();
    let dialer_transport = transport!(nested_checked(&dialer));
    let listener_transport = transport!(nested_checked(&listener));

    let (outbound, inbound) = connect_directly(dialer_transport, listener_transport).await;
    outbound.expect("outbound nested upgrade");
    inbound.expect("inbound nested upgrade");

    dialer.assert_stats(|stats| {
        stats.accepted = 1;
        stats.negotiation_verified = 1;
    });
    listener.assert_stats(|stats| {
        stats.accepted = 1;
        stats.negotiation_verified = 1;
    });
}
