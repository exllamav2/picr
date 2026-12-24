//! Counter and resource behaviour for concurrent and cancelled upgrades.
//!
//! The two scenarios run sequentially in one test because the Linux fd count
//! is process-wide. Running them as independent Rust tests in parallel would
//! make each scenario count the other's sockets.

use std::future::{Future, poll_fn};
use std::io;
use std::pin::pin;
use std::task::Poll;
use std::time::{Duration, Instant};

use libp2p::core::Endpoint;
use libp2p::core::muxing::{StreamMuxerBox, StreamMuxerExt};
use libp2p::core::transport::{Boxed, DialOpts, ListenerId, PortUse, Transport, TransportEvent};
use libp2p::core::upgrade::{
    InboundConnectionUpgrade, OutboundConnectionUpgrade, UpgradeInfo, Version,
};
use libp2p::futures::future::BoxFuture;
use libp2p::futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, FutureExt, StreamExt};
use libp2p::identity::Keypair;
use libp2p::{Multiaddr, PeerId, noise, tcp, tls, yamux};
use picr_core::PinPolicy;
use picr_libp2p::{CheckedSecurity, GuardStats, PicrHandle, SecurityPair, security_config};

const TIMEOUT: Duration = Duration::from_secs(5);
type Connection = (PeerId, StreamMuxerBox);

macro_rules! transport {
    ($security:expr, $timeout:expr) => {
        tcp::tokio::Transport::new(tcp::Config::default())
            .upgrade(Version::V1Lazy)
            .authenticate($security)
            .multiplex(yamux::Config::default())
            .timeout($timeout)
            .boxed()
    };
    ($security:expr) => {
        transport!($security, TIMEOUT)
    };
}

fn checked(
    key: &Keypair,
    handle: &PicrHandle,
) -> CheckedSecurity<SecurityPair<tls::Config, noise::Config>> {
    security_config(key, handle.clone()).expect("security config")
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

async fn connect_directly(
    mut dialer: Boxed<Connection>,
    mut listener: Boxed<Connection>,
) -> (io::Result<Connection>, io::Result<Connection>) {
    let address = listen(&mut listener).await;
    connect(&mut dialer, &mut listener, address).await
}

#[cfg(target_os = "linux")]
fn fd_count() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .expect("Linux fd table")
        .count()
}

#[cfg(not(target_os = "linux"))]
fn fd_count() -> usize {
    0
}

async fn settled_fd_count() -> usize {
    if cfg!(not(target_os = "linux")) {
        return 0;
    }
    let mut last = fd_count();
    let mut stable = 0;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let now = fd_count();
        if now == last {
            stable += 1;
            if stable == 3 {
                return now;
            }
        } else {
            stable = 0;
            last = now;
        }
    }
    last
}

async fn assert_fds_settle_to(before: usize) {
    if cfg!(not(target_os = "linux")) {
        return;
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let now = fd_count();
        if now <= before + 2 {
            return;
        }
        if Instant::now() >= deadline {
            panic!("fds did not settle: before={before} after={now}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn exact_stats(accepted: u64, negotiation_verified: u64) -> GuardStats {
    let mut stats = GuardStats::default();
    stats.accepted = accepted;
    stats.negotiation_verified = negotiation_verified;
    stats
}

async fn concurrent_connections(center_handle: PicrHandle, count: usize) {
    let before = center_handle.stats();
    let center_key = Keypair::generate_ed25519();
    let mut tasks = Vec::new();
    for _ in 0..count {
        let center_key = center_key.clone();
        let center_handle = center_handle.clone();
        tasks.push(tokio::spawn(async move {
            let other_key = Keypair::generate_ed25519();
            let other_handle = PicrHandle::new(PinPolicy::default()).expect("policy");
            let dialer = transport!(checked(&center_key, &center_handle));
            let listener = transport!(checked(&other_key, &other_handle));
            let (outbound, inbound) = connect_directly(dialer, listener).await;
            outbound.expect("outbound");
            inbound.expect("inbound");
            assert_eq!(other_handle.stats(), exact_stats(1, 1));
        }));
    }
    for task in tasks {
        task.await.expect("concurrent connection task");
    }
    assert_eq!(
        center_handle.stats(),
        exact_stats(
            before.accepted + count as u64,
            before.negotiation_verified + count as u64,
        )
    );
}

#[derive(Clone)]
struct StalledNoise {
    noise: noise::Config,
}

impl UpgradeInfo for StalledNoise {
    type Info = &'static str;
    type InfoIter = std::iter::Once<Self::Info>;

    fn protocol_info(&self) -> Self::InfoIter {
        self.noise.protocol_info()
    }
}

impl<C> InboundConnectionUpgrade<C> for StalledNoise
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Output = (PeerId, noise::Output<C>);
    type Error = noise::Error;
    type Future = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn upgrade_inbound(self, socket: C, info: Self::Info) -> Self::Future {
        async move {
            let (peer, mut stream) = self.noise.upgrade_inbound(socket, info).await?;
            stream.flush().await?;
            stream.read_to_end(&mut Vec::new()).await?;
            Err(io::Error::other(format!("the connection with {peer} is over")).into())
        }
        .boxed()
    }
}

impl<C> OutboundConnectionUpgrade<C> for StalledNoise
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Output = (PeerId, noise::Output<C>);
    type Error = noise::Error;
    type Future = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn upgrade_outbound(self, socket: C, info: Self::Info) -> Self::Future {
        async move {
            let (peer, mut stream) = self.noise.upgrade_outbound(socket, info).await?;
            stream.flush().await?;
            stream.read_to_end(&mut Vec::new()).await?;
            Err(io::Error::other(format!("the connection with {peer} is over")).into())
        }
        .boxed()
    }
}

async fn cancelled_dials(center_handle: PicrHandle) {
    const COUNT: usize = 12;
    let center_key = Keypair::generate_ed25519();
    let mut tasks = Vec::new();
    for _ in 0..COUNT {
        let center_key = center_key.clone();
        let center_handle = center_handle.clone();
        tasks.push(tokio::spawn(async move {
            let stalled_key = Keypair::generate_ed25519();
            let script = StalledNoise {
                noise: noise::Config::new(&stalled_key).expect("noise"),
            };
            let mut dialer =
                transport!(checked(&center_key, &center_handle), Duration::from_secs(2));
            let mut listener = transport!(script);
            let address = listen(&mut listener).await;
            let mut accept = pin!(async {
                loop {
                    if let Some(TransportEvent::Incoming { upgrade, .. }) = listener.next().await {
                        return upgrade.await;
                    }
                }
            });
            let options = DialOpts {
                role: Endpoint::Dialer,
                port_use: PortUse::New,
            };
            let mut dial = Box::pin(dialer.dial(address, options).expect("dial"));
            let driven = tokio::time::timeout(Duration::from_millis(100), dial.as_mut()).await;
            assert!(
                driven.is_err(),
                "the stalled negotiation unexpectedly finished"
            );
            drop(dial);
            let inbound = tokio::time::timeout(Duration::from_millis(700), accept.as_mut())
                .await
                .expect("the dropped dial did not close the listener side");
            assert!(inbound.is_err(), "the stalled listener kept its connection");
        }));
    }
    for task in tasks {
        task.await.expect("cancelled dial task");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_and_cancelled_dials_do_not_leak_or_corrupt_counters() {
    let center_handle = PicrHandle::new(PinPolicy::default()).expect("policy");

    // Warm up lazy runtime and transport resources before taking the baseline.
    concurrent_connections(center_handle.clone(), 24).await;
    let before = settled_fd_count().await;
    let baseline = center_handle.stats();

    concurrent_connections(center_handle.clone(), 24).await;
    assert_eq!(
        center_handle.stats(),
        exact_stats(baseline.accepted + 24, baseline.negotiation_verified + 24)
    );
    assert_fds_settle_to(before).await;

    cancelled_dials(center_handle.clone()).await;
    assert_eq!(
        center_handle.stats(),
        exact_stats(baseline.accepted + 24, baseline.negotiation_verified + 24),
        "cancelled dials must not record partially upgraded sessions"
    );
    assert_fds_settle_to(before).await;
}
