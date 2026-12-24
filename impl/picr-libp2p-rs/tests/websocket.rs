//! The negotiation check over a real loopback WebSocket transport.

use std::future::{Future, poll_fn};
use std::io;
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use libp2p::core::Endpoint;
use libp2p::core::muxing::{StreamMuxerBox, StreamMuxerExt};
use libp2p::core::transport::{Boxed, DialOpts, ListenerId, PortUse, Transport, TransportEvent};
use libp2p::core::upgrade::Version;
use libp2p::futures::{FutureExt, StreamExt};
use libp2p::identity::Keypair;
use libp2p::{Multiaddr, PeerId, noise, tcp, tls, websocket, yamux};
use picr_core::PinPolicy;
use picr_libp2p::{CheckedSecurity, GuardStats, PicrHandle, SecurityPair, security_config};

const TIMEOUT: Duration = Duration::from_secs(10);
type Connection = (PeerId, StreamMuxerBox);

fn checked(
    key: &Keypair,
    handle: &PicrHandle,
) -> CheckedSecurity<SecurityPair<tls::Config, noise::Config>> {
    security_config(key, handle.clone()).expect("security config")
}

macro_rules! transport {
    ($security:expr) => {
        websocket::Config::new(tcp::tokio::Transport::new(tcp::Config::default()))
            .upgrade(Version::V1Lazy)
            .authenticate($security)
            .multiplex(yamux::Config::default())
            .timeout(TIMEOUT)
            .boxed()
    };
}

async fn listen(transport: &mut Boxed<Connection>) -> Multiaddr {
    transport
        .listen_on(
            ListenerId::next(),
            "/ip4/127.0.0.1/tcp/0/ws".parse().expect("multiaddr"),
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_security_upgrade_runs_the_negotiation_check() {
    let dialer_key = Keypair::generate_ed25519();
    let listener_key = Keypair::generate_ed25519();
    let dialer_peer = dialer_key.public().to_peer_id();
    let listener_peer = listener_key.public().to_peer_id();
    let dialer_handle = PicrHandle::new(PinPolicy::default()).expect("policy");
    let listener_handle = PicrHandle::new(PinPolicy::default()).expect("policy");
    let mut dialer = transport!(checked(&dialer_key, &dialer_handle));
    let mut listener = transport!(checked(&listener_key, &listener_handle));

    let address = listen(&mut listener).await;
    let (outbound, inbound) = connect(&mut dialer, &mut listener, address).await;
    outbound.expect("outbound upgrade");
    inbound.expect("inbound upgrade");

    let mut want = GuardStats::default();
    want.accepted = 1;
    want.negotiation_verified = 1;
    assert_eq!(dialer_handle.stats(), want);
    assert_eq!(listener_handle.stats(), want);
    assert_eq!(
        dialer_handle
            .pin(&listener_peer)
            .expect("TLS evidence is pinned")
            .level,
        3
    );
    assert_eq!(
        listener_handle
            .pin(&dialer_peer)
            .expect("TLS evidence is pinned")
            .level,
        3
    );
}
