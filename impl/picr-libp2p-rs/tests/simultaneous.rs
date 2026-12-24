//! Hole-punching security roles are logical roles, not socket ownership.

use std::time::Duration;

use libp2p::core::UpgradeInfo;
use libp2p::core::upgrade::{InboundConnectionUpgrade, OutboundConnectionUpgrade};
use libp2p::identity::Keypair;
use picr_core::PinPolicy;
use picr_libp2p::{GuardStats, PicrHandle, security_config};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::compat::TokioAsyncReadCompatExt;

const TIMEOUT: Duration = Duration::from_secs(5);

async fn tcp_pair() -> (
    tokio_util::compat::Compat<TcpStream>,
    tokio_util::compat::Compat<TcpStream>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind role-test listener");
    let address = listener.local_addr().expect("listener address");
    let connect = TcpStream::connect(address);
    let accept = listener.accept();
    let (active, passive) = tokio::join!(connect, accept);
    (
        active.expect("connect role-test pair").compat(),
        passive.expect("accept role-test pair").0.compat(),
    )
}

fn stats() -> GuardStats {
    let mut stats = GuardStats::default();
    stats.accepted = 1;
    stats.negotiation_verified = 1;
    stats
}

async fn upgrade_with_assigned_roles(a_is_client: bool) {
    let key_a = Keypair::generate_ed25519();
    let key_b = Keypair::generate_ed25519();
    let peer_a = key_a.public().to_peer_id();
    let peer_b = key_b.public().to_peer_id();
    let handle_a = PicrHandle::new(PinPolicy::default()).expect("policy");
    let handle_b = PicrHandle::new(PinPolicy::default()).expect("policy");
    let upgrade_a = security_config(&key_a, handle_a.clone()).expect("security config");
    let upgrade_b = security_config(&key_b, handle_b.clone()).expect("security config");
    let info_a = upgrade_a
        .protocol_info()
        .into_iter()
        .next()
        .expect("TLS is first");
    let info_b = upgrade_b
        .protocol_info()
        .into_iter()
        .next()
        .expect("TLS is first");
    let (socket_a, socket_b) = tcp_pair().await;

    // In hole punching rust-libp2p chooses the security role from
    // DialOpts::role, not from which side happened to open or accept the TCP
    // socket. Drive the two endpoints in both logical-role assignments over
    // the same kind of already-connected socket pair.
    let upgrades = async {
        if a_is_client {
            tokio::join!(
                upgrade_a.upgrade_outbound(socket_a, info_a),
                upgrade_b.upgrade_inbound(socket_b, info_b),
            )
        } else {
            tokio::join!(
                upgrade_a.upgrade_inbound(socket_a, info_a),
                upgrade_b.upgrade_outbound(socket_b, info_b),
            )
        }
    };
    let (result_a, result_b) = tokio::time::timeout(TIMEOUT, upgrades)
        .await
        .expect("assigned-role upgrade timed out");
    let (seen_b, _) = result_a.expect("endpoint A upgrade");
    let (seen_a, _) = result_b.expect("endpoint B upgrade");
    assert_eq!(seen_b, peer_b);
    assert_eq!(seen_a, peer_a);
    assert_eq!(handle_a.stats(), stats());
    assert_eq!(handle_b.stats(), stats());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hole_punching_client_role_runs_as_outbound() {
    upgrade_with_assigned_roles(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hole_punching_listener_role_runs_as_inbound() {
    upgrade_with_assigned_roles(false).await;
}
