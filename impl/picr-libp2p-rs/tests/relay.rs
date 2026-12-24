//! Circuit relay v2 with a checked end-to-end security upgrade.

use std::time::Duration;

use libp2p::core::multiaddr::Protocol;
use libp2p::futures::StreamExt;
use libp2p::identity::Keypair;
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{Swarm, SwarmBuilder, noise, relay, tcp, tls, yamux};
use picr_core::PinPolicy;
use picr_libp2p::{GuardStats, PicrHandle, security_config};

const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(NetworkBehaviour)]
#[behaviour(prelude = "libp2p::swarm::derive_prelude")]
struct ClientBehaviour {
    relay: relay::client::Behaviour,
}

fn relay_node(key: Keypair) -> Swarm<relay::Behaviour> {
    let peer = key.public().to_peer_id();
    SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            (tls::Config::new, noise::Config::new),
            yamux::Config::default,
        )
        .expect("relay TCP transport")
        .with_behaviour(move |_| {
            let mut behaviour = relay::Behaviour::new(peer, relay::Config::default());
            behaviour.set_status(Some(relay::Status::Enable));
            behaviour
        })
        .expect("relay behaviour")
        .build()
}

fn checked_client(key: Keypair, handle: PicrHandle) -> Swarm<ClientBehaviour> {
    let relay_handle = handle;
    SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            (tls::Config::new, noise::Config::new),
            yamux::Config::default,
        )
        .expect("client TCP transport")
        .with_relay_client(
            move |key: &Keypair| security_config(key, relay_handle.clone()),
            yamux::Config::default,
        )
        .expect("checked relay client")
        .with_behaviour(move |_, relay| ClientBehaviour { relay })
        .expect("client behaviour")
        .build()
}

fn checked_stats(accepted: u64, negotiation_verified: u64) -> GuardStats {
    let mut stats = GuardStats::default();
    stats.accepted = accepted;
    stats.negotiation_verified = negotiation_verified;
    stats
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn relayed_connection_is_checked_end_to_end() {
    let relay_key = Keypair::generate_ed25519();
    let relay_peer = relay_key.public().to_peer_id();
    let mut relay_node = relay_node(relay_key);
    relay_node
        .listen_on("/ip4/127.0.0.1/tcp/0".parse().expect("relay listen addr"))
        .expect("relay listen");
    let relay_addr = tokio::time::timeout(TIMEOUT, async {
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } = relay_node.select_next_some().await {
                break address;
            }
        }
    })
    .await
    .expect("relay listener did not start");
    relay_node.add_external_address(relay_addr.clone());

    let listener_key = Keypair::generate_ed25519();
    let listener_peer = listener_key.public().to_peer_id();
    let listener_handle = PicrHandle::new(PinPolicy::default()).expect("policy");
    let dialer_handle = PicrHandle::new(PinPolicy::default()).expect("policy");
    let mut listener = checked_client(listener_key, listener_handle.clone());
    let mut dialer = checked_client(Keypair::generate_ed25519(), dialer_handle.clone());

    let circuit_addr = relay_addr
        .clone()
        .with(Protocol::P2p(relay_peer))
        .with(Protocol::P2pCircuit);
    listener
        .listen_on(circuit_addr.clone())
        .expect("listen on circuit");

    tokio::time::timeout(TIMEOUT, async {
        loop {
            tokio::select! {
                _event = relay_node.select_next_some() => {}
                event = listener.select_next_some() => {
                    if matches!(&event, SwarmEvent::NewListenAddr { address, .. } if address.iter().any(|protocol| matches!(protocol, Protocol::P2pCircuit))) {
                        break;
                    }
                }
            }
        }
    })
    .await
    .expect("relay reservation did not produce a circuit address");

    let dial_addr = circuit_addr.with(Protocol::P2p(listener_peer));
    dialer.dial(dial_addr).expect("dial relayed peer");
    let mut dialer_connected = false;
    let mut listener_connected = false;
    tokio::time::timeout(TIMEOUT, async {
        while !(dialer_connected && listener_connected) {
            tokio::select! {
                _event = relay_node.select_next_some() => {}
                event = listener.select_next_some() => {
                    if matches!(event, SwarmEvent::ConnectionEstablished { peer_id, .. } if peer_id == *dialer.local_peer_id()) {
                        listener_connected = true;
                    }
                }
                event = dialer.select_next_some() => {
                    match event {
                        SwarmEvent::ConnectionEstablished { peer_id, .. } if peer_id == listener_peer => {
                            dialer_connected = true;
                        }
                        SwarmEvent::OutgoingConnectionError { error, .. } => {
                            panic!("relayed dial failed: {error:?}")
                        }
                        _ => {}
                    }
                }
            }
        }
    })
    .await
    .expect("relayed connection was not established");

    // The direct client-to-relay TCP security upgrade is intentionally stock
    // here. The single accepted session in each handle is therefore known to
    // be the end-to-end relayed upgrade, not the relay control connection.
    assert_eq!(dialer_handle.stats(), checked_stats(1, 1));
    assert_eq!(listener_handle.stats(), checked_stats(1, 1));
}
