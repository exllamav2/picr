use libp2p::futures::StreamExt;
use libp2p::swarm::{SwarmEvent, dummy};
use libp2p::{Multiaddr, SwarmBuilder, identity, tcp, yamux};
use picr_libp2p::picr_core::PinPolicy;
use picr_libp2p::{Guard, noise_config, quic_transport, tls_config};

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<(), String> {
    let keypair = identity::Keypair::generate_ed25519();
    // The default policy refuses a peer that comes back weaker than its
    // pin. PinPolicy::report_only() only logs it, for a migration that
    // measures first.
    let guard = Guard::new(PinPolicy::default()).map_err(|error| error.to_string())?;
    let tls_guard = guard.clone();
    let quic_guard = guard.clone();

    let mut swarm = SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            (
                move |keypair: &identity::Keypair| tls_config(keypair, tls_guard.clone()),
                move |keypair: &identity::Keypair| noise_config(keypair, guard.clone()),
            ),
            yamux::Config::default,
        )
        .map_err(|error| format!("security config: {error}"))?
        .with_other_transport(move |keypair| {
            quic_transport(libp2p::quic::Config::new(keypair), quic_guard)
        })
        .map_err(|error| format!("quic transport: {error}"))?
        .with_behaviour(|_| dummy::Behaviour)
        .expect("dummy behaviour")
        .build();

    swarm
        .listen_on(
            "/ip4/127.0.0.1/tcp/0"
                .parse::<Multiaddr>()
                .map_err(|error| format!("parse tcp multiaddr: {error}"))?,
        )
        .map_err(|error| format!("start tcp listener: {error}"))?;
    swarm
        .listen_on(
            "/ip4/127.0.0.1/udp/0/quic-v1"
                .parse::<Multiaddr>()
                .map_err(|error| format!("parse quic multiaddr: {error}"))?,
        )
        .map_err(|error| format!("start quic listener: {error}"))?;

    // Wait until both listeners report an address, then print them all.
    let mut new_addrs = 0;
    loop {
        if let SwarmEvent::NewListenAddr { .. } = swarm.select_next_some().await {
            new_addrs += 1;
            if new_addrs == 2 {
                for address in swarm.listeners() {
                    println!("peer {} listening on {address}", swarm.local_peer_id());
                }
                return Ok(());
            }
        }
    }
}
