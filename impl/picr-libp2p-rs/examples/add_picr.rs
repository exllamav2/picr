use std::error::Error;

use libp2p::futures::StreamExt;
use libp2p::swarm::SwarmEvent;
use libp2p::{Multiaddr, SwarmBuilder, identity, tcp, yamux};
use picr_libp2p::picr_core::PinPolicy;
use picr_libp2p::{Behaviour, Guard, quic_transport};

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<(), Box<dyn Error>> {
    let keypair = identity::Keypair::generate_ed25519();
    // The default policy refuses a peer that comes back weaker than its
    // pin. PinPolicy::report_only() only logs it, for a migration that
    // measures first.
    let guard = Guard::new(PinPolicy::default())?;

    let mut swarm = SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            guard.tls_and_noise(),
            yamux::Config::default,
        )?
        .with_other_transport(|keypair| {
            quic_transport(libp2p::quic::Config::new(keypair), guard.clone())
        })?
        // The behaviour judges what the lines above do not wrap. A node with
        // behaviours of its own makes it the first field of its behaviour.
        .with_behaviour(|_| Behaviour::new(guard.clone()))?
        .build();

    swarm.listen_on("/ip4/127.0.0.1/tcp/0".parse::<Multiaddr>()?)?;
    swarm.listen_on("/ip4/127.0.0.1/udp/0/quic-v1".parse::<Multiaddr>()?)?;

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
