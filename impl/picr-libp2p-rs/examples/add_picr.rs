use libp2p::futures::StreamExt;
use libp2p::swarm::{SwarmEvent, dummy};
use libp2p::{Multiaddr, SwarmBuilder, identity, tcp, yamux};
use picr_libp2p::picr_core::PinPolicy;
use picr_libp2p::{PicrHandle, noise_config, tls_config};

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<(), String> {
    let keypair = identity::Keypair::generate_ed25519();
    // The default refuses a live pinned peer that weakens.
    let handle = PicrHandle::new(PinPolicy::default()).map_err(|error| error.to_string())?;
    let tls_handle = handle.clone();

    let mut swarm = SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            (
                move |keypair: &identity::Keypair| tls_config(keypair, tls_handle.clone()),
                move |keypair: &identity::Keypair| noise_config(keypair, handle.clone()),
            ),
            yamux::Config::default,
        )
        .map_err(|error| format!("security config: {error}"))?
        .with_behaviour(|_| dummy::Behaviour)
        .expect("dummy behaviour")
        .build();

    swarm
        .listen_on(
            "/ip4/127.0.0.1/tcp/0"
                .parse::<Multiaddr>()
                .map_err(|error| format!("parse listen multiaddr: {error}"))?,
        )
        .map_err(|error| format!("start tcp listener: {error}"))?;

    loop {
        if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
            println!("peer {} listening on {address}", swarm.local_peer_id());
            return Ok(());
        }
    }
}
