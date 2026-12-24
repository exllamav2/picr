//! `RefusedError::find` with the errors of a complete host. Every layer of the
//! `SwarmBuilder` wraps the error of the guard in another way.

use std::error::Error;
use std::time::Duration;

use libp2p::futures::StreamExt;
use libp2p::identity::Keypair;
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{Multiaddr, PeerId, Swarm, SwarmBuilder, quic, relay, tcp, yamux};
use picr_core::PinPolicy;
use picr_libp2p::{
    PicrHandle, RefusedError, noise_config, quic_transport, security_config, tls_config,
};

const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(NetworkBehaviour)]
#[behaviour(prelude = "libp2p::swarm::derive_prelude")]
struct Behaviour {
    relay: relay::client::Behaviour,
}

/// TCP, QUIC, DNS, WebSocket and a relay client, all with the same guard.
async fn host(key: &Keypair, handle: &PicrHandle) -> Swarm<Behaviour> {
    let handles = || handle.clone();
    let (tls, noise, quic, websocket, relay) =
        (handles(), handles(), handles(), handles(), handles());
    SwarmBuilder::with_existing_identity(key.clone())
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            (
                move |key: &Keypair| tls_config(key, tls),
                move |key: &Keypair| noise_config(key, noise),
            ),
            yamux::Config::default,
        )
        .expect("TCP")
        .with_other_transport(move |key| quic_transport(quic::Config::new(key), quic))
        .expect("QUIC")
        .with_dns()
        .expect("DNS")
        .with_websocket(
            move |key: &Keypair| security_config(key, websocket),
            yamux::Config::default,
        )
        .await
        .expect("WebSocket")
        .with_relay_client(
            move |key: &Keypair| security_config(key, relay),
            yamux::Config::default,
        )
        .expect("relay client")
        .with_behaviour(|_, relay| Behaviour { relay })
        .expect("behaviour")
        .build()
}

/// The text of the refusal is in `error`, and a user can get at its fields.
fn assert_refused(error: &(dyn Error + 'static), peer: PeerId, protocol: &str, reason: &str) {
    let refused = RefusedError::find(error).unwrap_or_else(|| panic!("no refusal: {error:?}"));
    assert_eq!((refused.peer, &*refused.protocol), (peer, protocol));
    assert_eq!(
        refused.to_string(),
        format!(
            "picr pin store refused session with {peer} negotiated as {protocol}: \
             {reason} [BelowStaticPin]"
        )
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_is_found_in_the_errors_of_a_complete_host() {
    const TLS: &str = "level 3 is below the static pin 5";
    const QUIC: &str =
        "level 0 is below the static pin 5 (the transport cannot report its key exchange)";
    for (listen, dns, protocol, reason) in [
        ("/ip4/127.0.0.1/tcp/0", false, "/tls/1.0.0", TLS),
        ("/ip4/127.0.0.1/tcp/0", true, "/tls/1.0.0", TLS),
        ("/ip4/127.0.0.1/tcp/0/ws", false, "/tls/1.0.0", TLS),
        ("/ip4/127.0.0.1/udp/0/quic-v1", false, "quic-v1", QUIC),
    ] {
        for strict_dialer in [true, false] {
            let keys = [Keypair::generate_ed25519(), Keypair::generate_ed25519()];
            let handles = [(), ()].map(|()| PicrHandle::new(PinPolicy::default()).expect("policy"));
            let mut dialer = host(&keys[0], &handles[0]).await;
            let mut listener = host(&keys[1], &handles[1]).await;
            let (strict, refused) = if strict_dialer {
                (&handles[0], *listener.local_peer_id())
            } else {
                (&handles[1], *dialer.local_peer_id())
            };
            strict.set_static_pin(refused, 5).expect("static pin");

            listener
                .listen_on(listen.parse().expect("multiaddr"))
                .expect("listen");
            let find = async {
                loop {
                    tokio::select! {
                        event = listener.select_next_some() => match event {
                            SwarmEvent::NewListenAddr { address, .. } => {
                                let mut address = address.to_string();
                                if dns {
                                    address = address.replace("/ip4/127.0.0.1", "/dns4/localhost");
                                }
                                let address: Multiaddr = address.parse().expect("multiaddr");
                                dialer.dial(address).expect("dial");
                            }
                            SwarmEvent::IncomingConnectionError { error, .. } if !strict_dialer => {
                                assert_refused(&error, refused, protocol, reason);
                                break;
                            }
                            _ => {}
                        },
                        event = dialer.select_next_some() => match event {
                            SwarmEvent::OutgoingConnectionError { error, .. } if strict_dialer => {
                                assert_refused(&error, refused, protocol, reason);
                                // The text of a dial error has the causes.
                                let text = error.to_string();
                                let start = "picr pin store refused session";
                                assert_eq!(text.matches(start).count(), 1, "{text}");
                                break;
                            }
                            _ => {}
                        },
                    }
                }
            };
            tokio::time::timeout(TIMEOUT, find)
                .await
                .unwrap_or_else(|_| panic!("no refusal over {listen}"));
        }
    }
}
