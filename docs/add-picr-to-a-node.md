# Add PICR to a node you already have

PICR watches the security sessions of a libp2p node and keeps a
per-peer floor: after a strong session to a peer, a later session that
weakens is refused. The four guard packages wrap the security layer of
an existing node. They change nothing on the wire and need nothing
from the peer.

Each program below is complete: it brings up a guarded node that
listens on loopback and exits. These are the same programs CI runs
against this tree, and `tools/check_docs.sh` verifies the page shows
them word for word. Pins learned this way live in the process; a
restart forgets them.

## Go

`impl/picr-libp2p-go` wraps `go-libp2p` secure transports and adds a
connection gater; see its [README](../impl/picr-libp2p-go/README.md)
for every knob.

<!-- snippet: impl/picr-libp2p-go/examples/addpicr/main.go -->
```go
// Command addpicr wraps a libp2p host with the PICR learned-floor guard.
package main

import (
	"crypto/rand"
	"fmt"

	picr "github.com/exllamav2/picr/impl/picr-go"
	picrlibp2p "github.com/exllamav2/picr/impl/picr-libp2p-go"
	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/p2p/muxer/yamux"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
	libp2pquic "github.com/libp2p/go-libp2p/p2p/transport/quic"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
)

func main() {
	key, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		panic(err)
	}

	// The default refuses a live pinned peer that weakens. Set
	// policy.OnWeakened to picr.ActionLog explicitly for a
	// measurement-only migration.
	policy := picr.DefaultPinPolicy()
	guard, err := picrlibp2p.NewGuard(policy)
	if err != nil {
		panic(err)
	}
	// Pass the application's own gater as the second argument.
	gater, err := picrlibp2p.NewGater(guard, nil)
	if err != nil {
		panic(err)
	}

	h, err := libp2p.New(
		libp2p.Identity(key),
		libp2p.ListenAddrStrings(
			"/ip4/127.0.0.1/tcp/0",
			"/ip4/127.0.0.1/udp/0/quic-v1",
		),
		libp2p.Transport(tcp.NewTCPTransport),
		libp2p.Transport(libp2pquic.NewTransport),
		libp2p.Muxer(yamux.ID, yamux.DefaultTransport),
		libp2p.Security(libp2ptls.ID, picrlibp2p.TLSConstructor(guard)),
		libp2p.Security(noise.ID, picrlibp2p.NoiseConstructor(guard)),
		libp2p.ConnectionGater(gater),
	)
	if err != nil {
		panic(err)
	}
	defer h.Close()

	fmt.Println("peer", h.ID(), "listening on", h.Addrs())
}
```

## Rust

`impl/picr-libp2p-rs` turns `tls_config` and `noise_config` into
guarded security upgrades for `SwarmBuilder`; see its
[README](../impl/picr-libp2p-rs/README.md).

<!-- snippet: impl/picr-libp2p-rs/examples/add_picr.rs -->
```rust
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
```

## JavaScript

`impl/picr-libp2p-js` wraps `ConnectionEncrypter`s and adds a
connection gater; see its [README](../impl/picr-libp2p-js/README.md).
Node 26 runs the file directly.

<!-- snippet: impl/picr-libp2p-js/examples/add_picr.ts -->
```ts
import { tcp } from "@libp2p/tcp";
import { yamux } from "@libp2p/yamux";
import { createLibp2p } from "libp2p";
import { defaultPinPolicy } from "picr-js";
import { Guard, guardedGater, guardedNoise, guardedTls } from "picr-libp2p-js";

// The default refuses a live pinned peer that weakens. Set onWeakened
// to Action.Log explicitly for a measurement-only migration.
const policy = defaultPinPolicy();
const guard = new Guard(policy);

const node = await createLibp2p({
  addresses: {
    listen: ["/ip4/127.0.0.1/tcp/0"],
  },
  transports: [tcp()],
  streamMuxers: [yamux()],
  connectionEncrypters: [guardedTls(guard), guardedNoise(guard)],
  // Pass the application's own gater as the second argument.
  connectionGater: guardedGater(guard),
});

console.log(
  "peer",
  node.peerId.toString(),
  "listening on",
  node.getMultiaddrs().map((address) => address.toString()),
);
await node.stop();
```

## Python

`impl/picr-libp2p-py` wraps the py-libp2p `TransportUpgrader` and hooks
the swarm for connections the upgrader never sees; see its
[README](../impl/picr-libp2p-py/README.md).

<!-- snippet: impl/picr-libp2p-py/examples/add_picr.py -->
```python
"""Wrap a py-libp2p host with the PICR learned-floor guard."""

from libp2p import new_host

from picr_libp2p import DowngradeGuard, install

host = new_host()
# The default refuses a live pinned peer that weakens. Pass
# policy=picr.PinPolicy(on_weakened=picr.Action.Log) explicitly for a
# measurement-only migration.
guard = DowngradeGuard()
wrapped = install(host.get_network(), guard)
assert wrapped.guard is guard
print("peer", host.get_id(), "guarded; stats:", guard.stats())
```

## What the guard gives you

Every completed security session is judged against what the peer did
before: a peer that once ran a post-quantum group and now offers only
classical Noise is refused, a first contact is accepted and learned,
and static pins set through the API are enforced. The `beforeDial`
query (`BeforeDial` in Go) tells the dialer the floor and whether a
binding is expected, so the application can pick a transport that can
meet it. The policy defaults to refusal; switch `on_weakened`
(`OnWeakened`) to `Action.Log` only for a measurement-only migration.
