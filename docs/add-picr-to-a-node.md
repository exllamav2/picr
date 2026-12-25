# Add PICR to a node you already have

A guard wraps the security layer of a libp2p node. It changes nothing on the
wire and needs nothing from the peer. It gives each security session a level:
0 for a classical key exchange such as X25519, 3 for X25519MLKEM768. A session
of level 1 or higher sets a pin for that peer, and by default a later session
below the pin is refused.

A first contact has no pin yet. Only a static pin that you set for the peer, a
global floor for all peers or the experimental negotiation check can refuse it.
A classical first contact sets no pin, so a man in the middle who is there from
the start is not noticed.

Some connections do not say which key exchange ran. The guard learns nothing
from them, and a learned pin does not hold there, while floors and static pins
do. With Go that is WebRTC. With Rust it is QUIC and WebRTC. With JavaScript it
is QUIC, WebTransport, WebRTC and every TLS connection that the node accepts.
With Python it is WebRTC and, before Python 3.15 or OpenSSL 3.2, TLS over TCP,
WebSocket or a relay. The guard writes `picr: cannot see the key exchange` when
it accepts such a connection, once for each protocol. The [threat
model](threat-model.md#what-the-current-guards-cover) has the table.

Each program below is complete, and CI runs it against this tree.
`tools/check_docs.sh` checks that the page shows it word for word. The Go,
Rust and JavaScript programs start a guarded node on loopback and exit. The
Python program wraps the host and prints its counters, because py-libp2p
listens only inside its async runner. The programs keep their pins in memory,
so a restart forgets them. [Keep the pins over a
restart](#keep-the-pins-over-a-restart) says how to save them.

The guard judges only the connections that pass through it. Each program below
covers its whole node. A part of your own node that no guard covers is not
judged at all, not even against a static pin. In Rust the `Behaviour` covers
what the wrappers do not.

Put TLS first in your list of security protocols, as the programs do. The
dialer's order decides, and a dialer that offers Noise first gets Noise, which
is classical: the guard then learns no pin over TCP.

No package is on crates.io, npm or PyPI. The lines below install a release
straight from GitHub. To work with a checkout instead, see [Use a
checkout](#use-a-checkout). [Tested libp2p
versions](#tested-libp2p-versions) says which versions of libp2p each guard
works with.

## Go

`impl/picr-libp2p-go` judges the connections of a `go-libp2p` host; see its
[README](../impl/picr-libp2p-go/README.md) for every knob.

Add `picrlibp2p.Protect(guard)` as the last option of `libp2p.New`, and leave
your other options as they are. It wraps every security protocol of the host,
which covers TCP, WebSocket and relayed connections. It also adds a connection
gater, which covers QUIC, WebTransport and WebRTC. If it cannot do that, for
example because a later option adds a protocol, the host does not start.

- `Protect` keeps the order of your `libp2p.Security` options, so put TLS
  first. A host without them gets TLS and then Noise, as always in go-libp2p.
- Your own gater stays in `libp2p.ConnectionGater`. The guard judges first,
  and then your gater is asked.
- go-libp2p also uses WebRTC, unless you name the transports as the program
  does. A learned pin does not hold there.

You can also install [each part by
hand](../impl/picr-libp2p-go/README.md#each-part-by-hand). Your node needs
every part, and nothing tells you when one is missing.

```sh
go get github.com/exllamav2/picr/impl/picr-libp2p-go@v0.3.0-alpha
```

<!-- snippet: impl/picr-libp2p-go/examples/addpicr/main.go -->
```go
// Command addpicr protects a libp2p host with a PICR guard.
package main

import (
	"crypto/rand"
	"fmt"

	picr "github.com/exllamav2/picr/impl/picr-go"
	picrlibp2p "github.com/exllamav2/picr/impl/picr-libp2p-go"
	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	libp2pquic "github.com/libp2p/go-libp2p/p2p/transport/quic"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
)

func main() {
	key, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		panic(err)
	}

	// The default policy refuses a peer that comes back weaker than its
	// pin. picr.ReportOnlyPolicy() only logs it, for a migration that
	// measures first.
	policy := picr.DefaultPinPolicy()
	guard, err := picrlibp2p.NewGuard(policy)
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
		// The last option. The guard then judges every connection, over TCP
		// with TLS or Noise, which are the defaults of go-libp2p, and over QUIC.
		picrlibp2p.Protect(guard),
	)
	if err != nil {
		panic(err)
	}
	defer h.Close()

	fmt.Println("peer", h.ID(), "listening on", h.Addrs())
}
```

## Rust

`impl/picr-libp2p-rs` guards a node that `SwarmBuilder` builds; see its
[README](../impl/picr-libp2p-rs/README.md). One `Guard` goes to two places:

- `guard.tls_and_noise()` takes the place of `noise::Config::new` or
  `(tls::Config::new, noise::Config::new)`. It offers TLS first and then Noise.
  Pass it to `with_tcp`, and also to `with_websocket` and `with_relay_client` if
  your node calls them.
- `picr_libp2p::Behaviour` judges the connections that no wrapped part has
  judged, for example one over a security protocol that you did not wrap. Make
  it the first field of your behaviour. Its only event is a `RefusedError`, when
  it closes a connection that it had let in. Give your event loop an arm for it:
  some programs, such as the file-sharing example of rust-libp2p, panic on an
  event that they do not know.

QUIC has its own wrapper, `quic_transport`, shown below. Without it the
`Behaviour` still judges QUIC, but only after the dial has chosen the
connection, so libp2p does not try another address of the peer.

Noise is classical: a node that sets up Noise only learns no pin over TCP.
Without the `Behaviour`, a `noise::Config::new` next to a guarded TLS is never
judged. An attacker in the middle can then move the session to Noise, no pin
stops it and nothing is logged. If several swarms share one guard, give each of
them the `Behaviour`.

The `Behaviour` does not work with `libp2p-mplex`, or with any other
multiplexer that polls the connection with a waker of its own: it would refuse
every peer that has a pin. Use Yamux, or leave the `Behaviour` out and wrap
every protocol.

The `Behaviour` cannot do all that a wrapper does. If two sessions with one peer
are finished at the same moment, it can let the one that no guard judged run
until the other one has its connection, and then it closes it. [Its
documentation](../impl/picr-libp2p-rs/src/behaviour.rs) says what else it cannot
do. So wrap all you can.

```toml
picr-libp2p = { git = "https://github.com/exllamav2/picr", tag = "v0.3.0-alpha" }
```

The program below needs these two as well. A node that you have has them
already:

```toml
libp2p = { version = "0.57.1", features = ["tokio", "tcp", "noise", "tls", "yamux", "quic"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

<!-- snippet: impl/picr-libp2p-rs/examples/add_picr.rs -->
```rust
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
```

## JavaScript

`impl/picr-libp2p-js` judges the connections of a js-libp2p node; see its
[README](../impl/picr-libp2p-js/README.md). Node 26 runs the TypeScript program
below as it is, without a build step.

Put `protect(guard, …)` around all options of `createLibp2p`. It wraps every
connection encrypter, which covers TCP, WebSocket and relayed connections. It
also adds a connection gater, which covers QUIC, WebTransport and WebRTC. If it
cannot do that, for example because the encrypters are replaced after it, the
node does not start.

- Put `protect` around all options. If both the encrypters and the gater are
  replaced after it, nothing of the guard is left in the node, and it starts without
  protection. Its [README](../impl/picr-libp2p-js/README.md) says what an empty list
  of encrypters changes.
- `protect` keeps the order of your `connectionEncrypters`, so put TLS first.
  Without this option the node gets TLS and then Noise.
- Your own gater stays in `connectionGater`. The guard judges first, and then
  your gater is asked.

Node.js cannot read the key exchange of a TLS connection that it accepts, so a
node learns pins only from the peers that it dials: a node that only accepts
connections gets no learned pins. Set a static pin only for a peer that you
dial. Above 0 it refuses every TLS session that the peer opens to your node.

```sh
npm config set allow-remote=root --location=project
npm install \
  https://github.com/exllamav2/picr/releases/download/v0.3.0-alpha/picr-js-0.3.0-alpha.tgz \
  https://github.com/exllamav2/picr/releases/download/v0.3.0-alpha/picr-libp2p-js-0.3.0-alpha.tgz \
  libp2p@3 @libp2p/tcp@11 @libp2p/yamux@8
```

The first line is for npm 12, which refuses a package from a web address with
`EALLOWREMOTE`. It allows the addresses that your own `package.json` names. It
writes that into the `.npmrc` of the project. Commit this file, because `npm ci`
needs it too. pnpm, Yarn and Bun need no such line. Use their `add` with the same
addresses, and for Yarn write the name in front of each: `picr-js@https://…`.

The program imports the last three packages itself; leave them out if your
project has them already. It is an ES module, so `package.json` needs
`"type": "module"`.

To check the two files first, download them with their `.sha256` and
`.sigstore.json` files, check them as [Verifying a
release](../README.md#verifying-a-release) says, and install the files that
you checked:

```sh
npm install ./picr-js-0.3.0-alpha.tgz ./picr-libp2p-js-0.3.0-alpha.tgz \
  libp2p@3 @libp2p/tcp@11 @libp2p/yamux@8
```

<!-- snippet: impl/picr-libp2p-js/examples/add_picr.ts -->
```ts
import { tcp } from "@libp2p/tcp";
import { yamux } from "@libp2p/yamux";
import { createLibp2p } from "libp2p";
import { defaultPinPolicy } from "picr-js";
import { Guard, protect } from "picr-libp2p-js";

// The default policy refuses a peer that comes back weaker than its pin.
// reportOnlyPolicy() only logs it, for a migration that measures first.
const policy = defaultPinPolicy();
const guard = new Guard(policy);

// protect wraps every connection encrypter and adds a gater. Without
// connectionEncrypters, as here, the node gets TLS and then Noise.
const node = await createLibp2p(protect(guard, {
  addresses: {
    listen: ["/ip4/127.0.0.1/tcp/0"],
  },
  transports: [tcp()],
  streamMuxers: [yamux()],
}));

console.log(
  "peer",
  node.peerId.toString(),
  "listening on",
  node.getMultiaddrs().map((address) => address.toString()),
);
console.log("guard stats:", guard.stats());
await node.stop();
```

In a browser, set `connectionEncrypters: [noise()]`, because the TLS of
js-libp2p does not run there. `checkedEncrypters`, the experimental
negotiation check, needs the same choice: pass it `encrypters: [noise()]`.

Helia builds libp2p from its own defaults, and they put Noise before TLS. Use
`createHelia({ libp2p: protect(guard) })`, with your own options for libp2p, if
you have some, as the second argument of `protect`. Helia then takes TLS first
and the gater from there, and keeps its other defaults. Do not add
`config: 'merge'`: it puts Helia's list in front of yours, so the node dials with
Noise and learns no pins. Helia 7.2.2 was [tried with a
guard](ADOPTION.md#tried-with-real-programs). To use none of Helia's defaults,
take `createHeliaLight` from `helia/light` and `withLibp2pLight` from
`@helia/libp2p/light`, which gives your options to libp2p as they are.

## Python

`impl/picr-libp2p-py` wraps the py-libp2p `TransportUpgrader` and hooks
the swarm for connections the upgrader never sees; see its
[README](../impl/picr-libp2p-py/README.md). It needs Python 3.11 or newer.

Over TCP, WebSocket or a relay the guard learns from TLS only with Python 3.15
or newer and OpenSSL 3.2 or newer. With an older Python only QUIC and
WebTransport sessions teach it anything, so turn QUIC on, with
`new_host(..., enable_quic=True)`. Some dials to that listener [can time
out](#tested-libp2p-versions), with and without PICR. Call `install` before the
host listens or dials: it does not judge connections that already exist.

```sh
pip install \
  "picr @ git+https://github.com/exllamav2/picr@v0.3.0-alpha#subdirectory=impl/picr-py" \
  "picr-libp2p[libp2p] @ git+https://github.com/exllamav2/picr@v0.3.0-alpha#subdirectory=impl/picr-libp2p-py"
```

The `[libp2p]` extra adds py-libp2p 0.8.3 and a tested aioquic. Leave it out if
your program has its own versions of them.

<!-- snippet: impl/picr-libp2p-py/examples/add_picr.py -->
```python
"""Wrap a py-libp2p host with a PICR guard."""

from libp2p import new_host
from libp2p.crypto.ed25519 import create_new_key_pair
from libp2p.crypto.x25519 import create_new_key_pair as create_noise_key
from libp2p.security.noise.transport import PROTOCOL_ID as NOISE
from libp2p.security.noise.transport import Transport as NoiseTransport
from libp2p.security.tls.transport import PROTOCOL_ID as TLS
from libp2p.security.tls.transport import TLSTransport

from picr_libp2p import Guard, install

key_pair = create_new_key_pair()
noise_key = create_noise_key().private_key
host = new_host(
    key_pair=key_pair,
    # TLS first. The default list starts with Noise, which is classical, so the
    # guard would learn nothing over TCP. The default also allows plaintext.
    sec_opt={
        TLS: TLSTransport(key_pair),
        NOISE: NoiseTransport(key_pair, noise_privkey=noise_key),
    },
)
# The default policy refuses a peer that comes back weaker than its pin.
# Guard(policy=picr.PinPolicy.report_only()) only logs it, for a migration
# that measures first.
guard = Guard()
wrapped = install(host.get_network(), guard)
assert wrapped.guard is guard
print("peer", host.get_id(), "guarded; stats:", guard.stats())
```

## Check that it works

Connect another node to yours, then read the guard's counters: `Stats()` in Go,
`stats()` in the other three. Every session that the guard judges counts as
accepted or refused. If both counts are 0 while a peer is connected, that
connection did not pass the guard, for example because the guard was made and
never put into the node. In Rust the `Behaviour` counts what no wrapper judged
too, so also look for `picr: no guard wraps the security protocol of a
connection` in the log.

## Use a checkout

With a checkout, or with the unpacked source tarball of a release, name the
folders instead:

- **Go:** two lines in your `go.mod`:

  ```text
  replace github.com/exllamav2/picr/impl/picr-go => <checkout>/impl/picr-go
  replace github.com/exllamav2/picr/impl/picr-libp2p-go => <checkout>/impl/picr-libp2p-go
  ```

- **Rust:** `picr-libp2p = { path = "<checkout>/impl/picr-libp2p-rs" }`.
- **JavaScript:** run `tools/release/npm_pack.sh` in the checkout and install
  the two files that it writes to `dist/npm/`. Or put `"picr-js":
  "file:<checkout>/impl/picr-js"` and `"picr-libp2p-js":
  "file:<checkout>/impl/picr-libp2p-js"` in your `package.json`, after
  `npm ci --ignore-scripts` in `<checkout>/impl/picr-libp2p-js`. npm links a
  `file:` package but does not install what it depends on.
- **Python:** `pip install <checkout>/impl/picr-py
  "<checkout>/impl/picr-libp2p-py[libp2p]"`, with `[libp2p]` as above.

## Tested libp2p versions

CI tests each guard with the versions in its lock file. On 24 and 25 December
2026 the whole test suite of each guard, with the generated cases of the
negotiation check, also passed with the versions in the second column.
The runs used Go 1.27, Rust 1.100, Node 26.13 and Python 3.15.

| Guard | Tests pass with | The package accepts |
|---|---|---|
| Go | go-libp2p v0.51.0, v0.52.0, v0.53.0, v0.54.0 and v0.55.0. CI uses v0.55.0. | v0.55.0 or newer. Go builds with the newest version that a module of your program asks for. |
| Rust | libp2p 0.57.0 and 0.57.1. CI uses 0.57.1. | 0.57.1 or a newer 0.57 release. |
| JavaScript | Six sets from libp2p 3.3.12 to 3.6.2. CI uses 3.6.2. | For the five `@libp2p` packages that the guard needs at run time: the version that CI uses, or a newer one with the same major version. |
| Python | py-libp2p 0.8.3 with aioquic 1.9.1, 1.9.2, 1.9.3 and 1.10.0. CI uses aioquic 1.9.3. | With the extra `[libp2p]`: py-libp2p 0.8.3 and aioquic from 1.9.3 up to, not including, 1.11. Without the extra, pip leaves your versions alone. |

- Versions of go-libp2p before v0.55.0 have [published security
  holes](https://github.com/libp2p/go-libp2p/security/advisories). Up to v0.52.0,
  an attacker in the middle can take over a WebTransport connection. A guard does
  not notice that. v0.55.0 needs quic-go v0.67.0.
- The Rust guard does not work with libp2p 0.56.0. A TLS session there
  gives the guard no evidence.
- Use rustls 0.23.49 or newer in Rust: `cargo update -p rustls`. A listener with
  0.23.45 to 0.23.48 [rejects some TLS dials from Rust
  nodes](https://github.com/rustls/rustls/issues/3520), with and without PICR. The
  dialer then gets the alert `MissingExtension`.
- The six JavaScript sets are libp2p 3.3.12, 3.5.1, 3.5.5, 3.5.6, 3.6.1
  and 3.6.2, each with the `@libp2p` packages of about the same date. The
  oldest set has `@libp2p/noise` 17.0.4 and `@libp2p/tls` 3.1.11, the
  newest 17.0.16 and 3.1.20.
- JavaScript and Python nodes can connect over TLS from `@libp2p/tls`
  3.1.20 on. Older versions reject the certificates of py-libp2p, with and
  without PICR.
- The JavaScript guard reads `socket`, a property of the stream that
  `@libp2p/tls` returns. It is not documented. If a later release drops
  it, TLS sessions are unobservable.
- The Python guard patches private methods of aioquic and reads private
  parts of py-libp2p. The extra therefore names py-libp2p 0.8.3 exactly,
  and of aioquic only the releases up to 1.10, so that a fix in a later
  1.10 release needs no new PICR release. If such a release changes the
  private methods, the guard logs "aioquic TLS internals changed; QUIC
  sessions unobservable".
  py-libp2p 0.8.1 and 0.8.2 do not install on Python 3.14 or 3.15. On
  Python 3.13, 0.8.2 failed a test with real QUIC connections.
- A QUIC listener of py-libp2p 0.8.3 runs no timer that sends a lost packet of its
  handshake again. If a packet gets lost or overtakes another one, the dial can
  time out, with and without PICR. Without PICR, 40 of 82 dials from rust-libp2p
  did so on a simulated network with varying delays. Dials from go-libp2p almost
  always connected.
- py-libp2p 0.8.3 takes zeroconf from 0.149.16 up to, not including,
  0.151.0. The tests passed with 0.149.16 and 0.150.5. The guard does not
  use zeroconf itself.

To test another version, run the tests of one guard with it:

```sh
python3 tools/try_libp2p_version.py go github.com/libp2p/go-libp2p=<version>
python3 tools/try_libp2p_version.py rust libp2p=<version>
python3 tools/try_libp2p_version.py js @libp2p/noise=<version>
python3 tools/try_libp2p_version.py python aioquic=<version> --python python3.15
```

The script needs a checkout and the network. It changes the version in a
copy of the checkout, runs the tests as CI does, with the generated cases
of the negotiation check, and prints PASS or FAIL.

## Keep the pins over a restart

After a restart, a guard without a file treats every peer as a first
contact. A node that runs for real should therefore keep its pins in a
file. That takes three calls:

| | Create, once | Open, at every start | Stop |
| --- | --- | --- | --- |
| Go | `picrlibp2p.CreatePinFile(path)` | `picrlibp2p.OpenGuard(path, policy)` | `guard.Close()` |
| Rust | `picr_libp2p::create_pin_file(&path)` | `Guard::open(&path, policy)` | `guard.close()` |
| JavaScript | `await createPinFile(path)` | `await openGuard(path, policy)` | `await guard.close()` |
| Python | `create_pin_file(path)` | `Guard.open(path)` | `guard.close()` |

- Create the file in the step that creates the identity key of the node. For
  a node that already has its key, do it once by hand:
  `python -m picr.pin_file create FILE`, as the user of the node. The tool
  comes with the Python package `picr`; a command of your own program can
  call the create function of your language instead.
- In a container, put the file on a volume and mount its folder, not the file
  alone. A save replaces the file, and that fails for a mounted one.
- Open takes the place of the constructor (`NewGuard`, `Guard::new`,
  `new Guard`, `Guard()`). The rest of the program stays as it is. In
  JavaScript both functions come from `picr-libp2p-js/persist`. In Python,
  `create_pin_file` and `Guard` come from `picr_libp2p`.
- If your node has kept its pins in storage of its own until now, move them once:
  open the guard, call `RestorePin` (`restore_pin`, `restorePin`) for each one,
  and flush.
- Open fails when the file is missing or damaged. Then stop the start. A node
  that goes on with an empty guard, or that creates the file at every start,
  gives up its protection when somebody deletes the file.
- The guard saves a new pin after a second, or up to ten seconds later when
  saving is slow, and writes in the background. Close saves what is left. A
  service that is stopped with a signal, such as SIGTERM, has to handle it and
  call close.

The file is the same in all four languages. `python -m picr.pin_file` lists,
checks and resets the pins of a stopped node.
[Pin files](design/pin-files.md) has the rules, the status call and what the
guard does when a save fails.

## When a session is refused

The connection closes before any application data; the [Rust](#rust)
`Behaviour` has one exception. The guard writes one
warning to the log of the program, and the dial fails with a `RefusedError`.
In Go the two look like this:

```text
WARN picr: refused session peer=12D3KooW… protocol=/noise reason="level 0 is below the learned pin 3" advice="if the peer changed on purpose, call Reset(peer)" left_out=0
picr pin store refused session with 12D3KooW… negotiated as /noise: level 0 is below the learned pin 3 [SuiteWeakened]
```

The text of the error is the same in all four languages. The log line has the
same message and fields in the log of each language, and names the reset call
of that language. [What the guard logs](design/pin-files.md#what-the-guard-logs)
lists every line, its fields and how often it is written.

The Rust guard logs through `tracing`. A program without a subscriber prints
none of these lines, not even for a refusal. Add one, for example
`tracing_subscriber::fmt::init()`. With its `env-filter` feature, set
`RUST_LOG=warn` as well.

Only the side that refuses has the reason. The other side sees a closed
connection. When a listener refuses, the dial on the other side can even
succeed, and the connection closes right after it.

The `RefusedError` has the peer, the security protocol and the findings. libp2p
puts other errors around it, so a program has to look for it:

| Language | How to get it |
| --- | --- |
| [Go](../impl/picr-libp2p-go/README.md#refused-connections) | `errors.As(err, &refused)` with `var refused *picrlibp2p.RefusedError`. Over QUIC, WebTransport and WebRTC the dial fails with `swarm.ErrGaterDisallowedConnection` instead. |
| [Rust](../impl/picr-libp2p-rs/README.md#refused-connections) | `RefusedError::find(&error)` with the error of `SwarmEvent::OutgoingConnectionError` or `IncomingConnectionError`. When the `Behaviour` closes a connection that it had let in, its event is the `RefusedError`. |
| [JavaScript](../impl/picr-libp2p-js/README.md#refused-connections) | js-libp2p keeps only the text, so check `error.message.startsWith("picr pin store refused session")`. Over QUIC, WebTransport and WebRTC `node.dial` throws the `RefusedError` itself. |
| [Python](../impl/picr-libp2p-py/README.md#refused-connections) | `RefusedError.find(error)` with the `SwarmDialAllFailedError`. Import `RefusedError` from `picr_libp2p`. |

The statistics and the audit events of the guard have the refusal as well.

The finding in the brackets of the error names the rule. The reason in the log
line says the same in words: `below the learned pin` is `SuiteWeakened`,
`below the static pin` is `BelowStaticPin`, `below the global floor` is
`BelowGlobalFloor`, `has no binding` is `BindingLost`, and
`the suite is unknown` is `SuiteUnknown`. What helps depends on the finding:

| Finding | Meaning | What to do |
| --- | --- | --- |
| `BelowGlobalFloor` | The session's measured level is below the configured `globalMinPqLevel` floor. | Policy, not history. Lower the floor only if it was set too high. |
| `BelowStaticPin` | The session is below a static pin you set for this peer. | Check that the peer still is who the pin assumed. Then set a lower level, or level 0 to take the pin back. |
| `SuiteWeakened` | The peer proved a stronger suite before and now ran a weaker one. | The learned pin worked. If the peer's stack changed on purpose, call `reset(peer)` (`Reset` in Go) to forget the learned pin. |
| `BindingLost` | An earlier session had verified PICR offers and this one has none. The peer switched its offer off, or another security protocol ran, which carries none. | Logged only, by default. Treat it like a weakening if it repeats. |
| `SuiteUnknown` | The negotiated suite is not in this node's registry, for example a group that is too new for it. | Counted as level 0, so a learned pin, a global floor, a static pin or `onUnknownSuite = Refuse` all refuse it. The common cause is a strong new group the registry lacks: add the suite to the registry rather than reset, which would give up the pin. |
| `SuiteUnknown` with `TransportUnobserved` | The transport can never tell which suite ran, for example WebRTC. | Counted as level 0 for a global floor, a static pin and `onUnknownSuite = Refuse`. A learned pin neither refuses it nor changes. |

After `reset(peer)` the next session is judged as a first contact. A pin
expires 180 days, the default `maxAge`, after the last session that reached
its level. After a failed dial, go-libp2p and py-libp2p wait before they dial
the peer again, also after a reset. Their READMEs say how to end the wait. The
pin of a stopped node can be reset in its
[pin file](#keep-the-pins-over-a-restart) with
`python -m picr.pin_file reset FILE PEER`.
