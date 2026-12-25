# picr-libp2p-rs

The PICR guard for rust-libp2p, as the crate `picr-libp2p`. It remembers how strong
the connections of each peer were and refuses a later one that is weaker. The other
peer needs no PICR, and nothing changes on the wire.

**Status:** research prototype. No outside expert has reviewed it.

## Use

Rust 1.88 or newer, for libp2p 0.57.1 or a newer 0.57 release ([tested versions](../../docs/add-picr-to-a-node.md#tested-libp2p-versions)):

```toml
picr-libp2p = { git = "https://github.com/exllamav2/picr", tag = "v0.3.0-alpha" }
```

The guard uses libp2p from crates.io. A program that takes libp2p from git or from a
path does not compile with it: the compiler reports two versions of `libp2p_core`.
A `[patch.crates-io]` entry that points `libp2p` at the same copy fixes that.

One guard judges all connections of the host. Its clones share the same pins:

```rust
use picr_libp2p::picr_core::PinPolicy;
use picr_libp2p::{Guard, quic_transport};

#[derive(NetworkBehaviour)] // needs the feature `macros` of libp2p
struct MyBehaviour {
    picr: picr_libp2p::Behaviour, // the first field
    // … your other behaviours …
}

let guard = Guard::new(PinPolicy::default())?;

let swarm = SwarmBuilder::with_existing_identity(keypair)
    .with_tokio()
    .with_tcp(tcp::Config::default(), guard.tls_and_noise(), yamux::Config::default)?
    .with_other_transport(|key| quic_transport(quic::Config::new(key), guard.clone()))?
    .with_behaviour(|_| MyBehaviour {
        picr: picr_libp2p::Behaviour::new(guard.clone()),
        // … your other behaviours …
    })?
    .build();
```

`tls_and_noise` wraps TLS and then Noise, and `quic_transport` wraps QUIC. The
behaviour judges every connection that none of the wrappers has judged.

[Add PICR to a node](../../docs/add-picr-to-a-node.md#rust) has the complete program,
which CI runs.

- **Add the behaviour, also when you wrap everything.** Nothing else notices a protocol
  that you have forgotten. With a `noise::Config::new` next to a guarded TLS, an attacker
  in the middle can move the session to Noise. For the behaviour such a session has level
  0, so a pinned peer is refused. Without the behaviour no pin stops it.
- **Use Yamux.** The behaviour does not work with `libp2p-mplex`, or with any other
  multiplexer that polls the connection with a waker of its own: it would refuse every
  peer that has a pin. With such a multiplexer, leave the behaviour out and wrap every
  security protocol.
- **Wrap all you can, also with the behaviour.** Only a wrapped TLS teaches the guard a
  pin. And a wrapper refuses earlier: libp2p then tries the next address of the peer, and
  no refused connection gets in [for a moment](#limits).
- **`with_websocket` and `with_relay_client` take security protocols of their own.** Give
  them `guard.tls_and_noise()` too.
- **Put TLS first**, as `tls_and_noise` does. Only TLS can have a post-quantum key
  exchange today. For a list of your own, `tls_config` and `noise_config` wrap one
  protocol each.
- **QUIC and WebRTC secure themselves.** `quic_transport` guards QUIC, and
  `self_securing_transport` any other transport of this kind, such as WebRTC with the
  protocol id `webrtc-direct`. The behaviour judges QUIC from `with_quic()` too.
- **Wrap only that one transport.** A combined transport that also contains TCP would
  give the guard each TCP session twice.
- **Never wrap a transport that does not authenticate the peer**, such as plaintext.
  Anyone could then write the pin of another peer.

## What the guard sees

| Connection | What the guard learns |
|---|---|
| TCP, WebSocket or relay with TLS | The group that ran, for example X25519MLKEM768 (level 3) |
| TCP, WebSocket or relay with Noise | X25519 (level 0) |
| QUIC, WebRTC | Nothing |
| A security protocol that is not wrapped, such as Noise or plaintext | Level 0, with the behaviour. Without it, the guard does not see the connection. |

- **A session of level 1 or higher makes a pin.** Noise is classical, so a host that
  has only Noise never learns a pin.
- **A pin counts for all transports.** A peer that ran X25519MLKEM768 over TLS is
  refused when it comes back over Noise.
- **When the guard learns nothing, the session is unobservable.** The global floor,
  static pins and `on_unknown_suite` still apply, but a learned pin does not. A pinned
  peer can therefore still connect over QUIC or WebRTC.
- **A floor or a static pin above 0 refuses every QUIC session**, also an honest one
  with a post-quantum key exchange, because libp2p-quic does not say which group ran. A
  host that wants only post-quantum sessions has to leave QUIC out for now. rust-libp2p has
  a setting that refuses classical QUIC, `Config::require_post_quantum`
  ([#6854](https://github.com/libp2p/rust-libp2p/pull/6854)), but it is in no release yet.

[Internals](INTERNALS.md#suite-mapping) has the exact mapping.

## Keep the pins over a restart

`Guard::new` forgets its pins when the process ends. A guard with a pin file loads
them again and saves every change by itself:

```rust
// Once, in the step that creates the identity key of the node:
picr_libp2p::create_pin_file(&path)?;

// At every start, in place of Guard::new:
let guard = Guard::open(&path, PinPolicy::default())?;

// At the end, when the swarm has stopped:
guard.close()?;
```

- `open` fails when the file is missing or damaged. Do not go on with an empty guard
  then.
- `flush` and `close` wait for the disk. In a Tokio task call them through
  `tokio::task::spawn_blocking`.
- `close` may also be called while the swarm still runs: the guard goes on judging,
  and saves no more by itself. Dropping the guard saves nothing, so a program that
  returns from `main` calls `close` first.
- A new pin is saved after one second, and up to ten seconds later when saving is
  slow, for example on a busy disk.
- SIGTERM ends a Rust process at once, without `close`. A service that wants to keep the
  changes that are not saved yet has to handle the signal and stop the swarm.
- `pin_file_status()` says how many pins there are and whether the last save worked.

[Pin files](../../docs/design/pin-files.md) has the rules and limits.

## Refused connections

- **The error.** The connection fails with a `RefusedError`, which has the peer, the
  protocol and the findings. libp2p wraps it several times on the way to
  `SwarmEvent::OutgoingConnectionError` and `IncomingConnectionError`. `find` gets it back:

  ```rust
  SwarmEvent::OutgoingConnectionError { error, .. } => {
      if let Some(refused) = RefusedError::find(&error) {
          // picr pin store refused session with 12D3KooW… negotiated as /noise:
          // level 0 is below the learned pin 3 [SuiteWeakened]
          println!("{refused}");
      }
  }
  ```

  If the behaviour has let a connection in and closes it [a moment later](#limits), the
  refusal is its event, `MyBehaviourEvent::Picr(refused)`. Give your event loop an arm for
  it, above all if the loop panics on an event that it does not know.

- **The log.** The guard writes one `tracing` warning, `picr: refused session`, with the
  fields `peer`, `protocol`, `reason`, `advice` and `left_out`. A peer gets at most one
  line in 10 minutes, and `left_out` counts the refusals without a line. If the policy
  only logs weaker sessions, they get the line `picr: weaker session accepted` instead.
  When the pin store is full and a new peer gets no pin, the guard writes
  `picr: pin store is full`, at most once in an hour. Raise the `capacity` of the pin
  policy then. When the guard accepts a session whose key exchange it
  [cannot see](#what-the-guard-sees), such as one over QUIC, it writes
  `picr: cannot see the key exchange`, once for each protocol. When the behaviour accepts
  a connection with a security protocol that is not wrapped, it writes
  `picr: no guard wraps the security protocol of a connection`, once for each transport.
  A program shows these lines only if it has a `tracing` subscriber that lets warnings
  through. With `EnvFilter::from_default_env()` that needs `RUST_LOG=warn`.
- **The counters.** `guard.stats()` counts accepted and refused sessions, every kind of
  finding and more. It never loses anything.
- **The audit events.** `guard.drain_events()` returns them and empties the queue. The
  queue holds 1024 events unless `with_audit_capacity` changes that. When it is full, the
  oldest event is dropped and `dropped_events()` goes up.

[When a session is refused](../../docs/add-picr-to-a-node.md#when-a-session-is-refused)
says what each finding means and what to do.

## Other calls

| Call | Use |
|---|---|
| `before_dial(&peer)` | The level that this peer has to reach, and whether a binding is expected. Choose a transport that can do it. |
| `set_static_pin(peer, level)` | Refuse this peer below the level, also on first contact |
| `reset(&peer)` | Forget the learned pin of a peer that changed on purpose |
| `pin(&peer)`, `required_pq_level(&peer)`, `binding_expected(&peer)` | Look at one peer |
| `export_pins()`, `restore_pin(peer, pin)` | Keep the pins in your own storage |
| `GuardedSecurity::new(inner, guard)` | Wrap another security upgrade that authenticates the peer |
| `with_protocol_mapper` | Name the suites of a private protocol. A mapper must report what ran, never what was configured or offered. |
| `with_registry`, `with_clock` | Your own suite table or clock |
| `with_observe_unguarded_transports(false)` | Do not judge QUIC and other transports that secure themselves. They are then unprotected. |

## Experimental negotiation check

rust-libp2p peers choose between TLS and Noise in plaintext. An attacker who is there on
the first connection can remove TLS, and the guard has no pin yet to compare with. The
[negotiation check](../../spec/bp-c-libp2p.md) closes this gap between two peers that both
run it. After the security handshake, each peer sends the protocols it was willing to use
through the secured channel. If the lists call for another protocol than the one that ran,
both close the connection before the muxer starts.

`security_config` replaces the pair of `tls_config` and `noise_config`:

```rust
use picr_libp2p::security_config;

    .with_tcp(
        tcp::Config::default(),
        // TLS and then Noise, both judged by the guard, with the check.
        move |key: &identity::Keypair| security_config(key, security_guard.clone()),
        yamux::Config::default,
    )?
```

- **A refusal is a `NegotiationError`.** It names the protocol that both peers support and
  the one that ran. `NegotiationError::find(&error)` gets it out of the errors of libp2p.
- **Peers without the check still connect.** `GuardStats::negotiation_absent` counts them.
  An attacker cannot fake this, because the answer comes through the secured channel. The
  first contact with such a peer stays unprotected. `require_negotiation_check()` refuses
  them. Use it when every peer of the host runs the check.
- **Pins work as before.** A peer that drops TLS on purpose passes the check and is still
  refused below its pin.
- **The check needs the complete list of protocols.** For another list or order, combine
  the upgrades with `SecurityPair` and pass them to `CheckedSecurity::new`. The order of
  the dialer decides, so put TLS first.
- **It costs one round trip.** [`tools/interop`](../../tools/interop/README.md#cost) has
  measurements. The connection timeout of the transport ends a check that gets no answer.
- **It covers TCP, WebSocket and relayed connections**, if `with_websocket` and
  `with_relay_client` get the same upgrade. The behaviour does not know of the check: over a
  protocol that is not wrapped, a peer without a pin gets in, also with
  `require_negotiation_check()`. QUIC and WebRTC do not choose their security protocol this
  way.

## Experimental BP-T Noise codec

The module `bp_t_noise` reads, writes and checks a PICR offer in the format of [the Noise
profile](../../spec/bp-t-noise.md). It is only the format: rust-libp2p has no place to put
the offer into the handshake, so the guard judges every Noise session without one. The [Go
guard](../picr-libp2p-go/README.md#experimental-bp-t-noise-profile) uses the profile in real
connections.

## Limits

- **A first contact is not protected by pins.** Only a global floor, a static pin or the
  negotiation check can refuse it.
- **An honest peer can be refused.** A peer that goes back to a classical transport stays
  out until somebody resets its pin or the pin expires after 180 days.
- **The guard sees what ran, not what was offered.** On first contact it cannot tell an
  attacker from a peer that never had TLS. The negotiation check can.
- **Bytes can arrive before the refusal.** The QUIC layer accepts data from a peer before the
  guard is asked. Your protocol handlers never see it.
- **The behaviour can be a moment late.** Two sessions with one peer can be finished at the
  same moment, one of them wrapped and one not. libp2p does not say which connection has
  which session, so the behaviour lets both in. It judges the second one as soon as the
  first one runs, and protocol handlers can run until then. If several swarms share a guard,
  the first one can belong to another swarm. Then the second one stays until that swarm
  runs, however long that takes, so poll every swarm. A wrapped protocol does not have this
  gap.
- **The behaviour does not know what a `/dnsaddr` address leads to.** With a plain
  `with_quic()`, a QUIC connection to such an address counts as level 0. `quic_transport`
  does not have this problem.
- **The clock.** Within a process the guard never lets it go backwards. A restart with a clock
  that is behind loses no pin, but one that is far ahead can expire pins.

The [threat model](../../docs/threat-model.md) has the full picture.

## Tests

```sh
cargo clippy --all-targets -- -D warnings
cargo test
```

[Internals](INTERNALS.md) lists what each test covers, how the guard hooks into rust-libp2p, and
the exact versions.

## License

Apache-2.0. See `LICENSE`.
