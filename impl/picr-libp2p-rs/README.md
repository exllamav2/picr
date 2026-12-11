# picr-libp2p-rs

A small Rust crate that puts the PICR learned floor inside a rust-libp2p
security upgrade. It implements the cross-session half of PICR from
`spec/draft-v0.2.md` section 7: for each authenticated `PeerId`, remember
the highest post-quantum level that peer has actually run with us, then
log or refuse a later session below that floor.

This crate is a standalone Cargo workspace. It depends on
`impl/picr-core` by path and on the crates.io `libp2p` crate. It is not a
member of the workspace in `impl/Cargo.toml`, so the main workspace and
its CI do not build libp2p.

## What it does

`PicrSecurity<U>` wraps a libp2p security upgrade at the authenticate
step. It delegates the advertised protocol list and the cryptographic
handshake to the inner upgrade. After that upgrade returns `(PeerId,
stream)`, and before muxer negotiation, the wrapper:

1. reads the exact negotiated security protocol id from the upgrade
   `info` value;
2. uses the authenticated `PeerId` returned by Noise or TLS, never the
   address that was dialed;
3. maps the protocol id to a PICR suite;
4. for `/tls/1.0.0`, reads the negotiated key exchange group from the
   `libp2p-tls` stream through rustls;
5. calls `PinStore::observe` with `identity_authenticated: true` and
   `binding_verified: false` (true is only correct because Noise and
   TLS prove the `PeerId`; do not wrap a plaintext or other
   non authenticating upgrade with `PicrSecurity`);
6. queues the audit events on the shared handle; and
7. returns a `PicrError::Refused` upgrade error on `Verdict::Refuse`,
   which closes the connection before the muxer and before application
   data.

The shared `PicrHandle` exposes:

- `before_dial(peer)`, returning `required_pq_level` and
  `binding_expected`;
- `required_pq_level(peer)` and `binding_expected(peer)` separately;
- `pin(peer)`, `set_static_pin(peer, level)` and `reset(peer)`;
- `drain_events()` for the audit trail; and
- `export_pins()` and `restore_pin()` so a host can persist pins.

The default protocol mapping is:

| libp2p security protocol id | PICR suite |
|---|---|
| `/noise` | `0x001d` (X25519, PQ level 0) |
| `/noise-mlkem768-hfs/0.1.0` | `0x11ec` (X25519 plus ML-KEM-768, PQ level 3) |
| `/noise-mlkem768-hfs/0.2.0` | `0x11ec` |
| `/noise-mlkem768-hfs/0.3.0` | `0x11ec` |
| `/tls/1.0.0` | the negotiated TLS group reported by rustls |
| anything else | unknown, treated as level 0 and reported as `SuiteUnknown` |

## Use

The wrapped upgrades can be installed per security arm. The two clones
share one pin store.

```rust
use libp2p::{SwarmBuilder, tcp, yamux};
use picr_libp2p::{noise_config, tls_config, PicrHandle};
use picr_libp2p::picr_core::{Action, PinPolicy};

let mut policy = PinPolicy::default();
policy.on_weakened = Action::Refuse;
let handle = PicrHandle::new(policy)?;
let tls_handle = handle.clone();
let noise_handle = handle.clone();

let swarm = SwarmBuilder::with_new_identity()
    .with_tokio()
    .with_tcp(
        tcp::Config::default(),
        (
            move |key: &libp2p::identity::Keypair| tls_config(key, tls_handle.clone()),
            move |key: &libp2p::identity::Keypair| noise_config(key, noise_handle.clone()),
        ),
        yamux::Config::default,
    )?
    .with_behaviour(|_| my_behaviour)?
    .build();
```

For one security protocol, wrap it directly:

```rust
let security = picr_libp2p::PicrSecurity::new(
    libp2p::noise::Config::new(&keypair)?,
    handle.clone(),
);
```

Before dialing, query the handle:

```rust
let advice = handle.before_dial(&peer);
if advice.required_pq_level > 0 {
    // Choose a transport and offer that can satisfy this floor.
}
```

rust-libp2p 0.57.1 has no offer on the wire in which to place
`required_pq_level`. The query is still useful for local policy, address
selection and future offer support.

## What it cannot do yet

These are protocol and upstream API limits, not implementation choices
that can be patched around in this crate.

### No binding exists

Current rust-libp2p Noise does not carry a PICR offer in
`NoiseHandshakePayload`, does not run `verify_as` inside the XX message
sequence, and does not surface a verification result or the remote Noise
extensions. TLS has no PICR BP-T or BP-C profile either. Therefore this
wrapper always reports `binding_verified: false`.

Consequences:

- No session observed by this wrapper can set the binding latch. Unless
  the host restores a binding pin written by some future implementation,
  `binding_expected` remains false and `BindingLost` cannot occur.
- An attacker who would strip only the binding extension is
  indistinguishable from the current honest network.
- First contact is unprotected by construction. A static pin or a
  nonzero global floor is the only prevention before history exists.
- The useful protection today is the learned floor: once a peer has run
  a suite at PQ level 1 or above, a later unbound session below that
  level produces `SuiteWeakened`, and can be refused.

The per-handshake check needs libp2p-noise changes. In particular the
offer has to be carried inside the authenticated Noise payload and the
dialer check has to run between receiving message 2 and sending message
3. Checking after the security upgrade returns is too late for that
purpose. This crate deliberately does not pretend otherwise.

### Plain Noise cannot create a floor

`libp2p-noise` 0.47.0 offers only `/noise`, classical X25519. That is PQ
level 0. With no binding, it is not evidence, so a Noise-only deployment
never creates a learned pin. The hybrid `/noise-mlkem768-hfs` protocol
ids are mapped for when an upstream implementation exists, but they are
not present in this release.

The real protection can be exercised today through libp2p TLS when
rustls negotiates X25519MLKEM768. That session is level 3 evidence. A
later plain Noise session to the same peer is then a cross-transport
weakening. Whether pins should be keyed by `PeerId` alone or by
`(PeerId, transport)` is a deployment choice discussed in note 012.
This crate keys by `PeerId`, choosing the stronger cross-transport
model; the spec also allows per-transport keys.

### QUIC is unguarded

QUIC is a complete libp2p transport and does not pass through the
security upgrade authenticate step. This wrapper never observes QUIC
sessions, and WebRTC bypasses it too. Treat both as unguarded
transports: the global floor, static pins and learned pins do not
apply to them, so a peer pinned at level 3 over TCP can still run a
classical QUIC session without any finding (spec section 7.6).

In practice the gap is smaller than it sounds. libp2p-quic builds its
TLS config with the same rustls provider as libp2p-tls, which prefers
X25519MLKEM768, and TLS 1.3 authenticates both sides' group lists, so
an on-path attacker cannot push two current rust-libp2p peers onto
classical QUIC. The exposure is a peer whose QUIC stack is classical
only, or a host whose floor or static pin silently does not cover
QUIC.

Note 012 explains that quinn does not expose the negotiated key
exchange group through its public API, so even a separate QUIC
observer could only report `suite: None` today, and an unknown suite
is refused wherever a floor or static pin applies. A host that needs
level 3 on every session should, with libp2p 0.57.1, disable the QUIC
transport: `libp2p-quic` 0.14.0 keeps its TLS configs private and has
no setting that restricts key exchange groups. rust-libp2p `main`
(commit d27588fd, note 012) adds `Config::require_post_quantum`, which
restricts TLS, and therefore QUIC, to X25519MLKEM768; once a release
ships it, enabling it enforces level 3 inside the handshake itself.

### Other limits

- Pins are process-local unless the host persists values returned by
  `export_pins()` and later calls `restore_pin()`. Audit events are also
  held in memory until `drain_events()` is called. This crate does not
  choose a serialization format or storage medium.
- The default clock clamps backward movement within this process, but no
  in-process clock can prove monotonic time across restarts. A host that
  persists pins must provide a clock meeting spec section 7.6.
- Keying by peer identity makes proof on one transport a requirement on
  all transports. That is intentional downgrade protection, and it can
  also refuse an honest peer whose transports differ when
  `on_weakened` is `Refuse`. The operator escape is `reset()`.
- A custom protocol mapper must report the suite that actually ran.
  Reporting a stronger suite is store poisoning. The mapper is
  configurable for private protocols and tests, not for wishful labeling.

## Tests

Run inside this directory:

```sh
export CARGO_TARGET_DIR=/tmp/picr-libp2p-rs-target
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Setting `CARGO_TARGET_DIR` outside the repository keeps build artifacts
out of the source tree. `Cargo.lock` is the only artifact of that kind
intended to remain in this directory.

Test coverage:

| Test | What is real | What is simulated |
|---|---|---|
| `handle::tests::*` | Protocol mapping, pin learning, pre-dial queries, audit queueing and the refuse decision | No network I/O |
| `real_plain_noise_connects_but_cannot_pin` | Two real TCP localhost swarms complete Noise and yamux through the wrapper | Nothing. It also demonstrates the real limit that plain `/noise` is level 0 and cannot pin |
| `noise_pin_lifecycle_with_simulated_suite_mapping` | Two real TCP localhost swarms, real Noise handshakes, wrapper hook, shared store, pre-dial query and upgrade failure before muxer | Suite reporting only. libp2p-noise is classical in both sessions; the first mapper reports `/noise` as `0x11ec` and the second reports it as `0x001d`. No hybrid Noise cryptography runs |
| `combined_tls_noise_security_uses_wrapped_arms` | Two real swarms using the standard builder tuple with wrapped TLS and Noise arms; TLS is negotiated and its rustls group is read | Nothing |
| `real_tls_hybrid_pin_makes_later_plain_noise_refuse` | A real TLS session pins X25519MLKEM768 at level 3, then a real classical Noise session to the same peer is refused | Nothing. This is a cross-transport test, not a claim that hybrid Noise exists |

The Noise test with simulated mapping exists because the requested
Noise-only strong-to-weak sequence cannot be real in this release: there
is no hybrid Noise implementation for the strong first session. The TLS
test is included precisely because it exercises the same floor without
simulated evidence.

## Exact versions

Selected with `cargo search libp2p` on 2026-12-11. The crate pins
`libp2p = "=0.57.1"`. This is the current crates.io release that matches
the architecture read in note 012, although the note read rust-libp2p
`main` rather than the release tarball.

Important versions in the committed `Cargo.lock`:

| Crate | Version |
|---|---|
| `libp2p` | 0.57.1 |
| `libp2p-core` | 0.44.0 |
| `libp2p-noise` | 0.47.0 |
| `libp2p-tls` | 0.7.0 |
| `libp2p-swarm` | 0.48.0 |
| `libp2p-tcp` | 0.45.0 |
| `libp2p-yamux` | 0.48.0 |
| `rustls` | 0.23.48 |
| `futures-rustls` | 0.26.0 |
| `snow` | 0.10.3 |
| `multistream-select` | 0.14.0 |
| `tokio` (tests only) | 1.54.1 |

Note 012 read rustls 0.23.46 and the vendored multistream-select 0.15.0
on rust-libp2p `main`. crates.io libp2p 0.57.1 uses multistream-select
0.14.0, and semver resolution currently selects rustls 0.23.48. The
`CommonState::negotiated_key_exchange_group()` API used here is present
in the selected rustls release.
