# picr-core

The Rust core of PICR, which protects the choice of a cipher suite against
downgrades. It has the suite registry, the offer, the negotiation check, the pin
store and pin files. The cores in Go, TypeScript and Python follow this one.

The crate has no dependencies and no cryptography, and it opens no connection.
The transport authenticates the peer, runs the key exchange and passes the time
in.

For a rust-libp2p node, use the guard in
[`impl/picr-libp2p-rs`](../picr-libp2p-rs/README.md), which contains this crate.
Use the crate directly to add PICR to another transport.

**Status:** research prototype, not audited, not on crates.io.

## Install

Rust 1.88 or newer:

```toml
picr-core = { git = "https://github.com/exllamav2/picr", tag = "v0.3.0-alpha" }
```

## Use

The store learns how strong the sessions of a peer are and refuses a weaker one:

<!-- run -->
```rust
use picr_core::{AuthenticatedPeer, PinPolicy, PinStore, Session, SuiteRegistry, Verdict, group};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let registry = SuiteRegistry::standard();
    let mut pins = PinStore::new(PinPolicy::default())?;
    let id = "peer-a";
    // Stands for the identity check of the transport.
    let authenticated = |peer: &&str| *peer == "peer-a";

    // This connection ran X25519MLKEM768.
    let peer = AuthenticatedPeer::authenticate_with(&id, authenticated).ok_or("wrong peer")?;
    let session = Session::unbound(1_000, Some(group::X25519_MLKEM768));
    assert_eq!(pins.observe(&peer, &session, &registry).verdict, Verdict::Accept);

    // The next one ran only X25519. Close it.
    let peer = AuthenticatedPeer::authenticate_with(&id, authenticated).ok_or("wrong peer")?;
    let session = Session::unbound(2_000, Some(group::X25519));
    assert_eq!(pins.observe(&peer, &session, &registry).verdict, Verdict::Refuse);
    Ok(())
}
```

The [integration guide](../../docs/integration-guide.md) shows where the calls go
in a transport. It also has a program with the negotiation check, which needs a
transport that carries offers inside its handshake.

## Sessions

| Session | Use it when |
|---|---|
| `Session::bound(time, binding)` | `verify_binding` or `verify_binding_as` passed on this connection. Its result is `binding`. |
| `Session::unbound(time, suite)` | The handshake ran without that check. `None` means that the transport can report a suite but did not do so this time. |
| `Session::unobservable(time)` | This transport can never say which suite ran. |

`observe` needs an `AuthenticatedPeer`. Make it from the identity check of the
transport for this connection. If the transport did not authenticate the peer,
call `observe_unauthenticated`, which reads and writes no pins. Never treat such a
connection as the peer that it claims to be: an attacker can claim any peer. [Typed
session evidence](../../docs/design/typed-evidence.md) has the reasons.

## Keep the pins in a file

`load_from_file` and `save_to_file` keep a `PinStore<String>` over a restart:

<!-- run -->
```rust
use picr_core::{PinPolicy, PinStore, create_pin_file};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Only at the very first start:
    create_pin_file("picr-pins.bin")?;

    // At every start:
    let pins = PinStore::<String>::load_from_file("picr-pins.bin", PinPolicy::default())?;
    // Observe sessions, then:
    pins.save_to_file("picr-pins.bin")?;
    Ok(())
}
```

- `create_pin_file` never replaces a file. If there is one, it returns
  `PinStoreSaveError::AlreadyExists`.
- Later, a missing file (`PinStoreLoadError::NotFound`) is an error that somebody
  has to look at. Do not go on with an empty store, because it protects nobody.
- Only one process may write a file. A save replaces the whole file.
- `load_from_file_with_report` also counts the pins that are dated ahead of the
  clock.
- `load_pins` and `save_pins` do the same with plain records. With the stamp of the
  last load or save, `save_pins` refuses to overwrite a file that another program has
  changed (`PinStoreSaveError::Changed`).

The [integration guide](../../docs/integration-guide.md#5-keep-the-pins-over-a-restart)
has the rules, all the errors and what to do about them.

## Test

From `impl`:

```sh
cargo test -p picr-core
```

The tests cover the shared cases in `tests/vectors/`, every bug found so far,
random histories, and every history of a small world compared with a separate
model of the store.

## License

Apache-2.0. See `LICENSE`.
