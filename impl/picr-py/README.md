# picr-py

The Python core of PICR, which protects the choice of a cipher suite against
downgrades. It has the suite registry, the offer, the negotiation check, the pin
store and pin files. It follows the Rust core in
[`impl/picr-core`](../picr-core/README.md).

The package needs only the standard library. It has no cryptography and opens no
connection.

For a py-libp2p node, use the guard in
[`impl/picr-libp2p-py`](../picr-libp2p-py/README.md), which needs this package.
Use the package directly to add PICR to another transport.

**Status:** research prototype, not audited, not on PyPI.

## Install

Python 3.11 or newer:

```sh
pip install "picr @ git+https://github.com/exllamav2/picr@v0.2.0-alpha#subdirectory=impl/picr-py"
```

## Use

The store learns how strong the sessions of a peer are and refuses a weaker one:

<!-- run -->
```python
from picr import PinPolicy, PinStore, Session, SuiteRegistry, Verdict, group

registry = SuiteRegistry.standard()
pins = PinStore(PinPolicy())

# The transport authenticated the peer and ran X25519MLKEM768.
session = Session.unbound(1_000, group.X25519_MLKEM768)
assert pins.observe("peer-a", session, registry).verdict is Verdict.Accept

# The next connection of the same peer ran only X25519. Close it.
session = Session.unbound(2_000, group.X25519)
assert pins.observe("peer-a", session, registry).verdict is Verdict.Refuse
```

The [integration guide](../../docs/integration-guide.md) shows where the calls go
in a transport. It also has a program with the negotiation check, which needs a
transport that carries offers inside its handshake.

- **One lock for each store.** `PinStore` has none of its own.
- **Types are checked.** A `bool` is not a number here, and a policy needs real
  `Action` members. Everything else raises `TypeError`.
- The store copies its policy. Changing the object later has no effect.

## Sessions

| Session | Use it when |
|---|---|
| `Session.bound(time, binding)` | `verify_binding` or `verify_binding_as` passed on this connection. Its result is `binding`. |
| `Session.unbound(time, suite)` | The handshake ran without that check. `None` means that the transport can report a suite but did not do so this time. |
| `Session.unobservable(time)` | This transport can never say which suite ran. |

Call `observe` only when the transport authenticated the peer. In all other cases
call `observe_unauthenticated`, which reads and writes no pins. Then close the
connection, or hold it against the pins of the peer that it claims yourself
(spec §7.6): an attacker can claim any peer. [Typed
session evidence](../../docs/design/typed-evidence.md#python) has the reasons and
lists the old calls.

## Keep the pins in a file

`save_pin_store` and `load_pin_store` keep a store over a restart:

<!-- run -->
```python
import picr

# Only at the very first start:
picr.create_pin_file("picr-pins.bin")

# At every start:
pins = picr.load_pin_store("picr-pins.bin", picr.PinPolicy())
# Observe sessions, then, under the same lock:
picr.save_pin_store("picr-pins.bin", pins)
```

- `create_pin_file` never replaces a file. If there is one, it raises
  `FileExistsError`.
- Later, a missing file (`FileNotFoundError`) is an error that somebody has to look
  at. Do not go on with an empty store, because it protects nobody.
- Only one process may write a file. A save replaces the whole file.
- `load_pin_store_with_report` also counts the pins that are dated ahead of the
  clock.
- `load_pins` and `save_pins` do the same with plain records. With the stamp of the
  last load or save, `save_pins` refuses to overwrite a file that another program
  has changed (`PinSnapshotChangedError`).

The [integration guide](../../docs/integration-guide.md#5-keep-the-pins-over-a-restart)
has the rules, all the errors and what to do about them.

`python -m picr.pin_file` creates, shows, checks and resets the pin file of any
guard while its node is stopped. [Pin files](../../docs/design/pin-files.md) has
the commands.

## Differences from the Rust core

- A Rust error is an exception here. All of them end with `Error`, and they carry
  the same values, such as `err.suite` or `err.expected`.
- `EventKind::Finding` is `FindingEvent`, because `Finding` is the base class of
  the findings. The fields of `Raised` are `from_` and `to`.
- `SuiteInfo.hybrid(level)` makes a hybrid entry. The field is `is_hybrid`.
- There is no `AuthenticatedPeer`. The host chooses between `observe` and
  `observe_unauthenticated`.
- The store goes through its pins in the order in which it learned them. Rust has
  no fixed order. This changes only the order of the events when one session makes
  several pins expire.

## Test

```sh
python3 -m unittest discover -s tests
```

The tests run the shared cases in `tests/vectors/`. `tools/difftest.sh` repeats
random histories of the Rust core.

## License

Apache-2.0. See `LICENSE`.
