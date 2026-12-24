# picr-py

Python port of the PICR reference core, `impl/picr-core` in Rust. Rust
is the reference implementation; this package mirrors it so the logic
is available to Python hosts and backs the prototype py-libp2p downgrade
guard in `impl/picr-libp2p-py`. Where the two ever disagree, the Rust code
is correct.

Standard library only, no dependencies, Python 3.11 or newer.

## Run the tests

```
cd impl/picr-py
python3 -m unittest discover -s tests -v
```

The tests replay the shared core cases in `tests/vectors/` at the repo root
(`tests/vectors/offer.json`, `tests/vectors/registry.json`,
`tests/vectors/nego.json`, `tests/vectors/pin.json`,
`tests/vectors/pin_adversarial.json`, `tests/vectors/pin_snapshot.json`, and
`tests/vectors/standard_registry.json`, the same files the Rust crate
is checked against), plus handwritten ports of the important Rust
regression tests.

## Input validation

Python cannot rely on Rust's static types, so the port checks numeric,
boolean, and enum domains at runtime. Suite ids must be integers in
the u16 range, PQ levels in the u8 range, times in the u64 range, and
capacity in the usize range. `bool` is not accepted as an integer,
security flags must be real bools, and policy actions must be `Action`
members.

Well typed values that violate PICR rules raise the errors of the other
ports, such as `OfferMinPqLevelOutOfRangeError` and
`RegistryLevelAboveMaxError`. Values Rust could not represent raise
`TypeError` or `ValueError`; for pin configuration
those exceptions are `ConfigError` subclasses that also inherit from the
builtin type. `PinStore` copies its policy on construction, and
`policy()` returns a copy, so later mutation of a caller owned policy
object cannot change store behavior.

## File-backed persistence

Use one writer per path in a private, stable directory. Loads follow
symlinks. Saves replace the link itself. Atomic replacement needs
filesystem support. Directory sync is best effort and interrupted
saves can leave temporary files. The example assumes a missing file
means first use. If a snapshot is expected, stop on missing or invalid
input and [investigate before saving](../../docs/ADOPTION.md#recovery-after-a-failed-load).

`save_pin_store` and `load_pin_store` persist the learned records of a
`PinStore[str]`. The format is the PICRPINS v1 deterministic binary snapshot
shared byte-for-byte with the Rust, Go, and TypeScript cores. Saving writes a
unique mode-0600 temporary file in the target directory, flushes and fsyncs
it, then atomically renames it over the target with `os.replace`; the
directory is fsynced best-effort where the platform supports it. On Unix the new
file replaces any wider old mode.

Loading inspects the open file handle, rejects non-regular files and inputs
over 64 MiB, and verifies the little-endian IEEE CRC-32 trailer before
structural parsing. Keys are capped at 1024 UTF-8 bytes and must be strictly
ascending in byte order. Loading validates the complete file before
constructing a fresh store. Truncated, corrupt, malformed, wrong-version,
unsorted, over-capacity, or impossible records are rejected with typed
`PinSnapshotCorruptError` or `PinSnapshotUnsupportedVersionError`; corruption
errors expose the shared canonical lowercase `reason` strings such as
`checksum_mismatch` and `unsorted`. A missing path raises the usual
`FileNotFoundError`. A `last_refreshed` ahead of the clock is kept as stored;
`load_pin_store_with_report` takes the time and counts such records in
`future_records`.

Run from `impl/picr-py` so Python can import the local source.

```python
import picr

path = "picr-pins.bin"
now = 1_700_000_000
policy = picr.PinPolicy()
try:
    report = picr.load_pin_store_with_report(path, policy, now)
    if report.future_records:
        print(f"{report.future_records} pins are dated in the future, check the clock")
    store = report.store
except FileNotFoundError:
    store = picr.PinStore(policy)

# Observe authenticated sessions, then persist while holding the same
# lock used for every other store operation:
picr.save_pin_store(path, store)
```

A host or tool that has records but no store uses `load_pins` and
`save_pins`. `load_pins(path, capacity)` returns the records as a dict and a
stamp of the content they came from. `save_pins(path, pins, stamp)` writes
them back and returns the new stamp. If the file has other content by then,
it raises `PinSnapshotChangedError` and writes nothing. A missing file is
written again. Without a stamp it replaces whatever is there. It refuses
records that no store could have. `PinStore.pins()` copies the records of a
store for `save_pins`, so that a lock is held only for the copy.

```python
pins, stamp = picr.load_pins(path, capacity=100_000)
del pins[peer_id]  # for example
stamp = picr.save_pins(path, pins, stamp)
```

Static pins are operator configuration rather than learned evidence and are
deliberately not stored in the snapshot. `PinStore` remains unsynchronized.
Restoring trusts the storage, so keep the snapshot in host-protected state
and use a clock that does not move backwards.

## Sessions

The pin store takes a `Session`, and there are three kinds:

| Session | Use it when |
|---|---|
| `Session.bound(time, binding)` | `verify_binding` or `verify_binding_as` passed on this connection. Pass its result as `binding`. |
| `Session.unbound(time, suite)` | The handshake ran without that check. Use `None` when the transport can report a suite but did not do so this time. |
| `Session.unobservable(time)` | This transport can never say which suite ran. |

Call `observe` only when the transport authenticated the peer. In all other
cases call `observe_unauthenticated`. It applies the global floor and
`on_unknown_suite`, and it reads and writes no pins.

```python
binding = picr.verify_binding_as(
    picr.Role.Initiator, local_offer, remote_offer, actual, registry
)  # raises picr.NegoError when the check fails
out = pins.observe(peer_id, picr.Session.bound(now, binding), registry)
```

Only those two functions make a `VerifiedBinding`, so a host cannot claim by
mistake that a check ran. The store raises `TypeError` for anything else. The
proof does not name the connection it was made for, so make it on the
connection that you report. A host that wants to lie can still get around a
Python class.

Version 0.2 passed the same facts as booleans:

| Before | Now |
|---|---|
| `verify_as(...)`, then `binding_verified=True` | `Session.bound(time, verify_binding_as(...))` |
| `binding_verified=False` | `Session.unbound(time, suite)` |
| `unobservable=True` | `Session.unobservable(time)` |
| `observe` with `identity_authenticated=True` | `observe` |
| `observe` with `identity_authenticated=False` | `observe_unauthenticated` |

## Layout

Module by module, mirroring `impl/picr-core/src`:

- `picr/suite.py` vs `impl/picr-core/src/suite.rs`: suite ids (IANA
  TLS Supported Groups codepoints), `SuiteInfo`, `SuiteRegistry`
  (`try_new`, `new`, `standard`, `standard_with`, `without`,
  `check_own_offer`),
  `RegistryError`, the `group` codepoint constants,
  `STANDARD_REGISTRY_VERSION`.
- `picr/offer.py` vs `impl/picr-core/src/offer.rs`: `Offer` with the
  canonical big-endian encoding (`encode`, `decode`, `validate`),
  `OfferError`, `PICR_VERSION`, `MAX_SUITES`.
- `picr/nego.py` vs `impl/picr-core/src/nego.rs`: `expected`,
  `verify`, `verify_as`, `verify_binding`, `verify_binding_as`,
  `VerifiedBinding`, `Role`, `NegoError`.
- `picr/pin.py` vs `impl/picr-core/src/pin.rs`: `PinPolicy`,
  `Session`, `Finding`, `EventKind`, `AuditEvent`, `Outcome`, `Pin`,
  `PinStore` (`observe`, `observe_unauthenticated`, `reset`, `restore`, `pin`,
  `required_pq_level`, `binding_expected`, `set_static_pin`,
  `clear_static_pin`, `iter`, `pins`), `Action`, `Verdict`,
  `ConfigError`.
- `picr/persist.py` vs the Rust core's file persistence helpers:
  `create_pin_file`, `save_pin_store`, `load_pin_store`,
  `load_pin_store_with_report`, `save_pins`, `load_pins`,
  `PinSnapshotStamp`, `PinSnapshotChangedError`, `PIN_SNAPSHOT_VERSION`,
  `MAX_SNAPSHOT_BYTES`, `MAX_KEY_BYTES`, `PinSnapshotError`,
  `PinSnapshotEncodeError`, `PinSnapshotCorruptError`,
  `PinSnapshotNotRegularFileError`, `PinSnapshotTooLargeError`, and
  `PinSnapshotUnsupportedVersionError`.
- `picr/peer_id.py`: `canonical_peer_id`, the one base58 text form of a
  peer ID that the pin-file guards key their records by
  (`tests/vectors/peer_ids.json`). Internal to the libp2p layer; it is
  not re-exported by `picr/__init__.py`.
- `picr/pin_file.py`: the `python -m picr.pin_file` tool
  (`create`/`show`/`check`/`reset`) for a pin file while the node is
  stopped. The format is shared, so it works with the file of every
  guard.

## Mapping notes

- Rust `Result<T, E>` becomes a returned value or a raised exception.
  Error variants are exception subclasses of `OfferError`,
  `NegoError`, `RegistryError` and `ConfigError`. They carry the payloads
  of the Rust variants (`err.suite`, `err.level`, `err.expected`,
  `err.actual`, `err.error`, ...) and have the names of the Go and
  TypeScript ports, for example `OfferTruncatedError`,
  `RegistryDuplicateSuiteError` and `MismatchError`. Every exception ends
  with `Error`; no finding and no event does. `check_own_offer` returns
  the first unknown suite id or None.
- Rust enums with data (`Finding`, `EventKind`) are frozen dataclasses
  sharing a base class. `EventKind::Finding` is spelled `FindingEvent`
  here because `Finding` is already the findings base class, and
  `Raised { from, to }` uses the fields `from_` and `to` because
  `from` is a Python keyword.
- Rust `AuthenticatedPeer` has no counterpart. As in Go and TypeScript,
  the host chooses between `observe` and `observe_unauthenticated`.
- `SuiteInfo.hybrid(level)` is the hybrid constructor; the field is
  `is_hybrid` so the two do not collide.
- `u64` saturating subtraction becomes `max(0, a - b)`; Python ints
  are unbounded so timestamps never wrap, matching the saturation
  semantics.
- Rust `HashMap` has unspecified iteration order. The Python store
  iterates in insertion order, which only changes audit event order
  for a capacity purge that expires several records at once. The
  vector and differential runners put each run of consecutive
  `Expired` events in a canonical order before comparing, so those
  cases still match.
