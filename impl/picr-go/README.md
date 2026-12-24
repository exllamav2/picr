# picr-go

Go port of the PICR v0.2 reference core in `impl/picr-core`. The Rust
crate remains the reference implementation.

The protocol state machines are pure logic: no cryptography, no network
I/O, and no dependencies outside the Go standard library. The package
provides the suite registry, the canonical offer encoding, the
negotiation check, the per-peer pin store, and atomic file snapshots
for string-keyed stores. It is intended for Go hosts such as go-libp2p,
where `crypto/tls` can already negotiate X25519MLKEM768 by default.

Requires Go 1.22 or newer.

`PinStore` is not safe for concurrent use. Hosts that upgrade
connections on several goroutines, as go-libp2p does, must guard each
store with a mutex.

The store key type `K` must have reflexive equality: Go map lookup uses
`==`, and a key that is not equal to itself writes records no lookup
can ever find. `NewPinStore` rejects the float and complex kinds
outright (`NaN != NaN`), but reflection cannot cheaply rule out structs
containing float or complex fields, or interface types that could hold
such a value, so those remain the caller's responsibility. A
string-like key such as `peer.ID` is recommended.

## Sessions

A `Session` says what the host knows about one handshake. It has three
constructors:

- `SessionBound(now, binding)` after a successful `VerifyBindingAs`, which
  returns the `VerifiedBinding`. Nothing else makes one.
- `SessionUnbound(now, suite)` without that check. `suite` is nil when the
  transport did not report one this time.
- `SessionUnobservable(now)` when the transport can never report a suite.

Pass the session to `Observe` when the transport authenticated the peer, and
to `ObserveUnauthenticated` when it did not.
[The design note](../../docs/design/typed-evidence.md#go) lists the old and
the new calls. [The integration guide](../../docs/integration-guide.md) has a
complete example.

## File-backed persistence

Use one writer per path in a private, stable directory. Loads follow
symlinks. Saves replace the link itself. Atomic replacement needs
filesystem support. Directory sync is best effort and interrupted
saves can leave temporary files. The example assumes a missing file
means first use. If a snapshot is expected, stop on missing or invalid
input and [investigate before saving](../../docs/integration-guide.md#recovery-after-a-failed-load).

`SavePinStore`, `LoadPinStore`, and `LoadPinStoreWithReport` persist the
learned records of a `PinStore[string]`. The PICRPINS v1 format is
versioned, deterministic, checksummed with a little-endian IEEE CRC-32
trailer, and shared with Rust, Python and TypeScript. Saving writes a unique mode-0600
temporary file in the target directory, flushes and fsyncs it, then
atomically renames it over the target; the rename replaces a symlink itself
and the new 0600 mode replaces the old file mode. Loading checks the open
file handle is a regular file within the 64 MiB cap, verifies the checksum
before parsing, requires strictly sorted keys of at most 1024 bytes, and
validates the complete file before constructing a fresh store. A missing
path matches `errors.Is(err, fs.ErrNotExist)`; corrupt, truncated,
malformed, wrong-version, over-capacity, or impossible records are rejected
with typed snapshot errors. A `LastRefreshed` ahead of the clock is kept as
stored; `LoadPinStoreWithReport` takes the time and counts such records.

`LoadPins` and `SavePins` do the same with plain records, for tools and for
hosts without a `PinStore[string]`. `LoadPins` also returns a stamp of the
content. `SavePins` takes it and fails with `ErrPinSnapshotChanged` instead of
overwriting a file that another program has changed since. The libp2p guard
uses both for its [pin file](../../docs/design/pin-files.md).

Use this fragment inside a function returning `error`, importing `errors`,
`io/fs` and `github.com/exllamav2/picr/impl/picr-go` as `picr`.
For libp2p use `id.String()` as the snapshot key. Raw `peer.ID` bytes
may not be valid UTF-8.

```go
policy := picr.DefaultPinPolicy()
path := "picr-pins.bin"

store, err := picr.LoadPinStore(path, policy)
if errors.Is(err, fs.ErrNotExist) {
	store, err = picr.NewPinStore[string](policy)
}
if err != nil {
	return err
}

// Observe authenticated sessions under the store mutex, then persist:
if err := picr.SavePinStore(path, store); err != nil {
	return err
}
```

Static pins are operator configuration rather than learned evidence and
are deliberately not stored in the snapshot. `PinStore` remains unsafe
for concurrent use: when other goroutines can mutate it, hold the same
mutex used for all store calls while saving. Restoring trusts the storage,
so keep the snapshot in host-protected state and use a clock that does not
move backwards.

## Test

```
cd impl/picr-go
go test ./...
```

The tests run every case in the shared files `tests/vectors/offer.json`,
`tests/vectors/nego.json`, `tests/vectors/pin.json`,
`tests/vectors/pin_adversarial.json`, `tests/vectors/pin_snapshot.json`,
`tests/vectors/registry.json`, and
`tests/vectors/standard_registry.json`. They also include regression
tests and a fuzz test for offer decoding.

`cmd/picr-difftest` replays the randomized traces generated by the Rust
`gen_traces` example and fails on any disagreement. `tools/difftest.sh`
runs the Python replay always, this Go replay when `go` is on PATH, and
the JavaScript replay when Node 26 or newer is on PATH. CI sets
`PICR_REQUIRE_ALL_REPLAYS=1`, so a missing Go or Node 26 toolchain fails
the run there instead of being skipped.
