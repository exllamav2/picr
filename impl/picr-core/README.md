# picr-core

Rust reference implementation of the PICR v0.2 core. Its state machines
are pure logic: no cryptography, no network I/O, and no runtime
dependencies. The host transport authenticates the peer, performs the key
exchange, carries the offers inside its authenticated handshake, and
passes time in explicitly. Optional standard-library helpers persist a
string-keyed pin store atomically to a local file.

The crate provides:

- the standard suite registry and strict suite/offer encoding;
- the recompute-and-compare negotiation check, including the typed
  `VerifiedBinding` evidence produced by `verify_binding` and
  `verify_binding_as`;
- the per-peer learned-pin store, its refusal policy, findings, audit
  events, capacity rules, expiry, persistence export, restore checks, and
  atomic file snapshots;
- typed peer-authentication evidence so unauthenticated transport input
  cannot accidentally read or write per-peer pins.

This is research/prototype software and is part of the `0.2.0-alpha`
source release. It is not published to crates.io; see the repository
changelog for the current release state.

## Use

The integration boundary is deliberately small:

1. Encode and transport local offers according to a binding profile.
2. As soon as both offers are available, verify the pair with
   `verify_binding` or `verify_binding_as`.
3. Construct `Session::bound` only from that verified token. Abort on failure.
   Use `Session::unbound` for allowed absence and `Session::unobservable`
   for a transport class that cannot report the suite.
4. Authenticate the peer identity with `AuthenticatedPeer` and pass the
   session to `PinStore::observe` before application data.
5. Process audit events, then close on `Verdict::Refuse`.

See `MIGRATION.md` for the typed-evidence migration notes and the
repository `docs/integration-guide.md` for transport integration rules.

## File-backed persistence

Use one writer per path in a private, stable directory. Loads follow
symlinks. Saves replace the link itself. Atomic replacement needs
filesystem support. Directory sync is best effort and interrupted
saves can leave temporary files. The example assumes a missing file
means first use. If a snapshot is expected, stop on missing or invalid
input and [investigate before saving](../../docs/ADOPTION.md#recovery-after-a-failed-load).

`PinStore<String>` can save and load the learned-pin snapshot with
`save_to_file`, `PinStore::<String>::load_from_file`, and
`PinStore::<String>::load_from_file_with_report`. The PICRPINS v1 format is
versioned, deterministic, checksummed with a little-endian IEEE CRC-32
trailer, and shared with Go, Python and TypeScript. Saving writes a unique temporary file
in the target directory with mode 0600 on Unix, flushes and fsyncs it, then
atomically renames it over the target; the rename replaces a symlink itself
and the new 0600 mode replaces the old file mode. Loading checks the open
file handle is a regular file within the 64 MiB cap, verifies the checksum
before parsing, requires strictly sorted keys of at most 1024 bytes, and
validates the complete file before constructing a fresh store. A missing
path returns `PinStoreLoadError::NotFound`, while corrupt, truncated,
malformed, wrong-version, over-capacity, or impossible records are
rejected. Future `last_refreshed` timestamps are clamped to `now`; the
report form returns the clamped record count.

Inside a function returning `Result<(), Box<dyn std::error::Error>>`:

```rust
use picr_core::{PinPolicy, PinStore, PinStoreLoadError};

let path = "picr-pins.bin";
let now = 1_764_000_000; // host clock, seconds
let policy = PinPolicy::default();

let restored = match PinStore::<String>::load_from_file(path, policy.clone(), now) {
    Ok(pins) => pins,
    Err(PinStoreLoadError::NotFound { .. }) => PinStore::<String>::new(policy)?,
    Err(err) => return Err(err.into()),
};

// After observing authenticated sessions:
restored.save_to_file(path)?;
```

Static pins are operator configuration rather than learned evidence and
are deliberately not stored in the snapshot. Restoring trusts the storage:
anyone who can write a valid snapshot can lower pins, so keep it in
host-protected state and use a clock that does not move backwards.

## Test

From the repository `impl/` workspace:

```sh
cargo test -p picr-core
```

The crate is checked against the shared JSON vectors in
`tests/vectors/`, regression tests, property tests, adversarial pin-store
vectors, generative invariants, compile-fail typed-evidence doctests,
and a bounded exhaustive model check.

## License

Apache-2.0. See `LICENSE`.
