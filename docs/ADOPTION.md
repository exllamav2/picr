# Adopting PICR

A quickstart for a libp2p deployment or a CometBFT-style persistent-peer
system evaluating PICR today. This is prototype glue around a draft
protocol, not a production turnkey library. Read
[the threat model](./threat-model.md) before choosing an enforcement policy;
read [the integration guide](./integration-guide.md) before writing the
transport adapter.

## The one-minute model

PICR has two separate mechanisms:

1. **Per-handshake verification.** If the transport carries both peers'
   offers inside its authenticated transcript, each side recomputes the
   expected suite and aborts when the negotiated suite does not match.
   Stock libp2p Noise/TLS does not carry PICR offers yet, so the current
   libp2p guards cannot use this half.
2. **Cross-session evidence pinning.** After an authenticated session,
   the host records positive evidence about the suite that actually ran.
   Positive evidence means a registry-known suite at PQ level 1 or above,
   or a verified offer binding.
   A later unbound session below that learned post-quantum level is
   `SuiteWeakened`; loss of a previously verified offer binding is
   `BindingLost`. This half works in the current prototypes, but only for
   transports that reach the guard and can report evidence.

The operational claim is **detect-on-change with trust on first use**.
PICR does not know whether a weak first contact is an honest weak peer or
an attacker. Static pins and nonzero global floors are pre-history policy,
not evidence.

## Pick the integration path

### go-libp2p host

Use `impl/picr-libp2p-go` when the host already uses go-libp2p TCP-style
Noise/TLS. Install one wrapped constructor for each security arm, and
install the gater if QUIC v1 or WebTransport is enabled:

```go
// Fragment inside host construction; pass nil instead of applicationGater
// when the application has no connection gater of its own.
policy := picr.DefaultPinPolicy()
// The default already refuses a pinned peer that weakens. For a
// measurement-first migration, explicitly opt out:
// policy.OnWeakened = picr.ActionLog
guard, err := picrlibp2p.NewGuard(policy)
if err != nil {
	return err
}
gater, err := picrlibp2p.NewGater(guard, applicationGater)
if err != nil {
	return err
}

h, err := libp2p.New(
	libp2p.Security(libp2ptls.ID, picrlibp2p.TLSConstructor(guard)),
	libp2p.Security(noise.ID, picrlibp2p.NoiseConstructor(guard)),
	libp2p.ConnectionGater(gater), // needed for QUIC-family observation
)
```

The complete, compilable example and the audit/persistence API are in
[../impl/picr-libp2p-go/README.md](../impl/picr-libp2p-go/README.md).
Important details:

- share one guard/pin store across TLS, Noise, and the gater;
- the Go pin store is serialized inside the guard;
- the gater composes with at most one application gater because go-libp2p
  has one connection-gater slot;
- drain `guard.Events()` or `DrainEvents()` continuously if the audit
  trail matters—the queue is bounded and drops are counted, not hidden;
- read `guard.Stats()` for aggregate accepted/refused and per-finding
  counters; unlike audit events, those counters are not dropped, but they
  carry no peer or time detail;
- export and restore pins if protection must survive restart.

### rust-libp2p host

Use `impl/picr-libp2p-rs` when the host uses rust-libp2p TCP-style
Noise/TLS. Create one `PicrHandle`, clone it into the wrapped TLS and
Noise constructors, and query it before dialing. The exact builder pattern
is in [../impl/picr-libp2p-rs/README.md](../impl/picr-libp2p-rs/README.md).
QUIC is different: the optional QUIC hook can only report sessions as
unobservable because quinn exposes no stable negotiated-group API. That is
useful for global/static refusal policy, but it is not positive suite
evidence and does not refresh learned pins.

### CometBFT-style or custom peer-to-peer transport

Do not force a non-libp2p transport through the libp2p adapters. Use the
core port directly at the transport's own authenticated-handshake
boundary:

1. after peer authentication and suite negotiation, before application
   data, create exactly one session observation;
2. key the store by the authenticated node/peer identity, never by the
   dialed address;
3. report the suite that actually ran, never the strongest configured or
   offered suite;
4. set binding evidence only if the handshake really carried and verified
   both offers; otherwise report the session as unbound;
5. serialize pin-store calls if the selected port requires it;
6. close the connection on `Refuse` before consensus, block-sync,
   mempool, or other application traffic uses it; and
7. treat every transport path that cannot perform those steps as
   unguarded.

For a direct Go integration, `picr.NewPinStore[K]`,
`PinStore.Observe`, `RequiredPQLevel`, `BindingExpected`, `Pins`, and
`Restore` are the core surface. `K` can be the node's canonical
identity string. If a system has several transports with genuinely
different cryptographic capabilities, consider including the transport in
`K`; the libp2p prototypes intentionally key by peer alone so an attacker
cannot escape a pin by moving to a weaker transport.

If the transport is classical-only today, the integration is
instrumentation, not downgrade protection: unbound level-0 sessions are
not positive evidence and cannot create a learned floor. Adoption then
starts with real hybrid/PQ transport support or an authenticated binding
profile, not with pretending that configuration is evidence.

## Rollout sequence

A conservative adoption sequence is:

1. **Inventory transports.** List every inbound and outbound path. Mark
   paths that never reach `observe` as unguarded, and paths that reach
   it without suite visibility as unobservable, rather than pretending
   either is positive coverage.
2. **Choose the learned-pin posture explicitly.** The default
   `OnWeakened = Refuse` blocks a live pinned peer that later weakens.
   If the first rollout is measurement-only, set `OnWeakened = Log`
   deliberately rather than accidentally. Measure unknown or weak
   evidence and whether transport coverage is what you expected.
3. **Persist pins deliberately.** Store exports in host-protected state,
   restore them as trusted input, and use a clock that does not move
   backwards across restarts. Provide an operator reset path.
4. **Use pre-history policy only where intended.** Static pins suit a
   small set of operator-controlled persistent peers. A nonzero global
   floor suits a network that has already finished migration. Both can
   lock out honest peers during migration.
5. **Do not widen refusal blindly.** `OnWeakened = Refuse` is already the
   default; an attacker who can keep a peer weak can turn it into denial
   of service, so operators need reset and rollback procedures.
   `OnBindingLost = Refuse` is narrower still and remains opt-in: once
   the historical binding latch is set, it also refuses later unbound
   sessions even when they are stronger than the current pin. That is
   correct for an enforce-bind fleet and wrong for a mixed migration that
   still produces unbound strong sessions. `OnUnknownSuite = Refuse` can
   mean "the runtime could not report what ran" rather than measured
   weakness. See
   [the enforcement decision](./design/learned-pin-default-enforcement.md)
   before changing any of these settings fleet-wide.
6. **Test downgrade and false-positive cases.** At minimum test: strong
   evidence followed by weak unbound evidence, first contact with no pin,
   a legitimate classical-only peer, unknown-suite evidence, restart
   persistence, and an uncovered transport. [`tools/mitm`](../tools/mitm/README.md) shows
   the active-downgrade proof shape used by this repository.

## File-backed pin persistence

The Rust, Go, TypeScript, and Python cores use the same PICRPINS v1 binary
snapshot format for stores keyed by identity strings. Saving is crash-safe:
the snapshot is written to a unique temporary file in the target directory
with mode 0600, flushed and fsynced, then atomically renamed over the old
snapshot. The rename replaces the target itself: if the target path is a
symlink, the symlink is replaced rather than the file it points to. Because
the new temporary file is mode 0600, that owner-only mode also replaces any
wider mode on the old snapshot.

In TypeScript, import the snapshot helpers and their error classes from
`picr-js/persist`. They need Node's file system modules; the main `picr-js`
entry imports no Node modules.

Loading first rejects a path that is already known not to be a regular
file, because opening a FIFO would block. It then opens the path, repeats
that check on the open file handle, which is the authoritative one, rejects
files over the 64 MiB cap, and verifies the little-endian IEEE CRC-32 trailer before any
structural parsing. Keys are limited to 1024 bytes and must be in strictly
ascending UTF-8 byte order. The whole file is validated before constructing
a fresh store, so corrupt or truncated input cannot produce a half-restored
pin set. Missing files are distinct: Rust returns
`PinStoreLoadError::NotFound`, Go matches `errors.Is(err, fs.ErrNotExist)`,
TypeScript raises `PinSnapshotNotFoundError` with `code === "ENOENT"`, and
Python raises the usual `FileNotFoundError`.

A record whose `last_refreshed` timestamp is ahead of the host clock is
clamped to the supplied `now` instead of rejecting the snapshot. Rust
`load_from_file_with_report`, Go `LoadPinStoreWithReport`, TypeScript
`loadPinStoreWithReport`, and Python `load_pin_store_with_report` return the
number of clamped records (`clamped_records` in Rust and Python,
`ClampedRecords` in Go, and `clampedRecords` in TypeScript). A nonzero
count means the host clock or the snapshot source deserves investigation;
the clamp preserves pin protection while avoiding a startup failure.

The canonical validation kinds are shared by all four implementations;
`tests/vectors/pin_snapshot.json` exercises its negative-case kinds
byte-for-byte:

| Kind | Meaning |
| --- | --- |
| `checksum_mismatch` | the CRC-32 trailer does not match the preceding bytes; checked before parsing |
| `bad_magic` | the `PICRPINS` magic is wrong |
| `unsupported_version` | the format version is not supported |
| `truncated` | the file ends before the minimum header/trailer or a declared field |
| `trailing_bytes` | bytes remain after the declared records |
| `unsorted` | keys are not in strictly ascending UTF-8 byte order; duplicates are the same kind |
| `key_too_long` | a peer key exceeds 1024 UTF-8 bytes |
| `count_over_remaining` | the declared record count cannot fit in the remaining input |
| `count_over_capacity` | the declared record count exceeds the configured pin-store capacity |
| `invalid_utf8` | a peer key is not valid UTF-8 |
| `binding_not_boolean` | a binding flag is neither 0 nor 1 |
| `invalid_suite_tag` | a suite tag is neither 0 nor 1 |
| `level_above_maximum` | a pin level exceeds the maximum PQ level |
| `no_evidence` | a record has level 0 without verified binding evidence |
| `not_regular_file` | the opened path is not a regular file |
| `too_large` | the input or encoded output exceeds the 64 MiB cap |

The language-specific load surface is:

| Condition | Rust | Go | TypeScript | Python |
| --- | --- | --- | --- | --- |
| missing file | `PinStoreLoadError::NotFound` | `errors.Is(err, fs.ErrNotExist)` | `PinSnapshotNotFoundError`, `code === "ENOENT"` | `FileNotFoundError` |
| non-regular file | `PinStoreLoadError::NotRegularFile` | `ErrPinSnapshotNotRegularFile` | `PinSnapshotNotRegularFileError` | `PinSnapshotNotRegularFileError` |
| oversize input | `PinStoreLoadError::TooLarge` | `ErrPinSnapshotTooLarge` | `PinSnapshotTooLargeError` | `PinSnapshotTooLargeError` |
| unsupported version | `PinStoreLoadError::UnsupportedVersion` | `ErrPinSnapshotUnsupportedVersion` | `PinSnapshotUnsupportedVersionError` | `PinSnapshotUnsupportedVersionError` |
| corrupt structural input | `PinStoreLoadError::Corrupt { reason }` | `PinSnapshotCorruptError.Reason` | `PinSnapshotCorruptError.reason` | `PinSnapshotCorruptError.reason` |

Rust exposes encode-cap failures as typed `PinStoreEncodeError` values inside
its `io::Result` save API. TypeScript and Python use `PinSnapshotEncodeError`
with `reason` equal to `key_too_long` or `too_large`. Go deliberately keeps
its smaller save-error surface: an overlong key is a `PinSnapshotCorruptError`
with reason `key_too_long`, while encoded output over the cap is
`ErrPinSnapshotTooLarge`.

Corrupt snapshots must not be silently propagated as an ordinary startup
failure. In every language, quarantine the bad file beside the original as
`*.corrupt-<unix_ts>`, emit the host's operator alert, and start with an
empty learned-pin store. In TypeScript the validation cases to quarantine are
`PinSnapshotCorruptError`, `PinSnapshotUnsupportedVersionError`, and
`PinSnapshotTooLargeError`; in Python they are the same class names. Ordinary
I/O errors, invalid policy, and non-regular-file configuration errors should
remain startup/configuration failures rather than being mistaken for a
corrupt snapshot. The same applies to the reason `count_over_capacity`: the
file is intact but holds more records than the configured capacity, for
example after an operator lowered it. Quarantining it would discard every
learned pin, so stop and raise the capacity instead. Rust shape:

```rust
let policy = PinPolicy::default();
let mut pins = match PinStore::<String>::load_from_file_with_report(path, policy.clone(), now) {
    Ok(report) => {
        if report.clamped_records != 0 {
            alert_operator(&format!(
                "clamped {} future pin timestamps",
                report.clamped_records
            ));
        }
        report.store
    }
    Err(PinStoreLoadError::NotFound { .. }) => PinStore::new(policy)?,
    Err(err) => {
        if matches!(
            &err,
            PinStoreLoadError::Io { .. }
                | PinStoreLoadError::NotRegularFile { .. }
                | PinStoreLoadError::InvalidPolicy(_)
                | PinStoreLoadError::Corrupt {
                    reason: "count_over_capacity",
                    ..
                }
        ) {
            return Err(err.into());
        }
        let quarantine = PathBuf::from(format!("{}.corrupt-{now}", path.display()));
        let _ = fs::rename(path, &quarantine);
        alert_operator(&format!(
            "pin snapshot failed validation ({err}); quarantined as {} and starting empty",
            quarantine.display()
        ));
        PinStore::new(policy)?
    }
};
// After observing sessions:
pins.save_to_file(path)?;
```

Go shape:

```go
var store *picr.PinStore[string]
report, err := picr.LoadPinStoreWithReport(path, policy, now)
var corrupt *picr.PinSnapshotCorruptError
if errors.As(err, &corrupt) && corrupt.Reason == "count_over_capacity" {
	return err // intact file, capacity set too low
}
if errors.Is(err, fs.ErrNotExist) {
	store, err = picr.NewPinStore[string](policy)
} else if errors.Is(err, picr.ErrPinSnapshotCorrupt) ||
	errors.Is(err, picr.ErrPinSnapshotUnsupportedVersion) ||
	errors.Is(err, picr.ErrPinSnapshotTooLarge) {
	quarantine := path + ".corrupt-" + strconv.FormatUint(now, 10)
	_ = os.Rename(path, quarantine)
	alertOperator(fmt.Sprintf(
		"pin snapshot failed validation (%v); quarantined as %s and starting empty",
		err, quarantine,
	))
	store, err = picr.NewPinStore[string](policy)
} else if err == nil {
	if report.ClampedRecords != 0 {
		alertOperator(fmt.Sprintf("clamped %d future pin timestamps", report.ClampedRecords))
	}
	store = report.Store
}
if err != nil {
	return err
}
// After observing sessions, while holding the store mutex:
err = picr.SavePinStore(path, store)
```

Starting empty opens a downgrade window: until the first fresh observation
is written, a peer that had a stronger learned pin can be accepted at a
weaker level under learned-pin policy. Treat the quarantine alert as a
security-relevant incident and prefer operator review before reconnecting
high-value peers.

Static pins are configuration and are not included. Treat a valid snapshot
as trusted input, keep it in host-protected state, and use a clock that
does not move backwards across restarts.

## Rolling back a fleet change

A fleet-wide change to the reported group can look like a downgrade to the
pins. For example, `GODEBUG=tlsmlkem=0` on Go hosts disables the default
hybrid groups (see [the integration guide](integration-guide.md), section
6). Hosts that already pinned a hybrid level then see classical sessions as
weakened. Under the default `on_weakened = Refuse`, each host whose store
holds such a pin refuses those sessions, and refused sessions do not refresh
the pin. Without intervention the refusals last until each pin expires,
which is up to `max_age` (180 days by default) after its last accepted
session.

Recover in this order:

1. Revert the group setting (for example, remove `GODEBUG=tlsmlkem=0`) and
   roll the hosts back. Accepted hybrid sessions clear the refusals and
   refresh the pins.
2. If the classical setting must stay for now, set `on_weakened = Log` on
   the affected hosts while the fleet converges, and restore `Refuse`
   afterwards. Log mode records `SuiteWeakened` instead of refusing.
3. For one peer that must reconnect immediately, reset its pin after
   verifying it out of band, as the integration guide describes.

## Reproduce the active downgrade proof

Before choosing the enforcement or measurement posture for an integration,
run the repository's loopback active-attacker proof once:

```sh
./tools/mitm/reproduce.sh
```

The one-command reproduction uses real go-libp2p and rust-libp2p endpoints.
Its default acceptance matrix runs 20 hybrid controls in each direction,
performs the multistream-select strip in both directions once with
enforcement off and once with enforcement on, checks the TLS
transcript-negative proof, checks first contact under the attacker, and runs
20 legitimate classical-only controls. Success is exact:
`cases passed: 68/68` followed by `all mitm checks passed`.

The central proof is intentionally narrow. Control connections negotiate
TLS X25519MLKEM768 (`0x11ec`) and create level-3 pins. After the pin is
restored, the proxy rejects TLS in the unauthenticated multistream-select
negotiation and both sides fall back to authenticated end-to-end Noise
(`0x001d`). PICR emits exactly `SuiteWeakened{pinned:3,actual:0}` in both
policy modes. With the documented measurement opt-out (`on_weakened = Log`)
the downgrade succeeds; with enforcement on (`Refuse`, now the default) the
connection closes before muxer or application use. The proof does not claim
first-contact downgrade detection: the first-contact-under-MITM case is
accepted at level 0 by design, and the classical-only control measures that
this honest weak peer produces no false alert.

Use the demo as a semantics oracle, not as a substitute for testing your own
adapter. It does not exercise your transport hook, identity type, pin
persistence, audit consumer, or application close path. The full case table,
byte-level logs, machine-readable assertion schema, prior-art comparison,
and threat-model wording are in
[`../tools/mitm/README.md`](../tools/mitm/README.md).

## What PICR does claim

With the integration wired correctly:

- a verified binding mismatch aborts the handshake before application
  data;
- a later authenticated unbound session below a live learned level emits
  `SuiteWeakened` and is refused by default unless the host explicitly
  selects the log-only measurement posture;
- loss of verified binding emits `BindingLost`;
- unknown or unreported suites emit `SuiteUnknown` and never create
  positive learned evidence;
- static pins and global floors refuse below their configured level;
- guard statistics expose aggregate accepted/refused and per-finding
  counters that audit-queue overflow cannot drop; audit events and exported
  pins expose the detailed evidence needed for operations and incident
  response.

## What PICR does not claim

- first-contact downgrade detection;
- detection of a peer that was always weak;
- protection on transports that bypass the observation point;
- verified-binding protection in stock libp2p today, because no stock
  transport carries PICR offers;
- post-quantum peer identity or protection against endpoint compromise;
- a distinction between two suites at the same coarse PQ level;
- protection against forged pin storage, clock manipulation, or audit loss;
- availability under a strict refusal policy; or
- wire-input elimination on QUIC-family transports—refusal happens before
  normal protocol registration/dispatch, not before all packets reach the
  local stack.

The authoritative current limits are in
[docs/threat-model.md](./threat-model.md), the integration contract is in
[docs/integration-guide.md](./integration-guide.md), and the draft wire
and state-machine semantics are in
[spec/draft-v0.2.md](../spec/draft-v0.2.md).
