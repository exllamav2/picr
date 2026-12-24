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
   Stock libp2p Noise/TLS carries no PICR offers. Go has an experimental
   [Noise binding](../impl/picr-libp2p-go/README.md#experimental-bp-t-noise-profile)
   that does not cover a prior choice between TLS and Noise. The experimental
   [negotiation check](#negotiation-check-experimental) covers that choice.
2. **Cross-session evidence pinning.** After an authenticated session,
   the host records positive evidence about the suite that actually ran.
   Positive evidence means a registry-known suite at PQ level 1 or above,
   or a verified offer binding.
   For a live record, a later observable session below the learned
   level emits `SuiteWeakened`, bound or not. If the record requires a
   binding it also emits `BindingLost`. This half works in the current prototypes, but only for
   transports that reach the guard and can report evidence.

The operational claim is **detect-on-change with trust on first use**.
PICR does not know whether a weak first contact is an honest weak peer or
an attacker, unless both peers run the negotiation check. Static pins and
nonzero global floors are pre-history policy, not evidence.

## Pick the integration path

[add-picr-to-a-node.md](add-picr-to-a-node.md) shows a complete,
CI-verified program per language before reading the API detail below.

### go-libp2p host

Use `impl/picr-libp2p-go` when the host already uses go-libp2p TCP-style
Noise/TLS. Install one wrapped constructor for each security arm, and
install the gater if QUIC v1, WebTransport or WebRTC is enabled:

```go
// Fragment inside host construction; pass nil instead of applicationGater
// when the application has no connection gater of its own.
// Start by measuring. Use picr.EnforcePolicy() to refuse weakening.
policy := picr.ReportOnlyPolicy()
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
	libp2p.ConnectionGater(gater), // needed for QUIC, WebTransport and WebRTC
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
- open the guard with `OpenGuard`, so that its pins survive a restart, see
  [pin files](design/pin-files.md);
- the guard writes a warning to `slog.Default()` when it refuses a session.

### rust-libp2p host

Use `impl/picr-libp2p-rs` when the host uses rust-libp2p TCP-style
Noise/TLS. Create one `PicrHandle`, clone it into the wrapped TLS and
Noise constructors, and query it before dialing. The exact builder pattern
is in [../impl/picr-libp2p-rs/README.md](../impl/picr-libp2p-rs/README.md).
QUIC needs `quic_transport`. This hook observes by default and reports sessions as
unobservable because quinn exposes no stable negotiated-group API. That is
useful for global/static refusal policy, but it is not positive suite
evidence and does not refresh learned pins.

Open the handle with `PicrHandle::open`, so that its pins survive a restart,
see [pin files](design/pin-files.md). The guard writes a warning to `tracing`
when it refuses a session.

### js-libp2p or py-libp2p host

Use `impl/picr-libp2p-js` or `impl/picr-libp2p-py`. In JavaScript wrap the
connection encrypters and add `guardedGater`, in Python call `install` on the
network of the host. Open the guard from a [pin file](design/pin-files.md) with
`openGuard` or `DowngradeGuard.open`. The
[JavaScript](../impl/picr-libp2p-js/README.md) and
[Python](../impl/picr-libp2p-py/README.md) documents say for each transport
whether the guard can see the key exchange. Where it cannot, the session is
unobservable, as above.

### Negotiation check (experimental)

libp2p peers choose between TLS and Noise in plaintext, so an attacker can
remove TLS before any key exchange. The pins catch that only after an earlier
hybrid session. Two peers that both run the
[negotiation check](../spec/bp-c-libp2p.md) refuse such a connection from the
first contact on. All four integrations have it, and it works between them:

| Host | Turn it on | Refuse peers without it |
| --- | --- | --- |
| [Go](../impl/picr-libp2p-go/README.md#experimental-negotiation-check) | `picrlibp2p.Security(guard)` in place of the two `libp2p.Security` options | `RequireNegotiationCheck()` |
| [Rust](../impl/picr-libp2p-rs/README.md#experimental-negotiation-check) | `security_config` in place of `tls_config` and `noise_config` | `require_negotiation_check()` |
| [JavaScript](../impl/picr-libp2p-js/README.md#experimental-negotiation-check) | `connectionEncrypters: checkedEncrypters(guard)` | `requireNegotiationCheck: true` |
| [Python](../impl/picr-libp2p-py/README.md#experimental-negotiation-check) | `install(network, guard, negotiation_check=True)` and a security list without plaintext | `require_negotiation_check=True` |

Turn it on without the requirement first. Peers that do not run it still
connect, and the guard counts them as absent. Require it when that counter no
longer grows, for example in a fleet where you control every host. A new
connection is ready up to two round trips later;
[`tools/interop`](../tools/interop/README.md#cost) has the numbers for every
pair. The message format may still change.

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
4. abort on malformed offers or failed verification. Record a binding
   only after both authenticated offers verify. Treat allowed absence
   as unbound;
5. serialize calls on the store and process the audit events;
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
cannot escape a pin by moving to a weaker observable transport, bound or
not.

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
   Order every offer strongest first. A verified binding does not exempt
   a session below the learned level, so two peers whose offers list the
   same suites in different orders can refuse each other once one
   direction has pinned the stronger suite.
3. **Keep the pins over a restart.** Use a [pin file](design/pin-files.md),
   and keep it in host-protected state, because the guard trusts it. A host
   with its own storage exports the pins and restores them. Provide an
   operator reset path. For a pin file that is
   `python -m picr.pin_file reset FILE PEER` on a stopped node.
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

## Withdrawing a suite

To stop using a suite, for example because it was broken:

1. Remove it from the transport configuration and from the offer. This
   node then neither proposes it nor accepts it.
2. If every transport in use reports its suite, let the guard check it
   too. Give it a registry without the suite (`WithRegistry` in Go,
   `with_registry` in Rust, the option `registry` in Python and
   JavaScript) and set `on_unknown_suite` to `Refuse`. The guard then
   refuses a session that still ran it, also on first contact and with a
   verified binding. The method `without` (`Without` in Go) makes such a
   registry from the one you use now.

Step 1 is what stops the suite: it cannot run without this node. Step 2
finds a transport that step 1 missed, but it refuses more than the
withdrawn suite. It refuses every suite that the registry does not have,
and every session whose suite the transport cannot report:

| Stack | Refused in step 2, whatever suite ran |
|---|---|
| go-libp2p | WebRTC, with `NewGater` |
| rust-libp2p | QUIC, and WebRTC behind `self_securing_transport` |
| js-libp2p | Inbound TLS on Node.js. With `guardedGater` also QUIC, WebTransport and WebRTC |
| py-libp2p | TLS before Python 3.15, and WebRTC. QUIC and WebTransport too if the guard cannot read the group from aioquic |

A connection that the guard never sees, such as WebRTC without the gater,
is not refused: there step 1 is the only protection.

With one of these in use, stop after step 1 or turn that transport off
first. A js-libp2p node on Node.js that takes step 2 refuses every inbound
TLS session. The peer that dialed it does not try Noise instead, so a peer
that prefers TLS can no longer reach the node over TCP.

Keep the pins. They record what ran and do not allow anything. The
[specification](../spec/draft-v0.2.md#11-open-questions) (Q4) gives the
reasons.

## File-backed pin persistence

The Rust, Go, TypeScript, and Python cores use the same PICRPINS v1 binary
snapshot format for stores keyed by identity strings.

All four guards keep their pins in such a file by themselves. [Pin
files](design/pin-files.md) describes how, and a libp2p host needs nothing
else from this section. The rest is for a host that calls a core directly. If
its peers are libp2p peers, use the base58 text of the peer ID as the key, so
that the guards and the command line tool can read the file.

Use one serialized writer per path, including across processes. A later
save replaces the entire snapshot and can undo another writer's changes.
Keep the parent directory private and stable. Loads follow symlinks.
A dangling link can look like a missing file. Saving replaces the last
path component, including a symlink, without updating its referent.
Use a regular file at a fixed path.

On a local filesystem with atomic replacement, readers see the old or
the new complete snapshot. The writer creates a temporary sibling with
mode 0600 on Unix, flushes and syncs it, then renames it into place.
Syncing the directory is best effort. A power loss can lose the rename,
and a crash or failed cleanup can leave temporary files. Never promote
them automatically. The checksum cannot authenticate a file or detect
rollback to an older valid snapshot.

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
kept as stored. A host can start before its clock is right, for example a
board without a battery clock that starts in 1970, and keeps all its pins
this way. Rust `load_from_file_with_report`, Go `LoadPinStoreWithReport`,
TypeScript `loadPinStoreWithReport`, and Python `load_pin_store_with_report`
return the number of such records (`future_records` in Rust and Python,
`FutureRecords` in Go, and `futureRecords` in TypeScript). A count above
zero means that this host's clock, or the clock of the host that wrote the
file, is or was wrong. Check it. A pin dated far in the future lasts until
the clock has passed that time by `max_age`; `reset` removes it earlier.

Start the node after the time service if you can. A pin that is first
learned while the clock is behind can expire as soon as the clock is
corrected.

The following table covers load failures across the four ports.
[Shared snapshot vectors](../tests/vectors/pin_snapshot.json) exercise
the byte-level subset listed in `canonical_error_kinds`. The individual
port tests also cover filesystem and capacity errors.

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
| corrupt structural input | `PinStoreLoadError::Corrupt { reason, .. }` | `PinSnapshotCorruptError.Reason` | `PinSnapshotCorruptError.reason` | `PinSnapshotCorruptError.reason` |

Rust exposes encode-cap failures as typed `PinStoreEncodeError` values inside
its `io::Result` save API. For these size limits TypeScript and Python
use `PinSnapshotEncodeError` with `reason` equal to `key_too_long` or
`too_large`. In Go an overlong key is a `PinSnapshotCorruptError`
with reason `key_too_long`, while encoded output over the cap is
`ErrPinSnapshotTooLarge`.

### Recovery after a failed load

Initialize an empty store only on a known first start or after an
explicit operator reset. On a normal restart, stop on **any** load
error, including a missing file. Leave the original intact and alert
the operator. This also prevents an automatic restart from overwriting
the file after a failed attempt to quarantine it.

- For `count_over_capacity` check the configured capacity. A lower limit
  can reject a valid snapshot. Restore the previous limit and retry.
- For an unsupported version or an oversized file, check the producing
  software and its limits before treating the file as damaged.
- For I/O, path or policy failures, correct the configuration and retry.
- For confirmed damage, stop all writers. Preserve the original in a
  new private directory before restoring a trusted backup. If creating
  the directory or moving the file fails, stop. Keep any existing
  quarantine copy. Do not claim a successful move until it succeeds.

These restart fragments use the host's path and current time. Propagate
errors to the operator. They intentionally have no empty-store fallback.
Drop the explicit save if no observations changed the store.

Rust (inside a function returning `Result<(), Box<dyn std::error::Error>>`,
with `path: &Path`, `now: u64` and a host alert function):

```rust
let policy = picr_core::PinPolicy::default();
let report = picr_core::PinStore::<String>::load_from_file_with_report(path, policy, now)?;
if report.future_records != 0 {
    alert_operator(&format!("{} pins are dated in the future, check the clock", report.future_records));
}
let pins = report.store;
// Process observations under the store lock, then commit the new state.
pins.save_to_file(path)?;
```

Go (inside a function returning `error`, with `path string`, `policy
picr.PinPolicy`, `now uint64` and a host alert function):

```go
report, err := picr.LoadPinStoreWithReport(path, policy, now)
if err != nil {
	return fmt.Errorf("cannot restore learned pins: %w", err)
}
if report.FutureRecords != 0 {
	alertOperator(fmt.Sprintf("%d pins are dated in the future, check the clock", report.FutureRecords))
}
store := report.Store
// Process observations and save under the same store mutex.
if err := picr.SavePinStore(path, store); err != nil {
	return err
}
```

Starting empty opens a downgrade window: until fresh positive evidence
is learned, a peer that had a stronger learned pin can be accepted at a
weaker level under learned-pin policy. Treat the quarantine alert as a
security-relevant incident and prefer operator review before reconnecting
high-value peers.

Static pins are configuration and are not included. Treat a valid snapshot
as trusted input, keep it in host-protected state, and use a clock that
does not move backwards across restarts.

## Rolling back a fleet change

For example, `GODEBUG=tlsmlkem=0` disables hybrid groups in Go's
default TLS curve list on the tested Go 1.27.4 toolchain. The
[loopback controls](../tools/mitm/README.md#cases) use this setting.
A later classical session with a live hybrid pin now looks like a
downgrade, bound or not. Under the default `on_weakened = Refuse`, each host whose store
holds such a pin refuses those sessions, and refused sessions do not refresh
the pin. Without intervention the refusals last until each pin expires,
which is up to `max_age` (180 days by default) after its last
refreshing session. A lower accepted session does not refresh the pin.

Recover in this order:

1. Revert the group setting (for example, remove `GODEBUG=tlsmlkem=0`) and
   roll the hosts back. An accepted session at or above the live
   learned level refreshes the pin.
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
transcript-negative proof, checks first contact under the attacker with and
without the negotiation check, and runs 20 legitimate classical-only
controls. Success is exact:
`cases passed: 70/70` followed by `all mitm checks passed`.

The central proof is intentionally narrow. Control connections negotiate
TLS X25519MLKEM768 (`0x11ec`) and create level-3 pins. After the pin is
restored, the proxy rejects TLS in the unauthenticated multistream-select
negotiation and both sides fall back to authenticated end-to-end Noise
(`0x001d`). PICR emits exactly `SuiteWeakened{pinned:3,actual:0}` in both
policy modes. With the documented measurement opt-out (`on_weakened = Log`)
the downgrade succeeds; with enforcement on (`Refuse`, now the default) the
connection closes before muxer or application use. The pins do not detect a
downgrade on first contact: the `first-contact-under-mitm` case is
accepted at level 0 by design, and the classical-only control measures that
this honest weak peer produces no false alert. In `first-contact-checked`
both peers also run the negotiation check, and both refuse the same attack.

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
- a later authenticated, observable session below a live learned level, bound or not, emits
  `SuiteWeakened` and is refused by default unless the host explicitly
  selects the log-only measurement posture;
- an observable unbound session against a live binding pin emits `BindingLost`;
- two peers that both run the experimental negotiation check refuse a
  connection when someone changed their choice between TLS and Noise, also on
  first contact;
- unknown or unreported suites emit `SuiteUnknown` and never create
  positive learned evidence;
- static pins and global floors refuse below their configured level;
- guard statistics expose aggregate accepted/refused and per-finding
  counters that audit-queue overflow cannot drop; audit events and exported
  pins expose the detailed evidence needed for operations and incident
  response.

## What PICR does not claim

- first-contact downgrade detection, unless both peers run the experimental
  negotiation check;
- detection of a peer that was always weak;
- protection on transports that bypass the observation point;
- verified-binding protection in stock libp2p today, because no stock
  transport carries PICR offers;
- post-quantum peer identity or protection against endpoint compromise;
- a weakening finding for two suites at the same coarse PQ level
  (a refresh can still log `SuiteChanged`);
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
