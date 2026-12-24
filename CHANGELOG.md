# Changelog

## Unreleased

### Security

- **A verified binding no longer exempts a session from the learned
  level.** Affected: v0.2.0-alpha, but only hosts that use the Go
  `BindNoiseConstructor` or an own binding profile; without a binding every
  session was compared. The four cores skipped the comparison for a bound
  session because both offers were authenticated. But an offer covers only
  the suites it lists: with the Go BP-T profile on both sides, a host
  accepted classical Noise below a live hybrid TLS pin that it refused
  without BP-T. A bound session below a live pin now gives
  `SuiteWeakened`, and one below an expired pin gives
  `PostExpiryBelowPrior`, as an unbound session does. The binding latch and
  `BindingLost` are unchanged. Two honest peers whose offers list suites in
  different orders can now refuse each other below a learned pin, so offers
  should list the strongest suite first. Seven shared vector cases follow
  the rule; two are renamed: `bound_classical_below_pin_is_weakened` (was
  `honest_bound_classical_below_pin_is_not_a_finding`) and
  `post_expiry_bound_below_prior_is_logged` (was
  `post_expiry_bound_below_prior_has_no_post_findings`).

### Breaking: new names

The four languages now use the same words for the same things. There are no
aliases for the old names. In Python, every exception ends with `Error`, and no
finding or event does.

| Package | v0.2.0-alpha | Now |
|---|---|---|
| `picr` (Python) | `Truncated` | `OfferTruncatedError` |
| `picr` (Python) | `TrailingBytes` | `OfferTrailingBytesError` |
| `picr` (Python) | `UnsupportedVersion` | `OfferUnsupportedVersionError` |
| `picr` (Python) | `NoSuites` | `OfferNoSuitesError` |
| `picr` (Python) | `TooManySuites` | `OfferTooManySuitesError` |
| `picr` (Python) | `picr.offer.DuplicateSuite` | `OfferDuplicateSuiteError` |
| `picr` (Python) | `MinPqLevelOutOfRange` | `OfferMinPqLevelOutOfRangeError` |
| `picr` (Python) | `InitiatorMalformed` | `InitiatorMalformedError` |
| `picr` (Python) | `ResponderMalformed` | `ResponderMalformedError` |
| `picr` (Python) | `NoMutualSuite` | `NoMutualSuiteError` |
| `picr` (Python) | `Mismatch` | `MismatchError` |
| `picr` (Python) | `DuplicateSuite` | `RegistryDuplicateSuiteError` |
| `picr` (Python) | `LevelAboveMax` | `RegistryLevelAboveMaxError` |
| `picr` (Python) | `InvalidConfigIntegerType` | `InvalidConfigIntegerTypeError` |
| `picr` (Python) | `ConfigIntegerOutOfRange` | `ConfigIntegerOutOfRangeError` |
| `picr` (Python) | `InvalidActionType` | `InvalidActionError` |
| `picr` (Python) | `GlobalMinAboveMax` | `GlobalMinAboveMaxError` |
| `picr` (Python) | `StaticPinAboveMax` | `StaticPinAboveMaxError` |
| `picr` (Python) | `ZeroMaxAge` | `ZeroMaxAgeError` |
| `picr` (Python) | `ZeroCapacity` | `ZeroCapacityError` |
| `picr_libp2p` (Python) | `DowngradeGuard` | `Guard` |
| `picr_libp2p` (Python) | `DowngradeRefused` | `RefusedError` |
| `picr_libp2p` (Python) | `OfferVerificationFailed` | `OfferVerificationError` |
| `picr-js` | `enforce()` | `enforcePolicy()` |
| `picr-js` | `reportOnly()` | `reportOnlyPolicy()` |
| `picr-libp2p-js` | `PicrConnectionEncrypter` | `GuardedEncrypter` |
| `picr-libp2p-js` | `PicrRefusedError` | `RefusedError` |
| `picr-core` (Rust) | `Session::unobservable_evidence()` | `Session::is_unobservable()` |
| `picr-libp2p` (Rust) | `PicrHandle` | `Guard` |
| `picr-libp2p` (Rust) | `PicrHandle::observe_unknown_suite()` | `Guard::observe_unobservable()` |
| `picr-libp2p` (Rust) | `PicrSecurity` | `GuardedSecurity` |
| `picr-libp2p` (Rust) | `PicrSecurity::handle()` | `GuardedSecurity::guard()` |
| `picr-libp2p` (Rust) | `PicrError` | `GuardError` |
| `picr-libp2p` (Rust) | trait `SessionEvidence` | trait `StreamEvidence` |

Gone without a new name:

- `PinStore.purge` of `picr-js`. No other core had it. `observe` removes expired
  pins by itself when it needs the space.
- The input checks that `picr-js` exported, such as `requireU8`,
  `saturatingSubU64` and `U64_MAX`. They are for its own files.
- The alias `QuicTransportError` of `picr-libp2p` (Rust). `quic_transport`
  returns a `GuardError` like the security upgrades.

### Core implementations

- A binding claim for a missing or unknown suite, and a suite or binding on
  an unobservable session, must now be rejected (draft v0.2 §7 and §7.2
  rule 8). No core API can make either claim. The shared vectors no longer
  make one: their steps with such a claim are unbound sessions now, and
  `unknown_suite_and_null_binding_claim_are_not_evidence` is
  `unknown_and_unreported_suites_are_not_evidence`. The runners of all four
  languages reject such a step instead of dropping the claim.
- Rust `picr-core`, Go `picr-go`, TypeScript `picr-js`, and Python
  `picr-py` now provide matching atomic file-backed persistence helpers
  for string-keyed learned-pin stores. The shared PICRPINS v1 binary
  snapshot is written through a unique same-directory mode-0600 temporary
  file, flushed and fsynced, and atomically renamed into place. It carries
  a little-endian IEEE CRC-32 trailer verified before parsing, a 64 MiB
  file cap, a 1024-byte key cap, and canonical strictly sorted keys.
  Corrupt, truncated, malformed, wrong-version, unsorted, over-capacity,
  and impossible records are rejected without producing a partially
  restored store. All four implementations consume the shared
  `tests/vectors/pin_snapshot.json` positive, negative, and future cases,
  and `tools/check_pin_snapshot_parity.sh` verifies byte-identical output
  across all writer/reader pairs. Static pins remain operator configuration
  and are not serialized. The TypeScript helpers are exported from
  `picr-js/persist`, so the main `picr-js` entry imports no Node modules.
- All four cores can create an empty pin file: `create_pin_file` in Rust and
  Python, `CreatePinFile` in Go and `createPinFile` in `picr-js/persist`. It
  never replaces a file, so a host that calls it again cannot lose its pins.
- Python has `load_pins` and `save_pins` for hosts that have pin records but
  no store. The stamp that `load_pins` returns lets `save_pins` refuse to
  overwrite a file that another program has written
  (`PinSnapshotChangedError`). `PinStore.pins()` copies all records fast
  enough to do it under a lock.
- `python -m picr.pin_file` manages the pin file of any guard with the
  node stopped: `create` writes the empty file once, `show` lists
  records, `check` validates the file as a guard's open would (including
  the peer-ID key rule and records dated ahead of the clock), and
  `reset` removes one peer's pin, or all of them with `--all`. `reset`
  warns that the node must be stopped — a running guard stops saving
  when it sees the changed file — writes through the real path of a
  link, passes the stamp through `save_pins` so a concurrent write is
  not overwritten, and keeps the owner and mode of the file when run as
  root. `create` warns when it runs as root.
- **Changed rule:** a pin with a refresh time ahead of the clock is kept as
  stored. `restore` rejected such a record until now, so a host that started
  before its clock was right lost the pin. File loads keep it too and count
  such records in their report (`future_records`). The specification
  (§7.5, §7.6, §9) and the shared vectors changed with it.
- **Breaking:** Python takes typed session evidence, like the other ports.
  `Session.bound` needs the `VerifiedBinding` that only `verify_binding` and
  `verify_binding_as` return, so a host cannot claim by mistake that a check
  ran. `Session.unbound` and `Session.unobservable` are for all other
  handshakes. `observe` is for authenticated peers, and
  `observe_unauthenticated` for the rest. The old `Session(...)` call and
  plain objects raise `TypeError`. In the guard, `after_handshake` takes the
  proof or `None` instead of a boolean, `check_offers` returns it, and a
  transport reports `picr_binding` instead of `picr_binding_verified`.
  [The README](impl/picr-py/README.md#sessions) lists the old and the new
  calls.
- **Breaking:** `check_own_offer` in Python raises `UnknownSuiteError` for the
  first suite that the registry does not know, like Go and TypeScript. Until
  now it returned that suite, so a host that did not look at the result
  checked nothing.
- **Breaking:** the Python functions take `initiator`, `responder`, `session`,
  `suite` and `registry`. Until now some of these arguments had the names `i`,
  `r`, `s` and `reg`. Only calls that name them have to change.
- **Breaking:** `restore` has no time argument any more, because the store
  does not need the clock to accept a record. The same goes for
  `restore_pin` of the Python guard. File loads take the time only in the
  form that reports `future_records`.
- **Breaking:** the error types of both Rust crates are `#[non_exhaustive]`, so
  a `match` on one of them needs a `_` arm. A later release can then add a
  reason without breaking hosts. The same goes for `DialAdvice`, which only the
  guard creates. `Verdict`, `Action`, `Finding`, `EventKind`, `SessionEvidence`
  and `Role` stay as they are, because a host has to handle every case.
- Records can be saved and loaded without a store: `SavePins` and `LoadPins`
  in Go. Load returns a stamp of the content, its length and checksum. A save
  with that stamp fails instead of overwriting a file that another program
  has changed since (`ErrPinSnapshotChanged`). Every save now refuses records
  that no store could have.
- Snapshot saves keep owner access under a restrictive umask, resolve a
  symlinked parent directory once, and keep the previous file when a sync
  or the close of the temporary file fails. On Unix, Rust now reports that
  close error. Rust and Go stop on a failed file type check before opening
  a path that could block.
- On Windows a save tries again for about a second while another program, such
  as a virus scanner, has one of its two files open. It stops when the pin file
  has changed by then.
- On macOS a save in Python empties the cache of the drive, like a save in the
  other three languages.
- Snapshot loads report `count_over_remaining` for a record count the file
  cannot hold and `count_over_capacity` for a valid count above the policy
  capacity. Go saves reject an uninitialized store and classify invalid
  UTF-8 keys.
- TypeScript and Python copy the policies, pins, suite metadata and offers
  they validate, so later changes by the caller cannot alter them.
  TypeScript also decodes a `Uint8Array` from another realm, exports pins
  in UTF-8 key order and rejects ill-formed snapshot paths.
- **Breaking:** TypeScript takes typed session evidence, like Rust.
  `Session` is now a class. `Session.bound` needs the `VerifiedBinding`
  that only `verifyBinding` and `verifyBindingAs` return, so a host cannot
  claim a check that did not run. `Session.unbound` and
  `Session.unobservable` are for all other handshakes. `observe` is for
  authenticated peers, and `observeUnauthenticated` for the rest. The store
  throws a `TypeError` for the plain objects of 0.2.0-alpha.
  [The design note](docs/design/typed-evidence.md#typescript) lists the old
  and the new calls.
- **Breaking:** Go takes typed session evidence too. `Session` has no public
  fields any more. `SessionBound` needs the `VerifiedBinding` that only
  `VerifyBinding` and `VerifyBindingAs` return. `SessionUnbound` and
  `SessionUnobservable` are for all other handshakes. `Observe` is for
  authenticated peers, and `ObserveUnauthenticated` for the rest.
  [The design note](docs/design/typed-evidence.md#go) lists the old and the
  new calls.
- A registry can leave out suites that a host withdraws: `without` in Rust,
  TypeScript and Python, and `Without` in Go. A suite that the registry does
  not have is an error (`UnknownSuiteError`, in Rust the new variant
  `UnknownSuite` of `RegistryError`). [The adoption
  guide](docs/ADOPTION.md#withdrawing-a-suite) has the steps.
- `picr-js/persist` has `savePins` and `loadPins` for plain records.
  `savePins` does not block the event loop, and it can refuse to replace a
  file that another program changed. `PinStore.export` is about three
  times as fast.
- Copies of a Go or Python pin store share their expiry bound, so a due
  capacity purge is no longer skipped. All copies still need one lock.

### libp2p guard prototypes

- The Go guard can keep its learned pins in a file. `CreatePinFile` makes the
  file once, `OpenGuard` loads it at every start, and the guard saves every
  change by itself. Until now a restart lost all protection unless the host
  exported the pins. A missing or damaged file is an error, a file that
  another program changed is never overwritten, and saving does not hold up
  handshakes. `docs/design/pin-files.md` has the rules for all four guards.
- The Rust guard can keep its learned pins in the same file format.
  `create_pin_file` makes the file once, `Guard::open` loads it at every
  start, and the guard saves changes by itself without holding up handshakes.
  It has the sticky changed-file error, `flush`, `close` and
  `pin_file_status`, and writes the contract's refusal and pin-file lines to
  `tracing`.
- The Go guard writes one warning when it refuses a session or a negotiation
  check, with the peer, the reason and what helps, at most one line per peer in
  10 minutes. Before, a refusal was only visible as a failed connection and in
  the audit events. `WithLogger` takes another logger than `slog.Default()`.
- With a policy that only logs weaker sessions (`on_weakened = Log`), the guards
  of all four languages write the warning `picr: weaker session accepted` for a
  session below the learned pin, with the peer and the reason. The limits are
  the ones for refusals, but counted apart, so these lines never use up the line
  of a refusal. Before, only the counters and the audit events had such a
  session.
- **Breaking:** a refused session gives a `RefusedError` in all four languages.
  It has the peer, the protocol and the outcome, and its text is `picr pin
  store refused session with <peer> negotiated as <protocol>: level 0 is below
  the learned pin 3 [SuiteWeakened]`. A finding that the policy only logs is no
  longer in the text. In Rust, it is a type of its own and not only a variant of
  the error of the upgrade. In Python, it has the new field `protocol`.
- A host can get the refusal out of the errors that its libp2p puts around it.
  Rust has `RefusedError::find` and `NegotiationError::find`. Python has
  `find` as a class method of `RefusedError`, `NegotiationError` and
  `OfferVerificationError`. In Go, `errors.As` does it. js-libp2p keeps only
  the text, so the words `picr pin store refused session` will not change.
- `GuardStats` in Go counts sessions of new peers that got no pin because the
  store was full (`StoreFull`).
- **Breaking:** a suite mapper of the Go or the Rust guard gives one of three
  answers: the suite that ran, no suite this time, or a transport that can
  never tell. In Go, `SuiteMapper`, `QUICSuiteMapper`, `DefaultSuiteMapper`,
  `DefaultQUICSuiteMapper`, `TLSGroupSuite` and `QUICGroupSuite` return a
  `SuiteReport` instead of a suite and a boolean: `SuiteRan(suite)`,
  `SuiteMissing()` or `SuiteUnobservable()`. In Rust, `Guard::suite_for`
  returns a `SuiteReport` instead of an `Option`, with `SuiteReport::Ran` for
  the suite that ran, and a mapper can answer `ProtocolSuite::Unobservable`.
  Before, the QUIC mapper of a Go host could not say that the suite is missing,
  and no mapper could name a private transport that cannot report one.
- **Breaking:** the streams of `GuardedSecurity` in Rust are a `GuardedStream`
  around the stream of the inner upgrade. It says which guard has judged the
  session, so `GuardedSecurity` inside `GuardedSecurity` or `CheckedSecurity`
  with the same guard counts a session once. Before, it counted each time.
- Rust has `self_securing_transport` for transports that authenticate the peer
  in their own handshake and cannot report the suite. `quic_transport` uses it.
  The crate also has permanent WebSocket, relay, simultaneous-role,
  concurrent-dial and cancelled-dial regression tests.
- The Rust, JavaScript, and Python libp2p guards now expose `GuardStats`
  observability parity with Go: accepted/refused session counters, one
  counter per finding kind, and a transport-unobserved counter, none of
  them dropped with audit events. Rust exposes a locked snapshot copy as
  `Guard::stats()` on both TCP and QUIC observation paths, JavaScript
  returns a fresh copy from `guard.stats()`, and Python returns a frozen
  dataclass from `guard.stats()`. Counting never changes verdicts and is
  independent of bounded audit-queue loss.
- picr-libp2p-rs now has explicit real-transport fallback coverage for the
  parts of the Go QUIC-to-TCP test that public rust-libp2p APIs can
  honestly express: negative controls showing QUIC is unobservable, creates
  no learned pin, and leaves an existing pin untouched; TCP/Noise refusal
  after a real hybrid TLS pin; acceptance when the later TLS session meets
  the floor; and report-only logging without pin loss.
- The loopback interop harness now covers Go, Rust, and JavaScript in both
  directions of each pair. JavaScript outbound TLS observes
  X25519MLKEM768 and pins level 3; inbound TLS on Node 26 is honestly
  recorded as unobservable. Learned-pin Noise downgrade refusal is checked
  for all six pair directions, with additional static-pin refusal checks
  across Go/JavaScript, JavaScript/Rust and Rust/Go, and one check where the
  listening side refuses the downgrade.
- The Python guard now holds one lock for every pin store access. Before,
  exporting pins while another thread observed a new peer could raise
  "dictionary changed size during iteration".
- The Rust and Python guards apply clock readings in the order they reach
  the store, so a delayed thread cannot record a pin with an older time.
- The Go gater observes a QUIC, QUIC v1 or WebTransport connection that
  does not expose its quic-go connection as unobservable. Before, it was
  skipped, and a global floor or static pin did not apply to it. The stock
  Go constructors reject a protocol id that does not match the transport.
- The Go gater judges every connection that no wrapped security transport has
  judged. Before, it judged only QUIC and WebTransport. WebRTC, and TLS that
  the host does not wrap, are unobservable, so global floors, static pins and
  `OnUnknownSuite` apply. Noise that the host does not wrap counts as X25519,
  by the name of the protocol. A session of any other protocol that the host
  does not wrap, such as plaintext, counts as level 0 against every pin of the
  peer that it claims, and it changes no pin. Its log line says to wrap every
  protocol. go-libp2p does not show the protocol of a connection that the host
  has dialed through a relay. When the guard wraps TLS, such a session without
  a guard counts as level 0 too. Otherwise it is unobservable, so a host whose
  guard wraps no TLS does not hold a dial through a relay against the learned
  pin. A relayed connection through a QUIC relay is observed once, with its own
  key exchange. Before, the gater judged it a second time by the address of
  the relay, and a global floor refused it.
- The Python guard now judges every connection of a host. WebTransport
  reports its TLS group like QUIC. WebRTC and any other transport that
  bypasses the upgrader is unobservable, so global floors, static pins and
  `on_unknown_suite` apply. Before, these connections were not judged at
  all. A transport of your own can report such a session with
  `after_unobservable_handshake`.
- **Breaking:** `after_handshake` of the Python guard needs the names of all
  arguments after the protocol id. Several of them are booleans, and nothing
  reported a call that had two of them in the wrong order.
- With Python 3.15 and OpenSSL 3.2 or newer, the Python guard reads the
  negotiated group of `/tls/1.0.0`. A hybrid TLS session then teaches the
  learned floor, and a classical one is refused below it. Older versions
  cannot report the group, and these sessions stay unobservable.
- The JavaScript guard can keep its pins in a file. `openGuard` from
  `picr-libp2p-js/persist` loads them and saves every change, and
  `createPinFile` makes the file once. Before, a restart ended the learned
  protection unless the host saved the pins itself.
  [Pin files](docs/design/pin-files.md) has the rules.
- JavaScript has `guardedGater`, a connection gater that judges every
  connection that no wrapped encrypter has judged. js-libp2p runs no encrypter
  for WebRTC, WebTransport and QUIC, so before, no floor and no static pin
  applied to them. These sessions are unobservable. The gater knows them by
  their names in the address. Every other connection that reaches it unjudged
  comes from an encrypter that the host does not wrap, which can be plaintext.
  It counts as level 0 against every pin of the peer that it claims, and it
  changes no pin. js-libp2p does not say which encrypter ran, so TLS that the
  host does not wrap counts as level 0 too, even when it was hybrid. WebRTC
  through a relay needs wrapped encrypters for a peer with a pin, because its
  signalling connection runs over the relay. A host has to install the gater.
- In Go and JavaScript, queued audit events are independent copies, and
  wrapping a transport twice with one guard counts a handshake once. A
  repeated Python `install` with the same guard also counts it once, and
  so does wrapping a `GuardedUpgrader` again. Python rejects a second
  wrapper with a different guard or protocol set.
- The Python `libp2p` extra now names py-libp2p and aioquic with the
  versions the tests have run against. Before, it accepted any version.
- The Rust guard accepts every libp2p 0.57 release from 0.57.1 on, and the
  JavaScript guard accepts newer releases of its five `@libp2p` packages
  with the same major version. Before, both asked for one exact version.
  An application could then not take a newer libp2p release with a
  security fix before a new PICR release, and npm gave the guard its own
  copy of each package when the application had another version. The lock
  files keep the tests on the versions they had.
- Refusing a connection in the Python and JavaScript guards keeps the
  original refusal when closing fails. Python limits the close to one
  second and completes it when the task is cancelled.
- The Python guard rejects flags that are not booleans and peer ids that
  are not strings. With `require_group_capture`, a QUIC handshake that ran
  before the capture was installed is refused and counted as refused.
  The host clock no longer runs while the QUIC hook holds its lock.
- Shrinking the Rust audit queue drops and counts the oldest events.
- The Python and JavaScript guards store pins under the base58 form of a
  peer ID. They convert a CID and reject other text. Before, a static pin
  written as a CID never applied. The shared vector is
  `tests/vectors/peer_ids.json`. The JavaScript guard now needs
  `@libp2p/peer-id` at run time.
- The Python and JavaScript guards count the sessions whose new peer got no
  pin because the store was full (`store_full`, `storeFull`).
- The Python guard can keep its learned pins in a file. `create_pin_file`
  makes it once, `Guard.open` loads it at every start and saves
  every change by itself, and `flush`, `close` and `pin_file_status` do what
  they say. The rules are in `docs/design/pin-files.md`.
- The Python and JavaScript guards log a warning for each refused session
  and negotiation check, with the peer, the protocol, the reason and what to
  do, at most once per peer in 10 minutes and for at most 100 peers in that
  time. A peer below its static pin always gets its line.
  `GuardOptions.logger` of the JavaScript guard takes another target than
  the console.
- The Python guard ships its type annotations (`py.typed`), as `picr` does.
  Type checkers treated everything from `picr_libp2p` as untyped.
- Every public name of the Python packages and the Rust crates has a
  description. For an error, a finding or an event it says when it occurs. In
  Rust, Clippy fails in CI when one is missing.

### Experimental BP-T Noise

- **Breaking:** the offer moved from protobuf field 100 to 1561. libp2p
  assigns the numbers through 1024 itself; 1561 is 1025 +
  SHA-256("picr_offer")[:8], big-endian, mod 1023. Wire tags stay two bytes,
  so no length bound changes. A v0.2.0-alpha peer and a newer one do not see
  each other's offers: the Go guard records `BindingAbsent`, and the pin store
  decides about the session as if nobody had sent an offer.
- Added `tests/vectors/bp_t_noise.json`, a shared machine-readable oracle
  for the experimental Noise offer carrier. It covers the section 7 T1/T2
  transcripts, valid single- and multi-suite carriers, maximum and
  protobuf-length boundary sizes, ignored sibling fields, absent carriers,
  malformed/truncated/duplicate/oversized/bad-wire-type inputs, invalid
  offers, and role-aware verification outcomes.
- `impl/picr-libp2p-go` now runs every shared BP-T Noise vector against
  the existing codec and verifier, including byte-for-byte canonical
  carrier encodings.
- `impl/picr-libp2p-rs` adds the experimental `bp_t_noise` module:
  byte-compatible carrier encode/decode without new dependencies, plus a
  role-aware verifier returning picr-core's `VerifiedBinding`. This is
  codec support only; stock rust-libp2p still lacks the unknown-field and timing hooks
  needed for end-to-end Noise BP-T carriage.
- The Go binding records a `TransportAuditBindingAbsent` event when the
  peer sent no offer, available through `Guard.TransportEvents`,
  `Guard.DrainTransportEvents` and `Guard.DroppedTransportEvents`. The
  session is still accepted or refused as before. It also rejects a local
  offer that contains a suite its registry does not know.

### Experimental negotiation check

- **Changed wire, before its first release.** After a verified check the
  muxer negotiation continues the same multistream-select negotiation, as
  it already did when the peer does not run the check. Neither peer sends
  a second header (spec sections 3 and 6.3, transcript T1). The bytes that
  a dialer sends after the exchange then no longer depend on the answer.
  No release had the check, so the id stays `/picr/negotiation/0.1.0`. A
  build from before this change expects a second header after a verified
  check. When both run the check, it cannot connect to a newer build that
  listens in Go, Rust or Python; a JavaScript listener accepts both.
  The verified cases of `tests/vectors/bp_c_libp2p.json` have `replay`
  now, and `tools/test_negotiation_check.py` models the continued
  negotiation. A Python dialer now loses no time with the check, also
  towards Rust and JavaScript listeners, where it lost one round trip
  (`tools/interop` cost table, measured again).
- Added `spec/bp-c-libp2p.md`, a check of the choice between TLS and Noise.
  An attacker can remove TLS from the plaintext multistream-select
  negotiation, and the pin store notices that only after an earlier hybrid
  session. Two peers that both run the check send each other their lists of
  security protocols inside the secured channel. If the lists select another
  protocol than the one that ran, both close the connection, also on first
  contact.
- All four libp2p guards have the check and leave it off by default: Go
  `Security`, Rust `security_config` and `CheckedSecurity`, JavaScript
  `checkedEncrypters`, and Python `install(..., negotiation_check=True)`.
  Peers that do not run it still connect, and an option refuses them. The
  guard statistics count verified, absent and refused checks.
- `tests/vectors/bp_c_libp2p.json` holds shared cases for all four guards.
  `tools/test_negotiation_check.py` runs them against a separate model of the
  specification.
- `tools/interop/run.sh` runs the check between every two implementations,
  with and without an attacker. py-libp2p takes part in CI. `tools/mitm` has
  the new case `first-contact-checked` and 70 cases in total.
- `tools/interop/round_trips.py` measures the cost. A new connection is ready
  up to two round trips later, depending on the two implementations.
- Every accepted connection in `tools/interop` now has to bring a libp2p ping
  back. A Rust dialer has its connection before the listener has answered the
  muxer proposal, so `connected` alone did not show that both peers can use it.

### Tests and documentation

- `tools/try_libp2p_version.py` runs the tests of one guard with other
  versions of its libp2p packages, in a copy of the checkout. The tests
  include the generated cases of the negotiation check, which the CI job
  of each guard skips because another job runs them.
  `docs/add-picr-to-a-node.md` has a table of the versions that passed:
  every go-libp2p release from v0.51.0 to v0.55.0, libp2p 0.57.0 and 0.57.1
  for Rust, five sets of js-libp2p from 3.3.12 to 3.6.1, and py-libp2p
  0.8.3 with aioquic 1.9.1 to 1.10.0. `tools/check_docs.sh` now
  compares the version table of the JavaScript guard with
  `package-lock.json`, not with `package.json`.
- `spec/requirements.md` lists every MUST, MUST NOT, SHOULD and SHOULD NOT
  of draft-v0.2, the Noise profile and the negotiation check, with the
  tests in each language that fail when the requirement is broken.
  `tools/test_requirements.py` checks that every keyword is in the table
  and that every test it names exists. New tests cover three requirements
  that had none: the Go guard refuses an own offer with a suite that its
  registry does not know, the Python guard logs the audit events before it
  refuses, and the JavaScript replay of recorded sessions rejects an
  unobservable session with a suite or a binding.
- draft-v0.2 and the negotiation check say MUST NOT where an offer or a
  protocol list with a repeated entry was already rejected. draft-v0.2 now
  says that a bound session comes from the proof of `verify_binding`, and
  that the store counts a session as unbound when its registry does not
  know the suite of the proof.
- `tools/formal/picr_negotiation.spthy` is a Tamarin model of the choice
  between TLS and Noise under an active attacker, the negotiation check
  with the muxer negotiation that continues after it, and the learned pin.
  It proves that a host that has accepted TLS from a peer accepts no Noise
  from that peer, bound or not. With the old exemption of bound sessions,
  Tamarin finds the attack. CI does not run it.
- Seeded checks compare offers, snapshots and every pin-store transition
  across the four cores and against an independent model. New
  coverage-guided fuzz targets cover the decoders. The shared snapshot
  file now has 6 valid and 29 invalid cases.
- `tools/interop/run.sh` starts every guard with the pin file of every other
  guard. The guard has to refuse a weaker session with the peer that the other
  one has pinned, learn another peer and keep the first pin. The helper
  programs use the public functions for the file, so their text format
  `picr-pins-v1` is gone.
- A test of the Python or JavaScript libp2p guard that hangs ends the run
  after 60 seconds, and so does a run that does not exit.
- CI now type-checks `picr-js`, lints and type-checks both Python
  packages with pinned `ruff` and `mypy`, runs every fuzz target for 30
  seconds on each pull request plus a longer weekly run, and repeats the
  unit tests on macOS and Windows. The Python guard job runs on Python 3.15
  with an OpenSSL new enough to name the negotiated TLS group.
- The tests of all eight packages have passed as Windows programs under Wine
  11, not yet on a real Windows. `docs/design/pin-files.md` says what is
  different for a pin file there: the file has the rights of its folder, a
  save fails while another program has the file open, and a folder cannot be
  synced.
- `tools/check_release_version.sh` compares a release version with every
  package manifest, lock file, README, the Go module requirement and the
  changelog. `release.yml` runs it on the pushed tag before it builds, and
  CI runs it for the current version.
- The scripts that check the numbers in the research notes 017 to 020 work
  with typed sessions, and CI runs them.
- `docs/add-picr-to-a-node.md` shows how to wrap an existing libp2p node
  in each language. CI runs exactly those programs in each guard job, and
  the documentation check verifies the page against them word for word.
- A release can be installed straight from GitHub, without a checkout: with
  `go get`, as a Cargo git dependency, with `pip`, and with `npm` from two
  files of the release.
- The README starts with a picture of the attack and shows for each language
  what changes in an existing node. The documentation check compares these
  changes with the example programs.
- `docs/explainer.md` starts from the same attack and has the negotiation check
  as one of three parts. `docs/ADOPTION.md` has the order of a rollout and how
  to go back. How a host without a guard keeps its pins is now in
  `docs/integration-guide.md`.
- `docs/ADOPTION.md` and the guards say how to take a static pin back: set it to
  level 0. The pin file does not have static pins, so a program sets them at every
  start.
- Every guard has a benchmark for its pin file: how long a save and an open take, and
  how much memory a pin needs. `docs/design/pin-files.md` has the commands.
- `docs/testing.md` starts with what is tested and what the tests cannot show.
  The audit of 14 December 2026 is now research note 021.
- `tools/check_docs.sh` also checks links whose text goes over several lines.
  With `--examples` it runs every complete program in the guides and READMEs,
  and CI does that now.
- The READMEs of the cores and guards are shorter, and in each group they have
  the same parts. How a guard works inside, what its tests cover and which
  versions they use is in its new `INTERNALS.md`. The notes in
  `impl/picr-core/MIGRATION.md` are gone, because no release had the API that
  they described as old. The pages of `tools/mitm` and `tools/interop` are shorter
  too: how to run the checks, what has to happen in each case, and what that shows.
- The classes, functions and options of the two JavaScript packages have comments,
  so an editor shows what they do. `GuardStats` in Go and JavaScript says for each
  counter what it counts.
- The Python example sets a security list with TLS first. The default list of
  py-libp2p starts with Noise, so two hosts with that list never use TLS over
  TCP, and the guard had nothing to learn there.
- `tools/release/npm_pack.sh` builds npm tarballs with JavaScript and type
  declarations and tests them in an empty project. Nothing is published.
- CI runs the Python guard against real py-libp2p and aioquic, and runs
  the tests of the repository tools.
- Each port has a runnable integration example. The documentation now
  separates measured from unobservable evidence and states the limits of
  learned pins and of the experimental Noise offer.
- Research notes 017 to 020 cover suite retirement, version rollback, pin
  policy and Noise integration. They change no runtime behavior.
- The specification decides four of its five open questions (§11) and says
  what the check of a host's own offer reports. It warns ports without
  unsigned 64-bit integers about large times. The profile of the negotiation
  check now covers broken frames, proposals of another version and the time
  limit. `docs/ADOPTION.md` says how to withdraw a suite.

## 0.2.0-alpha

Source-only alpha: no crates.io, PyPI or npm uploads. It is the first
curated release line for the PICR v0.2 design and remains
research/prototype software.

Version naming: `0.2.0-alpha` is the single project alpha label. Rust
and npm package metadata use that exact semver spelling. Go module
versions require a leading `v`, so their form is `v0.2.0-alpha`. Python
artifacts use PEP 440's canonical spelling `0.2.0a0`; this is the same
alpha, not a different or zero-versioned release. `PICR_VERSION` remains
2. `STANDARD_REGISTRY_VERSION` and `standard_registry.json` are version
2 after the assigned-group additions below, while the guard-mapping
vector schema remains version 1; those are wire/test-data versions, not
package release versions.

### Breaking changes

- BREAKING for Go callers who build `PinPolicy` literals: the zero
  `Action` is now `ActionUnset`, not `ActionLog`, and `NewPinStore` and
  the libp2p `NewGuard` return `ErrInvalidAction` when any action is
  unset. A literal that left `OnWeakened`, `OnBindingLost` or
  `OnUnknownSuite` empty used to mean log-only; set each action, or start
  from `DefaultPinPolicy()`, `EnforcePolicy()` or `ReportOnlyPolicy()`.

### Security posture

- The default `PinPolicy` in each core sets `on_weakened` to `Refuse`
  (Rust `PinPolicy::default()`, Go `DefaultPinPolicy()`, Python
  `PinPolicy()`, TypeScript `defaultPinPolicy()`): once an authenticated
  peer has a live learned pin, later measurable evidence below that pin is
  refused by default rather than only reported.
- `Log` remains an explicit measurement/migration opt-out for learned-pin
  weakening. Binding-loss findings are log-only by default. A reported
  suite the registry does not know counts as level 0 and is refused as
  weakened against a live pin. An unreported group from an unobservable
  transport class is not refused as weakened and never creates or raises a
  pin. All four cores implement this. Static pins
  and nonzero global floors always refuse, and post-expiry findings remain
  best-effort audit rather than enforcement.
- The security documentation now states the boundary explicitly: PICR is
  detect-on-change/TOFU for the deployed guards. First contact with a
  peer that honestly lacks hybrid support is indistinguishable from a
  first-contact strip and is not claimed as detected.
- The exact decision, rationale, implementation behavior, and opt-out
  settings are in `docs/design/learned-pin-default-enforcement.md`.
- Rust QUIC sessions are observed as unobservable by default (spec
  section 7.2 rule 8), so global floors, static pins, and
  `on_unknown_suite` apply to them. Previously
  `with_observe_unguarded_transports` defaulted to off, which left a
  configured floor or static pin silently unenforced on QUIC. This is a
  default change. `with_observe_unguarded_transports(false)` is the
  explicit opt-out; it disables rule 8 enforcement on QUIC. Learned-pin
  behavior is unchanged: unobservable sessions still never read or write
  a learned pin.

### Core implementations

- Rust `picr-core` implements the offer record, recompute-and-compare
  negotiation check, suite registry, learned-pin store, persistence,
  expiry, static pins, dialer queries, and exact audit events.
- The standard suite registry is version 2 and includes four additional
  assigned TLS groups: 0x11e9 SecP256r1MLKEM512 (level 1), 0x11ea
  MLKEM512X25519 (level 1), 0x11ee curveSM2MLKEM768 (level 3), and
  0x11ef MLKEM1024X448 (level 5). Their level records only the ML-KEM
  parameter set. A pinned peer moving to one of these suites is now
  classified at its real level instead of level 0; pins are still never
  lowered by default (`on_weakened` stays `Refuse`).
- Python, Go, and TypeScript ports implement the same portable core
  semantics and replay the shared vectors and randomized Rust traces.
- Spec draft v0.2 and the shared pin vectors now distinguish
  unobservable sessions from measured unknown suites. An unobservable
  transport session emits `SuiteUnknown` plus `TransportUnobserved`;
  unknown-suite policy, global floors, and static pins still apply, but
  learned-pin state is neither read nor written, so absence of
  measurement cannot fabricate or erase a downgrade finding.
- Rust additionally uses typed session evidence: `VerifiedBinding`,
  `AuthenticatedPeer`, `Session::bound`, `Session::unbound`, and
  `Session::unobservable` make accidental host evidence misuse
  unrepresentable. This is Rust implementation/API hardening ahead of
  normative spec language. Python, Go, and TypeScript still expose the
  legacy portable session shape, now with an explicit unobservable
  marker and shared-vector coverage.
- Pin records carry `last_suite` and emit `SuiteChanged` for suite-trail
  changes. Restore, expiry, reset, capacity, and export/import behavior
  are pinned down, including the trusted-storage boundary: forged stored
  suite trails can mint or suppress audit, never a verdict.
- Named pin policies in every core: `enforce` (equal to the default) and
  `report_only` (the default with `on_weakened` set to `Log`). Rust
  `PinPolicy::enforce()`/`report_only()`, Go `EnforcePolicy()`/
  `ReportOnlyPolicy()`, Python `PinPolicy.enforce()`/`report_only()`,
  TypeScript `enforce()`/`reportOnly()`.
- picr-js: a capacity purge that expires a very large number of records
  no longer throws `RangeError` (events were spread into `push()`); the
  JSON replay canonicalizer had the same pattern and is fixed too.

### libp2p guard prototypes

- Prototype guards exist for rust-libp2p, go-libp2p, js-libp2p, and
  py-libp2p. Covered TLS/Noise-style upgrade paths enforce the pin-store
  verdict before muxer or application use where the stack exposes the
  documented hook.
- The shared `tests/vectors/guard_mapping.json` oracle now checks
  security-protocol rows, QUIC-family transport capability rows, TLS
  group rows and aliases, and explicit unknown examples in both
  directions where a production mapping exists.
- Only the spec-draft `/noise-mlkem768-hfs/0.1.0` id receives hybrid
  suite credit. The unsettled 0.2.0/0.3.0 implementation draft ids,
  unknown protocols, and unknown TLS groups receive no PQ credit rather
  than optimistic hybrid credit.
- The Go, JavaScript, and Python guards distinguish a reported weak or
  unknown TLS group from a runtime that cannot report the group at all.
  Reported classical, finite-field, zero-valued, or otherwise unmappable
  groups remain measured level-0/unknown evidence and can refuse against
  a live pin. Runtime-unobservable TLS/QUIC sessions instead follow the
  core unobservable rule: they do not weaken, refresh, create, or expire
  learned pins. Go also has a real QUIC-learned-pin followed by TCP
  fallback test covering default refusal, hybrid-TLS acceptance, and the
  explicit log-only opt-out.
- The py-libp2p guard always wraps `Swarm.add_conn`, so a QUIC transport
  registered after `install()` is observed like one registered before it.
  The aioquic group capture is installed at `install()` whenever aioquic
  is importable. Only when aioquic is not importable at that point is the
  capture attempted on the first QUIC connection, and that connection's
  handshake, which already ran without capture, is judged unobservable.
- Opt-in `install(..., require_group_capture=True)` on py-libp2p closes any
  QUIC connection whose handshake ran without the group capture, whatever
  the pin state, and treats a connection that ran with the capture but
  recorded no group as a reported unknown suite (level 0). The default
  (`False`) accepts both as unobservable.
- TLS group coverage includes the TLS 1.3 brainpool groups, remaining
  draft hybrid ids, exact rustls-style capitalization aliases, and
  negative near-miss spellings. These rows improve audit precision;
  suites outside the standard registry still receive no PQ credit.
- Transport rows are honest capability inventory. Rust QUIC is
  unobservable evidence by default (opt-out available), JavaScript browser QUIC-family transports are
  marked unguarded where they bypass the hook, and WebTransport coverage
  is represented explicitly rather than silently omitted.
- The Go/Rust interop harness establishes real cross-implementation TLS
  sessions, records X25519MLKEM768 evidence, and refuses a later
  Noise-only downgrade in both directions.
- picr-libp2p-js TLS group reading: a numeric `getNegotiatedGroup` value in
  0..0xffff is the codepoint, other numbers are unknown (`null`, level 0),
  and a throwing property read on the `getEphemeralKeyInfo` result is a
  reported-but-unreadable group (`null`, level 0), not unobservable.
- py-libp2p QUIC: a connection whose TLS group is not recorded while
  capture is installed stays unobservable by default (accepted, pin
  unchanged) and is now logged as a warning. With
  `install(..., require_group_capture=True)` it is a reported unknown
  suite (level 0), refused under a live pin by the default policy.
- py-libp2p: a repeated `install()` on the same network with the same
  guard keeps the strictest settings (`require_group_capture` is the OR
  of all calls); a repeat with a different guard raises `ValueError`
  before changing anything. A connection whose type looks like QUIC but
  lacks the expected shape is warned about once per type, and refused
  under `require_group_capture=True`.
- libp2p guard audit queues hold at most 1024 events by default. When
  full, the oldest event is dropped and a dropped-events counter
  increases (Rust `dropped_events()`, Go `DroppedEvents()`, JS
  `droppedEvents()`; Go `WithAuditCapacity` and the JS `auditCapacity`
  option set the size). The Rust queue was unbounded before; the Go and
  JS queues used to drop the newest event instead. Verdicts never depend
  on the queue.
- picr-libp2p-go: `Guard.Stats()` returns accept, refuse and per-finding
  counters (`GuardStats`).
- picr-libp2p-go: bump indirect `pion/dtls/v3` 3.1.2 -> 3.1.14 and
  `pion/stun/v3` 3.1.1 -> 3.1.5 (pulled in by go-libp2p's WebRTC
  transport) to clear eight govulncheck findings reachable from
  `cmd/picr-interop`.
- EXPERIMENTAL BP-T Noise profile in `impl/picr-libp2p-go`
  (`BindNoiseConstructor`; `spec/bp-t-noise.md`). Go only, not normative,
  not part of draft-v0.2. The offer rides as protobuf field 100 written as
  an unknown field (no fork, no proto change). Each side verifies the
  peer's offer inside the handshake. `NoiseConstructor` is unchanged.
- Known limit: a peer whose protobuf decoder discards unknown fields reads
  the offer as absent. Spec Q1 (carrier) and Q3 (duplicate `picr_offer`
  aborts) are resolved in `spec/bp-t-noise.md`.

### Active MITM demonstration

- `tools/mitm/reproduce.sh` is the one-command reproduction entry point
  for the loopback active-downgrade matrix.
- The matrix terminates outer multistream-select independently on both
  sides, rejects TLS with `na`, and forces end-to-end Noise fallback
  after a hybrid TLS pin. It demonstrates the contrast in both Rust/Go
  directions:
  - guard enforcement off (`on_weakened=log`): the downgrade is accepted
    and the typed weakening finding is logged;
  - guard enforcement on (`on_weakened=refuse`, the default): the same
    downgrade is refused before muxer/application use.
- Machine-readable guard-contrast assertions check the OFF/ON verdict,
  action, and connection/refusal outcomes. TLS ClientHello tampering is
  included as a negative transcript-integrity proof, while first-contact
  and classical-only controls document the TOFU/false-positive boundary.
- MITM TLS ClientHello and multistream decoders fail closed with typed
  errors. Negative vectors cover malformed, truncated, oversized,
  duplicate, non-minimal, ordering-violating, and hybrid key-boundary
  inputs, while preserving the valid empty `client_shares`
  HelloRetryRequest signal.

### Verification and testing

- Shared language-neutral vectors cover offer encodings and decode
  rejection, negotiation, pin-store behavior, adversarial persistence,
  audit metadata, registry contents, and guard mappings.
- Pin vectors pin strict-refusal non-mutation, multiple ordered findings,
  replayed evidence, binding-order-dependent outcomes, equal-time suite
  ownership, truncated evidence, restore trust boundaries, stale
  occupants, capacity, expiry/reset suite-trail erasure, backwards-time
  edges, export/import round trips, and unobservable-session behavior
  under default, floor, static-pin, unauthenticated, expiry, and
  unknown-suite-refusal policies.
- `tools/difftest.sh 20 200` generates Rust reference pin-store,
  negotiation, and decode cases and replays them through Python, Go, and
  TypeScript, including hostile export/restore migrations, clock edges,
  integer-boundary cases, and exact constructor errors.
- Rust has a generative pin-store harness and a bounded exhaustive model
  check. Their durable invariants, plus the guard-hardening and
  mutation-testing lessons, are summarized in `docs/testing.md`.
- Go offer decoding has a fuzz target; JavaScript decode tests include
  randomized inputs; documentation links and anchors are checked by
  `tools/check_docs.sh`.
- Tooling: deterministic source-release script and tag-triggered draft
  release workflow, CodeQL, Scorecard, a CI supply-chain job (cargo-deny,
  govulncheck), and Rust MSRV 1.88.

### Documentation

- `docs/threat-model.md` and `SECURITY.md` describe the
  implementation-current attacker model, claims, non-claims, scope, and
  reporting guidance.
- `docs/ADOPTION.md` gives an adoption and rollout path, including when
  strict binding-loss enforcement is unsafe because evidence ordering is
  not controlled.
- `docs/integration-guide.md` gives integration contracts, host
  obligations, common mistakes, per-stack hook evidence, and conformance
  guidance.
- `docs/design/typed-evidence.md` and `impl/picr-core/MIGRATION.md`
  describe the Rust typed-evidence API and migration path without making
  it a portable wire requirement.
- `docs/research/` is now a curated public reading guide rather than a
  raw development journal.
- Spec §7.6 now requires hosts to serialize all calls on one pin store,
  not only `observe` calls for the same peer, because `observe` can
  purge other peers' records. This matches all four ports and the
  integration guide.

### Known alpha limits

- No independent external security review, formal verification,
  production deployment, or upstream libp2p integration is claimed.
- Only the experimental Go BP-T Noise profile (`BindNoiseConstructor`)
  carries PICR offers in the handshake and reports a verified binding
  after `picr.Verify`. Every other stack and transport still carries no
  offer, so those guards exercise learned-floor evidence but cannot
  report a real verified PICR binding.
- Rust QUIC cannot expose positive suite evidence through quinn's public
  API; the default QUIC path records sessions as unobservable evidence
  only. Browser
  QUIC-family transports and other bypassing transports remain honestly
  marked as unguarded.
- Python QUIC observation depends on prototype aioquic internals, and
  Node 26 exposes usable TLS group information only in limited positions.
- Typed evidence is implemented only in Rust. Python, Go, and TypeScript
  still use the legacy portable session shape until a later semantic
  migration.
