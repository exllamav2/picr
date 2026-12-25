# Changelog

## Unreleased

## 0.3.0-alpha

This release fixes a gap in the pin store and two in the guards, and keeps the
pins over a restart. Two peers that both take part can now protect their first
contact too. The guards judge more transports and say why they refuse a session.
Many public names have changed, because the four languages now use the same words.

You can upgrade one node after the other. In all four languages, a node with this
version and one with v0.2.0-alpha connect to each other over TLS and over Noise.
Only a JavaScript node with v0.2.0-alpha and a Python node cannot do so over TLS,
because its js-libp2p does not read the certificates of py-libp2p.

### Security

- **A verified binding no longer exempts a session from the learned level.** You
  are affected only if you use v0.2.0-alpha with the Go `BindNoiseConstructor` or
  with a binding profile of your own. The cores did not compare a bound session
  with the pin, because both offers were authenticated. But an offer covers only
  the suites that it lists. With the Go profile on both sides, a host accepted
  classical Noise below a pin from hybrid TLS, and without the profile it refused
  the same session. A bound session below a pin is now `SuiteWeakened`, and one
  below an expired pin `PostExpiryBelowPrior`, like any other.
  Two honest peers whose offers list the same suites in different orders can now
  refuse each other below a pin. Offers should list the strongest suite first.
- **Python guard: a session that does not prove its peer no longer passes for a
  peer with a pin.** You are affected if you use the Python guard of
  v0.2.0-alpha. py-libp2p hands such a connection to the application as the peer
  that it claims: over `/plaintext/2.0.0`, which ends the default security list
  of `new_host`, and over TLS with AutoTLS. The guard gave it to the store as
  unauthenticated, and the store holds such a session against no pin. So somebody
  who knew only the public key of a peer was accepted as that peer, also with a
  static pin. Now such a session counts as level 0 for the pins of the peer that
  it claims: below a static pin it is refused, below a learned pin `on_weakened`
  decides. It still changes no pin. `install` warns
  about a security list with a protocol that does not prove the peer.
- **Go, JavaScript and Rust: a security protocol without a guard no longer lets a
  session past the pins.** You are affected if your host offers a security
  protocol that the guard does not wrap, such as Noise beside a wrapped TLS, or
  plaintext. v0.2.0-alpha judged such a session nowhere: the Go gater looked only
  at QUIC and WebTransport, JavaScript had no gater, and Rust saw only what the
  program had wrapped. So an attacker who
  removed TLS from the negotiation got classical Noise accepted for a peer with a
  hybrid pin, and over plaintext anybody could pass for a peer with a pin, also
  with a static pin. Now the gater, `NewGater` in Go and the new `guardedGater` in
  JavaScript, holds such a session against every pin of the peer that it claims,
  as level 0. In Rust the new `Behaviour` does this. A session of plaintext, or of a
  protocol that they cannot name, changes no pin, and its log line says to wrap
  every protocol. Without them, nothing sees such a session. The new
  `Protect(guard)` in Go and
  `protect(guard, options)` in JavaScript do all of this in one line.
  `Security(guard)` in Go and `checkedEncrypters(guard)` in JavaScript wrap every
  protocol, and a host with another one does not start.
  - Go knows Noise by its name, so such a session counts as classical Noise. TLS
    that is not wrapped stays unobservable, because its group does not show. One
    path is left: a host whose guard wraps no TLS does not hold a dial through a
    relay against the learned pin, because go-libp2p does not show which
    protocol ran there. A host with `Protect` does not have this gap.
  - js-libp2p does not tell the gater which encrypter ran. So TLS that is not
    wrapped counts as level 0 too, even when it was hybrid. WebRTC through a relay
    needs wrapped encrypters for a peer with a pin, because its signalling
    connection runs over the relay.
  - In Rust, add `picr_libp2p::Behaviour` to the behaviour of your swarm, as the
    first field. The new `guard.tls_and_noise()` wraps both protocols for
    `with_tcp`, `with_websocket` and `with_relay_client`. libp2p does not tell a
    behaviour which protocol ran, so TLS that is not wrapped counts as level 0,
    even when it was hybrid. When two sessions with one peer are finished at the
    same moment, one wrapped and one not, both get in, and the guard judges the
    second one as soon as the first one runs. The behaviour needs Yamux: with
    mplex it would refuse every peer that has a pin. When the guard accepts a
    session that nobody wraps, it writes
    `picr: no guard wraps the security protocol of a connection`, once for each
    transport.

### Breaking changes

**New names.** There are no aliases for the old ones. In Python, every exception
ends with `Error`, and no finding or event does. Old code that reads
`session.unobservable` does not fail: in Python it gets a method, which is always
true, and in TypeScript `undefined`.

| Package | v0.2.0-alpha | Now |
|---|---|---|
| `picr-libp2p` (Rust) | `PicrHandle` | `Guard` |
| `picr-libp2p` (Rust) | `PicrHandle::observe_unknown_suite()` | `Guard::observe_unobservable()` |
| `picr-libp2p` (Rust) | `PicrSecurity` | `GuardedSecurity` |
| `picr-libp2p` (Rust) | `PicrSecurity::handle()` | `GuardedSecurity::guard()` |
| `picr-libp2p` (Rust) | `PicrError` | `GuardError` |
| `picr-libp2p` (Rust) | `QuicTransportError` | `GuardError<libp2p_quic::Error>` |
| `picr-libp2p` (Rust) | trait `SessionEvidence` | trait `StreamEvidence` |
| `picr-core` (Rust) | `Session::unobservable_evidence()` | `Session::is_unobservable()` |
| `picr-js` | the field `session.unobservable` | `session.isUnobservable` |
| `picr` (Python) | the field `session.unobservable` | `session.is_unobservable` |
| `picr-libp2p-js` | `PicrConnectionEncrypter` | `GuardedEncrypter` |
| `picr-libp2p-js` | `PicrRefusedError` | `RefusedError` |
| `picr-js` | `enforce()` | `enforcePolicy()` |
| `picr-js` | `reportOnly()` | `reportOnlyPolicy()` |
| `picr_libp2p` (Python) | `DowngradeGuard` | `Guard` |
| `picr_libp2p` (Python) | `DowngradeRefused` | `RefusedError` |
| `picr_libp2p` (Python) | `OfferVerificationFailed` | `OfferVerificationError` |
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

**All cores**

- **A session says what is known about it.** Go, TypeScript and Python now have
  what Rust had: a session is bound, unbound or unobservable. A bound one needs
  the `VerifiedBinding` that only a successful verification returns, so a host
  cannot claim by mistake that a check ran. `observe` is for authenticated peers,
  and `observe_unauthenticated` for the others. The latter checks no pin, so never
  treat such a connection as the peer that it claims. [The design
  note](docs/design/typed-evidence.md) lists the old and the new calls.
  An authenticated peer without a verified binding, before and now:

  | Core | v0.2.0-alpha | Now |
  |---|---|---|
  | Go | `store.Observe(peer, picr.Session{Time: now, IdentityAuthenticated: true, Suite: &suite}, registry)` | `store.Observe(peer, picr.SessionUnbound(now, &suite), registry)` |
  | TypeScript | `store.observe(peer, { time: now, identityAuthenticated: true, suite, bindingVerified: false }, registry)` | `store.observe(peer, Session.unbound(now, suite), registry)` |
  | Python | `store.observe(peer, Session(time=now, identity_authenticated=True, suite=suite, binding_verified=False), registry)` | `store.observe(peer, Session.unbound(now, suite), registry)` |

  For a peer that is not authenticated, give the same session to
  `ObserveUnauthenticated`, `observeUnauthenticated` or `observe_unauthenticated`.
  A bound session takes the proof that only a successful verification returns:
  `SessionBound(now, binding)` in Go, `Session.bound(now, binding)` in TypeScript
  and Python. Rust had these types already.
- **`restore` has no time argument any more**, and neither has `restore_pin` of the
  Python guard. A pin that is ahead of the clock is kept as it is. Before, a host
  that started before its clock was right lost it.
- `picr-js` no longer exports `PinStore.purge` and its input checks, such as
  `requireU8` and `U64_MAX`. A full store removes its expired pins by itself.
- In Python, `check_own_offer` raises `UnknownSuiteError` for a suite that the
  registry does not know, as in Go and TypeScript. It returned that suite before,
  so a host that did not look at the result checked nothing. The functions and
  methods take `initiator`, `responder`, `session`, `suite` and `registry` instead
  of `i`, `r`, `s` and `reg`. Only calls that name these arguments have to change.
- In Go and TypeScript, an error about a wrong policy names the field as the
  language writes it, `MaxAge` or `maxAge` instead of `max_age`. This also changes
  `InvalidActionError.Field` in Go.
- In Rust, the error types of both crates and `DialAdvice` are
  `#[non_exhaustive]`. A `match` on one of them needs a `_` arm.

**Guards**

- **A refusal has the same form everywhere:** a `RefusedError` with the peer, the
  protocol and the outcome, and the text
  `picr pin store refused session with <peer> negotiated as <protocol>: <reason> [<findings>]`.
  In Rust it was only a variant of a generic enum. `quic_transport` returns
  `GuardError<E>` too.
- In Rust, the connection of `quic_transport` is a `GuardedConnection` around the one
  of libp2p. It is a `StreamMuxer` like the inner one, so only code that names the
  type has to change.
- **A suite mapper in Go and Rust gives one of three answers:** the suite that
  ran, no suite this time, or a transport that can never tell. In Go it returns a
  `SuiteReport` instead of a suite and a boolean: `SuiteRan(suite)`,
  `SuiteMissing()` or `SuiteUnobservable()`. So do `DefaultSuiteMapper`,
  `DefaultQUICSuiteMapper`, `TLSGroupSuite` and `QUICGroupSuite`. In Rust,
  `suite_for` returns a `SuiteReport`, and a mapper can answer
  `ProtocolSuite::Unobservable`.
- In Rust, the stream of a wrapped security upgrade is a `GuardedStream` around
  the inner one. It knows which guard has judged the session, so a wrapper inside
  another one counts it once.
- In Python, `after_handshake` needs the names of all arguments after the protocol
  id. It takes the proof of a binding or `None` instead of a boolean, and
  `check_offers` returns that proof. A transport reports `picr_binding` instead of
  `picr_binding_verified`.
- **The offer of the experimental Noise profile moved from protobuf field 100 to
  1561**, because libp2p assigns the numbers through 1024 itself. A v0.2.0-alpha
  peer and a newer one do not see each other's offers. The session is then judged
  like one without an offer.

### New

- **Pin files.** All four guards can keep their pins over a restart: `OpenGuard`
  in Go, `Guard::open` in Rust, `openGuard` from `picr-libp2p-js/persist`, and
  `Guard.open` in Python. The guard saves every change by itself, and handshakes do
  not wait for that. A missing or damaged file is an error. Before each save the
  guard checks whether something else has changed the file, and then does not
  overwrite it. Every language can read the files of the others. Static pins are
  not in the file, so a program sets them at every start.
  `python -m picr.pin_file` creates, shows and checks a file, and resets a peer
  while the node is stopped. Run as root, `create` warns that the guard of a node
  of another user cannot open the file.
  [Pin files](docs/design/pin-files.md) has the rules, and what is different on
  Windows.
- **Pins on disk without a guard.** Each core can create, load and save such a
  file, for a whole store or for plain records. A save writes a new file, syncs it
  and renames it. It can refuse to replace a file that another program has changed.
  On macOS the sync also empties the cache of the drive. On Windows a save tries
  again for about a second while another program, such as a virus scanner, has
  one of its files open. It stops when the pin file has changed by then: with a
  stamp it reports the change, without one the error of the rename. Without a
  stamp, save the newest records again after such an error.
- **Go guard: one option for the whole host.** `picrlibp2p.Protect(guard)`, as the
  last option of `libp2p.New`, wraps every security protocol of the host and
  installs the gater. If it cannot do that, the host does not start: when a later
  option adds a protocol, when a constructor has a type that it does not know, or
  when the host allows plaintext. Installing each part by hand still works, but
  nothing tells you when you forget one. The guard now needs `go.uber.org/fx`
  directly, in the version that go-libp2p already uses.
- **JavaScript guard: one function for the whole node.** `protect(guard, options)`
  returns the options of `createLibp2p` with every connection encrypter wrapped and
  with the gater, also around your own. Without `connectionEncrypters` the node gets
  TLS and then Noise. The node does not start when it has plaintext, when a part of
  it belongs to another guard, or when the encrypters or the gater, but not both,
  were replaced after `protect`. Its README says what an empty list of encrypters
  changes. Installing each part by hand still works.
- **Negotiation check (experimental, off by default).** An attacker can remove TLS
  from the plaintext choice between TLS and Noise. The pin store notices that only
  when it knows the peer. Two peers that both run the check send each other their
  lists of security protocols inside the secured channel. If the lists call for
  another protocol than the one that ran, both close the connection, also on first
  contact. Peers without the check still connect, unless an option refuses them. A
  new connection is ready up to two round trips later. It is `Security` in Go,
  `security_config` in Rust, `checkedEncrypters` in JavaScript and
  `install(…, negotiation_check=True)` in Python. [The
  profile](spec/bp-c-libp2p.md) has the details.
- **Refusals in the log.** A guard writes a warning for a refused session, with the
  peer, the protocol, the reason and what helps. A peer gets at most one line in 10
  minutes, and at most 100 peers get one in that time. A peer below its static pin
  always gets its line. With a policy that only logs, an accepted session below the
  pin gets a line too. The logger can be changed in Go and JavaScript.
- **A full pin store is in the log.** When a new peer gets no pin because the store
  is full, a guard writes `picr: pin store is full`, with the number of pins and
  the advice to raise the capacity of the pin policy, at most once in an hour.
- **So is a key exchange that the guard cannot see.** When a guard accepts a session
  whose transport cannot report its key exchange, it writes
  `picr: cannot see the key exchange`, once for each protocol. Such a session makes
  no learned pin and is held against none. That is so for WebRTC, for QUIC in Rust
  and JavaScript, for WebTransport in JavaScript, for TLS connections that Node
  accepts, and for TLS over TCP with a Python older than 3.15.
- **Counters.** Rust, JavaScript and Python have the statistics that Go had. They
  count sessions, findings, results of the negotiation check, and new peers that
  got no pin because the store was full.
- **More connections are judged.** Before, no floor and no static pin applied to
  these:
  - Go: `NewGater` judges every connection that no wrapped transport has judged,
    such as WebRTC.
  - JavaScript: `guardedGater` judges QUIC, WebTransport and WebRTC, and every
    connection of an encrypter that is not wrapped.
  - Python: the guard judges every connection of the host. A transport of your own
    can report its sessions with `after_unobservable_handshake`.
  - Rust: the new `Behaviour` judges every connection that no wrapper has judged,
    also QUIC from `with_quic()`. `self_securing_transport` wraps a transport that
    authenticates its peer but cannot report the suite, such as WebRTC.
- **The TLS group in Python.** With Python 3.15 and OpenSSL 3.2 or newer, the guard
  learns which group a TLS session ran, so a hybrid one makes a pin. An older
  Python cannot report it. py-libp2p's default security list puts Noise first, so
  two hosts with that list never use TLS over TCP. The example puts TLS first.
- **Newer libp2p releases.** The Rust guard accepts libp2p 0.57.1 and every later
  0.57 release, and the JavaScript guard later releases of its `@libp2p` packages
  with the same major version. Before, both asked for one exact version. The Go
  guard needs go-libp2p v0.55.0 or newer, because older versions have [published
  security holes](https://github.com/libp2p/go-libp2p/security/advisories). [The
  guide](docs/add-picr-to-a-node.md#tested-libp2p-versions) lists the versions that
  the tests ran with in each language.
- **Withdrawing a suite.** `without` (`Without` in Go) gives a registry that no
  longer knows a suite. [The adoption guide](docs/ADOPTION.md#withdrawing-a-suite)
  has the steps.
- **Finding a refusal** in the errors that libp2p wraps around it: in Rust
  `RefusedError::find` and `NegotiationError::find`, in Python the class method
  `find` of `RefusedError`, `NegotiationError` and `OfferVerificationError`, and in
  Go `errors.As`. js-libp2p keeps only the text of the error, so the words
  `picr pin store refused session` will not change.
- **The Noise profile:** Rust has its codec as the module `bp_t_noise`. The Go
  guard reports a peer without an offer as `TransportAuditBindingAbsent`, and it
  rejects a local offer with a suite that its registry does not know.
- **Installing from GitHub** without a checkout: `go get`, a Cargo git dependency,
  `pip`, and `npm` with two files of the release.
- The Python guard ships its type annotations. Every public item of the Rust and
  Python packages has a description.

### Fixed

- **Python guard:** it holds one lock for every access to the pin store. Exporting
  the pins could fail while another thread observed a new peer.
- **Rust and Python guards:** a delayed thread can no longer record a pin with an
  older time.
- **Go gater:** it no longer judges a relayed connection a second time by the
  address of the relay. A global floor refused such a connection. A QUIC connection
  that does not show its inner connection is unobservable now. Before, it was
  skipped. The constructors reject a protocol id that does not fit the transport.
- **Python and JavaScript guards:** a peer ID in CID form is converted, and other
  text is an error. Before, a static pin for a CID never applied. The JavaScript
  guard needs `@libp2p/peer-id` for this.
- **Python and JavaScript guards:** a refusal stays the reported error when closing
  the connection fails too. Python waits at most one second for that.
- **Wrapping twice** with one guard counts a handshake once, in all four guards.
  Python rejects a second wrapper with another guard.
- **Audit events** in Go and JavaScript are independent copies. A smaller queue in
  Rust drops and counts the oldest events.
- **Python guard:** it rejects flags that are not booleans and peer IDs that are not
  strings. With `require_group_capture`, it also refuses a QUIC handshake that ran
  before the capture was there.
- **TypeScript and Python cores:** they copy policies, pins and offers when they
  check them, so later changes by the caller have no effect.
- **Copies of a pin store** in Go and Python share their expiry bound, so a full
  store no longer skips the removal of expired pins.
- The `libp2p` extra of the Python guard names the versions of py-libp2p and aioquic
  that the tests run with. Before, it accepted any version.
- **Rust guard:** a checkout builds with Rust 1.88, the oldest version that the
  package allows. A package in the lock file, which only the tests and the example
  use, needed 1.89.
- **Python core:** a save into a folder that takes no new files ends on Windows
  too. With Python 3.11 and 3.12, and with 3.13 before 3.13.13 and 3.14 before
  3.14.4, it tried one name after the other for its temporary file there, about two
  billion of them, and did not return. Now it fails like any other save.

### Tests, tools and documentation

- `docs/add-picr-to-a-node.md` adds PICR to an existing node in each language. CI
  runs its programs, and every complete program in the guides and READMEs.
- `docs/benchmarks.md` has new measurements: whole connections with and without a
  guard, one session in the pin store of each language, and saving and opening a pin
  file.
- `docs/ADOPTION.md` says what four real programs needed for a guard: Kubo, Helia,
  and the file-sharing and chat examples of rust-libp2p and py-libp2p.
- The README, the explainer, the adoption guide, the threat model, the testing page
  and the pages of all packages are new or rewritten. The inner workings of a guard
  are in its `INTERNALS.md`.
- `spec/requirements.md` lists every MUST and SHOULD of the specification with the
  tests that prove it in each language. CI checks that the list is complete.
- `tools/interop` connects all four guards in both directions, with and without an
  attacker, sends data over every accepted connection, and starts every guard with
  the pin file of every other one. `tools/mitm` has 70 cases.
- `tools/try_libp2p_version.py` runs the tests of a guard with other versions of
  libp2p.
- `tools/check_upstream_advisories.py` compares the versions in the lock files with
  the security notices that the libp2p projects and their QUIC and TLS libraries
  publish. CI runs it every week.
- Programs planted small faults in all eight packages, one after the other, to see
  which ones no test notices. [The testing page](docs/testing.md#planted-faults) has
  the numbers and what was left.
- `tools/formal` has a small Tamarin model of the negotiation check and the pin
  rule. With the old exemption it finds the attack of the security fix.
- Shared test cases cover pin files, peer IDs, the negotiation check and the Noise
  profile. Seeded checks compare the four cores with each other and with an
  independent model, and coverage-guided fuzz targets cover the decoders.
- CI also runs the tests of each package on macOS and Windows, builds the Rust
  packages with the oldest Rust that they allow, checks the types of all packages,
  installs the packages into empty projects, and runs the fuzz targets on every pull
  request and longer every week. A release does not build when a file names another
  version.
- The specification decides four of its five open questions and has a profile for
  the negotiation check. Research notes 017 to 021 cover withdrawn suites, version
  rollback, pin policy, Noise and an audit of the tests.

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
