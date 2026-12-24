# 013: The open questions as proposals

Status: working document, December 2026. Turns the section 11 open
questions of spec draft v0.2 into concrete, comparable options so the
authors can pick. Companion to 011 (where the questions come from) and
012 (the rust-libp2p hook points). Each section states the problem, the
options with costs, the wire or API change each needs, a recommendation,
and the test that would show it works.

Integration update, 2026-12-13: section 2's typed-evidence proposal was
adopted in the Rust core, but in a different final
shape than the sketch below: `verify_binding`/`verify_binding_as` are
additive rather than replacing `verify`/`verify_as`, the unauthenticated
method is `observe_unauthenticated`, and `Session::unobservable` was
added as a third evidence kind. The section 1 version watermark and
`BindingWeakened` proposal were not adopted: the final `VerifiedBinding`
carries the verified offer's PICR version as evidence metadata, but the
pin store does not watermark versions. Python, Go and TypeScript still
use the legacy session fields. See `impl/picr-core/MIGRATION.md` and
`docs/design/typed-evidence.md`. The other sections remain proposals
unless their own notes say otherwise.

---

## 1. Q5: PICR version rollback

### Problem

A future PICR v3 peer forced back to v2 produces sessions that look
identical to honest v2 sessions. `Session` carries no PICR or binding
profile version, so the pin store cannot see the move. Per D4 (BBF+16),
meta-negotiation cannot be protected by the transcript of the version
being negotiated away from; it needs a signal the fallback version
authenticates, or out-of-band pinning. No second PICR version exists
today, which makes this cheap to think about and easy to defer too
long.

### Option A: pin the version of the binding that ran

The smallest change consistent with the v0.2 rule "record what ran,
not what is said". `binding_verified` stops being a bare bool and
carries the PICR version that was bound and verified.

- **Session change**: `binding_verified: bool` becomes
  `binding: Option<BoundBinding>`, where `BoundBinding { version: u16,
  suite: SuiteId }` is produced by `verify_as` (see section 2 for the
  token shape). An unbound session has `binding: None`. The suite moves
  inside the token, which also fixes the current "bound but unknown
  suite is a host bug" corner by construction.
- **PinStore change**: the `binding: bool` latch in `Pin` becomes
  `max_binding_version: u16`, zero when never bound. A session binding
  at a higher version raises it, like the level watermark. A bound
  session below `max_binding_version` produces a new finding,
  `BindingWeakened { pinned: u16, actual: u16 }`, a sibling of
  `SuiteWeakened` with its own policy action defaulting to `Log`. An
  unbound session still produces `BindingLost` when the latch is above
  zero. `binding_expected` compares against zero.
- **Offer change**: none. The version that ran is already on the wire;
  it is `picr_version` inside the bound offer.
- **First contact**: unprotected, same as every pin. A peer that has
  only ever been forced to v2 pins version 2 and reports nothing.
- **Expiry**: the version latch lives and dies with the record. An
  expired record plus a lower-version bound session produces a
  post-expiry log-only finding, mirroring `PostExpiryBelowPrior`.
- **Cost**: one field on `Session`, one field on `Pin`, one new
  finding, one policy action. No encoding or vector churn.
- **Honest limit**: it detects only. An attacker who can force a peer
  to run v2 at all has already reduced that session's protection to
  v2's; the finding is the record that it happened. And it only
  protects versions after the first bound session at the higher
  version.

### Option B: capability claim inside the offer

Add `u16 max_picr_version` to the offer encoding now, meaning "the
highest PICR version this peer implements". A v3-capable peer running
v2 sends `picr_version = 2, max_picr_version = 3` in the v2-format
offer, so the claim is authenticated by the fallback version's own
binding, which is exactly what D4 requires.

- **Offer change**: new field, so a new wire layout. Current decoders
  reject it as `TrailingBytes`. This is a flag day for the encoding and
  must ship before any v3 peer exists, or it can never protect the
  v2-to-v3 step.
- **Session change**: `Session` gains `observed_max_version:
  Option<u16>` read from the peer's authenticated offer.
- **PinStore change**: a `max_supported_version` watermark, raised by
  bound offers carrying the claim, with `VersionWeakened` when a later
  bound session advertises or runs lower.
- **Cost**: an encoding change, new validation rule (`max >=
  picr_version`), new decode vectors, new pin field, new finding.
- **Honest limits**: it pins a claim rather than an observation, one
  step off the v0.2 philosophy. The claim is authenticated and a
  ceiling, so it cannot be understated by the network attacker; a
  buggy host that overstates its own version gets pinned against
  itself, which `reset` exists for. Same first-contact hole as A.

### Option C: do nothing, document it

Keep `Session` as is and state in section 9 that rollback between PICR
versions is out of scope until a second version exists, at which point
the fallback version's binding must carry the signal. Zero cost. The
catch: once a v2 code base is deployed without any version field on
`Session` or any claim field in the offer, adding protection later
means migrating the pin record format and possibly the offer encoding
under fire.

### Comparison

| | A: bound version | B: max claim in offer | C: document |
|---|---|---|---|
| Detects v3 to v2 after one v3 session | yes | yes | no |
| Detects before any v3 session ever ran | no (needs one) | yes (claim suffices) | no |
| Wire change now | none | offer re-encode | none |
| Protects the v2 to v3 step specifically | yes | only if shipped in v2 now | no |
| Record migration later | small | medium | large |

A and B are not exclusive: A is the detection machinery, B is an extra
evidence source that would feed the same watermark.

### Recommendation

Do A. It is a small extension of the latch that already exists, needs
no wire change, and matches the design's what-ran discipline. Defer B
until a second wire version is actually being designed; the offer is
the right place for it, but paying an encoding break today for a claim
no peer can yet make is premature. C is only acceptable if the
maintainers are sure no second version is coming, which nobody is.

Note the edge A does not cover: `binding_verified` on a session that
carries no PICR binding at all (legacy peer) is `None`, so
`BindingLost` already covers total stripping; A only adds the
between-versions case.

### Test

A `tests/vectors/pin.json`-style sequence: peer completes a bound session at version 3,
then a bound session at version 2. Expect `BindingWeakened { pinned: 3,
actual: 2 }` logged. A peer pinned at 2 that later binds at 2 produces
nothing. A pinned-at-3 peer that shows up unbound produces
`BindingLost`, not `BindingWeakened`.

---

## 2. A typed evidence API for `Session`

### Problem

`Session` is four bare fields the host fills in. `identity_authenticated`
and `binding_verified` are booleans a host can set wrongly: set from
which peer was dialed instead of the verification result, or set from
the presence of an offer instead of `verify`'s return. The spec
compensates with prose ("every field is a host security assertion",
"set it from the result of `verify`, never from offer presence"), and
the store compensates at runtime (bound requires a known suite, else
"treated as unbound"). Prose and defensive runtime checks are what the
type system is for.

### Proposal

Make the two security booleans unconstructible except through the code
that can honestly produce them.

```rust
/// Proof that verify_as() returned Ok for this session.
/// Fields are private; there is no public constructor.
pub struct VerifiedBinding {
    suite: SuiteId,          // the suite verify() confirmed
    picr_version: u16,       // from the bound offer; for option A above
}
impl VerifiedBinding {
    pub fn suite(&self) -> SuiteId { self.suite }
    pub fn picr_version(&self) -> u16 { self.picr_version }
}

/// The only way to get one. Replaces `Result<SuiteId, NegoError>`;
/// callers migrate with `verify_as(...)?.suite()`.
pub fn verify_as(
    role: Role, local: &Offer, remote: &Offer,
    actual: SuiteId, reg: &SuiteRegistry,
) -> Result<VerifiedBinding, NegoError>;

/// Proof the transport authenticated this peer identity for this
/// connection. Constructed by transport adapters (noise, TLS), which
/// is where the identity check lives; picr-core ships no constructor.
/// Sealed: `pub struct AuthenticatedPeer<K>(K)` with the constructor
/// crate-private or behind a `trait PeerAuthenticator` impl.
pub struct AuthenticatedPeer<K> { key: K }
impl<K: Clone> AuthenticatedPeer<K> {
    pub fn key(&self) -> &K { &self.key }
}

/// What the session ran, as far as the store may know.
pub enum SessionEvidence {
    /// Transport reported a suite, or could not (None). Either way the
    /// offers were not bound and verified.
    Unbound { suite: Option<SuiteId> },
    /// verify() passed. Carries the token, so the suite is always the
    /// one verify() confirmed: the "bound but unknown suite" host-bug
    /// state becomes unrepresentable.
    Bound(VerifiedBinding),
}

pub struct Session {
    pub time: Time,
    pub evidence: SessionEvidence,
}

impl<K: Eq + Hash + Clone> PinStore<K> {
    /// The authenticated path. There is no identity_authenticated
    /// bool: you cannot hand the store a peer key you did not get from
    /// an AuthenticatedPeer.
    pub fn observe(&mut self, peer: &AuthenticatedPeer<K>,
                   s: &Session, reg: &SuiteRegistry) -> Outcome<K>;

    /// The unauthenticated path: global-floor and unknown-suite
    /// findings only, reads and writes no per-peer state. Replaces
    /// today's early return. `claimed` is whatever key the host would
    /// have used: AuditEvent<K> requires one, so it keys the events
    /// only and is never trusted as an identity.
    pub fn observe_anonymous(&mut self, claimed: &K, s: &Session,
                             reg: &SuiteRegistry) -> Outcome<K>;
}
```

### What it prevents and what it does not

Prevents: setting `binding_verified` without calling `verify_as`; the
internally inconsistent (bound, unknown-suite) session; keying a
session under a peer the transport did not authenticate, for hosts
that only build `AuthenticatedPeer` inside the transport adapter.

One precision on what "prevents" means here: the tokens stop
accidental misuse, where a host writes the flag without running the
check. They do not prove the check ran for this connection. Neither
token carries a transcript or connection freshness marker, so a host
can stash a `VerifiedBinding` or an `AuthenticatedPeer` from one
session and present it on a later one. Deliberate reuse of that kind
is the same class of host behaviour as calling `observe` against the
wrong peer, and no type system reaches it.

Does not prevent: a transport adapter that mints `AuthenticatedPeer`
without checking (the token moves the trust boundary to the adapter
author, it does not remove it); a host that reports the wrong `suite`
in `Unbound` (group reporting is best effort by nature); a host that
ignores a `Refuse` verdict; a host that calls `observe` against the
wrong peer entirely. Also does not help where the check lives outside
`picr-core` (py-libp2p PR 1310 runs its own `check_negotiation`), so
the binding profile code, not this crate, must produce the token.

### Python port

Python has no private constructors, so the mirror is convention plus
type checking (the port already ships `py.typed`):

- `VerifiedBinding` is not exported from `picr/__init__.py`; its
  `__init__` raises `TypeError("returned by verify_as(), not
  constructed")` and creation goes through a `_new()` classmethod only
  `verify_as` calls. A type checker flags any host that builds one;
  runtime honesty is not enforceable.
- `Session` becomes a dataclass with `evidence: UnboundSession |
  BoundSession` instead of two booleans.
- `AuthenticatedPeer` similarly: produced by the adapter
  (`GuardedUpgrader`), never exported for construction.

This is weaker than Rust's guarantee and honest about it: in Python
the API makes the right path easy and the wrong path ugly, nothing
more.

### Recommendation

Do it in picr-core. The cost is one breaking signature change
(`verify_as` returns the token) and a `Session` reshape, cheap now and
expensive after the Python port and any transport adapters multiply.
It converts two spec sentences that every host must get right into
states that cannot be written.

### Test

Compile-fail documentation plus regression: the existing tests migrate
to `Bound(verify_as(...)?)`; a test asserts `Session { evidence:
Bound(token) }` where `token.suite() == X25519` produces a bound
session and that no `Session` value can express `binding_verified =
true` with `suite = None`. Python: the same vectors run unchanged; a
test asserts `VerifiedBinding()` raises.

---

## 3. A concrete BP-C profile: BP-C-TLS1

*Later: [spec/bp-c-libp2p.md](../../spec/bp-c-libp2p.md) uses the capability
negotiation below for another question. It checks the choice between TLS and
Noise, not the TLS group, and all four guards implement it.*

### Problem

Spec section 6 names BP-C for transports where the offer cannot ride
in the handshake, and specifies what must be authenticated (role-labeled
restatements of both sent and received offers, compared bitwise) but
profiles no transport. TLS in libp2p is the motivating case: the offer
cannot ride in the cert extension usefully (the cert is built once per
`Config`, and TLS group selection does not follow the initiator-order
predicate anyway, note 012 section 3 and OQ-R1), so BP-C is the only
profile that fits `/tls/1.0.0` today.

Two places below deviate from the generic BP-C shape, both forced by
TLS itself: the selection check cannot be `expected` (the section 5
predicate does not model TLS group selection), and a legacy peer
cannot be detected in-band by peeking (the implementing side has
already written its own frame by the time it classifies the peer, and
a legacy muxer cannot unreceive it). The capability signal must be
negotiated before any frame byte is written.

### Capability negotiation

Options for the signal, each with its legacy behaviour and what an
attacker gains by stripping it:

- **A multistream round for `/picr/bpc/1` after TLS, before the
  muxer.** The initiator runs `dialer_select_proto` for the versioned
  id and the responder runs `listener_select_proto` on the secured
  stream. On `na` the initiator moves on to muxer negotiation and the
  session proceeds unbound; on selection the confirm exchange below
  runs. A legacy peer interoperates unchanged: the proposal is
  ordinary multistream traffic its listener already answers `na` to,
  and no foreign byte reaches its muxer. An attacker cannot strip the
  signal at all, because it lives inside the TLS channel where a MITM
  cannot forge an `na`. The only downgrade avenue is earlier, at the
  plaintext security negotiation, where a forged `na` steers the pair
  off `/tls/1.0.0` entirely; the result is an unbound session, the
  named absent-binding state the pin store covers. Cost: one extra
  round trip inside the channel.
- **A compound id at the security stage**, for example a PICR-marked
  TLS id proposed before plain `/tls/1.0.0`. A legacy peer answers
  `na` and the dialer falls back, interoperating unchanged. An
  attacker can strip the signal with a forged `na` in the plaintext
  stage; the result is an unbound session, again the pin store's case.
  This saves the post-TLS round trip but multiplies protocol ids by
  confirm version, changes which transport gets proposed first, and is
  not reachable from a wrapper: neither rust-libp2p's
  `SelectSecurityUpgrade` nor go-libp2p's `SecureTransport` list let
  an outside crate add ids without an upstream change.
- **An ALPN token.** The client offers a PICR id and a server that
  implements the profile selects it. Legacy servers ignore ALPN and
  interoperate unchanged, and the token cannot be stripped from the
  transcript. But ALPN on `/tls/1.0.0` already has a job: the libp2p
  TLS spec's early muxer negotiation puts the muxer ids in ALPN, and
  go-libp2p does this by default (`p2p/security/tls/transport.go:91`
  and `:117` at go-libp2p 070481b, muxer ids prepended to
  `NextProtos`). ALPN selects exactly one protocol, so a PICR token
  competes with the muxer choice instead of riding beside it. It would
  need a token per muxer (for example a PICR marked yamux id), which
  is upstream TLS config work in every stack, and the QUIC `libp2p`
  ALPN already means something else.
- **A field in the libp2p TLS cert extension.** A capability bit in
  the signed extension (or a second OID): each side reads the peer's
  cert and runs the confirm iff both carry it. Legacy peers ignore
  unknown extensions unchanged, and the bit cannot be stripped because
  it is signed into the cert. Costs: the cert is built once per
  identity, so the signal is per-identity rather than per-connection,
  flipping it needs a cert regeneration, and every stack's cert
  generation changes.

**Recommendation: the post-TLS multistream round.** It needs no TLS
stack changes and fits the upgrade-wrapper hook from note 012 section
5 and the `SecureTransport` wrapper from note 014 section 5; legacy
interop is native `na` behaviour rather than a heuristic on byte
prefixes; and inside TLS the signal cannot be stripped, so a network
attacker's best move is keeping the pair off `/tls/1.0.0` at the
earlier negotiation, which lands the session in the ordinary
absent-binding state.

Caveat that limits this recommendation: early muxer negotiation. When
both TLS peers agree a muxer through ALPN (go-libp2p does by default,
see the ALPN option above), there is no post-TLS multistream round at
all, and the first bytes after the handshake belong to the muxer. A
`/picr/bpc/1` proposal written then would reach a legacy peer's yamux
parser, which is the same failure F7 found with the in-band frame. So
the round may run only when the TLS handshake did not select a muxer
through ALPN; each side knows this from its own TLS state, so both
make the same decision without extra bytes. Sessions that did use
early muxer negotiation get no channel binding from this profile and
fall back to the pin store, unless the cert extension option is used
for them. Coverage differs by stack. rust-libp2p offers only the
`libp2p` ALPN id (`transports/tls/src/lib.rs:91` and `:125` at
d27588f), so its sessions never negotiate a muxer early and the round
always runs. py-libp2p offers its preferred muxers before `libp2p`
when configured (`security/tls/transport.py:277` at 15982b2) and
treats a selected `libp2p` as no early muxer (`security/tls/io.py:196`).
go-libp2p prepends muxers by default, so go to go TLS sessions would
mostly fall in the uncovered case. That makes the cert extension
option worth keeping open as the second signal.

Second caveat, on the responder side (review 4, final pass). The
responder cannot run a listener that knows only `/picr/bpc/1`. A
legacy initiator proposes its muxer, for example `/yamux/1.0.0`, as
the first post TLS proposal; a listener offering only `/picr/bpc/1`
answers `na`, and multistream-select gives no way to hand that
proposal back to the real muxer negotiation, so the responder ends up
rejecting a muxer it supports. The responder therefore needs one
listener that offers `/picr/bpc/1` and the real muxer ids together:
if the initiator selects `/picr/bpc/1`, the confirm exchange runs and
an ordinary muxer round follows; if it selects a muxer directly, the
peer is legacy and the session continues unbound with that muxer
already chosen. Muxer negotiation happens in the upgrader after the
security wrapper returns (note 012 section 5, note 014 section 5), so
a wrapper alone cannot own that listener. Two ways out: an upstream
upgrader hook that lets the wrapper add a protocol to the muxer
listener, or a wrapper that reads the first proposal itself and, if it
is not `/picr/bpc/1`, hands the upgrader a connection that replays the
consumed bytes (a prefix reader over the secured stream). The second
needs no upstream change but makes the wrapper parse multistream
framing, and it must be tested against each stack's lazy dialer
behaviour, where the header and first proposal arrive together. The
initiator side has no such problem: it proposes `/picr/bpc/1` first
and moves on after `na` as any multistream dialer does.

### The profile

- **Where it runs**: on the secured stream after the security upgrade
  returns and before the muxer or any application data. In
  rust-libp2p, inside the `PicrSecurity` wrapper from note 012 section
  5. In py-libp2p, inside `GuardedUpgrader.upgrade_security`. Both are
  confirmed hook points for the initiator. The first use of the
  stream is the `/picr/bpc/1` negotiation above; only a peer that
  selected it ever sees a frame. The responder half needs the combined
  listener described in the second caveat above, which these hooks do
  not provide on their own.
- **Who**: both sides, once each. The role byte names the TLS role:
  0 = initiator (TLS client), 1 = responder (TLS server). These are
  TLS roles, not the section 5 initiator-order roles, because the
  selection check below is not initiator-ordered.
- **Offers**: the initiator's offer is its `supported_groups` list as
  sent in the ClientHello, in wire order; building it from anything
  else breaks R2. The responder's offer is the set of groups its TLS
  stack will negotiate. TLS 1.3 servers never advertise
  `supported_groups`, so the responder's offer has no wire form and is
  first authenticated by its channel frame. This is the profile's one
  deviation from BP-C's letter: there is no separate plaintext offer
  exchange to restate, because the only pre-channel offer artifact is
  the ClientHello, which the TLS transcript already covers. The
  restatement therefore checks host honesty (declared vs actually
  sent), not wire tampering; the wire strip is TLS's own job.
- **Framing**: after `/picr/bpc/1` is selected the initiator writes
  first, then the responder; each side reads exactly one frame:

  ```
  u16 frame_len   || "PICR" || u8 role
      || u16 sent_len || sent_offer || recv_offer
  ```

  `frame_len` counts every byte after itself: `4 + 1 + 2 + sent_len +
  recv_len`. `sent_offer` is a section 4 canonical offer encoding, 6
  to 132 bytes. `recv_len` is derived: `frame_len - 7 - sent_len`. For
  the initiator's frame `recv_len` is 0, because TLS gives the
  initiator no responder offer to restate; for the responder's frame
  `recv_len` is 6 to 132. `frame_len` is therefore 13 to 271, anything
  else is malformed, as is a `sent_len` outside 6 to 132, a nonzero
  `recv_len` in the initiator's frame, or a `recv_len` outside 6 to
  132 in the responder's. `role` is 0 or 1 and must be the sender's
  own role; a frame carrying the receiver's role, or any value above
  1, is malformed.

  The responder's `recv_offer` echoes the initiator's `sent_offer`
  bitwise. Before writing, the responder checks that the `suites`
  field of the initiator's `sent_offer` equals the `supported_groups`
  list in the ClientHello it received; `min_pq_level` has no TLS wire
  form, so it is a declared floor authenticated only by the channel,
  the same status it has in every profile. After reading, the
  initiator checks the responder's `recv_offer` against its own
  `sent_offer` and takes the responder's offer from `sent_offer`. Any
  divergence is a mismatch. Both offer fields must pass
  `Offer::decode`. Everything malformed aborts in every policy mode
  (R4).
- **Selection check**: not `verify_as`. Section 5's `expected` picks
  the first mutual suite in initiator order; TLS 1.3 servers pick by
  their own preference and may also weigh which `key_shares` the
  client sent, because choosing a group the client already keyed
  avoids a HelloRetryRequest. Some stacks ignore the configured order
  for an internal one (note 014 section 2). No deterministic predicate
  over the two restated offers reproduces that, so the profile needs
  its own rule. Options:

  - **T1, a mutual-best-level check.** Compute the mutual set (in both
    restated offers, known to the registry, at or above the shared
    floor) and accept `actual` iff it is in the set and its `pq_level`
    equals the maximum level in the set. Deterministic from the two
    restatements alone, with no model of the server's internals. The
    cost is real: the rule is stricter than TLS itself. A server that
    honestly prefers a classical group over a mutual hybrid, or skips
    a hybrid the client sent no key share for, produces a compliant
    TLS session this rule refuses. It turns "server preferred weaker
    while stronger was mutual" into a hard abort, so it is a selection
    policy rather than a downgrade detection, and honest but weakly
    configured servers will be refused. Within one `pq_level` the
    server's choice stays free, so same-level moves remain invisible
    (Q1). A variant breaks same-level ties by initiator order for a
    total rule, at the price of more false aborts.
  - **T2, responder-order recompute.** Recompute `expected` over the
    responder's restated order instead of the initiator's. Faithful
    when the server really selects by its declared preference, and it
    accepts the honest classical-first session T1 refuses. Two holes:
    a server that prefers a group the client sent a `key_share` for
    honestly produces a different result than the naive recompute, and
    modelling that needs the client's key share list restated, for
    which the offer record has no field (it would have to ride in the
    frame); and on stacks whose real order is internal the responder
    restates an order the wire never showed, so drift between
    restatement and stack causes false aborts.
  - **T3, membership plus floor.** Accept `actual` iff it is in both
    restated offers and at or above the floor. Detects only a
    negotiated group outside both offers, which TLS already guarantees
    for the client's list, so it adds almost nothing over the
    restatement comparison itself. Floor option if T1 proves too
    strict to deploy.

  **Recommendation: T1**, stated as policy rather than detection. It
  is the only option that is both deterministic from the restatements
  and refuses a weak result while a stronger suite was mutual, which
  is the case PICR exists to catch. Deployments that cannot require
  the mutual best fall back to T2 with the key share caveat, or accept
  that on TLS the profile contributes the offer binding and the pin
  evidence without a selection check (T3).
- **Absent vs malformed**: absent is now explicit. The peer answered
  `na` to `/picr/bpc/1`, or the pair never negotiated `/tls/1.0.0` at
  all; either way the session proceeds unbound, the named policy state
  per R4. A present-but-malformed confirm (the peer selected the
  protocol, then sent an oversize or inconsistent length, bad magic, a
  bad or duplicated role byte, an `Offer::decode` failure, or offers
  that fail the cross-checks) aborts in every policy mode per R4.
- **Authentication**: the TLS record layer. Bytes inside the channel
  cannot be modified by the MITM, and the channel is session-unique,
  which is the freshness story. No signature or extra MAC is needed
  for this profile; a signed restatement adds nothing when both
  endpoints are already mutually authenticated. rustls does expose
  `export_keying_material` (RFC 5705, confirmed for the pinned 0.23
  series), so an exporter-derived MAC variant is possible if a future
  profile wants the confirm on a different stream than the data path,
  for example QUIC stream 0; for BP-C-TLS1 it is unnecessary and not
  used.
- **Mismatch reporting**: a bitwise mismatch or a failed selection
  check aborts the connection before the muxer and emits an audit
  event from the wrapper (`PicrConfirmMismatch`), not a `Finding`: the
  session never completed, so `observe` is never called for it. The
  abort is the defence; an attacker who keeps inducing aborts is a
  denial of service already declared out of scope for BP-C.

### What the stacks expose

| Stack | Suite report | Exporter | BP-C viable |
|---|---|---|---|
| rust-libp2p `/tls` (rustls 0.23) | `negotiated_key_exchange_group()`, confirmed (note 012) | yes | yes, fully |
| rust-libp2p QUIC (quinn 0.11) | no API for negotiated group (note 012) | not via `HandshakeData`; unconfirmed | channel yes, pinning no |
| py-libp2p `/tls` (stdlib ssl) | cannot report the group (README, checked Python 3.14.10) | no `export_keying_material` binding believed to exist; unconfirmed | channel yes, pinning no |

The right column is the honest catch: `observe` counts a session as
bound only when `binding_verified` is true *and the registry knows the
suite*. A transport that cannot report its negotiated group makes every
BP-C session unbound for pinning purposes, however well the confirm
works. So on py-libp2p TLS and on quinn today, BP-C-TLS1 buys only the
per-handshake abort on tampered restatements, not the pin store's
cross-session protection. It is still worth having for rustls `/tls`,
where the group is reported and a bound session becomes real evidence.

Also worth repeating from note 012: TLS 1.3's transcript already covers
`supported_groups`, so a wire strip fails the handshake on its own.
PICR's marginal value on `/tls` is the declared-vs-offered check and
the pin evidence, not a new per-handshake defence. Whether that
marginal value justifies the frame is a scoping call for the authors.

### Test

Two in-process TLS connections through the wrapper. Honest run: the
`/picr/bpc/1` round selects, both confirms compare equal, the T1 check
passes, the session reports `binding_verified`, and the pin gains
`binding`. Tampered run: make one side restate an offer different from
what it sent; the cross-check fails, both sides abort before the
muxer, audit shows `PicrConfirmMismatch`. Strictness run: a server
configured classical-first against a mutual hybrid produces an honest
TLS session the T1 check still aborts; that refusal, not a finding, is
the specified behaviour. Legacy run: a peer that answers `na` to
`/picr/bpc/1`; muxer negotiation follows, the session proceeds
unbound, `SuiteUnknown` / `BindingLost` behave as today, and no PICR
byte ever reached the peer's muxer parser.

---

## 4. The remaining section 11 questions

### Q1: hybrid to PQ-only at the same level

The gap is real (ML-KEM-768 alone at level 3 vs X25519MLKEM768 at level
3 are indistinguishable to `pq_level`), and the earlier claim here that
the data for offline detection is already in the audit trail is wrong
in two ways. Store maintenance events carry no suite (spec section
7.3), and an accepted session that only refreshes `last_refreshed`
produces no event at all: the trail reports findings and store events,
not sessions. The move slips through silently:

```
t=0 observe peer on hybrid level 3 suite 0x11ec:
  events [(suite 0x11ec, Raised(0 to 3))], pin level 3 refreshed at 0
t=1 observe same peer on PQ-only level 3 suite 0x0201:
  events [], pin level 3 refreshed at 1
```

The second session is exactly the move in question and emits nothing,
so an offline log processor cannot flag it today with zero protocol
change. Offline detection needs new data. Options:

- **A `last_suite` field on `Pin` plus a `SuiteChanged` event** fired
  when an accepted session's suite differs from the stored one. Cost:
  one pin field and one event kind; no finding, no policy action. The
  offline processor then sees every suite transition, hybrid to
  PQ-only included, and the flag-it-in-post story survives.
- **An audit event on every accepted session**, which needs no new
  state but contradicts section 7.3's "the audit trail is not a
  session log" and multiplies event volume for one question.
- **The in-store latch**: `had_hybrid` on `Pin` and a `HybridDropped`
  finding firing on a session below it at equal level. Cost is a pin
  field, a finding, a policy knob, and the same judgement call as
  before about whether PQ-only-with-classical-net is even the right
  thing to protect.

**Recommendation**: the `SuiteChanged` event if the offline-detection
option is wanted, and the latch only if deployments actually run mixed
suites at one level and want the finding inline. **Test**: the two
session sequence above; with the event, the second session emits
`SuiteChanged { from: 0x11ec, to: 0x0201 }` while the pin still
refreshes.

### Q2: should `binding` require PQ evidence

Keep the current rule. A bound session on a classical suite is the
only evidence that catches "peer once bound, now shows up without the
binding" (the stripped-extension case, py-libp2p #1310's threat).
Requiring level above zero for the binding latch would blind exactly
that case for classical-only-but-PICR-aware peers. The cost of status
quo is already paid: a level 0 record carrying `binding` is weird to
read but harmless, and it is what makes store filling possible, which
section 9 already documents. No change. **Test**: the existing
`BindingPinned`-on-classical regression already covers it.

### Q3: should `max_age` scale with how often a peer is seen

It already does, indirectly. `last_refreshed` moves forward on every
evidence session at or above the pin level, so a peer seen weekly never
expires and a peer seen once expires in one `max_age`. The remaining
question is whether the *interval* should differ per peer beyond that.
Options: per-record `max_age` (more state, and `restore` gets harder to
validate), or an adaptive interval grown by sighting count (more state
plus a knob nobody can reason about). Both add machinery to extend a
lifetime that refresh already extends. **Recommendation**: keep the
global `max_age`; document the refresh rule as the answer, since it is
easy to miss. **Test**: a peer observed monthly for a year stays
pinned; a peer observed once expires at `max_age`.

### Q4: a "deprecated" flag in the registry

Conflicts with the registry's own rules: entries never change, and the
"both registries agree on attributes" invariant of `expected` breaks if
a flag can appear on an existing id (one side's table flags it, the
other's does not, they compute different `expected`, honest handshakes
abort). Options: a flag allowed only on new entries (cannot retire
anything that exists, useless for the stated purpose); a host-side
denylist consulted in `check_own_offer` (safe only as "stop offering
it", exactly what removing it from your offer already does); or no
mechanism at all. **Recommendation**: no flag. Retirement is offer-side
and floor-side: stop offering the suite, and where its level is now a
lie after cryptanalysis, raise `min_pq_level` so nothing at the old
level satisfies either peer. Document that the registry records what
suites *are*, not whether you should still run them. **Test**: a
two-registry divergence test already exists in spirit (N4-style unknown
ids); add a case showing a deprecated-suite offer settling on the next
mutual suite.

---

## Summary

| Question | Recommendation | Cost |
|---|---|---|
| Q5 version rollback | Pin max bound binding version (A); defer the offer claim until a second version exists | Session + Pin field, one finding |
| Session booleans | Typed `VerifiedBinding` / `AuthenticatedPeer` tokens | Breaking signature change now |
| BP-C for TLS | BP-C-TLS1: `/picr/bpc/1` multistream round, then framed restatements and a mutual-best-level check | One RTT plus one frame each way; aborts honest weak servers; zero value where the stack cannot report the group |
| Q1 hybrid visibility | `SuiteChanged` audit event on a new `last_suite` pin field, or the in-store latch | Pin field plus event kind |
| Q2 binding without PQ | Keep status quo | none |
| Q3 max_age scaling | Keep global; refresh already scales | none |
| Q4 deprecated flag | No flag; retire at offer and floor | none |
