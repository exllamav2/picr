# 013: The open questions as proposals

Status: working document, December 2026. Turns the section 11 open
questions of spec draft v0.2 into concrete, comparable options so the
authors can pick. Nothing here is implemented or decided. Companion to
011 (where the questions come from) and 012 (the rust-libp2p hook
points). Each section states the problem, the options with costs, the
wire or API change each needs, a recommendation, and the test that
would show it works.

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

`pin.json`-style sequence: peer completes a bound session at version 3,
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
    /// today's early return.
    pub fn observe_anonymous(&mut self, s: &Session,
                             reg: &SuiteRegistry) -> Vec<AuditEvent<K>>;
}
```

### What it prevents and what it does not

Prevents: setting `binding_verified` without calling `verify_as`; the
internally inconsistent (bound, unknown-suite) session; keying a
session under a peer the transport did not authenticate, for hosts
that only build `AuthenticatedPeer` inside the transport adapter.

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

### Problem

Spec section 6 names BP-C for transports where the offer cannot ride
in the handshake, and specifies what must be authenticated (role-labeled
restatements of both sent and received offers, compared bitwise) but
profiles no transport. TLS in libp2p is the motivating case: the offer
cannot ride in the cert extension usefully (the cert is built once per
`Config`, and TLS group selection does not follow the initiator-order
predicate anyway, note 012 section 3 and OQ-R1), so BP-C is the only
profile that fits `/tls/1.0.0` today.

### The profile

- **Where it runs**: on the secured stream after the security upgrade
  returns and before the muxer or any application data. In
  rust-libp2p, inside the `PicrSecurity` wrapper from note 012 section
  5. In py-libp2p, inside `GuardedUpgrader.upgrade_security`. Both are
  confirmed hook points.
- **Who**: both sides, once each. The TLS client is the PICR
  initiator, matching the initiator-order rule of section 5.
- **Framing**: one frame per direction on the TLS stream itself:

  ```
  u16 frame_len || "PICR" || u8 role (0 = initiator, 1 = responder)
      || u16 sent_len || sent_offer || recv_offer
  ```

  `sent_offer` and `recv_offer` are the section 4 canonical encodings
  of the offer this side sent and the offer this side received in the
  plaintext phase. Each side writes one frame, reads one frame,
  compares the peer's `sent_offer` to its own `recv_offer` and vice
  versa, then runs `verify_as`. The role byte fixes whose order
  decides, per the spec's BP-C text.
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
- **Absent vs malformed**: on a peer that does not implement this
  profile the first post-handshake bytes are the muxer's multistream
  line (`/multistream/1.0.0\n`), which cannot begin with a
  `u16`-length-plus-`"PICR"` prefix of sane size, so the reader can
  peek and push back. That distinguishes an absent binding (legacy
  peer, unbound session, named policy state per R4) from a present but
  malformed frame (bad magic, oversize length, `Offer::decode`
  failure), which aborts in every policy mode per R4. The peeking
  relies on the muxer line's known first bytes; treat that as an
  implementation note to verify against the actual muxer, not a
  guarantee.
- **Mismatch reporting**: a bitwise mismatch or a `verify_as` failure
  aborts the connection before the muxer and emits an audit event from
  the wrapper (`PicrConfirmMismatch`), not a `Finding`: the session
  never completed, so `observe` is never called for it. The abort is
  the defence; an attacker who keeps inducing aborts is a denial of
  service already declared out of scope for BP-C.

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

Two in-process TLS connections through the wrapper. Honest run: both
confirms compare equal, `verify_as` passes, session reports
`binding_verified`, pin gains `binding`. Tampered run: rewrite the
plaintext offer list seen by one side; the responder's `recv_offer`
differs from the initiator's `sent_offer`, both sides abort before the
muxer, audit shows `PicrConfirmMismatch`. Legacy run: a peer that
sends no frame; session proceeds unbound, `SuiteUnknown` /
`BindingLost` behave as today.

---

## 4. The remaining section 11 questions

### Q1: hybrid to PQ-only at the same level

The gap is real (ML-KEM-768 alone at level 3 vs X25519MLKEM768 at level
3 are indistinguishable to `pq_level`), but the data is already there:
every audit event carries the suite id, and the registry knows which
ids are hybrid. An offline log processor can flag same-level
hybrid-to-PQ-only moves today with zero protocol change. The in-store
version would add a `had_hybrid` latch to `Pin` and a `HybridDropped`
finding firing on an unbound session below it at equal level; cost is
a pin field, a finding, a policy knob, and one more judgement call
about whether PQ-only-with-classical-net is even the right thing to
protect. **Recommendation**: document the offline option, add the latch
only if deployments actually run mixed suites at one level. **Test**:
script over the emitted `AuditEvent` stream that reconstructs the move.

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
| BP-C for TLS | BP-C-TLS1: magic-framed role-labeled restatement on the TLS stream before the muxer; record-layer auth, no signature | One frame each way; zero value where the stack cannot report the group |
| Q1 hybrid visibility | Offline via suite id in audit events | none |
| Q2 binding without PQ | Keep status quo | none |
| Q3 max_age scaling | Keep global; refresh already scales | none |
| Q4 deprecated flag | No flag; retire at offer and floor | none |
