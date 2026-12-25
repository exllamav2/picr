# PICR Specification, draft v0.2

**Status: working draft. Supersedes draft-v0.1.md. The redesign is
specified in `docs/research/011-v0.2-redesign.md`; the reference
implementation is `impl/picr-core`. Unresolved items are listed in
§11.**

v0.2 answers four independent reviews of v0.1. The main change: v0.1
tried to infer what a peer is capable of from what it says. v0.2 only
records what actually ran with an authenticated peer, and compares
later sessions against that record. The wire offer shrinks to a
version, a floor, and an ordered suite list. The per-peer state
machine is replaced by a pin store.

---

## Changes from v0.1

- `rank_policy_id`, `floor` (as a suite id), `capabilities`,
  `policy_epoch` and `nonce` are removed from the offer. Preference is
  the offer order; the floor is `min_pq_level`; freshness comes from
  the transcript the offer is bound into.
- Suite strength is a property of the suite, not of a policy. One
  shared append-only registry maps each suite id to `pq_level` and
  `hybrid`.
- The per-peer state machine (DISCOVER, HYBRID, PQ_ONLY, DEGRADED,
  epochs, hysteresis, `max_age` refresh) is replaced by `PinStore`. It
  keeps one record per peer, the pin, with the highest level that the peer
  reached, and has rules for expiry and capacity.
- A session below a pin that has not expired is refused by default.
  Unknown-suite and binding-loss findings are detection by default.
  Additional refusal comes from static pins, `Refuse` actions, or a dialer
  that raises its own `min_pq_level`.
- `picr_version` is now 2. Offers with any other version are rejected.

Revision note (December 2026, second review). Three sections changed
without changing the design: §3 now names the IANA TLS Supported Groups
registry as the codepoint source and adds its standard table; §6 BP-C
now states exactly what must be authenticated inside the channel and
notes that no BP-C profile is specified yet; §7 removes the
confirmation delay for raising a pin and rewrites the evidence
rules, findings and persistence checks to match the reference
implementation.

Revision note (December 2026, third review). The second round of review
fixes the libp2p suite mapping, notes that TLS group selection needs
its own binding profile, aligns the pin rules and findings with
`PinStore`, and corrects the store filling and cross-transport binding
guidance.

Revision note (December 2026, fourth review). The wire format is
unchanged. One pin store rule changed: `restore` keeps a record whose
`last_refreshed` is ahead of the clock (§7.5). §5 says what the check
of a host's own offer reports, §7.4 warns about unsigned 64-bit
values, and §11 decides Q1 to Q4. Q5 stays open.

Revision note (24 December 2026). One pin store rule changed: a verified
binding no longer exempts a session from the learned level (§6, §7.2
rules 3 and 5). A binding covers only the choices its offers list, and
the BP-T profile for Noise made a host accept classical Noise below a
learned hybrid TLS level that it refused without the profile. A binding
claim for a missing or unknown suite, and a suite or binding on an
unobservable session, must now be rejected; implementations may no
longer discard them (§7, §7.2 rule 8). The text now also states two
rules that every implementation already followed: a suite id must not
appear twice in an offer (§4), and a bound session whose suite the
registry of the store does not know counts as unbound, with an unknown
suite (§7, §7.2 rule 2). §7.6 has a new host obligation: a session that
does not prove its peer is held against the pins of the peer that it
claims.

## 1. Scope

PICR defines an offer, a check on the selected suite, binding
profiles and a per-peer pin store. The offer check applies even on
first contact when a profile authenticates both offers. It detects a
selection inconsistent with them. Without a binding, that check cannot
tell what the peer could have offered.

A learned floor requires prior evidence. By default the store refuses
an authenticated, observable session below a live learned level, bound
or not (§7). Operator floors can apply from first contact. Section 9
describes the limits of each mechanism.

Non-goals unchanged from v0: no new primitives, no TLS internals, no
PKI.

## 2. Terminology and formal grounding

Following Bhargavan, Brzuska, Fournet, Green, Kohlweiss,
Zanella-Béguelin [BBF+16] and Dowling-Stebila [DS15] (see
005-formal-models.md for exact definitions):

- **`Nego(cfg, cfg')`**: the suite that would be negotiated absent an
  adversary, given both configurations.
- **Downgrade security**: a session is downgraded when it completes in
  a mode weaker than `Nego` of the honest configurations.
- **Negotiation correctness**: no peer accepts a suite it did not
  offer or that violates its own policy.

PICR separates three properties that earlier drafts blended (following
003-mls):

- **A. No-confusion**: the two peers cannot end up believing they
  negotiated different parameters. Achieved by making the selection an
  input to key derivation.
- **B. No-substitution (optimality)**: the negotiated suite is the
  best mutually supported one under the initiator's declared
  preference order, subject to both sides' minimum PQ levels.
- **C. No-regression** is the cross-session goal. The pin store
  detects specified losses of evidence across handshakes. Its
  comparisons depend on authentication, observability, binding and
  expiry (§§7 and 9).

A and B concern a single handshake. The distinction from C is
discussed in research note 005 §5.

Design principles that still hold:

- **D1. Negotiation inputs must be inside whatever the protocol
  authenticates.** [DS15 Thm. 1] reduces negotiation security to
  authentication security under exactly this precondition.
- **D2. The selection must be a key-derivation input, not a signalled
  claim.** A transmitted selection asserting "we agreed on X" is
  attack surface, not evidence.
- **D3. Ordered offers plus a floor are mandatory, not optional.**
  [BBF+16 §3] allows `Nego` to be set-valued; with a set-valued `Nego`
  and no floor, stripping to any mutually supported weak suite is not
  a downgrade by definition.
- **D4. Version downgrade is a separate problem.** Meta-negotiation
  cannot be protected by the transcript of the version being
  negotiated away from; it needs a signal the fallback version
  authenticates, or out-of-band pinning [BBF+16 Def. 14/Thm. 11].
- **D5. Downgrade protection is directional.** [BBF+16] `DP` is a
  predicate on ordered (local, peer) pairs. Pins are per peer key, so
  each direction keeps its own record.
- **D6. Breakdown resilience is a separate property.** Hybrid
  combiners protect against primitive failure [BFG19]; nothing about
  them prevents downgrade. PICR needs both, proved separately.

## 3. Suite registry

Suite identifiers are the codepoints of the IANA TLS Supported Groups
registry. PICR reuses that registry instead of inventing one: it
already exists, its assignments are public and never reassigned, and
every libp2p security transport needs some name for its key exchange
anyway. A suite id labels a key exchange component set: the algorithms
and parameter sizes that must run, such as X25519 or X25519 plus
ML-KEM-768. The exact construction of that exchange, including the
combiner, transcript integration and wire format, is fixed by the
transport's protocol id, not by the codepoint. An id is never
reassigned and never reused for different parameters; per threat T5 a
suite id commits to its parameter sizes, so two strengths never share
an id.

The standard table is `SuiteRegistry::standard()` in the reference
implementation, at `STANDARD_REGISTRY_VERSION = 2`:

| Codepoint | Name | pq_level | hybrid |
|---|---|---|---|
| 0x0017 | secp256r1 | 0 | no |
| 0x0018 | secp384r1 | 0 | no |
| 0x0019 | secp521r1 | 0 | no |
| 0x001d | x25519 | 0 | no |
| 0x001e | x448 | 0 | no |
| 0x0200 | mlkem512 | 1 | no |
| 0x0201 | mlkem768 | 3 | no |
| 0x0202 | mlkem1024 | 5 | no |
| 0x11eb | secp256r1_mlkem768 | 3 | yes |
| 0x11ec | x25519_mlkem768 | 3 | yes |
| 0x11ed | secp384r1_mlkem1024 | 5 | yes |
| 0x11e9 | secp256r1_mlkem512 | 1 | yes |
| 0x11ea | mlkem512_x25519 | 1 | yes |
| 0x11ee | curvesm2_mlkem768 | 3 | yes |
| 0x11ef | mlkem1024_x448 | 5 | yes |

The names are labels. The protocol uses the numeric codepoint,
`pq_level` and `hybrid`. For the display spellings in the tests see
[standard_registry.json](../tests/vectors/standard_registry.json).

The 0x11eb, 0x11ec and 0x11ed rows are the IANA registrations of
SecP256r1MLKEM768, X25519MLKEM768 and SecP384r1MLKEM1024 made by
RFC 10024. The 0x11e9, 0x11ea, 0x11ee and 0x11ef rows cite individual
drafts; the level records only the ML-KEM parameter set.

The normative libp2p mapping is:

| Transport protocol id | Suite id | Meaning |
|---|---|---|
| `/noise` | 0x001d | X25519 |
| `/noise-mlkem768-hfs/0.1.0` | 0x11ec | X25519 plus ML-KEM-768, level 3 |
| `/tls/1.0.0` | negotiated TLS group | the group the TLS stack reports |

For `/tls/1.0.0`, use the group negotiated by the completed session.
A recognized name can map to a codepoint outside the local registry.
Only the registry gives that codepoint a level. For a missing report,
distinguish a measurement gap from an unobservable path (§7.2 rule 8). The
PQ Noise protocol is a draft in libp2p/specs PR #727 and its name may
change. It maps to 0x11ec even though its construction is Noise HFS,
not TLS.

Normative rules:

- Entries are never changed or removed, only added. `pq_level` is the
  NIST security category of the suite's post-quantum key exchange
  component; 0 means the suite has no PQ component (classical only).
  Adding entries to the standard table increments the registry version.
  This does not change `picr_version`.
- The private use range 0xfe00 to 0xfeff is reserved for experiments
  that have no assigned codepoint. Private use entries MUST NOT be
  used between organisations.
- The standard table is not a complete copy of the IANA registry.
  `SuiteRegistry::standard_with` adds private use entries or newly
  assigned public groups, may not repeat or redefine a standard
  entry (any id already in the table is rejected, even with the same
  attributes), and
  returns `RegistryError` on invalid input.
- Registry support MUST ship no later than the transport support it
  describes (§5).

`pq_level` is the attribute that floors and pins are expressed in. It
describes the key exchange only, not symmetric strength. Level 0 means no PQ component. Levels 1 to 5 map to NIST
post-quantum security categories. The level alone does not guarantee
confidentiality of recorded traffic. `hybrid` is recorded for audit; it
does not participate in `expected` or in any floor (see Q1 in §11 for
why a same-level hybrid to PQ-only move is not a finding).

There is no rank policy or policy id. Offer order expresses preference
and the initiator's order decides among mutually acceptable suites (§5).

Deployments must agree on the table. In particular the attributes of
a shared id have the same meaning at both peers. Registry revisions
can differ in coverage, as in N4 (§10.3). A
registry is a set of `(SuiteId, SuiteInfo)` pairs;
`SuiteRegistry::try_new` returns `RegistryError` (`DuplicateSuite` or
`LevelAboveMax`) for a duplicate id or a `pq_level` above 5. An id the
registry does not know is never treated as strong: it is skipped by
`expected` and reported as level 0 everywhere else.

## 4. The offer record

One record type. The selection is recomputed, never transmitted.

```
PicrOffer {
  picr_version : u16          // MUST be 2 in this version of PICR
  min_pq_level : u8           // 0 to 5
  suites       : [SuiteId]    // u16 ids, preference order, most
                              // preferred first; codec preserves order
}
```

Canonical encoding, all integers big-endian, fixed width or
length-prefixed:

```
u16 picr_version
u8  min_pq_level
u8  n_suites                 // 1 to 64
n_suites x u16 suite id      // in preference order
```

Validation rules, applied identically by encoder and decoder:

- `picr_version` MUST equal 2. Any other value is rejected.
- `min_pq_level` MUST be in 0 to 5.
- `n_suites` MUST be in 1 to 64. Zero and values above 64 are
  rejected.
- A suite id MUST NOT appear twice in one offer.
- Suite ids are NOT required to be known to the local registry. A
  newer peer may offer suites an older one has never heard of; they
  simply never match in `expected` (§5). This is what lets the
  registry grow without a flag day.

Encoding requirements:

- The encoding MUST be injective. Every field is fixed width, so
  distinct offers have distinct encodings; there is no length prefix
  that can wrap and no concatenation ambiguity.
- An encoder MUST fail on an offer outside the valid domain rather
  than truncate or clamp any field.
- A decoder MUST reject truncated input, trailing bytes after the
  declared suite list, and any offer failing the validation rules
  above. It MUST check `n_suites` before allocating for the suite
  list. A failure here is a present-but-malformed binding and aborts
  in every policy mode.
- There is no required sort order beyond preference: the list order
  IS the preference order, and any permutation is a different offer.

*Implementation note on diagnostic order.* A valid encoding takes
6 to 132 bytes. The reference decoder checks for a complete four-byte
header, then a count no greater than 64, then exactly `4 + 2 × count`
bytes. Missing bytes give `Truncated` and extra bytes give
`TrailingBytes`. Thus `00 01 00 41` gives `TooManySuites(65)` even
though its version is also wrong. Structural validation checks version,
floor, empty list, upper count bound and duplicate ids in that order.
It reports the first repeat encountered while scanning the list.

`min_pq_level` is the floor, restated in the unit §3 defines. It
travels inside the authenticated offer; a separately transported floor
is the Terrapin shape (§6, BP-T note). It is directional per D5: each
side declares its own minimum.

The same offer bytes can occur in different sessions. Freshness comes
from the authenticated context in §6. The offer itself carries neither
the `nonce` nor the `policy_epoch` from v0.1.

## 5. The recompute-and-compare predicate

The core mechanism. Nothing is transmitted; both peers hold both
authenticated offers, compute the same function, and compare it
against what the transport actually negotiated:

```
expected(I, R, reg) =              // I = initiator offer,
                                   // R = responder offer,
                                   // reg = shared suite registry
    floor = max(I.min_pq_level, R.min_pq_level)
    for s in I.suites, in order:   // initiator's preference order
        if s in R.suites
           and reg knows s
           and reg.pq_level(s) >= floor:
            return s
    return NO_SUITE                // no mutually acceptable suite

verify(I, R, actual, reg):
    e = expected(I, R, reg)        // NO_SUITE or malformed: abort
    actual == e  or  abort before first application data
```

*Implementation note.* The reference checks the initiator's offer
before the responder's (`InitiatorMalformed`, `ResponderMalformed`).
`NO_SUITE` denotes failure, not a suite id. `NoMutualSuite` takes
precedence over comparing the result with the actual suite.

Normative requirements:

- R1. Each peer's full offer MUST appear in an authenticated message;
  both directions MUST be covered before any application data.
- R2. The advertised offer MUST equal what was actually offered on the
  wire. An implementation proposing lazily or a subset voids the
  check.
- R3. The initiator MUST check before sending anything it would
  regret; the responder checks when both offers are in hand.
- R4. A present-but-malformed offer MUST abort in every policy mode.
  An absent binding is indistinguishable from a legacy peer and MUST
  be a named policy state, never silent.
- R5. The negotiated suite MUST be an input to session key derivation
  (D2). Where the transport already does this, PICR inherits it for
  free.

Design choices, stated so they can be argued with:

- **The initiator's order picks.** There is only one order in v0.2,
  the initiator's offer order, so there is no policy-id
  disagreement to resolve. Each side is still protected by its own
  `min_pq_level`, evaluated as the larger of the two, so neither side
  can be pushed below what it declared acceptable. This predicate
  matches multistream-select and SSH-style selection, but not TLS 1.3
  group selection: a TLS server may choose by its own preference and
  key share availability. A BP-T profile for TLS MUST define how
  `expected` is computed; no such profile exists yet.
- **Offer strongest first where possible.** Hosts SHOULD order offers
  by descending `pq_level` where they can, because a session below a
  pin is flagged regardless of whose preference caused it, also when
  both offers are bound and verified (§7.2 rule 3).
- **Unknown suites are skipped, not fatal.** `expected` requires the
  registry to know a suite before selecting it. A host MUST NOT offer
  a suite its own registry does not know. The check of an offer before
  it is sent (`check_own_offer` in the cores) reports the first suite
  id, in offer order, that the registry does not know. That is a
  mistake of the host, and none of the offer errors of §4. Given that
  rule the two sides cannot disagree: a suite can only be selected if
  it is in both offers, so both registries know it, and since the
  table is shared they agree on its attributes. Suites only the other
  side knows are never in both offers and never match. A host that
  breaks the rule (its transport supports a suite its PICR registry
  has not caught up with) will compute a different `expected` from its
  peer and abort honest handshakes, so registry updates MUST ship no
  later than the transport support they describe.
- **Learned pins are not in `expected`.** The watermark a peer has
  learned about the other side is local state the other side never
  sees, so it cannot be part of a shared computation. `expected` and
  `verify` answer "did this handshake negotiate what both offers say
  it should have". Whether the result is weaker than what this peer
  has run before is the pin store's question, asked after `verify`
  passes and before application data (§7).

`verify` MUST be evaluated and its result acted on before the first
application byte in either direction. A `NO_SUITE` result, a
malformed offer, or a mismatch between `expected` and the suite the
transport reports MUST abort the session.

*How the implementations handle R4.* The check above is for a
binding exchange. A profile defines which negotiation the offers
describe. For R2 the inputs are the actual ordered choices, fixed
before selection. They cannot be inferred from the selected suite.
An absent binding, when policy permits continuing, skips `verify`
and reaches §7 unbound. A failed verification never takes that path.
For a verified exchange, observation uses the same authenticated peer,
suite and registry interpretation. Both paths process the audit events
and enforce the verdict before application data.

Two notes on usage:

- `verify` takes the initiator's offer first and the responder's
  second, because the initiator's order decides the selection. Callers
  SHOULD use `verify_as(role, local, remote, actual, reg)`, or
  `verify_binding_as` when they need the proof of §7. Both put `local`
  and `remote` in the right order for the caller's role.
  Passing `(mine, theirs)` on both sides can change the result. For
  example, swapping the roles in N2 selects 0x0301 instead of 0x11ec.
- Each sender needs to know the ids in its own offer. The receiver can
  encounter an unfamiliar id, as in E3 and N4. In N4 only the initiator
  offers 0x9999. Both peers can select 0x11ec even if only the initiator
  knows 0x9999. The mutual unknown-id cases in `nego.json` separately
  exercise defensive handling of inconsistent inputs.

## 6. Binding profiles

PICR does not specify one wire encoding. It specifies the invariant
(R1, R5) and per-transport profiles:

- **BP-T (transcript-covered)**: transports with extensible
  authenticated handshake payloads (Noise `NoiseExtensions`, TLS
  extensions, QUIC transport parameters). The offer rides inside;
  stripping breaks the transcript. See the libp2p noiseHFS design (004 §4) and the
  separate [experimental Noise profile](bp-t-noise.md).
- **BP-C (post-hoc confirm)**: transports where the offer cannot ride
  in the handshake. Offers are exchanged in plaintext first; then,
  inside the authenticated channel and before first application data,
  each side MUST authenticate role-labeled byte strings (or hashes) of
  both the offer it sent and the offer it received, and MUST compare
  them bitwise against its own sent and received views before
  recomputing `expected`. The role labels matter: without them the two
  sides cannot tell whose order decided. Restating only the received
  offer is not enough; without authenticated views of both directions
  an active MITM can keep the plaintext offers inconsistent between
  the peers (005-formal-models.md, the P1 row). Confidentiality is
  preserved iff the abort precedes application data; handshake
  metadata leakage and abort-loop denial of service are out of scope
  for this profile and MUST be documented per transport. No BP-C
  profile is part of this draft. A separate
  [experimental profile](bp-c-libp2p.md) checks the choice between TLS
  and Noise in libp2p. Despite its file name it is not a BP-C binding:
  it carries no offers and produces no binding evidence.
- **BP-P (pre-positioned)**: non-interactive settings (DTN, mesh,
  store-and-forward). Signed capability bulletins with monotone
  serials, valid_from/valid_to windows, dual-carry migration
  (006 §6). Rollback resistance via serial monotonicity; freshness is
  bounded by bulletin lifetime, not a round trip.

v0's pattern P4 (hash commitments) is dropped: it adds no class beyond
these three (005 §6.1).

**The scope of a binding.** A verified binding shows that both peers saw
the same offers and that the result follows from them. It says nothing
about a choice the offers do not list. The Noise profile lists only
Noise suites, so it cannot show that the peers chose Noise over a TLS
with a stronger suite, or one transport over another. The pin store
therefore compares a bound session with the learned level like an
unbound one (§7.2 rule 3). A binding that covered every choice on which
a level can be learned could lift that comparison. No profile in this
draft does.

An authenticated BP-T message from a previous session does not verify
against the new transcript. The same offer encoded again and freshly
authenticated can verify. For BP-C the restatement in the channel
binds the offers and MUST be checked per transport. BP-P freshness
depends on the bulletin window.

*Profile design note.* Interoperability needs concrete roles, framing,
limits, authentication inputs, timing for R3 and failure handling.
BP-P also needs a serial scope, validity boundaries and persistent
ordering across restarts. The sketches here leave those details open.

## 7. The pin store

The cross-session half of the protocol, and the replacement for v0.1's
migration state machine. This is per-peer trust-on-first-use pinning,
the same idea as HSTS applied to key exchange. The idea is not new
and we do not claim it is; the known ways pinning fails (HPKP
lockout, first-contact exposure, expiry attacks) shape the rules
below. See 009-prior-art-pinning.md.

`PinStore<K>` is keyed by whatever identity the transport
authenticates (in libp2p, the peer ID). The key type is the host's
choice. Keying by peer identity alone makes a proof on one transport
a requirement on all of them: an attacker cannot escape to a weaker
transport, which is the point, but a peer whose transports differ in
what they support gets findings everywhere, which under `Refuse` is
an availability risk. Keying by `(peer, transport)` is allowed for
hosts that prefer that.

Per peer the store keeps:

- `level`: the highest PQ level this peer has actually run with us.
  This is the watermark.
- `binding`: whether it has completed a bound, verified handshake.
- `last_refreshed`: the time of the last evidence session at or above
  the pin's level. Only ever moves forward.
- `last_suite`: the suite that last vouched for the current level,
  meaning the suite of the most recent session that created or
  refreshed the pin. Audit data, not a security fact: a session at
  the pin's level can be attacker influenced just like the level
  itself.

A session is described to the store in one of three forms. An unbound
session has the time and the suite that actually ran, if the transport
can report one. A bound session has the time and the proof that
`verify_binding` returns: the result of `verify`, with the suite that
ran. An unobservable session has only the time; a transport class that
cannot report the suite at all produces one (§7.2 rule 8). The host
passes the session to `observe` when the transport authenticated the
peer identity, and to `observe_unauthenticated` otherwise. Each of these
is a host security assertion, not a transport claim: decide
authentication from the transport's verification result of the peer
identity, and make a bound session only from the proof of
`verify_binding`, never from the mere presence of an offer.

`verify` passes only for a suite that its registry knows, so the
suite of a bound session is always known to the registry of that
check. An interface SHOULD make any other binding claim impossible;
otherwise the implementation MUST reject the input. The registry of
the store can know fewer suites. If it does not know the suite of a
proof, the store counts the session as unbound, with an unknown suite
(§7.2 rule 2). Audit events and the shared vectors still record the
binding as a flag, `binding_verified`.

### 7.1 Policy

```
PinPolicy {
  global_min_pq_level  : u8    // applies to everyone, always
  on_weakened          : Action // live pin says peer reached higher
  on_binding_lost      : Action // pin says offers were bound, now not
  on_unknown_suite     : Action // suite unreported or not in registry
  max_age              : Time  // pin not refreshed this long expires
  capacity             : usize // maximum records held
}
```

`Action` is `Log` or `Refuse`. Reference defaults:

| Field | Default |
|---|---|
| `global_min_pq_level` | 0 |
| `on_weakened` | Refuse |
| `on_binding_lost` | Log |
| `on_unknown_suite` | Log |
| `max_age` | 180 days |
| `capacity` | 100,000 |

`PinStore::new` validates the policy and returns `ConfigError` for a
`global_min_pq_level` above 5, a zero `max_age`, or a zero `capacity`.
`set_static_pin` returns an error for a level above 5.

*Implementation note.* A policy uses valid `Log` or `Refuse` actions.
In Go a zero action in a policy literal is unset and fails validation.
Capacity counts learned records, including stale ones. A valid static
setting replaces just that peer's configured floor. A failed setting
leaves it unchanged. Use one stable representation of the identity and
scope for queries, observation, configuration and persistence.

Refusing `SuiteWeakened` by default is deliberate. Detection-only would
let the stripped connection succeed even when the audit event is seen.
The cost is real: before offer binding is ubiquitous, an honest rollback
or a heterogeneous transport rollout can be indistinguishable from a
strip and will be refused. Hosts running a measurement-first migration
explicitly set `on_weakened` to `Log`; operators use `reset` after a
verified honest rollback. The `SuiteUnknown` and `BindingLost` actions
default to `Log`. A measured unknown suite can also trigger
`SuiteWeakened` on a live positive pin. A dialer can put
`required_pq_level` in its offer to constrain a verified exchange.
See `docs/design/learned-pin-default-enforcement.md`.

### 7.2 Rules

`observe(peer, session, registry)` is called once per completed
handshake, before any application data, and returns `Accept` or
`Refuse`. The rules:

1. **Unauthenticated sessions touch no per-peer state.** If the
   transport did not authenticate the peer identity, the store emits
   an `Unauthenticated` event and returns after applying only the
   findings that need no identity: `SuiteUnknown` and
   `BelowGlobalFloor`. Static pins, learned pins, expiry and learning
   are all skipped, because anything written there could be an
   attacker writing to our store.
2. **Evidence is what ran, and it takes effect immediately.** A
   session is evidence if its suite maps through the shared registry
   to a `pq_level` above 0, or if it is bound and that registry knows
   its suite. An unreported or unknown suite is level 0 and produces
   `SuiteUnknown`. There is no confirmation delay; see below for why
   it was removed. The pin level is the highest level seen,
   and `binding` is set by any bound session, including one on a
   classical suite. That last case covers a peer that once bound its
   offer and later shows up without it, the stripped extension case
   (py-libp2p #1310). A bound session is still compared with a live
   level first (rule 3); if that refuses it, rule 4 applies and
   `binding` is not set.
3. **Refresh requires evidence at or above the pin level.**
   `last_refreshed` moves only forward. On a live pin, only an
   evidence session whose level is at or above the pin level
   refreshes it; an unbound classical session is never evidence and
   so never refreshes a binding-only pin. Every authenticated,
   observable session below a live pin produces `SuiteWeakened`,
   bound or not. A verified binding covers only the choices its
   offers list (§6), so it cannot show that a lower result was the
   peers' own choice. Under the default policy this refuses one
   honest case. If Alice offers `[X25519, X25519MLKEM768]` and Bob
   offers `[X25519MLKEM768, X25519]`, Bob's offer decides when Bob
   dials and produces the hybrid, while Alice's offer decides when
   Alice dials and produces classical. Once the hybrid is pinned,
   Alice's direction is refused. Offers ordered strongest first (§5)
   avoid this.
   `binding` is a latch for the life of the record: once set it
   stays set until expiry or `reset`. `last_refreshed` and
   `last_suite` move under this rule: a refreshing session whose
   suite differs from an existing `last_suite` replaces it and emits
   `SuiteChanged`. A first suite after restoring an absent `last_suite`
   fills it silently (§7.5). Repeating the suite suppresses only
   `SuiteChanged`. On a
   pin with `binding` set, an unbound evidence
   session at or above the pin level keeps the record alive while
   reporting `BindingLost` each time.
4. **A refused session changes nothing.** If the verdict is `Refuse`,
   no state is read for learning and nothing is written. This rule
   takes precedence over lazy expiry: a record is deleted only when
   the session that finds it stale gets an `Accept` verdict.
5. **Expiry is lazy.** A record whose pin has not been refreshed for
   `max_age` is deleted when next seen on an `Accept` verdict. The
   `Expired` event carries the record's level and binding. If the
   expired record had `binding` and this session is unbound, the
   store emits `PostExpiryBindingLost`, a best effort finding that is
   always `Log` and never refused. If this session is below the old
   level, bound or not, it emits `PostExpiryBelowPrior`, also always
   `Log` and never refused: the peer may have genuinely downgraded,
   or the pin may have been starved on purpose. A bound session below
   the old level therefore produces `PostExpiryBelowPrior` but not
   `PostExpiryBindingLost`. The `Expired` event and the post-expiry
   findings are reported by every authenticated, observable session
   that finds the record stale, including one that is refused; only the
   deletion waits for an `Accept`. Until then each new session that
   finds the record stale reports them again.
6. **Capacity.** When `observe` is about to insert a record for a new
   peer into a full store, stale records are purged first. A live pin
   is never evicted; if the store is still full, the new peer simply
   does not get pinned and a `StoreFull` event says so. This capacity
   purge belongs only to `observe`; `restore` never purges stale
   records and has its own capacity rule in §7.5.
7. **`reset` deletes the record.** It is the audited per-peer forget,
   the answer to "this peer's history is wrong". The `Reset` event
   carries the record's level and binding. The implementations emit
   it only on removal, even for a stale record, without first emitting
   expiry events. Static pins are operator
   configuration, kept separately: they never expire, are not touched
   by `reset`, and a violation always refuses.
8. **Unobservable sessions.** A session is unobservable when the host
   knows the transport class cannot report which suite ran for any
   session of that class (for example a QUIC stack that hides the
   negotiated group). It is passed to `observe` as an unobservable
   session (`Session::unobservable`; the shared vector marker is
   `"unobservable": true`, with `suite` null and `binding_verified`
   false). It is a statement about the host's transport, not about the
   peer's offers, so it is not the same as an unbound session that
   reports no suite: that session is measured as level 0 and can
   produce `SuiteWeakened` against a live pin. Hosts MUST NOT report
   `None` for a transport class that can never report a suite. An
   unobservable session is handled as follows, in this order:
   * `SuiteUnknown` is emitted and governed by `on_unknown_suite`,
     exactly as for an unknown suite.
   * `BelowGlobalFloor` applies with level 0: refused whenever
     `global_min_pq_level` is above 0.
   * An unauthenticated unobservable session stops after the global
     findings and an `Unauthenticated` event (rule 1), as any other
     unauthenticated session does.
   * `BelowStaticPin` applies with level 0, and only to an authenticated
     unobservable session (an unauthenticated one has already stopped
     under rule 1): refused whenever the peer has a static pin above 0.
     A static pin is host-asserted, so an unobservable session cannot
     waive it.
   * The learned record is neither read nor written. A live pin is not
     weakened (no `SuiteWeakened`, `BindingLost`, or post-expiry
     finding), is not refreshed, and is not expired. An unobservable
     session never creates a pin, even when accepted.
   * A `TransportUnobserved` event is emitted last, with the session's
     time, `suite` null, and `binding_verified` false. It is an
     observation about the transport, not a finding about the peer.

   An unobservable session that names a suite or claims a binding is
   malformed. An interface SHOULD make such a session impossible;
   otherwise the implementation MUST reject the input.

   *Implementation note.* `Session::unobservable` in Rust,
   `Session.unobservable` in TypeScript and Python, and
   `SessionUnobservable` in Go have no suite or binding argument.

   The verdict is `Refuse` exactly when a finding refused: a global
   floor (`BelowGlobalFloor`), a static pin (`BelowStaticPin`), or
   `SuiteUnknown` with `on_unknown_suite` set to `Refuse`. With the
   default `on_unknown_suite` of `Log`, an unobservable session is
   refused only by a floor or a static pin. A refused session changes
   nothing. Dialer queries (§7.4)
   are computed from the stored record exactly as before; an
   unobservable session does not change them.

An earlier revision of this draft required several spaced
confirmations before the watermark could rise. Review showed that the
delay let an attacker launder evidence: during the delay a strong
session's evidence could be silently discarded, binding evidence could
be thrown away with it, and an attacker who only ever showed weak
sessions could keep the watermark shaped to the minimum. Evidence now
takes effect on first sight; the cost is that a single compromised
session sets the pin, which `reset` and static pins exist to correct.

### 7.3 Findings

| Finding | When | Default action |
|---|---|---|
| `BelowGlobalFloor` | session level below `global_min_pq_level` | Refuse, always |
| `BelowStaticPin` | authenticated session below this peer's static pin | Refuse, always |
| `SuiteWeakened` | live pin says the peer reached a higher level, and this session is below it, bound or not | Refuse |
| `BindingLost` | live pin says offers were bound and verified, this session is unbound | Log |
| `SuiteUnknown` | transport ran a suite the registry does not know, or could not report one | Log |
| `PostExpiryBelowPrior` | pin had expired and this session is below what it said, bound or not | Log, always |
| `PostExpiryBindingLost` | pin had expired with binding set, and this session is unbound | Log, best effort |

*Implementation note on audit order.* The core implementations
return all applicable findings. Any `Refuse` action makes the verdict
`Refuse`. They check `SuiteUnknown` then `BelowGlobalFloor`, stop for
an unauthenticated session after `Unauthenticated`, and otherwise
check `BelowStaticPin`. An unobservable session then ends with
`TransportUnobserved`. For the remaining cases the event order depends on the record.

- A live record can produce `SuiteWeakened` then `BindingLost`.
- A stale record produces `Expired`, then any `PostExpiryBelowPrior`
  and `PostExpiryBindingLost` findings, in that order.
- Refusal stops before mutation. On acceptance a stale record is
  removed. Learning may require a capacity purge. Its `Expired`
  events precede insertion and have no guaranteed order across peers.
  `StoreFull` leaves the verdict at `Accept`. Learning can emit
  `Raised`, `BindingPinned` and `SuiteChanged`, in that order.

The level fields on `BelowGlobalFloor` are `floor` and `actual`.
`BelowStaticPin` and `SuiteWeakened` carry `pinned` and `actual`.
`PostExpiryBelowPrior` carries `prior` and `actual`.

A verified binding does not exempt a session from `SuiteWeakened` or
`PostExpiryBelowPrior` (§7.2 rule 3).

Every audit event carries the peer, time, suite and binding flag.

*Implementation note.* The binding flag of a session event is `true`
exactly when the session is bound. Purge and reset events use the
affected peer, operation time, no suite and `false`.

The event kinds include a `Finding`,
which also records the action applied to it (`Log` or `Refuse`);
`Raised { from, to }`, when learning raises the pin level, including
a first positive level (`from` 0); `BindingPinned`, when
learning sets the `binding` latch, including a first
level-0 binding without a `Raised` event; `SuiteChanged { from }`, when a
refreshing session's known suite differs from `last_suite`, recorded
after `Raised` and `BindingPinned` and never fired by a refused
session, a suite the registry does not know, or the suite already
recorded (the session's own suite is the new value, so `from` names
the suite the pin had); `Expired`, `Reset`, `StoreFull`
and `Unauthenticated` as described in §7.2. Store maintenance events (expiry
during a purge, reset) carry no suite; their `Expired` and `Reset`
kinds do carry the record's level and binding. The audit trail reports
findings and store events; it is not a session log. An accepted session
that only refreshes `last_refreshed` produces no event, so the trail
cannot by itself answer when classical was accepted; hosts that need
that record must count sessions themselves. Counting classical,
hybrid, bound and unbound sessions for migration statistics is the
host's job, not the store's.

### 7.4 Dialer queries

Before connecting, a dialer that wants prevention can ask:

- `required_pq_level(peer, now)`: the lowest level an authenticated,
  observable session can run at without a level finding (`BelowGlobalFloor`,
  `BelowStaticPin` or `SuiteWeakened`), the maximum of the global floor, the live
  learned pin, and the static pin. Put it in the offer's
  `min_pq_level` to constrain a verified exchange. A legacy session
  without a binding still needs the host's own policy checks.
- `binding_expected(peer, now)`: whether this peer is expected to bind
  its offers. A dialer can skip transports that cannot carry the
  binding.

`pin(peer, now)` returns the live pin or nothing. An expired record
reads as absent. `binding_expected` is true exactly when the live
record has `binding` set.

*Implementation note on time.* The four ports use unsigned 64-bit
whole seconds. A day is 86,400 seconds. Times in the vectors, and
times, lengths and counts in the snapshot format, are unsigned 64-bit
values too. In a language without that type, a value of 2^63 or more
must not turn negative, for example in a check that a length fits the
remaining input. At `max(0, now − last_refreshed) ≥ max_age` a pin is
stale. This comparison uses elapsed time, so a deadline beyond the
largest timestamp cannot wrap. A query leaves the record intact. For
example, a record refreshed at 0 with `max_age = 10` is absent at 10
but visible to a later query at 9 if still stored. Hosts supply a
consistent clock across calls and restarts (§7.6). A qualifying
refresh takes the greater of the old and session times. The last
qualifying call in serialized order supplies `last_suite`, even on a
tie. A verified lower-level session can set the binding latch without
refreshing the time or suite.

### 7.5 Persistence

`iter` exposes all records and `restore` loads them back, for hosts
that want protection to survive a restart. `restore` rejects a record
the store could never have produced: a level above 5, or a record with
level 0 and no binding. It also rejects a record for a new peer when the
store is already at capacity. Replacing an existing peer's record does
not increase occupancy and is not rejected for capacity.

`restore` keeps `last_refreshed` as stored, also when it is ahead of
the host's clock. A host can start before its clock is right: a board
without a battery clock starts in 1970 until its time service answers.
If the record were rejected, or its time moved back to such a clock,
the peer would lose its protection, at once or when the clock is
corrected. Keeping the stored time errs on the strict side. The pin
lasts until the clock has passed that time by `max_age`, and `reset`
removes it earlier.

*Implementation note.* A successful individual restore replaces the
whole record silently. A rejected restore leaves the store unchanged.
The implementations isolate pin state from later changes to imported
or exported values. Serialize iteration with other calls (§7.6) and
process the audit event returned by a successful `reset`.

The optional [PICRPINS v1 snapshot
format](../tests/vectors/README.md#pin_snapshotjson) stores records
with string keys. File readers keep every timestamp as stored too. They
count the records that are ahead of the clock, so that the host can warn
its operator. Hosts supply policy and static pins separately.

`restore` never purges stale records. For a new peer, its capacity
check counts every record already present, including stale records
that lazy deletion has not yet removed. Therefore a full store rejects a
restored record for a new peer even when a stale occupant exists; only
`observe` performs the capacity purge described in §7.2 rule 6.

`last_suite` is optional on restore: a record exported before it
existed has none, takes the suite of its next refreshing session
silently, and a value the registry does not know is kept as stored and
only compared later. It is not used to accept or refuse a session: a
forged value can mint a `SuiteChanged` audit entry by naming a false
old suite, or suppress one by naming the suite of the next refreshing
session, but cannot itself change the verdict. Otherwise `restore`
trusts the storage it reads from; anyone who can write it can lower
pins (see §9).

### 7.6 Host obligations

- Serialize all calls on one store, not only `observe` calls for one
  peer. The store is not internally synchronized, and `observe` can
  purge other peers' records when the store is full, so per-peer
  locking is not enough.
- Supply a clock that does not go backwards, including across
  restarts. The store treats backwards time as no time passing. A
  clock that jumps forward expires pins early, and a far future
  timestamp makes a pin last until the clock catches up; the store
  cannot detect either. Where possible, start after the time service
  has set the clock. Restored pins survive a start with a clock that is
  behind (§7.5), but a pin that is first learned at such a time carries
  it and can expire as soon as the clock is corrected.
- Persist pins through `iter` and `restore` if protection should
  survive a restart. The default peerstore of py-libp2p 0.8.3 is in
  memory and keeps at most 1000 peers (`max_peers` in
  `libp2p/peer/peerstore.py:151`), so it is no place for pins; the
  package also has a persistent peerstore (`libp2p/peer/persistent/`).
- The host MUST persist or otherwise process the audit events
  returned by `observe` before acting on its verdict. Post-expiry
  findings are one shot once an `Accept` verdict consumes the expired
  record.
- Report what actually ran. If a session's transport can say which
  suite was negotiated but did not, report `None`: the store treats
  it as unbound and unknown, which is level 0 and is never evidence.
  If the transport class can never say which suite ran, pass the
  session as unobservable (§7.2 rule 8) instead; reporting `None` for
  such a class refuses honest pinned peers with `SuiteWeakened`.
  Call `observe` only when the transport authenticated the peer
  identity, and make a bound session only from the proof that
  `verify_binding` returns, never from offer contents.
- Pass every authenticated session on every enabled transport to
  `observe`, as unobservable (§7.2 rule 8) when the transport class
  cannot say which one ran. A transport whose sessions never reach
  `observe` MUST be treated as unguarded: the global floor, static
  pins and learned pins do not apply to it, and the host MUST NOT
  describe it as protected. A host that needs those guarantees
  disables the transport or adds an observation hook. When a local
  stack, role and configuration cannot report a suite, rule 8 applies.
  A capable path missing a result for one session reports a missing
  suite instead. Preserve a reported numeric id even if it is unknown
  to the registry. A path that cannot measure a suite cannot enforce a
  learned level.
- Hold an unauthenticated session against the pins of the peer that it
  claims. The store checks such a session against no pin (§7.2 rule 1),
  but a network stack can hand the connection to the application under
  the identity that it claims, and an attacker can claim any identity. A
  host that keeps an unauthenticated session open MUST itself hold that
  session against the pins of the claimed peer, as a session of level 0
  without a binding: `BelowStaticPin`, and for a live pin
  `SuiteWeakened` and `BindingLost`, apply with their usual actions,
  and nothing is written.

## 8. Threat model

Active network MITM: drop, modify, reorder, replay, inject. Cannot
break primitives. Carried over from v0.1 where still true:

- T1. **Directionality**: guarantees are per-direction; state
  explicitly who is protected in each direction.
- T2. **Partnering precondition**: no authentication, no downgrade
  guarantee. Transports without transcripts cannot prove BP-C against
  an active MITM; only BP-P fits.
- T3. **Control-flow attacks**: the attacker does not corrupt bytes,
  it causes a different handshake to run (004 §3). The check must
  live in the shared negotiation layer below all suite code.
- T4. **Post-authentication negotiation deletion** (Terrapin shape):
  the binding window is every message that influences the mode, not
  just the handshake.
- T5. **Parameter-strength stripping** (KNOB shape): suite
  identifiers MUST commit to parameter sizes; a suite label hiding
  weak parameters is a downgrade surface.
- T6. **Withholding** (BP-P): attacker cannot forge bulletins but can
  delay them, forcing use of older weaker state. Mitigated by
  serial-gap audit detection, not cryptography.
- T7. **Member-set manipulation**: in multi-peer settings, steering
  negotiation toward weak cohort members. Out of scope for 1:1 but
  MUST be documented for group extensions.
- T8. **Weakened vs broken** [AR18]: audit records distinguish "the
  peer ran weaker cryptography" from transport failure; "non-
  preferred but acceptable" still passes `verify` if it is what
  `expected` computed.

New since v0.1, and answered by construction:

- T9. **Offer replay.** There is no nonce to exhaust; freshness is
  the transcript's job (§4, §6).
- T10. **Store poisoning by unauthenticated peers.** Sessions whose
  identity was not authenticated read and write no per-peer state
  (§7.2 rule 1).
- T11. **Store exhaustion.** Identities are cheap; the capacity rule
  never evicts a live pin and reports `StoreFull` instead (§7.2 rule
  6). See §9 for the residual attack.

Out of scope, unchanged: endpoint compromise, honest weak peers,
traffic analysis, implementation bugs.

## 9. Security considerations

What PICR claims:

- **Pinned-peer enforcement by default, within the granularity of
  `pq_level`.** An authenticated, observable session below a live
  learned level produces `SuiteWeakened` and is refused by default,
  also when its offers were bound and verified. A change within a level does
  not trigger `SuiteWeakened`. The post-expiry findings
  are best effort because a capacity purge can remove the expired record
  first, leaving only the purge's `Expired` event.
- **Detection where evidence is less specific.** Unknown-suite and
  binding-loss findings log by default. Additional prevention is
  available through static pins and `Refuse` actions on those
  individual findings. Static pins refuse applicable violations even
  on first contact. Using `required_pq_level` as the offer's minimum
  constrains a verified exchange.
- **Per-handshake correctness.** `verify` catches any session where
  the transport negotiated something other than what both
  authenticated offers imply, before application data.

What PICR does not claim:

- **Learning before first contact.** Without prior evidence, the
  learned store cannot distinguish stripping from an honest peer
  that never offered stronger cryptography. A binding check and
  operator floors can still apply (§1).
- **No post-quantum identity.** Identity is only as strong as the
  transport's authentication. libp2p peer IDs are classical
  signatures today, so a future quantum attacker could impersonate a
  peer. PICR protects key exchange against harvest now, decrypt later;
  it does not make identity post quantum.
- **Coverage depends on where the host can hook in.** In py-libp2p,
  QUIC, WebTransport and WebRTC sessions skip the security upgrader,
  so an upgrader-only integration does not cover them. Before version
  3.15, Python's `ssl` module cannot report the negotiated group, so TLS
  sessions there are unobservable (§7.2 rule 8): unknown for floor/policy
  purposes, never positive evidence, and not a learned-pin weakening
  measurement.
- **Downgrade within a PQ level is not a finding.** Floors are in
  `pq_level`, not in fine-grained strength. A measured move from a live level 5
  pin to a level 1 suite is caught, bound or not; a move between two suites at
  the same level, including hybrid to PQ-only at that level, is not
  refused or flagged as a weakening finding (Q1). On a qualifying
  refresh, `SuiteChanged` records a change between two recorded ids.
  A refusal, a session without evidence or the first suite adopted
  after restoring an absent `last_suite` produces no such event.
  An attacker who can run a qualifying session can influence the
  trail. The same applies
  to storage: `last_suite` is not used to accept or refuse a session,
  so a forged value on restore can mint or suppress `SuiteChanged`
  audit entries but cannot itself change the verdict (§7.5).

Known weaknesses:

- **Decay.** An attacker who can keep strong evidence from completing
  for `max_age` lets the pin expire. Default refusal makes the attack
  visible while the pin is live, but after expiry the applicable
  post-expiry findings are log-only. Other policy checks still apply.
- **Filling the store.** A new authenticated peer gets a record
  only on accepted evidence and only if space remains after any
  capacity purge. A verified classical session can create a
  binding-only record. An attacker who completes such
  sessions under many identities can fill the store and keep new
  honest peers from being pinned. Live
  pins are never evicted, so existing protection is kept. An
  implementation SHOULD NOT rescan a full store on every new peer
  when no record can have expired yet; keeping the earliest possible
  expiry time as a lower bound makes that check constant time (the
  reference code does this, see `docs/benchmarks.md`).
- **Cross-transport binding lockout.** A binding pin plus
  `on_binding_lost = Refuse` plus keying by peer alone can lock out
  an honest peer whose transports differ in binding support. Key by
  `(peer, transport)` to avoid it.
- **Clock jumps forward.** The store cannot tell a jump from real
  time passing; it expires pins early.
- **Far future timestamps.** A session or restored pin stamped far in
  the future makes the pin last until the clock has passed that time by
  `max_age`. The store accepts both. File readers report how many
  records are ahead of the clock, and `reset` removes such a pin.
- **A clock that is behind.** Stored pins keep their time and stay in
  force, but a pin that is first learned then can expire as soon as the
  clock is corrected (§7.6). The peer is then a first contact again.
- **PICR version rollback is unsolved.** A `Session` carries no PICR
  or binding profile version, so a future v3 peer forced back to v2
  produces sessions that look identical to honest v2 sessions. D4
  names the problem; nothing here solves it.
- **Restore trusts storage.** Anyone who can write the persisted pins
  can change them.

## 10. Test vectors

The tables in §§10.1–10.3 are normative. Section 10.4 indexes cases
from the previous draft. The same v0.2 cases, plus pin
store sequences (`pin.json`) and the standard table of §3
(`standard_registry.json`), are exported as language neutral JSON in
`tests/vectors/`. A conforming implementation should run all of them.
Four implementations do today: `impl/picr-core` (Rust, the
reference), `impl/picr-py` (Python), `impl/picr-go` (Go) and
`impl/picr-js` (TypeScript). `tools/difftest.sh` replays random pin
store, negotiation and offer decode cases recorded from the Rust code
through the Python, Go and TypeScript ports. If the JSON and this text ever disagree, this text wins
and the JSON is a bug.

The [vector index](../tests/vectors/README.md) also covers separate
compatibility tests for file snapshots and the experimental Noise
carrier. The ClientHello and multistream fixtures test the harness.

### 10.1 Offer encodings

Example registry for the negotiation vectors below. This is an
example table for the vectors, not the standard table of §3; 0x0301 is
not an assigned codepoint and appears here only so the vectors have a
level 5 PQ-only suite to select:

| Suite id | Attributes | Example meaning |
|---|---|---|
| 0x001d | pq_level 0, not hybrid | X25519 (classical) |
| 0x11ec | pq_level 3, hybrid | X25519MLKEM768 |
| 0x0301 | pq_level 5, not hybrid | a PQ-only level 5 suite |

Encoding is `u16 version || u8 min_pq_level || u8 n || n x u16 id`,
big-endian. All vectors below were computed by hand from that layout
and cross-checked against `Offer::encode` in `impl/picr-core`.

| # | Offer (version, min_pq_level, suites) | Hex | Bytes |
|---|---|---|---|
| E1 | v2, min 0, [0x11ec, 0x001d] | `0002000211ec001d` | `00 02` `00` `02` `11 ec` `00 1d` |
| E2 | v2, min 3, [0x11ec] | `0002030111ec` | `00 02` `03` `01` `11 ec` |
| E3 | v2, min 5, [0x11ec, 0x11ed, 0x001d] | `0002050311ec11ed001d` | `00 02` `05` `03` `11 ec` `11 ed` `00 1d` |
| E4 | v2, min 0, [0x001d] | `00020001001d` | `00 02` `00` `01` `00 1d` |
| E5 | v2, min 0, 64 suites 0x0000 to 0x003f | `00020040` + `0000` `0001` ... `003f` | 132 bytes, the `n_suites` boundary |

E3 deliberately includes 0x11ed, an id not in the example registry:
unknown ids are legal in an offer.

E5 in full:

```
000200400000000100020003000400050006000700080009000a
000b000c000d000e000f00100011001200130014001500160017
00180019001a001b001c001d001e001f00200021002200230024
00250026002700280029002a002b002c002d002e002f00300031
00320033003400350036003700380039003a003b003c003d003e
003f
```

### 10.2 Decode rejections

| Input (hex) | Defect | Result |
|---|---|---|
| `00020000` | n_suites = 0 | `NoSuites` |
| `00010001001d` | picr_version = 1 | `UnsupportedVersion(1)` |
| `00020601001d` | min_pq_level = 6 | `MinPqLevelOutOfRange(6)` |
| `00020041` | n_suites = 65 (rejected before any suite is read) | `TooManySuites(65)` |
| `0002000211ec11ec` | duplicate suite id | `DuplicateSuite(0x11ec)` |
| `00020001001dff` | one trailing byte | `TrailingBytes` |
| `0002000100` | truncated suite id | `Truncated` |

### 10.3 `expected` and `verify`

Offers are written `(min_pq_level, [suite ids in preference order])`.
Registry is the example table above; `floor` in each row is
`max` of the two `min_pq_level` values.

| # | Initiator offer | Responder offer | floor | Result |
|---|---|---|---|---|
| N1 | (0, [0x0301, 0x11ec, 0x001d]) | (0, [0x0301, 0x11ec, 0x001d]) | 0 | 0x0301 |
| N2 | (0, [0x11ec, 0x0301, 0x001d]) | (0, [0x0301, 0x11ec]) | 0 | 0x11ec |
| N3 | (0, [0x11ec, 0x0301, 0x001d]) | (4, [0x0301, 0x11ec, 0x001d]) | 4 | 0x0301 |
| N4 | (0, [0x9999, 0x11ec]) | (0, [0x11ec]) | 0 | 0x11ec |
| N5 | (0, [0x001d]) | (0, [0x11ec, 0x001d]) | 0 | 0x001d |
| N6 | (0, [0x11ec]) | (0, [0x001d]) | 0 | `NoMutualSuite` |
| N7 | (0, [0x001d, 0x11ec]) | (4, [0x001d, 0x11ec]) | 4 | `NoMutualSuite` |
| N8 | (4, [0x11ec, 0x0301]) | (0, [0x11ec, 0x0301]) | 4 | 0x0301 |
| N9 | (0, [0x11ec, 0x11ec]) | (0, [0x11ec]) | n/a | `InitiatorMalformed(DuplicateSuite)` |

Notes on the interesting rows:

- N2: the responder prefers 0x0301, but the initiator's order decides
  and 0x11ec comes first in I's list. Both sides still got a suite at
  or above their floors.
- N3 and N8: the floor is the larger of the two `min_pq_level`
  values, so the level 4 minimum skips the level 3 hybrid even though it
  is first in the initiator's order.
- N4: the initiator runs a newer registry that knows 0x9999; the
  responder's (the example table) does not, so the responder never
  offers it. 0x9999 is in only one offer and cannot match.
- N5: with floor 0 a classical suite is a legitimate `expected`
  result; whether it is acceptable is the pin store's call, not
  `expected`'s.
- N7: floor 4 excludes both the level 0 classical and the level 3
  hybrid, leaving nothing.

`verify` cases:

| # | `expected` | `actual` reported by transport | Result |
|---|---|---|---|
| V1 | 0x0301 | 0x0301 | Ok(0x0301) |
| V2 | 0x0301 | 0x11ec | `Mismatch { expected: 0x0301, actual: 0x11ec }` |
| V3 | `NoMutualSuite` | any | abort, `NoMutualSuite` |

### 10.4 Retired v0.1 vectors

The v0.1 catalogue in draft-v0.1.md §10 is replaced as follows:

- **Retired outright**: V2 (no transmitted selection exists), V3
  (no nonce or epoch; offer freshness is the transcript's job), V4
  (no suite-id floor field; every field is fixed width and decode rejections
  are covered by §10.2), V10 (no `policy_epoch`), V19 (no
  `rank_policy_id`; offer order is preference and any order is
  valid).
- **Replaced by the pin store**: V5, V9 and V18 map to
  `SuiteWeakened` for observable sessions below a live pin, bound or not; V20 (classical first
  contact) is accepted with no finding, since nothing is pinned yet;
  V21 maps to `PostExpiryBelowPrior`; V22 holds because the pin only
  moves on evidence, never with the clock;
  conformance tests for them belong in `tests/` against `PinStore`.
- **Still conceptually valid, restated**: V1 (strip the strongest
  suite; `expected` selects the next mutual suite, see N-series), V6
  (KEM re-encapsulation, needs a crypto transport harness), V7
  (forged offers fail because offers must be transcript-bound), V8
  (non-optimal actual suite, see V2 above), V11 (encoding injectivity
  and trailing-byte rejection, see §10.1 and §10.2), V12 (transport
  reports a suite outside the offers, `verify` mismatch), V13
  (suite outside the intersection or below the floor is never
  selected, see N6 and N7), V14 (post-authentication deletion, a
  binding-profile property), V15 (parameter-strength stripping, T5),
  V16 (stale-serial bulletin replay, a BP-P property), V17 (forced
  transport escape, still a known-fail documentation item).

## 11. Open questions

The v0.2 redesign note left five questions. The fourth review decided
the first four and kept the current rules. Research notes
[019](../docs/research/019-pin-policy-choices.md) (Q1 to Q3) and
[017](../docs/research/017-suite-retirement.md) (Q4) give the
counterexamples and the experiments.

- **Q1. A move from hybrid to PQ only at the same level is not a
  finding.** It is no downgrade against a quantum attacker, but it
  drops the classical safety net if the PQ scheme breaks. The store
  cannot tell an attack from an honest change of path, and the
  `last_suite` it would compare can be missing or forged on restore.
  `SuiteChanged` records the move only when both sessions were at or
  above the pin level, so a missing event proves nothing. A host that
  requires a classical component checks the construction that ran at
  every admission, also on first contact and for bound sessions. A
  level cannot express that rule.
- **Q2. Any verified binding on a known suite sets `binding`, also on
  a classical one.** Otherwise a peer that runs only classical suites
  loses the evidence that its offers were once bound, and a later
  unbound session produces no `BindingLost`. The cost is that a level
  0 record can carry a binding, so cheap identities can fill the store
  with such records (§9). A verified binding of a narrow offer, such
  as one that lists only Noise, says nothing about an earlier choice
  between Noise and TLS. So the binding sets the latch but does not
  exempt the session from the learned level (§7.2 rule 3); the Go
  test `TestRealTLSHybridPinMakesLaterBoundNoiseRefuse` shows the
  refusal.
- **Q3. One `max_age` per store.** A lifetime that grows with the
  number or frequency of sessions gives a new pin little protection,
  and fast retries could buy a long one. A long silence of an
  important peer is what static pins are for. Changing `max_age`
  reinterprets the stored times: shortening it can expire many pins at
  once.
- **Q4. The registry gets no "deprecated" flag.** A flag that changes
  `expected` at one peer breaks the agreement of §3: with both offers
  `[old, new]`, one table would pick `old` and the other `new`, and
  honest verification fails. Withdrawing a suite is local policy:
  remove it from the transport configuration and from the offer, and
  refuse it at admission, also on first contact and for bound
  sessions. Keep the pins. A pin records what ran, not a permission to
  run it again.

Still open:

- **Q5.** How should PICR and binding profile versions be pinned?
  `Session` carries neither, so a peer forced to an older PICR
  version is not detected (§9). Research note
  [018](../docs/research/018-version-continuity.md) proposes one
  verified mode per pin and a table of allowed successors. That needs
  a binding profile that authenticates its mode, so it waits until a
  second version exists.

## References

- [BBF+16] Bhargavan, Brzuska, Fournet, Green, Kohlweiss,
  Zanella-Béguelin, "Downgrade Resilience in Key-Exchange Protocols",
  IEEE S&P 2016, eprint 2016/072.
- [DS15] Dowling, Stebila, "Modelling Ciphersuite and Version
  Negotiation in the TLS Protocol", ACISP 2015.
- [BFG19] Brendel, Fischlin, Günther, "Breakdown Resilience of Key
  Exchange Protocols", ESORICS 2019.
- [BCK23] Badertscher, Ciampi, Kiayias, "Agile Cryptography: A
  Universally Composable Approach", TCC 2023, eprint 2022/1367.
- [AR18] Alashwali, Rasmussen, "What's in a Downgrade? A Taxonomy of
  Downgrade Attacks in the TLS Protocol and Application Protocols
  Using TLS", ATCS 2018 (SecureComm 2018 workshop), arXiv:1809.05681.
- RFC 10024 (IANA TLS Supported Groups 4587-4589:
  SecP256r1MLKEM768, X25519MLKEM768, SecP384r1MLKEM1024; the §3
  hybrid codepoints).
- RFC 9420/9750 (MLS), RFC 9171-9173 (BP/BPSec),
  draft-burleigh-dtnwg-dtka-02 (expired individual draft, 2018).
- libp2p specs #727/#716/#446, py-libp2p #1310 (see 004); go-libp2p
  #142 (learned-floor rollback breakage, see 011).
- Tanchev, Self-Auth-DTN (see 006).
- RFC 6797 (HSTS), RFC 7469 (HPKP), draft-perrin-tls-tack-02 (TACK),
  RFC 6962/9162 (CT); see 009 for the full prior-art survey.
