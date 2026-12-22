# PICR Specification, draft v0.1

**Superseded by [draft v0.2](draft-v0.2.md). This draft replaced draft-v0.md. Design decisions here
are backed by the analyses in `docs/research/` 003 to 009; unresolved
items are marked `[OPEN]` and listed in §11.**

This draft restructures v0 around what the research phase established:
the migration state machine is the protocol, the wire record is plumbing,
and downgrade protection is three separate properties that must not be
conflated.

---

## 1. Scope

PICR specifies how two peers negotiate a cryptographic suite, and how an
ecosystem migrates suites over time, such that an active network adversary
cannot silently force weaker cryptography than both peers would have
chosen. It is a framework in the Noise sense: a record format, a
verification invariant, per-transport binding profiles, and a migration
state machine. It is not a wire protocol for any single transport.

Non-goals unchanged from v0: no new primitives, no TLS internals, no PKI.

## 2. Terminology and formal grounding

Following Bhargavan, Brzuska, Fournet, Green, Kohlweiss, Zanella-Béguelin
[BBF+16] and Dowling-Stebila [DS15] (see 005-formal-models.md for exact
definitions):

- **`Nego(cfg, cfg')`**: the suite that would be negotiated absent an
  adversary, given both configurations.
- **Downgrade security**: a session is downgraded when it completes in a
  mode weaker than `Nego` of the honest configurations.
- **Negotiation correctness**: no peer accepts a suite it did not offer
  or that violates its own policy.

PICR separates three properties that v0 blended (following 003-mls):

- **A. No-confusion**: the two peers cannot end up believing they
  negotiated different parameters. Achieved by making the selection an
  input to key derivation.
- **B. No-substitution (optimality)**: the negotiated suite is the best
  mutually supported one under the declared ranking policy.
- **C. No-regression**: a peer cannot be walked back to weaker
  cryptography over time. Achieved only by cross-session state.

Properties A and B are per-handshake; C is inherently cross-session and
is the part no prior formal framework covers (005 §5).

## 3. Design principles (theorems we stand on)

- **D1. Negotiation inputs must be inside whatever the protocol
  authenticates.** [DS15 Thm. 1] reduces negotiation security to
  authentication security under exactly this precondition. This is a
  property, not a wire format: P2 in v0 is restated as "all negotiation
  inputs are covered by the authenticator, with hash continuity across
  retries".
- **D2. The selection must be a key-derivation input, not a signalled
  claim.** MLS achieves no-confusion without any sentinel because the
  suite feeds the key schedule (003 §4.1). A transmitted `PicrSelection`
  asserting "we agreed on X" is attack surface, not evidence.
- **D3. Ordered offers plus a floor are mandatory, not optional.**
  [BBF+16 §3] allows `Nego` to be set-valued; with a set-valued `Nego`
  and no floor, stripping to any mutually supported weak suite is not a
  downgrade by definition. Ordered offers plus a floor is PICR's response
  to that, not something the paper itself mandates (005 §1.1).
- **D4. Version downgrade is a separate problem.** Meta-negotiation
  cannot be protected by the transcript of the version being negotiated
  away from; it needs a signal the fallback version authenticates, or
  out-of-band pinning [BBF+16 Def. 14/Thm. 11].
- **D5. Downgrade protection is directional.** [BBF+16] `DP` is a
  predicate on ordered (local, peer) pairs. Per-direction floors are the
  default in the model, not a hack.
- **D6. Breakdown resilience is a separate property.** Hybrid combiners
  protect against primitive failure [BFG19]; nothing about them prevents
  downgrade. PICR needs both, proved separately.

## 4. The negotiation record

One record type only. v0's `PicrSelection` is removed: the selection is
recomputed, never transmitted (004 §9.1).

```
PicrOffer {
  picr_version      : u16          // meta-negotiation, see §7.4
  rank_policy_id    : u16          // which ordering semantics, see §4.1
  suites            : [SuiteId]    // ordered, strongest first, per policy
  floor             : SuiteId      // minimum acceptable, see §4.2
  capabilities      : bitmap       // hybrid-ok, pq-only-ok, extensions
  policy_epoch      : u64          // monotone per issuer, see §4.3
  nonce             : bytes        // replay defence, >= 16 bytes
}
```

The offer MUST be covered by the peer's identity credential (signature or
transcript binding per the binding profile, §6). The canonical encoding
MUST be injective: uint16 length-prefixed fields in preference order,
never sorted, never concatenated raw (the `['ab','c']` / `['a','bc']`
collision is conformance vector V11).

### 4.1 rank_policy_id

Suite ordering is policy input, not a property of the suite. Hybrid vs
pure-PQ is the normal incomparable case: classical-assumption
conservatism vs confidentiality-only are both defensible rankings. The
policy id makes the ranking explicit so implementations cannot silently
disagree (003, Implications §4).

Each `rank_policy_id` MUST define a total order over the suites it
covers. The incomparability between hybrid and pure-PQ is resolved by
*choosing a policy*, not left inside one; a partial order would make
"is this suite at or above the floor" undefined. Consequences:

- An offer's `suites` list MUST be sorted strongest first under its own
  declared policy. An offer that is not is malformed and MUST be
  rejected (vector V19). Without this rule a peer could declare one
  policy and order its list by another.
- "Suite s satisfies floor f" means s is not ranked below f under the
  policy in question.

Registry of initial policies TBD `[OPEN]`.

### 4.2 floor

Floor describes *will*; capabilities describe *can*. They are separate
fields deliberately (003): a floor MUST NOT be satisfiable by advertising
alone. The floor travels inside the signed canonical offer; a separately
transported floor is the Terrapin shape (004 §9.5). Floors are
directional per D5.

### 4.3 policy_epoch

Monotone per issuer. Verifiers MUST compare against the last accepted
epoch, not merely authenticate the current one; "the epoch is just an
integer" is a live failure mode (003, citing the MLS resync analysis).

## 5. The recompute-and-compare predicate

The core mechanism, replacing any transmitted selection (004 §4.5, §9.1):

```
expected(I, R) =                      // I = initiator offer, R = responder offer
    for s in I.suites, in order:      // strongest first under I.rank_policy_id
        if s in R.suites
           and s satisfies I.floor under I.rank_policy_id
           and s satisfies R.floor under R.rank_policy_id:
            return s
    return NONE                       // no mutually acceptable suite: abort

actual == expected  or  abort before first application data
```

`expected` is a function of the two authenticated offers only, so both
peers compute the same value. Design choices, stated so they can be
argued with:

- **Initiator's ranking picks.** When the two policies disagree about
  order, the initiator's order decides. Each side is still protected by
  its own floor, evaluated under its own policy, so neither side can be
  pushed below what it declared acceptable. The responder's
  disagreement about order is about preference above its floor, not
  about safety. (Alternative: abort when the policy ids differ. Simpler
  to analyse, worse for interop during migration. `[OPEN]`)
- **Learned per-peer floors are not in `expected`.** The floors in the
  offers are each side's declared will. The floor a peer has *learned*
  about the other side (§7) is local state the other side never sees, so
  it cannot be part of a shared computation. After `expected` passes,
  each side checks the result against its learned floor for this peer
  and applies the state machine verdict (REFUSE or DEGRADE_LOG). This
  answers 007 OQ-B: only the offer needs integrity; learned floors are
  local.

Normative requirements:

- R1. Each peer's full ordered offer MUST appear in an authenticated
  message; both directions MUST be covered before any application data.
- R2. The advertised offer MUST equal what was actually offered on the
  wire. An implementation proposing lazily or a subset voids the check
  (conformance vector V12).
- R3. The initiator MUST check before sending anything it would regret;
  the responder checks when both offers are in hand (004 §4.5 timing
  asymmetry).
- R4. A present-but-malformed binding MUST abort in every policy mode.
  An absent binding is indistinguishable from a legacy peer and MUST be
  a named policy state, never silent.
- R5. The negotiated suite MUST be an input to session key derivation
  (D2). Where the transport already does this, PICR inherits it for free.

## 6. Binding profiles

PICR does not specify one wire encoding. It specifies the invariant (R1,
R5) and per-transport profiles:

- **BP-T (transcript-covered)**: transports with extensible authenticated
  handshake payloads (Noise `NoiseExtensions`, TLS extensions, QUIC
  transport parameters). The offer rides inside; stripping breaks the
  transcript. Reference: libp2p noiseHFS design (004 §4), the only
  existing implementation of this profile.
- **BP-C (post-hoc confirm)**: transports where the offer cannot ride in
  the handshake. Offers exchanged in plaintext, then restated and verified
  inside the authenticated channel before first application data.
  Confidentiality is preserved iff the abort precedes application data;
  handshake metadata leakage and abort-loop denial of service are out of
  scope for this profile and MUST be documented per transport.
- **BP-P (pre-positioned)**: non-interactive settings (DTN, mesh,
  store-and-forward). Signed capability bulletins with monotone serials,
  valid_from/valid_to windows, dual-carry migration (006 §6). Rollback
  resistance via serial monotonicity; freshness is bounded by bulletin
  lifetime, not a round trip.

v0's pattern P4 (hash commitments) is dropped: it adds no class beyond
these three (005 §6.1).

## 7. The migration state machine

The core protocol. Full semantics in 008-migration-state-machine.md;
normative summary:

This is per-peer trust-on-first-use pinning, the same idea as HSTS
applied to suites. The idea is not new and we do not claim it is; the
known ways pinning fails (HPKP lockout, first-contact exposure, expiry
attacks) shape the rules below. See 009-prior-art-pinning.md.

- Per-peer records: state ∈ {DISCOVER, HYBRID, PQ_ONLY, DEGRADED},
  floor, floor source (STATIC or LEARNED), bounded observation log,
  refresh timestamp, policy epoch.
- Evidence is asymmetric (008 §2). Upward evidence (an authenticated
  handshake at a stronger suite) is unforgeable. Downward evidence is
  indistinguishable from stripping and MUST NOT change state; it is
  logged only. v0's CLASSICAL state is removed for this reason.
- Elevation requires authenticated upward evidence, `hysteresis_n`
  times (default 1). Hysteresis exists for fleets behind one identity,
  not as an attacker defence (008 §6.1).
- PQ_ONLY requires the peer's own authenticated floor excluding hybrid.
  There is no clock-driven transition: ending a migration window is an
  operator change to the global or static floor, made deliberately and
  logged. A floor raised without evidence from the peer is how HPKP
  locked operators out.
- STATIC floors (operator configured, like the HSTS preload list) apply
  from first contact and never decay. LEARNED floors expire after
  `max_age` without refresh; every authenticated handshake at or above
  the floor refreshes them.
- Regression below a learned floor is always visible: REFUSE or
  DEGRADE_LOG per policy, never silent. Regression observed through
  authenticated capability channels is never a network attack (only the
  peer's own signature can narrow capabilities, 003 §6); it is a policy
  event triggering identity-continuity re-verification.
- Operators MUST have an audited per-peer reset to DISCOVER.
- Every transition emits an audit record. The audit trail is load-bearing,
  not optional (008 §8): it is the forensic answer to "when did we accept
  classical with peer X, and why", the detector for the expiry-then-strip
  attack (008 §7), and the measurement data for ecosystem migration
  progress.

The formal justification (005 §6.4): a per-handshake proof does not
compose into migration security. An adversary presenting classical-only
peer configurations forever keeps every individual handshake
"downgrade-secure" relative to the observed config while the ecosystem
never migrates. Cross-session state is the only distinguisher of attack
from legitimate old devices. This composition, per-handshake downgrade
security over time, is the actual research contribution of PICR; nothing
in the formal literature covers it (005 §5).

### 7.4 PICR's own version

`picr_version` is meta-negotiation (D4): the record format's own version
cannot be protected by the transcript it helps form. Options: pin out of
band, or a sentinel authenticated by the older PICR version. `[OPEN]`
until the first implementation teaches us which is deployable.

## 8. Threat model

Active network MITM: drop, modify, reorder, replay, inject. Cannot break
primitives. Additions since v0:

- T1. **Directionality**: guarantees are per-direction; state explicitly
  who is protected in each direction.
- T2. **Partnering precondition**: no authentication, no downgrade
  guarantee. Transports without transcripts cannot prove BP-C against an
  active MITM; only BP-P fits.
- T3. **Control-flow attacks**: the attacker does not corrupt bytes, it
  causes a different handshake to run (004 §3). Prologue binding and
  hash commitments fail against this shape; the check must live in the
  shared negotiation layer below all suite code.
- T4. **Post-authentication negotiation deletion** (Terrapin shape): the
  binding window is every message that influences the mode, not just the
  handshake.
- T5. **Parameter-strength stripping** (KNOB shape): suite identifiers
  MUST commit to parameter sizes; a suite label hiding weak parameters is
  a downgrade surface.
- T6. **Withholding** (BP-P): attacker cannot forge bulletins but can
  delay them, forcing use of older weaker state. Mitigated by serial-gap
  audit detection, not cryptography.
- T7. **Member-set manipulation**: in multi-peer settings, steering
  negotiation toward weak cohort members. Out of scope for 1:1 but MUST
  be documented for group extensions.
- T8. **Weakened vs broken** [AR18]: vectors record which one a violation
  is; "non-preferred but acceptable" still fails conformance.
- Out of scope, unchanged: endpoint compromise, honest weak peers,
  traffic analysis, implementation bugs.

## 9. What we do not claim

Honesty section, because the marketing version of this space is crowded:

1. Perfect downgrade prevention is impossible during migration: stripping
   is indistinguishable from honest weakness (007 §2). PICR provides
   prevention where floors allow, detection-with-abort where they do not,
   and nothing where there is no shared state.
2. Strict modes trade availability for confidentiality. Abort loops are a
   denial of service PICR does not solve.
3. BP-P freshness is bounded by distribution latency; withholding is
   detectable, not preventable.
4. Per-handshake security does not compose into migration security by
   itself; the state machine is required, and its parameters (hysteresis,
   max_age) are policy, not constants.
5. Per-peer learned floors are not a new idea. HSTS, HPKP, TACK and SSH
   known_hosts all pin something learned on first contact (009). What
   PICR may add is a formal treatment of how per-handshake downgrade
   security composes with learned floors over a migration; that claim
   stands or falls on the formal work, which does not exist yet.
6. An attacker who can block a relationship for longer than `max_age`
   can wait out a learned floor and strip the next handshake. PICR
   detects this in the audit log; it does not prevent it.

## 10. Conformance vectors

Catalogue lives in `tests/`. Current list (sources in parentheses):

- V1 strip strongest suite from offer → fail or negotiate ≥ floor
- V2 (removed in v0.1: selection is no longer transmitted)
- V3 replay offer from older session → fail via nonce/epoch
- V4 strip floor field → fail (Terrapin shape)
- V5 mid-migration peer regression → state machine verdict per policy
- V6 KEM re-encapsulation / key-encoding confusion (Bhargavan et al. 2024)
- V7 capability forgery not covered by peer identity → fail on signature
- V8 non-optimal selection under declared rank_policy_id → fail
- V9 suite regression on migration at same version → fail or state verdict
- V10 rejoin accepting record older than last accepted policy_epoch → fail
- V11 canonicalization collision `['ab','c']` vs `['a','bc']` → fail
- V12 offer-set ≠ advertised-set → fail
- V13 negotiation correctness: accept suite not offered / below own floor → fail
- V14 post-authentication negotiation deletion (Terrapin shape) → fail
- V15 parameter-strength downgrade within a suite label (KNOB shape) → fail
- V16 stale-serial bulletin replay (withholding simulation) → audit flag
- V17 forced transport escape (e.g. Noise→TLS) → known-fail documentation
- V18 expected suite allowed by both offers but below the learned floor
  for this peer → REFUSE or DEGRADE_LOG per policy, audit entry either way
- V19 `suites` not sorted per declared `rank_policy_id` → reject as malformed
- V20 classical-only handshake with a DISCOVER peer → accept at floor,
  audit entry, state unchanged (the indistinguishability case, 007 §2)
- V21 learned floor expires, next contact below prior state → accept per
  floor, audit flag "post-expiry first contact below prior state"
- V22 peer reaches HYBRID, migration window ends, peer never declares a
  PQ-only floor → state stays HYBRID (no clock-driven elevation)

## 11. Open questions

1. rank_policy_id registry contents and governance.
2. Hysteresis defaults; re-elevation evidence strength (OQ-SM1/2).
3. Multi-device identities behind load balancers (OQ-SM3).
4. `max_age` default, and whether a peer may ask to be forgotten
   (the HSTS `max-age=0` equivalent) (OQ-SM4/5).
5. TACK-style learned floor lifetime and report-only soak before
   REFUSE (OQ-SM6/7).
6. Differing `rank_policy_id` between peers: initiator's order decides
   (current text) or abort (§5).
7. picr_version pinning mechanism (§7.4).
8. Bulletin format: embed migration hints or stay pure capability (OQ-DTN1).
9. Cross-setting freshness for sometimes-interactive peers (OQ-DTN2).
10. Formal verification target: machine-check R1-R5 + state machine in
   Tamarin or ProVerif. No collaborator yet.

## References

- [BBF+16] Bhargavan, Brzuska, Fournet, Green, Kohlweiss, Zanella-Béguelin,
  "Downgrade Resilience in Key-Exchange Protocols", IEEE S&P 2016, eprint 2016/072.
- [DS15] Dowling, Stebila, "Modelling Ciphersuite and Version Negotiation
  in the TLS Protocol", ACISP 2015.
- [BFG19] Brendel, Fischlin, Günther, "Breakdown Resilience of Key Exchange
  Protocols", ESORICS 2019.
- [BCK23] Badertscher, Ciampi, Kiayias, "Agile Cryptography: A Universally Composable Approach",
  TCC 2023, eprint 2022/1367.
- [AR18] Alashwali, Rasmussen, "What's in a Downgrade? A Taxonomy of
  Downgrade Attacks in the TLS Protocol and Application Protocols Using
  TLS", ATCS 2018 (SecureComm 2018 workshop), arXiv:1809.05681.
- RFC 9420/9750 (MLS), RFC 9171-9173 (BP/BPSec), draft-burleigh-dtnwg-dtka-02
  (expired individual draft, 2018).
- libp2p specs #727/#716/#446, py-libp2p #1310 (see 004).
- Tanchev, Self-Auth-DTN (see 006).
- RFC 6797 (HSTS), RFC 7469 (HPKP), draft-perrin-tls-tack-02 (TACK),
  RFC 6962/9162 (CT); see 009 for the full prior-art survey.
