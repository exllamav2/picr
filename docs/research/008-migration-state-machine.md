# Migration State Machine: precise semantics

Date: 2026-12-09. Revised same day after review. Working document for spec v0.1.

> Superseded in v0.2 by the pin store in 011-v0.2-redesign.md. The
> asymmetry of evidence argument (§2) still holds; the states, epochs and
> nonces described here were dropped.

Depends on: 007-binding-soundness.md (the state machine is the core
protocol; the record format is plumbing) and 009-prior-art-pinning.md
(this is per-peer pinning, and HSTS/HPKP already taught us how pinning
fails).

---

## 1. Why this is the core

From 007 §2: stripping is indistinguishable from honest weakness, so
handshake-level prevention is impossible whenever floors permit weak
suites. The only defenses are out-of-band knowledge about the peer. The
state machine is the mechanism that turns *observations over time* into
*out-of-band knowledge*, raising per-peer floors as capability is
proven.

This is trust-on-first-use pinning applied to suites, the same idea as
HSTS applied to "this host speaks HTTPS". We do not claim the idea is
new. What we owe is (a) getting the known failure modes of pinning right,
and (b) a formal treatment of how per-handshake downgrade security
composes with learned floors over migration time. See 009.

## 2. The asymmetry everything rests on

Evidence about a peer only means something in one direction.

- **Upward evidence is unforgeable.** If an authenticated handshake with
  peer P completed with a hybrid suite, P can do hybrid. The attacker
  cannot produce that observation without P's cooperation.
- **Downward evidence is worthless.** If a handshake with P completed
  with a classical suite, either P is classical-only or the offer was
  stripped. By 007 §2 these are indistinguishable.

Consequence: the state machine may raise a floor on evidence, but must
never learn anything from a weak handshake except "this happened" (for
the audit log). v0's CLASSICAL state violated this: it recorded a
classical-only observation as if it were a fact about the peer. It is
removed. A peer that has only ever been seen doing classical is
indistinguishable from one never seen at all, so both are DISCOVER.

## 3. Per-peer state

For each peer identity P (however the transport defines identity: pubkey,
peer ID, certificate subject, endpoint address), the implementation
maintains:

```
PeerRecord {
  state            : DISCOVER | HYBRID | PQ_ONLY | DEGRADED
  floor            : SuiteId            // effective minimum for this peer
  floor_source     : STATIC | LEARNED   // see §3.1
  confirmations    : u32                // distinct upward observations, §5
  observations     : Observation[]      // bounded log, §8
  elevated_at      : timestamp | none
  last_refreshed   : timestamp | none   // last authenticated handshake at or above floor
  policy_epoch     : u64                // policy version in force
}

Observation {
  time             : timestamp
  suite_negotiated : SuiteId
  evidence         : TRANSCRIPT_PROOF | CAPABILITY_CLAIM | BULLETIN
  authenticated    : bool               // was evidence covered by peer identity?
}
```

Global (not per-peer) inputs:

```
Policy {
  global_floor      : SuiteId      // ecosystem-wide minimum, never negotiable
  hysteresis_n      : int          // distinct confirmations before a learned floor applies
  regression_policy : REFUSE | DEGRADE_LOG
  max_age           : duration     // how long a learned floor lasts without refresh
}
```

v0 had a `DEGRADE_SILENT` regression policy. It is removed: it
contradicts the rule that regression is never silent (§6, invariant I2),
and an operator who wants that behaviour can set the floor down
explicitly, which is logged.

### 3.1 Static vs learned floors

Following the HSTS preload list (009): a floor can come from operator
configuration (STATIC) or from observation (LEARNED). They behave
differently:

- STATIC floors apply from first contact, so they close the first-contact
  hole in DISCOVER. They never decay. Changing one is an operator action
  with an audit entry.
- LEARNED floors only exist after evidence, and decay per §7.

A PQ-only deployment from day one (constrained devices, closed fleets)
is simply a STATIC floor of PQ. It is immune to stripping and cannot talk
to legacy peers; that is the operator's choice to make.

## 4. States and their meaning

- **DISCOVER**: no upward evidence. Floor = max(global_floor, static
  floor). This is the attackable state: first contact is strippable to
  the floor, and the spec must say so.
- **HYBRID**: peer has proven hybrid support with authenticated evidence,
  `hysteresis_n` times. Learned floor = weakest hybrid suite acceptable
  under the local rank policy.
- **PQ_ONLY**: the peer itself declared, in an authenticated offer, a
  floor that excludes classical and hybrid. Learned floor = PQ.
- **DEGRADED**: a peer with a learned floor presented a handshake whose
  expected suite is below that floor. Handling per regression_policy.
  This state exists to make regression visible.

## 5. Transitions

```
DISCOVER --[authenticated hybrid evidence, hysteresis_n confirmations]---> HYBRID
DISCOVER --[authenticated offer whose own floor is PQ-only]---------------> PQ_ONLY
HYBRID   --[authenticated offer whose own floor is PQ-only]---------------> PQ_ONLY
HYBRID / PQ_ONLY --[expected suite below learned floor]-------------------> DEGRADED
DEGRADED --[policy REFUSE]------------------------------------------------> stays DEGRADED, connection refused, alert
DEGRADED --[policy DEGRADE_LOG]-------------------------------------------> connection allowed at the weaker suite, audit entry
DEGRADED --[hysteresis_n fresh upward confirmations]----------------------> previous elevated state
any learned state --[max_age elapsed since last_refreshed]----------------> DISCOVER, audit entry "elevation expired"
any state --[operator reset]----------------------------------------------> DISCOVER, audit entry
```

Notes on what changed and why:

- **No transition on a global migration deadline.** v0 moved peers from
  HYBRID to PQ_ONLY when a migration window ended, with no evidence from
  the peer. That is a pin applied without evidence, which is exactly how
  HPKP locked sites out of their own users (009). Ending a migration
  window is an operator change to `global_floor` or a STATIC floor: one
  logged decision affecting everyone, made on purpose, instead of a
  silent per-peer side effect of the clock.
- **PQ_ONLY requires the peer's own word.** "Floor is PQ-only" means every
  suite that satisfies the floor under the peer's own rank policy is
  PQ-only. A floor *set at* a PQ suite is not enough: if the peer's policy
  ranks some hybrid suite above it, hybrid still satisfies the floor and
  the peer has not excluded it (found by the conformance tests, 2026-12-10). Seeing a PQ suite negotiated
  proves the peer *can* do PQ, not that it has stopped accepting hybrid
  with everyone else. Only the peer's authenticated floor (its *will*,
  per 003) justifies refusing hybrid with it.
- **DEGRADED is entered by a local check, not by "negotiating below
  floor".** v0 said a peer goes DEGRADED when it negotiated below floor,
  which cannot happen if the floor is enforced. The precise trigger: the
  recompute-and-compare predicate (spec §5) produced an expected suite
  that both offers allow but that is below the *learned* floor for this
  peer. The learned floor is local state the peer does not know about, so
  it is checked locally after the shared predicate.
- **Operator reset exists.** Every pinning scheme needs an escape hatch
  for the case where a peer legitimately lost capability (reimaged,
  rolled back a bad release). It is audited.

## 6. Invariants

- **I1. Elevation requires authenticated upward evidence.** A claim in an
  unauthenticated pre-handshake banner is not evidence. An attacker
  cannot benefit from raising a floor (that only makes the peer more
  strict), but unauthenticated elevation would let an attacker cause
  outages by pinning a peer to a suite it cannot really do.
- **I2. Regression below a learned floor is always visible**: refusal or
  a mandatory audit entry. Never silent.
- **I3. Weak observations never change state.** They are logged and
  nothing else (§2).
- **I4. Floors only move down by decay or operator action**, and both
  are logged.

### 6.1 What hysteresis is actually for

v0 justified `hysteresis_n` as protection against a single stripped
handshake locking a peer into CLASSICAL. With CLASSICAL gone and weak
observations ignored (I3), that rationale no longer applies, and
upward evidence is unforgeable, so hysteresis is not an attacker
defence at all.

Its real job is fleet heterogeneity. One peer identity may be many
machines behind a load balancer running different versions. One hybrid
handshake with the upgraded half of the fleet, followed by a learned
floor, makes every later connection to the un-upgraded half look like
regression. Requiring `hysteresis_n` confirmations spread over time
(implementations SHOULD require them to come from distinct sessions at
least some minimum interval apart) reduces that false positive. Default
1 is correct for single-endpoint peers; fleets need more, or per-endpoint
records (OQ-SM3).

## 7. Decay and the blocking attack

Learned floors expire after `max_age` without refresh, like HSTS
`max-age`. Capability knowledge goes stale: devices get reimaged, keys
rotate, and a stale floor is a confident wrong answer.

Decay gives the attacker a lever: block all traffic between two peers
until `max_age` elapses, then strip the first new handshake. HSTS
accepts the same risk. The mitigations are the same as HSTS's:

- `last_refreshed` is updated on every authenticated handshake at or
  above the floor, so an active relationship never decays.
- `max_age` should be long relative to how long an attacker can plausibly
  block a relationship without the operators noticing (HSTS practice is
  months to a year).
- The audit log makes it visible. A peer whose elevation expired and
  whose next contact was below its previous floor is flagged as
  "post-expiry first contact below prior state". That pattern is
  exactly what this attack looks like, and it is cheap to alert on.

## 8. The audit trail is not optional

Every state transition emits an audit record: timestamp, peer, from/to
state, evidence reference, policy epoch. This is load-bearing for two
reasons:

- A1. Incident forensics: after a downgrade incident, operators need to
  answer "when did we accept classical with peer X, and why". A
  negotiation layer that cannot answer this has failed its job.
- A2. Ecosystem measurement: aggregate audit data measures migration
  progress. Not inventories of what is deployed, but records of what is
  actually negotiated.

Certificate Transparency is the nearest analogue (009): it does not
prevent misissuance, it makes misissuance visible. The PICR audit log
plays that role for downgrade during migration.

## 9. Resource bounds

PeerRecords are unbounded in count; observations are bounded per peer
(ring buffer, default 32 entries). Implementations for constrained
devices may compress observations to counts. The spec must state minimum
retention requirements for auditability.

## 10. Open questions specific to the state machine

- OQ-SM1: `hysteresis_n` default and minimum spacing between
  confirmations. Now a fleet-heterogeneity question, not an attacker
  question (§6.1). Probably policy, not a spec constant.
- OQ-SM2: re-elevation after DEGRADED. Current proposal: `hysteresis_n`
  fresh confirmations, same as first elevation. Open whether DEGRADED
  should require more.
- OQ-SM3: multi-device identities. Per-endpoint vs per-identity records
  is a deployment decision the spec must address, since fleet
  heterogeneity looks exactly like regression.
- OQ-SM4: `max_age` default. Too short reopens the first-contact hole
  often; too long keeps wrong floors around after legitimate rollbacks.
- OQ-SM5: should a peer be able to announce "forget my elevation" in an
  authenticated message (the HSTS `max-age=0` equivalent)? Useful for
  planned rollbacks; also a lever for anyone who compromises the peer's
  key, though such an attacker already has bigger options.
- OQ-SM6: replace the flat `max_age` plus count `hysteresis_n` with a
  TACK-style lifetime: a learned floor is enforced for
  min(cap, time since first authenticated observation), refreshed while
  observations continue (009 §4). A floor seen once for an hour then
  protects for an hour, so transient conditions cannot mint long-lived
  pins. Leaning towards adopting it; needs one worked example against
  the fleet-heterogeneity case before it goes in the spec.
- OQ-SM7: report-only soak. New deployments should probably run
  DEGRADE_LOG for a defined observation period before REFUSE is allowed,
  the way HPKP Report-Only and Expect-CT were meant to be used (009 §7
  item 5). Spec default or deployment guidance?
