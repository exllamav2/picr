# Migration State Machine: precise semantics

Date: 2026-12-09. Working document for spec v0.1.
Depends on: 007-binding-soundness.md (the state machine is the core
protocol; the record format is plumbing).

---

## 1. Why this is the core

From 007 §2: stripping is indistinguishable from honest weakness, so
handshake-level prevention is impossible whenever floors permit weak
suites. The only defenses are out-of-band knowledge about the peer. The
state machine is the mechanism that turns *observations over time* into
*out-of-band knowledge*, elevating per-peer floors as capability is
proven. It is therefore the actual security-relevant protocol. This
document defines it precisely enough to implement.

## 2. Per-peer state

For each peer identity P (however the transport defines identity: pubkey,
peer ID, certificate subject, endpoint address), the implementation
maintains:

```
PeerRecord {
  state            : DISCOVER | CLASSICAL | HYBRID | PQ_ONLY | DEGRADED
  floor            : SuiteId            // effective minimum for this peer
  observations     : Observation[]      // bounded log, see §6
  elevated_since   : timestamp | none
  policy_epoch     : u64                // policy version in force
}

Observation {
  time             : timestamp
  suite_negotiated : SuiteId
  evidence         : TRANSCRIPT_PROOF | CAPABILITY_CLAIM | BULLETIN
  authenticated    : bool               // was evidence transcript-bound?
}
```

Global (not per-peer) inputs:

```
Policy {
  global_floor      : SuiteId     // ecosystem-wide minimum, never negotiable
  migration_window  : time range  // when hybrid acceptance is expected
  hysteresis_n      : int         // confirmations before elevation (default 1)
  regression_policy : REFUSE | DEGRADE_LOG | DEGRADE_SILENT
  decay             : duration    // how long elevation persists without refresh
}
```

## 3. States and their meaning

- **DISCOVER**: no authenticated evidence about this peer exists.
  Floor = global_floor. This is the attackable state: first contact is
  strippable to floor. The spec must say so.
- **CLASSICAL**: peer has demonstrated classical-only capability through
  authenticated evidence (a transcript-proven handshake where the offer
  was intact). Floor remains global_floor.
- **HYBRID**: peer has demonstrated hybrid support. Floor elevates to
  classical+hybrid boundary: hybrid suites required *for key
  establishment*, classical signatures still acceptable.
- **PQ_ONLY**: peer demonstrates PQ-only or the policy epoch has passed
  the migration window end. Floor = PQ suites only.
- **DEGRADED**: a peer previously elevated has regressed (negotiated
  below its floor, or presented lower capability than cached). Handling
  per regression_policy. This state exists to make regression *visible*;
  silent regression is what the attacker simulates, so regression must
  never be silent unless the operator explicitly chooses it.

## 4. Transitions

```
DISCOVER --[authenticated handshake, classical-only evidence]--> CLASSICAL
DISCOVER --[authenticated handshake, hybrid evidence]----------> HYBRID
CLASSICAL --[hybrid evidence, hysteresis_n confirmations]------> HYBRID
HYBRID --[PQ evidence OR migration window end reached]---------> PQ_ONLY
HYBRID --[negotiated below floor]------------------------------> DEGRADED
PQ_ONLY --[ANY classical-only attempt]-------------------------> DEGRADED
DEGRADED --[policy: REFUSE]------------------------------------> connection refused, alert
DEGRADED --[policy: DEGRADE_LOG, fresh hybrid evidence]--------> HYBRID (re-elevation)
any state --[decay elapsed without refresh]--------------------> one step downward, logged
```

Key invariants:

- T1. Elevation requires *authenticated* evidence. A claim in an
  unauthenticated pre-handshake banner is not evidence. (Otherwise the
  attacker elevates floors artificially and then... actually this needs
  care: attacker cannot benefit from elevating floors. BUT attacker
  benefits from preventing elevation. Hysteresis exists precisely so
  that a single stripped handshake does not lock a peer into CLASSICAL
  forever.)
- T2. Regression below floor is always visible: either refusal or a
  mandatory audit entry. Never silent.
- T3. Decay is downward-only and logged: capability knowledge expires,
  because devices get reimaged, keys rotate, and stale elevation is a
  false-confident state. Decayed elevation produces a fresh DISCOVER or
  one-step-down transition with an audit entry.

## 5. The audit trail is not optional

Every state transition emits an audit record: timestamp, peer, from/to
state, evidence reference, policy epoch. This is load-bearing for two
reasons:

- A1. Incident forensics: after a downgrade incident, operators need to
  answer "when did we accept classical with peer X, and why". A
  negotiation layer that cannot answer this has failed its job.
- A2. Ecosystem measurement: aggregate audit data measures migration
  progress. This is the data no existing tool produces: not inventories
  of what is deployed, but records of what is actually negotiated.

## 6. Resource bounds

PeerRecords are unbounded in count; observations are bounded per peer
(ring buffer, default 32 entries). Implementations for constrained
devices may compress observations to counts. Spec must state minimum
retention requirements for auditability.

## 7. Open questions specific to the state machine

- OQ-SM1: hysteresis_n default. One confirmation is fast but fragile to
  a single stripped handshake producing a false CLASSICAL classification
  (attacker-induced misclassification, which then delays real elevation).
  Three is robust but slow. Probably policy, not spec constant.
- OQ-SM2: re-elevation after DEGRADED. Should it require stronger
  evidence than initial elevation? If regression might have been an
  attacker probing floor behavior, yes. Proposal: re-elevation requires
  hysteresis_n fresh confirmations, treating DEGRADED as DISCOVER.
- OQ-SM3: multi-device identities. A peer identity may represent a
  fleet behind a load balancer with heterogeneous versions. Per-endpoint
  vs per-identity records is a deployment decision the spec must
  address, since fleet heterogeneity masquerades as regression.
- OQ-SM4: interaction with post-quantum-only endpoints. Some constrained
  deployments will deploy PQ-only from day one. Their floor is never
  classical; they are immune to stripping but cannot talk to legacy.
  Spec must make PQ_ONLY a valid *initial* state via static config.
