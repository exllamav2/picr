# 018. Remember the binding mode that actually ran

Research proposal, 22 December 2026. [Draft §11 Q5](../../spec/draft-v0.2.md#11-open-questions)
at `ab2d248`. No v3 exists in this experiment.

**Recommendation.** Before supporting a second version, give the store
one optional verified mode per pin and an explicit table of permitted
successors. For peers requiring continuity, refuse missing bindings and
incompatible transitions before use. Keep v2 decoding exact. Treat
first-contact version negotiation as a separate design requirement.

## What can be learned

[013 §1](013-open-questions-proposals.md) proposed the maximum bound wire
version. [Rust's token](../../impl/picr-core/src/nego.rs) now **has** the
verified offer version. [The store](../../impl/picr-core/src/pin.rs)
does not pin it. The [other ports](../design/typed-evidence.md) pass a
binding flag. No current token identifies an authenticated profile
revision. Neither a package release, the snapshot format version, the
registry edition nor the highest advertised capability is evidence of
the negotiated binding mode.

Assume authenticated identity, fresh verified transcripts, honest hosts,
a stable peer key across retries, a monotone clock and trusted persistent
state. An active network can prevent an attempt from completing, influence
an earlier unprotected selection or route to a different replica. Both
endpoints may then honestly verify a fallback. An old replica can produce
the same observation during normal deployment. The signal is **regression
relative to local history**, with no attribution of intent. A peer that
never ran the newer mode locally is indistinguishable from one always
routed to the old mode. Availability, compromised verification, host
rollback and application data released before the check are outside this
guarantee. Each direction needs its own evidence and decision.

[The v2 decoder](../../impl/picr-py/picr/offer.py) rejects a version 3
offer and trailing bytes. There is no present-day v3 session to attack.
The observable gap is a lossy projection. For example, the model feeds
the real store two bound X25519 sessions at times 0 and 1. Labelling
them hypothetically `3 → 2` or `2 → 2` produces the same record and empty
second audit list. A total loss of binding is already a different case
(`BindingLost` on an observable live binding pin, normally logged).

## Why one number is insufficient

Assume two independently ordered revisions within family A and a separate
family B. `A32` means wire 3 and profile 2 in this example. The numbers
are invented for the model. Actual revisions need explicit compatibility
review.

| Choice | Counterexample or cost |
|---|---|
| Keep the binding bit | No migration cost. Both sessions bind, so an older revision passes silently. |
| Pin wire version alone | `A22 → A21` drops the profile at equal wire version. A wire field and finding alone cannot see it. |
| Compare pairs lexicographically | `A22 → A31` loses a profile guarantee despite the higher wire number. Comparing bare numbers across families also accepts `A21 → B32` without evidence of equivalence. |
| Take independent maxima after every logged success | `A31` and `A22` create the synthetic requirement `A32`. Turning on refusal locks out both replicas even if neither implements that pair. |
| Key by negotiated version, profile or route | A separate record is cheap but a forced fallback gets a clean first contact. Per-transport separation deliberately gives up cross-transport continuity. |
| Bind a maximum claim or supported set | Can help on first contact **if the fallback itself authenticates it and both sides check it**. A maximum loses holes in the supported set. Claims can overstate capability. Extending the current offer breaks v2 decoding and a v3-only extension cannot protect a v2-only exchange. |
| Remember one verified mode and allow only reviewed successors | Constant storage, new verified evidence, audit and snapshot support. An incompatible rollout needs coordination. The old mode can block a legitimate new family until reviewed. |

TLS illustrates two distinct approaches. [RFC 8446 §4.1.3](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.1.3)
uses a server signal visible during lower-version negotiation, with
specified limits. [RFC 7507 §§3–5](https://www.rfc-editor.org/rfc/rfc7507.html#section-3)
describes explicit retry signalling, including difficulties with mixed
servers. Neither signal exists in v2. A future design should authenticate
the enabled sets, roles, selected mode and retry context in **every**
permitted fallback and validate a common selection rule before use.
Where old modes cannot do that, a preconfigured minimum or refusing the
retry is the first-contact defense. Never retry a malformed binding as
absence.

## Proposed state transition

1. Scope a record by authenticated peer and, if needed, a **locally fixed**
   service boundary. Every route for that service consults the same record,
   including reconnections and incoming calls. Do not derive that boundary
   from a version or route selected on the network.
2. Add a mode `(profile family, wire revision, profile revision)` to the
   evidence produced by successful verification on this connection.
   The profile must authenticate an unambiguous mode or uniquely imply it
   from authenticated handshake semantics. A plaintext protocol id, field
   100 alone, or a local build number is insufficient. A future profile
   may need new authenticated framing. Unknown, contradictory, malformed
   or mismatched **present** bindings abort before observation. A legacy
   binding that verifies without proving the mode remains version-unknown.
3. Maintain a reflexive, transitive successor relation over **enabled**
   modes. Reject invalid configurations. Identity is allowed unless locally
   retired. Omit unreviewed transitions, including unrelated families.
   A transition must preserve all previous requirements, including wire
   and profile guarantees. Do not renumber an old mode on policy reload.
   Apply [retirement](017-suite-retirement.md) independently. A successor
   does not confer permission to run a withdrawn mode.
4. Compare the current proof to the live mark even on classical suites and
   for bound sessions too (v2 exempted them from `SuiteWeakened` until
   24 December 2026). Propose
   separate events for a lower revision, an incomparable mode and missing
   version evidence. Record old and new modes, action, time, authenticated
   key and decision scope. Ordinary total absence still uses `BindingLost`
   where applicable. On expired evidence report a best-effort historical
   mismatch without enforcing it. No learned read on unobservable paths.
5. For a **strict deployment** require a verified enabled mode even at
   first contact. Check static requirements and the live mark. Refuse
   incomparable or lower modes, missing proof and unavailable storage.
   Disable unobservable and uncovered paths for this service independently
   of learned state. This deliberately excludes stock peers without a
   profile. It still accepts a verified old first contact unless a static
   minimum rules it out. Measurement deployments may log incompatibility
   and keep the former mark. Do not silently switch from strict to
   measurement after a failed connection.
6. Make the combined verdict before mutation. Under the store lock, enforce
   all ordinary floors and actions too. No per-peer mutation for refusal,
   verification failure or unauthenticated input. Reserve capacity before
   strict admission. On acceptance set or advance the mark only from an
   actual compatible proof. Keep it on logged regression or absence.
   Preserve the binding latch and ordinary refresh predicate. Install a
   mark even when a below-level bound session sets the latch without
   refreshing time. Never manufacture a higher suite level from a version.
   Commit record and mode together before application use when continuity
   must survive restart. An outer veto after today's `observe` cannot give
   this transaction.
7. Share the record lifetime. Accepted stale replacement, purge and reset
   remove the old mode. Refusal leaves even stale state intact. Static
   mode requirements remain separate. A new mark learned just before
   the level expires may be short-lived. Conversely a logged at-level
   unbound session can keep an older mark alive indefinitely. A separate
   version clock would require two expiry and capacity rules and could let
   the network age out the version while the binding latch remains live.

**Why the strict rule composes.** Within one live lifetime, the first
mark is witnessed. Each accepted successor is itself witnessed and,
by transitivity, succeeds every previously admitted mode in that lifetime.
Refusals cannot move it. A fresh record after expiry starts a new claim.
This reasoning needs a stable relation. On a policy change that removes
a relied-upon implication, block the affected scope pending a reviewed
migration. One stored mode cannot reconstruct discarded predecessors.

## Migration and objections

- **Old disk state.** [PICRPINS v1](../../impl/picr-py/picr/persist.py)
  has only the binding bit. Preserve the whole record, map a set bit
  to *bound, revision unknown* and never infer version 2 from a suite or
  timestamp. Report that gap. Seed a known mark from fresh verified
  evidence. Use a static approved mode before enabling strict service
  where an unknown historical minimum is unacceptable.
- **Rollout.** First define the authenticated profile identifier and
  successor table. Add typed proof to each verifier, then observation,
  queries, actions, audit, capacity handling and cross-port vectors.
  Deploy readers before writers for a new atomic snapshot revision
  with an optional mode. Reject duplicate or unrecognized mode records
  and mode-without-binding. Keep all size bounds. Prevent older writers
  from replacing upgraded state. Refuse an unsupported snapshot on a
  protected service, even if another code path could start empty.
  Two independent files can lose just the version on a crash. Checksums
  cannot prevent restoration of a valid old file. Rollback resistance
  across hostile storage needs external trusted state.
- **Mixed fleet.** Upgrade all replicas to a common successor before
  removing an old path. A planned incompatible migration needs operator
  authorization and replacement static requirements before any reset.
  A level reset also loses version evidence. Keep emergency minima
  outside that record. Failed retries never authorize a reset.
- **Monitoring is weaker.** The model finds `A22 → A31 → A22`.
  Measurement logs the middle step and retains `A22`. Returning to it
  draws no new warning despite losing wire 3. It would take a set of
  incomparable observations to describe every regression. The single
  mark is appropriate for strict continuity. Review logged conflicts
  before enforcement and never describe monitoring as that guarantee.
- **Starvation and concurrency.** Withhold qualifying refresh through
  `max_age` and an older mode is again admissible. Use static minima for
  durable guarantees. Two simultaneous handshakes must recheck the
  current mark at admission, even if they queried the same floor before
  dialing. An existing session is outside this transition guarantee.

## Reproduce

Run `python3 -B docs/research/check_versions.py` at repository root
with Python 3.11 or later. [The model](check_versions.py) checks v2
rejection and the projection above, then explores a finite graph to
closure. Five hypothetical modes, one peer, equal level, age saturated
at two ticks, reset, absence, blind paths, failed prerequisites and
full-store first contact. A separate table checks strict admission
against **all** distinct proofs accepted in the live lifetime, including
legal progress. The run visited 37 strict states and 445 edges, then
151 measurement states and 1,813 edges, counting reference history in
the state. Both found `A31 → tick → tick → A21` after expiry.

Review exposed a weakness in checking only whether the model emitted a
version refusal. A controller that aborted every legitimate upgrade for
a different reason could pass that test. The oracle now requires positive
admission of every compatible transition. It also checks exact clock
steps and preservation on blind paths independently of the version
comparison.

Only the decoder and projection call current code. The graph abstracts
storage failure on first insert, excludes stale purges by other peers,
and assumes successful persistence, a fixed relation and serialized
decisions. It does not verify a future handshake, snapshot codec,
unknown-mode migration or actual stack behavior.
