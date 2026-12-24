# 019. What the suite trail, binding latch and clock can tell us

Research decisions proposed for [draft §11 Q1–Q3](../../spec/draft-v0.2.md#11-open-questions),
22 December 2026, against `ab2d248`. Preserve all three current defaults.
The reasons differ, and the limits matter for deployment.

Assume an active network can suppress paths and schedule retries, but
cannot forge identity or a verified binding. A peer name can cover
different honest machines. The host serializes decisions, reports the
actual suite and preserves state and time across restart. Findings apply
only to the local observer. [008 §2](008-migration-state-machine.md)
explains why weak observations cannot prove lost capability.
[011](011-v0.2-redesign.md) removed confirmation delays. The current
[§7 rules](../../spec/draft-v0.2.md#72-rules) take precedence over both.

## Q1. Should losing the classical component at equal level be a finding?

**Keep it as audit evidence.** Where a classical component is required,
apply an independent policy on approved constructions at every admission,
including bound sessions and first contact. A static level cannot express
this. [RFC 9794 §5](https://www.rfc-editor.org/rfc/rfc9794.html#section-5)
distinguishes hybrid confidentiality, authentication and interoperability.
A component label alone cannot establish those properties.

Consider an observer who cares about the loss of a second component.
Path selection or ordinary preference can move an authenticated peer
from X25519MLKEM768 (`0x11ec`) to ML-KEM-768 (`0x0201`). Both are level
3. The observer cannot infer which cause applied. In particular, a
verified choice may be deliberate. Required construction policy should
filter actual offers, check actual results before learning, and fail on
unclassifiable paths as in [017](017-suite-retirement.md).

| Choice | Failure or honest cost | Migration |
|---|---|---|
| Promote the transition to a finding based on `last_suite` | The field can be missing or forged on restore. After one logged transition a second PQ-only session has no transition to flag. A refusing policy can strand a legitimate rotation. | New policy and vectors. Gives an audit field authority it was never validated for. |
| Latch “ever hybrid” | One upgraded replica can exclude the rest indefinitely under repeated refresh. A global bit conflates different levels. Per-level history still cannot answer which combinations are safe. | New authenticated evidence rule, snapshot revision and expiry/reset semantics. Older records cannot reconstruct the latch. |
| Use the existing event, plus direct policy where needed | The event covers changes between refreshing suites. It misses some real session transitions. A strict construction policy blocks honest PQ-only peers. | Audit works today. Enforcing requires a transport filter and a pre-admission check on every path. |

[013 §4](013-open-questions-proposals.md) proposed `SuiteChanged`. It now
exists. Its old suite is `from` and its new suite is the event's suite.
Classify both against the same historical registry. Require both known,
equal positive levels, former hybrid and latter non-hybrid. Unknown or
inconsistent history is indeterminate. Persist the events before acting.
For a complete session history instrument the host separately.

**Counterexample.** Start at a live bound 5 and accept bound hybrid 3,
then bound PQ-only 3 (since 24 December 2026 this needs a log policy for
`SuiteWeakened`, see Q2). Neither session refreshes 5. There is no change
event between them. At expiry a new record starts a new trail. Even
during a live level 3 record, a missing prior suite is adopted silently.
These are reasons to avoid treating silence as proof of continuity.

## Q2. Should only PQ sessions set the binding latch?

**Keep any authenticated verified binding, including classical.** This
preserves a distinct signal about the negotiation. Treat proof of a
narrow offer separately from proof that an earlier transport choice was
protected.

An observer of a bound classical session followed by a plain classical
session has evidence that a check disappeared. The network might have
steered the peers to an older path, or an honest replica might lack the
profile. The network cannot just edit an authenticated Noise payload and
have the same handshake succeed. An unobservable transport provides
neither observation. No learned binding decision applies there.

| Choice | Failure or honest cost | Migration |
|---|---|---|
| Require positive level for binding | Classical-only peers lose all evidence of previously verified offers. A transition to plain Noise at level 0 can then pass without a finding. | Saves slots only for binding-only peers. Existing level 0 records need migration. |
| Keep the independent latch | Cheap authenticated identities can occupy slots. A strict binding-loss action can reject even a stronger unbound transport. | Current storage, policy and vectors. Monitor `StoreFull`, apply admission limits and provision important static requirements. |
| Split by transport or expire the latch separately | An alternate path can start with no history, or binding can lapse despite continuing at-level contact. Honest mixed deployments suffer fewer lockouts. | Key migration or a second timer and persistence rules. Splitting also changes the scope of the suite floor. |

**Counterexamples in both directions.** Capacity one, a bound classical
session fills the slot. A different hybrid peer can be accepted with
`StoreFull` and gets no pin. Conversely, a hybrid session can be refused
after a classical binding when `on_binding_lost=Refuse`. Under Log it can
refresh the pin and carry the latch forward. Keep the current loss
default of Log, with refusal for deployments that know every permitted
route can bind. A static suite minimum does not require a binding.

**Important boundary for Noise.** First observe hybrid TLS at 3. Then
observe verified classical Noise at 0 with both offers limited to Noise.
When this note was written, the [core](../../impl/picr-py/picr/pin.py)
accepted, set the latch and left the level, timestamp and trail
unchanged. Plain unbound Noise instead got `SuiteWeakened` and default
refusal. The narrow offers
cannot attest to a prior choice between TLS and Noise. The
[experimental Go adapter](../../impl/picr-libp2p-go/bind_transport.go)
can produce a verified Noise observation, whereas stock Noise cannot.
This is a policy-composition issue even with perfect transcript checks.
Do not treat a narrow profile as permission to cross a required floor.
Until the full selection is covered, require a separate check of the
live floor before admitting such a fallback, or configure a static
minimum or disable that path. This is deployment guidance for a stricter
host. The core's bound exception was deliberate at the time.

**Update, 24 December 2026.** The cores no longer make the exception. A
bound session below a live pin gets `SuiteWeakened`, and one below an
expired pin gets `PostExpiryBelowPrior`, exactly like an unbound one. A
Go host with BP-T on both sides accepted classical Noise below a live
hybrid TLS pin that it refused without BP-T, so the exception made a
host weaker than leaving the profile off. The
[shared vector](../../tests/vectors/pin.json) is now
`bound_classical_below_pin_is_weakened`. The cost is an honest case: two
peers that order their offers differently can pick a lower suite than
the learned pin, and that is now refused by default. Offers should list
the strongest suite first.

## Q3. Should frequency determine the lifetime?

**Keep one configurable interval per store and immediate learning.**
Retain 180 days as the existing default pending workload evidence. No
measurement here establishes an optimal number. Independent static
minima protect critical relationships through silence.

An adversary can withhold qualifying sessions while allowing retries,
below-pin bound sessions or unobservable traffic. An honest disconnected
device presents the same gap. At time `now` the record is live exactly
when `max(0, now - last_refreshed) < max_age`. At equality it is stale.
Refresh needs accepted evidence at or above the level. Simply seeing the
peer does not suffice. This is analogous to the moving deadline in
[RFC 6797 §11.2](https://www.rfc-editor.org/rfc/rfc6797.html#section-11.2),
with a local evidence rule in place of a remote lifetime directive.

| Choice | Failure or honest cost | Migration |
|---|---|---|
| Fixed interval since qualifying evidence | Continued qualifying contact can keep a mistaken pin forever. Blocking for one interval reopens first contact. Long intervals extend honest rollback outages. | Current record and snapshot. Use audited reset only after independent verification. |
| Grow by count or observed frequency | Short initial protection after one good session. Rapid retries can buy long retention. Suppression biases observed frequency downward. | Store additional statistics, define spacing, clamp and restore rules, and revisit purge scheduling. |
| Grow by elapsed observation span | Limits lockout from a single anomalous observation, but a literal zero initial span gives no immediate enforcement. A positive minimum restores a fixed policy choice. | Needs first-seen state and an initial rule. The expired [TACK draft §4.3.4](https://datatracker.ietf.org/doc/html/draft-perrin-tls-tack-02#section-4.3.4) explored optional activation for a different key-pinning problem. |
| Never expire learned pins | Withholding cannot age them out. Abandoned identities occupy slots forever and a single fleet change can require manual recovery. | Changes capacity and recovery guarantees. Reserve durable requirements for operator configuration. |

**Stress test.** With a three-tick interval, evidence at 0 followed only
by failed attempts keeps blocking through 2. At 3 a classical unbound
session can pass with a historical warning. If another peer first
causes a capacity purge, even that warning disappears. A toy lifetime
of `min(3, count)` exposes the first peer at 1, yet three observations
at time 0 already buy all three ticks. Spacing mitigates bursts without
solving the sparse-contact case. A clock jump or stale restore still
distorts either scheme.

Changing the configured interval also reinterprets persisted times.
Shortening can expire many peers at once. Lengthening can make a stale
but unconsumed record live again. Preview the effect against the stored
timestamps before rollout. Measure gaps between **qualifying** sessions,
separately count confirmed honest regressions and capacity misses, and
compare alternative deadlines offline. Do not train expiry on failed
dials or use a temporary outage to authorize a downgrade.

## Reproduction and bounds

Run `python3 -B docs/research/check_pin_choices.py` from the repository
root with Python 3.11 or later. [The checks](check_pin_choices.py) use
the Python port with authenticated synthetic sessions and standard ids.

- Q1 varies prior absence or a binding pin at 5, freshness and both
  binding flags. Of 16 cases, 8 accepted both sessions and 4 of those
  emitted `SuiteChanged` on the second. These are coverage counts,
  not frequency estimates.
- Q2 checks 24 valid transitions with both loss actions and covers
  capacity one and a static veto separately.
- Q3 enumerates 625 four-tick schedules of refresh, weak refusal, bound
  below-level, unobservable and silence. Each stops at the first stale
  tick to probe the historical warning. Separate cases exercise purge
  and the toy count rule. No network, cryptography, distributed clock
  or deployment population is simulated.
