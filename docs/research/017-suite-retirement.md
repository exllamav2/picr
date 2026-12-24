# 017. Retiring a suite while keeping peer history

Research proposal, 22 December 2026. [Draft §11 Q4](../../spec/draft-v0.2.md#11-open-questions),
against `ab2d248`. No suite is alleged to be broken here. A trusted
operator has already decided exactly what to withdraw.

**Recommendation. Keep the registry immutable and keep the pins.** Withdraw
the affected choices in transport configuration and enforce that decision
again at admission. During recovery, require the live floor even on bound
sessions for the affected population. Make any relaxation a separate,
audited operator decision. This last restriction is stronger than the
ordinary v0.2 bound-session rule. None of these controls is a new default.
(Since 24 December 2026 the ordinary rule compares bound sessions with the
live floor too, draft v0.2 §7.2 rule 3, so that restriction is now the
default.)

## Which decision does a pin make?

A level 3 pin records past use of a component labelled 3. It gives no
authority to use that component tomorrow. Three questions have different
owners.

| Question | Evidence | Decision |
|---|---|---|
| What was negotiated? | Authenticated transport result and stable registry | Keep historical labels interpretable. |
| Is that construction still allowed? | Current trusted local policy | Exclude withdrawn choices on every path, even at first contact. |
| What minimum should this peer meet? | Global, static and live learned levels | Keep the maximum during recovery. A different allowed suite can meet it. |

This extends [013 §4](013-open-questions-proposals.md) in two respects.
Raising a floor cannot separate two level 3 suites, and **no legal floor
excludes level 5**. Editing the offer alone misses unbound transports,
listeners with stale configuration and sessions negotiated just before a
policy reload. [RFC 7696 §§2.3–2.6](https://www.rfc-editor.org/rfc/rfc7696.html#section-2.3)
discusses transition, integrity and interoperability. A concrete precedent
for coordinating both roles is [RFC 7465 §2](https://www.rfc-editor.org/rfc/rfc7465.html#section-2),
which removes an option from clients and server selection and requires
failure if it is the only choice. Neither source specifies peer history.

## Assumptions and limits

The network can suppress new paths, trigger retries, route to a lagging
replica, or delay updates. It cannot change trusted configuration, storage
or the clock. No honesty is assumed of a peer's capability claims.
The local host must still reliably identify the construction. If peer
authentication or transcript integrity on a withdrawn path is suspect,
exclude the path **before** relying on its identity or accepting its
evidence. Reject ambiguous results independently of the claimed peer.
Trust only surviving authentication paths for recovery.

If past authentication may have failed, quarantine affected history for
review using independently trusted records. Re-establish identity and
fresh static requirements out of band. The store cannot distinguish a
forged pin from a genuine one. Keeping an untrusted high watermark can
cause denial of service and trusting a low one can admit too much. A local
withdrawal cannot repair past traffic, secure an unpatched remote endpoint
or ensure delivery of an update. The model below assumes continued
authentication on allowed paths and considers future admissions only.

## Counterexamples and alternatives

| Option | Failure or honest lockout | Cost |
|---|---|---|
| Change a level, delete a row or have `expected` skip locally deprecated rows | With both offers `[old, new]` and floor 3, one table picks old, the other new. Honest verification fails. Unknown handling can also accept on an unpinned path. | Breaks registry agreement and historical interpretation. An advisory flag outside selection can give notice but enforces nothing. |
| Raise the common floor or remove old only from advertised offers | A floor of 4 strands healthy level 3 peers. An unbound or misconfigured path can still run old. | Existing knobs suffice only where every remaining choice has been checked. |
| Reset every affected pin or subtract a level when `last_suite` matches | Silent classical first contact after reset, lost binding history, arbitrary results on incomplete records. Waiting for expiry gives the network the same opportunity. | Cheap write, costly loss of evidence. Requires provenance the snapshot lacks. |
| Retain pins and require the exact former id | A withdrawn id can never pass. Even a stronger successor locks out. | A new hard dependency on an optional audit field. |
| Filter and recheck, preserving the level | Peers without a permissible replacement at the floor lose connectivity. No automatic escape after failed retries. | Transport inventory, policy distribution, a pre-admission check and audit. No v2 offer, registry or snapshot change. |

Two histories at times 0 and 1, `old → new` and `new → new`, leave exactly
the same level, binding, time and suite. Reverse the examples to end in
`old` and a reset can erase evidence independently supplied by `new`.
[§7.5](../../spec/draft-v0.2.md#75-persistence) also permits a missing or
unrecognized trail. No per-record rewrite can recover that provenance.
Conversely, an affected id can have **no** record due to capacity, expiry
or restart. A sweep of the store cannot implement withdrawal.

## Proposed operator procedure

1. **Scope the decision.** Maintain a trusted, versioned local policy
   covering actual transport constructions and suite ids. Expand a component
   withdrawal to every affected use, including hybrids, aliases and private
   mappings. A construction-specific defect may affect fewer paths than a
   whole component. Where the id cannot distinguish them, exclude the
   entire ambiguous set. Freeze unknown additions until classified for
   the incident. A warning period is useful for a planned migration only.
2. **Install before dialing or listening.** Stage verified replacement
   support and registry entries in advance where possible. Remove denied
   choices from actual transport configuration and form the local offer
   from that same configuration. Never rewrite the remote offer. Empty
   local set or no mutual choice means stop. Disable uncovered paths,
   invalidate affected resumptions and drain existing affected channels.
   Do not send early application data. Keep the latest trusted policy
   across restart, reject older generations and fail closed for this
   scope if it cannot be loaded. A blocked update still requires an
   independent freshness check or an operator shutdown deadline.
3. **Check at the last decision point.** Before completing admission,
   validate any binding as usual. Reject a withdrawn or unclassifiable
   result even when the binding checks, the peer is new, or measurement
   mode would log. An unobservable path needs independent proof from
   configuration that only approved choices satisfying the required
   minimum can run, or it stays disabled. The experiment disables it.
   On a trusted authenticated path require
   `actual_level >= required_pq_level(peer, now)`. Otherwise a bound
   classical choice can pass a live learned level 3 pin (until 24 December
   2026; the store now refuses it by default). Include this
   minimum in the local offer when the peer is known ahead of time.
4. **Serialize the decision.** Recheck policy generation under the same
   admission barrier as the floor query, store operation and release to
   the application. On a change restart the decision. Rejects at the
   transport gate abort before learning and need their own audit
   (time, trusted peer if available, path, result, policy revision,
   reason and action). A post-`observe` veto is too late to prevent a
   refresh, expiry consumption or capacity purge. Let the store handle
   ordinary findings and state changes for eligible sessions. Process
   its events before use. A stock wrapper that has already observed the
   session needs an earlier hook for this design.
5. **Handle missing replacements explicitly.** Same or higher allowed
   level can refresh or raise normally. A lower replacement needs an
   independent decision. Preserve a required minimum beyond expiry with
   static configuration, including for important unpinned peers. If only
   a lower level is authorized, verify the peer and rollout independently,
   retain the withdrawal, set the replacement minimum first, and preserve
   any binding/version requirement in separate policy before an audited
   per-peer reset. Serialize and persist the change. A crash must leave
   the stricter policy in force or stop admission. A reset alone forgets
   the latch. Never override a stricter global or static floor implicitly.
   Re-pin from a fresh accepted session. If the host cannot preserve the
   needed requirements, leave the peer offline.

**Stress case.** A peer pinned at 5 can no longer meet 5. The network
waits one `max_age`. The proposed *live* check alone now permits an
approved classical session if no other floor applies. The withdrawal
still holds, but continuity does not. This is why the operator must
install durable minima for relationships that cannot tolerate that loss.
Restoring an older pin snapshot must never restore the withdrawn policy.

## Reproduce

From the repository root with Python 3.11 or later, run
`python3 -B docs/research/check_retirement.py`.
[The experiment](check_retirement.py) calls the
[Python core](../../impl/picr-py/picr/pin.py) with synthetic private ids.
A repeated withdrawn observation under unchanged v2 policy is accepted
with no events and advances time from 0 to 1. This is missing policy
expressiveness, not a registry or authentication bug.

A first prototype used registry membership minus the withdrawn ids.
Adding an unreviewed but already registered choice made the offer test
fail. The corrected gate intersects registry support with a frozen
reviewed set, then removes denied entries at both offer and admission.
The unreviewed label is an arbitrary local test condition.

The run checked 69,120 nonempty filtered offer pairs including role and
floor choices, then 2,142 admission transitions, 492 accepted. It varied
static floors, live and exactly expired pins, missing and inconsistent
trails, both binding states, unknown and unobservable inputs. An independent
allow table checks both refusal and the availability of permitted
successors. Rejections preserve even stale records. The experiment treats
the withdrawal as already installed, models one affected path, default
actions and available capacity, and does not simulate policy distribution,
cryptography, concurrent reload, crash recovery or real transport hooks.
