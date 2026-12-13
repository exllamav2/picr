# Typed evidence — spec draft

Status: implemented design draft. It codified the
`night-typed-evidence-v2` prototype (`9573555`, `0c928d9`) as candidate
spec language, plus one then-open question: whether "unobservable
transport" earns a third evidence kind. The proposal was adopted into
`merge-rehearsal @436d16f`; line references here are refreshed against
that implementation in this tree. Python, Go, and TypeScript still use
the legacy boolean session shape.

## 1. Evidence kinds

The store takes evidence, not claims. Three producers:

| Kind | Constructor | Carries | Constructed only when |
|---|---|---|---|
| `Bound` | `Session::bound(time, binding)` | `VerifiedBinding` | `verify_binding`/`verify_binding_as` returned `Ok` (`impl/picr-core/src/nego.rs:89-107`, `impl/picr-core/src/nego.rs:154-165`). The token names the suite it confirmed, so a bound claim can never pair with a missing or unrelated suite. |
| `Unbound` | `Session::unbound(time, suite)` | `Option<SuiteId>` | The handshake ran and the offers were not bound-and-verified. `Some(id)` = a suite id was observed (mapped or not). `None` = the transport reported no suite for this session. |
| `Unobservable` | `Session::unobservable(time)` | nothing session-specific | The transport class *cannot* report what ran (Rust QUIC today: quinn exposes no negotiated key-exchange group). Distinct from `Unbound{None}`: `None` says "this session had no suite to report"; `Unobservable` says "the host never had the ability to report". |

`Unobservable` cannot be `Bound`: a verified binding is a token minted
from an observed suite, so the state is unconstructible, not merely
disallowed.

## 2. Mapping to level, verdict, findings, pin state

`level = suite().and_then(|id| reg.pq_level(id)).unwrap_or(0)`
(`impl/picr-core/src/pin.rs:505-506`). All three kinds resolve the same level table; anything
that produces no known suite is today's level 0.

| | `Bound` | `Unbound{Some}` / `Unbound{None}` | `Unobservable` |
|---|---|---|---|
| level | registry level of bound suite | registry level, else 0 | 0 |
| `bound` flag | true (token = proof) | false | false |
| Global floor `BelowGlobalFloor` (`impl/picr-core/src/pin.rs:516-523`) | applies | applies (level 0 < floor refuses) | applies |
| `SuiteUnknown` (`impl/picr-core/src/pin.rs:512-515`) | never | `known.is_none()` → minted | minted (its doc already names this case, impl/picr-core/src/pin.rs:80-82) |
| Static pin `BelowStaticPin` (`impl/picr-core/src/pin.rs:529-537`) | applies | applies | **applies** — a static pin is a host-asserted floor; inability to observe cannot waive it |
| Learned-pin evidence findings: `SuiteWeakened`, `BindingLost`, `Expired`, `PostExpiryBelowPrior`, `PostExpiryBindingLost` (`impl/picr-core/src/pin.rs:552-597`) | applies | applies | **never** — see §3 |
| `learn()` write path (`impl/picr-core/src/pin.rs:610-655`) | refreshes pin, may raise level, sets `binding` | refreshes only if `level >= pin.level`; `level==0 && !bound` returns early | never reads or writes per-peer state |
| Audit event | `Raised`/`BindingPinned`/`SuiteChanged` per B-rules | findings + `Expired`/`StoreFull` | one host-provenance event (`TransportUnobserved`) + `SuiteUnknown`; no per-peer evidence findings |

## 3. The chair's bar: a case where `Unobservable` ≠ `Unbound{None}`

There **is** a concrete case where the two encodings produce different
verdicts for identical wire behavior. It needs one legal policy and one
live pin:

- Policy: `on_weakened: Action::Refuse`. `Action::Refuse` is a real
  variant (`impl/picr-core/src/pin.rs:56-60`), `on_weakened` is a public policy field
  (`impl/picr-core/src/pin.rs:73-76`), `PinPolicy::validate` places no restriction on it, and
  `flag()` turns it into `Verdict::Refuse` (`impl/picr-core/src/pin.rs:430-436`).
- State: peer P has a live, non-stale learned pin at level 3.
- Session: QUIC session through the unguarded-transport path (Track A's
  `observe_unknown_suite`, `impl/picr-libp2p-rs/src/handle.rs:239-247` on
  `merge-rehearsal`). Quinn cannot report the negotiated
  group; the transport measured *nothing*.

**Encoding as `Unbound{None}` (today):** the session reaches the
per-peer block. `bound == false`, `level 0 < pin.level 3`, so
`Finding::SuiteWeakened { pinned: 3, actual: 0 }` is minted at
`impl/picr-core/src/pin.rs:587-593` and `flag()` sets `Verdict::Refuse`. If `pin.binding`,
`BindingLost` also fires (`impl/picr-core/src/pin.rs:594-597`). The session is **refused on
a downgrade measurement that never happened** — `actual: 0` is
fabricated; spec rule at spec/draft-v0.2.md:508-516 says only an unbound
session *below the level* produces `SuiteWeakened`, presuming the
session's suite was actually measured.

**Encoding as `Unobservable`:** the store mints `SuiteUnknown`
(global, level-0) plus the host-provenance `TransportUnobserved` event,
evaluates global floor and static pin, and never reads the learned
record — `SuiteWeakened` is impossible by construction. Same wire
behavior, verdict **Accept** under the same `on_weakened: Refuse`
policy.

That is the difference the bar asks for: **Refuse vs Accept on the same
bytes**, and it is not reachable any other way — hosts today cannot
express "punish measured downgrades, merely log what I cannot see"
because both inputs collapse into `unbound + None` and hit the same
`on_weakened` lever. The distinction is policy-meaningful, not cosmetic:
`on_weakened` is a *detection* policy (its doc says evidence below the
pin); `Unobservable` is absence of evidence.

### Audit difference even without refusal

Under the default all-`Log` policy the verdicts agree, but the audit
streams still differ: `unbound+None` writes `SuiteWeakened{pinned:3,
actual:0}` and `BindingLost` **onto the peer's record** — asserting the
peer weakened and dropped its binding when the host simply could not
see. `Unobservable` writes a host-side provenance event only. This
matters post-#727: when Noise 0.2.x acquires a registry id, an
"unobservable" record was never a downgrade, while a genuine
`Unbound{Some(0x0302)}` was — and `unbound+Some(unmapped)` remains the
honest encoding for "observed but unmapped" (level 0 via `impl/picr-core/src/pin.rs:505`,
`SuiteUnknown` via `impl/picr-core/src/pin.rs:512-515`), unchanged by this kind.

### Why not just provenance (ruling 6)?

Recording "why unknown" in `tests/vectors/guard_mapping.json`/audit provenance
yesterday was the right call for a *field* — but provenance notes ride
on events that still mint `SuiteWeakened{actual:0}` and can still
refuse under `on_weakened`. The kind exists precisely to remove the
verdict leverage and the fabricated `actual` field, neither of which a
provenance annotation can do. If the chair judges `on_weakened: Refuse`
on unobservable sessions to be *desired* behavior, the honest cheaper
encoding is: keep `unbound+None`, document that unknown suites are
treated as measured-at-0 for pin comparisons — and drop this kind. The
kind earns its place only with the "no per-peer evidence findings"
mapping above; as a pure relabel it duplicates provenance and should
not ship.

## 4. Semantics deltas vs the v2 prototype

- `SessionEvidence` gains `Unobservable`; `Session::suite()` returns
  `None` for it; `binding()`/`binding_verified()` return `None`/`false`.
- `observe_inner` (`impl/picr-core/src/pin.rs:493-499`) gains an early branch parallel to
  `!authenticated` (`impl/picr-core/src/pin.rs:524-527`): after global findings and the
  static-pin check, an unobservable session pushes
  `EventKind::TransportUnobserved` and returns before the learned-record
  block. It therefore also never triggers lazy expiry or `PostExpiry*`
  findings — an unobservable session neither ages out nor preserves a
  pin, matching "no evidence" (a refused-session equivalent; the record
  simply goes unread).
- New `EventKind::TransportUnobserved` (audit/serializer diffs across
  ports) vs reusing `SuiteUnknown`: the event is keyed to the peer the
  host *did* authenticate (libp2p QUIC runs a TLS 1.3 handshake through
  rustls — identity auth is real evidence even though the negotiated
  group is hidden), but the claim is about the host's transport, not
  the peer's offers. A distinct kind name keeps that distinction
  grep-able; the alternative is a `provenance` field on the existing
  event.
- `observe_unauthenticated` (`impl/picr-core/src/pin.rs:484-491`) is **not** a substitute: QUIC
  sessions are identity-authenticated, so they must reach the store via
  `observe(&AuthenticatedPeer, …)`; the unauthenticated path would
  wrongly suppress the static-pin check too (it returns before it).

## 5. Questions for the chair

These were the open questions when the draft was written. The merged
implementation chose the draft's answers: `Unobservable` does not skip
`BelowStaticPin`, and the audit shape is a distinct
`EventKind::TransportUnobserved`.

1. Does `Unobservable` skip `BelowStaticPin`? Draft says no — a static
   pin is a hard host requirement. Alternative: skip, on "no measurement
   no finding" grounds.
2. Event shape: new `EventKind::TransportUnobserved` vs `SuiteUnknown`
   with a provenance tag. The former costs one variant per port; the
   latter reuses ruling-6's provenance channel.

Resolved on this branch, not a chair question:

- Vector shape: `tests/vectors/pin.json` session entries
   gain one optional `"unobservable": true` marker (suite must be
   `null`, `binding_verified` must be `false`); existing entries are
   unchanged and the marker is additive. The Rust runner implements it
   (`impl/picr-core/tests/json_vectors.rs:250-260`). Shared `unobservable` cases are deferred
   until the py/go/js ports implement the same evidence model, since an
   untyped port cannot mint `TransportUnobserved` and would fail the
   expectation; until then each typed port covers the kind in its own
   tests. The legacy translation the runner already performs
   (`binding_verified: true` with no known suite becomes an unbound
   session and expected event metadata is rewritten to `false`,
   `impl/picr-core/tests/json_vectors.rs:264-283`,
   `impl/picr-core/tests/json_vectors.rs:530-547`) is now a written rule in
   `tests/vectors/README.md` and `impl/picr-core/MIGRATION.md`.
