# Verification and adversarial testing

Status: public guide to the verification layers in this repository. The
machine-readable formats are documented in
[../tests/vectors/README.md](../tests/vectors/README.md); this note
explains the security invariants those formats protect and records the
non-obvious edge cases maintainers should preserve when changing the
implementations.

PICR's assurance comes from layering several independent checks:

| Layer | What it proves |
|---|---|
| Fixed conformance vectors | Exact cross-port behavior for offer encoding/decoding, negotiation, pin-store operations, audit events, persistence, and edge inputs. |
| Adversarial pin vectors | Hostile or unusual persistence/evidence sequences stay inside the documented trusted-storage and learned-pin semantics. |
| Guard-mapping vectors | Protocol ids, transport capability rows, TLS group names, and unknown inputs receive the same honest suite evidence in every guard. |
| Randomized differential traces | Python, Go, and TypeScript reproduce Rust behavior over generated pin-store, negotiation, and decode cases, including migrations, hostile imports, and transport-unobservable evidence. |
| Generative and model checking | Random or bounded-exhaustive operation sequences preserve state-machine invariants independent of any fixed vector list. |
| Live transport and MITM tests | Refusal happens at the documented integration point on real libp2p sessions, and the active downgrade demonstration distinguishes guard-off acceptance from guard-on refusal. |

A green implementation is not one that merely accepts the expected
sessions. Refusals, audit ordering, exact event metadata, deletion
effects, and persistence effects are all part of the oracle.

## Pin-store persistence invariants

The fixed adversarial vectors and the generative harness pin these
rules across the cores:

- Capacity is never exceeded. `restore` never purges stale records;
  stale occupants count toward a new-peer capacity check, while
  same-peer replacement is allowed because occupancy does not increase.
  The insertion path in `observe` is the path that may purge stale
  occupants when full.
- `restore` is registry-free trusted storage. It validates the record
  shape and structural bounds it can check, but it cannot know whether
  `last_suite` is a real suite, whether it is consistent with the
  record level, or whether the record was written honestly. Forged
  `last_suite` data can mint or suppress audit, never a verdict.
- Old export shapes without `last_suite` remain acceptable. A missing
  suite trail is adopted silently by later qualifying evidence; an
  export/import round trip preserves a present suite trail exactly.
- Expiry and reset erase the whole record, including `last_suite`.
  After either deletion point the next accepted session starts a fresh
  trail rather than reporting continuity with the deleted suite.
- Audit order is observable. When one accepted session raises the
  level, newly pins the binding, and changes the suite, the order is
  `Raised`, `BindingPinned`, `SuiteChanged`.
- Audit emission and deletion are separate effects. A lazy `Expired`
  event on a refused session does not consume the stale record. An
  accepted session that consumes a stale record must replace it with
  exactly the fresh record implied by the state machine. Capacity-purge
  victims must actually be gone, and a record disappearing without an
  authorized deletion is a failure even if some audit event was
  emitted.
- Refused and unauthenticated observations leave per-peer pin state
  untouched. In particular, a refused downgrade cannot rewrite
  `last_suite`, refresh `last_refreshed`, consume expiry, or insert a
  new record.
- A record's level is monotone for its lifetime. It can decrease only
  after an authorized deletion or overwrite point: accepted stale
  replacement, capacity purge, reset, or restore overwrite.
- Expiry is inclusive: a session exactly `max_age` after
  `last_refreshed` expires the record. Backwards clocks are outside the
  host-obligation boundary, but tests still exercise skew so only
  invariants not dependent on monotonicity are asserted.
- Equal-timestamp same-level suite evidence is arrival ordered. The
  store does not invent a tie-breaker the spec does not define.
- Restoration, getters, and exports must not expose mutable aliases to
  live store state. This is especially important for languages with
  pointer or reference values: mutating caller input or exported state
  must not rewrite the stored suite trail without an audit event.

## Guard evidence invariants

Unknown, unobservable, and absent evidence must not be upgraded into
positive evidence:

- A protocol id or TLS group outside the registry is unknown evidence,
  not hybrid evidence. Unsettled hybrid Noise draft ids are therefore
  unknown until the specification and implementation ids settle.
- A reported but unknown or unmappable TLS key-exchange group is
  unknown evidence; it must not fall back to a common hybrid suite such
  as X25519MLKEM768. A runtime or transport class that cannot report the
  group is unobservable instead, with the learned-record boundary below.
- Nonzero global floors, static pins, and `on_unknown_suite=Refuse`
  each independently refuse unknown-suite evidence where they apply.
- An accepted unknown-suite session can consume an expired record. A
  refused unknown-suite session may report the expiry finding but must
  retain the stale record because refused evidence is non-mutating.
- Rust QUIC's opt-in unobservable path is not measured suite evidence.
  Global floors, static pins, and the unknown-suite action still apply,
  but learned-pin state is neither read nor written and unobservable
  evidence cannot mint `SuiteWeakened`, refresh a pin, or trigger lazy
  expiry.
- Transport capability rows are honest inventory. An `unguarded` row
  means the transport bypasses the guard; it is not permission to guess
  a suite. Browser QUIC-family transports and other bypassing
  transports must stay visible as coverage limits until instrumentation
  exists.

The highest-value failure mode is overstating unknown evidence as
hybrid evidence. It defeats floor and static-pin refusal and also
poisons learned-pin state with positive evidence the transport never
measured.

## Generative pin-store checking

`impl/picr-core/tests/pin_fuzz.rs` drives randomized sequences of
`observe`, `restore`, `reset`, and export/restore round trips. It
generates peer sets, known and unknown suites, absent suites, policy
fields, static pins, operation order, small capacities, and a clock
that can move backwards. The important invariant is that the model is
computed from the pre-operation store snapshot: audit omissions,
minted events, suppressed events, and state mutations are independent
failures.

The harness asserts exact event counts and fields for `Raised`,
`BindingPinned`, `SuiteChanged`, lazy `Expired`, purge `Expired`, and
`StoreFull`; capacity and floor monotonicity; exact restore acceptance
and effect; byte-identical non-mutation for refused or unauthenticated
observations; and lossless export/restore round trips. Counterexamples
should be minimized and then pinned as fixed vectors so every port can
replay them.

The Rust generative harness still uses observable sessions. Typed
unobservable evidence is covered by the Rust typed-vector runner, the
exhaustive model check, Rust guard tests, fixed cross-port pin vectors,
and the randomized differential corpus: `tools/difftest.sh` generates a
share of unobservable sessions and the Python, Go, and TypeScript
replayers all preserve the marker and exact `TransportUnobserved` audit
event.

## Mutation-testing lessons

Mutation testing is a supplement, not a release gate, but its survivor
analysis is useful when reviewing coverage:

- Shared vectors are strong at catching semantic mutations in
  observe/learn/restore and negotiation ordering. They have caught
  action-selection swaps, watermark direction mistakes, refresh-time
  inversion, expiry-boundary operand swaps, refresh/last-suite gate
  tightening, post-expiry policy changes, incorrect `Raised.from`
  values, floor-combination inversion, and inverted binding predicates.
- User-facing diagnostics and simple accessors need direct tests. Empty
  error `Display` bodies and a default-returning `PinStore::policy`
  accessor survived until explicit regression tests were added.
- Some syntactic mutants are behaviorally equivalent. For example,
  losing the purge watermark only makes the stale scan do more work
  because the scan re-evaluates each record; changing the purge removal
  count is currently dead arithmetic because no caller consumes it.
  Equivalent mutants should be documented rather than used to weaken
  assertions.
- Mutation coverage is scoped. A pin-store/negotiation mutation pass
  does not prove guard wiring, live transports, or non-Rust ports.
  Compile-killed mutants in a typed API are type-system evidence, not
  test evidence.

## Maintenance rule

Do not fix a failing implementation by deleting or weakening its
negative case, unknown-input case, exact audit expectation, or exact
state expectation. If behavior intentionally changes, first update the
spec or design decision, then update the shared oracle and every
runner in the same change. For guard behavior, preserve the distinction
between measured evidence, unknown evidence, unobservable evidence, and
transports with no guard coverage.
