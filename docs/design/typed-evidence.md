# Typed session evidence

Status: implemented in the Rust core; implementation design note, not
normative spec language. Python, Go, and TypeScript still expose the
legacy portable session shape described by spec draft v0.2. This note
records the Rust API semantics independently of the development process
that produced them. The migration recipe is in
`../../impl/picr-core/MIGRATION.md`.

## Problem

The legacy session shape carries three host assertions as plain data:
which suite ran, whether the transport authenticated the peer identity,
and whether the peer's authenticated offer was verified. Nothing in the
type prevents a caller from setting those fields without performing the
corresponding checks. Typed evidence moves those assertions into values
that only the relevant check can produce, so accidental misuse becomes a
compile-time API error in Rust.

The design deliberately does **not** attempt cryptographic freshness.
`VerifiedBinding` and `AuthenticatedPeer` prove that a check was run;
they do not prove that it was run for the connection currently being
observed. They carry no transcript binding or freshness marker, and a
host can deliberately reuse one. The types enforce bookkeeping, not host
honesty.

## Evidence kinds

Rust sessions are one of three kinds:

| Kind | Constructor | Meaning |
|---|---|---|
| `Bound` | `Session::bound(time, binding)` | `verify_binding` or `verify_binding_as` succeeded. The returned `VerifiedBinding` names the suite and PICR version confirmed by the recompute-and-compare check. |
| `Unbound` | `Session::unbound(time, suite)` | The handshake ran and offers were not bound-and-verified. `Some(id)` is an observed suite id, whether or not the registry knows it; `None` means this measurable transport had no suite to report for this session. |
| `Unobservable` | `Session::unobservable(time)` | The whole transport class cannot report which suite ran. This is host provenance about observability, not a measurement of the peer. |

Peer identity is separate. `AuthenticatedPeer::authenticate_with` must
wrap the transport's own identity verification. The authenticated
`PinStore::observe` path requires that token;
`observe_unauthenticated` remains for sessions whose identity was not
authenticated and neither reads nor writes per-peer state.

`Unobservable` cannot be `Bound`: a verified binding is minted only from
an observed suite. Legacy data claiming `binding_verified=true` with no
registry-known suite is therefore not representable. Typed runners
translate it to unbound evidence, matching how the legacy logic treated
it for findings and pin state; the claim is recorded as dropped input,
not as a produced event.

## Policy mapping

All suite evidence resolves through the same registry level table. The
differences are in learned-pin interaction and audit meaning:

| | `Bound` | `Unbound` | `Unobservable` |
|---|---|---|---|
| Level | Registry level of the verified suite | Registry level of the observed suite, or 0 when absent/unknown | 0 for global/static policy purposes |
| `SuiteUnknown` | Never | Emitted when no registry-known suite is available | Emitted |
| Global floor | Applies | Applies | Applies |
| Static pin | Applies | Applies | Applies; inability to observe cannot waive a host-configured floor |
| Learned-pin findings (`SuiteWeakened`, `BindingLost`, post-expiry findings) | Applies when the session is weaker than learned evidence | Applies when measurable evidence is weaker than learned evidence | Never minted from unobservable evidence |
| Learned-pin state | Can refresh, raise, pin binding, and update `last_suite` | Can refresh only according to the normal learned-pin rules | Neither read nor written |
| Lazy expiry | Applies normally | Applies normally | Does not trigger or consume expiry |
| Additional audit | Normal learned-pin events | Normal learned-pin events | `TransportUnobserved` marks host provenance |

The distinction matters because `Unbound(None)` and `Unobservable` are
different facts. `Unbound(None)` says a measurable transport reported no
suite for this session; it is evidence and may produce learned-pin
findings. `Unobservable` says the host could not measure the suite at
all; treating it as measured level 0 would fabricate
`SuiteWeakened{pinned:N,actual:0}` against a peer. Under a strict
`on_weakened` policy that fabrication could refuse an honest connection.
With the separate kind, the host can refuse measured downgrades while
merely logging transports it cannot observe.

Use `Session::unobservable` only when the transport class cannot report
the suite. If the transport can report suites but this session had none,
use `Session::unbound(time, None)`. If it reported a suite unknown to
the registry, use `Session::unbound(time, Some(id))`; both remain
measurable peer evidence.

## Persistence and restore

`PinStore::restore` is the deliberate trusted-storage exception. It can
reload a record containing `binding: true` without a live
`VerifiedBinding` because the record is state the store itself produced
earlier. That exception applies only to persistence. Restore input must
come from storage the host trusts; a forged or hostile store can mint or
suppress audit events even though it cannot directly mint a verdict.
The typed API governs live observations, not the trust boundary of the
host's database.

## Port and vector status

This is currently Rust implementation/API hardening ahead of the spec.
Python, Go, and TypeScript retain the legacy fields and replay the same
portable vectors. The shared vector format has an additive optional
`"unobservable": true` marker; shared unobservable cases can become
portable only after those ports implement the same evidence model.
Until then the existing entries, the documented legacy translation rule,
the Rust model check, and Rust-specific tests keep the typed behavior
covered without making typed evidence a wire requirement.
