# Typed session evidence

Status: implemented in all four cores; implementation design note, not
normative spec language. This note uses the Rust names. Rust has had these
types since v0.2.0-alpha. [TypeScript](#typescript), [Go](#go) and
[Python](#python) got them later and list the old calls below.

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
authenticated and neither reads nor writes per-peer state. Such a session
must not pass for the peer that it claims (section 7.6).

`Unobservable` cannot be `Bound`: a verified binding is minted only from
an observed suite. No session can claim a binding for a missing suite or
for one that the registry does not know. The specification forbids such a
claim (section 7), so the shared vectors do not contain one, and the
runners of all four cores reject it.

## Policy mapping

All suite evidence resolves through the same registry level table. The
table assumes an authenticated peer and the same registry at verification
and observation. Without authentication only the global checks run,
followed by `Unauthenticated`. A binding token for a suite unknown to
the observation registry does not count as a binding.

| | `Bound` | `Unbound` | `Unobservable` |
|---|---|---|---|
| Level | Registry level of the verified suite | Registry level of the observed suite, or 0 when absent/unknown | 0 for global/static policy purposes |
| `SuiteUnknown` | Never | Emitted when no registry-known suite is available | Emitted |
| Global floor | Applies | Applies | Applies |
| Static pin | Applies | Applies | Applies; inability to observe cannot waive a host-configured floor |
| Learned-pin findings (`SuiteWeakened`, `BindingLost`, post-expiry findings) | `SuiteWeakened` below the learned level, `PostExpiryBelowPrior` below an expired one. Never a lost binding | Below the learned level or missing a previously pinned binding | Never minted from unobservable evidence |
| Learned-pin state | Can refresh, raise, pin binding, and update `last_suite` | Can refresh only according to the normal learned-pin rules | Neither read nor written |
| Lazy expiry | Applies normally | Applies normally | Does not trigger or consume expiry |
| Additional audit | Normal learned-pin events | Normal learned-pin events | `TransportUnobserved` marks host provenance |

The distinction matters because `Unbound(None)` and `Unobservable` are
different facts. `Unbound(None)` says a measurable transport reported no
suite for this session; it can produce findings but cannot create or refresh a pin. `Unobservable` says the host could not measure the suite at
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

`PinStore::restore` and file snapshot loading accept persisted binding
pins without a live `VerifiedBinding`. A forged level or binding flag can
change later verdicts. A forged `last_suite` alone can only change the
audit trail. Protect the snapshot and its directory.

## TypeScript

The compiler checks the types, and the package checks them again at run
time, because plain JavaScript callers have no compiler. A `Session` and
a `VerifiedBinding` have private constructors and cannot be changed. The
pin store throws a `TypeError` for everything else, including the plain
objects of version 0.2.0-alpha:

| Before | Now |
|---|---|
| `verifyAs(...)`, then `bindingVerified: true` | `Session.bound(time, verifyBindingAs(...))` |
| `bindingVerified: false` | `Session.unbound(time, suite)` |
| `unobservable: true` | `Session.unobservable(time)` |
| `observe` with `identityAuthenticated: true` | `observe` |
| `observe` with `identityAuthenticated: false` | `observeUnauthenticated` |

There is no `AuthenticatedPeer` in TypeScript. A host that must choose
between two methods has to answer the same question, and a peer ID stays
a string.

## Go

`Session` and `VerifiedBinding` are structs with private fields. The
compiler finds every place that still sets the old fields:

| Before | Now |
|---|---|
| `VerifyAs(...)`, then `BindingVerified: true` | `binding, err := VerifyBindingAs(...)`, then `SessionBound(now, binding)` |
| `BindingVerified: false` | `SessionUnbound(now, suite)` |
| `Unobservable: true` | `SessionUnobservable(now)` |
| `Observe` with `IdentityAuthenticated: true` | `Observe` |
| `Observe` with `IdentityAuthenticated: false` | `ObserveUnauthenticated` |
| `session.Suite == nil` | `_, ok := session.Suite()` |

Go code can always write `VerifiedBinding{}`. That value is no proof.
`SessionBound` makes an unbound session without a suite from it, which is
level 0. So a host that ignores a failed check gains nothing: a peer with
a learned level is refused.

There is no `AuthenticatedPeer` in Go either, for the same reason as in
TypeScript.

## Python

Python has no private constructors. `Session(...)` raises `TypeError`,
and the store takes only an object whose type is exactly `Session`, made
by `Session.bound`, `Session.unbound` or `Session.unobservable`. `bound`
takes only a `VerifiedBinding`, which `verify_binding` and
`verify_binding_as` return:

| Before | Now |
|---|---|
| `verify_as(...)`, then `binding_verified=True` | `Session.bound(time, verify_binding_as(...))` |
| `binding_verified=False` | `Session.unbound(time, suite)` |
| `unobservable=True` | `Session.unobservable(time)` |
| `observe` with `identity_authenticated=True` | `observe` |
| `observe` with `identity_authenticated=False` | `observe_unauthenticated` |

This stops mistakes, not a host that wants to lie: `object.__new__` and
`object.__setattr__` still build a proof. There is no `AuthenticatedPeer`,
for the same reason as in TypeScript.

In the libp2p guard, `check_offers` returns the proof and
`after_handshake` takes it, or `None`, as `binding`. A proof for another
suite than the transport reports raises `ValueError`. A transport that ran
the check itself hands the proof to the adapter as `picr_binding`.

## Port and vector status

All four ports run the shared `"unobservable": true` cases in
[the pin vectors](../../tests/vectors/pin.json) and differential traces.
All four use separate session constructors. These API choices do not change
the wire format.
