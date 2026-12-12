# Typed evidence: decision packet

For Reddux. One page of context, one concrete example, then cost and a
recommendation.

## The problem in one paragraph

The pin store makes security decisions from three claims a host
supplies per session: which cipher suite ran, whether the peer's
identity was checked, and whether the peer's offer was verified. Today
those three claims are plain booleans and an optional number. Nothing
stops a caller from setting them wrong. In fact the tests contain
cases that do exactly that to reach code paths the API should have
ruled out. Typed evidence replaces the raw fields with small proof
objects. A caller can only produce a "verified" session by running the
verify function and getting a token back. A caller can only run the
per peer path by presenting a token that says the transport really did
authenticate this peer.

## The one concrete example

Some transports cannot report which cipher suite ran at all. QUIC on
rust-libp2p is the live case: the library does not expose the
negotiated group. Today the guard encodes that as "unbound session,
suite None". The store reads suite None as a measured level 0.

Now pick the policy a cautious operator would pick: refuse a measured
downgrade (on_weakened = Refuse). Give a peer a learned pin at level 3.
Then let a QUIC session arrive. On plain night-2026-12-11 the session
is refused with `SuiteWeakened { pinned: 3, actual: 0 }`. That is a
downgrade accusation against the peer. Nothing was measured. The
`actual: 0` is fabricated. The test proving this runs green on night:
`unobservable_session_refuses_on_a_measurement_that_never_happened`,
shown to the meeting on 2026-12-12.

On this proposal branch the same bytes encode differently. The guard
sends `Session::unobservable`. The store logs `SuiteUnknown` and a
`TransportUnobserved` marker, applies the global floor and the static
pin, and never touches the peer's learned record. Verdict: Accept.
Same wire behavior, different verdict, and the difference is the point
of the kind: a host can now say "punish measured downgrades, merely
log what I could not see", which is unexpressible today. The proof is
`unobservable_session_logs_instead_of_weakening` in
impl/picr-core/tests/regressions.rs, and a planted bug that collapses
the new kind back into `unbound + None` fails it.

## What adopting costs

Rust is already done on this branch and green.

- picr-core: the three types, the session constructors, the new audit
  event, model check and test rewrites. About 1,400 added lines total
  on this branch, most of it tests and docs.
- picr-libp2p-rs: session construction moved to the typed calls. About
  30 lines plus test updates.
- picr-go, picr-js, picr-py: each needs the same three types in its own
  idiom, plus its vector runner and difftest serializer updated.
  Roughly 150 to 300 lines each, plus test churn. The wire and vector
  formats do not change: session records in pin.json keep the four
  fields, runners translate them into typed calls.
- One new audit event kind (`TransportUnobserved`) needs a line in each
  port's event serializer.
- The spec needs a short section describing the evidence kinds and the
  mapping. A draft exists at docs/design/typed-evidence-spec-draft.md.

## What breaks for existing users

This is an API change, not a wire change. impl/picr-core/MIGRATION.md
covers it. Callers that only need the negotiated suite keep `verify`
and `verify_as`. Callers feeding the pin store switch to
`verify_binding` or `verify_binding_as` and get a token. Sessions are
built with `Session::bound` or `Session::unbound` instead of field
literals. `observe` takes an `AuthenticatedPeer`, which a caller can
only make by running the transport's identity check; the
`observe_unauthenticated` path stays for sessions without one. One
previously expressible state is gone on purpose: "verified but suite
unknown" cannot be constructed, because verification cannot succeed in
that state. Old code that built it gets a compile error, which is the
desired outcome.

## Risks

- The four ports drift again. Each port must implement the same
  evidence model or difftest comparisons get murky. Mitigation: the
  vector format is unchanged, so the shared vectors keep every port
  honest.
- More API surface to teach. Mitigation: the failure modes move from
  runtime to compile time, which is the direction that helps users.
- The `Unobservable` kind is the one genuinely new behavior. If the
  chair decides an unobservable session should refuse under
  on_weakened after all, the kind can be dropped cheaply. The rest of
  the proposal stands on its own.

## Recommendation

Adopt. The prototype exists, is green, and converts a whole class of
"host lied by accident" bugs into compile errors. The Unobservable
kind earns its keep with a verdict difference that is impossible to
express today, demonstrated with running code on both sides of the
change. The cost is bounded and mostly mechanical.
