# Typed evidence: decision packet

Status update, 2026-12-13: this proposal was adopted into
`merge-rehearsal` at `436d16f`. The text below is the pre-merge decision
record; "proposal branch" wording is historical. Python, Go and
TypeScript still use the legacy session shape in that integration.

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
authenticate this peer. One honest limit up front: these tokens prove
that a check was run, not that it was run for this connection. They
carry no transcript binding or freshness marker, and nothing stops a
host from reusing one. That is stated plainly in
`impl/picr-core/MIGRATION.md`, and it is a non goal of the design, which
enforces type level bookkeeping,
not cryptographic freshness.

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
a temporary pre-change regression shown to the meeting on 2026-12-12
and not retained in the final tree.

On this proposal branch the same bytes encode differently. The guard
sends `Session::unobservable`. The store logs `SuiteUnknown` and a
`TransportUnobserved` marker, applies the global floor and the static
pin, and never touches the peer's learned record. Verdict: Accept.
Same wire behavior, different verdict, and the difference is the point
of the kind: a host can now say "punish measured downgrades, merely
log what I could not see", which is unexpressible today. The proof is
`unobservable_session_logs_instead_of_weakening` in
`impl/picr-core/tests/regressions.rs`, and a planted bug that collapses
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
  Roughly 150 to 300 lines each, plus test churn.
- The `tests/vectors/pin.json` session schema gains one optional
  `"unobservable": true` marker. It is additive and existing entries are unchanged. The Rust
  runner implements it today; shared vector cases using it land when
  the other ports implement the same evidence model, because an untyped
  port cannot produce the `TransportUnobserved` event. The difftest
  trace schema shares the marker: `impl/picr-core/examples/gen_traces.rs`
  mints unobservable sessions only under its `--unobservable` flag, off by default until
  the ports catch up. One caveat is now written down as a rule: legacy
  entries with `binding_verified: true` and no known suite cannot be
  represented under the typed API, so runners translate them to unbound
  sessions and rewrite the expected metadata. That rule is in
  `tests/vectors/README.md` and `impl/picr-core/MIGRATION.md`.
- One new audit event kind (`TransportUnobserved`) needs a line in each
  port's event serializer.
- The spec needs a short section describing the evidence kinds and the
  mapping. A draft exists at `docs/design/typed-evidence-spec-draft.md`.

## What breaks for existing users

This is an API change, not a wire change.
`impl/picr-core/MIGRATION.md` covers it. Callers that only need the negotiated suite keep `verify`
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

- Tokens prove a check ran, not that it ran for this connection.
  `VerifiedBinding` and `AuthenticatedPeer` are reusable values with no
  transcript or freshness marker. A buggy or malicious host can mint a
  session from a stale token. The types enforce bookkeeping (you cannot
  claim a check you never ran) and nothing more.
- The four ports drift again. Each port must implement the same
  evidence model or difftest comparisons get murky. Mitigation: the
  shared vector format changes only by an optional marker, so every
  existing case keeps all ports honest, and the unobservable cases land
  once each port has the model.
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
