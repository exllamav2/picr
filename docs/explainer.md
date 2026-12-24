# PICR in five minutes

PICR is a small spec plus a reference Rust library for downgrade
resistant key exchange negotiation during the post quantum migration.
It exists because of a problem you can see in libp2p today, and it is
directed at exactly the audience of libp2p/specs PR 727: developers
who want post quantum key exchange without quietly losing it later.

## The problem

libp2p picks its security protocol with multistream-select, in
plaintext, before the handshake starts. The dialer proposes protocol
ids one at a time, in its order of preference, and the listener
answers `na` ("not available") until it accepts one. Only then does
the authenticated handshake run. A dialer implementing the draft could propose
`/noise-mlkem768-hfs/0.1.0` (the draft post quantum Noise in PR 727)
before plain `/noise`. An active man in the middle can answer `na` to
the hybrid proposal on the listener's behalf. Both sides then fall
back to classical X25519 and neither one notices, because nothing in
the handshake covers the negotiation. The attacker records the traffic now and,
if a large quantum computer ever exists, decrypts it later. This is
the harvest now, decrypt later attack, and it applies to any protocol
that picks its suite in plaintext and never authenticates the choice.

PICR has two parts. The first is a per handshake check that catches
tampering with the offer list. The second is a pin store that
remembers, across sessions, what each authenticated peer has actually
run, the same idea as HSTS applied to key exchange.

## Part one: bind the offer into the handshake

The fix for the announcement itself is to put each side's offer inside
the authenticated handshake transcript, where the transport's own
integrity already protects it. This is binding profile BP-T in the
spec: transports with extensible authenticated handshake payloads, such
as Noise `NoiseExtensions`, TLS extensions, or QUIC transport
parameters. The demo implements the Noise profile: the responder's
offer rides in message 2 and the initiator's in message 3, both covered
by the handshake transcript and the peer's static key. TLS 1.3 group
selection does not follow `expected`, so a TLS profile must define how
`expected` is computed; no such profile exists yet (spec §5).

Each offer is a small record: a `picr_version` (2), a `min_pq_level`
floor, and an ordered list of suite ids, most preferred first. The
suite ids are codepoints from the IANA TLS Supported Groups registry
used as labels for a key exchange component set, such as 0x11ec for
X25519MLKEM768 and 0x001d for X25519.

Then neither side trusts what the transport negotiated. Both peers
hold both authenticated offers, run the same function `expected` over
them, and compare the result against the suite that actually ran.
`expected` walks the initiator's offer in order and picks the first
suite the responder also offered, that the shared registry knows, and
whose post quantum level meets the larger of the two `min_pq_level`
values. `verify` takes the offers in (initiator, responder) order on
both sides. Rust hosts call `verify_binding_as` with their own role;
it puts the offers in that order and returns the evidence token the pin
store consumes. If the result does not match, the handshake aborts
before any application data. Nothing is transmitted as a claim; the selection is
recomputed, never signalled.

```mermaid
sequenceDiagram
    participant A as Dialer
    participant M as MITM
    participant B as Responder
    Note over A,B: today: plaintext announcement, attacker strips hybrid
    A->>M: propose hybrid (plaintext)
    M-->>A: forged na
    A->>B: propose /noise
    B-->>A: accept, classical runs, no alarm
    Note over A,B: with PICR: offers bound into the Noise transcript
    A->>B: Noise msg 1
    B->>A: msg 2 + responder offer (authenticated)
    A->>A: verify_binding_as(Initiator, own offer, peer offer, actual)
    A->>B: only on success, msg 3 + initiator offer (authenticated)
    B->>B: verify_binding_as(Responder, own offer, peer offer, actual)
    alt offers match what ran
        A->>B: application data
    else stripped or tampered
        A->>A: abort before application data
    end
```

A bound offer cannot be edited on the wire. The attacker's remaining
move is to remove the binding entirely, which is what part two is for.

## Part two: the pin store, HSTS for key exchange

A stripped offer looks exactly like an honest peer that never
upgraded, so no single handshake can tell them apart. `PinStore`
answers this the way HSTS does for HTTPS: per authenticated peer, it
remembers two things that drive decisions, plus two bookkeeping fields.

- `level`: the highest post quantum level this peer has actually run
  with us. This is the watermark.
- `binding`: whether it has ever completed a bound, verified
  handshake, including one on a classical suite. A peer that once
  bound its offer and later shows up without it is the stripped
  extension case.
- `last_refreshed`: when accepted evidence last met or exceeded the level. It only
  moves forward.
- `last_suite`: the suite of the session that last created or
  refreshed the pin. This is audit data, not a security fact.

In Rust each completed session is typed evidence:
`Session::bound(time, binding)` when the binding check passed,
`Session::unbound(time, suite)` for an allowed handshake without a binding, or
`Session::unobservable(time)` when the transport class cannot report
what ran at all. A failed verification aborts before observation.
`PinStore::observe` receives the peer identity in an
`AuthenticatedPeer` token produced after transport authentication.
`observe_unauthenticated` handles the remaining sessions, which read and
write no per peer state. An unobservable session still counts as level 0
for floors, but it also leaves the learned record unread and unwritten;
it is host provenance, not a measured downgrade.

After every handshake the store may report findings. Exact names from
`impl/picr-core/src/pin.rs`:

| Finding | Meaning |
|---|---|
| `BelowGlobalFloor` | The session ran below the policy's `global_min_pq_level`. Always refused. |
| `BelowStaticPin` | An operator set a static pin for this peer and the session is below it. Always refused. |
| `SuiteWeakened` | A live pin says this peer reached a higher level, and this session is below it, bound or not. |
| `BindingLost` | The pin says this peer has bound its offer before, and this session is unbound. |
| `SuiteUnknown` | The session's suite is not in the registry, or the transport reported none for a measurable session. Treated as level 0. Unobservable sessions (`TransportUnobserved`) also emit it. |
| `PostExpiryBelowPrior` | The pin had already expired, and this session is below what it said, bound or not. Always logged, never refused. |
| `PostExpiryBindingLost` | The expired pin had `binding` set, and this session is unbound. Logged, best effort. |

A bound, verified session below the pin is reported too. If Alice
offers `[X25519, X25519MLKEM768]` and Bob offers the reverse, whoever
dials decides the order, so one direction can honestly run classical
while the other runs hybrid. Both offers were authenticated and
`expected` was satisfied, but the offers cover only the suites they
list, not an earlier choice between transports or security protocols.
The store cannot tell this case from a downgrade, so any session below
the level produces `SuiteWeakened`. Order offers strongest first and
the case does not arise.

For a live learned pin, `SuiteWeakened` is `Refuse` by default: PICR is
fail-closed after positive evidence rather than silently continuing on a
weaker session. Unknown-suite and binding-loss findings remain `Log` by
default. A measurement or migration deployment can explicitly set
`on_weakened` back to `Action::Log`; operators can also reset a peer
after a verified honest rollback. Additional prevention comes from a
static pin, stricter explicit actions, or having the dialer put
`required_pq_level` into its own offer's `min_pq_level` so the handshake
itself cannot settle lower.

Pins are not forever. `max_age` (180 days by default) expires a pin
that has not been refreshed. Expiry is lazy: the record is deleted the
next time an authenticated, observable session is accepted for that
peer, or by a capacity purge. Refusal leaves the record intact.
`reset` is the audited per peer forget.

A restart forgets every pin unless the host keeps them. The libp2p guards
can save them to a [pin file](design/pin-files.md) by themselves. A host
with its own storage uses `iter` and `restore`.

## What it does not do

This is early research, and the honest limits matter.

- **First contact is unprotected.** An attacker present at every
  connection since the beginning is indistinguishable from a weak
  peer. This is the HSTS preload problem; static pins are the answer
  for peers that matter. Two libp2p peers that both run the experimental
  [negotiation check](../spec/bp-c-libp2p.md) also notice when someone
  removed TLS from their very first negotiation.
- **Offer carriage is experimental.** Stock libp2p sessions carry no
  PICR offer. Go's opt-in `BindNoiseConstructor` verifies offers inside
  Noise. Rust provides a compatible codec without a transport hook.
  Neither binds the earlier choice between TLS and Noise. The
  negotiation check covers that choice without offers.
- **No outside review yet.** The design went through several rounds
  of adversarial review (see note 011), but nothing independent has
  looked at it, there is no formal verification, and the design may
  still change.
- **Prevention is narrow, not universal.** A session below a live
  learned pin is refused by default, bound or not; measurement-first deployments
  can explicitly choose the log-only posture. Unknown-suite and
  binding-loss findings are still log-only by default. Pins only track
  `pq_level`, so a move between two suites at the same level is not a
  downgrade finding; it is recorded only as a `SuiteChanged` audit
  event when a refreshing session's suite differs from `last_suite`.
  Post-expiry findings are best effort.
- **Decay is not prevented.** An attacker who keeps strong evidence from
  completing for `max_age` (180 days by default) lets the pin expire.
  After expiry, a session below the old level is logged as
  `PostExpiryBelowPrior` if the stale record is still present. Other policy checks can still refuse.
- **Identity is not post quantum.** libp2p peer IDs are classical
  signatures today. PICR protects key exchange against harvest now,
  decrypt later; it does not make identity post quantum.

## How to try it

```sh
cd impl
cargo test --workspace
cargo run -p picr-demo
```

`cargo test --workspace` runs the conformance vectors, regression
tests, and property tests for `picr-core` (the demo's Kyber build
needs a C compiler).

`cargo run -p picr-demo` runs an in-process suite strip attack
against a real hybrid Noise XX handshake. It shows, in order: a clean
hybrid run that raises the pin; a first contact strip that is
accepted silently because nothing can catch it; a pinned peer under
strip, where the bound offer causes a `Mismatch` abort and forcing
the legacy path produces `SuiteWeakened` and `BindingLost` under an
explicit log-only measurement posture; the same attack refused by the
default `Action::Refuse` posture; a dialer putting
`required_pq_level` into `min_pq_level` so the handshake itself
aborts; a bit flip rejected by Noise; a faulty peer whose offer disagrees
with the negotiated suite; a malformed offer rejected by `Offer::decode`; a wrong static key producing
`Unauthenticated`; and
a bound classical run that still pins `binding`, so a later legacy
session reports `BindingLost`.

Ports and prototypes:

- `impl/picr-py`, `impl/picr-go`, and `impl/picr-js`: Python, Go, and
  TypeScript ports of `picr-core`, run against the same conformance
  vectors and randomized Rust traces.
- `impl/picr-libp2p-rs`, `impl/picr-libp2p-go`, `impl/picr-libp2p-js`,
  and `impl/picr-libp2p-py`: prototype guards for the four libp2p
  stacks. They exercise the learned-floor half over real localhost
  transports; none is upstream or production ready.

## Further reading

- [Spec, draft v0.2](../spec/draft-v0.2.md): suite registry, offer
  record, `expected` and `verify`, binding profiles, the pin store,
  threat model, and test vectors in section 10.
- [Research note 011](research/011-v0.2-redesign.md): why v0.2 was
  redesigned, what changed, the known weaknesses, and the open
  questions.
- [Test vectors](../tests/vectors/): language neutral JSON vectors,
  and [vectors.rs](../impl/picr-core/tests/vectors.rs), the Rust
  conformance tests. The spec's section 10 tables are the normative
  text. [Verification and adversarial testing](testing.md) summarizes
  the wider oracle.
