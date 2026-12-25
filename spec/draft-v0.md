# PICR specification draft v0 (SUPERSEDED by draft-v0.1.md)

**Status: skeleton. Design decisions marked `[OPEN]` are unresolved. The
current draft is [draft v0.2](draft-v0.2.md).**

This document sketches the PICR protocol family. It is intentionally
incomplete: the goal of v0 is to expose the design space and invite
adversarial review before any implementation exists.

---

## 1. Problem statement

A protocol that negotiates cryptographic suites must guarantee that an
active network adversary cannot cause two honest peers to operate under
a weaker suite than both would have negotiated absent the adversary,
*including across protocol version migrations* (classical → hybrid →
post-quantum).

Formally, following Bhargavan, Brzuska, Fournet, Green, Kohlweiss and
Zanella-Béguelin (IEEE S&P 2016): if both peers prefer suite S over suite
S′, the adversary must not be able to make them agree on S′.

TLS 1.3 achieves this *inside TLS* via transcript binding + the
`DOWNGRD` sentinel. MLS achieves it *for groups* via capability
advertisements + creator-picks-best. libp2p is re-deriving it ad-hoc.
PICR generalises the mechanism so arbitrary handshakes can adopt it.

## 2. Goals / non-goals

**Goals**

- G1. A suite-negotiation record format transport-agnostic enough to
  embed in TLS extensions, Noise payloads, custom RPC metadata, and
  pre-positioned (non-interactive) contexts.
- G2. Binding patterns proving *which* handshake-transcript constructions
  make negotiation downgrade-resilient, per transport class.
- G3. A migration state machine: per-peer capability tracking, policy
  floors, hybrid windows, rollback protection.
- G4. Conformance vectors: named downgrade scenarios every
  implementation must survive.

**Non-goals**

- N1. New primitives. We compose existing KEMs/signatures/hybrid
  combiners; suite *definitions* live in an external registry.
- N2. TLS internals. TLS already solves this; PICR targets everything
  that isn't TLS.
- N3. A certificate/PKI system. PICR negotiates suites; identity is the
  transport's problem.

## 3. Terminology

- **Suite**: an opaque identifier for a complete cryptographic
  configuration (KEM + signature + AEAD + KDF + version tags), e.g.
  `x25519mlkem768-chacha20poly1305-sha256`.
- **Offer**: a peer's advertised, ordered suite preference list.
- **Floor**: the weakest suite a peer will accept, per policy.
- **Transcript binding**: coverage of negotiation data by whatever
  authenticity mechanism the transport handshake already has.
- **Migration window**: the period during which classical, hybrid, and
  PQ suites coexist in the ecosystem.

## 4. The negotiation record `[OPEN: format]`

Sketch of the core message, exact encoding TBD (CBOR vs protobuf vs
TLS-style vectors):

```
PicrOffer {
  version          : u16          // PICR negotiation protocol version
  suites           : [SuiteId]    // preference-ordered, strongest first
  floor            : SuiteId      // minimum acceptable suite
  capabilities     : bitmap       // hybrid-ok, pq-only-ok, ext flags
  policy_epoch     : u64          // deployment policy version
  nonce            : bytes        // replay/ordering defence
}

PicrSelection {
  version          : u16
  suite            : SuiteId      // the suite actually chosen
  transcript_hash  : bytes        // hash of transport handshake state
                                 // at the point of selection
  offer_digest     : bytes        // hash of the offer being answered
}
```

Key invariants (to be proven per binding pattern):

- I1. `transcript_hash` must be computable identically by both peers
  and must change if *any* negotiation-relevant field is altered.
- I2. `offer_digest` prevents replay of a stale offer across sessions.
- I3. `floor` must itself be authenticated, a MITM stripping `floor`
  is the Terrapin attack shape.

## 5. Binding patterns `[OPEN: this is the core research question]`

The central question: **what must a transport do for PICR negotiation
to be downgrade-resilient?** Candidate patterns, weakest→strongest:

- **P1. Post-hoc transcript claim.** Peer sends `PicrSelection` inside
  the encrypted/authenticated phase; both recompute expected selection
  from exchanged offers. *This is libp2p's current approach.* Works if
  the transport authenticates all handshake messages, but the offers
  themselves must also be transcript-covered or they can be stripped
  pre-authentication.
- **P2. Offer-inside-handshake.** The offer travels *inside* the
  transport's handshake payload (like libp2p's fix), so stripping it
  breaks the transcript → handshake fails. Strongest; requires the
  transport to have an extensible authenticated handshake payload.
- **P3. Out-of-band pinning.** Offers/capabilities pre-shared or
  fetched from an authenticated directory (DTN bulletins, key
  transparency logs). No interactive negotiation needed; suits
  store-and-forward. Weaker freshness, stronger deployability.
- **P4. Hybrid-commit.** Both peers commit to suite sets *before*
  authentication via hash commitments revealed later, prevents
  adaptive stripping without requiring transcript access.
  `[OPEN: does this actually help, or does it just move the problem?]`

**Open problem OQ-1:** for transports with NO transcript (raw UDP,
DTN bundles, pre-shared-key mesh), which pattern, if any, gives
downgrade resilience without interactive authentication?

## 6. Migration state machine `[OPEN]`

Per-peer view of what suites are safe to use *right now*:

```
                 ┌─────────────┐
   unknown ─────►│  DISCOVER   │◄──── capability bulletin / first handshake
                 └──────┬──────┘
                        ▼
                 ┌─────────────┐      peer proves PQ support
                 │  CLASSICAL │──────────────────────────┐
                 └──────┬──────┘                          │
              hybrid offer accepted                        │
                        ▼                                  │
                 ┌─────────────┐      peer proves hybrid   │
                 │   HYBRID    │──────────────────────────┐│
                 └──────┬──────┘                          ││
              PQ-only window + floor reached              ││
                        ▼                                  ││
                 ┌─────────────┐                           ││
                 │ PQ-ONLY     │◄──────────────────────────┘│
                 └─────────────┘                            │
                        │                                   │
              peer regresses (old version seen)             │
                        ▼                                   │
                 ┌─────────────┐                            │
                 │  DEGRADED?  │──► policy decides: refuse │
                 └─────────────┘    or temporary fallback  │
```

States need: hysteresis (don't flap between hybrid/PQ on one
observation), floor enforcement, and an audit trail of *why* a weaker
suite was accepted (forensic value after an incident).

**Open problem OQ-2:** what is the correct semantics when a peer's
capability *regresses*, is that an attack, a rollback, or a
legitimate downgrade (old device rejoining)?

## 7. Threat model

- **Adversary**: active network MITM; can drop, modify, reorder,
  replay handshake messages. Cannot break primitives.
- **Goals**: (a) prevent silent downgrade below policy floor;
  (b) prevent suite-confusion (peer thinks X, attacker negotiated Y);
  (c) preserve forward secrecy of the negotiated session;
  (d) survive partial deployment (mixed-version peers).
- **Out of scope**: endpoint compromise, malicious peers that *choose*
  weak suites honestly, traffic analysis, implementation bugs.

## 8. Conformance vectors (planned)

`tests/` will contain named scenarios, each a transcript + expected
verdict:

- V1. Strip strongest suite from offer → must fail or negotiate ≥ floor.
- V2. Forge `PicrSelection` for a weaker suite → must fail.
- V3. Replay offer from older session → must fail (nonce/digest).
- V4. Remove `floor` field (Terrapin shape) → must fail.
- V5. Peer regresses mid-migration → state machine verdict per policy.
- V6. KEM re-encapsulation / key-confusion (the PQXDH pitfalls).

## 9. Open questions for reviewers

1. Is P2 (offer-inside-handshake) actually generalisable, or does every
   transport need bespoke surgery? If bespoke, is PICR still "a spec"
   or just a checklist?
2. Should the negotiation record be signed by the transport identity,
   or is transcript coverage sufficient? (Signing adds a key-management
   dependency we may not want.)
3. How do we handle *asymmetric* capability, peer supports PQ but has
   no hybrid path (e.g., constrained device)? Does the state machine
   need per-direction floors?
4. Formal verification target: can we prove downgrade resilience for
   P1/P2 in Tamarin/ProVerif, and does P3 need a different model
   entirely (CK model vs symbolic)?
5. Prior art we haven't found: has anyone specified transport-agnostic
   suite negotiation before? (We checked TLS, Noise, MLS, libp2p, I2P,
   DTN, but the literature is vast.)
