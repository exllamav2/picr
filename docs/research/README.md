# Research notes

Curated design history and implementation evidence for PICR. Numbers
reflect the order in which the notes were written, not importance.

These notes record the sources and proposals at the dates shown. Code
sketches, upstream line numbers and claims about open proposals refer
to those revisions. For the implemented defaults, wire rules and
transport coverage use the [current draft](../../spec/draft-v0.2.md),
[guide](../integration-guide.md) and [threat model](../threat-model.md).
In particular, the v0.1 migration state machine has been replaced by
the pin store. A transport that cannot report its suite is unobservable.
It does not trigger learned weakening.

## Start here

- `gap-analysis.md`: the market landscape, the unsolved negotiation and
  migration gaps, and the honest adoption risks.
- `007-binding-soundness.md`: why stripping can be indistinguishable
  from honest weakness, and the evidentiary reframe behind PICR.
- `008-migration-state-machine.md`: peer records, asymmetric evidence,
  state transitions, expiry, and audit as a load-bearing mechanism.
- `009-prior-art-pinning.md`: HSTS, HPKP, TACK, and SSH trust-on-first-use;
  what per-peer floors inherit from pinning and how pinning fails.
- `011-v0.2-redesign.md`: what changed in v0.2 and why: the shared suite
  registry, smaller offer, pin store, review answers, and current claims.

## Foundations and protocol design space

- `003-mls-negotiation.md`: MLS capability negotiation,
  creator-picks-best, and what transfers to one-to-one transport
  handshakes.
- `004-libp2p-transcript-binding.md`: the libp2p noiseHFS wire format,
  recompute-and-compare, and the negotiation vacuum it leaves.
- `005-formal-models.md`: BBF+16/DS15/BFG19 formal models, attack
  taxonomy, and why migration over time remains unproven.
- `006-dtn-prepositioned.md`: DTN/BPSec, non-interactive negotiation,
  and withholding attacks in store-and-forward systems.
- `010-libp2p-integration.md`: the first py-libp2p integration reading:
  where a per-peer guard hooks into the upgrader and what an initial
  contribution would need.
- `013-open-questions-proposals.md`: concrete options and
  recommendations for the spec's open questions, including version
  rollback, typed evidence, and a BP-C profile for TLS.

## libp2p implementation evidence

- `012-rust-libp2p-integration.md`: where rust-libp2p selects security,
  where an offer can ride in Noise, what rustls and quinn report, and
  where the pin store sits.
- `014-go-libp2p-integration.md`: go-libp2p Noise extensions, TLS and
  QUIC negotiated-group reporting, guard hook points, and the remaining
  hybrid-Noise blocker.
- `015-js-libp2p-integration.md`: js-libp2p security selection, Noise
  extension visibility, Node TLS group support, browser transport
  blindness, and possible upstream hooks.
- `016-py-libp2p-quic.md`: py-libp2p QUIC on aioquic, negotiated-group
  visibility, and the pre-dispatch connection hook used by the prototype.

Notes 003 to 010 fed `../../spec/draft-v0.1.md`; 011 drove
`../../spec/draft-v0.2.md`. The verification passes inspired by this
research are summarized in `../testing.md`.
