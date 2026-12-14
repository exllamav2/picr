# Gap Analysis, where PICR could actually contribute

Date: 2026-12-09. Based on the initial protocol and landscape survey.

## What is already solved (do not rebuild)

| Problem | Solved by | Status |
|---|---|---|
| PQ primitives (ML-KEM/ML-DSA/SLH-DSA) | OpenSSL 3.5, AWS-LC, BoringSSL, rustls, liboqs | Commoditised |
| TLS suite negotiation + downgrade | TLS 1.3 transcript binding + DOWNGRD sentinel | Solved *inside TLS only* |
| Hybrid KEM in TLS | draft-ietf-tls-ecdhe-mlkem → RFC 10024 (Aug 2026); about 44% of responding Tranco top-1M sites negotiate X25519MLKEM768 (Helme, June 2026), 54% support PQ key exchange (F5 Labs, Sept 2026) | Deploying now |
| Group messaging negotiation | MLS capabilities + creator-picks-best (RFC 9420/9750) | Solved *for MLS groups* |
| PQ in Noise patterns | hfs modifier, PQNoise paper, noise-hybrid | Pattern-level only, no negotiation |
| Signal's upgrade | PQXDH versioned rollout + formal verification | Bespoke, app-level |
| SSH seq-number truncation | strict KEX (CVE-2023-48795 fix) | Partial, needs both peers |
| Enterprise crypto governance | 8+ funded platforms | Served |
| Detection/remediation tooling | qScan, pqshift, CipherMap, CipherForge | Crowding |
| Local crypto-service API | agile-crypto/citius (proto + gRPC ref impl) | Embryonic, different layer |

## The actual gap (hypothesis to validate)

**No reusable, transport-agnostic mechanism exists for binding
cryptographic suite negotiation into a handshake's authentication
transcript, plus a formal model of migration over time.**

Concretely, three sub-gaps:

1. **Binding pattern.** TLS does it implicitly (owns the handshake).
   libp2p is inventing it ad-hoc (transcript-bound negotiation, opt-in,
   per-transport). Noise gives machinery (handshake hash) but no
   semantics. Nobody has specified *how* a suite claim gets bound into
   an arbitrary transport's transcript, or proved which bindings
   suffice.

2. **Migration state machine.** How do endpoints track "peer X supports
   hybrid" over time? Policy floors (never below suite Y)? Hybrid
   windows? Rollback protection? Partial-deployment semantics? MLS does
   this for groups; nothing exists for 1:1/interactive or async
   pre-positioned settings. DTN/BPSec can't even do interactive
   negotiation, needs signed capability bulletins instead.

3. **Conformance/downgrade test methodology.** libp2p built ad-hoc
   downgrade analysis. A reusable vector suite (strip offer, forge na,
   rollback version, partial deployment, KEM re-encapsulation) doesn't
   exist as a public artifact.

## Why this might be a real contribution

- Demand is *live*: libp2p is mid-flight on exactly this problem;
  I2P, OT, DTN, custom enterprise RPC all face it.
- Academic foundation exists (Kohlweiss S&P'16 downgrade resilience;
  Guenther ESORICS'19 breakdown resilience), we extend, not invent.
- The deliverable is spec + reference impl + vectors, scoped for a
  small team, unlike a database or language.

## Why it might fail (honest challenges)

- **Adoption is the whole game.** A spec nobody implements is a blog
  post. Mitigation: target libp2p noiseHFS as first adopter (they have a
  working bespoke fix to generalise), plus one non-TLS protocol.
- **TLS already solved it for TLS.** Our value is strictly for
  non-TLS transports, the audience is smaller than "all of crypto".
- **libp2p may just finish their own fix** and the window closes. Their
  fix is opt-in/per-transport; a general spec still has value but the
  urgency drops.
- **Formal verification burden.** Crypto specs get picked apart;
  without a ProVerif/Tamarin-capable collaborator the design stays
  informal and less credible.
- **"Spec project" failure mode**: elegant document, zero running code.
  The reference implementation is not optional, it's the credibility.

## Decision needed before spec work

Pick the wedge. Options:

- **A. libp2p-first**: generalise their transcript-binding fix into a
  transport-agnostic spec; they adopt or fork. Fastest path to a real
  user, smallest scope.
- **B. DTN/BPSec-first**: pre-positioned negotiation (signed capability
  bulletins), nobody is working on this; bigger gap, slower adoption,
  needs DTN domain collaborator.
- **C. Formal-model-first**: publish the security model + impossibility
  results (which bindings provably prevent downgrade) before any spec , 
  academic route, needs crypto collaborator.

Recommendation: **A**, with B's bulletin format as a stretch goal in
the spec's "non-interactive binding" appendix. C's framework informs the
security model but isn't the deliverable.
