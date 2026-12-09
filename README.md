<p align="center">
  <img src="assets/logo.jpg" width="120" alt="PICR">
</p>

<h1 align="center">PICR</h1>

<p align="center">
  <b>Patryck Institute for Cryptographic Research</b><br>
  Transport-agnostic cryptographic negotiation and migration,<br>
  with downgrade-attack resistance for the post-quantum transition.
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache_2.0-blue" alt="License"></a>
  <img src="https://img.shields.io/badge/status-research%20phase-orange" alt="Status">
  <img src="https://img.shields.io/badge/spec-draft%20v0.1-lightgrey" alt="Spec">
</p>

---

## Position

My own research into cryptographic negotiation and the post-quantum transition has led to conclusions I think are under-appreciated. The hard part of PQ migration is not the primitives. ML-KEM and ML-DSA are already commoditised: OpenSSL 3.5 ships them, AWS-LC is FIPS-validated, liboqs fills the remaining gaps. The hard part is *agreement under adversarial conditions*: how do two endpoints, running different versions of software in the middle of a live migration, agree on which algorithms to use without an attacker in the middle silently downgrading them?

The downgrade problem is not theoretical. It has already happened to TLS (version rollback), to SSH (the Terrapin attack, CVE-2023-48795), and to cipher-suite negotiation in custom RPC and P2P stacks. TLS 1.3 fixed it internally through transcript binding and a downgrade sentinel. MLS fixed it for groups through capability advertisement. But most of the internet's custom protocols, the 1:1 handshakes inside RPC frameworks, P2P networks, IoT fleets and messaging systems, have no such mechanism at all. And the PQ transition is about to force every one of them through renegotiation at once, across mixed-version deployments, while harvest-now-decrypt-later already makes every classical handshake a stored liability.

We are not building another crypto library. Primitives are solved. We are building the negotiation and migration semantics that sit above them: a reusable spec for binding suite selection into whatever transcript a transport already has, a state machine for tracking peer capability across a migration, and a conformance suite of downgrade scenarios that any implementation must survive.

This is a research programme, not a product. We publish demonstrated results, not claims, and we expect the spec to be attacked before it is trusted.

## What exists, and what does not

| Layer | State |
|---|---|
| PQ primitives (ML-KEM, ML-DSA, SLH-DSA) | Commoditised. OpenSSL 3.5, AWS-LC, BoringSSL, rustls, liboqs. |
| TLS suite negotiation | Solved inside TLS 1.3 (transcript binding + `DOWNGRD` sentinel). |
| Hybrid TLS key exchange | Deploying now. X25519MLKEM768 is negotiated by about 44% of responding Tranco top-1M sites ([Helme, June 2026](https://scotthelme.co.uk/top-1-million-analysis-june-2026-the-state-of-crypto/)); origins behind CDNs lag well behind. |
| Group messaging negotiation | Solved in MLS (capabilities + creator-picks-best). |
| Enterprise crypto governance | Served. AQtive Guard, QuProtect, IBM Quantum Safe, DigiCert, others. |
| **Transport-agnostic negotiation + migration** | **Open. This is PICR.** |

## Current work

The current spec draft (`spec/draft-v0.1.md`, superseding `spec/draft-v0.md`) defines:

- a single negotiation record (`PicrOffer`) embeddable in arbitrary handshakes; there is no `PicrSelection`, the selection is recomputed by both peers and compared,
- three binding profiles for tying suite selection to transport transcripts: transcript-covered, post-hoc confirm, and pre-positioned bulletins,
- the migration state machine (DISCOVER, HYBRID, PQ_ONLY, DEGRADED) as the core of the protocol: per-peer learned floors, in the same family as HSTS pinning, with expiry, an operator reset and a mandatory audit trail,
- a threat model and a conformance catalogue of vectors V1 through V22 covering strip, replay, floor removal, regression, learned-floor expiry, and KEM re-encapsulation attacks.

The key finding behind the restructure is in `docs/research/007-binding-soundness.md`: stripping an offer is indistinguishable from an honest weak peer, so the state machine, not the wire format, is what carries downgrade defence.

Open questions are listed honestly in the spec. The uncomfortable one: whether offer-inside-handshake binding generalises across transports, or whether every transport needs bespoke surgery, in which case PICR becomes a checklist rather than a protocol. We do not know yet. That is what the research phase is for.

## Repository layout

```
docs/research/   landscape survey, gap analysis, dated research log
spec/            the protocol specification (draft v0.1)
impl/            reference implementation (pending spec stability)
tests/           conformance vectors and downgrade scenarios (pending)
```

## License

Apache-2.0. See [LICENSE](LICENSE).
