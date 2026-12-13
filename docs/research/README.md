# research notes

Numbered in order of writing, not importance.

- `log.md`: full research log, every source surveyed.
- `gap-analysis.md`: the market landscape and honest challenges.
- `003-mls-negotiation.md`: MLS capability negotiation, creator-picks-best, what transfers to 1:1.
- `004-libp2p-transcript-binding.md`: libp2p noiseHFS wire format, recompute-and-compare, the vacuum.
- `005-formal-models.md`: BBF+16/DS15/BFG19 formal models, attack taxonomy, why migration is unproven.
- `006-dtn-prepositioned.md`: DTN/BPSec, non-interactive negotiation, withholding attacks.
- `007-binding-soundness.md`: stripping is indistinguishable from honest weakness; the reframe.
- `008-migration-state-machine.md`: PeerRecord, asymmetric evidence, states, expiry, audit as load-bearing.
- `009-prior-art-pinning.md`: HSTS, HPKP, TACK, SSH TOFU; what per-peer floors inherit from pinning and how pinning fails.
- `010-libp2p-integration.md`: py-libp2p #1310 read closely; where the per-peer guard hooks into the libp2p upgrader; first contribution plan.
- `011-v0.2-redesign.md`: what changed in v0.2 and why: shared suite registry, smaller offer, the pin store replacing the state machine, how each security review proof is answered, what PICR now claims.
- `012-rust-libp2p-integration.md`: rust-libp2p read closely: where selection happens, where an offer rides in Noise, what rustls and quinn report, where the pin store sits, and a first PR.
- `013-open-questions-proposals.md`: the spec's open questions as concrete options with recommendations: version rollback, a typed evidence API, a BP-C profile for TLS, and the rest of section 11. The typed-evidence section was later adopted in altered form in the Rust core; the rest remains proposal material.
- `014-go-libp2p-integration.md`: go-libp2p read closely: remote NoiseExtensions are already public (EarlyDataHandler), every transport can report a negotiated suite today via tls.ConnectionState.CurveID, where the pin store hooks (SecureTransport wrapper plus the gater), and why BP-T for Noise still waits on a hybrid pattern.
- `015-js-libp2p-integration.md`: js-libp2p read closely: security selection keeps the protocol id on Connection, Noise already exposes authenticated remoteExtensions but clean BP-T needs an in-handshake hook, Node v26 exposes hybrid TLS groups client-side only while v27 alpha exposes both sides, browser transports are blind, and the first PR is a Noise extension plus verification hook.
- `016-py-libp2p-quic.md`: py-libp2p QUIC runs on aioquic 1.9.3, which supports X25519MLKEM768 but exposes no negotiated group after the handshake; the group is readable only inside private key exchange methods, and `Swarm.add_conn` is the hook before stream dispatch.
- `018-pin-import-adversarial.md`: adversarial pin-import cases for `last_suite`, capacity, expiry, reset, and round-trip behaviour, with the Go aliasing finding and its later fix.
- `019-guard-hardening-audit.md`: unknown-suite and unobservable-evidence coverage across the four libp2p guards, the expired-pin accept/refuse edges, and the planted-bug checks for each added regression test.
- `020-pin-fuzz.md`: generative pin-store invariant harness, including exact audit/deletion separation and the refused-session expiry bite check.
- `021-core-mutants.md`: mutation-testing pass over pin-store observe/learn/restore and negotiation paths, including survivor analysis and manual mutants.

Notes 003 to 010 fed `../../spec/draft-v0.1.md`; 011 drives `../../spec/draft-v0.2.md`.
