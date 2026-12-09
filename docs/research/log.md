# Research Log

Chronological record of sources consulted and what was learned.
Each entry: date, source, key findings, relevance to MOSAIC.

---

## 2026-12-09, Session 1: landscape + negotiation mechanisms

### TLS 1.3 (RFC 8446, draft-ietf-tls-rfc8446bis)

- ClientHello offers four orthogonal sets: cipher_suites,
  supported_groups + key_share, signature_algorithms, pre_shared_key.
  Server picks independently per set.
- **Everything is transcript-bound.** The handshake transcript covers all
  negotiation messages; any MITM modification changes the transcript →
  different handshake secrets → Finished MAC fails. So stripping a PQ
  group from ClientHello is *detected*, not silently downgraded.
- **Version downgrade sentinel**: a TLS 1.3 server negotiating ≤1.2 MUST
  set the last 8 bytes of ServerHello.random to `DOWNGRD\x01`
  (`DOWNGRD\x00` for ≤1.1). A 1.3 client that sees the sentinel MUST
  abort. Covered by the Finished MAC so it can't be stripped either.
- Residual gap: sentinel only covers *version* downgrade. Group/cipher
  downgrade is prevented by transcript binding, which TLS owns end-to-end.
- Sources: rfc-editor.org/info/rfc8446, datatracker rfc8446bis-13 §4.1.3,
  verum-lang.org TLS handshake notes.

### SSH (Terrapin, CVE-2023-48795, strict KEX)

- SSH KEXINIT is sent in clear before encryption; BPP sequence numbers
  are NOT reset at NEWKEYS → prefix truncation: attacker deletes early
  encrypted packets (e.g. RFC 8308 extension negotiation carrying sig-alg
  prefs) → silent downgrade to SHA1 signatures.
- 71.6% of scanned SSH servers used a vulnerable encryption mode at
  disclosure; 63.2% preferred it.
- Fix = "strict KEX": both sides reset seq numbers + reject unexpected
  messages, but requires BOTH peers to support it.
- Lesson: negotiation-before-encryption without transcript binding is a
  downgrade vector; partial deployment of the fix leaves the hole open.
- Sources: terrapin-attack.com, arxiv 2312.12422, libssh advisory,
  openwall oss-security 2023-12-18.

### Signal PQXDH

- X3DH → PQXDH is a *versioned protocol upgrade*, not a negotiation
  mechanism. Deployed as: PQXDH when all parties run new version, X3DH
  otherwise, capability detection is app-level (release version), out of
  band of the protocol.
- Bhargavan/Jacomme/Kiefer/Schmidt (USENIX Sec '24) formally verified
  PQXDH; found encoding-confusion + KEM re-encapsulation pitfalls → spec
  v2. Proof that even well-resourced teams need formal verification for
  crypto upgrades.
- Lesson: versioning ≠ negotiation. Signal sidesteps negotiation via
  app-version gating; doesn't generalise.
- Sources: signal.org/blog/pqxdh, signal.org/docs/specifications/pqxdh,
  usenixsecurity24 presentation, arstechnica 2023-09.

### libp2p noiseHFS (the live prior-art case)

- libp2p/specs#727 (Working Draft, royzah): `noiseHFS` connection
  encrypter = Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256.
- **The downgrade hole is real and current**: multistream-select picks
  the security protocol in PLAINTEXT before the handshake. An on-path
  attacker strips the hybrid offer → both peers complete a valid
  classical /noise session; neither can tell.
- Their fix (in progress, opt-in): "transcript-bound security protocol
  negotiation", each peer states its configured security protocols
  inside the encrypted handshake payload, bound to the Noise transcript
  hash; both recompute the expected selection and abort on mismatch.
- Implementations: js-libp2p#3762, py-libp2p#1310 (both open).
- Lesson: the correct fix pattern exists but is bespoke per-transport.
  No reusable spec for "bind suite negotiation into whatever transcript
  the transport has".
- Sources: github.com/libp2p/specs PRs #727/#716, js-libp2p#3762,
  py-libp2p#1310.

### Noise framework + PQNoise

- Noise has NO negotiation: the handshake pattern is fixed per
  connection; `hfs` modifier (noise_hfs_spec) adds hybrid forward secrecy
  *within* a pattern. Pattern selection is out-of-band → inherits
  libp2p's problem.
- PQNoise (eprint 2022/539, Yang/Angels et al.): replaces DH tokens with
  KEM tokens entirely, PQ-*only*, not hybrid negotiation. Proves KEM
  patterns secure in fACCE model.
- moxie0/noise-hybrid: ML-KEM-1024 + X448/P-384/P-521 combiner, again
  PQ-side replacement, assumes pattern already chosen.
- Lesson: Noise gives us binding machinery (transcript hash) but zero
  negotiation semantics.

### I2P proposal 169

- PQ for NTCP2/SSU2/Ratchet only, hybrid encryption, Noise XK patterns.
  Per-protocol work, no general mechanism.

### MLS (RFC 9420/9750, draft-ietf-mls-pq-ciphersuites)

- Group creator selects "best" ciphersuite; members verify via
  `capabilities` extensions in KeyPackages, explicit downgrade
  protection requirement in spec text.
- Async group model: key packages advertise ciphersuite; membership
  changes can trigger re-negotiation. Solves negotiation for *groups*,
  not 1:1 handshakes; not transport-agnostic.
- draft-ietf-mls-pq-ciphersuites adds ML-KEM/hybrid suites, ciphersuite
  agility is built into MLS's ID space.
- Lesson: MLS is the existence proof that *capability advertisement +
  best-suite selection + member verification* works, for its setting.

### Academic foundations

- **Kohlweiss, Kohbrok, Schäge, "Downgrade Resilience in
  Key-Exchange Protocols" (IEEE S&P 2016, eprint 2016/072)**: THE
  foundational formal framework. Defines downgrade resilience, classifies
  attacks, gives patterns guaranteeing downgrade security by design.
  Covers TLS/SSH/IPsec/ZRTP. Our spec's security model should build on
  this vocabulary.
- **Guenther, Feltz, Gillmor, Seamans, "Breakdown Resilience of Key
  Exchange Protocols" (ESORICS 2019)**: extends the framework to
  post-quantum "breakdown" (a component algorithm failing), exactly our
  hybrid-window scenario.
- Bhargavan et al. "Triple Handshake" (CCS 2014), earlier downgrade/
  unknown-key-share lineage.

### DTN / BPSec (disruption-tolerant networking)

- Completely different model: store-and-forward, no interactive
  negotiation possible. BPSec (RFC 9172) uses pre-shared keys +
  context identifiers that abstract cipher suites, agility at the
  *identifier* level only.
- Key management is THE acknowledged gap (DTKA bulletins, LunaNet
  deferred security spec). CNSA 2.0 bulletins are 40-48× heavier
  (ML-DSA-87 + ML-KEM-1024 vs Ed25519+X25519), migration makes the
  verification window wider.
- Lesson: a third binding class exists, *pre-positioned* negotiation
  (signed capability bulletins delivered store-and-forward). Nobody has
  a spec for it.

### Crypto-agility landscape (enterprise + OSS)

- Enterprise (SandboxAQ AQtive Guard, QuSecure QuProtect, IBM Quantum
  Safe, Keyfactor AgileSec, CryptoNext CAPTAIN, ISARA Advance, DigiCert
  Quantum Central, Entrust nShield): all L2/L3, discovery, inventory,
  policy, orchestration. None do peer negotiation.
- OSS primitives commoditised: OpenSSL 3.5, AWS-LC (FIPS), BoringSSL,
  rustls, liboqs/oqs-provider.
- Detection/remediation tooling crowded: qScan, pqshift, CipherMap,
  CipherForge.
- **agile-crypto/citius** (github.com/agile-crypto, ~Sept 2026):
  protobuf spec "Abstract Cryptographic API", intent scopes, templates,
  policies, named keys, TransformKey/MigrateKey + citius-server gRPC
  reference impl + Go SDK. Closest existing thing to "programmable
  crypto control layer", but it's a *service API* (client→crypto
  service), NOT peer-to-peer negotiation. Embryonic (~6 stars, "not
  production"). Validates the namespace; doesn't cover our gap.

---

## Open questions after session 1

1. Does the Kohlweiss downgrade-resilience framework extend cleanly to
   "migration over time" (not just single-handshake negotiation)?
2. Can transcript-binding be specified transport-agnostically, or is it
   inherently per-transport (TLS transcript vs Noise handshake hash vs
   custom)?
3. Is the migration state machine (peer capability tracking, policy
   floors, hybrid windows) novel enough to be a contribution, or is it
   "just engineering"?
4. Who adopts first: libp2p (already has bespoke fix), I2P, an IoT/OT
   protocol, or DTN/BPSec (no interactive negotiation at all)?
5. Formal verification path: ProVerif/Tamarin on the reference design , 
   who on the team has this expertise?
