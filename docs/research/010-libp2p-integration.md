# libp2p integration: where the state machine fits

This early design predates the v0.2 unobservable rule. The
[Python guard](../../impl/picr-libp2p-py/README.md) treats stock TLS
as unobservable and handles QUIC separately. A protocol-list check alone
does not verify a PICR offer.

Date: 2026-12-10. Based on a read of libp2p/py-libp2p PR #1310 at head
`48394af5` (branch `paschal533:feat/pqc-noise-xxhfs`) and py-libp2p `main`.
Status: working document. Proposes PICR's first concrete binding profile
and first contribution target.

---

## 1. What #1310 already does

PR #1310 (author paschal533, open since 2026-04-16, about 8,400 lines) adds
`Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256` to py-libp2p as an opt-in
secure transport (`/noise-mlkem768-hfs/0.2.0`). Since 2026-09-22 it also
carries transcript-bound security protocol negotiation, off by default:

- Each peer puts its configured security protocol list
  (`NoiseExtensions.security_protocols`, field 4) inside the encrypted
  handshake payload, with `transcript_sig` (field 5) signing
  `"noise-libp2p-transcript:" || h || canonical(list)` with the identity key.
- Both peers recompute `expected = first dialer protocol the listener
  supports` and compare it to the protocol actually running
  (`transcript_binding.check_negotiation`).
- Canonical encoding is uint16 length prefixed, so `['ab','c']` and
  `['a','bc']` differ. Cross-implementation vectors are shared with
  ChainSafe/js-libp2p-noise PR #665.
- A half-present binding is rejected in every mode; an absent binding is
  treated as an older peer and skipped.
- Interop: a 48 of 48 matrix across Python, JS, Nim and Rust, plus negative
  controls where a simulated downgrade must fail (0 of 4 pass, as intended).

This is PICR §5 (recompute-and-compare) and binding profile BP-T,
implemented independently and well. PICR's §5 predicate and vector V11
match it. We should cite it as the reference BP-T implementation and not
compete with it.

## 2. What I checked in the binding code

Read: `transcript_binding.py`, `patterns.py`, `transport.py`,
`pq/transport_pq.py`. Findings:

- **Check ordering is correct.** The dialer verifies the listener's signed
  list after message 2 and calls `check_negotiation` before writing
  message 3, so a downgraded session never receives the dialer's payload
  or early data (PICR R3).
- **Transcript hash capture is correct.** `_captured_payload_hashes`
  records `h` before each `decrypt_and_hash`; the payload is the last
  decryption in a message, so `hashes[-1]` is the hash the remote signed.
- **Config misuse is guarded.** A config whose `actual_protocol` does not
  name the transport's own identifier is refused at construction, and the
  identity variant is refused on `/noise`.
- **Documented footgun, not a bug.** The binding is configured per
  transport. A strip attack lands the peers on classical `/noise`, so
  enabling the binding only on `TransportPQ` protects nothing. The docs
  say so (`getting_started.rst`, "needs the binding enabled on the
  classical transport as well"), but the API allows it.
- **Declared list vs offered list (PICR R2, vector V12).**
  `security_protocols` is typed in by the operator and is independent of
  what `SecurityMultistream` actually offers. If they differ, the check
  either misses a downgrade (a real offer missing from the list) or
  invents one (the negative controls do this on purpose with a phantom
  protocol). Nothing ties the two together.

No correctness bug found in the parts read. This was a read, not a fuzz.

## 3. The two gaps #1310 names, and why they are PICR's job

The PR description states two things it cannot do:

1. **Escape out of Noise.** "A downgrade out of Noise entirely, to `/tls`,
   is invisible to this, and it needs the check in the shared upgrader
   rather than inside one encrypter." (PICR vector V17.)
2. **Binding stripped.** "It also cannot see an attacker who strips the
   extension itself, since that is indistinguishable from talking to an
   older peer." (PICR 007 §2, vector V20.)

Neither is fixable inside one handshake. Both are fixable with cross-session
state, from the second contact on, and libp2p has the one property that
makes that easy: **every libp2p security protocol authenticates the remote
peer ID**. Noise does it through `identity_sig`, TLS through the signed
certificate extension. So a per-peer record keyed by peer ID sees the same
peer whichever transport it arrives over. A peer that once completed an
authenticated hybrid handshake with a verified binding and now arrives over
`/tls`, or over `/noise` without a binding, is a regression the record can
refuse or log. No wire change is needed.

## 4. Proposed integration (PICR libp2p profile)

Hook point: `TransportUpgrader.upgrade_security` on `main`. At that point
the secure connection exists, the remote peer ID is authenticated, and
`negotiated_security_protocol` is set; the muxer upgrade, and so all
application data, comes after. Three pieces:

1. **Derive the declared list from the upgrader.**
   `SecurityMultistream.transports` is the ordered offer multistream-select
   actually uses. Build every transport's `security_protocols` from it,
   so declared equals offered by construction (fixes the R2 gap), and so
   enabling the binding is one host-level switch instead of per transport
   (removes the footgun).
2. **Expose what the handshake proved.** Set two attributes on the secure
   connection, the same way `negotiated_security_protocol` is set today:
   `binding_verified: bool` and the suite class of the negotiated protocol
   (classical, hybrid). For `/tls/1.0.0` the class depends on the TLS key
   exchange group actually negotiated (X25519MLKEM768 makes it hybrid), so
   the TLS transport has to report it.
3. **A downgrade guard keyed by peer ID.** A port of `picr-core`'s
   `PeerRecord` (about 200 lines of Python): elevate on an authenticated
   hybrid handshake with a verified binding; on a later handshake below
   the learned floor, refuse or log per policy, with an audit event either
   way. Weak first contacts are logged and change nothing.

Persistence matters: py-libp2p's peerstore is in memory by default, and a
learned floor that dies on restart protects only within one process
lifetime. The guard should take a pluggable store, and the docs should say
plainly that without persistence it is a per-process defence.

## 5. The wider libp2p picture (survey, 2026-12-10)

Checked against GitHub on 2026-12-10 unless marked otherwise.

- **The spec says the gap is unowned.** libp2p/specs PR #727 (royzah, open,
  the live hybrid Noise spec) has a section "Downgrade to classical
  `/noise`". It states the strip is silent, that "neither peer can detect
  this afterwards" (identify has no encrypter field, the peer store records
  neither the encrypter nor the Noise static key), that it "cannot be
  mitigated inside this handshake", and that strict mode (never offer or
  accept `/noise`) "is the only mitigation available to a deployment today".
  The general fix "belongs to `/noise` rather than to this suite ... and is
  out of scope here."
- **Strict mode is all or nothing.** Every implementation now offers it
  (config in TS, Python and Nim; `Config::with_classical_fallback` in Rust,
  added after paschal533 showed Rust operators could not drop `/noise`). A
  strict node cannot talk to any classical peer, so it does not fit a mixed
  fleet. A learned per-peer floor is the missing middle: refuse classical
  only from peers that have already proven hybrid. That is PICR §7, and
  nobody in these threads has proposed it.
- **Where the work has landed.** vacp2p/nim-libp2p #2811 (NoiseHFS) merged
  2026-12-04, reviewed by richard-ramos and vladopajic. Its review caught a
  real downgrade: the default builder ordered `/noise` before NoiseHFS, so
  two capable peers always chose classical. ChainSafe/js-libp2p-noise #665
  closed unmerged 2026-12-05; the work moved to js-libp2p #3761/#3762.
  rust-libp2p #6481 is a draft, gated on ML-KEM-768 landing in `snow`
  (mcginty/snow #210, no maintainer reply since June per the PR thread).
  go-libp2p closed its request (#3523) with "this needs specs first".
- **TLS and QUIC.** Go 1.24 made X25519MLKEM768 a default TLS group, so
  go-libp2p's TLS and QUIC transports usually get hybrid key exchange. TLS
  1.3's own transcript turns a group strip into an abort, but nothing
  stops a peer that only offers classical, and nothing remembers that a
  peer did hybrid before. The learned floor applies there too.
- **Who is funded to care.** The PQ-Eth initiative (libp2p.tech/pq-eth,
  page live 2026-12-10) aims to put opt-in hybrid ML-KEM into libp2p's Noise
  and TLS transports for Ethereum consensus clients, with adoption targets
  through May 2027. Mixed-fleet migration is exactly their problem. Names
  from the survey, not independently checked: Manu Sheel Gupta (technical
  lead), adust09 (Nyx Foundation, author of the ethresear.ch inventory of
  consensus-layer PQ p2p migrations, which leaves TCP/Noise fallback as
  open work).
- **No shepherd.** On 2026-09-08 paschal533 wrote that there is "no
  shepherd" deciding whether libp2p wants a PQ Noise pattern at all. #727
  has review from richard-ramos but none yet from the core maintainers
  named in #723 (UNVERIFIED in detail).

What this means for PICR: there are two separate gaps. The `/noise`-level
binding (#1310's extension variant, the "general fix" #727 defers) is
paschal533's design and should stay theirs; PICR should support it, not
compete with it. The learned floor is not covered by anyone, works on
every transport including TLS and QUIC, and needs no wire change. That is
the contribution.

## 6. Plan

- Start as a PR against `paschal533/py-libp2p:feat/pqc-noise-xxhfs` rather
  than against `libp2p/py-libp2p:main`. #1310 is the base it needs, the
  author is the person most likely to want it, and this mirrors how
  royzah/rust-libp2p#1 contributed a harness to that effort. Note #1310 is
  currently `mergeable: dirty` against main.
- Ask first. Open with a short comment to paschal533 (on #1310, or on
  #727's downgrade section) describing the learned floor as the middle
  ground between strict mode and silent fallback, and offer the PR. Do not
  drop 500 unasked lines on a maintainer.
- Second audience: the PQ-Eth initiative and the #727 interest group. The
  pitch there is a short, language-neutral write-up of learned floors for
  libp2p, with the py-libp2p guard as the working example and nim-libp2p
  (the only merged implementation, with a responsive team) as the next
  port.
- Contribution order: (1) derive the declared list from the upgrader, a
  small and obviously useful change on its own; (2) `binding_verified` on
  the secure connection; (3) the guard, with tests mirroring `picr-core`
  vectors V5, V17, V18, V20, V21.

## 7. Open questions

- OQ-L1 (partly answered): py-libp2p's TLS transport
  (`libp2p/security/tls/transport.py`) uses the stdlib `ssl` module, and
  Python 3.14's `ssl` has no accessor for the negotiated key exchange
  group (only `SSLContext.set_ecdh_curve`). Checked locally on Python
  3.14.10 with OpenSSL 3.5.10. OpenSSL 3.5 offers X25519MLKEM768 by
  default, so a py-libp2p TLS session may well be hybrid while the host
  cannot see it. The guard must treat `/tls` as unknown, never as evidence
  for elevation. A known-hybrid peer arriving over `/tls` is still a
  regression, because `/tls` carries no transcript binding, so the
  interesting question becomes whether the policy should name "binding
  lost" separately from "suite weakened". Probably yes.
- OQ-L2: is there a persistent peerstore backend to recommend?
- OQ-L3: should the guard live in py-libp2p or ship as a separate package
  that hooks the upgrader? Separate is easier to land; inside is where it
  protects users by default.
