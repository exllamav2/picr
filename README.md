<p align="center">
  <img src="assets/logo.jpg" width="120" alt="PICR">
</p>

<h1 align="center">PICR</h1>

<p align="center">
  Downgrade protection for cipher suite negotiation<br>
  during the post-quantum migration.
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache_2.0-blue" alt="License"></a>
  <img src="https://img.shields.io/badge/status-early%20research-orange" alt="Status">
  <img src="https://img.shields.io/badge/spec-draft%20v0.2-lightgrey" alt="Spec">
</p>

---

## The problem

While a network moves to post-quantum crypto, some peers support hybrid
key exchange and some don't. Most protocols outside TLS pick the suite in
plaintext before the handshake. An attacker in the middle can delete the
hybrid option, both sides fall back to classical, and neither notices.
The traffic can be recorded now and decrypted later.

## The idea

Two parts:

1. **Check each handshake.** Both peers put their offered suites inside the
   authenticated handshake, recompute what should have been negotiated, and
   abort before any application data if it differs. This catches tampering
   with the offer list.
2. **Remember each peer.** A stripped offer looks exactly like an honest
   peer that never upgraded, so no single handshake can tell them apart.
   So each node remembers, for each authenticated peer, the highest
   post-quantum level it has actually run with that peer and whether the
   peer has ever bound its offer into the handshake. A later session that
   comes in below either is flagged. This is HSTS style pinning applied
   to key exchange, with expiry, an operator reset and an audit trail. An
   unbound session below a live learned pin is refused by default; a
   measurement-first migration can explicitly choose log-only learned
   weakening, and operators can pin important peers ahead of time. First
   contact stays unprotected; nothing fixes that.

The cross-session pin is the only part that spans handshakes: property C of
the spec (no regression over time) rests on it, and the pin store is
described in `spec/draft-v0.2.md` §7.

## Prerequisites

Each component needs the version its own manifest declares:

- **Rust 1.88 or newer**, with Cargo, for `impl/picr-core`, `impl/picr-demo`
  and `impl/picr-libp2p-rs` (`rust-version = "1.88"` in each `Cargo.toml`).
  The `picr-core` tests and examples use let chains, which need Rust 1.88
  with edition 2024.
- **Go 1.26.0 or newer** for `impl/picr-libp2p-go` (`go 1.26.0` in its
  `go.mod`), and **Go 1.22 or newer** for `impl/picr-go` (`go 1.22` in its
  `go.mod`).
- **Node 26 or newer** for `impl/picr-js` (`"node": ">=26"` in its
  `package.json`), and **Node 26.5.0 or newer** for `impl/picr-libp2p-js`
  (`"node": ">=26.5.0"`). Node 26.0 to 26.4 do not report the negotiated
  TLS group even on the dialing side, so TLS dials there are never read
  as X25519MLKEM768.
- **Python 3.11 or newer** for `impl/picr-py` and `impl/picr-libp2p-py`
  (`requires-python = ">=3.11"` in each `pyproject.toml`).

`tools/mitm/reproduce.sh` needs Go (it builds `impl/picr-libp2p-go`), Cargo
with Rust 1.88 or newer (it builds the `interop` example of
`impl/picr-libp2p-rs`), and `python3`, which `tools/mitm/run.sh` invokes
without a pinned version (`tools/interop/README.md` says Python 3.10 or
newer).

## See it

```
cd impl
cargo run -p picr-demo     # in-process strip attack on a real hybrid Noise handshake
cargo test -p picr-core    # conformance vectors
```

The demo runs a suite strip against a real hybrid Noise handshake: on
first contact it silently lands on classical, the handshake check catches
tampering with a bound offer, and once a peer is pinned a stripped session
is refused by default (or accepted with an explicit log-only measurement
posture). Its README lists the limits.

## Status

Early research. A spec draft, a small Rust core with no dependencies,
ports of it in Python, Go and TypeScript that agree with it on shared
vectors and random traces, a bounded exhaustive model check, and a
demo. Prototype guards wrap real rust-libp2p, go-libp2p, py-libp2p and
js-libp2p stacks, and an interop harness runs the Go and Rust guards
against each other over real TLS. Version 0.2 was redesigned after
several rounds of adversarial review; note 011 explains what changed
and why, including the known weaknesses. No independent outside review
yet, no formal verification, no stack carries PICR offers yet (so no
guard can report a verified binding), no production use. Expect the
design to change.

Local package metadata is aligned on the logical `0.2.0-alpha`
pre-release. Ecosystem spellings differ only where the tooling requires
or canonicalizes them: Go module versions carry the required leading
`v`, and Python artifacts use the PEP 440 canonical spelling `0.2.0a0`.
That is preparation metadata only: no alpha tag, release, or package
publication exists yet.

| Path | What |
|---|---|
| `docs/explainer.md` | Five minute walkthrough. Start here if you came from libp2p/specs#727. |
| `docs/integration-guide.md` | How to wire PICR into a transport correctly, common mistakes, and a conformance checklist. |
| `docs/ADOPTION.md` | Quickstart adoption path for libp2p and CometBFT-style persistent-peer systems, including rollout order and current claims. |
| `docs/threat-model.md` | Implementation-current attacker model, detection claims, non-claims, guard coverage, and host obligations. |
| `docs/design/learned-pin-default-enforcement.md` | Decision, rationale, exact implementation behavior, and measurement opt-out for fail-closed learned-pin enforcement. |
| `SECURITY.md` | Security status, reporting guidance, and scope. |
| `spec/draft-v0.2.md` | The spec: suite registry, offer record, the per-handshake check, binding profiles, the pin store, threat model, vectors. `spec/draft-v0.1.md` is kept for history. |
| `impl/picr-core` | Reference implementation of the check and the pin store. |
| `impl/picr-demo` | The attack demo. |
| `impl/picr-py` | Python port of the core, checked against the same vectors. |
| `impl/picr-go` | Go port of the core (standard library only), checked against the same vectors and the Rust differential traces. |
| `impl/picr-js` | TypeScript port of the core (no dependencies, Node 26 runs it directly), checked against the same vectors and the Rust differential traces. |
| `impl/picr-libp2p-rs` | Prototype rust-libp2p security upgrade wrapper that keeps the learned floor per `PeerId` (no per handshake binding yet; that needs libp2p-noise changes). |
| `impl/picr-libp2p-go` | Prototype go-libp2p `SecureTransport` wrapper on top of `picr-go`: a real TLS X25519MLKEM768 session pins the peer, and a later classical Noise session to it is refused. |
| `impl/picr-libp2p-js` | Prototype js-libp2p `ConnectionEncrypter` wrapper on top of `picr-js`: a real TLS X25519MLKEM768 dial pins the peer, and a later classical Noise session to it is refused before the muxer. Node 26 reports the TLS group on the client side only. |
| `impl/picr-libp2p-py` | Prototype py-libp2p downgrade guard on top of `picr-py`, and what py-libp2p would need for it to be real. |
| `tests/vectors/` | Language neutral JSON test vectors every implementation runs. |
| `tools/interop/` | Runs the Go and Rust guards against each other over real TLS: both pin X25519MLKEM768, then both refuse a Noise downgrade. |
| `tools/mitm/` | Loopback active-MITM proof: a multistream-select strip forces end-to-end Noise fallback after a hybrid TLS pin, explicitly contrasting log-only acceptance with default refusal; also contains the TLS-tamper negative proof and TOFU controls. |
| `docs/research/` | Notes behind the design. Start with 007 (why one handshake can't be enough), 008 (the state machine), 009 (prior art: HSTS, HPKP, TACK), 010 (libp2p), 011 (the v0.2 redesign), then 012, 014, 015 and 016 for the libp2p stacks. |
| `docs/testing.md` | Verification layers and the adversarial, guard-hardening, fuzzing, and mutation-testing invariants they preserve. |
| `docs/release-checklist.md` | Local 0.2.0-alpha preparation status and the external release decisions/actions that remain undone. |

## Verifying a release

GitHub release assets are built from the tagged source tree. In the
commands below, `<v>` is the version without the leading `v` (for example,
`0.2.0-alpha` for tag `v0.2.0-alpha`). Download the tarball, checksum,
and Sigstore bundle into an empty directory, then verify the checksum,
provenance, and signature:

```sh
sha256sum --check picr-<v>.tar.gz.sha256
gh attestation verify picr-<v>.tar.gz -R exllamav2/picr
cosign verify-blob \
  --bundle picr-<v>.tar.gz.sigstore.json \
  --certificate-identity https://github.com/exllamav2/picr/.github/workflows/release.yml@refs/tags/v<v> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  picr-<v>.tar.gz
```

For a local rebuild comparison, build from a fresh clone. `git archive`
output depends on the clone's attributes state, and `tools/release/build.sh`
refuses to build when `.git/info/attributes` is non-empty.

## Reproduce the active downgrade proof

From the repository root:

```sh
./tools/mitm/reproduce.sh
```

The command builds the Go and Rust loopback helpers and runs the complete
acceptance matrix. A successful run ends with `cases passed: 68/68` and
`all mitm checks passed`. It demonstrates a real multistream-select strip
that forces authenticated end-to-end Noise fallback after an X25519MLKEM768
pin exists. The same evidence is accepted with action `log` when enforcement
is explicitly off and refused before muxer or application use when
enforcement is on. The matrix also proves the boundaries: a TLS
ClientHello rewrite fails transcript integrity rather than becoming a
classical session, first contact under the attacker is accepted under TOFU,
and a legitimately classical-only peer produces no false alert. Byte-level
proxy logs and machine-readable assertions are written under
`tools/mitm/out/`; details and threat-model limits are in
[`tools/mitm/README.md`](tools/mitm/README.md).

## Background

The primitives are not the hard part: ML-KEM and ML-DSA ship in OpenSSL
3.5, AWS-LC, BoringSSL and liboqs. The hard part is two endpoints on
different software versions agreeing on what to use without an attacker
quietly downgrading them. This has bitten TLS (version rollback), SSH
(Terrapin, CVE-2023-48795) and custom P2P stacks. TLS 1.3 solved it for
itself and MLS for groups, but most other protocols have nothing.

| Layer | State |
|---|---|
| PQ primitives | Commoditised. OpenSSL 3.5, AWS-LC, BoringSSL, rustls, liboqs. |
| TLS suite negotiation | Solved inside TLS 1.3 (transcript binding plus the `DOWNGRD` sentinel). |
| Hybrid TLS key exchange | Deploying. X25519MLKEM768 is negotiated by about 44% of responding Tranco top 1M sites ([Helme, June 2026](https://scotthelme.co.uk/top-1-million-analysis-june-2026-the-state-of-crypto/)). |
| Group messaging | Solved in MLS (capabilities plus creator picks best). |
| Negotiation and migration for other transports | Open. This is what PICR is about. |

The open question we care most about: whether this generalises across
transports, or whether every transport needs its own surgery, in which
case PICR becomes a checklist rather than a protocol.

## About

Started in December 2026. We use AI to accelerate our work. Corrections
and attacks on the design are welcome; open an issue.

## License

Apache-2.0. See [LICENSE](LICENSE).
