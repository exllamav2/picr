<p align="center">
  <img src="assets/logo.jpg" width="120" alt="PICR">
</p>

<h1 align="center">PICR</h1>

<p align="center">
  Downgrade protection for cipher suite negotiation<br>
  during the post-quantum migration.
</p>

<p align="center">
  <a href="https://exllamav2.github.io/picr-docs/"><b>Documentation</b></a> ·
  <a href="https://exllamav2.github.io/picr-docs/picr-technical-documentation.pdf">PDF</a> ·
  <a href="https://exllamav2.github.io/picr-docs/#film-main">Film, 2 minutes</a>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache_2.0-blue" alt="License"></a>
  <img src="https://img.shields.io/badge/status-early%20research-orange" alt="Status">
  <img src="https://img.shields.io/badge/spec-draft%20v0.2-lightgrey" alt="Spec">
</p>

---

## The problem

In libp2p, a dialer can propose TLS and then fall back to Noise.
An attacker can reject the TLS proposal in plaintext before the security
handshake. The peers then authenticate over classical Noise, even if
both could have run hybrid TLS. Neither handshake authenticates the
earlier protocol selection.

## The idea

1. **Check the handshake.** When a binding profile exists, each peer
   authenticates its offer, verifies the other peer's offer and recomputes
   the expected suite. A mismatch aborts the handshake before application
   data. Both sides must actually use the profile for this check to work.
2. **Remember the peer.** A host can learn a floor from an authenticated
   peer's measured suite and record whether it has verified an offer
   binding. By default a later observable, unbound session below a live
   floor is refused. Losing a binding is logged. An unobservable session
   skips the learned record. A verified binding can allow a lower suite.
3. **Compare the security protocols.** Experimental. Two libp2p peers that
   both run the [negotiation check](spec/bp-c-libp2p.md) tell each other,
   inside the secured channel, which security protocols they support. If
   someone removed TLS from their plaintext negotiation, both close the
   connection, also on first contact.

Learned pins cannot protect first contact. For a minimum that must hold
even on first contact or on a bound session, set a static pin for the
authenticated peer or a global floor. The [draft](spec/draft-v0.2.md)
describes the pin store in §7, including expiry, reset and audit events.

## Use it

[Add PICR to a node you already have](docs/add-picr-to-a-node.md) has a
complete program for Go, Rust, JavaScript and Python. CI runs all four. The
page also says how the node keeps its pins over a restart and what to do when
a session is refused. The packages are not on a registry yet, so a project
depends on a checkout.

## Prerequisites

Each component needs the version its own manifest declares:

- **Rust 1.88 or newer**, with Cargo, for `impl/picr-core`, `impl/picr-demo`
  and `impl/picr-libp2p-rs` (`rust-version = "1.88"` in each `Cargo.toml`).
  The `picr-core` library, tests and examples use let chains, which need Rust 1.88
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

The Noise demo needs a C compiler for its round-3 Kyber dependency.
See [the demo limits](impl/picr-demo/README.md#honest-limits) and
[dependency disclosure](SECURITY.md#known-dependency-disclosure).
For `tools/mitm/reproduce.sh` use a POSIX shell, `mktemp`, Go 1.26.0+,
Rust 1.88+ with Cargo, Python 3.10+ as `python3`, a native C toolchain
and loopback TCP. The first build needs access to uncached dependencies.

## See it

From the repository root, run these commands in a subshell.

```sh
(
set -e
cd impl
cargo run -p picr-demo     # in-process strip attack on a real hybrid Noise handshake
cargo test -p picr-core    # conformance vectors
)
```

The demo runs a suite strip against a real hybrid Noise handshake: on
first contact it silently lands on classical, the handshake check catches
tampering with a bound offer, and once a peer is pinned a stripped session
is refused by default (or accepted with an explicit log-only measurement
posture). Its README lists the limits.

## Status

PICR is research software. The Rust reference core and its Python, Go
and TypeScript ports run shared conformance vectors and differential
traces. Rust also has a bounded model check. There has been no
independent security review.

The stock libp2p integrations use cross-session pins. The experimental
[Go Noise constructor](impl/picr-libp2p-go/README.md#experimental-bp-t-noise-profile)
also carries and verifies offers between participating peers. The
[Rust codec](impl/picr-libp2p-rs/README.md#experimental-bp-t-noise-codec)
checks the same bytes without changing the stock handshake. Neither
provides a binding for TLS or for the choice between TLS and Noise.

The experimental negotiation check covers that choice. All four libp2p
integrations have it, and they run it with each other. A host has to turn
it on, and it has an effect only when both peers run it.

To run the four [integration examples](docs/integration-guide.md#run-the-examples)
against this checkout, run `tools/check_docs.sh --examples` from the root.
The examples use simulated handshake results. The loopback proof below
uses real connections.

Local package metadata is aligned on the logical `0.2.0-alpha`
pre-release. Ecosystem spellings differ only where the tooling requires
or canonicalizes them: Go module versions carry the required leading
`v`, and Python artifacts use the PEP 440 canonical spelling `0.2.0a0`.
This branch includes later changes under `Unreleased` in the
[changelog](CHANGELOG.md#unreleased). The 0.2.0-alpha source release is distributed through GitHub Releases.
Nothing is published to crates.io, npm, or PyPI.

| Path | What |
|---|---|
| `docs/explainer.md` | Five minute walkthrough. Start here if you came from libp2p/specs#727. |
| `docs/integration-guide.md` | How to wire PICR into a transport correctly, common mistakes, and a conformance checklist. |
| `docs/add-picr-to-a-node.md` | Complete, CI-verified programs that wrap an existing go-libp2p, rust-libp2p, js-libp2p or py-libp2p node with the guard, and what a refusal looks like. |
| `docs/ADOPTION.md` | Quickstart adoption path for libp2p and CometBFT-style persistent-peer systems, including rollout order and current claims. |
| `docs/threat-model.md` | Implementation-current attacker model, detection claims, non-claims, guard coverage, and host obligations. |
| `docs/design/pin-files.md` | How the four libp2p guards keep their pins over a restart: the file, when they save, what they log, and the tool that shows or resets a pin. |
| `docs/design/learned-pin-default-enforcement.md` | Decision, rationale, exact implementation behavior, and measurement opt-out for fail-closed learned-pin enforcement. |
| `SECURITY.md` | Security status, reporting guidance, and scope. |
| `spec/draft-v0.2.md` | The spec: suite registry, offer record, the per-handshake check, binding profiles, the pin store, threat model, vectors. `spec/draft-v0.1.md` is kept for history. |
| `spec/bp-t-noise.md`, `spec/bp-c-libp2p.md` | Experimental profiles outside the draft: offers inside the Noise handshake, and the negotiation check for the choice between TLS and Noise. |
| `impl/picr-core` | Reference implementation of the check and the pin store. |
| `impl/picr-demo` | The attack demo. |
| `impl/picr-py` | Python port of the core, checked against the same vectors. |
| `impl/picr-go` | Go port of the core (standard library only), checked against the same vectors and the Rust differential traces. |
| `impl/picr-js` | TypeScript port of the core (no dependencies, Node 26 runs it directly), checked against the same vectors and the Rust differential traces. |
| `impl/picr-libp2p-rs` | Prototype rust-libp2p security upgrade wrapper that keeps the learned floor per `PeerId` (no per handshake binding yet; that needs libp2p-noise changes). |
| `impl/picr-libp2p-go` | Prototype go-libp2p `SecureTransport` wrapper on top of `picr-go`: a real TLS X25519MLKEM768 session pins the peer, and a later unbound classical Noise session is refused by default while the pin is live. |
| `impl/picr-libp2p-js` | Experimental js-libp2p `ConnectionEncrypter` wrapper on top of `picr-js`: a real TLS X25519MLKEM768 dial pins the peer, and a later classical Noise session to it is refused before the muxer. Node 26 reports the TLS group on the client side only. Run `npm ci --ignore-scripts` there before `node --test`. |
| `impl/picr-libp2p-py` | Wraps the py-libp2p security upgrader and observes QUIC through a separate swarm hook. |
| `tests/vectors/` | Shared JSON vectors for the cores, guard mappers, experimental Noise codecs and the negotiation check. |
| `tools/interop/` | Exercises all six directions between Go, Rust and JavaScript, including Noise downgrades after hybrid TLS. Node 26 listeners cannot measure the TLS group. Also runs the negotiation check between all four integrations. |
| `tools/mitm/` | Loopback active-MITM proof: a multistream-select strip forces end-to-end Noise fallback after a hybrid TLS pin, explicitly contrasting log-only acceptance with default refusal; also contains the TLS-tamper negative proof, TOFU controls, and first contact under attack with and without the negotiation check. |
| `docs/research/` | Notes behind the design. Start with 007 (why one handshake can't be enough), 008 (the state machine), 009 (prior art: HSTS, HPKP, TACK), 010 (libp2p), 011 (the v0.2 redesign), then 012, 014, 015 and 016 for the libp2p stacks. |
| `docs/testing.md` | Verification layers and the adversarial, guard-hardening, fuzzing, and mutation-testing invariants they preserve. |
| `docs/release-checklist.md` | Checklist for the next source release. |

## Verifying a release

Download the source tarball, checksum and Sigstore bundle from the
same release into an empty directory. With `sha256sum`, GitHub CLI
(`gh`) and `cosign` installed, run the following in that directory.
Set `version` to the release number without the tag's leading `v`.

```sh
version=0.2.0-alpha
archive="picr-$version.tar.gz"
sha256sum --check "$archive.sha256"
gh attestation verify "$archive" -R exllamav2/picr
cosign verify-blob \
  --bundle "$archive.sigstore.json" \
  --certificate-identity "https://github.com/exllamav2/picr/.github/workflows/release.yml@refs/tags/v$version" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$archive"
```

For a local rebuild comparison, use a fresh clone checked out at the
release tag. Run `tools/release/build.sh "$version"` from the root and
compare `dist/$archive` with the verified download. The script archives
`HEAD`. The version argument only sets the output name and prefix. `git archive`
output depends on the clone's attributes state, and `tools/release/build.sh`
refuses to build when `.git/info/attributes` is non-empty.

## Reproduce the active downgrade proof

From the repository root:

```sh
./tools/mitm/reproduce.sh
```

The command builds the Go and Rust loopback helpers and runs the complete
acceptance matrix. A successful run ends with `cases passed: 70/70` and
`all mitm checks passed`. It demonstrates a real multistream-select strip
that forces authenticated end-to-end Noise fallback after an X25519MLKEM768
pin exists. The same evidence is accepted with action `log` when enforcement
is explicitly off and refused before muxer or application use when
enforcement is on. The matrix also proves the boundaries: a TLS
ClientHello rewrite fails transcript integrity rather than becoming a
classical session, first contact under the attacker is accepted under TOFU
unless both peers run the negotiation check, and a legitimately
classical-only peer produces no false alert. Byte-level
proxy logs and machine-readable assertions are written under
`tools/mitm/out/`; details and threat-model limits are in
[`tools/mitm/README.md`](tools/mitm/README.md).

## Scope

TLS protects the handshake it runs. If negotiation falls back to Noise
before TLS starts, TLS has no transcript to check. PICR can compare
the result with an earlier session only when both observations use
the same authenticated peer key. The negotiation check needs no earlier
session, but both peers have to run it. See the
[threat model](docs/threat-model.md) for transport coverage and limits.

## About

Started in December 2026. Corrections
and design feedback are welcome. Report suspected vulnerabilities
[privately](SECURITY.md#reporting).

## License

Apache-2.0. See [LICENSE](LICENSE).
