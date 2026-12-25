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
  <a href="https://github.com/exllamav2/picr/actions/workflows/ci.yml"><img src="https://github.com/exllamav2/picr/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache_2.0-blue" alt="License"></a>
  <img src="https://img.shields.io/badge/status-early%20research-orange" alt="Status">
  <img src="https://img.shields.io/badge/spec-draft%20v0.2-lightgrey" alt="Spec">
</p>

---

## The problem

Two libp2p peers that both support post-quantum TLS can still end up on
classical Noise. They choose the security protocol in plaintext, before any
handshake. An attacker between them answers the TLS proposal with "no", and
both go on with Noise.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/attack-dark.svg">
    <img src="assets/attack-light.svg" width="838" alt="The dialer proposes /tls/1.0.0. The attacker does not forward it and answers na. The dialer proposes /noise, and the attacker lets this through. The peers get a valid session over classical X25519. PICR knows that this peer ran X25519MLKEM768 before, and the dialer refuses the session before the application sees it.">
  </picture>
</p>

The handshake is valid, both peers are authenticated, and neither gets an
error. Whoever records the traffic can read it once a quantum computer breaks
X25519.

## The idea

1. **Remember the peer.** A guard in your node records how strong the sessions
   with an authenticated peer were. By default it refuses a later session that
   is weaker, before the application sees it. The other peer needs no PICR.
2. **Compare the security protocols.** Experimental, off by default. Two
   peers that both run the [negotiation check](spec/bp-c-libp2p.md) tell each
   other, inside the secured channel, which security protocols they support.
   If someone removed TLS from their plaintext negotiation, both close the
   connection, also on first contact.
3. **Check the handshake.** Where a transport carries offers inside its
   handshake, each peer computes which suite had to win. A mismatch ends the
   handshake before application data. Today only the [experimental Go Noise
   profile](impl/picr-libp2p-go/README.md#experimental-bp-t-noise-profile)
   carries offers.

The first way has no record of a peer on first contact. For a minimum that
holds even then, set a static pin for the peer or a global floor. The
[draft](spec/draft-v0.2.md) has the exact rules in §7.

## Add it to a node

A guard wraps the security layer of a node that you already have. For
go-libp2p:

```sh
go get github.com/exllamav2/picr/impl/picr-libp2p-go@v0.3.0-alpha
```

<!-- changes from: impl/picr-libp2p-go/examples/addpicr/main.go -->
```diff
+policy := picr.DefaultPinPolicy()
+guard, err := picrlibp2p.NewGuard(policy)
+gater, err := picrlibp2p.NewGater(guard, nil)

 h, err := libp2p.New(
 	libp2p.Identity(key),
-	libp2p.Security(libp2ptls.ID, libp2ptls.New),
-	libp2p.Security(noise.ID, noise.New),
+	libp2p.Security(libp2ptls.ID, picrlibp2p.TLSConstructor(guard)),
+	libp2p.Security(noise.ID, picrlibp2p.NoiseConstructor(guard)),
+	libp2p.ConnectionGater(gater),
 )
```

<details>
<summary><b>rust-libp2p</b></summary>

```toml
picr-libp2p = { git = "https://github.com/exllamav2/picr", tag = "v0.3.0-alpha" }
```

<!-- changes from: impl/picr-libp2p-rs/examples/add_picr.rs -->
```diff
+let guard = Guard::new(PinPolicy::default()).map_err(|error| error.to_string())?;
+let tls_guard = guard.clone();
+let quic_guard = guard.clone();

 let mut swarm = SwarmBuilder::with_existing_identity(keypair)
     .with_tokio()
     .with_tcp(
         tcp::Config::default(),
-        (tls::Config::new, noise::Config::new),
+        (
+            move |keypair: &identity::Keypair| tls_config(keypair, tls_guard.clone()),
+            move |keypair: &identity::Keypair| noise_config(keypair, guard.clone()),
+        ),
         yamux::Config::default,
     )
     .map_err(|error| format!("security config: {error}"))?
-    .with_quic()
+    .with_other_transport(move |keypair| {
+        quic_transport(libp2p::quic::Config::new(keypair), quic_guard)
+    })
+    .map_err(|error| format!("quic transport: {error}"))?
```

</details>

<details>
<summary><b>js-libp2p</b></summary>

```sh
npm install \
  https://github.com/exllamav2/picr/releases/download/v0.3.0-alpha/picr-js-0.3.0-alpha.tgz \
  https://github.com/exllamav2/picr/releases/download/v0.3.0-alpha/picr-libp2p-js-0.3.0-alpha.tgz
```

<!-- changes from: impl/picr-libp2p-js/examples/add_picr.ts -->
```diff
+const policy = defaultPinPolicy();
+const guard = new Guard(policy);

 const node = await createLibp2p({
   transports: [tcp()],
   streamMuxers: [yamux()],
-  connectionEncrypters: [tls(), noise()],
+  connectionEncrypters: [guardedTls(guard), guardedNoise(guard)],
+  connectionGater: guardedGater(guard),
 });
```

</details>

<details>
<summary><b>py-libp2p</b></summary>

```sh
pip install \
  "picr @ git+https://github.com/exllamav2/picr@v0.3.0-alpha#subdirectory=impl/picr-py" \
  "picr-libp2p[libp2p] @ git+https://github.com/exllamav2/picr@v0.3.0-alpha#subdirectory=impl/picr-libp2p-py"
```

<!-- changes from: impl/picr-libp2p-py/examples/add_picr.py -->
```diff
-host = new_host()
+key_pair = create_new_key_pair()
+noise_key = create_noise_key().private_key
+host = new_host(
+    key_pair=key_pair,
+    # TLS first. The default list starts with Noise, which is classical, so the
+    # guard would learn nothing over TCP. The default also allows plaintext.
+    sec_opt={
+        TLS: TLSTransport(key_pair),
+        NOISE: NoiseTransport(key_pair, noise_privkey=noise_key),
+    },
+)
+guard = Guard()
+wrapped = install(host.get_network(), guard)
```

</details>

[Add PICR to a node you already have](docs/add-picr-to-a-node.md) has the
complete programs, and CI runs them. It also says how the node keeps its pins
over a restart, and what to do when a session is refused.

## See the attack

The demo removes the hybrid suite from a real Noise handshake, first against
a peer without protection, then against the handshake check and the pin
store. It needs Rust and a C compiler.

```sh
cd impl && cargo run -p picr-demo
```

The [attack harness](tools/mitm/README.md) puts a proxy between real go-libp2p
and rust-libp2p nodes on loopback:

```sh
./tools/mitm/reproduce.sh
```

It removes TLS from the plaintext negotiation, as in the picture above. A run
that succeeds ends with `cases passed: 70/70` and `all mitm checks passed`. The
cases show that a node with a pin refuses the weaker session, and also where
PICR does not help: without the negotiation check, a first contact under attack
is accepted. A peer that only knows classical suites causes no false alarm.

## Status

PICR is research software. No outside expert has reviewed the design or the
code. A small [formal model](tools/formal/README.md) covers the pins and the
negotiation check, but the protocol has no full proof. Do not make PICR the only
protection of production traffic.

- **Cores.** Rust is the reference. Go, TypeScript and Python run the same
  test vectors and replay random traces of the Rust core. A bounded model
  check covers the Rust pin store.
- **Guards.** Prototypes for go-libp2p 0.55.0, rust-libp2p 0.57.1, js-libp2p
  3.6.2 and py-libp2p 0.8.3. They are tested with real connections on loopback
  and against each other. [Tested libp2p
  versions](docs/add-picr-to-a-node.md#tested-libp2p-versions) lists the other
  versions that the tests passed with. Kubo, Helia and two example programs of
  libp2p were [tried with a guard](docs/ADOPTION.md#tried-with-real-programs).
- **What a guard can see.** Some transports do not report their key exchange,
  for example WebRTC, QUIC in rust-libp2p, inbound TLS on Node.js, and TLS over
  TCP with a Python older than 3.15. Floors and static pins apply there, learned
  pins do not, and the guard writes a warning. The [threat
  model](docs/threat-model.md) lists every transport.
- **Packages.** Every package has the same version, `0.3.0-alpha`, in Python
  written as `0.3.0a0`. Nothing is on crates.io, npm or PyPI, so install a guard
  together with its core, as above. On its own, pip or npm looks for the core
  there. Source releases are on GitHub, and the [changelog](CHANGELOG.md) lists
  what changed.

## Read more

| Page | What |
|---|---|
| [Explainer](docs/explainer.md) | A five-minute walkthrough. Start here if you come from libp2p/specs#727. |
| [Add PICR to a node](docs/add-picr-to-a-node.md) | Complete programs for Go, Rust, JavaScript and Python, pin files, and what a refusal looks like. |
| [Adoption guide](docs/ADOPTION.md) | The order of a rollout, for libp2p and for systems with persistent peers such as CometBFT. |
| [Integration guide](docs/integration-guide.md) | How to wire PICR into another transport, common mistakes, and a checklist. |
| [Pin files](docs/design/pin-files.md) | How the guards keep their pins, what they log, and the tool that shows or resets a pin. |
| [Threat model](docs/threat-model.md) | What the current code detects and what it does not, for each transport. |
| [Specification](spec/README.md) | The draft, and the two experimental profiles for Noise offers and for the negotiation check. |
| [Refusal by default](docs/design/learned-pin-default-enforcement.md) | Why a weaker session is refused, and how to only log it. |
| [Testing](docs/testing.md) | What is tested, how, and what the tests cannot show. |
| [What PICR costs](docs/benchmarks.md) | Times for a connection, a session in the pin store and a pin file. |
| [Research notes](docs/research/README.md) | The notes behind the design, with prior art such as HSTS, HPKP and TACK. |
| [Security policy](SECURITY.md) | How to report a vulnerability, and what is in scope. |

## What is where

| Path | What |
|---|---|
| `impl/picr-core` | Rust: the reference for the check and the pin store. |
| `impl/picr-go`, `impl/picr-js`, `impl/picr-py` | The same core in Go, TypeScript and Python, without dependencies. |
| `impl/picr-libp2p-go`, `impl/picr-libp2p-rs`, `impl/picr-libp2p-js`, `impl/picr-libp2p-py` | The four guards. Each README lists every option and every limit. |
| `impl/picr-demo` | The attack demo. |
| `spec/`, `tests/vectors/` | The specification and the shared test vectors. |
| `tools/interop/`, `tools/mitm/` | Nodes of all four languages against each other, and under attack. |
| `fuzz/`, `tools/` | Fuzz targets, differential tests, and the release scripts. |

## Requirements

| Component | Needs |
|---|---|
| `picr-core`, `picr-demo`, `picr-libp2p-rs` | Rust 1.88. The demo also needs a C compiler for its [round-3 Kyber dependency](SECURITY.md#known-dependency-disclosure). |
| `picr-go` | Go 1.22 |
| `picr-libp2p-go` | Go 1.26.0 |
| `picr-js` | Node 26 |
| `picr-libp2p-js` | Node 26.5.0. Older versions do not report the TLS group, not even to the dialer. |
| `picr-py`, `picr-libp2p-py` | Python 3.11. The TLS group is readable from Python 3.15 on, with OpenSSL 3.2 or newer. |
| `tools/mitm` | Go 1.26.0, Rust 1.88, Python 3.11, a C compiler and loopback TCP |

CI runs every test on Linux, and the tests of each package on macOS and Windows
too.

## Verifying a release

Download the source tarball from a release into an empty directory, with the
two files of the same name that end with `.sha256` and `.sigstore.json`. With
`sha256sum`, GitHub CLI (`gh`) and `cosign` installed, run the following in that
directory. Set `version` to the release number without the tag's leading `v`.

```sh
version=0.3.0-alpha
archive="picr-$version.tar.gz"
sha256sum --check "$archive.sha256"
gh attestation verify "$archive" -R exllamav2/picr
cosign verify-blob \
  --bundle "$archive.sigstore.json" \
  --certificate-identity "https://github.com/exllamav2/picr/.github/workflows/release.yml@refs/tags/v$version" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$archive"
```

The two npm tarballs of a release have such files too. Check them in the same way,
with their name as `archive`.

For a local rebuild comparison, use a fresh clone checked out at the
release tag. Run `tools/release/build.sh "$version"` from the root and
compare `dist/$archive` with the verified download. The script archives
`HEAD`. The version argument only sets the output name and prefix. `git archive`
output depends on the clone's attributes state, and `tools/release/build.sh`
refuses to build when `.git/info/attributes` is non-empty.

## Corrections

PICR started in December 2026. Corrections and design feedback are welcome:
open an issue, or read [CONTRIBUTING](CONTRIBUTING.md) first. Please report a
suspected vulnerability [privately](SECURITY.md#reporting).

## License

Apache-2.0. See [LICENSE](LICENSE).
