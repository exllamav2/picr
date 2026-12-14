# 0.2.0-alpha release checklist

Status: local preparation only. No tag, push, pull request, GitHub
release, package-registry publication, announcement, or upstream
submission has been performed. This checklist separates what is already
prepared in the working tree from decisions and actions that still need
Reddux.

## Local preparation completed

- The changelog has a curated `0.2.0-alpha` entry covering the
  default-block learned-pin posture, guard-mapping conformance, active
  MITM demonstration, verification layers, documentation, and known
  alpha limits.
- Package metadata is aligned on one project label, `0.2.0-alpha`,
  with only ecosystem-required spelling differences:
  - Rust crates: `0.2.0-alpha`
  - TypeScript/npm packages: `0.2.0-alpha`
  - Python packages: `0.2.0a0` in source metadata and built artifact
    names. This is PEP 440's canonical spelling of the same alpha; Python
    packaging normalizes dash-style input rather than preserving it as
    the artifact version.
  - Go modules carry no in-repo package version. Go module versions and
    tags require a leading `v`, so the guard module's core requirement
    records the intended `v0.2.0-alpha` version while its documented
    local `replace` keeps development local.
- Protocol and vector constants were not changed: `PICR_VERSION = 2`,
  `STANDARD_REGISTRY_VERSION = 1`, and the guard-mapping vector schema
  version remain wire/test-format versions, not package release versions.
- Internal process notes were replaced by curated public documentation:
  `docs/design/typed-evidence.md`, `docs/testing.md`, and the curated
  research reading guide.
- Package-facing README/license/metadata preparation is mechanically
  consistent in the local tree: every implementation package directory,
  including the Rust demo, has a README and the same Apache-2.0 license
  text; no NOTICE file exists in any package directory; Rust, npm, and
  Python metadata carry license and repository fields; Python metadata
  declares its README as the long description. A local render/metadata
  audit rendered all 9 package READMEs successfully and passed. Registry
  web rendering still cannot be validated without an upload.
- The owner-only decision list is in
  [docs/alpha-decisions-for-owner.md](alpha-decisions-for-owner.md).
  It contains exactly the five decisions listed below and records a
  recommendation plus reasoning for each without deciding them.

## Dependency wiring resolved as far as possible without publication

This is the exact local-only resolution state. It does not publish or
reserve anything.

- **Rust:** source manifests are in publishable shape. `picr-demo` and
  `picr-libp2p` use `path` plus `version = "0.2.0-alpha"` dependencies
  on `picr-core`; Cargo rewrites such path dependencies into registry
  dependencies in normalized packaged manifests. A disposable,
  file-backed Cargo registry probe was built from the locally packaged
  `picr-core-0.2.0-alpha.crate`. In that probe only, dependent manifests
  were rewritten to use the local registry; those rewritten manifests
  were not committed. Full `cargo package --registry picr-local`
  verification then passed for `picr-core`, `picr-demo`, and
  `picr-libp2p`, with the dependent builds downloading and compiling
  `picr-core v0.2.0-alpha` from the local registry. This validates the
  version requirement and dependency-order mechanics. What remains is
  only real registry ordering: after `picr-core` is actually published,
  the dependent crates must be packaged again normally against the
  chosen real registry.
- **Python:** `picr-libp2p` now declares `picr==0.2.0a0`, and a locally
  built wheel contains `Requires-Dist: picr==0.2.0a0`. Tests continue to
  import the sibling source tree because the core artifact is not yet
  published. What remains is publish ordering: make `picr` available
  before publishing or installing the guard from a registry.
- **Go:** the guard's `require` already records
  `github.com/exllamav2/picr/impl/picr-go v0.2.0-alpha`. Its local
  `replace` is intentional development wiring and is ignored when the
  guard is used as a dependency. A disposable consumer probe confirmed
  that behavior: resolution of the unpublished core failed without a
  consumer-side local replacement and succeeded after that replacement.
  Therefore the `replace` is not a consumer-facing publication blocker.
  What remains is tagging: normal Go resolution needs the
  module-prefixed tags named in the owner decision document.
- **npm/TypeScript:** `picr-libp2p-js` still uses
  `"picr-js": "file:../picr-js"`. That is correct for fresh local
  `npm ci` before `picr-js` exists, but it is not publishable wiring.
  An npm `overrides` probe failed because npm does not override a direct
  dependency in this shape (`EOVERRIDE`). No non-invasive package.json
  form was found that both keeps fresh local `npm ci` working and is
  already publish-ready. What remains is a real release action: rewrite
  the dependency to `picr-js` version `0.2.0-alpha` and regenerate the
  lock/artifact during publication, after `picr-js` exists, or adopt a
  workspace-based release flow as part of the release process.

## Reddux review decisions required before publication

The detailed recommendations and reasoning are in
[docs/alpha-decisions-for-owner.md](alpha-decisions-for-owner.md). The
checklist state is:

- [ ] Default-refuse posture.
- [ ] Detection boundary.
- [ ] Tag scheme.
- [ ] Source-only versus registry artifacts.
- [ ] Package names.

Read-only public name probes on 2026-12-14 returned not-found for npm
`picr-js`/`picr-libp2p-js` and PyPI `picr`/`picr-libp2p`, and no
crates.io search hits for `picr-core` or `picr-libp2p`. Those probes do
not reserve names and the state can change.

## Release blockers if registry publication is desired later

- [ ] Resolve the npm dependency shape during an actual publication
      process as described above. This is the one remaining dependency
      wiring shape that cannot be made simultaneously local-installable
      and publish-ready before the core npm package exists.
- [ ] Publish or otherwise make core artifacts available before guard
      artifacts where a registry applies: Rust `picr-core` before the
      dependent crates, Python `picr` before `picr-libp2p`, and npm
      `picr-js` before `picr-libp2p-js`. Go uses module tags rather than
      registry upload, but the core module tag must resolve before a
      consumer can use the guard module normally.
- [ ] Repeat the artifact build and inspection at the exact commit
      selected for release and for every registry chosen. The local
      rehearsal inspects cargo package lists, npm dry-run contents, and
      locally built Python sdists/wheels without publishing; it does not
      upload artifacts or validate registry rendering.
- [ ] Confirm license, notice, README, and package metadata rendering on
      each registry artifact before upload. The local static/render audit
      passes, but registry-specific rendering is still unchecked.
- [ ] Independently rerun the full verification matrix from a clean
      checkout at the exact commit selected for release. The rehearsal
      below verifies exact input head
      `d8dd30137febb3e2c6fa44ec9e7b0df27899a899`; any later human release
      commit or tag must be rechecked.
- [ ] Independently verify commit authorship, committer identity, SSH
      signatures, and the absence of AI attribution/trailers on the
      selected release lineage.
- [ ] Confirm the protected branches and release lineage are the ones
      intended for any future push. This checklist does not authorize
      touching `main` or pushing `night-2026-12-11`.

## External actions intentionally left to Reddux

- [ ] Push any branch or make it visible to CI/GitHub.
- [ ] Open, review, merge, or close any pull request.
- [ ] Create or sign any tag.
- [ ] Create a GitHub release or upload release artifacts.
- [ ] Publish or yank crates, npm packages, PyPI packages, or Go module
      versions.
- [ ] Announce the alpha or coordinate it with downstream/upstream
      projects.

## Verification evidence from the current local independent rehearsal

This evidence is local release-rehearsal evidence only. It does not
replace Reddux review and does not authorize a push, tag, release, or
publication.

### Exact input head and sequencing

- Matrix and artifact input head:
  `d8dd30137febb3e2c6fa44ec9e7b0df27899a899`.
- Checkout: an independent local `--no-hardlinks` clone of
  `feat/clean-lineage` was placed under `/tmp`, checked out at that exact
  commit, and confirmed clean before verification.
- The full matrix and artifact inspection used that exact input head. The
  later commit that records this evidence changes only this checklist. A
  commit cannot contain evidence computed from its own final hash, so the
  final evidence commit is separately checked with `tools/check_docs.sh`;
  any actual release selection must repeat the independent verification
  pattern at the selected commit.

### 2026-12-14 independent clean-checkout matrix

Result: **31/31 matrix steps passed, 0 failures**.

- Documentation: `tools/check_docs.sh` passed with 34 relative links
  across 49 files.
- Rust core: `cargo fmt --all -- --check`,
  `cargo clippy --workspace --all-targets -- -D warnings`,
  `cargo test --workspace`, and `cargo run -p picr-demo` passed. Rust
  results included 33/33 regressions, 56/56 vector tests, compile-fail
  typed-evidence doctests, and the default-depth exhaustive model check;
  the deeper model-check run remains explicitly ignored/long-running.
- Differential test: `PICR_REQUIRE_ALL_REPLAYS=1 tools/difftest.sh 20
  200` passed 20/20 seeds, 4,000 pin cases, 60,982 pin steps, 4,000
  negotiation-expected cases, 4,000 negotiation-verify cases, and 4,000
  offer-decode case groups, with Go and JavaScript replay enabled.
- Python: core `python -m unittest discover -s tests -v` passed 121
  tests in both Python lanes with the known one skipped fixture. Guard
  lanes passed 58 tests with 7 dependency skips in each limited lane;
  the full-dependency guard lane passed 58/58 with no dependency skips.
- Go core/guard: `gofmt`, `go vet ./...`, `go test ./...`, and `go test
  -race ./...` passed. Core decode fuzzing completed 4,258,984
  executions in 30 seconds with no failure. Supplemental uncached
  `go test -count=1 ./...` and `go test -race -count=1 ./...` passed in
  both modules.
- JavaScript: core `node --test` passed 493/493; libp2p-js passed
  19/19, plus `npm ci --ignore-scripts` and TypeScript `--noEmit`.
- Interop/MITM: decode robustness passed 10/10, Go/Rust interop passed,
  and the MITM matrix passed 68/68. Both guard-contrast rows showed
  `guard_off=Accept/action=['log']` and
  `guard_on=Refuse/action=['refuse']`.
- rust-libp2p guard: fmt/clippy/test passed; 14/14 library tests, 4/4
  QUIC tests, and 4/4 TCP tests.

### 2026-12-14 artifact inspection without publication

Scope: the same independent checkout and exact input head. No registry
login, upload, publish, tag, or release occurred.

- Rust: `cargo package --list` exited 0 for `picr-core` (23 entries),
  `picr-demo` (7 entries), and `picr-libp2p` (14 entries).
- npm: `npm pack --dry-run --json` exited 0. `picr-js@0.2.0-alpha`
  contained 18 entries, 27,797 bytes compressed, shasum
  `f01edba0e187b51d71ad15cd0def8200ce5a9d66`;
  `picr-libp2p-js@0.2.0-alpha` contained 12 entries, 20,410 bytes
  compressed, shasum `6e41d687673e6d26a1199a35d808df6af85bf1b8`.
- Python: `uv build --out-dir <tmp>` built local sdists and wheels only:
  - `picr-0.2.0a0-py3-none-any.whl`: 12 entries, sha256
    `3a73f50e0b105e102222be56656aa5bd1e5521c7570fdf2ffb08615eba1eae06`
  - `picr-0.2.0a0.tar.gz`: 23 entries, sha256
    `462981b7b8231575190d5283860072e6373b8a80a4c8cd7bf37b0d7c6cc61793`
  - `picr_libp2p-0.2.0a0-py3-none-any.whl`: 9 entries, sha256
    `32ef7fe37df10d8425b630ea18025c939940169424ea530bd1e18534acf37f0c`
  - `picr_libp2p-0.2.0a0.tar.gz`: 20 entries, sha256
    `67d7a6e641f2a458519473ffe3842efbe269f5d5567b1b81b1316b331df961cc`
- The combined artifact manifest had 138 rows. Scanning package file
  names and contents found 0 scan errors, 0 high-confidence secret hits,
  0 internal-process/local-machine/attribution hits, and 0 sensitive
  filename hits. No `.git`, `node_modules`, `target`, `.venv`, or
  `.pytest_cache` entries were present.
- Package metadata audit passed: all 9 package READMEs rendered as
  Markdown, all package license copies matched the root Apache-2.0 text,
  no NOTICE files were present, Rust/npm/Python repository and license
  metadata matched, Python wheels contained README long descriptions and
  license files, and the Go module metadata matched the intended module
  paths. Registry web rendering remains untested because nothing was
  uploaded.

### 2026-12-14 Rust local-registry dependency-order proof

The packaging inputs under `impl/` are identical between the local
registry probe head `4619bdaf73cab0e1a55ce9d56270f5108ac12dff` and the
matrix input head above (`git diff --stat 4619bda..d8dd301 -- impl` was
empty). In a disposable checkout at the probe head:

- a file-backed local Cargo registry was populated only with the locally
  packaged `picr-core-0.2.0-alpha.crate`;
- only the disposable dependent manifests were rewritten to use that
  local registry; those probe manifests were not committed;
- full `cargo package` verification passed for `picr-core`, and full
  `cargo package --registry picr-local` verification passed for
  `picr-demo` and `picr-libp2p`;
- the dependent verification builds downloaded and compiled
  `picr-core v0.2.0-alpha` from the local registry, and normalized
  packaged manifests carried dependency version `0.2.0-alpha`.

This validates dependency-order mechanics locally. It does not eliminate
the real publication-order step: the chosen real registry must contain
`picr-core` before dependent crates can resolve normally.

### Exact remaining wiring remainder

The only unresolved dependency-shape rewrite is npm: `picr-libp2p-js`
must not be published with `"picr-js": "file:../picr-js"`; an actual npm
release process must rewrite it to `0.2.0-alpha` after `picr-js` exists
and regenerate the lock/artifact. Rust, Python, and Go need core-first
availability or tags, but their source wiring is now correct for that
ordering. These are publication-order caveats, not artifact content
safety failures.
