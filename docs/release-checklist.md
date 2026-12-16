# 0.2.0-alpha release checklist

Status: local preparation only. No tag, push, pull request, GitHub
release, package-registry publication, repository visibility change,
announcement, or upstream submission has been performed. This checklist
separates what is already prepared in the working tree from decisions and
actions that still need Reddux.

## Local preparation completed

- The changelog has one curated `0.2.0-alpha` entry covering the
  default-block learned-pin posture, registry version 2, unobservable
  sessions, guard-mapping conformance, active MITM demonstration,
  verification layers, documentation, and known alpha limits. There is no
  separate `Unreleased` section for alpha content.
- Package metadata is aligned on one project label, `0.2.0-alpha`, with
  only ecosystem-required spelling differences:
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
- Versioned protocol/test data is explicit: `PICR_VERSION` remains 2,
  `STANDARD_REGISTRY_VERSION` and `standard_registry.json` are version 2
  after the four newly recorded assigned TLS groups, and the guard-mapping
  vector schema remains version 1. These are wire/test-data versions, not
  package release versions.
- Internal process notes were replaced by curated public documentation:
  `docs/design/typed-evidence.md`, `docs/testing.md`, and the curated
  research reading guide. The disposition inventory is in
  [docs/internal-tidy-plan.md](internal-tidy-plan.md).
- Package-facing README/license/metadata preparation is mechanically
  consistent in the local tree: every implementation package directory,
  including the Rust demo, has a README and the same Apache-2.0 license
  text; no NOTICE file exists in any package directory; Rust, npm, and
  Python metadata carry license and repository fields; Python metadata
  declares its README as the long description. The current local
  render/metadata audit rendered all 9 package READMEs successfully and
  passed. Registry web rendering still cannot be validated without an
  upload.
- The owner-only decision list is in
  [docs/alpha-decisions-for-owner.md](alpha-decisions-for-owner.md). It
  contains exactly the three decisions listed below and records a
  recommendation plus reasoning for each without deciding them.

## Source-release tarball (local build only)

`tools/release/build.sh <version>` builds a deterministic source archive
from `HEAD` and writes it to the git-ignored `dist/` directory:

- `dist/picr-<version>.tar.gz`, produced by `git archive` from `HEAD`
  (tracked files only) with prefix `picr-<version>/`. A leading `v` is
  stripped, so `v0.2.0-alpha` yields `picr-0.2.0-alpha`.
- `dist/picr-<version>.tar.gz.sha256`, naming the tarball by basename so
  it verifies from inside `dist/`.
- Entries carry the `HEAD` commit time as mtime and owner `0/0`, are in
  git tree order, and are gzip-compressed with `gzip -n`. Two runs at the
  same `HEAD` are byte-identical.

Build and verify steps:

1. Confirm `git status` is clean and `HEAD` is the commit to be
   rehearsed.
2. Run `tools/release/build.sh v0.2.0-alpha`.
3. Run it again and compare checksums to confirm byte-identical output:
   `sha256sum dist/picr-0.2.0-alpha.tar.gz > /tmp/a`, rebuild, then
   `sha256sum -c /tmp/a`.
4. Confirm the archive has no build or cache artifacts:
   `tar tzf dist/picr-0.2.0-alpha.tar.gz` must not list `node_modules/`,
   `/target/`, `__pycache__`, or `egg-info`.
5. Confirm `git status --porcelain dist` is empty, since `dist/` is
   ignored.

The script is local only. It never tags, pushes, uploads, or uses the
network. Creating a tag, publishing an artifact, or creating a GitHub
release is done only by the owner at gates G4 and G5. Nothing in this
checklist or in the build script authorizes those actions.

## Tag-triggered draft release workflow

`.github/workflows/release.yml` runs on a pushed tag matching `v*`. It
never publishes. Its single `release` job:

1. Checks out the tag and validates it as `v<version>` (no unsupported
   characters).
2. Generates an SPDX JSON SBOM of the checkout with
   `anchore/sbom-action`.
3. Runs `tools/release/build.sh` for the tag and checks the resulting
   `.sha256` file with `sha256sum --check`.
4. Writes build provenance for the tarball with `actions/attest`.
5. Signs the tarball keylessly with `cosign sign-blob --bundle`, which
   writes `picr-<version>.tar.gz.sigstore.json`.
6. Creates a draft GitHub release with `gh release create --draft`
   holding four assets: the tarball, its `.sha256`, the `.spdx.json`
   SBOM, and the cosign bundle.

Only `contents: read` is granted at the top level. The job alone holds
`contents: write`, `id-token: write`, and `attestations: write`.

The owner reviews the draft and publishes it by hand at gate G5. Gate G4
(creating the tag) also remains with the owner.

## Dependency wiring resolved as far as possible without publication

This is the exact local-only resolution state. It does not publish or
reserve anything.

- **Rust:** source manifests are in publishable shape. `picr-demo` and
  `picr-libp2p` use `path` plus `version = "0.2.0-alpha"` dependencies on
  `picr-core`; Cargo rewrites such path dependencies into registry
  dependencies in normalized packaged manifests. A disposable,
  file-backed Cargo registry probe was built from the locally packaged
  `picr-core-0.2.0-alpha.crate`. In that probe only, dependent manifests
  were rewritten to use the local registry; those rewritten manifests
  were not committed. Full `cargo package --registry picr-local`
  verification then passed for `picr-core`, `picr-demo`, and
  `picr-libp2p`, with the dependent builds downloading and compiling
  `picr-core v0.2.0-alpha` from the local registry. This validates the
  version requirement and dependency-order mechanics. The package and
  dependency manifest files used by that probe are unchanged at the
  current verification input head, although implementation contents have
  since advanced. What remains is real registry ordering: after
  `picr-core` is actually published, the dependent crates must be
  packaged again normally against the chosen real registry.
- **Python:** `picr-libp2p` declares `picr==0.2.0a0`, and a locally built
  wheel contains `Requires-Dist: picr==0.2.0a0`. Tests continue to import
  the sibling source tree because the core artifact is not yet published.
  What remains is publish ordering: make `picr` available before
  publishing or installing the guard from a registry.
- **Go:** the guard's `require` records
  `github.com/exllamav2/picr/impl/picr-go v0.2.0-alpha`. Its local
  `replace` is intentional development wiring and is ignored when the
  guard is used as a dependency. A disposable consumer probe confirmed
  that behavior: resolution of the unpublished core failed without a
  consumer-side local replacement and succeeded after that replacement.
  Therefore the `replace` is not a consumer-facing publication blocker.
  What remains is tagging if Go module resolution is wanted: normal Go
  resolution needs module-prefixed tags.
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

- [ ] Whether to publish package artifacts.
- [ ] Whether and how to make the repository public.
- [ ] Whether the default-block learned-pin posture stays.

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
- [ ] Independently rerun the full workflow-equivalent local verification
      from a clean checkout at the exact commit selected for release. The
      rehearsal below verifies exact input head
      `8548c2e277047c609214e86011eaeee08e883cf4`; any later human release
      commit or tag must be rechecked.
- [ ] Independently verify commit authorship, committer identity, SSH
      signatures, and the absence of AI attribution/trailers on the
      selected release lineage.
- [ ] Confirm the protected branches and release lineage are the ones
      intended for any future push. This checklist does not authorize
      touching `main` or pushing `night-2026-12-11`.

## External actions intentionally left to Reddux

- [ ] Push any branch, change repository visibility, or otherwise make
      the source visible outside this machine.
- [ ] Open, review, merge, or close any pull request.
- [ ] Create or sign any tag.
- [ ] Create a GitHub release or upload release artifacts.
- [ ] Publish or yank crates, npm packages, PyPI packages, or Go module
      versions.
- [ ] Announce the alpha or coordinate it with downstream/upstream
      projects.

## Verification evidence from the current local independent rehearsal

This evidence is local release-rehearsal evidence only. It does not
replace Reddux review and does not authorize a push, tag, release,
publication, or repository visibility change.

### Exact input head and sequencing

- CI, MITM reproduction, and artifact input head:
  `8548c2e277047c609214e86011eaeee08e883cf4`.
- Checkout: an independent local `--no-hardlinks` clone of
  `feat/clean-lineage` was placed under `/tmp`, checked out at that exact
  commit, and confirmed clean before verification.
- The full local workflow equivalent, one-command MITM reproduction, and
  artifact inspection used that exact input head. The later commit that
  records this evidence changes only this checklist. A commit cannot
  contain evidence computed from its own final hash, so the final evidence
  commit is separately checked with `tools/check_docs.sh`; any actual
  release selection must repeat the independent verification pattern at
  the selected commit.

### 2026-12-14 CI-workflow-equivalent local run

The run mirrored every `run` step in `.github/workflows/ci.yml` locally,
in the workflow's working directories. The artifact-upload action itself
was not applicable locally; the MITM output directory it would upload was
produced. Result: **28/28 workflow `run` steps passed, 0 failures**.

- Documentation: `../tools/check_docs.sh` from `impl` passed with 34
  relative links across 50 files.
- Rust core: `cargo fmt --all -- --check`,
  `cargo clippy --workspace --all-targets -- -D warnings`,
  `cargo test --workspace`, and `cargo run -p picr-demo` passed. Key Rust
  results included 33/33 regressions and 58/58 vector tests. `cargo test
  -p picr-core -- --ignored --list` passed and listed the intentionally
  ignored deeper exhaustive model check.
- Differential test: `PICR_REQUIRE_ALL_REPLAYS=1 ../tools/difftest.sh 20
  200` passed 20/20 seeds, 4,000 pin cases, 60,982 pin steps, 4,000
  negotiation-expected cases, 4,000 negotiation-verify cases, and 4,000
  offer-decode case groups, with Go and JavaScript replay enabled.
- Python: in both the 3.11 and 3.x lanes, core
  `python -m unittest discover -s tests -v` ran 124 tests with `OK
  (skipped=1)`; guard `python -m unittest discover -s tests -v` ran 60
  tests with `OK (skipped=7)`. The skips are the known optional
  dependency fixtures in these limited lanes.
- Go core: `test -z "$(gofmt -l .)"`, `go vet ./...`, and `go test
  ./...` passed. `go test -run='^$' -fuzz=FuzzDecodeOffer
  -fuzztime=30s` completed 4,474,840 executions in 30 seconds with no
  failure.
- JavaScript core: `node --test` passed 525/525.
- Go libp2p guard: `test -z "$(gofmt -l .)"`, `go vet ./...`, and `go
  test -race ./...` passed.
- JavaScript libp2p guard: `npm ci --ignore-scripts`,
  `npx tsc -p tsconfig.json --noEmit`, and `node --test` passed; the test
  run was 24/24.
- Interop job: `python3 -m unittest tools/mitm/test_decode_robustness.py
  -v` passed 10/10; `tools/interop/run.sh` ended with `all interop checks
  passed`; `tools/mitm/run.sh` passed 68/68 cases.
- rust-libp2p guard: `cargo fmt --check`,
  `cargo clippy --all-targets -- -D warnings`, and `cargo test` passed;
  test groups included 14/14 library tests, 4/4 QUIC tests, and 4/4 TCP
  tests.

### 2026-12-14 one-command MITM reproduction

Command run in the same exact-head checkout:

```sh
./tools/mitm/reproduce.sh
```

Result: exit 0, `cases passed: 68/68`, `all mitm checks passed`. The
strip cases show `guard_off=Accept/action=['log']/connected=True` and
`guard_on=Refuse/action=['refuse']/refused=True` in both the Rust-to-Go
and Go-to-Rust directions. Individual strip rows accepted classical
`0x001d` with the guard off and refused it with the guard on.

### 2026-12-14 artifact dry-run inspection without publication

Scope: the same independent checkout and exact input head. No registry
login, upload, publish, tag, or release occurred.

Commands represented in the inspection were `cargo package --list` in the
three Rust package directories, `npm pack --dry-run --json` in the two npm
package directories, and `uv build --out-dir <tmp>` in the two Python
package directories. All seven artifact commands exited 0.

- Rust: `cargo package --list` exited 0 for `picr-core` (23 entries),
  `picr-demo` (7 entries), and `picr-libp2p` (14 entries).
- npm: `npm pack --dry-run --json` exited 0. `picr-js@0.2.0-alpha`
  contained 18 entries, 28,759 bytes compressed, shasum
  `37e5fa717ceff7e4e6403db4eb44c0c6ee29b19f`;
  `picr-libp2p-js@0.2.0-alpha` contained 12 entries, 22,285 bytes
  compressed, shasum `ca158a6f9a0c5f09dcf81087eba97e09ecc1b55a`.
- Python: `uv build --out-dir <tmp>` built local sdists and wheels only:
  - `picr-0.2.0a0-py3-none-any.whl`: 12 entries, sha256
    `b550670e7035466ecc7902e5cc7fee223916fc00d27112d515ae00fb4f9b1e4f`
  - `picr-0.2.0a0.tar.gz`: 23 entries, sha256
    `bddbe96ccc9a83914b5ebf80850f05b0d2137348ac1833d331585c3eb316d0d6`
  - `picr_libp2p-0.2.0a0-py3-none-any.whl`: 9 entries, sha256
    `56b7d66191f73aa4117d9515c9bfdbd51c155a704a94abf49447bcbb15fdcee6`
  - `picr_libp2p-0.2.0a0.tar.gz`: 20 entries, sha256
    `9aa5b0e064697139bbac1bcf014436d954cc266f5ddf9d862661601304b5c451`
- The combined artifact manifest had 138 rows. Scanning package file
  names and contents found 0 scan errors, 0 high-confidence secret hits,
  0 internal-process/local-machine/attribution hits, and 0 sensitive
  filename hits. No `.git`, `node_modules`, `target`, `.venv`, or
  `.pytest_cache` entries were present.
- Package metadata audit passed: all 9 package READMEs rendered as
  Markdown, all package license copies matched the root Apache-2.0 text
  (sha256 `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30`),
  no NOTICE files were present, Rust/npm/Python repository and license
  metadata matched, Python wheels contained README long descriptions and
  license files, and the Go module metadata matched the intended module
  paths. Registry web rendering remains untested because nothing was
  uploaded.

### Rust local-registry dependency-order proof

The packaging/dependency manifest files used in the earlier local registry
probe are unchanged at the current verification input head. In a
disposable checkout at probe head
`4619bdaf73cab0e1a55ce9d56270f5108ac12dff`:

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
availability or tags, but their source wiring is correct for that
ordering. These are publication-order caveats, not artifact content
safety failures.
