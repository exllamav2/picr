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
      below verifies an earlier local preparation head; any later human
      release commit or tag must be rechecked.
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

## Verification evidence from prior local rehearsals

This evidence is local release-rehearsal evidence only. It does not
replace Reddux review and does not authorize a push, tag, release, or
publication. It is also superseded for release selection purposes: the
matrix and artifact inspection must be refreshed at the exact final input
head after the dependency-wiring and metadata changes above.

2026-12-14 independent clean-checkout matrix at
`958e7ee45a22832cc8aad4db3b9acc1bf78cd369`:

- Checkout: an independent local `--no-hardlinks` clone of
  `feat/clean-lineage` was placed under `/tmp` and confirmed clean at the
  exact input head before verification.
- Result: 31/31 matrix steps passed, 0 failures.
- Rust core: fmt, clippy, workspace tests, and demo passed, including
  33/33 regressions and 56/56 vector tests.
- Differential test: 20/20 seeds, 4,000 pin cases, 60,982 pin steps,
  with Go and JavaScript replay enabled.
- Python: core passed 121 tests in both lanes with the known one skipped
  fixture; the full-dependency guard lane passed 58/58.
- Go: vet, normal tests, race tests, uncached tests, and 30 seconds of
  decode fuzzing passed.
- JavaScript: core passed 493/493; libp2p-js passed 19/19 plus clean
  dependency installation and TypeScript checking.
- Interop/MITM: decode robustness passed 10/10, Go/Rust interop passed,
  and the MITM matrix passed 68/68 with the guard OFF/ON contrast.
- rust-libp2p guard: 14/14 library tests, 4/4 QUIC tests, and 4/4 TCP
  tests passed.
- Documentation: `tools/check_docs.sh` passed.

2026-12-14 artifact inspection without publication at the same head:

- No registry login, upload, publish, tag, or release occurred.
- Cargo package listings, npm dry-run contents, and locally built Python
  sdists/wheels were enumerated into a combined manifest.
- The combined artifact manifest had 128 rows. Scanning package file
  names and contents found 0 scan errors, 0 high-confidence secret hits,
  0 internal-process/local-machine/attribution hits, and 0 sensitive
  filename hits. No `.git`, `node_modules`, `target`, `.venv`, or
  `.pytest_cache` entries were present.
- Inspection findings fixed before that verified head were the missing
  Rust path-dependency version requirements and generated Python
  `*.egg-info/` files not being ignored.
