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
    tags require a leading `v`, so the guard module's local core
    requirement records the intended `v0.2.0-alpha` version while its
    `replace` directive keeps development local.
- Protocol and vector constants were not changed: `PICR_VERSION = 2`,
  `STANDARD_REGISTRY_VERSION = 1`, and the guard-mapping vector schema
  version remain wire/test-format versions, not package release versions.
- Internal process notes were replaced by curated public documentation:
  `docs/design/typed-evidence.md`, `docs/testing.md`, and the curated
  research reading guide.

## Reddux review decisions required before publication

- [ ] Review and approve the security posture: default refusal for
      measured weakening below a live learned pin, the explicit `Log`
      measurement opt-out, and the unchanged log-only defaults for
      unknown-suite and binding-loss findings.
- [ ] Review and approve the documented detection boundary:
      detect-on-change/TOFU for deployed guards, no first-contact
      downgrade claim, and the transport coverage/non-coverage table.
- [ ] Decide whether the Rust-only typed-evidence API split is acceptable
      for alpha, or whether Python/Go/TypeScript must implement the same
      evidence model before any public alpha.
- [ ] Decide whether the guard prototypes should share the core release
      line in future versions or return to independent version lines.
      They are aligned for this alpha so the repository has one coherent
      pre-release identity.
- [ ] Review the exact package names and registry availability before
      any publication: Rust `picr-core`/`picr-libp2p`, npm
      `picr-js`/`picr-libp2p-js`, and Python `picr`/`picr-libp2p`.
- [ ] Decide the Git tagging scheme. A single `v0.2.0-alpha` tag can
      identify the repository alpha, but Go modules in subdirectories
      normally require module-prefixed tags such as
      `impl/picr-go/v0.2.0-alpha` and
      `impl/picr-libp2p-go/v0.2.0-alpha` for Go module resolution.
- [ ] Decide whether the alpha should be source-only or whether any
      package registry artifacts should exist at all.

## Release blockers if publication is desired later

- [ ] Replace the remaining local-only dependency wiring where artifacts
      are meant to be published: npm currently uses `file:../picr-js`,
      the Go guard uses a local `replace`, and the Python guard declares
      `picr==0.2.0a0` even though that package is not yet available from
      a registry. Rust path dependencies now carry the `0.2.0-alpha`
      version
      requirement, but dependent crates still require `picr-core` to be
      available from the selected registry in publish order.
- [ ] Repeat the artifact build and inspection at the exact commit
      selected for release and for every registry chosen. The local
      rehearsal recorded below inspected cargo package lists, npm dry-run
      contents, and locally built Python sdists/wheels without publishing;
      it did not upload artifacts or validate registry rendering.
- [ ] Confirm license, notice, README, and package metadata rendering on
      each registry artifact before upload.
- [ ] Independently rerun the full verification matrix from a clean
      checkout at the exact commit selected for release. The rehearsal
      below verifies the current local preparation head; any later human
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

## Verification evidence from the local independent rehearsal

This evidence is local release-rehearsal evidence only. It does not
replace Reddux review and does not authorize a push, tag, release, or
publication.

2026-12-14 independent clean-checkout matrix:

- Checkout: an independent local `--no-hardlinks` clone of
  `feat/clean-lineage` was placed under `/tmp` and confirmed at exact
  head `958e7ee45a22832cc8aad4db3b9acc1bf78cd369`. The checkout was
  clean before verification. Matrix input and artifact inspection used
  this head.
- Result: 31/31 matrix steps passed, 0 failures.
- Documentation: `tools/check_docs.sh` passed with 32 relative links
  across 47 files.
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
  tests under both Python lanes with the known one skipped fixture.
  Guard lanes passed 58 tests with 7 dependency skips in each limited
  lane; the full-dependency guard lane passed 58/58 with no dependency
  skips. The visible refusal traceback in one full-dependency QUIC test
  is expected log output inside a passing test.
- Go core/guard: `gofmt`, `go vet ./...`, `go test ./...`, and `go test
  -race ./...` passed. Core decode fuzzing completed 4,109,462
  executions in 30 seconds with no failure. After the matrix, both
  modules passed uncached `go test -count=1 ./...` and `go test -race
  -count=1 ./...`.
- JavaScript: core `node --test` passed 493/493; libp2p-js passed
  19/19, plus `npm ci --ignore-scripts` and TypeScript `--noEmit`.
- Interop/MITM: decode robustness passed 10/10, Go/Rust interop passed,
  and the MITM matrix passed 68/68. Both guard-contrast rows showed
  `guard_off=Accept/action=['log']` and
  `guard_on=Refuse/action=['refuse']`.
- rust-libp2p guard: fmt/clippy/test passed; 14/14 library tests, 4/4
  QUIC tests, and 4/4 TCP tests.

2026-12-14 artifact inspection without publication:

- Scope: the same independent checkout and head. No registry login,
  upload, publish, tag, or release occurred.
- Rust: `cargo package --list` exited 0 for `picr-core` (21 entries),
  `picr-demo` (6 entries), and `picr-libp2p` (13 entries).
- npm: `npm pack --dry-run --json` exited 0. `picr-js@0.2.0-alpha`
  contained 17 entries, 23,820 bytes compressed, shasum
  `b67187729c69e70dbeb44f20475baa4e75a3a9bf`;
  `picr-libp2p-js@0.2.0-alpha` contained 11 entries, 16,532 bytes
  compressed, shasum `3d1bfd670f34b6a478c21824bc1caae21481593f`.
- Python: `uv build --out-dir <tmp>` built local sdists and wheels only:
  - `picr-0.2.0a0-py3-none-any.whl`: 11 entries, sha256
    `971591347fbe890c461c74018dadd3feca8ada9db50acdbc8f77a1ae89d6b7db`
  - `picr-0.2.0a0.tar.gz`: 22 entries, sha256
    `acceba91fbaa99ac24c94bfcf39a12251f35f8be70bd09c263050e4c4f4bc0b8`
  - `picr_libp2p-0.2.0a0-py3-none-any.whl`: 8 entries, sha256
    `de8899aae3118506a520412dee164eb85f564fefc0fc950ef0e974a003418b49`
  - `picr_libp2p-0.2.0a0.tar.gz`: 19 entries, sha256
    `25b247e077bec692948a136a7035cce65b86dc0c430ed03e8698efd98173e898`
- The combined artifact manifest had 128 rows. Scanning package file
  names and contents found 0 scan errors, 0 high-confidence secret hits,
  0 internal-process/local-machine/attribution hits, and 0 sensitive
  filename hits. No `.git`, `node_modules`, `target`, `.venv`, or
  `.pytest_cache` entries were present.
- Inspection findings fixed before the verified head: Rust path
  dependencies gained explicit `0.2.0-alpha` version requirements in
  `3fcaaafa9d821d8ea248ba2c387b1d3e1622873f`, and generated Python
  `*.egg-info/` metadata was ignored in
  `958e7ee45a22832cc8aad4db3b9acc1bf78cd369`.
- Remaining publication-order caveats are metadata/wiring issues, not
  content-safety failures: dependent Rust crates cannot resolve
  `picr-core` from a registry until it is actually published; npm keeps
  `file:../picr-js` for local development; the Go guard keeps its local
  `replace`; and the Python guard does not declare the unpublished
  `picr` dependency. These remain release blockers as listed above.
