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

- [ ] Replace local-only dependency wiring with publishable dependency
      requirements where artifacts are meant to be published:
      Rust path dependencies need version requirements, npm currently
      uses `file:../picr-js`, the Go guard uses a local `replace`, and
      the Python guard intentionally does not declare its unpublished
      `picr` dependency.
- [ ] Build and inspect the actual artifacts for every registry chosen
      for publication. This preparation changed metadata only; it did
      not create or audit publishable wheels, npm tarballs, or crate
      packages.
- [ ] Confirm license, notice, README, and package metadata rendering on
      each registry artifact before upload.
- [ ] Independently rerun the full verification matrix from a clean
      checkout at the exact commit selected for release. Do not rely on
      this working tree's artifacts alone.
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

## Verification evidence to attach before release

The final local matrix result should be recorded here before the
preparation is considered complete. At minimum, Reddux should preserve
the exact commit hash, command list, pass/fail counts, and any known
skips or environmental caveats with the release decision record.

2026-12-14 local matrix before the final alpha-preparation commit:

- Input head: `8eca688d931b3fa2e21663f1b16e66edf5aab7e5`; the worktree
  was clean before the run, and the final commit after this evidence update
  changes only this checklist.
- Result: 31/31 matrix steps passed, 0 failures.
- Required lanes included `tools/check_docs.sh` (32 relative links across
  48 files), `cargo fmt --all -- --check`,
  `cargo clippy --workspace --all-targets -- -D warnings`,
  `cargo test --workspace`, and `PICR_REQUIRE_ALL_REPLAYS=1
  tools/difftest.sh 20 200`.
- Differential result: 20/20 seeds passed; 4,000 pin cases and 60,982 pin
  steps; 4,000 negotiation-expected, 4,000 negotiation-verify, and 4,000
  offer-decode case groups; Go and JavaScript replay enabled.
- Python core: 121 tests passed under both Python lanes with the known one
  skipped fixture. Python guard: 58 tests passed in each dependency-limited
  lane with dependency skips, and 58/58 passed in the full-dependency lane
  with no dependency skips.
- Go core and guard: vet passed, tests passed, race tests passed, and the
  core decode fuzz target completed 4,314,191 executions in 30 seconds
  with no failure. After the matrix, both modules also passed uncached
  `go test -count=1 ./...` and `go test -race -count=1 ./...`.
- JavaScript core: 493/493 tests passed. libp2p-js: 19/19 tests passed;
  `npm ci --ignore-scripts` and TypeScript `--noEmit` also passed.
- Rust workspace tests passed, including 33/33 regressions, 56/56 vector
  tests, the default-depth exhaustive model check (the documented deeper
  model-check test remains an explicit ignored long run), and compile-fail
  typed-evidence doctests.
- MITM decode robustness: 10/10 tests passed. Go/Rust interop passed.
  MITM matrix: 68/68 cases passed, including both guard-contrast rows
  (`guard_off=Accept/action=['log']`, `guard_on=Refuse/action=['refuse']`).
- rust-libp2p guard: fmt/clippy/test passed; 14/14 library tests, 4/4 QUIC
  tests, and 4/4 TCP tests passed.
