# v0.2.0-alpha release checklist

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
- Package metadata is aligned on the same logical pre-release:
  - Rust crates: `0.2.0-alpha`
  - TypeScript/npm packages: `0.2.0-alpha`
  - Python packages: `0.2.0a0` (the PEP 440 spelling of the same alpha)
  - Go modules carry no in-repo package version; the guard module's local
    core requirement records the intended `v0.2.0-alpha` version while
    its `replace` directive keeps development local.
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

Pending final matrix run.
