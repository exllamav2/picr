# 0.3.0-alpha release checklist

The source release will be tagged `v0.3.0-alpha`. The tags
`impl/picr-go/v0.3.0-alpha` and `impl/picr-libp2p-go/v0.3.0-alpha` must
point to the same commit so Go module resolution works for both
modules. The rehearsal below used a throwaway bumped clone; the real
tags and their commit are chosen by the owner at gate G4. For checks on
the released files see [Verifying a release](../README.md#verifying-a-release).

## Version-consistency gate

`tools/check_release_version.sh <version>` compares a version string to
every manifest in the tree. `release.yml` runs it on the pushed tag
before building, so a release cannot ship artifacts whose manifests name
a different version.

Package metadata is aligned on one project label, `0.3.0-alpha`, with
only ecosystem-required spelling differences:

- Rust crates: `0.3.0-alpha`
- TypeScript/npm packages: `0.3.0-alpha`
- Python packages: `0.3.0a0` in source metadata and built artifact
  names. This is PEP 440's canonical spelling of the same alpha.
- Go modules carry no in-repo package version. Go module versions and
  tags require a leading `v`, so the guard module's core requirement
  records `v0.3.0-alpha` while its documented local `replace` keeps
  development local.

The places the script checks (the full edit list for a bump commit):

- `impl/picr-core/Cargo.toml`, `impl/picr-demo/Cargo.toml`,
  `impl/picr-libp2p-rs/Cargo.toml` — package versions and the
  `picr-core` path-dependency versions
- `impl/Cargo.lock`, `impl/picr-libp2p-rs/Cargo.lock` — `picr-*`
  package entries (regenerate with a `cargo` invocation, do not edit)
- `impl/picr-js/package.json`, `impl/picr-js/package-lock.json`
- `impl/picr-libp2p-js/package.json`,
  `impl/picr-libp2p-js/package-lock.json`
- `impl/picr-py/pyproject.toml`, `impl/picr-libp2p-py/pyproject.toml`
  (`0.3.0a0`, plus the `picr==0.3.0a0` dependency)
- `impl/picr-libp2p-go/go.mod` (`require picr-go v0.3.0-alpha`)
- `CHANGELOG.md` — the `Unreleased` heading becomes `0.3.0-alpha` and a
  fresh `Unreleased` goes on top

## Cut steps

1. Commit the version bump above on the release branch.
   `tools/check_release_version.sh v0.3.0-alpha` must print
   "the tree consistently says 0.3.0-alpha".
2. Rerun the full local verification matrix at that exact commit.
3. The owner tags that commit `v0.3.0-alpha`,
   `impl/picr-go/v0.3.0-alpha` and
   `impl/picr-libp2p-go/v0.3.0-alpha`, and pushes the tags (gate G4).
4. `release.yml` builds the draft release; the owner reviews the assets
   and publishes it by hand (gate G5).

## Source-release tarball (local build only)

`tools/release/build.sh <version>` builds a deterministic source archive
from `HEAD` and writes it to the git-ignored `dist/` directory:

- `dist/picr-<version>.tar.gz`, produced by `git archive` from `HEAD`
  (tracked files only) with prefix `picr-<version>/`. A leading `v` is
  stripped, so `v0.3.0-alpha` yields `picr-0.3.0-alpha`.
- `dist/picr-<version>.tar.gz.sha256`, naming the tarball by basename so
  it verifies from inside `dist/`.
- Entries carry the `HEAD` commit time as mtime and owner `0/0`, are in
  git tree order, and are gzip-compressed with `gzip -n`. Two runs at the
  same `HEAD` are byte-identical.

Build and verify steps:

1. Confirm `git status` is clean and `HEAD` is the release commit.
2. Run `tools/release/build.sh v0.3.0-alpha`.
3. Run it again and compare checksums to confirm byte-identical output:
   copy `dist/picr-0.3.0-alpha.tar.gz.sha256` to `dist/first.sha256`,
   rebuild, then run `(cd dist && sha256sum --check first.sha256)`.
4. Confirm the archive has no build or cache artifacts:
   `tar tzf dist/picr-0.3.0-alpha.tar.gz` must not list `node_modules/`,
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
2. Runs `tools/check_release_version.sh` on the tag, so manifests and
   changelog must already match it.
3. Generates an SPDX JSON SBOM of the checkout with
   `anchore/sbom-action`.
4. Runs `tools/release/build.sh` for the tag and checks the resulting
   `.sha256` file with `sha256sum --check`.
5. Writes build provenance for the tarball with `actions/attest`.
6. Signs the tarball keylessly with `cosign sign-blob --bundle`, which
   writes `picr-<version>.tar.gz.sigstore.json`.
7. Creates a draft GitHub release with `gh release create --draft`
   holding four assets: the tarball, its `.sha256`, the `.spdx.json`
   SBOM, and the cosign bundle.

Only `contents: read` is granted at the top level. The job alone holds
`contents: write`, `id-token: write`, and `attestations: write`.

The Go module tags do not start with `v` (they begin `impl/`), so they
do not trigger this workflow.

The owner reviews the draft and publishes it by hand at gate G5. Gate G4
(creating the tags) also remains with the owner.

## Package dependencies

This is a source release. The packaging probes below tested dependency
ordering, without uploading packages.

- All three Rust manifests set `publish = false`. The demo and guard
  depend on `picr-core` by path and version. Cargo drops the path in a
  packaged manifest.
- Python's `picr-libp2p` requires `picr==0.3.0a0`. Local tests import
  the sibling source.
- The Go guard requires `github.com/exllamav2/picr/impl/picr-go
  v0.3.0-alpha`. Its local `replace` applies when building the guard as
  the main module. A separate consumer uses the tagged dependency unless
  it supplies its own override.
- Both npm packages set `"private": true`. The guard uses the local
  dependency `"picr-js": "file:../picr-js"`. The release rehearsal tried
  an npm override for this direct dependency and got `EOVERRIDE`.
- The npm source packages export `.ts` files, which Node does not load
  from `node_modules`. `tools/release/npm_pack.sh` builds tarballs with
  JavaScript and type declarations, sets the released core version as
  the guard's dependency, and tests both in an empty project. The
  tarballs keep `"private": true`.

## Release blockers if registry publication is desired later

- [ ] Review which packages to release. Remove the publication blocks
      only for those packages. For npm, publish the tarballs from
      `tools/release/npm_pack.sh`, not the source directories.
- [ ] Publish or otherwise make core artifacts available before guard
      artifacts where a registry applies: Rust `picr-core` before the
      dependent crates, Python `picr` before `picr-libp2p`, and npm
      `picr-js` before `picr-libp2p-js`. Go uses module tags rather than
      registry upload, but the core module tag must resolve before a
      consumer can use the guard module normally.
- [ ] Repeat the artifact build and inspection at the exact commit
      selected for release and for every registry chosen.
- [ ] Confirm license, notice, README, and package metadata rendering on
      each registry artifact before upload.
- [ ] Independently rerun the full workflow-equivalent local
      verification from a clean checkout at the exact commit selected
      for release.
- [ ] Independently verify commit authorship, committer identity, SSH
      signatures, and the absence of AI attribution/trailers on the
      selected release lineage.
- [ ] Confirm the protected branches and release lineage are the ones
      intended for any future push.

## Rehearsal on 2026-12-24

A throwaway `--no-hardlinks` clone of the release branch was taken, all
version spots bumped to `0.3.0-alpha` (the list above), and the bump
committed at the clone's HEAD. On that tree:

- `tools/check_release_version.sh v0.3.0-alpha` reports all manifest,
  lockfile, module and changelog checks ok. On the unbumped tree it
  lists every missing edit point and exits 1.
- `tools/release/build.sh v0.3.0-alpha` produced
  `picr-0.3.0-alpha.tar.gz`; `sha256sum --check` passed.
- From the extracted archive, in separate empty projects:
  - Rust: a `cargo` consumer with a path dependency on `impl/picr-core`
    built `picr-core v0.3.0-alpha` and ran.
  - Go: a module with `require picr-go v0.3.0-alpha` and a `replace` to
    the extracted source built and ran; `go build ./...` in
    `impl/picr-libp2p-go` passed.
  - npm: `tools/release/npm_pack.sh` produced
    `picr-js-0.3.0-alpha.tgz` and `picr-libp2p-js-0.3.0-alpha.tgz`,
    installed both in an empty project, and its consumer test passed
    ("installed packages refuse a downgrade after a restart").
  - Python: `python -m build` produced `picr-0.3.0a0` and
    `picr_libp2p-0.3.0a0` wheels; installing both into a fresh venv
    resolved `picr==0.3.0a0` and `importlib.metadata` reports
    `0.3.0a0` for both.
- Earlier on the same branch head: the README "See it" commands ran
  verbatim in a clean clone (demo and `cargo test -p picr-core`), and
  `tools/check_docs.sh` passed.

Not rehearsed: the `release.yml` steps that need a real tag push
(SBOM action, attest, cosign keyless signing, `gh release create`), Go
module resolution through the real `impl/picr-go/v0.3.0-alpha` tag, and
any run on macOS or Windows hardware.
