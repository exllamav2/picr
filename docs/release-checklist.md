# 0.3.0-alpha release checklist

This is a source release: a Git tag, two Go module tags and a GitHub
release with a tarball. Nothing goes to crates.io, npm or PyPI.

Two steps belong to the owner alone: pushing the tags (gate G4) and
publishing the draft release (gate G5). No script and no other document
gives permission for them.

## One version everywhere

`tools/check_release_version.sh <version>` compares every place that
names the version. `release.yml` runs it on the pushed tag before it
builds anything.

| Place | Spelling |
|---|---|
| `Cargo.toml` of `picr-core`, `picr-demo` and `picr-libp2p-rs`, with their `picr-core` dependency | `0.3.0-alpha` |
| `impl/Cargo.lock`, `impl/picr-libp2p-rs/Cargo.lock`. Let `cargo` write them. | `0.3.0-alpha` |
| `package.json` and `package-lock.json` of `picr-js` and `picr-libp2p-js` | `0.3.0-alpha` |
| `pyproject.toml` of `picr-py` and `picr-libp2p-py`, with the `picr==` dependency | `0.3.0a0`, the PEP 440 form |
| `impl/picr-libp2p-go/go.mod`, the required `picr-go` | `v0.3.0-alpha` |
| `CHANGELOG.md` | `Unreleased` becomes `0.3.0-alpha`, and a new `Unreleased` goes on top |
| Every `README.md` that names a PICR version, and the install lines in `docs/add-picr-to-a-node.md` | `0.3.0-alpha` or `0.3.0a0` |

`PICR_VERSION`, `STANDARD_REGISTRY_VERSION` and the version of the pin
snapshot are versions of the protocol and its data. They do not follow the
release.

## Steps

1. Commit the version change. The script above must pass for
   `v0.3.0-alpha`.
2. Run every command of `.github/workflows/ci.yml` on this commit, from a
   clean checkout.
3. Check the author, the committer, the SSH signature and the text of every
   commit since the last release.
4. Build the tarball twice as described below and compare the two.
5. Gate G4: the owner tags this commit as `v0.3.0-alpha`,
   `impl/picr-go/v0.3.0-alpha` and `impl/picr-libp2p-go/v0.3.0-alpha`, and
   pushes the three tags. Go needs the two longer names to find the
   modules.
6. `release.yml` builds a draft release. Check it as in
   [Verifying a release](../README.md#verifying-a-release).
7. Gate G5: the owner publishes the draft.

## The tarball

`tools/release/build.sh <version>` writes `dist/picr-<version>.tar.gz` and
its `.sha256` file from `HEAD`. It uses `git archive`, so only tracked files
get in. Two runs on the same commit give the same bytes:

```sh
tools/release/build.sh v0.3.0-alpha
cp dist/picr-0.3.0-alpha.tar.gz.sha256 dist/first.sha256
tools/release/build.sh v0.3.0-alpha
(cd dist && sha256sum --check first.sha256)
```

The list of `tar tzf` must not contain `node_modules/`, `/target/`,
`__pycache__` or `egg-info`. The script does not use the network and creates
no tag.

## The release workflow

`.github/workflows/release.yml` starts on a pushed tag `v*`. The two Go
module tags begin with `impl/`, so they do not start it. It

1. checks the form of the tag and runs `tools/check_release_version.sh`,
2. writes a list of the contents (SPDX SBOM),
3. runs `tools/release/build.sh` and checks the checksum,
4. records the build provenance with `actions/attest`,
5. signs the tarball with `cosign sign-blob`, without a stored key,
6. creates a draft release with four files: the tarball, its checksum, the
   SBOM and the Sigstore bundle.

Only this job may write releases and attestations. It never publishes.

## How the packages depend on each other

- The three Rust manifests set `publish = false`. The demo and the guard name
  `picr-core` by path and version.
- `picr-libp2p` for Python needs `picr==0.3.0a0`. The local tests import the
  source next to it.
- The Go guard needs `picr-go v0.3.0-alpha`. Its `replace` line only applies
  when the guard itself is the main module. Everybody else gets the tagged
  module.
- Both npm packages set `"private": true`, and the guard uses
  `file:../picr-js`. Node does not load `.ts` files from `node_modules`, so
  `tools/release/npm_pack.sh` builds tarballs with JavaScript and type
  declarations. It installs both in an empty project and tests them there.

## Before a registry upload

This release does not need these steps. They are here for a later one.

- [ ] Decide which packages to publish, and remove the publication block only
      from those. For npm, use the tarballs of `npm_pack.sh`.
- [ ] Publish the cores before the guards: `picr-core`, `picr` and `picr-js`.
- [ ] Build and inspect every package again from the release commit.
- [ ] Check how each registry shows the license, the README and the metadata.

## Rehearsal on 24 December 2026

A fresh clone got the version change above. In that clone:

- `check_release_version.sh v0.3.0-alpha` passed. Before the change it listed
  every missing place.
- `build.sh` produced the tarball, and its checksum was right.
- Four empty projects used the unpacked tarball:
  - Rust: a program with a path dependency on `picr-core` ran.
  - Go: a program with `picr-go v0.3.0-alpha` and a `replace` line ran, and
    the guard compiled.
  - npm: both packages installed, and the test program refused a downgrade
    after a restart.
  - Python: both wheels installed in a new environment as `0.3.0a0`.

Not rehearsed: the workflow steps that need a pushed tag, and Go module
resolution through the real tag.
