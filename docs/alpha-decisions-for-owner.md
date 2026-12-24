# Alpha decisions for the owner

This note collects the decisions that only Reddux can make before
`v0.3.0-alpha` is cut. The `v0.2.0-alpha` equivalents were: keep
learned-pin refusal as the default, keep the release source-only, and
make the repository public. Those stand. See the
[release checklist](release-checklist.md) for the mechanics.

## 1. Whether to publish package artifacts

Decision for Reddux: should any `0.3.0-alpha` artifacts be published to
package registries, and if so which ecosystems and in what order?

**Recommendation: do not publish registry artifacts for this alpha
either.** Keep `0.3.0-alpha` source-only unless Reddux explicitly
chooses a later registry pre-release.

Reasoning: unchanged from 0.2.0-alpha — the implementation is still
research/prototype software and registry publication creates install
artifacts users may treat as supported packages. If Reddux overrides
this recommendation, the ordering constraints in the release checklist
apply: core artifacts before guard artifacts, npm dependency wiring
rewritten for publication, the Go module-prefixed tags in place for
normal resolution, and the exact selected commit rechecked before
upload.

## 2. Whether the draft GitHub release gets published

Decision for Reddux: after `release.yml` has built the draft for
`v0.3.0-alpha`, publish it or discard it?

**Recommendation: publish it once the draft's four assets check out.**
The workflow only prepares a draft: the tarball, its checksum, the SBOM
and the Sigstore bundle. Publishing is the same visibility step the
repository already took for `v0.2.0-alpha`; it shares source, not
installable packages, and the README "Verifying a release" flow is
written for exactly these assets.

## 3. Whether PICRPINS v1 becomes a compatibility promise

Decision for Reddux: the snapshot format freezes as v1 with this
release. Loading v1 must keep working in later versions; changing the
format afterwards needs a v2.

**Recommendation: freeze it.** The 0.3.0 changes deliberately landed
before the freeze. Every version from 0.3.0-alpha on must read what an
earlier 0.3.0-alpha wrote; that is the only way "a node keeps its
protection over a restart" means anything to an operator.
