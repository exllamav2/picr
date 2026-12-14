# Alpha decisions for the owner

Status: unresolved. This document lists only the decisions Reddux must
make before `0.2.0-alpha` can leave the local tree. The recommendations
are release advice, not decisions already made. Nothing here authorizes
a push, tag, GitHub release, package publication, repository visibility
change, or announcement.

## 1. Whether to publish package artifacts

Decision for Reddux: should any `0.2.0-alpha` artifacts be published to
package registries, and if so which ecosystems and in what order?

**Recommendation: do not publish registry artifacts for this alpha.**
Keep `0.2.0-alpha` source-only unless Reddux explicitly chooses a later
registry pre-release.

Reasoning: the implementation is still research/prototype software with
uneven transport binding coverage. Registry publication creates install
artifacts users may treat as supported packages, claims or collides with
package names, and imposes core-before-guard ordering. The local artifact
rehearsal is useful preparation, but it is not a reason to publish. If
Reddux overrides this recommendation, core artifacts must be available
before guard artifacts, npm dependency wiring must be rewritten for
publication, Go module-prefixed tags must exist for normal Go resolution,
and the exact selected commit must be rechecked before upload.

## 2. Whether and how to make the repository public

Decision for Reddux: should the alpha source become visible outside this
machine, and if so through which repository/branch/tag/release mechanism?

**Recommendation: if Reddux wants the alpha shared, make it public as a
source snapshot first, not as a package-registry release.** Do that only
after Reddux reviews the security boundary, coverage table, verification
evidence, and commit lineage.

Reasoning: the source documentation is explicit that this is a
detect-on-change/TOFU prototype, not a first-contact downgrade-defense
system or production libp2p integration. A public source snapshot can be
useful for review with those limits visible. Repository visibility,
branch visibility, tags, and GitHub release text are all owner-controlled
external actions and are outside the local preparation performed here.
If Go module use is intended from the public source, module-prefixed tag
placement is a required consequence rather than a separate design choice.

## 3. Whether the default-block learned-pin posture stays

Decision for Reddux: should `on_weakened = Refuse` remain the default for
a live learned pin, with `Log` only as an explicit measurement/migration
opt-out?

**Recommendation: keep default-block.** Once an authenticated peer has a
live learned pin, later measurably weaker evidence should continue to be
refused by default.

Reasoning: the downgrade this design is meant to stop can succeed in one
session. A report-only default depends on operators noticing audit output
quickly; many deployments will not. Failing closed is the safer alpha
posture, while the explicit `Log` setting still supports measurement-first
migration. The important boundary remains documented: unobservable
sessions do not weaken or refresh learned pins, unknown-suite and
binding-loss handling are separate policy decisions, and first contact
with an honestly weak peer is not claimed as detected.
