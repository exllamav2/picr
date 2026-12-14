# Alpha decisions for the owner

Status: unresolved. This document only enumerates the decisions Reddux
must make before any external `0.2.0-alpha` release. The recommendations
are release advice, not decisions already made. Nothing here authorizes
a push, tag, GitHub release, package publication, or announcement.

## 1. Default-refuse posture

**Recommendation: keep the current default.** Once an authenticated peer
has established a live learned pin, a measurably weaker later session is
refused by default (`on_weakened = Refuse`). Keep `Log` as an explicit
measurement or migration opt-out, not as the default.

Reasoning: the downgrade this design is meant to stop can succeed in one
session. A detect-and-report default is useful only if an operator reads
and acts on the audit promptly; many deployments will not. Making the
strict posture the default fails closed, while the explicit `Log` policy
still permits controlled measurement. Unknown-suite and binding-loss
actions should remain separately configurable because their evidence is
weaker or more operationally nuanced.

## 2. Detection boundary

**Recommendation: publish the boundary exactly as detect-on-change/TOFU,
with no first-contact downgrade-prevention claim.** Keep the transport
coverage and non-coverage table in user-facing material.

Reasoning: PICR's learned-floor evidence is meaningful only after an
authenticated reference session or an operator-installed pin. A first
contact that begins on a weak suite cannot be distinguished from an
honest weak deployment by this mechanism. Overstating the guarantee
would be worse than the narrower, accurate claim. The coverage table is
part of the security claim because unobserved or unknown transport paths
must not silently receive positive evidence.

## 3. Tag scheme

**Recommendation: use `v0.2.0-alpha` for the repository alpha tag. If
the Go modules are made available through the Go module system, also
create the module-prefixed tags `impl/picr-go/v0.2.0-alpha` and
`impl/picr-libp2p-go/v0.2.0-alpha` at the same commit.**

Reasoning: one repository tag gives the source snapshot a simple name.
Go modules in repository subdirectories are versioned through
module-prefixed tags; the unprefixed repository tag alone is not enough
for normal Go module resolution. If the alpha remains source-only and Go
module publication is not intended, the Go module tags can be deferred.

## 4. Source-only versus registry artifacts

**Recommendation: make `0.2.0-alpha` source-only.** Use the completed
artifact rehearsal as preparation for a later pre-release, not as a
reason to publish registries now.

Reasoning: the implementation is still explicitly research/prototype
software with uneven transport binding coverage. A source-only alpha
communicates that status without creating registry artifacts that users
may treat as supported package releases. It also avoids rushing package
name claims and cross-package publish ordering. If registry publication
is chosen instead, core artifacts should precede guard artifacts and the
final clean-checkout matrix and artifact inspection must be repeated at
the exact tagged commit.

## 5. Package names

**Recommendation: keep the current names if they are still available
when Reddux decides:** Rust `picr-core` and `picr-libp2p`; npm `picr-js`
and `picr-libp2p-js`; Python `picr` and `picr-libp2p`. Keep the Go
module paths derived from the repository path.

Reasoning: the names are short, consistent, and already used throughout
the local metadata. Read-only public probes on 2026-12-14 found no
existing npm or PyPI entries for these names and no crates.io search
hits for the Rust names, but those probes are not reservations and the
state can change. Reddux still needs to decide whether to claim them.
If any name is unavailable, rename the family consistently rather than
inventing a one-off spelling for only one ecosystem.
