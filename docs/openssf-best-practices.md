# OpenSSF Best Practices: passing-level answers for PICR

Status: working draft prepared on 2026-12-14 from the tree at base
`d731193`. Every "Met" below cites a file in this repository that was
checked by reading it. Items marked **Pending** need an action by the
repository owner, or a branch that is not merged into `main`. Nothing here
has been submitted to bestpractices.dev. Criterion wording should be
re-checked against the current OpenSSF criteria before submission; the
ids below are the ones this document uses.

Legend: **Met** = supported by files on `main`; **Partial** = some of the
criterion is supported; **Pending** = needs owner action or unmerged work;
**Not met** = no supporting evidence on `main`.

## Summary

| Criterion id | Status | Short reason |
|---|---|---|
| repo_public | Met | The GitHub repository is already public (owner's roadmap). |
| vulnerability_report_private | Pending | The reporting path is documented on the H1 branch; the owner must enable GitHub private reporting. |
| vulnerability_report_response | Pending | 14-day acknowledgement and 90-day disclosure target are on `swarm/picr-h1-security-contributing`, not `main`. |
| static_analysis | Pending | Linters, cargo-deny and govulncheck (CI `supply-chain` job) and CodeQL run in CI on this tree; Met once it is merged to `main` and the results are reviewed. |
| test_policy | Pending | The "new behaviour needs a test" rule is on `swarm/picr-h1-security-contributing`, not `main`. |
| release_notes | Met (for prepared alpha) | Curated `0.2.0-alpha` entry; no tag or release exists yet. |
| repo_track | Met | Changes are tracked in git. |
| version_unique | Partial | One alpha label is used, but no tag exists. |
| license_location | Met | `LICENSE` at the repository root. |
| test | Met | Automated suites for every port. |
| test_invocation | Met | Standard tool commands are documented. |
| test_continuous_integration | Met | CI runs the suites on push and pull request to `main`. |
| warnings | Partial | Rust and Go warnings fail CI; Python and JavaScript have no linter in CI. |
| dynamic_analysis | Partial | Go fuzzing runs in CI; Rust randomized tests are not coverage-guided fuzzing. |

## repo_public

Status: **Met**.

- The PICR GitHub repository is already public, per the owner's roadmap
  (`~/projects/ROADMAP-2026-12.md`, "It is already public"). That roadmap
  is outside this repository, so it is cited as the owner's statement, not
  as a file in the tree.
- The public URL is not in [README.md](../README.md), which has no
  repository link. The only repository URL found in the tree is on the
  `swarm/picr-h1-security-contributing` branch: its `SECURITY.md` links
  `https://github.com/exllamav2/picr/security/advisories/new`. That
  branch is unmerged, so this document does not add a URL to `main`.
- The release checklist still lists "whether and how to make the
  repository public" as an owner decision
  ([docs/release-checklist.md](release-checklist.md)). That decision
  concerns publication, not the repository's current visibility, and is
  not a blocker for this criterion.

## repo_track

Status: **Met**.

- All project history is kept in git. Commits and branches are the record
  of change; see [CONTRIBUTING.md](../CONTRIBUTING.md) for the repository
  layout.
- Public history becomes visible to outside readers only after the
  `repo_public` action above.

## vulnerability_report_private

Status: **Pending**.

- [SECURITY.md](../SECURITY.md), section "Reporting", says suspected
  vulnerabilities are to be reported "privately through the repository's
  GitHub Security tab". If no private channel exists, it asks reporters to
  open a minimal public issue requesting a private contact, without exploit
  details.
- The file on `main` does not show that GitHub private vulnerability
  reporting is enabled. That setting is in the GitHub repository settings
  and was not verified from this checkout.
- The H1 branch's `SECURITY.md` names GitHub private vulnerability
  reporting as the channel, but that branch is unmerged.
- Needed: the owner enables private vulnerability reporting on GitHub and
  confirms it works, and the H1 branch is merged. Until then the fallback
  in `SECURITY.md` on `main` is the only channel.

## vulnerability_report_response

Status: **Pending merge** of `swarm/picr-h1-security-contributing`.

- `main`'s [SECURITY.md](../SECURITY.md) says there is "no promised
  response or remediation deadline".
- `swarm/picr-h1-security-contributing` `SECURITY.md` (checked with
  `git show`) adds: "PICR acknowledges each report within 14 days. The
  coordinated disclosure target is 90 days from the report; it is a target
  for disclosure, not a guaranteed remediation deadline."
- Needed: merge that branch to `main`. This document does not set the
  periods; they are the owner's choice in that branch.

## vulnerability_report_process

Status: **Partial**. [SECURITY.md](../SECURITY.md) describes what a useful
report contains and what is in and out of scope. Its channel depends on
`vulnerability_report_private` above.

## static_analysis

Status: **Partial** on `main`; **Met** once this tree is merged.

Analyzers in [`.github/workflows/ci.yml`](../.github/workflows/ci.yml):

- Rust: `cargo fmt --all -- --check` (line 69), `cargo clippy --workspace
  --all-targets -- -D warnings` (line 70), and the same fmt and clippy
  checks in the `libp2p-rs` job (lines 204-205).
- Go: `gofmt -l` and `go vet ./...` in the `go` job (lines 114-115) and the
  `libp2p-go` job (lines 142-143).
- Supply chain, in the `supply-chain` job: `cargo deny check` for the
  `impl/` Rust workspace (advisories, bans, licenses, sources; config in
  [`impl/deny.toml`](../impl/deny.toml)), and `govulncheck ./...` for
  `impl/picr-go` and `impl/picr-libp2p-go` on the latest Go 1.26 patch.
  Tool versions are pinned (cargo-deny 0.22.3, govulncheck v1.11.0).

Security-focused analysis: CodeQL runs for Go, JavaScript/TypeScript,
Python and Rust in [`.github/workflows/codeql.yml`](../.github/workflows/codeql.yml)
on pushes and pull requests to `main` and weekly.

Still needed:

- Merge this tree to `main` so these jobs run there.
- Owner: review CodeQL and supply-chain results as they arrive.
- The separate `impl/picr-libp2p-rs` workspace is not covered by
  `cargo deny` in CI.

## test

Status: **Met**.

Automated tests exist for every port:

| Area | Command | Evidence |
|---|---|---|
| Rust core | `cargo test --workspace` | [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) line 35 |
| Go core | `go test ./...` | ci.yml line 80 |
| JavaScript core | `node --test` | ci.yml line 93 |
| Python core | `python -m unittest discover -s tests -v` | ci.yml line 64 |
| Go libp2p guard | `go test -race ./...` | ci.yml line 108 |
| JavaScript libp2p guard | `node --test` | ci.yml line 122 |
| Differential traces | `../tools/difftest.sh 20 200` | ci.yml line 46 |
| MITM and interop | `tools/mitm/run.sh`, `tools/interop/run.sh` | ci.yml lines 143-144 |

Test layers and the invariants they check are described in
[docs/testing.md](testing.md).

## test_invocation

Status: **Met**. The standard tool commands are shown in
[README.md](../README.md) ("See it": `cargo test -p picr-core`) and in
[docs/testing.md](testing.md). CI uses the same commands; see
[`.github/workflows/ci.yml`](../.github/workflows/ci.yml).

## test_continuous_integration

Status: **Met**. [`.github/workflows/ci.yml`](../.github/workflows/ci.yml)
runs on `push` and `pull_request` to `main` (lines 3-7) and runs the test
commands listed under `test`.

## test_policy

Status: **Partial**.

What exists:

- [docs/testing.md](testing.md), section "Maintenance rule", says that a
  failing implementation must not be fixed by deleting or weakening its
  negative case, and that behavior changes update the shared oracle and
  every runner in the same change.

Pending merge:

- `swarm/picr-h1-security-contributing` adds the CONTRIBUTING test policy,
  "new behaviour needs a test". That rule is not on `main`, so
  [CONTRIBUTING.md](../CONTRIBUTING.md) on `main` has no test policy.
- Needed: merge that branch to `main`.

## warnings

Status: **Partial**.

- Rust core and Rust libp2p guard: clippy warnings are errors
  (`-D warnings`) in CI ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml)
  lines 34 and 166).
- Go core and Go libp2p guard: `go vet` runs in CI (lines 79 and 107).
- Python and JavaScript: no linter or type checker runs in CI on `main`.
  The libp2p JavaScript job runs `npx tsc -p tsconfig.json --noEmit` (ci.yml
  line 121), which is a type check of that guard only.

## dynamic_analysis

Status: **Partial**.

- Go native fuzzing of `FuzzDecodeOffer` runs in CI for 30 seconds
  (ci.yml line 81). The target is in
  [`impl/picr-go/fuzz_test.go`](../impl/picr-go/fuzz_test.go) line 10.
- The Go libp2p guard runs under the race detector (ci.yml line 108).
- Rust: [`impl/picr-core/tests/pin_fuzz.rs`](../impl/picr-core/tests/pin_fuzz.rs)
  drives randomized operation sequences. These are generated property
  tests, not coverage-guided fuzzing, and this document does not count
  them as a fuzzer.
- Rust, Python, and JavaScript have no fuzzing job in CI on `main`.

## license_location

Status: **Met**. The license is Apache-2.0 at [LICENSE](../LICENSE), linked
from [README.md](../README.md) ("License" section). The
[CONTRIBUTING.md](../CONTRIBUTING.md) "Ground rules" section repeats that
contributions are Apache-2.0.

## release_notes

Status: **Met for the prepared alpha; no release has been published**.

- [CHANGELOG.md](../CHANGELOG.md) has one curated entry for `0.2.0-alpha`
  (section heading at line 3). It covers changes in functionality, a
  "Known alpha limits" section (line 164), and the version naming rules
  (lines 9-17).
- The entry is marked as not tagged, pushed, released, or published
  (lines 5-7). No GitHub release, tag, or registry upload exists. Those are
  listed as external actions for the owner in
  [docs/release-checklist.md](release-checklist.md).
- Needed before a release: the owner tags and publishes, and the
  release notes are attached to that release.

## version_unique

Status: **Partial**. The project uses one alpha label, `0.2.0-alpha`, with
ecosystem spellings documented in [CHANGELOG.md](../CHANGELOG.md) lines
9-17 and [docs/release-checklist.md](release-checklist.md). No git tag
exists yet, so a version in the release sense is not yet assigned.

## Not answered in this document

These criteria families are not answered here because this change is
limited to documentation evidence that was checked against files:

- cryptography criteria (algorithm choice and use of published
  libraries);
- build reproducibility and build tooling criteria;
- documentation criteria beyond the license and README;
- security design and the independent review of the design. There is no
  independent outside security review
  ([SECURITY.md](../SECURITY.md) "Status"; [README.md](../README.md)
  "Status").

## Pending items, in one list

1. Owner: enable GitHub private vulnerability reporting
   (`vulnerability_report_private`).
2. Merge `swarm/picr-h1-security-contributing` to `main`: the 14-day
   acknowledgement and 90-day disclosure policy
   (`vulnerability_report_response`) and the CONTRIBUTING test policy
   (`test_policy`).
3. Merge this tree to `main`: CodeQL and the CI `supply-chain` job
   (cargo-deny, govulncheck) for `static_analysis`, and the CI
   least-privilege and SHA-pinning changes.
6. Owner: tag and publish the alpha, attaching release notes
   (`release_notes`, `version_unique`). A release script is expected on the
   unmerged branch `swarm/picr-h4-release-script`; that branch's contents
   were not inspected in this session, so no release script is claimed here.
   No release workflow is on `main`.
