# OpenSSF Best Practices: passing-level answers for PICR

Status: working answers for the 0.2.0-alpha source release, checked
against `main`. Every "Met" below cites a file in this repository that was
checked by reading it. Items marked **Pending** need an action by the
repository owner. Nothing here has been submitted to bestpractices.dev.
Criterion wording should be re-checked against the current OpenSSF criteria
before submission; the ids below are the ones this document uses.

Legend: **Met** = supported by files on `main`; **Partial** = some of the
criterion is supported; **Pending** = needs owner action; **Not met** = no
supporting evidence on `main`.

## Summary

| Criterion id | Status | Short reason |
|---|---|---|
| repo_public | Met | The GitHub repository is public at `https://github.com/exllamav2/picr`. |
| vulnerability_report_private | Met | GitHub private vulnerability reporting is enabled (owner confirmed); `SECURITY.md` links it. |
| vulnerability_report_response | Met | `SECURITY.md` sets 14-day acknowledgement and 90-day response targets. |
| static_analysis | Met | Linters, cargo-deny and govulncheck (CI `supply-chain` job) and CodeQL run in CI on `main`, and the results have been reviewed. |
| test_policy | Met | The "new behaviour needs a test" rule is in `CONTRIBUTING.md`. |
| release_notes | Met (for source-only alpha) | Curated `0.2.0-alpha` entry; no registry uploads. |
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

- The repository is public at https://github.com/exllamav2/picr.
- The public URL is not in [README.md](../README.md), which has no
  repository link. [SECURITY.md](../SECURITY.md) links
  `https://github.com/exllamav2/picr/security/advisories/new`.

## repo_track

Status: **Met**.

- All project history is kept in git. Commits and branches are the record
  of change; see [CONTRIBUTING.md](../CONTRIBUTING.md) for the repository
  layout.
- Public history is visible at the public repository URL above.

## vulnerability_report_private

Status: **Met**.

- GitHub private vulnerability reporting is enabled on `exllamav2/picr`
  (confirmed by the owner on 2026-12-15; it is a repository setting, not a
  file in the tree).
- [SECURITY.md](../SECURITY.md), section "Reporting", tells reporters to
  use it and links
  `https://github.com/exllamav2/picr/security/advisories/new`. If the
  channel is ever unavailable, it asks for a minimal public issue
  requesting a private contact, without exploit details.

## vulnerability_report_response

Status: **Met**.

- [SECURITY.md](../SECURITY.md), section "Reporting", sets the targets:
  acknowledge a complete report within 14 days, and publish a fix,
  mitigation, or reasoned non-vulnerability assessment within 90 days.
  These are volunteer response targets, not a paid service-level
  commitment. The periods are the owner's choice.

## vulnerability_report_process

Status: **Partial**. [SECURITY.md](../SECURITY.md) describes what a useful
report contains and what is in and out of scope. Its channel depends on
`vulnerability_report_private` above.

## static_analysis

Status: **Met**.

Analyzers in [`.github/workflows/ci.yml`](../.github/workflows/ci.yml):

- Rust: `cargo fmt --all -- --check` (line 71), `cargo clippy --workspace
  --all-targets -- -D warnings` (line 72), and the same fmt and clippy
  checks in the `libp2p-rs` job (lines 206-207).
- Go: `gofmt -l` and `go vet ./...` in the `go` job (lines 116-117) and the
  `libp2p-go` job (lines 144-145).
- Supply chain, in the `supply-chain` job: `cargo deny check` for the
  `impl/` Rust workspace (advisories, bans, licenses, sources; config in
  [`impl/deny.toml`](../impl/deny.toml)) and for the separate
  `impl/picr-libp2p-rs` workspace (config in
  [`impl/picr-libp2p-rs/deny.toml`](../impl/picr-libp2p-rs/deny.toml)),
  and `govulncheck ./...` for `impl/picr-go` and `impl/picr-libp2p-go` on
  the latest Go 1.26 patch.
  Tool versions are pinned (cargo-deny 0.22.3, govulncheck v1.11.0).

Security-focused analysis: CodeQL runs for Go, JavaScript/TypeScript,
Python and Rust in [`.github/workflows/codeql.yml`](../.github/workflows/codeql.yml)
on pushes and pull requests to `main` and weekly.

These jobs run on `main`, and the owner has reviewed the current CodeQL
and supply-chain results.

## test

Status: **Met**.

Automated tests exist for every port:

| Area | Command | Evidence |
|---|---|---|
| Rust core | `cargo test --workspace` | [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) line 73 |
| Go core | `go test ./...` | ci.yml line 118 |
| JavaScript core | `node --test` | ci.yml line 131 |
| Python core and libp2p guard | `python -m unittest discover -s tests -v` | ci.yml lines 102-103 |
| Go libp2p guard | `go test -race ./...` | ci.yml line 146 |
| JavaScript libp2p guard | `node --test` | ci.yml line 160 |
| Differential traces | `../tools/difftest.sh 20 200` | ci.yml line 84 |
| MITM and interop | `tools/interop/run.sh`, `tools/mitm/run.sh` | ci.yml lines 183-184 |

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

Status: **Met**.

- [CONTRIBUTING.md](../CONTRIBUTING.md), section "Test policy", says new
  behaviour needs a test, bug fixes should start from a failing test, and
  a failing test must not be deleted or weakened to make a change pass.
- [docs/testing.md](testing.md), section "Maintenance rule", says that a
  failing implementation must not be fixed by deleting or weakening its
  negative case, and that behavior changes update the shared oracle and
  every runner in the same change.

## warnings

Status: **Partial**.

- Rust core and Rust libp2p guard: clippy warnings are errors
  (`-D warnings`) in CI ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml)
  lines 72 and 207).
- Go core and Go libp2p guard: `go vet` runs in CI (lines 117 and 145).
- Python and JavaScript: no linter runs in CI. The libp2p JavaScript job
  runs `npx tsc -p tsconfig.json --noEmit` (ci.yml line 159), which is a
  type check of that guard only.

## dynamic_analysis

Status: **Partial**.

- Go native fuzzing of `FuzzDecodeOffer` runs in CI for 30 seconds
  (ci.yml line 119). The target is in
  [`impl/picr-go/fuzz_test.go`](../impl/picr-go/fuzz_test.go) line 10.
- The Go libp2p guard runs under the race detector (ci.yml line 146).
- Rust: [`impl/picr-core/tests/pin_fuzz.rs`](../impl/picr-core/tests/pin_fuzz.rs)
  drives randomized operation sequences. These are generated property
  tests, not coverage-guided fuzzing, and this document does not count
  them as a fuzzer.
- Rust, Python, and JavaScript have no fuzzing job in CI.

## license_location

Status: **Met**. The license is Apache-2.0 at [LICENSE](../LICENSE), linked
from [README.md](../README.md) ("License" section). The
[CONTRIBUTING.md](../CONTRIBUTING.md) "Ground rules" section repeats that
contributions are Apache-2.0.

## release_notes

Status: **Met for the source-only alpha; no registry uploads**.

- [CHANGELOG.md](../CHANGELOG.md) has one curated `0.2.0-alpha` entry
  after the "Unreleased" section. It covers changes in functionality, the
  "Known alpha limits" section, and the version-naming rules in the entry's
  opening paragraph.
- The entry identifies the alpha as source-only: no crates.io, PyPI or npm
  uploads. The external release actions are listed for the owner in
  [docs/release-checklist.md](release-checklist.md).
- Needed before publication: the owner tags and publishes the alpha, and
  the release notes are attached to that release.

## version_unique

Status: **Partial**. The project uses one alpha label, `0.2.0-alpha`, with
ecosystem spellings documented in the version-naming paragraph of the
`0.2.0-alpha` entry in [CHANGELOG.md](../CHANGELOG.md) and in
[docs/release-checklist.md](release-checklist.md). No git tag exists yet,
so a version in the release sense is not yet assigned.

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

1. Owner: tag and publish the alpha, attaching release notes
   (`release_notes`, `version_unique`). The repository has the release
   tooling: [`tools/release/build.sh`](../tools/release/build.sh) builds a
   deterministic source tarball,
   [`.github/workflows/release.yml`](../.github/workflows/release.yml)
   runs on a pushed `v*` tag, and
   [docs/release-checklist.md](release-checklist.md) lists the steps.
   Tagging and publishing remain owner actions.
