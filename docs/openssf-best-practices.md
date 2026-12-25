# OpenSSF Best Practices: passing-level answers for PICR

These are working answers for the source alpha. The assessment uses the
repository and the owner's earlier confirmation of GitHub settings.
Recheck the criteria, repository visibility, private reporting and hosted
analysis results before submission.

## Summary

| Criterion id | Status | Short reason |
|---|---|---|
| repo_public | Met | The GitHub repository is public at `https://github.com/exllamav2/picr`. |
| vulnerability_report_process | Met | `SECURITY.md` says how to report, what a report needs and what is in scope. |
| vulnerability_report_private | Met | GitHub private vulnerability reporting is enabled (owner confirmed); `SECURITY.md` links it. |
| vulnerability_report_response | Met | `SECURITY.md` sets 14-day acknowledgement and 90-day response targets. |
| static_analysis | Met | CI configures Clippy, go vet, cargo-deny, govulncheck and CodeQL. |
| test_policy | Met | The "new behaviour needs a test" rule is in `CONTRIBUTING.md`. |
| release_notes | Met (for source-only alpha) | Curated `0.3.0-alpha` entry; no registry uploads. |
| repo_track | Met | Changes are tracked in git. |
| version_unique | Met | One source tag and two Go module tags identify the same commit; `tools/check_release_version.sh` gates the tag against every manifest. |
| license_location | Met | `LICENSE` at the repository root. |
| test | Met | Automated suites for every port. |
| test_invocation | Met | Standard tool commands are documented. |
| test_continuous_integration | Met | CI runs the suites on push and pull request to `main`, plus unit-test jobs on macOS and Windows. |
| warnings | Partial | Rust, Go, Python and TypeScript are checked in CI (clippy -D warnings, go vet, ruff + mypy, tsc --strict); no JavaScript linter beyond tsc runs yet. |
| dynamic_analysis | Met | Every fuzz target in `fuzz/` and the Go native fuzz tests runs in CI: 30 s per target on each pull request and ten minutes per target weekly. |

## repo_public

Status: **Met**.

- The repository is public at https://github.com/exllamav2/picr.
- [SECURITY.md](../SECURITY.md) links the reporting channel.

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

Status: **Met**. [SECURITY.md](../SECURITY.md) names the private channel and
the response targets, and describes what a useful report contains and what is
in and out of scope.

## static_analysis

Status: **Met**.

The [CI workflow](../.github/workflows/ci.yml) includes these checks.

- `check` and `libp2p-rs` run Rust formatting and Clippy for all targets
  with `-D warnings`.
- `go` and `libp2p-go` run `gofmt -l` and `go vet ./...`.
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

## test

Status: **Met**.

Automated tests exist for every port:

| Area | Command | CI job |
|---|---|---|
| Rust core | `cargo test --workspace` | `check` |
| Rust libp2p guard | `cargo test` | `libp2p-rs` |
| Go core | `go test ./...` | `go` |
| JavaScript core | `node --test` | `js` |
| Python core and libp2p guard | `python -m unittest discover -s tests -v` | `python` |
| Go libp2p guard | `go test -race ./...` | `libp2p-go` |
| JavaScript libp2p guard | `node --test` | `libp2p-js` |
| Differential traces and snapshots | `../tools/difftest.sh 20 200`, `../tools/check_pin_snapshot_parity.sh` | `check` |
| MITM and interop | `tools/interop/run.sh`, `tools/mitm/run.sh` | `interop` |

Test layers and the invariants they check are described in
[docs/testing.md](testing.md).

## test_invocation

Status: **Met**. The README of each package shows its standard test command,
for example `cargo test -p picr-core` for [the Rust
core](../impl/picr-core/README.md). [docs/testing.md](testing.md) lists the
tools that compare the languages. CI uses the same commands; see
[`.github/workflows/ci.yml`](../.github/workflows/ci.yml).

## test_continuous_integration

Status: **Met**. [`.github/workflows/ci.yml`](../.github/workflows/ci.yml)
runs on `push` and `pull_request` to `main` and runs the test
commands listed under `test`.

## test_policy

Status: **Met**.

- [CONTRIBUTING.md](../CONTRIBUTING.md), section "Test policy", says new
  behaviour needs a test, a bug fix starts with a failing test if possible,
  and a failing test must not be deleted or weakened to make a change pass.
- [docs/testing.md](testing.md), section "Maintenance rule", says that a
  failing implementation must not be repaired by deleting or weakening its
  test, and that a change of behaviour updates the shared vectors and every
  language in the same change.

## warnings

Status: **Partial**.

- Both Rust jobs treat Clippy warnings as errors.
- Both Go jobs run `go vet`.
- The `python-lint` job runs `ruff --select E9,F` over `impl/picr-py`,
  `impl/picr-libp2p-py`, `tools/`, `fuzz/python` and `docs/research`, and
  `mypy` over the two packages `picr` and `picr_libp2p`. The versions are
  pinned to `ruff==0.17.8` and `mypy==2.5.0`. The `libp2p-py` job runs `mypy`
  over the guard again, with py-libp2p installed.
- Both TypeScript packages are type-checked in CI with
  `tsc -p tsconfig.json --noEmit` under `strict`. No eslint-style linter
  runs for TypeScript yet.

## dynamic_analysis

Status: **Met**.

- On each pull request, `ci.yml` runs every fuzz target for 30 seconds:
  `FuzzDecodeOffer` in the `go` job and all others in the `fuzz` job.
  `.github/workflows/fuzz.yml` repeats all of them for ten minutes every
  week and can be started by hand:
  - the Go native fuzz targets in `impl/picr-go` and
    `impl/picr-libp2p-go` (`-fuzztime`),
  - the four libFuzzer targets `offer`, `pin_snapshot`, `bp_t_noise`
    and `negotiation` under `fuzz/rust/` via `tools/fuzz_rust.sh`,
  - the coverage-guided Python and JavaScript fuzzers under
    `fuzz/python/` and `fuzz/node/`.
- Crash artifacts are uploaded when a run fails.
- The Go libp2p guard also runs under the race detector in `libp2p-go`,
  and [`impl/picr-core/tests/pin_fuzz.rs`](../impl/picr-core/tests/pin_fuzz.rs)
  drives randomized operation sequences as generated property tests.

## license_location

Status: **Met**. The license is Apache-2.0 at [LICENSE](../LICENSE), linked
from [README.md](../README.md) ("License" section). The
[CONTRIBUTING.md](../CONTRIBUTING.md) "Ground rules" section repeats that
contributions are Apache-2.0.

## release_notes

Status: **Met for the source-only alpha; no registry uploads**.

- [CHANGELOG.md](../CHANGELOG.md) has one curated `0.3.0-alpha` section
  after "Unreleased". It covers security fixes, breaking changes, new
  features, other fixes, and tests, tools and documentation.
- The [release checklist](release-checklist.md) says that this is a source
  release: no crates.io, PyPI or npm uploads. The
  [release workflow](../.github/workflows/release.yml) prepares a draft on a
  `v*` tag. The owner publishes it separately.

## version_unique

Status: **Met**. The [release checklist](release-checklist.md) lists
the source and Go module tags for the release commit, and
`tools/check_release_version.sh` (run by `release.yml` on the tag)
requires every manifest and the changelog to name the same version.
The checklist also gives the Python spelling `0.3.0a0`.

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
