# Guard hardening audit: unknown suites, unobservable evidence, and expiry edges

Date: 2026-12-12. Branch: `feat/guard-hardening`, based on
`night-2026-12-11` at `1a9d054`.

This note is the coverage audit for the Rust QUIC observation setting
and the shared `tests/vectors/guard_mapping.json` conformance oracle.
It records which behaviours were already proven, which were missing, and the
bite checks for the tests added on this branch.

> Merge-rehearsal update: this note is the pre-typed-evidence audit. Once the
> typed-evidence branch is rehearsed with it, Rust QUIC is
> `Session::unobservable`, not a measured unknown suite: global and static
> floors still refuse it, but the learned record is neither read nor written,
> so QUIC does not mint `SuiteWeakened`, post-expiry findings, refresh, or
> lazy expiry. The expiry-consumption rows below still pin real unknown-suite
> behavior in Rust because those tests drive an unknown security-protocol id
> through the normal guarded-transport path; they no longer use
> `observe_unknown_suite`. Treat the Rust QUIC paragraphs and historical bite
> table in that light. File line references in the applicability and coverage
> sections are to the current merge-rehearsal tree; the bite-check table is a
> historical record of the branch-time plants.

## Applicability

`with_observe_unguarded_transports` and `observe_unknown_suite` are Rust-only
APIs. Rust cannot read quinn's negotiated key-exchange group through
libp2p-quic, so the Rust QUIC hook can only choose between not observing and
observing an authenticated session as unobservable evidence with no suite.

The other ports do not have that policy switch:

- Go's QUIC hook is the explicitly installed `NewGater` composition and reads
  the negotiated group (`impl/picr-libp2p-go/gater.go:48`,
  `impl/picr-libp2p-go/gater.go:88`).
- Python's QUIC hook is the explicitly installed `install_add_conn_hook` and
  reads the negotiated group when the aioquic capture works
  (`impl/picr-libp2p-py/picr_libp2p/quic.py:297`).
- JavaScript browser QUIC-family transports remain unguarded; the shared
  vector says so and the conformance test enforces that honest support row
  (`impl/picr-libp2p-js/test/mapping-conformance.test.ts:132`).

Consequently "off by default" is a Rust row only. The remaining rows are
guard semantics that apply to all four ports whenever an authenticated
session has no known suite.

An unreportable TLS key-exchange group is a separate default-on route to
suite `None`: the session is on a guarded transport, but the negotiated-group
row still yields no suite. Go, JavaScript and Python already had
unreported-group mapping or guard coverage; this branch adds the Rust
handle-level regression `unreported_tls_group_is_unknown_below_global_floor`
(`impl/picr-libp2p-rs/src/handle.rs:702`).

## Coverage matrix

| Behaviour | Rust | Go | JavaScript | Python |
| --- | --- | --- | --- | --- |
| unobservable-only observation off by default | real QUIC test `setting_off_accepts_without_calling_the_pin_store`, `impl/picr-libp2p-rs/tests/quic.rs:244` | not applicable: no unobservable-only setting | not applicable: unguarded | not applicable: no unobservable-only setting |
| nonzero global floor refuses suite-less evidence | real QUIC test `setting_on_global_floor_refuses_quic_before_registration`, `impl/picr-libp2p-rs/tests/quic.rs:179` (added) | `TestGlobalFloorRefusesUnknownSuite`, `impl/picr-libp2p-go/guard_test.go:225` (added) | `global floor refuses an unknown suite`, `impl/picr-libp2p-js/test/unit.test.ts:109` (added) | `test_global_floor_refuses_unknown_suite`, `impl/picr-libp2p-py/tests/test_guard.py:160` (added) |
| static pin refuses suite-less evidence | real QUIC test `setting_on_static_pin_refuses_quic_before_registration`, `impl/picr-libp2p-rs/tests/quic.rs:140` | `TestStaticPinRefusesUnknownSuite`, `impl/picr-libp2p-go/guard_test.go:251` (added) | `static pin refuses an unknown suite`, `impl/picr-libp2p-js/test/unit.test.ts:132` (added) | `test_static_pin_refuses_unknown_suite`, `impl/picr-libp2p-py/tests/test_guard.py:178` (added) |
| unknown-suite action refuses an unknown suite | `unknown_suite_action_refuses_session`, `impl/picr-libp2p-rs/src/handle.rs:751` (added) | `TestUnknownSuiteActionRefusesSession`, `impl/picr-libp2p-go/guard_test.go:203` (added) | `unknown suite action refuses session`, `impl/picr-libp2p-js/test/unit.test.ts:171` (added) | `test_unknown_suite_action_refuses_session`, `impl/picr-libp2p-py/tests/test_guard.py:195` (added) |
| suite-less transport evidence is never recorded as hybrid evidence | by construction `observe_unknown_suite` uses `Session::unobservable`, whose suite is `None`; real QUIC accepts log unknown/unobserved and leaves no pin (`impl/picr-libp2p-rs/tests/quic.rs:219`) | `TestUnknownProtocolReportsUnknownSuite`, `impl/picr-libp2p-go/guard_test.go:186` | `unknown suite does not create or refresh a pin`, `impl/picr-libp2p-js/test/unit.test.ts:155` (added) | `test_unknown_protocol_not_evidence`, `impl/picr-libp2p-py/tests/test_guard.py:102` |
| Noise 0.2.0 and 0.3.0 map to unknown | direct mapping loop `impl/picr-libp2p-rs/src/handle.rs:322`, plus shared-vector two-way check `impl/picr-libp2p-rs/src/handle.rs:355` | `TestDefaultSuiteMapper`, `impl/picr-libp2p-go/mapping_test.go:58`, plus `TestSharedGuardMappingConformance`, `impl/picr-libp2p-go/mapping_conformance_test.go:64` | `default protocol mapping covers Noise, hybrid Noise ids, TLS and unknown protocols`, `impl/picr-libp2p-js/test/unit.test.ts:49`, plus `impl/picr-libp2p-js/test/mapping-conformance.test.ts:62` | behavioural test `test_unsettled_hybrid_noise_ids_are_unknown`, `impl/picr-libp2p-py/tests/test_guard.py:109`, plus `impl/picr-libp2p-py/tests/test_mapping_conformance.py:35` |
| accepted unknown session consumes an expired pin | `accepted_unknown_session_consumes_expired_pin`, `impl/picr-libp2p-rs/src/handle.rs:555` (added) | `TestAcceptedUnknownSessionConsumesExpiredPin`, `impl/picr-libp2p-go/guard_test.go:278` (added) | `accepted unknown session consumes an expired pin`, `impl/picr-libp2p-js/test/unit.test.ts:187` (added) | `test_accepted_unknown_session_consumes_expired_pin`, `impl/picr-libp2p-py/tests/test_guard.py:216` (added) |
| refused unknown session does not consume the expired record | `refused_unknown_session_preserves_expired_pin`, `impl/picr-libp2p-rs/src/handle.rs:596` (added) | `TestRefusedUnknownSessionPreservesExpiredPin`, `impl/picr-libp2p-go/guard_test.go:325` (added) | `refused unknown session preserves an expired pin`, `impl/picr-libp2p-js/test/unit.test.ts:216` (added) | `test_refused_unknown_session_preserves_expired_pin`, `impl/picr-libp2p-py/tests/test_guard.py:243` (added) |

## Gaps found and closed

The initial audit found these missing cells:

1. No guard-level test anywhere that a nonzero global floor refuses an
   unknown suite. Rust had only the static-pin QUIC case.
2. Go and Python had static-pin tests for classical Noise, and Rust had the
   real QUIC unknown case, but Go, JavaScript and Python had no direct
   static-pin/unknown-suite case. JavaScript had no static-pin guard test at
   all.
3. JavaScript had no test that an unknown suite is not evidence.
4. No guard-level expiry-consumption test existed in any port.
5. While writing the expiry tests, the companion edge was also missing in
   every port: a refused unknown session emits the expiry audit but must not
   consume the stale record. A live-pin query is not proof here because a
   stale record is already treated as absent; the tests therefore inspect the
   exported records for retention.
6. Reviewer residual: the guard tests exercised floor and static-pin
   refusal, but no test made `on_unknown_suite=Refuse` itself the refusal
   trigger. The new row above pins that action and its audit metadata in all
   four ports.

The Noise 0.2.0/0.3.0 row was already covered in all four ports. Rust, Go
and JavaScript prove it at the mapper and shared-conformance layer; Python
also proves the pin-store behaviour. No additional test was needed there.

## Bite checks

Every planted bug below was reverted immediately after the failing run. The
passing command was then rerun against the reverted source.

| Port | Planted bug | Failing proof | Reverted proof |
| --- | --- | --- | --- |
| Rust | `observe_unknown_suite` reported `Some(X25519MLKEM768)` instead of `None` | `cargo test accepted_unknown_session_consumes_expired_pin --lib`: exit 101, missing `SuiteUnknown`; `cargo test --test quic setting_on_global_floor_refuses_quic_before_registration`: exit 101, the refused connection was registered | both targeted tests pass |
| Rust | same plant | `cargo test refused_unknown_session_preserves_expired_pin --lib`: exit 101, verdict `Accept` instead of `Refuse` | targeted test passes |
| Rust | an unreported TLS group fell back to X25519MLKEM768 | `cargo test unreported_tls_group_is_unknown_below_global_floor --lib`: exit 101, verdict `Accept` instead of `Refuse` | targeted test passes |
| Go | unknown mapper output was rewritten to X25519MLKEM768 in `Guard.observe` | `go test -run 'Test(GlobalFloorRefusesUnknownSuite\|StaticPinRefusesUnknownSuite\|AcceptedUnknownSessionConsumesExpiredPin)$' -count=1`: exit 1, all three tests failed | same selection passes |
| Go | same plant | `go test -run 'TestRefusedUnknownSessionPreservesExpiredPin$' -count=1`: exit 1, verdict `Accept` instead of `Refuse` | same test passes |
| JavaScript | a null suite was rewritten to `0x11ec` in `Guard.observeSecuredConnection` | `node --test --test-name-pattern='global floor\|static pin\|unknown suite does not\|accepted unknown session'`: exit 1, all four new tests failed | same selection passes |
| JavaScript | same plant | `node --test --test-name-pattern='refused unknown session preserves an expired pin'`: exit 1, verdict `Accept` instead of `Refuse` | same test passes |
| Rust | the unknown-protocol fallback in `default_protocol_suite` mapped to X25519MLKEM768 | `cargo test unknown_suite_action_refuses_session --lib`: exit 101, verdict `Accept` instead of `Refuse` | targeted test passes |
| Go | the unknown-protocol fallback in `DefaultSuiteMapper` returned X25519MLKEM768 | `go test -run TestUnknownSuiteActionRefusesSession -count=1`: exit 1, verdict `Accept` instead of `Refuse` | targeted test passes |
| JavaScript | the unknown-protocol fallback in `defaultSuiteMapper` returned X25519MLKEM768 | `node --test --test-name-pattern "unknown suite action refuses session" test/unit.test.ts`: exit 1, verdict `Accept` instead of `Refuse` | targeted test passes |
| Python | an unknown protocol id was mapped to X25519MLKEM768 in `DowngradeGuard.suite_for` | `python3 -m unittest tests.test_guard.GuardTest.test_unknown_suite_action_refuses_session`: exit 1, verdict `Accept` instead of `Refuse` | targeted test passes |
| Python | an unknown protocol id was mapped to X25519MLKEM768 in `DowngradeGuard.suite_for` | `python3 -m unittest` on the three added floor/static/accepted-expiry tests: exit 1, all three failed | same three tests pass |
| Python | same plant | `python3 -m unittest tests.test_guard.GuardTest.test_refused_unknown_session_preserves_expired_pin`: exit 1, verdict `Accept` instead of `Refuse` | same test passes |

The plants intentionally overstate unknown evidence as hybrid evidence. That
is the highest-value guard failure mode: it both defeats floor/static-pin
refusal and poisons the learned-pin lifecycle.
