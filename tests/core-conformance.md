# PICR core conformance by rule

This is a test index for the [current draft](../spec/draft-v0.2.md).
The [spec index](../spec/README.md) marks v0 and v0.1 as historical.
The Noise carriage is experimental. The draft defines no snapshot byte
format, so the last section also records the shared file contract.

## Reading the tables

Look up a rule's operation in its implementation table, then its case
in the runner table. A case names the **same input and oracle in all
four runners**. For example, §7.2 rule 4 uses Observe and the
`refused_session_changes_nothing_including_stale_record` case in
[pin.json](vectors/pin.json). The Go combination is `PinStore.Observe`
in `pin.go` and `TestPinVectors` in `vectors_test.go`. A case number
such as D8 includes any descriptive suffix in the JSON name.

| Port | Modules | Native tests |
| --- | --- | --- |
| Rust | [src](../impl/picr-core/src) · `.rs` | [tests](../impl/picr-core/tests) · `.rs` and unit tests in `src` |
| Go | [picr-go](../impl/picr-go) · `.go` | Same directory · `_test.go` |
| TypeScript | [src](../impl/picr-js/src) · `.ts` | [test](../impl/picr-js/test) · `.test.ts` |
| Python | [picr](../impl/picr-py/picr) · `.py` | [tests](../impl/picr-py/tests) · `test_*.py` |

The first six rows run in Rust `json_vectors`, Go and TypeScript
`vectors`, and Python `test_nego_vectors`, `test_offer_vectors` or
`test_pin_vectors` as appropriate. The next row uses the
`pin_adversarial` tests. The last three use `persist_vectors`.

| Shared cases | Rust | Go | TypeScript | Python |
| --- | --- | --- | --- | --- |
| [Standard table](vectors/standard_registry.json) | `json_standard_registry_matches_code` | `TestStandardRegistryVector` | `standard registry vector` | `StandardRegistryVector.test_standard_registry_matches_vectors` |
| [Offer encoding](vectors/offer.json) E and enc | `json_offer_encode_cases` | `TestOfferEncodeVectors` | `offer encode vectors` | `OfferEncodeVectors.test_encode_cases` |
| Offer rejection D | `json_offer_decode_reject_cases` | `TestOfferDecodeRejectVectors` | `offer decode reject vectors` | `OfferDecodeVectors.test_decode_reject_cases` |
| [Selection](vectors/nego.json) N | `json_nego_expected_cases` | `TestNegoExpectedVectors` | `nego expected vectors` | `NegoExpectedVectors.test_expected_cases` |
| Verification V | `json_nego_verify_cases` | `TestNegoVerifyVectors` | `nego verify vectors` | `NegoVerifyVectors.test_verify_cases` |
| [Pin store](vectors/pin.json) | `json_pin_store_cases` | `TestPinVectors` | `pin store vectors` | `PinVectors.test_cases` |
| [Adversarial pins](vectors/pin_adversarial.json) · `adv_` | `json_pin_adversarial_cases` | `TestPinAdversarialVectors` | `pin adversarial vectors` | `PinAdversarialVectors.test_cases` |
| [Snapshots](vectors/pin_snapshot.json) · positive | `pin_snapshot_positive_vectors_round_trip_exactly` | `TestPinSnapshotPositiveVectorsRoundTripExactly` | `positive pin snapshot vectors load and re-encode exactly` | `PinSnapshotVectorTests.test_positive_vectors` |
| Snapshots · negative | `pin_snapshot_negative_vectors_have_canonical_error_kinds` | `TestPinSnapshotNegativeVectorsHaveCanonicalErrorKinds` | `negative pin snapshot vectors produce canonical error kinds` | `PinSnapshotVectorTests.test_negative_vectors` |
| Snapshots · future | `pin_snapshot_future_vector_keeps_and_counts_future_timestamps` | `TestPinSnapshotFutureVectorKeepsAndCountsFutureTimestamps` | `future timestamp vector keeps records and reports the count` | `PinSnapshotVectorTests.test_future_vector` |

## §§1–6 and §10 · negotiation

| Operation and module | Rust | Go | TypeScript | Python |
| --- | --- | --- | --- | --- |
| Registry · `suite` | `SuiteRegistry` · `standard`, `standard_with`, `without`, `try_new` | `StandardRegistry`, `StandardRegistryWith`, `Without`, `NewSuiteRegistry` | `standardRegistry`, `standardRegistryWith`, `without`, `SuiteRegistry` | `SuiteRegistry` · `standard`, `standard_with`, `without`, `__init__` |
| Lookup · `suite` | `pq_level`, `check_own_offer` | `PQLevel`, `CheckOwnOffer` | `pqLevel`, `checkOwnOffer` | `pq_level`, `check_own_offer` |
| Codec · `offer` | `Offer` · `validate`, `encode`, `decode` | `Offer.Validate`, `Offer.Encode`, `DecodeOffer` | `validateOffer`, `checkedOffer`, `encodeOffer`, `decodeOffer` | `Offer` · `validate`, `_validated_copy`, `encode`, `decode` |
| Select · `nego` | `expected` | `Expected` | `expected` | `expected` |
| Verify · `nego` | `verify`, `verify_as`, `verify_binding`, `verify_binding_as` | `Verify`, `VerifyAs`, `VerifyBinding`, `VerifyBindingAs` | `verify`, `verifyAs`, `verifyBinding`, `verifyBindingAs` | `verify`, `verify_as`, `verify_binding`, `verify_binding_as` |

| Draft rule | Operation | Shared cases or native row below |
| --- | --- | --- |
| §§1–2 B, D3 · ordered mutual choice with a directional floor | Codec, Select | E1–E5, N1–N3, N12–N13 |
| §2 C, D5 · each side stores its own history by authenticated identity | Observe, Learn in §7 | `unauthenticated_session_ignores_existing_pin`, `pin_level_is_max_not_min`, `capacity_purge_one_stale_record_then_insert` |
| §3 · standard version, group IDs, PQ levels and hybrid attributes | Registry, Lookup | Standard table, including absence of extra IDs |
| §3 · levels 0–5, no duplicate entries, extend without repeating or redefining standard IDs | Registry | Registry validation and Extensions below |
| §§3, 5 · local suites known, unknown peer IDs skipped, zero strength for unknown observations | Lookup, Select, Observe | Local offer below, E3, N4, N14, N20–N21, `unknown_suite_is_level_zero_below_live_pin` |
| §§3, 5 · hybrid bit confers no preference or higher floor | Select, Lookup | Extensions below, `equal_level_pinned_suite_change_is_audit_only` |
| §§4, 10.1 · injective big-endian u16 version, u8 floor, u8 count, ordered u16 IDs, maximum 132 bytes | Codec | E1–E5 round trips, including E3 with unknown IDs and E5 at 64 suites. Rust also checks `offer_encoding_is_injective` |
| §§4, 10.2 · require version 2 without clamping | Codec | `enc_unsupported_version`, `enc_unsupported_version_zero`, D2, D11, D13 |
| §4 · floor 0–5 | Codec | `enc_min_pq_level_out_of_range`, `enc_min_pq_level_out_of_range_max`, D3, D12 |
| §4 · require 1–64 entries and check count before list allocation | Codec | `enc_no_suites`, `enc_too_many_suites`, D1, D4, D10, D17, E5. Allocation order is checked by code review |
| §4 · reject repeated IDs including nonadjacent ones | Codec | `enc_duplicate_suite`, D5, D16, D21 |
| §4 · exact length, no truncation or extra bytes | Codec | D6–D9, D14–D15, D18–D20 |
| §§5, 10.3 · validate both sides before choice, initiator error first | Select, Verify | N9, N16–N17, N22, V6, V10–V11 |
| §5 · initiator's first known mutual suite at or above both floors, independent of stored pins | Select | N1–N5, N7–N8, N10–N13, N15, N18, N20 |
| §5 · no acceptable suite is an error | Select, Verify | N6, N19, N21, V3 |
| §5 · compare actual suite exactly, including unknown or lower actual values | Verify | V1, V8 succeed, V2, V4–V5, V7, V9 fail |
| §5 · order local and remote views by role | Verify | Roles below |
| §5 R4 · a present malformed binding fails independently of pin policy | Codec, Verify | D1–D21, V6, V10–V11. The host must abort and handle absent bindings separately |

Native test names here and below can be found under the test roots above.
A trailing `*` denotes a family of tests.

| Native coverage | Rust | Go | TypeScript | Python |
| --- | --- | --- | --- | --- |
| Registry validation | `suite_registry_rejects_*` | `TestRegistryErrorsCarryPayloads` | `suite registry validates ids, levels, and hybrid flags` | `test_suite_registry_rejects_*` |
| Extensions | `standard_with_accepts_*`, `standard_registry_forbids_repeats_and_hybrid_does_not_break_ties` | `TestStandardRegistryExtensionRules` | `standard registry extension rules and equal-level preference` | `test_standard_with_accepts_private_use_and_not_redefinition`, `test_repeated_standard_id_and_equal_level_preference` |
| Withdrawn suites | `without_takes_out_the_given_suites_and_nothing_else` | `TestWithoutTakesOutTheGivenSuitesAndNothingElse` | `without takes out the given suites and nothing else` | `test_without_takes_out_the_given_suites_and_nothing_else` |
| Local offer | `registry_check_own_offer_names_first_unknown_suite` | `TestRegistryErrorsCarryPayloads` | `standard registry extension rules and equal-level preference` | `test_registry_check_own_offer_names_first_unknown_suite` |
| Roles | `verify_as_keeps_both_sides_on_same_expected_suite` | `TestVerifyAsKeepsBothSidesOnSameExpectedSuite` | `verifyAs keeps both sides on the same expected suite` | `test_verify_as_keeps_both_sides_on_same_expected_suite` |

## §7 · pin store

These operations are in `pin`. Types in this table are scoped to the
port's own module. Rust uses `AuthenticatedPeer` and `VerifiedBinding`
to separate identity and offer evidence. The other three use
`VerifiedBinding` and one observe method for each case of identity.

| Operation | Rust | Go | TypeScript | Python |
| --- | --- | --- | --- | --- |
| Policy | `PinPolicy::default`, `PinPolicy::validate`, `PinStore::new` | `DefaultPinPolicy`, `PinPolicy.Validate`, `NewPinStore` | `defaultPinPolicy`, `checkedPolicy`, `PinStore` | `PinPolicy.validate`, `PinStore` |
| Static | `set_static_pin`, `clear_static_pin` | `SetStaticPin`, `ClearStaticPin` | `setStaticPin`, `clearStaticPin` | `set_static_pin`, `clear_static_pin` |
| Observe | `observe`, `observe_unauthenticated`, `observe_inner` | `Observe`, `ObserveUnauthenticated`, `observe` | `observe`, `observeUnauthenticated`, `#observe` | `observe`, `observe_unauthenticated`, `_observe` |
| Learn | `learn` | `learn` | `#learn` | `_learn` |
| Expiry | `is_stale`, `stale_at` | `isStale`, `staleAt` | `isStale`, `staleAt` | `_is_stale`, `_stale_at` |
| Purge | `purge` | `purge` | `#purge` | `_purge` |
| Reset | `reset` | `Reset` | `reset` | `reset` |
| Audit | `flag`, `event`, `maintenance` | `flag`, `sessionEvent`, `maintenanceEvent` | `flag`, `sessionEvent`, `maintenanceEvent` | `_flag`, `_event`, `_maintenance` |
| Query | `pin`, `required_pq_level`, `binding_expected` | `Pin`, `RequiredPQLevel`, `BindingExpected` | `pin`, `requiredPqLevel`, `bindingExpected` | `pin`, `required_pq_level`, `binding_expected` |
| Storage | `iter`, `restore` | `Pins`, `Restore` | `export`, `pins`, `restore` | `iter`, `restore` |

### §7.1, session validation and expiry bounds

The default policy has global floor 0, Refuse on weakening, Log on
binding loss and unknown suites, 180 days of lifetime and 100,000
records. Policy and Static reject levels above 5. Lifetime and capacity
must be positive. For §7.2 rule 8, the draft permits either rejecting
an inconsistent unobservable session or discarding its claims.

| Native coverage | Rust | Go | TypeScript | Python |
| --- | --- | --- | --- | --- |
| Policy defaults | `pin_policy_defaults_match_spec_reference_table` | `TestPinPolicyReferenceDefaults` | `policy defaults match the entire reference table` | `test_pin_policy_reference_defaults` |
| Policy and Static errors | `pin_policy_validation_reports_each_config_error`, `set_static_pin_rejects_level_above_max` | `TestPinPolicyConfigErrorsCarryPayloads`, `TestTypedErrorsWorkWithErrorsIsAndAs` | `pin policy validates actions, integer domains, and semantic bounds`, `pin store copies policy and validates static pins` | `test_pin_policy_validation_reports_each_config_error`, `test_set_static_pin_rejects_level_above_max` |
| Unobservable with claims | `Session::unobservable` excludes those arguments. `json_pin_unobservable_marker_rejects_suite` and `json_pin_unobservable_marker_rejects_binding` test the input adapter | `SessionUnobservable` excludes those arguments. `TestMakeSessionRejectsClaimsThatNoSessionCanMake` in `cmd/picr-difftest` tests the input adapter | `Session.unobservable` excludes those arguments. `the store refuses everything that is not a session` tests the old plain objects | `test_unobservable_session_rejects_suite_or_binding_claim`, `test_observe_does_not_use_a_mutated_unobservable_claim` |
| Expiry bound after restore and purge | `purge_bound_covers_restored_stale_record`, `purge_bound_is_recomputed_after_a_purge` | `TestPurgeBoundCoversRestoredStaleRecord`, `TestPurgeBoundIsRecomputedAfterPurge` | `purge bound covers restored stale record`, `purge bound is recomputed after purge` | `test_purge_bound_covers_restored_stale_record`, `test_purge_bound_is_recomputed_after_a_purge` |
| §7.5 · pin values exchanged with callers do not alias the learned record | `pin_restore_getter_and_iter_do_not_alias_store_state` | `TestPinLastSuiteAlias` | `pin restore getter and exports copy state` | `test_frozen_pin_dicts_do_not_alias_store_state` |

### §7.2 · observations

All cases here and in the next table are in the pin runners above.
Names starting with `adv_` select the adversarial runner.

| Rule and effect | Operations | Shared cases |
| --- | --- | --- |
| 1 · unauthenticated stops after global checks and Unauthenticated, skipping static pins, expiry and learning | Observe, Audit | `unauthenticated_sessions_apply_only_global_findings`, `unauthenticated_sessions_skip_static_pin`, `unauthenticated_session_ignores_existing_pin` |
| 2 · unknown or absent suite gives level 0 and cannot prove binding | Lookup, Observe | `unknown_suite_and_null_binding_claim_are_not_evidence`, `unknown_suite_is_level_zero_below_live_pin` |
| 2 · immediate evidence for positive PQ or known bound suite, including bound classical | Observe, Learn | `level_zero_unbound_is_not_evidence`, `bound_classical_creates_binding_only_pin`, `raise_updates_watermark`, `pin_level_is_max_not_min` |
| 3 · refresh needs evidence at least at the pin, and a bound session below it is weakening too | Observe, Learn | `refresh_requires_evidence_at_or_above_pin`, `bound_classical_below_pin_is_weakened`, `bound_classical_below_pin_leaves_last_suite` |
| 3 · binding latches, unbound at-level evidence can refresh while reporting loss | Learn, Audit | `binding_latch_survives_unbound_sessions`, `adv_unbound_at_level_rewrites_last_suite`, `adv_unbound_accepted_below_pin_keeps_last_suite`, `adv_truncated_evidence_cannot_satisfy_binding_or_refresh` |
| 3 · time never decreases, last suite follows refreshing session arrival order | Learn | `adv_backwards_time_rewinds_last_suite`, `adv_equal_timestamp_suite_arrival_order_owns_last_suite`, `adv_same_timestamp_reordered_evidence_uses_arrival_order`, `adv_same_timestamp_binding_order_changes_refusal_outcome` |
| 4 · refusal takes precedence over deletion, learning and purge | Observe | `refused_session_changes_nothing_including_stale_record`, `binding_lost_refuse_blocks_refresh`, `refused_session_does_not_trigger_store_full`, `adv_refused_session_never_touches_suite_trail`, `adv_replayed_refused_evidence_repeats_audit_without_mutation` |
| 5 · lazy expiry starts at age ≥ max_age, repeat reports through refusal, delete on acceptance | Observe, Expiry | `adv_expiry_boundary_is_inclusive`, `strict_expiry_repeats_until_accepted`, `adv_expiry_erases_suite_trail` |
| 5 · expired binding and lower level logged independently, a bound lower session reports only the lower level | Observe, Audit | `lazy_expiry_reports_both_post_expiry_findings`, `expired_binding_only_pin`, `lazy_expiry_post_expiry_below_prior`, `post_expiry_bound_below_prior_is_logged` |
| 6 · only a new insertion at capacity purges stale entries, live peers survive, StoreFull leaves new peer unpinned | Learn, Purge | `capacity_purge_one_stale_record_then_insert`, `capacity_purge_expires_three_records_at_once`, `store_full_when_nothing_is_stale`, `capacity_purge_makes_post_expiry_best_effort` |
| 6 and §9 · earliest possible expiry skips premature scans, saturated deadline still requires the actual age check | Expiry, Purge | `capacity_at_max_time_keeps_unreachable_expiry`, `events_carry_time_near_u64_max`. The fast path is a code review check |
| 7 · audited per-peer forget, independent permanent static minimum | Reset, Static, Audit | `reset_events`, `adv_reset_erases_suite_trail`, `static_pins_refuse_and_survive_reset`, `static_pin_keeps_required_level_after_learned_expiry`, `same_suite_latch_read_only_expiry_then_stale_reset` |
| 8 · unobservable still checks Unknown and global floor, unauthenticated stops before static | Observe, Audit | `unobservable_unknown_suite_refuse_policy`, `unobservable_refused_by_global_floor`, `unobservable_unauthenticated_stops_early`, `unobservable_unauthenticated_refused_by_global_floor` |
| 8 · authenticated checks static and finishes with TransportUnobserved, bypassing learned state | Observe, Audit, Query | `unobservable_still_fails_static_pin`, `unobservable_after_pin_is_not_weakened`, `unobservable_preserves_binding_pin_and_query`, `unobservable_does_not_create_pin`, `unobservable_does_not_expire_stale_pin` |

### §§7.3–7.5 · findings, queries and storage

| Rule and effect | Operations | Shared cases |
| --- | --- | --- |
| Global and authenticated static floors always refuse | Observe, Audit | `global_floor_refuse`, `static_pins_refuse_and_survive_reset`, `unauthenticated_sessions_skip_static_pin` |
| SuiteWeakened, BindingLost and SuiteUnknown use the configured actions. Report every finding even if one refuses | Observe, Audit | `lower_pq_weakening_refusal_preserves_pin`, `mitm_strict_refusal_preserves_pin_fields`, `binding_latch_survives_unbound_sessions`, `unknown_suite_refuse_still_reports_pin_findings`, `multiple_strict_refusal_findings_emit_complete_ordered_audit` |
| PostExpiryBelowPrior and PostExpiryBindingLost always log | Observe, Audit | `strict_expiry_repeats_until_accepted`, `expiry_at_equal_level_reports_only_binding_lost`, `expired_level_only_pin_at_equal_level` |
| Session metadata and actions, maintenance events omit suite, Expired and Reset retain old level and binding | Audit, Reset, Purge | `events_carry_time_near_u64_max`, `expired_metadata_differs_on_contact_and_purge`, `reset_events`, `capacity_purge_expires_two_records_at_once` |
| Raised and BindingPinned precede SuiteChanged, which names the old suite. No change event for an identical refresh | Learn, Audit | `adv_suite_changed_orders_after_raise_and_binding`, `suite_changed_audits_cross_suite_refresh`, `adv_replayed_identical_evidence_is_idempotent`, `adv_binding_only_pin_level0_suite_change` |
| §7.4 · live-only pin and binding, required level is maximum of global, static and live | Query, Expiry | `query_required_level_and_binding_before_and_after_expiry`, `static_pin_keeps_required_level_after_learned_expiry`, `unobservable_preserves_binding_pin_and_query`, `same_suite_latch_read_only_expiry_then_stale_reset` |
| §7.5 · export includes stale entries, restore rejects level >5 or empty evidence | Storage | `check_pins_lists_live_and_stale_records_exactly`, `restore_accepts_valid_records`, `restore_rejects_invalid_records`, `adv_export_import_roundtrip_preserves_suite_trail` |
| §7.5 · restore keeps a refresh time ahead of the clock | Storage | `restore_keeps_future_refresh`, `adv_restore_boundaries_and_duplicate_last_wins` |
| §7.5 · no purge on restore, count stale occupants, allow replacement at capacity | Storage | `adv_restore_at_capacity_with_stale_occupant`, `adv_restore_capacity_only_blocks_new_peers`, `adv_restore_boundaries_and_duplicate_last_wins`, `adv_restore_overwrites_live_pin_without_events` |
| §7.5 · missing last suite adopts silently, unknown values retained, forged values affect audit only | Storage, Learn | `restored_pin_without_last_suite_adopts_silently`, `restored_unknown_last_suite_kept_until_refresh`, `adv_restore_level_inconsistent_last_suite`, `adv_binding_only_pin_foreign_last_suite`, `adv_forged_last_suite_suppresses_suite_changed` |

[Vector conventions](vectors/README.md) allow different orders among
victims of a single purge. The other events have sequence assertions.
For a host claiming verified binding with an absent or unknown suite,
Rust cannot construct the claimed verification token through its
normal API. The raw audit flag can differ on this malformed host input.
All four treat it as unbound for decisions and learning.

Rust also checks the operation tree against an independent state model
in [model_check.rs](../impl/picr-core/tests/model_check.rs).
`exhaustive_pin_store_default_depths` covers seven scenarios including
Log and Refuse on weakening, a static pin, and stores of capacity one
and two. `exhaustive_pin_store_one_level_deeper` is an optional longer
run. The finite tree checks the modeled inputs and depths only.

One lock must cover all aliases. `TestStoreValueCopySharesPurgeBound`
in Go and `test_shallow_copy_shares_purge_bound` in Python restore
through one alias and purge through the other. In TypeScript assignment
shares the object. Rust uses a mutable borrow for writes.

## §§1–2, 5–6, 7.6 and 8–11 · integration boundary

These rules apply to hosts, profiles or releases. No core runner can
establish transport behavior. The last column identifies the part
that can be exercised independently in all four ports.

| Rule | Obligation outside the cores | Core coverage |
| --- | --- | --- |
| A, D1–D2, R1–R2, R5, T1–T2, T5 | Authenticate each full directional offer including its floor. Advertise the actual proposal. Bind the selected parameters to key derivation and commit to their sizes in the group ID | Codec and Verify, E1–E5 and V1–V11. Host supplies authenticated inputs and actual suite |
| D4, D6, §9 | Version rollback, identity strength and hybrid combiner security are separate from group choice | Codec checks the version field. Sessions carry no version history |
| §3, §5, T5 | Extend the versioned table append-only, ship it before or with transport support, coordinate assignments, keep 0xfe00–0xfeff inside one organization. Hosts should offer strongest first where possible | Registry and Local offer tests check the current table and membership. Release timing and deployment policy have no core tests |
| §3 libp2p | Map Noise to 0x001d, PQ Noise to 0x11ec and TLS to its reported group. Handle stacks without a group reporting facility under rule 8 | [Guard mapping](vectors/guard_mapping.json) belongs to the guards. Core receives the resolved ID or observation state |
| R3–R4, §§5, 7, T3–T4, T8 | Check initiator and responder at their required points before data in either direction. Abort on verification errors. Make missing binding an explicit policy state. Separate failed handshakes from completed weaker sessions | Verify errors V2–V7, V9–V11. Observe completed sessions. Rust also tests `verified_binding_carries_verified_suite_and_picr_version` |
| §6 BP-T, T9 | Cover both offers with a fresh transcript. TLS profiles must reconcile server selection with initiator order | [Experimental Noise](../spec/bp-t-noise.md) §5 uses Codec. Its §5.1 requires actual X25519, compatible floors and first mutual choice via Select and Verify. Field placement, signed bytes, absence and transcripts in §§2–4 and 6–9 are outside all core suites |
| §6 BP-C, T3–T4 | Authenticate both role-labeled views and compare both bitwise before recomputation and application data. Document leakage and abort loops | Roles tests only order offers. No core implements channel confirmation. The four libp2p guards have an [experimental check](../spec/bp-c-libp2p.md) of protocol ids with [its own vectors](vectors/bp_c_libp2p.json) |
| §6 BP-P, T6–T7, T9 | Authenticate bulletins with increasing serials, validity windows and overlap during migration. Document group membership and withholding risks | No bulletin or group protocol in the cores |
| §§7, 7.6, T1, T10 | Choose identity scope across transports. Observe every authenticated session on enabled transports, disable or identify uncovered paths. Distinguish unknown and unobservable. Derive assertions from transport and verification | Observe rules 1, 2 and 8. No test for host coverage or authenticity of input |
| §7.6 | Serialize **all calls** on each store, including queries and saves, because purge spans peers | Shared store tests below use a host lock or one synchronous turn |
| §§7.6, 9 | Supply monotone time across restarts, persist when required, secure the storage against modifications and rollback | `adv_backwards_time_rewinds_last_suite`, `adv_restore_stale_record_expires_on_next_observe`, restart tests below. A checksum detects damage but cannot authenticate a snapshot |
| §§7.3, 7.6 | Process audit events before acting on verdict, close on refusal, count sessions separately. An acceptance consumes expired history | `strict_expiry_repeats_until_accepted`, `adv_replayed_identical_evidence_is_idempotent` |
| §§8–9 T8, T10–T11 | Account for first contact, expiry, clock jumps, full stores, same-level changes and possible cross-transport lockout under strict policy | Observe rules 1–6, `mitm_same_level_suite_changed_audit_only`, `binding_lost_refuse_blocks_refresh` |
| §§10–11 | Draft text takes priority over JSON. §10.4 cases are retired. Q1–Q5 are open choices about hybrid preference, binding-only records, expiry, deprecation and version pinning | §§10.1–10.3 runners above test current behavior. [Differential replay](../tools/difftest.sh) checks agreement against Rust, independently of the written oracles |

## Snapshot and file tests

The portable snapshot contains learned pins only. File loading keeps a
timestamp ahead of the clock as stored and restores with the caller's
policy. The report form takes the time and counts such records.

| Operation in `persist` | Rust | Go | TypeScript | Python |
| --- | --- | --- | --- | --- |
| Save | `save_to_file`, `encode_snapshot`, `write_atomic` | `SavePinStore`, `marshalPinSnapshot`, `writePinSnapshotAtomic` | `savePinStore`, `encodeSnapshot`, `writeAtomic` | `save_pin_store`, `_encode_snapshot`, `_write_atomic` |
| Read | `load_from_file_with_report`, `read_regular_file` | `LoadPinStoreWithReport`, `readPinSnapshotFile` | `loadPinStoreWithReport`, `readCappedRegularFile` | `load_pin_store_with_report`, `_read_capped_regular_file` |
| Decode | `decode_snapshot`, `decode_snapshot_body` | `decodePinSnapshot`, `decodePinSnapshotBody` | `decodeSnapshot` | `_decode_snapshot` |

| Rule | Operations | Shared snapshot cases |
| --- | --- | --- |
| Byte-exact round trip, sorted UTF-8 keys, optional suites, empty and boundary keys | Save, Read, Decode | `seven-record-mixed`, `old-72-byte-reference`, `empty-store`, `maximum-length-key`, `byte-order-mark-key` |
| Integrity and framing | Decode | `bad-magic`, `unknown-version`, `crc-flip-in-level-byte`, `crc-flip-in-timestamp`, `truncated-trailer`, `trailing-byte` |
| Strict key ordering and UTF-8 | Decode | `unsorted`, `duplicate`, `duplicate-empty-key`, `reversed-unicode-keys`, `invalid-utf8`, `overlong-utf8`, `surrogate-utf8` |
| Check key and record sizes, compare minimum record count against remaining bytes before capacity | Decode | `oversize-key`, `wide-key-length`, `count-over-remaining-bytes`, `count-includes-header`, `valid-over-capacity` |
| Reject invalid tags, flags and impossible records throughout the file | Decode | `invalid-binding`, `unknown-tag`, `incomplete-suite`, `invalid-level`, `empty-evidence`, `bad-final-record` |
| Keep and count future timestamps | Read | Future runner and restart tests |

The [parity command](../tools/check_pin_snapshot_parity.sh) runs all
writer and reader combinations and the [file checks](../tools/check_pin_snapshot_files.py).
`FileTests` exercises each port through its public APIs.

| File contract | Shared tests |
| --- | --- |
| Accept exactly 64 MiB, reject larger reads and saves without replacing old data | `test_size_limit` |
| Resolve the parent through symlinks, read through a final symlink and replace that directory entry on save, ignore abandoned siblings | `test_parent_after_symlink`, `test_interrupted_save_and_symlinks` |
| Owner-only access under restrictive umask, distinguish denied access from absent or damaged input | `test_owner_access_despite_umask`, `test_permission_errors_are_distinct_from_absence_and_corruption` |
| A failed partial write preserves the prior snapshot and cleans the temporary file | `test_partial_write_leaves_previous_snapshot` |

These native tests are in `persist` tests, with the Go FIFO and
disk-full cases in `persist_unix` and the Rust disk-full case in
`src/persist.rs`.

| File contract | Rust | Go | TypeScript | Python |
| --- | --- | --- | --- | --- |
| Restart with a new policy, omit static configuration, refuse until exact expiry | `reload_enforces_future_pin_under_current_policy` | `TestReloadEnforcesFuturePinUnderCurrentPolicy` | `reload enforces future pin under current policy` | `test_reload_enforces_future_pin_under_current_policy` |
| Start in 1970, save, get the right time and still refuse | `pins_survive_a_start_in_1970` | `TestPinsSurviveAStartIn1970` | `pins survive a start in 1970` | `test_pins_survive_a_start_in_1970` |
| Serialized callers share one remaining capacity slot across observation and save | `serialized_observe_and_save_share_one_capacity_slot` | `TestSerializedObserveAndSaveShareOneCapacitySlot` | `event loop callers share one capacity slot across observe and save` | `test_serialized_observe_and_save_share_one_capacity_slot` |
| Readers see complete versions during concurrent saves | `concurrent_save_and_load_reads_complete_snapshots` | `TestPinSnapshotConcurrentSaveAndLoad` | `concurrent save and load never observes a torn snapshot` | `test_concurrent_save_and_load_never_observes_torn_snapshot` |
| Missing file | `missing_file_is_distinct` | `TestPinSnapshotMissingFileIsNotFound` | `missing pin snapshot is a distinct not-found error` | `test_missing_snapshot_is_file_not_found` |
| Reject pipes before a blocking open | `fifo_snapshot_path_is_rejected_without_blocking` | `TestPinSnapshotFIFORejectedWithoutBlocking` | `FIFO pin snapshot path is rejected without blocking` | `test_fifo_snapshot_path_is_rejected_without_blocking` |
| Out of space before replacement | `snapshot_write_propagates_disk_full` | `TestSnapshotWritePropagatesDiskFull` | `ENOSPC from writeFileSync aborts before replacement and cleans the temporary file` | `test_file_sync_errors_preserve_old_snapshot_and_errno` |
| Failed rename cleans up | `failed_rename_cleans_temp_file` | `TestPinSnapshotFailedRenameCleansTempFile` | `failed rename cleans temporary file and leaves target intact` | `test_failed_rename_cleans_temp_file_and_leaves_target` |

Rust and Go also inject failed preliminary metadata checks in
`failed_stat_stops_before_open` and `TestFailedStatStopsBeforeOpen`.
Rust's `late_close_failure_preserves_prior_file_and_removes_temporary`
checks the final step before rename. The fallible close implementation
is Unix-specific. TypeScript covers short reads in
`short reads share bounded storage even when only a few bytes arrive`.
Python tests key collisions in
`test_duplicate_wire_keys_do_not_replace_prior_file`.

A trusted, stable parent directory is required. A path check and a
descriptor check cannot prevent a hostile directory entry swap between
them. Temporary file data is synced before rename. Parent directory
sync after rename is best effort. Python's
`test_process_exit_on_either_side_of_replace` exercises child exit at
the publication boundary. These tests do not simulate power loss,
guarantee directory durability or merge competing writers' histories.
