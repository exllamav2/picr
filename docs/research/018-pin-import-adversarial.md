# Adversarial review: pin-store `last_suite` / `SuiteChanged` import surface

Scope: Track B's merged pin-store changes in `impl/picr-core/src/pin.rs`
(`last_suite` field, `SuiteChanged { from }` event, old-export-shape
acceptance) and spec sections 7.3, 7.5, 7.6, 9. Review only; no `src`
changes. New coverage lives in `tests/vectors/pin_adversarial.json`
(18 cases, same step format as `tests/vectors/pin.json`, loaded by a thin per-port
runner: `impl/picr-core/tests/pin_adversarial.rs`,
`impl/picr-go/pin_adversarial_test.go`,
`impl/picr-js/test/pin_adversarial.test.ts`,
`impl/picr-py/tests/test_pin_adversarial.py`).

## Threat model reminder (spec 7.5, 9)

`restore` is registry-free by design: it cannot know whether a
`last_suite` value is a real suite, whether its `pq_level` matches the
record's `level`, or whether the record is self-consistent. It validates
only what it can check without a registry (level <= `MAX_PQ_LEVEL`,
`level == 0` requires `binding`, `last_refreshed <= now`, capacity) and
otherwise trusts the storage it reads. Spec 7.5 already accepts that a
forged `last_suite` can mint a `SuiteChanged` Log event and, as F2b
below shows, can also suppress one; it can never mint a verdict.
Spec draft-v0.2 §7.5/§9 now says exactly that ("mint or suppress audit,
never a verdict"; feat/spec-pin-wording). Spec 9 accepts that any accepted session
at the pin's level can
rewrite `last_suite` (bound or not). Spec 7.6 makes a non-decreasing
clock a host obligation; the store does not defend it.

Everything below is consistent with that model. The cases document the
edges; one real port divergence was found (Go aliasing, below).

> Merge-rehearsal update: F1 was fixed after this audit. Current Go
> clones restore input at `impl/picr-go/pin.go:587`, clones the `Pin`
> getter result at `impl/picr-go/pin.go:531`, deep-copies `Pins` exports
> at `impl/picr-go/pin.go:573-578`, and implements the clone helpers at
> `impl/picr-go/pin.go:639-649`. `TestPinLastSuiteAlias` is active, not
> skipped. The F1 narrative and its `pin.go` line numbers below are the
> pre-fix evidence that motivated that fix. The Rust line references in
> the rest of the note have been updated to the current integration tree.

## Findings

### F1 (real, low): Go `Restore`/`Pin`/`Pins` alias the caller's `*SuiteID`

`impl/picr-go/pin.go` stores `LastSuite *SuiteID` behind a pointer.
`learn()` clones on write (`cloneSuiteID`, `impl/picr-go/pin.go:629`), but:

- `Restore` stores the caller's `Pin` verbatim
  (`impl/picr-go/pin.go:577-592`, `s.pins[peer] = pin`), so the stored
  `LastSuite` aliases the
  `*SuiteID` the caller passed in.
- `Pin()` returns the internal record with the same pointer
  (`impl/picr-go/pin.go:518-524`).
- `Pins()` shallow-copies the map; each returned `Pin.LastSuite` still
  points into live store state (`impl/picr-go/pin.go:564-571`),
  despite the doc comment "returns a copy of all records for persistence".

A host that reuses or mutates its `SuiteID` after `Restore`, or mutates
a `SuiteID` obtained via `Pin`/`Pins`, silently rewrites `last_suite`
with no audit event; the next `observe` then emits `SuiteChanged` with
a `from` the store never recorded, or adopts silently. Rust stores
`Option<SuiteId>` by value (`impl/picr-core/src/pin.rs`), JS `restore`
calls `copyPin` (`impl/picr-js/src/pin.ts:507`), Python `Pin` is a
frozen dataclass holding an int (`impl/picr-py/picr/pin.py:356-357`).
Go was the only port with the aliasing surface.

Exploitability requires the embedding host to mutate the `SuiteID`,
i.e. a host bug rather than a remote attack; severity low. Bite check:
`TestPinLastSuiteAlias` in `impl/picr-go/pin_adversarial_test.go` has
three arms (Restore input aliasing, `Pin()` getter aliasing, `Pins()`
export aliasing); all three were verified failing before the test was
temporarily `t.Skip`-marked pending a port fix (clone `LastSuite` in
`Restore`, `Pin`, `Pins`). The merge-rehearsal update above records the
fixed lines.

### F2 (documented, accepted): `restore` silently overwrites a live pin

`adv_restore_overwrites_live_pin_without_events`: restoring a record
for a peer that already has a live pin replaces level, binding,
`last_refreshed` and `last_suite` with no audit event
(`impl/picr-core/src/pin.rs:738-750`).
An attacker who can write the export store can downgrade a peer's
protection this way; the only mitigation is the storage trust boundary,
which spec 7.5 states explicitly. No port diverges.

### F3 (documented, accepted): `last_suite` is not validated on restore

`restore` has no registry, so it accepts:

- a `last_suite` beyond the known suite range
  (`adv_restore_boundaries_and_duplicate_last_wins`, `0xffff`),
- a level-0 suite on a level-3 record
  (`adv_restore_level_inconsistent_last_suite`), which then becomes the
  `from` side of the next `SuiteChanged`,
- any `last_suite` on a level-0 binding-only record
  (`adv_binding_only_pin_foreign_last_suite`),
- missing `last_suite` entirely (old export shape): the next qualifying
  session adopts one silently with no `SuiteChanged`
  (`impl/picr-core/src/pin.rs:644-653`; already covered
  by `restored_unknown_last_suite_kept_until_refresh`-style cases in
  `tests/vectors/pin.json`).

All are Log-only surfaces per spec 7.5; no verdict impact.

### F2b (G1, documented): forged `last_suite` suppresses `SuiteChanged`, not only mints it

`adv_forged_last_suite_suppresses_suite_changed`: `learn()` emits
`SuiteChanged` only when `pin.last_suite != s.suite()`
(`impl/picr-core/src/pin.rs:644-653`). A storage writer that preserves
level, binding and `last_refreshed` but pre-seeds `last_suite` with the
attacker's target suite makes the later same-level suite move completely
silent: the
peer-q arm observes 0x11ec then restores `last_suite=0x0201` then runs
a real level-3 0x0201 session and gets zero events, while the peer-q2
control with a truthful `last_suite` emits `SuiteChanged{from:0x11ec}`
for the identical transition. Still inside the trusted-storage model
(spec draft-v0.2 §7.5/§9, which now pins "mint or suppress audit,
never a verdict"); the impact is audit suppression, never a verdict.

### F3b (documented): `restore` accepts already-stale records and bypasses capacity for existing peers

`adv_restore_stale_record_expires_on_next_observe`: `restore`
validates `last_refreshed <= now` but not freshness, so an
already-expired record is stored until the next `observe` lazily
expires it (`Expired` then fresh `Raised`, no `SuiteChanged`).

`adv_restore_capacity_only_blocks_new_peers`: at capacity, `restore`
refuses a record for an unknown peer
(`impl/picr-core/src/pin.rs:745-747`) but still
silently overwrites an existing one, so a hostile export can rewrite
any live pin even when the store is full.

`adv_restore_at_capacity_with_stale_occupant` (G2): `restore` checks
`len >= capacity` before any purge and never purges
(`impl/picr-core/src/pin.rs:745-747`), while `observe`'s `learn()`
does purge stale records on insert and emits their `Expired` maintenance
events (`impl/picr-core/src/pin.rs:615-621`,
`impl/picr-core/src/pin.rs:659-680`). At capacity with a stale occupant,
restore of a new peer is refused and the dead record stays; the next
observe of a new peer purges it (`Expired` for the old peer, then `Raised`
for the new) and inserts. Spec draft-v0.2 now pins this: the §7.2
capacity purge belongs only to `observe`'s insertion path, and §7.5
says `restore` never purges stale records, counts them toward
capacity, and rejects only new-peer overflow while allowing
same-peer replacement (feat/spec-pin-wording).

### F3c (documented): export/import round trip preserves the suite trail

`adv_export_import_roundtrip_preserves_suite_trail`: the record shape
`iter()`/`check_pins` exports restores verbatim, so a migrated or
backed-up store keeps `last_suite` and the next different suite still
emits `SuiteChanged` naming the pre-migration suite. Contrast F4:
reset without restore erases the trail.

### F4 (documented): expiry and reset erase the suite trail

`adv_expiry_erases_suite_trail`, `adv_reset_erases_suite_trail`: lazy
expiry and operator reset delete the whole record including
`last_suite`. The first session afterward emits `Expired`/`Reset` then
`Raised` on a fresh record with no `SuiteChanged`. This is spec 9
decay semantics; noted so consumers do not expect suite continuity
across pin death.

### F5 (documented): ordering and clock edges

- `adv_suite_changed_orders_after_raise_and_binding`: when one session
  raises level, latches binding and changes suite, audit order is
  `Raised`, `BindingPinned`, `SuiteChanged`
  (`impl/picr-core/src/pin.rs` learn ordering).
- `adv_backwards_time_rewinds_last_suite`: a session stamped earlier
  than `last_refreshed` is not stale (`saturating_sub`) and can still
  refresh at level, emitting `SuiteChanged` and rewinding `last_suite`
  while `last_refreshed` stays at the later time. Only reachable under
  a non-monotonic clock, which spec 7.6 assigns to the host.
- `adv_expiry_boundary_is_inclusive`: `is_stale` uses `>=`, so a
  session exactly `max_age` after `last_refreshed` expires the record.
- `adv_unbound_accepted_below_pin_keeps_last_suite`: with
  `on_weakened=Log`, an unbound session below the pin is accepted but
  `learn()` skips it (`level < pin.level`), so `last_suite` and
  `last_refreshed` are untouched even though a different suite ran.
- `adv_binding_only_pin_level0_suite_change`: level-0 binding pins
  track `last_suite` too; two bound classical sessions on different
  level-0 suites emit `SuiteChanged` with no level movement.
- `adv_refused_session_never_touches_suite_trail`: `learn()` only runs
  on `Accept`, so a refused session (here `on_weakened=Refuse`)
  emits its finding but no `SuiteChanged` and leaves `last_suite` and
  `last_refreshed` untouched; a refused downgrade cannot rewrite the
  trail.
- `adv_unbound_at_level_rewrites_last_suite`: spec 9's acknowledged
  case, pinned down: an unbound session at the pin's level rewrites
  `last_suite` and emits `SuiteChanged`; the event is the only
  mitigation.

## Cross-port result

All 18 cases pass identically on Rust (`cargo test -p picr-core
--test pin_adversarial`), Go (`go test -run TestPinAdversarialVectors`),
JS (`node --test`) and Python
(`python3 -m unittest tests.test_pin_adversarial`). No vector-level
divergence remains. The Go pointer aliasing in F1 was outside the vector
format (the format cannot mutate a `SuiteID` through the API mid-case);
it is covered by the now-active Go unit test and fixed by cloning at the
pin-store boundary.

## Bite checks

- F1: `TestPinLastSuiteAlias` was verified failing before the fix;
  after cloning was added, all three arms passed under
  `go test -race . -run '^TestPinLastSuiteAlias$' -count=1 -v`.
- Vector expectations were written from `impl/picr-core/src/pin.rs`
  reading and all passed on first run in every port, including the
  subtle ones (`Expired`-then-`Raised` with no `SuiteChanged` after expiry,
  `SuiteChanged` after `Raised`+`BindingPinned`, inclusive expiry
  boundary). A deliberately wrong `from` value was spot-checked during
  authoring and rejected by the runners.
