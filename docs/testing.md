# Testing

What is tested, how to run it, and what the tests cannot show. The second half
of this page has the rules that the tests protect. Keep them when you change
the code.

## What is tested

| Layer | What it shows | Run it |
|---|---|---|
| Requirements | Every MUST, MUST NOT, SHOULD and SHOULD NOT of the specification has a test in each language, or the table says why not. | [`spec/requirements.md`](../spec/requirements.md); `python3 -m unittest tools/test_requirements.py` checks the table |
| Shared vectors | All four languages give the same bytes, results and audit events for offers, negotiation, pins, pin files and the negotiation check. All four guards map protocols and TLS groups to the same suites. | The tests of each package. [`tests/vectors/`](../tests/vectors/README.md) describes the files. |
| Random histories | Go, TypeScript and Python do what the Rust core does, also after restarts, with hostile records and with sessions that cannot report their suite. | `tools/difftest.sh` |
| Model of the pin store | The Rust store agrees with a separate reference model in every history of a small world. | `cargo test -p picr-core --test model_check` in `impl` |
| Random histories with rules | Random operations never break the rules [below](#pin-store-persistence-invariants), also when the clock goes backwards. | `cargo test -p picr-core --test pin_fuzz` in `impl` |
| Models of the messages | Every codec agrees with an independent model on valid and damaged input. | `tools/check_codec_properties.py` with `snapshots`, `noise` or `negotiation` |
| Model of the negotiation check | For every pair of short protocol lists, no change to the plaintext negotiation leads to a wrong result. | `python3 -m unittest tools/test_negotiation_check.py` |
| Fuzzing | The decoders survive hostile bytes and give the same answer as the model. | The `fuzz` job in [`ci.yml`](../.github/workflows/ci.yml) lists the commands. |
| Real connections | Each guard refuses a weaker session before the muxer or the application uses it. | The tests of each guard |
| Between the languages | Nodes of all four stacks connect, send data both ways, pin each other and refuse a downgrade, with and without the negotiation check. Every guard starts with the pin file of every other guard. | [`tools/interop/run.sh`](../tools/interop/README.md) |
| Under attack | A proxy removes TLS between real Go and Rust nodes. The result fits the policy in every case, and a classical peer causes no alarm. | [`tools/mitm/run.sh`](../tools/mitm/README.md) |
| In a browser | The JavaScript guard works in Chrome. | [The browser check](../tools/interop/README.md#browser-check) |
| Pin files | A killed process, a full disk, two guards on one file and a wrong clock lose no pin and leave no damaged file. | [Seven tests](design/pin-files.md#tests) in each guard |
| libp2p versions | Each guard passes its tests with older and newer versions of its libp2p packages. | `python3 tools/try_libp2p_version.py GUARD NAME=VERSION`, by hand, with the network; [the results](add-picr-to-a-node.md#tested-libp2p-versions) |
| Packages | A new project can install each package and use it. | `tools/release/consumers.sh all` |
| Documents | The links work, and the programs in the guides run. | `tools/check_docs.sh --examples` |

CI runs all of this on every pull request. For a change to one package, its own
tests are enough to start with; the README of the package has the command.

Some tools need more than the languages:

- `tools/small_disk.sh <command>` gives the command a file system of 64 KiB.
  The tests that fill a disk need it, for example
  `../../tools/small_disk.sh go test -run FullDisk .` in `impl/picr-libp2p-go`.
- `tools/difftest.sh` skips a language that is not installed. Set
  `PICR_REQUIRE_ALL_REPLAYS=1` to require all of them.
- `python3 tools/check_registry_parity.py` compares the suite tables of the four
  cores, and `python3 tools/gen_iana_snapshot.py --check` compares them with a
  saved copy of the IANA registry. Neither needs the network.
- `tools/check_pin_snapshot_parity.sh` lets each language read the pin files of
  the other three.
- `tools/formal/picr_negotiation.spthy` is a Tamarin model of the negotiation
  check, the muxer negotiation after it, and the pin rule for bound sessions.
  It needs Tamarin and Maude, and CI does not run it.
  [Its README](../tools/formal/README.md) has the commands and says what each
  lemma shows.

A test that only accepts the right sessions is not enough. Refusals, the order
of audit events, their fields, what is deleted and what is saved all count.

## What the tests cannot show

- **The proofs are about models, not the code.** The
  [Tamarin model](../tools/formal/README.md) proves the negotiation check and the
  pin rule for bound sessions for any number of sessions, but with two protocols,
  no cryptography and no expiry. The model check covers every history of three
  operations, or four for a store that is full, with two or three peers. It says
  nothing about longer ones.
- **It is all one computer.** The connections run over loopback. No test has the
  delays and losses of a real network, or thousands of peers.
- **Each guard is tested with one version of its libp2p.** Its `INTERNALS.md` names
  the versions. Another version can behave differently, above all in Python, where
  the guard reads the TLS group of a QUIC session from private parts of aioquic.
- **WebRTC is only half tested.** The Go guard has tests with real WebRTC
  connections. The others use a stand-in, and real connections were tried by hand
  on 24 December 2026.
- **Fuzzing is short.** Each target runs for 30 seconds on a pull request, and
  for ten minutes once a week.
- **The disk is healthy.** The tests kill the process and fill the disk. They do
  not cut the power, and they do not use a network file system.
- **Linux comes first.** On macOS only the tests of each package run. Windows is
  not tested.
- **Time is not measured.** No test looks for something that an attacker could
  learn from how long a refusal takes.
- **Nobody from outside has looked.** The code and its tests come from the same
  project. A wrong idea in one can be in the other.

## Pin-store persistence invariants

The fixed adversarial vectors and the generative harness pin these
rules across the cores:

- Capacity is never exceeded. `restore` never purges stale records;
  stale occupants count toward a new-peer capacity check, while
  same-peer replacement is allowed because occupancy does not increase.
  The insertion path in `observe` is the path that may purge stale
  occupants when full.
- `restore` is registry-free trusted storage. It validates the record
  shape and structural bounds it can check, but it cannot know whether
  `last_suite` is a real suite, whether it is consistent with the
  record level, or whether the record was written honestly. Forged
  `last_suite` data can mint or suppress audit, never a verdict.
- `restore` and the file readers keep `last_refreshed` as stored, also
  when it is ahead of the clock. Each core has a test that starts once in
  1970, saves, gets the right time and still refuses the weaker session.
- Old export shapes without `last_suite` remain acceptable. A missing
  suite trail is adopted silently by later qualifying evidence; an
  export/import round trip preserves a present suite trail exactly.
- Expiry and reset erase the whole record, including `last_suite`.
  After either deletion point the next accepted session starts a fresh
  trail rather than reporting continuity with the deleted suite.
- Audit order is observable. When one accepted session raises the
  level, newly pins the binding, and changes the suite, the order is
  `Raised`, `BindingPinned`, `SuiteChanged`.
- Audit emission and deletion are separate effects. A lazy `Expired`
  event on a refused session does not consume the stale record. An
  accepted session that consumes a stale record must replace it with
  exactly the fresh record implied by the state machine. Capacity-purge
  victims must actually be gone, and a record disappearing without an
  authorized deletion is a failure even if some audit event was
  emitted.
- Refused and unauthenticated observations leave per-peer pin state
  untouched. In particular, a refused downgrade cannot rewrite
  `last_suite`, refresh `last_refreshed`, consume expiry, or insert a
  new record.
- A record's level is monotone for its lifetime. It can decrease only
  after an authorized deletion or overwrite point: accepted stale
  replacement, capacity purge, reset, or restore overwrite.
- Expiry is inclusive: a session exactly `max_age` after
  `last_refreshed` expires the record. Backwards clocks are outside the
  host-obligation boundary, but tests still exercise skew so only
  invariants not dependent on monotonicity are asserted.
- Equal-timestamp same-level suite evidence is arrival ordered. The
  store does not invent a tie-breaker the spec does not define.
- Restoration, getters, and exports must not expose mutable aliases to
  live store state. This is especially important for languages with
  pointer or reference values: mutating caller input or exported state
  must not rewrite the stored suite trail without an audit event.

## Guard evidence invariants

Unknown, unobservable, and absent evidence must not be upgraded into
positive evidence:

- A protocol id or TLS group outside the registry is unknown evidence,
  not hybrid evidence. Unsettled hybrid Noise draft ids are therefore
  unknown until the specification and implementation ids settle.
- A reported but unknown or unmappable TLS key-exchange group is
  unknown evidence; it must not fall back to a common hybrid suite such
  as X25519MLKEM768. A runtime or transport class that cannot report the
  group is unobservable instead, with the learned-record boundary below.
- Nonzero global floors, static pins, and `on_unknown_suite=Refuse`
  each independently refuse unknown-suite evidence where they apply.
- An accepted unknown-suite session can consume an expired record. A
  refused unknown-suite session may report the expiry finding but must
  retain the stale record because refused evidence is non-mutating.
- Rust QUIC's default unobservable path (with an explicit opt-out) is not
  measured suite evidence.
  Global floors, static pins, and the unknown-suite action still apply,
  but learned-pin state is neither read nor written and unobservable
  evidence cannot mint `SuiteWeakened`, refresh a pin, or trigger lazy
  expiry.
- Transport capability rows are honest inventory. An `unguarded` row
  means the transport bypasses the guard, and an `unobservable` row means
  that the guard judges the session without knowing its suite. Neither is
  permission to guess a suite. Such transports must stay visible as
  coverage limits until they report the group that ran.

The highest-value failure mode is overstating unknown evidence as
hybrid evidence. It defeats floor and static-pin refusal and also
poisons learned-pin state with positive evidence the transport never
measured.

## Negotiation check invariants

The check of [spec/bp-c-libp2p.md](../spec/bp-c-libp2p.md) has the same shared
vectors in all four guards. Keep these properties when you change it:

- A refused check never reaches the pin store. It makes no pin, and the
  store's counters do not move.
- A verified check is not binding evidence. The learned floor still refuses a
  peer that truthfully dropped TLS.
- A peer that does not run the check is counted as absent. An error in the
  exchange is never counted as absent, and a connection that ends is never
  counted as a refusal.
- The listener answers before it checks, so that both peers can report the
  same reason.
- With an absent peer, the local muxer negotiation gets every byte that the
  exchange read, and the TLS state and the binding evidence of the session
  stay readable.
- The result does not depend on how the received bytes are split into reads.
- Each peer ends an exchange that stalls, at every point of it.

## Generative pin-store checking

`impl/picr-core/tests/pin_fuzz.rs` drives randomized sequences of
`observe`, `restore`, `reset`, and export/restore round trips. It
generates peer sets, known and unknown suites, absent suites, policy
fields, static pins, operation order, small capacities, and a clock
that can move backwards. The important invariant is that the model is
computed from the pre-operation store snapshot: audit omissions,
minted events, suppressed events, and state mutations are independent
failures.

The harness asserts exact event counts and fields for `Raised`,
`BindingPinned`, `SuiteChanged`, lazy `Expired`, purge `Expired`, and
`StoreFull`; capacity and floor monotonicity; exact restore acceptance
and effect; byte-identical non-mutation for refused or unauthenticated
observations; and lossless export/restore round trips. Counterexamples
should be minimized and then pinned as fixed vectors so every port can
replay them.

The Rust generative harness still uses observable sessions. Typed
unobservable evidence is covered by the Rust typed-vector runner, the
exhaustive model check, Rust guard tests, fixed cross-port pin vectors,
and the randomized differential corpus: `tools/difftest.sh` generates a
share of unobservable sessions and the Python, Go, and TypeScript
replayers all preserve the marker and exact `TransportUnobserved` audit
event.

## Mutation-testing lessons

Mutation testing is a supplement, not a release gate, but its survivor
analysis is useful when reviewing coverage:

- Shared vectors are strong at catching semantic mutations in
  observe/learn/restore and negotiation ordering. They have caught
  action-selection swaps, watermark direction mistakes, refresh-time
  inversion, expiry-boundary operand swaps, refresh/last-suite gate
  tightening, post-expiry policy changes, incorrect `Raised.from`
  values, floor-combination inversion, and inverted binding predicates.
- User-facing diagnostics and simple accessors need direct tests. Empty
  error `Display` bodies and a default-returning `PinStore::policy`
  accessor survived until explicit regression tests were added.
- Some syntactic mutants are behaviorally equivalent, for example `<=`
  instead of `<` where a minimum is computed. Equivalent mutants should
  be documented rather than used to weaken assertions. A mutant that only
  costs time is not equivalent: a full store that forgets its next expiry
  time looks at every record for each new peer. Each core has a test for
  that.
- Hand-written faults found gaps in the tests of the negotiation check. A Go
  version that lost the binding evidence of an absent peer, and one that left
  its own deadline on the connection, passed every test at first.
- Mutation coverage is scoped. A pin-store/negotiation mutation pass
  does not prove guard wiring, live transports, or non-Rust ports.
  Compile-killed mutants in a typed API are type-system evidence, not
  test evidence.

## Maintenance rule

Do not fix a failing implementation by deleting or weakening its
negative case, unknown-input case, exact audit expectation, or exact
state expectation. If behavior intentionally changes, first update the
spec or design decision, then update the shared oracle and every
runner in the same change. For guard behavior, preserve the distinction
between measured evidence, unknown evidence, unobservable evidence, and
transports with no guard coverage.
