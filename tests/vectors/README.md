# Conformance vectors

Language neutral test vectors for PICR. The core vectors are exported
from spec draft v0.2 section 10, and the Python, Go and TypeScript ports
run the same core cases. In Rust, `json_vectors.rs` checks the offer,
negotiation, registry and pin cases. `pin_adversarial.rs` and
`persist_vectors.rs` cover adversarial sequences and file snapshots.
The guard mapping oracle is shared by the
four libp2p guard prototypes.

These vectors cover the offer record and the pin store: encoding,
decode rejections, the `expected`/`verify` negotiation check, and the
per peer learned floor rules from spec section 7.

## registry.json

The example suite registry used by the negotiation vectors: a JSON
array of `{"id", "pq_level", "hybrid"}` objects, matching the table in
spec section 10.1.

## standard_registry.json

The standard suite table from spec section 3: `version` (the
`STANDARD_REGISTRY_VERSION`) and `suites`, an array of `{"id", "name",
"pq_level", "hybrid"}` objects. A second implementation should load
its built in table from this file or check against it. The Rust test
checks it against `SuiteRegistry::standard()` for every 16 bit id.

`tools/check_registry_parity.py` (stdlib only) reads the standard table
from each core's source with simple regular expressions and compares
`STANDARD_REGISTRY_VERSION`, every codepoint, name, `pq_level` and
`hybrid` with this file. On any disagreement it prints a unified diff and
exits 1. Run `python3 tools/check_registry_parity.py` from the repository
root; pass a directory as an argument to check a scratch copy. The
script runs separately from `tools/check_docs.sh`. Its unit test is
`tools/test_check_registry_parity.py`, run with
`python3 -m unittest discover -s tools -p 'test_*.py'`.

## offer.json

Two arrays.

- `encode`: cases for `Offer::encode`. Fields: `name`, `version`,
  `min_pq_level`, `suites` (suite ids in preference order), and
  either `hex` (the exact expected encoding, lowercase hex, no `0x`
  prefix) or `error` (the `OfferError` the reference code returns).
- `decode_reject`: cases for `Offer::decode`. Fields: `name`, `hex`
  (the input bytes as lowercase hex, no `0x` prefix), and `error`.

## clienthello.json

Test-only decode/rewrite oracle for the TLS ClientHello parser used by the
loopback MITM harness. It is not a PICR core wire format and the four core
ports do not implement it. Inputs are TLS record payloads containing exactly
one handshake message; the five-byte TLS record header is outside the input.
Each case has `name`, `hex`, `comment`, and `expect`. The file-level
provenance is `asserted`: these are synthetic structure oracles, not captured
or production key material.

- `expect.ok` compares the exact rewritten handshake hex plus the original
  and retained `supported_groups`/`key_share` group metadata.
- `expect.error.kind` compares the exact stable `ClientHelloError.kind`.

The cases cover malformed, truncated, and oversized handshake envelopes;
fixed-field truncation and invalid vector lengths; extension header/body
truncation and duplicates; malformed or duplicate `supported_groups`;
missing classical fallback; malformed or duplicate key-share entries; shares
not advertised in `supported_groups` or out of its preference order; exact
X25519 boundaries; exact X25519MLKEM768 hybrid key boundaries around the
required 1184+32=1216 bytes (ML-KEM first, then X25519); pure MLKEM768
boundaries; and an oversized TLS plaintext record. Correct-length
non-canonical ML-KEM encapsulation-key encodings are rejected through the
FIPS 203 modulus check. A valid empty `client_shares` vector is preserved:
it is a HelloRetryRequest signal, not a share to strip. Every error kind
produced by the parser has at least one vector. Unknown or GREASE groups
remain extensibility input: their key-share bytes may have any nonzero
length.

## multistream_decode.json

Test-only frame decoder oracle for the multistream-select framing used by
the same MITM harness. Inputs are a stream prefix containing one
length-delimited frame. Its provenance is likewise `asserted` synthetic
structure. Success cases compare exact payload bytes; error cases compare
exact `MultistreamDecodeError.kind` values. The cases cover the valid
4096-byte maximum, empty streams, unterminated, non-minimal, and overlong
varints, zero-length frames, the first oversized length, very large varints,
and truncated frame bodies.

## bp_t_noise.json

Experimental BP-T Noise offer-carrier oracle for `spec/bp-t-noise.md`.
It is not part of normative draft v0.2. The top level has `version`, the
registry selector `registry` (currently `"standard"`), and two arrays,
`decode` and `verify`.

`python3 tools/check_codec_properties.py noise` adds seeded carrier
cases to both the Go and Rust decode tests. The default 64 offers cover
every valid list length, including the one-byte and two-byte length
prefix boundaries. The generator wraps the same values in canonical
carriers and in payloads with unrelated siblings, then checks absent,
duplicate, truncated and malformed variants. Use `--seed` and `--cases`
to vary the run. These tests exercise the codecs locally, without a
transport handshake.

Each `decode` case has `name`, `payload_hex`, `comment`, and `expect`.
`payload_hex` is the serialized Noise handshake payload fragment as
lowercase hex, with no `0x` prefix. `expect.outcome` is one of:

- `present`: exactly one valid `picr_offer` is present. `expect.offer`
  is the exact offer object (`version`, `min_pq_level`, and preference
  ordered `suites`), and `expect.canonical_hex` is the exact output of
  encoding that offer as one standalone carrier field. Unknown sibling
  protobuf fields in the input are ignored, so `canonical_hex` can be a
  suffix of, rather than identical to, `payload_hex`.
- `absent`: no `picr_offer` is present. This is the `BindingAbsent`
  state, not an error.
- `malformed`: the carrier or offer is present but invalid and must be
  rejected. `expect.carrier_error` is required and names the exact outer
  carrier error kind. Its `kind` is one of `InvalidFieldNumber`,
  `UnsupportedWireType`, `WrongExtensionsWireType`, `WrongOfferWireType`,
  `DuplicateOffer`, `TruncatedVarint`, `NonMinimalVarint`,
  `VarintOverflow`, `TruncatedFixed64`, `TruncatedFixed32`,
  `LengthExceedsInput`, or `InvalidOffer`. `InvalidFieldNumber` also
  carries `number`; the three wire-type errors also carry `wire`. When
  the kind is `InvalidOffer`, `expect.offer_error` is required and uses
  the same exact `OfferError` object schema as `offer.json`; pure framing
  failures carry no `offer_error`.

Each `verify` case checks the role-aware binding verification helper
against the standard registry. It has `name`, `role` (`"initiator"` or
`"responder"`), `local` and `remote` offers in the same shape as
`nego.json`, `actual`, and `result`. `result` uses the same exact
negotiation error schema as `nego.json`.

## peer_ids.json

The text forms of a libp2p peer ID. `peers` has one record for each key
type. `publicKey` is the protobuf `PublicKey` message in hex. `peerId` is
the base58 form, as `peer.ID.String()` of go-libp2p writes it. `cids` has
the same ID as a CIDv1 with the `libp2p-key` codec, in base32 and in
base36. A guard converts every text in `cids` to `peerId`. `invalid` has
texts that a guard rejects, each with the reason.

The Python and JavaScript guards take a peer ID as text. The Go and Rust
guards take the type of their libp2p, which is binary. All four read the keys
of a pin file: there only `peerId` is a key, and every text in `cids` and
`invalid` is an error.

## bp_c_libp2p.json

Experimental oracle for the negotiation check in `spec/bp-c-libp2p.md`. It
is not part of normative draft v0.2. All four guards run every case.
`tools/test_negotiation_check.py` runs them against a separate model of the
spec, together with every combination of short protocol lists, plaintext
tampering and peers with or without the check.

The top level has `version` and five arrays. Every case has a `name` and a
`comment`. `hex` fields hold complete multistream-select frames, including
the length prefix. A `role` is `"dialer"` or `"listener"`.

- `messages`: a `role` and its `protocols` encode to exactly `hex`, and `hex`
  decodes to the same list.
- `malformed_messages`: `hex` is a valid frame that starts like a message of
  this version. A peer that expects a message from `role` must refuse it.
- `malformed_frames`: `hex` starts with a frame that must be refused before
  its content is looked at.
- `check`: the `dialer` list, the `listener` list and the protocol that `ran`.
  `result` is `{"ok": "<protocol id>"}` or an error.
- `exchanges`: one side of a complete exchange. `role`, `protocols` and `ran`
  describe the local side. `receive` is everything that the other peer sends
  during the exchange, and `send` is everything that the local side writes.
  `result` is `"verified"`, `"absent"` or an error. The result must not
  depend on how `receive` is split into reads.

A verified or absent result also has `replay`. It describes the muxer
negotiation that follows (spec section 6.3). The local side writes
`local_write`, and `channel_write` arrives in the channel. The other peer
sends `channel_read`, and the local side reads `local_read`.

Errors use `{"error": {"kind": "<kind>"}}`. The kinds are `Mismatch`, which
also has `expected`, `NoCommonProtocol`, `Malformed` and `Unexpected`, with
the meaning of spec section 5. `Closed` means that the connection ended
inside the exchange. It is a connection error, not a refusal.

## nego.json

Two arrays, `expected` (for `expected`) and `verify` (for `verify`).
Each case has `name`, `initiator` and `responder` objects of
`{"min_pq_level", "suites"}`, and `verify` cases also have `actual`
(the suite id the transport claims to have negotiated). `result` is
either `{"ok": "<suite id>"}` or `{"error": {...}}`. Like pin-store
cases, experiment-derived negotiation cases may carry a provenance
object; runners ignore it when comparing behavior.

## pin.json

Pin store vectors have a top level `registry` array and a `cases`
array. Use the exact registry embedded in each of `pin.json` and
`pin_adversarial.json`. It has eleven standard suites and private
suite `0xfe00`. Substituting the current standard table would add
`0x11e9`, `0x11ea`, `0x11ee` and `0x11ef`. Each case has `name`, `comment`, `policy`,
`static_pins`, and `steps`. Cases added for an implementation
experiment may also carry `provenance`, an object with `kind` and
`source`. `kind` uses the guard-mapping vocabulary: `observed` means
the row came from a live cryptographic measurement and `asserted`
means it is a deliberate oracle for documented semantics. The current
pin-store provenance rows are asserted oracles; they describe why the
scenario matters but do not change replay.

`policy` always has `global_min_pq_level`, `on_weakened`,
`on_binding_lost`, `on_unknown_suite`, `max_age`, and `capacity`.
The three action fields are `"Log"` or `"Refuse"`. `static_pins`
maps a peer name to a required PQ level. Generated invalid-policy
edge cases additionally carry `policy_error`, the exact store
constructor error object (for example `{"kind":"ZeroMaxAge"}` or
`{"kind":"ZeroCapacity"}`). When `policy_error` is present,
`static_pins` must be empty, `steps` must be empty, and a replay
must compare the constructor error exactly instead of building a
store.

Each step is one operation, named by its `op` field (`observe`, `reset`,
`restore`, `query` or `check_pins`):

- `observe` has `peer`, `session`, and `expect`. A session has `time`,
  `identity_authenticated`, `suite` (a suite id string or `null`), and
  `binding_verified`. The optional `"unobservable": true` marks a
  session whose transport cannot report evidence: `suite` must then be
  `null` and `binding_verified` must be `false`. `expect` has `verdict`
  (`"Accept"` or `"Refuse"`) and the exact ordered `events` list.
- `reset` has `peer`, `time`, and `expect.events`.
- `restore` has `peer`, `time`, `pin`, and `expect.ok`. A pin has
  `level`, `binding`, `last_refreshed`, and optionally `last_suite`
  (a suite id string, absent meaning none). `time` is the host's clock
  at this step. The store does not use it: a `last_refreshed` after
  `time` is accepted and kept.
- `query` has `peer`, `time`, and `expect` with `required_pq_level`
  and `binding_expected`.
- `check_pins` has `time` and `expect.pins`, the exact set of stored
  records, including records that are stale but not yet deleted. Each
  record carries `level`, `binding`, `last_refreshed`, and
  `last_suite` (a suite id or `null`).
- `export_restore` has `time`, `probe_peer`, `probe` (a session in the
  same shape as `observe`), and `extra_pins`, an ordered array of
  `{"peer", "pin"}` records. The replay exports the current store,
  creates an empty store with the case's policy and static pins, restores
  the exported records in peer-name order followed by `extra_pins` in
  array order, observes `probe_peer` with `probe`, and continues the case
  with the migrated store. `expect.exported` is the exact pre-migration
  export, `expect.restore` is the ordered array of `{"peer", "ok"}`
  results, `expect.verdict` and `expect.events` are the probe outcome,
  and `expect.pins` is the exact post-probe store contents. The generated
  differential corpus uses this step for persistence migrations and for
  hostile imports with registry-unknown `last_suite` values,
  level-inconsistent suite trails, already-stale records, and enough new
  peers to exceed capacity. The fixed vector files do not currently use
  `export_restore`; it is generated by the randomized differential corpus.

Event objects carry `peer`, `kind`, and the fields for that kind.
Finding events also carry `finding` and `action`, plus `floor` and
`actual`, `pinned` and `actual`, or `prior` and `actual` when the
finding has them. Other kinds are `Raised` (`from`, `to`),
`BindingPinned`, `SuiteChanged` (`from`, a suite id), `Expired`
(`level`, `binding`), `Reset` (`level`, `binding`), `StoreFull`,
`Unauthenticated`, and `TransportUnobserved`. Every event also
carries `time`, `suite` (a suite id or `null`), and
`binding_verified`, matching the remaining audit event fields, and
replays compare them. Session triggered events copy the session's
time, suite, and binding flag; store maintenance events (capacity
purge expiry, reset) carry the maintenance time, `null` suite, and
`binding_verified` false. In `pin.json` the metadata fields are
required on every event: the Rust runner rejects an event that lacks
them, so the file cannot regress. The generated differential traces
also record them; Rust's `gen_traces` emits unobservable sessions only
under its `--unobservable` flag. `TransportUnobserved` events carry
only the common metadata fields.

A session with `binding_verified: true` names a suite that the registry
knows. No core API can claim a binding for another suite, so the runners
reject such a session.

One capacity purge can expire several records in a single scan. Those
`Expired` events are simultaneous victims of one hash table scan and
the spec does not give them an order, so before comparing, each
consecutive run of `Expired` events in one step's list is
canonicalized by sorting on (peer, time, suite, binding_verified,
level, binding). The trace generator records the run in canonical
order and each replay canonicalizes its own events the same way.

## pin_adversarial.json

Adversarial pin-store cases for `last_suite`, `SuiteChanged`, restore
trust boundaries, expiry, capacity, audit suppression, truncated evidence
(missing or registry-unknown suite binding claims), replayed evidence, and
reordered equal-time evidence. The file uses the same step and event
format as `pin.json`. These cases document and pin behavior the spec
already accepts; they are conformance regression vectors, not new wire
requirements. Each core port has a thin runner for this file. The
invariants these cases protect are summarized in
[../../docs/testing.md](../../docs/testing.md).

## pin_snapshot.json

This optional PICRPINS v1 format stores all learned records, including
stale records. Policy and static pins are supplied separately. Integers
are unsigned and little-endian.

| Field | Encoding |
|---|---|
| Magic | eight ASCII bytes `PICRPINS` |
| Version | u32, value 1 |
| Record count | u64 |
| Records | exactly that many entries in the order below |
| Checksum | u32 IEEE CRC-32 of all preceding bytes |

Each record starts with a u64 key length in bytes, then the key in
strict UTF-8. Next come the level (u8), binding (u8, 0 or 1), refresh
time (u64 seconds) and a suite tag (u8, 0 or 1). Only tag 1 is followed
by a u16 `last_suite`. Sort keys in strictly increasing unsigned byte
order. Preserve an initial U+FEFF and do no Unicode normalization.
The empty key is valid. The maximum key length is 1024 bytes.

A file is 24 to 67,108,864 bytes including the checksum. Check the
checksum before parsing. Each record needs at least 19 bytes, so a
count above `floor((size − 24) / 19)` cannot fit. Check that bound
before the configured capacity. Reject incomplete records, invalid
flags, invalid levels, a level of zero without a binding, duplicate
or unordered keys and trailing bytes. File loads keep refresh times
after `now` as stored and report their count. The checksum cannot detect
malicious replacement or rollback. See [recovery](../../docs/integration-guide.md#recovery-after-a-failed-load).

**Vectors.** `max_file_bytes` and `max_key_bytes` are the two limits
above. A runner compares them with its own constants, because a file near
64 MiB is too large for this set. `positive` cases contain exact complete
snapshot hex, including the little-endian IEEE CRC-32 trailer, plus the
`now`, `capacity`, and exact expected decoded `records`. Runners must also
re-encode those records and compare the exact bytes. `negative` cases
contain exact complete snapshot hex and a canonical snake-case error kind
in `error`. The optional `capacity` selects a smaller store for a negative
case. Check that the minimum record bytes fit after the header before
reporting a capacity error. Structural negative cases carry a correct CRC so they exercise
validation beyond the checksum; the two bit-flip cases deliberately retain
the original CRC and must fail as `checksum_mismatch`. `future` is a valid
snapshot with refresh times after its `now`. Its `records` are the stored
ones, unchanged, and `future_records` is the expected count. Runners also
save the loaded store again and compare the exact bytes.

Snapshot `now` and `last_refreshed` values are decimal strings because the
format covers the full unsigned 64-bit range. Record `last_suite` is either
`null` or a suite id string. Error kinds are stable lowercase snake-case
strings such as `bad_magic`, `checksum_mismatch`, `unsorted`,
`key_too_long`, and `invalid_utf8`; duplicate keys are a form of
`unsorted` because valid files must be strictly ascending.

Run `python3 tools/check_codec_properties.py snapshots` from the root
to supplement these cases with generated stores. The default seed is
20261222 and the default count is 64. Use `--seed` and `--cases` to
replay a different run. The generator computes the bytes independently
with Python's `struct` and `zlib`. All four tests insert records in
reverse key order, compare the exact file, then reload it and check
every field. Each store also yields a load with a lower clock and 16
negative cases, including a capacity limit below the record count,
invalid fields in the final record, and both stale and recomputed CRCs.

## guard_mapping.json

Shared conformance oracle for the libp2p guard prototypes. It is not a
core pin-store vector: it records how security protocol ids, QUIC-family
transport ids, and TLS group names map to PICR suite evidence.

- `securityProtocols` covers fixed protocol-id rows
  (`/noise` and the hybrid Noise ids) and the `/tls/1.0.0` row whose
  suite must come from the negotiated TLS group when the runtime reports
  one.
- `transportProtocols` covers transports such as QUIC that bypass the
  security-upgrade interface. Their per-implementation `support` cells
  are honest capability statements, not permission to guess a suite.
  `observed` means that the guard reads the negotiated group.
  `unobservable` means that the guard judges each session, but cannot
  name its suite (for example Rust's QUIC rows and all JavaScript rows).
  `unguarded` means that the sessions never reach the guard. Only an
  `observed` row requires a production mapping key in that
  implementation.
- `tlsGroups` maps runtime TLS group names to IANA suite ids. Only a
  runtime that reports names uses this alias table; runtimes that report
  numeric IANA codepoints pass them through directly. In both cases the
  suite registry, not this mapping table, decides whether the suite is
  known and what PQ credit it has.
- `unknownExamples` names protocol ids and TLS group names that must
  remain unknown.
- `provenance` distinguishes observed per-session cryptographic evidence
  from identifier or specification assertions.

Every guard test suite checks the vector in both directions where a
production mapping exists: security-protocol rows must match production
behavior, production security-protocol rows must be present, transport
support cells must match the implementation's honest capability, TLS
name aliases in the vector and the production name table must match
exactly, and `unknownExamples` inputs must not receive a fixed protocol
or alias mapping.

## Formats

- Suite ids are strings of the form `"0x"` followed by exactly 4
  lowercase hex digits, for example `"0x11ec"`.
- Byte strings (`hex` fields) are lowercase hex with no `0x` prefix.
- Times, and the lengths and counts of the snapshot format, are unsigned
  64-bit values. A value of 2^63 or more must not turn negative in a
  language without that type. `pin_snapshot.json` writes them as decimal
  strings. `pin.json` has plain JSON numbers of 2^53 and more. A reader
  that turns numbers into doubles, such as `JSON.parse`, rounds them
  without an error.
- Errors use `{"kind": "<VariantName>"}` plus the variant's payload
  field when it has one: `version`, `level`, `count`, or `suite` for
  `OfferError`; `expected` and `actual` for `Mismatch`; and a nested
  `error` object for `InitiatorMalformed` and `ResponderMalformed`.

## Checking and editing the files

No tool in the repo writes these JSON files: they are edited by hand.
The offer and negotiation cases must match the spec text in section 10
(`tools/gen_iana_snapshot.py` only checks `standard_registry.json`
against the IANA snapshot; it does not rewrite it). To check
them against the Rust code, run `cargo test -p picr-core --test
json_vectors` from `impl/`. The Python, Go and TypeScript ports check
them with their own tests (`impl/picr-py/tests/test_*_vectors.py`,
`impl/picr-go/vectors_test.go`, `impl/picr-js/test/vectors.test.ts`).

## Randomized differential test

`tools/difftest.sh [seeds] [cases] [first-seed] [steps-per-random-case]` generates random pin
store, negotiation, and offer decode cases in the formats above with
`impl/picr-core/examples/gen_traces.rs`, records what the Rust code
does, and replays them through the Python port
(`impl/picr-py/tests/test_differential.py`), the Go port
(`impl/picr-go/cmd/picr-difftest`), and the TypeScript port
(`impl/picr-js/bin/difftest.ts`). The TypeScript replay runs only with
Node 26 or newer and is otherwise skipped; CI sets
`PICR_REQUIRE_ALL_REPLAYS=1` so a missing Go or Node 26 toolchain fails
the run instead. Every random pin case includes at
least one `export_restore` migration; extra migrations are added
randomly. Pin cases where one purge expires
several records are kept; the simultaneous `Expired` run is
canonicalized as described above. Each case also records a
`time_mode`: `small` keeps times below a few thousand,
`near_u64_max` places `now`, `max_age`, and `last_refreshed` near
2^64 - 1 to exercise the saturating arithmetic and the purge bound,
and `backward` makes the clock step backwards much more often.
Every fifth generated pin case instead uses `edge_values` and an
`edge_mode` label. Edge-value cases are scripted rather than random:
`zero_max_age_rejected` and `zero_capacity_rejected` compare exact
constructor errors; the clock modes hit 0, 1, the u32 and u53
boundaries (including 2^53 + 1, the first positive integer outside
JavaScript's exact Number range), and the end of u64 for `now`,
`last_refreshed`, and `max_age`; `backward_clock` moves time in
reverse; `capacity_one` forces same-peer replacement, new-peer
rejection, and exact-expiry purging in a one-record store;
`floor_min`/`floor_max` compare levels 0 and 5 at equality and one
below; `duplicate_peers` repeats restore entries for one peer,
including inside `export_restore`; `peer_id_extremes` uses an empty
peer id and a peer id over four thousand characters long;
`restore_boundary` checks equality, future times, impossible levels,
and u64 endpoints; and `expiry_exact_boundary` checks one second
before and exactly at expiry. Every fifth generated negotiation case
likewise carries an `edge_mode` label and uses deterministic offers
covering minimum/maximum floors, unknown suite ids 0x0000 and
0xffff, exact 64/65 suite-count boundaries, minimum PQ levels 6 and
255, duplicate boundary suite ids, unknown-suite skipping, and a
verify-time mismatch whose actual suite is 0xffff. Each
`decode` entry has `hex`, `mutation`, and `result`; `mutation` is the
generator's label for the byte-level mutation class, and `result` is
either the decoded offer fields (`version`, `min_pq_level`, and
`suites`) or an `OfferError` object. The decode inputs cycle through
fully random byte strings, single and multiple bit flips in valid
encodings, body and header truncations, trailing bytes, wrong versions,
zero, inflated, and deflated suite-count fields, duplicate suites,
valid suite orders that are not numeric sorted order, an oversized
count prefix without its body, fully materialized 65- and 255-entry
oversized offers, a valid exact 64-entry boundary offer, and out of
range minimum PQ levels. CI runs 20 seeds of 200 cases.

`difftest.sh` enables `gen_traces --properties`. After the mutation
cases it adds the same number of valid `round_trip` offers, cycling
through list lengths 1 to 64. All four ports check the original fields
and exact bytes. The Python replay also checks acceptance against the
§4 layout independently of the Rust result. Omitting `--properties`
when running the generator directly reproduces the old corpus.

In the same mode, each `observe`, `restore`, `reset` and `query` is
followed by `check_pins`. The migration operation already checks both
maps. `tools/check_pin_trace.py` applies §7 to the inputs independently
and checks every resulting map, verdict, restore decision and dialer
query before the language replays. The optional fourth argument fixes
the length of random sequences before adding the map checks. It must
be at least six and leaves scripted cases alone. For example, run
`PICR_REQUIRE_ALL_REPLAYS=1 tools/difftest.sh 1 100 42 128` to replay
seed 42 with 128 steps per random sequence. Set `KEEP_DIFF_TRACES=1`
to keep passing traces. Failed runs always retain their traces.
