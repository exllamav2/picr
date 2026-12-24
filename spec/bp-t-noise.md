# EXPERIMENTAL: BP-T carriage of a PICR offer in the libp2p Noise handshake

**EXPERIMENTAL. Not normative. Not part of draft-v0.2.** This is a
research draft of one way to fill the BP-T gap that draft-v0.2 §6
leaves open for Noise. No libp2p stack on `main` carries a PICR offer
in its Noise payload (see `docs/integration-guide.md`, rows for
rust-libp2p, go-libp2p, js-libp2p and py-libp2p). Nothing here is
proposed upstream. Field numbers, placement and encodings may change
or be dropped without a version bump.

The only end-to-end transport implementation is Go:
`impl/picr-libp2p-go`, through `BindNoiseConstructor`.
`impl/picr-libp2p-rs` has an experimental byte codec and role-aware
verifier for the same carrier, checked against shared conformance
vectors, but rust-libp2p exposes no hook that can place or verify those
bytes at the required point in XX. No other end-to-end stack implements
this profile, and transport carriage remains Go-only.

Scope: the Noise XX pattern, as used by the `/noise` transport
(id 0x001d, draft-v0.2 §3). It does not cover TLS, QUIC, WebTransport
or WebRTC. Draft-v0.2 §5 says a BP-T profile for TLS must define how
`expected` is computed; that is out of scope here.

## 1. Sources

Every fact below is taken from this repository. A search of the repository
for `NoiseHandshakePayload` and `NoiseExtensions` found only research
notes, the draft specs, and the impl READMEs. No libp2p source or
Noise spec text is vendored, so claims about wire layout are quoted
from the notes, not checked against libp2p code.

- Offer encoding: `impl/picr-core/src/offer.rs` (module doc, `encode`,
  `decode`, `validate`) and `spec/draft-v0.2.md` §4.
- Handshake layout and where the payload is authenticated:
  `docs/research/012-rust-libp2p-integration.md` ("Where the offer
  can ride"), `docs/research/014-go-libp2p-integration.md` ("Where the
  offer can ride"), `docs/research/015-js-libp2p-integration.md` §3.
- Stock `NoiseExtensions` fields and the existing `identity_sig`
  prefix: `docs/research/004-libp2p-transcript-binding.md` §4.1 and
  §4.3.
- Absent and malformed binding rules: `spec/draft-v0.2.md` §5 (R3, R4)
  and §§7.2–7.3 (store rules and findings).
- Go implementation: `impl/picr-libp2p-go/bind_codec.go` (carrier and
  decode), `bind_transport.go` (early-data handler and placement),
  `bind.go` (verify) and `bind_verify_test.go` (strip, tamper and
  mismatch cases).
- Shared conformance vectors: `tests/vectors/bp_t_noise.json`, with the
  schema in `tests/vectors/README.md`. The Go conformance runner is
  `impl/picr-libp2p-go/bind_conformance_test.go`.
- Rust codec and verifier: `impl/picr-libp2p-rs/src/bp_t_noise.rs`.
  This is byte compatibility only, not a rust-libp2p transport
  integration.

Message numbering: in Noise XX, message 2 is the responder's and
message 3 is the initiator's (012, "Where the offer can ride").

## 2. Field placement and number

The offer rides in the existing `NoiseHandshakePayload` `extensions`
field, as one new field of `NoiseExtensions`:

```protobuf
// existing, from 012 / 014 / 015
message NoiseHandshakePayload {
  bytes identity_key = 1;
  bytes identity_sig = 2;
  NoiseExtensions extensions = 4;
}

// this profile adds one field
message NoiseExtensions {
  repeated bytes webtransport_certhashes = 1;  // existing
  repeated string stream_muxers = 2;           // existing
  bytes picr_offer = 1561;                     // this profile, EXPERIMENTAL
}
```

**Field number 1561.** libp2p reserves field numbers through 1024 for
registered extensions (020); an unregistered experiment must number
above them. 1561 is derived from the field name:

```text
1561 = 1025 + (first 8 bytes of SHA-256("picr_offer"), big-endian, mod 1023)
     = 1025 + (0xc6106a89878e85dd mod 1023)
     = 1025 + 536
```

Deriving the number from the name keeps it collision-free with other
one-off experiments that follow the same rule, and self-documenting:
the number can be recomputed from the name alone.

v0.2.0-alpha used field 100, below the registration boundary. A peer
on the old number now emits an unknown field: a current receiver reads
the offer as absent (§6), which is an audit event and not a refusal.

Wire tag: field 1561, wire type 2 gives the key 1561 << 3 | 2 = 12490,
encoded as the varint `ca 61`. The tag of `extensions` (field 4,
wire type 2) is `22`.

Carrier (resolved, Q1): the value is the canonical offer bytes of §5,
unchanged, carried as a protobuf unknown field of `NoiseExtensions`
(014 §3, OQ-G1). The Go handler calls `SetUnknown` on go-libp2p's
generated `pb.NoiseExtensions` (`bind_transport.go`, `Send`) and reads the
raw unknown bytes back in `Received`. go-libp2p is not forked and the
proto is not regenerated. The typed field in the block above describes
the wire format only; no code in this repository declares it. A receiver
whose decoder discards unknown fields reads the offer as absent (§6, §8).

## 3. Placement and who sends what

Each side sends exactly its own offer, once, in its own handshake
message. Neither side sends the other's offer back.

| Message | Sender | Payload carries | Verified by | Check timing |
|---|---|---|---|---|
| 2 | responder | responder's `picr_offer` | initiator | on receipt of message 2, before message 3 is written (draft-v0.2 R3) |
| 3 | initiator | initiator's `picr_offer` | responder | on receipt of message 3, after message 2 has already been written |

The initiator can check the responder's offer before it sends anything
it would regret. The responder has already sent message 2 when it
sees the initiator's offer, so its check runs after its own payload is
on the wire. No application data has been exchanged at that point, so
an abort still happens before the first application byte. This
follows from R3 only; draft-v0.2 has no BP-T rule on this point.

Both messages carry the offer in the handshake payload, so the
payload's AEAD protects it (§4). Neither message has a separate
negotiation step.

## 4. Signed bytes

### 4.1 Default variant (the only variant this draft specifies)

**No new signature is added.** The offer is authenticated by the AEAD
that already covers each handshake payload. In the cited stacks the
payload is encrypted with `EncryptAndHash`, which uses the current
handshake hash `h` as associated data (015 §3, 014 "Where the offer
can ride").

The bytes this profile relies on are therefore:

- Authenticated by AEAD (associated data `h`): the serialized
  `NoiseExtensions` bytes inside the payload plaintext. For the
  `picr_offer` field this is the tag, the length and the offer bytes,
  for example `ca 61 08 00 02 03 02 11 ec 00 1d` (§7, transcript T1).
- Signed by `identity_sig`: unchanged from the stock stack. 004 §4.3
  describes the stock signed bytes as the prefix plus the static public
  key:

  ```text
  identity_sig = Sign_idkey( b"noise-libp2p-static-key:" || s_pub )
  ```

  The offer is not in this signature. The stock signature is
  session-independent (004 §4.3), so it does not prove that the offer
  belongs to this session. The AEAD is what binds it.

### 4.2 Experimental identity variant (not specified, Q2)

004 §4.3 describes an identity variant that folds the transcript into
the stock signature:

```text
sig = Sign_idkey( b"noise-libp2p-static-key:" || s_pub || h || canonical(list) )
```

For this profile the candidate would replace `canonical(list)` with
the offer bytes of §5. It is a flag day: a peer that does not sign
this message fails signature verification before any policy state is
read, and it would need its own protocol id (004 §4.3). It is listed
only as an option, not as part of this draft.

## 5. Offer bytes

From `impl/picr-core/src/offer.rs`, all integers big-endian:

```text
u16 picr_version         // MUST be 2
u8  min_pq_level         // 0 to 5
u8  n_suites             // 1 to 64
n_suites x u16 suite id  // preference order, never sorted
```

Rules, as enforced by `Offer::validate` and applied by both encoder
and decoder: the version must be 2; `min_pq_level` must be at most 5;
`n_suites` must be between 1 and 64; no suite id may appear twice;
unknown suite ids are allowed (draft-v0.2 §4, §5). `decode` rejects
truncated input and trailing bytes. It checks `n_suites` before
allocating.

The encoding has no length prefix of its own. The length comes from
the enclosing protobuf `bytes` field.

### 5.1 Noise suite constraint

Noise XX as used by `/noise` runs X25519 only: suite 0x001d, PQ level 0
(`impl/picr-libp2p-go/mapping.go`). Verify (§4.1, draft-v0.2 §5)
therefore needs every honest offer in this profile to meet two
conditions:

- It lists 0x001d.
- Its `min_pq_level` is 0. `Expected` takes the larger of the two
  offers' `min_pq_level` values as the floor (`impl/picr-go/nego.go`).
  Any floor above 0 excludes 0x001d, so `Expected` can never name it and
  the honest handshake aborts.

For a transport offering only stock `/noise`, R2 gives each peer the
list `[0x001d]`. The multi-suite examples test encoding and selection.
They do not add suites to this transport.

For example, with both floors zero, the predicate accepts actual
`0x001d` for initiator `[0x001d, 0x11ec]` and responder
`[0x11ec, 0x001d]`. Only the initiator's order matters. Reversing
the roles in that example selects `0x11ec` and causes a mismatch
against the same actual suite.

## 6. Absent and malformed states

Distinguish an absent carrier, a malformed carrier, a valid offer that
fails verification and a verified exchange. This requires a receiver
that can inspect field 1561. A decoder that discards it cannot tell
whether the sender omitted the field and cannot implement this check.
The integrity claim covers the selected Noise handshake only. It
does not authenticate earlier transport selection.

**`BindingAbsent` (named policy state).** The remote handshake payload
has no `picr_offer` in `NoiseExtensions`, or has no `extensions` field
at all. This is not an error. It is indistinguishable from a legacy
peer (draft-v0.2 R4), so the host:

- does not abort inside the handshake (`bindEDH.Received` returns nil);
- records the session with `binding_verified` false;
- applies the draft-v0.2 §7.2 rules for an unbound session. Those rules
  include two learned-pin checks:
  - `BindingLost` (log by default, refuse under `OnBindingLost` =
    `Refuse`) when the pin recorded a verified binding;
  - `SuiteWeakened` (refuse under the default `OnWeakened` = `Refuse`)
    when the session is below the pin level. A `/noise` session is
    level 0, so a live learned pin above level 0 refuses it by default.
- makes the state visible in its own log or audit entry. Silence is
  not allowed (R4).

Absence alone does not abort the handshake. A global floor or an
authenticated peer's static pin can also refuse the classical suite.
The Go guard records absence in its transport audit queue as one
`TransportAuditBindingAbsent` entry per handshake, also on first
contact, when the pin store itself reports nothing
(`TestBindingAbsentFirstContactIsAudited` in
`impl/picr-libp2p-go/guard_regression_test.go`).

**Why an on-path attacker cannot produce `BindingAbsent`.** The
`picr_offer` sits inside the Noise payload, which the AEAD protects
(§4.1). Changing one byte of a handshake message makes the peer abort
(`bind_verify_test.go`, `faultConn`: the tampered message 2 and message
3 cases). The profile has no separate negotiation step (§3), so no
message can select a handshake that omits the offer. `BindingAbsent`
therefore arises only from a peer that does not send `picr_offer`, such
as a stock Noise or non-BP-T peer.

**Malformed (present but invalid).** The field is present but
`decode` or `validate` fails, for example `n_suites` is 0 (§7). The
host aborts in every policy mode (R4; `DecodeOffer` in
`impl/picr-go/offer.go`). A `picr_offer` or `extensions` field with a
wire type other than length-delimited is also malformed.

**Present and valid but not verified.** The offer decodes, but
`VerifyAs` fails against the suite that ran (§5.1). The host aborts in
every policy mode (`bind.go`, `ErrBindingVerify`).

**Duplicate `picr_offer` (resolved, Q3).** A repeated `picr_offer`, in
one `NoiseExtensions` or across several field-4 entries, is malformed.
The handshake aborts. The offer is not taken as last-value-wins
(`DecodeOfferCarrier` in `bind_codec.go`).

### Standalone codec behavior

The Go and Rust vector runners inspect the full payload. Both codecs
walk fields in order, including every field-4 body. They accept field
numbers 1 through 536870911 and wire types 0, 1, 2 and 5 (varint,
eight bytes, length-delimited and four bytes). Tags, lengths and
varint values use the shortest unsigned base-128 representation of
a u64. A tenth byte above 1 overflows. The readers reject groups,
truncation, overflow, nonminimal varints and lengths beyond the
enclosing field, including for siblings they otherwise ignore.

Only field 1561 directly inside field 4 counts. Both are length-delimited.
The first framing error or duplicate stops the scan before offer decoding.
No occurrence means absent. One empty occurrence is a malformed offer.
A standalone canonical fragment contains one field 4 around one field
1561. A 132-byte offer takes 139 bytes with these wrappers. This bound
does not include other payload fields.

## 7. Hex transcripts

Both transcripts were written by hand from the encoding in §5. The
exact T1 bytes, the T2 absent states, sibling-field handling, size
boundaries, malformed framing and offer cases, and role-aware verify
cases are now machine-readable in `tests/vectors/bp_t_noise.json`. The
Go codec/verifier and the experimental Rust codec/verifier both load
that file and must agree byte-for-byte on valid carriers and exactly on
every recorded absent outcome, carrier error, offer error and verify
outcome.

The transcripts show only the extension bytes. A real
`NoiseHandshakePayload` also contains `identity_key` (field 1) and
`identity_sig` (field 2) before `extensions`, which are elided here.
The first two bytes of each fragment are the tag and length of
`extensions`.

### T1: both offers present

These are two valid **codec** inputs. Together they fail negotiation
with `NoMutualSuite`. The only common suite is X25519 (level 0), below
the responder's minimum of 3. An initiator enforcing §5.1 stops after
message 2, so message 3 below is a separate encoding example. For a
successful handshake see `initiator_honest_x25519` in the shared vectors.

- Responder offer (message 2): `picr_version` 2, `min_pq_level` 3,
  suites `[0x11ec, 0x001d]`.
- Initiator offer (message 3): `picr_version` 2, `min_pq_level` 0,
  suites `[0x001d]`.

Message 2 fragment:

```text
22 0b ca 61 08 00 02 03 02 11 ec 00 1d
```

| Offset | Bytes | Meaning |
|---|---|---|
| 0 | `22` | `extensions` tag: field 4, wire type 2 |
| 1 | `0b` | length of `NoiseExtensions` body: 11 |
| 2-3 | `ca 61` | `picr_offer` tag: field 1561, wire type 2 (varint 12490) |
| 4 | `08` | length of offer: 8 |
| 5-6 | `00 02` | `picr_version` = 2 |
| 7 | `03` | `min_pq_level` = 3 |
| 8 | `02` | `n_suites` = 2 |
| 9-10 | `11 ec` | suite 0x11ec (x25519_mlkem768, level 3, hybrid) |
| 11-12 | `00 1d` | suite 0x001d (x25519, level 0) |

Message 3 fragment:

```text
22 09 ca 61 06 00 02 00 01 00 1d
```

| Offset | Bytes | Meaning |
|---|---|---|
| 0 | `22` | `extensions` tag: field 4, wire type 2 |
| 1 | `09` | length of `NoiseExtensions` body: 9 |
| 2-3 | `ca 61` | `picr_offer` tag: field 1561, wire type 2 |
| 4 | `06` | length of offer: 6 |
| 5-6 | `00 02` | `picr_version` = 2 |
| 7 | `00` | `min_pq_level` = 0 |
| 8 | `01` | `n_suites` = 1 |
| 9-10 | `00 1d` | suite 0x001d (x25519, level 0) |

Suite levels and hybrid flags are from the standard table in
`draft-v0.2.md` §3. The suite ids are the codepoints listed there.

### T2: initiator omits the field (`BindingAbsent`)

Message 2 is the same 13-byte fragment as in T1. This is also a
codec example, independent of the initiator’s verification outcome.

Message 3 contributes no extension bytes. A responder receiving this
payload records `BindingAbsent` for the initiator and follows §6. That
decision says nothing about the initiator's own verification.

### Malformed example (not a breakdown)

`extensions` with a `picr_offer` whose `n_suites` is 0 would be
`22 07 ca 61 04 00 02 00 00`. This is present but invalid: the
decoder rejects it with `NoSuites`, and the host aborts (§6).

## 8. Limits of this draft

- A verified X25519-only exchange says nothing about an earlier TLS
  proposal. The pin store therefore compares it with a learned hybrid
  TLS level like stock Noise, and the default policy refuses it
  (draft-v0.2 §6 and §7.2 rule 3;
  `TestRealTLSHybridPinMakesLaterBoundNoiseRefuse` in the Go guard).
  Before 24 December 2026 the store exempted verified bindings, and
  such a session passed.

- No BP-C fallback. A peer that does not carry the field is handled
  only by the absent-state rules of §6.
- No TLS or QUIC binding. draft-v0.2 §5 requires a TLS BP-T profile
  to define `expected` separately; this draft does not.
- EXPERIMENTAL. End-to-end carriage is Go only: only
  `impl/picr-libp2p-go` places and verifies the field inside a real
  Noise handshake. `impl/picr-libp2p-rs` has a byte-compatible codec
  and verifier, but no upstream hook with which to use them. The
  upstream stacks carry no PICR field (`docs/integration-guide.md`,
  Noise rows).
- The Go `bindEDH.Received` hook sees parsed extensions. It wraps
  the retained unknown bytes in a new field 4 before decoding.
  It cannot validate the original outer framing or discarded fields.
  Full-payload codec tests do not establish that live hook's coverage.
- Unknown-field interop depends on the receiver retaining field 1561.
  - js-libp2p (`@libp2p/noise`) skips unknown fields in its
    `proto/payload.ts` decoder. `remoteExtensions` reaches the wrapper
    but not the final connection. Preserving the field alone would
    still leave the initiator checking too late, after message 3.
  - rust-libp2p (`libp2p-noise` 0.47.0): prost drops unknown fields
    (`src/io/framed.rs:134-139`; prost `encoding.rs:166`), so field 1561
    is lost on decode. The crate exposes no accessor for remote
    extensions and no send hook for them (`src/io/handshake.rs:239-269`,
    `src/lib.rs:113-127`). It has no early muxer negotiation in Noise.
    BP-T transport integration on Rust therefore needs a fork or an
    upstream change: raw unknown-field retention on decode, a `Config`
    setter for the offer, and an `Output` getter. The experimental
    `bp_t_noise` module can encode, decode and verify bytes supplied by
    a caller, but it cannot obtain those bytes at the right time from
    the stock crate. Rust transport integration stays out of scope
    until one exists.
  - Go (`bindEDH.Send` and `bindEDH.Received` in `impl/picr-libp2p-go/bind_transport.go`) is the
    implementation in this repository that carries field 1561.
- One Go test runs a BP-T initiator against a stock Noise responder
  (`TestBindingAbsentFirstContactIsAudited` in
  `guard_regression_test.go`). The tests in `bind_transport_test.go`
  pair two peers of the same kind and compare only the muxer outcome.
  No test runs a stock initiator against a BP-T responder.

## 9. Open questions

- **Q1. Resolved.** The carrier is an unknown field, not a typed field
  (§2). No fork and no proto regeneration. The cost is §8: a decoder
  that discards unknown fields cannot carry the offer.
- **Q2. Resolved: no.** The identity variant of §4.2 is not wanted. The
  payload AEAD already binds the offer to the authenticated static key
  (§4.1), so the variant adds nothing against the attacker of this
  draft. It would cost a flag day and a new protocol id.
- **Q3. Resolved.** A duplicate `picr_offer` is malformed and aborts
  (§6). It is not last-value-wins. The Go codec does this in
  `DecodeOfferCarrier` (`bind_codec.go`).
- **Q4. Resolved.** `tests/vectors/bp_t_noise.json` covers T1, T2
  and the surrounding valid, absent, malformed and verify cases. The Go
  and experimental Rust implementations run the same vectors.
- **Q5. Resolved.** Field numbers through 1024 need a registration
  (020), so the experimental field moved from 100 to 1561, derived
  from SHA-256("picr_offer") (§2). Wire tags stay two bytes, so every
  length bound in §6 is unchanged.
- **Q6. Resolved.** The stock `identity_sig` prefix of §4.1 is
  `noise-libp2p-static-key:` in go-libp2p v0.52.0
  (`p2p/security/noise/handshake.go:24`), libp2p-noise 0.47.0
  (`src/protocol.rs:34`) and py-libp2p 0.8.3
  (`libp2p/security/noise/messages.py:19`). The JavaScript source was
  not checked.
- **Q7. Resolved: only through the findings.** `BindingAbsent` does
  not refuse on its own. The offer travels inside the encrypted
  payload, so a network attacker cannot remove it (§6); absence means a
  peer that does not send it, and refusing that alone protects nothing.
  A host that wants strictness sets a static pin or a refusing
  `OnBindingLost`.
- **Q8. Resolved: no fork.** Rust keeps the codec and verifier in
  `impl/picr-libp2p-rs` and waits for an upstream hook (raw
  unknown-field retention, a `Config` setter, an `Output` getter). A
  fork of `libp2p-noise` for one field would be a security-sensitive
  burden. Until a hook exists, §8 keeps end-to-end Rust carriage out of
  scope. Source: research `picr-research-bpt-rust-js`, not vendored
  here.
- **Q9. Resolved: no JavaScript patch.** With the stock encrypter,
  `remoteExtensions` comes back only after message 3 is written (015
  §3, `performHandshake.ts:41-43`), so a check there cannot run in the
  R3 window before the send. A field-1561 codec patch to
  `@libp2p/noise` would therefore not give strict BP-T. Whether the
  upgrader keeps `remoteExtensions` stays unverified (§8).
