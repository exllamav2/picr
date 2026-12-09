# 004: libp2p noiseHFS and transcript-bound security protocol negotiation

Date: 2026-12-09. Sources: libp2p/specs #727, #716, #723, #446;
libp2p/js-libp2p #3761/#3762; libp2p/py-libp2p #1310; libp2p/rust-libp2p #6481.

## 0. Corrections to the brief

Two premises in the task do not match the repositories, and the difference
matters.

1. **Neither spec PR specifies transcript-bound negotiation.** #727 and #716
   are *noiseHFS wire-format* specs: a new hybrid handshake under a new
   protocol ID. Both refuse to solve negotiation. #727: "It cannot be
   mitigated inside this handshake… A general fix belongs to `/noise` rather
   than to this suite." The only artifact containing a transcript-bound
   negotiation design is **py-libp2p #1310**, an implementation PR, not a spec.
2. **#716 is not by royzah, and is not the competing draft of #727.** #716 is
   by `paschal533`, opened 2026-04-28 and closed by its author on 2026-09-18
   in favour of #727. #727 is by `royzah`, still open. #716 is the more
   complete document on downgrade (strict-mode SHOULD, interop matrix); #727
   is the one that would become normative.

Most important finding: **the mechanism PICR is generalising has no normative
spec anywhere**: only prose in a closed PR, code behind an off-by-default flag
in one Python PR, and a recommendation in an unmerged draft's security
considerations.

## 1. Status as of 2026-12-09

| Artifact | What it is | State |
|---|---|---|
| [specs#723](https://github.com/libp2p/specs/issues/723) | Issue: hybrid PQ Noise via HFS | Open |
| [specs#727](https://github.com/libp2p/specs/pull/727) | `noise/pq-mlkem768-hfs.md`, Stage 1A draft | **Open, unmerged**, updated 2026-12-06 |
| [specs#716](https://github.com/libp2p/specs/pull/716) | `noise-pq/README.md`, competing draft | **Closed** 2026-09-18, superseded |
| [js-libp2p#3761](https://github.com/libp2p/js-libp2p/pull/3761) | XXhfs handshake state | Open, draft |
| [js-libp2p#3762](https://github.com/libp2p/js-libp2p/pull/3762) | `noiseHFS()` + strict-mode tests | Open, **draft** |
| [py-libp2p#1310](https://github.com/libp2p/py-libp2p/pull/1310) | XXhfs + **transcript binding** | Open |
| [rust-libp2p#6481](https://github.com/libp2p/rust-libp2p/pull/6481) | XXhfs, off-by-default feature | Open |
| [specs#446](https://github.com/libp2p/specs/pull/446) | Inlined muxer negotiation | **Merged** 2022-12-12 |

Nothing is merged; no implementation is a released default; Go exists only in a
fork. The window the gap analysis worried about is open but shrinking: the wire
format is converging, the security mechanism is not.

## 2. noiseHFS wire format (the transport PICR would bind into)

From #727's diff: `-> e, e1` / `<- e, ee, ekem1, s, es` / `-> s, se`: Noise
`XX` with the HFS modifier.

- `e1`: initiator's ML-KEM-768 encapsulation key, **1184 B**.
- `ekem1`: responder's ciphertext, **1088 B**, then mixes the shared secret.
- Suite: `Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256`.
- Protocol IDs: `/noise-mlkem768-hfs/0.1.0` (spec text), `0.2.0` (JS, Python,
  Nim, Rust interop build), `0.3.0` (Python identity-bound variant).
- Empty-payload sizes: A 1216 B, B 1200 B, C 64 B; B is 1306 B with an Ed25519
  identity payload. A and B each fit one 1460-byte segment at 768.

The identity payload inside message B is unchanged from `/noise`: the libp2p
identity key signs the static X25519 key. Authentication stays classical; only
secrecy is hybridised. That decision later forces the identity-variant hack in
§4.3.

**Version-lock lesson already learned the hard way.** The suite string is
mixed into `h`, so any byte change to it changes every derived key. #716 renamed
`ML-KEM-768` → `MLKEM768` (Noise rev 34 §8.2 forbids hyphens) and the rename was
wire-incompatible; message A is byte-identical because it is cleartext, so the
peers diverge only when the initiator decrypts message B, failing with an AEAD
error that names neither suite nor version. `paschal533` proposed the rule PICR
should adopt outright: protocol ID and suite name are a **matched pair**, and
any suite-name edit MUST bump the protocol ID (specs#727, 2026-10-25).

## 3. The problem shape, as libp2p states it

multistream-select runs in plaintext before any handshake. The dialer sends a
protocol ID; the responder echoes it or answers `na`; the dialer may retry.
There is no authentication. So an on-path attacker rewrites the hybrid ID, the
genuine listener answers `na`, the dialer falls back, and the part that
matters is that **both peers complete a valid, mutually authenticated classical
session.** The downgrade is a *control-flow* attack: the attacker does not
corrupt any handshake bytes, it causes a different handshake to run. That is
why the prologue-binding idea was tried and withdrawn (#727 comment,
2026-09-21): "a successful downgrade runs `/noise` and never reaches the
hybrid handshake code."

`paschal533` demonstrated it against two real js-libp2p nodes and checked four
channels that might have leaked the truth. None do: `connection.encryption` is
local only; the identify protobuf has no encrypter field, only the app-stream
set; the peer store records neither the encrypter nor the Noise static key; and
the two encrypters generate independent static keys that nothing compares.

A reusable audit checklist for PICR: *which observable, after the fact, reveals
the negotiated suite?* In libp2p, none.

## 4. The transcript-binding mechanism (py-libp2p #1310)

### 4.1 Where the list travels

There is **no new negotiation message**. The list rides inside the existing
Noise handshake payload's `NoiseExtensions` protobuf, which is already AEAD-
encrypted under the handshake key with `h` as associated data:

```protobuf
message NoiseExtensions {
  repeated bytes  webtransport_certhashes = 1;
  repeated string stream_muxers          = 2;  // pre-existing, see §7
  optional bytes  early_data             = 3;
  repeated string security_protocols     = 4;  // NEW: this peer's list, its order
  bytes           transcript_sig         = 5;  // NEW: extension variant only
}
```

Fields 4/5 because 3 was taken by a Python-only `early_data`. This is PICR
pattern **P2** in its purest form: the offer is inside the authenticated
handshake payload, so stripping it changes the transcript and breaks the
handshake. Unknown protobuf fields are ignored, which is what makes the
extension variant incrementally deployable.

### 4.2 Canonical encoding

`canonical(protocols)` is, for each identifier in the peer's own preference
order: **uint16 big-endian length ‖ UTF-8 bytes**, concatenated. Order is
significant and never sorted, because the dialer's order decides the outcome.
Limits: 32 protocols, per-protocol `0xFFFF`, whole encoding `4096 B`.

The length prefixes are load-bearing. Plain concatenation makes `['ab','c']`
and `['a','bc']` the same bytes, so a signature valid for one list would be
valid for the other; that pair ships as a cross-implementation vector. PICR's
`I1` should require an injective encoding and name this vector.

### 4.3 Two bindings, with exact signed bytes

**`extension` variant**: a second signature, `transcript_sig` (field 5):

```text
sig = Sign_idkey( b"noise-libp2p-transcript:" || h || canonical(protocols) )
```

**`identity` variant**: folds the binding into the existing `identity_sig`:

```text
sig = Sign_idkey( b"noise-libp2p-static-key:" || s_pub || h || canonical(protocols) )
```

The identity variant is the more interesting one for PICR. Its stated
motivation is *not* the multistream attacker: `paschal533` concedes the extra
signature "adds nothing" there, because a list inside a payload already
AEAD-bound to `h` cannot be altered, reordered, replayed or spliced. The reason
to keep it is that the stock `identity_sig` is **session-independent**: it
covers a prefix plus the static public key and no transcript or nonce. It is a
replayable statement about a long-lived key. Folding `h` in makes the identity
key demonstrably live in this session, which is exactly what a post-quantum
identity key (ML-DSA) needs; otherwise hybrid Noise is PQ-confidential but
still classical-authenticated, and a recovered X25519 static key plus a
replayed signature impersonates the peer for the lifetime of the identity key.
So the binding is **two fixes for one field**: downgrade detection and
static-key-recovery replay resistance.

Cost: `identity` is a flag day. A peer that sends no list signed a different
message and fails at signature verification, *before any mode is consulted*:
`warn` cannot soften it. It therefore requires its own protocol ID (`0.3.0`),
and Python refuses to construct the identity variant on `/noise` at all, because
`/noise` cannot carry a second incompatible meaning.

### 4.4 How `h` is obtained mechanically

The payload must be built *after* the transcript hash reaches its final value
for that message, but `noiseprotocol`'s `write_message` runs the tokens and
encrypts the payload in one call. Python installs a scoped hook on
`symmetric_state.encrypt_and_hash`: it passes a `_DeferredPayload` placeholder,
and when the library reaches the payload it substitutes `build_payload(h)` with
`h` read from the live symmetric state. The hook refuses to nest, removes
itself with `dict.pop` so it cannot mask an in-flight exception, and **raises if
it never fired** rather than shipping the empty placeholder. PICR portability
warning: "read `h` at the point of payload encryption" is one line in a spec and
a library-internals problem in practice; a conforming implementation must **fail
closed** if the hook does not fire. On receive, the hash actually used as AEAD
associated data is captured during decryption, and the last one recorded is the
one the peer signed.

### 4.5 The selection predicate and check timing

The negotiated protocol is **not** transmitted by the binding. Both sides
recompute it:

```text
expected(dialer_offered, listener_supported) =
    first p in dialer_offered that also appears in listener_supported
expected == actual_protocol  →  ok
```

`actual_protocol` comes from local transport configuration, not from the
multistream result; the transport already knows which encrypter it is. So the
check is "does my belief about what we are running match what both signed
offers imply", and it is symmetric in outcome without either side sending the
answer.

Timing is deliberately asymmetric:

- **Listener** checks after message 3, when both payloads are in hand.
- **Dialer** checks after message 2 and **before sending message 3**, so it does
  not put its own payload, or early data into a session it is about to call a
  downgrade.

Modes: `off` / `warn` / `enforce`, default `enforce`. `warn` logs and proceeds.
Crucially, **a binding that is present but malformed aborts in every mode**, and
an `extension` binding with exactly one of the two fields present is treated as
malformed, not as "old peer", since both fields travel under the handshake AEAD, so
an on-path attacker cannot produce the half-state. An *absent* binding is
indistinguishable from an older peer and is never an attack, in any mode.

## 5. Downgrade analysis: what it catches and what it does not

Caught, when both peers implement and enable it:

1. Attacker strips the hybrid ID from the dialer's proposals → recomputation
   from the two signed lists disagrees with the protocol actually running.
2. Attacker forges `na` to the dialer → dialer falls back, recomputes, finds
   the listener did support hybrid → abort.

Not caught:

3. Attacker drops the list itself → "absent binding" case, indistinguishable
   from an old peer.
4. Attacker strips *every* Noise proposal and forces `/tls` → no Noise handshake
   runs, nothing checks anything: "That is the attacker's best move, and
   covering it needs the check in the shared upgrader, where the full offered
   set lives, rather than inside one secure transport."

Also out of scope: protection when only one peer implements it, and the
`_PatternXXWithCerthashes` WebTransport path, which reimplements the handshake
inline and never routes through the helpers, a fail-open by construction.

**Evidence quality.** The first harness flag reported success in every mode
while exercising nothing, because the option went into the wrong constructor
argument and was ignored; only the cross-language run exposed it.

## 6. "Strict mode" is two different things

The brief treats strict mode as a cryptographic mechanism. In libp2p it is not,
and the confusion is worth naming because PICR must not inherit it.

- **Deployment strict mode** (specs#727 SHOULD, js #3762, Python `TransportPQ`):
  configure only `connectionEncrypters: [noiseHFS()]`, so `/noise` is neither
  offered nor accepted: choose connection failure over silent downgrade. It
  **detects nothing**; it is a policy floor with one suite in it. JS tests
  assert the failure is `EncryptionFailedError` ("could not negotiate"). Rust
  initially returned `[hybrid, /noise]` unconditionally with no opt-out, a real
  review finding, now fixed by `Config::with_classical_fallback`.
- **Detection** (transcript binding): cryptographic, catches tampering, needs
  both peers, off by default because it changes the wire format / needs an
  identity variant with its own ID.

They are complementary. Strict mode fails closed on legitimate mixed fleets;
detection preserves mixed fleets but only against attackers who leave the
binding in place. PICR should say so explicitly: "strict mode" in industry usage
now means the weaker of the two.

## 7. multistream-select interaction, and the precedent nobody cites

The predicate is only sound if the signed list equals what was actually
negotiated. multistream-select's rule is: dialer proposes in preference order,
responder echoes or `na`, dialer retries. The recomputation matches exactly
**provided** (a) the dialer advertises its full configured list, in order, and
(b) it stops at the first acceptance. libp2p's upgrader does both. PICR must make
it normative: an implementation that proposes lazily or a subset silently
diverges between the "configured" list in the payload and the "actually offered"
list on the wire, and the check becomes vacuous. Concrete vector:
*offer-set ≠ advertised-set must fail*.

The precedent is [specs#446](https://github.com/libp2p/specs/pull/446), merged
2022: stream-multiplexer selection moved into the security handshake. TLS uses
ALPN; Noise carries `stream_muxers` (field 2) in the same payload, responder list
in message 2 and initiator's in message 3, with "the first item from the
initiator's list that both parties support… if there is no overlap the handshake
MUST fail." Same predicate, same protobuf, already merged, for a different field,
and no anti-downgrade check at all. libp2p has had the *carrier* for P2 since
2022 and only noticed the *security property* in 2026. Good evidence that the
binding pattern, not the transport plumbing, is the missing piece.

## 8. Generalisable vs Noise-specific

| Element | Portable? | Why |
|---|---|---|
| Recompute-and-compare predicate | **Yes, fully** | Needs only both lists and the local "actual". No crypto. |
| List inside an authenticated, encrypted payload (P2) | Yes, conditionally | Needs an extensible authenticated payload: Noise `NoiseExtensions`, TLS extensions/ALPN, RPC metadata. Otherwise P3. |
| Signing `h ‖ list` under the identity key | Yes | Any transport with a transcript hash and an identity key. |
| Folding `h` into the existing identity signature | Yes, high value | Fixes session-independence; needs exclusive transcript access and a new ID. |
| Length-prefixed canonical encoding + caps | **Yes, mandatory** | The `['ab','c']` collision is universal. |
| `off/warn/enforce` + malformed-always-fatal | Yes | Policy taxonomy, not crypto. |
| Reading `h` at payload-encryption time | Noise-specific in form | The requirement (read after tokens, before encryption; fail closed) generalises. |
| HFS `e1`/`ekem1`, ML-KEM-768 slots, 1184/1088 B | **No** | Pure Noise HFS. |
| Protocol-ID/suite-name matched pair | Yes, as an invariant | Any transport hashing a suite name into the transcript. |
| "Absent binding = old peer" | Yes, but it is the residual hole | Make it a named policy state, not silent. |

## 9. Implications for PICR

**9.1 P1 is the wrong shape, and libp2p proves it.** The draft's `PicrSelection`
carries `transcript_hash` and `offer_digest` on the wire, and §5 says P1 "is
libp2p's current approach." It is not. libp2p transmits *neither*: it transmits
the two offers (in the authenticated payload) and **recomputes** the selection.
A claimed suite plus a claimed transcript hash is a post-hoc assertion, and the
draft's V2 vector ("forge `PicrSelection`") is a symptom that the field should
not exist. Demote P1, keep P2, and make the recompute predicate the core. This
removes two fields of attack surface and a class of "hash agrees but semantics
differ" bugs.

**9.2 Downgrade resilience is a control-flow property, not an integrity
property.** The sharpest generalisable lesson: prologue binding, hash
commitments and transcript claims all fail for the same reason: the downgraded
session runs *different code*. This is direct evidence on **P4**: a commitment
scheme in the negotiation layer does not help if the attacker can move the
session to a suite whose implementation never checks it. P4 works only if the
commitment is verified on *every* path, including the weakest, which usually
means a shared upgrader below all suite code. PICR should state this as a design
rule and use it to reject "bind it in the prologue" proposals without
re-deriving it.

**9.3 P2 needs a closure requirement, not just an embedding requirement.** The
check reads *both* lists, so if one side's payload is optional, unknown or
stripped, it degrades to nothing. P2 should require: (a) each peer's full
ordered list in an authenticated message; (b) both directions covered before any
application data; (c) advertised list = actually-offered list; (d) check before
sending anything the peer would regret. libp2p's dialer-side check-before-
message-3 is the pattern to copy.

**9.4 Adopt the identity-fold, and say why.** PICR's open question 2 now has a
concrete answer: transcript coverage inside the AEAD is sufficient for
*downgrade*, but folding the transcript into the identity signature is what
makes the identity key session-live, a prerequisite for PQ authentication and
for resisting static-key-recovery replay. Recommend one signature covering
`transcript ‖ canonical(offers)`, on a dedicated protocol ID.

**9.5 The floor needs an authenticated home; strict mode is not a floor.** PICR's
`floor`/`capabilities`/`policy_epoch` have no analogue in libp2p, and libp2p
shows the failure mode of omitting them: with no authenticated floor the only
policy is "offer exactly one suite", which partitions mixed fleets. The
record-format lesson is that **any negotiation-relevant field must be inside the
signed canonical encoding**, so `floor` should be a field *inside* the signed
offer, not a sibling: a separately transported `floor` is the Terrapin shape.

**9.6 Free conformance vectors.** Adopt with attribution: the
`['ab','c']` / `['a','bc']` collision; the `/noise-interop-phantom/1.0.0`
"both prefer a suite neither runs" control; "offer-set ≠ advertised-set";
Noise→TLS as a *known-fail* vector; and stripping the binding field as the
explicitly-unfixable residual.

**9.7 Strategic read.** Two of the four things PICR proposed to generalise exist
only in a Python PR that is off by default, and the two spec PRs that would make
them normative deliberately scope them out and point at `/noise`. Best and worst
news at once: the vacuum is real and libp2p has said publicly where the fix
belongs, but the first adopter is a research branch, the lifecycle is at Stage
1A, and a simpler competing answer (strict mode) is already shipping. PICR's
differentiator should be what libp2p has not built, namely per-peer floors,
migration state, and the out-of-transport case (P3), rather than a re-derivation
of the recompute predicate.
