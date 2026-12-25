# 020. Noise binding decisions and the limits of the existing hooks

Research proposal, 22 December 2026, against `ab2d248`. Covers
[Noise §9](../../spec/bp-t-noise.md#9-open-questions). The draft is
experimental. No upstream allocation, new protocol id, transport patch
or change to the shared bytes is made here.

**Two blockers for deployment.** The libp2p registry has an experiment
range and field 100 is outside it. Also, the draft requires an initiator
check before sending message 3. A callback returning extensions after
the handshake cannot satisfy it. The upstream early-data rules need
reconciliation with such a check before calling this a standard profile.

## Scope shared by the questions

Assume stock Noise XX, verified libp2p identities, correct transport
cryptography, serialized store access and no application data before
admission. A network can affect route selection before Noise, force
retries or withhold connections. It cannot change an authenticated payload
and leave the same successful handshake. A peer can supply absent, odd or
inconsistent extensions. A legitimate stack might skip unknown fields or
merge repeated fields before the profile sees them. A name shared by
mixed replicas makes an outage plausible even without interference.

Only the fixed `/noise` suite X25519 (`0x001d`, level 0) is in scope.
A narrow check of those offers cannot clear a prior choice between
hybrid TLS and Noise. See [019 Q2](019-pin-policy-choices.md) for the
bound-classical exception, which ended on 24 December 2026 (draft v0.2
§7.2 rule 3). An operator requiring cross-transport
continuity needs an independent floor check on every route, including a
verified Noise route. No stronger claim follows from the signature,
the carrier or the number of implementations decoding it.

## Q5. Is field 100 appropriate?

**Freeze 100 for the existing lab vectors. Use a coordinated number
above 1024 for a new experiment.** The controlling namespace is the
[libp2p Noise extension registry](https://github.com/libp2p/specs/blob/d017f46a3a526d13a6f15fcec023176b77bb0ee8/noise/README.md#L290-L302).
It permits experiments **above** 1024 and requires registration before
deployment for numbers through 1024. This includes 100 and 1024. The
[schema](https://github.com/libp2p/specs/blob/d017f46a3a526d13a6f15fcec023176b77bb0ee8/noise/README.md#L219-L231)
uses 1 and 2 inside field 4. [Python also uses 3](https://github.com/libp2p/py-libp2p/blob/07b81c42e867aa8cd996ac17add6467e6244a8a9/libp2p/security/noise/pb/noise.proto#L4-L12).
Field 100 being absent from these schemas provides no allocation.

The [proto2 guide, Assigning Field Numbers](https://protobuf.dev/programming-guides/proto2/#assigning)
permits positive numbers up to 536,870,911 subject to restrictions.
19,000–19,999 are reserved for protobuf itself. This is **unavailable**
to application experiments. The guide provides no general private-use
block. A message named `NoiseExtensions` does not by itself declare a
protobuf extension range.

| Option | Consequence |
|---|---|
| Keep 100 beyond the lab | No byte migration but no allocation. A later typed field can consume the unknown bytes or present unrelated bytes as an offer. Either absence or an honest abort is possible. |
| Change the constant in place | Old receivers can silently treat the new field as absent, even when the new sender expects enforcement. Existing vectors cease to describe those peers. |
| Emit both | Two single-number readers can verify different offers. A dual reader cannot allow duplicates safely. A collision with an unrelated typed field remains possible. |
| Version the experiment and coordinate one number per sending mode | Requires receiver and sender rollout, new fixtures and mixed-version tests. No new byte of tag overhead is needed for numbers 1025–2047. |

For example, **1500 is illustrative, unallocated here**. Its length-delimited
key encodes as `e2 5d`, the same length as `a2 06` for 100. Inventory
all participating schemas and obtain agreement before using a number.
Do not infer that another organization's experiment uses the same format.
For a closed transition, deploy readers first in that scope, permit
exactly one occurrence across both recognized tags and **all** field-4
containers, and reject malformed or ambiguous combinations. Send only
one tag, selected by trusted configuration or authenticated mode. Pin or
require the intended mode where legacy absence is unacceptable. Retire
dual reading after the fleet moves. If tag 100 can have another meaning,
isolate old and new modes instead of dual reading. Coordinate a stable
registry assignment before broader deployment. The example is not a
request for registration.

## Q6. What exactly does the identity signature cover?

**Keep the stock input byte for byte.** The
[handshake payload definition](https://github.com/libp2p/specs/blob/d017f46a3a526d13a6f15fcec023176b77bb0ee8/noise/README.md#L233-L247)
and these primary sources agree on the prefix and concatenation.

| Implementation inspected | Evidence |
|---|---|
| go-libp2p v0.52.0 | [Prefix](https://github.com/libp2p/go-libp2p/blob/v0.52.0/p2p/security/noise/handshake.go#L24), [builder and verifier](https://github.com/libp2p/go-libp2p/blob/v0.52.0/p2p/security/noise/handshake.go#L219-L279) use the local and remote static public bytes respectively. |
| libp2p-noise 0.47.0 | [Rust construction](https://github.com/libp2p/rust-libp2p/blob/7171dce2f90c05ba7892d4ba926abb1881db27c7/transports/noise/src/protocol.rs#L34-L94) and [verification](https://github.com/libp2p/rust-libp2p/blob/7171dce2f90c05ba7892d4ba926abb1881db27c7/transports/noise/src/io/handshake.rs#L102-L117). |
| @libp2p/noise 17.0.13 | [JS signing, verification and byte builder](https://github.com/libp2p/js-libp2p/blob/63d7793a20736215101ecf0449e9cc721844826b/packages/connection-encrypter-noise/src/utils.ts#L17-L74). |
| py-libp2p at 07b81c4, additional source check | [Prefix](https://github.com/libp2p/py-libp2p/blob/07b81c42e867aa8cd996ac17add6467e6244a8a9/libp2p/security/noise/messages.py#L19) and [shared input helper](https://github.com/libp2p/py-libp2p/blob/07b81c42e867aa8cd996ac17add6467e6244a8a9/libp2p/security/noise/messages.py#L230-L253). |

The input is UTF-8 `noise-libp2p-static-key:` including the colon, no
terminator, followed by the raw Noise static public key. For a 32-byte
key this is 56 bytes. It excludes the serialized identity key, offer and
handshake hash. Substituting a different prefix, a protobuf key wrapper
or extra bytes on just one side fails stock verification. Relaxing
verification on mismatch would destroy the identity precondition.
This is a byte-compatibility answer with no API or migration cost. It
does not imply the static key must be reused, or that the signature
alone proves anything about a particular session.

## Q2. Add a new identity signature?

**Keep the existing signature and use authenticated XX payloads for
session binding.** Under the stated threat, a second signature is not
needed to check the two actual offers. [Noise §§5.2–5.3](https://noiseprotocol.org/noise.html#the-symmetricstate-object)
describes encryption with the current handshake hash as associated data
when keyed. The [libp2p XX pattern](https://github.com/libp2p/specs/blob/d017f46a3a526d13a6f15fcec023176b77bb0ee8/noise/README.md#L254-L288)
places the two payloads in messages 2 and 3. Verify identities and both
offer views on this connection. Discard tentative results on any failure.
The responder sends message 2 before authenticating the initiator. Keep
its offer free of secrets or per-peer information it cannot yet authorize.

- **Rely on the stock signature alone.** No deployment cost, but the same
  static key can accompany different offers. The signature input omits
  the changing bytes. A detached copy cannot evidence either offer.
- **Replace the signed input as in draft §4.2.** Stock peers reject it.
  A separate protocol would have to fix role, domain, the exact transcript
  checkpoint before signing and unambiguous bytes. Signing a transcript
  that already includes the signature would be circular. A forced retry
  to stock would still require fallback policy. This adds a new protocol
  and migration without covering earlier omitted choices.
- **Add an optional second signature.** A legacy path can still omit it
  unless separately required. Additional bytes, signing, parsing and
  verification need an independent requirement such as transferable
  evidence. None is established by the local admission goal.
- **Use the stock payload protections.** No signature change. Dropped
  fields, an unprotected pre-Noise decision or a check after application
  release still invalidate broader claims. Signing more bytes inside the
  same selected path does not repair those integration limits.

## Q7. Should absence alone refuse?

**Retain named absence and ordinary findings for interoperable mode.
Require a verified binding explicitly for provisioned strict services.**
Do not make absence a universal hard failure or count it as malformed.
A mixed fleet will otherwise lock out stock peers on first contact.
Conversely, accepting every absence regardless of findings defeats
existing strict policy. A network can keep steering to a different,
legacy route. Even perfect in-message integrity cannot resolve that.

| Input to a capable receiver on known `/noise` | Decision |
|---|---|
| Absent, no history, default policy | Record profile absence, observe unbound level 0. Accept if no other veto. |
| Absent, live binding-only record | `BindingLost` logs by default, refuses if configured. Plain classical never refreshes. |
| Absent, positive live level | `SuiteWeakened` refuses by default, independent of binding. A binding latch can add a second finding. |
| Absent, expired record | Historical findings are best effort and log only. Positive static or global floors still refuse. |
| Present, bad encoding, duplicate or failed selection | Abort before learning in every mode. Never retry as legacy. |
| No reliable extension visibility | Cannot assert true absence. Exclude this integration from strict service. This is distinct from a transport unable to report its suite. |

Strict binding from first contact needs an independent policy gate.
Setting only `on_binding_lost=Refuse` cannot create history. A static PQ
floor above zero excludes all current Noise, even verified Noise.
Deploy strict binding only after checking both roles, all replicas and
fallback transports. Persist the policy across reset and restart.

**Audit objection.** The [Go handler](../../impl/picr-libp2p-go/bind_transport.go)
tracks absence internally. [Transport observation](../../impl/picr-libp2p-go/transport.go)
passes a verification boolean and the [guard](../../impl/picr-libp2p-go/guard.go)
queues store events. First-contact unbound X25519 can emit none.
Consequently one cannot reconstruct draft §6 absence from that queue.
Add a distinct adapter-level observation for a capable receiver, including
role, path, verified identity when available, time and action. Distinguish
unknown suite and unsupported instrumentation from omission. An
accepted-session counter cannot substitute. This is proposed new
observability, not a claim about an existing public event.

## Q8. What should Rust implement?

**Prefer a narrowly specified upstream hook. Keep codec-only support
until timing and visibility are available.** A long-lived fork could
move verification but takes ownership of security updates and interop.
A getter after completion is cheaper and too late for the initiator.
A prologue change requires both peers to know the same bytes in advance
and changes interoperability. It cannot substitute for receiving distinct
offers during XX.

In locked libp2p-noise 0.47.0 the
[schema](https://github.com/libp2p/rust-libp2p/blob/7171dce2f90c05ba7892d4ba926abb1881db27c7/transports/noise/src/generated/payload.proto)
has only fields 1 and 2 inside extensions.
[Framing](https://github.com/libp2p/rust-libp2p/blob/7171dce2f90c05ba7892d4ba926abb1881db27c7/transports/noise/src/io/framed.rs#L122-L141)
decodes decrypted bytes immediately. Prost 0.14.6 routes unmatched
tags to [skip_field](https://github.com/tokio-rs/prost/blob/894f4a7f9c41f1afb8455fb6e521c067815f608d/prost-derive/src/lib.rs#L186-L193),
which [advances the buffer](https://github.com/tokio-rs/prost/blob/894f4a7f9c41f1afb8455fb6e521c067815f608d/prost/src/encoding.rs#L166-L199).
[Receiving identity](https://github.com/libp2p/rust-libp2p/blob/7171dce2f90c05ba7892d4ba926abb1881db27c7/transports/noise/src/io/handshake.rs#L228-L270)
stores parsed data. Crucially, [outbound XX](https://github.com/libp2p/rust-libp2p/blob/7171dce2f90c05ba7892d4ba926abb1881db27c7/transports/noise/src/lib.rs#L188-L222)
sends identity **before** calling [finish](https://github.com/libp2p/rust-libp2p/blob/7171dce2f90c05ba7892d4ba926abb1881db27c7/transports/noise/src/io/handshake.rs#L102-L144),
where the static-key signature is checked. Raw retention, a setter and
an output getter alone would therefore still miss a required decision.

A future hook needs all of the following.

1. Accept a bounded, immutable local offer per attempt. Retain raw
   occurrences including all outer wrappers until the profile has
   checked framing, multiplicity and the exact bytes. Preserve stock
   identity, certificate hash and muxer handling.
2. Permit side-effect-free rejection between receiving message 2 and
   writing 3. Prefer checking the responder's identity and expected peer
   first. This requires moving or exposing checks now in `finish`.
   A provisional parse before authentication may reject bad input, but
   cannot authorize learning or disclosure to a claimed identity.
3. Check message 3 at the responder before exposing the channel.
   Only publish proof after successful authentication and completion
   for that connection. Any error closes the attempt with no pin changes.
   Preserve pre-dispatch refusal and never pass tentative evidence to
   application code.

The [Go handshake](https://github.com/libp2p/go-libp2p/blob/v0.52.0/p2p/security/noise/handshake.go#L74-L142)
has the useful callback order. But the
[upstream early-data text](https://github.com/libp2p/specs/blob/d017f46a3a526d13a6f15fcec023176b77bb0ee8/noise/README.md#L174-L208)
restricts in-handshake processing by Noise and defers external exposure.
The registry delegates extension semantics. That leaves a standards
question about a dedicated internal, reject-only validation hook.
A working implementation is insufficient evidence of upstream permission.
Resolve that boundary before standardization or design a distinct profile.
No upstream request has been made.

## Q9. Is a JS field patch enough?

**No. Defer a standalone codec patch. Pair raw validation with handshake
hooks if the profile proceeds.** A wrapper can instrument completion,
but cannot undo message 3. A generic generated singular bytes field can
also lose duplicate information. A complete change needs maintained
schema and generated-code updates, early abort callbacks, per-session
evidence transfer, and the same integration controls as Rust.

- The [17.0.13 codec](https://github.com/libp2p/js-libp2p/blob/63d7793a20736215101ecf0449e9cc721844826b/packages/connection-encrypter-noise/src/proto/payload.ts#L19-L70)
  writes only the stock fields and skips unknowns. The stock decoder
  maps a valid offer, a malformed offer body and duplicate offer cases
  to the same extensions as an empty container. This is normal legacy
  behavior. A patched receiver claiming support must see those distinctions.
- In [performHandshake](https://github.com/libp2p/js-libp2p/blob/63d7793a20736215101ecf0449e9cc721844826b/packages/connection-encrypter-noise/src/performHandshake.ts#L27-L86)
  the initiator validates the responder payload at line 38 and writes
  message 3 at line 42. A rejecting hook belongs between them. The
  responder can check after line 82 before returning. Capture raw
  occurrences before decoding loses them.
- The [encrypter](https://github.com/libp2p/js-libp2p/blob/63d7793a20736215101ecf0449e9cc721844826b/packages/connection-encrypter-noise/src/noise.ts#L88-L154)
  returns `remoteExtensions` after the handshake. The 3.5.6 upgrader
  [spreads both results](https://github.com/libp2p/js-libp2p/blob/5e7fd42300cff23673645606a99c767e04890d2e/packages/libp2p/src/upgrader.ts#L410-L449)
  but [selects only connection, peer, protocol and muxer](https://github.com/libp2p/js-libp2p/blob/5e7fd42300cff23673645606a99c767e04890d2e/packages/libp2p/src/upgrader.ts#L295-L312)
  in the common path. It does **not** carry the extensions forward
  there. An encrypter wrapper can consume completed proof before this
  point if the handshake itself did the timely check.

## Controls for the resolved questions

- **Q1, unknown fields.** Preserve the current experimental codec.
  The Go path uses `SetUnknown` and `GetUnknown` and reconstructs an
  outer container after the stock decoder. This does not expose the
  original outer wire bytes. A raw codec test cannot certify all the
  same errors at that transport boundary.
- **Q3, duplicates.** Keep rejection across all wrappers. Standard
  [protobuf merge semantics](https://protobuf.dev/programming-guides/encoding/#last-one-wins)
  can normalize repetitions. Check before lossy conversion.
- **Q4, shared vectors.** Keep the [existing corpus](../../tests/vectors/bp_t_noise.json).
  T1 is a valid **codec** example. Paired for verification, the only
  common suite is level 0 and the responder minimum is 3. Both roles
  get `NoMutualSuite`. An initiator performing R3 would not send that
  third message after seeing message 2. T2 demonstrates absence from
  the receiver's perspective. A positive pair uses floor 0 and only
  `0x001d` on both sides. A future editorial change should label these
  scopes explicitly without changing the bytes.

## Reproduction and limits

Run from the repository root. Python 3.11+ needs no installed packages.
The optional Node probe needs the JS guard's locked dependencies. It
accepts a path to an existing `node_modules` as its first argument.

```sh
python3 -B docs/research/check_noise.py
node docs/research/check_noise_js.mjs
```

[Python controls](check_noise.py) recheck T1 and the positive pair in
both roles against the core, enumerate 85 occurrence lists of length
0–3 over two tags and two validity states, and test 32 absent-session
cases against the store (11 accepted). Of 120 permutations of five
initiator events, three meet the modeled ordering constraints and only
one checks identity before the offer. No post-finish-only check passes.
The occurrence and ordering models assume framing and abstract the
cryptography. They are independent of the two carrier implementations.

[JS probes](check_noise_js.mjs) ran on Node 26.13.1 with the versions
above. They exercise the actual signature input helper with sample
bytes, four carrier cases and a muxer control. They feed synthetic
encrypter results into the real upgrade step and intercept connection
creation in each direction. The marker getter is never read. This
isolates the common upgrade boundary. It is not a live handshake test.
They ran again on 25 December 2026 with `@libp2p/noise` 17.0.16 and
libp2p 3.6.2, with the same result: the source of the Noise package and
the upgrader have not changed between these versions. The script asks for
the two newer versions.

Before claiming an integrated second stack, require real paired tests
in both directions with a valid peer and a stock peer, malformed and
duplicate fields across wrappers, rejection before the initiator writes
3, responder rejection before dispatch, failed identity after provisional
parsing, unchanged pins on abort, preserved muxer negotiation and the
cross-transport floor control above. None of those integrations or a
new wire format is implemented by this note.
