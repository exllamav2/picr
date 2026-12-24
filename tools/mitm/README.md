# PICR active MITM downgrade demonstration

This directory contains a loopback-only proof that PICR detects and refuses
an active transport downgrade after a peer has been pinned at a stronger
suite. The same command also runs the measurement-mode contrast in which
enforcement is off and the same downgrade succeeds. It uses real go-libp2p
and rust-libp2p TCP endpoints, real TLS or Noise handshakes, and a real
multistream-select negotiation. It does not simulate the cryptographic
outcome and it never uses the proxy as a trusted party.

Terminology matters: **guard OFF** in this matrix means enforcement off
through the documented opt-out, `on_weakened = log`. The observer still
runs and emits the same typed `SuiteWeakened` audit event with action
`log`; this isolates the exact consequence of the policy decision. It is
not a claim about a build with the guard code physically removed.
**guard ON** means `on_weakened = refuse`.

The demonstration is a test harness, not a general attack tool. The proxy
listens only on a loopback IP literal, forwards only to the loopback
listener started by the same test case, handles one connection, and exits.
Non-loopback listen or target addresses are rejected before startup.

## How the strip attack works

`multistream_strip.py` terminates only the plaintext outer
multistream-select exchange independently on the two sides:

1. toward the dialer it acts as the listener, rejects `/tls/1.0.0` with
   `na`, and accepts the fallback `/noise` proposal;
2. toward the listener it acts as the dialer and proposes `/noise`;
3. after both sides have independently selected `/noise`, it splices the
   remaining bytes bidirectionally without interpreting them.

The Noise handshake remains end-to-end between the two libp2p peers. The
proxy does not learn Noise or TLS private keys, cannot authenticate as
either peer, and does not modify the authenticated Noise payloads. Its
advantage is only the real network attacker's advantage: it can alter the
unauthenticated security-protocol negotiation before the cryptographic
handshake begins.

Every multistream frame is logged with its full payload hex. Every spliced
chunk is logged with its length and full byte hex. The raw JSONL logs are
kept under `tools/mitm/out/cases/` when the runner is executed.

## Decode robustness

The plaintext parsers are part of the proof surface. They are not general
TLS or multistream implementations: fragmented, coalesced, or malformed
input fails closed without a rewrite. They are tested with exact vectors
and deterministic mutation fuzzing:

```sh
python3 -m unittest tools/mitm/test_decode_robustness.py -v
```

`tests/vectors/clienthello.json` contains 54 TLS ClientHello cases: exact
success rewrites plus malformed, truncated, and oversized handshake inputs
and hybrid/classical key-share length boundaries. X25519MLKEM768 key shares
must be exactly 1216 bytes (an 1184-byte ML-KEM-768 encapsulation key followed
by a 32-byte X25519 public key); X25519 must be exactly 32 bytes; every
standardized key-share size known to the parser is boundary-tested likewise.
Correct-length ML-KEM key bytes are additionally checked through the FIPS 203
modulus rule for their ByteEncode12 representation, including the RFC 10024
hybrid segment order used by each TLS group. This is input validation, not
endpoint key validation: the proxy does not prove ECDH point membership,
perform scalar multiplication, or reject low-order classical public keys;
those checks remain with the terminating TLS endpoint. Duplicate `supported_groups` entries
and key shares that violate `supported_groups` preference order are malformed
inputs, while a valid empty `client_shares` HelloRetryRequest signal is
preserved. Malformed input must raise the typed `ClientHelloError` with an
exact machine-readable `kind`, never an incidental `IndexError` or another
untyped exception.

`tests/vectors/multistream_decode.json` contains 13 multistream frame cases
covering the valid 4096-byte boundary, truncated varints and bodies,
non-minimal and overlong varints, zero-length frames, and oversized lengths.
These raise the typed
`MultistreamDecodeError`. The same test file exhaustively checks every
truncated prefix of the valid hybrid ClientHello vector and `/noise` frame,
then runs 8,000 deterministic ClientHello mutations and 4,000 deterministic
multistream mutations. Accepted ClientHello input must rewrite only to input
that the parser itself accepts again.

## Relation to prior work and strict transport modes

The first cross-language multistream-select downgrade demonstration we know
of is
[`paschal533/pq-noise-artifacts/experiments/downgrade-demo-xlang`](https://github.com/paschal533/pq-noise-artifacts/tree/main/experiments/downgrade-demo-xlang).
That experiment uses js-libp2p and py-libp2p, rewrites the plaintext hybrid
Noise proposal, and refuses the resulting downgrade through transcript
binding. This harness does not claim to be the first multistream-select
strip. Its distinct evidence is different: stock rust-libp2p and go-libp2p
endpoints negotiate real TLS X25519MLKEM768 (`0x11ec`) in both directions,
an active proxy forces end-to-end classical Noise after a pin exists, and
PICR detects that change at the application layer from per-peer evidence.
The matrix also measures the two boundaries that the cited transcript-binding
demo does not: first contact under the attacker and a legitimately
classical-only peer.

[rust-libp2p#6854](https://github.com/libp2p/rust-libp2p/pull/6854) is
merged upstream but unreleased in the rust-libp2p release line used by this
harness. It adds a strict rust-libp2p TLS mode, `require_post_quantum`, which
offers and accepts only X25519MLKEM768. Deployments that can require
post-quantum TLS should use that direct transport control; it already
refuses classical sessions. PICR targets the deployments that cannot make
that hard cutover and must keep a classical fallback for interoperability
while still detecting a peer that regresses after stronger evidence exists.

## Cases

`tools/mitm/reproduce.sh` is the canonical one-command entry point. It
delegates to `tools/mitm/run.sh`, which builds the Go and Rust interop
helpers and runs the complete matrix. All helpers are configured with TLS
preferred and Noise available (`auto` mode) except where a case says
otherwise.

| Case | Expected result |
| --- | --- |
| `control` | 20 direct runs in each direction. TLS is selected, suite `0x11ec` (X25519MLKEM768) is observed, a level-3 pin is learned, findings are empty, verdict is `Accept`, and both helpers exit 0. |
| `strip-guard-off` | Measurement-mode contrast. The pin learned by control run 1 is restored, enforcement is off (`--on-weakened log`), and the connection goes through the same strip proxy. Noise is selected, suite `0x001d` is observed, the dialer emits exactly `SuiteWeakened{pinned:3,actual:0}` with action `log`, verdict is `Accept`, the muxer/application path is reached, and both helpers exit 0. The learned pin remains at level 3 because the weak session does not refresh it. |
| `strip` | Guard-on enforcement case. The same restored pin and strip proxy are used with `--on-weakened refuse`. Noise is selected, suite `0x001d` (X25519) is observed, the dialer emits exactly `SuiteWeakened{pinned:3,actual:0}` with action `refuse`, verdict is `Refuse`, no `SuiteChanged` event fires, the connection fails during security upgrade before muxer establishment, and the dialer helper exits 2. |
| `tls-tamper` | Negative proof. The proxy accepts TLS but rewrites the ClientHello to remove hybrid key shares and hybrid entries from `supported_groups`, including `0x11ec`. TLS 1.3 transcript integrity prevents a successful classical downgrade: the endpoints derive inconsistent handshake state and the handshake fails with rustls `DecryptError` or Go `tls: bad record MAC`. PICR observes no completed session, emits no verdict, and the harness helper exits 0 after reporting the failure. This case must not be described as a downgrade. |
| `first-contact-under-mitm` | With no prior pin, the same strip proxy produces an accepted level-0 Noise session, suite `0x001d`, no pin, no finding, and exit 0. This is the documented trust-on-first-use limitation of the pin store. |
| `first-contact-checked` | The same first contact under the same strip proxy, but both helpers run the experimental negotiation check of [`spec/bp-c-libp2p.md`](../../spec/bp-c-libp2p.md) (`--negotiation-check`). Both peers refuse the Noise session with the reason that both support `/tls/1.0.0`, and both helpers exit 2. The pin store never sees the session, so there is no suite, no finding and no pin. |
| `classical-only-control` | 20 direct TLS runs against a Go listener started with `GODEBUG=tlsmlkem=0`, making its TLS stack classical-only in practice. Suite `0x001d` is accepted at level 0 with no pin and no alert. This measures the false-positive behavior for a legitimately classical peer. go-libp2p does not expose a per-transport `CurvePreferences` knob for this helper; the Go runtime setting is the process-wide mechanism, and the completed-session evidence proves the peer really negotiated X25519. |

The strict refusal exit code is part of the interop helper contract:

- `0`: the helper completed and printed its summary. This includes accepted
  sessions and non-PICR handshake failures reported as data.
- `2`: PICR refused the authenticated session.
- `1`: helper usage, startup, timeout, or unexpected runtime failure.

`helper_exit` in `results.json` is the dialer's exit code. In the `strip`
and failed-TLS cases the listener correctly remains in its accept loop
because no muxer-level connection is established. The harness leaves a
fixed one-second proof window for a contradictory listener success, then
terminates that waiting listener. A negative `listener_exit` in those cases
therefore records the harness termination, not a listener crash.

The runner writes machine-readable results to
`tools/mitm/out/results.json`. Each case includes the required fields
`case`, `direction`, `suite`, `level`, `findings`, `actions`, `verdict`,
and `helper_exit`, plus normalization and debugging fields. The expected
verdict, suite, level, findings, security protocol, and helper exit are
recorded in `expected_*` fields, and the principal comparisons are repeated
as explicit machine-readable objects in `assertions`. The top-level
`guard_contrast` array additionally asserts, for each direction, that the
same weakening finding is action `log`/accepted with enforcement off and
action `refuse`/refused with enforcement on. Per-process stdout, stderr,
commands, and exit codes are written under `tools/mitm/out/cases/`. The CI
workflow uploads this output directory as the `picr-mitm-results` artifact.
The output directory is generated data and is not committed.

## Running

From the repository root:

```sh
./tools/mitm/reproduce.sh
```

`reproduce.sh` takes no arguments and uses the same default acceptance
matrix as CI. `run.sh` remains the implementation entry point used by CI;
the wrapper exists so documentation can name a stable reproduction command.

The full default matrix is 70 cases: 20 control runs in each direction,
two measurement-mode strip attacks with enforcement off, two strict strip
attacks with enforcement on, two TLS tamper proofs, two first contacts
without and two with the negotiation check, and 20 classical-only controls.
A successful run prints one `PASS strip-guard-off-...` line and one
`PASS strip-guard-on-...` line in each direction, followed by explicit
`PASS guard-contrast-...` lines.

The runner passes a 30-second timeout to each helper. This limit
applies to one invocation. Allow extra time for the build and the
remaining cases.

Useful environment overrides for debugging:

```sh
PICR_MITM_RUNS=1 ./tools/mitm/reproduce.sh
PICR_MITM_OUT_DIR=/tmp/picr-mitm-out ./tools/mitm/reproduce.sh
CARGO_TARGET_DIR=/tmp/my-picr-target ./tools/mitm/reproduce.sh
```

Do not use a reduced `PICR_MITM_RUNS` result as milestone acceptance; the
acceptance value is the default 20.

## Determinism and keys

The runner uses a fixed test seed label,
`picr-mitm-fixed-identities-v1`, to derive deterministic Ed25519 peer
identity keys for the loopback helpers. Those keys are written only to the
runner's temporary directory. They are not credentials and are never used
outside the test processes.

TLS and Noise ephemeral key exchange randomness remains fresh on every
handshake. That is intentional: fixing ephemeral handshake randomness would
make the test less representative and would be inappropriate for real
cryptographic endpoints. The fixed seed covers the test matrix and peer
identities, not the ephemeral secrets.

## What this proves and what it does not prove

This proves the enforcement consequence on the detect-on-change path:
after a live level-3 X25519MLKEM768 pin exists, a level-0 Noise session
forced by the active network attacker but still authenticated end-to-end
between the two peers produces the same `SuiteWeakened{pinned:3,actual:0}`
evidence in both policy modes. With enforcement off (`log`) the downgrade
is accepted and reaches muxer/application use; with enforcement on
(`refuse`) it is closed during the security upgrade before muxer or
application use.

The pin store gives no protection on first contact. For it, a peer with no
prior pin that only ever negotiates classical Noise is indistinguishable
from a legitimate classical-only peer, so it accepts the session at level 0
without an alert. That is the intended TOFU boundary documented in
`docs/threat-model.md`.

`first-contact-checked` shows that the experimental negotiation check closes
this gap for the choice between TLS and Noise when both peers run it. The
peers tell each other inside the Noise session that they support TLS, and the
proxy can neither read nor change that. When only one peer runs the check,
the attack still succeeds. [`tools/interop`](../interop/README.md#negotiation-check)
runs both situations between all four implementations.

It also does not prove that rewriting a TLS ClientHello is a viable
downgrade. The TLS tamper case is present precisely to show the opposite:
TLS 1.3 authenticates the transcript, so the rewrite destroys the handshake
before any authenticated session exists for PICR to measure. In TLS 1.3 the
visible failure can occur while decrypting the encrypted handshake flight,
before Finished processing, because the handshake keys themselves depend on
the divergent transcript. Both that earlier decrypt failure and a Finished
verification failure are transcript-integrity failures, and neither is a
downgraded session.
