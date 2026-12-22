# picr-libp2p-py

An experimental downgrade guard for py-libp2p, built on the `picr` package
(`impl/picr-py`). It implements the cross-session half of PICR (spec
draft v0.2 section 7): for each authenticated peer ID it remembers the
highest post-quantum level that peer has actually run with us, and
whether it has ever bound its offer into the handshake. A later unbound
session below the learned level is refused by default. A reported suite
the registry does not know counts as level 0, so it is refused as weakened
against a live pin under the default policy; its `SuiteUnknown` finding is
logged unless `on_unknown_suite` is tightened. Binding-loss findings are
logged unless `on_binding_lost` is tightened. A group the transport cannot
report at all (a QUIC or `/tls/1.0.0` session with no group reported) is unobservable: it is
not refused as weakened, never creates or raises a pin, and still fails a
static pin or the global floor.

The guard is pure picr plus a protocol-id mapping; it does not import
libp2p. The py-libp2p wrappers live in `picr_libp2p/adapter.py` and
`picr_libp2p/quic.py`. They duck-type the secure connection, QUIC
transport, and QUIC connection, so they also need no libp2p import of
their own.

## Layout

| Path | What |
|---|---|
| `picr_libp2p/guard.py` | `DowngradeGuard`: owns a `picr.PinStore[str]` keyed by peer ID string, plus the libp2p protocol id to PICR suite id mapping. `before_dial()` returns a `DialAdvice` with `required_pq_level` and `binding_expected`; `after_handshake()` feeds a completed session to `PinStore.observe` and returns the picr `Outcome` (verdict plus audit events). `check_offers()` runs `verify_as()` when a transport carries both offers; `has_binding_profile()` says which transports that predicate is defined for. |
| `picr_libp2p/adapter.py` | `GuardedUpgrader`: wraps a `TransportUpgrader`, observes every upgraded security session, closes the conn and raises `DowngradeRefused` on `Verdict.Refuse`, and raises `OfferVerificationFailed` when carried offers fail `verify`. `install(swarm, guard)` puts it in place. |
| `picr_libp2p/quic.py` | QUIC observation and aioquic negotiated-group capture. `install(swarm, guard)` always wraps `Swarm.add_conn`, whatever is registered at install time, so recognized QUIC connections are observed before swarm registration and application stream dispatch. |
| `tests/` | `unittest`, stdlib only. `test_guard.py`, `test_quic.py`, and most of `test_adapter.py` need nothing but `picr`. The `test_adapter.py` cases that need a real verifiable TLS certificate, `test_integration.py`, and `test_quic_integration.py` (real in-process py-libp2p hosts) are skipped when libp2p cannot be imported. |

## Running the tests

```sh
cd impl/picr-libp2p-py
python3 -m unittest discover -s tests -v
```

The tests import `picr` by `sys.path` from the sibling `impl/picr-py`
directory, the same way `impl/picr-py/tests/common.py` does. That is a
local-development arrangement only: the package metadata declares the
exact `picr==0.2.0a0` alpha dependency needed by a published artifact.
With only the stdlib, `test_integration.py` and `test_quic_integration.py` report
`skipped 'py-libp2p not installed'` or the QUIC dependency skip. To run
them, install the tested py-libp2p and aioquic releases into a venv
and run with that python:

```sh
uv venv --python 3.12 venv
uv pip install --python venv/bin/python libp2p==0.8.3 aioquic==1.9.3
venv/bin/python -m unittest discover -s tests -v
```

With Python 3.12 and cryptography 51.0.1, this runs the real
in-process Noise and QUIC tests. The QUIC test skips if the
cryptography backend lacks ML-KEM. The guard counts pin-store
verdicts, so a separate adapter refusal after `Accept` can still
contribute to `accepted`.

## How it hooks in

`GuardedUpgrader` replaces `swarm.upgrader`. `Swarm` only calls
`upgrade_security` and `upgrade_connection` on it, so that part is one
line of surgery inside `install()`. After `upgrade_security` returns,
the muxer upgrade (and so all application data) has not happened yet;
that is the window spec section 5 requires `verify` and `observe` to
run in.

### QUIC hook

QUIC does not pass through `TransportUpgrader.upgrade_security`: it is
already authenticated and multiplexed when the swarm sees it. py-libp2p
verifies the libp2p peer identity on the QUIC certificate inside
`QUICConnection.connect()`, before outbound dial returns and before the
inbound listener invokes the swarm handler. Both paths then converge in
`Swarm.add_conn`. `install()` always wraps that single point, so a QUIC
transport registered after `install()` is observed too; only non-QUIC
connections pass through unobserved. A refusal closes the QUIC connection
before the original `add_conn` creates and starts a `SwarmConn`, so no
application stream is dispatched.

aioquic 1.9.3 supports X25519MLKEM768 (`0x11ec`) and prefers it by
default when the cryptography backend has ML-KEM. It does not expose the
negotiated group in public post-handshake state. The prototype therefore
uses process-wide monkeypatches on private aioquic TLS methods and
records only the group whose key exchange computation succeeds. This is
negotiated-group capture, not a read of the offered group list, but it
is not a stable upstream API. The missing-group behavior depends on configuration:

- Capture not installed (the private methods are absent, or aioquic is
  not importable when `install` ran): the runtime cannot report a group,
  so the QUIC session is unobservable. It is accepted under a pin by
  default and never guessed from the offered list. When aioquic is not
  importable at `install` time, the capture is attempted on the first
  QUIC connection; that connection's handshake already ran, so it is
  judged unobservable, and `add_conn` installs the capture for later
  handshakes. When aioquic is importable, the capture is installed at
  `install` whether or not a QUIC transport is registered yet, so the
  first QUIC connection, including one from a transport registered
  later, reports its group.
- Capture installed but this connection recorded no group: by default
  the session is also unobservable. It is accepted under a pin, leaves
  the pin unchanged, and is logged as a warning.
- Opt-in `require_group_capture=True` on `install()` (default `False`)
  distinguishes unavailable capture from a missing observation. A QUIC connection whose handshake ran
  without the capture is closed with `DowngradeRefused`, whatever the
  pin state; its handshake writes no pin evidence. A connection that ran
  with the capture but recorded no group is a reported but unknown suite
  (level 0); under a live pin the default `on_weakened = Refuse` refuses
  it (`SuiteWeakened`). No QUIC session is accepted unobservable.

Other changes to their behavior are unsupported prototype risk. See
`../../docs/research/016-py-libp2p-quic.md` for exact source citations.

QUIC sessions are reported under the prototype-local guard protocol ids
`/quic-v1` and `/quic`; spec draft v0.2 does not define QUIC mapping
rows yet. `identity_authenticated` is true only when py-libp2p's
`is_peer_verified` is true and a remote peer ID exists.
`binding_verified` is always false because py-libp2p QUIC has no PICR
offer carriage and no binding profile.

### Suite mapping

`DEFAULT_PROTOCOL_SUITES` maps `/noise` to X25519 (`0x001d`) and only
`/noise-mlkem768-hfs/0.1.0` to X25519MLKEM768 (`0x11ec`), because 0.1.0
is the hybrid Noise id named by the spec draft. `/tls/1.0.0`, `/quic-v1`
and `/quic` use the per-session negotiated TLS group when the runtime or
prototype capture reports one. `/noise-mlkem768-hfs/0.2.0` and
`/noise-mlkem768-hfs/0.3.0` are deliberately absent and therefore unknown:
those implementation draft ids still authenticate peer identity in the
adapter where the transport does so, but they receive no suite credit
until the draft and id settle. Any other absent protocol is likewise
unknown, level 0, and never positive evidence.

The shared conformance oracle is `../../tests/vectors/guard_mapping.json`.
`tests/test_mapping_conformance.py` checks vector rows against the
production mapping and production rows against the vector in both
directions, including the Python QUIC rows and unknown-input cases.

For the TransportUpgrader path, the adapter reads these from the secure
connection:

| Attribute | Source |
|---|---|
| `negotiated_security_protocol` | Set by `SecurityMultistream` on py-libp2p main today. |
| `get_remote_peer()` | Authenticated peer ID on Noise and secio. On TLS only when the peer certificate carried the libp2p extension; see the TLS note below. |
| `picr_offers` | Exactly `(role, local_offer, remote_offer)` with role a `picr.Role` or `"initiator"`/`"responder"` and both offers `picr.Offer`. Does not exist upstream. The adapter runs `verify_as` on it when present. Anything malformed aborts with `OfferVerificationFailed`; on a transport with no defined binding profile (today: `/tls/1.0.0`) the offers cannot be verified and the session is recorded unbound. |
| `picr_binding_verified` | Direct boolean for a transport that ran `verify` itself. Does not exist upstream. Ignored when no binding profile is defined for the negotiated protocol, since nothing there can have run a spec `verify`. |
| `picr_tls_group` | The negotiated TLS group as an IANA codepoint. Does not exist upstream, and cannot on the stdlib `ssl` module. |
| `picr_identity_authenticated` | Explicit boolean override. Without it the adapter assumes the transport authenticates identity iff its protocol id is in `AUTHENTICATING_PROTOCOLS` (`/noise`, the hybrid ids, `/secio/1.0.0`; not `/plaintext/2.0.0`, which only checks that the announced key matches the announced peer id). `/tls/1.0.0` is deliberately absent; see below. |

### TLS authentication is checked, not assumed

py-libp2p's TLS transport returns `/tls/1.0.0` sessions that do not
always authenticate the peer ID. The certificate path does: the peer
certificate carries a libp2p extension (OID `1.3.6.1.4.1.53594.1.1`)
whose signature the handshake verifies, and the peer ID is derived from
it. But with `enable_autotls`, `secure_inbound` also accepts sessions
with no peer certificate at all, keying them by the primitive key
exchange that swaps raw public keys on the raw connection before TLS
starts, or by a randomly generated placeholder identity for broker
registration; `secure_outbound` falls back to that same unauthenticated
primitive identity when the peer certificate lacks the extension
(`libp2p/security/tls/io.py` and `transport.py`).

So a `/tls/1.0.0` session counts as authenticated only when the
adapter can re-verify the certificate's proof itself. The peer
certificate is looked up through `get_peer_certificate()` on the
secure conn or on its `.conn` (matching `SecureSession` wrapping
`TLSReadWriter`). Its libp2p extension must parse as a SignedKey
(the serialized host public key plus a signature), the embedded host
key's signature must verify over `b"libp2p-tls-handshake:"` plus the
certificate's SubjectPublicKeyInfo DER, and the peer ID derived from
that key must equal `get_remote_peer()`. These are the same checks
py-libp2p's `verify_certificate_chain` applies to the extension; the
cross check on the derived peer ID additionally catches a session
whose certificate is valid for a different peer than the one the
transport reported. Anything the adapter cannot check, including a
missing py-libp2p install, is reported unauthenticated.
Unauthenticated sessions write no per-peer state (spec section 7.2
rule 1), so failing closed is safe. An explicit boolean
`picr_identity_authenticated` on the conn overrides this, and an
operator can restore the old blanket assumption by passing a custom
`authenticating` set containing `/tls/1.0.0` to `GuardedUpgrader`.

### TLS and QUIC have no binding profile

Spec section 5 says the generic `expected` predicate matches
initiator-order selection (multistream-select, SSH), not TLS 1.3 group
selection, where a server may choose by its own preference and key
share availability. No BP-T or BP-C profile exists for TLS 1.3,
including the TLS 1.3 key exchange inside QUIC, so `check_offers`
raises `NegoError` for `/tls/1.0.0` and the QUIC protocol ids. Carried
`picr_offers` on TLS are recorded unbound rather than verified or
aborted, and a direct `picr_binding_verified` claim on TLS is masked.
py-libp2p QUIC has no offer carriage to inspect in the first place, so
the QUIC path always records `binding_verified=False`. A future TLS
profile would need its own `expected` rule and explicit adapter support
before TLS or QUIC `binding_verified` can be true.

## What py-libp2p would need

Read against py-libp2p `main` at
`15982b2407ea1a9fd9394f557e4f67f9ea81e8f6` (2026-11-27) and PR 1310 at
head `48394af54590e2ffb934ae38236ee1b764710f4f`. The QUIC-specific
statements are checked against the installed libp2p 0.8.3 and aioquic
1.9.3 packages; see `../../docs/research/016-py-libp2p-quic.md`.

### Hook points that exist today

- `libp2p/transport/upgrader.py`, `TransportUpgrader.upgrade_security`
  (line 50). The single point both directions converge on after the
  handshake and before the muxer. Outbound, it already validates
  `secure_conn.get_remote_peer() == peer_id`. Called from
  `libp2p/network/swarm.py` lines 1487 (dial) and 2513 (inbound), the
  muxer upgrade follows at lines 1529 and 2557.
- `libp2p/security/security_multistream.py`: `secure_inbound` (line 84)
  and `secure_outbound` (line 104) select the transport in plaintext via
  `select_transport_and_protocol` (line 120), then set
  `secure_conn.negotiated_security_protocol` (lines 100 and 117). The
  `transports` property (line 62) is the ordered offer
  multistream-select actually uses.
- `libp2p/security/noise/patterns.py`: `PatternXX.handshake_inbound`
  and `handshake_outbound` (around lines 225 and 287) authenticate the
  remote peer ID through `verify_handshake_payload_sig` and
  `ID.from_pubkey(payload.id_pubkey)`.
- `libp2p/security/base_session.py`: `BaseSession.get_remote_peer()`
  exposes the authenticated ID on the secure conn.
- Protocol ids: `/noise` at `libp2p/security/noise/transport.py` line
  34, `/tls/1.0.0` at `libp2p/security/tls/transport.py` line 33,
  `/secio/1.0.0` at `libp2p/security/secio/transport.py` line 70,
  `/plaintext/2.0.0` at `libp2p/security/insecure/transport.py` line 63.
  The default `sec_opt` order (Noise, TLS, secio, plaintext) is at
  `libp2p/__init__.py` line 658.

### What is missing

- **Offer carriage in the Noise handshake.** On main, `NoiseExtensions`
  carries only `webtransport_certhashes`, `stream_muxers` and
  `early_data`; there is no field an offer could ride in, and no
  transcript coverage of the security list at all. PR 1310 adds exactly
  this shape: `security_protocols` (field 4) and `transcript_sig`
  (field 5) in `libp2p/security/noise/pb/noise.proto`, the
  `libp2p/security/noise/transcript_binding.py` module
  (`TranscriptBindingConfig`, `check_negotiation`, `expected_protocol`),
  `write_handshake_payload`/`read_handshake_payload` in
  `patterns.py`, and a `transcript_binding` kwarg on the Noise
  `Transport` and on `TransportPQ`. Its check is PICR's section 5
  predicate over protocol ids rather than PICR offers; a PICR offer
  field would ride in the same place.
- **A `binding_verified` signal reaching the upgrader.** Nothing on
  main or in PR 1310 surfaces "the binding checked out" onto the
  secure conn. The guard needs it as an attribute the way
  `negotiated_security_protocol` is set today.
- **Declared list vs offered list.** PR 1310's `security_protocols` is
  typed into the transport config by the operator, not derived from
  what `SecurityMultistream.transports` actually offers; the two can
  disagree (spec requirement R2). The smallest fix is building each
  transport's declared list from the upgrader's transport order.
- **TLS group reporting.** `libp2p/security/tls/transport.py` uses the
  stdlib `ssl` module, which has no accessor for the negotiated key
  exchange group (checked on Python 3.14.10 with OpenSSL 3.5.10; only
  `SSLContext.set_ecdh_curve` exists). So a `/tls/1.0.0` session cannot
  report a suite; the guard marks it unobservable. It emits
  `SuiteUnknown`/`TransportUnobserved` and floors can still refuse it,
  but it never reads or writes learned-pin evidence. OpenSSL 3.5 does
  negotiate X25519MLKEM768 by default, so real TLS sessions may be
  hybrid while the guard cannot see it.
- **Stable QUIC reporting and hook points.** QUIC bypasses
  `TransportUpgrader.upgrade_security` entirely. The prototype covers
  it by wrapping `Swarm.add_conn` and monkeypatching private aioquic
  TLS methods, because aioquic 1.9.3 computes but does not retain the
  negotiated group in public post-handshake state. That is suitable for
  this prototype only. WebTransport and WebRTC remain uncovered.
- **`min_pq_level` on the wire.** `before_dial` can return
  `required_pq_level`, but on main there is no offer to put it in. The
  only current control is removing `/noise` from `sec_opt` (strict
  mode), which refuses all classical peers.

### How PR 1310 fits

PR 1310 supplies the BP-T carriage and the per-handshake check for the
Noise family, plus the `TransportPQ` transport
(`/noise-mlkem768-hfs/0.2.0`, identity-bound `/noise-mlkem768-hfs/0.3.0`,
`libp2p/security/noise/pq/transport_pq.py` lines 3337 and 3345). Two
things it explicitly does not do are the guard's job: a downgrade out
of Noise to `/tls` (it checks inside one encrypter) and an attacker who
strips the extension itself (indistinguishable from an older peer on
one handshake). Both need the cross-session record.

Under the default mapping those PR-draft 0.2.0 and 0.3.0 sessions are
now reported as unknown suites, not level 3 evidence, because the spec
names only 0.1.0 and the implementation draft has not settled. Their
identity proof still counts where the transport supplies it; only suite
credit changes. A deployment that deliberately opts into the draft can
supply a custom `protocol_suites` mapping, but it then owns the risk that
the id or cryptography changes before standardization.

### The smallest upstream change

1. When PR 1310's `check_negotiation` passes (or a PICR `verify`
   passes on carried offers), set a boolean on the secure conn the way
   `negotiated_security_protocol` is set in
   `security_multistream.py`. That one attribute makes
   `binding_verified` real.
2. Populate each transport's declared `security_protocols` from
   `security_multistream.transports` order, so the signed list equals
   the offered list by construction.
3. Report the negotiated TLS group on the secure conn. This needs a
   TLS stack that exposes it; the stdlib `ssl` module cannot, so this
   item is a dependency change, not a code change. Unconfirmed whether
   any available Python TLS binding exposes the group today.
4. Expose the negotiated TLS group and a post-verification,
   pre-registration hook on py-libp2p QUIC connections. aioquic needs
   the group accessor first; without it py-libp2p cannot report the
   group without private surgery.

With (1) and (2) alone, the guard becomes real for the Noise family once
the settled hybrid id is mapped: hybrid sessions pin, and later classical
or unbound sessions to the same peer are findings.

## Limits

A live pinned peer that weakens is refused by default, including a reported
unknown suite (level 0); measurement-first deployments can explicitly
select `PinPolicy(on_weakened=Action.Log)`. Binding-loss findings remain
log-only unless separately configured, and an unobservable session is not
refused as weakened (see the top of this file). First contact is unprotected by construction. Pins live in
memory; persist them with `export_pins`/`restore_pin` or protection
ends at restart. The default clock clamps backwards steps of the system
clock within one process; a host that persists pins must also supply a
clock that does not go backwards across restarts. Audit events are not
queued: each `after_handshake` outcome and each `reset` return value
carries them, and the installed adapter only logs them at INFO, so a
host that needs a durable audit trail must record them itself.
`guard.stats()` returns a frozen `GuardStats` snapshot with `accepted` and
`refused` session counts, one counter per finding kind, and
`transport_unobserved`. Finding counters count finding events, so one
session can increase several fields. Stats never change verdicts and are
aggregate observability, not a replacement for the detailed audit events.
Keying by peer ID alone makes a proof on one
transport a requirement on all of them, which is the point and also an
availability risk under the default `Refuse` posture for peers whose
transports differ.

QUIC support is prototype-grade. It depends on process-wide patches to
private aioquic TLS methods, so another library patch or an aioquic
upgrade can disable capture. If capture is not installed, QUIC sessions
are unobservable, not a guess from the offer. If capture is installed but
a connection records no group, that session is also unobservable by
default (logged as a warning); with `require_group_capture=True` it is an
unknown suite (level 0) that the default `Refuse` posture refuses under a
live pin.
Install the guard before starting QUIC
listeners or handshakes. `add_conn` is wrapped regardless of registration
order, and the aioquic capture is installed at `install()` whenever aioquic
is importable, whatever transports are registered. Only when aioquic is not
importable at `install()` is it attempted on the first QUIC connection, so
that connection, and any handshake that ran before the capture, is
unobservable. Existing QUIC connections are not
observed retroactively. With `require_group_capture=True`, the adapter refuses when capture
was unavailable. If capture was installed but the group is missing,
the core decides at level 0. That can still mean `Accept` on first contact.
Repeated installation with the same guard keeps the stricter setting.
Installing another guard on the same swarm raises `ValueError`.
Unrecognized QUIC-shaped connections produce a warning and bypass
observation unless strict capture is requested, which closes them. QUIC
background tasks can receive stream bytes before the guard runs;
refusal prevents those streams from reaching application handlers, but
cannot unsend bytes already received. An inbound QUIC refusal is
reported by py-libp2p as a warning about an `add_conn` failure because
the swarm has no typed refusal result.
WebTransport and WebRTC are still not covered.
