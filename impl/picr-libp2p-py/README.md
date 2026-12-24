# picr-libp2p-py

An experimental downgrade guard for py-libp2p, built on the `picr` package
(`impl/picr-py`). It implements the cross-session half of PICR (spec
draft v0.2 section 7): for each authenticated peer ID it remembers the
highest post-quantum level that peer has actually run with us, and
whether it has ever bound its offer into the handshake. While the pin is live, a later
session with a lower measured level is refused by default, bound or not. A reported suite
the registry does not know counts as level 0, so it is refused as weakened
against a live positive-level pin under the default policy; its `SuiteUnknown` finding is
logged unless `on_unknown_suite` is tightened. Binding-loss findings are
logged unless `on_binding_lost` is tightened. A group the transport cannot
report at all is unobservable by default. It never creates or raises a
pin. A positive global floor still refuses it, as does a positive static
pin for an authenticated peer. See the QUIC capture options below.

An optional [negotiation check](#experimental-negotiation-check) covers
what the pins cannot: the first connection to a peer.

The guard is pure picr plus a protocol-id mapping; it does not import
libp2p. The py-libp2p wrappers live in `picr_libp2p/adapter.py` and
`picr_libp2p/quic.py`. They duck-type the secure connection, QUIC
transport, and QUIC connection, so they also need no libp2p import of
their own.

`install()` puts every connection of the host in front of the guard:

| Transport | What the guard learns about the key exchange |
|---|---|
| TCP, WebSocket or relay with Noise | The suite, from the protocol id. |
| TCP, WebSocket or relay with TLS | The negotiated group from Python 3.15 on. Older versions cannot report it, so the session is unobservable. |
| QUIC and WebTransport | The negotiated group, read from private aioquic state. |
| WebRTC and any other transport | Nothing. The session is unobservable. |

The global floor, static pins and `on_unknown_suite` apply to an
unobservable session. It neither reads nor changes the learned pin.

## Layout

| Path | What |
|---|---|
| `picr_libp2p/guard.py` | `DowngradeGuard`: owns a `picr.PinStore[str]` keyed by peer ID string, plus the libp2p protocol id to PICR suite id mapping. `before_dial()` returns a `DialAdvice` with `required_pq_level` and `binding_expected`; `after_handshake()` feeds a completed session to the pin store and returns the picr `Outcome` (verdict plus audit events). Its `binding` argument is what `check_offers()` returned, or `None`. `check_offers()` runs `verify_binding_as()` when a transport carries both offers and returns the proof; `has_binding_profile()` says which transports that predicate is defined for. |
| `picr_libp2p/pinfile.py` | `create_pin_file()` and the pin file behind `DowngradeGuard.open()`: loading, the delayed saves and `PinFileStatus`. |
| `picr_libp2p/adapter.py` | `GuardedUpgrader`: wraps a `TransportUpgrader`, observes every upgraded security session, closes the conn and raises `DowngradeRefused` on `Verdict.Refuse`, and raises `OfferVerificationFailed` when carried offers fail `verify`. `install(swarm, guard)` puts it in place. |
| `picr_libp2p/negotiation.py` | The experimental negotiation check. It needs only the `read()` and `write()` methods of a secure connection. The adapter runs it. |
| `picr_libp2p/quic.py` | Every connection that does not use the upgrader, and the aioquic negotiated-group capture. `install(swarm, guard)` always wraps `Swarm.add_conn`, whatever is registered at install time, so these connections are judged before swarm registration and application stream dispatch. |
| `picr_libp2p/tls_group.py` | Reads the negotiated group of a TLS connection from Python's `ssl` module, where that module can report it. |
| `tests/interop.py` | Helper program for [`tools/interop`](../../tools/interop/README.md), which connects this guard with the other three. |
| `tests/` | `unittest`, stdlib only. `test_guard.py`, `test_quic.py`, `test_negotiation.py`, and most of `test_adapter.py` and `test_tls_group.py` need nothing but `picr`. The `test_adapter.py` cases that need a real verifiable TLS certificate, the two-host test in `test_tls_group.py`, `test_integration.py`, `test_negotiation_integration.py`, `test_relay.py`, and `test_quic_integration.py` (real in-process py-libp2p hosts) are skipped when libp2p cannot be imported. |

## Running the tests

```sh
cd impl/picr-libp2p-py
python3 -m unittest discover -s tests -v
```

A test that takes more than 60 seconds ends the run and prints the stack
of every thread. So does a run that does not exit after its last test.
`PICR_TEST_TIME_LIMIT` sets another number of seconds.

The tests import `picr` by `sys.path` from the sibling `impl/picr-py`
directory, the same way `impl/picr-py/tests/common.py` does. That is a
local-development arrangement only: the package metadata declares the
exact `picr==0.2.0a0` alpha dependency needed by a published artifact.
With only the stdlib, the integration tests report
`skipped 'py-libp2p not installed'` or the QUIC dependency skip. To run
them, install the tested py-libp2p and aioquic releases into a venv
and run with that python:

```sh
uv venv --python 3.12 venv
uv pip install --python venv/bin/python libp2p==0.8.3 aioquic==1.9.3
venv/bin/python -m unittest discover -s tests -v
```

With Python 3.12 and cryptography 51.0.1, this runs the real
in-process Noise, TLS, QUIC and WebTransport tests. The QUIC and
WebTransport tests skip if the cryptography backend lacks ML-KEM. The
guard counts pin-store verdicts, so a separate adapter refusal after
`Accept` can still contribute to `accepted`. Use `--python 3.15` to test
the TLS group as well.

The tests hand py-libp2p's WebRTC connection class to a real swarm, but
make no WebRTC connection, because that needs the `webrtc` extra of
py-libp2p. A manual run on 24 December 2026 with that extra (aiortc
1.15.0, cryptography 48.0.1) connected two hosts over `/webrtc-direct`
without a floor, and refused the connection on both sides with
`global_min_pq_level=3`. With cryptography 49 or newer, aiortc 1.15.0 did
not finish its handshake here.

## Install on a local host

From `impl/picr-libp2p-py`, use the same virtual environment and the
sibling core. Install the guard before starting the host.

```sh
PYTHONPATH=../picr-py venv/bin/python - <<'PY'
from libp2p import new_host
from picr_libp2p import DowngradeGuard, install

host = new_host()
guard = DowngradeGuard()
wrapped = install(host.get_network(), guard)
assert wrapped.guard is guard
print(guard.stats())
PY
```

The counters start at zero. This checks installation without dialing.
The integration tests above exercise the hooks with real connections.

Every method that takes a peer ID accepts base58, as in `12D3KooW…` or
`Qm…`, and the CID form, as in `bafz…` or `k51…`. Pins are stored under
the base58 form. Other text raises `ValueError`. `canonical_peer_id()`
does the same conversion for your own use.

## Keeping pins across restarts

A guard from `DowngradeGuard()` keeps its pins in memory. After a restart
the next weak session looks like a first contact. With a pin file the guard
loads its pins when it starts and saves every change by itself. The rules
are the same in all four languages, see `docs/design/pin-files.md`.

```python
import signal

import trio
from picr_libp2p import DowngradeGuard, create_pin_file, install

# Once, in the same step that creates the identity key of the node:
create_pin_file("pins.picr")


async def stop_on_sigterm(nursery):
    with trio.open_signal_receiver(signal.SIGTERM) as signals:
        async for _ in signals:
            nursery.cancel_scope.cancel()
            return


async def serve(host, listen_addrs):
    # At every start, before the node listens or dials:
    guard = DowngradeGuard.open("pins.picr")
    try:
        install(host.get_network(), guard)
        async with trio.open_nursery() as nursery:
            nursery.start_soon(stop_on_sigterm, nursery)
            async with host.run(listen_addrs=listen_addrs):
                await trio.sleep_forever()  # or the work of the node
    finally:
        guard.close()
```

A node that already has its key needs the first step once by hand.

`open()` takes the arguments of the constructor. It raises
`FileNotFoundError` for a missing file and a `picr.PinSnapshotError` for a
damaged one. Do not go on with `DowngradeGuard()` after that: every peer
would then be a first contact. A file written by the guard of another
language works, too.

The guard saves a new or stronger pin and a reset about a second after the
change, and a pin that only got newer within an hour. A save that is due
for the first kind delays the exit of the process until it has run, which
after slow saves can take up to a minute. Other saves do not, so call
`close()` when the node stops. `close()` raises when its save fails.

The node has to get to `close()`. Without a handler, SIGTERM ends Python
without running `finally`, so `systemctl stop` would never reach it. Do not
call the guard from a function given to `signal.signal()` either: that
function runs in the main thread, which may be inside the guard at that
moment, and then `close()` hangs for ever. Take the signal in a task, as
above.

- `flush()` saves at once.
- `pin_file_status()` returns the number of pins, the expired ones, the
  ones dated ahead of the clock, whether the file lacks a change, and the
  last error.
- A failed save leaves the old file, and the guard tries again every
  10 seconds. The logger `picr_libp2p.pinfile` gets an error for the first
  failure and a warning when it works again.
- When another program has changed the file, the guard does not overwrite
  it. `flush()` and `close()` then raise `picr.PinSnapshotChangedError`
  until you restart. So stop the node before a tool changes its pins.

A guard with a pin file saves the changes that go through its own methods.
A change made on `guard.store` is not saved by itself.

## Experimental negotiation check

py-libp2p peers choose between TLS and Noise in plaintext. An attacker
who is present on the first connection can remove TLS, and the learned
floor has no history to compare with. The EXPERIMENTAL negotiation check
of [spec/bp-c-libp2p.md](../../spec/bp-c-libp2p.md) closes this gap
between two peers that both run it. After the security handshake, each
peer sends the protocols it was willing to use through the secured
channel. If the lists select another protocol than the one that ran,
both close the connection before the muxer starts.

The check is off by default. It needs a host with its own security list,
because the default list of `new_host()` contains `/plaintext/2.0.0`:

```sh
PYTHONPATH=../picr-py venv/bin/python - <<'PY'
from libp2p import new_host
from libp2p.crypto.ed25519 import create_new_key_pair
from libp2p.crypto.x25519 import create_new_key_pair as create_noise_key
from libp2p.security.noise.transport import Transport as NoiseTransport
from libp2p.security.tls.transport import TLSTransport
from picr_libp2p import DowngradeGuard, install

key_pair = create_new_key_pair()
noise_key = create_noise_key().private_key
host = new_host(
    key_pair=key_pair,
    # The order of preference. Only TLS can use a post-quantum group.
    sec_opt={
        "/tls/1.0.0": TLSTransport(key_pair),
        "/noise": NoiseTransport(key_pair, noise_privkey=noise_key),
    },
)
guard = DowngradeGuard()
install(host.get_network(), guard, negotiation_check=True)
PY
```

- **A refusal is a `NegotiationError`.** Its text names the protocol that
  both peers support and the one that ran. py-libp2p retries a failed dial
  and in the end raises `SwarmDialAllFailedError`, with the refusal in its
  chain of causes. It does not report inbound failures to the application.
  `guard.stats().negotiation_refused` counts the refusals of both sides,
  one per attempt.
- **Peers without the check still connect.** They are counted in
  `guard.stats().negotiation_absent`. An attacker cannot fake this state,
  because the answer comes through the secured channel. Against such a
  peer, first contact stays unprotected. The option
  `require_negotiation_check=True` refuses these peers instead. Use it
  when every peer of the host runs the check.
- **The learned floor works as before.** The check adds no evidence to the
  pin store and lifts no pin. A peer that drops TLS on purpose passes the
  check and is still refused below its pin.
- **Every protocol in the list must authenticate the peer.** An attacker
  could steer both peers to one that does not, and then forge the lists.
  `install` raises `ValueError` for a list with `/plaintext/2.0.0`, with
  AutoTLS (see [below](#tls-authentication-is-checked-not-assumed)) or with
  a protocol that the adapter does not know, and for a TLS transport that
  offers muxers inside the handshake. Wrap the upgrader in a
  `GuardedUpgrader` with its own `authenticating` set to add a protocol
  that does authenticate the peer.
- **Put TLS first.** The dialer's order decides, and the check accepts the
  result of any honest order. Whether TLS then runs a post-quantum group
  depends on OpenSSL; version 3.5 prefers X25519MLKEM768. The check says
  that TLS ran as intended, not which group it used. Python reports the
  group [from version 3.15 on](#the-group-of-a-tls-connection).
- **The exchange takes one round trip, but a Python dialer loses no time.**
  py-libp2p waits for the listener's multistream-select header before it
  proposes a muxer. With the check, the muxer negotiation continues with the
  header that the exchange read, so the exchange takes the place of that wait.
  [`tools/interop`](../../tools/interop/README.md#cost) has measurements.
- A peer that does not answer ends the exchange after the time that py-libp2p
  gives the muxer negotiation, 30 seconds by default. A listener stops
  earlier, because py-libp2p gives the whole inbound upgrade 10 seconds.
- It covers transports that use the upgrader. The tests run it over TCP.
  QUIC, WebTransport and WebRTC do not choose their security protocol this
  way.

## How it hooks in

`GuardedUpgrader` replaces `swarm.upgrader`. `Swarm` only calls
`upgrade_security` and `upgrade_connection` on it, so that part is one
line of surgery inside `install()`. After `upgrade_security` returns,
the muxer upgrade (and so all application data) has not happened yet;
that is the window spec section 5 requires `verify` and `observe` to
run in.

### The group of a TLS connection

Python 3.15 added `ssl.SSLObject.group()`, which names the group that the
handshake used. Python must be built with OpenSSL 3.2 or newer. On such a
version the guard reads the name for each `/tls/1.0.0` connection, and a
hybrid TLS session teaches the learned floor. Two hosts with Python 3.15.2
and OpenSSL 3.5.10 report X25519MLKEM768 on both sides.

A name that the guard does not know, or no group at all, is an unknown
suite, level 0. Python that cannot report the group makes the session
unobservable. The guard finds the `SSLObject` through one private attribute
of py-libp2p 0.8.3. If a later version moves it, TLS sessions are
unobservable again.

### Connections that bypass the upgrader

QUIC, WebTransport and WebRTC do not pass through
`TransportUpgrader.upgrade_security`: their connections are already
authenticated and multiplexed when the swarm sees them. py-libp2p verifies
the peer identity before an outbound dial returns and before an inbound
listener invokes the swarm handler. All paths then converge in
`Swarm.add_conn`. `install()` wraps that single point, so a transport
registered after `install()` is covered too. The hook judges every
connection that the wrapped upgrader has not already reported to the same
guard. A refusal closes the connection before the original `add_conn`
creates and starts a `SwarmConn`, so no application stream is dispatched.

QUIC and WebTransport run TLS 1.3 in aioquic, and the capture described
below reads their group. WebTransport adds a Noise handshake inside the
session. That handshake proves the peer identity and does not protect the
data, so the TLS group is the suite. WebRTC runs DTLS in aiortc, and the
guard does not know its group. Such a session is unobservable, like one
from a transport that the guard has never seen.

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

The sessions are reported under the prototype-local guard protocol ids
`/quic-v1`, `/quic` and `/webtransport`; spec draft v0.2 does not define
mapping rows for them yet. On QUIC, `identity_authenticated` is true only
when py-libp2p's `is_peer_verified` is true and a remote peer ID exists.
On WebTransport it is true when the Noise handshake inside the session has
set the remote peer ID. Their sessions are never bound, because these
transports have no PICR offer carriage and no binding profile in py-libp2p.

### Suite mapping

`DEFAULT_PROTOCOL_SUITES` maps `/noise` to X25519 (`0x001d`) and only
`/noise-mlkem768-hfs/0.1.0` to X25519MLKEM768 (`0x11ec`), because 0.1.0
is the hybrid Noise id named by the spec draft. `/tls/1.0.0`, `/quic-v1`,
`/quic` and `/webtransport` use the per-session negotiated TLS group when
the runtime or prototype capture reports one. `/noise-mlkem768-hfs/0.2.0` and
`/noise-mlkem768-hfs/0.3.0` are deliberately absent and therefore unknown:
those implementation draft ids still authenticate peer identity in the
adapter where the transport does so, but they receive no suite credit
until the draft and id settle. Any other absent protocol is likewise
unknown, level 0, and never positive evidence.

From `05bde0f` a malformed `picr_tls_group` report, such as an integer
above 65535, counts as an unknown suite on the TLS path. It can cause
`SuiteWeakened` under a live positive pin. A TLS group that Python cannot
report remains unobservable.

The shared conformance oracle is `../../tests/vectors/guard_mapping.json`.
`tests/test_mapping_conformance.py` checks vector rows against the
production mapping and production rows against the vector in both
directions, including the Python QUIC rows and unknown-input cases.

For the TransportUpgrader path, the adapter reads these from the secure
connection:

| Attribute | Source |
|---|---|
| `negotiated_security_protocol` | Set by `SecurityMultistream` in libp2p 0.8.3. |
| `get_remote_peer()` | Authenticated peer ID on Noise and secio. On TLS only when the peer certificate carried the libp2p extension; see the TLS note below. |
| `picr_offers` | Exactly `(role, local_offer, remote_offer)` with role a `picr.Role` or `"initiator"`/`"responder"` and both offers `picr.Offer`. Does not exist upstream. The adapter runs `verify_binding_as` on it when present. Anything malformed aborts with `OfferVerificationFailed`; on a transport with no defined binding profile (today: `/tls/1.0.0`) the offers cannot be verified and the session is recorded unbound. |
| `picr_binding` | The `picr.VerifiedBinding` of a transport that ran `verify_binding_as` itself. Does not exist upstream. Anything else is ignored with a warning, and so is the `picr_binding_verified` boolean of version 0.2. A proof is also ignored when no binding profile is defined for the negotiated protocol, since nothing there can have run a spec `verify`. When the proof names another suite than the transport reports, the connection is closed with `ValueError`. |
| `picr_tls_group` | Negotiated TLS group as an IANA codepoint. Does not exist upstream. Without it the adapter asks Python's `ssl` module, see [above](#the-group-of-a-tls-connection). |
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
Unauthenticated sessions bypass per-peer checks and cannot change
pins (spec section 7.2 rule 1). The global floor still applies. A host
that requires authenticated identities must reject such sessions itself. An explicit boolean
`picr_identity_authenticated` on the conn overrides this, and an
operator can restore the old blanket assumption by passing a custom
`authenticating` set containing `/tls/1.0.0` to `GuardedUpgrader`.

### TLS and QUIC have no binding profile

Spec section 5 says the generic `expected` predicate matches
initiator-order selection (multistream-select, SSH), not TLS 1.3 group
selection, where a server may choose by its own preference and key
share availability. No BP-T or BP-C profile exists for TLS 1.3,
including the TLS 1.3 key exchange inside QUIC, so `check_offers`
raises `NegoError` for `/tls/1.0.0` and the QUIC protocol ids. Structurally valid
`picr_offers` on TLS are recorded unbound rather than verified or
aborted, and a direct `picr_binding` on TLS is masked.
py-libp2p QUIC has no offer carriage to inspect in the first place, so
a QUIC session is never bound. A future TLS profile would need its own
`expected` rule and explicit adapter support before a TLS or QUIC session
can be bound.

## What py-libp2p would need

Read against py-libp2p `main` at
`15982b2407ea1a9fd9394f557e4f67f9ea81e8f6` (2026-11-27) and PR 1310 at
head `48394af54590e2ffb934ae38236ee1b764710f4f`. The QUIC-specific
statements are checked against the installed libp2p 0.8.3 and aioquic
1.9.3 packages; see `../../docs/research/016-py-libp2p-quic.md`.

### Hook points in libp2p 0.8.3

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

- Stock Noise carries no PICR offer. A transport would have to bind
  both offers to this handshake, derive them from its real preferences
  and verify the selected suite. An authenticated protocol list alone
  cannot establish a PICR binding.
- `before_dial` returns `required_pq_level`, but py-libp2p has no PICR
  offer in which to send it. Removing `/noise` from `sec_opt` still
  allows any other configured protocols, including classical ones.
  Restrict the whole list and apply the intended floors.
- Before Python 3.15 the `ssl` module provides no negotiated TLS group, so
  the guard treats a TLS session as unobservable. A public accessor for the
  `SSLObject` would replace the private attribute that the guard reads now.
  QUIC and WebTransport need private aioquic methods, and WebRTC reports
  no group.

### How PR 1310 fits

The [design note](../../docs/research/010-libp2p-integration.md) examines
a proposal to sign protocol lists inside Noise. At the revision cited
above it compares protocol ids. It does not carry PICR offers, check
their floors or cover a move out of Noise to TLS. A successful check of
that list alone is no binding: `picr_binding` takes only what
`verify_binding` or `verify_binding_as` returned.

The adapter gives the draft hybrid ids `0.2.0` and `0.3.0` no suite
credit by default. An operator supplying a custom `protocol_suites`
mapping takes responsibility for verifying the protocol and suite.

## Limits

A live pinned peer that weakens is refused by default, including a reported
unknown suite (level 0); measurement-first deployments can explicitly
select `PinPolicy(on_weakened=Action.Log)`. Binding-loss findings remain
log-only unless separately configured, and an unobservable session is not
refused as weakened (see the top of this file). The learned floor cannot
protect first contact. Before history exists, only a static pin, a global
floor or the [negotiation check](#experimental-negotiation-check) prevents
a downgrade. Without a
[pin file](#keeping-pins-across-restarts) the pins live in memory and
protection ends at restart. The default clock clamps backwards steps of
the system clock within one process; a host that persists pins must also
supply a clock that does not go backwards across restarts. Audit events are not
queued: each `after_handshake` outcome and each `reset` return value
carries them, and the installed adapter only logs them at INFO, so a
host that needs a durable audit trail must record them itself.
`guard.stats()` returns a frozen `GuardStats` snapshot with `accepted` and
`refused` session counts, one counter per finding kind,
`transport_unobserved`, `store_full` (sessions whose new peer got no pin
because the store was full) and the results of the negotiation check
(`negotiation_verified`, `negotiation_absent` and `negotiation_refused`).
Finding counters count finding events, so one
session can increase several fields. Stats never change verdicts and are
aggregate observability, not a replacement for the detailed audit events.

A refused session and a refused negotiation check each write one warning
to the `picr_libp2p.refusal` logger, `picr: refused session` or
`picr: refused negotiation check`, with the fields `peer`, `protocol`,
`reason`, `advice` and `left_out`. A peer gets at most one line in 10
minutes, and lines go to at most 100 peers in that time; `left_out` counts
the refusals without a line since the last one. A peer below its static
pin gets its line even after 100 others. `protocol` is the security
protocol, or the name of a transport that has none, such as `quic-v1`.
`reset()` allows the next line for that peer. A reset helps only against a
learned pin, and `advice` says what helps.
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
From `05bde0f` it also reuses the security wrapper, so a single
handshake increments the counters once.
Installing another guard on the same swarm raises `ValueError`.
Unrecognized QUIC-shaped connections produce a warning and are
unobservable unless strict capture is requested, which closes them. QUIC
background tasks can receive stream bytes before the guard runs;
refusal prevents those streams from reaching application handlers, but
cannot unsend bytes already received. An inbound QUIC refusal is
reported by py-libp2p as a warning about an `add_conn` failure because
the swarm has no typed refusal result.

A host that relies on the learned floor should not enable WebRTC: such a
session cannot show that it is weaker than the pin. Set a static pin or a
global floor to refuse it.
