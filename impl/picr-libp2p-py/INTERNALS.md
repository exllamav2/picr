# How the Python guard works inside

For maintainers of `picr-libp2p-py`. The [README](README.md) is for users. The guard implements
[draft v0.2](../../spec/draft-v0.2.md) section 7 for py-libp2p. Research notes
[010](../../docs/research/010-libp2p-integration.md) and
[016](../../docs/research/016-py-libp2p-quic.md) have the analysis of py-libp2p and its QUIC.

## Files

| File | Contents |
|---|---|
| `picr_libp2p/guard.py` | `Guard`: the pin store, the mapping of protocols to suites, the counters. It does not import libp2p. |
| `picr_libp2p/adapter.py` | `install()` and `GuardedUpgrader`, which judges every session of the upgrader |
| `picr_libp2p/quic.py` | Connections that do not use the upgrader, and the capture of the group in aioquic |
| `picr_libp2p/tls_group.py` | Reads the group of a TLS connection from Python's `ssl` module |
| `picr_libp2p/negotiation.py` | The experimental negotiation check. It needs only `read()` and `write()` of a secure connection. |
| `picr_libp2p/pinfile.py` | The pin file behind `Guard.open()` |
| `picr_libp2p/refusal.py` | The warnings about a refusal, an accepted weaker session, a full pin store and a key exchange that the guard cannot see |
| `tests/interop.py` | Helper program for [`tools/interop`](../../tools/interop/README.md) |
| `tests/bench.py` | Benchmark of the [pin file](../../docs/design/pin-files.md#locks) |

A transport adapter of your own calls `after_handshake()` once for each finished handshake, or
`after_unobservable_handshake()` when the transport cannot report its suite, and closes the
connection on `Verdict.Refuse`. All arguments after the protocol id are keyword-only. When a
transport carries both offers, `check_offers()` runs `verify_binding_as()` and returns the proof
for the argument `binding`. `has_binding_profile()` says for which transports that check is
defined.

## Two places that judge a session

**`GuardedUpgrader`** replaces `swarm.upgrader`. `Swarm` calls only `upgrade_security` and
`upgrade_connection` on it, so this is one line in `install()`. When `upgrade_security` returns, the
muxer has not started. That is the window in which the specification (section 5) wants the check and the
observation.

**The hook in `Swarm.add_conn`** judges QUIC, WebTransport and WebRTC. Their connections are
authenticated and multiplexed when the swarm sees them. py-libp2p checks the peer identity before a dial
returns and before the handler of a listener runs, and all paths meet in `Swarm.add_conn`. `install()`
wraps that one method, so a transport that is registered later is covered too. The hook judges every
connection that the upgrader has not already reported to the same guard. A refusal closes the connection
before the original `add_conn` makes a `SwarmConn`, so no application stream is dispatched. An inbound
refusal appears in py-libp2p's log as a failed `add_conn`, because the swarm has no result for a refusal.

`install()` can run again with the same guard. It reuses the wrapper, keeps the stricter options, and one
handshake still counts once. Another guard on the same swarm raises `ValueError`.

## The group of a TLS connection

Python 3.15 added `ssl.SSLObject.group()`, which names the group of the handshake. Python must be built
with OpenSSL 3.2 or newer. Two hosts with Python 3.15.2 and OpenSSL 3.5.10 report X25519MLKEM768 on both
sides.

A name that the guard does not know, or no group at all, is an unknown suite, level 0. A Python that
cannot report the group makes the session unobservable. The guard finds the `SSLObject` through one
private attribute of py-libp2p 0.8.3. If a later version moves it, TLS sessions are unobservable again,
and the log says `picr: cannot see the key exchange`.

## QUIC and WebTransport

Both run TLS 1.3 in aioquic. WebTransport adds a Noise handshake inside the session. That proves the peer
identity and does not protect the data, so the TLS group is the suite.

aioquic 1.9.3 supports X25519MLKEM768 and prefers it when the cryptography backend has ML-KEM. It does not
give out the negotiated group. The guard therefore patches private TLS methods of aioquic for the whole
process and records the group whose key exchange worked. That is the group that ran, not the offered list,
but it is no stable API.

| Situation | Default | With `require_group_capture=True` |
|---|---|---|
| The capture is not there: aioquic has no such methods, or the handshake ran before the capture was installed | Unobservable | The connection is closed with `RefusedError`, whatever the pin says |
| The capture is there, but this connection recorded no group | Unobservable, with a warning in the log | Unknown suite, level 0. A pin refuses it. A first contact is still accepted. |

`install()` puts the capture in place when aioquic can be imported, also when no QUIC transport is
registered yet. Otherwise the hook tries it on the first QUIC connection. The handshake of that connection
is over by then, so it is unobservable, and later ones report their group. A connection that only looks like
QUIC gives a warning and is unobservable, or is closed with the strict option.

The sessions have the protocol ids `/quic-v1`, `/quic` and `/webtransport` in the guard. The specification
has no mapping rows for them yet. On QUIC the peer counts as authenticated when `is_peer_verified` is true
and there is a remote peer ID. On WebTransport it does when the Noise handshake has set the remote peer ID.

WebRTC runs DTLS in aiortc. The guard does not know its group, so the session is unobservable, like one from
a transport that the guard has never seen.

## Suite mapping

`DEFAULT_PROTOCOL_SUITES` maps `/noise` to X25519 (`0x001d`) and `/noise-mlkem768-hfs/0.1.0` to X25519MLKEM768
(`0x11ec`), because the specification names that id. `/tls/1.0.0`, `/quic-v1`, `/quic` and `/webtransport` use
the group that ran. The hybrid Noise ids 0.2.0 and 0.3.0 belong to implementation drafts. They still
authenticate the peer, but they count as unknown until the draft settles. Every other protocol is unknown too,
level 0, and never positive evidence. A host with its own `protocol_suites` is responsible for what it names.

[`guard_mapping.json`](../../tests/vectors/guard_mapping.json) is the shared list.
`tests/test_mapping_conformance.py` compares it with the production mapping in both directions.

## What the adapter reads from a connection

| Attribute | Source |
|---|---|
| `negotiated_security_protocol` | `SecurityMultistream` in libp2p 0.8.3 |
| `get_remote_peer()` | The peer ID. Authenticated on Noise and secio. On TLS only with the libp2p extension in the certificate, see below. |
| `picr_tls_group` | Not in py-libp2p. The group as an IANA number, for a transport that knows it. Without it the adapter asks the `ssl` module. A malformed value, such as a number above 65535, is an unknown suite. |
| `picr_offers` | Not in py-libp2p. Exactly `(role, local_offer, remote_offer)`. The adapter runs `verify_binding_as` on it. Anything malformed ends the connection with `OfferVerificationError`. |
| `picr_binding` | Not in py-libp2p. The `VerifiedBinding` of a transport that ran the check itself. Anything else is ignored with a warning, also the boolean `picr_binding_verified` of version 0.2. A proof for another suite than the transport reports closes the connection with `ValueError`. |
| `picr_identity_authenticated` | Not in py-libp2p. Overrides whether the peer is authenticated. Without it the protocol has to be in `AUTHENTICATING_PROTOCOLS`: `/noise`, the hybrid ids and `/secio/1.0.0`. `/plaintext/2.0.0` is not in it, because it only compares the announced key with the announced peer ID. |

**TLS and QUIC have no binding profile.** The rule for the expected suite fits a choice in the order of the
initiator, as in multistream-select and SSH. In TLS 1.3 the server may choose by its own preference. So
`check_offers` raises `NegoError` for `/tls/1.0.0` and the QUIC ids, valid `picr_offers` on TLS are recorded as
unbound, and a `picr_binding` on TLS is ignored. A TLS profile would need a rule of its own first.

## TLS authentication is checked, not assumed

py-libp2p's TLS transport returns `/tls/1.0.0` sessions that do not always authenticate the peer. The normal way
does: the certificate has a libp2p extension (OID `1.3.6.1.4.1.53594.1.1`), the handshake checks its signature, and
the peer ID comes from it. But with `enable_autotls`, `secure_inbound` also accepts a session without a certificate.
It then takes the identity from an exchange of raw public keys before TLS starts, or a random one for the
registration with a broker. `secure_outbound` falls back to the same unauthenticated identity when the certificate
has no extension (`libp2p/security/tls/io.py` and `transport.py`).

So a `/tls/1.0.0` session counts as authenticated only when the adapter can check the proof again:

1. It gets the certificate through `get_peer_certificate()` of the secure connection or of its `.conn`.
2. The libp2p extension must parse as a SignedKey, which is the public key of the host and a signature.
3. The signature must be valid for `b"libp2p-tls-handshake:"` and the DER of the certificate's public key.
4. The peer ID from that key must equal `get_remote_peer()`.

These are the checks of py-libp2p's `verify_certificate_chain`. The last one also finds a valid certificate of
another peer. Everything that the adapter cannot check counts as unauthenticated, also a missing py-libp2p. Such a
session writes no pin (specification, section 7.2 rule 1), and the global floor applies to it as to any other.

py-libp2p hands the connection to the application as the peer that it claims. So for the pins of this peer the guard
counts it as level 0 (section 7.6): a static pin refuses it, and by default a learned one does too. This can tell an
attacker whether the host has a pin for a peer. Without a pin the session is accepted. A host that needs authenticated
peers leaves out plaintext and AutoTLS; `install()` writes a warning when it has them.

`picr_identity_authenticated` overrides the result, and a custom `authenticating` set of `GuardedUpgrader` with
`/tls/1.0.0` in it brings back the blanket assumption.

## The negotiation check

`install()` refuses a security list with a protocol that the adapter does not know. To add one that does
authenticate the peer, wrap the upgrader in a `GuardedUpgrader` with its own `authenticating` set. An exchange ends
after the time that py-libp2p gives the muxer negotiation, 30 seconds by default.

## What py-libp2p would need

Read against py-libp2p `main` at `15982b2407ea1a9fd9394f557e4f67f9ea81e8f6` (27 November 2026) and PR 1310 at
`48394af54590e2ffb934ae38236ee1b764710f4f`. The hook points are those of libp2p 0.8.3:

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

What is missing:

- **An offer in Noise.** A transport has to bind both offers to the handshake, make them from its real preferences and
  check the selected suite. An authenticated list of protocols alone is no PICR binding.
- **A place for the required level.** `before_dial` returns it, but there is no offer to send it in. To take `/noise`
  out of `sec_opt` still leaves the other protocols of the list, so restrict the whole list and set the floors that you
  want.
- **Public access to the group.** A public accessor for the `SSLObject` would replace the private attribute. QUIC and
  WebTransport need private methods of aioquic, and WebRTC reports no group.
- **A timer for the QUIC handshake.** The listener does not call `handle_timer` of a connection whose handshake is
  pending, so [some dials to it time out](../../docs/add-picr-to-a-node.md#tested-libp2p-versions).

**PR 1310** wants to sign protocol lists inside Noise. At the revision above it compares protocol ids. It carries no
PICR offers, does not check their floors, and does not cover a move from Noise to TLS. Its result is therefore no
binding: `picr_binding` takes only what `verify_binding` or `verify_binding_as` returned.

## Tests

`python3 -m unittest discover -s tests` needs only the standard library. A test that takes more than 60 seconds ends the
run and prints the stack of every thread, and so does a run that does not exit after its last test.
`PICR_TEST_TIME_LIMIT` sets another number of seconds.

| Tests | What they need |
|---|---|
| `test_integration.py`, `test_negotiation_integration.py`, `test_relay.py`, `test_unproven_peer.py`, the rest of `test_adapter.py` | py-libp2p. Real hosts in one process |
| `test_quic_integration.py` | py-libp2p, aioquic and a cryptography backend with ML-KEM. Real QUIC and WebTransport hosts |
| The two-host test in `test_tls_group.py` | Python 3.15 for the group |
| `test_pinfile.py` | Real files. `tools/small_disk.sh` for the full disk |
| Everything else | Only `picr`, which they import from `impl/picr-py` |

The guard counts verdicts of the pin store. When the adapter refuses for another reason after `Accept`, the session is
still in `accepted`.

**No test makes a WebRTC connection**, because that needs the `webrtc` extra of py-libp2p. The tests hand its connection
class to a real swarm. A manual run on 24 December 2026 with that extra (aiortc 1.15.0, cryptography 48.0.1) connected
two hosts over `/webrtc-direct` without a floor, and both sides refused the connection with `global_min_pq_level=3`. With
cryptography 49 or newer, aiortc 1.15.0 did not finish its handshake here.
