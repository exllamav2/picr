# py-libp2p QUIC and aioquic group visibility

Date: 2026-12-11. Based on the packages installed in
`impl/picr-libp2p-py/venv`: libp2p 0.8.3
(`libp2p-0.8.3.dist-info/METADATA:2-3`), aioquic 1.9.3
(`aioquic-1.9.3.dist-info/METADATA:2-3`), and cryptography 51.0.1.
Status: working document. This note records the QUIC facts behind the
prototype in `impl/picr-libp2p-py`: where TLS runs, whether the
negotiated key exchange group is readable, and where a guard can run
before application stream dispatch.

All line citations below are inside
`impl/picr-libp2p-py/venv/lib/python3.12/site-packages/`.

---

## 1. How py-libp2p implements QUIC

py-libp2p has a native QUIC transport under `libp2p/transport/quic/`.
It uses aioquic directly. `libp2p/transport/quic/transport.py:10-15`
imports `QuicConfiguration` and aioquic's `QuicConnection` as
`NativeQUICConnection`. An outbound dial constructs that aioquic
connection at `transport.py:310-321`, wraps it in py-libp2p's
`QUICConnection`, awaits `connection.connect(nursery)` at
`transport.py:329`, stores it at `transport.py:331-343`, and returns it
at `transport.py:344`.

The inbound side also uses aioquic. `libp2p/transport/quic/listener.py:54-71`
defines `ServerQuicConnection`, a subclass of aioquic's connection whose
only purpose is to set the private TLS flag requesting a client
certificate. The listener constructs it at `listener.py:670-673` when
the first Initial packet arrives.

## 2. Where the TLS handshake runs

aioquic implements TLS 1.3 itself in `aioquic/tls.py`; it is not the
stdlib `ssl` stack. `aioquic/quic/connection.py:2171-2184` creates a
`tls.Context` in `QuicConnection._initialize`. QUIC CRYPTO frame data
is passed to `self.tls.handle_message` at
`aioquic/quic/connection.py:2452-2454`. When the TLS state reaches a
post-handshake state, aioquic emits `HandshakeCompleted` at
`aioquic/quic/connection.py:2471-2491`.

## 3. X25519MLKEM768 support and default offers

aioquic 1.9.3 does support X25519MLKEM768. Its IANA codepoint is
`0x11ec` in `aioquic/tls.py:383-390`. The hybrid key exchange generates
both an ML-KEM-768 key and an X25519 key at `aioquic/tls.py:1181-1184`,
the client side decapsulation and concatenated shared secret are at
`aioquic/tls.py:1213-1238`, and the server side encapsulation plus
recursive X25519 component is at `aioquic/tls.py:1250-1262`.

The default supported group list is built in `Context.__init__` at
`aioquic/tls.py:1547-1557`. When the cryptography backend supports both
X25519 and ML-KEM, the order is:

1. X25519MLKEM768
2. X25519
3. SECP256R1
4. SECP384R1
5. X448, if supported

The client sends key shares only for the first two supported groups at
`aioquic/tls.py:1806-1818`, while the `supported_groups` extension
carries the whole list at `aioquic/tls.py:1844-1847`. On the server, if
both sides support X25519MLKEM768, aioquic restricts its selection list
to that group even if using it requires HelloRetryRequest
(`aioquic/tls.py:2389-2399`). Otherwise it uses the client's first key
share in a mutually supported group (`aioquic/tls.py:2400-2403`) or
sends HelloRetryRequest (`aioquic/tls.py:2404-2418`).

There is no public supported-groups configuration knob.
`QuicConfiguration`'s internal fields at
`aioquic/quic/configuration.py:140-157` have no group list, and
`tls.Context.__init__` at `aioquic/tls.py:1475-1487` takes no group
parameter. The integration test therefore removes X25519MLKEM768 from
the private `_supported_groups` list of newly created server contexts
when it needs to force X25519. The client still offers the hybrid group
first, so the test also distinguishes the selected group from the first
offered group.

## 4. Is the negotiated group exposed after the handshake?

Not by aioquic 1.9.3's public state.

On the client, the actual selected group is read from ServerHello as
`peer_hello.key_share` at `aioquic/tls.py:2019-2028`. That local value
is used to choose which `KeyExchange` object completes, but it is not
stored on the context. `_key_exchanges` cannot be used instead: it was
populated from the client's offered key shares, plural, at
`aioquic/tls.py:1812-1818`. In a normal default handshake it contains
entries for both X25519MLKEM768 and X25519, so its keys are the offered
list prefix, not the negotiated group.

On the server, the selected `peer_group` is likewise a local value
produced by the selection logic at `aioquic/tls.py:2389-2425` and passed
to `KeyExchange.respond` at `aioquic/tls.py:2505-2508`. It is not
stored either.

The post-handshake state confirms the negative. `Context` state at
`aioquic/tls.py:1560-1585` has ALPN, key schedule, certificate, session,
and private buffering fields, but no negotiated group. `KeySchedule` at
`aioquic/tls.py:1265-1272` records cipher suite and secret state, not a
group. `HandshakeCompleted` at `aioquic/quic/events.py:52-75` exposes
ALPN, cipher suite, early data, peer certificates, and resumption, but
no key exchange group. The event construction at
`aioquic/quic/connection.py:2483-2491` likewise passes no group.

The precise point where the truth still exists is the key exchange
computation: client `KeyExchange.complete` at `aioquic/tls.py:2025-2028`
and server `KeyExchange.respond` at `aioquic/tls.py:2505-2508`. The
prototype records the group only after one of those computations
succeeds. This is negotiated-group capture during the handshake, not a
read of the offered list, but it relies on private aioquic internals.
It should be replaced by an upstream accessor or explicit hook when one
exists.

## 5. Peer identity verification

py-libp2p requests the client certificate by subclassing aioquic's
connection in `libp2p/transport/quic/listener.py:54-71`. Certificate
verification itself is real libp2p peer authentication:
`libp2p/transport/quic/security.py:762-846` checks certificate validity,
extracts the libp2p extension OID, parses the embedded host key and
signature, verifies the signature over the certificate public key,
derives the peer ID, and compares it with an expected peer ID when one
is known.

`QUICConnection._verify_peer_identity_with_security` calls that verifier
at `libp2p/transport/quic/connection.py:743-747`, learns the peer ID on
inbound connections at `connection.py:749-752`, rejects mismatches at
`connection.py:753-757`, and sets `_peer_verified = True` only after
verification succeeds at `connection.py:759`. Outbound `connect()` waits
for connection establishment and then calls verification at
`connection.py:490-513`. Inbound promotion calls `connect()` at
`listener.py:1189-1195` and repeats verification at
`listener.py:1196-1215` before invoking the connection handler at
`listener.py:1222-1231`.

The prototype therefore credits `identity_authenticated` only when the
connection's `is_peer_verified` property
(`libp2p/transport/quic/connection.py:340-343`) is true and a remote
peer ID exists. It does not re-verify the certificate itself.

## 6. Why TransportUpgrader cannot see QUIC, and where the hook is

QUIC implements `IMuxedConn`, so the swarm deliberately skips the
security and muxer upgrader. Outbound, `libp2p/network/swarm.py:1361-1385`
detects `isinstance(raw_conn, IMuxedConn)` and calls `add_conn`
directly. Inbound, `swarm.py:2364-2378` does the same. Wrapping
`TransportUpgrader.upgrade_security` therefore cannot observe QUIC.

Both directions then converge in `Swarm.add_conn`, which is the usable
pre-dispatch hook:

- Outbound: `QUICTransport.dial` awaits `QUICConnection.connect()` at
  `libp2p/transport/quic/transport.py:329` before storing and returning
  the connection at `transport.py:331-344`. Since `connect()` includes
  peer verification (`connection.py:490-513`), the connection is already
  verified when the swarm dial path passes it to `add_conn`.
- Inbound: the listener invokes its connection handler only after
  `connect()` and certificate verification at
  `libp2p/transport/quic/listener.py:1189-1231`. That swarm handler then
  passes the connection to `add_conn`.

`QUICConnection.start` documents the lifecycle boundary directly: raw
transport setup, handshake, background tasks, and peer verification are
handled by `connect()`, while `start()` is the exclusive responsibility
of `Swarm.add_conn` (`libp2p/transport/quic/connection.py:393-415`).
`Swarm.add_conn` starts the muxed connection and then the `SwarmConn`
lifecycle at `libp2p/network/swarm.py:3011-3046`. `SwarmConn.start`
calls `_handle_new_streams` at
`libp2p/network/connection/swarm_connection.py:405-412`; that loop
accepts muxed streams at `swarm_connection.py:262-312` and only then
calls `swarm.common_stream_handler` at `swarm_connection.py:348-350`.
A refusal before the original `add_conn` runs therefore closes the QUIC
connection before any application stream is dispatched.

One nuance: QUIC background tasks can already parse stream frames and
put transport-level stream objects in the accept queue before the guard
runs. That is not application dispatch: no `SwarmConn`, `NetStream`, or
application protocol handler exists yet. Closing before `add_conn`
prevents those queued objects from reaching application code. It does
not retroactively prevent the peer from sending bytes.

## 7. Prototype consequences and limits

The implementation in `impl/picr-libp2p-py/picr_libp2p/quic.py` uses
these facts:

- `picr_libp2p.adapter.install()` wraps `Swarm.add_conn` even if no
  QUIC transport is registered yet. The hook covers both directions
  and later registrations.
- It monkeypatches aioquic's `Context.handle_message`,
  `KeyExchange.complete`, and `KeyExchange.respond` once per process.
  The latter two are private implementation points. The patch records
  the group whose key exchange computation succeeds on the TLS context
  active for that handshake. Server-side recursion in the hybrid
  implementation is tracked so the inner X25519 component is not
  mistaken for the outer X25519MLKEM768 group.
- The recorded suite is passed as the per-session group for the
  prototype-local guard protocol ids `/quic-v1` and `/quic`. Spec draft
  v0.2 does not define QUIC mapping rows yet. `binding_verified` is
  always false because py-libp2p QUIC has no PICR offer carriage or
  binding profile.
- By default a missing capture or missing group makes a recognized
  QUIC session unobservable. With `require_group_capture=True` the
  adapter refuses sessions without capture. If capture ran but recorded
  no group, the guard then evaluates unknown level-0 evidence instead.
  See the [guard README](../../impl/picr-libp2p-py/README.md) for limits.

This is enough for a prototype and for real loopback integration
tests. It is not a production upstream design. The needed upstream
pieces are a stable negotiated-group accessor or handshake completion
hook in aioquic, plus a documented py-libp2p QUIC connection hook after
peer verification and before swarm registration. WebTransport and
WebRTC remain outside this prototype.
