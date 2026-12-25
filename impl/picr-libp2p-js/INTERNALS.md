# How the JavaScript guard works inside

For maintainers of `picr-libp2p-js`. The [README](README.md) is for users. The guard
implements [draft v0.2](../../spec/draft-v0.2.md) section 7 for js-libp2p. [Research
note 015](../../docs/research/015-js-libp2p-integration.md) has the first analysis of
js-libp2p.

## Two places that judge a session

**`GuardedEncrypter`** wraps one connection encrypter. It leaves the protocol id
and the handshake to the inner Noise or TLS encrypter. After the inner `secureInbound`
or `secureOutbound` returns, and before js-libp2p makes or uses a muxer, it

1. takes the authenticated `remotePeer` that the inner encrypter returned, never the
   address that was dialed;
2. makes the base58 text of the peer ID, which is the key in the pin store;
3. maps the security protocol to a suite, for `/tls/1.0.0` from the group that ran when
   Node can report it;
4. gives the store an unbound session through `PinStore.observe`;
5. puts the audit events in the queue of the guard; and
6. aborts the message stream and throws a `RefusedError` when the verdict is
   `Refuse`.

**`guardedGater`** judges QUIC, WebTransport and WebRTC, and every connection from an
encrypter that is not wrapped. js-libp2p asks the gater about each connection, after the
peer is authenticated and before the muxer is set up. A connection that a wrapped
encrypter has already judged is not judged again: the guard marks the peer ID object of
the handshake, and js-libp2p hands that object to the gater. An encrypter of your own may
use one object for sessions that overlap, so the marks are counted. A session that the
guard refuses gets no mark.

The gater cannot name the key exchange. WebTransport has no API for the group. WebRTC
has only the new field `RTCTransportStats.tlsGroup`; Firefox did not have it when note
015 was written, and js-libp2p does not read it. So these sessions are unobservable.

js-libp2p does not tell the gater which encrypter ran, or that none did
(`dist/src/upgrader.js:195`). The address says it: QUIC, WebTransport and WebRTC have their
names in it, after the last `p2p-circuit`, because the address of a relayed connection
starts with the address of the relay. Every other connection used an encrypter without a
guard. That can be plaintext, which does not prove who the peer is, so the guard holds the
session against the pins of the peer that it claims, as level 0 without a binding, and
writes nothing ([section 7.6](../../spec/draft-v0.2.md#76-host-obligations)).
A transport of your own that secures itself needs one of these names in its addresses.
Otherwise a pinned peer is refused there.

**`protect`** puts both into the options of a node and checks that they arrive there. It
changes no state of js-libp2p and uses three of its habits (`dist/src/libp2p.js:70`,
`dist/src/libp2p.js:97` and `dist/src/components.js:19`):

- The factory of an encrypter gets the components of the node, and the gater is one of
  them. So each wrapped factory looks there for a gater of the same guard.
- js-libp2p calls `start()` of an encrypter, before the node listens. There the
  encrypter looks for others in `upgrader.getConnectionEncrypters()`.
- It calls `start()` of the gater too. The gater then knows whether any of the wrapped
  factories ran. It cannot tell nodes apart: when two nodes are made from one result,
  and only the second one replaces the list of encrypters, that node starts.

## What the caller sees of a refusal

libp2p 3.6.2 catches errors of a connection encrypter and puts their text into an
`EncryptionFailedError`. A caller of `node.dial` gets no `RefusedError` there, only
its text. So the first words, `picr pin store refused session`, are part of the public
interface and must not change. An error of the gater reaches the caller unchanged.

## Suite mapping

| js-libp2p security protocol id | PICR suite |
|---|---|
| `/noise` | `0x001d` (X25519, PQ level 0) |
| `/noise-mlkem768-hfs/0.1.0` | `0x11ec` (X25519 plus ML-KEM-768, PQ level 3) |
| `/noise-mlkem768-hfs/0.2.0` | unknown (unsettled draft id) |
| `/noise-mlkem768-hfs/0.3.0` | unknown (unsettled draft id) |
| `/tls/1.0.0` | the negotiated TLS group when it can be read, such as `0x11ec` for X25519MLKEM768; unobservable (`TransportUnobserved`, no learned-record read or write) only when the runtime cannot report a group (inbound TLS on Node 26); a reported group without a usable name (finite-field DH, non-ephemeral) is level 0 |
| anything else | unknown, treated as level 0 and reported as `SuiteUnknown` |

- Only `/noise-mlkem768-hfs/0.1.0` counts as hybrid, because the specification names
  that id. The ids 0.2.0 and 0.3.0 belong to implementation drafts and stay unknown
  until the draft settles. `@libp2p/noise` 17.0.16 has only classical X25519.
- A `suiteMapper` gets the complete result of the encrypter, for Noise with its
  `remoteExtensions`. An extension is no proof of a binding. After the guard, js-libp2p
  drops `remoteExtensions`, so the final connection does not have them.
- [`guard_mapping.json`](../../tests/vectors/guard_mapping.json) is the shared list. The
  tests compare it with the production mapping in both directions, also the names of the
  TLS groups. A name that is not in it gives `null` and does not break the handshake.

## The TLS group on Node 26

`@libp2p/tls` has no public way to the `TLSSocket`. In the JavaScript of version 3.1.20
the returned stream has a normal property `socket`, and the guard reads that.

The reader asks in this order:

1. `socket.getNegotiatedGroup()`, if the method exists. A string is a name. A number from
   0 to 0xffff is the IANA number, and any other number is an unknown suite.
2. `socket.getEphemeralKeyInfo()`, if the first is absent, throws, or gives null or
   undefined. A `name` is mapped. `{ type: "DH", size }` is the finite-field group of RFC
   7919 with that size, `ffdhe2048` (0x0100) to `ffdhe8192` (0x0104), level 0.

The names on Node 26 are `X25519MLKEM768`, `prime256v1`, uppercase `X25519` and so on. The
mapping also has the IANA spelling that newer versions of Node use.

On Node v26.13.1

- the client reports `{ type: "TLSGroup", name: "X25519MLKEM768" }`;
- the server reports `null`; and
- `getNegotiatedGroup()` does not exist.

So the dialer of a TLS session can make a pin of level 3, and the listener of the same
session learns nothing. That is a limit of Node 26. It does not mean that the listener
ran a weaker group. An alpha of Node 27 has `getNegotiatedGroup()` on both sides, and the
guard will use it by itself.

**Unobservable** means that Node cannot report: no TLS socket, no method, a method that
throws, or `null` or `undefined` from `getEphemeralKeyInfo()`. **Everything that the
socket does report counts**, because the other peer chooses the group:

- An unknown name is an unknown suite, level 0.
- `{}`, a key exchange without ephemeral keys, is an unknown suite, level 0.
- An object whose `name`, `type` or `size` throws was reported but cannot be read. It is an
  unknown suite too.

All of these are refused below a learned pin. If they were unobservable, the other peer
could dodge its pin by choosing such a group.

## No binding

js-libp2p's Noise has no field for a PICR offer, and neither has TLS. The negotiation
check compares protocol ids, not offers. So every session is unbound, `bindingExpected`
stays false and `BindingLost` cannot occur, unless the host restores a pin with a binding.
An attacker who removes only a future binding extension looks like today's network.

This wrapper could not do the strict check for Noise either. When `secureOutbound`
returns, `@libp2p/noise` has already sent message 3, and the check belongs between message
2 and message 3. Note 015 has an idea for that. It is not verified and not used.

## Early choice of the muxer

TLS can choose the muxer through ALPN, and Noise through its extensions. Both happen
inside the handshake, so the muxer may be chosen before the guard judges. No muxer or
application data is accepted by then, and a refusal keeps js-libp2p from setting the muxer
up. `checkedEncrypters` turns the early choice off, because the negotiation check runs
first.

## Audit events under load

The queue drops the oldest event, so a session with several events can be half there. The
guard gives no guarantee that every event is delivered. A host that needs every event has to
read all the time and choose a capacity for its bursts. `guard.stats()` is a new object each
time. Finding fields count findings, and one session can have several.

## The package

The package uses `picr-js` through `file:../picr-js`. That keeps `npm ci` reproducible in
this repository. `tools/release/npm_pack.sh` builds the package that users install, with the
version of `picr-js` in its place. The source is erasable TypeScript, so Node runs the `.ts`
files directly, and there is no build step in the repository.

## Tests

A test that takes more than 60 seconds ends the run, and so does a test file whose process
does not exit after its last test, for example because a server is still open.
`PICR_TEST_TIME_LIMIT` sets another number of seconds.

| Test | What is real | What is simulated |
|---|---|---|
| plain Noise connects but cannot create a pin | Two real js-libp2p nodes over loopback TCP complete Noise and yamux through the wrapper; authenticated `remoteExtensions` reach a custom mapper | Nothing. It demonstrates the real limit that plain `/noise` is level 0 and unbound |
| TLS dialer observes X25519MLKEM768 and TLS listener reports unknown on Node 26 | Two real js-libp2p nodes over loopback TCP complete TLS and yamux through the wrapper | Nothing |
| a later Noise-only connection to the same peer is refused with SuiteWeakened | A real TLS session pins X25519MLKEM768 at level 3, then a real classical Noise session to the same listener identity is refused by the dialer guard | Nothing. This is cross-transport evidence, not a claim that hybrid Noise exists |
| parallel TLS connections share one guard | Eight concurrent real loopback TLS connections to distinct peers share one dialer guard | Nothing |
| `test/negotiation-vectors.test.ts` | The message code, the check, one side of the exchange and the replay that hides it, against `../../tests/vectors/bp_c_libp2p.json` | The channel is a recorded byte stream, read in pieces of 1, 7 and 4096 bytes |
| without the check, an attack on first contact succeeds; both peers refuse an attack on first contact; the check also runs when TLS secured the connection | Two real js-libp2p nodes that have never met, and an attacker between them on loopback TCP that removes one protocol from the plaintext negotiation. Without the check they connect with Noise. With it both refuse and give the reason | Nothing |
| honest peers are verified; different honest lists are verified; one list of checked encrypters can serve several nodes | Undisturbed connections between real nodes, with application data over yamux | Nothing |
| peers without the check still connect; the required check refuses peers without the check | A checked node and a stock js-libp2p node with TLS or Noise, in both directions | Nothing |
| the learned floor still refuses a peer that has no TLS any more | A real peer that stops offering TLS passes the check and is refused by its pin | Nothing |
| broken peers are refused and disconnected; a stalled exchange ends with the upgrade timeout and is not a refusal; a lost connection is not a refusal | A real Noise handshake between two nodes, then a peer that sends invalid data, stops or hangs up | Nothing |
| an encrypter that selects the muxer itself is refused; a failed exchange aborts the connection; a node with an unusable configuration does not start | Node configuration, and an encrypter that breaks the rules | In-memory connection for the failed exchange |
| `test/protect.test.ts` | Real nodes whose options went through `protect`, with every kind of encrypter and gater that it takes. A stronger session makes the pin, and the same peer is refused with Noise only. Each session is judged once. A node with plaintext, a second guard, or other encrypters or another gater after `protect` does not start | The transport that secures itself, like in the gater tests |
| `test/gater.test.ts` | Two real js-libp2p nodes over loopback TCP. Floors, static pins and unknown-suite refusal on both sides, one judgement per connection, and the gater of the application | The transport. It skips the encrypters like a native one, and its connection is not encrypted |
| `test/unwrapped.test.ts` | Real nodes that wrap TLS and forget Noise. A pinned peer that comes back over Noise is refused on both sides, and its pin does not change. Every pin and policy that can refuse a session without a guard. Sessions that share a peer ID object are each counted once | The plaintext encrypter, which takes the peer at its word like the real one, and an encrypter that hands out one peer ID object |
| `test/relay.test.ts` | Two nodes that reach each other only through a circuit relay, a stock js-libp2p node with Noise. The guard judges the session with the relay and the one with the peer separately, and refuses the peer when it comes back through the relay with Noise only. Also two nodes over WebSocket | Nothing |
| a restarted dialer refuses the downgrade with the pins of its file | A real TLS session, a stop of both nodes, and new nodes with a guard from the pin file. The Noise session is refused. After a reset it is accepted, also after the next start | Nothing |
| `test/persist.test.ts` | Real files: restart, `SIGKILL`, a second guard on the same file, a start in 1970, links, damaged and missing files. With `tools/small_disk.sh` also a full disk | Handshakes, the waiting times and most write errors |
| protocol mapping, TLS name mapping, unknown-suite policy and expiry edges, bounded audit queue, typed refusal error | Guard and wrapper control flow | Fake secured connections and fake encrypters, no network. The hybrid Noise id in the typed refusal test is only a mapping input; no hybrid Noise cryptography runs |

The real TLS client saw `0x11ec` (X25519MLKEM768), and the pin of the dialer rose to level 3.
The real TLS server on Node v26.13.1 reported no group, which gave `TransportUnobserved` and
`SuiteUnknown`.

**The native transports are not in the test suite.** A manual run on 24 December 2026 used
`guardedGater` with `@chainsafe/libp2p-quic` 2.1.7 and with `@libp2p/webrtc` 8.0.4 in Node,
and with the newest js-libp2p packages of that day. QUIC and WebRTC-direct connected without
a floor and were refused on both sides with `globalMinPqLevel: 3`. WebRTC over a relay was
judged once per connection. WebTransport needs a browser and was not run; it asks the gater
through the same call.

## Exact versions

Note 015 read js-libp2p `main` at `10bcfec23330f7ff2aaf92dbf1b137f4924ceab5`. The versions
below come from this checkout. The committed `package-lock.json` has the complete tree.
The packages needed at run time ask for the version below or a newer one with the same major
version, so that the guard and the application can share one copy. The lock file keeps the
tests on the versions below.

| Package or runtime | Version |
|---|---|
| Node.js used for the tests | v26.13.1 |
| OpenSSL used by that Node runtime | 4.1.1 |
| `libp2p` | 3.6.2 |
| `@libp2p/interface` | 3.5.0 |
| `@libp2p/noise` | 17.0.16 |
| `@libp2p/peer-id` | 6.0.20 |
| `@libp2p/tls` | 3.1.20 |
| `@libp2p/utils` | 7.4.9 |
| `@libp2p/tcp` | 11.0.37 |
| `@libp2p/yamux` | 8.0.16 |
| `@libp2p/crypto` | 5.2.2 |
| `@libp2p/circuit-relay-v2` | 4.2.22 |
| `@libp2p/identify` | 4.1.23 |
| `@libp2p/websockets` | 10.1.31 |
| `@multiformats/multiaddr` | 13.0.3 |
| `@types/node` | 26.6.12 |
| `typescript` | 7.1.2 |
| `picr-js` | local `../picr-js`, version 0.3.0-alpha |

`@libp2p/interface`, `@libp2p/noise`, `@libp2p/peer-id`, `@libp2p/tls`, `@libp2p/utils` and
`picr-js` are needed at run time. The other packages are for the tests and the type check.
