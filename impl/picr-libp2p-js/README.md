# picr-libp2p-js

A small TypeScript package that puts the PICR learned floor inside a
js-libp2p `ConnectionEncrypter`. It is the js-libp2p counterpart of
`impl/picr-libp2p-rs` and `impl/picr-libp2p-go` and implements the
cross-session half of PICR from `spec/draft-v0.2.md` section 7: for each
authenticated peer identity, remember the highest post-quantum level that
peer has actually run with us, then log or refuse a later session below
that floor.

Status: experimental. It is not a supported security product.

The package uses `impl/picr-js` through the relative `file:../picr-js`
dependency. That keeps local `npm ci` reproducible before `picr-js` is
published; it is not publishable dependency wiring and must be rewritten
to the registry version as part of any actual npm publication. The
package uses erasable TypeScript syntax only, so Node 26.5.0 or newer runs the `.ts`
files directly with type stripping. There is no build step.

## What it does

`PicrConnectionEncrypter` wraps one js-libp2p connection encrypter. It
delegates the protocol id and the cryptographic handshake to the inner
Noise or TLS encrypter. After the inner `secureInbound` or
`secureOutbound` returns, and before js-libp2p creates or uses a muxer
(or begins any remaining post-security muxer negotiation), the wrapper:

1. uses the authenticated `remotePeer` returned by the inner encrypter,
   never the address that was dialed;
2. converts that peer id to its string form for the PICR pin store key;
3. maps the negotiated security protocol id to a PICR suite;
4. for `/tls/1.0.0`, reads the negotiated TLS key exchange group when the
   Node runtime and the emitted `@libp2p/tls` object make it reachable, and
   reports the session as unobservable only when the runtime cannot report
   a group at all (see below);
5. calls `PinStore.observe` with a session that claims no verified
   binding;
6. puts the audit events in a bounded queue shared through the `Guard`;
   and
7. aborts the secured message stream and throws `PicrRefusedError` when
   the verdict is `Refuse`.

WebRTC, WebTransport and QUIC secure themselves and use no encrypter.
`guardedGater` puts their connections in front of the same guard, see
[below](#transports-that-secure-themselves).

The wrapper uses `observe`, the method for authenticated peers, because
stock Noise and TLS authenticate the libp2p peer identity before
returning. Never wrap plaintext, an insecure development encrypter, or
any encrypter that does not authenticate the peer identity. Doing so
would let an impostor write into another peer's pin and poison the store.
The wrapper cannot detect that misuse.

The default protocol mapping is:

| js-libp2p security protocol id | PICR suite |
|---|---|
| `/noise` | `0x001d` (X25519, PQ level 0) |
| `/noise-mlkem768-hfs/0.1.0` | `0x11ec` (X25519 plus ML-KEM-768, PQ level 3) |
| `/noise-mlkem768-hfs/0.2.0` | unknown (unsettled draft id) |
| `/noise-mlkem768-hfs/0.3.0` | unknown (unsettled draft id) |
| `/tls/1.0.0` | the negotiated TLS group when it can be read, such as `0x11ec` for X25519MLKEM768; unobservable (`TransportUnobserved`, no learned-record read or write) only when the runtime cannot report a group (inbound TLS on Node 26); a reported group without a usable name (finite-field DH, non-ephemeral) is level 0 |
| anything else | unknown, treated as level 0 and reported as `SuiteUnknown` |

Only `/noise-mlkem768-hfs/0.1.0` receives hybrid suite credit because it
is the id named by the spec draft. The 0.2.0 and 0.3.0 implementation
draft ids are unknown until the draft and id settle. Released
`@libp2p/noise` 17.0.13 implements only classical X25519 Noise. Plain
`/noise` really is level 0 evidence and, because it is unbound, cannot
create a learned pin.

The shared conformance oracle for the protocol rows and TLS group-name
aliases is `../../tests/vectors/guard_mapping.json`. The tests compare
the production mapping and the vector in both directions. In particular,
every production TLS-name alias must be in the vector, every vector alias
must map to the same suite in production, and unlisted names map to null
rather than failing the handshake by themselves.

## Use

Run `npm ci --ignore-scripts` in `impl/picr-libp2p-js`. Save the first
block there as `host.ts` and run `node host.ts`. This starts a loopback
listener. Call `await node.stop()` when finished.

Install one wrapped factory per security arm, and the gater for the
transports that use neither. All of them can share one guard and therefore
one pin store. Put TLS first when local policy prefers it.

```ts
import { createLibp2p } from "libp2p";
import { tcp } from "@libp2p/tcp";
import { yamux } from "@libp2p/yamux";
import { defaultPinPolicy } from "picr-js";
import { Guard, guardedGater, guardedNoise, guardedTls } from "picr-libp2p-js";

// The default refuses a live pinned peer that weakens. Set
// onWeakened to Action.Log explicitly for a measurement-only migration.
const policy = defaultPinPolicy();
const guard = new Guard(policy);

const node = await createLibp2p({
  addresses: {
    listen: ["/ip4/127.0.0.1/tcp/0"],
  },
  transports: [tcp()],
  streamMuxers: [yamux()],
  connectionEncrypters: [
    guardedTls(guard),
    guardedNoise(guard),
  ],
  // Pass the application's own gater as the second argument.
  connectionGater: guardedGater(guard),
});
```

Before dialing, set `remotePeerId` to the destination peer ID and
query the same guard:

```ts
const advice = guard.beforeDial(remotePeerId);
if (advice.requiredPqLevel > 0) {
  // Choose a transport and configuration that can satisfy this floor.
}
if (advice.bindingExpected) {
  // A future binding implementation should be required for this peer.
}
```

The guard also exposes `requiredPqLevel`, `bindingExpected`, `pin`,
`setStaticPin`, `reset`, `exportPins`, and `restorePin`.

### Keep the pins over a restart

`new Guard(policy)` forgets its pins when the process ends. The next weak
session of every peer then looks like a first contact. A guard with a pin
file loads them again and saves every change by itself:

```ts
import { createPinFile, openGuard } from "picr-libp2p-js/persist";

// Once, in the same step that creates the identity key of the node:
await createPinFile("picr.pins");

// At every start, before createLibp2p, in place of new Guard(policy):
const guard = await openGuard("picr.pins", policy);

// At the end:
await node.stop();
await guard.close();
```

- `openGuard` fails when the file is missing or damaged. Do not go on with a
  new `Guard` then. The error says what to do.
- A new pin is saved after one second, `flush` saves at once, and `close`
  saves and ends the automatic saves. If the process ends without `close`, a
  save that is due still happens. After a crash or `process.exit()` the
  changes of the last second are missing.
- A failed save does not stop the node or its protection. The guard logs the
  first failure and tries again every 10 seconds. `pinFileStatus()` shows the
  last error, the number of pins and whether the file is up to date.
- Use one file per node, and stop the node before a tool changes the file. A
  guard does not overwrite a file that another program changed. `flush` and
  `close` then fail with `PinSnapshotChangedError`.
- A save pauses the event loop for about 5 ms with 10,000 pins and for about
  70 ms with 100,000, which is the default capacity (measured on one desktop
  computer).
- The file works with the Rust, Go and Python guards too.
- `picr-libp2p-js/persist` needs Node. In a browser use `exportPins` and
  `restorePin` with storage of your own.

[Pin files](../../docs/design/pin-files.md) has all the rules and limits.

The guard writes each log line to the console as one line. To use another
log, pass `{ logger }` with the functions `warn(message, fields)` and
`error(message, fields)`.

### Other encrypters and mappers

A peer is a `PeerId`, its base58 text, as in `12D3KooW…` or `Qm…`, or its
CID form, as in `bafz…` or `k51…`. Pins are stored under the base58 text.
Other text throws a `RangeError`. `canonicalPeerId()` does the same
conversion for your own use.

For another authenticated encrypter, wrap the object with
`wrapConnectionEncrypter(inner, guard)` or wrap its components factory
with `wrapConnectionEncrypterFactory(factory, guard)`. A custom suite
mapper can be supplied with `new Guard(policy, { suiteMapper })`. The
mapper receives the complete secured result, including Noise
`remoteExtensions` when present. It must report the suite that actually
ran. Reporting a stronger suite because it was configured or offered is
store poisoning, not evidence. Extension presence is not PICR binding
verification either. After the wrapper returns, the stock libp2p
upgrader drops `remoteExtensions`, so they are not available on the
final connection object.

### Experimental negotiation check

js-libp2p peers choose between TLS and Noise in plaintext. An attacker who is
present on the first connection can remove TLS, and the learned floor has no
history to compare with. The EXPERIMENTAL negotiation check of
[spec/bp-c-libp2p.md](../../spec/bp-c-libp2p.md) closes this gap between two
peers that both run it. After the security handshake, each peer sends the
protocols it was willing to use through the secured channel. If the lists
select another protocol than the one that ran, both close the connection
before the muxer starts.

`checkedEncrypters` replaces the two factories in the example above:

```ts
import { Guard, checkedEncrypters } from "picr-libp2p-js";

const node = await createLibp2p({
  addresses: {
    listen: ["/ip4/127.0.0.1/tcp/0"],
  },
  transports: [tcp()],
  streamMuxers: [yamux()],
  // TLS and then Noise, both wrapped by guard, with the check.
  connectionEncrypters: checkedEncrypters(guard),
});
```

- **A refusal is a `NegotiationError`.** Its text names the protocol that both
  peers support and the one that ran. js-libp2p keeps only that text, in the
  `EncryptionFailedError` that `node.dial` throws. It does not report inbound
  failures to the application, so a listener finds them in
  `guard.stats().negotiationRefused` and in the debug log.
- **Peers without the check still connect.** They are counted in
  `guard.stats().negotiationAbsent`. An attacker cannot fake this state,
  because the answer comes through the secured channel. Against such a peer,
  first contact stays unprotected. The option `requireNegotiationCheck: true`
  refuses these peers instead. Use it when every peer of the node runs the
  check.
- **The learned floor works as before.** The check adds no evidence to the
  pin store and lifts no pin. A peer that drops TLS on purpose passes the
  check and is still refused below its pin.
- **Use the result as the whole list.** The check needs all protocols, so the
  node does not start when it has another encrypter. The option `encrypters`
  sets another list or order. Put post-quantum protocols first, because the
  dialer's order decides.
- **The muxer is negotiated after the check.** js-libp2p normally selects it
  inside the security handshake when the other peer supports that. A connection
  between two peers with the check takes one more round trip for that, and a
  dialer takes another one for the check.
  [`tools/interop`](../../tools/interop/README.md#cost) has measurements.
- It covers transports that use the connection encrypters: TCP, WebSocket and
  connections through a relay. WebTransport and WebRTC do not choose their
  security protocol this way.

## TLS suite reporting on Node 26

`@libp2p/tls` does not expose the `TLSSocket` through a public accessor.
In the emitted JavaScript for version 3.1.18 the returned message stream
has a normal `socket` property, and this prototype reads it. That is a
private implementation detail, not a stable upstream API.

The reader first feature-detects `socket.getNegotiatedGroup()`. When the
method returns a string, that name is mapped to the IANA codepoint. When
it returns a number, a value in 0..0xffff is the codepoint itself; any
other number is an unknown suite (`null`, level 0). If the method is absent, throws, or returns null or undefined, the reader falls back to `socket.getEphemeralKeyInfo()`: a string
`name` is mapped to the IANA codepoint, and `{ type: "DH", size }` maps to
the RFC 7919 finite-field codepoint for that size. The name mapping covers
the names observed on Node 26, including `X25519MLKEM768` to `0x11ec`,
`prime256v1` to `0x0017`, and uppercase `X25519` to `0x001d`, as well as
the IANA-style spellings used by the newer Node API.

On the tested Node v26.13.1 runtime:

- the TLS client socket reports
  `{ type: "TLSGroup", name: "X25519MLKEM768" }` through
  `getEphemeralKeyInfo()`;
- the TLS server socket reports `null`; and
- `getNegotiatedGroup()` does not exist.

Therefore an outbound TLS session can pin level 3, while the inbound side
of the same honest session reports no group. The mapper returns the
`UNOBSERVABLE` sentinel for that case, and the guard records the session as
`TransportUnobserved` with `suite: null`, plus a `SuiteUnknown` finding at
the `onUnknownSuite` action. This asymmetry is a Node 26 reporting limit,
not evidence that the server ran a weaker group. Node v27 alpha has a
dual-side `getNegotiatedGroup()` API, but that API is not present in the
supported Node 26 runtime used here. The wrapper will use it automatically
if a future runtime provides it.

An unobservable session is handled as the picr-js core handles it. Global
floors and static pins still apply, so a session that falls below either
is refused. The learned pin is neither read nor written, so an inbound TLS
session without a reported group does not refuse a pinned peer under the
default policy (`onWeakened: Action.Refuse`). A TLS session that reports a
recognised group below the learned level is still refused with
`SuiteWeakened`. A reported group name the mapping does not recognise is
still an unknown suite (`null`), not unobservable.

Unobservable means the runtime cannot report: no TLS socket, no reporting
method, a reporting method that throws, or `getEphemeralKeyInfo()` returning
`null` or `undefined` (the server side). Anything the client socket does
report counts as a report, because the remote side chooses the group. A
throwing property read on the object returned by `getEphemeralKeyInfo()`
(for example a throwing `name`, `type` or `size` getter) is a reported but
unreadable group: it maps to `null`, an unknown suite at level 0, not to
`UNOBSERVABLE`. Node reports a
finite-field group as `{ type: "DH", size: 2048 }` with no name; that maps
to `ffdhe2048` (0x0100) through `ffdhe8192` (0x0104), level 0. A
non-ephemeral exchange is reported as `{}`, an unknown suite at level 0.
Both are refused with `SuiteWeakened` against a learned pin under the
default policy. Treating them as unobservable would let the remote side
dodge a learned pin by choosing such a group.

A consequence of the Node 26 limit: a js-libp2p listener never enforces
learned pins on inbound `/tls/1.0.0`. Global floors and static pins still
apply there.

The default policy stays `Action.Refuse` for `onWeakened`. Setting
`onUnknownSuite` to `Action.Refuse` still refuses every inbound TLS session
on Node 26, because an unobservable session counts as an unknown suite. Use
that setting only where inbound TLS lockout is acceptable until a runtime
or upstream API can report the server side group.

## Refusal behavior and audit events

A refusal happens after security authentication returns and before the
upgrader creates or uses a muxer. If early muxer negotiation did not
already select one inside the security handshake, it also happens before
post-security muxer negotiation. The wrapper aborts the secured message
stream with the typed `PicrRefusedError` and then throws that same error.
The error carries `peer`, `peerKey`, `protocol`, and the PICR `outcome`.

One upstream detail matters to applications: libp2p 3.5.6 catches errors
thrown by connection encrypters and wraps their message text in
`EncryptionFailedError`. A high-level `node.dial` caller can therefore see
the `picr pin store refused session` and `SuiteWeakened` text without
being able to use `instanceof PicrRefusedError`. The typed error is still
what crosses the encrypter boundary inside the wrapper.

Audit events are held in a bounded in-memory array. The default capacity
is 1024 events and can be changed with
`new Guard(policy, { auditCapacity })`. `drainEvents()` consumes the
current queue. When the queue is full, the oldest queued event is dropped
so the newest events are kept, and `droppedEvents()` increases.
`droppedEvents()` is cumulative and draining does not reset it. The handshake never waits for an audit
consumer, and refusal is still enforced. This means the audit trail can be
incomplete under backpressure. Drops are counted per event, so a session
with several events can be partially represented. A host that needs every
event must continuously drain the queue and choose a capacity that
absorbs bursts. This prototype does not provide a lossless audit delivery
guarantee.

A refused session and a refused negotiation check each write one warning,
`picr: refused session` or `picr: refused negotiation check`, with the
fields `peer`, `protocol`, `reason`, `advice` and `left_out`. It goes to
the `logger` of the guard options, or as one line to the console. A peer
gets at most one line in 10 minutes, and lines go to at most 100 peers in
that time; `left_out` counts the refusals without a line since the last
one. A peer below its static pin gets its line even after 100 others.
`protocol` is the security protocol, or the name of a transport that has
none, such as `webrtc-direct`. `reset` allows the next line for that peer.
A reset helps only against a learned pin, and `advice` says what helps.

`guard.stats()` returns a fresh `GuardStats` copy with `accepted` and
`refused` session counts, one counter per finding kind,
`transportUnobserved`, `storeFull` (sessions whose new peer got no pin
because the store was full) and the results of the negotiation check
(`negotiationVerified`, `negotiationAbsent` and `negotiationRefused`).
Mutating the copy does not mutate the guard. Finding
counters count finding events, so one session can increase several fields.
Stats are independent of the bounded audit queue: they are never dropped
with audit events and never change verdicts. They are aggregate
observability, not a replacement for the detailed audit trail.

## What it cannot see or do

These are protocol and upstream API limits, not implementation choices
that can be patched around in this package.

### No per-handshake binding exists

Current js-libp2p Noise does not carry a PICR offer in
`NoiseHandshakePayload`, and neither does TLS. The negotiation check
compares protocol ids, not offers. Noise
does expose authenticated `remoteExtensions` after the handshake, but
there is no PICR offer field and no verification result. The wrapper
therefore never reports a verified binding.

Consequences:

- No session observed by this wrapper can set the binding latch. Unless
  the host restores a binding pin from another integration,
  `bindingExpected` remains false and `BindingLost` cannot occur.
- An attacker who strips only a future binding extension is
  indistinguishable from the current honest network.
- The learned floor cannot protect first contact. Before history exists,
  only a static pin, a nonzero global floor or the
  [negotiation check](#experimental-negotiation-check) prevents a downgrade.
- The useful protection today is the learned floor: once a peer has run
  a suite at PQ level 1 or above, a later session below that level
  produces `SuiteWeakened`, bound or not, and can be refused.

The strict Noise check also cannot be done correctly in this simple
wrapper. On the initiator, `@libp2p/noise` has already written message 3
before `secureOutbound` returns. PICR's ideal `verify_as` point is after
message 2 and before message 3. Research note 015 records a possible
transactional-send prototype hack, but it is unverified and is not used
here.

### Transports that secure themselves

WebTransport, WebRTC and QUIC do not use the configured connection
encrypters. They authenticate the peer in their own way and protect the
data with native security. js-libp2p still asks the connection gater about
each of these connections, after the peer is authenticated and before the
muxer is set up. `guardedGater` judges them there. A refusal closes the
connection, and `node.dial` throws the `PicrRefusedError` itself, not only
its text.

The guard cannot name the key exchange of such a connection. WebTransport
has no API for the negotiated group. WebRTC has only the very new
`RTCTransportStats.tlsGroup` specification field, it was absent in the
Firefox probe in research note 015, and js-libp2p does not read it. The
sessions are therefore unobservable:

- the global floor, static pins and `onUnknownSuite` apply, so
  `globalMinPqLevel: 1` refuses all of them;
- they neither read nor change the learned pin. A peer with a learned
  level can still connect over WebRTC with a classical key exchange. Do
  not read learned protection for TCP-style connections as protection for
  these transports. Set a floor or a static pin, or do not enable them.

Without `guardedGater` these connections are unguarded: no floor and no
pin applies to them (spec section 7.6).

js-libp2p takes one gater. Pass the gater of the application as the second
argument. It is asked after the guard, and its other methods work as
before. Do not put your own `denyInboundEncryptedConnection` or
`denyOutboundEncryptedConnection` over those of the result, because the
guard judges in these two. A connection that a wrapped encrypter has
already judged is not judged again.

### The wrapper sees only the outcome

The wrapper does not see which security proposals were sent or rejected
during multistream-select negotiation. It sees the protocol that won. It
cannot distinguish an attacker stripping a strong proposal from a peer
that never supported it on first contact. The learned floor is what makes
a later weaker outcome visible. The
[negotiation check](#experimental-negotiation-check) can tell the two apart,
because it asks the peer inside the secured channel.

TLS early muxer negotiation through ALPN and Noise early muxer
negotiation through extensions happen inside the inner security
handshake. No muxer data or application data is accepted before the
wrapper decision. A refusal still prevents js-libp2p's muxer setup and
application use.

### Time and pin keys

The default clock is the system time in seconds. Within one process it does
not go backwards. Over a restart the guard cannot check it. Pins from a pin
file stay in force when the clock is behind, and a pin that is first learned at
such a time can expire when the clock is corrected (spec section 7.6). Start
the node after the time service. Anyone who can write the pin file can lower
pins.

Pins are keyed by peer identity string alone. Proof on one transport
becomes a requirement on all transports. That is intentional downgrade
protection, and it can also refuse an honest peer whose transports differ
because `onWeakened` is `Action.Refuse` by default. The operator escape is
`reset`, or an explicit `Action.Log` measurement policy.

## Tests

Run inside this directory:

```sh
npm ci --ignore-scripts
node --test
```

A test that takes more than 60 seconds ends the run, and so does a test
file whose process does not exit after its last test, for example because
a server is left open. `PICR_TEST_TIME_LIMIT` sets another number of
seconds.

The package-lock is already present for the exact dependency tree used
here. Test coverage:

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
| `test/gater.test.ts` | Two real js-libp2p nodes over loopback TCP. Floors, static pins and unknown-suite refusal on both sides, one judgement per connection, and the gater of the application | The transport. It skips the encrypters like a native one, and its connection is not encrypted |
| `test/relay.test.ts` | Two nodes that reach each other only through a circuit relay, a stock js-libp2p node with Noise. The guard judges the session with the relay and the one with the peer separately, and refuses the peer when it comes back through the relay with Noise only. Also two nodes over WebSocket | Nothing |
| a restarted dialer refuses the downgrade with the pins of its file | A real TLS session, a stop of both nodes, and new nodes with a guard from the pin file. The Noise session is refused. After a reset it is accepted, also after the next start | Nothing |
| `test/persist.test.ts` | Real files: restart, `SIGKILL`, a second guard on the same file, a start in 1970, links, damaged and missing files. With `tools/small_disk.sh` also a full disk | Handshakes, the waiting times and most write errors |
| protocol mapping, TLS name mapping, unknown-suite policy and expiry edges, bounded audit queue, typed refusal error | Guard and wrapper control flow | Fake secured connections and fake encrypters, no network. The hybrid Noise id in the typed refusal test is only a mapping input; no hybrid Noise cryptography runs |

On the test host, the real TLS client observation was
`0x11ec` (X25519MLKEM768), and the dialer pin rose to level 3. The real
TLS server observation on Node v26.13.1 reported no group, producing
`TransportUnobserved` and a `SuiteUnknown` finding, for the reason
documented above. The integration test checks the `TransportUnobserved`
event.

The native transports themselves are not in the test suite. A manual run on
24 December 2026 used `guardedGater` with `@chainsafe/libp2p-quic` 2.1.7 and
with `@libp2p/webrtc` 8.0.4 in Node, and with the newest js-libp2p packages
of that day. QUIC and WebRTC-direct connected without a floor and were
refused on both sides with `globalMinPqLevel: 3`. WebRTC over a relay was
judged once per connection. WebTransport needs a browser and was not run;
it asks the gater through the same upgrader call.

## Exact versions

Research note 015 read js-libp2p `main` at commit
`10bcfec23330f7ff2aaf92dbf1b137f4924ceab5`. The versions below come from this checkout.

| Package or runtime | Version |
|---|---|
| Node.js used for the tests | v26.13.1 |
| OpenSSL used by that Node runtime | 4.1.1 |
| `libp2p` | 3.5.6 |
| `@libp2p/interface` | 3.5.0 |
| `@libp2p/noise` | 17.0.13 |
| `@libp2p/peer-id` | 6.0.20 |
| `@libp2p/tls` | 3.1.18 |
| `@libp2p/utils` | 7.4.7 |
| `@libp2p/tcp` | 11.0.36 |
| `@libp2p/yamux` | 8.0.14 |
| `@libp2p/crypto` | 5.2.1 |
| `@libp2p/circuit-relay-v2` | 4.2.22 |
| `@libp2p/identify` | 4.1.23 |
| `@libp2p/websockets` | 10.1.31 |
| `@multiformats/multiaddr` | 13.0.3 |
| `@types/node` | 26.6.12 |
| `typescript` | 7.1.2 |
| `picr-js` | local `../picr-js`, version 0.2.0-alpha |

In `package.json`, `@libp2p/interface`, `@libp2p/noise`, `@libp2p/peer-id`,
`@libp2p/tls`, `@libp2p/utils` and `picr-js` are runtime dependencies.
`libp2p`, `@libp2p/tcp`, `@libp2p/yamux`, `@libp2p/crypto`,
`@libp2p/circuit-relay-v2`, `@libp2p/identify`, `@libp2p/websockets` and
`@multiformats/multiaddr` support the integration tests. The development
dependencies `typescript` and `@types/node` are for the CI type check.

Important exact versions in the committed `package-lock.json` include
`@libp2p/multistream-select` 7.0.34, `multiformats` 14.0.8, and `uint8arrays`
6.1.1. The lockfile is the authoritative record for the complete tree.
