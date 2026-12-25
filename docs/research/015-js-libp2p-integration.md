# js-libp2p integration: hook points and a first PR

This is an upstream design study. The
[JavaScript guard](../../impl/picr-libp2p-js/README.md) wraps Noise and
TLS. It treats a missing server-side group on Node 26 as unobservable.
The browser transports discussed below pass through `guardedGater`, as
unobservable sessions.

Date: 2026-12-11. Based on a read of libp2p/js-libp2p `main` at
`10bcfec23330f7ff2aaf92dbf1b137f4924ceab5` (shallow clone). Noise lives
in the same repository: `@libp2p/noise` is
`packages/connection-encrypter-noise` and its package metadata points
at `libp2p/js-libp2p`
(`packages/connection-encrypter-noise/package.json:7-11`), so there was
no separate ChainSafe clone to record. Package versions in the monorepo: libp2p
3.5.6, @libp2p/interface 3.4.0, @libp2p/multistream-select 7.0.34,
@libp2p/noise 17.0.12, @libp2p/tls 3.1.17, @libp2p/webrtc 8.0.1,
@libp2p/webtransport 6.0.49. There is no lockfile in the repository
root. Node questions were checked with the system `/usr/bin/node`
v26.13.1, plus downloaded copies of v26.15.0 and
v27.0.0-alpha.0.3.0. Browser API questions were checked against
w3c/webtransport `52f63bba7b9e01d793a36c84864c43f342ba4871`,
w3c/webrtc-stats `65f9a772b59c9a69ff41552bba06edd1596feb8c`, and a
live Firefox 161.0.1 probe. Status: working document. Companion to
note 012 (rust-libp2p), note 014 (go-libp2p), and note 010
(py-libp2p). This note maps the same plan onto the TypeScript stack:
where selection happens, what each transport can report, where the pin
store can sit, and the smallest upstream PR.

---

## 1. Where security protocol selection happens

For transports that use the stock upgrade path, including TCP and
WebSockets (`packages/transport-tcp/src/tcp.ts:102`,
`packages/transport-tcp/src/listener.ts:183`,
`packages/transport-websockets/src/index.ts:143`,
`packages/transport-websockets/src/listener.ts:276`), security
selection is in `Upgrader`. The configured factories become objects in
array order (`packages/libp2p/src/libp2p.ts:117-125`), and the
upgrader inserts them into a `Map` by protocol id
(`packages/libp2p/src/upgrader.ts:115-117`). Outbound security
negotiation takes `Array.from(this.connectionEncrypters.keys())` and
calls `mss.select` (upgrader.ts:429-436). Inbound negotiation calls
`mss.handle` with the same keys (upgrader.ts:403-418).

`mss.select` tries the protocol ids one at a time, in list order, and
returns the first id the responder echoes back
(`packages/multistream-select/src/select.ts:66-102`). `mss.handle`
echoes a supported id, answers `na` for an unsupported one, and keeps
reading (`packages/multistream-select/src/handle.ts:79-87`,
`:102-104`). The strip attack is therefore the same shape as in
rust-libp2p and go-libp2p: a forged `na` for the hybrid proposal,
after which the dialer itself proposes classical `/noise`. On the
stock unprotected path, nothing in this negotiation is authenticated.
The wire-level detail is also
missing after the fact: `select` sees each response but returns only
the selected protocol (select.ts:92-104), so the guard cannot later
reconstruct which proposals were sent or rejected. The successful rule
matches PICR's multistream-shaped `expected`: the first protocol in
the initiator's order that the responder supports.

The outcome does survive, unlike in rust-libp2p. `_performUpgrade`
destructures `protocol: cryptoProtocol` out of the encryption result
(upgrader.ts:297-301), passes it into `_createConnection`
(upgrader.ts:357-367), and `Connection.encryption` exposes it
(`packages/interface/src/connection.ts:136-138`, implementation at
`packages/libp2p/src/connection.ts:76`). Security runs before muxer
selection: encryption completes by upgrader.ts:311, the encrypted
connection gater hook runs at :330, and muxer negotiation starts only
at :339-341.

Transports with native security bypass this stage. `_performUpgrade`
sets `cryptoProtocol` to the string `native` when `skipEncryption` is
true (upgrader.ts:280-287). WebTransport and WebRTC both use that
path, as section 4 describes, so `Connection.encryption` does not
distinguish them or report their real key exchange.

## 2. TLS (@libp2p/tls on node:tls)

- Yes, the Node implementation uses `node:tls`. It imports
  `TLSSocket` and `connect` at
  `packages/connection-encrypter-tls/src/tls.ts:21`, wraps the
  underlying duplex in `new TLSSocket` for inbound at :137-142, and
  calls `connect` for outbound at :143-147. The browser build throws
  `TLS encryption is not possible in browsers` in its constructor and
  both secure methods (`tls.browser.ts:8-10`, `:18-24`).
- The socket options are built at tls.ts:99-132. TLS 1.3 is pinned as
  both minimum and maximum (:102-104), certificate verification is
  replaced with the libp2p certificate check (`rejectUnauthorized:
  false` at :105-106, then `verifyPeerCertificate` at :167-171), and
  ALPN carries the muxer list (:108-131). There is no `ecdhCurve` in
  that object, `tls()` takes no configuration argument
  (`index.ts:33-35`), and `rg -n "ecdhCurve"
  packages/connection-encrypter-tls` produced no hits at this commit.
  The group list is therefore entirely the Node runtime default.
- Certificates are generated per connection: `generateCertificate` is
  awaited inside `_encrypt` (tls.ts:99-100). The certificate carries
  the libp2p public key extension OID 1.3.6.1.4.1.53594.1.1
  (`utils.ts:26`, inserted at :124-136), and the peer check validates
  that extension and the signature over the certificate public key
  (utils.ts:62-93). Unlike rust-libp2p and go-libp2p, the certificate
  is not frozen at process or config startup, so a per-connection
  offer extension is technically possible. It still does not make
  BP-T attractive for TLS for the reasons below.
- The returned object contains only `remotePeer`, the wrapped message
  stream, and an optional muxer (tls.ts:189-193). The `TLSSocket` is
  stored in the private field `socket` of `EncryptedMultiaddrConnection`
  (`utils.ts:264-282`) and `toMessageStream` returns that wrapper
  (utils.ts:379-380). There is no public accessor for the socket or
  for any key exchange state. I verified with `npm pack
  @libp2p/tls@3.1.17` that the emitted JavaScript has a normal
  `this.socket = socket` property at `dist/src/utils.js:231`, so a
  zero-fork experiment can read it at runtime, but that is a private
  implementation detail and not a stable hook.
- The authenticated-restatement half of BP-C fits the encrypter
  wrapper: after the inner secure method returns, before muxer
  negotiation, both sides could restate their plaintext offer views
  over the encrypted `MessageStream`. The wrapper knows its role from
  whether `secureInbound` or `secureOutbound` was called. The capture
  half does not fit the encrypter wrapper: multistream-select has
  already consumed the security negotiation before the encrypter is
  invoked, and `select` returns only the selected protocol
  (select.ts:92-104). A pass-through `ConnectionProtector` is the
  possible zero-fork capture point because the upgrader invokes it
  before security negotiation (upgrader.ts:268-275) and its interface
  is just stream-in, stream-out
  (`packages/interface/src/connection-protector.ts:3-8`). Combining
  that tee with the encrypter-wrapper restatement is an implementable
  shape, but I did not implement it. BP-C still needs the plaintext
  offer exchange, version or capability discovery, failure behavior,
  and exact restatement format specified before it can be mandatory.

### What local Node v26 offers and reports

A loopback probe script makes a TLS 1.3 connection between two
`node:tls` sockets. A second script, `clienthello-probe.js`, parses the
ClientHello bytes from a raw TCP listener. On system Node v26.13.1
with OpenSSL 4.1.1, this was the exact default ClientHello probe
output:

```json
{
  "node": "v26.13.1",
  "openssl": "4.1.1",
  "defaultEcdhCurve": "auto",
  "clientCurve": null,
  "supportedGroups": [
    "0x11ec(X25519MLKEM768)",
    "0x11eb(SecP256r1MLKEM768)",
    "0x11ee(curveSM2MLKEM768)",
    "0x001d(x25519)",
    "0x0017(secp256r1)",
    "0x001e(x448)",
    "0x0018(secp384r1)",
    "0x0019(secp521r1)",
    "0x0029(curveSM2)",
    "0x0100(ffdhe2048)",
    "0x0101(ffdhe3072)"
  ],
  "keyShares": [
    "0x11ec(X25519MLKEM768) keyShareBytes=1216",
    "0x001d(x25519) keyShareBytes=32"
  ]
}
```

Only two initial key shares were sent: `X25519MLKEM768` (1216 bytes of
key share data) and `x25519` (32 bytes). A default loopback connection
negotiated `X25519MLKEM768`. The relevant client and server reporting
fields on v26.13.1 were:

```json
{
  "client": {
    "protocol": "TLSv1.3",
    "ephemeralKeyInfo": {
      "type": "TLSGroup",
      "name": "X25519MLKEM768"
    },
    "negotiatedGroup": "<method absent>"
  },
  "server": {
    "protocol": "TLSv1.3",
    "ephemeralKeyInfo": null,
    "negotiatedGroup": "<method absent>"
  }
}
```

So on the local v26 runtime the client socket exposes the negotiated
hybrid group as a string inside `getEphemeralKeyInfo()`, while the
server socket exposes nothing at all. A method scan printed only
`getEphemeralKeyInfo` among the key or group related public methods:

```text
[
  'disableRenegotiation',
  'exportKeyingMaterial',
  'getCipher',
  'getEphemeralKeyInfo',
  'renegotiate',
  'setKeyCert'
]
[ 'DEFAULT_ECDH_CURVE' ]
```

For name mapping, the forced-group probe on v26.13.1 printed these
fields, reformatted here for readability:

```text
X25519                 -> { type: 'ECDH', name: 'X25519', size: 253 }
secp256r1              -> { type: 'ECDH', name: 'prime256v1', size: 256 }
x448                   -> { type: 'ECDH', name: 'X448', size: 448 }
SecP256r1MLKEM768      -> { type: 'TLSGroup', name: 'SecP256r1MLKEM768' }
SecP384r1MLKEM1024     -> { type: 'TLSGroup', name: 'SecP384r1MLKEM1024' }
MLKEM768               -> { type: 'TLSGroup', name: 'MLKEM768' }
ffdhe2048              -> { type: 'DH', size: 2048 }
```

The names are not uniformly IANA names and no numeric codepoint is
returned. A guard using this API needs a string mapping, including
`prime256v1` for secp256r1 and uppercase `X25519` or `X448`.

There is a newer API, but not in v26. nodejs/node PR 67994,
`tlsSocket.getNegotiatedGroup()`, merged on 2026-12-08 and is listed
in the v27.0.0-alpha.0.3.0 release notes. It returns the IANA-style
group name as a string and works on server sockets too. I checked all
three runtimes:

```text
system: v26.13.1 openssl=4.1.1 getNegotiatedGroup=undefined
v26.15.0 downloaded: v26.15.0 openssl=3.5.10 getNegotiatedGroup=undefined
v27 alpha downloaded: v27.0.0-alpha.0.3.0 openssl=4.1.1 getNegotiatedGroup=function
```

Running the same loopback probe under v27 alpha printed
`negotiatedGroup: "X25519MLKEM768"` on both client and server. The
forced-group probe under v27 alpha printed `x25519`, `secp256r1`,
`x448`, the hybrid names, `MLKEM768`, and `ffdhe2048` in IANA-style
spelling. This is the right API for js-libp2p to use once it is in a
supported release line. Today it is alpha-only, so inbound TLS suite
reporting on v26 has no clean solution.

Two selection probes matter for the PICR TLS question. With a custom
client list `X25519:X25519MLKEM768`, the ClientHello probe sent only
the x25519 key share. When the server accepted only the hybrid, the
connection still negotiated the hybrid. With the hybrid first and the
server classical-only, the connection negotiated x25519. A
proxy probe scanning server-to-client bytes for the RFC 8446
HelloRetryRequest random value confirmed that both cases where the
selected group had no initial key share used HelloRetryRequest, while
matching cases did not:

```json
{"clientCurve":"X25519:X25519MLKEM768","serverCurve":"X25519MLKEM768","negotiated":{"type":"TLSGroup","name":"X25519MLKEM768"},"sawHelloRetryRequestRandom":true}
{"clientCurve":"X25519MLKEM768:X25519","serverCurve":"X25519","negotiated":{"type":"ECDH","name":"X25519","size":253},"sawHelloRetryRequestRandom":true}
{"clientCurve":"X25519:X25519MLKEM768","serverCurve":"X25519","negotiated":{"type":"ECDH","name":"X25519","size":253},"sawHelloRetryRequestRandom":false}
{"clientCurve":"X25519MLKEM768:X25519","serverCurve":"X25519MLKEM768","negotiated":{"type":"TLSGroup","name":"X25519MLKEM768"},"sawHelloRetryRequestRandom":false}
```

This is not a complete answer to group selection semantics, but it
confirms that key share availability and HelloRetryRequest participate.
PICR's initiator-ordered `expected` cannot simply be reused for
`/tls/1.0.0`; a TLS profile still needs its own `expected`, or TLS
needs BP-C. As in the rust and Go notes, the TLS 1.3 transcript already
covers `supported_groups`, so PICR's marginal value here is the
declared-versus-offered check and the pin store, not a new strip
defence for the extension itself.

There is one zero-fork reporting path that does not depend on any Node
accessor: a pass-through connection protector or the encrypter wrapper
sees the plaintext `MessageStream` before the TLS handshake. It can tee
the bytes and parse the ServerHello
`key_share` extension itself. I verified the required bytes are visible
on the wire with `serverhello-probe.js`:

```json
{"parsedServerHellos":[{"helloRetryRequest":false,"keyShareGroup":"0x11ec(X25519MLKEM768)"}],"nodeClientReported":{"type":"TLSGroup","name":"X25519MLKEM768"}}
{"clientCurve":"X25519:X25519MLKEM768","serverCurve":"X25519MLKEM768","parsedServerHellos":[{"helloRetryRequest":true,"keyShareGroup":"0x11ec(X25519MLKEM768)"},{"helloRetryRequest":false,"keyShareGroup":"0x11ec(X25519MLKEM768)"}],"nodeClientReported":{"type":"TLSGroup","name":"X25519MLKEM768"}}
{"clientCurve":"X25519MLKEM768:X25519","serverCurve":"X25519","parsedServerHellos":[{"helloRetryRequest":true,"keyShareGroup":"0x001d(x25519)"},{"helloRetryRequest":false,"keyShareGroup":"0x001d(x25519)"}],"nodeClientReported":{"type":"ECDH","name":"X25519","size":253}}
```

In the mismatch cases the parser saw both the HelloRetryRequest and the
final ServerHello carrying the same selected group. I did not implement
the MessageStream wrapper, so treat end-to-end use as unverified. If it
works, it is more robust than reading the private socket and works on
both TLS roles on v26, at the cost of maintaining a small TLS record
parser. The wrapper runs after any configured connection protector
(upgrader.ts:268-275), so the bytes it sees are the post-protector
logical stream. The stock pnet protector decrypts inbound bytes before
emitting them upward (`packages/pnet/src/crypto.ts:68-80`) and encrypts
outbound bytes only in `sendData` (`packages/pnet/src/crypto.ts:204-208`),
so the parser should still see TLS handshake bytes. I did not test that
composition.

## 3. Noise

### Where the offer can ride

The proto is the same shape as rust and Go:
`NoiseHandshakePayload.identity_key` is field 1, `identity_sig` field
2, and `extensions` field 4; `NoiseExtensions` has
`webtransport_certhashes` field 1 and `stream_muxers` field 2
(`packages/connection-encrypter-noise/src/proto/payload.proto:3-11`).
`createHandshakePayload` signs the static Noise key and encodes the
protobuf (`utils.ts:17-29`). The payload goes through
`SymmetricState.encryptAndHash`, which uses the current handshake hash
as associated data and then mixes the ciphertext into that hash
(`protocol.ts:83-86`). In XX, message 2 appends the responder payload
after the responder static key (`protocol.ts:250-257`) and message 3
appends the initiator payload after the initiator static key
(`protocol.ts:260-264`). This is the authenticated carrier BP-T
needs.

The handshake order is favorable. The initiator reads and decrypts
message 2 at `performHandshake.ts:31-35`, then verifies identity and
signature before sending message 3 at :37-43. The responder sends
message 2 at :74-76 and verifies message 3 at :79-82.
`decodeHandshakePayload` checks the expected peer id when present,
requires the remote static key, and verifies `identity_sig`
immediately (`utils.ts:41-58`). The deferred signature verification
problem from rust-libp2p does not exist here.

### Remote extensions are exposed, then mostly dropped

`SecuredConnection` already has a public `remoteExtensions` field
(`packages/interface/src/connection-encrypter.ts:45-55`). Noise
populates it with `handshake.payload.extensions` in both directions
(`noise.ts:96-100` outbound and `noise.ts:149-153` inbound). When the
optional extensions message is present, that is the decoded protobuf
object, so it carries both
`webtransportCerthashes` and `streamMuxers`
(`proto/payload.ts:6-9`). The TypeScript type exposed on
`INoiseConnection` is narrower and names only
`webtransportCerthashes` (`types.ts:102-106`), so type-safe access to
`streamMuxers` or a future PICR field requires widening that interface.
A wrapper around the encrypter can still read the authenticated object
with no upstream change.

The extension mechanism is already load-bearing. Unless
`skipStreamMuxerNegotiation` is set, both handshake roles copy the
upgrader's muxer ids into `extensions.streamMuxers`
(`noise.ts:169-184` outbound, `:206-221` inbound). After the handshake
`getStreamMuxer` picks the first remotely listed muxer present locally
(`noise.ts:104-123`), and the result is returned at `noise.ts:100` and
`:153`. This confirms that remote extension contents reach control-flow
decisions, not just a debug field. The same components object can also
read the real configured encrypter list: `Upgrader` exposes
`getConnectionEncrypters` (`packages/interface/src/transport.ts:221-224`,
implemented at upgrader.ts:502-504). A BP-T implementation can
therefore derive the offered security protocol vector from what will
actually be negotiated, avoiding the typed-in-list footgun recorded in
note 010.

There is a caller-facing extension input, but it is narrow and static:
`NoiseInit.extensions` is `Partial<NoiseExtensions>` where the exported
`NoiseExtensions` input type contains only `webtransportCerthashes`
(`noise.ts:18-29`). The constructor merges it once at `noise.ts:51-54`.
There is no supported caller-defined extension field today.

The stock upgrader does not retain extensions after the encrypter
returns: `_performUpgrade` destructures only `connection`, `remotePeer`,
`protocol`, and `streamMuxer` from the encryption result
(upgrader.ts:297-301), and `Connection` has no extension field. So
extensions are public at the right layer for a guard, but invisible to
ordinary application code after the upgrade.

That is not enough for strict BP-T in the simple wrapper shape. The
remote extension bytes reach the caller only after `secureOutbound` or
`secureInbound` returns. On the initiator side this is after message 3
has been written into the stream object (`performHandshake.ts:41-43`).
The ideal `verify_as` window specified by R3 is between lines 38 and
42, inside the handshake. There is no callback, promise hook, or error
return at that point today.

There is one zero-fork transactional-send hack worth recording. Noise
frames the handshake with uint16BE length prefixes
(`noise.ts:83-87`). The initiator writes message 1, reads message 2,
writes message 3, and then returns the split cipher state
(`performHandshake.ts:27`, `:32`, `:42`, `:45-53`). A shim passed as
the inner encrypter's input stream could forward the first outbound
frame, accept but withhold the second outbound frame, and let the
inner handshake complete locally. `byteStream.write` only requires
`send` to accept the bytes or later emit `drain`; it does not require
a network acknowledgement (`packages/utils/src/stream-utils.ts:245-255`).
The outer wrapper could then verify the returned `remoteExtensions`,
flush the buffered message 3 on success before returning the secured
connection, or abort before those bytes ever reach the wire on
failure. The initiator does not read again after writing message 3,
so withholding it does not prevent `secureOutbound` from returning
locally. In principle this preserves the ideal wire-level refusal
point, but it depends on the Noise frame shape and on write buffering
behavior, and it still needs a carrier for the PICR offer. I did not
implement it.
Treat it as a prototype hack, not the clean answer.

The proto decoder also prevents the Go note's unknown-field hack. The
generated encoder writes only `webtransportCerthashes` and
`streamMuxers` (`proto/payload.ts:21-32`). Unknown fields in both the
extensions message and the outer payload are skipped with
`reader.skipType` and are not preserved on the decoded object
(`proto/payload.ts:66-68`, `:213-215`). A tagged value inside
`webtransport_certhashes` should in principle be wire-authenticated and
returned in `remoteExtensions`, because the field is arbitrary bytes in
the protobuf and the object is returned unchanged. The WebTransport
use only checks that the dialed certhashes are a subset of the remote
list, so extra entries would not fail that particular js check
(`packages/transport-webtransport/src/index.ts:279-282`). I did not
run the interop experiment. Even if it works, it abuses a field that
already has WebTransport semantics. Combined with transactional sending
of message 3 it is the closest zero-fork strict-BP-T prototype I can
see, but that compounds two hacks. It is not a clean BP-T carrier.

### Is there PQ Noise?

Not in `main`. The pattern string is hardcoded as
`Noise_XX_25519_ChaChaPoly_SHA256` in both initiator and responder
construction (`performHandshake.ts:17-23`, `:60-66`). The crypto
interface has X25519 key generation and shared-key methods but no KEM
interface (`crypto.ts:5-16`), and the XX state machine hardcodes the
classical `e`, `ee`, `s`, `es`, `se` token sequence
(`protocol.ts:240-264`). A case-insensitive search for `mlkem`,
`ml-kem`, `kyber`, `hfs`, `xwing`, `post-quantum`, and `noiseHFS`
over the cloned tree produced only false positives in RSA test
fixtures, no implementation.

There is active upstream work. The exact `gh` checks on 2026-12-11
printed:

```text
$ gh issue view 3683 --repo libp2p/js-libp2p --json number,title,state
{"number":3683,"state":"OPEN","title":"noise: hybrid post-quantum handshake (X25519 + ML-KEM-768), proposed PR split"}
$ gh pr view 3761 --repo libp2p/js-libp2p --json number,title,state,isDraft,headRefOid
{"headRefOid":"727cbed84d66aa04f83c6202056905d3a5a26144","isDraft":true,"number":3761,"state":"OPEN","title":"feat(noise): add the XXhfs handshake state with ML-KEM-768"}
$ gh pr view 3762 --repo libp2p/js-libp2p --json number,title,state,isDraft,headRefOid
{"headRefOid":"49c402943a2302101a96a82a4c811bb04bbcfc37","isDraft":true,"number":3762,"state":"OPEN","title":"feat(noise): add the noiseHFS connection encrypter"}
$ gh pr view 665 --repo ChainSafe/js-libp2p-noise --json number,title,state
{"number":665,"state":"CLOSED","title":"feat: add post-quantum hybrid Noise handshake"}
```

The PR 3762 body says it is stacked on PR 3761, exports `noiseHFS()`
beside `noise()`, uses `Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256`,
and supports fallback `[noiseHFS(), noise()]` or strict `[noiseHFS()]`.
ChainSafe/js-libp2p-noise PR 665 is closed because the work moved into
the monorepo after Noise itself moved.

One mismatch matters: the draft libp2p/specs PR 727 text still names
`/noise-mlkem768-hfs/0.1.0`, while the PR 3762 body says the code uses
`/noise-mlkem768-hfs/0.2.0` because versioning is unsettled. The spec
mapping in PICR section 3 names the 0.1.0 id. Do not hardcode either
string outside a constant until upstream settles it. PR 3762 also
states the exact PICR problem in its own documentation: with fallback
enabled, an on-path attacker can strip the hybrid offer and leave
both peers on classical `/noise`.

## 4. Browser transports: WebTransport and WebRTC

This section is about browser evidence only; the separate Node
`node-datachannel` WebRTC implementation
(`packages/transport-webrtc/package.json:66`) is not assessed. Plain
answer: **for js-libp2p in a browser today, neither transport
gives the guard a negotiated key exchange group. WebTransport has no
such API at all. WebRTC has only a very new spec field, with no
support in the Firefox 161 probe and no supported js-libp2p read path.**

### WebTransport

The js-libp2p transport uses the browser global directly
(`packages/transport-webtransport/src/webtransport.browser.ts:1-3`);
the Node stub throws `Only supported in browsers`
(`packages/transport-webtransport/src/webtransport.ts:1-15`). The
package documentation says it is dial-only because listening requires
QUIC support in Node
(`packages/transport-webtransport/src/index.ts:6-10`). Dialing
constructs `new WebTransport` with `serverCertificateHashes`
(`packages/transport-webtransport/src/index.ts:141-146`). Peer
authentication is separate: `authenticateWebTransport` opens a
bidirectional stream, creates a fresh default
`noise()(this.components)`, runs `secureOutbound` on that stream,
closes the stream, and checks the returned `webtransportCerthashes`
(`packages/transport-webtransport/src/index.ts:253-285`). The actual
connection is then upgraded with `skipEncryption: true`,
`skipProtection: true`, and the WebTransport muxer
(`packages/transport-webtransport/src/index.ts:227-233`). Noise is
therefore an authentication exchange over one WebTransport stream, not
the encryption layer for later application data.

The browser API does not expose the QUIC or TLS key exchange. The
`WebTransport` interface in w3c/webtransport lists `getStats`,
`exportKeyingMaterial`, `ready`, `reliability`, `congestionControl`,
stream creation, datagrams, close state, and related members, but no
cipher or key exchange member (`index.bs:880-912`).
`WebTransportConnectionStats` contains byte, packet, loss, RTT,
datagram, send rate, and capacity fields, again no group (`index.bs:2002-2018`).
This is not a js-libp2p gap that can be fixed in user code; the
browser does not provide the evidence.

### WebRTC and WebRTC Direct

For WebRTC Direct, the code creates a negotiated data channel for the
Noise handshake
(`packages/transport-webrtc/src/private-to-public/utils/connect.ts:143-146`),
constructs a fresh default `noise({ prologueBytes })` at :202-208,
and runs `secureInbound` on the client or `secureOutbound` on the
server (`:246-277`). The result is used only for `remotePeer`; the
connection is then upgraded with `skipEncryption: true` (`:257-264`,
`:281-288`). As with WebTransport, application data is protected by
the browser-controlled WebRTC transport, while Noise authenticates
the peer over one handshake channel.

The relay-signalled WebRTC transport is less clear. The package text
says that in both WebRTC modes a Noise handshake runs after connection
establishment (`packages/transport-webrtc/src/index.ts:33-35`), but
the private-to-private code I read does not construct `noise` at all:
the dialer upgrades with `skipEncryption: true` at
`packages/transport-webrtc/src/private-to-private/transport.ts:196-203`,
and the inbound side does the same at :262-268 after SDP exchange over
an already established signaling connection
(`packages/transport-webrtc/src/private-to-private/signaling-stream-handler.ts:53-101`).
Treat the documentation sentence as unconfirmed or stale for this
transport.

Browser WebRTC statistics are the only standard web-platform evidence path. As of
w3c/webrtc-stats commit
`65f9a772b59c9a69ff41552bba06edd1596feb8c`, `RTCTransportStats` has a
`tlsGroup` member of type `unsigned short` (`webrtc-stats.html:3206-3220`).
Its text says it is the numeric identifier from the IANA TLS Supported
Groups registry and exists after DTLS negotiation completes
(`webrtc-stats.html:3359-3367`). That is exactly the `SuiteId` shape
PICR needs. The caveats are large:

- This text was merged into the spec on 2026-12-10, one day before
  this note.
- The field is not marked `required` in the WebIDL fragment
  (webrtc-stats.html:3206-3226), so even a conforming report can omit
  it.
- js-libp2p never calls `getStats` or reads `tlsGroup`: `rg -n
  "getStats\\(|tlsGroup|dtlsCipher|tlsVersion"
  packages/transport-webrtc packages/transport-webtransport` produced
  no hits.
- The `RTCPeerConnection` is stored in a private field inside the
  multiaddr connection
  (`packages/transport-webrtc/src/rtcpeerconnection-to-conn.ts:10-17`),
  so no public downstream object exposes it either.
- In the live Firefox 161.0.1 probe, two loopback peer connections
  reached `connected`. The exact serialized transport report was:

  ```json
  {
    "dtlsCipher": "TLS_AES_128_GCM_SHA256",
    "dtlsRole": "server",
    "dtlsState": "connected",
    "keys": [
      "bytesReceived",
      "bytesSent",
      "dtlsCipher",
      "dtlsRole",
      "dtlsState",
      "iceLocalUsernameFragment",
      "iceRole",
      "iceState",
      "id",
      "localCertificateId",
      "packetsReceived",
      "packetsSent",
      "remoteCertificateId",
      "selectedCandidatePairChanges",
      "selectedCandidatePairId",
      "srtpCipher",
      "timestamp",
      "tlsVersion",
      "type"
    ],
    "tlsGroup": null,
    "tlsVersion": "FEFC"
  }
  ```

  `tlsGroup` was absent from `keys`. It serialized as `null` only
  because the probe explicitly read the missing property.

Until implementations ship the stat and js-libp2p exposes or consumes
it, WebRTC sessions must report `suite: undefined`. The same is true
for WebTransport with no spec path at all.

## 5. Where the PinStore lives

Candidates, in increasing order of fit:

- **`connection:open` events.** The event type carries the final
  `Connection` (`packages/interface/src/index.ts:373-383`), which
  exposes `encryption` (`connection.ts:136-138`). It is dispatched in
  `_createConnection` after muxer creation (upgrader.ts:379-397). The
  event has no verdict return; a listener could only close the
  connection as a side effect, after muxer creation and outside the
  designed interception API. Browser-native transports only say
  `native`. Audit draining is the clean use.
- **Connection gater hooks.** `denyInboundEncryptedConnection` and
  `denyOutboundEncryptedConnection` are documented as running after
  the security handshake and before muxer negotiation
  (`packages/interface/src/connection-gater.ts:47-69`). They receive
  `(peerId, maConn)`. The upgrader passes the original
  `MultiaddrConnection`, not the secured message stream
  (upgrader.ts:330), so on TCP and WebSockets the hook has the
  authenticated peer but no protocol-specific state, extensions, or
  TLS socket. A true return value throws `ConnectionInterceptedError`
  (upgrader.ts:145-156). The upgraded hooks run after muxer creation
  (upgrader.ts:355) with the same `(peerId, maConn)` arguments. These
  hooks are useful only if the transport-specific `maConn` happens to
  expose evidence, which the stock TCP path does not. WebRTC's maConn
  does contain the private peer connection object
  (`packages/transport-webrtc/src/rtcpeerconnection-to-conn.ts:10-17`),
  but that is an unstable implementation detail and the useful stat is
  still absent in the browser probe. The hook itself may be async and
  is awaited before the upgrade continues (upgrader.ts:145-155), so a
  future `getStats()` read at least has a possible checkpoint.
- **A pass-through `ConnectionProtector` tee.** The user-facing
  protector factory is installed at
  `packages/libp2p/src/libp2p.ts:112-115`; the protector then runs
  before security negotiation (upgrader.ts:268-275), and its interface
  accepts and returns a `MessageStream`
  (`packages/interface/src/connection-protector.ts:3-8`). A protector
  that does not encrypt but only tees would see the plaintext security
  negotiation, the Noise handshake, and the TLS handshake on TCP or
  WebSockets. This is not a refusal point by itself because the peer is
  not authenticated yet, and it is an abuse of the interface's stated
  purpose, but it is the missing capture half for BP-C and the cleanest
  tee point for TLS wire evidence. A composite factory could in
  principle chain real protection and tee its plaintext output. I did
  not implement either form.
- **A `ConnectionEncrypter` wrapper.** This is the least invasive
  pin-store decision point that works without forking.
  `connectionEncrypters` is just an array of factories
  (`packages/libp2p/src/index.ts:105-110`), so a guard factory can
  construct `noise()` or `tls()`, wrap the returned
  object, and install the wrapper in the same position. The wrapper
  runs before muxer negotiation and before application data. It knows
  which protocol it wraps, receives the expected outbound peer in
  `SecureConnectionOptions.remotePeer` when the multiaddr had one
  (`connection-encrypter.ts:8-20`, passed through by the upgrader at
  upgrader.ts:288-310), and receives the authenticated remote peer and
  `remoteExtensions` in the result. Throwing after the inner secure
  method returns fails the upgrade before muxer selection.

One runtime detail helps keying but is not an interface promise:
`_performUpgrade` starts with the original `maConn` as the
`MessageStream` (upgrader.ts:254-255), and multistream-select calls
`unwrap` after selection (`select.ts:98-100`, `handle.ts:84-86`),
which returns the original stream and pushes back unread bytes
(`packages/utils/src/stream-utils.ts:257-272`). With no connection
protector, the encrypter input is therefore the same object the gater
later receives, so a guard can feature-detect `remoteAddr` or correlate
object identity for `(peer, transport)` keys. This is a runtime fact,
not part of the `ConnectionEncrypter` interface, and a protector can
replace the object at upgrader.ts:268-275. If the guard itself owns
that pass-through protector, correlation is simpler because the
protector knows exactly which object it returned.

The wrapper has three honest limits. First, in its simple form it
cannot run strict Noise `verify_as` because the initiator's message 3
has already been written by the inner encrypter. The transactional-send
shim in section 3 may keep those bytes off the wire, but that is an
unverified hack; section 6 covers the clean upstream hook. Second,
Node's v26 API
reports the TLS group only on the client side, and the zero-parsing
shortcut relies on the private emitted `socket` property. Node v27
alpha's `getNegotiatedGroup()` fixes the server side but is not in
v26; the untested wire parser in section 2 may avoid both problems.
Third, it never covers WebTransport or WebRTC because those
transports bypass the connection encrypter interface entirely.
WebTransport and WebRTC Direct instantiate their own default Noise
objects internally, and the relay-signalled transport appears to
instantiate none.

Sketch, not compiled, of the wrapper half. The PICR types are a
hypothetical TypeScript port of `picr-core`; the private socket read
is explicitly marked because it is not stable API:

```typescript
import type { ConnectionEncrypter, MessageStream, PeerId, SecuredConnection, SecureConnectionOptions } from '@libp2p/interface'

type SuiteId = number
interface Session { time: number, suite?: SuiteId, identityAuthenticated: boolean, bindingVerified: boolean }
interface Outcome { verdict: 'accept' | 'refuse', events: unknown[] }
interface PinStore { observe(peer: PeerId, session: Session, registry: unknown): Outcome }

const groups: Record<string, SuiteId> = {
  x25519: 0x001d, X25519: 0x001d, x448: 0x001e, X448: 0x001e,
  secp256r1: 0x0017, prime256v1: 0x0017, secp384r1: 0x0018,
  secp521r1: 0x0019, MLKEM512: 0x0200, MLKEM768: 0x0201,
  MLKEM1024: 0x0202, X25519MLKEM768: 0x11ec,
  SecP256r1MLKEM768: 0x11eb, SecP384r1MLKEM1024: 0x11ed
}

export function guardEncrypter (inner: ConnectionEncrypter, pins: PinStore, registry: unknown, audit: unknown[]): ConnectionEncrypter {
  async function finish (promise: Promise<SecuredConnection>): Promise<SecuredConnection> {
    const secured = await promise
    const out = pins.observe(secured.remotePeer, {
      time: Date.now(),
      suite: suiteFor(inner.protocol, secured),
      identityAuthenticated: true,
      bindingVerified: (secured as { bindingVerified?: boolean }).bindingVerified === true
    }, registry)
    audit.push(...out.events)
    if (out.verdict === 'refuse') {
      const err = new Error('PICR pin store refused connection')
      secured.connection.abort(err)
      throw err
    }
    return secured
  }
  return {
    protocol: inner.protocol,
    secureOutbound: (connection: MessageStream, options?: SecureConnectionOptions) => finish(inner.secureOutbound(connection, options)),
    secureInbound: (connection: MessageStream, options?: SecureConnectionOptions) => finish(inner.secureInbound(connection, options))
  }
}

function suiteFor (protocol: string, secured: SecuredConnection): SuiteId | undefined {
  if (protocol === '/noise') return 0x001d
  if (protocol.startsWith('/noise-mlkem768-hfs/')) return 0x11ec
  if (protocol !== '/tls/1.0.0') return undefined
  const socket = (secured.connection as any).socket // private implementation detail, not stable API
  const group = typeof socket?.getNegotiatedGroup === 'function'
    ? socket.getNegotiatedGroup()
    : socket?.getEphemeralKeyInfo?.().name
  return group == null ? undefined : groups[group]
}
```

This sketch is 49 lines. `identityAuthenticated` is true because the
inner encrypter only returns after authenticating the peer: Noise
verifies the payload signature and expected peer
(`packages/connection-encrypter-noise/src/utils.ts:41-58`), and TLS
verifies the certificate extension and expected peer
(`packages/connection-encrypter-tls/src/utils.ts:62-93`).
`bindingVerified` must still be false today unless a future Noise hook
proves otherwise; the mere presence of an
offer in `remoteExtensions` is not verification. Noise reports
0x001d. TLS reporting is runtime-dependent as section 2 describes. In
the protector-tee design, the private socket read in `suiteFor` would
be replaced by the parser result correlated to the same stream object.

## 6. A first PR, and open questions

The smallest useful steps, in order:

1. **External guard package.** Wrap configured Noise and TLS
   encrypters with the section 5 shape, optionally adding the
   pass-through protector tee for TLS wire evidence. This yields the
   learned floor plus `SuiteWeakened` and `SuiteUnknown` detection on
   stock TCP or WebSockets with no upstream change. Noise evidence is
   exact. TLS evidence is the hard part: use the client-side API, the
   private socket shortcut, the v27 accessor when available, or
   potentially the untested wire parser. `BindingLost` does not become
   meaningful until some session can honestly set `binding_verified`,
   which requires BP-T or BP-C. Browser-native transports remain
   unobserved or suite-unknown.
2. **Noise proto field plus a handshake verification hook.** The
   clean BP-T change is small but not only one proto line:
   - add `bytes picr_offer = 3` to `NoiseExtensions` in
     `packages/connection-encrypter-noise/src/proto/payload.proto`
     and regenerate `payload.ts`. Field 3 is free in current js. If
     wire compatibility with py-libp2p 1310 is preferred, note 010
     records that it instead uses field 4 (`security_protocols`) and
     field 5 (`transcript_sig`); adopting those fields is adopting
     that binding format, not carrying an opaque PICR offer;
   - derive the offered security protocol list from
     `upgrader.getConnectionEncrypters()` rather than requiring the
     operator to type a second copy;
   - widen the public extension type so callers can supply the field;
   - add an async verification callback invoked in the initiator after
     `decodeHandshakePayload` at `performHandshake.ts:38` and before
     `writeMessageC` at :42, and in the responder after
     `decodeHandshakePayload` at :82. Throwing or rejecting must abort
     the handshake. The callback needs the role, local and remote
     extension values, the negotiated protocol id or pattern, the
     authenticated remote peer once known, and, for the py wire format,
     the pre-payload transcript hash.
   The remote identity signature is already verified before the first
   callback point, so the input is authenticated. Remote extensions
   need no new output path because `remoteExtensions` already exists.
   One detail matters if js adopts the py wire format: by the time
   `readMessageB` or `readMessageC` returns, `decryptAndHash` has
   already mixed the payload ciphertext into `h` (`protocol.ts:89-92`).
   A py-style `transcript_sig` over the pre-payload hash therefore
   needs that hash captured inside the message read, not read back from
   the finished `XXHandshakeState`. Because draft PR 3761 is already
   parameterizing the handshake pattern for HFS, this hook should be
   coordinated with or stacked on that work rather than written as an
   independent XX-only patch.
3. **A dynamic local-offer path.** `NoiseInit.extensions` is static
   construction configuration (`noise.ts:22-29`, merged at :51-54).
   A floor raised from the pin store is per peer. Outbound has the
   expected peer in `SecureConnectionOptions.remotePeer`, but inbound
   usually does not know the peer until after message 3. The hook
   design has to decide whether inbound offers use only static floors
   or whether the payload can be built per connection.
4. **TLS suite evidence in `@libp2p/tls`.** Once
   `tlsSocket.getNegotiatedGroup()` reaches a supported Node release,
   the encrypter can feature-detect it and expose the result as part
   of an evidence interface. The socket is already in scope before
   the result is constructed (tls.ts:134-148, `:189-193`). On v26
   only client-side `getEphemeralKeyInfo()` exists, so complete v26
   support otherwise requires parsing the handshake or accepting
   suite-unknown inbound sessions. Upstream evidence is still cleaner
   than either local workaround.
5. **Prototype BP-C with the protector plus encrypter wrapper.** The
   protector would have to run the plaintext PICR offer exchange and
   tee the real security negotiation; the encrypter wrapper would
   authenticate the restatement. If the pass-through protector abuse
   is unacceptable, upstream needs a negotiation-transcript observer
   or another defined pre-security hook. Without one, the encrypter
   wrapper can authenticate restatements but cannot know what was
   actually offered on the wire, so BP-C fails R2.
6. **Let native transports use the configured Noise stack.**
   WebTransport creates `noise()(this.components)` directly
   (`packages/transport-webtransport/src/index.ts:263`) and WebRTC Direct
   creates `noise({ prologueBytes })(options)` directly
   (`packages/transport-webrtc/src/private-to-public/utils/connect.ts:202-208`).
   Even a perfect user-supplied Noise wrapper or extension config never
   reaches those handshakes. They need an injected encrypter factory,
   a shared PICR service in components, or transport-specific options.
7. **Wait for or upstream browser evidence.** WebTransport needs a
   browser API that does not exist. WebRTC needs implementations of
   `RTCTransportStats.tlsGroup`, then a js-libp2p path that reads the
   peer connection stats before application data.

Open questions:

- OQ-J1: which HFS protocol id is final, `/noise-mlkem768-hfs/0.1.0`
  in specs PR 727 or `/noise-mlkem768-hfs/0.2.0` in js PR 3762? The
  PICR suite mapping should track the merged id, not the draft.
- OQ-J2: should the Noise hook be generic authenticated-extension
  plumbing or PICR-specific? A generic hook is smaller upstream
  surface, but every consumer then has to get role and ordering right.
  A PICR-specific hook is easier to use correctly but encodes one
  policy into the transport.
- OQ-J3: is a tagged entry in `webtransport_certhashes` acceptable
  for a zero-fork prototype? It should be authenticated and exposed,
  but it abuses the field. I did not test interoperability of that
  hack.
- OQ-J4: for TLS, should js-libp2p wait for `getNegotiatedGroup` in a
  stable Node line, add a partial client-only evidence path now, or
  maintain a ServerHello wire parser in the guard? The first is clean,
  the second makes inbound TLS suite-unknown on v26, and the third is
  role-independent but unverified inside a `MessageStream` wrapper.
- OQ-J5: even after browsers implement `RTCTransportStats.tlsGroup`,
  `getStats()` is asynchronous. Whether the WebRTC transport can wait
  for it before exposing the connection without adding unacceptable
  latency is unconfirmed.
- OQ-J6: the private-to-private WebRTC documentation and code appear
  to disagree about whether a Noise handshake runs. This needs a
  maintainer answer before binding evidence for that transport is
  designed.
- OQ-J7: same pin-key question as rust and Go: peer id alone or
  `(peer, transport)`. Here the pressure is high because browser
  transports cannot report suites at all, so peer-only keys produce
  repeated `SuiteUnknown` and potentially `BindingLost` findings. The
  object-identity detail in section 5 makes transport-aware keys
  possible on the unprotected stock path, but not as a guaranteed
  interface.
- OQ-J8: Node's TLS default can change with the runtime and OpenSSL
  build. The guard should record what ran, not infer strength from a
  Node version. Whether js-libp2p wants an `ecdhCurve` configuration
  escape hatch is a separate upstream policy decision.
- OQ-J9: should js adopt py-libp2p 1310's `security_protocols` and
  `transcript_sig` wire format, or carry a single opaque encoded
  `PicrOffer`? The first helps the existing libp2p interop effort;
  the second carries PICR's suite ids and floor directly. This is the
  same unresolved choice as OQ-R2 in note 012 and the field-numbering
  alternative in note 014.
- OQ-J10: is a pass-through `ConnectionProtector` an acceptable
  zero-fork BP-C capture and plaintext-exchange hook, or should
  upstream expose an explicit security-negotiation transcript observer?
  The first abuses the protector interface's stated encryption
  purpose; the second is a cleaner API but requires an upstream PR.
- OQ-J11: is transactional sending of Noise message 3 a tolerable
  prototype trick or too fragile to use even in a test deployment? It
  depends on frame boundaries, the lack of a post-message-3 read, and
  `send` completion meaning local acceptance rather than network
  transmission.

## 7. Bottom line

The stock js-libp2p upgrader is a good pin-store hook: wrapping a
`ConnectionEncrypter` needs no fork, runs before muxing, sees the
authenticated peer, and can consume Noise's already-public remote
extensions. Noise is ahead of rust-libp2p in exposure and identity
verification timing, but still lacks a clean strict-BP-T verification
point inside the initiator handshake before message 3. A
transactional-send shim may simulate that wire boundary without a fork,
but it is an unverified hack. The smallest clean Noise change is
therefore a proto field plus a small callback, not remote-extension
exposure, which already exists.
TLS evidence is uneven: v26 clients can report
`X25519MLKEM768` through `getEphemeralKeyInfo()`, v26 servers report
nothing through a public Node API, and the dual-side
`getNegotiatedGroup()` API exists only in the v27 alpha tested here.
A wrapper-side ServerHello parser may be the practical role-independent
answer, but I only proved the bytes are visible, not the integration.
The wrapper is also where the authenticated half of BP-C would run;
the plaintext capture half would need the pass-through protector tee or
an upstream negotiation-transcript hook. Browser transports are
currently blind: WebTransport has no group API, WebRTC's useful stat
was only just added to the spec and was absent in the Firefox probe,
and both transports bypass the encrypter wrapper anyway.
