# picr-libp2p-js

The PICR guard for js-libp2p. It remembers how strong the connections of each
peer were and refuses a later one that is weaker. The other peer needs no PICR,
and nothing changes on the wire.

**Status:** research prototype. No outside expert has reviewed it.

## Use

Node 26.5 or newer, with js-libp2p 3 ([tested versions](../../docs/add-picr-to-a-node.md#tested-libp2p-versions)):

```sh
npm config set allow-remote=root --location=project # npm 12 refuses web addresses without it
npm install \
  https://github.com/exllamav2/picr/releases/download/v0.3.0-alpha/picr-js-0.3.0-alpha.tgz \
  https://github.com/exllamav2/picr/releases/download/v0.3.0-alpha/picr-libp2p-js-0.3.0-alpha.tgz
```

One guard judges all connections of the node:

```ts
import { defaultPinPolicy } from "picr-js";
import { Guard, protect } from "picr-libp2p-js";

const guard = new Guard(defaultPinPolicy());

const node = await createLibp2p(protect(guard, {
  // … your options …
}));
```

`protect` wraps every connection encrypter of the options. It also adds a gater, which
judges QUIC, WebTransport and WebRTC.

[Add PICR to a node](../../docs/add-picr-to-a-node.md#javascript) has the complete
program, which CI runs.

- **Put TLS first.** Only TLS can have a post-quantum key exchange today, and
  `protect` keeps the order of your `connectionEncrypters`. Without them the node gets
  TLS and then Noise. In a browser set them to `[noise()]`, because the TLS of
  js-libp2p does not run there.
- **Your own gater still works.** Leave it in `connectionGater`. The guard judges
  first, and then yours is asked.
- **Give `protect` all options.** If the encrypters or the gater are replaced after
  it, the node does not start. But if both are replaced, nothing of the guard is left
  in the node, and it starts without protection. With an empty list of encrypters, a
  replaced gater is enough for that. And encrypters that are added after `protect` do
  not stop such a node. The gater still judges its sessions, but the guard learns no pins.
- **Plaintext is not possible.** It does not prove who the peer is, so anyone could
  write the pin of another peer. Such a node does not start.

### Each part by hand

You can also do without `protect`:

```ts
import { guardedGater, guardedNoise, guardedTls } from "picr-libp2p-js";

const node = await createLibp2p({
  // … your other options …
  connectionEncrypters: [guardedTls(guard), guardedNoise(guard)],
  connectionGater: guardedGater(guard), // your own gater goes in the second argument
});
```

Your node needs all of them, and nothing tells you when you forget one:

- The encrypters judge TCP, WebSocket and relayed connections. A session of one that
  is not wrapped counts as level 0 at the gater, so a pinned peer is refused there.
  It teaches the guard nothing.
- The gater judges QUIC, WebTransport and WebRTC, which use no encrypter. Without it
  nothing judges them, not even a static pin.
- js-libp2p takes one gater. So pass your own to `guardedGater`. Do not replace
  `denyInboundEncryptedConnection` or `denyOutboundEncryptedConnection` of the
  result, because the guard judges in these two.
- Never wrap an encrypter that does not authenticate the peer, such as plaintext.

## What the guard sees

| Connection | What the guard learns |
|---|---|
| TCP, WebSocket or relay with TLS, dialed | The group that ran, for example X25519MLKEM768 (level 3) |
| TCP, WebSocket or relay with TLS, accepted | Nothing. Node 26 does not tell a server which group ran. |
| TCP, WebSocket or relay with Noise | X25519 (level 0) |
| QUIC, WebTransport, WebRTC | Nothing |
| An encrypter that is not wrapped, such as Noise or plaintext | Level 0 |

- **A session of level 1 or higher makes a pin.** Noise is classical, so a node that
  has only Noise never learns a pin.
- **A pin counts for all transports.** A peer that ran X25519MLKEM768 over TLS is
  refused when it comes back over Noise.
- **When the guard learns nothing, the session is unobservable.** The global floor,
  static pins and `onUnknownSuite` still apply, but a learned pin does not. So a node
  that only accepts connections learns no pins from TLS, and a pinned peer can still
  connect over WebRTC. Set a static pin for a peer that must never be weaker, but
  only for a peer that you dial: a static pin above 0 refuses every TLS session that
  this peer opens to the node.
- **`onUnknownSuite: Action.Refuse` refuses every accepted TLS connection** on Node
  26, and so does a global floor above 0.

[Internals](INTERNALS.md#suite-mapping) has the exact mapping.

## Keep the pins over a restart

`new Guard(policy)` forgets its pins when the process ends. A guard with a pin file
loads them again and saves every change by itself:

```ts
import { createPinFile, openGuard } from "picr-libp2p-js/persist";

// Once, in the step that creates the identity key of the node:
await createPinFile("picr.pins");

// At every start, before createLibp2p, in place of new Guard(policy):
const guard = await openGuard("picr.pins", policy);

// At the end, also on SIGINT and SIGTERM:
await node.stop();
await guard.close();
```

- `openGuard` fails when the file is missing or damaged. Do not go on with a new
  `Guard` then.
- A new pin is saved after one second, and up to ten seconds later when saving is
  slow, for example on a busy disk. If Node ends because nothing is left to do, a
  save that is due still happens. Ctrl-C, SIGTERM, `process.exit()` and an
  uncaught error end it at once, and the changes that were not saved yet are
  missing. So a service handles `SIGINT` and `SIGTERM` and runs the two calls
  above.
- Keep the file on a local disk. While a network drive does not answer, a save holds
  up the whole node.
- `pinFileStatus()` says how many pins there are and whether the last save worked.
- In a browser there is no file. Use `exportPins` and `restorePin` with storage of
  your own.

[Pin files](../../docs/design/pin-files.md) has the rules and limits.

## Refused connections

- **The error.** For a connection with an encrypter, `node.dial` throws the
  `EncryptionFailedError` of js-libp2p. It keeps only the text of the refusal. The
  first words of the text do not change, so a program can look for
  `error.message.startsWith("picr pin store refused session")`:

  ```text
  picr pin store refused session with 12D3KooW… negotiated as /noise: level 0 is below the learned pin 3 [SuiteWeakened]
  ```

  If several addresses of the peer fail, `node.dial` throws an `AggregateError`, with
  the error of each address in `errors`.

  For QUIC, WebTransport and WebRTC `node.dial` throws the `RefusedError`
  itself, with `peer`, `protocol` and `outcome`.
- **The log.** The guard writes one warning, `picr: refused session`, to the console, or
  to the `logger` of its options, an object with `warn(message, fields)` and
  `error(message, fields)`. The fields are `peer`, `protocol`, `reason`, `advice` and
  `left_out`. A peer gets at
  most one line in 10 minutes, and `left_out` counts the refusals without a line. If the
  policy only logs weaker sessions, they get the line `picr: weaker session accepted`
  instead. When the pin store is full and a new peer gets no pin, the guard writes
  `picr: pin store is full`, at most once in an hour. Raise the `capacity` of the pin
  policy then. When the guard accepts a session whose key exchange it
  [cannot see](#what-the-guard-sees), such as any incoming TLS connection on Node, it
  writes `picr: cannot see the key exchange`, once for each protocol.
- **The counters.** `guard.stats()` counts accepted and refused sessions, every kind of
  finding and more. It never loses anything.
- **The audit events.** `guard.drainEvents()` returns them and empties the queue. The
  queue holds 1024 events unless the option `auditCapacity` changes that. When it is
  full, the oldest event is dropped and `guard.droppedEvents()` goes up. The handshake
  never waits for a reader.

[When a session is refused](../../docs/add-picr-to-a-node.md#when-a-session-is-refused)
says what each finding means and what to do.

## Other calls

A peer is a `PeerId`, its base58 text such as `12D3KooW…`, or its CID form such as
`bafz…`. Other text throws a `RangeError`.

| Call | Use |
|---|---|
| `beforeDial(peer)` | The level that this peer has to reach, and whether a binding is expected. Choose a transport that can do it. |
| `setStaticPin(peer, level)` | Refuse this peer below the level, also on first contact |
| `reset(peer)` | Forget the learned pin of a peer that changed on purpose |
| `pin(peer)`, `requiredPqLevel(peer)`, `bindingExpected(peer)` | Look at one peer |
| `exportPins()`, `restorePin(peer, pin)` | Keep the pins in your own storage |
| `wrapConnectionEncrypter(inner, guard)`, `wrapConnectionEncrypterFactory(factory, guard)` | Wrap another encrypter that authenticates the peer |
| Options `registry`, `clock`, `suiteMapper` | Your own suite table, clock or names for private protocols. A mapper must report what ran, never what was configured or offered. |

## Experimental negotiation check

js-libp2p peers choose between TLS and Noise in plaintext. An attacker who is there
on the first connection can remove TLS, and the guard has no pin yet to compare with.
The [negotiation check](../../spec/bp-c-libp2p.md) closes this gap between two peers
that both run it. After the security handshake, each peer sends the protocols it was
willing to use through the secured channel. If the lists call for another protocol
than the one that ran, both close the connection before the muxer starts.

`checkedEncrypters` makes the encrypters with the check:

```ts
import { Guard, checkedEncrypters, protect } from "picr-libp2p-js";

const node = await createLibp2p(protect(guard, {
  // … your other options …
  // TLS and then Noise, both wrapped by guard, with the check.
  connectionEncrypters: checkedEncrypters(guard),
}));
```

- **A refusal is a `NegotiationError`.** Its text names the protocol that both peers
  support and the one that ran. `node.dial` throws it as text inside an
  `EncryptionFailedError`. js-libp2p does not tell the application about inbound
  failures, so a listener finds them in `guard.stats().negotiationRefused` and in the
  log.
- **Peers without the check still connect.** `guard.stats().negotiationAbsent` counts
  them. An attacker cannot fake this, because the answer comes through the secured
  channel. The first contact with such a peer stays unprotected. The option
  `requireNegotiationCheck: true` refuses them. Use it when every peer of the node
  runs the check.
- **Pins work as before.** A peer that drops TLS on purpose passes the check and is
  still refused below its pin.
- **Use the result as the whole list.** The check needs every protocol, so the node
  does not start with another encrypter. The option `encrypters` sets another list or
  order. The order of the dialer decides, so put TLS first.
- **It costs up to two round trips**, one for the check and one because the muxer is
  then chosen after the handshake. [`tools/interop`](../../tools/interop/README.md#cost)
  has measurements.
- It covers TCP, WebSocket and relayed connections. QUIC, WebTransport and WebRTC do
  not choose their security protocol this way.

## Limits

- **A first contact is not protected by pins.** Only a global floor, a static pin or
  the negotiation check can refuse it.
- **An honest peer can be refused.** A peer that goes back to a classical transport
  stays out until somebody resets its pin or the pin expires after 180 days.
- **The guard sees what ran, not what was offered.** On first contact it cannot tell an
  attacker from a peer that never had TLS. The negotiation check can.
- **It reads the TLS group from a property that `@libp2p/tls` does not document.** A
  new version can move it. TLS sessions are then unobservable.
- **The clock.** Within a process the guard never lets it go backwards. A restart with a
  clock that is behind loses no pin, but one that is far ahead can expire pins.

The [threat model](../../docs/threat-model.md) has the full picture.

## Tests

```sh
npm ci --ignore-scripts
node --test
```

[Internals](INTERNALS.md) lists what each test covers, how the guard hooks into
js-libp2p, and the exact versions.

## License

Apache-2.0. See `LICENSE`.
