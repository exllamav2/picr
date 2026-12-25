# picr-js

The TypeScript core of PICR, which protects the choice of a cipher suite against
downgrades. It has the suite registry, the offer, the negotiation check, the pin
store and pin files. It follows the Rust core in
[`impl/picr-core`](../picr-core/README.md).

The package has no dependencies and no cryptography, and it opens no connection.

For a js-libp2p node, use the guard in
[`impl/picr-libp2p-js`](../picr-libp2p-js/README.md), which needs this package.
Use the package directly to add PICR to another transport.

**Status:** research prototype, not audited, not on npm.

## Install

Node 26 or newer:

```sh
npm config set allow-remote=root --location=project # npm 12 refuses web addresses without it
npm install https://github.com/exllamav2/picr/releases/download/v0.3.0-alpha/picr-js-0.3.0-alpha.tgz
```

In a checkout nothing has to be installed or built. Node runs the `.ts` files
directly, but not from `node_modules`. `tools/release/npm_pack.sh` therefore
builds the package above as JavaScript with type declarations.

## Use

The store learns how strong the sessions of a peer are and refuses a weaker one:

<!-- run -->
```ts
import assert from "node:assert/strict";
import { GROUP, PinStore, Session, Verdict, defaultPinPolicy, standardRegistry } from "picr-js";

const registry = standardRegistry();
const pins = new PinStore(defaultPinPolicy());

// The transport authenticated the peer and ran X25519MLKEM768.
let session = Session.unbound(1_000n, GROUP.X25519_MLKEM768);
assert.equal(pins.observe("peer-a", session, registry).verdict, Verdict.Accept);

// The next connection of the same peer ran only X25519. Close it.
session = Session.unbound(2_000n, GROUP.X25519);
assert.equal(pins.observe("peer-a", session, registry).verdict, Verdict.Refuse);
```

The [integration guide](../../docs/integration-guide.md) shows where the calls go
in a transport. It also has a program with the negotiation check, which needs a
transport that carries offers inside its handshake.

- Times and `maxAge` are `bigint` seconds. Suite ids and levels are numbers.
- `capacity` can be at most `Number.MAX_SAFE_INTEGER`.
- The store copies its policy. Changing the object later has no effect.

## Sessions

| Session | Use it when |
|---|---|
| `Session.bound(time, binding)` | `verifyBinding` or `verifyBindingAs` passed on this connection. Its result is `binding`. |
| `Session.unbound(time, suite)` | The handshake ran without that check. `null` means that the transport can report a suite but did not do so this time. |
| `Session.unobservable(time)` | This transport can never say which suite ran. |

Call `observe` only when the transport authenticated the peer. In all other cases
call `observeUnauthenticated`, which reads and writes no pins. Never treat such a
connection as the peer that it claims to be: an attacker can claim any peer. [Typed
session evidence](../../docs/design/typed-evidence.md#typescript) has the reasons
and lists the old calls.

## Keep the pins in a file

`picr-js/persist` keeps a store over a restart. It needs Node. The main entry
`picr-js` imports no Node modules and also runs in a browser.

<!-- run -->
```ts
import { defaultPinPolicy } from "picr-js";
import { createPinFile, loadPinStore, savePinStore } from "picr-js/persist";

// Only at the very first start:
await createPinFile("picr-pins.bin");

// At every start:
const pins = loadPinStore("picr-pins.bin", defaultPinPolicy());
// Observe sessions, then:
savePinStore("picr-pins.bin", pins);
```

- `createPinFile` never replaces a file. If there is one, it throws an error with the
  code `EEXIST`.
- Later, a missing file (`PinSnapshotNotFoundError`) is an error that somebody has
  to look at. Do not go on with an empty store, because it protects nobody.
- Only one process may write a file. A save replaces the whole file.
- `loadPinStoreWithReport` also counts the pins that are dated ahead of the clock.
- `loadPins` and `savePins` do the same with plain records. `savePins` lets other
  work run while the disk writes. With the stamp of the last load or save it refuses
  to overwrite a file that another program has changed (`PinSnapshotChangedError`).
- Keep the file on a local disk. While a network drive does not answer, a save holds
  up the whole program, also `savePins`.
- For a strict type check, the project needs `@types/node`.

The [integration guide](../../docs/integration-guide.md#5-keep-the-pins-over-a-restart)
has the rules, all the errors and what to do about them.

## Test

```sh
node --test
```

The tests run the shared cases in `tests/vectors/`. `bin/difftest.ts` repeats
random histories of the Rust core; `tools/difftest.sh` starts it.

## License

Apache-2.0. See `LICENSE`.
