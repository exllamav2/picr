# picr-js

TypeScript port of the PICR v0.2 core for js-libp2p hosts. It mirrors the Rust reference implementation in `impl/picr-core` and is checked against the shared core vectors in `tests/vectors` plus randomized Rust traces replayed by `tools/difftest.sh`.

The package has no runtime dependencies. It uses erasable TypeScript syntax only, so Node 26 runs the `.ts` files directly with its built in type stripping. Node 26 or newer is required. No build step and no npm install are needed for use from source. Node does not load `.ts` files from `node_modules`, so `tools/release/npm_pack.sh` builds the installable JavaScript packages.

The package has two entry points:

- `picr-js` is the core: offers, negotiation, suites, and the in-memory pin store. The main entry imports no Node modules; `test/entry_points.test.ts` checks this.
- `picr-js/persist` adds the file-backed snapshot helpers. It needs Node, because it imports Node modules such as `node:fs` and uses the `Buffer` and `process` globals.

For strict TypeScript checks of code that imports `picr-js/persist`,
include `@types/node` in the consuming project's development dependencies
and enable the `node` types. The main entry type-checks without them.
The examples here ran on Node 26.13.1 and passed strict checking with
TypeScript 7.1.2 and `@types/node` 26.6.12.

Run the tests:

```sh
cd impl/picr-js
node --test
```

Or, from `impl/picr-js`:

```sh
npm test
```

Run one differential trace. `TRACE.json` is a generated file, not a
file in the repository; from the repository root, generate one and
replay it with:

```sh
(
  set -e
  cd impl
  trace=$(mktemp)
  trap 'rm -f "$trace"' EXIT
  cargo run -p picr-core --example gen_traces -- --seed 0 --cases 2 >"$trace"
  cd picr-js
  node bin/difftest.ts "$trace"
)
```

The replay prints `ok: 2 pin cases, 30 pin steps, 2 nego expected, 2
nego verify, 2 decode cases` for that seed. The general usage is
`node bin/difftest.ts TRACE.json`.

Times and `maxAge` are `bigint` values in the unsigned 64 bit range. Suite ids and PQ levels are integer numbers and are range checked at runtime. Pin stores are keyed by peer identity strings.

`capacity` is capped at `Number.MAX_SAFE_INTEGER`. The Rust `usize` domain allows up to 2^64 - 1 on 64 bit targets; no realistic pin store is that large, so the smaller bound is deliberate.

Save each TypeScript block in a separate `.ts` file under `impl/picr-js`
and run it with Node from that directory. The first block simulates an
authenticated hybrid TLS session. TLS does not carry PICR offers.

```ts
import {
  GROUP,
  PinStore,
  Session,
  defaultPinPolicy,
  standardRegistry,
} from "picr-js";

const registry = standardRegistry();
const store = new PinStore(defaultPinPolicy());
const session = Session.unbound(1_700_000_000n, GROUP.X25519_MLKEM768);
const outcome = store.observe("12D3KooWPeer", session, registry);
console.log(outcome.events);
if (outcome.verdict === "Refuse") throw new Error("close the connection");
```

## Sessions

Choose the kind of session that matches the handshake:

| Session | Use it when |
|---|---|
| `Session.bound(time, binding)` | `verifyBinding` or `verifyBindingAs` passed on this connection. Pass its result as `binding`. |
| `Session.unbound(time, suite)` | The handshake ran without that check. Use `null` when the transport can report a suite but did not do so this time. |
| `Session.unobservable(time)` | This transport can never say which suite ran. |

Call `observe` only when the transport authenticated the peer. In all other
cases call `observeUnauthenticated`. It applies the global floor and
`onUnknownSuite`, and it reads and writes no pins.

## File-backed persistence

Use one writer per path in a private, stable directory. Loads follow
symlinks. Saves replace the link itself. Atomic replacement needs
filesystem support. Directory sync is best effort and interrupted
saves can leave temporary files. The example assumes a missing file
means first use. If a snapshot is expected, stop on missing or invalid
input and [investigate before saving](../../docs/integration-guide.md#recovery-after-a-failed-load).

`savePinStore` and `loadPinStore`, exported from `picr-js/persist`, persist the learned records of a string-keyed `PinStore`. The format is the PICRPINS v1 deterministic binary snapshot shared byte-for-byte with the Rust, Go, and Python cores. Saving writes a unique mode-0600 temporary file in the target directory, flushes and fsyncs it, then atomically renames it over the target; the directory is fsynced best-effort where the platform supports it. On Unix the new file replaces any wider old mode.

Loading inspects the open file handle, rejects non-regular files and inputs over 64 MiB, and verifies the little-endian IEEE CRC-32 trailer before structural parsing. Keys are capped at 1024 UTF-8 bytes and must be strictly ascending in byte order. Loading validates the complete file before constructing a fresh store. Truncated, corrupt, malformed, wrong-version, unsorted, over-capacity, or impossible records are rejected with typed `PinSnapshotCorruptError` or `PinSnapshotUnsupportedVersionError`; corruption errors expose the shared canonical lowercase `reason` strings such as `checksum_mismatch` and `unsorted`. A missing path raises `PinSnapshotNotFoundError` with `code` equal to `ENOENT`. A `lastRefreshed` ahead of the clock is kept as stored; `loadPinStoreWithReport` takes the time and counts such records in `futureRecords`.

```ts
import { PinStore, defaultPinPolicy } from "picr-js";
import {
  PinSnapshotNotFoundError,
  loadPinStoreWithReport,
  savePinStore,
} from "picr-js/persist";

const path = "picr-pins.bin";
const now = 1_700_000_000n;
let store: PinStore;
try {
  const report = loadPinStoreWithReport(path, defaultPinPolicy(), now);
  if (report.futureRecords !== 0) {
    console.warn(`${report.futureRecords} pins are dated in the future, check the clock`);
  }
  store = report.store;
} catch (error) {
  if (!(error instanceof PinSnapshotNotFoundError)) {
    throw error;
  }
  store = new PinStore(defaultPinPolicy());
}

// Observe authenticated sessions, then persist while holding the same
// lock used for every other store operation:
savePinStore(path, store);
```

A process that must not wait for the disk uses `savePins`. It saves the
records of `store.export()`, writes the same bytes as `savePinStore` and lets
other work run meanwhile. `loadPins` reads the records without a store. Both
return a stamp of the file content. Pass the last stamp to the next save, and
a file that another program changed is not replaced:

```ts
import { loadPins, savePins } from "picr-js/persist";

let { pins, stamp } = loadPins(path, defaultPinPolicy().capacity);
// Restore the pins, observe sessions, and later:
stamp = await savePins(path, store.export(), stamp);
```

The call then fails with `PinSnapshotChangedError`. `createPinFile` writes an
empty snapshot and fails if the file exists. The js-libp2p guard uses these
three for its [pin file](../../docs/design/pin-files.md).

Static pins are operator configuration rather than learned evidence and are deliberately not stored in the snapshot. `PinStore` remains unsynchronized. Restoring trusts the storage, so keep the snapshot in host-protected state and use a clock that does not move backwards.
