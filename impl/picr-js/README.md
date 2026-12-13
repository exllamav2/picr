# picr-js

TypeScript port of the PICR v0.2 core for js-libp2p hosts. It mirrors the Rust reference implementation in `impl/picr-core` and is checked against every shared vector in `tests/vectors` plus randomized Rust traces replayed by `tools/difftest.sh`.

The package has no runtime dependencies. It uses erasable TypeScript syntax only, so Node 26 runs the `.ts` files directly with its built in type stripping. Node 26 or newer is required. No build step and no npm install are needed.

Run the tests:

```sh
cd impl/picr-js
node --test
```

or:

```sh
npm test
```

Run one differential trace. `TRACE.json` is a generated file, not a
file in the repository; from the repository root, generate one and
replay it with:

```sh
cd impl
cargo run -p picr-core --example gen_traces -- --seed 0 --cases 2 >/tmp/picr-trace.json
cd picr-js
node bin/difftest.ts /tmp/picr-trace.json
```

The replay prints `ok: 2 pin cases, 23 pin steps, 2 nego expected, 2
nego verify, 2 decode cases` for that seed. The general usage is
`node bin/difftest.ts TRACE.json`.

Times and `maxAge` are `bigint` values in the unsigned 64 bit range. Suite ids and PQ levels are integer numbers and are range checked at runtime. Pin stores are keyed by peer identity strings.

`capacity` is capped at `Number.MAX_SAFE_INTEGER`. The Rust `usize` domain allows up to 2^64 - 1 on 64 bit targets; no realistic pin store is that large, so the smaller bound is deliberate.

```ts
import {
  GROUP,
  PinStore,
  defaultPinPolicy,
  standardRegistry,
} from "picr-js";

const registry = standardRegistry();
const store = new PinStore(defaultPinPolicy());
store.observe("12D3KooWPeer", {
  time: 1_700_000_000n,
  identityAuthenticated: true,
  suite: GROUP.X25519_MLKEM768,
  bindingVerified: true,
}, registry);
```
