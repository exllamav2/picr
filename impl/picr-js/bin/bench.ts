// Times the pin store, with the scenarios of impl/picr-core/examples/bench.rs:
// node bin/bench.ts
import { GROUP, PinStore, Session, defaultPinPolicy, standardRegistry } from "../src/index.ts";
import type { Pin } from "../src/index.ts";

const REPETITIONS = 9;
const NOW = 20_000_000n;
const registry = standardRegistry();
const hybrid = Session.unbound(NOW + 200n, GROUP.X25519_MLKEM768);
const classical = Session.unbound(NOW + 200n, GROUP.X25519);
const pin: Pin = {
  level: 3,
  binding: false,
  lastRefreshed: NOW - 100n,
  lastSuite: GROUP.X25519_MLKEM768,
};
// As long as a libp2p peer ID.
const key = (i: number) => `12D3KooW${String(i).padStart(44, "0")}`;

/** The median time of one call, in nanoseconds, with a new store for each repetition. */
function time(peers: number, calls: number, call: (store: PinStore, i: number) => void): number {
  const samples: number[] = [];
  for (let repetition = 0; repetition <= REPETITIONS; repetition++) {
    const store = new PinStore({ ...defaultPinPolicy(), capacity: 1_000_000 });
    for (let i = 0; i < peers; i++) store.restore(key(i), pin);
    const start = process.hrtime.bigint();
    for (let i = 0; i < calls; i++) call(store, i);
    samples.push(Number(process.hrtime.bigint() - start) / calls);
  }
  // The first repetition only warms up.
  return samples.slice(1).sort((a, b) => a - b)[REPETITIONS >> 1]!;
}

const newKeys = Array.from({ length: 2_000 }, (_, i) => key(1_000_000 + i));
const known = key(0);
console.log("PinStore.observe, ns per call, with 1,000 and 100,000 peers");
for (const [name, calls, call] of [
  ["known peer, accepted", 20_000, (store, _) => store.observe(known, hybrid, registry)],
  ["known peer, weaker, refused", 20_000, (store, _) => store.observe(known, classical, registry)],
  ["new peer", newKeys.length, (store, i) => store.observe(newKeys[i]!, hybrid, registry)],
] satisfies [string, number, (store: PinStore, i: number) => void][]) {
  const [few, many] = [1_000, 100_000].map((peers) => time(peers, calls, call));
  console.log(`${name.padEnd(30)} ${few!.toFixed(0).padStart(8)} ${many!.toFixed(0).padStart(8)}`);
}
