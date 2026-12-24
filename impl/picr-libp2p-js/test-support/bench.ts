// Times a guard with a pin file, and measures the memory of its pins:
// node --expose-gc test-support/bench.ts
// The folder is in TMPDIR. A save waits for that disk.
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setImmediate } from "node:timers/promises";
import { defaultPinPolicy } from "picr-js";
import type { Pin } from "picr-js";
import { createPinFile, openGuard } from "../src/persist.ts";
import { pid } from "./peer-ids.ts";

const REPETITIONS = 5;
const pin: Pin = {
  level: 3,
  binding: false,
  lastRefreshed: BigInt(Math.floor(Date.now() / 1000)),
  lastSuite: 0x11ec,
};

/** The median time of a call, in milliseconds. */
async function time(call: () => Promise<unknown>): Promise<number> {
  const samples: number[] = [];
  for (let repetition = 0; repetition < REPETITIONS; repetition++) {
    const start = performance.now();
    await call();
    samples.push(performance.now() - start);
  }
  return samples.sort((a, b) => a - b)[REPETITIONS >> 1]!;
}

async function heap(): Promise<number> {
  for (let i = 0; i < 3; i++) {
    // An object can live until the end of the turn that used it.
    await setImmediate();
    globalThis.gc?.();
  }
  return process.memoryUsage().heapUsed;
}

const folder = mkdtempSync(join(tmpdir(), "picr-bench-"));
try {
  for (const pins of [1_000, 100_000]) {
    const path = join(folder, `${pins}.pins`);
    await createPinFile(path);
    const guard = await openGuard(path, defaultPinPolicy());
    for (let i = 0; i < pins; i++) guard.restorePin(pid(`peer ${i}`), pin);
    const save = await time(() => {
      guard.restorePin(pid("peer 0"), pin); // Something to save.
      return guard.flush();
    });
    const open = await time(() => openGuard(path, defaultPinPolicy()));
    const before = await heap();
    const again = await openGuard(path, defaultPinPolicy());
    const bytes = ((await heap()) - before) / again.pinFileStatus().pins;
    console.log(
      `${pins} pins: save ${save.toFixed(1)} ms, open ${open.toFixed(1)} ms` +
        (globalThis.gc === undefined ? "" : `, ${bytes.toFixed(0)} bytes per pin in memory`),
    );
  }
} finally {
  rmSync(folder, { recursive: true });
}
