// Learns pins with a pin file until somebody kills it.
//
//   node pin-writer.ts loop FILE     learns and flushes one peer after another
//                                    and prints each name after its flush
//   node pin-writer.ts once FILE     learns one peer and ends without a flush
//   node pin-writer.ts refresh FILE  learns one peer, flushes, sees the peer
//                                    again later and ends
//   node pin-writer.ts failing FILE  removes the directory of the file, learns
//                                    one peer and ends

import { rmSync } from "node:fs";
import { dirname } from "node:path";

import { GROUP, defaultPinPolicy } from "picr-js";
import type { SecuredConnection } from "@libp2p/interface";

import { openGuard } from "../src/persist.ts";
import { pid } from "./peer-ids.ts";

const [mode, file] = process.argv.slice(2);
let now = BigInt(Date.now());
const guard = await openGuard(file!, defaultPinPolicy(), {
  suiteMapper: () => GROUP.X25519_MLKEM768,
  clock: () => now++,
});

function learn(name: string): void {
  const remotePeer = { toString: () => pid(name) };
  guard.observeSecuredConnection("/test", { remotePeer } as SecuredConnection<unknown>);
}

if (mode === "once") {
  learn("once");
} else if (mode === "refresh") {
  learn("refresh");
  await guard.flush();
  learn("refresh");
} else if (mode === "failing") {
  rmSync(dirname(file!), { recursive: true });
  learn("failing");
} else {
  for (let index = 0; ; index++) {
    learn(`peer-${index}`);
    await guard.flush();
    process.stdout.write(`peer-${index}\n`);
  }
}
