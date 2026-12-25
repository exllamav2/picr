import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { isBuiltin } from "node:module";
import test from "node:test";

import * as main from "../src/index.ts";
import * as persist from "../src/persist.ts";

import "../test-support/time-limit.ts";

const SPECIFIER = /\b(?:from\s*|import\s*\(?\s*)["']([^"']+)["']/g;

/** Every package that `entry` and the files it imports name, type-only ones included. */
function packages(entry: string): Set<string> {
  const files = [new URL(`../src/${entry}`, import.meta.url).href];
  const found = new Set<string>();
  for (const file of files) {
    for (const [, specifier] of readFileSync(new URL(file), "utf8").matchAll(SPECIFIER)) {
      if (!specifier!.startsWith(".")) {
        found.add(specifier!);
        continue;
      }
      const next = new URL(specifier!, file).href;
      if (!files.includes(next)) {
        files.push(next);
      }
    }
  }
  assert.ok(files.length > 1, "the walk followed no imports");
  return found;
}

// A browser can load the main entry only without these.
const needsNode = (name: string) => isBuiltin(name) || name === "picr-js/persist";

test("only the persist entry needs Node", () => {
  assert.deepEqual([...packages("index.ts")].filter(needsNode), []);
  assert.deepEqual([...packages("persist.ts")].filter(needsNode).sort(), ["node:fs", "picr-js/persist"]);
});

// Every name in these lists is a promise to the hosts that use it. What only the
// files of this package need must not be here.
test("the main entry exports these names and no others", () => {
  assert.deepEqual(Object.keys(main).sort(), [
    "DEFAULT_AUDIT_CAPACITY", "Guard", "GuardedEncrypter", "HYBRID_NOISE_PROTOCOLS",
    "NOISE_PROTOCOL", "NegotiationError", "RefusedError", "TLS_GROUP_NAME_TO_SUITE", "TLS_PROTOCOL",
    "UNOBSERVABLE", "canonicalPeerId", "checkedEncrypters", "defaultSuiteMapper", "guardedGater",
    "guardedNoise", "guardedTls", "peerKey", "protect", "tlsGroupNameToSuite", "tlsGroupSuite",
    "wrapConnectionEncrypter", "wrapConnectionEncrypterFactory",
  ]);
  // TypeScript lets only a subclass call `pinsChanged`.
  assert.deepEqual(Object.getOwnPropertyNames(main.Guard.prototype).sort(), [
    "beforeDial", "bindingExpected", "close", "constructor", "drainEvents", "droppedEvents",
    "exportPins", "flush", "observeSecuredConnection", "observeUnobservableConnection", "pin",
    "pinFileStatus", "pinsChanged", "requiredPqLevel", "reset", "restorePin", "setStaticPin", "stats",
  ]);
});

test("the pin file is exported from picr-libp2p-js/persist only", async () => {
  // Resolved by package name, so this also covers the exports map.
  assert.equal(await import("picr-libp2p-js/persist" as string), persist);
  const main = await import("picr-libp2p-js" as string);
  assert.deepEqual(Object.keys(persist).sort(), ["createPinFile", "openGuard"]);
  assert.deepEqual(Object.keys(persist).filter((name) => name in main), []);
});
