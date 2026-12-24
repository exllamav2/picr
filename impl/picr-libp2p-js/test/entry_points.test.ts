import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { isBuiltin } from "node:module";
import test from "node:test";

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

test("the pin file is exported from picr-libp2p-js/persist only", async () => {
  // Resolved by package name, so this also covers the exports map.
  assert.equal(await import("picr-libp2p-js/persist" as string), persist);
  const main = await import("picr-libp2p-js" as string);
  assert.deepEqual(Object.keys(persist).sort(), ["createPinFile", "openGuard"]);
  assert.deepEqual(Object.keys(persist).filter((name) => name in main), []);
});
