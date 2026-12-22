import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { isBuiltin } from "node:module";
import test from "node:test";

import * as persist from "../src/persist.ts";

const SPECIFIER = /\b(?:from\s*|import\s*\(?\s*)["']([^"']+)["']/g;

// Follows relative imports from `entry`, type-only ones included, and returns
// every other specifier it meets as "file -> specifier".
function externalImports(entry: string): string[] {
  const root = new URL("../src/", import.meta.url);
  const pending = [new URL(entry, root).href];
  const seen = new Set(pending);
  const external: string[] = [];
  for (let file = pending.pop(); file !== undefined; file = pending.pop()) {
    for (const [, specifier] of readFileSync(new URL(file), "utf8").matchAll(SPECIFIER)) {
      if (!specifier!.startsWith(".")) {
        external.push(`${file.slice(root.href.length)} -> ${specifier}`);
        continue;
      }
      const next = new URL(specifier!, file).href;
      if (!seen.has(next)) {
        seen.add(next);
        pending.push(next);
      }
    }
  }
  assert.ok(seen.size > 1, "the walk followed no imports");
  return external.sort();
}

test("the main entry reaches no Node module and no other package", () => {
  // Another package could itself import Node modules, so none is allowed.
  assert.deepEqual(externalImports("index.ts"), []);
});

test("the import walk finds the Node modules behind the persist entry", () => {
  const found = externalImports("persist.ts");
  assert.ok(found.includes("persist.ts -> node:fs"), found.join(", "));
  assert.ok(found.every((entry) => isBuiltin(entry.split(" -> ")[1]!)), found.join(", "));
});

test("file persistence is exported from picr-js/persist only", async () => {
  // Resolved by package name, so this also covers the exports map.
  const subpath = "picr-js/persist";
  assert.equal(await import(subpath), persist);
  const main = await import("picr-js" as string);
  for (const name of Object.keys(persist)) {
    assert.equal(name in main, false, name);
  }
});
