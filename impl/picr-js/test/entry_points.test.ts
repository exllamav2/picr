import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { isBuiltin } from "node:module";
import test from "node:test";

import * as main from "../src/index.ts";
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

// Every name in these lists is a promise to the hosts that use it. What only the
// files of this package need must not be here.
test("the main entry exports these names and no others", () => {
  assert.deepEqual(Object.keys(main).sort(), [
    "Action", "ConfigError", "DAY", "GROUP", "GlobalMinAboveMaxError", "InitiatorMalformedError",
    "InvalidActionError", "InvalidRoleError", "MAX_PQ_LEVEL", "MAX_SUITES", "MismatchError",
    "NegoError", "NoMutualSuiteError", "OfferDuplicateSuiteError", "OfferError",
    "OfferMinPqLevelOutOfRangeError", "OfferNoSuitesError", "OfferTooManySuitesError",
    "OfferTrailingBytesError", "OfferTruncatedError", "OfferUnsupportedVersionError", "PICR_VERSION",
    "PinStore", "RegistryDuplicateSuiteError", "RegistryError", "RegistryLevelAboveMaxError",
    "ResponderMalformedError", "Role", "STANDARD_REGISTRY_VERSION", "Session",
    "StaticPinAboveMaxError", "SuiteRegistry", "UnknownSuiteError", "Verdict", "VerifiedBinding",
    "ZeroCapacityError", "ZeroMaxAgeError", "classicalSuiteInfo", "decodeOffer", "defaultPinPolicy",
    "encodeOffer", "enforcePolicy", "expected", "hybridSuiteInfo", "newOffer", "pqOnlySuiteInfo",
    "reportOnlyPolicy", "standardRegistry", "standardRegistryWith", "validateOffer", "validatePinPolicy",
    "verify", "verifyAs", "verifyBinding", "verifyBindingAs",
  ]);
  assert.deepEqual(Object.getOwnPropertyNames(main.PinStore.prototype).sort(), [
    "bindingExpected", "clearStaticPin", "constructor", "export", "isEmpty", "len", "observe",
    "observeUnauthenticated", "pin", "pins", "policy", "requiredPqLevel", "reset", "restore",
    "setStaticPin",
  ]);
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
