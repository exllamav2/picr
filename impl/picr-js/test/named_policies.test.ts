import assert from "node:assert/strict";
import test from "node:test";

import {
  Action,
  InvalidActionError,
  PinStore,
  SuiteRegistry,
  Verdict,
  classicalSuiteInfo,
  defaultPinPolicy,
  enforce,
  hybridSuiteInfo,
  reportOnly,
} from "../src/index.ts";
import type { PinPolicy, Session } from "../src/index.ts";

const CLASSICAL = 0x001d;
const HYBRID3 = 0x11ec;

function registry(): SuiteRegistry {
  return new SuiteRegistry([
    { id: CLASSICAL, info: classicalSuiteInfo() },
    { id: HYBRID3, info: hybridSuiteInfo(3) },
  ]);
}

function session(time: bigint, suite: number): Session {
  return {
    time,
    identityAuthenticated: true,
    suite,
    bindingVerified: false,
  };
}

test("policy without onWeakened is rejected", () => {
  const { onWeakened: _omitted, ...withoutOnWeakened } = defaultPinPolicy();
  assert.throws(() => new PinStore(withoutOnWeakened as PinPolicy), InvalidActionError);
  for (const bad of [undefined, null, "log", true, 0]) {
    assert.throws(
      () => new PinStore({ ...defaultPinPolicy(), onWeakened: bad as Action }),
      InvalidActionError,
    );
  }
  assert.equal(new PinStore(defaultPinPolicy()).policy().onWeakened, Action.Refuse);
});

test("enforce equals the default policy", () => {
  assert.deepStrictEqual(enforce(), defaultPinPolicy());
  assert.equal(enforce().onWeakened, Action.Refuse);
  assert.equal(enforce().onBindingLost, Action.Log);
  assert.equal(enforce().onUnknownSuite, Action.Log);
});

test("reportOnly differs from the default only in onWeakened", () => {
  const base = defaultPinPolicy();
  const report = reportOnly();
  assert.equal(report.onWeakened, Action.Log);
  assert.deepStrictEqual(Object.keys(report).sort(), Object.keys(base).sort());
  for (const key of Object.keys(base) as Array<keyof PinPolicy>) {
    if (key !== "onWeakened") {
      assert.deepStrictEqual(report[key], base[key], `field ${key}`);
    }
  }
});

test("weakened session is refused by enforce and logged by reportOnly", () => {
  const reg = registry();

  const enforcing = new PinStore(enforce());
  enforcing.observe("peer", session(0n, HYBRID3), reg);
  const refused = enforcing.observe("peer", session(1n, CLASSICAL), reg);
  assert.equal(refused.verdict, Verdict.Refuse);
  assert.ok(refused.events.some((event) =>
    event.kind.kind === "Finding" &&
    event.kind.finding.kind === "SuiteWeakened" &&
    event.kind.action === Action.Refuse
  ));

  const measuring = new PinStore(reportOnly());
  measuring.observe("peer", session(0n, HYBRID3), reg);
  const logged = measuring.observe("peer", session(1n, CLASSICAL), reg);
  assert.equal(logged.verdict, Verdict.Accept);
  assert.ok(logged.events.some((event) =>
    event.kind.kind === "Finding" &&
    event.kind.finding.kind === "SuiteWeakened" &&
    event.kind.action === Action.Log
  ));
});
