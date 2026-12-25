import assert from "node:assert/strict";
import test from "node:test";

import {
  Action,
  InvalidActionError,
  PinStore,
  Session,
  SuiteRegistry,
  Verdict,
  classicalSuiteInfo,
  defaultPinPolicy,
  enforcePolicy,
  hybridSuiteInfo,
  reportOnlyPolicy,
} from "../src/index.ts";
import type { PinPolicy } from "../src/index.ts";

const CLASSICAL = 0x001d;
const HYBRID3 = 0x11ec;

function registry(): SuiteRegistry {
  return new SuiteRegistry([
    { id: CLASSICAL, info: classicalSuiteInfo() },
    { id: HYBRID3, info: hybridSuiteInfo(3) },
  ]);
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

test("enforcePolicy equals the default policy", () => {
  assert.deepStrictEqual(enforcePolicy(), defaultPinPolicy());
  assert.equal(enforcePolicy().onWeakened, Action.Refuse);
  assert.equal(enforcePolicy().onBindingLost, Action.Log);
  assert.equal(enforcePolicy().onUnknownSuite, Action.Log);
});

test("reportOnlyPolicy differs from the default only in onWeakened", () => {
  const base = defaultPinPolicy();
  const report = reportOnlyPolicy();
  assert.equal(report.onWeakened, Action.Log);
  assert.deepStrictEqual(Object.keys(report).sort(), Object.keys(base).sort());
  for (const key of Object.keys(base) as Array<keyof PinPolicy>) {
    if (key !== "onWeakened") {
      assert.deepStrictEqual(report[key], base[key], `field ${key}`);
    }
  }
});

test("weakened session is refused by enforcePolicy and logged by reportOnlyPolicy", () => {
  const reg = registry();

  const enforcing = new PinStore(enforcePolicy());
  enforcing.observe("peer", Session.unbound(0n, HYBRID3), reg);
  const refused = enforcing.observe("peer", Session.unbound(1n, CLASSICAL), reg);
  assert.equal(refused.verdict, Verdict.Refuse);
  assert.ok(refused.events.some((event) =>
    event.kind.kind === "Finding" &&
    event.kind.finding.kind === "SuiteWeakened" &&
    event.kind.action === Action.Refuse
  ));

  const measuring = new PinStore(reportOnlyPolicy());
  measuring.observe("peer", Session.unbound(0n, HYBRID3), reg);
  const logged = measuring.observe("peer", Session.unbound(1n, CLASSICAL), reg);
  assert.equal(logged.verdict, Verdict.Accept);
  assert.ok(logged.events.some((event) =>
    event.kind.kind === "Finding" &&
    event.kind.finding.kind === "SuiteWeakened" &&
    event.kind.action === Action.Log
  ));
});
