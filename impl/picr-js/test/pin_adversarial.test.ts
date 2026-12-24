import assert from "node:assert/strict";
import test from "node:test";

import { PinStore } from "../src/index.ts";
import {
  compareJsonValues,
  observeRecorded,
  recordedExpectation,
  recordedSession,
} from "../src/json_replay.ts";
import type { JsonValue } from "../src/json_replay.ts";
import {
  asArray,
  asNumber,
  asObject,
  asString,
  asU64,
  eventsToJson,
  loadVector,
  pinFromJson,
  pinsToJson,
  policyFromJson,
  registryFromJson,
} from "./vector_helpers.ts";

function assertJsonMatches(want: JsonValue, actual: JsonValue, context: string): void {
  const mismatch = compareJsonValues(want, actual);
  assert.equal(mismatch, null, mismatch === null ? undefined : `${context}: ${mismatch}`);
}

// Adversarial pin-store vectors in tests/vectors/pin_adversarial.json.
// Same step format and runner as the pin.json block in vectors.test.ts;
// see docs/testing.md.
test("pin adversarial vectors", async (t) => {
  const root = asObject(loadVector("pin_adversarial.json"), "pin_adversarial.json");
  const registryEntries = asArray(root.registry, "pin adversarial registry");
  assert.notEqual(registryEntries.length, 0, "pin_adversarial.json has a zero entry registry");
  const registry = registryFromJson(registryEntries);
  const cases = asArray(root.cases, "pin adversarial cases");
  assert.notEqual(cases.length, 0, "pin_adversarial.json has zero cases");
  let stepCount = 0;
  for (const [caseIndex, caseItem] of cases.entries()) {
    const pinCase = asObject(caseItem, `pin adversarial case ${caseIndex}`);
    const name = asString(pinCase.name, `pin adversarial case ${caseIndex} name`);
    const steps = asArray(pinCase.steps, `${name}.steps`);
    assert.notEqual(steps.length, 0, `${name} has zero steps`);
    stepCount += steps.length;
    await t.test(name, async (caseTest) => {
      const store = new PinStore(policyFromJson(pinCase.policy));
      const staticPins = asObject(pinCase.static_pins, `${name}.static_pins`);
      for (const [peer, level] of Object.entries(staticPins)) {
        store.setStaticPin(peer, asNumber(level, `${name} static pin ${peer}`));
      }
      for (const [stepIndex, stepItem] of steps.entries()) {
        const step = asObject(stepItem, `${name} step ${stepIndex}`);
        const op = asString(step.op, `${name} step ${stepIndex} op`);
        await caseTest.test(`step_${String(stepIndex).padStart(2, "0")}_${op}`, () => {
          const context = `${name} step ${stepIndex} (${op})`;
          const expect = asObject(step.expect, `${context} expect`);
          if (op === "observe") {
            const recorded = recordedSession(step.session, registry);
            const outcome = observeRecorded(store, asString(step.peer, `${context}.peer`), recorded, registry);
            assertJsonMatches(recordedExpectation(expect, recorded), {
              verdict: outcome.verdict,
              events: eventsToJson(outcome.events),
            }, context);
          } else if (op === "reset") {
            const event = store.reset(
              asString(step.peer, `${context}.peer`),
              asU64(step.time, `${context}.time`),
            );
            assertJsonMatches(expect, {
              events: event === null ? [] : eventsToJson([event]),
            }, context);
          } else if (op === "restore") {
            assertJsonMatches(expect, {
              ok: store.restore(
                asString(step.peer, `${context}.peer`),
                pinFromJson(step.pin),
                asU64(step.time, `${context}.time`),
              ),
            }, context);
          } else if (op === "query") {
            const peer = asString(step.peer, `${context}.peer`);
            const now = asU64(step.time, `${context}.time`);
            assertJsonMatches(expect, {
              required_pq_level: store.requiredPqLevel(peer, now),
              binding_expected: store.bindingExpected(peer, now),
            }, context);
          } else if (op === "check_pins") {
            assertJsonMatches(expect, { pins: pinsToJson(store) }, context);
          } else {
            assert.fail(`unknown pin vector op ${op}`);
          }
        });
      }
    });
  }
  assert.notEqual(stepCount, 0, "pin_adversarial.json yielded zero steps");
});
