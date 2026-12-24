import assert from "node:assert/strict";
import test from "node:test";

import {
  InitiatorMalformedError,
  MismatchError,
  NoMutualSuiteError,
  OfferDuplicateSuiteError,
  OfferMinPqLevelOutOfRangeError,
  OfferNoSuitesError,
  OfferError,
  OfferTooManySuitesError,
  OfferTrailingBytesError,
  OfferTruncatedError,
  OfferUnsupportedVersionError,
  PinStore,
  ResponderMalformedError,
  STANDARD_REGISTRY_VERSION,
  decodeOffer,
  encodeOffer,
  expected,
  newOffer,
  standardRegistry,
  verify,
} from "../src/index.ts";
import {
  bytesToHex,
  compareJsonValues,
  hexToBytes,
  observeRecorded,
  parseSuiteHex,
  recordedSession,
} from "../src/json_replay.ts";
import type { JsonValue } from "../src/json_replay.ts";
import {
  asArray,
  asBoolean,
  asNumber,
  asObject,
  asString,
  asU64,
  catchThrown,
  eventsToJson,
  loadVector,
  pinFromJson,
  pinsToJson,
  policyFromJson,
  registryFromJson,
  suiteList,
} from "./vector_helpers.ts";

function vectorErrorSpec(value: JsonValue): { [key: string]: JsonValue } {
  return asObject(value, "error");
}

function assertOfferError(spec: JsonValue, error: unknown): void {
  const object = vectorErrorSpec(spec);
  const kind = asString(object.kind, "error.kind");
  assert.ok(error instanceof OfferError, `expected OfferError ${kind}, got ${String(error)}`);
  assert.equal(error.kind, kind);
  if (kind === "Truncated") {
    assert.ok(error instanceof OfferTruncatedError);
  } else if (kind === "TrailingBytes") {
    assert.ok(error instanceof OfferTrailingBytesError);
  } else if (kind === "UnsupportedVersion") {
    assert.ok(error instanceof OfferUnsupportedVersionError);
    assert.equal(error.version, asNumber(object.version, "error.version"));
  } else if (kind === "NoSuites") {
    assert.ok(error instanceof OfferNoSuitesError);
  } else if (kind === "TooManySuites") {
    assert.ok(error instanceof OfferTooManySuitesError);
    assert.equal(error.count, asNumber(object.count, "error.count"));
  } else if (kind === "DuplicateSuite") {
    assert.ok(error instanceof OfferDuplicateSuiteError);
    assert.equal(error.suite, parseSuiteHex(asString(object.suite, "error.suite")));
  } else if (kind === "MinPqLevelOutOfRange") {
    assert.ok(error instanceof OfferMinPqLevelOutOfRangeError);
    assert.equal(error.level, asNumber(object.level, "error.level"));
  } else {
    assert.fail(`unknown offer error kind ${kind}`);
  }
}

test("offer encode vectors", async (t) => {
  const root = asObject(loadVector("offer.json"), "offer.json");
  const cases = asArray(root.encode, "offer encode cases");
  assert.notEqual(cases.length, 0, "offer.json has zero encode cases");
  for (const [index, item] of cases.entries()) {
    const vector = asObject(item, `encode case ${index}`);
    const name = asString(vector.name, `encode case ${index} name`);
    await t.test(name, () => {
      const offer = {
        picrVersion: asNumber(vector.version, `${name}.version`),
        minPqLevel: asNumber(vector.min_pq_level, `${name}.min_pq_level`),
        suites: suiteList(vector.suites, `${name}.suites`),
      };
      const hasHex = Object.hasOwn(vector, "hex");
      const hasError = Object.hasOwn(vector, "error");
      assert.equal(hasHex || hasError, true, `${name} has neither hex nor error`);
      if (hasHex) {
        const wantHex = asString(vector.hex, `${name}.hex`);
        assert.equal(bytesToHex(encodeOffer(offer)), wantHex);
        assert.deepStrictEqual(decodeOffer(hexToBytes(wantHex)), offer);
      }
      if (hasError) {
        const error = catchThrown(() => encodeOffer(offer));
        assertOfferError(vector.error, error);
      }
    });
  }
});

test("offer decode reject vectors", async (t) => {
  const root = asObject(loadVector("offer.json"), "offer.json");
  const cases = asArray(root.decode_reject, "offer decode reject cases");
  assert.notEqual(cases.length, 0, "offer.json has zero decode_reject cases");
  for (const [index, item] of cases.entries()) {
    const vector = asObject(item, `decode reject case ${index}`);
    const name = asString(vector.name, `decode reject case ${index} name`);
    await t.test(name, () => {
      const error = catchThrown(() => decodeOffer(hexToBytes(asString(vector.hex, `${name}.hex`))));
      assertOfferError(vector.error, error);
    });
  }
});

test("registry vector", () => {
  const registry = registryFromJson(loadVector("registry.json"));
  assert.equal(registry.pqLevel(0x001d), 0);
  assert.equal(registry.pqLevel(0x11ec), 3);
  assert.equal(registry.pqLevel(0x0301), 5);
  assert.deepStrictEqual(registry.get(0x11ec), { pqLevel: 3, hybrid: true });
  assert.deepStrictEqual(registry.get(0x0301), { pqLevel: 5, hybrid: false });
});

test("standard registry vector", () => {
  const root = asObject(loadVector("standard_registry.json"), "standard_registry.json");
  const entries = asArray(root.suites, "standard registry suites");
  assert.notEqual(entries.length, 0, "standard_registry.json has zero suites");
  assert.equal(STANDARD_REGISTRY_VERSION, 2);
  assert.equal(asNumber(root.version, "standard registry version"), STANDARD_REGISTRY_VERSION);
  const standard = standardRegistry();
  const listed = registryFromJson(entries);
  let count = 0;
  for (let id = 0; id <= 0xffff; id++) {
    assert.deepStrictEqual(standard.get(id), listed.get(id), `suite 0x${id.toString(16).padStart(4, "0")}`);
    if (standard.get(id) !== undefined) {
      count++;
    }
  }
  assert.equal(count, entries.length);
});

function assertNegoError(spec: JsonValue, error: unknown): void {
  const object = asObject(spec, "nego error");
  const kind = asString(object.kind, "nego error kind");
  if (kind === "NoMutualSuite") {
    assert.ok(error instanceof NoMutualSuiteError, `expected NoMutualSuite, got ${String(error)}`);
  } else if (kind === "Mismatch") {
    assert.ok(error instanceof MismatchError, `expected Mismatch, got ${String(error)}`);
    assert.equal(error.expected, parseSuiteHex(asString(object.expected, "mismatch expected")));
    assert.equal(error.actual, parseSuiteHex(asString(object.actual, "mismatch actual")));
  } else if (kind === "InitiatorMalformed") {
    assert.ok(error instanceof InitiatorMalformedError, `expected InitiatorMalformed, got ${String(error)}`);
    assertOfferError(object.error, error.error);
  } else if (kind === "ResponderMalformed") {
    assert.ok(error instanceof ResponderMalformedError, `expected ResponderMalformed, got ${String(error)}`);
    assertOfferError(object.error, error.error);
  } else {
    assert.fail(`unknown negotiation error kind ${kind}`);
  }
}

function checkNegoResult(spec: JsonValue, operation: () => number): void {
  const object = asObject(spec, "nego result");
  if (Object.hasOwn(object, "ok")) {
    assert.equal(operation(), parseSuiteHex(asString(object.ok, "nego ok")));
    return;
  }
  const error = catchThrown(operation);
  assertNegoError(object.error, error);
}

function negoOffer(value: JsonValue) {
  const object = asObject(value, "nego offer");
  return newOffer(
    asNumber(object.min_pq_level, "nego offer min_pq_level"),
    suiteList(object.suites, "nego offer suites"),
  );
}

test("nego expected vectors", async (t) => {
  const root = asObject(loadVector("nego.json"), "nego.json");
  const cases = asArray(root.expected, "nego expected cases");
  assert.notEqual(cases.length, 0, "nego.json has zero expected cases");
  const registry = registryFromJson(loadVector("registry.json"));
  for (const [index, item] of cases.entries()) {
    const vector = asObject(item, `nego expected case ${index}`);
    const name = asString(vector.name, `nego expected case ${index} name`);
    await t.test(name, () => {
      const initiator = negoOffer(vector.initiator);
      const responder = negoOffer(vector.responder);
      checkNegoResult(vector.result, () => expected(initiator, responder, registry));
    });
  }
});

test("nego verify vectors", async (t) => {
  const root = asObject(loadVector("nego.json"), "nego.json");
  const cases = asArray(root.verify, "nego verify cases");
  assert.notEqual(cases.length, 0, "nego.json has zero verify cases");
  const registry = registryFromJson(loadVector("registry.json"));
  for (const [index, item] of cases.entries()) {
    const vector = asObject(item, `nego verify case ${index}`);
    const name = asString(vector.name, `nego verify case ${index} name`);
    await t.test(name, () => {
      const initiator = negoOffer(vector.initiator);
      const responder = negoOffer(vector.responder);
      const actual = parseSuiteHex(asString(vector.actual, `${name}.actual`));
      checkNegoResult(vector.result, () => verify(initiator, responder, actual, registry));
    });
  }
});

function assertJsonMatches(want: JsonValue, actual: JsonValue, context: string): void {
  const mismatch = compareJsonValues(want, actual);
  assert.equal(mismatch, null, mismatch === null ? undefined : `${context}: ${mismatch}`);
}

test("pin store vectors", async (t) => {
  const root = asObject(loadVector("pin.json"), "pin.json");
  const registryEntries = asArray(root.registry, "pin registry");
  assert.notEqual(registryEntries.length, 0, "pin.json has a zero entry registry");
  const registry = registryFromJson(registryEntries);
  const cases = asArray(root.cases, "pin cases");
  assert.notEqual(cases.length, 0, "pin.json has zero cases");
  let stepCount = 0;
  for (const [caseIndex, caseItem] of cases.entries()) {
    const pinCase = asObject(caseItem, `pin case ${caseIndex}`);
    const name = asString(pinCase.name, `pin case ${caseIndex} name`);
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
            assertJsonMatches(expect, {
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
  assert.notEqual(stepCount, 0, "pin.json yielded zero steps");
});

test("a recorded binding claim needs a suite that the registry knows", () => {
  const root = asObject(loadVector("pin.json"), "pin.json");
  const registry = registryFromJson(asArray(root.registry, "pin registry"));
  for (const suite of [null, "0x9999"]) {
    assert.throws(
      () => recordedSession({ time: 0, identity_authenticated: true, suite, binding_verified: true }, registry),
      { message: "a binding claim needs a suite that the registry knows" },
    );
  }
});
