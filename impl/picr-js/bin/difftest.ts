#!/usr/bin/env node

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import process from "node:process";

import {
  Action,
  GlobalMinAboveMaxError,
  PinStore,
  StaticPinAboveMaxError,
  SuiteRegistry,
  ZeroCapacityError,
  ZeroMaxAgeError,
  decodeOffer,
  encodeOffer,
  expected,
  hybridSuiteInfo,
  newOffer,
  pqOnlySuiteInfo,
  verify,
} from "../src/index.ts";
import type { Offer, Pin, PinPolicy, Session, SuiteEntry } from "../src/index.ts";
import {
  auditEventToJson,
  compareJsonValues,
  hexToBytes,
  negoErrorToJson,
  offerErrorToJson,
  parseJsonExact,
  parseSuiteHex,
  suiteHex,
} from "../src/json_replay.ts";
import type { JsonValue } from "../src/json_replay.ts";
import { U64_MAX } from "../src/validation.ts";

function isObject(value: JsonValue): value is { [key: string]: JsonValue } {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function asObject(value: JsonValue, context: string): { [key: string]: JsonValue } {
  if (!isObject(value)) {
    throw new Error(`${context} must be an object`);
  }
  return value;
}

function asArray(value: JsonValue, context: string): JsonValue[] {
  if (!Array.isArray(value)) {
    throw new Error(`${context} must be an array`);
  }
  return value;
}

function asString(value: JsonValue, context: string): string {
  if (typeof value !== "string") {
    throw new Error(`${context} must be a string`);
  }
  return value;
}

function asBoolean(value: JsonValue, context: string): boolean {
  if (typeof value !== "boolean") {
    throw new Error(`${context} must be a boolean`);
  }
  return value;
}

function asNumber(value: JsonValue, context: string): number {
  if (typeof value === "number" && Number.isInteger(value)) {
    return value;
  }
  if (typeof value === "bigint" && value >= BigInt(-Number.MAX_SAFE_INTEGER) && value <= BigInt(Number.MAX_SAFE_INTEGER)) {
    return Number(value);
  }
  throw new Error(`${context} must be a safe integer`);
}

function asU64(value: JsonValue, context: string): bigint {
  let out: bigint;
  if (typeof value === "bigint") {
    out = value;
  } else if (typeof value === "number" && Number.isInteger(value)) {
    out = BigInt(value);
  } else {
    throw new Error(`${context} must be an integer`);
  }
  if (out < 0n || out > U64_MAX) {
    throw new Error(`${context} must be in u64 range`);
  }
  return out;
}

function parseAction(value: JsonValue, context: string): Action {
  const action = asString(value, context);
  if (action !== Action.Log && action !== Action.Refuse) {
    throw new Error(`${context} must be Log or Refuse`);
  }
  return action;
}

function suiteList(value: JsonValue, context: string): number[] {
  return asArray(value, context).map((item, index) => parseSuiteHex(asString(item, `${context}[${index}]`)));
}

function buildRegistry(value: JsonValue): SuiteRegistry {
  const entries = asArray(value, "registry").map((item, index): SuiteEntry => {
    const object = asObject(item, `registry[${index}]`);
    const pqLevel = asNumber(object.pq_level, `registry[${index}].pq_level`);
    const hybrid = asBoolean(object.hybrid, `registry[${index}].hybrid`);
    return {
      id: parseSuiteHex(asString(object.id, `registry[${index}].id`)),
      info: hybrid ? hybridSuiteInfo(pqLevel) : pqOnlySuiteInfo(pqLevel),
    };
  });
  return new SuiteRegistry(entries);
}

function makePolicy(value: JsonValue): PinPolicy {
  const object = asObject(value, "policy");
  return {
    globalMinPqLevel: asNumber(object.global_min_pq_level, "policy.global_min_pq_level"),
    onWeakened: parseAction(object.on_weakened, "policy.on_weakened"),
    onBindingLost: parseAction(object.on_binding_lost, "policy.on_binding_lost"),
    onUnknownSuite: parseAction(object.on_unknown_suite, "policy.on_unknown_suite"),
    maxAge: asU64(object.max_age, "policy.max_age"),
    capacity: asNumber(object.capacity, "policy.capacity"),
  };
}

function makeSession(value: JsonValue): Session {
  const object = asObject(value, "session");
  const suite = object.suite;
  return {
    time: asU64(object.time, "session.time"),
    identityAuthenticated: asBoolean(object.identity_authenticated, "session.identity_authenticated"),
    suite: suite === null ? null : parseSuiteHex(asString(suite, "session.suite")),
    bindingVerified: asBoolean(object.binding_verified, "session.binding_verified"),
    unobservable: object.unobservable === undefined
      ? false
      : asBoolean(object.unobservable, "session.unobservable"),
  };
}

function makePin(value: JsonValue, context: string): Pin {
  const object = asObject(value, context);
  const lastSuite = object.last_suite;
  return {
    level: asNumber(object.level, `${context}.level`),
    binding: asBoolean(object.binding, `${context}.binding`),
    lastRefreshed: asU64(object.last_refreshed, `${context}.last_refreshed`),
    lastSuite:
      lastSuite === undefined || lastSuite === null
        ? null
        : parseSuiteHex(asString(lastSuite, `${context}.last_suite`)),
  };
}

function pinToJson(pin: Pin): JsonValue {
  return {
    level: pin.level,
    binding: pin.binding,
    last_refreshed: pin.lastRefreshed,
    last_suite: pin.lastSuite === null || pin.lastSuite === undefined ? null : suiteHex(pin.lastSuite),
  };
}

function exportPinsJson(store: PinStore): { [key: string]: JsonValue } {
  const pins: { [key: string]: JsonValue } = Object.create(null);
  for (const [peer, pin] of store.export()) {
    pins[peer] = pinToJson(pin);
  }
  return pins;
}

function makeOffer(value: JsonValue): Offer {
  const object = asObject(value, "offer");
  return newOffer(
    asNumber(object.min_pq_level, "offer.min_pq_level"),
    suiteList(object.suites, "offer.suites"),
  );
}

function compareStep(want: JsonValue, actual: JsonValue, context: string): void {
  const mismatch = compareJsonValues(want, actual);
  if (mismatch !== null) {
    throw new Error(`${context}: ${mismatch}`);
  }
}

function configErrorToJson(error: unknown): JsonValue {
  if (error instanceof GlobalMinAboveMaxError) {
    return { kind: "GlobalMinAboveMax", level: error.level };
  }
  if (error instanceof StaticPinAboveMaxError) {
    return { kind: "StaticPinAboveMax", level: error.level };
  }
  if (error instanceof ZeroMaxAgeError) {
    return { kind: "ZeroMaxAge" };
  }
  if (error instanceof ZeroCapacityError) {
    return { kind: "ZeroCapacity" };
  }
  throw error;
}

function replayPinCase(value: JsonValue, registry: SuiteRegistry): number {
  const pinCase = asObject(value, "pin case");
  const name = asString(pinCase.name, "pin case name");
  const staticPins = asObject(pinCase.static_pins, `pin case ${name} static_pins`);
  const steps = asArray(pinCase.steps, `pin case ${name} steps`);
  let store: PinStore;
  try {
    store = new PinStore(makePolicy(pinCase.policy));
  } catch (error) {
    if (pinCase.policy_error === undefined) {
      throw error;
    }
    compareStep(pinCase.policy_error, configErrorToJson(error), `pin case ${name} policy error`);
    if (Object.keys(staticPins).length !== 0) {
      throw new Error(`pin case ${name}: invalid-policy case has static pins`);
    }
    if (steps.length !== 0) {
      throw new Error(`pin case ${name}: invalid-policy case has replay steps`);
    }
    return 0;
  }
  if (pinCase.policy_error !== undefined) {
    throw new Error(`pin case ${name}: constructor unexpectedly accepted invalid policy`);
  }
  for (const [peer, level] of Object.entries(staticPins)) {
    store.setStaticPin(peer, asNumber(level, `static pin for ${peer}`));
  }
  for (const [index, stepItem] of steps.entries()) {
    const step = asObject(stepItem, `pin case ${name} step ${index}`);
    const op = asString(step.op, `pin case ${name} step ${index} op`);
    const context = `pin case ${name} step ${index} (${op})`;
    let actual: JsonValue;
    let replacementStore: PinStore | null = null;
    if (op === "observe") {
      const outcome = store.observe(
        asString(step.peer, `${context} peer`),
        makeSession(step.session),
        registry,
      );
      actual = {
        verdict: outcome.verdict,
        events: outcome.events.map((event) => auditEventToJson(event)),
      };
    } else if (op === "reset") {
      const event = store.reset(
        asString(step.peer, `${context} peer`),
        asU64(step.time, `${context} time`),
      );
      actual = { events: event === null ? [] : [auditEventToJson(event)] };
    } else if (op === "restore") {
      actual = {
        ok: store.restore(
          asString(step.peer, `${context} peer`),
          makePin(step.pin, `${context} pin`),
          asU64(step.time, `${context} time`),
        ),
      };
    } else if (op === "query") {
      const peer = asString(step.peer, `${context} peer`);
      const now = asU64(step.time, `${context} time`);
      actual = {
        required_pq_level: store.requiredPqLevel(peer, now),
        binding_expected: store.bindingExpected(peer, now),
      };
    } else if (op === "check_pins") {
      actual = { pins: exportPinsJson(store) };
    } else if (op === "export_restore") {
      const now = asU64(step.time, `${context} time`);
      const exported: { [key: string]: JsonValue } = Object.create(null);
      const migrated = new PinStore(makePolicy(pinCase.policy));
      for (const [peer, level] of Object.entries(staticPins)) {
        migrated.setStaticPin(peer, asNumber(level, `static pin for ${peer}`));
      }

      const restore: JsonValue[] = [];
      // Preserve the export order, including numeric and non-BMP peer names.
      for (const [peer, pin] of store.export()) {
        exported[peer] = pinToJson(pin);
        restore.push({
          peer,
          ok: migrated.restore(peer, makePin(exported[peer], `${context} exported ${peer}`), now),
        });
      }
      const extraPins = asArray(step.extra_pins, `${context} extra_pins`);
      for (const [extraIndex, extraItem] of extraPins.entries()) {
        const extra = asObject(extraItem, `${context} extra_pins[${extraIndex}]`);
        const peer = asString(extra.peer, `${context} extra_pins[${extraIndex}].peer`);
        restore.push({
          peer,
          ok: migrated.restore(peer, makePin(extra.pin, `${context} extra_pins[${extraIndex}].pin`), now),
        });
      }

      const outcome = migrated.observe(
        asString(step.probe_peer, `${context} probe_peer`),
        makeSession(step.probe),
        registry,
      );
      actual = {
        exported,
        restore,
        verdict: outcome.verdict,
        events: outcome.events.map((event) => auditEventToJson(event)),
        pins: exportPinsJson(migrated),
      };
      replacementStore = migrated;
    } else {
      throw new Error(`${context}: unknown op`);
    }
    compareStep(step.expect, actual, context);
    if (replacementStore !== null) {
      store = replacementStore;
    }
  }
  return steps.length;
}

function negoResultJson(work: () => number): JsonValue {
  try {
    return { ok: suiteHex(work()) };
  } catch (error) {
    return { error: negoErrorToJson(error) };
  }
}

function replayNegoCase(value: JsonValue, verifyMode: boolean, registry: SuiteRegistry): void {
  const input = asObject(value, "nego case");
  const name = asString(input.name, "nego case name");
  const initiator = makeOffer(input.initiator);
  const responder = makeOffer(input.responder);
  const operation = verifyMode ? "verify" : "expected";
  const result = negoResultJson(() => {
    if (verifyMode) {
      const actual = parseSuiteHex(asString(input.actual, `nego case ${name} actual`));
      return verify(initiator, responder, actual, registry);
    }
    return expected(initiator, responder, registry);
  });
  compareStep(input.result, result, `nego case ${name} ${operation}`);
}

function replayDecodeCase(index: number, value: JsonValue): void {
  const input = asObject(value, `decode case ${index}`);
  const bytes = hexToBytes(asString(input.hex, `decode case ${index} hex`));
  let offer: Offer;
  try {
    offer = decodeOffer(bytes);
  } catch (error) {
    compareStep(input.result, offerErrorToJson(error), `decode case ${index}`);
    return;
  }
  compareStep(input.result, {
    version: offer.picrVersion,
    min_pq_level: offer.minPqLevel,
    suites: offer.suites.map((suite) => suiteHex(suite)),
  }, `decode case ${index}`);
  const encoded = encodeOffer(offer);
  assert.deepEqual(encoded, bytes, `decode case ${index}: noncanonical bytes`);
  assert.deepEqual(decodeOffer(encoded), offer, `decode case ${index}: offer changed`);
}

interface RunCounts {
  pinCases: number;
  pinSteps: number;
  negoExpected: number;
  negoVerify: number;
  decodeCases: number;
}

function replay(path: string): RunCounts {
  const root = asObject(parseJsonExact(readFileSync(path, "utf8")), "trace");
  const registry = buildRegistry(root.registry);
  const pinCases = asArray(root.cases, "trace cases");
  const nego = asObject(root.nego, "trace nego");
  const negoExpected = asArray(nego.expected, "trace nego expected");
  const negoVerify = asArray(nego.verify, "trace nego verify");
  const decode = asArray(root.decode, "trace decode");
  const counts: RunCounts = {
    pinCases: pinCases.length,
    pinSteps: 0,
    negoExpected: negoExpected.length,
    negoVerify: negoVerify.length,
    decodeCases: decode.length,
  };
  if (counts.pinCases === 0 || counts.negoExpected === 0 || counts.negoVerify === 0 || counts.decodeCases === 0) {
    throw new Error(
      `trace has an empty section: pin ${counts.pinCases}, nego expected ${counts.negoExpected}, nego verify ${counts.negoVerify}, decode ${counts.decodeCases}`,
    );
  }
  for (const pinCase of pinCases) {
    counts.pinSteps += replayPinCase(pinCase, registry);
  }
  for (const negoCase of negoExpected) {
    replayNegoCase(negoCase, false, registry);
  }
  for (const negoCase of negoVerify) {
    replayNegoCase(negoCase, true, registry);
  }
  for (const [index, decodeCase] of decode.entries()) {
    replayDecodeCase(index, decodeCase);
  }
  return counts;
}

function main(): number {
  if (process.argv.length !== 3) {
    process.stderr.write(`usage: ${process.argv[1]} TRACE.json\n`);
    return 2;
  }
  try {
    const counts = replay(process.argv[2]);
    process.stdout.write(
      `ok: ${counts.pinCases} pin cases, ${counts.pinSteps} pin steps, ${counts.negoExpected} nego expected, ${counts.negoVerify} nego verify, ${counts.decodeCases} decode cases\n`,
    );
    return 0;
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    process.stderr.write(`picr-difftest-js: ${message}\n`);
    return 1;
  }
}

process.exitCode = main();
