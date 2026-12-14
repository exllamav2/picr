import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  Action,
  PinStore,
  SuiteRegistry,
  hybridSuiteInfo,
  pqOnlySuiteInfo,
} from "../src/index.ts";
import type {
  AuditEvent,
  Pin,
  PinPolicy,
  Session,
  SuiteEntry,
} from "../src/index.ts";
import {
  auditEventToJson,
  parseJsonExact,
  parseSuiteHex,
  suiteHex,
} from "../src/json_replay.ts";
import type { JsonValue } from "../src/json_replay.ts";
import { U64_MAX } from "../src/validation.ts";

export function loadVector(name: string): JsonValue {
  const url = new URL(`../../../tests/vectors/${name}`, import.meta.url);
  return parseJsonExact(readFileSync(url, "utf8"));
}

export function asObject(value: JsonValue, context: string): { [key: string]: JsonValue } {
  assert.equal(typeof value, "object", context);
  assert.notEqual(value, null, context);
  assert.equal(Array.isArray(value), false, context);
  return value as { [key: string]: JsonValue };
}

export function asArray(value: JsonValue, context: string): JsonValue[] {
  assert.equal(Array.isArray(value), true, context);
  return value as JsonValue[];
}

export function asString(value: JsonValue, context: string): string {
  assert.equal(typeof value, "string", context);
  return value as string;
}

export function asBoolean(value: JsonValue, context: string): boolean {
  assert.equal(typeof value, "boolean", context);
  return value as boolean;
}

export function asNumber(value: JsonValue, context: string): number {
  if (typeof value === "number" && Number.isInteger(value)) {
    return value;
  }
  if (typeof value === "bigint" && value <= BigInt(Number.MAX_SAFE_INTEGER) && value >= BigInt(-Number.MAX_SAFE_INTEGER)) {
    return Number(value);
  }
  assert.fail(`${context} must be a safe integer`);
}

export function asU64(value: JsonValue, context: string): bigint {
  let out: bigint;
  if (typeof value === "bigint") {
    out = value;
  } else if (typeof value === "number" && Number.isInteger(value)) {
    out = BigInt(value);
  } else {
    assert.fail(`${context} must be an integer`);
  }
  assert.equal(out >= 0n && out <= U64_MAX, true, `${context} must be in u64 range`);
  return out;
}

export function suiteList(value: JsonValue, context: string): number[] {
  return asArray(value, context).map((item, index) => parseSuiteHex(asString(item, `${context}[${index}]`)));
}

export function registryFromJson(value: JsonValue): SuiteRegistry {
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

export function parseAction(value: JsonValue, context: string): Action {
  const action = asString(value, context);
  assert.equal(action === Action.Log || action === Action.Refuse, true, `${context} must be Log or Refuse`);
  return action as Action;
}

export function policyFromJson(value: JsonValue): PinPolicy {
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

export function sessionFromJson(value: JsonValue): Session {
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

export function pinFromJson(value: JsonValue): Pin {
  const object = asObject(value, "pin");
  const lastSuite = object.last_suite;
  return {
    level: asNumber(object.level, "pin.level"),
    binding: asBoolean(object.binding, "pin.binding"),
    lastRefreshed: asU64(object.last_refreshed, "pin.last_refreshed"),
    lastSuite:
      lastSuite === undefined || lastSuite === null
        ? null
        : parseSuiteHex(asString(lastSuite, "pin.last_suite")),
  };
}

export function eventsToJson(events: AuditEvent[]): JsonValue[] {
  return events.map((event) => auditEventToJson(event));
}

export function pinsToJson(store: PinStore): { [key: string]: JsonValue } {
  const out: { [key: string]: JsonValue } = Object.create(null);
  for (const [peer, pin] of store.export()) {
    out[peer] = {
      level: pin.level,
      binding: pin.binding,
      last_refreshed: pin.lastRefreshed,
      last_suite: pin.lastSuite === null || pin.lastSuite === undefined ? null : suiteHex(pin.lastSuite),
    };
  }
  return out;
}

export function catchThrown(fn: () => unknown): unknown {
  try {
    fn();
  } catch (error) {
    return error;
  }
  assert.fail("expected an exception");
}
