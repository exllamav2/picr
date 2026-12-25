import assert from "node:assert/strict";
import test from "node:test";
import { runInNewContext } from "node:vm";

import {
  Action,
  GROUP,
  GlobalMinAboveMaxError,
  InvalidActionError,
  OfferNoSuitesError,
  OfferTrailingBytesError,
  PinStore,
  RegistryDuplicateSuiteError,
  RegistryLevelAboveMaxError,
  Session,
  StaticPinAboveMaxError,
  SuiteRegistry,
  UnknownSuiteError,
  ZeroCapacityError,
  ZeroMaxAgeError,
  classicalSuiteInfo,
  defaultPinPolicy,
  encodeOffer,
  decodeOffer,
  expected,
  hybridSuiteInfo,
  newOffer,
  pqOnlySuiteInfo,
  validateOffer,
  validatePinPolicy,
  verify,
  verifyAs,
} from "../src/index.ts";
import type { Offer, Pin, PinPolicy, Role, SuiteInfo } from "../src/index.ts";
import { bytesToHex, jsonDeepEqual, parseJsonExact } from "../src/json_replay.ts";

const CLASSICAL = 0x001d;
const HYBRID = 0x11ec;

function registry(): SuiteRegistry {
  return new SuiteRegistry([
    { id: CLASSICAL, info: classicalSuiteInfo() },
    { id: HYBRID, info: hybridSuiteInfo(3) },
  ]);
}

function validPolicy(): PinPolicy {
  return { ...defaultPinPolicy(), maxAge: 100n, capacity: 10 };
}

test("offer integer fields reject non integers, booleans, and range overflows", () => {
  const badIntegers: unknown[] = [1.5, "1", null, true, false];
  for (const bad of badIntegers) {
    assert.throws(() => validateOffer(newOffer(bad as number, [CLASSICAL])), TypeError);
    assert.throws(() => validateOffer(newOffer(0, [bad as number])), TypeError);
    assert.throws(
      () => validateOffer({ picrVersion: bad as number, minPqLevel: 0, suites: [CLASSICAL] }),
      TypeError,
    );
  }
  for (const bad of [-1, 0x10000]) {
    assert.throws(() => validateOffer(newOffer(0, [bad])), RangeError);
    assert.throws(
      () => validateOffer({ picrVersion: bad, minPqLevel: 0, suites: [CLASSICAL] }),
      RangeError,
    );
  }
  for (const bad of [-1, 0x100]) {
    assert.throws(() => validateOffer(newOffer(bad, [CLASSICAL])), RangeError);
  }
  const boundary = newOffer(0, [0, 0xffff]);
  validateOffer(boundary);
  assert.equal(bytesToHex(encodeOffer(boundary)), "000200020000ffff");
});

test("unsigned integer domains reject negative zero", () => {
  const reg = registry();
  const store = new PinStore(validPolicy());
  assert.throws(() => validateOffer(newOffer(-0, [CLASSICAL])), RangeError);
  assert.throws(() => validateOffer(newOffer(0, [-0])), RangeError);
  assert.throws(
    () => validateOffer({ picrVersion: -0, minPqLevel: 0, suites: [CLASSICAL] }),
    RangeError,
  );
  assert.throws(() => Session.unbound(0n, -0), RangeError);
  assert.throws(() => store.setStaticPin("peer", -0), RangeError);
  assert.throws(() => store.restore("peer", { level: -0, binding: true, lastRefreshed: 0n }), RangeError);
  assert.throws(() => validatePinPolicy({ ...validPolicy(), globalMinPqLevel: -0 }), RangeError);
  assert.throws(() => validatePinPolicy({ ...validPolicy(), capacity: -0 }), RangeError);
  assert.throws(() => reg.pqLevel(-0), RangeError);
  // +0 stays valid in every one of these domains.
  assert.equal(bytesToHex(encodeOffer(newOffer(0, [0]))), "000200010000");
  assert.equal(reg.pqLevel(0), undefined);
});

test("decode accepts only Uint8Array input", () => {
  const encoded = encodeOffer(newOffer(0, [HYBRID]));
  assert.deepStrictEqual(decodeOffer(encoded), newOffer(0, [HYBRID]));
  const badInputs: unknown[] = [4, "0002", null, [0, 2, 0, 1], encoded.buffer];
  for (const bad of badInputs) {
    assert.throws(() => decodeOffer(bad as Uint8Array), TypeError);
  }
});

test("offer decoding recognizes Uint8Array across realms without trusting toStringTag", () => {
  const bytes = runInNewContext("new Uint8Array([0, 2, 0, 1, 0, 29])");
  const offer = newOffer(0, [CLASSICAL]);
  assert.deepEqual(decodeOffer(bytes), offer);
  assert.deepEqual(decodeOffer(Buffer.from([9, ...bytes, 9]).subarray(1, 7)), offer);
  for (const input of [new Int8Array(bytes), new Uint8ClampedArray(bytes), new DataView(bytes.buffer)]) {
    Object.defineProperty(input, Symbol.toStringTag, { value: "Uint8Array" });
    assert.throws(() => decodeOffer(input as unknown as Uint8Array), TypeError);
  }
});

test("a shadowed byte array length cannot hide trailing offer data", () => {
  const bytes = Uint8Array.of(0, 2, 0, 1, 0, CLASSICAL, 0);
  Object.defineProperty(bytes, "length", { value: 6 });
  assert.throws(() => decodeOffer(bytes), OfferTrailingBytesError);
});

test("replay timestamps cannot be rounded by decimal or exponent notation", () => {
  for (const token of ["9007199254740993e0", "9007199254740993.0", "1E-400", "1.00000000000000001"]) {
    assert.throws(() => parseJsonExact(token), /integer/);
  }
  assert.equal(jsonDeepEqual(parseJsonExact("9007199254740993"), 9007199254740992n), false);
  assert.equal(parseJsonExact("18446744073709551615"), (1n << 64n) - 1n);
});

test("the private use range is the one of TLS", () => {
  assert.equal(GROUP.PRIVATE_USE_START, 0xfe00);
  assert.equal(GROUP.PRIVATE_USE_END, 0xfeff);
});

test("suite registry validates ids, levels, and hybrid flags", () => {
  const badIntegers: unknown[] = [1.5, "1", null, true, false];
  for (const bad of badIntegers) {
    assert.throws(() => new SuiteRegistry([{ id: bad as number, info: classicalSuiteInfo() }]), TypeError);
    assert.throws(() => new SuiteRegistry([{ id: CLASSICAL, info: hybridSuiteInfo(bad as number) }]), TypeError);
    assert.throws(() => registry().pqLevel(bad as number), TypeError);
  }
  for (const bad of [-1, 0x10000]) {
    assert.throws(() => new SuiteRegistry([{ id: bad, info: classicalSuiteInfo() }]), RangeError);
    assert.throws(() => registry().pqLevel(bad), RangeError);
  }
  for (const bad of [-1, 0x100]) {
    assert.throws(() => new SuiteRegistry([{ id: CLASSICAL, info: hybridSuiteInfo(bad) }]), RangeError);
  }
  assert.throws(() => new SuiteRegistry([{ id: CLASSICAL, info: { pqLevel: 1, hybrid: 1 as unknown as boolean } }]), TypeError);
  assert.throws(
    () => new SuiteRegistry([
      { id: CLASSICAL, info: classicalSuiteInfo() },
      { id: CLASSICAL, info: classicalSuiteInfo() },
    ]),
    RegistryDuplicateSuiteError,
  );
  assert.throws(
    () => new SuiteRegistry([{ id: CLASSICAL, info: hybridSuiteInfo(6) }]),
    RegistryLevelAboveMaxError,
  );
  assert.equal(registry().pqLevel(0xffff), undefined);
  assert.throws(() => registry().checkOwnOffer([0xffff]), UnknownSuiteError);
  assert.equal(new SuiteRegistry([
    { id: 0, info: classicalSuiteInfo() },
    { id: 0xffff, info: pqOnlySuiteInfo(5) },
  ]).pqLevel(0xffff), 5);
});

test("pin policy validates actions, integer domains, and semantic bounds", () => {
  const badIntegers: unknown[] = [1.5, "1", null, true, false];
  for (const bad of badIntegers) {
    assert.throws(() => validatePinPolicy({ ...validPolicy(), globalMinPqLevel: bad as number }), TypeError);
    assert.throws(() => validatePinPolicy({ ...validPolicy(), maxAge: bad as bigint }), TypeError);
    assert.throws(() => validatePinPolicy({ ...validPolicy(), capacity: bad as number }), TypeError);
  }
  assert.throws(() => validatePinPolicy({ ...validPolicy(), maxAge: 1 as unknown as bigint }), TypeError);
  assert.throws(() => validatePinPolicy({ ...validPolicy(), maxAge: -1n }), RangeError);
  assert.throws(() => validatePinPolicy({ ...validPolicy(), capacity: -1 }), RangeError);
  assert.throws(() => validatePinPolicy({ ...validPolicy(), globalMinPqLevel: 6 }), GlobalMinAboveMaxError);
  assert.throws(() => validatePinPolicy({ ...validPolicy(), maxAge: 0n }), ZeroMaxAgeError);
  assert.throws(() => validatePinPolicy({ ...validPolicy(), capacity: 0 }), ZeroCapacityError);
  for (const field of ["onWeakened", "onBindingLost", "onUnknownSuite"] as const) {
    assert.throws(() => validatePinPolicy({ ...validPolicy(), [field]: "bad" }), InvalidActionError);
  }
  validatePinPolicy({
    ...validPolicy(),
    onWeakened: Action.Refuse,
    onBindingLost: Action.Log,
    onUnknownSuite: Action.Refuse,
  });
});

test("configuration errors name the field as in TypeScript", () => {
  const change = (fields: object) => () => validatePinPolicy({ ...validPolicy(), ...fields });
  for (const [run, expected] of [
    [change({ globalMinPqLevel: 6 }), { name: "GlobalMinAboveMaxError", message: "globalMinPqLevel 6 above 5", level: 6 }],
    [change({ maxAge: 0n }), { name: "ZeroMaxAgeError", message: "maxAge must be above zero" }],
    [change({ capacity: 0 }), { name: "ZeroCapacityError", message: "capacity must be above zero" }],
    [change({ onWeakened: "bad" }), {
      name: "InvalidActionError",
      message: "onWeakened must be Action.Log or Action.Refuse",
      field: "onWeakened",
      action: "bad",
    }],
    [() => new PinStore(validPolicy()).setStaticPin("peer", 6), {
      name: "StaticPinAboveMaxError",
      message: "static pin level 6 above 5",
      level: 6,
    }],
  ] as const) {
    assert.throws(run, expected);
  }
  change({ globalMinPqLevel: 5 })();
});

test("pin store copies policy and validates static pins", () => {
  const policy = validPolicy();
  const store = new PinStore(policy);
  policy.maxAge = 1n;
  assert.equal(store.policy().maxAge, 100n);
  const exposed = store.policy();
  exposed.maxAge = 1n;
  assert.equal(store.policy().maxAge, 100n);

  const badIntegers: unknown[] = [1.5, "1", null, true, false];
  for (const bad of badIntegers) {
    assert.throws(() => store.setStaticPin("peer", bad as number), TypeError);
  }
  for (const bad of [-1, 0x100]) {
    assert.throws(() => store.setStaticPin("peer", bad), RangeError);
  }
  assert.throws(() => store.setStaticPin("peer", 6), StaticPinAboveMaxError);
  store.setStaticPin("peer", 5);
  assert.equal(store.requiredPqLevel("peer", 0n), 5);
});

test("session and restore inputs are strictly validated", () => {
  const badTimes: unknown[] = [1, 1.5, "1", null, undefined, true, false];
  for (const bad of badTimes) {
    assert.throws(() => Session.unbound(bad as bigint, HYBRID), TypeError);
    assert.throws(() => Session.unobservable(bad as bigint), TypeError);
  }
  const badSuites: unknown[] = [1.5, "1", 1n, undefined, true, false];
  for (const bad of badSuites) {
    assert.throws(() => Session.unbound(0n, bad as number), TypeError);
  }
  for (const bad of [-1n, 1n << 64n]) {
    assert.throws(() => Session.unbound(bad, HYBRID), RangeError);
    assert.throws(() => Session.unobservable(bad), RangeError);
  }
  for (const bad of [-1, 0x10000]) {
    assert.throws(() => Session.unbound(0n, bad), RangeError);
  }
  assert.equal(Session.unbound((1n << 64n) - 1n, 0xffff).suite, 0xffff);

  const store = new PinStore(validPolicy());
  const validPin: Pin = { level: 1, binding: true, lastRefreshed: 0n };
  assert.equal(store.restore("restored", validPin), true);
  assert.equal(store.restore("bad-semantic", { level: 6, binding: true, lastRefreshed: 0n }), false);
  assert.equal(store.restore("bad-empty", { level: 0, binding: false, lastRefreshed: 0n }), false);
  assert.equal(store.restore("future", { level: 1, binding: true, lastRefreshed: 1n }), true);
  assert.throws(() => store.restore("bad-type", { ...validPin, level: true as unknown as number }), TypeError);
  assert.throws(() => store.restore("bad-range", { ...validPin, level: 0x100 }), RangeError);
  assert.throws(() => store.restore("bad-binding", { ...validPin, binding: 1 as unknown as boolean }), TypeError);
  assert.throws(() => store.restore("bad-time", { ...validPin, lastRefreshed: 0 as unknown as bigint }), {
    name: "TypeError",
    message: /^pin.lastRefreshed must be a bigint/,
  });
  for (const [lastSuite, name] of [[1.5, "TypeError"], ["1", "TypeError"], [-1, "RangeError"], [0x10000, "RangeError"]] as const) {
    assert.throws(() => store.restore("bad-suite", { ...validPin, lastSuite: lastSuite as number }), {
      name,
      message: /^pin.lastSuite must be/,
    });
  }
});

test("every method of a pin store checks its arguments", () => {
  const store = new PinStore(validPolicy());
  const session = Session.unbound(0n, HYBRID);
  const pin: Pin = { level: 1, binding: true, lastRefreshed: 0n };
  const reg = registry();
  const peer = 5 as unknown as string;
  for (const call of [
    () => store.setStaticPin(peer, 1),
    () => store.clearStaticPin(peer),
    () => store.observe(peer, session, reg),
    () => store.observeUnauthenticated(peer, session, reg),
    () => store.reset(peer, 0n),
    () => store.pin(peer, 0n),
    () => store.requiredPqLevel(peer, 0n),
    () => store.bindingExpected(peer, 0n),
    () => store.restore(peer, pin),
  ]) {
    assert.throws(call, { name: "TypeError", message: "peer must be a string, got number" });
  }
  const now = 5 as unknown as bigint;
  for (const call of [
    () => store.reset("peer", now),
    () => store.pin("peer", now),
    () => store.requiredPqLevel("peer", now),
    () => store.bindingExpected("peer", now),
  ]) {
    assert.throws(call, { name: "TypeError", message: /^now must be a bigint/ });
  }
  const offer = newOffer(0, [HYBRID]);
  const table = [] as unknown as SuiteRegistry;
  for (const call of [
    () => store.observe("peer", session, table),
    () => store.observeUnauthenticated("peer", session, table),
    () => expected(offer, offer, table),
    () => verify(offer, offer, HYBRID, table),
  ]) {
    assert.throws(call, { name: "TypeError", message: "registry must be a SuiteRegistry" });
  }
  assert.throws(() => store.restore("peer", null as unknown as Pin), {
    name: "TypeError",
    message: "pin must be an object, got null",
  });
  assert.throws(() => validateOffer(null as unknown as Offer), {
    name: "TypeError",
    message: "offer must be an object, got null",
  });
  assert.throws(() => validateOffer([] as unknown as Offer), {
    name: "TypeError",
    message: "offer must be an object, got array",
  });
  assert.throws(() => validatePinPolicy(null as unknown as PinPolicy), {
    name: "TypeError",
    message: "policy must be an object, got null",
  });
  assert.throws(() => new SuiteRegistry([{ id: HYBRID, info: null as unknown as SuiteInfo }]), {
    name: "TypeError",
    message: "suites[0].info must be a SuiteInfo object",
  });
  const text = "ab" as unknown as never[];
  for (const call of [
    () => validateOffer({ ...offer, suites: text }),
    () => new SuiteRegistry(text),
    () => reg.checkOwnOffer(text),
  ]) {
    assert.throws(call, { name: "TypeError", message: "suites must be an array" });
  }
  assert.throws(() => reg.checkOwnOffer([HYBRID, -1]), { name: "RangeError", message: /^suites\[1\] must be .*, got -1$/ });
  assert.throws(() => reg.get(-0), { name: "RangeError", message: /, got -0$/ });

  assert.equal(store.isEmpty(), true);
  assert.equal(store.restore("peer", pin), true);
  assert.equal(store.isEmpty(), false);
});

test("errors have a name, a text and fields", () => {
  const reg = registry();
  const classical = { id: CLASSICAL, info: classicalSuiteInfo() };
  const offer = (...suites: number[]): Offer => newOffer(0, suites);
  const store = new PinStore(validPolicy());
  const cases: [() => unknown, Record<string, unknown>][] = [
    [() => decodeOffer(Uint8Array.of(0, 2)), { name: "OfferTruncatedError", kind: "Truncated", message: "offer truncated" }],
    [
      () => decodeOffer(Uint8Array.of(0, 2, 0, 1, 0, 0x1d, 0)),
      { name: "OfferTrailingBytesError", kind: "TrailingBytes", message: "trailing bytes after offer" },
    ],
    [
      () => decodeOffer(Uint8Array.of(0, 3, 0, 1, 0, 0x1d)),
      { name: "OfferUnsupportedVersionError", kind: "UnsupportedVersion", message: "unsupported PICR version 3", version: 3 },
    ],
    [() => encodeOffer(offer()), { name: "OfferNoSuitesError", kind: "NoSuites", message: "offer lists no suites" }],
    [
      () => encodeOffer(offer(...Array(65).keys())),
      { name: "OfferTooManySuitesError", kind: "TooManySuites", message: "offer lists 65 suites, more than 64", count: 65 },
    ],
    [
      () => encodeOffer(offer(CLASSICAL, CLASSICAL)),
      { name: "OfferDuplicateSuiteError", kind: "DuplicateSuite", message: "suite 0x001d listed twice", suite: CLASSICAL },
    ],
    [
      () => encodeOffer(newOffer(6, [CLASSICAL])),
      { name: "OfferMinPqLevelOutOfRangeError", kind: "MinPqLevelOutOfRange", message: "min_pq_level 6 above 5", level: 6 },
    ],
    [
      () => expected(offer(), offer(HYBRID), reg),
      {
        name: "InitiatorMalformedError",
        kind: "InitiatorMalformed",
        message: "initiator offer malformed: offer lists no suites",
        error: new OfferNoSuitesError(),
      },
    ],
    [
      () => expected(offer(HYBRID), offer(), reg),
      {
        name: "ResponderMalformedError",
        kind: "ResponderMalformed",
        message: "responder offer malformed: offer lists no suites",
        error: new OfferNoSuitesError(),
      },
    ],
    [
      () => expected(offer(HYBRID), offer(CLASSICAL), reg),
      { name: "NoMutualSuiteError", kind: "NoMutualSuite", message: "no mutual suite meets both floors" },
    ],
    [
      () => verify(offer(HYBRID, CLASSICAL), offer(HYBRID, CLASSICAL), CLASSICAL, reg),
      {
        name: "MismatchError",
        kind: "Mismatch",
        message: "negotiated 0x001d but the offers imply 0x11ec",
        expected: HYBRID,
        actual: CLASSICAL,
      },
    ],
    [
      () => verifyAs("observer" as Role, offer(HYBRID), offer(HYBRID), HYBRID, reg),
      { name: "InvalidRoleError", kind: "InvalidRole", message: "invalid PICR role", role: "observer" },
    ],
    [
      () => new SuiteRegistry([classical, classical]),
      { name: "RegistryDuplicateSuiteError", kind: "DuplicateSuite", message: "duplicate suite id 0x001d", suite: CLASSICAL },
    ],
    [
      () => new SuiteRegistry([{ id: CLASSICAL, info: hybridSuiteInfo(6) }]),
      {
        name: "RegistryLevelAboveMaxError",
        kind: "LevelAboveMax",
        message: "suite 0x001d has pq_level 6 > 5",
        suite: CLASSICAL,
        level: 6,
      },
    ],
    [
      () => reg.checkOwnOffer([0x0017]),
      { name: "UnknownSuiteError", kind: "UnknownSuite", message: "suite 0x0017 is not in registry", suite: 0x0017 },
    ],
    [
      () => validatePinPolicy({ ...validPolicy(), onWeakened: "log" as Action }),
      {
        name: "InvalidActionError",
        message: "onWeakened must be Action.Log or Action.Refuse",
        field: "onWeakened",
        action: "log",
      },
    ],
    [
      () => validatePinPolicy({ ...validPolicy(), globalMinPqLevel: 6 }),
      { name: "GlobalMinAboveMaxError", message: "globalMinPqLevel 6 above 5", level: 6 },
    ],
    [() => store.setStaticPin("peer", 6), { name: "StaticPinAboveMaxError", message: "static pin level 6 above 5", level: 6 }],
  ];
  for (const [call, want] of cases) {
    assert.throws(call, want);
  }
});

test("offers outside the fixed width domains are not wrapped as malformed negotiation offers", () => {
  const valid = newOffer(0, [HYBRID]);
  const reg = registry();
  const invalidRange: Offer = newOffer(0, [-1]);
  assert.throws(() => validateOffer(invalidRange), RangeError);
  assert.throws(() => expected(invalidRange, valid, reg), RangeError);
  assert.throws(() => expected(valid, invalidRange, reg), RangeError);

  const invalidType: Offer = newOffer(0, [true as unknown as number]);
  assert.throws(() => validateOffer(invalidType), TypeError);
  assert.throws(() => expected(invalidType, valid, reg), TypeError);
  assert.throws(() => expected(valid, invalidType, reg), TypeError);
});
