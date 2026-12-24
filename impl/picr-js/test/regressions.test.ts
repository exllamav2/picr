import assert from "node:assert/strict";
import test from "node:test";

import {
  Action,
  InitiatorMalformedError,
  InvalidRoleError,
  MismatchError,
  PinStore,
  ResponderMalformedError,
  Role,
  Session,
  SuiteRegistry,
  Verdict,
  classicalSuiteInfo,
  standardRegistry,
  standardRegistryWith,
  RegistryDuplicateSuiteError,
  UnknownSuiteError,
  expected,
  GROUP,
  defaultPinPolicy,
  hybridSuiteInfo,
  newOffer,
  pqOnlySuiteInfo,
  verify,
  verifyAs,
  verifyBinding,
} from "../src/index.ts";
import type { AuditEvent, Pin, PinPolicy } from "../src/index.ts";

const CLASSICAL = 0x001d;
const HYBRID1 = 0x0201;
const HYBRID2 = 0x0202;
const HYBRID3 = 0x11ec;
const HYBRID5 = 0x0205;
const PQ5 = 0x0301;

function regressionRegistry(): SuiteRegistry {
  return new SuiteRegistry([
    { id: CLASSICAL, info: classicalSuiteInfo() },
    { id: HYBRID1, info: hybridSuiteInfo(1) },
    { id: HYBRID2, info: hybridSuiteInfo(2) },
    { id: HYBRID3, info: hybridSuiteInfo(3) },
    { id: HYBRID5, info: hybridSuiteInfo(5) },
    { id: PQ5, info: pqOnlySuiteInfo(5) },
  ]);
}

function bound(time: bigint, suite: number): Session {
  const offer = newOffer(0, [suite]);
  return Session.bound(time, verifyBinding(offer, offer, suite, regressionRegistry()));
}

function regressionPolicy(capacity: number, maxAge: bigint): PinPolicy {
  return { ...defaultPinPolicy(), capacity, maxAge };
}

function hasExpired(events: AuditEvent[], level: number, binding: boolean): boolean {
  return events.some((event) => event.kind.kind === "Expired" && event.kind.level === level && event.kind.binding === binding);
}

function kindNames(events: AuditEvent[]): string[] {
  return events.map((event) => event.kind.kind);
}

function newRegressionStore(policy: PinPolicy): PinStore {
  return new PinStore(policy);
}

function thrown(fn: () => unknown): unknown {
  try {
    fn();
  } catch (error) {
    return error;
  }
  assert.fail("expected an exception");
}

function findingActions(events: AuditEvent[]): unknown[] {
  return events.flatMap((event) =>
    event.kind.kind === "Finding"
      ? [{ finding: event.kind.finding, action: event.kind.action }]
      : [],
  );
}

test("default pinned weakening refuses and Log is the explicit opt-out", () => {
  const registry = regressionRegistry();

  const strict = new PinStore(defaultPinPolicy());
  strict.observe("peer", Session.unbound(0n, HYBRID3), registry);
  const before = strict.pin("peer", 0n);
  assert.notEqual(before, null);
  const refused = strict.observe("peer", Session.unbound(1n, CLASSICAL), registry);
  assert.equal(refused.verdict, Verdict.Refuse);
  assert.deepStrictEqual(findingActions(refused.events), [
    {
      finding: { kind: "SuiteWeakened", pinned: 3, actual: 0 },
      action: Action.Refuse,
    },
  ]);
  assert.deepStrictEqual(strict.pin("peer", 1n), before);

  const logging = new PinStore({ ...defaultPinPolicy(), onWeakened: Action.Log });
  logging.observe("peer", Session.unbound(0n, HYBRID3), registry);
  const accepted = logging.observe("peer", Session.unbound(1n, CLASSICAL), registry);
  assert.equal(accepted.verdict, Verdict.Accept);
  assert.deepStrictEqual(findingActions(accepted.events), [
    {
      finding: { kind: "SuiteWeakened", pinned: 3, actual: 0 },
      action: Action.Log,
    },
  ]);
  assert.equal(logging.pin("peer", 1n)?.level, 3);
});

test("MLKEM1024X448 raises the pin and SecP256r1MLKEM512 stays refused", () => {
  const registry = standardRegistry();
  const store = new PinStore(defaultPinPolicy());

  store.observe("peer", Session.unbound(0n, HYBRID3), registry);
  assert.equal(store.pin("peer", 0n)?.level, 3);
  const raised = store.observe("peer", Session.unbound(1n, GROUP.MLKEM1024_X448), registry);
  assert.equal(raised.verdict, Verdict.Accept);
  assert.deepStrictEqual(
    raised.events.map((event) => event.kind),
    [
      { kind: "Raised", from: 3, to: 5 },
      { kind: "SuiteChanged", from: HYBRID3 },
    ],
  );
  assert.equal(store.pin("peer", 1n)?.level, 5);

  const refused = store.observe("peer", Session.unbound(2n, GROUP.SECP256R1_MLKEM512), registry);
  assert.equal(refused.verdict, Verdict.Refuse);
  assert.deepStrictEqual(findingActions(refused.events), [
    {
      finding: { kind: "SuiteWeakened", pinned: 5, actual: 1 },
      action: Action.Refuse,
    },
  ]);
});

test("purge bound covers restored stale record", () => {
  const registry = regressionRegistry();
  const store = newRegressionStore(regressionPolicy(1, 10n));
  assert.equal(store.restore("old", { level: 5, binding: true, lastRefreshed: 0n }), true);

  const out = store.observe("new", bound(20n, HYBRID5), registry);
  assert.equal(hasExpired(out.events, 5, true), true, `purge did not report expired record: ${kindNames(out.events)}`);
  assert.equal(kindNames(out.events).includes("StoreFull"), false, `new peer was not pinned: ${kindNames(out.events)}`);
  assert.notEqual(store.pin("new", 20n), null);
});

test("a clock that goes back expires nothing, not even with the shortest age", () => {
  const store = new PinStore(regressionPolicy(10, 1n));
  assert.equal(store.restore("peer", { level: 3, binding: false, lastRefreshed: 100n, lastSuite: null }), true);
  assert.equal(store.requiredPqLevel("peer", 50n), 3);
  assert.equal(store.requiredPqLevel("peer", 100n), 3);
  assert.equal(store.requiredPqLevel("peer", 101n), 0);
});

test("purge bound is recomputed after purge", () => {
  const registry = regressionRegistry();
  const store = newRegressionStore(regressionPolicy(2, 100n));
  store.observe("a", bound(0n, HYBRID5), registry);
  store.observe("b", bound(50n, HYBRID5), registry);

  const early = store.observe("x", bound(99n, HYBRID5), registry);
  assert.deepStrictEqual(kindNames(early.events), ["StoreFull"]);

  const first = store.observe("c", bound(100n, HYBRID5), registry);
  assert.equal(store.pin("a", 100n), null);
  assert.notEqual(store.pin("c", 100n), null);
  assert.equal(kindNames(first.events).includes("StoreFull"), false);

  const mid = store.observe("y", bound(149n, HYBRID5), registry);
  assert.deepStrictEqual(kindNames(mid.events), ["StoreFull"]);

  const second = store.observe("d", bound(150n, HYBRID5), registry);
  assert.equal(kindNames(second.events).includes("StoreFull"), false);
  assert.notEqual(store.pin("d", 150n), null);
});

test("a full store is not searched before a pin can expire", () => {
  // Otherwise every new peer costs a look at every record.
  const registry = regressionRegistry();
  const store = newRegressionStore(regressionPolicy(2, 100n));
  store.observe("a", bound(0n, HYBRID5), registry);
  store.observe("b", bound(10n, HYBRID5), registry);
  store.observe("a", bound(50n, HYBRID5), registry);

  const iterate = Map.prototype[Symbol.iterator];
  let searches = 0;
  Map.prototype[Symbol.iterator] = function (this: Map<unknown, unknown>) {
    searches += 1;
    return iterate.call(this);
  };
  try {
    // The search at 105 finds nothing, and 110 as the next time.
    for (const [time, want] of [[99n, 0], [105n, 1], [109n, 1], [110n, 2]] as const) {
      const out = store.observe(`new-${time}`, bound(time, HYBRID5), registry);
      assert.equal(searches, want);
      assert.equal(kindNames(out.events).includes("StoreFull"), time < 110n);
    }
  } finally {
    Map.prototype[Symbol.iterator] = iterate;
  }
});

function corruptPin(pin: Pin): void {
  pin.level = 0;
  pin.binding = false;
  pin.lastRefreshed = 999n;
  pin.lastSuite = HYBRID5;
}

test("pin restore getter and exports copy state", () => {
  const store = new PinStore(defaultPinPolicy());
  const original: Pin = {
    level: 3,
    binding: true,
    lastRefreshed: 0n,
    lastSuite: HYBRID3,
  };

  const input: Pin = { ...original };
  assert.equal(store.restore("peer", input), true);
  corruptPin(input);
  assert.deepStrictEqual(store.pin("peer", 0n), original);

  const returned = store.pin("peer", 0n);
  if (returned === null) {
    assert.fail("restored pin missing");
  }
  corruptPin(returned);
  assert.deepStrictEqual(store.pin("peer", 0n), original);

  const exported = store.export();
  assert.equal(exported.length, 1);
  corruptPin(exported[0][1]);
  assert.deepStrictEqual(store.pin("peer", 0n), original);

  const mapped = store.pins().get("peer");
  if (mapped === undefined) {
    assert.fail("exported pin missing");
  }
  corruptPin(mapped);
  assert.deepStrictEqual(store.pin("peer", 0n), original);
});

// A purge that expires every record at once must not overflow the call
// stack while appending its Expired events, and must still admit the peer.
test("purge at large capacity does not throw and still pins the new peer", () => {
  const capacity = 200_000;
  const registry = regressionRegistry();
  const store = newRegressionStore(regressionPolicy(capacity, 10n));
  for (let i = 0; i < capacity; i += 1) {
    assert.equal(store.restore(`old-${i}`, { level: 5, binding: true, lastRefreshed: 0n, lastSuite: null }), true);
  }

  let out: ReturnType<PinStore["observe"]> | undefined;
  assert.doesNotThrow(() => {
    out = store.observe("new", bound(20n, HYBRID5), registry);
  }, "observe() threw while purging a large number of expired peers");
  assert.ok(out !== undefined);
  const names = kindNames(out.events);
  assert.equal(names.filter((name) => name === "Expired").length, capacity);
  assert.equal(names.includes("StoreFull"), false, "new peer was not pinned after purge");
  assert.notEqual(store.pin("new", 20n), null);
});

test("verify reports malformed offers before checking the actual suite", () => {
  const registry = regressionRegistry();
  const valid = newOffer(0, [HYBRID3]);
  const malformed = newOffer(6, [HYBRID3]);

  const initiatorError = thrown(() => verify(malformed, valid, 0x10000, registry));
  assert.ok(initiatorError instanceof InitiatorMalformedError);
  const responderError = thrown(() => verify(valid, malformed, 0x10000, registry));
  assert.ok(responderError instanceof ResponderMalformedError);
  // With both offers valid the actual suite is still range checked.
  assert.throws(() => verify(valid, valid, 0x10000, registry), RangeError);
});

test("verifyAs keeps both sides on the same expected suite", () => {
  const registry = regressionRegistry();
  const initiator = newOffer(0, [HYBRID5, HYBRID3]);
  const responder = newOffer(0, [HYBRID3, HYBRID5]);

  assert.equal(verify(initiator, responder, HYBRID5, registry), HYBRID5);
  const reversedError = thrown(() => verify(responder, initiator, HYBRID5, registry));
  assert.ok(reversedError instanceof MismatchError);
  assert.equal(reversedError.expected, HYBRID3);
  assert.equal(reversedError.actual, HYBRID5);

  assert.equal(verifyAs(Role.Initiator, initiator, responder, HYBRID5, registry), HYBRID5);
  assert.equal(verifyAs(Role.Responder, responder, initiator, HYBRID5, registry), HYBRID5);
  const invalidRoleError = thrown(() => verifyAs("bad" as Role, initiator, responder, HYBRID5, registry));
  assert.ok(invalidRoleError instanceof InvalidRoleError);
});

test("unobservable session reads and writes no learned record", () => {
  const registry = regressionRegistry();
  const store = new PinStore(defaultPinPolicy());
  store.observe("peer", Session.unbound(0n, HYBRID3), registry);
  assert.equal(store.pin("peer", 1n)?.level, 3);

  const outcome = store.observe("peer", Session.unobservable(1n), registry);
  assert.equal(outcome.verdict, Verdict.Accept);
  assert.deepStrictEqual(outcome.events.map((event) => event.kind.kind), ["Finding", "TransportUnobserved"]);
  assert.equal(store.pin("peer", 1n)?.level, 3);
  assert.equal(store.pin("peer", 1n)?.lastSuite, HYBRID3);
});

test("a non-enumerable policy field still refuses learned weakening", () => {
  const policy = defaultPinPolicy();
  Object.defineProperty(policy, "onWeakened", { enumerable: false });
  const store = new PinStore(policy);
  const reg = standardRegistry();
  store.observe("peer", Session.unbound(1n, HYBRID3), reg);
  assert.equal(store.observe("peer", Session.unbound(2n, CLASSICAL), reg).verdict, Verdict.Refuse);
  assert.deepEqual(store.policy(), defaultPinPolicy());
});

test("restore keeps the same pin it checked", () => {
  const store = new PinStore(defaultPinPolicy());
  let reads = 0;
  assert.equal(store.restore("peer", {
    get level() { return ++reads <= 3 ? 3 : 0; },
    binding: false, lastRefreshed: 1n,
  }), true);
  assert.equal(store.requiredPqLevel("peer", 1n), 3);
  assert.equal(reads, 1);
});

test("registry stores the level it validated", () => {
  let reads = 0;
  const info = { get pqLevel() { return ++reads <= 2 ? 0 : 6; }, hybrid: false };
  const reg = new SuiteRegistry([{ id: CLASSICAL, info }]);
  assert.equal(reg.pqLevel(CLASSICAL), 0);
  assert.equal(reads, 1);
});

test("verify applies each offer's validated floor and suite order", () => {
  const registry = standardRegistry();
  const offered = newOffer(0, [CLASSICAL, HYBRID3]);
  for (const role of [Role.Initiator, Role.Responder]) {
    let reads = 0;
    const local = { ...offered, get minPqLevel() { return ++reads <= 2 ? 3 : 0; } };
    assert.equal(verifyAs(role, local, offered, HYBRID3, registry), HYBRID3);
    assert.equal(reads, 1);
  }
  let reads = 0;
  const suites = [HYBRID3, CLASSICAL];
  Object.defineProperty(suites, 0, { get() { return ++reads === 1 ? HYBRID3 : CLASSICAL; } });
  assert.equal(verify(newOffer(0, [HYBRID3, CLASSICAL]), { ...offered, suites }, HYBRID3, registry), HYBRID3);
  assert.equal(reads, 1);
});

test("pin exports use Unicode scalar order across the UTF-16 boundary", () => {
  const store = new PinStore(defaultPinPolicy());
  const peers = ["10", "2", "\ue000", "\u{10000}", "\u{10001}"];
  for (const peer of [...peers].reverse()) {
    assert.ok(store.restore(peer, { level: 1, binding: false, lastRefreshed: 1n }));
  }
  assert.deepEqual(store.export().map(([peer]) => peer), peers);
});

test("standard registry extension rules and equal-level preference", () => {
  for (const info of [classicalSuiteInfo(), hybridSuiteInfo(5)]) {
    assert.throws(() => standardRegistryWith([{ id: CLASSICAL, info }]), RegistryDuplicateSuiteError);
  }
  const reg = standardRegistryWith([
    { id: GROUP.PRIVATE_USE_START, info: hybridSuiteInfo(1) },
    { id: GROUP.PRIVATE_USE_END, info: pqOnlySuiteInfo(5) },
    { id: 0x11f0, info: hybridSuiteInfo(3) },
  ]);
  reg.checkOwnOffer([CLASSICAL, GROUP.PRIVATE_USE_START, GROUP.PRIVATE_USE_END, 0x11f0]);
  assert.throws(() => reg.checkOwnOffer([CLASSICAL, 0x9999, 0x9998]),
    (e: unknown) => e instanceof UnknownSuiteError && e.suite === 0x9999);
  for (const order of [[GROUP.MLKEM768, 0x11f0], [0x11f0, GROUP.MLKEM768]]) {
    assert.equal(expected(newOffer(3, order), newOffer(3, [...order].reverse()), reg), order[0]);
  }
});

test("without takes out the given suites and nothing else", () => {
  const withdrawn: number[] = [GROUP.X25519_MLKEM768, GROUP.PRIVATE_USE_START];
  const all = standardRegistryWith([{ id: GROUP.PRIVATE_USE_START, info: hybridSuiteInfo(1) }]);
  const rest = all.without(withdrawn);

  assert.equal(all.entries().length, standardRegistry().entries().length + 1);
  assert.deepEqual(rest.entries(), all.entries().filter(({ id }) => !withdrawn.includes(id)));
  assert.equal(rest.entries().length, all.entries().length - 2);
  assert.throws(() => rest.checkOwnOffer(withdrawn), UnknownSuiteError);

  // A wrong id must not pass in silence, also not next to a right one.
  assert.throws(() => all.without([GROUP.PRIVATE_USE_START, 0x9999, 0x7777]),
    (e: unknown) => e instanceof UnknownSuiteError && e.suite === 0x9999);
  assert.throws(() => rest.without([GROUP.PRIVATE_USE_START]), UnknownSuiteError);
});

test("policy defaults match the entire reference table", () => {
  assert.deepEqual(defaultPinPolicy(), {
    globalMinPqLevel: 0, onWeakened: Action.Refuse, onBindingLost: Action.Log,
    onUnknownSuite: Action.Log, maxAge: 180n * 86400n, capacity: 100_000,
  });
});
