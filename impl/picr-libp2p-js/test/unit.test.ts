import "../test-support/time-limit.ts";
import assert from "node:assert/strict";
import test from "node:test";

import type {
  ConnectionEncrypter,
  MessageStream,
  PeerId,
  SecuredConnection,
  SecureConnectionOptions,
} from "@libp2p/interface";
import { serviceCapabilities, serviceDependencies } from "@libp2p/interface";
import type { Pin } from "picr-js";
import {
  Action,
  GROUP,
  Verdict,
  defaultPinPolicy,
} from "picr-js";

import {
  Guard,
  GuardedEncrypter,
  RefusedError,
  TLS_GROUP_NAME_TO_SUITE,
  UNOBSERVABLE,
  defaultSuiteMapper,
  tlsGroupNameToSuite,
  tlsGroupSuite,
  wrapConnectionEncrypter,
  wrapConnectionEncrypterFactory,
} from "../src/index.ts";
import { guardStats } from "../test-support/helpers.ts";
import { pid } from "../test-support/peer-ids.ts";

/** A peer object for a name. Its peer ID is pid(name). */
function fakePeer(name: string): PeerId {
  return { toString: () => pid(name) } as PeerId;
}

function fakeSecured(peer: PeerId, socket?: unknown): SecuredConnection<unknown> {
  const connection = { socket } as unknown as MessageStream;
  return { connection, remotePeer: peer };
}

function fakeEncrypter(
  protocol: string,
  peer: PeerId,
  securedConnection: MessageStream,
): ConnectionEncrypter<unknown> {
  const secured = async () => ({ connection: securedConnection, remotePeer: peer });
  return {
    protocol,
    secureOutbound: (_connection: MessageStream, _options?: SecureConnectionOptions) => secured(),
    secureInbound: (_connection: MessageStream, _options?: SecureConnectionOptions) => secured(),
  };
}

test("default protocol mapping covers Noise, hybrid Noise ids, TLS and unknown protocols", () => {
  const secured = fakeSecured(fakePeer("peer"));
  assert.equal(defaultSuiteMapper("/noise", secured), GROUP.X25519);
  assert.equal(defaultSuiteMapper("/noise-mlkem768-hfs/0.1.0", secured), GROUP.X25519_MLKEM768);
  for (const protocol of [
    "/noise-mlkem768-hfs/0.2.0",
    "/noise-mlkem768-hfs/0.3.0",
  ]) {
    assert.equal(defaultSuiteMapper(protocol, secured), null);
  }
  assert.equal(defaultSuiteMapper("/future-security/1.0", secured), null);
  assert.equal(defaultSuiteMapper("/tls/1.0.0", secured), UNOBSERVABLE);
});

test("changing the published TLS table does not affect the default mapper", () => {
  const table = TLS_GROUP_NAME_TO_SUITE;
  assert.equal(table.get("prime256v1"), GROUP.SECP256R1);
  assert.ok(table instanceof Map);
  try {
    table.delete("prime256v1");
    assert.equal(tlsGroupNameToSuite("prime256v1"), GROUP.SECP256R1);
  } finally {
    table.set("prime256v1", GROUP.SECP256R1);
  }
});

test("negative zero is reported as an unknown TLS group", () => {
  const guard = new Guard(defaultPinPolicy());
  const secured = fakeSecured(fakePeer("peer"), { getNegotiatedGroup: () => -0 });
  const outcome = guard.observeSecuredConnection("/tls/1.0.0", secured);
  assert.equal(outcome.events[0].suite, null);
  assert.equal(guard.stats().suiteUnknown, 1);
  assert.equal(guard.stats().transportUnobserved, 0);
});

test("an inaccessible negotiated group method falls back to ephemeral key info", () => {
  const socket = {
    get getNegotiatedGroup(): never { throw new Error("unavailable"); },
    getEphemeralKeyInfo() { return { name: "X25519" }; },
  };
  assert.equal(tlsGroupSuite(fakeSecured(fakePeer("peer"), socket)), GROUP.X25519);
});

test("an inaccessible ephemeral key method leaves TLS unobservable", () => {
  const socket = {
    get getEphemeralKeyInfo(): never { throw new Error("unavailable"); },
  };
  assert.equal(tlsGroupSuite(fakeSecured(fakePeer("peer"), socket)), UNOBSERVABLE);
});

test("TLS reporting methods are read once and called on the socket", () => {
  let negotiatedReads = 0;
  let ephemeralReads = 0;
  const socket = {
    get getNegotiatedGroup() {
      negotiatedReads++;
      return function (this: unknown) { return this === socket ? undefined : "X448"; };
    },
    get getEphemeralKeyInfo() {
      ephemeralReads++;
      return function (this: unknown) { return this === socket ? { name: "X25519" } : null; };
    },
  };
  assert.equal(tlsGroupSuite(fakeSecured(fakePeer("peer"), socket)), GROUP.X25519);
  assert.deepEqual([negotiatedReads, ephemeralReads], [1, 1]);
});

test("TLS group name is read once per report", () => {
  let reads = 0;
  const named = { get name() { return ++reads === 1 ? "X25519" : undefined; } };
  const secured = fakeSecured(fakePeer("peer"), { getEphemeralKeyInfo: () => named });
  assert.equal(tlsGroupSuite(secured), GROUP.X25519);
  assert.equal(reads, 1);
});

test("TLS DH size is read once per report", () => {
  let reads = 0;
  const dh = { type: "DH", get size() { return ++reads === 1 ? 2048 : undefined; } };
  const secured = fakeSecured(fakePeer("peer"), { getEphemeralKeyInfo: () => dh });
  assert.equal(tlsGroupSuite(secured), 0x0100);
  assert.equal(reads, 1);
});

test("TLS group extraction maps Node client names and handles server silence", () => {
  const peer = fakePeer("peer");
  const hybrid = fakeSecured(peer, {
    getEphemeralKeyInfo: () => ({ type: "TLSGroup", name: "X25519MLKEM768" }),
  });
  assert.equal(tlsGroupSuite(hybrid), GROUP.X25519_MLKEM768);

  const classical = fakeSecured(peer, {
    getEphemeralKeyInfo: () => ({ type: "ECDH", name: "prime256v1", size: 256 }),
  });
  assert.equal(tlsGroupSuite(classical), GROUP.SECP256R1);

  const server = fakeSecured(peer, {
    getEphemeralKeyInfo: () => null,
  });
  assert.equal(tlsGroupSuite(server), UNOBSERVABLE);

  const unstablePrivateApi = fakeSecured(peer, {
    getEphemeralKeyInfo: () => {
      throw new Error("private API changed");
    },
  });
  assert.equal(tlsGroupSuite(unstablePrivateApi), UNOBSERVABLE);

  const unrecognisedName = fakeSecured(peer, {
    getNegotiatedGroup: () => "not-a-group",
  });
  assert.equal(tlsGroupSuite(unrecognisedName), null);

  // Real Node 26 client reports for a finite-field group and a
  // non-ephemeral exchange: reported, so never unobservable.
  const ffdhe = fakeSecured(peer, { getEphemeralKeyInfo: () => ({ type: "DH", size: 2048 }) });
  assert.equal(tlsGroupSuite(ffdhe), 0x0100);
  const ffdhe3072 = fakeSecured(peer, { getEphemeralKeyInfo: () => ({ type: "DH", size: 3072 }) });
  assert.equal(tlsGroupSuite(ffdhe3072), 0x0101);
  for (const [size, suite] of [[4096, 0x0102], [6144, 0x0103], [8192, 0x0104]] as const) {
    const larger = fakeSecured(peer, { getEphemeralKeyInfo: () => ({ type: "DH", size }) });
    assert.equal(tlsGroupSuite(larger), suite, `ffdhe${size}`);
  }
  const oddDh = fakeSecured(peer, { getEphemeralKeyInfo: () => ({ type: "DH", size: 1024 }) });
  assert.equal(tlsGroupSuite(oddDh), null);
  // Only a finite-field report is read by its size.
  const sized = fakeSecured(peer, { getEphemeralKeyInfo: () => ({ type: "ECDH", size: 2048 }) });
  assert.equal(tlsGroupSuite(sized), null);
  const nonEphemeral = fakeSecured(peer, { getEphemeralKeyInfo: () => ({}) });
  assert.equal(tlsGroupSuite(nonEphemeral), null);
  const noReportingMethod = fakeSecured(peer, {});
  assert.equal(tlsGroupSuite(noReportingMethod), UNOBSERVABLE);

  const newerNode = fakeSecured(peer, {
    getNegotiatedGroup: () => "x25519",
    getEphemeralKeyInfo: () => ({ type: "TLSGroup", name: "X25519MLKEM768" }),
  });
  assert.equal(tlsGroupSuite(newerNode), GROUP.X25519);
});

test("TLS numeric negotiated group is the codepoint itself, not a name", () => {
  const peer = fakePeer("peer");
  const hybrid = fakeSecured(peer, { getNegotiatedGroup: () => 0x11ec });
  assert.equal(tlsGroupSuite(hybrid), GROUP.X25519_MLKEM768);
  const ffdhe = fakeSecured(peer, { getNegotiatedGroup: () => 0x0100 });
  assert.equal(tlsGroupSuite(ffdhe), 0x0100);
  const top = fakeSecured(peer, { getNegotiatedGroup: () => 0xffff });
  assert.equal(tlsGroupSuite(top), 0xffff);
  const none = fakeSecured(peer, { getNegotiatedGroup: () => 0 });
  assert.equal(tlsGroupSuite(none), 0);

  // A numeric report wins over getEphemeralKeyInfo, like a string report.
  const numericOverPrivate = fakeSecured(peer, {
    getNegotiatedGroup: () => 0x001d,
    getEphemeralKeyInfo: () => ({ type: "TLSGroup", name: "X25519MLKEM768" }),
  });
  assert.equal(tlsGroupSuite(numericOverPrivate), GROUP.X25519);

  // Outside 0..0xffff, or not an integer: reported but unknown, so null.
  for (const value of [-1, 0x10000, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
    const bad = fakeSecured(peer, { getNegotiatedGroup: () => value });
    assert.equal(tlsGroupSuite(bad), null, `numeric group ${value}`);
  }
});

test("TLS throwing property read on the ephemeral report is reported, not unobservable", () => {
  const peer = fakePeer("peer");
  const throwingName = fakeSecured(peer, {
    getEphemeralKeyInfo: () => ({
      type: "TLSGroup",
      get name(): string {
        throw new Error("name getter failed");
      },
    }),
  });
  assert.equal(tlsGroupSuite(throwingName), null);

  const throwingType = fakeSecured(peer, {
    getEphemeralKeyInfo: () => ({
      get type(): string {
        throw new Error("type getter failed");
      },
      size: 2048,
    }),
  });
  assert.equal(tlsGroupSuite(throwingType), null);

  const throwingSize = fakeSecured(peer, {
    getEphemeralKeyInfo: () => ({
      type: "DH",
      get size(): number {
        throw new Error("size getter failed");
      },
    }),
  });
  assert.equal(tlsGroupSuite(throwingSize), null);
});

test("TLS non-string non-number negotiated group is a report (null), not unobservable", () => {
  const peer = fakePeer("peer");
  // Object and boolean reports must not fall through to getEphemeralKeyInfo,
  // which could otherwise yield UNOBSERVABLE.
  for (const value of [{}, { name: "x25519" }, true, false, 0n]) {
    const reported = fakeSecured(peer, {
      getNegotiatedGroup: () => value,
      getEphemeralKeyInfo: () => null,
    });
    assert.equal(tlsGroupSuite(reported), null, `negotiated group ${String(value)}`);
  }
});

test("TLS undefined or null negotiated group falls through to getEphemeralKeyInfo", () => {
  const peer = fakePeer("peer");
  for (const value of [undefined, null]) {
    const silent = fakeSecured(peer, {
      getNegotiatedGroup: () => value,
      getEphemeralKeyInfo: () => null,
    });
    assert.equal(tlsGroupSuite(silent), UNOBSERVABLE, `negotiated group ${String(value)}`);
    const fallback = fakeSecured(peer, {
      getNegotiatedGroup: () => value,
      getEphemeralKeyInfo: () => ({ type: "TLSGroup", name: "x25519" }),
    });
    assert.equal(tlsGroupSuite(fallback), GROUP.X25519, `negotiated group ${String(value)}`);
  }
});

test("TLS getEphemeralKeyInfo that returns undefined is unobservable", () => {
  const peer = fakePeer("peer");
  const undefinedInfo = fakeSecured(peer, { getEphemeralKeyInfo: () => undefined });
  assert.equal(tlsGroupSuite(undefinedInfo), UNOBSERVABLE);
});

test("pinned peer, outbound TLS with a throwing group getter: refused, not accepted as unobserved", () => {
  let now = 1_000n;
  const guard = new Guard(defaultPinPolicy(), { clock: () => now });
  const peer = fakePeer("tls-throwing-getter");
  guard.observeSecuredConnection("/noise-mlkem768-hfs/0.1.0", fakeSecured(peer));
  assert.equal(guard.pin(peer)?.level, 3);

  now += 1n;
  const throwing = fakeSecured(peer, {
    getEphemeralKeyInfo: () => ({
      type: "TLSGroup",
      get name(): string {
        throw new Error("name getter failed");
      },
    }),
  });
  const outcome = guard.observeSecuredConnection("/tls/1.0.0", throwing);
  assert.equal(outcome.verdict, Verdict.Refuse);
  assert.ok(!outcome.events.some((event) => event.kind.kind === "TransportUnobserved"));
  assert.equal(guard.pin(peer)?.level, 3);
});

test("dial queries match beforeDial", () => {
  const guard = new Guard(defaultPinPolicy(), { clock: () => 1_000n });
  const hybrid = fakePeer("hybrid");
  guard.observeSecuredConnection("/noise-mlkem768-hfs/0.1.0", fakeSecured(hybrid));
  const bound = fakePeer("bound");
  const pin: Pin = { level: 0, binding: true, lastRefreshed: 1_000n, lastSuite: GROUP.X25519 };
  assert.equal(guard.restorePin(bound, pin), true);

  for (const [peer, requiredPqLevel, bindingExpected] of [
    [fakePeer("unknown"), 0, false],
    [hybrid, 3, false],
    [bound, 0, true],
  ] as const) {
    assert.equal(guard.requiredPqLevel(peer), requiredPqLevel);
    assert.equal(guard.bindingExpected(peer), bindingExpected);
    assert.deepStrictEqual(guard.beforeDial(peer), { requiredPqLevel, bindingExpected });
  }
});

test("pinned peer, inbound TLS without group, default policy: accepted", () => {
  let now = 1_000n;
  const guard = new Guard(defaultPinPolicy(), { clock: () => now });
  const peer = fakePeer("tls-unobserved");
  guard.observeSecuredConnection("/noise-mlkem768-hfs/0.1.0", fakeSecured(peer));
  assert.equal(guard.pin(peer)?.level, 3);

  now += 1n;
  const inboundTls = fakeSecured(peer, { getEphemeralKeyInfo: () => null });
  const outcome = guard.observeSecuredConnection("/tls/1.0.0", inboundTls);
  assert.equal(outcome.verdict, Verdict.Accept);
  assert.deepStrictEqual(outcome.events.map((event) => event.kind.kind), ["Finding", "TransportUnobserved"]);
  assert.equal(outcome.events[0].kind.kind === "Finding" && outcome.events[0].kind.finding.kind, "SuiteUnknown");
  assert.equal(guard.pin(peer)?.level, 3);
  assert.equal(guard.requiredPqLevel(peer), 3);
});

test("pinned peer, TLS reports a weaker group, default policy: refused", () => {
  let now = 1_000n;
  const guard = new Guard(defaultPinPolicy(), { clock: () => now });
  const peer = fakePeer("tls-weaker");
  guard.observeSecuredConnection("/noise-mlkem768-hfs/0.1.0", fakeSecured(peer));
  assert.equal(guard.pin(peer)?.level, 3);

  now += 1n;
  const weaker = fakeSecured(peer, { getNegotiatedGroup: () => "ffdhe2048" });
  const outcome = guard.observeSecuredConnection("/tls/1.0.0", weaker);
  assert.equal(outcome.verdict, Verdict.Refuse);
  assert.ok(outcome.events.some((event) =>
    event.peer === pid("tls-weaker")
      && event.kind.kind === "Finding"
      && event.kind.finding.kind === "SuiteWeakened"
      && event.kind.finding.pinned === 3
      && event.kind.finding.actual === 0
      && event.kind.action === Action.Refuse,
  ));
  assert.equal(guard.pin(peer)?.level, 3);
});

for (const [label, info] of [
  ["ffdhe2048 as Node reports it", { type: "DH", size: 2048 }],
  ["ffdhe3072 as Node reports it", { type: "DH", size: 3072 }],
  ["a non-ephemeral exchange", {}],
] as const) {
  test(`pinned peer, outbound TLS on ${label}, default policy: refused`, () => {
    let now = 1_000n;
    const guard = new Guard(defaultPinPolicy(), { clock: () => now });
    const peer = fakePeer("tls-reported-classical");
    guard.observeSecuredConnection("/noise-mlkem768-hfs/0.1.0", fakeSecured(peer));
    assert.equal(guard.pin(peer)?.level, 3);

    now += 1n;
    const outbound = fakeSecured(peer, { getEphemeralKeyInfo: () => info });
    const outcome = guard.observeSecuredConnection("/tls/1.0.0", outbound);
    assert.equal(outcome.verdict, Verdict.Refuse);
    assert.ok(outcome.events.some((event) =>
      event.kind.kind === "Finding"
        && event.kind.finding.kind === "SuiteWeakened"
        && event.kind.finding.pinned === 3
        && event.kind.finding.actual === 0
        && event.kind.action === Action.Refuse));
    assert.ok(!outcome.events.some((event) => event.kind.kind === "TransportUnobserved"));
    assert.equal(guard.pin(peer)?.level, 3);
  });
}

test("guard validates and retains a single read of each hook", () => {
  let clocks = 0;
  let mappers = 0;
  const guard = new Guard(defaultPinPolicy(), {
    get clock() {
      clocks++;
      return () => 123n;
    },
    get suiteMapper() {
      mappers++;
      return () => GROUP.X25519_MLKEM768;
    },
  });
  guard.observeSecuredConnection("/noise", fakeSecured(fakePeer("peer")));
  assert.deepEqual([clocks, mappers], [1, 1]);
  assert.equal(guard.pin(pid("peer"))?.lastRefreshed, 123n);
});

test("the default clock stamps a pin with the present time", () => {
  const peer = fakePeer("default-clock");
  const guard = new Guard(defaultPinPolicy());
  const before = BigInt(Math.floor(Date.now() / 1000));
  guard.observeSecuredConnection("/noise-mlkem768-hfs/0.1.0", fakeSecured(peer));
  const stamp = guard.pin(peer)?.lastRefreshed;
  const after = BigInt(Math.floor(Date.now() / 1000));
  // A few seconds of room for a system clock that is being adjusted.
  assert.ok(stamp != null && stamp >= before - 5n && stamp <= after + 5n, `stamp ${stamp}, time ${before}`);
});

test("the default clock does not go back with the system clock", (t) => {
  let millis = 2_000_000_000_000;
  t.mock.method(Date, "now", () => millis);
  const guard = new Guard(defaultPinPolicy());
  guard.observeSecuredConnection("/noise-mlkem768-hfs/0.1.0", fakeSecured(fakePeer("before")));
  millis = 1_000_000_000_000;
  guard.observeSecuredConnection("/noise-mlkem768-hfs/0.1.0", fakeSecured(fakePeer("after")));
  assert.equal(guard.pin(pid("after"))?.lastRefreshed, 2_000_000_000n);
});

test("the guard refuses options of the wrong kind", () => {
  const policy = defaultPinPolicy();
  const wrong: Array<[object, RegExp]> = [
    [{ registry: {} }, /registry must be a SuiteRegistry/],
    [{ suiteMapper: "tls" }, /suiteMapper must be a function/],
    [{ clock: 1_000n }, /clock must be a function/],
  ];
  for (const [options, message] of wrong) {
    assert.throws(() => new Guard(policy, options as never), { name: "TypeError", message });
  }
  for (const auditCapacity of [0, -1, 1.5, Number.NaN]) {
    assert.throws(() => new Guard(policy, { auditCapacity }), { name: "RangeError", message: /audit capacity/ });
  }
});

test("the wrappers refuse what is not an encrypter, a factory or a guard", () => {
  const guard = new Guard(defaultPinPolicy());
  const inner = { protocol: "/noise" } as never;
  assert.throws(() => wrapConnectionEncrypter(null as never, guard), /inner connection encrypter must be an object/);
  assert.throws(() => wrapConnectionEncrypter(inner, {} as never), /guard must be a Guard/);
  assert.throws(() => wrapConnectionEncrypterFactory(inner, guard), /innerFactory must be a function/);
});

test("a refusal says who was refused", async () => {
  const guard = new Guard(defaultPinPolicy());
  const peer = fakePeer("refused");
  guard.setStaticPin(peer, 3);
  const stream = { abort: () => {} } as unknown as MessageStream;
  const wrapped = wrapConnectionEncrypter(fakeEncrypter("/noise", peer, stream), guard);
  await assert.rejects(wrapped.secureOutbound(stream), (error) => {
    assert.ok(error instanceof RefusedError);
    assert.deepEqual([error.name, error.protocol, error.peerKey], ["RefusedError", "/noise", pid("refused")]);
    assert.equal(error.peer, peer);
    return true;
  });
});

test("the wrapper says what its encrypter provides and needs", () => {
  const guard = new Guard(defaultPinPolicy());
  const declared = wrapConnectionEncrypter(
    { protocol: "/noise", [serviceCapabilities]: ["provides"], [serviceDependencies]: ["needs"] } as never,
    guard,
  );
  assert.deepEqual([declared[serviceCapabilities], declared[serviceDependencies]], [["provides"], ["needs"]]);
  const silent = wrapConnectionEncrypter({ protocol: "/noise" } as never, guard);
  assert.deepEqual(
    [silent[serviceCapabilities], silent[serviceDependencies]],
    [["@libp2p/connection-encryption"], []],
  );
});

test("queued findings are independent of the returned outcome", () => {
  const guard = new Guard(defaultPinPolicy());
  guard.setStaticPin(pid("peer"), 2);
  const { events: [event] } = guard.observeSecuredConnection("/noise", fakeSecured(fakePeer("peer")));
  assert.ok(event.kind.kind === "Finding" && event.kind.finding.kind === "BelowStaticPin");
  event.kind.finding.pinned = 4;
  event.kind.action = Action.Log;
  assert.deepEqual(guard.drainEvents()[0].kind, {
    kind: "Finding",
    finding: { kind: "BelowStaticPin", pinned: 2, actual: 0 },
    action: Action.Refuse,
  });
});

test("queued reset is independent of the returned event", () => {
  const guard = new Guard(defaultPinPolicy(), { clock: () => 123n });
  guard.restorePin(pid("peer"), { level: 3, binding: false, lastRefreshed: 123n });
  const event = guard.reset(pid("peer"));
  assert.ok(event?.kind.kind === "Reset");
  event.peer = "redacted";
  event.kind.level = 0;
  const [queued] = guard.drainEvents();
  assert.equal(queued.peer, pid("peer"));
  assert.deepEqual(queued.kind, { kind: "Reset", level: 3, binding: false });
});

test("bounded audit queue drops oldest events and counts them", () => {
  const guard = new Guard(defaultPinPolicy(), {
    auditCapacity: 1,
    clock: () => 1_000n,
  });
  guard.observeSecuredConnection("/future-security/1.0", fakeSecured(fakePeer("one")));
  guard.observeSecuredConnection("/future-security/1.0", fakeSecured(fakePeer("two")));

  assert.equal(guard.droppedEvents(), 1);
  const events = guard.drainEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].peer, pid("two"));
  assert.equal(guard.drainEvents().length, 0);
  assert.equal(guard.droppedEvents(), 1);
});

test("audit drain does not reset the dropped count", () => {
  const guard = new Guard(defaultPinPolicy(), {
    auditCapacity: 2,
    clock: () => 1_000n,
  });
  for (const name of ["a", "b", "c"]) {
    guard.observeSecuredConnection("/future-security/1.0", fakeSecured(fakePeer(name)));
  }
  assert.equal(guard.droppedEvents(), 1);
  guard.drainEvents();
  guard.observeSecuredConnection("/future-security/1.0", fakeSecured(fakePeer("d")));
  assert.equal(guard.droppedEvents(), 1);
  assert.equal(guard.drainEvents().length, 1);
});

test("global floor refuses an unknown suite", () => {
  const policy = { ...defaultPinPolicy(), globalMinPqLevel: 1 };
  const guard = new Guard(policy, { clock: () => 1_000n });
  const peer = fakePeer("floor-unknown");

  const outcome = guard.observeSecuredConnection("/future-security/1.0", fakeSecured(peer));
  assert.equal(outcome.verdict, Verdict.Refuse);
  assert.ok(outcome.events.some((event) =>
    event.peer === pid("floor-unknown")
      && event.kind.kind === "Finding"
      && event.kind.finding.kind === "BelowGlobalFloor"
      && event.kind.finding.floor === 1
      && event.kind.finding.actual === 0
      && event.kind.action === Action.Refuse,
  ));
  assert.ok(outcome.events.some((event) =>
    event.peer === pid("floor-unknown")
      && event.kind.kind === "Finding"
      && event.kind.finding.kind === "SuiteUnknown"
      && event.kind.action === Action.Log,
  ));
});

test("level 0 takes a static pin back", () => {
  const guard = new Guard(defaultPinPolicy(), { clock: () => 1_000n });
  const peer = fakePeer("static-back");
  for (const [level, verdict] of [[3, Verdict.Refuse], [0, Verdict.Accept]] as const) {
    guard.setStaticPin(peer, level);
    assert.equal(guard.requiredPqLevel(peer), level);
    assert.equal(guard.observeSecuredConnection("/noise", fakeSecured(peer)).verdict, verdict);
  }
});

test("static pin refuses an unknown suite", () => {
  const guard = new Guard(defaultPinPolicy(), { clock: () => 1_000n });
  const peer = fakePeer("static-unknown");
  guard.setStaticPin(peer, 3);

  const outcome = guard.observeSecuredConnection("/future-security/1.0", fakeSecured(peer));
  assert.equal(outcome.verdict, Verdict.Refuse);
  assert.ok(outcome.events.some((event) =>
    event.peer === pid("static-unknown")
      && event.kind.kind === "Finding"
      && event.kind.finding.kind === "BelowStaticPin"
      && event.kind.finding.pinned === 3
      && event.kind.finding.actual === 0
      && event.kind.action === Action.Refuse,
  ));
  assert.ok(outcome.events.some((event) =>
    event.peer === pid("static-unknown")
      && event.kind.kind === "Finding"
      && event.kind.finding.kind === "SuiteUnknown"
      && event.kind.action === Action.Log,
  ));
});

test("unknown suite does not create or refresh a pin", () => {
  const guard = new Guard(defaultPinPolicy(), { clock: () => 1_000n });
  const peer = fakePeer("unknown-not-evidence");

  const outcome = guard.observeSecuredConnection("/future-security/1.0", fakeSecured(peer));
  assert.equal(outcome.verdict, Verdict.Accept);
  assert.ok(outcome.events.some((event) =>
    event.peer === pid("unknown-not-evidence")
      && event.kind.kind === "Finding"
      && event.kind.finding.kind === "SuiteUnknown"
      && event.kind.action === Action.Log,
  ));
  assert.equal(guard.pin(peer), null);
  assert.equal(guard.requiredPqLevel(peer), 0);
});

test("unknown suite action refuses session", () => {
  const policy = { ...defaultPinPolicy(), onUnknownSuite: Action.Refuse };
  const guard = new Guard(policy, { clock: () => 1_000n });
  const peer = fakePeer("action-unknown");

  const outcome = guard.observeSecuredConnection("/future-security/1.0", fakeSecured(peer));
  assert.equal(outcome.verdict, Verdict.Refuse);
  assert.ok(outcome.events.some((event) =>
    event.peer === pid("action-unknown")
      && event.kind.kind === "Finding"
      && event.kind.finding.kind === "SuiteUnknown"
      && event.kind.action === Action.Refuse,
  ));
  assert.equal(guard.pin(peer), null);
});

test("accepted unknown session consumes an expired pin", () => {
  let now = 1_000n;
  const policy = { ...defaultPinPolicy(), maxAge: 10n };
  const guard = new Guard(policy, { clock: () => now });
  const peer = fakePeer("expiry-unknown");

  guard.observeSecuredConnection("/noise-mlkem768-hfs/0.1.0", fakeSecured(peer));
  assert.equal(guard.pin(peer)?.level, 3);

  now += 10n;
  const outcome = guard.observeSecuredConnection("/future-security/1.0", fakeSecured(peer));
  assert.equal(outcome.verdict, Verdict.Accept);
  assert.ok(outcome.events.some((event) =>
    event.peer === pid("expiry-unknown")
      && event.kind.kind === "Expired"
      && event.kind.level === 3
      && event.kind.binding === false,
  ));
  assert.ok(outcome.events.some((event) =>
    event.peer === pid("expiry-unknown")
      && event.kind.kind === "Finding"
      && event.kind.finding.kind === "SuiteUnknown"
      && event.kind.action === Action.Log,
  ));
  assert.equal(guard.pin(peer), null);
  assert.equal(guard.exportPins().length, 0);
});


test("refused unknown session preserves an expired pin", () => {
  let now = 1_000n;
  const policy = { ...defaultPinPolicy(), maxAge: 10n };
  const guard = new Guard(policy, { clock: () => now });
  const peer = fakePeer("expiry-refused");
  guard.setStaticPin(peer, 3);

  guard.observeSecuredConnection("/noise-mlkem768-hfs/0.1.0", fakeSecured(peer));
  assert.equal(guard.pin(peer)?.level, 3);

  now += 10n;
  const outcome = guard.observeSecuredConnection("/future-security/1.0", fakeSecured(peer));
  assert.equal(outcome.verdict, Verdict.Refuse);
  assert.ok(outcome.events.some((event) =>
    event.peer === pid("expiry-refused")
      && event.kind.kind === "Expired"
      && event.kind.level === 3
      && event.kind.binding === false,
  ));
  assert.ok(outcome.events.some((event) =>
    event.peer === pid("expiry-refused")
      && event.kind.kind === "Finding"
      && event.kind.finding.kind === "BelowStaticPin"
      && event.kind.finding.pinned === 3
      && event.kind.finding.actual === 0
      && event.kind.action === Action.Refuse,
  ));
  assert.ok(guard.exportPins().some(([storedPeer, pin]) =>
    storedPeer === pid("expiry-refused") && pin.level === 3,
  ));
});

test("pin persistence boundaries copy records", () => {
  const guard = new Guard(defaultPinPolicy(), { clock: () => 1_000n });
  const peer = fakePeer("peer-alias");
  const original: Pin = {
    level: 3,
    binding: true,
    lastRefreshed: 1_000n,
    lastSuite: 0x11ec,
  };
  const corrupt = (pin: Pin): void => {
    pin.level = 0;
    pin.binding = false;
    pin.lastRefreshed = 1_999n;
    pin.lastSuite = 0x001d;
  };

  const input: Pin = { ...original };
  assert.equal(guard.restorePin(peer, input), true);
  corrupt(input);
  assert.deepStrictEqual(guard.pin(peer), original);

  const returned = guard.pin(peer);
  if (returned === null) {
    assert.fail("restored pin missing");
  }
  corrupt(returned);
  assert.deepStrictEqual(guard.pin(peer), original);

  const exported = guard.exportPins();
  assert.equal(exported.length, 1);
  corrupt(exported[0][1]);
  assert.deepStrictEqual(guard.pin(peer), original);
});

test("guard stats start at zero", () => {
  const guard = new Guard(defaultPinPolicy(), { clock: () => 1_000n });
  assert.deepStrictEqual(guard.stats(), guardStats());
});

test("guard stats count accepted classical and PQ sessions", () => {
  const guard = new Guard(defaultPinPolicy(), { clock: () => 1_000n });

  const classical = guard.observeSecuredConnection("/noise", fakeSecured(fakePeer("classical")));
  const pq = guard.observeSecuredConnection(
    "/noise-mlkem768-hfs/0.1.0",
    fakeSecured(fakePeer("pq")),
  );
  assert.equal(classical.verdict, Verdict.Accept);
  assert.equal(pq.verdict, Verdict.Accept);
  assert.deepStrictEqual(guard.stats(), guardStats({ accepted: 2 }));
});

test("guard stats count a refused downgrade", () => {
  const guard = new Guard(defaultPinPolicy(), { clock: () => 1_000n });
  const peer = fakePeer("refused-downgrade");

  assert.equal(
    guard.observeSecuredConnection("/noise-mlkem768-hfs/0.1.0", fakeSecured(peer)).verdict,
    Verdict.Accept,
  );
  assert.equal(
    guard.observeSecuredConnection("/noise", fakeSecured(peer)).verdict,
    Verdict.Refuse,
  );
  assert.deepStrictEqual(
    guard.stats(),
    guardStats({ accepted: 1, refused: 1, suiteWeakened: 1 }),
  );
});

test("guard stats count a report-only downgrade as accepted", () => {
  const policy = { ...defaultPinPolicy(), onWeakened: Action.Log };
  const guard = new Guard(policy, { clock: () => 1_000n });
  const peer = fakePeer("report-downgrade");

  assert.equal(
    guard.observeSecuredConnection("/noise-mlkem768-hfs/0.1.0", fakeSecured(peer)).verdict,
    Verdict.Accept,
  );
  assert.equal(
    guard.observeSecuredConnection("/noise", fakeSecured(peer)).verdict,
    Verdict.Accept,
  );
  assert.deepStrictEqual(
    guard.stats(),
    guardStats({ accepted: 2, suiteWeakened: 1 }),
  );
});

test("guard stats count multiple findings from one session", () => {
  const policy = { ...defaultPinPolicy(), globalMinPqLevel: 1 };
  const guard = new Guard(policy, { clock: () => 1_000n });
  const outcome = guard.observeSecuredConnection(
    "/future-security/1.0",
    fakeSecured(fakePeer("floor-unknown")),
  );

  assert.equal(outcome.verdict, Verdict.Refuse);
  assert.deepStrictEqual(
    guard.stats(),
    guardStats({ refused: 1, belowGlobalFloor: 1, suiteUnknown: 1 }),
  );
});

test("guard stats count below static pin", () => {
  const guard = new Guard(defaultPinPolicy(), { clock: () => 1_000n });
  const peer = fakePeer("stats-static");
  guard.setStaticPin(peer, 1);

  const outcome = guard.observeSecuredConnection("/noise", fakeSecured(peer));
  assert.equal(outcome.verdict, Verdict.Refuse);
  assert.deepStrictEqual(guard.stats(), guardStats({ refused: 1, belowStaticPin: 1 }));
});

test("guard stats count binding lost", () => {
  const guard = new Guard(defaultPinPolicy(), { clock: () => 1_000n });
  const peer = fakePeer("stats-binding");
  assert.equal(guard.restorePin(peer, {
    level: 0,
    binding: true,
    lastRefreshed: 1_000n,
    lastSuite: GROUP.X25519,
  }), true);

  const outcome = guard.observeSecuredConnection("/noise", fakeSecured(peer));
  assert.equal(outcome.verdict, Verdict.Accept);
  assert.deepStrictEqual(guard.stats(), guardStats({ accepted: 1, bindingLost: 1 }));
});

test("guard stats count post-expiry below prior", () => {
  let now = 1_000n;
  const policy = { ...defaultPinPolicy(), maxAge: 10n };
  const guard = new Guard(policy, { clock: () => now });
  const peer = fakePeer("stats-expiry-level");
  assert.equal(guard.restorePin(peer, {
    level: 3,
    binding: false,
    lastRefreshed: 1_000n,
    lastSuite: GROUP.X25519_MLKEM768,
  }), true);

  now += 10n;
  const outcome = guard.observeSecuredConnection("/noise", fakeSecured(peer));
  assert.equal(outcome.verdict, Verdict.Accept);
  assert.deepStrictEqual(
    guard.stats(),
    guardStats({ accepted: 1, postExpiryBelowPrior: 1 }),
  );
});

test("guard stats count post-expiry binding lost", () => {
  let now = 1_000n;
  const policy = { ...defaultPinPolicy(), maxAge: 10n };
  const guard = new Guard(policy, { clock: () => now });
  const peer = fakePeer("stats-expiry-binding");
  assert.equal(guard.restorePin(peer, {
    level: 0,
    binding: true,
    lastRefreshed: 1_000n,
    lastSuite: GROUP.X25519,
  }), true);

  now += 10n;
  const outcome = guard.observeSecuredConnection("/noise", fakeSecured(peer));
  assert.equal(outcome.verdict, Verdict.Accept);
  assert.deepStrictEqual(
    guard.stats(),
    guardStats({ accepted: 1, postExpiryBindingLost: 1 }),
  );
});

test("guard stats count sessions that a full store could not pin", () => {
  const guard = new Guard({ ...defaultPinPolicy(), capacity: 1 }, {
    clock: () => 1_000n,
    suiteMapper: () => GROUP.X25519_MLKEM768,
  });
  for (const name of ["first", "second"]) {
    const outcome = guard.observeSecuredConnection("/noise", fakeSecured(fakePeer(name)));
    assert.equal(outcome.verdict, Verdict.Accept);
  }
  assert.equal(guard.pin(pid("second")), null);
  assert.deepStrictEqual(guard.stats(), guardStats({ accepted: 2, storeFull: 1 }));
});

test("guard stats count repeated refusals across expiry despite audit loss", () => {
  let now = 1_000n;
  const policy = { ...defaultPinPolicy(), globalMinPqLevel: 1, maxAge: 10n };
  const guard = new Guard(policy, { clock: () => now, auditCapacity: 1 });
  const peer = fakePeer("stats-retries");
  const pin = { level: 3, binding: true, lastRefreshed: now, lastSuite: null };
  assert.equal(guard.restorePin(peer, pin), true);

  // The global floor refuses even when inbound TLS cannot report a group.
  const inbound = fakeSecured(peer, { getEphemeralKeyInfo: () => null });
  for (let i = 0; i < 2; i++) {
    assert.equal(guard.observeSecuredConnection("/tls/1.0.0", inbound).verdict, Verdict.Refuse);
  }
  guard.setStaticPin(peer, 2);
  // Both retries see the same pin. Refusal cannot consume expiry.
  for (const time of [1_000n, 1_010n]) {
    now = time;
    for (let i = 0; i < 2; i++) {
      assert.equal(guard.observeSecuredConnection("/noise", fakeSecured(peer)).verdict, Verdict.Refuse);
    }
  }
  assert.ok(guard.droppedEvents() > 0);
  assert.deepStrictEqual(guard.exportPins(), [[pid("stats-retries"), pin]]);
  assert.deepStrictEqual(guard.stats(), guardStats({
    refused: 6,
    belowGlobalFloor: 6,
    belowStaticPin: 4,
    suiteUnknown: 2,
    transportUnobserved: 2,
    suiteWeakened: 2,
    bindingLost: 2,
    postExpiryBelowPrior: 2,
    postExpiryBindingLost: 2,
  }));
});

test("guard stats count unobservable transport sessions", () => {
  const guard = new Guard(defaultPinPolicy(), { clock: () => 1_000n });
  const peer = fakePeer("stats-unobservable");
  const serverSideTls = fakeSecured(peer, { getEphemeralKeyInfo: () => null });

  const outcome = guard.observeSecuredConnection("/tls/1.0.0", serverSideTls);
  assert.equal(outcome.verdict, Verdict.Accept);
  assert.deepStrictEqual(
    guard.stats(),
    guardStats({ accepted: 1, suiteUnknown: 1, transportUnobserved: 1 }),
  );
});

test("guard stats are not dropped with audit events", () => {
  const guard = new Guard(defaultPinPolicy(), {
    clock: () => 1_000n,
    auditCapacity: 1,
  });
  for (let index = 0; index < 3; index += 1) {
    assert.equal(
      guard.observeSecuredConnection(
        "/future-security/1.0",
        fakeSecured(fakePeer(`stats-overflow-${index}`)),
      ).verdict,
      Verdict.Accept,
    );
  }

  assert.equal(guard.drainEvents().length, 1);
  assert.ok(guard.droppedEvents() > 0);
  assert.deepStrictEqual(
    guard.stats(),
    guardStats({ accepted: 3, suiteUnknown: 3 }),
  );
});

test("guard stats snapshots are fresh copies", () => {
  const guard = new Guard(defaultPinPolicy(), { clock: () => 1_000n });
  guard.observeSecuredConnection("/noise", fakeSecured(fakePeer("stats-copy")));

  const snapshot = guard.stats();
  snapshot.accepted = Number.MAX_SAFE_INTEGER;
  snapshot.suiteWeakened = Number.MAX_SAFE_INTEGER;

  assert.deepStrictEqual(guard.stats(), guardStats({ accepted: 1 }));
});

test("wrapper aborts the secured stream when session observation fails", async () => {
  const peer = fakePeer("peer");
  const failure = new Error("mapper failed");
  const guard = new Guard(defaultPinPolicy(), {
    clock: () => 1_000n,
    suiteMapper: () => {
      throw failure;
    },
  });
  const stream: { aborts: Error[]; abort?: (error: Error) => void } = { aborts: [] };
  stream.abort = (error: Error) => {
    stream.aborts.push(error);
  };
  const wrapped = wrapConnectionEncrypter(
    fakeEncrypter("/noise", peer, stream as unknown as MessageStream),
    guard,
  );

  let thrown: unknown;
  try {
    await wrapped.secureOutbound({} as MessageStream);
  } catch (error) {
    thrown = error;
  }
  assert.equal(thrown, failure);
  assert.equal(stream.aborts.length, 1);
  assert.equal(stream.aborts[0], failure);
});

test("wrapper throws RefusedError and aborts the secured stream on Refuse", async () => {
  const peer = fakePeer("peer");
  const policy = { ...defaultPinPolicy(), onWeakened: Action.Refuse };
  const guard = new Guard(policy, { clock: () => 1_000n });
  const input = {} as MessageStream;

  const strongStream: { aborts: Error[]; abort?: (error: Error) => void } = { aborts: [] };
  strongStream.abort = (error: Error) => {
    strongStream.aborts.push(error);
  };
  const strong = wrapConnectionEncrypter(
    fakeEncrypter("/noise-mlkem768-hfs/0.1.0", peer, strongStream as unknown as MessageStream),
    guard,
  );
  await strong.secureOutbound(input);
  assert.equal(guard.pin(peer)?.level, 3);

  const weakStream: { aborts: Error[]; abort?: (error: Error) => void } = { aborts: [] };
  weakStream.abort = (error: Error) => {
    weakStream.aborts.push(error);
    throw new Error("abort failed");
  };
  const weak = wrapConnectionEncrypter(
    fakeEncrypter("/noise", peer, weakStream as unknown as MessageStream),
    guard,
  );

  let thrown: unknown;
  try {
    await weak.secureOutbound(input);
  } catch (error) {
    thrown = error;
  }
  if (!(thrown instanceof RefusedError)) {
    assert.fail("wrapper did not throw RefusedError");
  }
  assert.equal(
    thrown.message,
    `picr pin store refused session with ${pid("peer")} negotiated as /noise: `
      + "level 0 is below the learned pin 3 [SuiteWeakened]",
  );
  assert.equal(thrown.peerKey, pid("peer"));
  assert.equal(thrown.protocol, "/noise");
  assert.equal(weakStream.aborts.length, 1);
  assert.equal(weakStream.aborts[0], thrown);

  thrown.outcome.events[0].peer = "redacted";
  assert.equal(guard.drainEvents().at(-1)?.peer, pid("peer"));
});

test("a non-stringifiable mapper failure still aborts and propagates unchanged", async () => {
  const failure = Object.create(null);
  const guard = new Guard(defaultPinPolicy(), {
    suiteMapper() { throw failure; },
  });
  const aborts: Error[] = [];
  const stream = { abort(error: Error) { aborts.push(error); } } as unknown as MessageStream;
  const wrapped = wrapConnectionEncrypter(fakeEncrypter("/noise", fakePeer("peer"), stream), guard);

  await assert.rejects(wrapped.secureOutbound({} as MessageStream), (error) => error === failure);
  assert.equal(aborts.length, 1);
  assert.ok(aborts[0] instanceof Error);
  assert.equal(aborts[0].cause, failure);
});

test("refusal uses the observed peer key even if peer conversion only works once", async () => {
  let reads = 0;
  const peer = {
    toString() {
      if (++reads > 1) throw new Error("peer no longer available");
      return pid("peer");
    },
  } as PeerId;
  const guard = new Guard(defaultPinPolicy());
  guard.setStaticPin(pid("peer"), 2);
  const aborts: Error[] = [];
  const stream = { abort(error: Error) { aborts.push(error); } } as unknown as MessageStream;
  const wrapped = wrapConnectionEncrypter(fakeEncrypter("/noise", peer, stream), guard);

  await assert.rejects(wrapped.secureInbound({} as MessageStream), (error) => {
    assert.ok(error instanceof RefusedError);
    assert.equal(error.peerKey, pid("peer"));
    assert.deepEqual(aborts, [error]);
    return true;
  });
  assert.equal(reads, 1);
});

test("a custom async abort rejection does not escape a handled refusal", async () => {
  const guard = new Guard(defaultPinPolicy());
  guard.setStaticPin(pid("peer"), 2);
  let aborts = 0;
  const stream = {
    async abort() {
      aborts++;
      throw new Error("already closed");
    },
  } as unknown as MessageStream;
  const wrapped = wrapConnectionEncrypter(fakeEncrypter("/noise", fakePeer("peer"), stream), guard);
  await assert.rejects(wrapped.secureInbound({} as MessageStream), RefusedError);
  assert.equal(aborts, 1);
  // Allow an unhandled rejection from abort to reach the test runner.
  await new Promise<void>((resolve) => setImmediate(resolve));
});

test("wrapping an already guarded factory counts a handshake only once", async () => {
  const guard = new Guard(defaultPinPolicy());
  const stream = {} as MessageStream;
  const factory = () => fakeEncrypter("/noise", fakePeer("peer"), stream);
  const guarded = wrapConnectionEncrypterFactory(factory, guard);
  const wrapped = wrapConnectionEncrypterFactory(guarded, guard)({});

  assert.equal((await wrapped.secureOutbound(stream)).connection, stream);
  assert.equal(guard.stats().accepted, 1);
});

test("nested encrypters observe each distinct guard once", async () => {
  const first = new Guard(defaultPinPolicy());
  const second = new Guard(defaultPinPolicy());
  const stream = {} as MessageStream;
  const inner = wrapConnectionEncrypter(fakeEncrypter("/noise", fakePeer("peer"), stream), first);
  const middle = wrapConnectionEncrypter(inner, second);
  const outer = new GuardedEncrypter(middle, first);

  await outer.secureInbound(stream);
  assert.equal(first.stats().accepted, 1);
  assert.equal(second.stats().accepted, 1);
});
