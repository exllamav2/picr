// The warnings for a refused session and for an accepted weaker one.

import "../test-support/time-limit.ts";
import assert from "node:assert/strict";
import { test } from "node:test";
import type { TestContext } from "node:test";

import type { PeerId, SecuredConnection } from "@libp2p/interface";
import type { MessageStream } from "@libp2p/interface";
import { Action, GROUP, Verdict, defaultPinPolicy, reportOnlyPolicy, standardRegistry } from "picr-js";
import type { AuditEvent, Pin, PinPolicy } from "picr-js";

import { Guard, NegotiationError, RefusedError, wrapConnectionEncrypter } from "../src/index.ts";
import { refuseNegotiation } from "../src/guard.ts";
import type { GuardLogger, GuardStats } from "../src/index.ts";
import { pid } from "../test-support/peer-ids.ts";

const HYBRID = "/noise-mlkem768-hfs/0.1.0";
const NOISE = "/noise";
const TLS = "/tls/1.0.0";
const TEN_MINUTES = 600_000;
const ONE_HOUR = 3_600_000;

function observe(guard: Guard, protocol: string, name: string) {
  const secured: SecuredConnection<unknown> = {
    connection: {} as never,
    remotePeer: { toString: () => pid(name) } as PeerId,
  };
  return guard.observeSecuredConnection(protocol, secured);
}

interface Line {
  message: string;
  peer: string;
  protocol: string;
  reason: string;
  advice: string;
  left_out: number;
}

function collect(lines: Line[]): GuardLogger {
  return {
    warn: (message, fields) => {
      lines.push({ message, ...fields } as Line);
    },
    error: () => assert.fail("a refusal is a warning"),
  };
}

function makeGuard(policy: PinPolicy = defaultPinPolicy()) {
  const lines: Line[] = [];
  const guard = new Guard(policy, { clock: () => 1_000n, logger: collect(lines) });
  return { guard, lines };
}

/** One refused Noise session of a peer with a static pin. */
function refuse(guard: Guard, name: string): void {
  guard.setStaticPin(pid(name), 3);
  assert.equal(observe(guard, NOISE, name).verdict, Verdict.Refuse);
}

/** Make performance.now() return what the test sets. */
function clockMilliseconds(t: TestContext): { now: number } {
  const clock = { now: 1_000 };
  t.mock.method(performance, "now", () => clock.now);
  return clock;
}

/** The reason and the advice of a line. */
function says(line: Line): [string, string] {
  return [line.reason, line.advice];
}

test("the line names peer, protocol, reason and advice", () => {
  const { guard, lines } = makeGuard();
  observe(guard, HYBRID, "peer");
  assert.deepEqual(lines, []);
  observe(guard, NOISE, "peer");
  assert.deepEqual(lines, [{
    message: "picr: refused session",
    peer: pid("peer"),
    protocol: "/noise",
    reason: "level 0 is below the learned pin 3",
    advice: "if the peer changed on purpose, call reset(peer)",
    left_out: 0,
  }]);
});

test("the error has the text of all four languages", () => {
  const weakened = { finding: { kind: "SuiteWeakened", pinned: 3, actual: 0 }, action: Action.Refuse };
  const cases = [
    [[weakened], "level 0 is below the learned pin 3 [SuiteWeakened]"],
    // A finding that the policy only logs did not refuse the session.
    [
      [
        { finding: { kind: "SuiteUnknown" }, action: Action.Log },
        { finding: { kind: "BelowGlobalFloor", floor: 1, actual: 0 }, action: Action.Refuse },
        weakened,
        { finding: { kind: "BindingLost" }, action: Action.Log },
      ],
      "level 0 is below the global floor 1 (the suite is unknown); "
        + "level 0 is below the learned pin 3 (the suite is unknown) [BelowGlobalFloor, SuiteWeakened]",
    ],
    [[{ finding: { kind: "SuiteUnknown" }, action: Action.Refuse }], "the suite is unknown [SuiteUnknown]"],
  ] as const;
  for (const [findings, reason] of cases) {
    const events = findings.map((finding): AuditEvent => ({
      peer: pid("peer"),
      time: 1_000n,
      suite: null,
      bindingVerified: false,
      kind: { kind: "Finding", ...finding },
    }));
    const peer = { toString: () => pid("peer") } as PeerId;
    const error = new RefusedError(peer, NOISE, { verdict: Verdict.Refuse, events });
    assert.equal(error.message, `picr pin store refused session with ${pid("peer")} negotiated as /noise: ${reason}`);
  }
});

test("an accepted session below the learned pin gets a line", () => {
  for (const [protocol, reason] of [
    [NOISE, "level 0 is below the learned pin 3"],
    ["/future/1.0.0", "level 0 is below the learned pin 3 (the suite is unknown)"],
  ]) {
    const { guard, lines } = makeGuard(reportOnlyPolicy());
    // The session loses the binding too. That is not in the line.
    guard.restorePin(pid("peer"), { level: 3, binding: true, lastRefreshed: 1_000n });
    assert.equal(observe(guard, protocol, "peer").verdict, Verdict.Accept);
    assert.deepEqual(lines, [{
      message: "picr: weaker session accepted",
      peer: pid("peer"),
      protocol,
      reason,
      advice: "the default policy would refuse this session",
      left_out: 0,
    }]);
  }
});

test("other accepted sessions write nothing", () => {
  const bound = { level: 3, binding: true, lastRefreshed: 1_000n };
  const cases: [string, Pin | null, string, Partial<GuardStats>][] = [
    ["first contact", null, NOISE, {}],
    ["lost binding", bound, HYBRID, { bindingLost: 1 }],
    ["unknown suite", null, "/future/1.0.0", { suiteUnknown: 1 }],
    ["expired pin", { ...bound, lastRefreshed: 990n }, NOISE, { postExpiryBelowPrior: 1, postExpiryBindingLost: 1 }],
  ];
  for (const [name, pin, protocol, counters] of cases) {
    const { guard, lines } = makeGuard({ ...reportOnlyPolicy(), maxAge: 10n });
    const before = guard.stats();
    if (pin !== null) {
      assert.ok(guard.restorePin(pid("peer"), pin), name);
    }
    assert.equal(observe(guard, protocol, "peer").verdict, Verdict.Accept, name);
    // The counters show that the session had the finding.
    assert.deepEqual(guard.stats(), { ...before, accepted: 1, ...counters }, name);
    assert.deepEqual(lines, [], name);
  }
});

test("weaker sessions have limits of their own", () => {
  // Lines about accepted sessions must never use up the line of a refusal.
  const policy = { ...reportOnlyPolicy(), onUnknownSuite: Action.Refuse };
  const weaker = {
    message: "picr: weaker session accepted",
    connect: (guard: Guard, name: string) => {
      guard.restorePin(pid(name), { level: 3, binding: false, lastRefreshed: 1_000n });
      assert.equal(observe(guard, NOISE, name).verdict, Verdict.Accept);
    },
  };
  // The policy refuses the unknown suite and only logs the lower level.
  const refused = {
    message: "picr: refused session",
    connect: (guard: Guard, name: string) => {
      assert.equal(observe(guard, "/future/1.0.0", name).verdict, Verdict.Refuse);
    },
  };
  const leftOut = (lines: Line[], { message }: { message: string }) =>
    lines.filter((line) => line.message === message).map((line) => line.left_out);

  const { guard, lines } = makeGuard(policy);
  for (const expected of [[0], [0, 2]]) {
    for (let i = 0; i < 3; i += 1) {
      weaker.connect(guard, "peer");
      refused.connect(guard, "peer");
    }
    assert.deepEqual(leftOut(lines, weaker), expected);
    assert.deepEqual(leftOut(lines, refused), expected);
    guard.reset(pid("peer"));
  }

  for (const [first, second] of [[weaker, refused], [refused, weaker]]) {
    const { guard, lines } = makeGuard(policy);
    for (let i = 0; i < 101; i += 1) {
      first.connect(guard, `peer-${i}`);
    }
    assert.equal(lines.length, 100);
    second.connect(guard, "late");
    assert.deepEqual(leftOut(lines, second), [0]);
  }
});

test("the advice fits the reason", () => {
  const floor = { ...defaultPinPolicy(), globalMinPqLevel: 1 };
  const first = makeGuard(floor);
  observe(first.guard, NOISE, "new");
  assert.deepEqual(says(first.lines[0]), [
    "level 0 is below the global floor 1",
    "a reset does not help against the global floor",
  ]);

  // Every finding is a reason. The advice is for the one that holds even if
  // the others are solved.
  const pinned = makeGuard(floor);
  observe(pinned.guard, HYBRID, "peer");
  refuse(pinned.guard, "peer");
  assert.deepEqual(says(pinned.lines[0]), [
    "level 0 is below the global floor 1; level 0 is below the static pin 3; level 0 is below the learned pin 3",
    "a reset does not help against a static pin",
  ]);

  const unknown = makeGuard({ ...defaultPinPolicy(), onUnknownSuite: Action.Refuse });
  observe(unknown.guard, "/future/1.0.0", "peer");
  assert.deepEqual(says(unknown.lines[0]), [
    "the suite is unknown",
    "a reset does not help: the policy refuses unknown suites",
  ]);

  const strict = makeGuard({ ...defaultPinPolicy(), onBindingLost: Action.Refuse });
  strict.guard.restorePin(pid("peer"), { level: 3, binding: true, lastRefreshed: 1_000n });
  observe(strict.guard, HYBRID, "peer");
  assert.deepEqual(says(strict.lines[0]), [
    "the session has no binding, but earlier sessions had one",
    "if the peer changed on purpose, call reset(peer)",
  ]);
});

test("an unknown suite is no reason to reset", () => {
  // The peer may use a suite that this registry does not have yet. A reset
  // would give up its pin.
  const { guard, lines } = makeGuard();
  observe(guard, HYBRID, "peer");
  observe(guard, "/future/1.0.0", "peer");
  assert.deepEqual(says(lines[0]), [
    "level 0 is below the learned pin 3 (the suite is unknown)",
    "add the suite to the registry if it is strong enough",
  ]);

  guard.reset(pid("peer"));
  guard.setStaticPin(pid("peer"), 3);
  observe(guard, "/future/1.0.0", "peer");
  assert.deepEqual(says(lines[1]), [
    "level 0 is below the static pin 3 (the suite is unknown)",
    "a reset does not help against a static pin",
  ]);
});

test("a suite that the host withdraws is refused on first contact", () => {
  // docs/ADOPTION.md, "Withdrawing a suite".
  const lines: Line[] = [];
  const guard = new Guard(
    { ...defaultPinPolicy(), onUnknownSuite: Action.Refuse },
    {
      registry: standardRegistry().without([GROUP.X25519_MLKEM768]),
      clock: () => 1_000n,
      logger: collect(lines),
    },
  );
  assert.equal(observe(guard, HYBRID, "peer").verdict, Verdict.Refuse);
  assert.deepEqual(lines.map(says), [
    ["the suite is unknown", "a reset does not help: the policy refuses unknown suites"],
  ]);
  assert.equal(guard.pin(pid("peer")), null);

  // X25519 is still known.
  assert.equal(observe(guard, NOISE, "peer").verdict, Verdict.Accept);
});

test("a transport that secures itself has its name as protocol", () => {
  for (const [transport, name] of [[undefined, "native"], ["webrtc-direct", "webrtc-direct"]] as const) {
    const { guard, lines } = makeGuard();
    guard.setStaticPin(pid("peer"), 1);
    assert.equal(guard.observeUnobservableConnection(pid("peer"), transport).verdict, Verdict.Refuse);
    assert.equal(lines[0].protocol, name);
    assert.deepEqual(says(lines[0]), [
      "level 0 is below the static pin 1 (the transport cannot report its key exchange)",
      "a reset does not help against a static pin",
    ]);
  }
  const unknown = makeGuard({ ...defaultPinPolicy(), onUnknownSuite: Action.Refuse });
  unknown.guard.observeUnobservableConnection(pid("peer"));
  assert.deepEqual(says(unknown.lines[0]), [
    "the suite is unknown (the transport cannot report its key exchange)",
    "a reset does not help: the policy refuses unknown suites",
  ]);
});

test("a refused negotiation check has its own message", () => {
  const { guard, lines } = makeGuard();
  for (const [kind, advice] of [
    ["Absent", "update the peer or do not require the check"],
    ["Mismatch", "a reset does not help against a refused negotiation check"],
  ] as const) {
    const peer = { toString: () => pid(kind) } as PeerId;
    const error = new NegotiationError(kind, { peer, ran: NOISE }, TLS);
    refuseNegotiation(guard, error);
    assert.deepEqual(lines.at(-1), {
      message: "picr: refused negotiation check",
      peer: pid(kind),
      protocol: NOISE,
      reason: error.reason,
      advice,
      left_out: 0,
    });
  }
});

test("a peer below its static pin always gets its line", () => {
  // Identities cost nothing, so strangers can use up the lines. They must not
  // hide the downgrade of a peer that the operator has named.
  const { guard, lines } = makeGuard({ ...defaultPinPolicy(), globalMinPqLevel: 1 });
  for (let i = 0; i < 100; i += 1) {
    observe(guard, NOISE, `peer-${i}`);
  }
  observe(guard, NOISE, "new");
  assert.equal(lines.length, 100);
  refuse(guard, "named");
  assert.equal(lines.length, 101);
  assert.equal(lines[100].peer, pid("named"));
  assert.equal(lines[100].left_out, 1);
  // Still at most one line in ten minutes.
  refuse(guard, "named");
  assert.equal(lines.length, 101);
});

test("one line per peer in ten minutes", (t) => {
  const clock = clockMilliseconds(t);
  const { guard, lines } = makeGuard();
  refuse(guard, "peer");
  refuse(guard, "peer");
  clock.now += TEN_MINUTES - 1;
  refuse(guard, "peer");
  assert.equal(lines.length, 1);
  clock.now += 1;
  refuse(guard, "peer");
  assert.equal(lines.length, 2);
  assert.equal(lines[1].left_out, 2);
  // What one line has told is not told again.
  clock.now += TEN_MINUTES;
  refuse(guard, "peer");
  assert.equal(lines[2].left_out, 0);
});

test("a reset allows the next line", () => {
  const { guard, lines } = makeGuard();
  refuse(guard, "peer");
  // Also when the reset had no learned record to remove.
  assert.equal(guard.reset(pid("peer")), null);
  refuse(guard, "peer");
  assert.equal(lines.length, 2);
});

test("lines for at most a hundred peers", (t) => {
  const clock = clockMilliseconds(t);
  const { guard, lines } = makeGuard({ ...defaultPinPolicy(), globalMinPqLevel: 1 });
  for (let i = 0; i < 103; i += 1) {
    observe(guard, NOISE, `peer-${i}`);
  }
  assert.equal(lines.length, 100);
  clock.now += TEN_MINUTES;
  observe(guard, NOISE, "late");
  assert.equal(lines.length, 101);
  assert.equal(lines[100].left_out, 3);
});

test("a full store is logged once in an hour", (t) => {
  const clock = clockMilliseconds(t);
  const { guard, lines } = makeGuard({ ...defaultPinPolicy(), capacity: 1 });
  observe(guard, HYBRID, "first");
  assert.equal(lines.length, 0);
  observe(guard, HYBRID, "second");
  // Right here: a line that only comes later passes the next assertion too.
  assert.equal(lines.length, 1);
  clock.now += ONE_HOUR - 1;
  observe(guard, HYBRID, "third");
  const line = {
    message: "picr: pin store is full",
    pins: 1,
    advice: "new peers get no pin: raise the capacity of the pin policy",
  };
  assert.deepEqual(lines, [line]);
  clock.now += 1;
  observe(guard, HYBRID, "fourth");
  assert.deepEqual(lines, [line, line]);
});

/** The line about a key exchange that the guard cannot see. */
function unseen(protocol: string) {
  return {
    message: "picr: cannot see the key exchange",
    protocol,
    advice: "no learned pin is made or checked for such sessions, see 'What the guard sees' in the README",
  };
}

test("an unseen key exchange is logged", () => {
  const { guard, lines } = makeGuard(reportOnlyPolicy());
  const before = guard.stats();
  guard.restorePin(pid("pinned"), { level: 3, binding: true, lastRefreshed: 1_000n });
  guard.setStaticPin(pid("named"), 1);

  // A refused session has a line of its own, and does not use up this one.
  assert.equal(guard.observeUnobservableConnection(pid("named"), "webrtc").verdict, Verdict.Refuse);
  assert.deepEqual(lines.map(({ message }) => message), ["picr: refused session"]);
  lines.length = 0;

  assert.equal(guard.observeUnobservableConnection(pid("pinned"), "webrtc").verdict, Verdict.Accept);
  assert.deepEqual(lines, [unseen("webrtc")]);
  assert.deepEqual(guard.stats(), {
    ...before, accepted: 1, refused: 1, belowStaticPin: 1, suiteUnknown: 2, transportUnobserved: 2,
  });
});

// The line is about the installation and not about a peer. The host chooses the
// names of the protocols, so their number has a limit.
test("an unseen key exchange is logged once for each protocol", () => {
  const { guard, lines } = makeGuard();
  const expected: ReturnType<typeof unseen>[] = [];
  for (let i = 0; i < 20; i += 1) {
    const name = `/private/${i}`;
    if (i < 16) {
      expected.push(unseen(name));
    }
    for (const peer of ["first", "second"]) {
      assert.equal(guard.observeUnobservableConnection(pid(peer), name).verdict, Verdict.Accept);
    }
    assert.deepEqual(lines, expected);
  }
});

test("the default logger writes one line to the console", (t) => {
  const warn = t.mock.method(console, "warn", () => {});
  const guard = new Guard(defaultPinPolicy());
  refuse(guard, "peer");
  assert.deepEqual(warn.mock.calls.map((call) => call.arguments), [[
    `picr: refused session peer=${pid("peer")} protocol=/noise reason="level 0 is below the static pin 3" `
    + 'advice="a reset does not help against a static pin" left_out=0',
  ]]);
});

test("no value can start a new line on the console", (t) => {
  const warn = t.mock.method(console, "warn", () => {});
  const guard = new Guard(defaultPinPolicy());
  refuseNegotiation(guard, {
    kind: "Unexpected",
    peer: "no\npicr: x",
    ran: "/noise\u2028y",
    reason: 'said "a"\r',
  } as never);
  assert.equal(guard.stats().negotiationRefused, 1);
  const [line] = warn.mock.calls[0].arguments as [string];
  assert.doesNotMatch(line, /[^\x20-\x7e]/);
  assert.match(line, /peer="no\\npicr: x" protocol="\/noise\\u2028y" reason="said \\"a\\"\\r"/);
  assert.match(line, /^picr: refused negotiation check /);
  assert.match(line, /advice="a reset does not help against a refused negotiation check"/);
});

test("a failing logger changes neither the verdict nor the close", async () => {
  const broken = (): never => {
    throw new Error("the log is gone");
  };
  const guard = new Guard(defaultPinPolicy(), { logger: { warn: broken, error: broken } });
  guard.setStaticPin(pid("peer"), 3);
  const aborts: Error[] = [];
  const connection = { abort: (error: Error) => aborts.push(error) } as unknown as MessageStream;
  const secured = { connection, remotePeer: { toString: () => pid("peer") } as PeerId };
  const secure = async () => secured;
  const encrypter = wrapConnectionEncrypter({ protocol: NOISE, secureOutbound: secure, secureInbound: secure }, guard);

  await assert.rejects(encrypter.secureInbound(connection), RefusedError);
  assert.equal(aborts.length, 1);
  assert.equal(guard.stats().refused, 1);
  assert.equal(guard.observeUnobservableConnection(pid("other")).verdict, Verdict.Accept);
});

test("a logger must have both functions", () => {
  for (const logger of ["console", {}, { warn: () => {} }]) {
    assert.throws(() => new Guard(defaultPinPolicy(), { logger: logger as never }), TypeError);
  }
});
