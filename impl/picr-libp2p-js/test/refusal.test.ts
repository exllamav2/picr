// The warning for a refused session.

import "../test-support/time-limit.ts";
import assert from "node:assert/strict";
import { test } from "node:test";
import type { TestContext } from "node:test";

import type { PeerId, SecuredConnection } from "@libp2p/interface";
import type { MessageStream } from "@libp2p/interface";
import { Action, Verdict, defaultPinPolicy } from "picr-js";
import type { PinPolicy } from "picr-js";

import { Guard, PicrRefusedError, wrapConnectionEncrypter } from "../src/index.ts";
import type { GuardLogger } from "../src/index.ts";
import { pid } from "../test-support/peer-ids.ts";

const HYBRID = "/noise-mlkem768-hfs/0.1.0";
const NOISE = "/noise";
const TEN_MINUTES = 600_000;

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
  fix: string;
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

test("the line names peer, protocol, reason and fix", () => {
  const { guard, lines } = makeGuard();
  observe(guard, HYBRID, "peer");
  assert.deepEqual(lines, []);
  observe(guard, NOISE, "peer");
  assert.deepEqual(lines, [{
    message: "picr refused a session",
    peer: pid("peer"),
    protocol: "/noise",
    reason: "level 0 is below the learned level 3",
    fix: "if the peer has a good reason to be weaker now, forget its pin with Guard.reset",
    left_out: 0,
  }]);
});

test("an accepted session writes nothing", () => {
  const { guard, lines } = makeGuard({ ...defaultPinPolicy(), onWeakened: Action.Log });
  observe(guard, HYBRID, "peer");
  assert.equal(observe(guard, NOISE, "peer").verdict, Verdict.Accept);
  assert.deepEqual(lines, []);
});

test("the fix fits the reason", () => {
  const floor = makeGuard({ ...defaultPinPolicy(), globalMinPqLevel: 1 });
  observe(floor.guard, NOISE, "new");
  assert.equal(floor.lines[0].reason, "level 0 is below the global floor 1");
  assert.equal(floor.lines[0].fix, "update the peer or lower the global floor");

  // Two reasons with different fixes join both.
  const pinned = makeGuard();
  observe(pinned.guard, HYBRID, "peer");
  refuse(pinned.guard, "peer");
  assert.equal(pinned.lines[0].reason, "level 0 is below the static pin 3; level 0 is below the learned level 3");
  assert.match(pinned.lines[0].fix, /^update the peer or change its static pin; if the peer has a good reason/);

  const unknown = makeGuard({ ...defaultPinPolicy(), onUnknownSuite: Action.Refuse });
  observe(unknown.guard, "/future/1.0.0", "peer");
  assert.equal(unknown.lines[0].reason, "the key exchange is not known");
  assert.equal(unknown.lines[0].fix, "add the suite to the registry or the mapper");
});

test("a transport that secures itself has its name as protocol", () => {
  for (const [transport, name] of [[undefined, "native"], ["webrtc-direct", "webrtc-direct"]] as const) {
    const { guard, lines } = makeGuard();
    guard.setStaticPin(pid("peer"), 1);
    assert.equal(guard.observeUnobservableConnection(pid("peer"), transport).verdict, Verdict.Refuse);
    assert.equal(lines[0].protocol, name);
    // The unknown exchange is only logged, and it is the reason why the level is 0.
    assert.equal(lines[0].reason, "the key exchange is not known; level 0 is below the static pin 1");
  }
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

test("the default logger writes one line to the console", (t) => {
  const warn = t.mock.method(console, "warn", () => {});
  const guard = new Guard(defaultPinPolicy());
  refuse(guard, "peer");
  assert.deepEqual(warn.mock.calls.map((call) => call.arguments), [[
    `picr refused a session peer=${pid("peer")} protocol=/noise reason="level 0 is below the static pin 3" `
    + 'fix="update the peer or change its static pin" left_out=0',
  ]]);
});

test("no value can start a new line on the console", (t) => {
  const warn = t.mock.method(console, "warn", () => {});
  const guard = new Guard(defaultPinPolicy());
  guard.refusedNegotiation({
    kind: "Unexpected",
    peer: "no\npicr: x",
    ran: "/noise\u2028y",
    reason: 'said "a"\r',
  } as never);
  assert.equal(guard.stats().negotiationRefused, 1);
  const [line] = warn.mock.calls[0].arguments as [string];
  assert.doesNotMatch(line, /[^\x20-\x7e]/);
  assert.match(line, /peer="no\\npicr: x" protocol="\/noise\\u2028y" reason="said \\"a\\"\\r"/);
  assert.match(line, /fix="look at the software of the peer, a reset does not help"/);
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

  await assert.rejects(encrypter.secureInbound(connection), PicrRefusedError);
  assert.equal(aborts.length, 1);
  assert.equal(guard.stats().refused, 1);
});

test("a logger must have both functions", () => {
  for (const logger of ["console", {}, { warn: () => {} }]) {
    assert.throws(() => new Guard(defaultPinPolicy(), { logger: logger as never }), TypeError);
  }
});
