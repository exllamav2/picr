// The warning for a refused session.

import "../test-support/time-limit.ts";
import assert from "node:assert/strict";
import { test } from "node:test";
import type { TestContext } from "node:test";

import type { PeerId, SecuredConnection } from "@libp2p/interface";
import { Action, Verdict, defaultPinPolicy } from "picr-js";
import type { PinPolicy } from "picr-js";

import { Guard } from "../src/index.ts";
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

function makeGuard(policy: PinPolicy = defaultPinPolicy()) {
  const lines: string[] = [];
  const guard = new Guard(policy, { clock: () => 1_000n, warn: (line) => { lines.push(line); } });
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

test("the line names peer, protocol, reason and advice", () => {
  const { guard, lines } = makeGuard();
  observe(guard, HYBRID, "peer");
  assert.deepEqual(lines, []);
  observe(guard, NOISE, "peer");
  assert.deepEqual(lines, [
    `picr: refused session peer=${pid("peer")} protocol=/noise reason="level 0 is below the learned pin 3" `
    + 'advice="if the peer changed on purpose, call reset(peer)" left_out=0',
  ]);
});

test("an accepted session writes nothing", () => {
  const { guard, lines } = makeGuard({ ...defaultPinPolicy(), onWeakened: Action.Log });
  observe(guard, HYBRID, "peer");
  assert.equal(observe(guard, NOISE, "peer").verdict, Verdict.Accept);
  assert.deepEqual(lines, []);
});

test("the advice fits the reason", () => {
  const floor = makeGuard({ ...defaultPinPolicy(), globalMinPqLevel: 1 });
  observe(floor.guard, NOISE, "new");
  assert.match(floor.lines[0], /reason="level 0 is below the global floor 1"/);
  assert.match(floor.lines[0], /advice="a reset does not help against the global floor"/);

  // A reset would remove the learned pin, and the static pin would still refuse.
  const pinned = makeGuard();
  observe(pinned.guard, HYBRID, "peer");
  refuse(pinned.guard, "peer");
  assert.match(pinned.lines[0], /below the static pin 3; level 0 is below the learned pin 3/);
  assert.match(pinned.lines[0], /advice="a reset does not help against a static pin"/);

  const unknown = makeGuard({ ...defaultPinPolicy(), onUnknownSuite: Action.Refuse });
  observe(unknown.guard, "/future/1.0.0", "peer");
  assert.match(unknown.lines[0], /reason="the suite is unknown"/);
  assert.match(unknown.lines[0], /advice="a reset does not help: the policy refuses unknown suites"/);
});

test("a transport that secures itself is named native", () => {
  const { guard, lines } = makeGuard();
  guard.setStaticPin(pid("peer"), 1);
  assert.equal(guard.observeUnobservableConnection(pid("peer")).verdict, Verdict.Refuse);
  assert.match(lines[0], / protocol=native /);
  assert.match(lines[0], /reason="level 0 is below the static pin 1 \(the transport cannot report its key exchange\)"/);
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
  assert.match(lines[1], / left_out=2$/);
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
  assert.match(lines[100], / left_out=3$/);
});

test("the default target is console.warn", (t) => {
  const warn = t.mock.method(console, "warn", () => {});
  const guard = new Guard(defaultPinPolicy());
  refuse(guard, "peer");
  assert.equal(warn.mock.callCount(), 1);
  assert.match(String(warn.mock.calls[0].arguments[0]), /^picr: refused session peer=/);
});

test("a failing log target does not change the verdict", () => {
  const guard = new Guard(defaultPinPolicy(), {
    warn: () => {
      throw new Error("the log is gone");
    },
  });
  refuse(guard, "peer");
  assert.equal(guard.stats().refused, 1);
  assert.throws(() => new Guard(defaultPinPolicy(), { warn: "console" as never }), TypeError);
});

test("no value can start a new line", () => {
  const { guard, lines } = makeGuard();
  guard.refusedNegotiation("no\npicr: x", "/noise\u2028y", 'said "a"\r');
  assert.equal(guard.stats().negotiationRefused, 1);
  assert.doesNotMatch(lines[0], /[^\x20-\x7e]/);
  assert.match(lines[0], /peer="no\\npicr: x" protocol="\/noise\\u2028y" reason="said \\"a\\"\\r"/);
});
