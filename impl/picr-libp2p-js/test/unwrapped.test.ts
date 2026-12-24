// Nodes that wrap TLS and forget another connection encrypter, so only the gater
// sees the connections that use the other one.

import "../test-support/time-limit.ts";
import assert from "node:assert/strict";
import test from "node:test";
import type { TestContext } from "node:test";

import { generateKeyPair } from "@libp2p/crypto/keys";
import type { ConnectionEncrypter, MultiaddrConnection, PeerId, PrivateKey } from "@libp2p/interface";
import { noise } from "@libp2p/noise";
import { peerIdFromPrivateKey } from "@libp2p/peer-id";
import { Action, Verdict, defaultPinPolicy, reportOnlyPolicy } from "picr-js";
import type { Pin } from "picr-js";

import { Guard, RefusedError, guardedGater, guardedTls } from "../src/index.ts";
import type { GuardStats } from "../src/index.ts";
import { connectNodes, guardStats, startNode, waitFor } from "../test-support/helpers.ts";

const NOW = 1_000n;
const PIN: Pin = { level: 3, binding: false, lastRefreshed: NOW - 1n, lastSuite: null };
const REFUSED = guardStats({ refused: 1, suiteUnknown: 1, suiteWeakened: 1 });

function makeGuard(): Guard {
  return new Guard(defaultPinPolicy(), { clock: () => NOW, logger: { warn: () => {}, error: assert.fail } });
}

function forgetfulNode(
  t: TestContext,
  privateKey: PrivateKey,
  guard: Guard,
  forgotten: () => ConnectionEncrypter,
) {
  return startNode(t, {
    privateKey,
    connectionEncrypters: [guardedTls(guard), forgotten],
    connectionGater: guardedGater(guard),
  });
}

// An attacker who removes TLS from the negotiation leads both peers to Noise.
test("Noise without a guard is below a pin from TLS", async (t) => {
  for (const forgetful of ["dialer", "listener"]) {
    await t.test(`forgotten by the ${forgetful}`, async (t) => {
      const guard = makeGuard();
      const stock = await startNode(t, { connectionEncrypters: [noise()] });
      const node = await forgetfulNode(t, await generateKeyPair("Ed25519"), guard, noise() as never);
      assert.equal(guard.restorePin(stock.peerId, PIN), true);

      if (forgetful === "dialer") {
        await assert.rejects(connectNodes(node, stock), (error) => {
          assert.ok(error instanceof RefusedError);
          assert.equal(error.protocol, "unknown");
          return true;
        });
      } else {
        // The dialer can be done before the listener refuses.
        await connectNodes(stock, node).catch(() => {});
      }
      await waitFor(() => guard.stats().refused === 1, "no refusal");
      assert.deepEqual(guard.stats(), REFUSED);
      assert.deepEqual(guard.pin(stock.peerId), PIN);
      await waitFor(() => node.getConnections().length === 0, "the refused connection stayed open");

      // Without the pin the same peer connects, and the guard learns nothing.
      guard.reset(stock.peerId);
      await connectNodes(node, stock);
      assert.deepEqual(guard.exportPins(), []);
    });
  }
});

/** Like plaintext, it takes the peer at its word. */
function believes(claimed: PeerId): ConnectionEncrypter {
  return {
    protocol: "/plaintext/2.0.0",
    secureInbound: async (connection) => ({ connection, remotePeer: claimed }),
    secureOutbound: async (connection) => ({ connection, remotePeer: claimed }),
  };
}

test("plaintext cannot pass for a pinned peer", async (t) => {
  const guard = makeGuard();
  const key = await generateKeyPair("Ed25519");
  const victim = peerIdFromPrivateKey(await generateKeyPair("Ed25519"));
  assert.equal(guard.restorePin(victim, PIN), true);
  const listener = await forgetfulNode(t, key, guard, () => believes(victim));
  const attacker = await startNode(t, {
    connectionEncrypters: [() => believes(peerIdFromPrivateKey(key))],
  });
  await connectNodes(attacker, listener).catch(() => {});
  await waitFor(() => guard.stats().refused === 1, "no refusal");
  assert.deepEqual(guard.stats(), REFUSED);
  assert.deepEqual(guard.pin(victim), PIN);
  await waitFor(() => listener.getConnections(victim).length === 0, "the claimed peer is connected");
});

test("a session without a guard is held against every pin and changes nothing", async () => {
  const note = " (no guard wraps its security protocol)";
  const wrap = "wrap every security protocol, and leave out those that do not prove who the peer is, such as plaintext";
  const plain = { ...defaultPinPolicy(), maxAge: 10n };
  const binding: Pin = { ...PIN, level: 0, binding: true };
  const expired: Pin = { ...PIN, binding: true, lastRefreshed: NOW - 10n };
  const cases: Array<{
    name: string;
    policy?: typeof plain;
    pin?: Pin;
    staticPin?: number;
    stats: Partial<GuardStats>;
    line?: [reason: string, advice: string];
  }> = [
    { name: "no pin", stats: { accepted: 1 } },
    {
      name: "learned pin",
      pin: PIN,
      stats: { refused: 1, suiteWeakened: 1 },
      line: [`level 0 is below the learned pin 3${note}`, wrap],
    },
    {
      name: "learned pin, report only",
      policy: reportOnlyPolicy(),
      pin: PIN,
      stats: { accepted: 1, suiteWeakened: 1 },
      line: [`level 0 is below the learned pin 3${note}`, "the default policy would refuse this session"],
    },
    {
      name: "static pin, report only",
      policy: reportOnlyPolicy(),
      staticPin: 1,
      stats: { refused: 1, belowStaticPin: 1 },
      line: [`level 0 is below the static pin 1${note}`, "a reset does not help against a static pin"],
    },
    {
      name: "binding",
      policy: { ...plain, onBindingLost: Action.Refuse },
      pin: binding,
      stats: { refused: 1, bindingLost: 1 },
      line: ["the session has no binding, but earlier sessions had one", wrap],
    },
    {
      name: "global floor",
      policy: { ...plain, globalMinPqLevel: 1 },
      stats: { refused: 1, belowGlobalFloor: 1 },
      line: [`level 0 is below the global floor 1${note}`, "a reset does not help against the global floor"],
    },
    {
      name: "unknown suite",
      policy: { ...plain, onUnknownSuite: Action.Refuse },
      stats: { refused: 1 },
      line: [`the suite is unknown${note}`, "a reset does not help: the policy refuses unknown suites"],
    },
    { name: "expired pin", pin: expired, stats: { accepted: 1 } },
  ];
  for (const { name, policy = plain, pin, staticPin = 0, stats, line } of cases) {
    const lines: unknown[] = [];
    const guard = new Guard(policy, {
      clock: () => NOW,
      logger: { warn: (_message, { reason, advice }) => lines.push([reason, advice]), error: assert.fail },
    });
    const peer = peerIdFromPrivateKey(await generateKeyPair("Ed25519"));
    guard.setStaticPin(peer, staticPin);
    if (pin !== undefined) {
      assert.equal(guard.restorePin(peer, pin), true, name);
    }
    const before = guard.exportPins();

    const gater = guardedGater(guard);
    const ask = async () => gater.denyInboundEncryptedConnection?.(peer, {} as MultiaddrConnection);
    if (stats.refused === 1) {
      await assert.rejects(ask, (error) => {
        assert.ok(error instanceof RefusedError, name);
        assert.equal(error.outcome.verdict, Verdict.Refuse);
        assert.deepEqual(error.outcome.events, guard.drainEvents(), name);
        return true;
      });
    } else {
      assert.equal(await ask(), false, name);
    }
    assert.deepEqual(guard.stats(), guardStats({ suiteUnknown: 1, ...stats }), name);
    assert.deepEqual(guard.exportPins(), before, name);
    assert.deepEqual(lines, line === undefined ? [] : [line], name);
    if (staticPin > 0) {
      guard.setStaticPin(peer, 0);
      assert.equal(await ask(), false, "a static pin that was taken back still refuses");
    }
  }
});
