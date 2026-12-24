// WebSocket connections and connections through a relay use the encrypters of
// the node, like TCP. So the guard must judge them in the same way, and it must
// judge the key exchange with the peer, not the one with the relay.
import "../test-support/time-limit.ts";
import assert from "node:assert/strict";
import test from "node:test";
import type { TestContext } from "node:test";

import { circuitRelayServer, circuitRelayTransport } from "@libp2p/circuit-relay-v2";
import { generateKeyPair } from "@libp2p/crypto/keys";
import { identify } from "@libp2p/identify";
import type { Libp2p, PrivateKey } from "@libp2p/interface";
import { noise } from "@libp2p/noise";
import { tcp } from "@libp2p/tcp";
import { tls } from "@libp2p/tls";
import { webSockets } from "@libp2p/websockets";
import type { Libp2pOptions } from "libp2p";
import { defaultPinPolicy } from "picr-js";

import { Guard, checkedEncrypters, guardedGater } from "../src/index.ts";
import { connectNodes, guardStats, peerMultiaddrs, startNode, waitFor } from "../test-support/helpers.ts";

type Encrypters = NonNullable<Libp2pOptions["connectionEncrypters"]>;

/** What a guard installs on every node of these tests. */
function guarded(guard: Guard, encrypters: Encrypters = [tls(), noise()]) {
  return {
    connectionEncrypters: checkedEncrypters(guard, { encrypters }),
    connectionGater: guardedGater(guard),
  };
}

function newGuards() {
  return { dialer: new Guard(defaultPinPolicy()), listener: new Guard(defaultPinPolicy()) };
}

function startWebSocketNode(t: TestContext, guard: Guard): Promise<Libp2p> {
  return startNode(t, {
    addresses: { listen: ["/ip4/127.0.0.1/tcp/0/ws"] },
    transports: [webSockets()],
    ...guarded(guard),
  });
}

/** A relay that knows nothing of PICR and speaks only Noise. */
function startRelay(t: TestContext): Promise<Libp2p> {
  return startNode(t, {
    connectionEncrypters: [noise()],
    services: { identify: identify(), relay: circuitRelayServer() },
  });
}

/** A node that can be reached only through `relay`. */
async function startRelayedNode(
  t: TestContext,
  relay: Libp2p,
  privateKey: PrivateKey,
  guard: Guard,
  encrypters?: Encrypters,
): Promise<Libp2p> {
  const node = await startNode(t, {
    privateKey,
    addresses: { listen: peerMultiaddrs(relay).map((address) => `${address.toString()}/p2p-circuit`) },
    transports: [tcp(), circuitRelayTransport()],
    ...guarded(guard, encrypters),
    services: { identify: identify() },
  });
  await waitFor(() => node.getMultiaddrs().length > 0, "the relay made no reservation");
  return node;
}

test("a WebSocket connection is judged like a TCP connection", async (t) => {
  const guards = newGuards();
  const listener = await startWebSocketNode(t, guards.listener);
  const dialer = await startWebSocketNode(t, guards.dialer);

  const connection = await connectNodes(dialer, listener);
  assert.match(connection.remoteAddr.toString(), /\/ws(\/|$)/);
  assert.equal(guards.dialer.pin(listener.peerId)?.level, 3);
  assert.deepEqual(guards.dialer.stats(), guardStats({ accepted: 1, negotiationVerified: 1 }));
  await waitFor(() => guards.listener.stats().accepted === 1, "the listener judged no session");
  // Node does not tell a listener which TLS group ran.
  assert.deepEqual(guards.listener.stats(), guardStats({
    accepted: 1,
    negotiationVerified: 1,
    suiteUnknown: 1,
    transportUnobserved: 1,
  }));
});

test("a connection through a relay is judged by the key exchange with the peer", async (t) => {
  const relay = await startRelay(t);
  const guards = newGuards();
  const listenerKey = await generateKeyPair("Ed25519");
  const listener = await startRelayedNode(t, relay, listenerKey, guards.listener);
  const dialer = await startRelayedNode(t, relay, await generateKeyPair("Ed25519"), guards.dialer);
  // Noise with the relay is X25519, which leaves no pin.
  assert.deepEqual(guards.dialer.stats(), guardStats({ accepted: 1, negotiationAbsent: 1 }));

  const connection = await connectNodes(dialer, listener);
  assert.match(connection.remoteAddr.toString(), /\/p2p-circuit/);
  assert.equal(guards.dialer.pin(relay.peerId), null);
  assert.equal(guards.dialer.pin(listener.peerId)?.level, 3);
  assert.deepEqual(guards.dialer.stats(), guardStats({ accepted: 2, negotiationAbsent: 1, negotiationVerified: 1 }));
  await waitFor(() => guards.listener.stats().accepted === 2, "the listener judged no session with the dialer");
  assert.equal(guards.listener.stats().negotiationVerified, 1);

  // The same peer comes back through the relay and offers only Noise.
  await listener.stop();
  const weakGuard = new Guard(defaultPinPolicy());
  const weak = await startRelayedNode(t, relay, listenerKey, weakGuard, [noise()]);
  assert.equal(weak.peerId.toString(), listener.peerId.toString());
  await dialer.hangUp(listener.peerId);
  await assert.rejects(connectNodes(dialer, weak), /SuiteWeakened/);
  assert.equal(dialer.getConnections(weak.peerId).length, 0);
  assert.equal(dialer.getConnections(relay.peerId).length, 1);
  assert.equal(guards.dialer.stats().refused, 1);
  assert.equal(guards.dialer.pin(listener.peerId)?.level, 3);
});
