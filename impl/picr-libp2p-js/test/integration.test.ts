import "../test-support/time-limit.ts";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { generateKeyPair } from "@libp2p/crypto/keys";
import type { PeerId } from "@libp2p/interface";
import {
  Action,
  GROUP,
  defaultPinPolicy,
} from "picr-js";
import type { AuditEvent } from "picr-js";

import {
  Guard,
  NOISE_PROTOCOL,
  TLS_PROTOCOL,
  defaultSuiteMapper,
} from "../src/index.ts";
import { createPinFile, openGuard } from "../src/persist.ts";
import {
  CONNECT_TIMEOUT_MS,
  connectNodes,
  drainEventsUntil,
  makeNode,
  peerMultiaddrs,
  sleep,
  waitFor,
} from "../test-support/helpers.ts";

const YAMUX_PROTOCOL = "/yamux/1.0.0";
const APPLICATION_PROTOCOL = "/picr-refusal-probe/1.0.0";

function isRaisedFor(event: AuditEvent, peer: PeerId): boolean {
  return event.peer === peer.toString() && event.kind.kind === "Raised";
}

function isTransportUnobservedFor(event: AuditEvent, peer: PeerId): boolean {
  return event.peer === peer.toString() &&
    event.kind.kind === "TransportUnobserved";
}

function isRefusedSuiteWeakened(event: AuditEvent, peer: PeerId): boolean {
  return event.peer === peer.toString() &&
    event.kind.kind === "Finding" &&
    event.kind.finding.kind === "SuiteWeakened" &&
    event.kind.finding.pinned === 3 &&
    event.kind.finding.actual === 0 &&
    event.kind.action === Action.Refuse;
}

test("plain Noise connects but cannot create a pin", async (t) => {
  const listenerKey = await generateKeyPair("Ed25519");
  const dialerKey = await generateKeyPair("Ed25519");
  const listenerGuard = new Guard(defaultPinPolicy());
  const noiseExtensions: unknown[] = [];
  const dialerGuard = new Guard(defaultPinPolicy(), {
    suiteMapper: (protocol, secured) => {
      if (protocol === NOISE_PROTOCOL) {
        noiseExtensions.push(secured.remoteExtensions);
      }
      return defaultSuiteMapper(protocol, secured);
    },
  });
  const listener = await makeNode(t, listenerKey, listenerGuard, "noise");
  const dialer = await makeNode(t, dialerKey, dialerGuard, "noise");

  const connection = await connectNodes(dialer, listener);
  assert.equal(connection.encryption, NOISE_PROTOCOL);
  assert.equal(connection.multiplexer, YAMUX_PROTOCOL);
  assert.equal(connection.remotePeer.toString(), listener.peerId.toString());
  await waitFor(
    () => listener.getConnections(dialer.peerId).length === 1,
    "listener did not finish the inbound Noise upgrade",
  );

  assert.equal(listenerGuard.pin(dialer.peerId), null);
  assert.equal(dialerGuard.pin(listener.peerId), null);
  assert.equal(dialerGuard.requiredPqLevel(listener.peerId), 0);
  assert.equal(dialerGuard.beforeDial(listener.peerId).bindingExpected, false);
  assert.equal(noiseExtensions.length, 1);
  const extensions = noiseExtensions[0] as { webtransportCerthashes?: unknown };
  assert.ok(Array.isArray(extensions.webtransportCerthashes));
});

test("TLS dialer observes X25519MLKEM768 and TLS listener reports unknown on Node 26", async (t) => {
  const listenerKey = await generateKeyPair("Ed25519");
  const dialerKey = await generateKeyPair("Ed25519");
  const lines: string[] = [];
  const guard = (name: string) => new Guard(defaultPinPolicy(), {
    logger: { warn: (message, { protocol }) => lines.push(`${name}: ${message} ${protocol}`), error: assert.fail },
  });
  const listenerGuard = guard("listener");
  const dialerGuard = guard("dialer");
  const listener = await makeNode(t, listenerKey, listenerGuard, "tls");
  const dialer = await makeNode(t, dialerKey, dialerGuard, "tls");

  const connection = await connectNodes(dialer, listener);
  assert.equal(connection.encryption, TLS_PROTOCOL);
  assert.equal(connection.multiplexer, YAMUX_PROTOCOL);
  assert.equal(connection.remotePeer.toString(), listener.peerId.toString());

  await waitFor(
    () => dialerGuard.pin(listener.peerId) !== null,
    "dialer did not record a TLS pin",
  );
  const dialerPin = dialerGuard.pin(listener.peerId);
  assert.equal(dialerPin?.level, 3);
  assert.equal(dialerPin?.binding, false);

  const advice = dialerGuard.beforeDial(listener.peerId);
  assert.equal(advice.requiredPqLevel, 3);
  assert.equal(advice.bindingExpected, false);

  const raised = await drainEventsUntil(
    dialerGuard,
    (event) => isRaisedFor(event, listener.peerId),
    "dialer did not queue a Raised event",
  );
  assert.equal(raised.event.suite, GROUP.X25519_MLKEM768);
  t.diagnostic(`dialer observed TLS group 0x${GROUP.X25519_MLKEM768.toString(16)}`);

  const unobserved = await drainEventsUntil(
    listenerGuard,
    (event) => isTransportUnobservedFor(event, dialer.peerId),
    "listener did not queue a TransportUnobserved event",
  );
  assert.equal(unobserved.event.suite, null);
  assert.equal(listenerGuard.pin(dialer.peerId), null);
  assert.deepEqual(lines, [`listener: picr: cannot see the key exchange ${TLS_PROTOCOL}`]);
});

test("a later Noise-only connection to the same peer is refused with SuiteWeakened", async (t) => {
  const listenerKey = await generateKeyPair("Ed25519");
  const dialerKey = await generateKeyPair("Ed25519");
  const listenerGuard = new Guard(defaultPinPolicy());
  const dialerPolicy = { ...defaultPinPolicy(), onWeakened: Action.Refuse };
  const dialerGuard = new Guard(dialerPolicy);
  const firstListener = await makeNode(t, listenerKey, listenerGuard, "tlsThenNoise");
  const dialer = await makeNode(t, dialerKey, dialerGuard, "tlsThenNoise");

  const firstConnection = await connectNodes(dialer, firstListener);
  assert.equal(firstConnection.encryption, TLS_PROTOCOL);
  assert.equal(firstConnection.multiplexer, YAMUX_PROTOCOL);
  await waitFor(
    () => dialerGuard.pin(firstListener.peerId)?.level === 3,
    "dialer did not learn the TLS floor",
  );
  dialerGuard.drainEvents();

  await dialer.hangUp(firstListener.peerId);
  await waitFor(
    () => dialer.getConnections(firstListener.peerId).length === 0,
    "first connection did not close",
  );
  await firstListener.stop();

  const noiseListener = await makeNode(t, listenerKey, listenerGuard, "noise");
  assert.equal(noiseListener.peerId.toString(), firstListener.peerId.toString());

  let dialError: unknown;
  try {
    await connectNodes(dialer, noiseListener);
  } catch (error) {
    dialError = error;
  }
  if (!(dialError instanceof Error)) {
    assert.fail("plain Noise reconnect unexpectedly succeeded");
  }
  assert.equal(dialError.name, "EncryptionFailedError");
  // js-libp2p keeps only the text, so its start is part of the interface.
  assert.ok(dialError.message.startsWith("picr pin store refused session with "), dialError.message);
  assert.match(dialError.message, / \[SuiteWeakened\]$/);

  const refusal = await drainEventsUntil(
    dialerGuard,
    (event) => isRefusedSuiteWeakened(event, noiseListener.peerId),
    "dialer did not queue a refused SuiteWeakened finding",
  );
  assert.equal(refusal.event.suite, GROUP.X25519);
  assert.equal(dialerGuard.pin(noiseListener.peerId)?.level, 3);

  await waitFor(
    () => dialer.getConnections(noiseListener.peerId).length === 0,
    "refused connection remained open on the dialer",
  );
  await waitFor(
    () => noiseListener.getConnections(dialer.peerId).length === 0,
    "refused connection remained open on the listener",
  );
});

test("a restarted dialer refuses the downgrade with the pins of its file", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "picr-restart-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, "pins");
  await createPinFile(file);
  const listenerKey = await generateKeyPair("Ed25519");
  const dialerKey = await generateKeyPair("Ed25519");

  const firstGuard = await openGuard(file, defaultPinPolicy());
  const firstListener = await makeNode(t, listenerKey, new Guard(defaultPinPolicy()), "tls");
  const firstDialer = await makeNode(t, dialerKey, firstGuard, "tlsThenNoise");
  assert.equal((await connectNodes(firstDialer, firstListener)).encryption, TLS_PROTOCOL);
  await firstDialer.stop();
  await firstListener.stop();
  await firstGuard.close();

  const guard = await openGuard(file, defaultPinPolicy());
  const listener = await makeNode(t, listenerKey, new Guard(defaultPinPolicy()), "noise");
  const dialer = await makeNode(t, dialerKey, guard, "tlsThenNoise");
  assert.equal(guard.beforeDial(listener.peerId).requiredPqLevel, 3);
  await assert.rejects(connectNodes(dialer, listener), /SuiteWeakened/);
  assert.equal(guard.stats().refused, 1);

  // The operator accepts the weaker peer. This also lasts.
  guard.reset(listener.peerId);
  await connectNodes(dialer, listener);
  await dialer.stop();
  await guard.close();
  assert.equal((await openGuard(file, defaultPinPolicy())).pin(listener.peerId), null);
});

test("a refused Noise downgrade never reaches an application protocol handler", async (t) => {
  const listenerKey = await generateKeyPair("Ed25519");
  const dialerKey = await generateKeyPair("Ed25519");
  const listenerGuard = new Guard(defaultPinPolicy());
  const dialerPolicy = { ...defaultPinPolicy(), onWeakened: Action.Refuse };
  const dialerGuard = new Guard(dialerPolicy);
  const firstListener = await makeNode(t, listenerKey, listenerGuard, "tlsThenNoise");
  const dialer = await makeNode(t, dialerKey, dialerGuard, "tlsThenNoise");

  const firstConnection = await connectNodes(dialer, firstListener);
  assert.equal(firstConnection.encryption, TLS_PROTOCOL);
  await waitFor(
    () => dialerGuard.pin(firstListener.peerId)?.level === 3,
    "dialer did not learn the TLS floor",
  );
  dialerGuard.drainEvents();

  await dialer.hangUp(firstListener.peerId);
  await waitFor(
    () => dialer.getConnections(firstListener.peerId).length === 0,
    "first connection did not close",
  );
  await firstListener.stop();

  const noiseListener = await makeNode(t, listenerKey, listenerGuard, "noise");
  assert.equal(noiseListener.peerId.toString(), firstListener.peerId.toString());

  let handlerCalls = 0;
  let notifyHandler!: () => void;
  const handlerEntered = new Promise<void>((resolve) => {
    notifyHandler = resolve;
  });
  await noiseListener.handle(APPLICATION_PROTOCOL, () => {
    handlerCalls += 1;
    notifyHandler();
  });

  let applicationOpened = false;
  let dialError: unknown;
  try {
    const stream = await dialer.dialProtocol(peerMultiaddrs(noiseListener), APPLICATION_PROTOCOL, {
      signal: AbortSignal.timeout(CONNECT_TIMEOUT_MS),
    });
    applicationOpened = true;
    await stream.close();
  } catch (error) {
    dialError = error;
  }

  if (applicationOpened) {
    await Promise.race([handlerEntered, sleep(250)]);
    assert.fail(`refused connection opened the application protocol; handler calls ${handlerCalls}`);
  }
  if (!(dialError instanceof Error)) {
    assert.fail("application protocol dial unexpectedly succeeded without a stream result");
  }
  assert.equal(dialError.name, "EncryptionFailedError");
  // js-libp2p keeps only the text, so its start is part of the interface.
  assert.ok(dialError.message.startsWith("picr pin store refused session with "), dialError.message);
  assert.match(dialError.message, / \[SuiteWeakened\]$/);
  assert.equal(handlerCalls, 0);
  assert.equal(dialerGuard.pin(noiseListener.peerId)?.level, 3);

  await waitFor(
    () => dialer.getConnections(noiseListener.peerId).length === 0,
    "refused application connection remained open on the dialer",
  );
  await waitFor(
    () => noiseListener.getConnections(dialer.peerId).length === 0,
    "refused application connection remained open on the listener",
  );
  assert.equal(handlerCalls, 0);
});

test("parallel TLS connections share one guard", async (t) => {
  const peerCount = 8;
  const dialerGuard = new Guard(defaultPinPolicy());
  const dialer = await makeNode(t, await generateKeyPair("Ed25519"), dialerGuard, "tls");

  const listeners = await Promise.all(Array.from({ length: peerCount }, async () => {
    const listenerGuard = new Guard(defaultPinPolicy());
    return makeNode(t, await generateKeyPair("Ed25519"), listenerGuard, "tls");
  }));

  const connections = await Promise.all(listeners.map((listener) => connectNodes(dialer, listener)));
  for (const connection of connections) {
    assert.equal(connection.encryption, TLS_PROTOCOL);
    assert.equal(connection.multiplexer, YAMUX_PROTOCOL);
  }

  await waitFor(
    () => listeners.every((listener) => dialerGuard.pin(listener.peerId)?.level === 3),
    "parallel TLS connections did not all raise pins",
  );
  assert.equal(dialerGuard.exportPins().length, peerCount);

  const events = dialerGuard.drainEvents();
  const raised = events.filter((event) => event.kind.kind === "Raised");
  assert.equal(raised.length, peerCount);
  assert.equal(new Set(raised.map((event) => event.peer)).size, peerCount);
  assert.ok(raised.every((event) => event.suite === GROUP.X25519_MLKEM768));
  assert.equal(dialerGuard.droppedEvents(), 0);
});
