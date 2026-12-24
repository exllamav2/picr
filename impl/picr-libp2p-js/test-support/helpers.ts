import type { TestContext } from "node:test";

import { tcp } from "@libp2p/tcp";
import { yamux } from "@libp2p/yamux";
import type { Libp2p, PrivateKey } from "@libp2p/interface";
import type { Multiaddr } from "@multiformats/multiaddr";
import { createLibp2p } from "libp2p";
import type { Libp2pOptions } from "libp2p";
import type { AuditEvent } from "picr-js";

import { Guard, guardedNoise, guardedTls } from "../src/index.ts";
import type { GuardStats } from "../src/index.ts";

export const CONNECT_TIMEOUT_MS = 10_000;
export const OBSERVE_TIMEOUT_MS = 5_000;

export type SecuritySetup = "tls" | "noise" | "tlsThenNoise";

/** Counters that are zero except for `overrides`. */
export function guardStats(overrides: Partial<GuardStats> = {}): GuardStats {
  return {
    accepted: 0,
    refused: 0,
    belowGlobalFloor: 0,
    belowStaticPin: 0,
    suiteWeakened: 0,
    suiteUnknown: 0,
    bindingLost: 0,
    postExpiryBelowPrior: 0,
    postExpiryBindingLost: 0,
    transportUnobserved: 0,
    storeFull: 0,
    negotiationVerified: 0,
    negotiationAbsent: 0,
    negotiationRefused: 0,
    ...overrides,
  };
}

export function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function waitFor(predicate: () => boolean, message: string, timeoutMs = OBSERVE_TIMEOUT_MS): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (predicate()) {
      return;
    }
    if (Date.now() >= deadline) {
      throw new Error(message);
    }
    await sleep(10);
  }
}

export async function drainEventsUntil(
  guard: Guard,
  predicate: (event: AuditEvent) => boolean,
  message: string,
  timeoutMs = OBSERVE_TIMEOUT_MS,
): Promise<{ event: AuditEvent; events: AuditEvent[] }> {
  const deadline = Date.now() + timeoutMs;
  const events: AuditEvent[] = [];
  for (;;) {
    events.push(...guard.drainEvents());
    const event = events.find(predicate);
    if (event !== undefined) {
      return { event, events };
    }
    if (Date.now() >= deadline) {
      throw new Error(`${message}; saw ${events.length} events`);
    }
    await sleep(10);
  }
}

function connectionEncrypters(guard: Guard, security: SecuritySetup) {
  if (security === "tls") {
    return [guardedTls(guard)];
  }
  if (security === "noise") {
    return [guardedNoise(guard)];
  }
  return [guardedTls(guard), guardedNoise(guard)];
}

export async function makeNode(
  t: TestContext,
  privateKey: PrivateKey,
  guard: Guard,
  security: SecuritySetup,
): Promise<Libp2p> {
  return startNode(t, { privateKey, connectionEncrypters: connectionEncrypters(guard, security) });
}

/** Start a node with TCP on loopback and yamux. It stops at the end of the test. */
export async function startNode(t: TestContext, options: Libp2pOptions): Promise<Libp2p> {
  const node = await createLibp2p({
    addresses: {
      listen: ["/ip4/127.0.0.1/tcp/0"],
    },
    transports: [tcp()],
    streamMuxers: [yamux()],
    connectionMonitor: {
      enabled: false,
    },
    ...options,
  });
  t.after(async () => {
    try {
      await node.stop();
    } catch {
      // Cleanup must not mask the test failure.
    }
  });
  return node;
}

export function peerMultiaddrs(node: Libp2p): Multiaddr[] {
  const suffix = `/p2p/${node.peerId.toString()}`;
  return node.getMultiaddrs().map((address) => {
    if (address.getComponents().some((component) => component.name === "p2p")) {
      return address;
    }
    return address.encapsulate(suffix);
  });
}

export async function connectNodes(dialer: Libp2p, listener: Libp2p) {
  return dialer.dial(peerMultiaddrs(listener), {
    signal: AbortSignal.timeout(CONNECT_TIMEOUT_MS),
  });
}
