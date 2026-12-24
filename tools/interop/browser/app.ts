import { createLibp2p } from "libp2p";
import { webSockets } from "@libp2p/websockets";
import { webTransport } from "@libp2p/webtransport";
import { yamux } from "@libp2p/yamux";
import { multiaddr } from "@multiformats/multiaddr";
import { peerIdFromString } from "@libp2p/peer-id";
import { noise } from "@libp2p/noise";
import { defaultPinPolicy } from "picr-js";
import type { PinPolicy } from "picr-js";
import { Guard, guardedGater, checkedEncrypters } from "picr-libp2p-js";

interface DialResult {
  ok: boolean;
  error?: string;
  remotePeer?: string;
  transport?: string;
  events?: unknown[];
  stats?: unknown;
  pins?: unknown;
}

async function drainDial(dial: () => Promise<unknown>, guard: Guard): Promise<DialResult> {
  try {
    const conn = (await dial()) as { remotePeer: { toString(): string }; remoteAddr: { toString(): string } };
    await new Promise((r) => setTimeout(r, 300));
    return {
      ok: true,
      remotePeer: conn.remotePeer.toString(),
      transport: conn.remoteAddr.toString(),
      events: guard.drainEvents(),
      stats: guard.stats(),
      pins: guard.exportPins().length,
    };
  } catch (error) {
    return {
      ok: false,
      error: error instanceof Error ? `${error.name}: ${error.message}` : String(error),
      events: guard.drainEvents(),
      stats: guard.stats(),
      pins: guard.exportPins().length,
    };
  }
}

function policyWith(floor: number): PinPolicy {
  return { ...defaultPinPolicy(), globalMinPqLevel: floor };
}

/** WebTransport dial. The suite is unobservable to the browser. */
async function dialWebTransport(address: string, floor: number, staticPinLevel: number): Promise<DialResult> {
  const guard = new Guard(policyWith(floor));
  const node = await createLibp2p({
    transports: [webTransport()],
    connectionEncrypters: [],
    streamMuxers: [yamux()],
    // Loopback dial: opt out of the browser default gater, which refuses
    // private addresses and insecure websockets.
    connectionGater: guardedGater(guard, { denyDialMultiaddr: () => false }),
  });
  try {
    await node.start();
    const addr = multiaddr(address);
    if (staticPinLevel > 0) {
      guard.setStaticPin(peerIdFromString(address.split("/p2p/")[1]), staticPinLevel);
    }
    return await drainDial(() => node.dial(addr), guard);
  } finally {
    await node.stop().catch(() => {});
  }
}

/** WebSocket + Noise dial with the negotiation check required. */
async function dialWebSocket(address: string): Promise<DialResult> {
  const guard = new Guard(defaultPinPolicy());
  const node = await createLibp2p({
    transports: [webSockets()],
    connectionEncrypters: checkedEncrypters(guard, { encrypters: [noise()], requireNegotiationCheck: true }),
    streamMuxers: [yamux()],
    connectionGater: guardedGater(guard, { denyDialMultiaddr: () => false }),
  });
  try {
    await node.start();
    return await drainDial(() => node.dial(multiaddr(address)), guard);
  } finally {
    await node.stop().catch(() => {});
  }
}

(globalThis as Record<string, unknown>).dialWebTransport = dialWebTransport;
(globalThis as Record<string, unknown>).dialWebSocket = dialWebSocket;
(globalThis as Record<string, unknown>).picrReady = true;
