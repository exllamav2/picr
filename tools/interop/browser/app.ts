// The page that runner.mjs opens. It is ordinary application code: a libp2p
// node with the JavaScript guard.
import { createLibp2p } from "libp2p";
import type { Libp2pOptions } from "libp2p";
import { noise } from "@libp2p/noise";
import { peerIdFromString } from "@libp2p/peer-id";
import { webSockets } from "@libp2p/websockets";
import { webTransport } from "@libp2p/webtransport";
import { yamux } from "@libp2p/yamux";
import { multiaddr } from "@multiformats/multiaddr";
import { defaultPinPolicy } from "picr-js";
import { Guard, checkedEncrypters, protect } from "picr-libp2p-js";

/** Dial `address` once and report what the guard of this node saw. */
async function dial(guard: Guard, address: string, options: Libp2pOptions) {
  const node = await createLibp2p(protect(guard, {
    ...options,
    streamMuxers: [yamux()],
    // The default gater of a browser refuses loopback and ws addresses.
    connectionGater: { denyDialMultiaddr: () => false },
  }));
  let error = "";
  try {
    await node.dial(multiaddr(address));
  } catch (cause) {
    error = String(cause);
  } finally {
    await node.stop();
  }
  return { error, stats: guard.stats(), pins: guard.exportPins().length };
}

Object.assign(globalThis, {
  dialWebSocket(address: string) {
    const guard = new Guard(defaultPinPolicy());
    return dial(guard, address, {
      transports: [webSockets()],
      // The TLS of js-libp2p does not run in a browser, so name Noise here and below.
      connectionEncrypters: checkedEncrypters(guard, { encrypters: [noise()], requireNegotiationCheck: true }),
    });
  },
  dialWebTransport(address: string, globalMinPqLevel: number, staticPin: number) {
    const guard = new Guard({ ...defaultPinPolicy(), globalMinPqLevel });
    if (staticPin > 0) {
      guard.setStaticPin(peerIdFromString(address.split("/p2p/")[1]), staticPin);
    }
    return dial(guard, address, { transports: [webTransport()], connectionEncrypters: [noise()] });
  },
});
