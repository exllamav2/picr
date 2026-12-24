import { tcp } from "@libp2p/tcp";
import { yamux } from "@libp2p/yamux";
import { createLibp2p } from "libp2p";
import { defaultPinPolicy } from "picr-js";
import { Guard, guardedGater, guardedNoise, guardedTls } from "picr-libp2p-js";

// The default refuses a live pinned peer that weakens. Set onWeakened
// to Action.Log explicitly for a measurement-only migration.
const policy = defaultPinPolicy();
const guard = new Guard(policy);

const node = await createLibp2p({
  addresses: {
    listen: ["/ip4/127.0.0.1/tcp/0"],
  },
  transports: [tcp()],
  streamMuxers: [yamux()],
  connectionEncrypters: [guardedTls(guard), guardedNoise(guard)],
  // Pass the application's own gater as the second argument.
  connectionGater: guardedGater(guard),
});

console.log(
  "peer",
  node.peerId.toString(),
  "listening on",
  node.getMultiaddrs().map((address) => address.toString()),
);
await node.stop();
