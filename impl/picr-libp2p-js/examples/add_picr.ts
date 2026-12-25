import { tcp } from "@libp2p/tcp";
import { yamux } from "@libp2p/yamux";
import { createLibp2p } from "libp2p";
import { defaultPinPolicy } from "picr-js";
import { Guard, protect } from "picr-libp2p-js";

// The default policy refuses a peer that comes back weaker than its pin.
// reportOnlyPolicy() only logs it, for a migration that measures first.
const policy = defaultPinPolicy();
const guard = new Guard(policy);

// protect wraps every connection encrypter and adds a gater. Without
// connectionEncrypters, as here, the node gets TLS and then Noise.
const node = await createLibp2p(protect(guard, {
  addresses: {
    listen: ["/ip4/127.0.0.1/tcp/0"],
  },
  transports: [tcp()],
  streamMuxers: [yamux()],
}));

console.log(
  "peer",
  node.peerId.toString(),
  "listening on",
  node.getMultiaddrs().map((address) => address.toString()),
);
console.log("guard stats:", guard.stats());
await node.stop();
