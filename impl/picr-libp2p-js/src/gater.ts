import { Verdict } from "picr-js";
import type { ConnectionGater, PeerId } from "@libp2p/interface";

import { PicrRefusedError } from "./encrypter.ts";
import { Guard } from "./guard.ts";

/** What `connection.encryption` says for a transport that secures itself. */
const NATIVE_ENCRYPTION = "native";

/**
 * A js-libp2p `connectionGater` that judges the connections which the wrapped
 * encrypters never see. WebRTC, WebTransport and QUIC secure themselves, so
 * js-libp2p does not run a connection encrypter for them.
 *
 * js-libp2p cannot say which key exchange these transports used. The sessions
 * are unobservable (spec section 7.2 rule 8): the global floor, the static pin
 * of the peer and `onUnknownSuite` apply, and the learned pin is neither read
 * nor written. A refusal is a `PicrRefusedError`, thrown before js-libp2p sets
 * up the muxer.
 *
 * js-libp2p takes one gater. Pass the gater of the application as `gater`. It
 * is asked after the guard, and all its other methods work as before.
 */
export function guardedGater(guard: Guard, gater: ConnectionGater = {}): ConnectionGater {
  if (!(guard instanceof Guard)) {
    throw new TypeError("guard must be a Guard");
  }
  if (gater === null || typeof gater !== "object") {
    throw new TypeError("gater must be an object");
  }

  const judge = (peer: PeerId): void => {
    if (guard.takeObserved(peer)) {
      return;
    }
    const outcome = guard.observeUnobservableConnection(peer);
    if (outcome.verdict === Verdict.Refuse) {
      throw new PicrRefusedError(peer, NATIVE_ENCRYPTION, outcome);
    }
  };
  const judged: ConnectionGater = {
    async denyInboundEncryptedConnection(peer, connection) {
      judge(peer);
      return await gater.denyInboundEncryptedConnection?.(peer, connection) ?? false;
    },
    async denyOutboundEncryptedConnection(peer, connection) {
      judge(peer);
      return await gater.denyOutboundEncryptedConnection?.(peer, connection) ?? false;
    },
  };

  // A proxy and not a copy, so that methods which this version of js-libp2p
  // does not have yet reach the gater of the application too.
  return new Proxy(gater, {
    get(target, name) {
      if (Object.hasOwn(judged, name)) {
        return Reflect.get(judged, name);
      }
      const value: unknown = Reflect.get(target, name, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
}
