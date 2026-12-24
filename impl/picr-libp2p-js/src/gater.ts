import { Verdict } from "picr-js";
import type { ConnectionGater, MultiaddrConnection, PeerId } from "@libp2p/interface";

import { PicrRefusedError } from "./encrypter.ts";
import { Guard, takeObserved } from "./guard.ts";

/** What `connection.encryption` says for a transport that secures itself. */
const NATIVE_ENCRYPTION = "native";

/** The transports that secure themselves, as their multiaddr names them. */
const NATIVE_TRANSPORTS = ["webrtc-direct", "webrtc", "webtransport", "quic-v1", "quic"];

/** The name of the transport in a refusal. */
function transportName(connection: MultiaddrConnection): string {
  const names = connection?.remoteAddr?.getComponents().map(({ name }) => name) ?? [];
  return names.reverse().find((name) => NATIVE_TRANSPORTS.includes(name)) ?? NATIVE_ENCRYPTION;
}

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
 * is asked after the guard, and all its other methods work as before. Methods
 * that it gets later are not seen.
 */
export function guardedGater(guard: Guard, gater: ConnectionGater = {}): ConnectionGater {
  if (!(guard instanceof Guard)) {
    throw new TypeError("guard must be a Guard");
  }
  if (gater === null || typeof gater !== "object") {
    throw new TypeError("gater must be an object");
  }

  const judge = (peer: PeerId, connection: MultiaddrConnection): void => {
    if (takeObserved(guard, peer)) {
      return;
    }
    const protocol = transportName(connection);
    const outcome = guard.observeUnobservableConnection(peer, protocol);
    if (outcome.verdict === Verdict.Refuse) {
      throw new PicrRefusedError(peer, protocol, outcome);
    }
  };
  const judged: ConnectionGater = {
    async denyInboundEncryptedConnection(peer, connection) {
      judge(peer, connection);
      return await gater.denyInboundEncryptedConnection?.(peer, connection) ?? false;
    },
    async denyOutboundEncryptedConnection(peer, connection) {
      judge(peer, connection);
      return await gater.denyOutboundEncryptedConnection?.(peer, connection) ?? false;
    },
  };

  // Own methods and not a proxy or a class, so that an object such as
  // { ...guardedGater(guard), denyDialMultiaddr } keeps the judged ones.
  return Object.assign(forwarded(gater), judged);
}

/** One function for each method of `gater`, called on `gater` itself. */
function forwarded(gater: ConnectionGater): ConnectionGater {
  const methods: Record<string, unknown> = {};
  let object: object | null = gater;
  while (object !== null && object !== Object.prototype) {
    for (const name of Object.getOwnPropertyNames(object)) {
      if (name !== "constructor" && typeof Reflect.get(gater, name) === "function") {
        methods[name] ??= (...args: unknown[]): unknown =>
          Reflect.apply(Reflect.get(gater, name), gater, args);
      }
    }
    object = Object.getPrototypeOf(object);
  }
  return methods;
}
