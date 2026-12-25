import { Verdict } from "picr-js";
import type { ConnectionGater, MultiaddrConnection, PeerId } from "@libp2p/interface";

import { RefusedError } from "./encrypter.ts";
import { Guard, observeUnguarded, takeObserved } from "./guard.ts";

/** The transports that secure themselves, as their multiaddr names them. */
const NATIVE_TRANSPORTS = ["webrtc-direct", "webrtc", "webtransport", "quic-v1", "quic"];

/** The security protocol in a refusal when js-libp2p does not say which one ran. */
const UNKNOWN_PROTOCOL = "unknown";

/** The methods of a gater in which a guard judges, and the guard of each one. */
const JUDGING = ["denyInboundEncryptedConnection", "denyOutboundEncryptedConnection"] as const;
const guards = new WeakMap<object, Guard>();

/** The guard that judges inbound connections in `gater`, and the one for outbound connections. */
export function guardsOf(gater: ConnectionGater): Array<Guard | undefined> {
  return JUDGING.map((name) => guards.get(gater[name] as object));
}

/** The name of the transport if it secures itself. */
function nativeTransport(connection: MultiaddrConnection): string | undefined {
  const names = connection?.remoteAddr?.getComponents().map(({ name }) => name) ?? [];
  // The address of a relayed connection starts with the address of the relay.
  return names.slice(names.lastIndexOf("p2p-circuit") + 1)
    .findLast((name) => NATIVE_TRANSPORTS.includes(name));
}

/**
 * A js-libp2p `connectionGater` that judges the connections which no wrapped
 * encrypter has judged.
 *
 * WebRTC, WebTransport and QUIC secure themselves, so js-libp2p runs no
 * connection encrypter for them, and it cannot say which key exchange they used.
 * These sessions are unobservable (spec section 7.2 rule 8): the global floor,
 * the static pin of the peer and `onUnknownSuite` apply, and the learned pin is
 * neither read nor written.
 *
 * Every other connection comes from an encrypter that is not wrapped. js-libp2p
 * does not say which one ran, so it can be plaintext, which does not prove who
 * the peer is. Such a session counts as level 0 against every pin of the peer
 * that it claims, and it never changes a pin.
 *
 * A refusal is a `RefusedError`, thrown before js-libp2p sets up the muxer.
 *
 * js-libp2p takes one gater. Pass the gater of the application as `gater`. It
 * is asked after the guard, and all its other methods work as before. Methods
 * that it gets later are not seen. If it has this guard already, each connection
 * is still judged only once.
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
    const transport = nativeTransport(connection);
    const outcome = transport === undefined
      ? observeUnguarded(guard, peer, UNKNOWN_PROTOCOL)
      : guard.observeUnobservableConnection(peer, transport);
    if (outcome.verdict === Verdict.Refuse) {
      throw new RefusedError(peer, transport ?? UNKNOWN_PROTOCOL, outcome);
    }
  };
  // Own methods and not a proxy or a class, so that an object such as
  // { ...guardedGater(guard), denyDialMultiaddr } keeps the judged ones.
  const judged = forwarded(gater);
  for (const name of JUDGING) {
    const own = gater[name];
    if (own !== undefined && guards.get(own) === guard) {
      judged[name] = own;
      continue;
    }
    const method = async (peer: PeerId, connection: MultiaddrConnection): Promise<boolean> => {
      judge(peer, connection);
      return await gater[name]?.(peer, connection) ?? false;
    };
    guards.set(method, guard);
    judged[name] = method;
  }
  return judged;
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
