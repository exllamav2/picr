import { isStartable, start, stop } from "@libp2p/interface";
import type { ConnectionEncrypter, ConnectionGater, Startable, Upgrader } from "@libp2p/interface";
import { noise } from "@libp2p/noise";
import { tls } from "@libp2p/tls";

import { GuardedEncrypter } from "./encrypter.ts";
import { guardedGater, guardsOf } from "./gater.ts";
import { Guard, PLAINTEXT } from "./guard.ts";

/** The options of `createLibp2p` that `protect` replaces. */
export interface ProtectedOptions {
  // Each factory asks for other components of the node.
  connectionEncrypters?: Array<(components: any) => ConnectionEncrypter<any>>;
  connectionGater?: ConnectionGater;
}

/** The components of the node that `protect` looks at. */
interface NodeComponents {
  connectionGater: ConnectionGater;
  upgrader: Upgrader;
}

/** Wraps one encrypter, and refuses to start in a node with others that are not wrapped. */
class ProtectedEncrypter extends GuardedEncrypter implements Startable {
  readonly #components: NodeComponents;

  constructor(inner: ConnectionEncrypter, guard: Guard, components: NodeComponents) {
    super(inner, guard);
    this.#components = components;
  }

  /** js-libp2p calls this before the node listens. An error here stops the node. */
  async start(): Promise<void> {
    const others = [...this.#components.upgrader.getConnectionEncrypters().values()]
      .filter((encrypter) => !(encrypter instanceof GuardedEncrypter && encrypter.guard() === this.guard()));
    if (others.length > 0) {
      const names = others.map(({ protocol }) => protocol).join(", ");
      throw new Error(`picr: the node also has connection encrypters that protect did not get: ${names}`);
    }
    await start(this.inner());
  }

  async stop(): Promise<void> {
    await stop(this.inner());
  }
}

/**
 * Changes the options of a js-libp2p node so that `guard` judges every connection:
 *
 *     const node = await createLibp2p(protect(guard, {
 *       // … your options …
 *     }));
 *
 * It wraps all `connectionEncrypters` and keeps their order. Without this option the
 * node gets TLS and then Noise. It also installs the `guardedGater`, for QUIC,
 * WebTransport and WebRTC. Your own `connectionGater` is asked after the guard.
 * The object `options` itself does not change.
 *
 * The node does not start when `protect` cannot do that:
 *   - It has plaintext, which does not prove who the peer is.
 *   - One of the encrypters or the gater belongs to another guard.
 *   - The encrypters or the gater were replaced after `protect`.
 *
 * If both were replaced, nothing of the guard is left in the node, and it starts
 * without protection. With an empty list of encrypters, a replaced gater is enough for
 * that. And encrypters that are added later do not stop such a node. The gater still
 * judges its sessions, but the guard learns no pins. So put `protect` around all options.
 *
 * What this package has made for the same guard stays as it is. So `protect` also
 * works with `checkedEncrypters`, `guardedTls` or `guardedGater`.
 */
export function protect<Options>(
  guard: Guard,
  options: Options & ProtectedOptions = {} as Options & ProtectedOptions,
): Options & Required<ProtectedOptions> {
  const { connectionEncrypters = [tls(), noise()], connectionGater = {} } = options;
  const gater: ConnectionGater & Partial<Startable> = guardedGater(guard, connectionGater);
  if (guardsOf(connectionGater).some((other) => other !== undefined && other !== guard)) {
    throw new Error("picr: the connectionGater belongs to another guard");
  }

  let used = connectionEncrypters.length === 0;
  const protectFactory = (factory: (components: any) => ConnectionEncrypter<any>) => (components: NodeComponents) => {
    used = true;
    if (guardsOf(components.connectionGater).some((other) => other !== guard)) {
      throw new Error("picr: the node does not use the connectionGater that protect returned");
    }
    const inner = factory(components);
    if (inner.protocol === PLAINTEXT) {
      throw new Error(`picr cannot protect a node with ${PLAINTEXT}: it does not authenticate the peer`);
    }
    if (inner instanceof GuardedEncrypter) {
      if (inner.guard() !== guard) {
        throw new Error(`picr: the connection encrypter ${inner.protocol} belongs to another guard`);
      }
      // checkedEncrypters looks for its own encrypters in the node, not for wrapped ones.
      if (isStartable(inner)) {
        return inner;
      }
    }
    return new ProtectedEncrypter(inner, guard, components);
  };

  // js-libp2p starts the gater like every other component of the node.
  const { start: startOwn, stop: stopOwn } = gater;
  gater.start = async () => {
    if (!used) {
      throw new Error("picr: the node does not use the connectionEncrypters that protect returned");
    }
    await startOwn?.();
  };
  gater.stop = async () => stopOwn?.();
  return {
    ...options,
    connectionEncrypters: connectionEncrypters.map(protectFactory),
    connectionGater: gater,
  };
}
