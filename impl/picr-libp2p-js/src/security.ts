// EXPERIMENTAL. This installs the negotiation check of spec/bp-c-libp2p.md
// (negotiation.ts) in a js-libp2p node. It is not normative.

import { noise } from "@libp2p/noise";
import type { NoiseComponents } from "@libp2p/noise";
import { tls } from "@libp2p/tls";
import type { TLSComponents } from "@libp2p/tls";
import { serviceCapabilities, serviceDependencies } from "@libp2p/interface";
import type {
  AbortOptions,
  ConnectionEncrypter,
  SecuredConnection,
  Startable,
} from "@libp2p/interface";

import { GuardedEncrypter } from "./encrypter.ts";
import { Guard, PLAINTEXT, countNegotiation, refuseNegotiation } from "./guard.ts";
import { NegotiationError, encodeNegotiation, runNegotiation } from "./negotiation.ts";
import type { NegotiationRole } from "./negotiation.ts";

/** The node components that TLS and Noise need. */
export type SecurityComponents = NoiseComponents & TLSComponents;

/** Creates one connection encrypter, like `tls()` and `noise()`. */
export type EncrypterFactory = (components: SecurityComponents) => ConnectionEncrypter<unknown>;

/** The options of `checkedEncrypters`. */
export interface CheckedEncryptersOptions {
  /**
   * Replaces the default list, which is TLS and then Noise. The order is the
   * order of preference, so list post-quantum protocols first. Pass the plain
   * encrypters: `checkedEncrypters` adds the guard.
   */
  encrypters?: readonly EncrypterFactory[];
  /**
   * Refuse every peer that does not run the check. Set it only when all peers
   * of this node run it. By default, such a peer is accepted as before and
   * counted in `GuardStats.negotiationAbsent`.
   */
  requireNegotiationCheck?: boolean;
}

/** What the encrypters of one node share. */
interface Host {
  components: SecurityComponents;
  guard: Guard;
  required: boolean;
  /** Every encrypter that runs this check, on any node. */
  checked: WeakSet<object>;
}

/**
 * The list that multistream-select uses on this node. The check sends the same
 * one. An attacker could end on an encrypter that does not run the check, so
 * the node must not have one.
 */
function ownProtocols(host: Host): string[] {
  const encrypters = [...host.components.upgrader.getConnectionEncrypters()];
  const unchecked = encrypters.filter(([, encrypter]) => !host.checked.has(encrypter));
  if (unchecked.length > 0) {
    const names = unchecked.map(([protocol]) => protocol).join(", ");
    throw new Error(`the node also has connection encrypters without the check: ${names}`);
  }
  return encrypters.map(([protocol]) => protocol);
}

/** Run the check on a session that `ran` has just secured. */
async function negotiate(
  host: Host,
  ran: string,
  role: NegotiationRole,
  secured: SecuredConnection<unknown>,
  options?: AbortOptions,
): Promise<SecuredConnection<unknown>> {
  const { connection, remotePeer: peer, streamMuxer } = secured;
  try {
    const session = { peer, role, own: ownProtocols(host), ran };
    if (streamMuxer != null && role === "dialer") {
      const detail = `the security handshake already selected the muxer ${streamMuxer.protocol}`;
      throw new NegotiationError("Unexpected", session, detail);
    }
    // A dialer that runs the check does not offer a muxer inside the handshake
    // (spec section 6.2).
    const verified = streamMuxer == null && await runNegotiation(connection, session, options);
    if (!verified && host.required) {
      throw new NegotiationError("Absent", session);
    }
    countNegotiation(host.guard, verified ? "verified" : "absent");
    return secured;
  } catch (error) {
    if (error instanceof NegotiationError) {
      refuseNegotiation(host.guard, error);
      // Close instead of reset, so that a list that was just sent still reaches
      // the peer. js-libp2p resets a connection that is open after an error.
      await connection.close({ signal: options?.signal }).catch(() => connection.abort(error));
      throw error;
    }
    const cause = error instanceof Error ? error : new Error(String(error));
    connection.abort(cause);
    throw new Error(`picr negotiation check with ${peer.toString()}: ${cause.message}`, { cause });
  }
}

/** Adds the check to `inner`. The pin store sees only sessions that pass it. */
class CheckedEncrypter extends GuardedEncrypter<unknown> implements Startable {
  readonly #host: Host;

  constructor(inner: ConnectionEncrypter<unknown>, host: Host) {
    const { protocol } = inner;
    const checked: ConnectionEncrypter<unknown> = {
      protocol,
      secureOutbound: async (connection, options) => {
        const secured = await inner.secureOutbound(connection, { ...options, skipStreamMuxerNegotiation: true });
        return negotiate(host, protocol, "dialer", secured, options);
      },
      secureInbound: async (connection, options) => {
        const secured = await inner.secureInbound(connection, options);
        return negotiate(host, protocol, "listener", secured, options);
      },
    };
    super(Object.assign(checked, {
      [serviceCapabilities]: Reflect.get(inner, serviceCapabilities),
      [serviceDependencies]: Reflect.get(inner, serviceDependencies),
    }), host.guard);
    this.#host = host;
    host.checked.add(this);
  }

  /** js-libp2p calls this when the node starts. An error here stops the node. */
  start(): void {
    try {
      // The listener's message is the longer one.
      encodeNegotiation("listener", ownProtocols(this.#host));
    } catch (error) {
      throw new Error(`picr negotiation check: ${(error as Error).message}`, { cause: error });
    }
  }

  stop(): void {}
}

/**
 * The `connectionEncrypters` of a js-libp2p node: TLS and then Noise, wrapped
 * by `guard`, with the negotiation check of spec/bp-c-libp2p.md.
 *
 * The check runs inside the secured channel. When both peers run it, they
 * refuse a connection if someone on the path changed their choice between TLS
 * and Noise, also on first contact. Peers without the check keep working. A
 * refusal is a `NegotiationError`.
 *
 * Use the result as the whole `connectionEncrypters` list. A node with another
 * encrypter does not start. The peers negotiate the muxer after the check and
 * not inside the security handshake.
 */
export function checkedEncrypters(
  guard: Guard,
  options: CheckedEncryptersOptions = {},
): Array<(components: SecurityComponents) => GuardedEncrypter<unknown>> {
  if (!(guard instanceof Guard)) {
    throw new TypeError("guard must be a Guard");
  }
  const { encrypters = [tls(), noise()], requireNegotiationCheck: required = false } = options;
  const checked = new WeakSet<object>();
  return encrypters.map((factory) => (components) => {
    const inner = factory(components);
    if (inner instanceof GuardedEncrypter) {
      throw new TypeError(`picr negotiation check: ${inner.protocol} already has a guard`);
    }
    // An attacker could steer both peers to plaintext and then forge the lists.
    if (inner.protocol === PLAINTEXT) {
      throw new Error(`picr negotiation check: ${inner.protocol} does not authenticate the peer`);
    }
    return new CheckedEncrypter(inner, { components, guard, required, checked });
  });
}
