import { GROUP } from "picr-js";
import type { SuiteId } from "picr-js";
import type { SecuredConnection } from "@libp2p/interface";

/** The protocol id of plain Noise, which always runs X25519. */
export const NOISE_PROTOCOL = "/noise";
/** The protocol id of TLS. */
export const TLS_PROTOCOL = "/tls/1.0.0";
/**
 * The protocol ids of Noise with X25519 and ML-KEM-768 that the default mapper
 * knows.
 */
export const HYBRID_NOISE_PROTOCOLS = Object.freeze([
  "/noise-mlkem768-hfs/0.1.0",
] as const);

/**
 * Returned by a mapper when the runtime does not report the group for this
 * session at all (for example, the inbound TLS side on Node 26). This is not
 * an unknown suite: the guard reports the session as unobservable, which
 * leaves the learned record alone. A reported but unrecognised name is
 * still `null`, an unknown suite.
 */
export const UNOBSERVABLE = "unobservable" as const;
/** The type of `UNOBSERVABLE`. */
export type UnobservableSuite = typeof UNOBSERVABLE;

/**
 * Says which suite secured a connection: the suite, `null` when the transport did
 * not report one that the mapper knows (it counts as level 0), or `UNOBSERVABLE`
 * when this transport can never say. It must name the suite that really ran. A
 * stronger one would teach the guard a wrong pin.
 */
export type SuiteMapper = (
  protocol: string,
  secured: SecuredConnection<unknown>,
) => SuiteId | null | UnobservableSuite;

const tlsGroups = new Map<string, SuiteId>([
  ["ffdhe2048", 0x0100],
  ["ffdhe3072", 0x0101],
  ["ffdhe4096", 0x0102],
  ["ffdhe6144", 0x0103],
  ["ffdhe8192", 0x0104],
  ["secp256r1", GROUP.SECP256R1],
  ["prime256v1", GROUP.SECP256R1],
  ["secp384r1", GROUP.SECP384R1],
  ["secp521r1", GROUP.SECP521R1],
  ["x25519", GROUP.X25519],
  ["X25519", GROUP.X25519],
  ["x448", GROUP.X448],
  ["X448", GROUP.X448],
  ["brainpoolP256r1tls13", 0x001f],
  ["brainpoolP384r1tls13", 0x0020],
  ["brainpoolP512r1tls13", 0x0021],
  ["curveSM2", 0x0029],
  ["MLKEM512", GROUP.MLKEM512],
  ["mlkem512", GROUP.MLKEM512],
  ["MLKEM768", GROUP.MLKEM768],
  ["mlkem768", GROUP.MLKEM768],
  ["MLKEM1024", GROUP.MLKEM1024],
  ["mlkem1024", GROUP.MLKEM1024],
  ["SecP256r1MLKEM512", 0x11e9],
  ["secp256r1MLKEM512", 0x11e9],
  ["secp256r1mlkem512", 0x11e9],
  ["MLKEM512X25519", 0x11ea],
  ["mlkem512x25519", 0x11ea],
  ["SecP256r1MLKEM768", GROUP.SECP256R1_MLKEM768],
  ["secp256r1MLKEM768", GROUP.SECP256R1_MLKEM768],
  ["secp256r1mlkem768", GROUP.SECP256R1_MLKEM768],
  ["X25519MLKEM768", GROUP.X25519_MLKEM768],
  ["x25519mlkem768", GROUP.X25519_MLKEM768],
  ["SecP384r1MLKEM1024", GROUP.SECP384R1_MLKEM1024],
  ["secp384r1MLKEM1024", GROUP.SECP384R1_MLKEM1024],
  ["secp384r1mlkem1024", GROUP.SECP384R1_MLKEM1024],
  ["curveSM2MLKEM768", 0x11ee],
  ["curvesm2mlkem768", 0x11ee],
  ["MLKEM1024X448", 0x11ef],
  ["mlkem1024x448", 0x11ef],
]);

/**
 * The names that Node and OpenSSL have for TLS groups. This is a copy: a change to
 * it does not reach the guard.
 */
export const TLS_GROUP_NAME_TO_SUITE: ReadonlyMap<string, SuiteId> = new Map(tlsGroups);

interface EphemeralKeyInfoLike {
  name?: unknown;
  type?: unknown;
  size?: unknown;
}

interface TLSSocketLike {
  getNegotiatedGroup?: () => unknown;
  getEphemeralKeyInfo?: () => EphemeralKeyInfoLike | null | undefined;
}

/**
 * The suite of a TLS group, or `null` for a name that is not in
 * `TLS_GROUP_NAME_TO_SUITE`.
 */
export function tlsGroupNameToSuite(name: unknown): SuiteId | null {
  if (typeof name !== "string") {
    return null;
  }
  return tlsGroups.get(name) ?? null;
}

function asTLSSocket(value: unknown): TLSSocketLike | null {
  if (value === null || (typeof value !== "object" && typeof value !== "function")) {
    return null;
  }
  return value as TLSSocketLike;
}

/** RFC 7919 finite-field groups, as Node reports them: `{ type: "DH", size }`. */
const FFDHE_BY_SIZE: ReadonlyMap<number, SuiteId> = new Map<number, SuiteId>([
  [2048, 0x0100],
  [3072, 0x0101],
  [4096, 0x0102],
  [6144, 0x0103],
  [8192, 0x0104],
]);

/** A numeric group report is a 16-bit TLS group codepoint, used as the suite. */
function tlsGroupNumberToSuite(value: number): SuiteId | null {
  return Number.isInteger(value) && !Object.is(value, -0) && value >= 0 && value <= 0xffff ? value : null;
}

/**
 * Read the negotiated TLS group of one connection.
 *
 * Returns `UNOBSERVABLE` only when the runtime cannot report a group for
 * this connection at all: there is no TLS socket, the socket has no
 * reporting method, a reporting method throws, or `getEphemeralKeyInfo`
 * returns `null` or `undefined` (Node 26 returns `null` on every server-side
 * socket, so inbound TLS is unobservable).
 *
 * Any value reported by `getNegotiatedGroup` or any object returned by
 * `getEphemeralKeyInfo` is a report from the TLS stack, so the result is a
 * suite or `null` (an unknown reported suite, level 0), never `UNOBSERVABLE`.
 * A numeric `getNegotiatedGroup` value in 0..0xffff is the codepoint itself.
 * A throwing property read on the `getEphemeralKeyInfo` result is a
 * reported-but-unreadable group, so it is `null` too. This matters because
 * the remote side chooses the group: Node reports a finite-field group as
 * `{ type: "DH", size }` with no name, and a non-ephemeral (PSK-only)
 * exchange as `{}`. Treating those as unobservable would let the remote
 * side dodge a learned pin by picking such a group.
 */
export function tlsGroupSuite(secured: SecuredConnection<unknown>): SuiteId | null | UnobservableSuite {
  let socket: TLSSocketLike | null = null;
  try {
    const carrier = secured.connection as unknown as { socket?: unknown };
    socket = asTLSSocket(carrier.socket);
  } catch {
    return UNOBSERVABLE;
  }
  if (socket === null) {
    return UNOBSERVABLE;
  }

  // Not in Node 26; used if a later runtime adds it.
  let negotiated: unknown;
  try {
    const getGroup = socket.getNegotiatedGroup;
    if (typeof getGroup === "function") {
      negotiated = getGroup.call(socket);
    }
  } catch {
    // Try the older reporting API when this method is unavailable.
  }
  if (typeof negotiated === "string") {
    return tlsGroupNameToSuite(negotiated);
  }
  if (typeof negotiated === "number") {
    return tlsGroupNumberToSuite(negotiated);
  }
  // Any other reported value (object, boolean, ...) is still a report.
  if (negotiated !== undefined && negotiated !== null) {
    return null;
  }

  let info: EphemeralKeyInfoLike | null | undefined;
  try {
    const getInfo = socket.getEphemeralKeyInfo;
    if (typeof getInfo !== "function") {
      return UNOBSERVABLE;
    }
    info = getInfo.call(socket);
  } catch {
    return UNOBSERVABLE;
  }
  if (info === null || info === undefined) {
    return UNOBSERVABLE;
  }
  if (typeof info !== "object") {
    return null;
  }
  try {
    const name = info.name;
    if (typeof name === "string") {
      return tlsGroupNameToSuite(name);
    }
    if (info.type === "DH") {
      const size = info.size;
      return typeof size === "number" ? FFDHE_BY_SIZE.get(size) ?? null : null;
    }
    return null;
  } catch {
    // A throwing getter on a reported object is still a report, not silence.
    return null;
  }
}

/**
 * Default js-libp2p security protocol mapping. Plain Noise is classical
 * X25519. Only the spec-draft /noise-mlkem768-hfs/0.1.0 id denotes X25519
 * plus ML-KEM-768; the unsettled 0.2.0 and 0.3.0 draft ids are unknown. TLS
 * uses the group negotiated by the individual connection when the runtime can
 * report it.
 */
export function defaultSuiteMapper(
  protocol: string,
  secured: SecuredConnection<unknown>,
): SuiteId | null | UnobservableSuite {
  if (protocol === NOISE_PROTOCOL) {
    return GROUP.X25519;
  }
  if ((HYBRID_NOISE_PROTOCOLS as readonly string[]).includes(protocol)) {
    return GROUP.X25519_MLKEM768;
  }
  if (protocol === TLS_PROTOCOL) {
    return tlsGroupSuite(secured);
  }
  return null;
}
