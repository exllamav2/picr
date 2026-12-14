import { GROUP } from "picr-js";
import type { SuiteId } from "picr-js";
import type { SecuredConnection } from "@libp2p/interface";

export const NOISE_PROTOCOL = "/noise";
export const TLS_PROTOCOL = "/tls/1.0.0";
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
export type UnobservableSuite = typeof UNOBSERVABLE;

export type SuiteMapper = (
  protocol: string,
  secured: SecuredConnection<unknown>,
) => SuiteId | null | UnobservableSuite;

export const TLS_GROUP_NAME_TO_SUITE: ReadonlyMap<string, SuiteId> = new Map<string, SuiteId>([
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

interface EphemeralKeyInfoLike {
  name?: unknown;
}

interface TLSSocketLike {
  getNegotiatedGroup?: () => unknown;
  getEphemeralKeyInfo?: () => EphemeralKeyInfoLike | null | undefined;
}

export function tlsGroupNameToSuite(name: unknown): SuiteId | null {
  if (typeof name !== "string") {
    return null;
  }
  return TLS_GROUP_NAME_TO_SUITE.get(name) ?? null;
}

function asTLSSocket(value: unknown): TLSSocketLike | null {
  if (value === null || (typeof value !== "object" && typeof value !== "function")) {
    return null;
  }
  return value as TLSSocketLike;
}

/**
 * Read the negotiated TLS group from the private socket field emitted by
 * @libp2p/tls 3.1.17. This is a prototype-only access path. On Node 26 the
 * public getEphemeralKeyInfo method reports a group only for the TLS client,
 * so inbound TLS sessions usually report no group and return UNOBSERVABLE.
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

  let groupName: unknown;
  if (typeof socket.getNegotiatedGroup === "function") {
    try {
      groupName = socket.getNegotiatedGroup();
    } catch {
      groupName = undefined;
    }
  }
  if (groupName == null && typeof socket.getEphemeralKeyInfo === "function") {
    try {
      groupName = socket.getEphemeralKeyInfo()?.name;
    } catch {
      groupName = undefined;
    }
  }
  if (groupName == null) {
    return UNOBSERVABLE;
  }
  return tlsGroupNameToSuite(groupName);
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
