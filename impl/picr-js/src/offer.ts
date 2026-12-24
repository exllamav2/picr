import { MAX_PQ_LEVEL } from "./suite.ts";
import type { SuiteId } from "./suite.ts";
import { requireObject, requireU16, requireU8, requireUsize } from "./validation.ts";

/** The PICR version that this package writes and accepts. */
export const PICR_VERSION = 2;
/** The most suites that one offer can have. */
export const MAX_SUITES = 64;

/** What one peer offers for a handshake. */
export interface Offer {
  /** `PICR_VERSION` in every valid offer. */
  picrVersion: number;
  /** This peer accepts no suite below this level (0 to 5). */
  minPqLevel: number;
  /** In the order of preference, the best one first. */
  suites: readonly SuiteId[];
}

/** The `kind` of an `OfferError`. */
export type OfferErrorKind =
  | "Truncated"
  | "TrailingBytes"
  | "UnsupportedVersion"
  | "NoSuites"
  | "TooManySuites"
  | "DuplicateSuite"
  | "MinPqLevelOutOfRange";

/** Why an offer is not valid. */
export class OfferError extends Error {
  readonly kind: OfferErrorKind;

  constructor(kind: OfferErrorKind, message: string) {
    super(message);
    this.name = new.target.name;
    this.kind = kind;
  }
}

/** The bytes end before the offer does. */
export class OfferTruncatedError extends OfferError {
  constructor() {
    super("Truncated", "offer truncated");
  }
}

/** Bytes follow the last suite. */
export class OfferTrailingBytesError extends OfferError {
  constructor() {
    super("TrailingBytes", "trailing bytes after offer");
  }
}

/** The offer has this version instead of `PICR_VERSION`. */
export class OfferUnsupportedVersionError extends OfferError {
  readonly version: number;

  constructor(version: number) {
    super("UnsupportedVersion", `unsupported PICR version ${version}`);
    this.version = version;
  }
}

/** The offer lists no suite. */
export class OfferNoSuitesError extends OfferError {
  constructor() {
    super("NoSuites", "offer lists no suites");
  }
}

/** The offer lists this many suites, more than `MAX_SUITES`. */
export class OfferTooManySuitesError extends OfferError {
  readonly count: number;

  constructor(count: number) {
    super("TooManySuites", `offer lists ${count} suites, more than ${MAX_SUITES}`);
    this.count = count;
  }
}

/** The offer lists this suite twice. */
export class OfferDuplicateSuiteError extends OfferError {
  readonly suite: SuiteId;

  constructor(suite: SuiteId) {
    super("DuplicateSuite", `suite 0x${suite.toString(16).padStart(4, "0")} listed twice`);
    this.suite = suite;
  }
}

/** The minimum level is this one, above `MAX_PQ_LEVEL`. */
export class OfferMinPqLevelOutOfRangeError extends OfferError {
  readonly level: number;

  constructor(level: number) {
    super("MinPqLevelOutOfRange", `min_pq_level ${level} above ${MAX_PQ_LEVEL}`);
    this.level = level;
  }
}

/**
 * An offer of the current version. `validateOffer` and `encodeOffer` check it, this
 * function does not.
 */
export function newOffer(minPqLevel: number, suites: readonly SuiteId[]): Offer {
  return {
    picrVersion: PICR_VERSION,
    minPqLevel,
    suites: [...suites],
  };
}

// Shared internally by validation, encoding and negotiation. Never read a
// caller's version, floor or suite a second time after checking it.
export function checkedOffer(offer: Offer): Offer {
  requireObject("offer", offer);
  const { picrVersion, minPqLevel, suites } = offer;
  requireU16("picrVersion", picrVersion);
  requireU8("minPqLevel", minPqLevel);
  if (picrVersion !== PICR_VERSION) {
    throw new OfferUnsupportedVersionError(picrVersion);
  }
  if (minPqLevel > MAX_PQ_LEVEL) {
    throw new OfferMinPqLevelOutOfRangeError(minPqLevel);
  }
  if (!Array.isArray(suites)) {
    throw new TypeError("suites must be an array");
  }
  const count = suites.length;
  requireUsize("suites.length", count);
  if (count === 0) {
    throw new OfferNoSuitesError();
  }
  if (count > MAX_SUITES) {
    throw new OfferTooManySuitesError(count);
  }
  const seen = new Set<SuiteId>();
  for (let index = 0; index < count; index++) {
    const suite = suites[index];
    requireU16(`suites[${index}]`, suite);
    if (seen.has(suite)) {
      throw new OfferDuplicateSuiteError(suite);
    }
    seen.add(suite);
  }
  return { picrVersion, minPqLevel, suites: [...seen] };
}

/**
 * Throws an `OfferError` if the offer is not valid. An unknown suite is allowed: a
 * newer peer can offer suites that this one has never heard of, and those are
 * never selected.
 */
export function validateOffer(offer: Offer): void {
  checkedOffer(offer);
}

/** The bytes of an offer. Throws an `OfferError` if the offer is not valid. */
export function encodeOffer(offer: Offer): Uint8Array {
  const snapshot = checkedOffer(offer);
  const out = new Uint8Array(4 + 2 * snapshot.suites.length);
  out[0] = snapshot.picrVersion >>> 8;
  out[1] = snapshot.picrVersion & 0xff;
  out[2] = snapshot.minPqLevel;
  out[3] = snapshot.suites.length;
  for (const [index, suite] of snapshot.suites.entries()) {
    const offset = 4 + 2 * index;
    out[offset] = suite >>> 8;
    out[offset + 1] = suite & 0xff;
  }
  return out;
}

class Reader {
  readonly #buf: Uint8Array;
  #pos = 0;

  constructor(buf: Uint8Array) {
    this.#buf = buf;
  }

  get pos(): number {
    return this.#pos;
  }

  u8(): number {
    const byte = this.#buf[this.#pos++];
    if (byte === undefined) {
      throw new OfferTruncatedError();
    }
    return byte;
  }

  u16(): number {
    return (this.u8() << 8) | this.u8();
  }
}

// The intrinsic getter uses the typed array's internal name across realms.
// Calling it directly ignores a caller-supplied Symbol.toStringTag.
const typedArrayName = Object.getOwnPropertyDescriptor(
  Object.getPrototypeOf(Uint8Array.prototype), Symbol.toStringTag,
)!.get!;

/**
 * Read an offer and check it. Throws an `OfferError` if the bytes are not exactly
 * one valid offer. The host must then close the connection, whatever its policy
 * says.
 */
export function decodeOffer(buf: Uint8Array): Offer {
  if (!ArrayBuffer.isView(buf) || typedArrayName.call(buf) !== "Uint8Array") {
    throw new TypeError("offer bytes must be a Uint8Array");
  }
  const reader = new Reader(buf);
  const picrVersion = reader.u16();
  const minPqLevel = reader.u8();
  const count = reader.u8();
  if (count > MAX_SUITES) {
    throw new OfferTooManySuitesError(count);
  }
  const suites: SuiteId[] = [];
  for (let index = 0; index < count; index++) {
    suites.push(reader.u16());
  }
  // An own length property can shadow the array length, but numeric
  // element access on a genuine typed array uses its actual bounds.
  if (buf[reader.pos] !== undefined) {
    throw new OfferTrailingBytesError();
  }
  const offer: Offer = { picrVersion, minPqLevel, suites };
  validateOffer(offer);
  return offer;
}
