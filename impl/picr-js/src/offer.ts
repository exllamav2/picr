import { MAX_PQ_LEVEL } from "./suite.ts";
import type { SuiteId } from "./suite.ts";
import { requireObject, requireU16, requireU8, requireUsize } from "./validation.ts";

export const PICR_VERSION = 2;
export const MAX_SUITES = 64;

export interface Offer {
  picrVersion: number;
  minPqLevel: number;
  suites: readonly SuiteId[];
}

export type OfferErrorKind =
  | "Truncated"
  | "TrailingBytes"
  | "UnsupportedVersion"
  | "NoSuites"
  | "TooManySuites"
  | "DuplicateSuite"
  | "MinPqLevelOutOfRange";

export class OfferError extends Error {
  readonly kind: OfferErrorKind;

  constructor(kind: OfferErrorKind, message: string) {
    super(message);
    this.name = new.target.name;
    this.kind = kind;
  }
}

export class OfferTruncatedError extends OfferError {
  constructor() {
    super("Truncated", "offer truncated");
  }
}

export class OfferTrailingBytesError extends OfferError {
  constructor() {
    super("TrailingBytes", "trailing bytes after offer");
  }
}

export class OfferUnsupportedVersionError extends OfferError {
  readonly version: number;

  constructor(version: number) {
    super("UnsupportedVersion", `unsupported PICR version ${version}`);
    this.version = version;
  }
}

export class OfferNoSuitesError extends OfferError {
  constructor() {
    super("NoSuites", "offer lists no suites");
  }
}

export class OfferTooManySuitesError extends OfferError {
  readonly count: number;

  constructor(count: number) {
    super("TooManySuites", `offer lists ${count} suites, more than ${MAX_SUITES}`);
    this.count = count;
  }
}

export class OfferDuplicateSuiteError extends OfferError {
  readonly suite: SuiteId;

  constructor(suite: SuiteId) {
    super("DuplicateSuite", `suite 0x${suite.toString(16).padStart(4, "0")} listed twice`);
    this.suite = suite;
  }
}

export class OfferMinPqLevelOutOfRangeError extends OfferError {
  readonly level: number;

  constructor(level: number) {
    super("MinPqLevelOutOfRange", `min_pq_level ${level} above ${MAX_PQ_LEVEL}`);
    this.level = level;
  }
}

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

export function validateOffer(offer: Offer): void {
  checkedOffer(offer);
}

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
