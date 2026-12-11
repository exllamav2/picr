import { MAX_PQ_LEVEL } from "./suite.ts";
import type { SuiteId } from "./suite.ts";
import { requireObject, requireU16, requireU8 } from "./validation.ts";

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

export function validateOffer(offer: Offer): void {
  requireObject("offer", offer);
  requireU16("picrVersion", offer.picrVersion);
  requireU8("minPqLevel", offer.minPqLevel);
  if (offer.picrVersion !== PICR_VERSION) {
    throw new OfferUnsupportedVersionError(offer.picrVersion);
  }
  if (offer.minPqLevel > MAX_PQ_LEVEL) {
    throw new OfferMinPqLevelOutOfRangeError(offer.minPqLevel);
  }
  if (!Array.isArray(offer.suites)) {
    throw new TypeError("suites must be an array");
  }
  if (offer.suites.length === 0) {
    throw new OfferNoSuitesError();
  }
  if (offer.suites.length > MAX_SUITES) {
    throw new OfferTooManySuitesError(offer.suites.length);
  }
  const seen = new Set<SuiteId>();
  for (let index = 0; index < offer.suites.length; index++) {
    const suite = offer.suites[index];
    requireU16(`suites[${index}]`, suite);
    if (seen.has(suite)) {
      throw new OfferDuplicateSuiteError(suite);
    }
    seen.add(suite);
  }
}

export function encodeOffer(offer: Offer): Uint8Array {
  requireObject("offer", offer);
  // Snapshot every caller field once so a getter cannot return one
  // value to validateOffer and a different value to the encoder.
  const suites = offer.suites;
  const snapshot: Offer = {
    picrVersion: offer.picrVersion,
    minPqLevel: offer.minPqLevel,
    suites: Array.isArray(suites) ? [...suites] : suites,
  };
  validateOffer(snapshot);
  const out = new Uint8Array(4 + 2 * snapshot.suites.length);
  out[0] = snapshot.picrVersion >>> 8;
  out[1] = snapshot.picrVersion & 0xff;
  out[2] = snapshot.minPqLevel;
  out[3] = snapshot.suites.length;
  for (let index = 0; index < snapshot.suites.length; index++) {
    const suite = snapshot.suites[index];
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

  bytes(count: number): Uint8Array {
    const end = this.#pos + count;
    if (end > this.#buf.length) {
      throw new OfferTruncatedError();
    }
    const out = this.#buf.subarray(this.#pos, end);
    this.#pos = end;
    return out;
  }

  u8(): number {
    return this.bytes(1)[0];
  }

  u16(): number {
    const bytes = this.bytes(2);
    return (bytes[0] << 8) | bytes[1];
  }
}

export function decodeOffer(buf: Uint8Array): Offer {
  if (!(buf instanceof Uint8Array)) {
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
  if (reader.pos !== buf.length) {
    throw new OfferTrailingBytesError();
  }
  const offer: Offer = { picrVersion, minPqLevel, suites };
  validateOffer(offer);
  return offer;
}
