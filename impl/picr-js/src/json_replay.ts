import {
  OfferDuplicateSuiteError,
  OfferError,
  OfferMinPqLevelOutOfRangeError,
  OfferTooManySuitesError,
  OfferUnsupportedVersionError,
  newOffer,
} from "./offer.ts";
import {
  InitiatorMalformedError,
  MismatchError,
  NegoError,
  ResponderMalformedError,
  verifyBinding,
} from "./nego.ts";
import type { AuditEvent, Finding, Outcome, PinStore } from "./pin.ts";
import { Session } from "./session.ts";
import type { SuiteId, SuiteRegistry } from "./suite.ts";

export type JsonValue =
  | null
  | boolean
  | number
  | bigint
  | string
  | JsonValue[]
  | { [key: string]: JsonValue };

const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);
const MIN_SAFE_BIGINT = -MAX_SAFE_BIGINT;

class JsonParser {
  readonly #text: string;
  #pos = 0;

  constructor(text: string) {
    this.#text = text;
  }

  parse(): JsonValue {
    this.#space();
    const value = this.#value();
    this.#space();
    if (this.#pos !== this.#text.length) {
      this.#fail("trailing characters");
    }
    return value;
  }

  #fail(message: string): never {
    throw new SyntaxError(`${message} at JSON offset ${this.#pos}`);
  }

  #space(): void {
    while (this.#pos < this.#text.length) {
      const ch = this.#text[this.#pos];
      if (ch !== " " && ch !== "\t" && ch !== "\n" && ch !== "\r") {
        return;
      }
      this.#pos++;
    }
  }

  #value(): JsonValue {
    if (this.#pos >= this.#text.length) {
      this.#fail("unexpected end of input");
    }
    const ch = this.#text[this.#pos];
    if (ch === "n") {
      this.#literal("null");
      return null;
    }
    if (ch === "t") {
      this.#literal("true");
      return true;
    }
    if (ch === "f") {
      this.#literal("false");
      return false;
    }
    if (ch === "\"") {
      return this.#string();
    }
    if (ch === "[") {
      return this.#array();
    }
    if (ch === "{") {
      return this.#object();
    }
    if (ch === "-" || (ch >= "0" && ch <= "9")) {
      return this.#number();
    }
    this.#fail("unexpected character");
  }

  #literal(text: string): void {
    if (!this.#text.startsWith(text, this.#pos)) {
      this.#fail(`expected ${text}`);
    }
    this.#pos += text.length;
  }

  #string(): string {
    if (this.#text[this.#pos] !== "\"") {
      this.#fail("expected string");
    }
    this.#pos++;
    let out = "";
    while (this.#pos < this.#text.length) {
      const code = this.#text.charCodeAt(this.#pos);
      if (code === 0x22) {
        this.#pos++;
        return out;
      }
      if (code < 0x20) {
        this.#fail("control character in string");
      }
      if (code !== 0x5c) {
        out += this.#text[this.#pos];
        this.#pos++;
        continue;
      }
      this.#pos++;
      if (this.#pos >= this.#text.length) {
        this.#fail("unterminated escape");
      }
      const escape = this.#text[this.#pos++];
      if (escape === "\"" || escape === "\\" || escape === "/") {
        out += escape;
      } else if (escape === "b") {
        out += "\b";
      } else if (escape === "f") {
        out += "\f";
      } else if (escape === "n") {
        out += "\n";
      } else if (escape === "r") {
        out += "\r";
      } else if (escape === "t") {
        out += "\t";
      } else if (escape === "u") {
        out += this.#unicodeEscape();
      } else {
        this.#fail("bad string escape");
      }
    }
    this.#fail("unterminated string");
  }

  #hex4(): number {
    if (this.#pos + 4 > this.#text.length) {
      this.#fail("short unicode escape");
    }
    let value = 0;
    for (let index = 0; index < 4; index++) {
      const code = this.#text.charCodeAt(this.#pos++);
      let digit: number;
      if (code >= 0x30 && code <= 0x39) {
        digit = code - 0x30;
      } else if (code >= 0x41 && code <= 0x46) {
        digit = code - 0x41 + 10;
      } else if (code >= 0x61 && code <= 0x66) {
        digit = code - 0x61 + 10;
      } else {
        this.#fail("bad unicode escape");
      }
      value = value * 16 + digit;
    }
    return value;
  }

  #unicodeEscape(): string {
    const first = this.#hex4();
    if (first < 0xd800 || first > 0xdbff) {
      return String.fromCharCode(first);
    }
    const save = this.#pos;
    if (this.#text[this.#pos] === "\\" && this.#text[this.#pos + 1] === "u") {
      this.#pos += 2;
      const second = this.#hex4();
      if (second >= 0xdc00 && second <= 0xdfff) {
        const codepoint = 0x10000 + ((first - 0xd800) << 10) + second - 0xdc00;
        return String.fromCodePoint(codepoint);
      }
    }
    this.#pos = save;
    return String.fromCharCode(first);
  }

  #array(): JsonValue[] {
    this.#pos++;
    const out: JsonValue[] = [];
    this.#space();
    if (this.#text[this.#pos] === "]") {
      this.#pos++;
      return out;
    }
    while (true) {
      this.#space();
      out.push(this.#value());
      this.#space();
      const ch = this.#text[this.#pos];
      if (ch === "]") {
        this.#pos++;
        return out;
      }
      if (ch !== ",") {
        this.#fail("expected comma or end of array");
      }
      this.#pos++;
    }
  }

  #object(): { [key: string]: JsonValue } {
    this.#pos++;
    const out: { [key: string]: JsonValue } = Object.create(null);
    this.#space();
    if (this.#text[this.#pos] === "}") {
      this.#pos++;
      return out;
    }
    while (true) {
      this.#space();
      if (this.#text[this.#pos] !== "\"") {
        this.#fail("expected object key");
      }
      const key = this.#string();
      this.#space();
      if (this.#text[this.#pos] !== ":") {
        this.#fail("expected colon");
      }
      this.#pos++;
      this.#space();
      out[key] = this.#value();
      this.#space();
      const ch = this.#text[this.#pos];
      if (ch === "}") {
        this.#pos++;
        return out;
      }
      if (ch !== ",") {
        this.#fail("expected comma or end of object");
      }
      this.#pos++;
    }
  }

  #number(): number | bigint {
    const start = this.#pos;
    if (this.#text[this.#pos] === "-") {
      this.#pos++;
    }
    if (this.#text[this.#pos] === "0") {
      this.#pos++;
    } else if (this.#text[this.#pos] >= "1" && this.#text[this.#pos] <= "9") {
      while (this.#text[this.#pos] >= "0" && this.#text[this.#pos] <= "9") {
        this.#pos++;
      }
    } else {
      this.#fail("bad number");
    }
    // Vector and trace fields are integers. A decimal or exponent parsed
    // through Number can round to a different, apparently valid u64.
    const suffix = this.#text[this.#pos];
    if (suffix === "." || suffix === "e" || suffix === "E") {
      this.#fail("expected an integer token");
    }
    const text = this.#text.slice(start, this.#pos);
    const exact = BigInt(text);
    if (exact <= MAX_SAFE_BIGINT && exact >= MIN_SAFE_BIGINT) {
      return Number(exact);
    }
    return exact;
  }
}

export function parseJsonExact(text: string): JsonValue {
  return new JsonParser(text).parse();
}

export function cloneJson(value: JsonValue): JsonValue {
  if (Array.isArray(value)) {
    return value.map((item) => cloneJson(item));
  }
  if (value !== null && typeof value === "object") {
    const out: { [key: string]: JsonValue } = Object.create(null);
    for (const [key, item] of Object.entries(value)) {
      out[key] = cloneJson(item);
    }
    return out;
  }
  return value;
}

export function normalizeJsonNumbers(value: JsonValue): JsonValue {
  if (typeof value === "number" && Number.isInteger(value)) {
    return BigInt(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => normalizeJsonNumbers(item));
  }
  if (value !== null && typeof value === "object") {
    const out: { [key: string]: JsonValue } = Object.create(null);
    for (const [key, item] of Object.entries(value)) {
      out[key] = normalizeJsonNumbers(item);
    }
    return out;
  }
  return value;
}

export function jsonDeepEqual(left: JsonValue, right: JsonValue): boolean {
  const a = normalizeJsonNumbers(left);
  const b = normalizeJsonNumbers(right);
  if (typeof a === "bigint" || typeof b === "bigint") {
    return a === b;
  }
  if (typeof a === "number" || typeof b === "number") {
    return typeof a === "number" && typeof b === "number" && Object.is(a, b);
  }
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) {
      return false;
    }
    return a.every((item, index) => jsonDeepEqual(item, b[index]));
  }
  if (a !== null && typeof a === "object" && b !== null && typeof b === "object") {
    const aKeys = Object.keys(a);
    const bKeys = Object.keys(b);
    if (aKeys.length !== bKeys.length) {
      return false;
    }
    return aKeys.every((key) => Object.hasOwn(b, key) && jsonDeepEqual(a[key], b[key]));
  }
  return a === b;
}

export function stableStringifyJson(value: JsonValue): string {
  const normalized = normalizeJsonNumbers(value);
  if (normalized === null) {
    return "null";
  }
  if (typeof normalized === "boolean") {
    return normalized ? "true" : "false";
  }
  if (typeof normalized === "bigint") {
    return normalized.toString();
  }
  if (typeof normalized === "number") {
    if (!Number.isFinite(normalized)) {
      throw new TypeError("cannot stringify a non finite JSON number");
    }
    return JSON.stringify(normalized);
  }
  if (typeof normalized === "string") {
    return JSON.stringify(normalized);
  }
  if (Array.isArray(normalized)) {
    return `[${normalized.map((item) => stableStringifyJson(item)).join(",")}]`;
  }
  const entries = Object.entries(normalized).sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0));
  return `{${entries.map(([key, item]) => `${JSON.stringify(key)}:${stableStringifyJson(item)}`).join(",")}}`;
}

function jsonNumber(value: JsonValue | undefined): number | bigint {
  if (typeof value === "number" || typeof value === "bigint") {
    return value;
  }
  return 0;
}

function compareNumbers(left: number | bigint, right: number | bigint): number {
  const a = typeof left === "number" && Number.isInteger(left) ? BigInt(left) : left;
  const b = typeof right === "number" && Number.isInteger(right) ? BigInt(right) : right;
  if (typeof a === "bigint" && typeof b === "bigint") {
    return a < b ? -1 : a > b ? 1 : 0;
  }
  return a < b ? -1 : a > b ? 1 : 0;
}

function compareStrings(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

function compareBooleans(left: boolean, right: boolean): number {
  return left === right ? 0 : left ? 1 : -1;
}

function isObject(value: JsonValue): value is { [key: string]: JsonValue } {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isExpiredEvent(value: JsonValue): boolean {
  return isObject(value) && value.kind === "Expired";
}

function compareExpiredEvents(left: JsonValue, right: JsonValue): number {
  if (!isObject(left) || !isObject(right)) {
    return 0;
  }
  const peer = compareStrings(String(left.peer ?? ""), String(right.peer ?? ""));
  if (peer !== 0) {
    return peer;
  }
  const time = compareNumbers(jsonNumber(left.time), jsonNumber(right.time));
  if (time !== 0) {
    return time;
  }
  const leftSuite = left.suite;
  const rightSuite = right.suite;
  const leftHasSuite = typeof leftSuite === "string";
  const rightHasSuite = typeof rightSuite === "string";
  if (leftHasSuite !== rightHasSuite) {
    return leftHasSuite ? 1 : -1;
  }
  if (leftHasSuite && rightHasSuite) {
    const suite = compareStrings(leftSuite as string, rightSuite as string);
    if (suite !== 0) {
      return suite;
    }
  }
  const verified = compareBooleans(left.binding_verified === true, right.binding_verified === true);
  if (verified !== 0) {
    return verified;
  }
  const level = compareNumbers(jsonNumber(left.level), jsonNumber(right.level));
  if (level !== 0) {
    return level;
  }
  return compareBooleans(left.binding === true, right.binding === true);
}

export function canonicalizeExpiredRuns(value: JsonValue): JsonValue {
  const root = cloneJson(value);
  if (!isObject(root) || !Array.isArray(root.events)) {
    return root;
  }
  const events = root.events;
  const out: JsonValue[] = [];
  let index = 0;
  while (index < events.length) {
    if (!isExpiredEvent(events[index])) {
      out.push(events[index]);
      index++;
      continue;
    }
    let end = index;
    while (end < events.length && isExpiredEvent(events[end])) {
      end++;
    }
    const run = events.slice(index, end);
    run.sort(compareExpiredEvents);
    for (const event of run) {
      out.push(event);
    }
    index = end;
  }
  root.events = out;
  return root;
}

export function compareJsonValues(want: JsonValue, actual: JsonValue): string | null {
  const canonicalWant = canonicalizeExpiredRuns(want);
  const canonicalActual = canonicalizeExpiredRuns(actual);
  if (jsonDeepEqual(canonicalWant, canonicalActual)) {
    return null;
  }
  return `got ${stableStringifyJson(canonicalActual)}, want ${stableStringifyJson(canonicalWant)}`;
}

export function suiteHex(suite: SuiteId): string {
  return `0x${suite.toString(16).padStart(4, "0")}`;
}

export function parseSuiteHex(value: string): SuiteId {
  if (!/^0x[0-9a-f]{4}$/.test(value)) {
    throw new Error(`bad suite id ${JSON.stringify(value)}`);
  }
  return Number.parseInt(value.slice(2), 16);
}

export function hexToBytes(hex: string): Uint8Array {
  if (!/^(?:[0-9a-f]{2})*$/.test(hex)) {
    throw new Error("bad lowercase hex byte string");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let index = 0; index < out.length; index++) {
    out[index] = Number.parseInt(hex.slice(2 * index, 2 * index + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function findingToJson(finding: Finding, out: { [key: string]: JsonValue }): void {
  out.finding = finding.kind;
  if (finding.kind === "BelowGlobalFloor") {
    out.floor = finding.floor;
    out.actual = finding.actual;
  } else if (finding.kind === "BelowStaticPin" || finding.kind === "SuiteWeakened") {
    out.pinned = finding.pinned;
    out.actual = finding.actual;
  } else if (finding.kind === "PostExpiryBelowPrior") {
    out.prior = finding.prior;
    out.actual = finding.actual;
  }
}

/** The session of a recorded `observe` step. */
export interface RecordedSession {
  session: Session;
  authenticated: boolean;
  /** The record claims a verified binding that no check can confirm. */
  droppedClaim: boolean;
}

/**
 * Read a recorded session. The JSON has separate fields, so it can claim a
 * verified binding for a missing suite or for one that `registry` does not
 * know. No `Session` can say that. Such a record becomes `Session.unbound`.
 */
export function recordedSession(value: JsonValue, registry: SuiteRegistry): RecordedSession {
  if (!isObject(value)) {
    throw new Error("session must be an object");
  }
  const { identity_authenticated: authenticated, binding_verified: claimed, unobservable = false } = value;
  if (typeof authenticated !== "boolean" || typeof claimed !== "boolean" || typeof unobservable !== "boolean") {
    throw new Error("session flags must be booleans");
  }
  // Session checks the type and the range of the time.
  const time = (typeof value.time === "number" ? BigInt(value.time) : value.time) as bigint;
  const suite = value.suite === null ? null : parseSuiteHex(value.suite as string);
  if (unobservable) {
    if (suite !== null || claimed) {
      throw new Error("an unobservable session has no suite and no binding");
    }
    return { session: Session.unobservable(time), authenticated, droppedClaim: false };
  }
  if (claimed && suite !== null && registry.pqLevel(suite) !== undefined) {
    const offer = newOffer(0, [suite]);
    const binding = verifyBinding(offer, offer, suite, registry);
    return { session: Session.bound(time, binding), authenticated, droppedClaim: false };
  }
  return { session: Session.unbound(time, suite), authenticated, droppedClaim: claimed };
}

export function observeRecorded(
  store: PinStore,
  peer: string,
  recorded: RecordedSession,
  registry: SuiteRegistry,
): Outcome {
  return recorded.authenticated
    ? store.observe(peer, recorded.session, registry)
    : store.observeUnauthenticated(peer, recorded.session, registry);
}

/** The recorded result of an `observe` step, without a dropped claim. */
export function recordedExpectation(expect: JsonValue, recorded: RecordedSession): JsonValue {
  if (!recorded.droppedClaim) {
    return expect;
  }
  const out = cloneJson(expect);
  if (!isObject(out) || !Array.isArray(out.events)) {
    throw new Error("an observe step must have expected events");
  }
  for (const event of out.events) {
    if (!isObject(event) || event.binding_verified !== true) {
      throw new Error("a dropped claim must be in every expected event");
    }
    event.binding_verified = false;
  }
  return out;
}

export function auditEventToJson(event: AuditEvent): { [key: string]: JsonValue } {
  const out: { [key: string]: JsonValue } = {
    peer: event.peer,
    time: event.time,
    suite: event.suite === null ? null : suiteHex(event.suite),
    binding_verified: event.bindingVerified,
  };
  const kind = event.kind;
  out.kind = kind.kind;
  if (kind.kind === "Finding") {
    findingToJson(kind.finding, out);
    out.action = kind.action;
  } else if (kind.kind === "Raised") {
    out.from = kind.from;
    out.to = kind.to;
  } else if (kind.kind === "SuiteChanged") {
    out.from = suiteHex(kind.from);
  } else if (kind.kind === "Expired" || kind.kind === "Reset") {
    out.level = kind.level;
    out.binding = kind.binding;
  }
  return out;
}

export function offerErrorToJson(error: unknown): { [key: string]: JsonValue } {
  if (!(error instanceof OfferError)) {
    throw new TypeError("not an OfferError");
  }
  const out: { [key: string]: JsonValue } = { kind: error.kind };
  if (error instanceof OfferUnsupportedVersionError) {
    out.version = error.version;
  } else if (error instanceof OfferTooManySuitesError) {
    out.count = error.count;
  } else if (error instanceof OfferDuplicateSuiteError) {
    out.suite = suiteHex(error.suite);
  } else if (error instanceof OfferMinPqLevelOutOfRangeError) {
    out.level = error.level;
  }
  return out;
}

export function negoErrorToJson(error: unknown): { [key: string]: JsonValue } {
  if (!(error instanceof NegoError)) {
    throw new TypeError("not a NegoError");
  }
  const out: { [key: string]: JsonValue } = { kind: error.kind };
  if (error instanceof MismatchError) {
    out.expected = suiteHex(error.expected);
    out.actual = suiteHex(error.actual);
  } else if (error instanceof InitiatorMalformedError || error instanceof ResponderMalformedError) {
    out.error = offerErrorToJson(error.error);
  }
  return out;
}
