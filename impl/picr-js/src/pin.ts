import { copyPolicy } from "./inputs.ts";
import { MAX_PQ_LEVEL, SuiteRegistry } from "./suite.ts";
import type { SuiteId } from "./suite.ts";
import {
  U64_MAX,
  requireBool,
  requireObject,
  requireString,
  requireU64,
  requireU8,
  requireU16,
  requireUsize,
  saturatingAddU64,
  saturatingSubU64,
} from "./validation.ts";

export type Time = bigint;

export const DAY = 86_400n;

export const Action = Object.freeze({
  Log: "Log",
  Refuse: "Refuse",
} as const);
export type Action = (typeof Action)[keyof typeof Action];

export const Verdict = Object.freeze({
  Accept: "Accept",
  Refuse: "Refuse",
} as const);
export type Verdict = (typeof Verdict)[keyof typeof Verdict];

export class ConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = new.target.name;
  }
}

export class InvalidActionError extends ConfigError {
  readonly field: string;
  readonly action: unknown;

  constructor(field: string, action: unknown) {
    super(`${field} must be Action.Log or Action.Refuse`);
    this.field = field;
    this.action = action;
  }
}

export class GlobalMinAboveMaxError extends ConfigError {
  readonly level: number;

  constructor(level: number) {
    super(`global_min_pq_level ${level} above ${MAX_PQ_LEVEL}`);
    this.level = level;
  }
}

export class StaticPinAboveMaxError extends ConfigError {
  readonly level: number;

  constructor(level: number) {
    super(`static pin level ${level} above ${MAX_PQ_LEVEL}`);
    this.level = level;
  }
}

export class ZeroMaxAgeError extends ConfigError {
  constructor() {
    super("max_age must be above zero");
  }
}

export class ZeroCapacityError extends ConfigError {
  constructor() {
    super("capacity must be above zero");
  }
}

export interface PinPolicy {
  globalMinPqLevel: number;
  onWeakened: Action;
  onBindingLost: Action;
  onUnknownSuite: Action;
  maxAge: Time;
  capacity: number;
}

export function defaultPinPolicy(): PinPolicy {
  return {
    globalMinPqLevel: 0,
    onWeakened: Action.Refuse,
    onBindingLost: Action.Log,
    onUnknownSuite: Action.Log,
    maxAge: 180n * DAY,
    capacity: 100_000,
  };
}

/**
 * The enforcing policy. This is exactly the reference default: a live
 * pinned-peer weakening refuses, while unknown-suite and binding-loss
 * findings are logged.
 */
export function enforce(): PinPolicy {
  return defaultPinPolicy();
}

/**
 * The report-only policy: a live pinned-peer weakening is logged and
 * accepted instead of refused. Every other field keeps the reference
 * default, so global floors and static pins still refuse.
 */
export function reportOnly(): PinPolicy {
  return { ...defaultPinPolicy(), onWeakened: Action.Log };
}

function requireAction(field: string, action: unknown): asserts action is Action {
  if (action !== Action.Log && action !== Action.Refuse) {
    throw new InvalidActionError(field, action);
  }
}

function checkedPolicy(input: PinPolicy): PinPolicy {
  const policy = copyPolicy(input);
  requireU8("globalMinPqLevel", policy.globalMinPqLevel);
  requireAction("onWeakened", policy.onWeakened);
  requireAction("onBindingLost", policy.onBindingLost);
  requireAction("onUnknownSuite", policy.onUnknownSuite);
  requireU64("maxAge", policy.maxAge);
  requireUsize("capacity", policy.capacity);
  if (policy.globalMinPqLevel > MAX_PQ_LEVEL) {
    throw new GlobalMinAboveMaxError(policy.globalMinPqLevel);
  }
  if (policy.maxAge === 0n) {
    throw new ZeroMaxAgeError();
  }
  if (policy.capacity === 0) {
    throw new ZeroCapacityError();
  }
  return policy;
}

export function validatePinPolicy(policy: PinPolicy): void {
  checkedPolicy(policy);
}

export interface Session {
  time: Time;
  identityAuthenticated: boolean;
  suite: SuiteId | null;
  bindingVerified: boolean;
  /**
   * The transport cannot report what ran for this session (for example a
   * TLS stack that hides the negotiated group on inbound sessions). Absent
   * means false. An unobservable session must carry `suite: null` and
   * `bindingVerified: false`. It is counted as level 0 for global floors and
   * static pins, but it never reads or writes the peer's learned record.
   */
  unobservable?: boolean;
}

function validateSession(session: Session): void {
  requireObject("session", session);
  requireU64("session.time", session.time);
  requireBool("session.identityAuthenticated", session.identityAuthenticated);
  if (session.suite !== null) {
    requireU16("session.suite", session.suite);
  }
  requireBool("session.bindingVerified", session.bindingVerified);
  if (session.unobservable !== undefined) {
    requireBool("session.unobservable", session.unobservable);
    if (session.unobservable && (session.suite !== null || session.bindingVerified)) {
      throw new TypeError("unobservable session must have a null suite and no binding claim");
    }
  }
}

export type Finding =
  | { kind: "BelowGlobalFloor"; floor: number; actual: number }
  | { kind: "BelowStaticPin"; pinned: number; actual: number }
  | { kind: "SuiteWeakened"; pinned: number; actual: number }
  | { kind: "SuiteUnknown" }
  | { kind: "BindingLost" }
  | { kind: "PostExpiryBelowPrior"; prior: number; actual: number }
  | { kind: "PostExpiryBindingLost" };

export type EventKind =
  | { kind: "Finding"; finding: Finding; action: Action }
  | { kind: "Raised"; from: number; to: number }
  | { kind: "BindingPinned" }
  | { kind: "SuiteChanged"; from: SuiteId }
  | { kind: "Expired"; level: number; binding: boolean }
  | { kind: "Reset"; level: number; binding: boolean }
  | { kind: "StoreFull" }
  | { kind: "Unauthenticated" }
  | { kind: "TransportUnobserved" };

export interface AuditEvent {
  peer: string;
  time: Time;
  suite: SuiteId | null;
  bindingVerified: boolean;
  kind: EventKind;
}

export interface Outcome {
  verdict: Verdict;
  events: AuditEvent[];
}

export interface Pin {
  level: number;
  binding: boolean;
  lastRefreshed: Time;
  // The suite that last vouched for the current level: the suite of the
  // most recent session that created or refreshed the pin. Audit data,
  // not a security fact: a session at the pin's level can be
  // attacker-influenced just like the level itself. Absent or null only
  // on a record restored without one.
  lastSuite?: SuiteId | null;
}

function validatePinRecord(pin: Pin): void {
  requireU8("pin.level", pin.level);
  requireBool("pin.binding", pin.binding);
  requireU64("pin.lastRefreshed", pin.lastRefreshed);
  if (pin.lastSuite !== undefined && pin.lastSuite !== null) {
    requireU16("pin.lastSuite", pin.lastSuite);
  }
}

function copyPin(pin: Pin): Pin {
  return {
    level: pin.level,
    binding: pin.binding,
    lastRefreshed: pin.lastRefreshed,
    lastSuite: pin.lastSuite ?? null,
  };
}

function isStale(policy: PinPolicy, pin: Pin, now: Time): boolean {
  return saturatingSubU64(now, pin.lastRefreshed) >= policy.maxAge;
}

function staleAt(policy: PinPolicy, pin: Pin): Time {
  return saturatingAddU64(pin.lastRefreshed, policy.maxAge);
}

function sessionEvent(peer: string, session: Session, kind: EventKind): AuditEvent {
  return {
    peer,
    time: session.time,
    suite: session.suite,
    bindingVerified: session.bindingVerified,
    kind,
  };
}

function maintenanceEvent(peer: string, now: Time, kind: EventKind): AuditEvent {
  return {
    peer,
    time: now,
    suite: null,
    bindingVerified: false,
    kind,
  };
}

function flag(out: Outcome, peer: string, session: Session, finding: Finding, action: Action): void {
  if (action === Action.Refuse) {
    out.verdict = Verdict.Refuse;
  }
  out.events.push(sessionEvent(peer, session, { kind: "Finding", finding, action }));
}

// Valid UTF-8 keys sort by Unicode scalar value. Native string comparison
// instead puts supplementary characters before U+E000 through U+FFFF.
function comparePeers(left: string, right: string): number {
  const limit = Math.min(left.length, right.length);
  for (let i = 0; i < limit; i++) {
    const difference = left.codePointAt(i)! - right.codePointAt(i)!;
    if (difference !== 0) return difference;
  }
  return left.length - right.length;
}

function requirePeer(peer: string): void {
  requireString("peer", peer);
}

function requireRegistry(registry: SuiteRegistry): void {
  if (!(registry instanceof SuiteRegistry)) {
    throw new TypeError("registry must be a SuiteRegistry");
  }
}

/** Serialize all calls on a store. An insertion can purge other peers. */
export class PinStore {
  readonly #policy: PinPolicy;
  readonly #pins = new Map<string, Pin>();
  readonly #staticPins = new Map<string, number>();
  #noStaleBefore: Time = U64_MAX;

  constructor(policy: PinPolicy) {
    this.#policy = checkedPolicy(policy);
  }

  policy(): PinPolicy {
    return { ...this.#policy };
  }

  setStaticPin(peer: string, level: number): void {
    requirePeer(peer);
    requireU8("static pin level", level);
    if (level > MAX_PQ_LEVEL) {
      throw new StaticPinAboveMaxError(level);
    }
    this.#staticPins.set(peer, level);
  }

  clearStaticPin(peer: string): void {
    requirePeer(peer);
    this.#staticPins.delete(peer);
  }

  observe(peer: string, session: Session, registry: SuiteRegistry): Outcome {
    requirePeer(peer);
    requireObject("session", session);
    // Snapshot the caller's session fields once so a getter cannot give
    // validateSession and the audit events different values.
    const { time, identityAuthenticated, suite, bindingVerified, unobservable = false } = session;
    const snapshot: Session = { time, identityAuthenticated, suite, bindingVerified, unobservable };
    validateSession(snapshot);
    requireRegistry(registry);
    const now = snapshot.time;
    const out: Outcome = { verdict: Verdict.Accept, events: [] };
    const known = snapshot.suite === null ? undefined : registry.pqLevel(snapshot.suite);
    const level = known ?? 0;
    const bound = snapshot.bindingVerified && known !== undefined;

    if (known === undefined) {
      flag(out, peer, snapshot, { kind: "SuiteUnknown" }, this.#policy.onUnknownSuite);
    }
    const floor = this.#policy.globalMinPqLevel;
    if (level < floor) {
      flag(out, peer, snapshot, { kind: "BelowGlobalFloor", floor, actual: level }, Action.Refuse);
    }
    if (!snapshot.identityAuthenticated) {
      out.events.push(sessionEvent(peer, snapshot, { kind: "Unauthenticated" }));
      return out;
    }

    const staticPin = this.#staticPins.get(peer);
    if (staticPin !== undefined && level < staticPin) {
      flag(out, peer, snapshot, { kind: "BelowStaticPin", pinned: staticPin, actual: level }, Action.Refuse);
    }

    // A session the transport cannot observe carries no evidence about this
    // peer. Global findings above still apply (the suite is unknown and
    // floors still refuse), and a static pin is a host-asserted floor the
    // session cannot waive. But nothing was measured, so the learned record
    // is neither read nor written: no weaken or binding-lost finding, no
    // refresh, and no lazy expiry.
    if (snapshot.unobservable === true) {
      out.events.push(sessionEvent(peer, snapshot, { kind: "TransportUnobserved" }));
      return out;
    }

    const existing = this.#pins.get(peer);
    const record = existing === undefined ? undefined : copyPin(existing);
    const stale = record !== undefined && isStale(this.#policy, record, now);
    if (record !== undefined) {
      if (stale) {
        out.events.push(sessionEvent(peer, snapshot, {
          kind: "Expired",
          level: record.level,
          binding: record.binding,
        }));
        if (!bound && level < record.level) {
          flag(out, peer, snapshot, {
            kind: "PostExpiryBelowPrior",
            prior: record.level,
            actual: level,
          }, Action.Log);
        }
        if (record.binding && !bound) {
          flag(out, peer, snapshot, { kind: "PostExpiryBindingLost" }, Action.Log);
        }
      } else {
        if (!bound && level < record.level) {
          flag(out, peer, snapshot, {
            kind: "SuiteWeakened",
            pinned: record.level,
            actual: level,
          }, this.#policy.onWeakened);
        }
        if (record.binding && !bound) {
          flag(out, peer, snapshot, { kind: "BindingLost" }, this.#policy.onBindingLost);
        }
      }
    }

    if (out.verdict === Verdict.Accept) {
      if (stale) {
        this.#pins.delete(peer);
      }
      this.#learn(peer, snapshot, level, bound, out);
    }
    return out;
  }

  #learn(peer: string, session: Session, level: number, bound: boolean, out: Outcome): void {
    const now = session.time;
    if (level === 0 && !bound) {
      return;
    }
    if (!this.#pins.has(peer)) {
      if (this.#pins.size >= this.#policy.capacity) {
        // Append one at a time: spreading a large purge into push() can
        // exceed the engine's argument limit after records are deleted.
        for (const event of this.#purge(now)) {
          out.events.push(event);
        }
      }
      if (this.#pins.size >= this.#policy.capacity) {
        out.events.push(sessionEvent(peer, session, { kind: "StoreFull" }));
        return;
      }
      const fresh: Pin = { level: 0, binding: false, lastRefreshed: now, lastSuite: session.suite };
      const staleTime = staleAt(this.#policy, fresh);
      if (staleTime < this.#noStaleBefore) {
        this.#noStaleBefore = staleTime;
      }
      this.#pins.set(peer, fresh);
    }

    const pin = this.#pins.get(peer);
    if (pin === undefined) {
      throw new Error("pin missing after insertion");
    }
    if (level > pin.level) {
      const from = pin.level;
      pin.level = level;
      out.events.push(sessionEvent(peer, session, { kind: "Raised", from, to: level }));
    }
    if (bound && !pin.binding) {
      pin.binding = true;
      out.events.push(sessionEvent(peer, session, { kind: "BindingPinned" }));
    }
    if (level >= pin.level) {
      if (pin.lastSuite !== session.suite) {
        // A pin restored without a lastSuite adopts one silently; only
        // a change between known suites is news.
        if (pin.lastSuite !== undefined && pin.lastSuite !== null) {
          out.events.push(sessionEvent(peer, session, { kind: "SuiteChanged", from: pin.lastSuite }));
        }
        pin.lastSuite = session.suite;
      }
      if (now > pin.lastRefreshed) {
        pin.lastRefreshed = now;
      }
    }
  }

  #purge(now: Time): AuditEvent[] {
    if (now < this.#noStaleBefore) {
      return [];
    }
    const events: AuditEvent[] = [];
    let next = U64_MAX;
    for (const [peer, pin] of this.#pins) {
      if (isStale(this.#policy, pin, now)) {
        events.push(maintenanceEvent(peer, now, {
          kind: "Expired",
          level: pin.level,
          binding: pin.binding,
        }));
        this.#pins.delete(peer);
      } else {
        const staleTime = staleAt(this.#policy, pin);
        if (staleTime < next) {
          next = staleTime;
        }
      }
    }
    this.#noStaleBefore = next;
    return events;
  }

  purge(now: Time): AuditEvent[] {
    requireU64("now", now);
    return this.#purge(now);
  }

  reset(peer: string, now: Time): AuditEvent | null {
    requirePeer(peer);
    requireU64("now", now);
    const pin = this.#pins.get(peer);
    if (pin === undefined) {
      return null;
    }
    this.#pins.delete(peer);
    return maintenanceEvent(peer, now, {
      kind: "Reset",
      level: pin.level,
      binding: pin.binding,
    });
  }

  pin(peer: string, now: Time): Pin | null {
    requirePeer(peer);
    requireU64("now", now);
    const pin = this.#pins.get(peer);
    if (pin === undefined || isStale(this.#policy, pin, now)) {
      return null;
    }
    return copyPin(pin);
  }

  requiredPqLevel(peer: string, now: Time): number {
    requirePeer(peer);
    requireU64("now", now);
    const learned = this.pin(peer, now)?.level ?? 0;
    const staticPin = this.#staticPins.get(peer) ?? 0;
    return Math.max(this.#policy.globalMinPqLevel, learned, staticPin);
  }

  bindingExpected(peer: string, now: Time): boolean {
    requirePeer(peer);
    requireU64("now", now);
    return this.pin(peer, now)?.binding ?? false;
  }

  len(): number {
    return this.#pins.size;
  }

  isEmpty(): boolean {
    return this.#pins.size === 0;
  }

  export(): Array<[string, Pin]> {
    return [...this.#pins.entries()]
      .map(([peer, pin]): [string, Pin] => [peer, copyPin(pin)])
      .sort(([left], [right]) => comparePeers(left, right));
  }

  pins(): Map<string, Pin> {
    return new Map(this.export());
  }

  /**
   * Load a persisted record. Returns false for a record `observe` could never
   * have produced (level above the maximum, neither level nor binding) and
   * for one that would exceed capacity. Otherwise restoring trusts the
   * storage it reads from: anyone who can write it can lower pins.
   *
   * `lastRefreshed` is kept as stored, also when it is ahead of the host's
   * clock. A host can start before its clock is right, and it must not lose
   * its pins then. Such a pin lasts until the clock has passed that time by
   * `maxAge`. `reset` removes it earlier.
   */
  restore(peer: string, pin: Pin, now: Time): boolean {
    requirePeer(peer);
    requireObject("pin", pin);
    const stored = copyPin(pin);
    validatePinRecord(stored);
    requireU64("now", now);
    const impossible = stored.level > MAX_PQ_LEVEL ||
      (stored.level === 0 && !stored.binding);
    if (impossible) {
      return false;
    }
    if (!this.#pins.has(peer) && this.#pins.size >= this.#policy.capacity) {
      return false;
    }
    const staleTime = staleAt(this.#policy, stored);
    if (staleTime < this.#noStaleBefore) {
      this.#noStaleBefore = staleTime;
    }
    this.#pins.set(peer, stored);
    return true;
  }
}
