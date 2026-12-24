import { brands, isBranded } from "./brand.ts";
import { copyPolicy, impossibleRecord, sortPeers, validatePinRecord } from "./inputs.ts";
import type { Session } from "./session.ts";
import { MAX_PQ_LEVEL, SuiteRegistry } from "./suite.ts";
import type { SuiteId } from "./suite.ts";
import {
  U64_MAX,
  requireObject,
  requireString,
  requireU64,
  requireU8,
  requireUsize,
  saturatingAddU64,
  saturatingSubU64,
} from "./validation.ts";

/** Seconds on the clock of the host. */
export type Time = bigint;

/** One day. */
export const DAY = 86_400n;

/** What the store does about a finding: only log it, or refuse the session. */
export const Action = Object.freeze({
  Log: "Log",
  Refuse: "Refuse",
} as const);
export type Action = (typeof Action)[keyof typeof Action];

/**
 * The decision about one session. On `Refuse` the host closes the connection before
 * it sends or accepts application data.
 */
export const Verdict = Object.freeze({
  Accept: "Accept",
  Refuse: "Refuse",
} as const);
export type Verdict = (typeof Verdict)[keyof typeof Verdict];

/** Why a `PinStore` cannot use a policy or a static pin. */
export class ConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = new.target.name;
  }
}

/** This field of the policy is not an `Action`. */
export class InvalidActionError extends ConfigError {
  readonly field: string;
  readonly action: unknown;

  constructor(field: string, action: unknown) {
    super(`${field} must be Action.Log or Action.Refuse`);
    this.field = field;
    this.action = action;
  }
}

/** `globalMinPqLevel` is this level, above `MAX_PQ_LEVEL`. */
export class GlobalMinAboveMaxError extends ConfigError {
  readonly level: number;

  constructor(level: number) {
    super(`globalMinPqLevel ${level} above ${MAX_PQ_LEVEL}`);
    this.level = level;
  }
}

/** A static pin has this level, above `MAX_PQ_LEVEL`. */
export class StaticPinAboveMaxError extends ConfigError {
  readonly level: number;

  constructor(level: number) {
    super(`static pin level ${level} above ${MAX_PQ_LEVEL}`);
    this.level = level;
  }
}

/** `maxAge` is 0, so every pin would expire at once. */
export class ZeroMaxAgeError extends ConfigError {
  constructor() {
    super("maxAge must be above zero");
  }
}

/** `capacity` is 0, so the store could not hold a pin. */
export class ZeroCapacityError extends ConfigError {
  constructor() {
    super("capacity must be above zero");
  }
}

/** The rules of a `PinStore`. Start from `defaultPinPolicy`. */
export interface PinPolicy {
  /**
   * A session below this level is always refused, whoever the peer is. 0 means no
   * global floor.
   */
  globalMinPqLevel: number;
  /**
   * For a session below the learned pin of the peer. A verified binding does not
   * change that, because it covers only the choices that the offers list.
   */
  onWeakened: Action;
  /** For an unbound session of a peer that has bound its offers before. */
  onBindingLost: Action;
  /**
   * For a suite that the registry does not know, or a session without a suite.
   * Both count as level 0 everywhere.
   */
  onUnknownSuite: Action;
  /** A pin that was not refreshed for this long expires. */
  maxAge: Time;
  /**
   * The most learned pins that the store holds. A full store removes expired pins,
   * but never a live one. If that makes no room, a new peer gets no pin.
   */
  capacity: number;
}

/**
 * The default policy: refuse a session below the learned pin, and only log unknown
 * suites and lost bindings. A pin expires after 180 days without a refresh, and the
 * store holds 100,000 pins.
 */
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

/** Another name for `defaultPinPolicy`, for a program that chooses between two policies. */
export function enforcePolicy(): PinPolicy {
  return defaultPinPolicy();
}

/**
 * The default policy, except that a session below the learned pin is accepted and
 * only logged. Global floors and static pins still refuse.
 */
export function reportOnlyPolicy(): PinPolicy {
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

/** Throws if a store cannot use this policy. `new PinStore` checks it too. */
export function validatePinPolicy(policy: PinPolicy): void {
  checkedPolicy(policy);
}

/** What a session showed that the policy has an answer to. */
export type Finding =
  /** The session is below `PinPolicy.globalMinPqLevel`. */
  | { kind: "BelowGlobalFloor"; floor: number; actual: number }
  /** The session is below the static pin of the peer. */
  | { kind: "BelowStaticPin"; pinned: number; actual: number }
  /** The session is below the level that the store has learned for the peer. */
  | { kind: "SuiteWeakened"; pinned: number; actual: number }
  /** The registry does not know the suite, or the transport did not report one. */
  | { kind: "SuiteUnknown" }
  /** The peer has bound its offers before, and this session is unbound. */
  | { kind: "BindingLost" }
  /** The pin had expired, and the session is below it. Always only logged. */
  | { kind: "PostExpiryBelowPrior"; prior: number; actual: number }
  /** The pin had expired, and the session is unbound although the peer has bound its offers before. Always only logged. */
  | { kind: "PostExpiryBindingLost" };

/** What an `AuditEvent` reports. */
export type EventKind =
  /** The session showed `finding`, and the policy answered with `action`. */
  | { kind: "Finding"; finding: Finding; action: Action }
  /** The learned level of the peer went up. A new pin starts from 0. */
  | { kind: "Raised"; from: number; to: number }
  /** The peer bound its offers. The pin expects that from now on. */
  | { kind: "BindingPinned" }
  /** Another suite than `from` now refreshes the pin. */
  | { kind: "SuiteChanged"; from: SuiteId }
  /** The pin was not refreshed for `PinPolicy.maxAge` and does not count any more. */
  | { kind: "Expired"; level: number; binding: boolean }
  /** `PinStore.reset` removed the pin. */
  | { kind: "Reset"; level: number; binding: boolean }
  /** The store has no room for a pin of this new peer. */
  | { kind: "StoreFull" }
  /** The peer was not authenticated, so no state of any peer was read or written. */
  | { kind: "Unauthenticated" }
  /** The transport can never say what ran, so the pin of the peer was not read or written. */
  | { kind: "TransportUnobserved" };

/**
 * One audit record. `suite` and `bindingVerified` describe the session. For an event
 * without a session (a reset, or an expired pin that makes room for another one)
 * they are `null` and `false`.
 */
export interface AuditEvent {
  /** The peer that the event is about. */
  peer: string;
  /** When it happened. */
  time: Time;
  /** The suite that the transport reported, if any. */
  suite: SuiteId | null;
  /** Whether the session had a verified binding. */
  bindingVerified: boolean;
  /** What happened. */
  kind: EventKind;
}

/** The answer of a `PinStore` to one session. */
export interface Outcome {
  /** Whether the host may use the connection. */
  verdict: Verdict;
  /** What the session showed and what it changed, for the audit log. */
  events: AuditEvent[];
}

/**
 * What the store has learned about one peer. Either `level` is above 0, or
 * `binding` is true, or both.
 */
export interface Pin {
  /** The highest level that this peer has run with this host. */
  level: number;
  /** Whether a session with this peer had verified offers. */
  binding: boolean;
  /** The time of the last session at or above `level`. It never goes back. */
  lastRefreshed: Time;
  /**
   * The suite of the last session that created or refreshed the pin. It is for
   * the audit log and decides nothing. It is missing or null only for a pin that
   * was restored without one.
   */
  lastSuite?: SuiteId | null;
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

function requirePeer(peer: string): void {
  requireString("peer", peer);
}

function requireRegistry(registry: SuiteRegistry): void {
  if (!(registry instanceof SuiteRegistry)) {
    throw new TypeError("registry must be a SuiteRegistry");
  }
}

/**
 * What a host has learned about its peers, and its static pins. A peer is the
 * text of the identity that the transport authenticates, such as a libp2p peer ID.
 */
export class PinStore {
  readonly #policy: PinPolicy;
  readonly #pins = new Map<string, Pin>();
  readonly #staticPins = new Map<string, number>();
  #noStaleBefore: Time = U64_MAX;

  /** An empty store. Throws if the policy is not valid. */
  constructor(policy: PinPolicy) {
    this.#policy = checkedPolicy(policy);
  }

  /** A copy of the policy. */
  policy(): PinPolicy {
    return { ...this.#policy };
  }

  /**
   * The operator says that this peer must always run at least this level. A session
   * below it is always refused. A static pin does not expire, and `reset` leaves it
   * alone.
   */
  setStaticPin(peer: string, level: number): void {
    requirePeer(peer);
    requireU8("static pin level", level);
    if (level > MAX_PQ_LEVEL) {
      throw new StaticPinAboveMaxError(level);
    }
    this.#staticPins.set(peer, level);
  }

  /** Remove the static pin of this peer. Its learned pin stays. */
  clearStaticPin(peer: string): void {
    requirePeer(peer);
    this.#staticPins.delete(peer);
  }

  /**
   * Process one completed handshake before any application data. The transport
   * must have authenticated `peer`. The caller handles the events and closes
   * the connection on `Verdict.Refuse`.
   */
  observe(peer: string, session: Session, registry: SuiteRegistry): Outcome {
    return this.#observe(peer, session, registry, true);
  }

  /**
   * Process one completed handshake whose peer was not authenticated. `peer` is
   * only a label for the events. The global floor and `onUnknownSuite` apply,
   * and no state of any peer is read or written.
   *
   * `Verdict.Accept` says nothing about the pins of `peer`. Do not treat the
   * connection as this peer: an attacker can claim any peer.
   */
  observeUnauthenticated(peer: string, session: Session, registry: SuiteRegistry): Outcome {
    return this.#observe(peer, session, registry, false);
  }

  #observe(peer: string, session: Session, registry: SuiteRegistry, authenticated: boolean): Outcome {
    requirePeer(peer);
    if (!isBranded(session, brands.session)) {
      throw new TypeError("session must come from Session.bound, Session.unbound or Session.unobservable");
    }
    requireRegistry(registry);
    const now = session.time;
    const out: Outcome = { verdict: Verdict.Accept, events: [] };
    const known = session.suite === null ? undefined : registry.pqLevel(session.suite);
    const level = known ?? 0;
    // The proof can come from a registry that knows more suites than this one.
    const bound = session.bindingVerified && known !== undefined;

    if (known === undefined) {
      flag(out, peer, session, { kind: "SuiteUnknown" }, this.#policy.onUnknownSuite);
    }
    const floor = this.#policy.globalMinPqLevel;
    if (level < floor) {
      flag(out, peer, session, { kind: "BelowGlobalFloor", floor, actual: level }, Action.Refuse);
    }
    if (!authenticated) {
      out.events.push(sessionEvent(peer, session, { kind: "Unauthenticated" }));
      return out;
    }

    const staticPin = this.#staticPins.get(peer);
    if (staticPin !== undefined && level < staticPin) {
      flag(out, peer, session, { kind: "BelowStaticPin", pinned: staticPin, actual: level }, Action.Refuse);
    }

    // A session the transport cannot observe carries no evidence about this
    // peer. Global findings above still apply (the suite is unknown and
    // floors still refuse), and a static pin is a host-asserted floor the
    // session cannot waive. But nothing was measured, so the learned record
    // is neither read nor written: no weaken or binding-lost finding, no
    // refresh, and no lazy expiry.
    if (session.isUnobservable) {
      out.events.push(sessionEvent(peer, session, { kind: "TransportUnobserved" }));
      return out;
    }

    const existing = this.#pins.get(peer);
    const record = existing === undefined ? undefined : copyPin(existing);
    const stale = record !== undefined && isStale(this.#policy, record, now);
    if (record !== undefined) {
      if (stale) {
        out.events.push(sessionEvent(peer, session, {
          kind: "Expired",
          level: record.level,
          binding: record.binding,
        }));
        if (level < record.level) {
          flag(out, peer, session, {
            kind: "PostExpiryBelowPrior",
            prior: record.level,
            actual: level,
          }, Action.Log);
        }
        if (record.binding && !bound) {
          flag(out, peer, session, { kind: "PostExpiryBindingLost" }, Action.Log);
        }
      } else {
        // A bound session is compared against the level too. Its offers
        // may cover only some of the choices (BP-T covers Noise, not the
        // choice between Noise and TLS), so a verified binding cannot show
        // that a lower result was the peers' own choice.
        if (level < record.level) {
          flag(out, peer, session, {
            kind: "SuiteWeakened",
            pinned: record.level,
            actual: level,
          }, this.#policy.onWeakened);
        }
        if (record.binding && !bound) {
          flag(out, peer, session, { kind: "BindingLost" }, this.#policy.onBindingLost);
        }
      }
    }

    if (out.verdict === Verdict.Accept) {
      if (stale) {
        this.#pins.delete(peer);
      }
      this.#learn(peer, session, level, bound, out);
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

  /**
   * Forget what was learned about this peer. Its static pin stays. Returns the audit
   * event, or `null` if there was no pin.
   */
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

  /** A copy of the live pin of this peer, or `null`. */
  pin(peer: string, now: Time): Pin | null {
    requirePeer(peer);
    requireU64("now", now);
    const pin = this.#pins.get(peer);
    if (pin === undefined || isStale(this.#policy, pin, now)) {
      return null;
    }
    return copyPin(pin);
  }

  /**
   * The lowest level at which a session with this peer has no finding about its
   * level. A dialer that puts it in its own offer as `minPqLevel` cannot end below
   * it.
   */
  requiredPqLevel(peer: string, now: Time): number {
    const learned = this.pin(peer, now)?.level ?? 0;
    const staticPin = this.#staticPins.get(peer) ?? 0;
    return Math.max(this.#policy.globalMinPqLevel, learned, staticPin);
  }

  /**
   * Whether the pin of this peer says that it binds its offers. A dialer can then
   * avoid transports that cannot carry them.
   */
  bindingExpected(peer: string, now: Time): boolean {
    return this.pin(peer, now)?.binding ?? false;
  }

  /** The number of learned pins. Expired ones count until they are removed. */
  len(): number {
    return this.#pins.size;
  }

  /** Whether there are no learned pins. */
  isEmpty(): boolean {
    return this.#pins.size === 0;
  }

  /** Copies of all pins, sorted by peer, for saving them. */
  export(): Array<[string, Pin]> {
    return sortPeers([...this.#pins.keys()])
      .map((peer): [string, Pin] => [peer, copyPin(this.#pins.get(peer)!)]);
  }

  /** The same as `export`, as a map. */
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
  restore(peer: string, pin: Pin): boolean {
    requirePeer(peer);
    requireObject("pin", pin);
    const stored = copyPin(pin);
    validatePinRecord(stored);
    if (impossibleRecord(stored) !== null) {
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
