import {
  Action,
  PinStore,
  Session,
  SuiteRegistry,
  Verdict,
  standardRegistry,
} from "picr-js";
import type {
  AuditEvent,
  Finding,
  Outcome,
  Pin,
  PinPolicy,
  SuiteId,
  Time,
} from "picr-js";
import type { PeerId, SecuredConnection } from "@libp2p/interface";

import { UNOBSERVABLE, defaultSuiteMapper } from "./mapping.ts";
import { consoleLogger } from "./log.ts";
import type { GuardLogger } from "./log.ts";
import { canonicalPeerId } from "./peer-id.ts";
import type { NegotiationError } from "./negotiation.ts";
import {
  ADVICE_ACCEPTED,
  REFUSED_NEGOTIATION,
  SessionLog,
  StoreFullLog,
  UnseenLog,
  WEAKER_SESSION,
  describeRefusal,
  describeWeaker,
  negotiationAdvice,
} from "./refusal.ts";
import type { SuiteMapper, UnobservableSuite } from "./mapping.ts";

/** How many audit events a guard keeps until the program takes them. */
export const DEFAULT_AUDIT_CAPACITY = 1024;

/** The protocol that does not prove who the peer is. */
export const PLAINTEXT = "/plaintext/2.0.0";

/** What a dialer should know before it connects to a peer. */
export interface DialAdvice {
  /**
   * The lowest level at which a session with this peer has no finding about its
   * level.
   */
  requiredPqLevel: number;
  /** Whether the pin of this peer says that it binds its offers. */
  bindingExpected: boolean;
}

/**
 * What a guard has seen since it was made. One session can increase several
 * counters. Unlike the audit events, they are never dropped.
 */
export interface GuardStats {
  /** Sessions that the pin store accepted. */
  accepted: number;
  /** Sessions that the pin store refused. */
  refused: number;
  /** Sessions below the global floor of the policy. */
  belowGlobalFloor: number;
  /** Sessions below the static pin of the peer. */
  belowStaticPin: number;
  /** Sessions below the learned level of the peer. */
  suiteWeakened: number;
  /** Sessions with a suite that the registry does not know, or with none. */
  suiteUnknown: number;
  /** Unbound sessions of peers that have bound their offers before. */
  bindingLost: number;
  /** Sessions below the level of an expired pin. */
  postExpiryBelowPrior: number;
  /**
   * Unbound sessions of peers that had bound their offers before the pin
   * expired.
   */
  postExpiryBindingLost: number;
  /**
   * Sessions whose transport cannot report the suite, accepted or refused. Such
   * a session never changes a pin.
   */
  transportUnobserved: number;
  /**
   * Sessions that would have pinned a new peer when the store was full. The next
   * weaker session of such a peer is not noticed.
   */
  storeFull: number;
  /** Negotiation checks that passed. The check is in spec/bp-c-libp2p.md. */
  negotiationVerified: number;
  /**
   * Connections that went on although the peer does not run the negotiation
   * check.
   */
  negotiationAbsent: number;
  /**
   * Negotiation checks that refused the connection. They are not in `refused`,
   * because the pin store never sees such a session. An exchange that ends with a
   * connection error is not counted at all.
   */
  negotiationRefused: number;
}

function zeroGuardStats(): GuardStats {
  return {
    accepted: 0,
    refused: 0,
    belowGlobalFloor: 0,
    belowStaticPin: 0,
    suiteWeakened: 0,
    suiteUnknown: 0,
    bindingLost: 0,
    postExpiryBelowPrior: 0,
    postExpiryBindingLost: 0,
    transportUnobserved: 0,
    storeFull: 0,
    negotiationVerified: 0,
    negotiationAbsent: 0,
    negotiationRefused: 0,
  };
}

/** The options of `new Guard` and `openGuard`. */
export interface GuardOptions {
  /** The suites that the guard knows. The default is `standardRegistry()`. */
  registry?: SuiteRegistry;
  /** Says which suite secured a connection. The default is `defaultSuiteMapper`. */
  suiteMapper?: SuiteMapper;
  /**
   * The time in seconds. The default is the system clock. It must not go back, also
   * not over a restart when the pins are in a file.
   */
  clock?: () => Time;
  /**
   * How many audit events the guard keeps. The default is
   * `DEFAULT_AUDIT_CAPACITY`.
   */
  auditCapacity?: number;
  /**
   * Gets a warning for each refused session and negotiation check, at most one
   * per peer in 10 minutes, and the log lines about the pin file. If the policy
   * only logs weaker sessions, each accepted one below the learned pin gets a
   * warning too, with the same limit. So do a full pin store, at most once in an
   * hour, and a key exchange that the guard cannot see, once for each protocol.
   * The default writes one line to the console.
   */
  logger?: GuardLogger;
}

/** The learned pins in memory, and how the pin file is doing. */
export interface PinFileStatus {
  /** The real path, or null without a pin file. */
  path: string | null;
  /** Pins in memory. */
  pins: number;
  /** How many pins fit. */
  capacity: number;
  /** Records that are too old to protect. */
  expired: number;
  /** Records with a refresh time ahead of the clock. */
  future: number;
  /** Whether the file lacks a change. */
  unsaved: boolean;
  /** Time of the last save by this guard, or null. */
  lastSaved: Date | null;
  /** All saves that failed. */
  failedSaves: number;
  /** Why the last save failed. Null after a save that worked. */
  lastError: Error | null;
}

/** A peer: its `PeerId`, or its peer ID as text. */
export type PeerKey = PeerId | string;

/** The store key of a peer: its peer ID in base58. Throws for other text. */
export function peerKey(peer: PeerKey): string {
  return canonicalPeerId(typeof peer === "string" ? peer : peer.toString());
}

function monotonicSystemClock(): () => Time {
  let last = 0n;
  return () => {
    const millis = Date.now();
    const now = millis <= 0 ? 0n : BigInt(Math.floor(millis / 1000));
    if (now > last) {
      last = now;
    }
    return last;
  };
}

// A refused session reports an expired pin too, but it leaves the pin in place.
function removedExpiredPins(outcome: Outcome): boolean {
  return outcome.verdict === Verdict.Accept && outcome.events.some(({ kind }) => kind.kind === "Expired");
}

function validateAuditCapacity(capacity: number): void {
  if (!Number.isSafeInteger(capacity) || capacity <= 0) {
    throw new RangeError(`audit capacity must be a positive safe integer, got ${capacity}`);
  }
}

// These functions are only for the other files of this package. The package does
// not export them, because a host that calls one of them gives the guard a wrong
// picture of its connections.

/**
 * Whether `observeSecuredConnection` has judged the connection that js-libp2p
 * now asks its gater about.
 *
 * js-libp2p hands the peer ID object of the handshake to the gater. The answer is
 * true once for every judged session. Noise and TLS of js-libp2p make a new
 * object for every handshake. An encrypter of your own may use one object for
 * sessions that overlap, so the judged sessions of an object are counted. A
 * transport that takes the object from one connection and uses it for another
 * does not escape.
 */
export let takeObserved: (guard: Guard, peer: PeerId) => boolean;

/**
 * Judge a connection from an encrypter that no guard wraps. Nobody can say which
 * encrypter ran, nor whether it proves who the peer is, and js-libp2p hands the
 * connection on as the peer that it claims. So it is held against the pins of
 * that peer as a session of level 0 without a binding, and it changes nothing
 * (spec section 7.6).
 */
export let observeUnguarded: (guard: Guard, peer: PeerId, protocol: string) => Outcome;

/** Count one negotiation check that did not refuse the connection. */
export let countNegotiation: (guard: Guard, result: "verified" | "absent") => void;

/** Count and log one refusal of the negotiation check. */
export let refuseNegotiation: (guard: Guard, error: NegotiationError) => void;

/**
 * Shared access to the pin store used by every wrapped connection encrypter.
 *
 * Audit events are held in a bounded in-memory queue. When the queue is full,
 * the oldest queued event is dropped and counted, so the newest events are
 * kept. The handshake never waits for an audit
 * consumer, so an application that needs a complete trail must drain the
 * queue often enough and size it for bursts.
 *
 * Every method that takes a peer accepts a PeerId, its base58 text or its CID
 * form, and keys the store by the base58 text. Other text throws a RangeError.
 */
export class Guard {
  readonly #store: PinStore;
  readonly #registry: SuiteRegistry;
  readonly #suiteMapper: SuiteMapper;
  readonly #clock: () => Time;
  readonly #auditCapacity: number;
  readonly #events: AuditEvent[] = [];
  readonly #stats: GuardStats = zeroGuardStats();
  // How many judged sessions of a peer ID object the gater has not seen yet.
  readonly #observed = new WeakMap<PeerId, number>();
  // The static pins of the store, which gives none back.
  readonly #staticPins = new Map<string, number>();
  // Lines about accepted weaker sessions have limits of their own, so they never
  // use up the line of a refusal.
  readonly #refusals: SessionLog;
  readonly #weaker: SessionLog;
  readonly #storeFull: StoreFullLog;
  readonly #unseen: UnseenLog;
  #droppedEvents = 0;

  static {
    takeObserved = (guard, peer) => {
      const sessions = guard.#observed.get(peer);
      if (sessions === undefined) {
        return false;
      }
      if (sessions > 1) {
        guard.#observed.set(peer, sessions - 1);
      } else {
        guard.#observed.delete(peer);
      }
      return true;
    };
    observeUnguarded = (guard, peer, protocol) => guard.#observeUnguarded(peerKey(peer), protocol);
    countNegotiation = (guard, result) => {
      guard.#stats[result === "verified" ? "negotiationVerified" : "negotiationAbsent"] += 1;
    };
    refuseNegotiation = (guard, error) => {
      guard.#stats.negotiationRefused += 1;
      const advice = negotiationAdvice(error.kind);
      guard.#refusals.write(String(error.peer), error.ran, error.reason, advice, REFUSED_NEGOTIATION);
    };
  }

  constructor(policy: PinPolicy, options: GuardOptions = {}) {
    const registry = options.registry ?? standardRegistry();
    if (!(registry instanceof SuiteRegistry)) {
      throw new TypeError("registry must be a SuiteRegistry");
    }
    const auditCapacity = options.auditCapacity ?? DEFAULT_AUDIT_CAPACITY;
    validateAuditCapacity(auditCapacity);
    const { suiteMapper, clock, logger } = options;
    if (suiteMapper != null && typeof suiteMapper !== "function") {
      throw new TypeError("suiteMapper must be a function");
    }
    if (clock != null && typeof clock !== "function") {
      throw new TypeError("clock must be a function");
    }
    if (logger != null && (typeof logger.warn !== "function" || typeof logger.error !== "function")) {
      throw new TypeError("logger must have warn and error functions");
    }

    this.#store = new PinStore(policy);
    this.#registry = registry;
    this.#suiteMapper = suiteMapper ?? defaultSuiteMapper;
    this.#clock = clock ?? monotonicSystemClock();
    this.#auditCapacity = auditCapacity;
    this.#refusals = new SessionLog(logger ?? consoleLogger);
    this.#weaker = new SessionLog(logger ?? consoleLogger);
    this.#storeFull = new StoreFullLog(logger ?? consoleLogger);
    this.#unseen = new UnseenLog(logger ?? consoleLogger);
  }

  /** `requiredPqLevel` and `bindingExpected` of this peer at the same moment. */
  beforeDial(peer: PeerKey): DialAdvice {
    const key = peerKey(peer);
    const now = this.#clock();
    return {
      requiredPqLevel: this.#store.requiredPqLevel(key, now),
      bindingExpected: this.#store.bindingExpected(key, now),
    };
  }

  /**
   * The lowest level at which a session with this peer has no finding about its
   * level. A dialer that puts it in its own offer as `minPqLevel` cannot end below
   * it.
   */
  requiredPqLevel(peer: PeerKey): number {
    return this.#store.requiredPqLevel(peerKey(peer), this.#clock());
  }

  /** Whether the pin of this peer says that it binds its offers. */
  bindingExpected(peer: PeerKey): boolean {
    return this.#store.bindingExpected(peerKey(peer), this.#clock());
  }

  /** A copy of the live pin of this peer, or `null`. */
  pin(peer: PeerKey): Pin | null {
    return this.#store.pin(peerKey(peer), this.#clock());
  }

  /**
   * The operator says that this peer must always run at least this level. A session
   * below it is always refused. A static pin does not expire, and `reset` leaves it
   * alone. It is not in the pin file, so set it at every start. Level 0 takes it
   * back.
   */
  setStaticPin(peer: PeerKey, level: number): void {
    const key = peerKey(peer);
    this.#store.setStaticPin(key, level);
    if (level === 0) {
      this.#staticPins.delete(key);
    } else {
      this.#staticPins.set(key, level);
    }
  }

  /** Forget what was learned about the peer. Its next refusal is logged again. */
  reset(peer: PeerKey): AuditEvent | null {
    const key = peerKey(peer);
    this.#refusals.forget(key);
    this.#weaker.forget(key);
    const event = this.#store.reset(key, this.#clock());
    if (event !== null) {
      this.#enqueue([event]);
      this.pinsChanged(true);
    }
    return event;
  }

  /** Copies of all pins, sorted by peer, for saving them without a pin file. */
  exportPins(): Array<[string, Pin]> {
    return this.#store.export();
  }

  /**
   * Load one saved pin. Returns false for a pin that no session can have made, and
   * when there is no room for it. It trusts its source: whoever can change the
   * saved pins can lower them.
   */
  restorePin(peer: PeerKey, pin: Pin): boolean {
    const restored = this.#store.restore(peerKey(peer), pin);
    if (restored) {
      this.pinsChanged(true);
    }
    return restored;
  }

  /**
   * Save the pins to the pin file now. Does nothing without a pin file, see
   * `openGuard` in `picr-libp2p-js/persist`.
   */
  async flush(): Promise<void> {}

  /**
   * Save the pins to the pin file and end the automatic saves. The guard still
   * works in memory. Does nothing without a pin file.
   */
  async close(): Promise<void> {}

  /**
   * The current state. It also works without a pin file. It looks at every pin, so
   * do not call it for every session.
   */
  pinFileStatus(): PinFileStatus {
    const now = this.#clock();
    const { capacity, maxAge } = this.#store.policy();
    const pins = this.#store.export();
    return {
      path: null,
      pins: pins.length,
      capacity,
      expired: pins.filter(([, pin]) => now - pin.lastRefreshed >= maxAge).length,
      future: pins.filter(([, pin]) => pin.lastRefreshed > now).length,
      unsaved: false,
      lastSaved: null,
      failedSaves: 0,
      lastError: null,
    };
  }

  /**
   * Runs after every change of the learned pins. `protection` is false when
   * only the time or the suite of a pin changed.
   */
  protected pinsChanged(_protection: boolean): void {}

  /** Take all audit events out of the queue, the oldest one first. */
  drainEvents(): AuditEvent[] {
    return this.#events.splice(0, this.#events.length);
  }

  /**
   * How many audit events were lost since the guard was made, because the queue was
   * full.
   */
  droppedEvents(): number {
    return this.#droppedEvents;
  }

  /**
   * Return a fresh copy of the session and finding counters. Mutating the
   * returned object does not mutate the guard, and counting never changes
   * a verdict.
   */
  stats(): GuardStats {
    return { ...this.#stats };
  }

  /**
   * Judge one connection that an encrypter has just secured. The encrypter must
   * have authenticated the peer. The caller closes the connection on
   * `Verdict.Refuse`. `GuardedEncrypter` does all this.
   */
  observeSecuredConnection(protocol: string, secured: SecuredConnection<unknown>): Outcome {
    const outcome = this.#observe(secured.remotePeer, protocol, this.#suiteMapper(protocol, secured));
    // A refused session never reaches the gater, so it must leave no mark behind.
    if (outcome.verdict !== Verdict.Refuse) {
      this.#observed.set(secured.remotePeer, (this.#observed.get(secured.remotePeer) ?? 0) + 1);
    }
    return outcome;
  }

  /**
   * Report one connection of a transport that secures itself and cannot say
   * which key exchange it used, such as WebRTC. The transport must have
   * authenticated `peer`. The global floor, the static pin of the peer and
   * `onUnknownSuite` apply. The learned pin is neither read nor written (spec
   * section 7.2 rule 8). `guardedGater` calls this. `transport` is its name in
   * the log.
   */
  observeUnobservableConnection(peer: PeerKey, transport = "native"): Outcome {
    return this.#observe(peer, transport, UNOBSERVABLE);
  }

  #observe(peer: PeerKey, protocol: string, mapped: SuiteId | null | UnobservableSuite): Outcome {
    const key = peerKey(peer);
    const now = this.#clock();
    const session = mapped === UNOBSERVABLE ? Session.unobservable(now) : Session.unbound(now, mapped);
    const before = this.#store.pin(key, now);
    const outcome = this.#store.observe(key, session, this.#registry);
    const after = this.#store.pin(key, now);
    this.#recordStats(outcome);
    this.#enqueue(outcome.events);
    if (removedExpiredPins(outcome) || before?.level !== after?.level || before?.binding !== after?.binding) {
      this.pinsChanged(true);
    } else if (before?.lastRefreshed !== after?.lastRefreshed || before?.lastSuite !== after?.lastSuite) {
      this.pinsChanged(false);
    }
    this.#log(key, protocol, outcome);
    return outcome;
  }

  #observeUnguarded(key: string, protocol: string): Outcome {
    const now = this.#clock();
    const outcome = this.#store.observeUnauthenticated(key, Session.unbound(now, null), this.#registry);
    const flag = (finding: Finding, action: Action): void => {
      if (action === Action.Refuse) {
        outcome.verdict = Verdict.Refuse;
      }
      const kind = { kind: "Finding", finding, action } as const;
      outcome.events.push({ peer: key, time: now, suite: null, bindingVerified: false, kind });
    };
    const { onWeakened, onBindingLost } = this.#store.policy();
    const pin = this.#store.pin(key, now);
    const staticPin = this.#staticPins.get(key);
    if (staticPin !== undefined) {
      flag({ kind: "BelowStaticPin", pinned: staticPin, actual: 0 }, Action.Refuse);
    }
    if (pin !== null && pin.level > 0) {
      flag({ kind: "SuiteWeakened", pinned: pin.level, actual: 0 }, onWeakened);
    }
    if (pin?.binding) {
      flag({ kind: "BindingLost" }, onBindingLost);
    }
    this.#recordStats(outcome);
    this.#enqueue(outcome.events);
    this.#log(key, protocol, outcome);
    return outcome;
  }

  #log(key: string, protocol: string, outcome: Outcome): void {
    // Without this line a full store shows only in the counters.
    if (outcome.events.some(({ kind }) => kind.kind === "StoreFull")) {
      this.#storeFull.write(this.#store.len());
    }
    if (outcome.verdict === Verdict.Refuse) {
      const { reason, advice } = describeRefusal(outcome);
      this.#refusals.write(key, protocol, reason, advice);
      return;
    }
    // Such a session makes no learned pin and is held against none.
    if (outcome.events.some(({ kind }) => kind.kind === "TransportUnobserved")) {
      this.#unseen.write(protocol);
    }
    const reason = describeWeaker(outcome);
    if (reason !== null) {
      this.#weaker.write(key, protocol, reason, ADVICE_ACCEPTED, WEAKER_SESSION);
    }
  }

  #recordStats(outcome: Outcome): void {
    if (outcome.verdict === Verdict.Refuse) {
      this.#stats.refused += 1;
    } else {
      this.#stats.accepted += 1;
    }
    for (const event of outcome.events) {
      if (event.kind.kind === "Finding") {
        switch (event.kind.finding.kind) {
          case "BelowGlobalFloor":
            this.#stats.belowGlobalFloor += 1;
            break;
          case "BelowStaticPin":
            this.#stats.belowStaticPin += 1;
            break;
          case "SuiteWeakened":
            this.#stats.suiteWeakened += 1;
            break;
          case "SuiteUnknown":
            this.#stats.suiteUnknown += 1;
            break;
          case "BindingLost":
            this.#stats.bindingLost += 1;
            break;
          case "PostExpiryBelowPrior":
            this.#stats.postExpiryBelowPrior += 1;
            break;
          case "PostExpiryBindingLost":
            this.#stats.postExpiryBindingLost += 1;
            break;
        }
      } else if (event.kind.kind === "TransportUnobserved") {
        this.#stats.transportUnobserved += 1;
      } else if (event.kind.kind === "StoreFull") {
        this.#stats.storeFull += 1;
      }
    }
  }

  #enqueue(events: readonly AuditEvent[]): void {
    for (const event of events) {
      if (this.#events.length >= this.#auditCapacity) {
        this.#events.shift();
        this.#droppedEvents += 1;
      }
      // Outcomes and reset events belong to callers, including nested findings.
      const { kind } = event;
      this.#events.push({
        ...event,
        kind: kind.kind === "Finding" ? { ...kind, finding: { ...kind.finding } } : { ...kind },
      });
    }
  }
}
