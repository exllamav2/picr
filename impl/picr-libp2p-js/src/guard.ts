import {
  PinStore,
  SuiteRegistry,
  standardRegistry,
} from "picr-js";
import type {
  AuditEvent,
  Outcome,
  Pin,
  PinPolicy,
  Session,
  SuiteId,
  Time,
} from "picr-js";
import type { PeerId, SecuredConnection } from "@libp2p/interface";

import { UNOBSERVABLE, defaultSuiteMapper } from "./mapping.ts";
import type { SuiteMapper } from "./mapping.ts";

export const DEFAULT_AUDIT_CAPACITY = 1024;

export interface DialAdvice {
  requiredPqLevel: number;
  bindingExpected: boolean;
}

export interface GuardOptions {
  registry?: SuiteRegistry;
  suiteMapper?: SuiteMapper;
  clock?: () => Time;
  auditCapacity?: number;
}

export type PeerKey = PeerId | string;

export function peerKey(peer: PeerKey): string {
  return typeof peer === "string" ? peer : peer.toString();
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

function validateAuditCapacity(capacity: number): void {
  if (!Number.isSafeInteger(capacity) || capacity <= 0) {
    throw new RangeError(`audit capacity must be a positive safe integer, got ${capacity}`);
  }
}

/**
 * Shared access to the pin store used by every wrapped connection encrypter.
 *
 * Audit events are held in a bounded in-memory queue. When the queue is full,
 * the oldest queued event is dropped and counted, so the newest events are
 * kept. The handshake never waits for an audit
 * consumer, so an application that needs a complete trail must drain the
 * queue often enough and size it for bursts.
 */
export class Guard {
  readonly #store: PinStore;
  readonly #registry: SuiteRegistry;
  readonly #suiteMapper: SuiteMapper;
  readonly #clock: () => Time;
  readonly #auditCapacity: number;
  readonly #events: AuditEvent[] = [];
  #droppedEvents = 0;

  constructor(policy: PinPolicy, options: GuardOptions = {}) {
    const registry = options.registry ?? standardRegistry();
    if (!(registry instanceof SuiteRegistry)) {
      throw new TypeError("registry must be a SuiteRegistry");
    }
    const auditCapacity = options.auditCapacity ?? DEFAULT_AUDIT_CAPACITY;
    validateAuditCapacity(auditCapacity);
    if (options.suiteMapper != null && typeof options.suiteMapper !== "function") {
      throw new TypeError("suiteMapper must be a function");
    }
    if (options.clock != null && typeof options.clock !== "function") {
      throw new TypeError("clock must be a function");
    }

    this.#store = new PinStore(policy);
    this.#registry = registry;
    this.#suiteMapper = options.suiteMapper ?? defaultSuiteMapper;
    this.#clock = options.clock ?? monotonicSystemClock();
    this.#auditCapacity = auditCapacity;
  }

  beforeDial(peer: PeerKey): DialAdvice {
    const key = peerKey(peer);
    const now = this.#clock();
    return {
      requiredPqLevel: this.#store.requiredPqLevel(key, now),
      bindingExpected: this.#store.bindingExpected(key, now),
    };
  }

  requiredPqLevel(peer: PeerKey): number {
    return this.#store.requiredPqLevel(peerKey(peer), this.#clock());
  }

  bindingExpected(peer: PeerKey): boolean {
    return this.#store.bindingExpected(peerKey(peer), this.#clock());
  }

  pin(peer: PeerKey): Pin | null {
    return this.#store.pin(peerKey(peer), this.#clock());
  }

  setStaticPin(peer: PeerKey, level: number): void {
    this.#store.setStaticPin(peerKey(peer), level);
  }

  reset(peer: PeerKey): AuditEvent | null {
    const event = this.#store.reset(peerKey(peer), this.#clock());
    if (event !== null) {
      this.#enqueue([event]);
    }
    return event;
  }

  exportPins(): Array<[string, Pin]> {
    return this.#store.export();
  }

  restorePin(peer: PeerKey, pin: Pin): boolean {
    return this.#store.restore(peerKey(peer), pin, this.#clock());
  }

  drainEvents(): AuditEvent[] {
    return this.#events.splice(0, this.#events.length);
  }

  droppedEvents(): number {
    return this.#droppedEvents;
  }

  observeSecuredConnection(protocol: string, secured: SecuredConnection<unknown>): Outcome {
    const mapped = this.#suiteMapper(protocol, secured);
    const unobservable = mapped === UNOBSERVABLE;
    const suite: SuiteId | null = mapped === UNOBSERVABLE ? null : mapped;
    const session: Session = {
      time: this.#clock(),
      identityAuthenticated: true,
      suite,
      bindingVerified: false,
      unobservable,
    };
    const outcome = this.#store.observe(peerKey(secured.remotePeer), session, this.#registry);
    this.#enqueue(outcome.events);
    return outcome;
  }

  #enqueue(events: readonly AuditEvent[]): void {
    for (const event of events) {
      if (this.#events.length >= this.#auditCapacity) {
        this.#events.shift();
        this.#droppedEvents += 1;
      }
      this.#events.push(event);
    }
  }
}
