/**
 * The warning for a refused session or a refused negotiation check, and for an
 * accepted session below the learned pin.
 *
 * One line with the peer, the protocol, the reason and the advice. At most one
 * line per peer in 10 minutes, and lines for at most 100 peers in that time, so
 * a peer that keeps trying cannot fill the log. A peer below its static pin
 * gets its line even after 100 others. left_out counts the lines that were left
 * out since the last one. Refusals and accepted sessions are counted apart. A
 * full pin store has a line of its own, at most once in an hour, and a key
 * exchange that the guard cannot see has one, once for each protocol. The guards
 * in all four languages use the same messages, fields and texts.
 */
import { Action } from "picr-js";
import type { Outcome } from "picr-js";

import type { GuardLogger } from "./log.ts";
import type { NegotiationErrorKind } from "./negotiation.ts";

declare const performance: { now(): number };

const PERIOD_MS = 600_000;
const MAX_PEERS = 100;
const STORE_FULL_PERIOD_MS = 3_600_000;
const MAX_UNSEEN_PROTOCOLS = 16;

export const REFUSED_SESSION = "picr: refused session";
export const REFUSED_NEGOTIATION = "picr: refused negotiation check";
export const WEAKER_SESSION = "picr: weaker session accepted";
export const STORE_FULL = "picr: pin store is full";
export const ADVICE_STORE_FULL = "new peers get no pin: raise the capacity of the pin policy";
const UNSEEN = "picr: cannot see the key exchange";
const ADVICE_UNSEEN = "no learned pin is made or checked for such sessions, "
  + "see 'What the guard sees' in the README";

// A level in a reason can have a note that explains it.
const NOTE_UNOBSERVED = " (the transport cannot report its key exchange)";
const NOTE_UNKNOWN_SUITE = " (the suite is unknown)";
const NOTE_UNGUARDED = " (no guard wraps its security protocol)";

const ADVICE_STATIC_PIN = "a reset does not help against a static pin";
const ADVICE_GLOBAL_FLOOR = "a reset does not help against the global floor";
const ADVICE_UNKNOWN_SUITE = "a reset does not help: the policy refuses unknown suites";
const ADVICE_UNGUARDED = "wrap every security protocol, and leave out those that do not prove who the peer is, "
  + "such as plaintext";
const ADVICE_REGISTRY = "add the suite to the registry if it is strong enough";
const ADVICE_RESET = "if the peer changed on purpose, call reset(peer)";
export const ADVICE_ACCEPTED = "the default policy would refuse this session";
// Several findings can refuse one session. The first of their texts in this
// order is the advice, because it holds even if the others are solved.
const ADVICE_ORDER = [
  ADVICE_STATIC_PIN,
  ADVICE_GLOBAL_FLOOR,
  ADVICE_UNKNOWN_SUITE,
  ADVICE_UNGUARDED,
  ADVICE_REGISTRY,
  ADVICE_RESET,
];

/** What to do about a refused negotiation check. */
export function negotiationAdvice(kind: NegotiationErrorKind): string {
  return kind === "Absent"
    ? "update the peer or do not require the check"
    : "a reset does not help against a refused negotiation check";
}

/** The reason and the advice for a session that the pin store refused. */
export function describeRefusal(outcome: Outcome): { reason: string; advice: string } {
  // A finding that the policy only logs is no reason, but it can explain one: a
  // session with an unknown suite has level 0, whatever the suite is.
  const kinds = outcome.events.map(({ kind }) => kind);
  const unobserved = kinds.some((kind) => kind.kind === "TransportUnobserved");
  const unguarded = kinds.some((kind) => kind.kind === "Unauthenticated");
  const unknownSuite = !unobserved && !unguarded && kinds.some(
    (kind) => kind.kind === "Finding" && kind.action !== Action.Refuse && kind.finding.kind === "SuiteUnknown",
  );
  const note = unobserved
    ? NOTE_UNOBSERVED
    : unguarded ? NOTE_UNGUARDED : unknownSuite ? NOTE_UNKNOWN_SUITE : "";
  // Without a guard, a reset could let an attacker in.
  const changed = unguarded ? ADVICE_UNGUARDED : ADVICE_RESET;

  const reasons: string[] = [];
  const advices = new Set<string>();
  for (const kind of kinds) {
    if (kind.kind !== "Finding" || kind.action !== Action.Refuse) {
      continue;
    }
    const { finding } = kind;
    switch (finding.kind) {
      case "SuiteUnknown":
        reasons.push(`the suite is unknown${note}`);
        advices.add(ADVICE_UNKNOWN_SUITE);
        break;
      case "BelowGlobalFloor":
        reasons.push(`level ${finding.actual} is below the global floor ${finding.floor}${note}`);
        advices.add(ADVICE_GLOBAL_FLOOR);
        break;
      case "BelowStaticPin":
        reasons.push(`level ${finding.actual} is below the static pin ${finding.pinned}${note}`);
        advices.add(ADVICE_STATIC_PIN);
        break;
      case "SuiteWeakened":
        reasons.push(belowLearnedPin(finding, note));
        // A reset would give up the pin of a peer that has moved to a suite
        // which this registry does not have.
        advices.add(unknownSuite ? ADVICE_REGISTRY : changed);
        break;
      case "BindingLost":
        reasons.push("the session has no binding, but earlier sessions had one");
        advices.add(changed);
        break;
    }
  }
  const advice = ADVICE_ORDER.find((candidate) => advices.has(candidate)) ?? ADVICE_RESET;
  return { reason: reasons.join("; "), advice };
}

/**
 * The reason for the line about a session that the pin store accepted although
 * it is below the learned pin, or null for any other session. The counters and
 * the audit events have the findings of other kinds.
 */
export function describeWeaker(outcome: Outcome): string | null {
  let note = "";
  for (const { kind } of outcome.events) {
    if (kind.kind === "Unauthenticated") {
      note = NOTE_UNGUARDED;
    }
    if (kind.kind !== "Finding") {
      continue;
    }
    if (kind.finding.kind === "SuiteUnknown") {
      note = NOTE_UNKNOWN_SUITE;
    } else if (kind.finding.kind === "SuiteWeakened") {
      return belowLearnedPin(kind.finding, note);
    }
  }
  return null;
}

function belowLearnedPin({ actual, pinned }: { actual: number; pinned: number }, note: string): string {
  return `level ${actual} is below the learned pin ${pinned}${note}`;
}

/** Writes that the pin store is full, at most once in an hour. */
export class StoreFullLog {
  readonly #logger: GuardLogger;
  #written: number | null = null;

  constructor(logger: GuardLogger) {
    this.#logger = logger;
  }

  /** Write the line, unless the last one is less than an hour old. */
  write(pins: number): void {
    const now = performance.now();
    if (this.#written !== null && now - this.#written < STORE_FULL_PERIOD_MS) {
      return;
    }
    this.#written = now;
    try {
      this.#logger.warn(STORE_FULL, { pins, advice: ADVICE_STORE_FULL });
    } catch {
      // A broken logger must not change what happens to the connection.
    }
  }
}

/** Writes that the guard cannot see the key exchange, once for each protocol. */
export class UnseenLog {
  readonly #logger: GuardLogger;
  // The protocols that have had their line. The host chooses the names, so their
  // number has a limit.
  readonly #written = new Set<string>();

  constructor(logger: GuardLogger) {
    this.#logger = logger;
  }

  /** Write the line, unless this protocol has had it. */
  write(protocol: string): void {
    if (this.#written.has(protocol) || this.#written.size >= MAX_UNSEEN_PROTOCOLS) {
      return;
    }
    this.#written.add(protocol);
    try {
      this.#logger.warn(UNSEEN, { protocol, advice: ADVICE_UNSEEN });
    } catch {
      // A broken logger must not change what happens to the connection.
    }
  }
}

/** Writes the lines of one kind and counts the ones that are left out. */
export class SessionLog {
  readonly #logger: GuardLogger;
  // Peer to the time of its line, oldest first.
  readonly #written = new Map<string, number>();
  #leftOut = 0;

  constructor(logger: GuardLogger) {
    this.#logger = logger;
  }

  /** Let this peer have its next line at once. */
  forget(peer: string): void {
    this.#written.delete(peer);
  }

  /** Write the line, unless the limit says to leave it out. */
  write(peer: string, protocol: string, reason: string, advice: string, message = REFUSED_SESSION): void {
    // The operator has named the peers with a static pin. They get their line
    // even if other peers, whose identities cost nothing, have used up the lines.
    const named = advice === ADVICE_STATIC_PIN;
    const now = performance.now();
    for (const [oldest, time] of this.#written) {
      if (now - time < PERIOD_MS) {
        break;
      }
      this.#written.delete(oldest);
    }
    if (this.#written.has(peer) || (this.#written.size >= MAX_PEERS && !named)) {
      this.#leftOut += 1;
      return;
    }
    this.#written.set(peer, now);
    const fields = { peer, protocol, reason, advice, left_out: this.#leftOut };
    this.#leftOut = 0;
    try {
      this.#logger.warn(message, fields);
    } catch {
      // A broken logger must not change what happens to the connection.
    }
  }
}
