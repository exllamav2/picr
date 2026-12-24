/**
 * The warning for a refused session or a refused negotiation check.
 *
 * One line with the peer, the protocol, the reason and the fix. At most one
 * line per peer in 10 minutes, and lines for at most 100 peers in that time, so
 * a peer that keeps trying cannot fill the log. left_out counts the refusals
 * without a line since the last one. The guards in the other languages follow
 * the same rules.
 */
import { Action } from "picr-js";
import type { Finding, Outcome } from "picr-js";

import type { GuardLogger } from "./guard.ts";
import type { NegotiationErrorKind } from "./negotiation.ts";

declare const performance: { now(): number };

const PERIOD_MS = 600_000;
const MAX_PEERS = 100;

const FIX_LEARNED = "if the peer has a good reason to be weaker now, forget its pin with Guard.reset";
const FIX_CHANGED = "something between the peers may have changed the negotiation, a reset does not help";

/** What to do about a refused negotiation check. */
export function negotiationFix(kind: NegotiationErrorKind): string {
  switch (kind) {
    case "Mismatch":
    case "NoCommonProtocol":
      return FIX_CHANGED;
    case "Absent":
      return "update the peer or do not require the check";
    default:
      return "look at the software of the peer, a reset does not help";
  }
}

function describeFinding(finding: Finding): { reason: string; fix: string } | null {
  switch (finding.kind) {
    case "SuiteUnknown":
      return { reason: "the key exchange is not known", fix: "add the suite to the registry or the mapper" };
    case "BelowStaticPin":
      return {
        reason: `level ${finding.actual} is below the static pin ${finding.pinned}`,
        fix: "update the peer or change its static pin",
      };
    case "BelowGlobalFloor":
      return {
        reason: `level ${finding.actual} is below the global floor ${finding.floor}`,
        fix: "update the peer or lower the global floor",
      };
    case "SuiteWeakened":
      return { reason: `level ${finding.actual} is below the learned level ${finding.pinned}`, fix: FIX_LEARNED };
    case "BindingLost":
      return { reason: "the session has no binding, an earlier one had", fix: FIX_LEARNED };
    default:
      return null;
  }
}

/** The reason and the fix for a session that the pin store refused. */
export function describeRefusal(outcome: Outcome): { reason: string; fix: string } {
  const reasons: string[] = [];
  const fixes = new Set<string>();
  for (const { kind } of outcome.events) {
    // A finding that the policy only logs is no reason, but an unknown key
    // exchange is why the level is 0.
    if (kind.kind !== "Finding" || (kind.action !== Action.Refuse && kind.finding.kind !== "SuiteUnknown")) {
      continue;
    }
    const described = describeFinding(kind.finding);
    if (described !== null) {
      reasons.push(described.reason);
      fixes.add(described.fix);
    }
  }
  return { reason: reasons.join("; "), fix: [...fixes].join("; ") };
}

/** Writes the refusal lines and counts the ones that are left out. */
export class RefusalLog {
  readonly #logger: GuardLogger;
  // Peer to the time of its line, oldest first.
  readonly #written = new Map<string, number>();
  #leftOut = 0;

  constructor(logger: GuardLogger) {
    this.#logger = logger;
  }

  /** Let the next refusal of this peer write a line again. */
  forget(peer: string): void {
    this.#written.delete(peer);
  }

  /** Write the line, unless the limit says to leave it out. */
  write(peer: string, protocol: string, reason: string, fix: string): void {
    const now = performance.now();
    for (const [oldest, time] of this.#written) {
      if (now - time < PERIOD_MS) {
        break;
      }
      this.#written.delete(oldest);
    }
    if (this.#written.has(peer) || this.#written.size >= MAX_PEERS) {
      this.#leftOut += 1;
      return;
    }
    this.#written.set(peer, now);
    const fields = { peer, protocol, reason, fix, left_out: this.#leftOut };
    this.#leftOut = 0;
    try {
      this.#logger.warn("picr refused a session", fields);
    } catch {
      // A broken logger must not change what happens to the connection.
    }
  }
}
