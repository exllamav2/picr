/**
 * The warning for a refused session or a refused negotiation check.
 *
 * One line with the peer, the protocol, the reason and what to do. At most one
 * line per peer in 10 minutes, and lines for at most 100 peers in that time, so
 * a peer that keeps trying cannot fill the log. Each line says how many were
 * left out since the last one. The guards in the other languages follow the
 * same rules.
 */
import { Action } from "picr-js";
import type { Finding, Outcome } from "picr-js";

// Node and browsers both have these. The package compiles without the types of
// either one, so that it runs in both.
declare const console: { warn(line: string): void };
declare const performance: { now(): number };

const PERIOD_MS = 600_000;
const MAX_PEERS = 100;

// Peer IDs and protocol ids are written as they are. Anything else is quoted.
const PLAIN = /^[A-Za-z0-9/._+-]+$/;

/** A string in quotes, in printable ASCII, so that it cannot start a new line. */
function quote(value: string): string {
  return JSON.stringify(value).replace(
    /[^\x20-\x7e]/g,
    (character) => `\\u${character.charCodeAt(0).toString(16).padStart(4, "0")}`,
  );
}

function field(value: string): string {
  return PLAIN.test(value) ? value : quote(value);
}

/** The reason and the advice for a session that the pin store refused. */
export function describeRefusal(outcome: Outcome): { reason: string; advice: string } {
  const unobserved = outcome.events.some(({ kind }) => kind.kind === "TransportUnobserved");
  const note = unobserved ? " (the transport cannot report its key exchange)" : "";
  const findings: Finding[] = [];
  for (const { kind } of outcome.events) {
    if (kind.kind === "Finding" && kind.action === Action.Refuse) {
      findings.push(kind.finding);
    }
  }
  const reasons = findings.map((finding) => {
    switch (finding.kind) {
      case "BelowStaticPin":
        return `level ${finding.actual} is below the static pin ${finding.pinned}${note}`;
      case "BelowGlobalFloor":
        return `level ${finding.actual} is below the global floor ${finding.floor}${note}`;
      case "SuiteWeakened":
        return `level ${finding.actual} is below the learned pin ${finding.pinned}${note}`;
      case "BindingLost":
        return "the session has no binding, but earlier sessions had one";
      case "SuiteUnknown":
        return `the suite is unknown${note}`;
      default:
        return finding.kind;
    }
  });
  const has = (kind: Finding["kind"]): boolean => findings.some((finding) => finding.kind === kind);
  let advice = "if the peer changed on purpose, call reset(peer)";
  if (has("BelowStaticPin")) {
    advice = "a reset does not help against a static pin";
  } else if (has("BelowGlobalFloor")) {
    advice = "a reset does not help against the global floor";
  } else if (has("SuiteUnknown")) {
    advice = "a reset does not help: the policy refuses unknown suites";
  }
  return { reason: reasons.join("; ") || "the policy refused it", advice };
}

/** Writes the refusal lines and counts the ones that are left out. */
export class RefusalLog {
  readonly #warn: (line: string) => void;
  // Peer to the time of its line, oldest first.
  readonly #written = new Map<string, number>();
  #leftOut = 0;

  constructor(warn: (line: string) => void = (line) => console.warn(line)) {
    this.#warn = warn;
  }

  /** Let the next refusal of this peer write a line again. */
  forget(peer: string): void {
    this.#written.delete(peer);
  }

  /** Write the line, unless the limit says to leave it out. */
  write(what: string, peer: string, protocol: string, reason: string, advice: string): void {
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
    const line = `picr: refused ${what} peer=${field(peer)} protocol=${field(protocol)} `
      + `reason=${quote(reason)} advice=${quote(advice)} left_out=${this.#leftOut}`;
    this.#leftOut = 0;
    try {
      this.#warn(line);
    } catch {
      // A broken log target must not change what happens to the connection.
    }
  }
}
