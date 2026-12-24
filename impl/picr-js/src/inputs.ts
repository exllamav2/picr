// Copy fields explicitly. A typed field can be inherited, non-enumerable,
// or an accessor. Check and use the same values throughout one operation.
import type { Pin, PinPolicy } from "./pin.ts";
import { MAX_PQ_LEVEL } from "./suite.ts";
import { requireBool, requireObject, requireU16, requireU64, requireU8 } from "./validation.ts";

export function copyPolicy(input: PinPolicy): PinPolicy {
  requireObject("policy", input);
  const { globalMinPqLevel, onWeakened, onBindingLost, onUnknownSuite, maxAge, capacity } = input;
  return { globalMinPqLevel, onWeakened, onBindingLost, onUnknownSuite, maxAge, capacity };
}

export function validatePinRecord(pin: Pin): void {
  requireU8("pin.level", pin.level);
  requireBool("pin.binding", pin.binding);
  requireU64("pin.lastRefreshed", pin.lastRefreshed);
  if (pin.lastSuite !== undefined && pin.lastSuite !== null) {
    requireU16("pin.lastSuite", pin.lastSuite);
  }
}

/** Why no session can have produced this record, or null. */
export function impossibleRecord(pin: Pin): "level_above_maximum" | "no_evidence" | null {
  if (pin.level > MAX_PQ_LEVEL) {
    return "level_above_maximum";
  }
  return pin.level === 0 && !pin.binding ? "no_evidence" : null;
}

const SURROGATE = /[\ud800-\udfff]/;

/**
 * The order of the UTF-8 bytes, which is the order of Unicode scalar values.
 * JavaScript puts supplementary characters before U+E000 through U+FFFF.
 */
export function comparePeers(left: string, right: string): number {
  const limit = Math.min(left.length, right.length);
  for (let i = 0; i < limit; i++) {
    const difference = left.codePointAt(i)! - right.codePointAt(i)!;
    if (difference !== 0) return difference;
  }
  return left.length - right.length;
}

/** Sorts peer keys in place by their UTF-8 bytes and returns them. */
export function sortPeers(peers: string[]): string[] {
  // Both orders are the same without surrogates, and the engine is faster.
  return peers.some((peer) => SURROGATE.test(peer)) ? peers.sort(comparePeers) : peers.sort();
}
