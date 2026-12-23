import assert from "node:assert/strict";
import test from "node:test";

import { OfferError, decodeOffer, encodeOffer, newOffer } from "../src/index.ts";
import { bytesToHex } from "../src/json_replay.ts";

const MASK64 = (1n << 64n) - 1n;

class SplitMix64 {
  #state: bigint;

  constructor(seed: bigint) {
    this.#state = seed & MASK64;
  }

  next(): bigint {
    this.#state = (this.#state + 0x9e3779b97f4a7c15n) & MASK64;
    let z = this.#state;
    z = ((z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n) & MASK64;
    z = ((z ^ (z >> 27n)) * 0x94d049bb133111ebn) & MASK64;
    return z ^ (z >> 31n);
  }

  below(limit: number): number {
    return Number(this.next() % BigInt(limit));
  }
}

function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
  return left.length === right.length && left.every((byte, index) => byte === right[index]);
}

test("random decode inputs only produce offer errors and accepted inputs round trip", () => {
  const rng = new SplitMix64(0x706963722d6a7321n);
  let accepted = 0;
  let rejected = 0;
  const cases = 6000;
  for (let index = 0; index < cases; index++) {
    let bytes: Uint8Array;
    if (index < 1000) {
      const count = 1 + rng.below(24);
      const suites: number[] = [];
      while (suites.length < count) {
        const suite = rng.below(0x10000);
        if (!suites.includes(suite)) {
          suites.push(suite);
        }
      }
      bytes = encodeOffer(newOffer(rng.below(6), suites));
      if (index % 3 === 0) {
        bytes = bytes.slice();
        bytes[rng.below(bytes.length)] ^= 1 << rng.below(8);
      }
    } else {
      const length = rng.below(161);
      bytes = new Uint8Array(length);
      for (let offset = 0; offset < length; offset++) {
        bytes[offset] = rng.below(256);
      }
    }

    let offer: ReturnType<typeof decodeOffer>;
    try {
      offer = decodeOffer(bytes);
    } catch (error) {
      const errorName = error instanceof Error ? error.constructor.name : typeof error;
      assert.ok(
        error instanceof OfferError,
        `case ${index}: decode threw ${errorName}, not an OfferError`,
      );
      rejected++;
      continue;
    }
    // Outside the try: an error while re-encoding is a failure, not a rejection.
    accepted++;
    assert.equal(
      bytesEqual(encodeOffer(offer), bytes),
      true,
      `case ${index}: accepted input did not round trip: ${bytesToHex(bytes)}`,
    );
  }
  assert.notEqual(accepted, 0, "random decode test accepted zero inputs");
  assert.notEqual(rejected, 0, "random decode test rejected zero inputs");
});
