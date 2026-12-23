import assert from "node:assert/strict";
import test from "node:test";

import {
  MAX_SUITES,
  OfferDuplicateSuiteError,
  OfferError,
  OfferTooManySuitesError,
  OfferTrailingBytesError,
  OfferTruncatedError,
  decodeOffer,
  encodeOffer,
  newOffer,
} from "../src/index.ts";
import { bytesToHex } from "../src/json_replay.ts";

// Builds wire bytes directly, so tests can craft inputs that encodeOffer
// refuses to produce (wrong counts, duplicates, oversized lists).
function wire(version: number, minPqLevel: number, count: number, suites: readonly number[]): Uint8Array {
  const out = new Uint8Array(4 + 2 * suites.length);
  out[0] = version >>> 8;
  out[1] = version & 0xff;
  out[2] = minPqLevel;
  out[3] = count;
  suites.forEach((suite, index) => {
    out[4 + 2 * index] = suite >>> 8;
    out[5 + 2 * index] = suite & 0xff;
  });
  return out;
}

function concat(left: Uint8Array, right: readonly number[]): Uint8Array {
  const out = new Uint8Array(left.length + right.length);
  out.set(left, 0);
  out.set(right, left.length);
  return out;
}

// Multiplying by an odd constant modulo 2^16 is a bijection, so these are
// always distinct, and they exercise both bytes of each suite id.
function distinctSuites(count: number): number[] {
  return Array.from({ length: count }, (_, index) => (index * 1021) & 0xffff);
}

test("every strict prefix of a valid offer is rejected as truncated", () => {
  for (const count of [1, 3, MAX_SUITES]) {
    const bytes = encodeOffer(newOffer(5, distinctSuites(count)));
    assert.deepStrictEqual(decodeOffer(bytes), newOffer(5, distinctSuites(count)));
    for (let length = 0; length < bytes.length; length++) {
      assert.throws(
        () => decodeOffer(bytes.subarray(0, length)),
        OfferTruncatedError,
        `prefix of length ${length} of a ${count}-suite offer was not truncated`,
      );
    }
  }
});

test("bytes appended after a valid offer are rejected as trailing", () => {
  const bases = [encodeOffer(newOffer(0, [0x11ec, 0x001d])), encodeOffer(newOffer(5, distinctSuites(MAX_SUITES)))];
  const extras = [[0x00], [0xff], [0x00, 0x1d]];
  for (const base of bases) {
    for (const extra of extras) {
      assert.throws(
        () => decodeOffer(concat(base, extra)),
        OfferTrailingBytesError,
        `offer ${bytesToHex(base)} plus ${bytesToHex(Uint8Array.from(extra))} was not trailing`,
      );
    }
  }
});

test("header count below the body is trailing bytes and above the body is truncated", () => {
  const suites = [0x11ec, 0x11ed, 0x001d];
  assert.throws(() => decodeOffer(wire(2, 0, 2, suites)), OfferTrailingBytesError);
  assert.throws(() => decodeOffer(wire(2, 0, 4, suites)), OfferTruncatedError);
  assert.throws(() => decodeOffer(wire(2, 0, 1, [])), OfferTruncatedError);
});

test("a count of 65 is refused as too many suites even when the body is present", () => {
  assert.throws(
    () => decodeOffer(wire(2, 0, 65, distinctSuites(65))),
    (error: unknown) => error instanceof OfferTooManySuitesError && error.count === 65,
  );
});

test("64 suites is the largest accepted list and round trips exactly", () => {
  const suites = distinctSuites(MAX_SUITES);
  const bytes = encodeOffer(newOffer(5, suites));
  const decoded = decodeOffer(bytes);
  assert.equal(decoded.suites.length, MAX_SUITES);
  assert.deepStrictEqual(decoded, newOffer(5, suites));
  assert.equal(bytesToHex(encodeOffer(decoded)), bytesToHex(bytes));
});

test("a duplicate at either end of a 64-suite list is rejected", () => {
  const first = distinctSuites(MAX_SUITES);
  first[1] = first[0];
  const last = distinctSuites(MAX_SUITES);
  last[MAX_SUITES - 1] = last[0];
  for (const suites of [first, last]) {
    assert.throws(
      () => decodeOffer(wire(2, 0, MAX_SUITES, [...suites])),
      (error: unknown) =>
        error instanceof OfferDuplicateSuiteError && error.suite === suites[0] && error.kind === "DuplicateSuite",
    );
  }
});

test("suite ids that differ in one byte are not duplicates", () => {
  const suites = [0x0100, 0x0001, 0x00ff, 0x0101];
  assert.deepStrictEqual(decodeOffer(wire(2, 0, suites.length, suites)), newOffer(0, suites));
});

test("zero and one suite counts are handled at the boundary", () => {
  // Count 0 with a trailing byte: trailing-byte and no-suite rejections are both
  // OfferErrors; the spec does not fix which one wins, so only the family is pinned.
  assert.throws(() => decodeOffer(Uint8Array.from([0x00, 0x02, 0x00, 0x00, 0xff])), OfferError);
  // Count 1 with no suite bytes is truncated, not accepted as an empty list.
  assert.throws(() => decodeOffer(Uint8Array.from([0x00, 0x02, 0x00, 0x01])), OfferTruncatedError);
});

test("decoding reads only the view's bytes, not the surrounding buffer", () => {
  const offer = newOffer(1, [0x11ec, 0x001d]);
  const encoded = encodeOffer(offer);
  const backing = concat(concat(Uint8Array.from([0xaa]), [...encoded]), [0xbb]);
  const view = backing.subarray(1, backing.length - 1);
  assert.deepStrictEqual(decodeOffer(view), offer);
  // Extending the view by one byte must count as trailing data, even though the
  // backing buffer has that byte.
  assert.throws(() => decodeOffer(backing.subarray(1)), OfferTrailingBytesError);
});

test("encoding checks suite count before copying any array elements", () => {
  const offer = newOffer(0, distinctSuites(MAX_SUITES + 1));
  Object.defineProperty(offer.suites, 0, { get() { assert.fail("read an oversized list"); } });
  assert.throws(() => encodeOffer(offer), OfferTooManySuitesError);
});

test("a proxy cannot supply an invalid suite count to the encoder", () => {
  for (const length of [-1, NaN, 0.5, "1"]) {
    const suites = new Proxy([0x001d], {
      get(target, key) {
        return key === "length" ? length : Reflect.get(target, key);
      },
    });
    assert.throws(() => encodeOffer({ picrVersion: 2, minPqLevel: 0, suites }));
  }
});
