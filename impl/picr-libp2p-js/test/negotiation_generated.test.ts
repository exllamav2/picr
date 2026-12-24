import "../test-support/time-limit.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import type { PeerId } from "@libp2p/interface";

import { NegotiationError } from "../src/index.ts";
import { decodeNegotiation, encodeNegotiation, readNegotiationFrame } from "../src/negotiation.ts";
import type { NegotiationRole } from "../src/negotiation.ts";

// The generated decode cases that tools/check_codec_properties.py negotiation
// writes into PICR_NEGOTIATION_CASES. The expected outcome comes from the
// independent model in tools/test_negotiation_check.py.

interface DecodeCase {
  name: string;
  frame_hex: string;
  role: NegotiationRole;
  expect:
    | { result: "closed" }
    | { result: "refused"; kind: string; raw_hex?: string }
    | { result: "message"; protocols: string[]; raw_hex: string };
}

const casesPath = process.env.PICR_NEGOTIATION_CASES;

const peer = { toString: () => "peer" } as PeerId;
const session = { peer, ran: "/noise" };

/** A ByteStream over `bytes`: read({bytes: n}) needs exactly n bytes. */
function stream(bytes: Buffer) {
  let pos = 0;
  return {
    read: (options?: { bytes?: number }) => {
      const want = options?.bytes ?? bytes.length - pos;
      if (pos + want > bytes.length) {
        return Promise.reject(new Error("the connection was closed"));
      }
      const chunk = bytes.subarray(pos, pos + want);
      pos += want;
      return Promise.resolve({
        get: (index: number) => chunk[index],
        subarray: () => chunk,
      });
    },
  };
}

test("generated decode cases match the model", async (t) => {
  if (!casesPath) {
    t.skip("PICR_NEGOTIATION_CASES is not set");
    return;
  }
  const { decode }: { decode: DecodeCase[] } = JSON.parse(readFileSync(casesPath, "utf8"));
  assert.ok(decode.length > 0, "no generated negotiation cases");
  for (const testCase of decode) {
    await t.test(testCase.name, async () => {
      const input = Buffer.from(testCase.frame_hex, "hex");
      const expected = testCase.expect;
      let frame;
      let error: unknown = null;
      try {
        frame = await readNegotiationFrame(stream(input), session);
      } catch (caught) {
        error = caught;
      }
      if (expected.result === "closed") {
        assert.ok(error instanceof Error && !(error instanceof NegotiationError), `${testCase.name}: ${error}`);
        return;
      }
      if (expected.result === "refused" && expected.kind === "Unexpected") {
        assert.ok(error instanceof NegotiationError && error.kind === "Unexpected", `${testCase.name}: ${error}`);
        return;
      }
      assert.equal(error, null, `${testCase.name}: frame read failed`);
      assert.ok(frame);
      if (expected.result === "refused") {
        assert.equal(expected.kind, "Malformed", testCase.name);
        assert.equal(Buffer.from(frame.bytes).toString("hex"), expected.raw_hex, testCase.name);
        assert.throws(() => decodeNegotiation(frame.line, testCase.role), undefined, testCase.name);
        return;
      }
      const protocols = decodeNegotiation(frame.line, testCase.role);
      assert.deepEqual(protocols, expected.protocols, testCase.name);
      assert.equal(Buffer.from(frame.bytes).toString("hex"), expected.raw_hex, testCase.name);
      // A decoded message has exactly one encoding: its own.
      assert.deepEqual(
        encodeNegotiation(testCase.role, protocols),
        frame.bytes,
        `${testCase.name}: re-encode`,
      );
    });
  }
});
