import "../test-support/time-limit.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import type { PeerId } from "@libp2p/interface";
import { byteStream, multiaddrConnectionPair } from "@libp2p/utils";

import { NegotiationError } from "../src/index.ts";
import {
  checkNegotiation,
  decodeNegotiation,
  encodeNegotiation,
  readNegotiationFrame,
  replayNegotiation,
  runNegotiation,
} from "../src/negotiation.ts";
import type { NegotiationRole } from "../src/negotiation.ts";
import { waitFor } from "../test-support/helpers.ts";

interface VectorError {
  error: { kind: string; expected?: string };
}

interface Vectors {
  version: number;
  messages: Array<{ name: string; role: NegotiationRole; protocols: string[]; hex: string }>;
  malformed_messages: Array<{ name: string; role: NegotiationRole; hex: string }>;
  malformed_frames: Array<{ name: string; hex: string }>;
  check: Array<{ name: string; dialer: string[]; listener: string[]; ran: string; result: { ok: string } | VectorError }>;
  exchanges: Array<{
    name: string;
    role: NegotiationRole;
    protocols: string[];
    ran: string;
    receive: string;
    send: string;
    result: "verified" | "absent" | VectorError;
    replay?: { local_write: string; channel_write: string; channel_read: string; local_read: string };
  }>;
}

const vectors: Vectors = JSON.parse(
  readFileSync(new URL("../../../tests/vectors/bp_c_libp2p.json", import.meta.url), "utf8"),
);
const peer = { toString: () => "peer" } as PeerId;

function fromHex(hex: string): Buffer {
  const bytes = Buffer.from(hex, "hex");
  assert.equal(bytes.length * 2, hex.length);
  return bytes;
}

function pieces(bytes: Buffer, size: number): Buffer[] {
  const count = Math.ceil(bytes.length / size);
  return Array.from({ length: count }, (_, index) => bytes.subarray(index * size, (index + 1) * size));
}

/** A connection that receives `bytes` in pieces and keeps what is sent on it. */
function recorded(bytes: Buffer, size: number) {
  const [connection, remote] = multiaddrConnectionPair({ capacity: Infinity });
  const sent: Uint8Array[] = [];
  const send = connection.send;
  connection.send = (data) => {
    sent.push(data.subarray());
    return send.call(connection, data);
  };
  for (const piece of pieces(bytes, size)) {
    remote.send(piece);
  }
  return { connection, remote, sent: () => Buffer.concat(sent) };
}

async function caught(work: Promise<unknown>): Promise<Error> {
  try {
    await work;
  } catch (error) {
    assert.ok(error instanceof Error);
    return error;
  }
  return assert.fail("nothing was refused");
}

/** Compare an error with the vector notation. */
function assertError(name: string, error: Error, { error: want }: VectorError): void {
  if (want.kind === "Closed") {
    assert.equal(error.name, "UnexpectedEOFError", `${name}: ${error.message}`);
    return;
  }
  assert.ok(error instanceof NegotiationError, `${name}: ${error.stack}`);
  assert.deepEqual([error.kind, error.expected], [want.kind, want.expected], name);
}

test("the vector file has cases of every type", () => {
  assert.equal(vectors.version, 1);
  for (const cases of [vectors.messages, vectors.malformed_messages, vectors.malformed_frames, vectors.check, vectors.exchanges]) {
    assert.ok(cases.length > 0);
  }
});

test("negotiation message vectors", async () => {
  for (const { name, role, protocols, hex } of vectors.messages) {
    const wire = fromHex(hex);
    assert.deepEqual(Buffer.from(encodeNegotiation(role, protocols)), wire, name);
    const { connection } = recorded(wire, 1);
    const frame = await readNegotiationFrame(byteStream(connection), { peer, ran: "/noise" });
    assert.deepEqual(Buffer.from(frame.bytes), wire, name);
    assert.deepEqual(decodeNegotiation(frame.line, role), protocols, name);
  }
});

test("malformed negotiation vectors", async () => {
  for (const { name, role, hex } of vectors.malformed_messages) {
    const { connection } = recorded(fromHex(hex), 1);
    const frame = await readNegotiationFrame(byteStream(connection), { peer, ran: "/noise" });
    assert.ok(frame.line.startsWith("/picr/negotiation/0.1.0:"), name);
    assert.throws(() => decodeNegotiation(frame.line, role), name);
  }
  const details: Record<string, string> = {
    empty_frame: "the frame is empty",
    length_not_shortest: "the frame length is not in its shortest form",
    no_line_feed: "the frame does not end with a line feed",
  };
  for (const { name, hex } of vectors.malformed_frames) {
    const { connection } = recorded(fromHex(hex), 1);
    const error = await caught(readNegotiationFrame(byteStream(connection), { peer, ran: "/noise" }));
    assertError(name, error, { error: { kind: "Unexpected" } });
    const detail = details[name] ?? "the frame is too long";
    assert.equal(error.message, `picr negotiation check refused connection with peer: unexpected answer: ${detail}`);
  }
});

test("negotiation check vectors", async () => {
  for (const { name, dialer, listener, ran, result } of vectors.check) {
    const work = async () => checkNegotiation(dialer, listener, { peer, ran });
    if ("ok" in result) {
      assert.equal(result.ok, ran, name);
      await work();
    } else {
      assertError(name, await caught(work()), result);
    }
  }
});

test("negotiation exchange vectors", async () => {
  for (const { name, role, protocols, ran, receive, send, result, replay } of vectors.exchanges) {
    for (const size of [1, 7, 4096]) {
      // The bytes after the exchange belong to the muxer, even if they arrive
      // together with its last frame.
      const after = replay === undefined ? Buffer.from("after") : fromHex(replay.channel_read);
      const received = typeof result === "string" ? Buffer.concat([fromHex(receive), after]) : fromHex(receive);
      const { connection, remote, sent } = recorded(received, size);
      const run = runNegotiation(connection, { peer, role, own: protocols, ran });
      if (typeof result !== "string") {
        const error = caught(run);
        await waitFor(() => sent().length === fromHex(send).length, `${name}: the exchange did not send its part`);
        await remote.close();
        assertError(name, await error, result);
        assert.deepEqual(sent(), fromHex(send), `${name}: sent bytes`);
        continue;
      }
      assert.equal(await run, result === "verified", name);
      assert.deepEqual(sent(), fromHex(send), `${name}: sent bytes`);
      // The muxer negotiation follows every exchange that does not refuse.
      assert.notEqual(replay, undefined, `${name}: no replay`);
      let unread = after;
      if (replay !== undefined) {
        // The local muxer negotiation does not notice the exchange.
        for (const piece of pieces(fromHex(replay.local_write), size)) {
          assert.equal(connection.send(piece), true, name);
        }
        assert.deepEqual(sent(), fromHex(send + replay.channel_write), `${name}: replayed bytes`);
        unread = fromHex(replay.local_read);
      }
      if (unread.length > 0) {
        const read = await byteStream(connection).read({ bytes: unread.length });
        assert.deepEqual(Buffer.from(read.subarray()), unread, `${name}: unread bytes`);
      }
      assert.equal(connection.readBufferLength, 0, name);
    }
  }
});

test("the replay refuses a muxer negotiation without a header", () => {
  for (const line of ["\x0d/yamux/1.0.0\n", "\x13/multistream/1.0.1\n"]) {
    const { connection, sent } = recorded(Buffer.alloc(0), 1);
    replayNegotiation(connection, new Uint8Array());
    assert.throws(() => connection.send(Buffer.from(line)), {
      message: "picr negotiation check: the local muxer negotiation did not start with a multistream-select header",
    });
    assert.equal(sent().length, 0);
  }
});

test("the replay sends nothing in place of the header", () => {
  const header = Buffer.from("\x13/multistream/1.0.0\n");
  const muxer = Buffer.from("\x0d/yamux/1.0.0\n");
  for (const size of [1, header.length]) {
    const [connection] = multiaddrConnectionPair({ capacity: Infinity });
    const sent: string[] = [];
    connection.send = (data) => sent.push(Buffer.from(data.subarray()).toString()) > 0;
    replayNegotiation(connection, new Uint8Array());
    for (const piece of pieces(header, size)) {
      assert.equal(connection.send(piece), true);
    }
    assert.deepEqual(sent, []);
    connection.send(muxer);
    assert.deepEqual(sent, [muxer.toString()]);
  }
});

test("protocol lists that do not fit into a message are rejected", () => {
  for (const [protocols, message] of [
    [[], "the protocol list is empty"],
    [["noise"], 'protocol "noise" does not start with a slash and a name'],
    [["/"], 'protocol "/" does not start with a slash and a name'],
    [["/a,b"], 'protocol "/a,b" has a character that is not allowed'],
    [["/a b"], 'protocol "/a b" has a character that is not allowed'],
    [["/a\x1b\x7f\x9b\xff"], String.raw`protocol "/a\u001b\x7f\x9b\xff" has a character that is not allowed`],
    [["/a", "/b", "/a"], 'protocol "/a" is listed twice'],
    [[`/${"a".repeat(1000)}`], "the protocol list needs 1035 bytes, the limit is 1024"],
  ] as const) {
    assert.throws(() => encodeNegotiation("listener", protocols), { message });
  }
});
