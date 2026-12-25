// The one text form of a peer ID, against tests/vectors/peer_ids.json.

import "../test-support/time-limit.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { publicKeyFromProtobuf } from "@libp2p/crypto/keys";
import type { PeerId, SecuredConnection } from "@libp2p/interface";
import { peerIdFromPublicKey } from "@libp2p/peer-id";
import { Verdict, defaultPinPolicy } from "picr-js";

import { Guard, canonicalPeerId } from "../src/index.ts";

interface Vectors {
  version: number;
  peers: Array<{ keyType: string; publicKey: string; peerId: string; cids: string[] }>;
  invalid: Array<{ text: string; why: string }>;
}

const vectors: Vectors = JSON.parse(
  readFileSync(new URL("../../../tests/vectors/peer_ids.json", import.meta.url), "utf8"),
);

/** A TLS session without a group, so level 0 under a static pin. */
function classicalSession(peer: string): SecuredConnection<unknown> {
  const connection = { socket: { getEphemeralKeyInfo: () => ({ name: "X25519" }) } } as never;
  return { connection, remotePeer: { toString: () => peer } as PeerId };
}

test("every form of a peer ID has one base58 text", () => {
  assert.equal(vectors.version, 1);
  assert.deepEqual(vectors.peers.map(({ keyType }) => keyType), ["Ed25519", "Secp256k1", "ECDSA", "RSA"]);
  for (const { keyType, peerId, cids } of vectors.peers) {
    assert.equal(canonicalPeerId(peerId), peerId, keyType);
    for (const cid of cids) {
      assert.equal(canonicalPeerId(cid), peerId, `${keyType} ${cid}`);
    }
  }
});

test("js-libp2p writes the same base58 text", () => {
  for (const { keyType, publicKey, peerId } of vectors.peers) {
    // @libp2p/crypto 5.2.1 cannot read the ECDSA public key of go-libp2p.
    if (keyType === "ECDSA") {
      continue;
    }
    const key = publicKeyFromProtobuf(Buffer.from(publicKey, "hex"));
    assert.equal(peerIdFromPublicKey(key).toString(), peerId, keyType);
  }
});

test("other text is not a peer ID", () => {
  assert.ok(vectors.invalid.length > 0);
  for (const { text, why } of vectors.invalid) {
    assert.throws(() => canonicalPeerId(text), RangeError, why);
  }
  for (const value of [undefined, null, 1, {}, ["12D3KooW"]]) {
    assert.throws(() => canonicalPeerId(value as never), TypeError);
  }
});

test("the identity multihash of a URL is no peer ID", () => {
  // The library reads this one as https://example.com and writes it as a CID.
  assert.throws(() => canonicalPeerId("1Ggae2Kv633oqNs8iWjoCWHQ21cg"), RangeError);
});

test("a static pin written as a CID holds", () => {
  for (const { peerId, cids } of vectors.peers) {
    for (const cid of cids) {
      const guard = new Guard(defaultPinPolicy());
      guard.setStaticPin(cid, 3);
      const outcome = guard.observeSecuredConnection("/tls/1.0.0", classicalSession(peerId));
      assert.equal(outcome.verdict, Verdict.Refuse, cid);
    }
  }
});

test("every method keys the base58 text", () => {
  const { peerId, cids: [base32, base36] } = vectors.peers[0];
  const guard = new Guard(defaultPinPolicy(), { clock: () => 1_000n });
  const pin = { level: 3, binding: false, lastRefreshed: 1_000n };
  assert.equal(guard.restorePin(base32, pin), true);
  assert.deepEqual(guard.exportPins().map(([key]) => key), [peerId]);
  assert.equal(guard.pin(base36)?.level, 3);
  assert.equal(guard.requiredPqLevel(base32), 3);
  assert.equal(guard.bindingExpected(base32), false);
  assert.equal(guard.beforeDial(base36).requiredPqLevel, 3);
  assert.equal(guard.observeUnobservableConnection(base36).verdict, Verdict.Accept);
  assert.equal(guard.drainEvents().at(-1)?.peer, peerId);
  assert.equal(guard.reset(base32)?.peer, peerId);
  assert.deepEqual(guard.exportPins(), []);
});

test("every method refuses other text", () => {
  const guard = new Guard(defaultPinPolicy());
  const pin = { level: 3, binding: false, lastRefreshed: 1n };
  for (const call of [
    () => guard.beforeDial("peer"),
    () => guard.requiredPqLevel("peer"),
    () => guard.bindingExpected("peer"),
    () => guard.pin("peer"),
    () => guard.setStaticPin("peer", 1),
    () => guard.reset("peer"),
    () => guard.restorePin("peer", pin),
    () => guard.observeUnobservableConnection("peer"),
    () => guard.observeSecuredConnection("/noise", classicalSession("peer")),
  ]) {
    assert.throws(call, RangeError);
  }
  assert.deepEqual(guard.exportPins(), []);
  assert.deepEqual(guard.drainEvents(), []);
});

// An Ed25519 key with a field that no library writes, in 150 characters. js-libp2p
// reads it as a peer ID and writes it the same way.
const LONG = "1EgWPxm1uFUQ6DWfhPnZpcWYPm4tbkMcivRAWVyMwGR7VfuVBh6qaknzNCskANFFEiF7ryeVTLWXVTwayyL17x"
  + "sLHb1k2LrQfGJah7uhjj9PAgwWbnnKy1VL8RLTLzkSy9itX9mnxkXWvBpCZ5c7KW";

test("a text that is longer than every peer ID is not read", () => {
  assert.equal(LONG.length, 150);
  assert.throws(() => canonicalPeerId(LONG), RangeError);
});

test("the error for another text quotes it from its start", () => {
  assert.throws(() => canonicalPeerId("nobody"), { name: "RangeError", message: 'not a peer ID: "nobody"' });
});
