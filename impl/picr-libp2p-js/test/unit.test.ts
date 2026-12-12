import assert from "node:assert/strict";
import test from "node:test";

import type {
  ConnectionEncrypter,
  MessageStream,
  PeerId,
  SecuredConnection,
  SecureConnectionOptions,
} from "@libp2p/interface";
import {
  Action,
  GROUP,
  defaultPinPolicy,
} from "picr-js";

import {
  Guard,
  PicrRefusedError,
  defaultSuiteMapper,
  tlsGroupSuite,
  wrapConnectionEncrypter,
} from "../src/index.ts";

function fakePeer(id: string): PeerId {
  return { toString: () => id } as PeerId;
}

function fakeSecured(peer: PeerId, socket?: unknown): SecuredConnection<unknown> {
  const connection = { socket } as unknown as MessageStream;
  return { connection, remotePeer: peer };
}

function fakeEncrypter(
  protocol: string,
  peer: PeerId,
  securedConnection: MessageStream,
): ConnectionEncrypter<unknown> {
  const secured = async () => ({ connection: securedConnection, remotePeer: peer });
  return {
    protocol,
    secureOutbound: (_connection: MessageStream, _options?: SecureConnectionOptions) => secured(),
    secureInbound: (_connection: MessageStream, _options?: SecureConnectionOptions) => secured(),
  };
}

test("default protocol mapping covers Noise, hybrid Noise ids, TLS and unknown protocols", () => {
  const secured = fakeSecured(fakePeer("peer"));
  assert.equal(defaultSuiteMapper("/noise", secured), GROUP.X25519);
  assert.equal(defaultSuiteMapper("/noise-mlkem768-hfs/0.1.0", secured), GROUP.X25519_MLKEM768);
  for (const protocol of [
    "/noise-mlkem768-hfs/0.2.0",
    "/noise-mlkem768-hfs/0.3.0",
  ]) {
    assert.equal(defaultSuiteMapper(protocol, secured), null);
  }
  assert.equal(defaultSuiteMapper("/future-security/1.0", secured), null);
  assert.equal(defaultSuiteMapper("/tls/1.0.0", secured), null);
});

test("TLS group extraction maps Node client names and handles server silence", () => {
  const peer = fakePeer("peer");
  const hybrid = fakeSecured(peer, {
    getEphemeralKeyInfo: () => ({ type: "TLSGroup", name: "X25519MLKEM768" }),
  });
  assert.equal(tlsGroupSuite(hybrid), GROUP.X25519_MLKEM768);

  const classical = fakeSecured(peer, {
    getEphemeralKeyInfo: () => ({ type: "ECDH", name: "prime256v1", size: 256 }),
  });
  assert.equal(tlsGroupSuite(classical), GROUP.SECP256R1);

  const server = fakeSecured(peer, {
    getEphemeralKeyInfo: () => null,
  });
  assert.equal(tlsGroupSuite(server), null);

  const unstablePrivateApi = fakeSecured(peer, {
    getEphemeralKeyInfo: () => {
      throw new Error("private API changed");
    },
  });
  assert.equal(tlsGroupSuite(unstablePrivateApi), null);

  const newerNode = fakeSecured(peer, {
    getNegotiatedGroup: () => "x25519",
    getEphemeralKeyInfo: () => ({ type: "TLSGroup", name: "X25519MLKEM768" }),
  });
  assert.equal(tlsGroupSuite(newerNode), GROUP.X25519);
});

test("bounded audit queue drops new events and counts them", () => {
  const guard = new Guard(defaultPinPolicy(), {
    auditCapacity: 1,
    clock: () => 1_000n,
  });
  guard.observeSecuredConnection("/future-security/1.0", fakeSecured(fakePeer("one")));
  guard.observeSecuredConnection("/future-security/1.0", fakeSecured(fakePeer("two")));

  assert.equal(guard.droppedEvents(), 1);
  const events = guard.drainEvents();
  assert.equal(events.length, 1);
  assert.equal(events[0].peer, "one");
  assert.equal(guard.drainEvents().length, 0);
});

test("wrapper aborts the secured stream when session observation fails", async () => {
  const peer = fakePeer("peer");
  const failure = new Error("mapper failed");
  const guard = new Guard(defaultPinPolicy(), {
    clock: () => 1_000n,
    suiteMapper: () => {
      throw failure;
    },
  });
  const stream: { aborts: Error[]; abort?: (error: Error) => void } = { aborts: [] };
  stream.abort = (error: Error) => {
    stream.aborts.push(error);
  };
  const wrapped = wrapConnectionEncrypter(
    fakeEncrypter("/noise", peer, stream as unknown as MessageStream),
    guard,
  );

  let thrown: unknown;
  try {
    await wrapped.secureOutbound({} as MessageStream);
  } catch (error) {
    thrown = error;
  }
  assert.equal(thrown, failure);
  assert.equal(stream.aborts.length, 1);
  assert.equal(stream.aborts[0], failure);
});

test("wrapper throws PicrRefusedError and aborts the secured stream on Refuse", async () => {
  const peer = fakePeer("peer");
  const policy = { ...defaultPinPolicy(), onWeakened: Action.Refuse };
  const guard = new Guard(policy, { clock: () => 1_000n });
  const input = {} as MessageStream;

  const strongStream: { aborts: Error[]; abort?: (error: Error) => void } = { aborts: [] };
  strongStream.abort = (error: Error) => {
    strongStream.aborts.push(error);
  };
  const strong = wrapConnectionEncrypter(
    fakeEncrypter("/noise-mlkem768-hfs/0.1.0", peer, strongStream as unknown as MessageStream),
    guard,
  );
  await strong.secureOutbound(input);
  assert.equal(guard.pin(peer)?.level, 3);

  const weakStream: { aborts: Error[]; abort?: (error: Error) => void } = { aborts: [] };
  weakStream.abort = (error: Error) => {
    weakStream.aborts.push(error);
    throw new Error("abort failed");
  };
  const weak = wrapConnectionEncrypter(
    fakeEncrypter("/noise", peer, weakStream as unknown as MessageStream),
    guard,
  );

  let thrown: unknown;
  try {
    await weak.secureOutbound(input);
  } catch (error) {
    thrown = error;
  }
  if (!(thrown instanceof PicrRefusedError)) {
    assert.fail("wrapper did not throw PicrRefusedError");
  }
  assert.match(thrown.message, /SuiteWeakened/);
  assert.equal(thrown.peerKey, "peer");
  assert.equal(thrown.protocol, "/noise");
  assert.equal(weakStream.aborts.length, 1);
  assert.equal(weakStream.aborts[0], thrown);
});
