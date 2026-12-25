import "../test-support/time-limit.ts";
import assert from "node:assert/strict";
import test from "node:test";

import { generateKeyPair } from "@libp2p/crypto/keys";
import type { ConnectionEncrypter, ConnectionGater, Startable } from "@libp2p/interface";
import { noise } from "@libp2p/noise";
import { peerIdFromPrivateKey } from "@libp2p/peer-id";
import { tls } from "@libp2p/tls";
import type { Libp2pOptions } from "libp2p";
import { defaultPinPolicy } from "picr-js";

import {
  Guard, RefusedError, checkedEncrypters, guardedGater, guardedNoise, guardedTls, protect, wrapConnectionEncrypter,
} from "../src/index.ts";
import { connectNodes, nativeTcp, startNode, waitFor } from "../test-support/helpers.ts";

type SetUp = (guard: Guard) => Libp2pOptions;

function makeGuard(): Guard {
  return new Guard(defaultPinPolicy(), { logger: { warn: () => {}, error: assert.fail } });
}

/** An encrypter that no connection uses. */
function encrypter(protocol: string): ConnectionEncrypter {
  const secure = async (): Promise<never> => assert.fail();
  return { protocol, secureInbound: secure, secureOutbound: secure };
}

test("protect judges every connection of an encrypter once", async (t) => {
  const setUps: Array<[string, SetUp]> = [
    ["no options", (guard) => protect(guard)],
    ["plain encrypters", (guard) => protect(guard, { connectionEncrypters: [tls(), noise()] })],
    ["wrapped encrypters", (guard) => protect(guard, { connectionEncrypters: [guardedTls(guard), guardedNoise(guard)] })],
    ["checked encrypters", (guard) => protect(guard, { connectionEncrypters: checkedEncrypters(guard) })],
    ["a guarded gater", (guard) => protect(guard, { connectionGater: guardedGater(guard) })],
    ["protected options", (guard) => protect(guard, protect(guard))],
    ["options that are spread", (guard) => ({ ...protect(guard), connectionManager: {} })],
    ["another method in the gater", (guard) => {
      const options = protect(guard);
      return { ...options, connectionGater: { ...options.connectionGater, denyDialPeer: () => false } };
    }],
  ];
  const privateKey = await generateKeyPair("Ed25519");
  const peer = peerIdFromPrivateKey(privateKey);
  for (const [name, setUp] of setUps) {
    await t.test(name, async (t) => {
      const guard = makeGuard();
      const node = await startNode(t, setUp(guard));
      const strong = await startNode(t, { privateKey, connectionEncrypters: [tls(), noise()] });
      const connection = await connectNodes(node, strong);
      assert.equal(connection.encryption, "/tls/1.0.0");
      assert.equal(guard.pin(peer)?.level, 3);
      await strong.stop();
      await waitFor(() => node.getConnections().length === 0, "still connected");

      const weak = await startNode(t, { privateKey, connectionEncrypters: [noise()] });
      await assert.rejects(connectNodes(node, weak), /picr pin store refused session .* below the learned pin 3/);
      const { accepted, refused } = guard.stats();
      assert.deepEqual([accepted, refused], [1, 1]);
    });
  }
});

test("protect judges a transport that secures itself", async (t) => {
  const [ownKey, privateKey] = [await generateKeyPair("Ed25519"), await generateKeyPair("Ed25519")];
  const [self, peer] = [peerIdFromPrivateKey(ownKey), peerIdFromPrivateKey(privateKey)];
  const listener = await startNode(t, { privateKey, transports: [nativeTcp(self)] });
  for (const connectionEncrypters of [undefined, []]) {
    const guard = makeGuard();
    const options = { privateKey: ownKey, transports: [nativeTcp(peer)], connectionEncrypters };
    const node = await startNode(t, protect(guard, options));
    guard.setStaticPin(peer, 1);
    await assert.rejects(connectNodes(node, listener), RefusedError);
  }
});

test("protect keeps the order, the other options and the gater of the application", async (t) => {
  const guard = makeGuard();
  const acceptedBefore: number[] = [];
  const options = {
    addresses: { listen: [] },
    connectionEncrypters: [noise(), tls()],
    connectionGater: {
      denyOutboundEncryptedConnection: () => {
        acceptedBefore.push(guard.stats().accepted);
        return true;
      },
    },
  };
  const { connectionEncrypters, connectionGater } = options;
  const result = protect(guard, options);
  assert.equal(result.addresses, options.addresses);
  assert.deepEqual(options, { addresses: { listen: [] }, connectionEncrypters, connectionGater });
  assert.deepEqual(Object.keys(connectionGater), ["denyOutboundEncryptedConnection"]);

  const node = await startNode(t, result);
  const other = await startNode(t, { connectionEncrypters: [tls(), noise()] });
  await assert.rejects(connectNodes(node, other), /blocked by gater\.denyOutboundEncryptedConnection/);
  assert.deepEqual(acceptedBefore, [1]);
  assert.equal(guard.pin(other.peerId), null, "the dialer did not use Noise first");
});

test("a node does not start when protect cannot cover all of it", async (t) => {
  const plaintext = () => encrypter("/plaintext/2.0.0");
  const other = () => encrypter("/other/1.0.0");
  const inbound = "denyInboundEncryptedConnection";
  const outbound = "denyOutboundEncryptedConnection";
  const noAuthentication = /^Error: picr cannot protect a node with \/plaintext\/2\.0\.0: it does not authenticate the peer$/;
  const notUsed = (part: string) => new RegExp(`^Error: picr: the node does not use the ${part} that protect returned$`);
  const foreign = (part: string) => new RegExp(`^Error: picr: the ${part} belongs to another guard$`);
  const setUps: Array<[string, SetUp, RegExp]> = [
    ["plaintext", (guard) => protect(guard, { connectionEncrypters: [noise(), plaintext] }), noAuthentication],
    [
      "wrapped plaintext",
      (guard) => protect(guard, { connectionEncrypters: [() => wrapConnectionEncrypter(plaintext(), guard)] }),
      noAuthentication,
    ],
    [
      "an encrypter of another guard",
      (guard) => protect(guard, { connectionEncrypters: [tls(), guardedNoise(makeGuard())] }),
      foreign("connection encrypter /noise"),
    ],
    [
      "protected options of another guard",
      (guard) => protect(guard, { connectionEncrypters: protect(makeGuard()).connectionEncrypters }),
      notUsed("connectionGater"),
    ],
    [
      "a gater with a method of another guard",
      (guard) => protect(guard, { connectionGater: { [inbound]: guardedGater(makeGuard())[inbound] } }),
      foreign("connectionGater"),
    ],
    ...[other, () => wrapConnectionEncrypter(other(), makeGuard())].map((later): [string, SetUp, RegExp] => [
      "a later encrypter",
      (guard) => {
        const options = protect(guard, { connectionEncrypters: [guardedNoise(guard)] });
        return { ...options, connectionEncrypters: [...options.connectionEncrypters, later] };
      },
      /^Error: picr: the node also has connection encrypters that protect did not get: \/other\/1\.0\.0$/,
    ]),
    [
      "a later list of encrypters",
      (guard) => ({ ...protect(guard), connectionEncrypters: [noise()] }),
      notUsed("connectionEncrypters"),
    ],
    ["a later gater", (guard) => ({ ...protect(guard), connectionGater: {} }), notUsed("connectionGater")],
    ...[inbound, outbound].map((method): [string, SetUp, RegExp] => [
      `a later ${method}`,
      (guard) => {
        const options = protect(guard);
        return { ...options, connectionGater: { ...options.connectionGater, [method]: () => false } };
      },
      notUsed("connectionGater"),
    ]),
  ];
  for (const [name, setUp, message] of setUps) {
    await t.test(name, async (t) => {
      await assert.rejects(async () => startNode(t, setUp(makeGuard())), message);
    });
  }
});

test("what protect wraps starts and stops with the node", async (t) => {
  const calls: string[] = [];
  const recorded = (name: string): Startable => ({
    start: () => void calls.push(`${name} starts`),
    stop: () => void calls.push(`${name} stops`),
  });
  const node = await startNode(t, protect(makeGuard(), {
    connectionEncrypters: [() => ({ ...encrypter("/own/1.0.0"), ...recorded("encrypter") })],
    connectionGater: recorded("gater") as ConnectionGater,
  }));
  assert.deepEqual(calls.splice(0).sort(), ["encrypter starts", "gater starts"]);
  await node.stop();
  assert.deepEqual(calls.sort(), ["encrypter stops", "gater stops"]);
});

test("protect checks its arguments", () => {
  assert.throws(() => protect({} as Guard), /guard must be a Guard/);
  assert.throws(
    () => protect(makeGuard(), { connectionGater: null as unknown as ConnectionGater }),
    /gater must be an object/,
  );
});
