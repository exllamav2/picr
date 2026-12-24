import "../test-support/time-limit.ts";
import assert from "node:assert/strict";
import test from "node:test";
import type { TestContext } from "node:test";

import { generateKeyPair } from "@libp2p/crypto/keys";
import { transportSymbol } from "@libp2p/interface";
import type {
  ConnectionGater,
  CreateListenerOptions,
  DialTransportOptions,
  Libp2p,
  MultiaddrConnection,
  PeerId,
  PrivateKey,
  SecuredConnection,
  Transport,
  Upgrader,
} from "@libp2p/interface";
import { peerIdFromPrivateKey } from "@libp2p/peer-id";
import { tcp } from "@libp2p/tcp";
import { multiaddr } from "@multiformats/multiaddr";
import type { TCPComponents } from "@libp2p/tcp";
import { Action, defaultPinPolicy } from "picr-js";
import type { PinPolicy } from "picr-js";

import { Guard, RefusedError, guardedGater, guardedNoise } from "../src/index.ts";
import { connectNodes, guardStats, startNode, waitFor } from "../test-support/helpers.ts";

/**
 * TCP that tells js-libp2p that it secures itself, as WebRTC, WebTransport and
 * QUIC do. Like them, it names the peer that it has authenticated, and its
 * addresses name the transport.
 */
function nativeTcp(remotePeer: PeerId): (components: TCPComponents) => Transport {
  const native = (upgrader: Upgrader): Upgrader => {
    const options = { skipEncryption: true, skipProtection: true, remotePeer } as const;
    const named = (connection: MultiaddrConnection): MultiaddrConnection => {
      connection.remoteAddr = connection.remoteAddr.encapsulate("/webrtc-direct");
      return connection;
    };
    return {
      ...upgrader,
      upgradeInbound: async (connection, init) => upgrader.upgradeInbound(named(connection), { ...init, ...options }),
      upgradeOutbound: async (connection, init) => upgrader.upgradeOutbound(named(connection), { ...init, ...options }),
    };
  };
  return (components) => {
    const inner = tcp()(components);
    return {
      [transportSymbol]: true,
      [Symbol.toStringTag]: "picr-test/native-tcp",
      dial: async (address, options: DialTransportOptions) =>
        inner.dial(address, { ...options, upgrader: native(options.upgrader) }),
      createListener: (options: CreateListenerOptions) =>
        inner.createListener({ ...options, upgrader: native(options.upgrader) }),
      listenFilter: (addresses) => inner.listenFilter(addresses),
      dialFilter: (addresses) => inner.dialFilter(addresses),
    };
  };
}

interface Host {
  key: PrivateKey;
  guard: Guard;
  gater?: ConnectionGater;
}

async function host(policy: Partial<PinPolicy> = {}, gater?: ConnectionGater): Promise<Host> {
  return {
    key: await generateKeyPair("Ed25519"),
    guard: new Guard({ ...defaultPinPolicy(), ...policy }),
    gater,
  };
}

/** Start `self` with a transport that secures the connection to `other` itself. */
async function nativeNode(t: TestContext, self: Host, other: Host): Promise<Libp2p> {
  return startNode(t, {
    privateKey: self.key,
    transports: [nativeTcp(peerIdFromPrivateKey(other.key))],
    connectionEncrypters: [guardedNoise(self.guard)],
    connectionGater: guardedGater(self.guard, self.gater),
  });
}

const UNOBSERVED = { suiteUnknown: 1, transportUnobserved: 1 };

test("a transport that secures itself is judged as unobservable", async (t) => {
  const listenerHost = await host();
  const dialerHost = await host();
  const listener = await nativeNode(t, listenerHost, dialerHost);
  const dialer = await nativeNode(t, dialerHost, listenerHost);
  const lastRefreshed = BigInt(Math.floor(Date.now() / 1000)) - 60n;
  const pin = { level: 3, binding: true, lastRefreshed, lastSuite: null };
  assert.equal(dialerHost.guard.restorePin(listener.peerId, pin), true);

  const connection = await connectNodes(dialer, listener);
  assert.equal(connection.encryption, "native");
  await waitFor(
    () => listener.getConnections(dialer.peerId).length === 1,
    "the listener did not accept the connection",
  );
  for (const { guard } of [listenerHost, dialerHost]) {
    assert.deepEqual(guard.stats(), guardStats({ accepted: 1, ...UNOBSERVED }));
  }
  // The learned pin is neither read nor written.
  assert.deepEqual(dialerHost.guard.pin(listener.peerId), pin);
  assert.deepEqual(listenerHost.guard.exportPins(), []);
});

test("floors and static pins hold for a transport that secures itself", async (t) => {
  const floors: Array<[string, Partial<PinPolicy>, (guard: Guard, peer: PeerId) => void]> = [
    ["belowGlobalFloor", { globalMinPqLevel: 3 }, () => {}],
    ["belowStaticPin", {}, (guard, peer) => guard.setStaticPin(peer, 3)],
  ];
  for (const [finding, policy, configure] of floors) {
    for (const strict of ["dialer", "listener"]) {
      await t.test(`${finding} on the ${strict}`, async (t) => {
        const listenerHost = await host(strict === "listener" ? policy : {});
        const dialerHost = await host(strict === "dialer" ? policy : {});
        const listener = await nativeNode(t, listenerHost, dialerHost);
        const dialer = await nativeNode(t, dialerHost, listenerHost);
        const [guard, peer] = strict === "dialer"
          ? [dialerHost.guard, listener.peerId]
          : [listenerHost.guard, dialer.peerId];
        configure(guard, peer);

        const dial = connectNodes(dialer, listener);
        if (strict === "dialer") {
          await assert.rejects(dial, (error) => {
            assert.ok(error instanceof RefusedError);
            assert.equal(error.protocol, "webrtc-direct");
            assert.equal(error.peerKey, peer.toString());
            return true;
          });
        } else {
          // The dialer may be ready before the listener refuses.
          await dial.catch(() => {});
        }
        await waitFor(() => guard.stats().refused === 1, "no refusal");
        assert.deepEqual(guard.stats(), guardStats({ refused: 1, [finding]: 1, ...UNOBSERVED }));
        await waitFor(
          () => listener.getConnections().length === 0 && dialer.getConnections().length === 0,
          "a refused connection stayed open",
        );
      });
    }
  }
});

test("a policy can refuse every session with an unknown suite", async (t) => {
  const listenerHost = await host();
  const dialerHost = await host({ onUnknownSuite: Action.Refuse });
  const listener = await nativeNode(t, listenerHost, dialerHost);
  const dialer = await nativeNode(t, dialerHost, listenerHost);
  await assert.rejects(connectNodes(dialer, listener), RefusedError);
  assert.deepEqual(dialerHost.guard.stats(), guardStats({ refused: 1, ...UNOBSERVED }));
});

test("the gater does not judge what an encrypter has judged", async (t) => {
  const hosts = [await host(), await host()];
  const [listener, dialer] = await Promise.all(hosts.map(async ({ key, guard }) => startNode(t, {
    privateKey: key,
    connectionEncrypters: [guardedNoise(guard)],
    connectionGater: guardedGater(guard),
  })));
  for (let round = 1; round <= 2; round += 1) {
    const connection = await connectNodes(dialer, listener);
    assert.equal(connection.encryption, "/noise");
    await waitFor(() => hosts.every(({ guard }) => guard.stats().accepted === round), "not observed");
    await connection.close();
    await waitFor(() => listener.getConnections().length === 0, "still connected");
  }
  for (const { guard } of hosts) {
    assert.deepEqual(guard.stats(), guardStats({ accepted: 2 }));
  }
});

test("an encrypter without a guard does not hide a connection from the gater", async (t) => {
  const other = new Guard(defaultPinPolicy());
  const { key, guard } = await host({ globalMinPqLevel: 1 });
  const listener = await startNode(t, {
    privateKey: await generateKeyPair("Ed25519"),
    connectionEncrypters: [guardedNoise(new Guard(defaultPinPolicy()))],
  });
  const dialer = await startNode(t, {
    privateKey: key,
    connectionEncrypters: [guardedNoise(other)],
    connectionGater: guardedGater(guard),
  });
  await assert.rejects(connectNodes(dialer, listener), RefusedError);
  assert.equal(other.stats().accepted, 1);
  assert.equal(guard.stats().belowGlobalFloor, 1);
});

const CONNECTION = {} as MultiaddrConnection;

async function peerId(): Promise<PeerId> {
  return peerIdFromPrivateKey(await generateKeyPair("Ed25519"));
}

test("a peer ID object counts for one connection only", async () => {
  const guard = new Guard(defaultPinPolicy());
  const gater = guardedGater(guard);
  const remotePeer = await peerId();
  guard.observeSecuredConnection("/noise", { remotePeer } as SecuredConnection<unknown>);
  assert.equal(await gater.denyOutboundEncryptedConnection?.(remotePeer, CONNECTION), false);
  assert.equal(guard.stats().accepted, 1);
  assert.equal(await gater.denyOutboundEncryptedConnection?.(remotePeer, CONNECTION), false);
  assert.equal(guard.stats().accepted, 2);
});

test("the application keeps its own gater", async () => {
  const peer = await peerId();
  const asked: string[] = [];
  class ApplicationGater implements ConnectionGater {
    readonly #denied = new Set<string>();

    deny(peer: PeerId): void {
      this.#denied.add(peer.toString());
    }

    denyDialPeer(peer: PeerId): boolean {
      return this.#denied.has(peer.toString());
    }

    async denyInboundEncryptedConnection(peer: PeerId, connection: MultiaddrConnection): Promise<boolean> {
      assert.equal(connection, CONNECTION);
      asked.push("inbound");
      return this.#denied.has(peer.toString());
    }

    async denyOutboundEncryptedConnection(peer: PeerId, connection: MultiaddrConnection): Promise<boolean> {
      assert.equal(connection, CONNECTION);
      asked.push("outbound");
      return this.#denied.has(peer.toString());
    }
  }
  const own = new ApplicationGater();
  const guard = new Guard(defaultPinPolicy());
  const gater = guardedGater(guard, own);

  // In a browser, js-libp2p adds a default for this method if it is missing.
  assert.equal(gater.denyDialMultiaddr, undefined);
  gater.denyDialMultiaddr = () => true;
  assert.equal(await gater.denyDialMultiaddr(CONNECTION.remoteAddr), true);

  assert.equal(await gater.denyDialPeer?.(peer), false);
  assert.equal(await gater.denyInboundEncryptedConnection?.(peer, CONNECTION), false);
  assert.equal(await gater.denyOutboundEncryptedConnection?.(peer, CONNECTION), false);
  own.deny(peer);
  assert.equal(await gater.denyDialPeer?.(peer), true);
  assert.equal(await gater.denyInboundEncryptedConnection?.(peer, CONNECTION), true);
  assert.equal(await gater.denyOutboundEncryptedConnection?.(peer, CONNECTION), true);
  assert.deepEqual(asked, ["inbound", "outbound", "inbound", "outbound"]);

  // The guard decides first.
  guard.setStaticPin(peer, 1);
  await assert.rejects(
    async () => gater.denyInboundEncryptedConnection?.(peer, CONNECTION),
    RefusedError,
  );
  await assert.rejects(
    async () => gater.denyOutboundEncryptedConnection?.(peer, CONNECTION),
    RefusedError,
  );
  assert.equal(asked.length, 4);
});

test("a gater that is built from the guarded one keeps the guard", async () => {
  const peer = await peerId();
  const denyDialMultiaddr = (): boolean => false;
  for (const build of [
    (gater: ConnectionGater) => ({ ...gater, denyDialMultiaddr }),
    (gater: ConnectionGater) => Object.assign({ denyDialMultiaddr }, gater),
  ]) {
    const guard = new Guard(defaultPinPolicy());
    guard.setStaticPin(peer, 1);
    const gater = build(guardedGater(guard, { denyDialPeer: () => true }));
    assert.equal(await gater.denyDialPeer?.(peer), true);
    await assert.rejects(
      async () => gater.denyInboundEncryptedConnection?.(peer, CONNECTION),
      RefusedError,
    );
    await assert.rejects(
      async () => gater.denyOutboundEncryptedConnection?.(peer, CONNECTION),
      RefusedError,
    );
    assert.equal(guard.stats().belowStaticPin, 2);
  }
});

test("the gater of the application can be frozen and can inherit methods", async () => {
  class Base implements ConnectionGater {
    denyDialPeer(): boolean {
      return false;
    }

    denyOutboundConnection(): boolean {
      return true;
    }
  }
  class Derived extends Base {
    override denyDialPeer(): boolean {
      return !super.denyDialPeer();
    }
  }
  const peer = await peerId();
  for (const own of [new Derived(), { denyDialPeer: () => true, denyOutboundConnection: () => true }]) {
    const gater = guardedGater(new Guard(defaultPinPolicy()), Object.freeze(own));
    assert.equal(await gater.denyDialPeer?.(peer), true);
    assert.equal(await gater.denyOutboundConnection?.(peer, CONNECTION), true);
    assert.equal(await gater.denyInboundEncryptedConnection?.(peer, CONNECTION), false);
  }
});

test("a gater without the two methods denies nothing", async () => {
  const gater = guardedGater(new Guard(defaultPinPolicy()));
  const peer = await peerId();
  assert.equal(await gater.denyInboundEncryptedConnection?.(peer, CONNECTION), false);
  assert.equal(await gater.denyOutboundEncryptedConnection?.(peer, CONNECTION), false);
});

test("guardedGater takes only the methods of a gater", () => {
  const gater = { denyDialPeer: undefined, note: "kept by the application" } as ConnectionGater;
  const judged = guardedGater(new Guard(defaultPinPolicy()), gater) as Record<string, unknown>;
  // libp2p calls every method that it finds, so a value must not turn into one.
  assert.deepEqual([judged.denyDialPeer, judged.note], [undefined, undefined]);
});

test("guardedGater checks its arguments", () => {
  const guard = new Guard(defaultPinPolicy());
  assert.throws(() => guardedGater({} as Guard), /guard must be a Guard/);
  assert.throws(() => guardedGater(guard, null as unknown as ConnectionGater), /gater must be an object/);
});

test("a refusal names the transport", async (t) => {
  const warn = t.mock.method(console, "warn", () => {});
  const relay = "12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN";
  const unobserved = "the transport cannot report its key exchange";
  const unguarded = "no guard wraps its security protocol";
  const hash = "uEiAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
  for (const [address, name, note] of [
    ["/ip4/127.0.0.1/udp/4001/webrtc-direct", "webrtc-direct", unobserved],
    ["/ip4/127.0.0.1/udp/4001/quic-v1", "quic-v1", unobserved],
    ["/ip4/127.0.0.1/udp/4001/quic-v1/webtransport", "webtransport", unobserved],
    // As libp2p announces them, with the hashes of the certificates.
    [`/ip4/127.0.0.1/udp/4001/webrtc-direct/certhash/${hash}`, "webrtc-direct", unobserved],
    [`/ip4/127.0.0.1/udp/4001/quic-v1/webtransport/certhash/${hash}/certhash/${hash}`, "webtransport", unobserved],
    [`/ip4/127.0.0.1/tcp/4001/p2p/${relay}/p2p-circuit/webrtc`, "webrtc", unobserved],
    // These three use an encrypter. Behind a relay the transport to the relay
    // says nothing about the connection with the peer.
    ["/ip4/127.0.0.1/tcp/4001", "unknown", unguarded],
    ["/dns4/example.com/tcp/443/tls/ws", "unknown", unguarded],
    [`/ip4/127.0.0.1/udp/4001/quic-v1/webtransport/p2p/${relay}/p2p-circuit`, "unknown", unguarded],
  ]) {
    const peer = await peerId();
    const guard = new Guard(defaultPinPolicy());
    guard.setStaticPin(peer, 1);
    const connection = { remoteAddr: multiaddr(address).encapsulate(`/p2p/${peer}`) } as MultiaddrConnection;
    await assert.rejects(
      async () => guardedGater(guard).denyInboundEncryptedConnection?.(peer, connection),
      (error) => {
        assert.ok(error instanceof RefusedError);
        assert.equal(error.protocol, name, address);
        assert.equal(
          error.message,
          `picr pin store refused session with ${peer} negotiated as ${name}: level 0 is below `
            + `the static pin 1 (${note}) [BelowStaticPin]`,
        );
        return true;
      },
    );
    assert.match(String(warn.mock.calls.at(-1)?.arguments[0]), new RegExp(` protocol=${name} `), address);
  }
});
