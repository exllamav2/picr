// The negotiation check of spec/bp-c-libp2p.md over real loopback TCP, with
// real TLS and Noise handshakes and a real yamux session.

import "../test-support/time-limit.ts";
import assert from "node:assert/strict";
import { once } from "node:events";
import { connect, createServer } from "node:net";
import type { AddressInfo, Socket } from "node:net";
import test from "node:test";
import type { TestContext } from "node:test";

import { generateKeyPair } from "@libp2p/crypto/keys";
import type { ConnectionEncrypter, Libp2p, PeerId, PrivateKey, SecuredConnection } from "@libp2p/interface";
import { noise } from "@libp2p/noise";
import { tls } from "@libp2p/tls";
import { byteStream, echo, multiaddrConnectionPair } from "@libp2p/utils";
import { multiaddr } from "@multiformats/multiaddr";
import type { Multiaddr } from "@multiformats/multiaddr";
import { defaultPinPolicy } from "picr-js";

import { Guard, NegotiationError, checkedEncrypters, guardedNoise, guardedTls } from "../src/index.ts";
import type { EncrypterFactory, GuardStats, NegotiationErrorKind, SecurityComponents } from "../src/index.ts";
import { CONNECT_TIMEOUT_MS, guardStats, peerMultiaddrs, startNode, waitFor } from "../test-support/helpers.ts";

const TLS = "/tls/1.0.0";
const NOISE = "/noise";
const ECHO = "/picr-negotiation-echo/1.0.0";

interface Peer {
  node: Libp2p;
  guard: Guard;
  /** What the encrypters threw. js-libp2p passes on only the text. */
  errors: Error[];
}

interface PeerOptions {
  privateKey?: PrivateKey;
  /** The default is the check with TLS and then Noise. */
  encrypters?: (guard: Guard) => EncrypterFactory[];
  inboundUpgradeTimeout?: number;
}

const unchecked = (guard: Guard) => [guardedTls(guard), guardedNoise(guard)];
const required = (guard: Guard) => checkedEncrypters(guard, { requireNegotiationCheck: true });
const checkedWith = (...encrypters: EncrypterFactory[]) => (guard: Guard) => checkedEncrypters(guard, { encrypters });

async function makePeer(t: TestContext, options: PeerOptions = {}): Promise<Peer> {
  const { privateKey = await generateKeyPair("Ed25519"), encrypters = checkedEncrypters, inboundUpgradeTimeout } = options;
  const guard = new Guard(defaultPinPolicy());
  const errors: Error[] = [];
  const recording = encrypters(guard).map((factory): EncrypterFactory => (components) => {
    const encrypter = factory(components);
    for (const method of ["secureOutbound", "secureInbound"] as const) {
      const secure = encrypter[method];
      encrypter[method] = async (...args) => {
        try {
          return await secure.apply(encrypter, args);
        } catch (error) {
          errors.push(error as Error);
          throw error;
        }
      };
    }
    return encrypter;
  });
  const node = await startNode(t, {
    privateKey,
    connectionEncrypters: recording,
    connectionManager: { inboundUpgradeTimeout },
  });
  await node.handle(ECHO, (stream) => {
    void echo(stream);
  });
  return { node, guard, errors };
}

function dial(dialer: Peer, address: Multiaddr | Multiaddr[], timeout = CONNECT_TIMEOUT_MS) {
  return dialer.node.dial(address, { signal: AbortSignal.timeout(timeout) });
}

/** Connect directly and send application data in both directions. */
async function assertConnects(dialer: Peer, listener: Peer, ran: string): Promise<void> {
  const connection = await dial(dialer, peerMultiaddrs(listener.node));
  assert.deepEqual([connection.encryption, connection.multiplexer], [ran, "/yamux/1.0.0"]);
  const stream = byteStream(await connection.newStream(ECHO));
  await stream.write(Buffer.from("question"));
  assert.equal(Buffer.from((await stream.read({ bytes: 8 })).subarray()).toString(), "question");
  await connection.close();
  // A later dial would use a connection that is still closing.
  await waitForDisconnect(dialer, listener);
}

async function waitForDisconnect(...peers: Peer[]): Promise<void> {
  await waitFor(() => peers.every(({ node }) => node.getConnections().length === 0), "a connection stayed open");
}

/** Dial and expect that both peers end without a connection. */
async function assertFails(dialer: Peer, listener: Peer, address: Multiaddr | Multiaddr[], timeout?: number): Promise<Error> {
  let failure: unknown;
  try {
    await dial(dialer, address, timeout);
  } catch (error) {
    failure = error;
  }
  assert.ok(failure instanceof Error, "the connection was accepted");
  await waitForDisconnect(dialer, listener);
  return failure;
}

async function assertRefused(
  local: Peer,
  remote: Peer,
  ran: string,
  kind: NegotiationErrorKind,
  message: string,
): Promise<void> {
  await waitFor(() => local.errors.length === 1, "nothing was refused");
  const [error] = local.errors;
  assert.ok(error instanceof NegotiationError, error.stack);
  assert.equal(error.name, "NegotiationError");
  assert.deepEqual([error.kind, error.ran, error.peer.toString()], [kind, ran, remote.node.peerId.toString()]);
  assert.equal(error.message, `picr negotiation check refused connection with ${remote.node.peerId}: ${message}`);
}

async function assertStats(peer: Peer, stats: Partial<GuardStats>): Promise<void> {
  // The listener finishes later than the dialer.
  const want = guardStats(stats);
  await waitFor(() => JSON.stringify(peer.guard.stats()) === JSON.stringify(want), "other counters").catch(() => {
    assert.deepEqual(peer.guard.stats(), want);
  });
}

function frame(line: string): Buffer {
  return Buffer.from(`${String.fromCharCode(line.length + 1)}${line}\n`, "latin1");
}

/**
 * An attacker on the path to `target`. It tells the dialer that the listener
 * does not have `refused`, and it asks the listener only for `wanted`.
 */
async function steer(t: TestContext, target: Libp2p, refused: string, wanted: string): Promise<Multiaddr> {
  async function expect(socket: Socket, ...lines: string[]): Promise<void> {
    for (const want of lines.map(frame)) {
      let bytes: Buffer | null;
      while ((bytes = socket.read(want.length)) === null) {
        await once(socket, "readable");
      }
      assert.deepEqual(bytes, want, "the attacker did not expect this");
    }
  }

  const port = Number(target.getMultiaddrs()[0].getComponents().find(({ name }) => name === "tcp")?.value);
  const server = createServer(async (dialer) => {
    const header = "/multistream/1.0.0";
    await expect(dialer, header, refused);
    dialer.write(Buffer.concat([frame(header), frame("na")]));
    await expect(dialer, wanted);
    const listener = connect(port, "127.0.0.1");
    listener.write(Buffer.concat([frame(header), frame(wanted)]));
    await expect(listener, header, wanted);
    dialer.write(frame(wanted));
    // From here on, the attacker only forwards. It cannot read or change the
    // secured channel.
    dialer.pipe(listener).pipe(dialer);
    for (const [from, to] of [[dialer, listener], [listener, dialer]]) {
      from.on("error", () => to.destroy());
    }
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  return multiaddr(`/ip4/127.0.0.1/tcp/${(server.address() as AddressInfo).port}/p2p/${target.peerId}`);
}

const TLS_EXPECTED = `both peers support ${TLS}, but the connection was secured with ${NOISE}`;

/** Node.js cannot read the TLS group as a server. */
const TLS_LISTENER = { suiteUnknown: 1, transportUnobserved: 1 };

test("honest peers are verified", async (t) => {
  const [dialer, listener] = [await makePeer(t), await makePeer(t)];
  await assertConnects(dialer, listener, TLS);
  await assertStats(dialer, { accepted: 1, negotiationVerified: 1 });
  await assertStats(listener, { accepted: 1, negotiationVerified: 1, ...TLS_LISTENER });
  const pin = dialer.guard.pin(listener.node.peerId);
  assert.deepEqual([pin?.level, pin?.binding], [3, false]);
});

test("different honest lists are verified", async (t) => {
  // The dialer prefers Noise. Its order decides, not the strength.
  const noiseFirst = await makePeer(t, { encrypters: checkedWith(noise(), tls()) });
  const onlyNoise = await makePeer(t, { encrypters: checkedWith(noise()) });
  const listener = await makePeer(t);
  await assertConnects(noiseFirst, listener, NOISE);
  await assertConnects(onlyNoise, listener, NOISE);
  await assertStats(listener, { accepted: 2, negotiationVerified: 2 });
  await assertConnects(listener, onlyNoise, NOISE);
  for (const [peer, count] of [[noiseFirst, 1], [onlyNoise, 2], [listener, 3]] as const) {
    await assertStats(peer, { accepted: count, negotiationVerified: count });
    assert.deepEqual(peer.guard.exportPins(), []);
  }
});

test("without the check, an attack on first contact succeeds", async (t) => {
  const dialer = await makePeer(t, { encrypters: unchecked });
  const listener = await makePeer(t, { encrypters: unchecked });
  const connection = await dial(dialer, await steer(t, listener.node, TLS, NOISE));
  // Both peers have TLS with X25519MLKEM768, but nothing noticed.
  assert.equal(connection.encryption, NOISE);
  for (const peer of [dialer, listener]) {
    await assertStats(peer, { accepted: 1 });
    assert.deepEqual([peer.guard.exportPins(), peer.guard.drainEvents()], [[], []]);
  }
});

test("both peers refuse an attack on first contact", async (t) => {
  const warn = t.mock.method(console, "warn", () => {});
  const [dialer, listener] = [await makePeer(t), await makePeer(t)];
  const failure = await assertFails(dialer, listener, await steer(t, listener.node, TLS, NOISE));
  // Each side writes one line.
  assert.equal(warn.mock.callCount(), 2);
  for (const { arguments: [line] } of warn.mock.calls) {
    assert.match(String(line), /^picr: refused negotiation check peer=\S+ protocol=\/noise reason="both peers support /);
    assert.match(String(line), /advice="a reset does not help against a refused negotiation check" left_out=0$/);
  }
  // This text is all that an application gets from js-libp2p.
  assert.equal(failure.name, "EncryptionFailedError");
  assert.ok(failure.message.endsWith(`${listener.node.peerId}: ${TLS_EXPECTED}`), failure.message);
  await assertRefused(dialer, listener, NOISE, "Mismatch", TLS_EXPECTED);
  await assertRefused(listener, dialer, NOISE, "Mismatch", TLS_EXPECTED);
  for (const peer of [dialer, listener]) {
    // The pin store never saw the session.
    await assertStats(peer, { negotiationRefused: 1 });
    assert.deepEqual([peer.guard.exportPins(), peer.guard.drainEvents()], [[], []]);
  }
  // The same peers connect when the attacker is gone.
  await assertConnects(dialer, listener, TLS);
});

test("the check also runs when TLS secured the connection", async (t) => {
  const dialer = await makePeer(t, { encrypters: checkedWith(noise(), tls()) });
  const listener = await makePeer(t);
  await assertFails(dialer, listener, await steer(t, listener.node, NOISE, TLS));
  const message = `both peers support ${NOISE}, but the connection was secured with ${TLS}`;
  await assertRefused(dialer, listener, TLS, "Mismatch", message);
  await assertRefused(listener, dialer, TLS, "Mismatch", message);
  for (const peer of [dialer, listener]) {
    await assertStats(peer, { negotiationRefused: 1 });
  }
});

test("peers without the check still connect", async (t) => {
  for (const [encrypter, ran] of [[tls(), TLS], [noise(), NOISE]] as const) {
    const checked = await makePeer(t);
    const stock = await makePeer(t, { encrypters: () => [encrypter] });
    const asListener = ran === TLS ? TLS_LISTENER : {};
    // A stock dialer offers its muxers inside the TLS and Noise handshakes.
    await assertConnects(stock, checked, ran);
    await assertStats(checked, { accepted: 1, negotiationAbsent: 1, ...asListener });
    await assertConnects(checked, stock, ran);
    await assertStats(checked, { accepted: 2, negotiationAbsent: 2, ...asListener });
    // The pin store reads the TLS group of an unaware peer as before.
    assert.equal(checked.guard.pin(stock.node.peerId)?.level, ran === TLS ? 3 : undefined);
  }
});

test("the required check refuses peers without the check", async (t) => {
  const message = "the peer does not run the check";
  for (const [encrypter, ran] of [[tls(), TLS], [noise(), NOISE]] as const) {
    for (const checkedDials of [true, false]) {
      const checked = await makePeer(t, { encrypters: required });
      const stock = await makePeer(t, { encrypters: () => [encrypter] });
      const [dialer, listener] = checkedDials ? [checked, stock] : [stock, checked];
      // A stock dialer can finish before the listener has closed the connection.
      await dial(dialer, peerMultiaddrs(listener.node)).catch(() => {});
      await assertRefused(checked, stock, ran, "Absent", message);
      await assertStats(checked, { negotiationRefused: 1 });
      await waitForDisconnect(stock);
    }
  }
  const [dialer, listener] = [await makePeer(t, { encrypters: required }), await makePeer(t)];
  await assertConnects(dialer, listener, TLS);
});

test("the learned floor still refuses a peer that has no TLS any more", async (t) => {
  const privateKey = await generateKeyPair("Ed25519");
  const dialer = await makePeer(t);
  const first = await makePeer(t, { privateKey });
  await assertConnects(dialer, first, TLS);
  await first.node.stop();

  // The peer truthfully says that it has only Noise. That is an honest
  // negotiation, but it is below the pin.
  const second = await makePeer(t, { privateKey, encrypters: checkedWith(noise()) });
  const failure = await assertFails(dialer, second, peerMultiaddrs(second.node));
  assert.ok(failure.message.endsWith(
    `picr pin store refused session with ${second.node.peerId} negotiated as /noise: `
      + "level 0 is below the learned pin 3 [SuiteWeakened]",
  ), failure.message);
  await assertStats(dialer, { accepted: 1, refused: 1, suiteWeakened: 1, negotiationVerified: 2 });
  assert.equal(dialer.guard.pin(second.node.peerId)?.level, 3);
});

/**
 * Completes the Noise handshake and sends `line`. Then it hangs up, or waits
 * until the other side closes the connection. It always ends with an error.
 * Like every peer that runs the check, it offers no muxer in the handshake.
 */
function scripted(line: string, hangUp = false): EncrypterFactory {
  return (components) => {
    const inner = noise()(components);
    async function play({ connection }: SecuredConnection<unknown>): Promise<never> {
      const closed = new Promise((resolve) => connection.addEventListener("close", resolve));
      if (line !== "") {
        connection.send(Buffer.from(line, "latin1"));
      }
      if (hangUp) {
        await connection.close();
      }
      await closed;
      throw new Error("the script is over");
    }
    const encrypter: ConnectionEncrypter<unknown> = {
      protocol: inner.protocol,
      secureOutbound: async (connection, options) =>
        play(await inner.secureOutbound(connection, { ...options, skipStreamMuxerNegotiation: true })),
      secureInbound: async (connection, options) => play(await inner.secureInbound(connection, options)),
    };
    return encrypter;
  };
}

const HEADER = "\x13/multistream/1.0.0\n";

test("broken peers are refused and disconnected", async (t) => {
  for (const [line, checkedDials, kind, message] of [
    [
      `${HEADER}\x05what\n`,
      true,
      "Unexpected",
      "unexpected answer: the peer answered with neither its own list nor na",
    ],
    [
      `${HEADER}\x27/picr/negotiation/0.1.0:listener:noise\n`,
      true,
      "Malformed",
      'malformed message: protocol "noise" does not start with a slash and a name',
    ],
    ["\x04GET ", false, "Unexpected", "unexpected answer: the frame does not end with a line feed"],
    // Two bytes of a length that goes on: refused without waiting for a third.
    ["\xff\xff", false, "Unexpected", "unexpected answer: the frame is too long"],
  ] as const) {
    const checked = await makePeer(t);
    const broken = await makePeer(t, { encrypters: () => [scripted(line)] });
    const [dialer, listener] = checkedDials ? [checked, broken] : [broken, checked];
    await assertFails(dialer, listener, peerMultiaddrs(listener.node));
    await assertRefused(checked, broken, NOISE, kind, message);
    await assertStats(checked, { negotiationRefused: 1 });
    // The script waits until the checked peer closes the connection.
    await waitFor(() => broken.errors.length === 1, "the connection stayed open");
  }
});

test("a stalled exchange ends with the upgrade timeout and is not a refusal", async (t) => {
  async function stall(line: string, checkedDials: boolean, limit: number): Promise<boolean> {
    const checked = await makePeer(t, { inboundUpgradeTimeout: limit });
    const stalled = await makePeer(t, { encrypters: () => [scripted(line)] });
    const [dialer, listener] = checkedDials ? [checked, stalled] : [stalled, checked];
    await assertFails(dialer, listener, peerMultiaddrs(listener.node), checkedDials ? limit : undefined);
    await waitFor(() => checked.errors.length === 1, "the exchange did not end").catch(() => {});
    const [error] = checked.errors;
    // The time starts before the handshake. On a busy machine it can be over
    // before the exchange begins.
    if (!error?.message.startsWith(`picr negotiation check with ${stalled.node.peerId}: `)) {
      assert.ok(limit < 8000, `no exchange was cut off: ${error}`);
      return false;
    }
    assert.ok(!(error instanceof NegotiationError));
    // The script waits until the checked peer closes the connection.
    await waitFor(() => stalled.errors.length === 1, "the connection stayed open");
    await assertStats(checked, {});
    return true;
  }
  for (const line of ["", `${HEADER}\x30/picr`]) {
    for (const checkedDials of [true, false]) {
      let limit = 500;
      while (!(await stall(line, checkedDials, limit))) {
        limit *= 2;
      }
    }
  }
});

test("a failed exchange aborts the connection", async () => {
  // js-libp2p's TCP transport would also abort it. Other transports may not.
  const [connection] = multiaddrConnectionPair();
  const remotePeer = { toString: () => "peer" } as PeerId;
  const secure = async () => ({ connection, remotePeer });
  const encrypters = new Map<string, ConnectionEncrypter<unknown>>();
  const components = { upgrader: { getConnectionEncrypters: () => encrypters } } as unknown as SecurityComponents;
  const [factory] = checkedWith(() => ({ protocol: NOISE, secureOutbound: secure, secureInbound: secure }))(
    new Guard(defaultPinPolicy()),
  );
  const encrypter = factory(components);
  encrypters.set(NOISE, encrypter);
  await assert.rejects(encrypter.secureInbound(connection, { signal: AbortSignal.timeout(10) }), {
    message: "picr negotiation check with peer: The operation was aborted due to timeout",
  });
  assert.equal(connection.status, "aborted");
});

test("a failure that is not an Error keeps its text", async () => {
  const [connection] = multiaddrConnectionPair();
  const remotePeer = { toString: () => "peer" } as PeerId;
  const secure = async () => ({ connection, remotePeer });
  const getConnectionEncrypters = () => {
    throw "no list of encrypters";
  };
  const components = { upgrader: { getConnectionEncrypters } } as unknown as SecurityComponents;
  const [factory] = checkedWith(() => ({ protocol: NOISE, secureOutbound: secure, secureInbound: secure }))(
    new Guard(defaultPinPolicy()),
  );
  await assert.rejects(factory(components).secureInbound(connection), {
    message: "picr negotiation check with peer: no list of encrypters",
  });
  assert.equal(connection.status, "aborted");
});

test("a lost connection is not a refusal", async (t) => {
  for (const checkedDials of [true, false]) {
    const checked = await makePeer(t);
    const lost = await makePeer(t, { encrypters: () => [scripted(`${HEADER}\x30/picr`, true)] });
    const [dialer, listener] = checkedDials ? [checked, lost] : [lost, checked];
    await assertFails(dialer, listener, peerMultiaddrs(listener.node));
    await waitFor(() => checked.errors.length === 1, "the exchange did not end");
    assert.ok(!(checked.errors[0] instanceof NegotiationError));
    assert.match(checked.errors[0].message, new RegExp(`^picr negotiation check with ${lost.node.peerId}: `));
    await assertStats(checked, {});
  }
});

test("an encrypter that selects the muxer itself is refused", async (t) => {
  const early: EncrypterFactory = (components) => {
    const inner = tls()(components);
    return {
      protocol: inner.protocol,
      secureOutbound: (connection, options) =>
        inner.secureOutbound(connection, { ...options, skipStreamMuxerNegotiation: false }),
      secureInbound: (connection, options) => inner.secureInbound(connection, options),
    };
  };
  const checked = await makePeer(t, { encrypters: checkedWith(early) });
  const stock = await makePeer(t, { encrypters: () => [tls()] });
  await assertFails(checked, stock, peerMultiaddrs(stock.node));
  const message = "unexpected answer: the security handshake already selected the muxer /yamux/1.0.0";
  await assertRefused(checked, stock, TLS, "Unexpected", message);
});

test("one list of checked encrypters can serve several nodes", async (t) => {
  const encrypters = checkedEncrypters(new Guard(defaultPinPolicy()));
  const [dialer, listener] = [
    await makePeer(t, { encrypters: () => encrypters }),
    await makePeer(t, { encrypters: () => encrypters }),
  ];
  await assertConnects(dialer, listener, TLS);
});

test("a node with an unusable configuration does not start", async (t) => {
  const named = (protocol: string): EncrypterFactory => (components) => Object.assign(noise()(components), { protocol });
  for (const [encrypters, message] of [
    [
      (guard: Guard) => [checkedEncrypters(guard)[0], guardedNoise(guard)],
      "the node also has connection encrypters without the check: /noise",
    ],
    [
      (guard: Guard) => [...checkedWith(tls())(guard), ...checkedWith(noise())(guard)],
      /^picr negotiation check: the node also has connection encrypters without the check: \/(noise|tls\/1\.0\.0)$/,
    ],
    [checkedWith(guardedTls(new Guard(defaultPinPolicy()))), "/tls/1.0.0 already has a guard"],
    [checkedWith(named("/plaintext/2.0.0")), "/plaintext/2.0.0 does not authenticate the peer"],
    [checkedWith(named("noise")), 'protocol "noise" does not start with a slash and a name'],
    [checkedWith(named(`/${"a".repeat(1000)}`)), "the protocol list needs 1035 bytes, the limit is 1024"],
  ] as const) {
    await assert.rejects(makePeer(t, { encrypters }), {
      message: typeof message === "string" ? `picr negotiation check: ${message}` : message,
    });
  }
  assert.throws(() => checkedEncrypters({} as Guard), TypeError);
});
