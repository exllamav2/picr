import "../test-support/time-limit.ts";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { once } from "node:events";
import type { AddressInfo } from "node:net";
import tls from "node:tls";
import test from "node:test";

import type { MessageStream, SecuredConnection } from "@libp2p/interface";

import { UNOBSERVABLE, tlsGroupSuite } from "../src/index.ts";

// Real node:tls, no fake sockets. The certificate is generated at test time
// with node:crypto only, so no openssl binary and no committed key are needed.

// Pre-encoded OIDs, each as a complete DER TLV.
const OID_ECDSA_WITH_SHA256 = Buffer.from("06082a8648ce3d040302", "hex"); // 1.2.840.10045.4.3.2
const OID_COMMON_NAME = Buffer.from("0603550403", "hex"); // 2.5.4.3
const OID_BASIC_CONSTRAINTS = Buffer.from("0603551d13", "hex"); // 2.5.29.19
const OID_SUBJECT_ALT_NAME = Buffer.from("0603551d11", "hex"); // 2.5.29.17

function derLength(length: number): Buffer {
  if (length < 0x80) {
    return Buffer.from([length]);
  }
  const bytes: number[] = [];
  for (let rest = length; rest > 0; rest = Math.floor(rest / 256)) {
    bytes.unshift(rest & 0xff);
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function tlv(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}

function generalizedTime(date: Date): Buffer {
  // YYYYMMDDHHMMSSZ
  const text = date.toISOString().replace(/[-:T]|\.\d{3}/g, "");
  return tlv(0x18, Buffer.from(text, "ascii"));
}

function pem(label: string, der: Buffer): string {
  const body = der.toString("base64").match(/.{1,64}/g)?.join("\n") ?? "";
  return `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`;
}

/** Self-signed P-256 certificate valid for `localhost` and 127.0.0.1. */
function localhostIdentity(): { key: string; cert: string } {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const now = Date.now();
  const name = tlv(
    0x30,
    tlv(0x31, tlv(0x30, Buffer.concat([OID_COMMON_NAME, tlv(0x0c, Buffer.from("localhost", "ascii"))]))),
  );
  const validity = tlv(0x30, Buffer.concat([
    generalizedTime(new Date(now - 60 * 60 * 1000)),
    generalizedTime(new Date(now + 24 * 60 * 60 * 1000)),
  ]));
  const basicConstraints = tlv(0x30, Buffer.concat([
    OID_BASIC_CONSTRAINTS,
    tlv(0x01, Buffer.from([0xff])), // critical
    tlv(0x04, tlv(0x30, tlv(0x01, Buffer.from([0xff])))), // cA TRUE
  ]));
  const subjectAltName = tlv(0x30, Buffer.concat([
    OID_SUBJECT_ALT_NAME,
    tlv(0x04, tlv(0x30, Buffer.concat([
      tlv(0x82, Buffer.from("localhost", "ascii")), // dNSName
      tlv(0x87, Buffer.from([127, 0, 0, 1])), // iPAddress
    ]))),
  ]));
  const tbs = tlv(0x30, Buffer.concat([
    tlv(0xa0, tlv(0x02, Buffer.from([2]))), // version v3
    tlv(0x02, Buffer.from([1])), // serial number
    tlv(0x30, OID_ECDSA_WITH_SHA256),
    name,
    validity,
    name,
    publicKey.export({ format: "der", type: "spki" }),
    tlv(0xa3, tlv(0x30, Buffer.concat([basicConstraints, subjectAltName]))),
  ]));
  const signature = sign("sha256", tbs, privateKey);
  const certDer = tlv(0x30, Buffer.concat([
    tbs,
    tlv(0x30, OID_ECDSA_WITH_SHA256),
    tlv(0x03, Buffer.concat([Buffer.from([0]), signature])),
  ]));
  return {
    key: privateKey.export({ format: "pem", type: "pkcs8" }) as string,
    cert: pem("CERTIFICATE", certDer),
  };
}

/** Wrap one real TLS socket the way tlsGroupSuite reads it from @libp2p/tls. */
function securedOver(socket: tls.TLSSocket): SecuredConnection<unknown> {
  return { connection: { socket } as unknown as MessageStream } as unknown as SecuredConnection<unknown>;
}

async function handshake(
  server: tls.Server,
  port: number,
  ca: string,
  ecdhCurve: string,
): Promise<{ client: tls.TLSSocket; server: tls.TLSSocket }> {
  const client = tls.connect({ host: "127.0.0.1", port, servername: "localhost", ca: [ca], ecdhCurve });
  const serverSide = once(server, "secureConnection");
  const clientSide = once(client, "secureConnect");
  try {
    const [[serverSocket]] = await Promise.all([serverSide, clientSide]);
    return { client, server: serverSocket as tls.TLSSocket };
  } catch (error) {
    client.destroy();
    throw error;
  }
}

const CASES = [
  { label: "hybrid, X25519 and P-256 offered", offer: "X25519MLKEM768:X25519:P-256", group: 0x11ec },
  { label: "hybrid only", offer: "X25519MLKEM768", group: 0x11ec },
  { label: "X25519 only", offer: "X25519", group: 0x001d },
  { label: "P-256 only", offer: "P-256", group: 0x0017 },
];

test("real localhost TLS: client reports the negotiated group, server socket is unobservable", { timeout: 15_000 }, async (t) => {
  const identity = localhostIdentity();
  const server = tls.createServer({ key: identity.key, cert: identity.cert });
  t.after(() => {
    server.close();
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;

  for (const testCase of CASES) {
    await t.test(testCase.label, async () => {
      const sockets = await handshake(server, port, identity.cert, testCase.offer);
      try {
        assert.equal(tlsGroupSuite(securedOver(sockets.client)), testCase.group);
        assert.equal(tlsGroupSuite(securedOver(sockets.server)), UNOBSERVABLE);
      } finally {
        sockets.client.destroy();
        sockets.server.destroy();
      }
    });
  }
});
