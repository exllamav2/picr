import "../test-support/time-limit.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import type { PeerId, SecuredConnection } from "@libp2p/interface";
import { GROUP } from "picr-js";

import {
  HYBRID_NOISE_PROTOCOLS,
  NOISE_PROTOCOL,
  TLS_GROUP_NAME_TO_SUITE,
  TLS_PROTOCOL,
  UNOBSERVABLE,
  defaultSuiteMapper,
  tlsGroupNameToSuite,
} from "../src/index.ts";

interface SecurityRow {
  id: string;
  kind: string;
  suite?: string;
  provenance: string;
}

interface GuardMappingVector {
  version: number;
  securityProtocols: SecurityRow[];
  transportProtocols: Array<{
    id: string;
    kind: string;
    support: Record<string, string>;
  }>;
  tlsGroups: Array<{
    suite: string;
    canonical: string;
    aliases: string[];
  }>;
  unknownExamples: {
    protocols: string[];
    tlsGroupNames: string[];
  };
}

function vector(): GuardMappingVector {
  const url = new URL("../../../tests/vectors/guard_mapping.json", import.meta.url);
  return JSON.parse(readFileSync(url, "utf8")) as GuardMappingVector;
}

function suiteNumber(value: string | undefined): number {
  assert.equal(typeof value, "string");
  const suite = Number(value);
  assert.equal(Number.isInteger(suite), true, `${value} is not an integer`);
  assert.equal(suite >= 0 && suite <= 0xffff, true, `${value} is outside the u16 range`);
  return suite;
}

function fakeSecured(socket?: unknown): SecuredConnection<unknown> {
  const peer = { toString: () => "mapping-peer" } as PeerId;
  const connection = { socket } as never;
  return { connection, remotePeer: peer };
}

test("shared guard mapping matches the default security protocol mapping", () => {
  const mapping = vector();
  assert.equal(mapping.version, 1);
  const rowsById = new Map<string, SecurityRow>();

  for (const row of mapping.securityProtocols) {
    assert.equal(rowsById.has(row.id), false, `duplicate row for ${row.id}`);
    rowsById.set(row.id, row);
    assert.match(row.provenance, /^(observed|asserted)$/);

    switch (row.kind) {
      case "fixed":
        assert.equal(defaultSuiteMapper(row.id, fakeSecured()), suiteNumber(row.suite), row.id);
        break;
      case "tls-negotiated-group": {
        const secured = fakeSecured({
          getNegotiatedGroup: () => "X25519MLKEM768",
        });
        assert.equal(defaultSuiteMapper(row.id, secured), GROUP.X25519_MLKEM768, row.id);
        assert.equal(defaultSuiteMapper(row.id, fakeSecured()), UNOBSERVABLE, `${row.id} without evidence`);
        break;
      }
      case "unknown":
        assert.equal(defaultSuiteMapper(row.id, fakeSecured()), null, row.id);
        break;
      default:
        assert.fail(`unknown security row kind ${row.kind}`);
    }
  }

  const productionProtocols = [NOISE_PROTOCOL, TLS_PROTOCOL, ...HYBRID_NOISE_PROTOCOLS];
  for (const protocol of productionProtocols) {
    assert.equal(rowsById.has(protocol), true, `production protocol ${protocol} missing from guard_mapping.json`);
  }

  for (const protocol of mapping.unknownExamples.protocols) {
    assert.equal(rowsById.has(protocol), false, `unknown example ${protocol} has an explicit row`);
    assert.equal(defaultSuiteMapper(protocol, fakeSecured()), null);
  }
});

test("shared TLS group aliases exactly match the production name table", () => {
  const mapping = vector();
  const vectorAliases = new Map<string, number>();

  for (const row of mapping.tlsGroups) {
    const suite = suiteNumber(row.suite);
    assert.equal(row.aliases.includes(row.canonical), true, `${row.canonical} missing from aliases`);
    for (const alias of row.aliases) {
      assert.equal(vectorAliases.has(alias), false, `duplicate TLS group alias ${alias}`);
      vectorAliases.set(alias, suite);
      assert.equal(tlsGroupNameToSuite(alias), suite, `alias ${alias}`);
    }
  }

  assert.equal(
    TLS_GROUP_NAME_TO_SUITE.size,
    vectorAliases.size,
    "production and vector TLS alias counts differ",
  );
  for (const [alias, suite] of TLS_GROUP_NAME_TO_SUITE) {
    assert.equal(vectorAliases.get(alias), suite, `production alias ${alias} missing or different in vector`);
  }

  for (const name of mapping.unknownExamples.tlsGroupNames) {
    assert.equal(vectorAliases.has(name), false, `unknown TLS example ${name} is mapped in the vector`);
    assert.equal(tlsGroupNameToSuite(name), null, `unknown TLS example ${name}`);
  }
});

test("shared transport rows state js native transports honestly", () => {
  const mapping = vector();
  assert.notEqual(mapping.transportProtocols.length, 0);
  const ids = new Set(mapping.transportProtocols.map((row) => row.id));
  for (const required of ["/quic", "/quic-v1", "/webtransport", "/webrtc-direct"]) {
    assert.equal(ids.has(required), true, `missing transport row ${required}`);
  }
  for (const row of mapping.transportProtocols) {
    assert.equal(row.kind, "tls-negotiated-group");
    for (const implementation of ["rust", "go", "python", "js"]) {
      assert.notEqual(row.support[implementation], undefined, `${row.id} lacks ${implementation} support`);
    }
    // guardedGater judges these connections. test/gater.test.ts covers it.
    assert.equal(row.support.js, "unobservable", `${row.id} js support`);
  }
});
