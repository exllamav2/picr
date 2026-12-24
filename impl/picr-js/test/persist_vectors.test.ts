import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";

import { PinStore, defaultPinPolicy } from "../src/index.ts";
import type { Pin } from "../src/index.ts";
import {
  MAX_PIN_SNAPSHOT_BYTES,
  MAX_PIN_SNAPSHOT_KEY_BYTES,
  PIN_SNAPSHOT_VERSION,
  PinSnapshotCorruptError,
  PinSnapshotUnsupportedVersionError,
  loadPinStore,
  loadPinStoreWithReport,
  savePinStore,
} from "../src/persist.ts";

interface VectorRecord {
  peer: string;
  level: number;
  binding: boolean;
  last_refreshed: string;
  last_suite: string | null;
}

interface PositiveVector {
  name: string;
  hex: string;
  now: string;
  capacity: number;
  records: VectorRecord[];
}

interface NegativeVector {
  name: string;
  hex: string;
  error: string;
  capacity?: number;
}

const vectors = JSON.parse(fs.readFileSync(
  new URL("../../../tests/vectors/pin_snapshot.json", import.meta.url),
  "utf8",
)) as {
  format: string;
  version: number;
  checksum: string;
  max_file_bytes: number;
  max_key_bytes: number;
  canonical_error_kinds: string[];
  positive: PositiveVector[];
  negative: NegativeVector[];
  future: PositiveVector & { future_records: number };
};

const generated = process.env.PICR_SNAPSHOT_CASES;
const extra: {
  positive: PositiveVector[];
  negative: NegativeVector[];
  futures: (typeof vectors.future)[];
} = generated
  ? JSON.parse(fs.readFileSync(generated, "utf8"))
  : { positive: [], negative: [], futures: [] };
if (generated) {
  assert.ok(extra.positive.length && extra.negative.length && extra.futures.length);
}

function tempDir(t: test.TestContext): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "picr-js-vectors-"));
  t.after(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });
  return dir;
}

function expectedPin(record: VectorRecord): Pin {
  return {
    level: record.level,
    binding: record.binding,
    lastRefreshed: BigInt(record.last_refreshed),
    lastSuite: record.last_suite === null ? null : Number(record.last_suite),
  };
}

function storeByPeer(store: PinStore): Map<string, Pin> {
  return new Map(store.export());
}

function assertStoreMatches(store: PinStore, records: VectorRecord[]): void {
  const actual = storeByPeer(store);
  assert.equal(actual.size, records.length);
  for (const record of records) {
    assert.deepEqual(actual.get(record.peer), expectedPin(record));
  }
}

function writeVector(dir: string, vector: { hex: string }): string {
  const pathName = path.join(dir, "vector.bin");
  fs.writeFileSync(pathName, Buffer.from(vector.hex, "hex"), { mode: 0o600 });
  return pathName;
}

test("pin snapshot vector file shape is complete", () => {
  assert.equal(vectors.format, "PICRPINS");
  assert.equal(vectors.version, PIN_SNAPSHOT_VERSION);
  assert.equal(vectors.checksum, "crc32-ieee-le");
  assert.equal(vectors.max_file_bytes, MAX_PIN_SNAPSHOT_BYTES);
  assert.equal(vectors.max_key_bytes, MAX_PIN_SNAPSHOT_KEY_BYTES);
  assert.equal(vectors.positive.length, 6);
  assert.equal(vectors.negative.length, 37);
  assert.equal(vectors.canonical_error_kinds.includes("checksum_mismatch"), true);
  assert.equal(vectors.canonical_error_kinds.includes("unsorted"), true);
});

test("positive pin snapshot vectors load and re-encode exactly", (t) => {
  const dir = tempDir(t);
  for (const vector of [...vectors.positive, ...extra.positive]) {
    const policy = { ...defaultPinPolicy(), capacity: vector.capacity };
    const now = BigInt(vector.now);
    const original = new PinStore(policy);
    for (const record of vector.records.toReversed()) {
      assert.ok(original.restore(record.peer, expectedPin(record)), vector.name);
    }
    const pathName = path.join(dir, "original.bin");
    savePinStore(pathName, original);
    assert.deepEqual(fs.readFileSync(pathName), Buffer.from(vector.hex, "hex"), vector.name);
    const report = loadPinStoreWithReport(pathName, policy, now);
    assert.equal(report.futureRecords, 0, vector.name);
    assertStoreMatches(report.store, vector.records);

    const rewritten = path.join(dir, "rewritten.bin");
    savePinStore(rewritten, report.store);
    assert.deepEqual(fs.readFileSync(rewritten), Buffer.from(vector.hex, "hex"), vector.name);
  }
});

test("negative pin snapshot vectors produce canonical error kinds", (t) => {
  const dir = tempDir(t);
  for (const vector of [...vectors.negative, ...extra.negative]) {
    const pathName = writeVector(dir, vector);
    try {
      loadPinStore(pathName, { ...defaultPinPolicy(), capacity: vector.capacity ?? 16 });
    } catch (error) {
      if (vector.error === "unsupported_version") {
        assert.equal(error instanceof PinSnapshotUnsupportedVersionError, true, vector.name);
        assert.equal((error as PinSnapshotUnsupportedVersionError).reason, vector.error, vector.name);
      } else {
        assert.equal(error instanceof PinSnapshotCorruptError, true, vector.name);
        assert.equal((error as PinSnapshotCorruptError).reason, vector.error, vector.name);
      }
      continue;
    }
    assert.fail(`${vector.name} unexpectedly loaded`);
  }
});

test("future timestamp vector keeps records and reports the count", (t) => {
  const dir = tempDir(t);
  for (const vector of [vectors.future, ...extra.futures]) {
    const pathName = writeVector(dir, vector);
    const report = loadPinStoreWithReport(
      pathName,
      { ...defaultPinPolicy(), capacity: vector.capacity },
      BigInt(vector.now),
    );
    assert.equal(report.futureRecords, vector.future_records, vector.name);
    assertStoreMatches(report.store, vector.records);
    // A host that loads and saves while its clock is behind changes nothing.
    savePinStore(pathName, report.store);
    assert.deepEqual(fs.readFileSync(pathName), Buffer.from(vector.hex, "hex"), vector.name);
  }
});

test("every shared vector case is consumed by this test file", () => {
  assert.deepEqual(
    vectors.positive.map((entry) => entry.name).sort(),
    [
      "empty-store",
      "maximum-length-key",
      "byte-order-mark-key",
      "at-capacity-prefix-keys",
      "old-72-byte-reference",
      "seven-record-mixed",
    ].sort(),
  );
  assert.deepEqual(
    vectors.negative.map((entry) => entry.name).sort(),
    [
      "bad-magic",
      "count-over-remaining-bytes",
      "count-includes-header",
      "valid-over-capacity",
      "invalid-binding",
      "unknown-tag",
      "incomplete-suite",
      "invalid-level",
      "empty-evidence",
      "bad-final-record",
      "overlong-utf8",
      "surrogate-utf8",
      "reversed-unicode-keys",
      "wide-key-length",
      "no-second-record",
      "half-key-length",
      "half-key",
      "no-level",
      "no-binding",
      "half-timestamp",
      "no-suite-tag",
      "no-suite",
      "crc-flip-in-level-byte",
      "crc-flip-in-timestamp",
      "duplicate",
      "duplicate-empty-key",
      "non-boolean-binding",
      "unknown-suite-tag",
      "excessive-level",
      "missing-evidence",
      "truncated-suite",
      "invalid-utf8",
      "oversize-key",
      "trailing-byte",
      "truncated-trailer",
      "unknown-version",
      "unsorted",
    ].sort(),
  );
  assert.equal(vectors.future.name, "future-timestamps-kept");
});
