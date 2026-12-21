import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import { Worker } from "node:worker_threads";

import {
  GROUP,
  PIN_SNAPSHOT_VERSION,
  PinSnapshotCorruptError,
  PinSnapshotEncodeError,
  PinSnapshotNotFoundError,
  PinSnapshotUnsupportedVersionError,
  PinStore,
  defaultPinPolicy,
  loadPinStore,
  savePinStore,
} from "../src/index.ts";
import type { Pin, PinPolicy } from "../src/index.ts";

const REFERENCE_SNAPSHOT_HEX =
  "5049435250494e530100000002000000000000000600000000000000706565722d610301640000000000000001ec11" +
  "0600000000000000706565722d6201005a0000000000000000";

function snapshotPolicy(capacity: number): PinPolicy {
  return { ...defaultPinPolicy(), capacity };
}

function seedStore(refreshedA: bigint, refreshedB: bigint): PinStore {
  const store = new PinStore(snapshotPolicy(10));
  assert.equal(store.restore("peer-a", {
    level: 3,
    binding: true,
    lastRefreshed: refreshedA,
    lastSuite: GROUP.X25519_MLKEM768,
  }, 200n), true);
  assert.equal(store.restore("peer-b", {
    level: 1,
    binding: false,
    lastRefreshed: refreshedB,
    lastSuite: null,
  }, 200n), true);
  return store;
}

function tempDir(t: test.TestContext): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "picr-js-persist-"));
  t.after(() => {
    fs.chmodSync(dir, 0o700);
    fs.rmSync(dir, { recursive: true, force: true });
  });
  return dir;
}

function requireNoTempFiles(dir: string): void {
  for (const entry of fs.readdirSync(dir)) {
    assert.equal(entry.includes(".tmp-"), false, `leftover temporary file ${entry}`);
  }
}

function writeSnapshot(pathName: string, data: Buffer): void {
  fs.writeFileSync(pathName, data, { mode: 0o600 });
}

function corruptError(pathName: string, capacity = 10): PinSnapshotCorruptError {
  try {
    loadPinStore(pathName, snapshotPolicy(capacity), 200n);
  } catch (error) {
    assert.equal(error instanceof PinSnapshotCorruptError, true);
    return error as PinSnapshotCorruptError;
  }
  assert.fail("corrupt snapshot unexpectedly loaded");
}

function u64(value: bigint): Buffer {
  const out = Buffer.alloc(8);
  out.writeBigUInt64LE(value, 0);
  return out;
}

function recordBytes(
  key: string | Buffer,
  pin: { level: number; binding: number; refreshed: bigint; suiteTag?: number; suite?: number | null },
): Buffer {
  const keyBytes = typeof key === "string" ? Buffer.from(key, "utf8") : key;
  const suiteTag = pin.suiteTag ?? (pin.suite === null || pin.suite === undefined ? 0 : 1);
  const parts = [
    u64(BigInt(keyBytes.length)),
    keyBytes,
    Buffer.from([pin.level, pin.binding]),
    u64(pin.refreshed),
    Buffer.from([suiteTag]),
  ];
  if (suiteTag === 1) {
    const suite = Buffer.alloc(2);
    suite.writeUInt16LE(pin.suite ?? 0, 0);
    parts.push(suite);
  }
  return Buffer.concat(parts);
}

function snapshotBytes(records: Buffer[], count?: bigint): Buffer {
  const version = Buffer.alloc(4);
  version.writeUInt32LE(PIN_SNAPSHOT_VERSION, 0);
  return Buffer.concat([
    Buffer.from("PICRPINS", "ascii"),
    version,
    u64(count ?? BigInt(records.length)),
    ...records,
  ]);
}

function validRecordA(): Buffer {
  return recordBytes("peer-a", { level: 3, binding: 1, refreshed: 100n, suite: GROUP.X25519_MLKEM768 });
}

function validRecordB(): Buffer {
  return recordBytes("peer-b", { level: 1, binding: 0, refreshed: 90n, suite: null });
}

test("pin snapshot round trip matches the shared binary schema", (t) => {
  const dir = tempDir(t);
  const pathName = path.join(dir, "pins.bin");
  const store = seedStore(100n, 90n);

  savePinStore(pathName, store);
  assert.equal(fs.readFileSync(pathName).toString("hex"), REFERENCE_SNAPSHOT_HEX);

  const loaded = loadPinStore(pathName, snapshotPolicy(10), 200n);
  assert.deepEqual(loaded.export(), store.export());
  requireNoTempFiles(dir);
});

test("pin snapshot file is restrictive mode 0600", (t) => {
  const dir = tempDir(t);
  const pathName = path.join(dir, "pins.bin");
  savePinStore(pathName, seedStore(100n, 90n));
  const mode = fs.statSync(pathName).mode & 0o777;
  assert.equal(mode, 0o600);
});

test("missing pin snapshot is a distinct not-found error", (t) => {
  const pathName = path.join(tempDir(t), "missing.bin");
  assert.throws(
    () => loadPinStore(pathName, snapshotPolicy(10), 200n),
    (error: unknown) => error instanceof PinSnapshotNotFoundError &&
      error.code === "ENOENT" &&
      error.path === pathName,
  );
});

test("corrupt truncated malformed and adversarial snapshots are rejected", (t) => {
  const dir = tempDir(t);
  const pathName = path.join(dir, "pins.bin");
  const valid = Buffer.from(REFERENCE_SNAPSHOT_HEX, "hex");

  writeSnapshot(pathName, Buffer.from("not a pin snapshot", "utf8"));
  corruptError(pathName);

  for (let length = 0; length < valid.length; length++) {
    writeSnapshot(pathName, valid.subarray(0, length));
    corruptError(pathName);
  }

  const badMagic = Buffer.from(valid);
  badMagic[0] ^= 1;
  writeSnapshot(pathName, badMagic);
  assert.match(corruptError(pathName).reason, /magic/);

  writeSnapshot(pathName, Buffer.concat([valid, Buffer.from([0])]));
  assert.match(corruptError(pathName).reason, /trailing/);

  writeSnapshot(pathName, valid);
  assert.match(corruptError(pathName, 1).reason, /capacity/);

  const cases: Array<{ name: string; data: Buffer; reason: RegExp }> = [
    {
      name: "invalid utf8 key",
      data: snapshotBytes([recordBytes(Buffer.from([0xff]), { level: 1, binding: 0, refreshed: 90n, suite: null })]),
      reason: /UTF-8/,
    },
    {
      name: "nonboolean binding",
      data: snapshotBytes([recordBytes("peer-a", { level: 1, binding: 2, refreshed: 90n, suite: null })]),
      reason: /boolean/,
    },
    {
      name: "invalid suite tag",
      data: snapshotBytes([recordBytes("peer-a", { level: 1, binding: 0, refreshed: 90n, suite: null, suiteTag: 9 })]),
      reason: /suite tag/,
    },
    {
      name: "level above maximum",
      data: snapshotBytes([recordBytes("peer-a", { level: 6, binding: 0, refreshed: 90n, suite: null })]),
      reason: /maximum/,
    },
    {
      name: "pin without evidence",
      data: snapshotBytes([recordBytes("peer-a", { level: 0, binding: 0, refreshed: 90n, suite: null })]),
      reason: /no evidence/,
    },
    {
      name: "future refresh",
      data: snapshotBytes([recordBytes("peer-a", { level: 1, binding: 0, refreshed: 201n, suite: null })]),
      reason: /future/,
    },
    {
      name: "duplicate peer key",
      data: snapshotBytes([validRecordA(), validRecordA()]),
      reason: /duplicated/,
    },
    {
      name: "count above input size",
      data: snapshotBytes([validRecordA(), validRecordB()], 1_000_000n),
      reason: /count/,
    },
  ];

  for (const testCase of cases) {
    writeSnapshot(pathName, testCase.data);
    const error = corruptError(pathName);
    assert.match(error.reason, testCase.reason, testCase.name);
  }

  const longKey = Buffer.from(valid);
  longKey.writeBigUInt64LE(999n, 20);
  writeSnapshot(pathName, longKey);
  assert.match(corruptError(pathName).reason, /peer key truncated/);
});

test("wrong pin snapshot version is distinct", (t) => {
  const dir = tempDir(t);
  const pathName = path.join(dir, "pins.bin");
  const invalid = Buffer.from(REFERENCE_SNAPSHOT_HEX, "hex");
  invalid[8] = 99;
  invalid[9] = 0;
  invalid[10] = 0;
  invalid[11] = 0;
  writeSnapshot(pathName, invalid);

  assert.throws(
    () => loadPinStore(pathName, snapshotPolicy(10), 200n),
    (error: unknown) => error instanceof PinSnapshotUnsupportedVersionError &&
      error.version === 99 &&
      error.path === pathName,
  );
});

test("invalid unicode peer key is rejected without touching an old snapshot", (t) => {
  const dir = tempDir(t);
  const pathName = path.join(dir, "pins.bin");
  savePinStore(pathName, seedStore(100n, 90n));
  const before = fs.readFileSync(pathName);

  const invalid = seedStore(100n, 90n);
  assert.equal(invalid.restore("\ud800", {
    level: 1,
    binding: false,
    lastRefreshed: 95n,
    lastSuite: null,
  }, 200n), true);
  assert.throws(
    () => savePinStore(pathName, invalid),
    (error: unknown) => error instanceof PinSnapshotEncodeError && /UTF-8/.test(error.message),
  );
  assert.deepEqual(fs.readFileSync(pathName), before);
  requireNoTempFiles(dir);
});

test("failed save preserves existing snapshot and cleans temporary file", (t) => {
  if (typeof process.geteuid === "function" && process.geteuid() === 0) {
    t.skip("root can write in a read-only directory");
    return;
  }
  const dir = tempDir(t);
  const pathName = path.join(dir, "pins.bin");
  savePinStore(pathName, seedStore(100n, 90n));
  const before = fs.readFileSync(pathName);

  fs.chmodSync(dir, 0o555);
  assert.throws(() => savePinStore(pathName, seedStore(150n, 140n)));
  fs.chmodSync(dir, 0o700);
  assert.deepEqual(fs.readFileSync(pathName), before);
  requireNoTempFiles(dir);
});

test("failed rename cleans temporary file and leaves target intact", (t) => {
  const dir = tempDir(t);
  const pathName = path.join(dir, "pins.bin");
  fs.mkdirSync(pathName);
  fs.writeFileSync(path.join(pathName, "occupied"), "keep");

  assert.throws(() => savePinStore(pathName, seedStore(100n, 90n)));
  assert.equal(fs.statSync(pathName).isDirectory(), true);
  assert.equal(fs.readFileSync(path.join(pathName, "occupied"), "utf8"), "keep");
  requireNoTempFiles(dir);
});

test("successful overwrite atomically replaces an old snapshot", (t) => {
  const dir = tempDir(t);
  const pathName = path.join(dir, "pins.bin");
  savePinStore(pathName, seedStore(100n, 90n));
  const newer = seedStore(150n, 140n);
  savePinStore(pathName, newer);

  const loaded = loadPinStore(pathName, snapshotPolicy(10), 200n);
  assert.deepEqual(loaded.export(), newer.export());
  requireNoTempFiles(dir);
});

function pinsEqual(left: Array<[string, Pin]>, right: Array<[string, Pin]>): boolean {
  try {
    assert.deepEqual(left, right);
    return true;
  } catch {
    return false;
  }
}

test("concurrent save and load never observes a torn snapshot", async (t) => {
  const dir = tempDir(t);
  const target = path.join(dir, "pins.bin");
  const firstPath = path.join(dir, "first.bin");
  const secondPath = path.join(dir, "second.bin");
  const first = seedStore(100n, 90n);
  const second = seedStore(150n, 140n);
  savePinStore(firstPath, first);
  savePinStore(secondPath, second);
  fs.copyFileSync(firstPath, target);

  const moduleUrl = new URL("../src/index.ts", import.meta.url).href;
  const source = `
    const { parentPort, workerData } = require("node:worker_threads");
    (async () => {
      const mod = await import(workerData.moduleUrl);
      const store = mod.loadPinStore(workerData.seedPath, mod.defaultPinPolicy(), 200n);
      for (let round = 0; round < 80; round++) {
        mod.savePinStore(workerData.targetPath, store);
      }
      parentPort.postMessage({ done: true });
    })().catch((error) => {
      parentPort.postMessage({ error: String(error && error.stack ? error.stack : error) });
    });
  `;
  const workers = [firstPath, secondPath, firstPath, secondPath].map((seedPath) => new Worker(source, {
    eval: true,
    workerData: { moduleUrl, seedPath, targetPath: target },
  }));
  let settled = false;
  let failure: unknown = null;
  const completion = Promise.all(workers.map((worker) => new Promise<void>((resolve, reject) => {
    worker.once("message", (message: { done?: boolean; error?: string }) => {
      if (message.error !== undefined) {
        reject(new Error(message.error));
      } else {
        resolve();
      }
    });
    worker.once("error", reject);
    worker.once("exit", (code) => {
      if (code !== 0) {
        reject(new Error(`worker exited with code ${code}`));
      }
    });
  }))).then(
    () => { settled = true; },
    (error: unknown) => { settled = true; failure = error; },
  );

  while (!settled) {
    const loaded = loadPinStore(target, snapshotPolicy(10), 200n);
    const exported = loaded.export();
    assert.equal(
      pinsEqual(exported, first.export()) || pinsEqual(exported, second.export()),
      true,
      "reader observed a torn snapshot",
    );
    await new Promise((resolve) => setImmediate(resolve));
  }
  await completion;
  if (failure !== null) {
    throw failure;
  }
  requireNoTempFiles(dir);
});
