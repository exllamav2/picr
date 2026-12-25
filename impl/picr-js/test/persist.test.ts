import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fsModule, * as fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import { Worker } from "node:worker_threads";
import { crc32 } from "node:zlib";

import { GROUP, PinStore, Session, defaultPinPolicy, standardRegistry, Verdict } from "../src/index.ts";
import type { Pin, PinPolicy } from "../src/index.ts";
import {
  MAX_PIN_SNAPSHOT_KEY_BYTES,
  MAX_PIN_SNAPSHOT_BYTES,
  PIN_SNAPSHOT_VERSION,
  PinSnapshotCorruptError,
  PinSnapshotEncodeError,
  PinSnapshotNotFoundError,
  PinSnapshotNotRegularFileError,
  PinSnapshotTooLargeError,
  PinSnapshotUnsupportedVersionError,
  loadPinStore,
  loadPinStoreWithReport,
  savePinStore,
  savePins,
} from "../src/persist.ts";

const vectors = JSON.parse(fs.readFileSync(
  new URL("../../../tests/vectors/pin_snapshot.json", import.meta.url),
  "utf8",
)) as {
  positive: Array<{ name: string; hex: string }>;
};
const referenceVector = vectors.positive.find((entry) => entry.name === "old-72-byte-reference");
if (referenceVector === undefined) {
  throw new Error("old-72-byte-reference vector is missing");
}
const REFERENCE_SNAPSHOT = Buffer.from(referenceVector.hex, "hex");

function withChecksum(body: Buffer): Buffer {
  const checksum = Buffer.alloc(4);
  checksum.writeUInt32LE(crc32(body), 0);
  return Buffer.concat([body, checksum]);
}

function bodyWithoutChecksum(snapshot: Buffer): Buffer {
  return snapshot.subarray(0, snapshot.length - 4);
}

function rewriteChecksum(snapshot: Buffer): Buffer {
  return withChecksum(bodyWithoutChecksum(snapshot));
}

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
  }), true);
  assert.equal(store.restore("peer-b", {
    level: 1,
    binding: false,
    lastRefreshed: refreshedB,
    lastSuite: null,
  }), true);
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
    loadPinStore(pathName, snapshotPolicy(capacity));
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
  return withChecksum(Buffer.concat([
    Buffer.from("PICRPINS", "ascii"),
    version,
    u64(count ?? BigInt(records.length)),
    ...records,
  ]));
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
  assert.deepEqual(fs.readFileSync(pathName), REFERENCE_SNAPSHOT);

  const loaded = loadPinStore(pathName, snapshotPolicy(10));
  assert.deepEqual(loaded.export(), store.export());
  requireNoTempFiles(dir);
});

test("pin snapshot file is restrictive mode 0600 and overwrite replaces mode", {
  skip: process.platform === "win32" && "file modes are for Unix",
}, (t) => {
  const dir = tempDir(t);
  const pathName = path.join(dir, "pins.bin");
  savePinStore(pathName, seedStore(100n, 90n));
  assert.equal(fs.statSync(pathName).mode & 0o777, 0o600);

  fs.chmodSync(pathName, 0o644);
  savePinStore(pathName, seedStore(150n, 140n));
  assert.equal(fs.statSync(pathName).mode & 0o777, 0o600);
});

test("pin snapshot save replaces a symlink target itself", (t) => {
  if (process.platform === "win32") {
    t.skip("Unix symlink semantics are required");
    return;
  }
  const dir = tempDir(t);
  const elsewhere = path.join(dir, "elsewhere.bin");
  const pathName = path.join(dir, "pins.bin");
  fs.writeFileSync(elsewhere, "keep", { mode: 0o600 });
  fs.symlinkSync(elsewhere, pathName);

  savePinStore(pathName, seedStore(100n, 90n));
  assert.equal(fs.lstatSync(pathName).isSymbolicLink(), false);
  assert.equal(fs.statSync(pathName).mode & 0o777, 0o600);
  assert.equal(fs.readFileSync(elsewhere, "utf8"), "keep");
});

test("non-regular pin snapshot is rejected before reading", (t) => {
  const dir = tempDir(t);
  const pathName = path.join(dir, "pins.bin");
  fs.mkdirSync(pathName);
  assert.throws(
    () => loadPinStore(pathName, snapshotPolicy(10)),
    (error: unknown) => error instanceof PinSnapshotNotRegularFileError &&
      error.reason === "not_regular_file" &&
      error.path === pathName,
  );
});

test("FIFO pin snapshot path is rejected without blocking", {
  skip: process.platform === "win32",
}, (t) => {
  const pathName = path.join(tempDir(t), "pins.bin");
  execFileSync("mkfifo", [pathName]);
  // A blocked synchronous open cannot be interrupted in this process, so
  // the load runs in a child that can be killed.
  const mainUrl = new URL("../src/index.ts", import.meta.url).href;
  const persistUrl = new URL("../src/persist.ts", import.meta.url).href;
  const child = spawnSync(process.execPath, ["--input-type=module", "-e", `
    import { defaultPinPolicy } from ${JSON.stringify(mainUrl)};
    import { loadPinStore } from ${JSON.stringify(persistUrl)};
    try {
      loadPinStore(${JSON.stringify(pathName)}, defaultPinPolicy());
    } catch (error) {
      console.log(error.name);
    }
  `], { encoding: "utf8", timeout: 10_000, killSignal: "SIGKILL" });
  assert.equal(child.error, undefined, "loading a FIFO blocked");
  assert.equal(child.stdout.trim(), "PinSnapshotNotRegularFileError", child.stderr);
});

test("oversize pin snapshot is rejected from open-handle metadata", (t) => {
  const dir = tempDir(t);
  const pathName = path.join(dir, "pins.bin");
  fs.closeSync(fs.openSync(pathName, "w"));
  fs.truncateSync(pathName, MAX_PIN_SNAPSHOT_BYTES + 1);
  assert.throws(
    () => loadPinStore(pathName, snapshotPolicy(10)),
    (error: unknown) => error instanceof PinSnapshotTooLargeError &&
      error.reason === "too_large" &&
      error.path === pathName,
  );
});

test("snapshot size limit includes the checksum and allows an exact fit", (t) => {
  // PICRPINS v1 has a 20-byte header, 4-byte CRC and 19 bytes per
  // record before the key and optional suite. Fill the last key to fit.
  const budget = MAX_PIN_SNAPSHOT_BYTES - 24;
  const full = Math.floor(budget / (MAX_PIN_SNAPSHOT_KEY_BYTES + 19));
  const tail = "z".repeat(budget % (MAX_PIN_SNAPSHOT_KEY_BYTES + 19) - 19);
  const target = path.join(tempDir(t), "pins.bin");
  const policy = snapshotPolicy(full + 1);
  const store = new PinStore(policy);
  const pin = { level: 3, binding: false, lastRefreshed: 100n, lastSuite: null };
  for (let i = 0; i < full; i++) {
    assert.equal(store.restore(String(i).padStart(MAX_PIN_SNAPSHOT_KEY_BYTES, "0"), pin), true);
  }
  assert.equal(store.restore(tail, pin), true);
  savePinStore(target, store);
  assert.equal(fs.statSync(target).size, MAX_PIN_SNAPSHOT_BYTES);

  // Adding the suite fits the body, but puts the CRC two bytes over.
  assert.equal(store.restore(tail, { ...pin, lastSuite: GROUP.X25519_MLKEM768 }), true);
  assert.throws(
    () => savePinStore(target, store),
    (error: unknown) => error instanceof PinSnapshotEncodeError && error.reason === "too_large",
  );
  const loaded = loadPinStore(target, policy);
  assert.equal(loaded.len(), full + 1);
  assert.deepEqual(loaded.pin(tail, 100n), pin);
});

test("overlong peer key is rejected on encode without creating a file", (t) => {
  const dir = tempDir(t);
  const pathName = path.join(dir, "pins.bin");
  const store = new PinStore(snapshotPolicy(10));
  assert.equal(store.restore("x".repeat(MAX_PIN_SNAPSHOT_KEY_BYTES + 1), {
    level: 1,
    binding: false,
    lastRefreshed: 100n,
    lastSuite: null,
  }), true);

  assert.throws(
    () => savePinStore(pathName, store),
    (error: unknown) => error instanceof PinSnapshotEncodeError &&
      error.reason === "key_too_long" &&
      error.path === pathName,
  );
  assert.equal(fs.existsSync(pathName), false);
});

test("missing pin snapshot is a distinct not-found error", (t) => {
  const pathName = path.join(tempDir(t), "missing.bin");
  assert.throws(
    () => loadPinStore(pathName, snapshotPolicy(10)),
    (error: unknown) => error instanceof PinSnapshotNotFoundError &&
      error.code === "ENOENT" &&
      error.path === pathName,
  );
});

test("corrupt truncated malformed and adversarial snapshots are rejected", (t) => {
  const dir = tempDir(t);
  const pathName = path.join(dir, "pins.bin");
  const valid = Buffer.from(REFERENCE_SNAPSHOT);

  writeSnapshot(pathName, Buffer.from("not a pin snapshot", "utf8"));
  corruptError(pathName);

  for (let length = 0; length < valid.length; length++) {
    writeSnapshot(pathName, valid.subarray(0, length));
    corruptError(pathName);
  }

  const badMagic = Buffer.from(valid);
  badMagic[0] ^= 1;
  writeSnapshot(pathName, rewriteChecksum(badMagic));
  assert.match(corruptError(pathName).reason, /bad_magic/);

  writeSnapshot(pathName, withChecksum(Buffer.concat([bodyWithoutChecksum(valid), Buffer.from([0])])));
  assert.match(corruptError(pathName).reason, /trailing/);

  writeSnapshot(pathName, valid);
  assert.match(corruptError(pathName, 1).reason, /capacity/);

  const cases: Array<{ name: string; data: Buffer; reason: RegExp }> = [
    {
      name: "invalid utf8 key",
      data: snapshotBytes([recordBytes(Buffer.from([0xff]), { level: 1, binding: 0, refreshed: 90n, suite: null })]),
      reason: /invalid_utf8/,
    },
    {
      name: "nonboolean binding",
      data: snapshotBytes([recordBytes("peer-a", { level: 1, binding: 2, refreshed: 90n, suite: null })]),
      reason: /binding_not_boolean/,
    },
    {
      name: "invalid suite tag",
      data: snapshotBytes([recordBytes("peer-a", { level: 1, binding: 0, refreshed: 90n, suite: null, suiteTag: 9 })]),
      reason: /invalid_suite_tag/,
    },
    {
      name: "level above maximum",
      data: snapshotBytes([recordBytes("peer-a", { level: 6, binding: 0, refreshed: 90n, suite: null })]),
      reason: /level_above_maximum/,
    },
    {
      name: "pin without evidence",
      data: snapshotBytes([recordBytes("peer-a", { level: 0, binding: 0, refreshed: 90n, suite: null })]),
      reason: /no_evidence/,
    },
    {
      name: "duplicate peer key",
      data: snapshotBytes([validRecordA(), validRecordA()]),
      reason: /unsorted/,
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
  writeSnapshot(pathName, rewriteChecksum(longKey));
  assert.match(corruptError(pathName).reason, /truncated/);
});

test("wrong pin snapshot version is distinct", (t) => {
  const dir = tempDir(t);
  const pathName = path.join(dir, "pins.bin");
  const invalid = Buffer.from(REFERENCE_SNAPSHOT);
  invalid[8] = 99;
  invalid[9] = 0;
  invalid[10] = 0;
  invalid[11] = 0;
  writeSnapshot(pathName, rewriteChecksum(invalid));

  assert.throws(
    () => loadPinStore(pathName, snapshotPolicy(10)),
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
  }), true);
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

  // Windows writes in every directory, so there it is away for a while.
  const away = `${dir}-away`;
  if (process.platform === "win32") {
    fs.renameSync(dir, away);
  } else {
    fs.chmodSync(dir, 0o555);
  }
  assert.throws(() => savePinStore(pathName, seedStore(150n, 140n)));
  if (process.platform === "win32") {
    fs.renameSync(away, dir);
  } else {
    fs.chmodSync(dir, 0o700);
  }
  assert.deepEqual(fs.readFileSync(pathName), before);
  requireNoTempFiles(dir);
});

test("failed file sync preserves the previous snapshot and removes staging files", (t) => {
  const dir = tempDir(t);
  const target = path.join(dir, "pins.bin");
  savePinStore(target, seedStore(100n, 90n));

  const failure = new Error("sync failed");
  const sync = t.mock.method(fsModule, "fsyncSync", () => { throw failure; });
  try {
    syncBuiltinESMExports();
    assert.throws(() => savePinStore(target, seedStore(150n, 140n)), (error) => error === failure);
  } finally {
    sync.mock.restore();
    syncBuiltinESMExports();
  }
  assert.deepEqual(fs.readFileSync(target), REFERENCE_SNAPSHOT);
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

  const loaded = loadPinStore(pathName, snapshotPolicy(10));
  assert.deepEqual(loaded.export(), newer.export());
  requireNoTempFiles(dir);
});

// Windows does not let anybody replace a file that is open, or open a file that
// is being replaced. A worker of the next test runs this too.
function patiently<T>(action: () => T): T {
  const end = Date.now() + 30_000;
  for (;;) {
    try {
      return action();
    } catch (error) {
      const busy = ["EPERM", "EACCES", "EBUSY"].includes((error as NodeJS.ErrnoException).code ?? "");
      if (process.platform !== "win32" || !busy || Date.now() > end) {
        throw error;
      }
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1);
    }
  }
}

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

  const mainUrl = new URL("../src/index.ts", import.meta.url).href;
  const persistUrl = new URL("../src/persist.ts", import.meta.url).href;
  const source = `
    ${patiently.toString()}
    const { parentPort, workerData } = require("node:worker_threads");
    (async () => {
      const { defaultPinPolicy } = await import(workerData.mainUrl);
      const { loadPinStore, savePinStore } = await import(workerData.persistUrl);
      const store = loadPinStore(workerData.seedPath, defaultPinPolicy());
      for (let round = 0; round < 80; round++) {
        patiently(() => savePinStore(workerData.targetPath, store));
      }
      parentPort.postMessage({ done: true });
    })().catch((error) => {
      parentPort.postMessage({ error: String(error && error.stack ? error.stack : error) });
    });
  `;
  const workers = [firstPath, secondPath, firstPath, secondPath].map((seedPath) => new Worker(source, {
    eval: true,
    workerData: { mainUrl, persistUrl, seedPath, targetPath: target },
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
    const loaded = patiently(() => loadPinStore(target, snapshotPolicy(10)));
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

test("loading uses one policy for the capacity check and the restored store", (t) => {
  const target = path.join(tempDir(t), "pins");
  savePinStore(target, seedStore(1n, 2n));
  let reads = 0;
  const policy = { ...defaultPinPolicy(), get capacity() { return ++reads <= 2 ? 1 : 2; } };
  assert.throws(() => loadPinStore(target, policy),
    (e: unknown) => e instanceof PinSnapshotCorruptError && e.reason === "count_over_capacity");
  assert.equal(reads, 1);
});

// The implementation uses the named ESM exports. Keep them in sync with
// the temporary changes to the built-in module, including on test failure.
function mockFileMethod(t: test.TestContext,
                        method: "openSync" | "closeSync" | "readSync" | "writeFileSync" | "fsyncSync",
                        replacement: (...args: any[]) => unknown): void {
  const mock = t.mock.method(fsModule, method, replacement);
  syncBuiltinESMExports();
  t.after(() => {
    mock.mock.restore();
    syncBuiltinESMExports();
  });
}

test("short reads share bounded storage even when only a few bytes arrive", (t) => {
  const file = path.join(tempDir(t), "pins");
  writeSnapshot(file, REFERENCE_SNAPSHOT);
  const read = fs.readSync;
  const buffers = new Set<ArrayBufferLike>();
  mockFileMethod(t, "readSync", (fd, buffer, offset, length, position) => {
    buffers.add(buffer.buffer);
    return read(fd, buffer, offset, Math.min(length, 3), position);
  });
  const loaded = loadPinStore(file, snapshotPolicy(10));
  assert.deepEqual(loaded.export(), seedStore(100n, 90n).export());
  assert.ok(buffers.size <= 2, `retained ${buffers.size} buffers for one tiny snapshot`);
});

for (const [operation, code] of [["writeFileSync", "ENOSPC"], ["fsyncSync", "EIO"]] as const) {
  test(`${code} from ${operation} aborts before replacement and cleans the temporary file`, (t) => {
    const dir = tempDir(t);
    const target = path.join(dir, "pins");
    writeSnapshot(target, REFERENCE_SNAPSHOT);
    const failure = Object.assign(new Error(code), { code });
    mockFileMethod(t, operation, () => { throw failure; });
    assert.throws(() => savePinStore(target, seedStore(150n, 140n)), (error) => error === failure);
    assert.deepEqual(fs.readFileSync(target), REFERENCE_SNAPSHOT);
    requireNoTempFiles(dir);
  });
}

test("event loop callers share one capacity slot across observe and save", async (t) => {
  const file = path.join(tempDir(t), "pins");
  const policy = { ...snapshotPolicy(2), maxAge: 10n };
  const store = new PinStore(policy);
  const seed = seedStore(9n, 0n);
  for (const [name, pin] of seed.export()) assert.ok(store.restore(name, pin));

  const reg = standardRegistry();
  const results = await Promise.all(["left", "right"].map(async (peer) => {
    await new Promise<void>((resolve) => setImmediate(resolve));
    // No await between observing and saving this shared store.
    const out = store.observe(peer, Session.unbound(10n, GROUP.MLKEM1024), reg);
    assert.equal(out.verdict, Verdict.Accept);
    savePinStore(file, store);
    return out.events;
  }));
  const [won, lost] = results.sort((a, b) => b.length - a.length);
  assert.deepEqual(won.map(e => e.kind), [
    { kind: "Expired", level: 1, binding: false }, { kind: "Raised", from: 0, to: 5 },
  ]);
  assert.equal(won[0].peer, "peer-b");
  assert.deepEqual(lost.map(e => e.kind), [{ kind: "StoreFull" }]);
  const saved = loadPinStore(file, policy);
  assert.deepEqual(saved.export(), store.export());
  assert.equal(saved.len(), 2);
  assert.deepEqual(saved.pin("peer-a", 10n), seed.pin("peer-a", 10n));
  assert.equal(saved.pin(won[1].peer, 10n)?.level, 5);
});

test("save rejects a path that aliases the replacement character", (t) => {
  const dir = tempDir(t);
  const target = path.join(dir, "peer-\ufffd");
  savePinStore(target, seedStore(1n, 2n));
  const before = fs.readFileSync(target);
  assert.throws(
    () => savePinStore(path.join(dir, "peer-\ud800"), new PinStore(defaultPinPolicy())),
    /well-formed Unicode/,
  );
  assert.deepEqual(fs.readFileSync(target), before);
});

test("load rejects a path that aliases the replacement character", (t) => {
  const dir = tempDir(t);
  savePinStore(path.join(dir, "peer-\ufffd"), seedStore(1n, 2n));
  assert.throws(
    () => loadPinStore(path.join(dir, "peer-\ud800"), defaultPinPolicy()),
    /well-formed Unicode/,
  );
});

test("overriding export cannot publish duplicate snapshot keys", (t) => {
  class Repeated extends PinStore {
    override export(): Array<[string, Pin]> {
      const records = super.export();
      return [...records, ...records];
    }
  }
  const target = path.join(tempDir(t), "pins");
  const store = new Repeated(defaultPinPolicy());
  const pin = { level: 3, binding: true, lastRefreshed: 1n, lastSuite: null };
  assert.equal(store.restore("peer", pin), true);
  savePinStore(target, store);
  assert.deepEqual(loadPinStore(target, defaultPinPolicy()).pin("peer", 1n), pin);
});

test("reload enforces future pin under current policy", (t) => {
  const target = path.join(tempDir(t), "pins");
  const original = seedStore(100n, 90n);
  original.setStaticPin("peer-a", 5);
  assert.equal(original.requiredPqLevel("peer-a", 100n), 5);
  savePinStore(target, original);
  original.clearStaticPin("peer-a");
  assert.equal(original.requiredPqLevel("peer-a", 100n), 3);

  const policy = { ...snapshotPolicy(10), maxAge: 10n };
  const { store, futureRecords } = loadPinStoreWithReport(target, policy, 50n);
  assert.equal(futureRecords, 2);
  const before = store.pin("peer-a", 50n);
  assert.equal(before?.lastRefreshed, 100n);
  // The policy's maxAge of 10 counts from the stored time, not from 50.
  for (const time of [50n, 109n]) {
    assert.equal(store.requiredPqLevel("peer-a", time), 3);
    assert.equal(store.bindingExpected("peer-a", time), true);
    const out = store.observe("peer-a", Session.unbound(time, GROUP.X25519), standardRegistry());
    assert.equal(out.verdict, Verdict.Refuse);
    assert.deepEqual(store.pin("peer-a", time), before);
  }
  assert.equal(store.requiredPqLevel("peer-a", 110n), 0);
  assert.equal(store.bindingExpected("peer-a", 110n), false);
});

test("the report rejects a clock that is not an unsigned 64-bit bigint", (t) => {
  const target = path.join(tempDir(t), "pins");
  savePinStore(target, new PinStore(snapshotPolicy(10)));
  for (const bad of [1, "1", null, true]) {
    assert.throws(() => loadPinStoreWithReport(target, snapshotPolicy(10), bad as unknown as bigint), TypeError);
  }
  for (const bad of [-1n, 1n << 64n]) {
    assert.throws(() => loadPinStoreWithReport(target, snapshotPolicy(10), bad), RangeError);
  }
});

// A board without a battery clock can start in 1970 and get the right time
// later. Its pins must work before and after, and a save in between must not
// damage them.
test("pins survive a start in 1970", (t) => {
  const right = 1_798_100_000n;
  const target = path.join(tempDir(t), "pins");
  const policy = snapshotPolicy(10);
  const verdict = (store: PinStore, suite: number, time: bigint) =>
    store.observe("peer-a", Session.unbound(time, suite), standardRegistry()).verdict;

  const first = new PinStore(policy);
  assert.equal(verdict(first, GROUP.X25519_MLKEM768, right), Verdict.Accept);
  savePinStore(target, first);

  const second = loadPinStore(target, policy);
  assert.equal(verdict(second, GROUP.X25519, 60n), Verdict.Refuse, "in 1970");
  assert.equal(verdict(second, GROUP.X25519_MLKEM768, 61n), Verdict.Accept);
  savePinStore(target, second);
  assert.equal(verdict(second, GROUP.X25519, right + 300n), Verdict.Refuse, "after the time was set");

  const third = loadPinStore(target, policy);
  assert.equal(verdict(third, GROUP.X25519, right + 400n), Verdict.Refuse, "after one more restart");
});

test("a bare file name stages in the working directory", (t) => {
  const directory = tempDir(t);
  const previous = process.cwd();
  process.chdir(directory);
  try {
    savePinStore("pins.bin", seedStore(100n, 90n));
  } finally {
    process.chdir(previous);
  }
  assert.deepEqual(fs.readdirSync(directory), ["pins.bin"]);
});

// Both ways to save. An error becomes a rejection for both.
const SAVES: Array<(target: string) => Promise<unknown>> = [
  async (target) => savePinStore(target, seedStore(100n, 90n)),
  async (target) => savePins(target, seedStore(100n, 90n).export()),
];

test("the temporary file is made next to the pin file", async (t) => {
  // A file can be renamed only within one file system.
  const missing = path.join(tempDir(t), "missing");
  for (const save of SAVES) {
    await assert.rejects(save(path.join(missing, "pins.bin")), (error: NodeJS.ErrnoException) => {
      assert.equal(error.syscall, "open");
      assert.equal(path.dirname(String(error.path)), missing);
      return true;
    });
  }
});

test("only a pin store can be saved", (t) => {
  const target = path.join(tempDir(t), "pins.bin");
  const lookalike = { export: () => [] } as unknown as PinStore;
  assert.throws(() => savePinStore(target, lookalike), /^TypeError: store must be a PinStore$/);
  assert.equal(fs.existsSync(target), false);
});

test("a path that names no file is refused", async () => {
  for (const save of SAVES) {
    await assert.rejects(save(path.parse(process.cwd()).root), /pin snapshot path has no file name/);
    await assert.rejects(save(""), /pin snapshot path has no file name/);
    await assert.rejects(save(7 as unknown as string), /^TypeError: path must be /);
  }
});

test("a save that fails late closes its file only once", async (t) => {
  // By then the number of the closed file can belong to another file.
  const target = path.join(tempDir(t), "pins.bin");
  fs.mkdirSync(target); // No file can replace a directory.
  const { openSync, closeSync } = fsModule;
  const open = new Set<number>();
  let extra = 0;
  mockFileMethod(t, "openSync", (...args: Parameters<typeof openSync>) => {
    const file = openSync(...args);
    open.add(file);
    return file;
  });
  mockFileMethod(t, "closeSync", (file: number) => {
    if (!open.delete(file)) {
      extra += 1;
    }
    closeSync(file);
  });
  for (const save of SAVES) {
    await assert.rejects(save(target));
    assert.equal(open.size, 0, "a file stays open");
    assert.equal(extra, 0, "a file is closed twice");
  }
});
