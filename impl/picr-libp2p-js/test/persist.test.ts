import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import fsModule, * as fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import * as os from "node:os";
import * as path from "node:path";
import test, { afterEach } from "node:test";
import type { TestContext } from "node:test";
import { setImmediate } from "node:timers/promises";
import { fileURLToPath } from "node:url";

import { GROUP, Verdict, defaultPinPolicy } from "picr-js";
import type { Pin, SuiteId } from "picr-js";
import {
  PinSnapshotChangedError,
  PinSnapshotCorruptError,
  PinSnapshotNotFoundError,
  loadPins,
  savePins,
} from "picr-js/persist";
import type { SecuredConnection } from "@libp2p/interface";

import { Guard } from "../src/index.ts";
import type { GuardOptions } from "../src/index.ts";
import { createPinFile, openGuard } from "../src/persist.ts";
import { pid } from "../test-support/peer-ids.ts";
import "../test-support/time-limit.ts";

const WRITER = fileURLToPath(new URL("../test-support/pin-writer.ts", import.meta.url));
const HYBRID = "/hybrid";
const CLASSICAL = "/classical";
const NOW = 1_798_100_000n;

interface LogLine {
  level: "warn" | "error";
  message: string;
  fields: Record<string, unknown>;
}

function recorder(): { lines: LogLine[]; logger: NonNullable<GuardOptions["logger"]> } {
  const lines: LogLine[] = [];
  return {
    lines,
    logger: {
      warn: (message, fields) => { lines.push({ level: "warn", message, fields }); },
      error: (message, fields) => { lines.push({ level: "error", message, fields }); },
    },
  };
}

// A guard goes on when its logger throws, so a test cannot fail inside one. The
// lines of tests that expect none are checked after each test. Refused sessions
// have their own tests.
const stray = recorder();
afterEach(() => {
  const lines = stray.lines.splice(0).filter(({ message }) => message !== "picr: refused session");
  assert.deepEqual(lines, [], "unexpected log lines");
});

function options(extra: GuardOptions = {}): GuardOptions {
  return {
    suiteMapper: (protocol) => protocol === HYBRID ? GROUP.X25519_MLKEM768 : GROUP.X25519,
    clock: () => NOW,
    logger: stray.logger,
    ...extra,
  };
}

/** The lines about the pin file: level, message and the error code or name. */
function fileLines(lines: LogLine[]): string[][] {
  return lines.filter(({ message }) => message !== "picr: refused session").map(({ level, message, fields }) => {
    const error = fields.error as NodeJS.ErrnoException | undefined;
    return [level, message, ...error === undefined ? [] : [error.code ?? error.name]];
  });
}

function open(file: string, extra: GuardOptions = {}): Promise<Guard> {
  return openGuard(file, defaultPinPolicy(), options(extra));
}

/** One completed handshake with the peer `pid(name)`. */
function observe(guard: Guard, name: string, protocol: string): Verdict {
  const remotePeer = { toString: () => pid(name) };
  return guard.observeSecuredConnection(protocol, { remotePeer } as SecuredConnection<unknown>).verdict;
}

function tempDir(t: TestContext, parent = os.tmpdir()): string {
  const dir = fs.mkdtempSync(path.join(parent, "picr-pin-file-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

async function newPinFile(t: TestContext): Promise<string> {
  const file = path.join(tempDir(t), "pins");
  await createPinFile(file);
  return file;
}

function pinsIn(file: string): Array<[string, Pin]> {
  return loadPins(file, defaultPinPolicy().capacity).pins;
}

const realNow = performance.now.bind(performance);

/**
 * Stops the time. The returned call moves it: the timers, and the clock that
 * tells the guard how long a save took. A save takes no time without a call.
 */
function stopTime(t: TestContext): (milliseconds: number) => void {
  let now = 0;
  t.mock.timers.enable({ apis: ["setTimeout"] });
  // Also for the core, which imports its timer. A save on Windows can pause.
  syncBuiltinESMExports();
  t.after(() => {
    t.mock.timers.reset();
    syncBuiltinESMExports();
  });
  t.mock.method(performance, "now", () => now);
  return (milliseconds) => {
    now += milliseconds;
    t.mock.timers.tick(milliseconds);
  };
}

/** Waits for work on the disk, in real time. */
async function until(condition: () => boolean, what: string): Promise<void> {
  const end = realNow() + 10_000;
  while (!condition()) {
    assert.ok(realNow() < end, `timed out: ${what}`);
    await setImmediate();
  }
}

/** Gives a save that must not happen the time to happen. */
async function settle(): Promise<void> {
  const end = realNow() + 50;
  while (realNow() < end) {
    await setImmediate();
  }
}

function mockFileMethod<K extends "writeFile" | "fsync">(t: TestContext, method: K, replacement: Function): () => void {
  const mock = t.mock.method(fsModule, method, replacement as never);
  syncBuiltinESMExports();
  const restore = () => {
    mock.mock.restore();
    syncBuiltinESMExports();
  };
  t.after(restore);
  return restore;
}

/** From now on every write fails like on a full disk, until the returned call. */
function fillDisk(t: TestContext): () => void {
  return mockFileMethod(t, "writeFile", (_file: unknown, _data: unknown, done: (error: Error) => void) => {
    done(Object.assign(new Error("ENOSPC: no space left on device, write"), { code: "ENOSPC" }));
  });
}

/**
 * From now on no save can replace the file, until the returned call. On Unix its
 * directory is read-only, on Windows another program has the file open.
 */
function blockFile(file: string): () => void {
  if (process.platform === "win32") {
    // UV_FS_O_EXLOCK of libuv: nobody else can open the file. Node has no name
    // for it, and its other flags let everybody replace the file.
    const other = fs.openSync(file, 0x10000000);
    return () => fs.closeSync(other);
  }
  const dir = path.dirname(file);
  fs.chmodSync(dir, 0o500);
  return () => fs.chmodSync(dir, 0o700);
}

test("a pin and a reset survive a restart", async (t) => {
  const file = await newPinFile(t);
  const first = await open(file);
  assert.equal(observe(first, "a", HYBRID), Verdict.Accept);
  // Neither flush nor close: the guard saves by itself.
  await until(() => !first.pinFileStatus().unsaved, "the automatic save");
  assert.deepEqual(pinsIn(file).map(([key]) => key), [pid("a")]);

  const second = await open(file);
  assert.equal(second.pinFileStatus().unsaved, false);
  assert.equal(observe(second, "a", CLASSICAL), Verdict.Refuse);
  assert.equal(second.reset(pid("a"))?.kind.kind, "Reset");
  await second.close();
  assert.deepEqual(pinsIn(file), []);

  const third = await open(file);
  assert.equal(observe(third, "a", CLASSICAL), Verdict.Accept);
});

test("a killed process keeps every pin that a flush confirmed", async (t) => {
  const kill = async (): Promise<number> => {
    const file = await newPinFile(t);
    const writer = spawn(process.execPath, [WRITER, "loop", file], { stdio: ["ignore", "pipe", "inherit"] });
    let output = "";
    writer.stdout.setEncoding("utf8").on("data", (text: string) => { output += text; });
    await once(writer.stdout, "data");
    setTimeout(() => writer.kill("SIGKILL"), Math.random() * 60);
    const [, signal] = await once(writer, "close");
    assert.equal(signal, "SIGKILL");

    const confirmed = output.split("\n").slice(0, -1);
    const stored = new Map(pinsIn(file));
    for (const name of confirmed) {
      assert.equal(stored.get(pid(name))?.level, 3, name);
    }
    await open(file, { clock: () => BigInt(Date.now()) * 2n });
    return confirmed.length;
  };
  let confirmed = 0;
  for (let round = 0; round < 5; round++) {
    const counts = await Promise.all([kill(), kill(), kill(), kill()]);
    confirmed += counts.reduce((sum, count) => sum + count);
  }
  assert.ok(confirmed >= 20, `${confirmed} confirmed pins`);
});

const smallDisk = process.env.PICR_SMALL_DIR;
test("a full disk stops neither the protection nor later saves", {
  skip: smallDisk === undefined ? "run it with tools/small_disk.sh" : false,
}, async (t) => {
  const dir = tempDir(t, smallDisk);
  const file = path.join(dir, "pins");
  await createPinFile(file);
  const { lines, logger } = recorder();
  const guard = await open(file, { logger });
  observe(guard, "a", HYBRID);
  await guard.flush();
  const saved = fs.readFileSync(file);

  const filler = path.join(dir, "filler");
  const handle = fs.openSync(filler, "w");
  // One MiB at most, so that a wrong PICR_SMALL_DIR does not fill a real disk.
  assert.throws(() => {
    for (let block = 0; block < 256; block++) {
      fs.writeSync(handle, Buffer.alloc(4096));
    }
  }, { code: "ENOSPC" });
  fs.closeSync(handle);
  observe(guard, "b", HYBRID);
  await assert.rejects(guard.flush(), { code: "ENOSPC" });
  assert.deepEqual(fs.readFileSync(file), saved);
  assert.deepEqual(fs.readdirSync(dir).sort(), ["filler", "pins"]);
  assert.equal(observe(guard, "b", CLASSICAL), Verdict.Refuse);

  fs.rmSync(filler);
  await guard.close();
  assert.equal(pinsIn(file).length, 2);
  assert.deepEqual(fileLines(lines), [
    ["error", "picr: saving the pins failed", "ENOSPC"],
    ["warn", "picr: saving the pins works again"],
  ]);
});

test("open refuses a path that Node would change, and keeps the system's other errors", async (t) => {
  const dir = tempDir(t);
  // Node would replace the lone surrogate and report another file as missing.
  await assert.rejects(open(path.join(dir, "pins\ud800")), { name: "TypeError", message: /well-formed/ });
  const loop = path.join(dir, "loop");
  fs.symlinkSync("loop", loop);
  await assert.rejects(open(loop), { code: "ELOOP" });
});

test("open refuses every file that is not a complete pin file", async (t) => {
  const dir = tempDir(t);
  const missing = path.join(dir, "missing");
  await assert.rejects(open(missing), (error) => {
    assert.ok(error instanceof PinSnapshotNotFoundError);
    assert.equal(error.code, "ENOENT");
    assert.match(error.message, /createPinFile.*restore a backup/);
    return true;
  });
  assert.equal(fs.existsSync(missing), false);

  const file = await newPinFile(t);
  const guard = await open(file);
  observe(guard, "a", HYBRID);
  observe(guard, "b", HYBRID);
  await guard.close();
  await assert.rejects(openGuard(file, { ...defaultPinPolicy(), capacity: 1 }, options()), { reason: "count_over_capacity" });

  const damaged = fs.readFileSync(file);
  damaged[40]! ^= 1;
  fs.writeFileSync(file, damaged);
  await assert.rejects(open(file), { reason: "checksum_mismatch" });
  assert.deepEqual(fs.readFileSync(file), damaged);
});

test("create never replaces anything", async (t) => {
  const file = await newPinFile(t);
  if (process.platform !== "win32") {
    assert.equal(fs.statSync(file).mode & 0o777, 0o600);
  }
  const guard = await open(file);
  observe(guard, "a", HYBRID);
  await guard.close();
  const saved = fs.readFileSync(file);
  await assert.rejects(createPinFile(file), { code: "EEXIST" });
  assert.deepEqual(fs.readFileSync(file), saved);

  const link = path.join(path.dirname(file), "link");
  fs.symlinkSync("nowhere", link);
  await assert.rejects(createPinFile(link), { code: "EEXIST" });
  assert.deepEqual(fs.readdirSync(path.dirname(file)).sort(), ["link", "pins"]);
});

test("a second guard cannot undo the pins of the first", async (t) => {
  const file = await newPinFile(t);
  const tick = stopTime(t);
  const first = await open(file);
  const { lines, logger } = recorder();
  const second = await open(file, { logger });
  observe(first, "a", HYBRID);
  observe(second, "b", HYBRID);
  await first.flush();
  await assert.rejects(second.flush(), PinSnapshotChangedError);
  assert.deepEqual(pinsIn(file).map(([key]) => key), [pid("a")]);

  // It stays like this until the node restarts, also when the pins change.
  const { lastError, failedSaves } = second.pinFileStatus();
  assert.ok(lastError instanceof PinSnapshotChangedError);
  assert.equal(failedSaves, 1);
  observe(second, "c", HYBRID);
  tick(3_600_000);
  await settle();
  assert.equal(second.pinFileStatus().unsaved, true);
  await assert.rejects(second.flush(), (error) => error === lastError);
  await assert.rejects(second.close(), (error) => error === lastError);
  assert.equal(second.pinFileStatus().failedSaves, 1);
  assert.deepEqual(lines.map(({ level, fields }) => [level, fields.path]), [["error", fs.realpathSync(file)]]);
  assert.equal(observe(second, "b", CLASSICAL), Verdict.Refuse);
  await first.close();
});

test("pins survive a start with the clock in 1970", async (t) => {
  const file = await newPinFile(t);
  const first = await open(file);
  observe(first, "a", HYBRID);
  await first.close();

  let now = 60n;
  const { lines, logger } = recorder();
  const second = await open(file, { clock: () => now, logger });
  assert.deepEqual(lines.map(({ level, message, fields }) => [level, message, fields.pins]), [
    ["warn", "picr: stored pins are ahead of the clock", 1],
  ]);
  assert.equal(second.pinFileStatus().future, 1);
  assert.equal(observe(second, "a", CLASSICAL), Verdict.Refuse);
  observe(second, "b", HYBRID);
  await second.flush();
  now = NOW + 60n;
  assert.equal(observe(second, "a", CLASSICAL), Verdict.Refuse);
  assert.deepEqual([second.pinFileStatus().future, second.pinFileStatus().expired], [0, 1]);
  await second.close();

  const third = await open(file, { clock: () => NOW + 120n });
  assert.equal(observe(third, "a", CLASSICAL), Verdict.Refuse);
});

test("after parallel sessions, resets and flushes the file has the pins of the memory", async (t) => {
  const file = await newPinFile(t);
  let now = NOW;
  const guard = await open(file, { clock: () => now++ });
  const errors: unknown[] = [];
  await Promise.all(Array.from({ length: 16 }, async (_, worker) => {
    for (let step = 0; step < 40; step++) {
      const name = `peer-${(worker * 7 + step) % 50}`;
      if ((worker + step) % 5 === 0) {
        guard.reset(pid(name));
      } else {
        observe(guard, name, HYBRID);
      }
      if ((worker + step) % 3 === 0) {
        await guard.flush().catch((error) => { errors.push(error); });
      } else {
        await setImmediate();
      }
    }
  }));
  await guard.close();
  assert.deepEqual(errors, []);
  assert.ok(guard.exportPins().length > 10);
  assert.deepEqual(pinsIn(file), guard.exportPins());
  assert.equal(guard.pinFileStatus().unsaved, false);
});

test("a busy guard saves one second after the first change", async (t) => {
  const file = await newPinFile(t);
  const tick = stopTime(t);
  const guard = await open(file);
  for (let step = 0; step < 9; step++) {
    observe(guard, `peer-${step}`, HYBRID);
    tick(111);
    await setImmediate();
  }
  await settle();
  assert.equal(guard.pinFileStatus().lastSaved, null, "after 999 ms");
  tick(1);
  await until(() => !guard.pinFileStatus().unsaved, "the save after 1000 ms");
  assert.equal(pinsIn(file).length, 9);
  await guard.close();
});

test("a newer time in a pin is saved within an hour, or with the next change", async (t) => {
  const file = await newPinFile(t);
  const tick = stopTime(t);
  let now = NOW;
  const guard = await open(file, { clock: () => now });
  observe(guard, "a", HYBRID);
  await guard.flush();

  now += 5n;
  observe(guard, "a", HYBRID);
  assert.equal(guard.pinFileStatus().unsaved, true);
  tick(3_599_999);
  await settle();
  assert.equal(guard.pinFileStatus().unsaved, true);
  tick(1);
  await until(() => !guard.pinFileStatus().unsaved, "the save after an hour");
  assert.equal(pinsIn(file)[0]![1].lastRefreshed, now);

  now += 5n;
  observe(guard, "a", HYBRID);
  observe(guard, "b", HYBRID);
  tick(1_000);
  await until(() => !guard.pinFileStatus().unsaved, "the save with the new pin");
  assert.deepEqual(pinsIn(file).map(([, pin]) => pin.lastRefreshed), [now, now]);
  await guard.close();

  // The same holds when a newer time is the first change after a start.
  now += 5n;
  const restarted = await open(file, { clock: () => now });
  const writeFile = fsModule.writeFile;
  let writes = 0;
  const restore = mockFileMethod(t, "writeFile", (...args: Parameters<typeof writeFile>) => {
    writes += 1;
    writeFile(...args);
  });
  observe(restarted, "a", HYBRID);
  tick(1_000);
  await settle();
  assert.equal(writes, 0, "writes after a second");
  restore();
  await restarted.close();
});

test("another suite in a pin and a restored pin are changes", async (t) => {
  const file = await newPinFile(t);
  const tick = stopTime(t);
  let suite: number = GROUP.X25519_MLKEM768;
  const guard = await open(file, { suiteMapper: () => suite });
  assert.equal(guard.pinFileStatus().unsaved, false);
  observe(guard, "a", HYBRID);
  await guard.flush();
  suite = GROUP.SECP256R1_MLKEM768;
  observe(guard, "a", HYBRID);
  tick(1_000);
  await settle();
  assert.equal(guard.pinFileStatus().unsaved, true, "waits like a newer time");
  await guard.flush();
  assert.equal(pinsIn(file)[0]![1].lastSuite, suite);

  assert.equal(guard.restorePin(pid("b"), { level: 3, binding: false, lastRefreshed: NOW }), true);
  tick(1_000);
  await until(() => !guard.pinFileStatus().unsaved, "the save of the restored pin");
  assert.equal(pinsIn(file).length, 2);
  await guard.close();
});

test("a session that teaches nothing needs no save", async (t) => {
  const file = await newPinFile(t);
  const { lines, logger } = recorder();
  const guard = await open(file, { logger });
  observe(guard, "a", HYBRID);
  await guard.flush();
  // Without the time of the last access, which on some systems changes when a program only looks.
  const version = () => ({ ...fs.statSync(file, { bigint: true }), atimeMs: 0n, atimeNs: 0n });
  const before = version();

  assert.equal(observe(guard, "a", HYBRID), Verdict.Accept, "the same second");
  assert.equal(observe(guard, "a", CLASSICAL), Verdict.Refuse);
  assert.equal(observe(guard, "b", CLASSICAL), Verdict.Accept);
  guard.observeUnobservableConnection(pid("a"));
  assert.equal(guard.reset(pid("nobody")), null);
  // A record that no session can have made is not taken.
  assert.equal(guard.restorePin(pid("d"), { level: 0, binding: false, lastRefreshed: NOW, lastSuite: null }), false);
  guard.setStaticPin(pid("c"), 3);
  assert.equal(guard.pinFileStatus().unsaved, false);
  await guard.close();
  assert.deepEqual(version(), before);
  assert.deepEqual(lines.map(({ message }) => message), [
    "picr: refused session",
    "picr: cannot see the key exchange",
  ]);
});

test("a higher level of a pin is saved one second later", async (t) => {
  const file = await newPinFile(t);
  const tick = stopTime(t);
  let suite: SuiteId = GROUP.X25519_MLKEM768;
  const guard = await open(file, { suiteMapper: () => suite });
  observe(guard, "a", HYBRID);
  await guard.flush();

  suite = GROUP.SECP384R1_MLKEM1024;
  observe(guard, "a", HYBRID);
  tick(1_000);
  await until(() => !guard.pinFileStatus().unsaved, "the save of the higher level");
  assert.equal(pinsIn(file)[0]![1].level, 5);
  await guard.close();
});

test("a reset is saved one second later", async (t) => {
  const file = await newPinFile(t);
  const tick = stopTime(t);
  const guard = await open(file);
  observe(guard, "a", HYBRID);
  await guard.flush();

  guard.reset(pid("a"));
  tick(1_000);
  await until(() => !guard.pinFileStatus().unsaved, "the save of the reset");
  assert.deepEqual(pinsIn(file), []);
  await guard.close();
});

test("removing an expired pin is a change, reporting it is none", async (t) => {
  const file = await newPinFile(t);
  let now = NOW;
  const guard = await open(file, { clock: () => now });
  observe(guard, "a", HYBRID);
  await guard.flush();
  now += defaultPinPolicy().maxAge;
  assert.equal(guard.pinFileStatus().expired, 1);

  guard.setStaticPin(pid("a"), 3);
  assert.equal(observe(guard, "a", CLASSICAL), Verdict.Refuse);
  assert.equal(guard.pinFileStatus().unsaved, false);
  guard.setStaticPin(pid("a"), 0);
  assert.equal(observe(guard, "a", CLASSICAL), Verdict.Accept);
  assert.equal(guard.pinFileStatus().unsaved, true);
  await guard.close();
  assert.deepEqual(pinsIn(file), []);
});

test("a slow save makes the next one wait, for ten seconds at most", async (t) => {
  const file = await newPinFile(t);
  const tick = stopTime(t);
  const { fsync } = fs;
  // A save syncs the new file and the directory.
  let pause = 15;
  mockFileMethod(t, "fsync", (file: number, done: (error: Error | null) => void) => {
    tick(pause);
    fsync(file, done);
  });
  const guard = await open(file);
  observe(guard, "a", HYBRID);
  await guard.flush();

  observe(guard, "b", HYBRID);
  tick(2_999);
  await settle();
  assert.equal(guard.pinFileStatus().unsaved, true, "100 times 30 ms are not over");
  pause = 60;
  tick(1);
  await until(() => !guard.pinFileStatus().unsaved, "the save after a slow save");

  pause = 0;
  observe(guard, "c", HYBRID);
  tick(9_999);
  await settle();
  assert.equal(guard.pinFileStatus().unsaved, true, "before the limit of ten seconds");
  tick(1);
  await until(() => !guard.pinFileStatus().unsaved, "the save after ten seconds");
  await guard.close();
});

test("a failed save is logged once and repeated every ten seconds until it works", async (t) => {
  const file = await newPinFile(t);
  const saved = fs.readFileSync(file);
  const tick = stopTime(t);
  const { lines, logger } = recorder();
  const guard = await open(file, { logger });
  const makeRoom = fillDisk(t);
  observe(guard, "a", HYBRID);
  await assert.rejects(guard.flush(), { code: "ENOSPC" });
  for (const failures of [2, 3]) {
    tick(9_999);
    await settle();
    assert.equal(guard.pinFileStatus().failedSaves, failures - 1);
    tick(1);
    await until(() => guard.pinFileStatus().failedSaves === failures, `failure ${failures}`);
    // The save is over when its promise is, one step after the count.
    await setImmediate();
  }
  assert.equal((guard.pinFileStatus().lastError as NodeJS.ErrnoException).code, "ENOSPC");
  assert.deepEqual(fs.readFileSync(file), saved);
  assert.deepEqual(fs.readdirSync(path.dirname(file)), ["pins"]);
  assert.equal(observe(guard, "a", CLASSICAL), Verdict.Refuse);

  makeRoom();
  tick(10_000);
  await until(() => !guard.pinFileStatus().unsaved, "the save after the failures");
  assert.deepEqual([guard.pinFileStatus().lastError, guard.pinFileStatus().failedSaves], [null, 3]);
  assert.deepEqual(fileLines(lines), [
    ["error", "picr: saving the pins failed", "ENOSPC"],
    ["warn", "picr: saving the pins works again"],
  ]);
  await guard.close();
});

test("a file that cannot be replaced loses no pin", {
  skip: process.geteuid?.() === 0 && "root can write in a read-only directory",
}, async (t) => {
  const file = await newPinFile(t);
  const tick = stopTime(t);
  const { lines, logger } = recorder();
  const guard = await open(file, { logger });
  // Windows: EPERM while the old file is open elsewhere, EBUSY while the new one is.
  const denied = process.platform === "win32" ? /^(EPERM|EBUSY)$/ : /^EACCES$/;
  const release = blockFile(file);
  // On Windows a save tries again for about a second before it fails.
  const failures = (count: number) => until(() => {
    tick(10);
    return guard.pinFileStatus().failedSaves === count;
  }, `failure ${count}`);
  try {
    observe(guard, "a", HYBRID);
    const flushed = assert.rejects(guard.flush(), { code: denied });
    await failures(1);
    await flushed;
    tick(10_000);
    await failures(2);
    await setImmediate();
    assert.equal(observe(guard, "a", CLASSICAL), Verdict.Refuse);
  } finally {
    release();
  }
  assert.deepEqual(pinsIn(file), []);

  tick(10_000);
  await until(() => !guard.pinFileStatus().unsaved, "the save that works");
  assert.deepEqual(pinsIn(file).map(([key]) => key), [pid("a")]);
  assert.deepEqual(fs.readdirSync(path.dirname(file)), ["pins"]);
  const code = fileLines(lines)[0]?.[2] ?? "";
  assert.match(code, denied);
  assert.deepEqual(fileLines(lines), [
    ["error", "picr: saving the pins failed", code],
    ["warn", "picr: saving the pins works again"],
  ]);
  await guard.close();
});

test("a new pin does not bring the next try after a failure forward", async (t) => {
  const file = await newPinFile(t);
  const tick = stopTime(t);
  const guard = await open(file, { logger: recorder().logger });
  const makeRoom = fillDisk(t);
  observe(guard, "a", HYBRID);
  await assert.rejects(guard.flush(), { code: "ENOSPC" });
  tick(5_000);
  observe(guard, "b", HYBRID);
  tick(4_999);
  await settle();
  assert.equal(guard.pinFileStatus().failedSaves, 1, "before ten seconds are over");
  makeRoom();
  tick(1);
  await until(() => !guard.pinFileStatus().unsaved, "the second try");
  assert.equal(pinsIn(file).length, 2);
  await guard.close();
});

test("a file that another program changes after a failure gets a line too", async (t) => {
  const file = await newPinFile(t);
  const tick = stopTime(t);
  const { lines, logger } = recorder();
  const guard = await open(file, { logger });
  const makeRoom = fillDisk(t);
  observe(guard, "a", HYBRID);
  await assert.rejects(guard.flush(), { code: "ENOSPC" });
  makeRoom();
  await savePins(file, [[pid("b"), { level: 3, binding: false, lastRefreshed: NOW, lastSuite: null }]]);
  tick(10_000);
  await until(() => guard.pinFileStatus().failedSaves === 2, "the second try");
  // This line says that the automatic saves have ended.
  const expected = [
    ["error", "picr: saving the pins failed", "ENOSPC"],
    ["error", "picr: saving the pins failed", "PinSnapshotChangedError"],
  ];
  assert.deepEqual(fileLines(lines), expected);
  observe(guard, "c", HYBRID);
  tick(3_600_000);
  await settle();
  assert.deepEqual(fileLines(lines), expected);
  assert.equal(guard.pinFileStatus().failedSaves, 2);
  assert.deepEqual(pinsIn(file).map(([key]) => key), [pid("b")]);
});

test("a change during a save waits after it as long as that save says", async (t) => {
  const file = await newPinFile(t);
  const tick = stopTime(t);
  const { fsync } = fs;
  let started = false;
  let goOn = () => {};
  const gate = new Promise<void>((resolve) => { goOn = resolve; });
  mockFileMethod(t, "fsync", (file: number, done: (error: Error | null) => void) => {
    started = true;
    void gate.then(() => fsync(file, done));
  });
  let now = NOW;
  const guard = await open(file, { clock: () => now });
  observe(guard, "a", HYBRID);
  tick(1_000);
  await until(() => started, "the start of the save");
  // A newer time after the new pin must not make the new pin wait an hour.
  observe(guard, "b", HYBRID);
  now += 5n;
  observe(guard, "a", HYBRID);
  tick(40);
  goOn();
  await until(() => guard.pinFileStatus().lastSaved !== null, "the end of the save");
  tick(3_999);
  await settle();
  assert.equal(guard.pinFileStatus().unsaved, true, "100 times 40 ms are not over");
  assert.deepEqual(pinsIn(file).map(([key]) => key), [pid("a")]);
  tick(1);
  await until(() => !guard.pinFileStatus().unsaved, "the save of the change");
  assert.equal(pinsIn(file).length, 2);
  await guard.close();
});

test("a broken logger does not stop a save", async (t) => {
  const file = await newPinFile(t);
  const broken = () => { throw new Error("no log today"); };
  const guard = await open(file, { logger: { warn: broken, error: broken } });
  const makeRoom = fillDisk(t);
  observe(guard, "a", HYBRID);
  await assert.rejects(guard.flush(), { code: "ENOSPC" });
  makeRoom();
  await guard.close();
  assert.equal(pinsIn(file).length, 1);
});

test("a deleted file is written again", async (t) => {
  const file = await newPinFile(t);
  const guard = await open(file);
  observe(guard, "a", HYBRID);
  await guard.flush();
  fs.rmSync(file);
  observe(guard, "b", HYBRID);
  await guard.close();
  assert.equal(pinsIn(file).length, 2);
});

test("a save replaces the file behind a link and not the link", async (t) => {
  const file = await newPinFile(t);
  const link = path.join(tempDir(t), "link");
  fs.symlinkSync(file, link);
  const guard = await open(link);
  assert.equal(guard.pinFileStatus().path, fs.realpathSync(file));
  observe(guard, "a", HYBRID);
  await guard.close();
  assert.equal(fs.lstatSync(link).isSymbolicLink(), true);
  assert.equal(pinsIn(file).length, 1);
});

test("create and open mean the same file", async (t) => {
  // "link/.." is the parent of the link's target, except on Windows. The link can also
  // be in the name of the working directory.
  const root = tempDir(t);
  fs.mkdirSync(path.join(root, "app"));
  fs.mkdirSync(path.join(root, "releases", "5"), { recursive: true });
  fs.symlinkSync(path.join(root, "releases", "5"), path.join(root, "app", "current"), "dir");
  const previous = process.cwd();
  try {
    for (const [dir, file] of [
      ["app/current", "../pins-1"],
      ["app", "current/../pins-2"],
      ["", `${root}/app/current/../pins-3`],
    ] as const) {
      process.chdir(path.join(root, dir));
      await createPinFile(file);
      const guard = await open(file);
      observe(guard, "a", HYBRID);
      await guard.close();
      assert.equal(pinsIn(file).length, 1, file);
      const real = guard.pinFileStatus().path!;
      assert.equal(real, fs.realpathSync(real));
    }
  } finally {
    process.chdir(previous);
  }
});

test("the key of a pin is a peer ID in base58 and nothing else", async (t) => {
  const vectors: {
    peers: Array<{ peerId: string; cids: string[] }>;
    invalid: Array<{ text: string }>;
  } = JSON.parse(fs.readFileSync(new URL("../../../tests/vectors/peer_ids.json", import.meta.url), "utf8"));
  const pin: Pin = { level: 3, binding: false, lastRefreshed: NOW, lastSuite: null };
  const withKey = async (key: string) => {
    const file = await newPinFile(t);
    await savePins(file, [[key, pin]]);
    return file;
  };
  for (const { peerId } of vectors.peers) {
    const guard = await open(await withKey(peerId));
    assert.equal(guard.pin(peerId)?.level, 3);
  }
  const others = [...vectors.peers.flatMap(({ cids }) => cids), ...vectors.invalid.map(({ text }) => text)];
  for (const key of others) {
    const file = await withKey(key);
    await assert.rejects(open(file), (error) => {
      assert.ok(error instanceof PinSnapshotCorruptError);
      assert.ok(error.message.includes(`${JSON.stringify(key)} is not a peer ID in base58`), error.message);
      return true;
    }, key);
  }
});

test("a closed guard still protects and saves only when asked", async (t) => {
  const file = await newPinFile(t);
  const tick = stopTime(t);
  const guard = await open(file);
  await guard.close();
  observe(guard, "a", HYBRID);
  tick(3_600_000);
  await settle();
  assert.equal(guard.pinFileStatus().unsaved, true);
  assert.equal(observe(guard, "a", CLASSICAL), Verdict.Refuse);
  await guard.flush();
  assert.equal(pinsIn(file).length, 1);
});

test("close leaves no planned save behind", async (t) => {
  const file = await newPinFile(t);
  const tick = stopTime(t);
  let now = NOW;
  const guard = await open(file, { clock: () => now });
  observe(guard, "a", HYBRID);
  await guard.flush();
  // A newer time plans a save in an hour, and a new pin brings it forward.
  now += 5n;
  observe(guard, "a", HYBRID);
  observe(guard, "b", HYBRID);
  await guard.close();

  const writeFile = fsModule.writeFile;
  let writes = 0;
  mockFileMethod(t, "writeFile", (...args: Parameters<typeof writeFile>) => {
    writes += 1;
    writeFile(...args);
  });
  observe(guard, "c", HYBRID);
  tick(3_600_000);
  await settle();
  assert.equal(writes, 0, "writes after close");
});

test("a process that ends without close still saves its last pin", async (t) => {
  const file = await newPinFile(t);
  const { status, stderr } = spawnSync(process.execPath, [WRITER, "once", file], { encoding: "utf8", timeout: 20_000 });
  assert.equal(status, 0, stderr);
  assert.deepEqual(pinsIn(file).map(([key]) => key), [pid("once")]);
});

test("saves that fail do not keep the process running", async (t) => {
  const file = await newPinFile(t);
  const { status, stderr } = spawnSync(process.execPath, [WRITER, "failing", file], { encoding: "utf8", timeout: 20_000 });
  assert.equal(status, 0, stderr);
  assert.match(stderr, /picr: saving the pins failed/);
  assert.equal(fs.existsSync(file), false);
});

test("a newer time in a pin does not keep the process running", async (t) => {
  const file = await newPinFile(t);
  const { status, stderr } = spawnSync(process.execPath, [WRITER, "refresh", file], { encoding: "utf8", timeout: 20_000 });
  assert.equal(status, 0, stderr);
  assert.equal(pinsIn(file).length, 1);
});

test("a guard without a pin file has the same calls", async () => {
  const guard = new Guard({ ...defaultPinPolicy(), capacity: 7 }, options());
  observe(guard, "a", HYBRID);
  await guard.flush();
  await guard.close();
  assert.deepEqual(guard.pinFileStatus(), {
    path: null,
    pins: 1,
    capacity: 7,
    expired: 0,
    future: 0,
    unsaved: false,
    lastSaved: null,
    failedSaves: 0,
    lastError: null,
  });
});
