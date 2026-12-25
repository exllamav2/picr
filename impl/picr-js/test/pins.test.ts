import assert from "node:assert/strict";
import fsModule, * as fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import type { TestContext } from "node:test";

import { GROUP, PinStore, ZeroCapacityError, defaultPinPolicy } from "../src/index.ts";
import type { Pin } from "../src/index.ts";
import {
  PinSnapshotChangedError,
  PinSnapshotCorruptError,
  PinSnapshotEncodeError,
  PinSnapshotNotFoundError,
  PinSnapshotNotRegularFileError,
  createPinFile,
  loadPinStore,
  loadPins,
  savePinStore,
  savePins,
} from "../src/persist.ts";

const CAPACITY = defaultPinPolicy().capacity;
const PIN: Pin = { level: 3, binding: false, lastRefreshed: 7n, lastSuite: GROUP.X25519_MLKEM768 };

function tempDir(t: TestContext): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "picr-js-pins-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

/** Records in the order of a snapshot. Keys of three kinds sort differently in UTF-16 and UTF-8. */
function records(count: number): Array<[string, Pin]> {
  const store = new PinStore(defaultPinPolicy());
  for (let index = 0; index < count; index++) {
    const kind = ["peer", "\u{1f407}", "\uffee"][index % 3];
    assert.ok(store.restore(`${kind}-${index}`, {
      level: index % 6,
      binding: index % 6 === 0 || index % 2 === 0,
      lastRefreshed: BigInt(index),
      lastSuite: index % 4 === 0 ? null : index % 65536,
    }));
  }
  return store.export();
}

/** How many files this process has open, or null where the system has no list. */
function openFiles(): number | null {
  const list = "/proc/self/fd";
  return process.platform !== "win32" && fs.existsSync(list) ? fs.readdirSync(list).length : null;
}

type Replaceable = "writeFile" | "fsync" | "fsyncSync" | "openSync" | "renameSync";

function replaceMethod(t: TestContext, method: Replaceable, replacement: Function): void {
  const mock = t.mock.method(fsModule, method, replacement as never);
  syncBuiltinESMExports();
  t.after(() => {
    mock.mock.restore();
    syncBuiltinESMExports();
  });
}

test("savePins writes the same bytes as savePinStore at every size", async (t) => {
  const dir = tempDir(t);
  for (const count of [0, 1, 2, 1023, 1024, 1025, 2048, 3000]) {
    const pins = records(count);
    const store = new PinStore(defaultPinPolicy());
    for (const [peer, pin] of pins) assert.ok(store.restore(peer, pin));
    savePinStore(path.join(dir, "store"), store);
    const stamp = await savePins(path.join(dir, "pins"), pins);
    const bytes = fs.readFileSync(path.join(dir, "pins"));
    assert.deepEqual(bytes, fs.readFileSync(path.join(dir, "store")), `${count} records`);
    assert.deepEqual(stamp, { size: bytes.length, checksum: bytes.readUInt32LE(bytes.length - 4) });
    assert.deepEqual(loadPins(path.join(dir, "pins"), CAPACITY), { pins, stamp });
  }
  assert.equal(fs.statSync(path.join(dir, "pins")).mode & 0o777, process.platform === "win32" ? 0o666 : 0o600);
  assert.deepEqual(fs.readdirSync(dir).sort(), ["pins", "store"]);
});

test("loadPins has the errors of loadPinStore and applies the capacity", async (t) => {
  const file = path.join(tempDir(t), "pins");
  assert.throws(() => loadPins(file, CAPACITY), PinSnapshotNotFoundError);
  await savePins(file, records(3));
  assert.throws(() => loadPins(file, 2), { reason: "count_over_capacity" });
  assert.equal(loadPins(file, 3).pins.length, 3);
  assert.throws(() => loadPins(file, 0), ZeroCapacityError);
  assert.throws(() => loadPins(file, -1), RangeError);
  assert.throws(() => loadPins(file, "3" as unknown as number), TypeError);
  fs.truncateSync(file, 30);
  assert.throws(() => loadPins(file, CAPACITY), PinSnapshotCorruptError);
});

test("a path that no file can have is refused", async () => {
  // Node would open another file: it replaces the broken character.
  const broken = "pins-\ud800";
  const calls = [
    () => createPinFile(broken),
    () => savePins(broken, []),
    () => savePinStore(broken, new PinStore(defaultPinPolicy())),
    () => loadPins(broken, CAPACITY),
    () => loadPinStore(broken, defaultPinPolicy()),
  ];
  for (const call of calls) {
    await assert.rejects(async () => call(), /well-formed Unicode/);
  }
});

test("savePins refuses records that no snapshot can have, and keeps the old file", async (t) => {
  const dir = tempDir(t);
  const file = path.join(dir, "pins");
  await savePins(file, records(3));
  const old = fs.readFileSync(file);
  const cases: Array<[string, Array<[string, Pin]>]> = [
    ["level_above_maximum", [["a", { ...PIN, level: 6 }]]],
    ["no_evidence", [["a", { ...PIN, level: 0 }]]],
    ["unsorted", [["b", PIN], ["a", PIN]]],
    ["unsorted", [["a", PIN], ["a", PIN]]],
    ["key_too_long", [["a".repeat(1025), PIN]]],
  ];
  // The order is also checked where one part of the encoding ends.
  const many = records(1025);
  cases.push(["unsorted", [...many.slice(0, 1024), many[0]!]]);
  for (const [reason, pins] of cases) {
    await assert.rejects(savePins(file, pins), (error) => {
      assert.ok(error instanceof PinSnapshotEncodeError);
      assert.equal(error.reason, reason);
      return true;
    });
  }
  // Without the check of the types, the first three would be saved as other records.
  const wrong = { level: Number.NaN, binding: "no", lastSuite: 2.5, lastRefreshed: 7 };
  for (const [field, value] of Object.entries(wrong)) {
    const named = (error: Error) => error.message.startsWith(`pin.${field} `);
    await assert.rejects(savePins(file, [["a", { ...PIN, [field]: value } as Pin]]), named);
  }
  await assert.rejects(savePins(file, [[7 as unknown as string, PIN]]), /^TypeError: peer /);
  await assert.rejects(savePins(file, [["\ud800", PIN]]), /not valid UTF-8/);
  assert.deepEqual(fs.readFileSync(file), old);
  assert.deepEqual(fs.readdirSync(dir), ["pins"]);
});

test("savePins replaces only the version it is told to replace", async (t) => {
  const dir = tempDir(t);
  const file = path.join(dir, "pins");
  const stamp = await savePins(file, [["a", PIN]]);

  // A copy with the same content is the same version.
  fs.copyFileSync(file, `${file}.copy`);
  fs.renameSync(`${file}.copy`, file);
  const next = await savePins(file, [["b", PIN]], stamp);
  assert.deepEqual(loadPins(file, CAPACITY).stamp, next);

  // The old and the new file have the same length here.
  assert.equal(next.size, stamp.size);
  const other = fs.readFileSync(file);
  await assert.rejects(savePins(file, [["c", PIN]], stamp), (error) => {
    assert.ok(error instanceof PinSnapshotChangedError);
    assert.equal(error.path, file);
    return true;
  });
  await assert.rejects(savePins(file, [["c", PIN]], { ...next, size: next.size + 1 }), PinSnapshotChangedError);
  assert.deepEqual(fs.readFileSync(file), other);
  fs.writeFileSync(file, "");
  await assert.rejects(savePins(file, [["c", PIN]], next), PinSnapshotChangedError);
  assert.deepEqual(fs.readdirSync(dir), ["pins"]);

  fs.rmSync(file);
  await savePins(file, [["c", PIN]], next);
  assert.deepEqual(loadPins(file, CAPACITY).pins, [["c", PIN]]);

  fs.rmSync(file);
  fs.mkdirSync(file);
  await assert.rejects(savePins(file, [["d", PIN]], next), PinSnapshotNotRegularFileError);
});

test("savePins notices a file that changes while it writes", async (t) => {
  const dir = tempDir(t);
  const file = path.join(dir, "pins");
  const stamp = await savePins(file, [["a", PIN]]);
  await savePins(path.join(dir, "other"), [["b", PIN]]);
  const other = fs.readFileSync(path.join(dir, "other"));
  const { fsync } = fs;
  replaceMethod(t, "fsync", (handle: number, done: (error: Error | null) => void) => {
    // Another program is faster.
    if (fs.existsSync(path.join(dir, "other"))) fs.renameSync(path.join(dir, "other"), file);
    fsync(handle, done);
  });
  await assert.rejects(savePins(file, [["c", PIN]], stamp), PinSnapshotChangedError);
  assert.deepEqual(fs.readFileSync(file), other);
  assert.deepEqual(fs.readdirSync(dir), ["pins"]);
});

test("records that change during savePins cannot damage the file", async (t) => {
  const file = path.join(tempDir(t), "pins");
  const pins = records(5000);
  const saving = savePins(file, pins);
  for (let round = 0; round < 3; round++) {
    await new Promise<void>((resolve) => setImmediate(resolve));
    for (const [, pin] of pins) {
      pin.level = 5;
      pin.lastSuite = pin.lastSuite === null ? 1 : null;
    }
    pins.length -= 1;
  }
  await saving;
  assert.equal(loadPins(file, CAPACITY).pins.length, 5000);
});

test("other work runs while savePins encodes", async (t) => {
  const file = path.join(tempDir(t), "pins");
  const pins = records(20 * 1024);
  const { writeFile } = fs;
  let turns = 0;
  let turnsBeforeWrite = 0;
  replaceMethod(t, "writeFile", (...args: Parameters<typeof writeFile>) => {
    turnsBeforeWrite = turns;
    writeFile(...args);
  });
  let saving = true;
  const count = () => {
    turns += 1;
    if (saving) setImmediate(count);
  };
  setImmediate(count);
  try {
    await savePins(file, pins);
  } finally {
    saving = false;
  }
  assert.ok(turnsBeforeWrite >= 20, `${turnsBeforeWrite} turns of the event loop`);
});

for (const [method, code] of [["writeFile", "ENOSPC"], ["fsync", "EIO"]] as const) {
  test(`${code} during ${method} keeps the old file and leaves nothing behind`, async (t) => {
    const dir = tempDir(t);
    const file = path.join(dir, "pins");
    const stamp = await savePins(file, [["a", PIN]]);
    const failure = Object.assign(new Error(code), { code });
    replaceMethod(t, method, (...args: unknown[]) => (args.at(-1) as (error: Error) => void)(failure));
    const before = openFiles();
    await assert.rejects(savePins(file, [["b", PIN]], stamp), (error) => error === failure);
    await assert.rejects(createPinFile(path.join(dir, "new")), (error) => error === failure);
    assert.equal(openFiles(), before);
    assert.deepEqual(loadPins(file, CAPACITY).pins, [["a", PIN]]);
    assert.deepEqual(fs.readdirSync(dir), ["pins"]);
  });
}

test("a save that cannot start says why", async (t) => {
  const file = path.join(tempDir(t), "gone", "pins");
  const missing = { code: "ENOENT" };
  await assert.rejects(savePins(file, []), missing);
  await assert.rejects(createPinFile(file), missing);
  assert.throws(() => savePinStore(file, new PinStore(defaultPinPolicy())), missing);
});

test("the file and then its directory reach the disk", async (t) => {
  // Without this, a power loss can leave an empty file or the old one.
  const file = path.join(tempDir(t), "pins");
  const { fsync, fsyncSync, renameSync } = fs;
  let steps: Array<number | string> = [];
  // Windows cannot sync a directory. It does not matter there who tries.
  const directory = process.platform === "win32" ? [] : ["directory"];
  const synced = (handle: number) => {
    const status = fs.fstatSync(handle);
    steps.push(...status.isDirectory() ? directory : [status.size]);
  };
  replaceMethod(t, "fsync", (handle: number, done: (error: Error | null) => void) => {
    synced(handle);
    fsync(handle, done);
  });
  replaceMethod(t, "fsyncSync", (handle: number) => {
    synced(handle);
    fsyncSync(handle);
  });
  replaceMethod(t, "renameSync", (from: string, to: string) => {
    renameSync(from, to);
    steps.push("rename");
  });

  await createPinFile(file);
  assert.deepEqual(steps, [fs.statSync(file).size, ...directory]);
  steps = [];
  await savePins(file, [["a", PIN]]);
  assert.deepEqual(steps, [fs.statSync(file).size, "rename", ...directory]);
  steps = [];
  savePinStore(file, new PinStore(defaultPinPolicy()));
  assert.deepEqual(steps, [fs.statSync(file).size, "rename", ...directory]);
});

test("a save waits for a virus scanner on Windows", async (t) => {
  // It may open every new file for a moment. Windows does not let anybody rename
  // or replace the file then.
  const dir = tempDir(t);
  const file = path.join(dir, "pins");
  let stamp = await savePins(file, []);
  const { renameSync } = fs;
  const { platform } = process;
  t.after(() => Object.defineProperty(process, "platform", { value: platform }));
  const failure = Object.assign(new Error("EPERM: operation not permitted, rename"), { code: "EPERM" });
  let tries = 0;
  let failures = 2;
  replaceMethod(t, "renameSync", (from: string, to: string) => {
    tries += 1;
    if (tries <= failures) throw failure;
    renameSync(from, to);
  });

  Object.defineProperty(process, "platform", { value: "win32" });
  stamp = await savePins(file, [["a", PIN]], stamp);
  assert.equal(tries, 3);
  assert.deepEqual(loadPins(file, CAPACITY), { pins: [["a", PIN]], stamp });
  tries = 0;
  savePinStore(file, new PinStore(defaultPinPolicy()));
  assert.equal(tries, 3);
  assert.deepEqual(loadPins(file, CAPACITY).pins, []);

  // Not for ever, and not elsewhere.
  failures = Infinity;
  for (const [name, most] of [["win32", 8], ["linux", 1]] as const) {
    Object.defineProperty(process, "platform", { value: name });
    tries = 0;
    await assert.rejects(savePins(file, [["a", PIN]]), (error) => error === failure);
    assert.equal(tries, most);
  }
  assert.deepEqual(loadPins(file, CAPACITY).pins, []);
  assert.deepEqual(fs.readdirSync(dir), ["pins"]);
});

test("a file that changes while a save waits is not replaced", async (t) => {
  const file = path.join(tempDir(t), "pins");
  const stamp = await savePins(file, [["a", PIN]]);
  const { platform } = process;
  t.after(() => Object.defineProperty(process, "platform", { value: platform }));
  Object.defineProperty(process, "platform", { value: "win32" });
  const busy = new Error("busy");
  let other = "";
  replaceMethod(t, "renameSync", () => {
    fs.writeFileSync(file, (other += "other"));
    throw busy;
  });
  await assert.rejects(savePins(file, [["b", PIN]], stamp), PinSnapshotChangedError);
  assert.equal(fs.readFileSync(file, "utf8"), "other");
  // Without a stamp too, because the other content can be newer.
  await assert.rejects(savePins(file, [["b", PIN]]), (error) => error === busy);
  assert.throws(() => savePinStore(file, new PinStore(defaultPinPolicy())), (error) => error === busy);
  assert.equal(fs.readFileSync(file, "utf8"), "other".repeat(3));
});

test("a save waits for a file that nobody may read on Windows", async (t) => {
  // The stamp cannot be compared then.
  const dir = tempDir(t);
  const file = path.join(dir, "pins");
  const stamp = await savePins(file, [["a", PIN]]);
  const { platform } = process;
  t.after(() => Object.defineProperty(process, "platform", { value: platform }));
  const { openSync } = fs;
  const busy = Object.assign(new Error("EBUSY: resource busy or locked, open"), { code: "EBUSY" });
  let failures = 0;
  replaceMethod(t, "openSync", (...args: Parameters<typeof openSync>) => {
    if (args[0] === file && failures-- > 0) throw busy;
    return openSync(...args);
  });
  Object.defineProperty(process, "platform", { value: "linux" });
  failures = 4;
  await assert.rejects(savePins(file, [], stamp), (error) => error === busy);
  assert.equal(failures, 2);
  Object.defineProperty(process, "platform", { value: "win32" });
  failures = 4;
  await savePins(file, [], stamp);
  assert.deepEqual(loadPins(file, CAPACITY).pins, []);
  assert.deepEqual(fs.readdirSync(dir), ["pins"]);
});

test("no file stays open", async (t) => {
  const before = openFiles();
  if (before === null) {
    t.skip("needs a list of open files");
    return;
  }
  const dir = tempDir(t);
  const file = path.join(dir, "pins");
  for (let round = 0; round < 3; round++) {
    await createPinFile(path.join(dir, `new-${round}`));
    const stamp = await savePins(file, [["a", PIN]]);
    await savePins(file, [["b", PIN]], stamp);
    await assert.rejects(savePins(file, [["c", PIN]], stamp), PinSnapshotChangedError);
    savePinStore(file, new PinStore(defaultPinPolicy()));
    loadPins(file, CAPACITY);
  }
  assert.equal(openFiles(), before);
});

test("a pin file is private under any umask", { skip: process.platform === "win32" }, async (t) => {
  const dir = tempDir(t);
  const [created, store, pins] = ["created", "store", "pins"].map((name) => path.join(dir, name));
  const mask = process.umask(0o777);
  try {
    await createPinFile(created!);
    savePinStore(store!, new PinStore(defaultPinPolicy()));
    await savePins(pins!, []);
  } finally {
    process.umask(mask);
  }
  for (const file of [created!, store!, pins!]) {
    assert.equal(fs.statSync(file).mode & 0o777, 0o600, file);
  }
});

test("createPinFile makes an empty snapshot and replaces nothing", async (t) => {
  const dir = tempDir(t);
  const file = path.join(dir, "pins");
  await createPinFile(file);
  assert.deepEqual(loadPins(file, 1).pins, []);
  if (process.platform !== "win32") {
    assert.equal(fs.statSync(file).mode & 0o777, 0o600);
  }
  await savePins(file, [["a", PIN]]);
  await assert.rejects(createPinFile(file), { code: "EEXIST" });
  assert.deepEqual(loadPins(file, 1).pins, [["a", PIN]]);
  const link = path.join(dir, "link");
  fs.symlinkSync(path.join(dir, "gone"), link);
  await assert.rejects(createPinFile(link), { code: "EEXIST", path: link });
  fs.unlinkSync(link);
  await assert.rejects(createPinFile(path.join(dir, "pins-\ud800")), /well-formed Unicode/);
  assert.deepEqual(fs.readdirSync(dir), ["pins"]);

  // Of two calls at the same time exactly one works.
  const results = await Promise.allSettled([1, 2].map(() => createPinFile(path.join(dir, "race"))));
  assert.deepEqual(results.map(({ status }) => status).sort(), ["fulfilled", "rejected"]);
  assert.deepEqual(loadPins(path.join(dir, "race"), 1).pins, []);
});
