//! File-backed pin-store snapshots.
//!
//! The snapshot format is the small deterministic binary encoding shared
//! with the Rust and Go cores:
//!
//! ```text
//! magic             8 bytes: "PICRPINS"
//! format version    u32le, currently 1
//! record count      u64le
//! repeated records:
//!   peer key length u64le
//!   peer key bytes  UTF-8
//!   level           u8
//!   binding         u8 (0 or 1)
//!   last_refreshed  u64le
//!   suite tag       u8 (0 absent, 1 present)
//!   suite           u16le, only when the tag is 1
//! ```
//!
//! Keys are written in lexicographic order of their UTF-8 bytes. Loading
//! validates the whole snapshot before constructing the returned store, so
//! a rejected file cannot leave a half-restored store behind.

import { randomBytes } from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";

import { PinStore, validatePinPolicy } from "./pin.ts";
import type { Pin, PinPolicy, Time } from "./pin.ts";
import { MAX_PQ_LEVEL } from "./suite.ts";
import { requireString, requireU64 } from "./validation.ts";

const MAGIC = Buffer.from("PICRPINS", "ascii");
const TAG_NO_SUITE = 0;
const TAG_SUITE = 1;
const MIN_RECORD_LEN = 8 + 1 + 1 + 8 + 1;
const TEMP_ATTEMPTS = 1024;
let tempCounter = 0;

/** Version of the binary pin-store snapshot format written by this package. */
export const PIN_SNAPSHOT_VERSION = 1;

/** Base class for pin snapshot encoding and validation errors. */
export class PinSnapshotError extends Error {
  readonly path: string;

  constructor(message: string, path: string, options?: ErrorOptions) {
    super(message, options);
    this.name = new.target.name;
    this.path = path;
  }
}

/** A snapshot path does not exist. Its `code` is `ENOENT`. */
export class PinSnapshotNotFoundError extends PinSnapshotError {
  readonly code = "ENOENT";

  constructor(path: string, cause: unknown) {
    super(`pin snapshot ${path} not found`, path, { cause });
  }
}

/** A store cannot be represented in the interoperable snapshot encoding. */
export class PinSnapshotEncodeError extends PinSnapshotError {
  readonly reason: string;

  constructor(path: string, reason: string) {
    super(`pin snapshot ${path} cannot be encoded: ${reason}`, path);
    this.reason = reason;
  }
}

/** The snapshot is truncated, malformed, or contains an impossible record. */
export class PinSnapshotCorruptError extends PinSnapshotError {
  readonly reason: string;

  constructor(path: string, reason: string) {
    super(`pin snapshot ${path} is corrupt: ${reason}`, path);
    this.reason = reason;
  }
}

/** The snapshot uses a format version this implementation does not understand. */
export class PinSnapshotUnsupportedVersionError extends PinSnapshotError {
  readonly version: number;

  constructor(path: string, version: number) {
    super(`pin snapshot ${path} uses unsupported format version ${version}`, path);
    this.version = version;
  }
}

function encodeU32(value: number): Buffer {
  const out = Buffer.alloc(4);
  out.writeUInt32LE(value, 0);
  return out;
}

function encodeU64(value: bigint): Buffer {
  const out = Buffer.alloc(8);
  out.writeBigUInt64LE(value, 0);
  return out;
}

function strictUtf8Bytes(peer: string): Buffer | null {
  const bytes = Buffer.from(peer, "utf8");
  return bytes.toString("utf8") === peer ? bytes : null;
}

function compareBytes(left: Buffer, right: Buffer): number {
  return Buffer.compare(left, right);
}

function encodeSnapshot(pathName: string, store: PinStore): Buffer {
  const records: Array<{ peer: string; key: Buffer; pin: Pin }> = [];
  for (const [peer, pin] of store.pins()) {
    const key = strictUtf8Bytes(peer);
    if (key === null) {
      throw new PinSnapshotEncodeError(pathName, "peer key is not valid UTF-8");
    }
    records.push({ peer, key, pin });
  }
  records.sort((left, right) => compareBytes(left.key, right.key));

  const parts: Buffer[] = [
    MAGIC,
    encodeU32(PIN_SNAPSHOT_VERSION),
    encodeU64(BigInt(records.length)),
  ];
  for (const record of records) {
    const pin = record.pin;
    parts.push(encodeU64(BigInt(record.key.length)), record.key);
    parts.push(Buffer.from([pin.level, pin.binding ? 1 : 0]));
    parts.push(encodeU64(pin.lastRefreshed));
    if (pin.lastSuite === undefined || pin.lastSuite === null) {
      parts.push(Buffer.from([TAG_NO_SUITE]));
    } else {
      const suite = Buffer.alloc(3);
      suite[0] = TAG_SUITE;
      suite.writeUInt16LE(pin.lastSuite, 1);
      parts.push(suite);
    }
  }
  return Buffer.concat(parts);
}

class Reader {
  readonly input: Buffer;
  offset = 0;

  constructor(input: Buffer) {
    this.input = input;
  }

  remaining(): number {
    return this.input.length - this.offset;
  }

  take(length: number): Buffer {
    if (this.remaining() < length) {
      throw new Error("snapshot truncated");
    }
    const out = this.input.subarray(this.offset, this.offset + length);
    this.offset += length;
    return out;
  }

  u8(): number {
    return this.take(1)[0];
  }

  u16(): number {
    return this.take(2).readUInt16LE(0);
  }

  u32(): number {
    return this.take(4).readUInt32LE(0);
  }

  u64(): bigint {
    return this.take(8).readBigUInt64LE(0);
  }
}

class ValidationFailure extends Error {
  readonly version: number | null;

  constructor(message: string, version: number | null = null) {
    super(message);
    this.version = version;
  }
}


function decodeSnapshot(
  pathName: string,
  input: Buffer,
  now: Time,
  capacity: number,
): Array<[string, Pin]> {
  const reader = new Reader(input);
  const read = <T>(part: () => T): T => {
    try {
      return part();
    } catch (error) {
      if (error instanceof Error && error.message === "snapshot truncated") {
        throw new ValidationFailure("snapshot truncated");
      }
      throw error;
    }
  };

  const magic = read(() => reader.take(MAGIC.length));
  if (!magic.equals(MAGIC)) {
    throw new ValidationFailure("bad snapshot magic");
  }
  const version = read(() => reader.u32());
  if (version !== PIN_SNAPSHOT_VERSION) {
    throw new ValidationFailure("unsupported version", version);
  }
  const countWide = read(() => reader.u64());
  if (countWide > BigInt(capacity)) {
    throw new ValidationFailure("record count exceeds pin-store capacity");
  }
  if (countWide > BigInt(Math.floor(input.length / MIN_RECORD_LEN))) {
    throw new ValidationFailure("record count exceeds snapshot size");
  }
  const count = Number(countWide);
  const records: Array<[string, Pin]> = [];
  const seen = new Set<string>();
  const decoder = new TextDecoder("utf-8", { fatal: true });

  for (let index = 0; index < count; index++) {
    const keyLengthWide = read(() => reader.u64());
    if (keyLengthWide > BigInt(reader.remaining())) {
      throw new ValidationFailure("peer key truncated");
    }
    const keyBytes = read(() => reader.take(Number(keyLengthWide)));
    let peer: string;
    try {
      peer = decoder.decode(keyBytes);
    } catch {
      throw new ValidationFailure("peer key is not valid UTF-8");
    }

    const level = read(() => reader.u8());
    const bindingByte = read(() => reader.u8());
    if (bindingByte !== 0 && bindingByte !== 1) {
      throw new ValidationFailure("binding flag is not boolean");
    }
    const binding = bindingByte === 1;
    const lastRefreshed = read(() => reader.u64());
    const suiteTag = read(() => reader.u8());
    let lastSuite: number | null = null;
    if (suiteTag === TAG_SUITE) {
      lastSuite = read(() => reader.u16());
    } else if (suiteTag !== TAG_NO_SUITE) {
      throw new ValidationFailure("suite tag is invalid");
    }

    if (level > MAX_PQ_LEVEL) {
      throw new ValidationFailure("pin level is above the maximum");
    }
    if (level === 0 && !binding) {
      throw new ValidationFailure("pin carries no evidence");
    }
    if (lastRefreshed > now) {
      throw new ValidationFailure("pin is refreshed in the future");
    }
    if (seen.has(peer)) {
      throw new ValidationFailure("peer key is duplicated");
    }
    seen.add(peer);
    records.push([peer, { level, binding, lastRefreshed, lastSuite }]);
  }
  if (reader.remaining() !== 0) {
    throw new ValidationFailure("trailing bytes after snapshot");
  }
  return records;
}

function tempPath(target: string): string {
  const directory = path.dirname(target);
  const base = path.basename(target);
  tempCounter += 1;
  const random = randomBytes(8).toString("hex");
  return path.join(
    directory,
    `.${base}.tmp-${process.pid}-${Date.now().toString(36)}-${tempCounter}-${random}`,
  );
}

function createTempFile(target: string): { file: number; temp: string } {
  for (let attempt = 0; attempt < TEMP_ATTEMPTS; attempt++) {
    const temp = tempPath(target);
    try {
      const file = fs.openSync(temp, "wx", 0o600);
      return { file, temp };
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "EEXIST") {
        continue;
      }
      throw error;
    }
  }
  throw new Error("could not allocate a unique pin snapshot temporary file");
}

function syncDirectory(directory: string): void {
  let dir: number | null = null;
  try {
    dir = fs.openSync(directory, "r");
    fs.fsyncSync(dir);
  } catch {
    // Best effort only: some platforms cannot open or fsync a directory.
  } finally {
    if (dir !== null) {
      try {
        fs.closeSync(dir);
      } catch {
        // Best effort only.
      }
    }
  }
}

function writeAtomic(target: string, data: Buffer): void {
  if (path.basename(target) === "") {
    throw new Error("pin snapshot path has no file name");
  }
  const directory = path.dirname(target);
  const { file, temp } = createTempFile(target);
  let openFile: number | null = file;
  let renamed = false;
  try {
    fs.fchmodSync(file, 0o600);
    fs.writeFileSync(file, data);
    fs.fsyncSync(file);
    fs.closeSync(file);
    openFile = null;
    fs.renameSync(temp, target);
    renamed = true;
    syncDirectory(directory);
  } finally {
    if (openFile !== null) {
      try {
        fs.closeSync(openFile);
      } catch {
        // Preserve the original write failure.
      }
    }
    if (!renamed) {
      try {
        fs.rmSync(temp, { force: true });
      } catch {
        // Preserve the original write failure.
      }
    }
  }
}

/**
 * Atomically save all learned records in `store` to `targetPath`.
 *
 * Static pins are operator configuration and are not part of the learned
 * pin snapshot. The write first goes to a unique mode-0600 temporary file
 * in the target directory, is flushed and fsynced, and is then renamed
 * over the target. A failure before or during the rename removes the
 * temporary file and leaves any prior snapshot untouched.
 *
 * `PinStore` itself is not synchronized. If the store can be mutated
 * concurrently, the caller must hold the same lock it uses for every other
 * `PinStore` call while `savePinStore` reads the records.
 */
export function savePinStore(targetPath: string, store: PinStore): void {
  requireString("path", targetPath);
  if (!(store instanceof PinStore)) {
    throw new TypeError("store must be a PinStore");
  }
  writeAtomic(targetPath, encodeSnapshot(targetPath, store));
}

/**
 * Load a learned-pin snapshot from `targetPath` into a fresh store.
 *
 * The complete file is validated before the store is constructed, so
 * corrupt, truncated, malformed, wrong-version, over-capacity, or
 * impossible records reject the load without producing a partially restored
 * store. A missing file raises `PinSnapshotNotFoundError` with `code` equal
 * to `ENOENT`. `now` is the host clock value used by `PinStore.restore`
 * validation: records refreshed after `now` are rejected. Static pins are
 * configuration and are not restored.
 */
export function loadPinStore(targetPath: string, policy: PinPolicy, now: Time): PinStore {
  requireString("path", targetPath);
  validatePinPolicy(policy);
  requireU64("now", now);
  let input: Buffer;
  try {
    input = fs.readFileSync(targetPath);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      throw new PinSnapshotNotFoundError(targetPath, error);
    }
    throw error;
  }

  let records: Array<[string, Pin]>;
  try {
    records = decodeSnapshot(targetPath, input, now, policy.capacity);
  } catch (error) {
    if (error instanceof ValidationFailure) {
      if (error.version !== null) {
        throw new PinSnapshotUnsupportedVersionError(targetPath, error.version);
      }
      throw new PinSnapshotCorruptError(targetPath, error.message);
    }
    throw error;
  }

  const store = new PinStore(policy);
  for (const [peer, pin] of records) {
    if (!store.restore(peer, pin, now)) {
      throw new PinSnapshotCorruptError(targetPath, "validated snapshot record was rejected");
    }
  }
  return store;
}
