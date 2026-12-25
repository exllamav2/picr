//! File-backed pin-store snapshots.
//!
//! The snapshot format is the small deterministic binary encoding shared
//! with the Rust, Go, and Python cores:
//!
//! ```text
//! magic             8 bytes: "PICRPINS"
//! format version    u32le, currently 1
//! record count      u64le
//! repeated records:
//!   peer key length u64le
//!   peer key bytes  UTF-8, at most 1024 bytes
//!   level           u8
//!   binding         u8 (0 or 1)
//!   last_refreshed  u64le
//!   suite tag       u8 (0 absent, 1 present)
//!   suite           u16le, only when the tag is 1
//!   checksum        u32le IEEE CRC-32 over every preceding byte
//! ```
//!
//! Keys are written in strictly ascending order of their UTF-8 bytes.
//! Loading verifies the checksum and validates the whole snapshot before
//! constructing the returned store, so a rejected file cannot leave a
//! half-restored store behind.

import { randomBytes } from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import { setImmediate, setTimeout } from "node:timers/promises";
import { promisify } from "node:util";
import { crc32 } from "node:zlib";

import { comparePeers, copyPolicy, impossibleRecord, validatePinRecord } from "./inputs.ts";
import { PinStore, ZeroCapacityError, validatePinPolicy } from "./pin.ts";
import type { Pin, PinPolicy, Time } from "./pin.ts";
import { requireString, requireU64, requireUsize } from "./validation.ts";

const MAGIC = Buffer.from("PICRPINS", "ascii");
const TAG_NO_SUITE = 0;
const TAG_SUITE = 1;
const MIN_RECORD_LEN = 8 + 1 + 1 + 8 + 1;
const CRC_LEN = 4;
const MIN_SNAPSHOT_LEN = MAGIC.length + 4 + 8 + CRC_LEN;
const TEMP_ATTEMPTS = 1024;
const READ_CHUNK = 1024 * 1024;
const ENCODE_STEP = 1024;
let tempCounter = 0;

/** Version of the binary pin-store snapshot format written by this package. */
export const PIN_SNAPSHOT_VERSION = 1;

/** Maximum complete snapshot size accepted by all four implementations. */
export const MAX_PIN_SNAPSHOT_BYTES = 64 * 1024 * 1024;

/** Maximum peer-key byte length in the interoperable snapshot format. */
export const MAX_PIN_SNAPSHOT_KEY_BYTES = 1024;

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

  constructor(path: string, cause: unknown, advice = "") {
    super(`pin snapshot ${path} not found${advice}`, path, { cause });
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

/** The snapshot path is not a regular file. */
export class PinSnapshotNotRegularFileError extends PinSnapshotError {
  readonly reason = "not_regular_file";

  constructor(path: string) {
    super(`pin snapshot ${path} is not a regular file`, path);
  }
}

/** The snapshot is larger than the shared 64 MiB input cap. */
export class PinSnapshotTooLargeError extends PinSnapshotError {
  readonly reason = "too_large";

  constructor(path: string) {
    super(`pin snapshot ${path} exceeds ${MAX_PIN_SNAPSHOT_BYTES} bytes`, path);
  }
}

/** The snapshot uses a format version this implementation does not understand. */
export class PinSnapshotUnsupportedVersionError extends PinSnapshotError {
  /** The version that the file names. */
  readonly version: number;
  readonly reason = "unsupported_version";

  constructor(path: string, version: number) {
    super(`pin snapshot ${path} uses unsupported format version ${version}`, path);
    this.version = version;
  }
}

/** The snapshot is not the version that `savePins` was told to replace. */
export class PinSnapshotChangedError extends PinSnapshotError {
  readonly reason = "changed";

  constructor(path: string) {
    super(`pin snapshot ${path} was changed by another program`, path);
  }
}

/**
 * Recognizes one version of a snapshot by its content: the length of the file
 * and the CRC-32 at its end. A copy of the file has the same stamp.
 */
export interface PinSnapshotStamp {
  /** The length of the file in bytes. */
  readonly size: number;
  /** The CRC-32 at the end of the file. */
  readonly checksum: number;
}

/** The records of a snapshot, in the order of the file, and its stamp. */
export interface LoadedPins {
  /** The peers with their pins. */
  pins: Array<[string, Pin]>;
  /** Recognizes this version of the file, see `savePins`. */
  stamp: PinSnapshotStamp;
}

/** Result of loading a snapshot. */
export interface PinStoreLoadReport {
  /** The store with the pins of the file. */
  store: PinStore;
  /**
   * Records with a `lastRefreshed` after the supplied `now`. They are kept as
   * stored. A count above zero means that this clock or the clock of the host
   * that wrote the file was wrong.
   */
  futureRecords: number;
}

function requireSnapshotPath(value: string): void {
  requireString("path", value);
  // Node replaces lone surrogates with U+FFFD when converting paths to UTF-8.
  if (!value.isWellFormed()) {
    throw new TypeError("path must be well-formed Unicode");
  }
}

// Encodes records that are sorted by key, in parts of ENCODE_STEP records. A
// part is checked and written without a pause, so a record that its owner
// changes between two parts cannot damage the snapshot.
function* encodeParts(
  pathName: string,
  records: ReadonlyArray<readonly [string, Pin]>,
): Generator<Buffer, void, void> {
  const header = Buffer.alloc(MAGIC.length + 4 + 8);
  let offset = MAGIC.copy(header);
  offset = header.writeUInt32LE(PIN_SNAPSHOT_VERSION, offset);
  header.writeBigUInt64LE(BigInt(records.length), offset);
  let checksum = crc32(header);
  yield header;

  let total = MIN_SNAPSHOT_LEN;
  let previous: string | null = null;
  for (let start = 0; start < records.length; start += ENCODE_STEP) {
    const part = records.slice(start, start + ENCODE_STEP);
    let size = 0;
    for (const [peer, pin] of part) {
      requireString("peer", peer);
      validatePinRecord(pin);
      if (!peer.isWellFormed()) {
        throw new PinSnapshotEncodeError(pathName, "peer key is not valid UTF-8");
      }
      if (previous !== null && comparePeers(peer, previous) <= 0) {
        throw new PinSnapshotEncodeError(pathName, "unsorted");
      }
      previous = peer;
      const impossible = impossibleRecord(pin);
      if (impossible !== null) {
        throw new PinSnapshotEncodeError(pathName, impossible);
      }
      const length = Buffer.byteLength(peer, "utf8");
      if (length > MAX_PIN_SNAPSHOT_KEY_BYTES) {
        throw new PinSnapshotEncodeError(pathName, "key_too_long");
      }
      size += MIN_RECORD_LEN + length + (pin.lastSuite == null ? 0 : 2);
    }
    // Check the total before allocating the wire bytes.
    total += size;
    if (total > MAX_PIN_SNAPSHOT_BYTES) {
      throw new PinSnapshotEncodeError(pathName, "too_large");
    }

    const out = Buffer.alloc(size);
    offset = 0;
    for (const [peer, pin] of part) {
      const length = Buffer.byteLength(peer, "utf8");
      offset = out.writeBigUInt64LE(BigInt(length), offset);
      offset += out.write(peer, offset, length, "utf8");
      offset = out.writeUInt8(pin.level, offset);
      offset = out.writeUInt8(pin.binding ? 1 : 0, offset);
      offset = out.writeBigUInt64LE(pin.lastRefreshed, offset);
      if (pin.lastSuite == null) {
        offset = out.writeUInt8(TAG_NO_SUITE, offset);
      } else {
        offset = out.writeUInt8(TAG_SUITE, offset);
        offset = out.writeUInt16LE(pin.lastSuite, offset);
      }
    }
    checksum = crc32(out, checksum);
    yield out;
  }

  const trailer = Buffer.alloc(CRC_LEN);
  trailer.writeUInt32LE(checksum);
  yield trailer;
}

function encodeSnapshot(pathName: string, store: PinStore): Buffer {
  // Read the store's own records even if a subclass overrides export().
  return Buffer.concat([...encodeParts(pathName, PinStore.prototype.export.call(store))]);
}

function stampOf(snapshot: Buffer): PinSnapshotStamp {
  return { size: snapshot.length, checksum: snapshot.readUInt32LE(snapshot.length - CRC_LEN) };
}

class ValidationFailure extends Error {
  readonly version: number | null;

  constructor(message: string, version: number | null = null) {
    super(message);
    this.version = version;
  }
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
      throw new ValidationFailure("truncated");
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

function decodeSnapshot(input: Buffer, capacity: number): Array<[string, Pin]> {
  if (input.length < MIN_SNAPSHOT_LEN) {
    throw new ValidationFailure("truncated");
  }
  const body = input.subarray(0, input.length - CRC_LEN);
  const expectedChecksum = input.readUInt32LE(input.length - CRC_LEN);
  if (crc32(body) !== expectedChecksum) {
    throw new ValidationFailure("checksum_mismatch");
  }

  const reader = new Reader(body);
  const magic = reader.take(MAGIC.length);
  if (!magic.equals(MAGIC)) {
    throw new ValidationFailure("bad_magic");
  }
  const version = reader.u32();
  if (version !== PIN_SNAPSHOT_VERSION) {
    throw new ValidationFailure("unsupported version", version);
  }
  const countWide = reader.u64();
  if (countWide > BigInt(Math.floor(reader.remaining() / MIN_RECORD_LEN))) {
    throw new ValidationFailure("count_over_remaining");
  }
  if (countWide > BigInt(capacity)) {
    throw new ValidationFailure("count_over_capacity");
  }
  const count = Number(countWide);
  const records: Array<[string, Pin]> = [];
  // ignoreBOM keeps a leading U+FEFF as part of the key. Without it the
  // decoder strips the mark, so the key would change on load and could
  // overwrite the record of a different peer.
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  let previousKey: Buffer | null = null;

  for (let index = 0; index < count; index++) {
    const keyLengthWide = reader.u64();
    if (keyLengthWide > BigInt(MAX_PIN_SNAPSHOT_KEY_BYTES)) {
      throw new ValidationFailure("key_too_long");
    }
    if (keyLengthWide > BigInt(reader.remaining())) {
      throw new ValidationFailure("truncated");
    }
    const keyBytes = reader.take(Number(keyLengthWide));
    if (previousKey !== null && Buffer.compare(keyBytes, previousKey) <= 0) {
      throw new ValidationFailure("unsorted");
    }
    previousKey = keyBytes;
    let peer: string;
    try {
      peer = decoder.decode(keyBytes);
    } catch {
      throw new ValidationFailure("invalid_utf8");
    }

    const level = reader.u8();
    const bindingByte = reader.u8();
    if (bindingByte !== 0 && bindingByte !== 1) {
      throw new ValidationFailure("binding_not_boolean");
    }
    const binding = bindingByte === 1;
    const lastRefreshed = reader.u64();
    const suiteTag = reader.u8();
    let lastSuite: number | null = null;
    if (suiteTag === TAG_SUITE) {
      lastSuite = reader.u16();
    } else if (suiteTag !== TAG_NO_SUITE) {
      throw new ValidationFailure("invalid_suite_tag");
    }

    const pin = { level, binding, lastRefreshed, lastSuite };
    const impossible = impossibleRecord(pin);
    if (impossible !== null) {
      throw new ValidationFailure(impossible);
    }
    records.push([peer, pin]);
  }
  if (reader.remaining() !== 0) {
    throw new ValidationFailure("trailing_bytes");
  }
  return records;
}

function tempPath(target: string): string {
  const directory = path.dirname(target);
  const base = path.basename(target);
  tempCounter += 1;
  const random = randomBytes(8).toString("hex");
  // path.join would collapse symlink/.. before the OS resolved the link.
  const prefix = directory.endsWith(path.sep) ? directory : directory + path.sep;
  return `${prefix}.${base}.tmp-${process.pid}-${Date.now().toString(36)}-${tempCounter}-${random}`;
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
    closeDirectory(dir);
  }
}

async function syncDirectoryAsync(directory: string): Promise<void> {
  let dir: number | null = null;
  try {
    dir = fs.openSync(directory, "r");
    await promisify(fs.fsync)(dir);
  } catch {
    // Best effort only, as in syncDirectory.
  } finally {
    closeDirectory(dir);
  }
}

function closeDirectory(dir: number | null): void {
  if (dir !== null) {
    try {
      fs.closeSync(dir);
    } catch {
      // Best effort only.
    }
  }
}

function requireFileName(target: string): void {
  if (path.basename(target) === "") {
    throw new Error("pin snapshot path has no file name");
  }
}

// Runs after a failure. Its own errors must not hide that failure.
function discardTempFile(file: number | null, temp: string): void {
  if (file !== null) {
    try {
      fs.closeSync(file);
    } catch {
      // Preserve the original write failure.
    }
  }
  try {
    fs.rmSync(temp, { force: true });
  } catch {
    // Preserve the original write failure.
  }
}

/**
 * Tells the versions of a file apart by their size and time. Unlike the stamp,
 * this needs no right to read the file.
 */
function fileVersion(target: string): string | undefined {
  try {
    const { size, mtimeNs } = fs.statSync(target, { bigint: true });
    return `${size} ${mtimeNs}`;
  } catch {
    return undefined;
  }
}

/**
 * Replaces `target` with `temp`. Yields the milliseconds to wait before the
 * next try: Windows refuses the rename while another program has one of the two
 * files open, and a virus scanner may open every new file for a moment. So
 * there this tries again for about a second. It stops when `target` has changed
 * by then, because another save can have put newer pins there.
 */
function* renameSteps(
  temp: string,
  target: string,
  last: PinSnapshotStamp | undefined,
): Generator<number, void> {
  const before = fileVersion(target);
  for (let pause = 10; ; pause *= 2) {
    try {
      // Synchronous, so that nothing else in this process runs in between.
      requireUnchanged(target, last);
      fs.renameSync(temp, target);
      return;
    } catch (error) {
      if (process.platform !== "win32" || error instanceof PinSnapshotError || pause > 1000) {
        throw error;
      }
      yield pause;
      if (fileVersion(target) !== before) {
        requireUnchanged(target, last);
        throw error;
      }
    }
  }
}

function writeAtomic(target: string, data: Buffer): void {
  requireFileName(target);
  const { file, temp } = createTempFile(target);
  let openFile: number | null = file;
  try {
    fs.fchmodSync(file, 0o600);
    fs.writeFileSync(file, data);
    fs.fsyncSync(file);
    openFile = null;
    fs.closeSync(file);
    for (const pause of renameSteps(temp, target, undefined)) {
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, pause);
    }
  } catch (error) {
    discardTempFile(openFile, temp);
    throw error;
  }
  syncDirectory(path.dirname(target));
}

/** `writeAtomic` that lets other work run while the disk writes. */
async function writeAtomicAsync(
  target: string,
  data: Buffer,
  last: PinSnapshotStamp | undefined,
): Promise<void> {
  requireFileName(target);
  // Checked twice: here to save the work, and below because of the time between.
  try {
    requireUnchanged(target, last);
  } catch (error) {
    // The second check decides about any other error, which can be gone by then.
    if (error instanceof PinSnapshotError) {
      throw error;
    }
  }
  const { file, temp } = createTempFile(target);
  let openFile: number | null = file;
  try {
    fs.fchmodSync(file, 0o600);
    await promisify(fs.writeFile)(file, data);
    await promisify(fs.fsync)(file);
    openFile = null;
    fs.closeSync(file);
    for (const pause of renameSteps(temp, target, last)) {
      await setTimeout(pause);
    }
  } catch (error) {
    discardTempFile(openFile, temp);
    throw error;
  }
  await syncDirectoryAsync(path.dirname(target));
}

function requireUnchanged(target: string, last: PinSnapshotStamp | undefined): void {
  if (last === undefined) {
    return;
  }
  let file: number;
  try {
    // Opening a FIFO for reading would block.
    if (!fs.statSync(target).isFile()) {
      throw new PinSnapshotNotRegularFileError(target);
    }
    file = fs.openSync(target, "r");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      return;
    }
    throw error;
  }
  try {
    const { size } = fs.fstatSync(file);
    const trailer = Buffer.alloc(CRC_LEN);
    if (
      size !== last.size ||
      fs.readSync(file, trailer, 0, CRC_LEN, size - CRC_LEN) !== CRC_LEN ||
      trailer.readUInt32LE() !== last.checksum
    ) {
      throw new PinSnapshotChangedError(target);
    }
  } finally {
    fs.closeSync(file);
  }
}

function readCappedRegularFile(target: string): Buffer {
  // Opening a FIFO for reading blocks until a writer appears, so the
  // handle check below would never run. Reject what is already known not to
  // be a regular file first. The check on the open handle stays
  // authoritative.
  if (!fs.statSync(target).isFile()) {
    throw new PinSnapshotNotRegularFileError(target);
  }
  const file = fs.openSync(target, "r");
  try {
    const metadata = fs.fstatSync(file);
    if (!metadata.isFile()) {
      throw new PinSnapshotNotRegularFileError(target);
    }
    if (metadata.size > MAX_PIN_SNAPSHOT_BYTES) {
      throw new PinSnapshotTooLargeError(target);
    }
    // A short read must not retain an entire new chunk per call. Keep
    // filling the current allocation, allowing one byte beyond the cap
    // to detect a file that grew after fstat.
    const chunks: Buffer[] = [];
    let total = 0;
    while (total <= MAX_PIN_SNAPSHOT_BYTES) {
      const size = total === 0 ? metadata.size + 1 : MAX_PIN_SNAPSHOT_BYTES + 1 - total;
      const chunk = Buffer.alloc(Math.min(READ_CHUNK, size));
      let used = 0;
      while (used < chunk.length) {
        const count = fs.readSync(file, chunk, used, chunk.length - used, null);
        if (count === 0) {
          chunks.push(chunk.subarray(0, used));
          return Buffer.concat(chunks, total + used);
        }
        used += count;
      }
      chunks.push(chunk);
      total += used;
    }
    throw new PinSnapshotTooLargeError(target);
  } finally {
    fs.closeSync(file);
  }
}

/**
 * Atomically save all learned records in `store` to `targetPath`.
 *
 * Static pins are operator configuration and are not part of the learned
 * pin snapshot. The write first goes to a unique mode-0600 temporary file
 * in the target directory, is flushed and fsynced, and is then renamed
 * over the target. The replacement path is always a regular file with
 * mode 0600, replacing any prior mode or symlink. A failure before or
 * during the rename removes the temporary file and leaves any prior
 * snapshot untouched. On Windows the call blocks for about a second at most
 * while another program has one of the two files open. `savePins` does not
 * block then.
 *
 * `PinStore` itself is not synchronized. If the store can be mutated
 * concurrently, the caller must hold the same lock it uses for every other
 * `PinStore` call while `savePinStore` reads the records.
 */
export function savePinStore(targetPath: string, store: PinStore): void {
  requireSnapshotPath(targetPath);
  if (!(store instanceof PinStore)) {
    throw new TypeError("store must be a PinStore");
  }
  writeAtomic(targetPath, encodeSnapshot(targetPath, store));
}

/**
 * Write an empty snapshot to a new file with mode 0600. Fails with the code
 * `EEXIST` when `targetPath` exists, so it cannot replace stored pins.
 */
export async function createPinFile(targetPath: string): Promise<void> {
  requireSnapshotPath(targetPath);
  // On Windows, "wx" follows a link that leads nowhere.
  if (fs.lstatSync(targetPath, { throwIfNoEntry: false })?.isSymbolicLink()) {
    const error = new Error(`EEXIST: file already exists, open '${targetPath}'`);
    throw Object.assign(error, { code: "EEXIST", syscall: "open", path: targetPath });
  }
  const file = fs.openSync(targetPath, "wx", 0o600);
  let openFile: number | null = file;
  try {
    fs.fchmodSync(file, 0o600);
    await promisify(fs.writeFile)(file, Buffer.concat([...encodeParts(targetPath, [])]));
    await promisify(fs.fsync)(file);
    openFile = null;
    fs.closeSync(file);
  } catch (error) {
    discardTempFile(openFile, targetPath);
    throw error;
  }
  await syncDirectoryAsync(path.dirname(targetPath));
}

/**
 * Atomically save plain pin records, like `savePinStore`, and return the stamp
 * of the new file. Other work can run while the records are encoded and while
 * the disk writes.
 *
 * `pins` must be sorted like the result of `PinStore.export`. With `last`, the
 * stamp of an earlier load or save, a file with other content is not replaced.
 * The call then fails with `PinSnapshotChangedError`. A missing file is
 * written again.
 */
export async function savePins(
  targetPath: string,
  pins: Iterable<readonly [string, Pin]>,
  last?: PinSnapshotStamp,
): Promise<PinSnapshotStamp> {
  requireSnapshotPath(targetPath);
  const parts: Buffer[] = [];
  for (const part of encodeParts(targetPath, [...pins])) {
    parts.push(part);
    await setImmediate();
  }
  const data = Buffer.concat(parts);
  await writeAtomicAsync(targetPath, data, last);
  return stampOf(data);
}

/**
 * Load the records of a snapshot without a store. The checks and errors are
 * those of `loadPinStore`. A snapshot with more than `capacity` records is
 * rejected.
 */
export function loadPins(targetPath: string, capacity: number): LoadedPins {
  requireSnapshotPath(targetPath);
  requireUsize("capacity", capacity);
  if (capacity === 0) {
    throw new ZeroCapacityError();
  }
  let input: Buffer;
  try {
    input = readCappedRegularFile(targetPath);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      throw new PinSnapshotNotFoundError(targetPath, error);
    }
    throw error;
  }

  try {
    return { pins: decodeSnapshot(input, capacity), stamp: stampOf(input) };
  } catch (error) {
    if (error instanceof ValidationFailure) {
      if (error.version !== null) {
        throw new PinSnapshotUnsupportedVersionError(targetPath, error.version);
      }
      throw new PinSnapshotCorruptError(targetPath, error.message);
    }
    throw error;
  }
}

function load(targetPath: string, policy: PinPolicy): [PinStore, Array<[string, Pin]>] {
  requireSnapshotPath(targetPath);
  const fixedPolicy = copyPolicy(policy);
  validatePinPolicy(fixedPolicy);
  const { pins } = loadPins(targetPath, fixedPolicy.capacity);
  const store = new PinStore(fixedPolicy);
  for (const [peer, pin] of pins) {
    if (!store.restore(peer, pin)) {
      throw new PinSnapshotCorruptError(targetPath, "validated snapshot record was rejected");
    }
  }
  return [store, pins];
}

/**
 * Load a learned-pin snapshot from `targetPath` into a fresh store.
 *
 * The checksum is verified before structural parsing. The complete file is
 * then validated before the store is constructed, so corrupt, truncated,
 * malformed, wrong-version, unsorted, duplicate-key, over-capacity, or
 * impossible records reject the load without producing a partially restored
 * store. Every timestamp is kept as stored, also when it is ahead of the
 * host's clock. A missing file raises `PinSnapshotNotFoundError` with `code`
 * equal to `ENOENT`. Static pins are configuration and are not restored.
 */
export function loadPinStore(targetPath: string, policy: PinPolicy): PinStore {
  return load(targetPath, policy)[0];
}

/**
 * Load a snapshot like `loadPinStore` and count the records dated after
 * `now`, see `PinStoreLoadReport.futureRecords`.
 */
export function loadPinStoreWithReport(
  targetPath: string,
  policy: PinPolicy,
  now: Time,
): PinStoreLoadReport {
  requireU64("now", now);
  const [store, records] = load(targetPath, policy);
  const futureRecords = records.filter(([, pin]) => pin.lastRefreshed > now).length;
  return { store, futureRecords };
}
