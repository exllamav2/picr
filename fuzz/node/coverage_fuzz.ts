import { createHash } from "node:crypto";
import * as fs from "node:fs";
import inspector from "node:inspector";
import * as path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { crc32 } from "node:zlib";

import type { Offer } from "../../impl/picr-js/src/offer.ts";
import type { Pin } from "../../impl/picr-js/src/pin.ts";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const OFFER_URL = pathToFileURL(path.join(ROOT, "impl/picr-js/src/offer.ts")).href;
const PERSIST_URL = pathToFileURL(path.join(ROOT, "impl/picr-js/src/persist.ts")).href;
const NEGOTIATION_URL = pathToFileURL(path.join(ROOT, "impl/picr-libp2p-js/src/negotiation.ts")).href;
const PIN_URL = pathToFileURL(path.join(ROOT, "impl/picr-js/src/pin.ts")).href;
const VALIDATION_URL = pathToFileURL(path.join(ROOT, "impl/picr-js/src/validation.ts")).href;
const MAX_PIN_SNAPSHOT_KEY_BYTES = 1024;

class Rng {
  #state: number;

  constructor(seed: number) {
    this.#state = seed >>> 0;
    if (this.#state === 0) {
      this.#state = 0x9e3779b9;
    }
  }

  next(): number {
    let value = this.#state;
    value ^= value << 13;
    value ^= value >>> 17;
    value ^= value << 5;
    this.#state = value >>> 0;
    return this.#state;
  }

  int(limit: number): number {
    return this.next() % limit;
  }

  bytes(length: number): Buffer {
    const out = Buffer.alloc(length);
    for (let index = 0; index < length; index++) {
      out[index] = this.int(256);
    }
    return out;
  }
}

function countBucket(count: number): number {
  for (const bucket of [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024]) {
    if (count <= bucket) {
      return bucket;
    }
  }
  return 2048;
}

function featureBlock(feature: string): string {
  return feature.slice(0, feature.lastIndexOf("|"));
}

class PreciseCoverage {
  #session: inspector.Session;
  #wanted: Map<string, string>;

  constructor(urls: Map<string, string>) {
    this.#session = new inspector.Session();
    this.#wanted = urls;
  }

  #post(method: string, params: object = {}): Promise<any> {
    return new Promise((resolve, reject) => {
      this.#session.post(method, params, (error, result) => {
        if (error) {
          reject(error);
        } else {
          resolve(result);
        }
      });
    });
  }

  async start(): Promise<void> {
    this.#session.connect();
    await this.#post("Profiler.enable");
    await this.#post("Profiler.startPreciseCoverage", { callCount: true, detailed: true });
    await this.take();
  }

  async take(): Promise<Set<string>> {
    const coverage = await this.#post("Profiler.takePreciseCoverage");
    const features = new Set<string>();
    for (const entry of coverage.result) {
      const label = this.#wanted.get(entry.url);
      if (label === undefined) {
        continue;
      }
      for (const fn of entry.functions) {
        for (const range of fn.ranges) {
          if (range.count > 0) {
            features.add(
              `${label}|${fn.functionName}|${range.startOffset}|${range.endOffset}|${countBucket(range.count)}`,
            );
          }
        }
      }
    }
    return features;
  }

  async close(): Promise<void> {
    try {
      await this.#post("Profiler.stopPreciseCoverage");
      await this.#post("Profiler.disable");
    } finally {
      this.#session.disconnect();
    }
  }
}

function mutate(rng: Rng, corpus: Array<{ data: Buffer }>, maxLen: number): Buffer {
  let base = Buffer.from(corpus[rng.int(corpus.length)].data);
  const mutations = 1 + rng.int(4);
  for (let mutation = 0; mutation < mutations; mutation++) {
    const op = rng.int(8);
    if (base.length === 0 || op === 0) {
      const position = rng.int(base.length + 1);
      const insert = rng.bytes(1 + rng.int(8));
      base = Buffer.concat([base.subarray(0, position), insert, base.subarray(position)]);
    } else if (op === 1) {
      base[rng.int(base.length)] ^= 1 << rng.int(8);
    } else if (op === 2) {
      base[rng.int(base.length)] = rng.int(256);
    } else if (op === 3 && base.length > 1) {
      const position = rng.int(base.length);
      const length = 1 + rng.int(Math.min(16, base.length - position));
      base = Buffer.concat([base.subarray(0, position), base.subarray(position + length)]);
    } else if (op === 4 && base.length > 1) {
      const position = rng.int(base.length);
      const length = 1 + rng.int(Math.min(16, base.length - position));
      const chunk = base.subarray(position, position + length);
      const insert = rng.int(base.length + 1);
      base = Buffer.concat([base.subarray(0, insert), chunk, base.subarray(insert)]);
    } else if (op === 5 && corpus.length > 1) {
      const other = corpus[rng.int(corpus.length)].data;
      if (other.length !== 0) {
        const cutLeft = rng.int(base.length + 1);
        const cutRight = rng.int(other.length + 1);
        base = Buffer.concat([base.subarray(0, cutLeft), other.subarray(cutRight)]);
      }
    } else if (op === 6) {
      const position = rng.int(base.length);
      const wide = Buffer.alloc(8);
      wide.writeBigUInt64LE((BigInt(rng.next()) << 32n) | BigInt(rng.next()), 0);
      const wideBE = Buffer.alloc(8);
      wideBE.writeBigUInt64BE((BigInt(rng.next()) << 32n) | BigInt(rng.next()), 0);
      const choices = [
        Buffer.from([0]),
        Buffer.from([1]),
        Buffer.from([255]),
        Buffer.from([64]),
        Buffer.from([127]),
        Buffer.from([128]),
        Buffer.from("PICRPINS", "ascii"),
        wide,
        wideBE,
      ];
      const insert = choices[rng.int(choices.length)];
      base = Buffer.concat([base.subarray(0, position), insert, base.subarray(position)]);
    } else {
      const position = rng.int(base.length);
      const width = 1 + rng.int(Math.min(8, base.length - position));
      base = Buffer.concat([
        base.subarray(0, position),
        rng.bytes(width),
        base.subarray(position + width),
      ]);
    }
    if (base.length > maxLen) {
      const excess = base.length - maxLen;
      const position = rng.int(base.length - excess + 1);
      base = Buffer.concat([base.subarray(0, position), base.subarray(position + excess)]);
    }
  }
  return base;
}

function sameOffer(left: Offer, right: Offer): boolean {
  if (
    left.picrVersion !== right.picrVersion ||
    left.minPqLevel !== right.minPqLevel ||
    left.suites.length !== right.suites.length
  ) {
    return false;
  }
  for (let index = 0; index < left.suites.length; index++) {
    if (left.suites[index] !== right.suites[index]) {
      return false;
    }
  }
  return true;
}

function offerTarget(data: Buffer, offerModule: any): void {
  let offer: Offer;
  try {
    offer = offerModule.decodeOffer(data);
  } catch (error) {
    if (error instanceof offerModule.OfferError) {
      return;
    }
    throw error;
  }
  const encoded = Buffer.from(offerModule.encodeOffer(offer));
  if (!encoded.equals(data)) {
    throw new Error(
      `decode/encode round trip changed bytes: input ${data.toString("hex")}, encoded ${encoded.toString("hex")}`,
    );
  }
  const decodedAgain = offerModule.decodeOffer(encoded);
  if (!sameOffer(decodedAgain, offer)) {
    throw new Error("offer round trip changed value");
  }
}

function snapshotBytes(data: Buffer): { snapshot: Buffer; now: bigint; capacity: number } {
  if (data.length === 0) {
    return { snapshot: Buffer.alloc(0), now: 1000n, capacity: 1 };
  }
  const flags = data[0];
  let payload = data.subarray(1);
  const capacity = 1 + ((flags >> 2) & 0x7);
  const now = BigInt(1000 + (flags >> 5) * 300);
  if ((flags & 1) !== 0) {
    const checksum = Buffer.alloc(4);
    checksum.writeUInt32LE(crc32(payload), 0);
    payload = Buffer.concat([payload, checksum]);
  }
  return { snapshot: Buffer.from(payload), now, capacity };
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

function canonicalSnapshot(records: Array<[string, Pin]>): Buffer {
  const keyed = records.map(([peer, pin]) => ({ key: Buffer.from(peer, "utf8"), pin }));
  keyed.sort((left, right) => Buffer.compare(left.key, right.key));
  const parts = [Buffer.from("PICRPINS", "ascii"), encodeU32(1), encodeU64(BigInt(keyed.length))];
  for (const record of keyed) {
    parts.push(encodeU64(BigInt(record.key.length)), record.key);
    parts.push(Buffer.from([record.pin.level, record.pin.binding ? 1 : 0]));
    parts.push(encodeU64(record.pin.lastRefreshed));
    if (record.pin.lastSuite === null || record.pin.lastSuite === undefined) {
      parts.push(Buffer.from([0]));
    } else {
      const suite = Buffer.alloc(3);
      suite[0] = 1;
      suite.writeUInt16LE(record.pin.lastSuite, 1);
      parts.push(suite);
    }
  }
  const body = Buffer.concat(parts);
  const checksum = Buffer.alloc(4);
  checksum.writeUInt32LE(crc32(body), 0);
  return Buffer.concat([body, checksum]);
}

function sameRecords(left: Array<[string, Pin]>, right: Array<[string, Pin]>): boolean {
  if (left.length !== right.length) {
    return false;
  }
  const sortRecords = (records: Array<[string, Pin]>) =>
    [...records].sort((a, b) => Buffer.compare(Buffer.from(a[0], "utf8"), Buffer.from(b[0], "utf8")));
  const a = sortRecords(left);
  const b = sortRecords(right);
  for (let index = 0; index < a.length; index++) {
    if (a[index][0] !== b[index][0]) {
      return false;
    }
    const leftPin = a[index][1];
    const rightPin = b[index][1];
    if (
      leftPin.level !== rightPin.level ||
      leftPin.binding !== rightPin.binding ||
      leftPin.lastRefreshed !== rightPin.lastRefreshed ||
      (leftPin.lastSuite ?? null) !== (rightPin.lastSuite ?? null)
    ) {
      return false;
    }
  }
  return true;
}

function snapshotTarget(data: Buffer, context: any): void {
  const { snapshot, now, capacity } = snapshotBytes(data);
  fs.writeFileSync(context.inputPath, snapshot, { mode: 0o600 });
  const policy = context.pinModule.defaultPinPolicy();
  policy.capacity = capacity;
  let report;
  try {
    report = context.persistModule.loadPinStoreWithReport(context.inputPath, policy, now);
  } catch (error) {
    if (
      error instanceof context.persistModule.PinSnapshotCorruptError ||
      error instanceof context.persistModule.PinSnapshotUnsupportedVersionError
    ) {
      return;
    }
    throw error;
  }
  const records = report.store.export();
  if (records.length > capacity) {
    throw new Error("decoded records exceed capacity");
  }
  const future = records.filter(([, pin]) => pin.lastRefreshed > now).length;
  if (report.futureRecords !== future) {
    throw new Error("wrong count of future records");
  }
  for (const [peer, pin] of records) {
    if (Buffer.byteLength(peer, "utf8") > MAX_PIN_SNAPSHOT_KEY_BYTES) {
      throw new Error("decoded oversize key");
    }
    if (pin.level > context.suiteModule.MAX_PQ_LEVEL) {
      throw new Error("decoded level above maximum");
    }
    if (pin.level === 0 && !pin.binding) {
      throw new Error("decoded record without evidence");
    }
  }
  const canonical = canonicalSnapshot(records);
  if (!canonical.equals(snapshot)) {
    throw new Error("snapshot round trip changed bytes");
  }
  fs.writeFileSync(context.roundtripPath, canonical, { mode: 0o600 });
  const reloaded = context.persistModule.loadPinStoreWithReport(context.roundtripPath, policy, now);
  if (reloaded.futureRecords !== future) {
    throw new Error("canonical snapshot changes the count of future records");
  }
  if (!sameRecords(reloaded.store.export(), records)) {
    throw new Error("snapshot round trip changed records");
  }
}

type CorpusEntry = { data: Buffer; features: Set<string> };

type Options = {
  target: string;
  seconds: number;
  seed: number;
  maxLen: number;
  memoryMb: number;
  reportInterval: number;
  seedCorpusRoot: string;
  runRoot: string;
};

function parseArgs(argv: string[]): Options {
  const options: Options = {
    target: "",
    seconds: 60,
    seed: 20261222,
    maxLen: 2048,
    memoryMb: 2048,
    reportInterval: 5,
    seedCorpusRoot: path.join(ROOT, "fuzz/rust/corpus"),
    runRoot: path.join(process.env.TMPDIR ?? "/tmp", "picr-node-fuzz-run"),
  };
  const positional: string[] = [];
  for (let index = 0; index < argv.length; index++) {
    const arg = argv[index];
    if (!arg.startsWith("--")) {
      positional.push(arg);
      continue;
    }
    const value = argv[++index];
    if (value === undefined) {
      throw new Error(`${arg} needs a value`);
    }
    if (arg === "--seconds") {
      options.seconds = Number(value);
    } else if (arg === "--seed") {
      options.seed = Number(value);
    } else if (arg === "--max-len") {
      options.maxLen = Number(value);
    } else if (arg === "--memory-mb") {
      options.memoryMb = Number(value);
    } else if (arg === "--report-interval") {
      options.reportInterval = Number(value);
    } else if (arg === "--seed-corpus-root") {
      options.seedCorpusRoot = value;
    } else if (arg === "--run-root") {
      options.runRoot = value;
    } else {
      throw new Error(`unknown option ${arg}`);
    }
  }
  if (positional.length !== 1 || !["offer", "pin_snapshot", "negotiation"].includes(positional[0])) {
    throw new Error("usage: coverage_fuzz.ts <offer|pin_snapshot|negotiation> [options]");
  }
  options.target = positional[0];
  if (!Number.isFinite(options.seconds) || options.seconds < 0) {
    throw new Error("--seconds must be a nonnegative number");
  }
  return options;
}

function isoNow(): string {
  return new Date().toISOString();
}

function digest(data: Buffer): string {
  return createHash("sha256").update(data).digest("hex");
}

class CoverageFuzzer {
  #options: Options;
  #target: (data: Buffer, context: any) => void | Promise<void>;
  #context: any;
  #coverage: PreciseCoverage;
  #rng: Rng;
  #corpus: CorpusEntry[] = [];
  #seenInputs = new Set<string>();
  #globalFeatures = new Set<string>();
  #seedExecutions = 0;
  #fuzzExecutions = 0;
  #corpusDir: string;
  #artifactDir: string;
  #currentFd: number;
  #currentBuffer: Buffer;
  #artifact: string | null = null;
  #crashed = false;

  constructor(
    options: Options,
    target: (data: Buffer, context: any) => void | Promise<void>,
    context: any,
    urls: Map<string, string>,
  ) {
    this.#options = options;
    this.#target = target;
    this.#context = context;
    this.#coverage = new PreciseCoverage(urls);
    this.#rng = new Rng(options.seed);
    this.#corpusDir = path.join(options.runRoot, "corpus", options.target);
    this.#artifactDir = path.join(options.runRoot, "artifacts", options.target);
    fs.mkdirSync(this.#corpusDir, { recursive: true });
    fs.mkdirSync(this.#artifactDir, { recursive: true });
    const currentDir = path.join(options.runRoot, "current");
    fs.mkdirSync(currentDir, { recursive: true });
    this.#currentFd = fs.openSync(path.join(currentDir, `${options.target}.bin`), "w", 0o600);
    this.#currentBuffer = Buffer.alloc(options.maxLen + 4);
  }

  async close(): Promise<void> {
    fs.closeSync(this.#currentFd);
    await this.#coverage.close();
  }

  #writeCurrent(data: Buffer): void {
    this.#currentBuffer.writeUInt32LE(data.length, 0);
    data.copy(this.#currentBuffer, 4);
    fs.writeSync(this.#currentFd, this.#currentBuffer, 0, data.length + 4, 0);
  }

  async #execute(data: Buffer): Promise<{ features: Set<string>; error: unknown; failed: boolean }> {
    this.#writeCurrent(data);
    let error: unknown = null;
    let failed = false;
    try {
      await this.#target(data, this.#context);
    } catch (caught) {
      error = caught;
      failed = true;
    }
    const features = await this.#coverage.take();
    return { features, error, failed };
  }

  async accept(data: Buffer, save: boolean): Promise<Set<string>> {
    const { features, error, failed } = await this.#execute(data);
    const inputDigest = digest(data);
    if (failed) {
      this.#crashed = true;
      const artifact = path.join(this.#artifactDir, `crash-${inputDigest}.bin`);
      fs.writeFileSync(artifact, data, { mode: 0o600 });
      const metadata = path.join(this.#artifactDir, `crash-${inputDigest}.json`);
      fs.writeFileSync(
        metadata,
        JSON.stringify(
          {
            target: this.#options.target,
            error: error instanceof Error ? error.stack ?? error.message : String(error),
            type: error instanceof Error ? error.constructor.name : typeof error,
            length: data.length,
            sha256: inputDigest,
          },
          null,
          2,
        ) + "\n",
        { mode: 0o600 },
      );
      this.#artifact = artifact;
      throw error;
    }
    let newCount = 0;
    for (const feature of features) {
      if (!this.#globalFeatures.has(feature)) {
        newCount += 1;
      }
    }
    const interesting = newCount !== 0;
    if (!this.#seenInputs.has(inputDigest) && (interesting || !save)) {
      this.#seenInputs.add(inputDigest);
      this.#corpus.push({ data: Buffer.from(data), features });
      if (save && interesting) {
        fs.writeFileSync(path.join(this.#corpusDir, inputDigest), data, { mode: 0o600 });
      }
    }
    for (const feature of features) {
      this.#globalFeatures.add(feature);
    }
    return features;
  }

  async #loadInputs(): Promise<void> {
    const inputs: Buffer[] = [];
    const seedDir = path.join(this.#options.seedCorpusRoot, this.#options.target);
    if (fs.existsSync(seedDir)) {
      for (const name of fs.readdirSync(seedDir).sort()) {
        const file = path.join(seedDir, name);
        if (fs.statSync(file).isFile()) {
          inputs.push(fs.readFileSync(file));
        }
      }
    }
    if (fs.existsSync(this.#corpusDir)) {
      for (const name of fs.readdirSync(this.#corpusDir).sort()) {
        const file = path.join(this.#corpusDir, name);
        if (fs.statSync(file).isFile()) {
          inputs.push(fs.readFileSync(file));
        }
      }
    }
    for (const input of inputs) {
      if (input.length <= this.#options.maxLen) {
        await this.accept(input, false);
        this.#seedExecutions += 1;
      }
    }
    if (this.#corpus.length === 0) {
      await this.accept(Buffer.alloc(0), false);
      this.#seedExecutions += 1;
    }
  }

  async run(): Promise<object> {
    const started = isoNow();
    const monotonicStart = performance.now();
    await this.#coverage.start();
    await this.#loadInputs();
    const fuzzStarted = isoNow();
    const deadline = performance.now() + this.#options.seconds * 1000;
    let nextReport = performance.now() + this.#options.reportInterval * 1000;
    while (performance.now() < deadline) {
      if (process.memoryUsage().rss > this.#options.memoryMb * 1024 * 1024) {
        throw new Error(`runner RSS exceeded ${this.#options.memoryMb} MiB`);
      }
      const input = mutate(this.#rng, this.#corpus, this.#options.maxLen);
      await this.accept(input, true);
      this.#fuzzExecutions += 1;
      const now = performance.now();
      if (now >= nextReport) {
        console.log(
          JSON.stringify({
            event: "progress",
            target: this.#options.target,
            elapsed: Number(((now - monotonicStart) / 1000).toFixed(3)),
            fuzzExecutions: this.#fuzzExecutions,
            corpus: this.#corpus.length,
            coverageFeatures: this.#globalFeatures.size,
          }),
        );
        nextReport = now + this.#options.reportInterval * 1000;
      }
    }
    const ended = isoNow();
    const blocks = new Set<string>();
    for (const feature of this.#globalFeatures) {
      blocks.add(featureBlock(feature));
    }
    return {
      event: "summary",
      target: this.#options.target,
      start: started,
      fuzzStart: fuzzStarted,
      end: ended,
      wallSeconds: Number(((performance.now() - monotonicStart) / 1000).toFixed(3)),
      requestedFuzzSeconds: this.#options.seconds,
      seed: this.#options.seed,
      seedExecutions: this.#seedExecutions,
      fuzzExecutions: this.#fuzzExecutions,
      totalExecutions: this.#seedExecutions + this.#fuzzExecutions,
      corpus: this.#corpus.length,
      coverageFeatures: this.#globalFeatures.size,
      coverageBlocks: blocks.size,
      crashed: this.#crashed,
      artifact: this.#artifact,
    };
  }
}

// A ByteStream over `data` with the semantics of @libp2p/utils byteStream():
// read({bytes: n}) waits for exactly n bytes and fails past the end.
function inputStream(data: Buffer) {
  let pos = 0;
  return {
    read: (options?: { bytes?: number }) => {
      const want = options?.bytes ?? data.length - pos;
      if (pos + want > data.length) {
        return Promise.reject(new Error("the connection was closed"));
      }
      const chunk = data.subarray(pos, pos + want);
      pos += want;
      return Promise.resolve({
        get: (index: number) => chunk[index],
        subarray: () => chunk,
      });
    },
  };
}

async function negotiationTarget(data: Buffer, context: any): Promise<void> {
  const negotiation = context.negotiationModule;
  const stream = inputStream(data);
  let frame;
  try {
    frame = await negotiation.readNegotiationFrame(stream, context.session);
  } catch {
    return;
  }
  if (!frame.line.startsWith("/picr/negotiation/")) {
    return;
  }
  for (const role of ["dialer", "listener"] as const) {
    let protocols;
    try {
      protocols = negotiation.decodeNegotiation(frame.line, role);
    } catch {
      continue;
    }
    // A decoded message has exactly one encoding: its own.
    const encoded = negotiation.encodeNegotiation(role, protocols);
    if (!Buffer.from(encoded).equals(Buffer.from(frame.bytes))) {
      throw new Error("message round trip changed bytes");
    }
    negotiation.checkNegotiation(protocols, protocols, {
      peer: "peer",
      ran: protocols[0],
    });
  }
}

async function targetParts(target: string, runRoot: string): Promise<{
  targetFn: (data: Buffer, context: any) => void | Promise<void>;
  context: any;
  urls: Map<string, string>;
}> {
  if (target === "offer") {
    const offerModule = await import("../../impl/picr-js/src/offer.ts");
    return {
      targetFn: (data) => offerTarget(data, offerModule),
      context: {},
      urls: new Map([
        [OFFER_URL, "offer.ts"],
        [VALIDATION_URL, "validation.ts"],
      ]),
    };
  }
  if (target === "negotiation") {
    const negotiationModule = await import("../../impl/picr-libp2p-js/src/negotiation.ts");
    return {
      targetFn: (data, context) => negotiationTarget(data, context),
      context: {
        negotiationModule,
        session: { peer: "peer", ran: "/a" },
      },
      urls: new Map([[NEGOTIATION_URL, "negotiation.ts"]]),
    };
  }
  const pinModule = await import("../../impl/picr-js/src/pin.ts");
  const persistModule = await import("../../impl/picr-js/src/persist.ts");
  const suiteModule = await import("../../impl/picr-js/src/suite.ts");
  const currentDir = path.join(runRoot, "current");
  return {
    targetFn: (data, context) => snapshotTarget(data, context),
    context: {
      pinModule,
      persistModule,
      suiteModule,
      inputPath: path.join(currentDir, "pin-snapshot-input.bin"),
      roundtripPath: path.join(currentDir, "pin-snapshot-roundtrip.bin"),
    },
    urls: new Map([
      [PERSIST_URL, "persist.ts"],
      [PIN_URL, "pin.ts"],
      [VALIDATION_URL, "validation.ts"],
    ]),
  };
}

async function main(): Promise<void> {
  const options = parseArgs(process.argv.slice(2));
  options.runRoot = path.resolve(options.runRoot);
  fs.mkdirSync(options.runRoot, { recursive: true });
  const parts = await targetParts(options.target, options.runRoot);
  const fuzzer = new CoverageFuzzer(options, parts.targetFn, parts.context, parts.urls);
  try {
    const summary = await fuzzer.run();
    console.log(JSON.stringify(summary));
  } finally {
    await fuzzer.close();
  }
}

main().catch((error) => {
  console.error(error instanceof Error ? error.stack ?? error.message : String(error));
  process.exitCode = 1;
});
