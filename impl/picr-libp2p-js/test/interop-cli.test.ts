import "../test-support/time-limit.ts";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";

import { savePins } from "picr-js/persist";

const PACKAGE_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const INTEROP = path.join(PACKAGE_ROOT, "test-support", "interop.ts");

class HelperProcess {
  constructor(args) {
    this.stdout = "";
    this.stderr = "";
    this.lines = [];
    this.allLines = [];
    this.buffer = "";
    this.wakeups = new Set();
    this.closed = false;
    this.child = spawn(process.execPath, [INTEROP, ...args], {
      cwd: PACKAGE_ROOT,
      stdio: ["ignore", "pipe", "pipe"],
    });
    this.closePromise = new Promise((resolve, reject) => {
      this.child.once("error", reject);
      this.child.once("close", (code) => resolve(code ?? 1));
    });
    this.child.stdout.setEncoding("utf8");
    this.child.stdout.on("data", (chunk) => {
      this.stdout += chunk;
      this.buffer += chunk;
      const lines = this.buffer.split("\n");
      this.buffer = lines.pop() ?? "";
      for (const line of lines) {
        if (line !== "") {
          this.lines.push(line);
          this.allLines.push(line);
        }
      }
      this.wake();
    });
    this.child.stderr.setEncoding("utf8");
    this.child.stderr.on("data", (chunk) => {
      this.stderr += chunk;
    });
    this.child.once("close", () => {
      if (this.buffer !== "") {
        this.lines.push(this.buffer);
        this.allLines.push(this.buffer);
        this.buffer = "";
      }
      this.closed = true;
      this.wake();
    });
  }

  wake() {
    const wakeups = [...this.wakeups];
    this.wakeups.clear();
    for (const wake of wakeups) {
      wake();
    }
  }

  stop() {
    if (!this.closed && this.child.exitCode === null) {
      this.child.kill("SIGKILL");
    }
  }

  describe() {
    return `stdout:\n${this.stdout || "<empty>"}\nstderr:\n${this.stderr || "<empty>"}`;
  }

  // These limits only stop a hung helper; a loaded machine starts slowly.
  async nextRecord(timeoutMs = 30000) {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const line = this.lines.shift();
      if (line !== undefined) {
        return JSON.parse(line);
      }
      if (this.closed) {
        throw new Error(`helper exited before another record; ${this.describe()}`);
      }
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw new Error(`timed out waiting for a helper record; ${this.describe()}`);
      }
      await new Promise((resolve) => {
        const timer = setTimeout(resolve, remaining);
        this.wakeups.add(() => {
          clearTimeout(timer);
          resolve();
        });
      });
    }
  }

  records() {
    return this.allLines.map((line) => JSON.parse(line));
  }

  async finish(timeoutMs = 40000) {
    const timedOut = Symbol("timed out");
    let timer;
    const timeout = new Promise((resolve) => {
      timer = setTimeout(() => {
        this.stop();
        resolve(timedOut);
      }, timeoutMs);
    });
    const code = await Promise.race([this.closePromise, timeout]);
    clearTimeout(timer);
    if (code === timedOut) {
      await this.closePromise.catch(() => {});
      throw new Error(`helper did not exit; ${this.describe()}`);
    }
    return {
      code,
      records: this.records(),
      stdout: this.stdout,
      stderr: this.stderr,
    };
  }
}

async function runInteropPair(options) {
  const listener = new HelperProcess([
    "--role", "listener",
    "--mode", options.mode,
    "--timeout", options.timeout ?? "30",
    "--key-file", options.listenerKey,
    ...options.listenerArgs,
  ]);
  let dialer;
  try {
    const listenerReady = await listener.nextRecord();
    assert.equal(listenerReady.type, "ready");
    assert.match(listenerReady.addr, /^\/ip4\/127\.0\.0\.1\/tcp\//);
    dialer = new HelperProcess([
      "--role", "dialer",
      "--mode", options.mode,
      "--timeout", options.timeout ?? "30",
      "--key-file", options.dialerKey,
      "--dial", listenerReady.addr,
      ...options.dialerArgs,
    ]);
    await options.dialerStarted?.(dialer);
    const dialerResult = await dialer.finish();
    const listenerResult = await listener.finish();
    return {
      listener: listenerResult,
      dialer: dialerResult,
      listenerReady,
    };
  } finally {
    listener.stop();
    dialer?.stop();
  }
}

function makeScratch(t) {
  const directory = mkdtempSync(path.join(tmpdir(), "picr-js-interop-test-"));
  t.after(() => {
    rmSync(directory, { recursive: true, force: true });
  });
  return directory;
}

async function fileExists(file, timeoutMs = 30000) {
  const deadline = Date.now() + timeoutMs;
  while (!existsSync(file)) {
    assert.ok(Date.now() < deadline, `${path.basename(file)} is still missing`);
    await sleep(10);
  }
}

function summaries(result) {
  return result.records.filter((record) => record.type === "summary");
}

test("interop TLS summaries use completed-session suite evidence on refresh", async (t) => {
  const directory = makeScratch(t);
  const listenerKey = path.join(directory, "server.key");
  const dialerKey = path.join(directory, "client.key");
  const pinsFile = path.join(directory, "client.pins");
  const observed = [];

  for (let index = 0; index < 2; index += 1) {
    const marker = path.join(directory, `registered-${index}`);
    const result = await runInteropPair({
      mode: "tls",
      listenerKey,
      dialerKey,
      listenerArgs: ["--registered-file", marker],
      dialerArgs: ["--pins-file", pinsFile, "--registered-file", marker, "--ping"],
    });
    assert.equal(result.dialer.code, 0, result.dialer.stderr);
    assert.equal(result.listener.code, 0, result.listener.stderr);
    const dialerSummaries = summaries(result.dialer);
    assert.equal(dialerSummaries.length, 1);
    assert.equal(dialerSummaries[0].connected, true);
    assert.equal(dialerSummaries[0].pinged, true);
    observed.push(dialerSummaries[0].observed_suite);
  }

  assert.deepEqual(observed, [4588, 4588]);
});

test("interop dialer reports one outcome when its pins cannot be saved", async (t) => {
  const directory = makeScratch(t);
  const pinsDirectory = path.join(directory, "pins");
  mkdirSync(pinsDirectory);
  const connected = path.join(directory, "connected");
  const marker = path.join(directory, "registered");
  const result = await runInteropPair({
    mode: "tls",
    listenerKey: path.join(directory, "server.key"),
    dialerKey: path.join(directory, "client.key"),
    listenerArgs: ["--registered-file", connected],
    dialerArgs: [
      "--pins-file", path.join(pinsDirectory, "client.pins"),
      "--registered-file", marker,
    ],
    // The dialer waits for its marker before it stops and saves. It gets it
    // after the listener has seen the connection: the listener only looks from
    // time to time, and could miss a connection that ends at once.
    dialerStarted: async (dialer) => {
      assert.equal((await dialer.nextRecord()).type, "ready");
      rmSync(pinsDirectory, { recursive: true });
      await fileExists(connected);
      writeFileSync(marker, "");
      rmSync(connected);
    },
  });

  assert.equal(result.listener.code, 0, result.listener.stderr);
  assert.equal(result.dialer.code, 1);
  const dialerSummaries = summaries(result.dialer);
  assert.equal(dialerSummaries.length, 1);
  assert.equal(dialerSummaries[0].connected, true);
  assert.equal(dialerSummaries[0].refused, false);
  assert.equal(dialerSummaries[0].pin?.level, 3);
  const errors = result.dialer.records.filter((record) => record.type === "error");
  assert.equal(errors.length, 1);
  assert.match(errors[0].error, /ENOENT|no such file/i);
});

test("interop atomic writes use fresh 0600 staging files", async (t) => {
  const directory = makeScratch(t);
  const listenerKey = path.join(directory, "server.key");
  const dialerKey = path.join(directory, "client.key");
  const pinsFile = path.join(directory, "client.pins");
  const keyStaging = `${dialerKey}.tmp`;
  const pinsStaging = `${pinsFile}.tmp`;
  writeFileSync(keyStaging, "key staging\n");
  writeFileSync(pinsStaging, "pins staging\n");
  chmodSync(keyStaging, 0o644);
  chmodSync(pinsStaging, 0o644);
  const marker = path.join(directory, "registered");

  const result = await runInteropPair({
    mode: "noise",
    listenerKey,
    dialerKey,
    listenerArgs: ["--registered-file", marker],
    dialerArgs: ["--pins-file", pinsFile, "--registered-file", marker],
  });

  assert.equal(result.dialer.code, 0, result.dialer.stderr);
  assert.equal(result.listener.code, 0, result.listener.stderr);
  assert.equal(readFileSync(keyStaging, "utf8"), "key staging\n");
  assert.equal(readFileSync(pinsStaging, "utf8"), "pins staging\n");
  if (process.platform !== "win32") {
    assert.equal(statSync(dialerKey).mode & 0o777, 0o600);
    assert.equal(statSync(pinsFile).mode & 0o777, 0o600);
    assert.equal(statSync(keyStaging).mode & 0o777, 0o644);
    assert.equal(statSync(pinsStaging).mode & 0o777, 0o644);
  }
});

test("interop listener reports an inbound Noise refusal", async (t) => {
  const directory = makeScratch(t);
  const listenerKey = path.join(directory, "server.key");
  const dialerKey = path.join(directory, "client.key");
  const firstMarker = path.join(directory, "registered-first");
  const first = await runInteropPair({
    mode: "noise",
    listenerKey,
    dialerKey,
    listenerArgs: ["--registered-file", firstMarker],
    dialerArgs: ["--registered-file", firstMarker],
  });
  assert.equal(first.dialer.code, 0, first.dialer.stderr);
  assert.equal(first.listener.code, 0, first.listener.stderr);
  const dialerReady = first.dialer.records.find((record) => record.type === "ready");
  assert.ok(dialerReady !== undefined);

  const listenerPins = path.join(directory, "server.pins");
  await savePins(listenerPins, [[dialerReady.peer, {
    level: 3,
    binding: false,
    lastRefreshed: BigInt(Math.floor(Date.now() / 1000)),
  }]]);
  const second = await runInteropPair({
    mode: "noise",
    listenerKey,
    dialerKey,
    listenerArgs: ["--pins-file", listenerPins],
    dialerArgs: [],
  });

  assert.equal(second.listener.code, 2);
  const listenerSummaries = summaries(second.listener);
  assert.equal(listenerSummaries.length, 1);
  const summary = listenerSummaries[0];
  assert.equal(summary.connected, false);
  assert.equal(summary.refused, true);
  assert.equal(summary.security, "/noise");
  assert.equal(summary.remote_peer, dialerReady.peer);
  assert.equal(summary.pin?.level, 3);
  assert.ok(second.listener.records.some((record) =>
    record.type === "audit" &&
    record.peer === dialerReady.peer &&
    record.kind === "finding" &&
    record.finding === "suite_weakened" &&
    record.action === "refuse" &&
    record.pinned === 3 &&
    record.actual === 0 &&
    record.suite === 29
  ));
});
