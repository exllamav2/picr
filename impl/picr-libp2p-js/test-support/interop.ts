import { randomUUID } from "node:crypto";
import {
  closeSync,
  existsSync,
  fchmodSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { TLSSocket } from "node:tls";
import { parseArgs } from "node:util";

import { generateKeyPair, privateKeyFromProtobuf, privateKeyToProtobuf } from "@libp2p/crypto/keys";
import { noise } from "@libp2p/noise";
import { tcp } from "@libp2p/tcp";
import { tls } from "@libp2p/tls";
import { yamux } from "@libp2p/yamux";
import type { Connection, Libp2p, PrivateKey } from "@libp2p/interface";
import { multiaddr } from "@multiformats/multiaddr";
import type { Multiaddr } from "@multiformats/multiaddr";
import { createLibp2p } from "libp2p";
import { Action, defaultPinPolicy } from "picr-js";
import type { AuditEvent, Pin, SuiteId } from "picr-js";

import {
  Guard,
  NegotiationError,
  UNOBSERVABLE,
  checkedEncrypters,
  defaultSuiteMapper,
  guardedNoise,
  guardedTls,
} from "../src/index.ts";
import type { SuiteMapper } from "../src/index.ts";

const PINS_HEADER = "picr-pins-v1";

interface Config {
  role: "listener" | "dialer";
  mode: "tls" | "noise" | "both";
  keyFile: string;
  pinsFile?: string;
  dial?: string;
  registeredFile?: string;
  onWeakened: "refuse" | "log";
  staticPinLevel?: number;
  negotiationCheck: boolean;
  timeoutMs: number;
}

interface SessionOutcome {
  remotePeer: string;
  security: string | null;
  connected: boolean;
  refused: boolean;
  error?: string;
}

interface RecordedObservation {
  peer: string;
  protocol: string;
  suite: SuiteId | null | typeof UNOBSERVABLE;
  /** Why the negotiation check refused the session. The pin store never saw it. */
  refusal?: string;
}

type CheckedEncrypterFactory = ReturnType<typeof checkedEncrypters>[number];

interface ObservationRecorder {
  entries: RecordedObservation[];
  suiteMapper: SuiteMapper;
  recordRefusals: (factory: CheckedEncrypterFactory) => CheckedEncrypterFactory;
}

function fail(message: string): never {
  throw new Error(message);
}

function parseTimeout(value: string): number {
  const trimmed = value.endsWith("s") ? value.slice(0, -1) : value;
  const seconds = Number(trimmed);
  if (!Number.isFinite(seconds) || seconds <= 0) {
    fail(`timeout must be a positive number of seconds, got ${value}`);
  }
  return Math.ceil(seconds * 1000);
}

function parseLevel(value: string): number {
  if (!/^[0-9]+$/.test(value)) {
    fail(`static pin level must be an unsigned integer, got ${value}`);
  }
  const level = Number(value);
  if (!Number.isSafeInteger(level) || level < 0 || level > 255) {
    fail(`static pin level out of range: ${value}`);
  }
  return level;
}

function parseConfig(): Config {
  const { values } = parseArgs({
    options: {
      role: { type: "string" },
      mode: { type: "string", default: "tls" },
      "key-file": { type: "string" },
      "pins-file": { type: "string" },
      dial: { type: "string" },
      "registered-file": { type: "string" },
      "on-weakened": { type: "string", default: "refuse" },
      "static-pin-level": { type: "string" },
      "negotiation-check": { type: "boolean", default: false },
      timeout: { type: "string", default: "12" },
    },
  });

  if (values.role !== "listener" && values.role !== "dialer") {
    fail(`role must be listener or dialer, got ${values.role ?? "<missing>"}`);
  }
  if (values.mode !== "tls" && values.mode !== "noise" && values.mode !== "both") {
    fail(`mode must be tls, noise, or both, got ${values.mode}`);
  }
  if (typeof values["key-file"] !== "string" || values["key-file"] === "") {
    fail("key-file is required");
  }
  if (values["on-weakened"] !== "refuse" && values["on-weakened"] !== "log") {
    fail(`on-weakened must be refuse or log, got ${values["on-weakened"]}`);
  }
  if (values.role === "dialer" && (typeof values.dial !== "string" || values.dial === "")) {
    fail("dialer requires --dial");
  }
  if (values.role !== "dialer" && values["static-pin-level"] !== undefined) {
    fail("static pin level is supported for dialers");
  }

  return {
    role: values.role,
    mode: values.mode,
    keyFile: values["key-file"],
    pinsFile: values["pins-file"],
    dial: values.dial,
    registeredFile: values["registered-file"],
    onWeakened: values["on-weakened"],
    staticPinLevel: values["static-pin-level"] === undefined
      ? undefined
      : parseLevel(values["static-pin-level"]),
    negotiationCheck: values["negotiation-check"],
    timeoutMs: parseTimeout(values.timeout ?? "12"),
  };
}

function writeFileAtomic(path: string, data: Uint8Array | string, mode = 0o600): void {
  const temporary = `${path}.${process.pid}.${randomUUID()}.tmp`;
  let fd: number | undefined;
  try {
    fd = openSync(temporary, "wx", mode);
    fchmodSync(fd, mode);
    writeFileSync(fd, data);
    closeSync(fd);
    fd = undefined;
    renameSync(temporary, path);
  } catch (error) {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
      }
    }
    try {
      unlinkSync(temporary);
    } catch {
    }
    throw error;
  }
}

async function loadOrCreateKey(path: string): Promise<PrivateKey> {
  if (existsSync(path)) {
    return privateKeyFromProtobuf(new Uint8Array(readFileSync(path)));
  }
  const key = await generateKeyPair("Ed25519");
  writeFileAtomic(path, privateKeyToProtobuf(key));
  return key;
}

function restorePins(path: string | undefined, guard: Guard): void {
  if (path === undefined || !existsSync(path)) {
    return;
  }
  const lines = readFileSync(path, "utf8").split(/\r?\n/);
  let sawHeader = false;
  for (const [index, raw] of lines.entries()) {
    const line = raw.trim();
    if (line === "") {
      continue;
    }
    if (!sawHeader) {
      if (line !== PINS_HEADER) {
        fail(`pins ${path} has unsupported header ${JSON.stringify(line)}`);
      }
      sawHeader = true;
      continue;
    }
    const fields = line.split(/\s+/);
    if (fields.length !== 4) {
      fail(`pins ${path} line ${index + 1} has ${fields.length} fields, want 4`);
    }
    const level = parseLevel(fields[1]);
    if (fields[2] !== "0" && fields[2] !== "1") {
      fail(`pins ${path} line ${index + 1} binding must be 0 or 1`);
    }
    if (!/^[0-9]+$/.test(fields[3])) {
      fail(`pins ${path} line ${index + 1} time must be an unsigned integer`);
    }
    const pin: Pin = {
      level,
      binding: fields[2] === "1",
      lastRefreshed: BigInt(fields[3]),
    };
    if (!guard.restorePin(fields[0], pin)) {
      fail(`pins ${path} line ${index + 1} was refused by the pin store`);
    }
  }
  if (!sawHeader) {
    fail(`pins ${path} is empty`);
  }
}

function exportPins(path: string | undefined, guard: Guard): void {
  if (path === undefined) {
    return;
  }
  const rows = guard.exportPins()
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([peer, pin]) => `${peer} ${pin.level} ${pin.binding ? 1 : 0} ${pin.lastRefreshed.toString()}`);
  writeFileAtomic(path, `${PINS_HEADER}\n${rows.join("\n")}${rows.length === 0 ? "" : "\n"}`);
}

function printLine(record: Record<string, unknown>): void {
  process.stdout.write(`${JSON.stringify(record)}\n`);
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function printError(error: unknown): void {
  printLine({
    type: "error",
    implementation: "js",
    error: errorMessage(error),
  });
}

function exportPinsOrReport(path: string | undefined, guard: Guard): boolean {
  try {
    exportPins(path, guard);
    return true;
  } catch (error) {
    printError(error);
    return false;
  }
}

function printReady(node: Libp2p, config: Config): void {
  const addresses = node.getMultiaddrs();
  if (addresses.length === 0) {
    fail("host did not report a listen address");
  }
  const suffix = `/p2p/${node.peerId.toString()}`;
  const address = addresses[0].getComponents().some((component) => component.name === "p2p")
    ? addresses[0]
    : addresses[0].encapsulate(suffix);
  printLine({
    type: "ready",
    implementation: "js",
    role: config.role,
    mode: config.mode,
    peer: node.peerId.toString(),
    addr: address.toString(),
  });
}

function actionName(action: Action): string {
  return action.toLowerCase();
}

function auditLine(event: AuditEvent): Record<string, unknown> {
  const line: Record<string, unknown> = {
    type: "audit",
    peer: event.peer,
    time: Number(event.time),
    suite: event.suite,
    binding_verified: event.bindingVerified,
  };
  if (event.suite !== null) {
    line.suite_hex = `0x${event.suite.toString(16).padStart(4, "0")}`;
  }

  const kind = event.kind;
  switch (kind.kind) {
    case "Finding":
      line.kind = "finding";
      line.action = actionName(kind.action);
      switch (kind.finding.kind) {
        case "BelowGlobalFloor":
          line.finding = "below_global_floor";
          line.floor = kind.finding.floor;
          line.actual = kind.finding.actual;
          break;
        case "BelowStaticPin":
          line.finding = "below_static_pin";
          line.pinned = kind.finding.pinned;
          line.actual = kind.finding.actual;
          break;
        case "SuiteWeakened":
          line.finding = "suite_weakened";
          line.pinned = kind.finding.pinned;
          line.actual = kind.finding.actual;
          break;
        case "SuiteUnknown":
          line.finding = "suite_unknown";
          break;
        case "BindingLost":
          line.finding = "binding_lost";
          break;
        case "PostExpiryBelowPrior":
          line.finding = "post_expiry_below_prior";
          line.prior = kind.finding.prior;
          line.actual = kind.finding.actual;
          break;
        case "PostExpiryBindingLost":
          line.finding = "post_expiry_binding_lost";
          break;
      }
      break;
    case "Raised":
      line.kind = "raised";
      line.from = kind.from;
      line.to = kind.to;
      break;
    case "BindingPinned":
      line.kind = "binding_pinned";
      break;
    case "SuiteChanged":
      line.kind = "suite_changed";
      line.from = kind.from;
      break;
    case "Expired":
      line.kind = "expired";
      line.level = kind.level;
      line.binding = kind.binding;
      break;
    case "Reset":
      line.kind = "reset";
      line.level = kind.level;
      line.binding = kind.binding;
      break;
    case "StoreFull":
      line.kind = "store_full";
      break;
    case "Unauthenticated":
      line.kind = "unauthenticated";
      break;
    case "TransportUnobserved":
      line.kind = "transport_unobserved";
      break;
  }
  return line;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitFor(predicate: () => boolean, message: string, timeoutMs: number): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (predicate()) {
      return;
    }
    if (Date.now() >= deadline) {
      fail(message);
    }
    await sleep(10);
  }
}

/** Wait until the registration marker exists, or until it is gone. */
async function waitForMarker(path: string, exists: boolean, timeoutMs: number): Promise<void> {
  await waitFor(() => existsSync(path) === exists, "timed out waiting for the registration marker", timeoutMs);
}

function remotePeerFromAddress(address: Multiaddr): string {
  const component = address.getComponents().find((entry) => entry.name === "p2p");
  if (component?.value === undefined) {
    fail("dial multiaddr has no peer id");
  }
  return component.value;
}

function findRemoteConnection(node: Libp2p): Connection | undefined {
  const local = node.peerId.toString();
  return node.getConnections().find((connection) => connection.remotePeer.toString() !== local);
}

function refusalProtocol(error: unknown): string | null {
  if (error instanceof Error) {
    const match = / negotiated as ([^:\s]+):/.exec(error.message);
    if (match !== null) {
      return match[1];
    }
  }
  return null;
}

function makeObservationRecorder(): ObservationRecorder {
  const entries: RecordedObservation[] = [];
  return {
    entries,
    suiteMapper: (protocol, secured) => {
      const suite = defaultSuiteMapper(protocol, secured);
      entries.push({
        peer: secured.remotePeer.toString(),
        protocol,
        suite,
      });
      return suite;
    },
    // js-libp2p does not report the error of an inbound connection.
    recordRefusals: (factory) => (components) => {
      const encrypter = factory(components);
      for (const method of ["secureInbound", "secureOutbound"] as const) {
        const secure = encrypter[method].bind(encrypter);
        encrypter[method] = async (connection, options) => {
          try {
            return await secure(connection, options);
          } catch (error) {
            if (error instanceof NegotiationError) {
              entries.push({
                peer: error.peer.toString(),
                protocol: error.ran,
                suite: UNOBSERVABLE,
                refusal: error.message,
              });
            }
            throw error;
          }
        };
      }
      return encrypter;
    },
  };
}

function isRefused(guard: Guard, observations: readonly RecordedObservation[]): boolean {
  return guard.stats().refused > 0 || observations.some(({ refusal }) => refusal !== undefined);
}

function latestObservation(
  entries: readonly RecordedObservation[],
  peer?: string,
): RecordedObservation | undefined {
  for (let index = entries.length - 1; index >= 0; index--) {
    const entry = entries[index];
    if (peer === undefined || entry.peer === peer) {
      return entry;
    }
  }
  return undefined;
}

function recordedSuite(entries: readonly RecordedObservation[], remotePeer: string): number | null {
  const observation = latestObservation(entries, remotePeer);
  if (observation === undefined || observation.suite === UNOBSERVABLE) {
    return null;
  }
  return observation.suite;
}

/**
 * Whether this runtime can report the key-exchange group of an inbound TLS
 * session. Node 26 cannot: `getNegotiatedGroup` does not exist and
 * `getEphemeralKeyInfo` returns null on a server-side socket. The interop
 * runner excuses missing inbound evidence only while this is false.
 */
function inboundSuiteObservable(): boolean {
  return "getNegotiatedGroup" in TLSSocket.prototype;
}

function printOutcome(
  node: Libp2p,
  guard: Guard,
  config: Config,
  outcome: SessionOutcome,
  observations: readonly RecordedObservation[],
): void {
  const events = guard.drainEvents();
  for (const event of events) {
    printLine(auditLine(event));
  }
  const suite = recordedSuite(observations, outcome.remotePeer);
  const stats = guard.stats();
  const pin = outcome.remotePeer === "" ? null : guard.pin(outcome.remotePeer);
  printLine({
    type: "summary",
    implementation: "js",
    role: config.role,
    mode: config.mode,
    peer: node.peerId.toString(),
    remote_peer: outcome.remotePeer,
    connected: outcome.connected,
    refused: outcome.refused,
    security: outcome.security,
    observed_suite: suite,
    observed_suite_hex: suite === null ? "" : `0x${suite.toString(16).padStart(4, "0")}`,
    inbound_suite_observable: inboundSuiteObservable(),
    pin: pin === null ? null : {
      level: pin.level,
      binding: pin.binding,
      last_refreshed: Number(pin.lastRefreshed),
    },
    negotiation: {
      verified: stats.negotiationVerified,
      absent: stats.negotiationAbsent,
      refused: stats.negotiationRefused,
    },
    ...(outcome.error === undefined ? {} : { error: outcome.error }),
  });
}

function makeGuard(config: Config, suiteMapper: SuiteMapper): Guard {
  const policy = defaultPinPolicy();
  policy.onWeakened = config.onWeakened === "refuse" ? Action.Refuse : Action.Log;
  return new Guard(policy, { suiteMapper });
}

function makeEncrypters(guard: Guard, config: Config, recorder: ObservationRecorder) {
  if (config.negotiationCheck) {
    const encrypters = {
      tls: [tls()],
      noise: [noise()],
      both: [tls(), noise()],
    }[config.mode];
    return checkedEncrypters(guard, { encrypters }).map(recorder.recordRefusals);
  }
  return {
    tls: [guardedTls(guard)],
    noise: [guardedNoise(guard)],
    both: [guardedTls(guard), guardedNoise(guard)],
  }[config.mode];
}

async function makeNode(
  key: PrivateKey,
  guard: Guard,
  config: Config,
  recorder: ObservationRecorder,
): Promise<Libp2p> {
  return createLibp2p({
    privateKey: key,
    addresses: {
      listen: ["/ip4/127.0.0.1/tcp/0"],
    },
    transports: [tcp()],
    streamMuxers: [yamux()],
    connectionEncrypters: makeEncrypters(guard, config, recorder),
    connectionMonitor: {
      enabled: false,
    },
  });
}

async function stopNode(node: Libp2p): Promise<void> {
  try {
    await node.stop();
  } catch {
    // Process cleanup must not mask the session result.
  }
}

async function runListener(
  node: Libp2p,
  guard: Guard,
  config: Config,
  observations: readonly RecordedObservation[],
): Promise<number> {
  await waitFor(
    () => findRemoteConnection(node) !== undefined || isRefused(guard, observations),
    "listener timed out waiting for a connection",
    config.timeoutMs,
  );
  const connection = findRemoteConnection(node);
  if (connection !== undefined) {
    const remotePeer = connection.remotePeer.toString();
    if (config.registeredFile !== undefined) {
      writeFileAtomic(config.registeredFile, `${remotePeer}\n`);
      await waitForMarker(config.registeredFile, false, config.timeoutMs);
    }
    printOutcome(node, guard, config, {
      remotePeer,
      security: connection.encryption ?? null,
      connected: true,
      refused: false,
    }, observations);
    return exportPinsOrReport(config.pinsFile, guard) ? 0 : 1;
  }

  const observation = latestObservation(observations);
  if (observation === undefined) {
    fail("listener refused a connection before observing it");
  }
  printOutcome(node, guard, config, {
    remotePeer: observation.peer,
    security: observation.protocol,
    connected: false,
    refused: true,
    error: observation.refusal,
  }, observations);
  return exportPinsOrReport(config.pinsFile, guard) ? 2 : 1;
}

async function runDialer(
  node: Libp2p,
  guard: Guard,
  config: Config,
  observations: readonly RecordedObservation[],
): Promise<number> {
  const address = multiaddr(config.dial ?? "");
  const remotePeer = remotePeerFromAddress(address);
  if (config.staticPinLevel !== undefined) {
    guard.setStaticPin(remotePeer, config.staticPinLevel);
  }

  let connection: Connection | undefined;
  let dialError: unknown;
  try {
    connection = await node.dial(address, {
      signal: AbortSignal.timeout(config.timeoutMs),
    });
  } catch (error) {
    dialError = error;
  }

  let outcome: SessionOutcome;
  if (connection !== undefined) {
    if (config.registeredFile !== undefined) {
      await waitForMarker(config.registeredFile, true, config.timeoutMs);
      unlinkSync(config.registeredFile);
    }
    outcome = {
      remotePeer,
      security: connection.encryption ?? null,
      connected: true,
      refused: false,
    };
  } else {
    const observation = latestObservation(observations, remotePeer);
    outcome = {
      remotePeer,
      security: observation?.protocol ?? refusalProtocol(dialError),
      connected: false,
      refused: isRefused(guard, observations),
      error: errorMessage(dialError),
    };
  }

  printOutcome(node, guard, config, outcome, observations);
  const exported = exportPinsOrReport(config.pinsFile, guard);
  if (!exported) {
    return 1;
  }
  return outcome.refused ? 2 : 0;
}

async function main(): Promise<number> {
  const config = parseConfig();
  const key = await loadOrCreateKey(config.keyFile);
  const recorder = makeObservationRecorder();
  const guard = makeGuard(config, recorder.suiteMapper);
  restorePins(config.pinsFile, guard);
  const node = await makeNode(key, guard, config, recorder);
  try {
    printReady(node, config);
    return config.role === "listener"
      ? await runListener(node, guard, config, recorder.entries)
      : await runDialer(node, guard, config, recorder.entries);
  } finally {
    await stopNode(node);
  }
}

main().then((code) => {
  process.exitCode = code;
}).catch((error) => {
  printError(error);
  process.exitCode = 1;
});
