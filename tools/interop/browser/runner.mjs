// Runs the JavaScript guard in headless Chromium against two Go nodes.
// ../README.md says how to start it.
import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";

import { build } from "esbuild";
import { chromium } from "playwright";

const HERE = import.meta.dirname;
const scratch = mkdtempSync(join(process.env.PICR_TEST_DISK ?? tmpdir(), "picr-browser-"));
const cleanups = [() => rmSync(scratch, { recursive: true, force: true })];
let failed = 0;

function check(name, passed, seen) {
  failed += passed ? 0 : 1;
  console.log(`${passed ? "PASS" : "FAIL"} ${name}${passed ? "" : `: ${JSON.stringify(seen)}`}`);
}

try {
  const server = join(scratch, "server");
  execFileSync("go", ["build", "-o", server, "./cmd/picr-browser"], {
    cwd: join(HERE, "../../../impl/picr-libp2p-go"),
    stdio: "inherit",
  });
  const node = spawn(server, { stdio: ["ignore", "pipe", "inherit"] });
  cleanups.push(() => node.kill());
  const [line] = await once(createInterface(node.stdout), "line", { signal: AbortSignal.timeout(15_000) });
  const { websocket, webtransport } = JSON.parse(line);

  const app = join(scratch, "app.js");
  await build({
    entryPoints: [join(HERE, "app.ts")],
    bundle: true,
    platform: "browser",
    outfile: app,
    logLevel: "warning",
  });
  // Chromium lets a page dial loopback only when it comes from loopback itself.
  const web = createServer((_, response) => response.end("<!doctype html>")).listen(0, "127.0.0.1");
  cleanups.push(() => web.close());
  await once(web, "listening");
  const browser = await chromium.launchPersistentContext(join(scratch, "profile"), {
    executablePath: process.env.CHROME_PATH,
  });
  cleanups.push(() => browser.close());
  const page = await browser.newPage();
  await page.goto(`http://127.0.0.1:${web.address().port}/`);
  await page.addScriptTag({ path: app });

  const viaWebSocket = await page.evaluate((address) => globalThis.dialWebSocket(address), websocket);
  check(
    "WebSocket with Noise passes the negotiation check",
    viaWebSocket.error === "" && viaWebSocket.stats.accepted === 1 && viaWebSocket.stats.negotiationVerified === 1,
    viaWebSocket,
  );

  const dialWebTransport = (floor, staticPin) =>
    page.evaluate((args) => globalThis.dialWebTransport(...args), [webtransport, floor, staticPin]);
  const accepted = await dialWebTransport(0, 0);
  check(
    "WebTransport is unobservable and teaches no pin",
    accepted.error === "" && accepted.stats.accepted === 1 && accepted.stats.transportUnobserved === 1 &&
      accepted.pins === 0,
    accepted,
  );
  const belowFloor = await dialWebTransport(1, 0);
  check("a global floor refuses WebTransport", belowFloor.error.includes("BelowGlobalFloor"), belowFloor);
  const belowPin = await dialWebTransport(0, 3);
  check("a static pin refuses WebTransport", belowPin.error.includes("BelowStaticPin"), belowPin);
} finally {
  for (const cleanup of cleanups.reverse()) {
    await cleanup();
  }
}
process.exitCode = failed > 0 ? 1 : 0;
