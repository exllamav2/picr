// Browser interop check: headless Chromium + js-libp2p (guardedGater,
// checkedEncrypters) dials a Go NewGater/RequireNegotiationCheck node over
// WebTransport and over WebSocket+Noise.
//
// Run:  npm install   (once)
//       node runner.mjs
//
// Environment:
//   CHROME_PATH     Chromium executable (default: playwright's managed one)
//   PICR_TEST_DISK  where the throwaway Chromium profile lives (default: tmp)
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, readFileSync } from "node:fs";
import { createServer } from "node:http";
import { join } from "node:path";
import { tmpdir } from "node:os";
import esbuild from "esbuild";
import { chromium } from "playwright";

const ROOT = new URL(".", import.meta.url).pathname;
const DISK = process.env.PICR_TEST_DISK ?? tmpdir();

const results = [];
function report(name, pass, detail) {
  results.push({ name, pass });
  console.log(`${pass ? "PASS" : "FAIL"} ${name}${detail ? ` — ${detail}` : ""}`);
}

async function startGoServer() {
  const bin = join(mkdtempSync(join(DISK, "picr-browser-bin-")), "server");
  execFileSync("go", ["build", "-o", bin, "."], { cwd: join(ROOT, "server"), stdio: "inherit" });
  const proc = spawn(bin, [], { stdio: ["ignore", "pipe", "inherit"] });
  const line = await new Promise((resolve, reject) => {
    let buf = "";
    const t = setTimeout(() => reject(new Error("go server produced no addresses in 15s")), 15_000);
    proc.stdout.on("data", (d) => {
      buf += d.toString();
      if (buf.includes("\n")) {
        clearTimeout(t);
        resolve(buf.split("\n")[0]);
      }
    });
    proc.on("exit", (c) => reject(new Error(`go server exited ${c}`)));
  });
  return { proc, addrs: JSON.parse(line) };
}

async function main() {
  const { proc: server, addrs } = await startGoServer();
  console.log("webtransport:", addrs.webtransport);
  console.log("websocket:   ", addrs.websocket);

  const work = mkdtempSync(join(DISK, "picr-browser-"));
  await esbuild.build({
    entryPoints: [join(ROOT, "app.ts")],
    bundle: true, format: "iife", platform: "browser", target: "chrome120",
    outfile: join(work, "bundle.js"), logLevel: "warning",
  });

  const bundle = readFileSync(join(work, "bundle.js"));
  const page = `<!doctype html><meta charset=utf-8><script src="/bundle.js"></script>`;
  const http = createServer((req, res) => {
    res.setHeader("content-type", req.url === "/bundle.js" ? "text/javascript" : "text/html");
    res.end(req.url === "/bundle.js" ? bundle : page);
  });
  await new Promise((r) => http.listen(0, "127.0.0.1", r));
  const port = http.address().port;

  const profile = mkdtempSync(join(DISK, "chrome-profile-"));
  const context = await chromium.launchPersistentContext(profile, {
    headless: true,
    channel: process.env.CHROME_PATH ? undefined : "chromium",
    executablePath: process.env.CHROME_PATH,
    args: ["--no-sandbox", "--disable-dev-shm-usage"],
  });
  try {
    const pg = await context.newPage();
    pg.on("console", (m) => console.log("[browser]", m.text().slice(0, 300)));
    await pg.goto(`http://127.0.0.1:${port}/`);
    await pg.waitForFunction("globalThis.picrReady === true", null, { timeout: 15_000 });

    const call = (expr) => pg.evaluate(expr);

    const ws = await call(`dialWebSocket(${JSON.stringify(addrs.websocket)})`);
    report("websocket+noise connects", ws.ok === true, ws.error ?? ws.transport);
    report(
      "negotiation check verified",
      ws.ok && ws.stats && ws.stats.negotiationVerified >= 1 && ws.stats.negotiationRefused === 0,
      JSON.stringify(ws.stats),
    );

    const wt0 = await call(`dialWebTransport(${JSON.stringify(addrs.webtransport)}, 0, 0)`);
    report("webtransport connects (default policy)", wt0.ok === true, wt0.error ?? wt0.transport);
    report(
      "unobservable transport logged, no learned pin",
      wt0.ok && wt0.stats && wt0.stats.transportUnobserved >= 1 && wt0.pins === 0,
      JSON.stringify(wt0.stats),
    );

    const wtF = await call(`dialWebTransport(${JSON.stringify(addrs.webtransport)}, 1, 0)`);
    report("webtransport refused under floor", wtF.ok === false, wtF.error);

    const wtP = await call(`dialWebTransport(${JSON.stringify(addrs.webtransport)}, 0, 3)`);
    report("webtransport refused under static pin", wtP.ok === false, wtP.error ?? JSON.stringify(wtP));
  } finally {
    await context.close();
    rmSync(profile, { recursive: true, force: true });
    rmSync(work, { recursive: true, force: true });
    http.close();
    server.kill("SIGTERM");
  }

  const failed = results.filter((r) => !r.pass);
  console.log(`\n${results.length - failed.length}/${results.length} passed`);
  process.exit(failed.length ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(2); });
