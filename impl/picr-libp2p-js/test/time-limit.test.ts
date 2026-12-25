// The time limit that test-support/time-limit.ts puts on every test.

import "../test-support/time-limit.ts";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import type { TestContext } from "node:test";

const HELPER = new URL("../test-support/time-limit.ts", import.meta.url).href;

/** Run one test file with a limit of 2 seconds. */
async function run(t: TestContext, body: string): Promise<{ code: number | null; output: string }> {
  const directory = mkdtempSync(join(tmpdir(), "picr-time-limit-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const file = join(directory, "limit.test.mts");
  writeFileSync(file, [
    `import ${JSON.stringify(HELPER)};`,
    'import { createServer } from "node:net";',
    'import { test } from "node:test";',
    `test("subject", async () => { ${body} });`,
    "",
  ].join("\n"));
  // Without NODE_TEST_CONTEXT the child is a test run of its own.
  const { NODE_TEST_CONTEXT: _, ...environment } = process.env;
  const child = spawn(process.execPath, ["--test", file], {
    env: { ...environment, PICR_TEST_TIME_LIMIT: "2" },
    timeout: 40_000,
  });
  let output = "";
  for (const stream of [child.stdout, child.stderr]) {
    stream.on("data", (data) => {
      output += String(data);
    });
  }
  const code = await new Promise<number | null>((resolve) => child.on("close", resolve));
  return { code, output };
}

test("a test that passes is not touched", async (t) => {
  const { code, output } = await run(t, "");
  assert.equal(code, 0, output);
});

test("a test that hangs ends the run", async (t) => {
  const { code, output } = await run(t, "await new Promise((resolve) => setTimeout(resolve, 30_000));");
  assert.equal(code, 1, output);
  assert.match(output, /time limit: "subject" did not finish in 2 s/);
});

test("a server left open ends the run", async (t) => {
  const { code, output } = await run(t, 'createServer().listen(0, "127.0.0.1");');
  assert.equal(code, 1, output);
  assert.match(output, /time limit: the process did not exit 2 s after its last test/);
});

test("every test file has the limit", () => {
  const directory = new URL(".", import.meta.url);
  const files = readdirSync(directory).filter((name) => name.endsWith(".test.ts"));
  assert.ok(files.length > 8);
  for (const name of files) {
    const lines = readFileSync(new URL(name, directory), "utf8").split(/\r?\n/);
    assert.ok(lines.includes('import "../test-support/time-limit.ts";'), name);
  }
});
