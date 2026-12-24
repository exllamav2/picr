// Every test file imports this, so that a hang ends the run: a test that takes
// longer than the limit, or a process that does not exit after its tests, for
// example because a test left a server open.
//
// The limit is 60 seconds, or PICR_TEST_TIME_LIMIT in seconds. node --test
// has --test-timeout, but it does not end a process with an open server.
import { after, afterEach, beforeEach } from "node:test";

const SECONDS = Number(process.env.PICR_TEST_TIME_LIMIT ?? "60");

// A test may mock the timers, so keep the real ones.
const startTimer = setTimeout;
const stopTimer = clearTimeout;
const timers = new Map<object, ReturnType<typeof setTimeout>>();

function fail(message: string): void {
  process.stderr.write(`time limit: ${message}\n`);
  process.exit(1);
}

beforeEach((t) => {
  timers.set(t, startTimer(() => fail(`"${t.name}" did not finish in ${SECONDS} s`), SECONDS * 1000));
});

afterEach((t) => {
  stopTimer(timers.get(t));
  timers.delete(t);
});

after(() => {
  startTimer(() => fail(`the process did not exit ${SECONDS} s after its last test`), SECONDS * 1000).unref();
});
