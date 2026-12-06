import { test } from "node:test";
import assert from "node:assert/strict";
import { singleFlight } from "../singleflight.js";

// controlled returns a task that finishes each run when finish is called,
// and the runs started and under way.
function controlled() {
  const runs = { started: 0, running: 0, mostRunning: 0, finish: [] };
  const task = () => {
    runs.started++;
    runs.running++;
    runs.mostRunning = Math.max(runs.mostRunning, runs.running);
    return new Promise((resolve, reject) => {
      runs.finish.push((err) => {
        runs.running--;
        err ? reject(err) : resolve();
      });
    });
  };
  return { runs, task };
}

const settle = () => new Promise((resolve) => setImmediate(resolve));

test("calls made during a run share one more run after it", async () => {
  const { runs, task } = controlled();
  const run = singleFlight(task);
  const first = run();
  const second = run();
  const third = run();
  assert.equal(second, third);
  assert.equal(runs.started, 1);

  runs.finish[0]();
  await first;
  await settle();
  assert.equal(runs.started, 2);
  runs.finish[1]();
  await Promise.all([second, third]);
  await settle();
  assert.equal(runs.started, 2);
  assert.equal(runs.mostRunning, 1);
});

test("a call made with nothing running starts a run at once", async () => {
  const { runs, task } = controlled();
  const run = singleFlight(task);
  const first = run();
  runs.finish[0]();
  await first;
  const second = run();
  assert.equal(runs.started, 2);
  runs.finish[1]();
  await second;
});

test("the run that follows a failed one still happens", async () => {
  const { runs, task } = controlled();
  const run = singleFlight(task);
  const first = run();
  const second = run();
  runs.finish[0](new Error("failed"));
  await assert.rejects(first, /failed/);
  await settle();
  assert.equal(runs.started, 2);
  runs.finish[1]();
  await second;
});
