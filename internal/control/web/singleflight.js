// Running a task so that no two runs overlap.

// singleFlight returns a function that runs the async task, and returns a
// promise of the run. A call made while a run is under way does not start
// another at once: it waits for that run to finish and then starts exactly
// one more, which all calls made in the meantime share, so that a run
// asked for after a change begins after that change.
export function singleFlight(task) {
  let current = null;
  let queued = null;
  return function run() {
    if (current === null) {
      current = task().finally(() => {
        current = null;
      });
      return current;
    }
    queued ??= current
      .catch(() => {})
      .then(() => {
        queued = null;
        return run();
      });
    return queued;
  };
}
