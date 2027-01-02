// @ts-check
// Console writes share one configuration ETag. Run them one at a time so each
// write reads the latest revision immediately before it sends a precondition.
let tail = /** @type {Promise<unknown>} */ (Promise.resolve());

/** Runs one console write after every earlier write settles. @template T @param {() => Promise<T>} write @returns {Promise<T>} */
export function serializeWrite(write) {
  const run = tail.then(() => write());
  tail = run.then(
    () => undefined,
    () => undefined,
  );
  return run;
}

/** Resolves when every queued console write has settled. */
export function writesSettled() {
  return tail.then(() => undefined);
}
