/** Longest wait a timer takes. Longer waits run in several steps. */
const LONGEST = 2 ** 31 - 1;

/** Runs `work` after some milliseconds. The timer never keeps a process alive. Returns a function that stops it. */
export function later(ms: number, work: () => void): () => void {
  const due = Date.now() + ms;
  let timer: ReturnType<typeof setTimeout>;
  const step = (): void => {
    const left = due - Date.now();
    timer = setTimeout(() => (left > LONGEST ? step() : work()), Math.min(Math.max(left, 0), LONGEST));
    (timer as { unref?: () => void }).unref?.();
  };
  step();
  return () => clearTimeout(timer);
}

/** Waits, and rejects with the reason of the signal when it aborts. */
export function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  const { promise, resolve, reject } = Promise.withResolvers<void>();
  if (signal?.aborted) {
    reject(signal.reason as Error);
    return promise;
  }
  const abort = (): void => {
    clearTimeout(timer);
    reject(signal!.reason as Error);
  };
  const timer = setTimeout(() => {
    signal?.removeEventListener("abort", abort);
    resolve();
  }, ms);
  signal?.addEventListener("abort", abort, { once: true });
  return promise;
}

/** Waits for some work, but not longer than the signal allows. */
export async function unless<T>(signal: AbortSignal, work: T | Promise<T>): Promise<T> {
  const { promise, reject } = Promise.withResolvers<never>();
  const abort = (): void => reject(signal.reason as Error);
  // Work may have aborted its own signal before returning a rejected promise.
  // Observe both outcomes even then, giving an existing abort priority.
  if (signal.aborted) abort();
  else signal.addEventListener("abort", abort, { once: true });
  try {
    return await Promise.race([promise, work]);
  } finally {
    signal.removeEventListener("abort", abort);
  }
}

/** Waiting time before try number `round` (from 1): doubles each time and varies, so that many clients spread out. */
export function backoff(round: number, min: number, max: number): number {
  return Math.min(max, min * 2 ** (round - 1)) * (0.5 + Math.random() / 2);
}
