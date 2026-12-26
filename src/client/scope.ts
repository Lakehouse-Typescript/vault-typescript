/** The time limit and the signal of one call, joined into one signal. */
export class CallScope {
  readonly #controller = new AbortController();
  readonly #outer: AbortSignal | undefined;
  readonly #until: number;
  #timer: ReturnType<typeof setTimeout> | undefined;
  /** Why the signal fired. */
  stopped: "timeout" | "aborted" | undefined;

  constructor(outer: AbortSignal | undefined, timeout: number) {
    this.#outer = outer;
    this.#until = timeout > 0 && Number.isFinite(timeout) ? Date.now() + timeout : Infinity;
    if (outer?.aborted) this.#abort();
    else outer?.addEventListener("abort", this.#abort, { once: true });
    if (this.#until !== Infinity) this.#timer = setTimeout(this.#timeout, Math.min(timeout, 2 ** 31 - 1));
  }

  get signal(): AbortSignal {
    return this.#controller.signal;
  }

  /** Milliseconds that are left. */
  get left(): number {
    return this.#until - Date.now();
  }

  /** Synchronous work can use up the deadline before the timer gets a turn. */
  remaining(): number {
    const left = this.left;
    if (left <= 0) this.#timeout();
    this.signal.throwIfAborted();
    return left;
  }

  /** Lifts the time limit. The signal of the user keeps working, for answers that stream. */
  unlimited(): void {
    clearTimeout(this.#timer);
  }

  close(): void {
    clearTimeout(this.#timer);
    this.#outer?.removeEventListener("abort", this.#abort);
  }

  readonly #abort = (): void => this.#stop("aborted", this.#outer!.reason);
  readonly #timeout = (): void => this.#stop("timeout", new DOMException("the time limit is over", "TimeoutError"));

  #stop(why: "timeout" | "aborted", reason: unknown): void {
    this.stopped ??= why;
    this.#controller.abort(reason);
  }
}
