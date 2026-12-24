import { VaultError, isVaultError } from "./errors.ts";
import { backoff, later } from "./timers.ts";

/** How long something lasts, as the server just said. */
export interface Span {
  /** Seconds. 0 means for ever. */
  readonly duration: number;
  readonly renewable: boolean;
  /** Milliseconds until the next look, when the usual two thirds do not fit. */
  readonly next?: number | undefined;
}

/** What a keeper can do, and whom it tells. */
export interface KeeperActions {
  /** Renewals ask for a time of their own, so the first one sets the measure. */
  readonly ownTime?: boolean | undefined;
  readonly renew?: ((signal: AbortSignal) => Promise<Span>) | undefined;
  /** Gets a new one instead of a longer life for the old one. */
  readonly replace?: ((signal: AbortSignal) => Promise<Span>) | undefined;
  failed(error: unknown): void;
  expired(): void;
}

type Step = "renew" | "replace";

/** Limits for the calls at the end, so that closing is quick when the server is gone. */
export const CLOSING = { timeout: 5_000, retries: 1 } as const;

/** Errors that will not go away by asking again. */
const REFUSALS = ["BAD_REQUEST", "PERMISSION_DENIED", "INVALID_TOKEN", "NOT_FOUND", "UNKNOWN_ROUTE", "UNSUPPORTED_OPERATION"] as const;

/**
 * Keeps a token, a lease or a certificate alive: renews it after about two thirds of its life,
 * and replaces it when the server grants no more time. All timers let the process end.
 */
export class Keeper {
  readonly #actions: KeeperActions;
  readonly #controller = new AbortController();
  #full = 0;
  #first = true;
  #failures = 0;
  #expired = false;
  #cancel: (() => void) | undefined;
  #running: { step: Step; done: Promise<void> } | undefined;
  /** Milliseconds since 1970, or undefined when it never ends. */
  expiresAt: number | undefined;

  constructor(first: Span, startedAt: number, actions: KeeperActions) {
    this.#actions = actions;
    this.#plan(first, startedAt, true);
  }

  get stopped(): boolean {
    return this.#controller.signal.aborted;
  }

  stop(): void {
    this.#cancel?.();
    this.#controller.abort(new DOMException("closed", "AbortError"));
  }

  /** Does a step now. Calls at the same time share one. Rejects with the error of the server. */
  async now(step: Step): Promise<void> {
    if (this.stopped) throw new VaultError("ABORTED", "This is closed already.");
    while (this.#running && this.#running.step !== step) await this.#running.done.catch(() => undefined);
    this.#running ??= { step, done: this.#step(step).finally(() => { this.#running = undefined; }) };
    return this.#running.done;
  }

  async #step(step: Step): Promise<void> {
    const startedAt = Date.now();
    const span = await this.#actions[step]!(this.#controller.signal);
    if (this.stopped) return;
    this.#failures = 0;
    this.#plan(span, startedAt, step === "replace" || (this.#first && this.#actions.ownTime === true));
    this.#first = step === "replace";
  }

  #plan(span: Span, startedAt: number, fresh: boolean): void {
    this.#cancel?.();
    this.#cancel = undefined;
    this.#expired = false;
    if (fresh) this.#full = span.duration;
    this.expiresAt = span.duration > 0 ? startedAt + span.duration * 1000 : undefined;
    const { renew, replace } = this.#actions;
    // Less time than at the start means that the longest life is near.
    const ending = span.duration < this.#full * 0.9;
    const step = renew && span.renewable && !(ending && replace) ? "renew" : replace ? "replace" : undefined;
    if (span.next === undefined && this.expiresAt === undefined) return;
    if (step === undefined || (step === "renew" && ending && span.duration < Math.max(2, this.#full / 10))) {
      this.#cancel = later(this.expiresAt! - Date.now(), () => this.#end());
      return;
    }
    const wait = span.next ?? span.duration * 1000 * (0.6 + Math.random() * 0.1);
    this.#cancel = later(Math.max(wait, 100), () => void this.#attempt(step));
  }

  async #attempt(step: Step): Promise<void> {
    try {
      await this.now(step);
    } catch (error) {
      if (this.stopped) return;
      const refused = isVaultError(error, ...REFUSALS);
      if (step === "renew" && refused && this.#actions.replace) return this.#attempt("replace");
      this.#actions.failed(error);
      if (this.stopped) return;
      if (step === "renew" && refused) {
        // It lives on until its time is over, unless the server has lost it.
        const gone = error.errors.some((text) => /not found|invalid|expired/i.test(text));
        this.#cancel = later(gone ? 0 : this.expiresAt! - Date.now(), () => this.#end());
        return;
      }
      const left = (this.expiresAt ?? Infinity) - Date.now();
      if (left <= 0 && !this.#expired) {
        this.#expired = true;
        this.#actions.expired();
        if (!this.#actions.replace) return this.stop();
      }
      const wait = backoff(++this.#failures, 1000, refused ? 300_000 : 30_000);
      this.#cancel = later(left > 0 ? Math.min(wait, Math.max(left / 2, 500)) : wait, () => void this.#attempt(step));
    }
  }

  #end(): void {
    this.stop();
    this.#actions.expired();
  }
}
