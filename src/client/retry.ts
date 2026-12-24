/** What to do after a try that brought no result. */
export type Verdict =
  /** Try again after a wait. */
  | "wait"
  /** Try again on another address at once, or after a wait when none is left. */
  | "hop"
  /** Try again on another address only. Waiting would not help. */
  | "elsewhere"
  | "stop";

/** How a try ended. */
export interface Outcome {
  /** HTTP status, or undefined when no answer came. */
  readonly status: number | undefined;
  readonly errors: readonly string[];
  /** True when the call surely never reached a server. */
  readonly neverSent: boolean;
  /** True when doing the call twice has the same effect as once. */
  readonly idempotent: boolean;
}

/** Decides about another try. A write that may have happened is never repeated. */
export function judge(outcome: Outcome): Verdict {
  const { status, errors, neverSent, idempotent } = outcome;
  const says = (part: string): boolean => errors.some((text) => text.toLowerCase().includes(part));
  if (status === undefined) return neverSent || idempotent ? "hop" : "stop";
  // The server refuses these before it does any work.
  if (status === 429 || status === 412) return "wait";
  if (status === 503 && (says("is sealed") || says("not initialized"))) return "elsewhere";
  if (status === 500 && says("local node not active but active cluster node not found")) return "hop";
  if (status === 502 || status === 503 || status === 504) return idempotent ? "hop" : "stop";
  return "stop";
}

/** Seconds from a Retry-After header, which holds a number or a date. */
export function retryAfterSeconds(value: string | undefined, now = Date.now()): number | undefined {
  if (value === undefined || value.trim() === "") return undefined;
  const seconds = Number(value);
  if (Number.isFinite(seconds)) return Math.max(0, seconds);
  const date = Date.parse(value);
  return Number.isNaN(date) ? undefined : Math.max(0, Math.ceil((date - now) / 1000));
}
