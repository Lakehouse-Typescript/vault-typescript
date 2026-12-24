/** Works through the challenges that clients said are ready. What is left to do survives a restart. */
import type { BackendConfig } from "../../../../core/types.ts";
import { errorMessage } from "../../../../util/errors.ts";
import type { AcmeConfig } from "./config.ts";
import { AcmeError, problemBody, refuse, refuseWith } from "./errors.ts";
import type { AcmeStore, Authorization, ChallengeType, PendingChallenge } from "./store.ts";
import { validate } from "./validate.ts";

const MOST_ATTEMPTS = 7;
const MOST_AT_ONCE = 16;
const MOST_WAITING = 10_000;
/** The pause grows by this much after each attempt. */
const PAUSE_MS = 5000;

const HINT = "this may occur if the validation target was misconfigured: check that challenge responses are available at the required locations and retry.";

export class ChallengeRunner {
  readonly #config: BackendConfig;
  readonly #store: AcmeStore;
  readonly #settings: () => Promise<AcmeConfig>;
  readonly #waiting = new Map<string, NodeJS.Timeout>();
  readonly #ready: PendingChallenge[] = [];
  #running = 0;
  #closed = false;
  #loaded = false;

  constructor(config: BackendConfig, store: AcmeStore, settings: () => Promise<AcmeConfig>) {
    this.#config = config;
    this.#store = store;
    this.#settings = settings;
  }

  close(): void {
    this.#closed = true;
    for (const timer of this.#waiting.values()) clearTimeout(timer);
    this.#waiting.clear();
    this.#ready.length = 0;
  }

  /** Takes up what was left over from before a restart. */
  async resume(): Promise<void> {
    if (this.#loaded) return;
    this.#loaded = true;
    for (const one of await this.#store.pendingChallenges()) if (!this.#waiting.has(one.authorization)) this.#enqueue(one);
  }

  /** Marks a challenge as ready to be looked at. */
  async accept(id: string, type: ChallengeType, account: string, thumbprint: string): Promise<Authorization> {
    await this.resume();
    return this.#store.locks.run(id, async () => {
      const authorization = await this.#store.authorization(id);
      if (!authorization) throw refuse("malformed", "failed to load authorization: authorization does not exist");
      const fail = (why: string): AcmeError => new AcmeError("malformed", `error submitting challenge for validation: The request message was malformed: ${why}`);
      const chosen = authorization.challenges.find((one) => one.type === type)!;
      if (authorization.status !== "pending") throw fail(`cannot accept already validated authorization ${id} (${authorization.status})`);
      if (chosen.status === "processing") return authorization;
      const other = authorization.challenges.find((one) => one !== chosen && one.status !== "pending");
      if (other) throw fail(`only a single challenge within an authorization can be accepted (${other.type}) in status ${other.status}`);
      if (chosen.status !== "pending") throw fail(`challenge is in invalid state (${chosen.status}) in authorization ${id}`);
      if (this.#waiting.size + this.#ready.length >= MOST_WAITING) throw refuseWith("rateLimited", "too many challenges are waiting for their validation");
      chosen.status = "processing";
      const pending: PendingChallenge = { authorization: id, account, type, thumbprint, attempts: 0 };
      await this.#store.saveAuthorization(authorization, pending);
      this.#enqueue(pending);
      return authorization;
    });
  }

  #enqueue(pending: PendingChallenge): void {
    if (this.#closed) return;
    this.#ready.push(pending);
    this.#pump();
  }

  #pump(): void {
    while (this.#running < MOST_AT_ONCE) {
      const next = this.#ready.shift();
      if (!next) return;
      this.#running++;
      void this.#attempt(next).catch((error: unknown) => {
        // The storage is in trouble. The challenge itself is still open.
        this.#config.logger.warn("an ACME validation failed", { authorization: next.authorization, error: errorMessage(error) });
        this.#later(next, PAUSE_MS);
      }).finally(() => {
        this.#running--;
        this.#pump();
      });
    }
  }

  async #attempt(pending: PendingChallenge): Promise<void> {
    const before = await this.#store.authorization(pending.authorization);
    const challenge = before?.challenges.find((one) => one.type === pending.type);
    if (!before || !challenge || challenge.status !== "processing") return;
    const settings = await this.#settings();
    let problem: AcmeError | undefined;
    try {
      if (Date.parse(before.expires) < Date.now()) throw refuseWith("malformed", "the authorization has expired");
      await validate(pending.type, { identifier: before.identifier, token: challenge.token, thumbprint: pending.thumbprint }, settings);
    } catch (error) {
      problem = error instanceof AcmeError ? error : refuseWith("serverInternal", errorMessage(error));
    }
    if (!this.#closed) await this.#record(pending, problem);
  }

  async #record(pending: PendingChallenge, problem: AcmeError | undefined): Promise<void> {
    const { authorization: id, type } = pending;
    const attempts = pending.attempts + 1;
    const again = await this.#store.locks.run(id, async () => {
      const authorization = await this.#store.authorization(id);
      const challenge = authorization?.challenges.find((one) => one.type === type);
      if (!authorization || challenge?.status !== "processing") return false;
      if (!problem) {
        Object.assign(challenge, { status: "valid", validated: now(), error: null });
        authorization.status = "valid";
      } else {
        const text = `error validating ${type} challenge ${id}-${type}: ${problem.message}; ${HINT}`;
        challenge.error = { status: 400, subproblems: [], ...problemBody(refuseWith("incorrectResponse", text)) };
        if (attempts >= MOST_ATTEMPTS) challenge.status = authorization.status = "invalid";
      }
      const goesOn = authorization.status === "pending";
      await this.#store.saveAuthorization(authorization, goesOn ? { ...pending, attempts } : null);
      return goesOn;
    });
    if (again) this.#later({ ...pending, attempts }, PAUSE_MS * attempts);
  }

  #later(pending: PendingChallenge, pause: number): void {
    if (this.#closed) return;
    const timer = setTimeout(() => {
      this.#waiting.delete(pending.authorization);
      this.#enqueue(pending);
    }, pause);
    timer.unref();
    this.#waiting.set(pending.authorization, timer);
  }
}

/** Time without fractions, as clients expect it in ACME. */
export const now = (): string => stamp(Date.now());
export const stamp = (ms: number): string => `${new Date(ms).toISOString().slice(0, 19)}Z`;
