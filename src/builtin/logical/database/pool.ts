import { ConnectionError } from "./stream.ts";

/** What a pool needs to know of a connection. */
export interface Poolable {
  /** False once the connection can't be used again. */
  readonly usable: boolean;
  ping(): Promise<void>;
  hold(busy: boolean): void;
  close(): void;
}

export interface PoolLimits {
  /** Zero or less puts no limit of the operator, and ours applies. */
  readonly maxOpen: number;
  readonly maxIdle: number;
  /** Milliseconds a connection may be used in total. Zero means forever. */
  readonly lifetime: number;
}

const DEFAULT_OPEN = 4;
/** Even without a limit there is one, so that a rush of requests can't use up the database. */
const MOST_OPEN = 100;
const WAIT_MS = 30_000;

/** Reads the three limits every SQL plugin knows, with their documented defaults. */
export function poolLimits(maxOpen: number, maxIdle: number, lifetime: number): PoolLimits {
  const open = maxOpen === 0 ? DEFAULT_OPEN : maxOpen < 0 ? MOST_OPEN : Math.min(maxOpen, MOST_OPEN);
  const idle = maxIdle === 0 ? open : Math.max(0, Math.min(maxIdle, open));
  return { maxOpen: open, maxIdle: idle, lifetime: Math.max(0, lifetime) };
}

/** Keeps a few connections open and lends them out one user at a time. */
export class Pool<C extends Poolable> {
  readonly #connect: () => Promise<C>;
  readonly #limits: PoolLimits;
  readonly #idle: { client: C; born: number }[] = [];
  readonly #queue: { go: () => void; fail: (error: Error) => void }[] = [];
  #open = 0;
  #closed = false;

  constructor(connect: () => Promise<C>, limits: PoolLimits) {
    this.#connect = connect;
    this.#limits = limits;
  }

  /** Runs work on a connection of its own. */
  async use<T>(work: (client: C) => Promise<T>): Promise<T> {
    await this.#slot();
    let lent: { client: C; born: number } | undefined;
    try {
      lent = await this.#take();
      return await work(lent.client);
    } finally {
      this.#giveBack(lent);
    }
  }

  async #slot(): Promise<void> {
    if (this.#closed) throw new ConnectionError("sql: database is closed");
    if (this.#open < this.#limits.maxOpen) {
      this.#open++;
      return;
    }
    await new Promise<void>((resolve, reject) => {
      const entry = {
        go: () => {
          clearTimeout(timer);
          resolve();
        },
        fail: (error: Error) => {
          clearTimeout(timer);
          reject(error);
        },
      };
      const timer = setTimeout(() => {
        this.#queue.splice(this.#queue.indexOf(entry), 1);
        reject(new ConnectionError("timed out waiting for a free connection to the database"));
      }, WAIT_MS);
      this.#queue.push(entry);
    });
  }

  async #take(): Promise<{ client: C; born: number }> {
    for (let kept = this.#idle.pop(); kept; kept = this.#idle.pop()) {
      kept.client.hold(true);
      if (this.#fresh(kept)) {
        try {
          // The other side may have hung up long ago. Better to find out before a statement runs.
          await kept.client.ping();
          return kept;
        } catch {
          // Try the next one.
        }
      }
      kept.client.close();
    }
    return { client: await this.#connect(), born: Date.now() };
  }

  #fresh(kept: { client: C; born: number }): boolean {
    return kept.client.usable && (this.#limits.lifetime === 0 || Date.now() - kept.born < this.#limits.lifetime);
  }

  #giveBack(lent: { client: C; born: number } | undefined): void {
    if (lent) {
      if (!this.#closed && this.#fresh(lent) && this.#idle.length < this.#limits.maxIdle) {
        lent.client.hold(false);
        this.#idle.push(lent);
      } else lent.client.close();
    }
    const next = this.#queue.shift();
    if (next) next.go();
    else this.#open--;
  }

  /** Closes what is idle. Connections in use are closed when their work is done. */
  close(): void {
    this.#closed = true;
    for (const { client } of this.#idle.splice(0)) client.close();
    for (const waiting of this.#queue.splice(0)) waiting.fail(new ConnectionError("sql: database is closed"));
  }
}
