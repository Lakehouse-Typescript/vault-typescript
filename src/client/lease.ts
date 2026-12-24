import type { VaultConnection } from "./connection.ts";
import { Emitter } from "./emitter.ts";
import { VaultError, invalidArgument, isVaultError } from "./errors.ts";
import { CLOSING, Keeper, type Span } from "./keeper.ts";
import type { Duration, Lease } from "./types.ts";
import { stringify } from "./wire.ts";

async function renewLease(vault: VaultConnection, id: string, increment: Duration | undefined, signal: AbortSignal): Promise<Lease> {
  const { lease } = await vault.request("POST", "sys/leases/renew", { body: { lease_id: id, increment }, idempotent: true, signal });
  if (!lease) throw new VaultError("INVALID_RESPONSE", "sys/leases/renew: the server sent no lease back");
  return lease;
}

/** Ends leases and returns what went wrong. Without the right to do so they end together with the token, or in their own time. */
async function revokeLeases(vault: VaultConnection, ids: readonly string[]): Promise<unknown[]> {
  const results = await Promise.allSettled(ids.map((id) => vault.request("POST", "sys/leases/revoke", { body: { lease_id: id }, idempotent: true, ...CLOSING })));
  // Leases of an ended token are gone already.
  return results.flatMap((result) => result.status === "rejected" && !isVaultError(result.reason, "INVALID_TOKEN") ? [result.reason] : []);
}

/** How a lease is renewed and ended. */
export interface KeepOptions {
  /** Time to ask for at each renewal. The server decides in the end. */
  readonly increment?: Duration | undefined;
  /** Ends the lease when this closes. On by default. */
  readonly revokeOnClose?: boolean | undefined;
}

/** Events of a `LeaseHandle`. */
export interface LeaseEvents extends Record<string, unknown> {
  renewed: Lease;
  /** A renewal failed. It is tried again as long as the lease lives. */
  failed: unknown;
  /** The lease has ended. */
  expired: undefined;
}

/**
 * Keeps one lease alive as long as the server allows. Get it with `vault.keepLease()`.
 *
 * @example
 * ```ts
 * const user = await vault.database().createCredentials("app");
 * await using lease = vault.keepLease(user.lease);
 * lease.on("expired", () => console.log("time for a new user"));
 * ```
 */
export class LeaseHandle extends Emitter<LeaseEvents> implements AsyncDisposable {
  readonly id: string;
  readonly #vault: VaultConnection;
  readonly #keeper: Keeper;
  readonly #release: () => void;
  readonly #revoke: boolean;
  #lease: Lease;
  #closing: Promise<void> | undefined;

  /** @internal */
  constructor(vault: VaultConnection, lease: Lease, options: KeepOptions = {}) {
    super();
    if (!lease.id) throw invalidArgument("This secret has no lease to keep.");
    this.id = lease.id;
    this.#vault = vault;
    this.#lease = lease;
    this.#revoke = options.revokeOnClose ?? true;
    this.#keeper = new Keeper(lease, Date.now(), {
      ownTime: options.increment !== undefined,
      renew: async (signal) => {
        this.#lease = await renewLease(vault, this.id, options.increment, signal);
        this.emit("renewed", this.#lease);
        return this.#lease;
      },
      failed: (error) => this.emit("failed", error),
      expired: () => {
        this.#release();
        this.emit("expired", undefined);
      },
    });
    this.#release = vault.own(this);
  }

  /** Seconds that the last renewal gave. */
  get duration(): number {
    return this.#lease.duration;
  }

  get expiresAt(): Date | undefined {
    const at = this.#keeper.expiresAt;
    return at === undefined ? undefined : new Date(at);
  }

  /** Renews the lease now. */
  async renew(): Promise<Lease> {
    await this.#keeper.now("renew");
    return this.#lease;
  }

  /** Stops the renewal and ends the lease. If the server does not end it, the event `failed` says why. */
  close(): Promise<void> {
    return this.#closing ??= this.#close();
  }

  async #close(): Promise<void> {
    const ended = this.#keeper.stopped;
    this.#keeper.stop();
    this.#release();
    if (this.#revoke && !ended) for (const error of await revokeLeases(this.#vault, [this.id])) this.emit("failed", error);
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

/** How often to look, and what happens to leases. */
export interface WatchOptions extends KeepOptions {
  /** Milliseconds between two looks at a secret without a lease, such as one of the key/value engine. One minute by default. */
  readonly interval?: number | undefined;
  /** Stops the first read. */
  readonly signal?: AbortSignal | undefined;
}

/** Events of a `SecretWatcher`. */
export interface SecretEvents<T> extends Record<string, unknown> {
  /** There is a new secret. */
  change: T;
  renewed: Lease;
  /** A read or renewal failed. The old value stays, and the next try comes on its own. */
  failed: unknown;
  /** The secret has ended, and there is no new one yet. */
  expired: undefined;
}

/**
 * A secret that stays fresh. Leases are renewed and replaced in time, certificates are replaced before they end,
 * and other secrets are read again from time to time. Get it with `vault.watchSecret()`.
 *
 * @example
 * ```ts
 * await using user = await vault.watchSecret(() => vault.database().createCredentials("app"));
 * console.log(user.value.username);
 * user.on("change", (next) => console.log("now as", next.username));
 * ```
 */
export class SecretWatcher<T> extends Emitter<SecretEvents<T>> implements AsyncDisposable, AsyncIterable<T> {
  readonly #vault: VaultConnection;
  readonly #keeper: Keeper;
  readonly #release: (() => void)[];
  readonly #revoke: boolean;
  /** Leases to end at the close, with the time when they end on their own. */
  readonly #leases = new Map<string, number>();
  #value: T;
  readonly #waiting = new Set<() => void>();
  #version = 0;
  #closing: Promise<void> | undefined;

  /** @internal */
  constructor(vault: VaultConnection, first: T, startedAt: number, read: (signal: AbortSignal) => Promise<T>, options: WatchOptions) {
    super();
    this.#vault = vault;
    this.#value = first;
    this.#revoke = options.revokeOnClose ?? true;
    const interval = options.interval ?? 60_000;
    this.#remember(first);
    this.#keeper = new Keeper(lifeOf(first, interval), startedAt, {
      ownTime: options.increment !== undefined,
      renew: async (signal) => {
        const lease = await renewLease(vault, leaseOf(this.#value)!.id, options.increment, signal);
        this.#leases.set(lease.id, Date.now() + lease.duration * 1000);
        this.emit("renewed", lease);
        return lease;
      },
      replace: async (signal) => {
        const next = await read(signal);
        this.#remember(next);
        // A secret with a lease is new each time. Others may still be the same.
        if (leaseOf(next) || stringify(next) !== stringify(this.#value)) {
          this.#value = next;
          this.#version++;
          this.emit("change", next);
          for (const wake of this.#waiting) wake();
        }
        return lifeOf(next, interval);
      },
      failed: (error) => this.emit("failed", error),
      expired: () => this.emit("expired", undefined),
    });
    // Leases end together with the token that made them, so a new token means new secrets.
    this.#release = [vault.own(this), vault.onTokenChange(() => {
      if (leaseOf(this.#value)) this.refresh().catch((error: unknown) => this.emit("failed", error));
    })];
  }

  /** The current secret. */
  get value(): T {
    return this.#value;
  }

  /** When the current secret ends, or undefined when it has no end. */
  get expiresAt(): Date | undefined {
    const at = this.#keeper.expiresAt;
    return at === undefined ? undefined : new Date(at);
  }

  /** Reads a new secret now. */
  async refresh(): Promise<T> {
    await this.#keeper.now("replace");
    return this.#value;
  }

  #remember(value: T): void {
    const lease = leaseOf(value);
    const now = Date.now();
    for (const [id, until] of this.#leases) if (until < now) this.#leases.delete(id);
    if (lease) this.#leases.set(lease.id, now + lease.duration * 1000);
  }

  /** The current secret, and then each new one until the watcher closes. */
  async *[Symbol.asyncIterator](): AsyncGenerator<T, void, undefined> {
    for (let seen = -1; !this.#closing;) {
      if (seen !== this.#version) {
        seen = this.#version;
        yield this.#value;
        continue;
      }
      const { promise, resolve } = Promise.withResolvers<void>();
      this.#waiting.add(resolve);
      // The other timers let the process end. A loop that waits keeps it alive.
      const hold = setInterval(() => undefined, 2 ** 30);
      await promise;
      clearInterval(hold);
      this.#waiting.delete(resolve);
    }
  }

  /** Stops watching and ends the leases of the secrets it got. If the server does not end one, the event `failed` says why. */
  close(): Promise<void> {
    return this.#closing ??= this.#close();
  }

  async #close(): Promise<void> {
    this.#keeper.stop();
    for (const release of this.#release) release();
    for (const wake of this.#waiting) wake();
    if (!this.#revoke) return;
    const alive = [...this.#leases].filter(([, until]) => until > Date.now()).map(([id]) => id);
    for (const error of await revokeLeases(this.#vault, alive)) this.emit("failed", error);
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

function leaseOf(value: unknown): Lease | undefined {
  const lease = (value as { lease?: Lease } | null | undefined)?.lease;
  return lease?.id ? lease : undefined;
}

/** How long a secret lasts, from its lease, its end or its next rotation. */
function lifeOf(value: unknown, interval: number): Span {
  const lease = leaseOf(value);
  if (lease) return lease;
  const { expiration, ttl, lastVaultRotation } = (value ?? {}) as { expiration?: unknown; ttl?: unknown; lastVaultRotation?: unknown };
  if (typeof expiration === "number") return { duration: Math.max(1, expiration - Date.now() / 1000), renewable: false };
  // The server changes this password itself, so the best time to look is right after that.
  if (typeof ttl === "number" && lastVaultRotation !== undefined) return { duration: 0, renewable: false, next: ttl * 1000 + 500 };
  return { duration: 0, renewable: false, next: interval };
}
