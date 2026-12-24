import type { Storage } from "../logical/storage.ts";
import type { AuthAlias } from "../logical/types.ts";
import { formatDurationShort as shortTtl, formatTimeNs, nowNs } from "../util/duration.ts";
import { LogicalError, badRequest, internalError, errorMessage } from "../util/errors.ts";
import type { Logger } from "../util/logger.ts";
import { base62, sha256Hex } from "../util/random.ts";
import { KeyedMutex, sleep } from "../util/sync.ts";
import { quote } from "../util/quote.ts";

const MAX_ATTEMPTS = 6;
const WORKERS = 64;
/** setTimeout can't wait longer than this. */
const MAX_TIMER = 2_000_000_000;

export interface Lease {
  id: string;
  namespaceId: string;
  /** Request path that made it, with the mount, without the namespace. */
  path: string;
  mountAccessor: string;
  /** Milliseconds since 1970. */
  issueTime: number;
  issueTimeText: string;
  /** Zero means it never ends. */
  expireTime: number;
  expireTimeText: string;
  lastRenewal: string | undefined;
  /** Seconds. */
  ttl: number;
  maxTtl: number;
  renewable: boolean;
  /** Token that asked for it. */
  tokenHash: string;
  secret?: { type: string; internalData: Record<string, unknown> };
  /** Set for the lease of a login or created token. */
  auth?: {
    tokenHash: string;
    internalData: Record<string, unknown>;
    displayName: string;
    policies: string[];
    tokenPolicies: string[];
    metadata: Record<string, string> | undefined;
    period: number;
    explicitMaxTtl: number;
    /** How often the token could be used at first. */
    numUses?: number;
    entityId: string;
    alias: AuthAlias | undefined;
  };
  /** Set once all attempts to revoke it failed. */
  revokeError?: string;
}

export interface LeaseHooks {
  storage(namespaceId: string): Storage | undefined;
  /** Takes back the secret or token behind a lease. Has to throw when that failed. */
  revoke(lease: Lease): Promise<void>;
}

/** Keeps track of everything that ends some day. */
export class LeaseManager {
  readonly #hooks: LeaseHooks;
  readonly #log: Logger;
  readonly #leases = new Map<string, Lease>();
  readonly #byToken = new Map<string, Set<string>>();
  readonly #byAuth = new Map<string, string>();
  readonly #locks = new KeyedMutex();
  readonly #attempts = new Map<string, number>();
  readonly #queue: string[] = [];
  readonly #queued = new Set<string>();
  readonly #heap = new ExpiryHeap();
  #running = 0;
  #timer: NodeJS.Timeout | undefined;
  #stop: AbortController | undefined;
  loaded = false;

  constructor(hooks: LeaseHooks, log: Logger) {
    this.#hooks = hooks;
    this.#log = log;
  }

  /** Number of leases that could not be revoked. */
  get irrevocable(): number {
    let count = 0;
    for (const lease of this.all()) if (lease.revokeError) count++;
    return count;
  }

  get size(): number {
    return this.#leases.size;
  }

  start(): void {
    this.#stop = new AbortController();
  }

  /** Brings the leases of one namespace into memory and starts their clocks. */
  async load(namespaceId: string): Promise<void> {
    const storage = this.#hooks.storage(namespaceId)?.view("expire/");
    if (!storage) return;
    const keys = await storage.list("id/");
    for (let i = 0; i < keys.length; i += 256) {
      const batch = await Promise.all(keys.slice(i, i + 256).map((key) => storage.getJson<Lease>(`id/${key}`)));
      for (const lease of batch) if (lease) this.#track(lease);
    }
    this.#schedule();
  }

  /** Forgets everything without revoking, when the server seals or steps down. */
  stop(): void {
    this.#stop?.abort();
    clearTimeout(this.#timer);
    this.#leases.clear();
    this.#byToken.clear();
    this.#byAuth.clear();
    this.#attempts.clear();
    this.#queue.length = 0;
    this.#queued.clear();
    this.#heap.clear();
    this.loaded = false;
  }

  #track(lease: Lease): void {
    this.#leases.set(lease.id, lease);
    if (lease.auth) this.#byAuth.set(lease.auth.tokenHash, lease.id);
    if (lease.tokenHash) {
      let set = this.#byToken.get(lease.tokenHash);
      if (!set) this.#byToken.set(lease.tokenHash, (set = new Set()));
      set.add(lease.id);
    }
    if (lease.expireTime > 0 && !lease.revokeError) this.#heap.push(lease.expireTime, lease.id);
  }

  #forget(lease: Lease): void {
    this.#leases.delete(lease.id);
    this.#attempts.delete(lease.id);
    if (lease.auth && this.#byAuth.get(lease.auth.tokenHash) === lease.id) this.#byAuth.delete(lease.auth.tokenHash);
    const set = this.#byToken.get(lease.tokenHash);
    set?.delete(lease.id);
    if (set?.size === 0) this.#byToken.delete(lease.tokenHash);
  }

  #key(id: string): string {
    return `id/${sha256Hex(id)}`;
  }

  async #save(lease: Lease): Promise<void> {
    const storage = this.#hooks.storage(lease.namespaceId);
    if (!storage) throw new Error("namespace not found");
    await storage.view("expire/").putJson(this.#key(lease.id), lease);
  }

  /** Stores a new lease. The id is the path plus a random part, or the hash of a token. */
  async register(spec: Omit<Lease, "id" | "issueTime" | "issueTimeText" | "expireTime" | "expireTimeText" | "lastRenewal"> & { idSuffix?: string }): Promise<Lease> {
    const { idSuffix, ...fields } = spec;
    const suffix = idSuffix ?? base62(24) + (spec.namespaceId === "root" ? "" : `.${spec.namespaceId}`);
    const now = nowNs();
    const issueTime = Number(now / 1_000_000n);
    const lease: Lease = {
      ...fields,
      id: `${spec.path}${spec.path.endsWith("/") ? "" : "/"}${suffix}`,
      issueTime,
      // A moment after the time that the end counts from. Terraform takes the difference and expects less than the whole TTL.
      issueTimeText: formatTimeNs(now + 1000n),
      expireTime: spec.ttl > 0 ? issueTime + spec.ttl * 1000 : 0,
      expireTimeText: spec.ttl > 0 ? formatTimeNs(now + BigInt(spec.ttl) * 1_000_000_000n) : "",
      lastRenewal: undefined,
    };
    await this.#save(lease);
    this.#track(lease);
    this.#schedule();
    return lease;
  }

  get(id: string): Lease | undefined {
    return this.#leases.get(id);
  }

  forToken(tokenHash: string): Lease | undefined {
    const id = this.#byAuth.get(tokenHash);
    return id === undefined ? undefined : this.#leases.get(id);
  }

  all(): IterableIterator<Lease> {
    return this.#leases.values();
  }

  /** Moves the end of a lease. `ttl` is in seconds from now. */
  async extend(lease: Lease, ttl: number, change?: (lease: Lease) => void): Promise<Lease> {
    return this.#locks.run(lease.id, async () => {
      const current = this.#leases.get(lease.id);
      if (!current || current.revokeError) throw badRequest("lease not found");
      const now = nowNs();
      const next: Lease = { ...current, ttl, expireTime: ttl > 0 ? Number(now / 1_000_000n) + ttl * 1000 : 0, expireTimeText: ttl > 0 ? formatTimeNs(now + BigInt(ttl) * 1_000_000_000n) : "", lastRenewal: formatTimeNs(now) };
      change?.(next);
      await this.#save(next);
      this.#leases.set(next.id, next);
      if (next.expireTime > 0) this.#heap.push(next.expireTime, next.id);
      this.#schedule();
      return next;
    });
  }

  /** Revokes one lease now. With `force`, the lease goes away even when the engine can't take back the secret. */
  async revoke(id: string, options: { force?: boolean } = {}): Promise<void> {
    await this.#locks.run(id, async () => {
      const lease = this.#leases.get(id);
      if (!lease) return;
      try {
        await this.#hooks.revoke(lease);
      } catch (error) {
        if (!options.force) throw error;
        this.#log.warn("lease was dropped although revoking it failed", { lease_id: id, error: errorMessage(error) });
      }
      await this.#hooks.storage(lease.namespaceId)?.view("expire/").delete(this.#key(id));
      this.#forget(lease);
    });
  }

  /** Deletes the bookkeeping of a lease whose token is already gone. */
  async drop(id: string): Promise<void> {
    const lease = this.#leases.get(id);
    if (!lease) return;
    await this.#hooks.storage(lease.namespaceId)?.view("expire/").delete(this.#key(id));
    this.#forget(lease);
  }

  /** Queues a lease to be revoked in the background, with retries. */
  revokeSoon(id: string): void {
    if (!this.#leases.has(id) || this.#queued.has(id)) return;
    this.#queued.add(id);
    this.#queue.push(id);
    this.#pump();
  }

  /** Leases a token asked for, without the lease of the token itself. */
  ofToken(tokenHash: string): Lease[] {
    return [...(this.#byToken.get(tokenHash) ?? [])].map((id) => this.#leases.get(id)!).filter((lease) => lease && !lease.auth);
  }

  /** Leases in a folder. "aws/cre" covers "aws/cre/x" and never "aws/creds/x". A whole id finds its own lease. */
  withPrefix(namespaceId: string, prefix: string): Lease[] {
    const folder = prefix === "" || prefix.endsWith("/") ? prefix : `${prefix}/`;
    const found: Lease[] = [];
    for (const lease of this.#leases.values()) if (lease.namespaceId === namespaceId && (lease.id.startsWith(folder) || lease.id === prefix)) found.push(lease);
    return found;
  }

  /** Children of a prefix, folders with "/" at the end. */
  list(namespaceId: string, prefix: string): string[] {
    const names = new Set<string>();
    for (const lease of this.#leases.values()) {
      if (lease.namespaceId !== namespaceId || !lease.id.startsWith(prefix)) continue;
      const rest = lease.id.slice(prefix.length);
      const slash = rest.indexOf("/");
      if (rest) names.add(slash < 0 ? rest : rest.slice(0, slash + 1));
    }
    return [...names].sort();
  }

  async revokePrefix(namespaceId: string, prefix: string, options: { force?: boolean; sync?: boolean } = {}): Promise<void> {
    const leases = this.withPrefix(namespaceId, prefix);
    const failures: string[] = [];
    let index = 0;
    const worker = async (): Promise<void> => {
      while (index < leases.length) {
        const lease = leases[index++]!;
        try {
          await this.revoke(lease.id, options);
        } catch (error) {
          failures.push(`failed to revoke ${quote(lease.id)} (${failures.length + 1} / ${leases.length}): ${errorMessage(error)}`);
        }
      }
    };
    await Promise.all(Array.from({ length: Math.min(WORKERS, leases.length) }, worker));
    if (failures.length > 0) throw new LogicalError(400, failures.slice(0, 20));
  }

  #schedule(): void {
    clearTimeout(this.#timer);
    if (!this.#stop || this.#stop.signal.aborted) return;
    const next = this.#heap.peek();
    if (next === undefined) return;
    this.#timer = setTimeout(() => this.#expire(), Math.min(Math.max(0, next - Date.now()), MAX_TIMER));
    this.#timer.unref();
  }

  #expire(): void {
    const now = Date.now();
    for (let id = this.#heap.popDue(now); id !== undefined; id = this.#heap.popDue(now)) {
      const lease = this.#leases.get(id);
      // The heap keeps old times after a renewal; only the current one counts.
      if (lease && !lease.revokeError && lease.expireTime > 0 && lease.expireTime <= now) this.revokeSoon(id);
    }
    this.#schedule();
  }

  #pump(): void {
    while (this.#running < WORKERS && this.#queue.length > 0) {
      const id = this.#queue.shift()!;
      this.#running++;
      void this.#work(id).finally(() => {
        this.#running--;
        this.#pump();
      });
    }
  }

  async #work(id: string): Promise<void> {
    const stop = this.#stop;
    if (!stop || stop.signal.aborted) return;
    this.#queued.delete(id);
    try {
      await this.revoke(id);
    } catch (error) {
      if (stop.signal.aborted) return;
      const attempt = (this.#attempts.get(id) ?? 0) + 1;
      this.#attempts.set(id, attempt);
      const message = errorMessage(error);
      if (attempt >= MAX_ATTEMPTS) {
        const lease = this.#leases.get(id);
        if (!lease) return;
        lease.revokeError = message.slice(0, 1000);
        this.#log.error("lease can't be revoked and is given up", { lease_id: id, error: message });
        await this.#save(lease).catch(() => undefined);
        return;
      }
      this.#log.warn("failed to revoke lease, trying again", { lease_id: id, attempt, error: message });
      const delay = 10_000 * 2 ** (attempt - 1);
      void sleep(delay + Math.random() * delay * 0.25, stop.signal).then(() => {
        if (!stop.signal.aborted) this.revokeSoon(id);
      });
    }
  }
}

/** Binary heap of times. */
class ExpiryHeap {
  #items: { at: number; id: string }[] = [];

  clear(): void {
    this.#items = [];
  }

  peek(): number | undefined {
    return this.#items[0]?.at;
  }

  push(at: number, id: string): void {
    const items = this.#items;
    items.push({ at, id });
    let i = items.length - 1;
    while (i > 0) {
      const up = (i - 1) >> 1;
      if (items[up]!.at <= items[i]!.at) break;
      [items[up], items[i]] = [items[i]!, items[up]!];
      i = up;
    }
  }

  popDue(now: number): string | undefined {
    const items = this.#items;
    const top = items[0];
    if (!top || top.at > now) return undefined;
    const last = items.pop()!;
    if (items.length > 0) {
      items[0] = last;
      let i = 0;
      for (;;) {
        const left = 2 * i + 1;
        const right = left + 1;
        let least = i;
        if (left < items.length && items[left]!.at < items[least]!.at) least = left;
        if (right < items.length && items[right]!.at < items[least]!.at) least = right;
        if (least === i) break;
        [items[least], items[i]] = [items[i]!, items[least]!];
        i = least;
      }
    }
    return top.id;
  }
}

export interface TtlInput {
  /** What the engine or the client asks for. */
  ttl: number;
  /** Upper limit of the engine; zero for none. */
  maxTtl: number;
  period: number;
  explicitMaxTtl: number;
  /** Limits of the mount. */
  mountDefault: number;
  mountMax: number;
  /** Seconds since the lease was issued; zero for a new one. */
  age: number;
  increment?: number | undefined;
}

/** Works out how long a lease may live from now, and says so when the wish was cut. */
export function effectiveTtl(input: TtlInput): { ttl: number; warnings: string[] } {
  const { mountMax, period, explicitMaxTtl, age } = input;
  const warnings: string[] = [];
  const max = input.maxTtl > 0 ? Math.min(mountMax, input.maxTtl) : mountMax;
  const cut = (what: "period" | "TTL", wanted: number, limit: number): number => {
    if (wanted <= limit) return wanted;
    warnings.push(`${what} of "${shortTtl(wanted)}" exceeded the effective max_ttl of "${shortTtl(limit)}"; ${what} value is capped accordingly`);
    return limit;
  };
  const past = explicitMaxTtl > 0 ? explicitMaxTtl - age : Infinity;
  let ttl: number;
  if (period > 0) {
    // Periodic tokens start over with every renewal and only end at an explicit limit.
    ttl = cut("period", period, explicitMaxTtl > 0 ? Math.min(max, explicitMaxTtl) : max);
    if (past > 0) ttl = cut("TTL", ttl, past);
  } else ttl = cut("TTL", input.increment && input.increment > 0 ? input.increment : input.ttl > 0 ? input.ttl : input.mountDefault, Math.min(max - age, past));
  if (ttl <= 0 || past <= 0) throw internalError("past the max TTL, cannot renew");
  return { ttl: Math.max(0, Math.floor(ttl)), warnings };
}
