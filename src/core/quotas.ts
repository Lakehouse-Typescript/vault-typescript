import type { Storage } from "../logical/storage.ts";
import { PathMatcher } from "../logical/framework.ts";
import { badRequest } from "../util/errors.ts";
import { quote } from "../util/quote.ts";

export interface RateLimitQuota {
  name: string;
  type: "rate-limit";
  /** Namespace path plus mount path plus the rest, or "" for everything. */
  path: string;
  role: string;
  rate: number;
  /** Seconds. */
  interval: number;
  block_interval: number;
  inheritable: boolean;
  group_by: string;
  secondary_rate: number;
}

export interface QuotaConfig {
  enable_rate_limit_audit_logging: boolean;
  enable_rate_limit_response_headers: boolean;
  rate_limit_exempt_paths: string[];
  absolute_rate_limit_exempt_paths: string[];
}

export const DEFAULT_EXEMPT = [
  "sys/generate-recovery-token/attempt", "sys/generate-recovery-token/update", "sys/generate-root/attempt", "sys/generate-root/update",
  "sys/health", "sys/seal-status", "sys/unseal",
];

interface Bucket {
  tokens: number;
  at: number;
  blockedUntil: number;
}

export interface QuotaCheck {
  allowed: boolean;
  quota?: RateLimitQuota;
  /** Whole seconds until a new try makes sense. */
  retryAfter?: number;
  limit?: number;
  remaining?: number;
  reset?: number;
}

/** Limits how many requests a client may send. */
export class QuotaManager {
  #quotas = new Map<string, RateLimitQuota>();
  readonly #buckets = new Map<string, Bucket>();
  #storage: Storage | undefined;
  #exempt = new PathMatcher(DEFAULT_EXEMPT);
  /** Whether settings were written at some time. */
  configured = false;
  config: QuotaConfig = { enable_rate_limit_audit_logging: false, enable_rate_limit_response_headers: false, rate_limit_exempt_paths: [], absolute_rate_limit_exempt_paths: [] };

  async load(storage: Storage): Promise<void> {
    this.unload();
    this.#storage = storage;
    const config = await storage.getJson<QuotaConfig>("quotas/config");
    this.configured = config !== undefined;
    this.#apply(config ?? { enable_rate_limit_audit_logging: false, enable_rate_limit_response_headers: false, rate_limit_exempt_paths: DEFAULT_EXEMPT, absolute_rate_limit_exempt_paths: [] });
    for (const key of await storage.list("quotas/rate-limit/")) {
      const quota = await storage.getJson<RateLimitQuota>(`quotas/rate-limit/${key}`);
      if (quota) this.#quotas.set(quota.name, quota);
    }
  }

  unload(): void {
    this.#quotas.clear();
    this.#buckets.clear();
    this.#storage = undefined;
  }

  #apply(config: QuotaConfig): void {
    this.config = config;
    this.#exempt = new PathMatcher([...config.rate_limit_exempt_paths, ...config.absolute_rate_limit_exempt_paths]);
  }

  async setConfig(config: QuotaConfig): Promise<void> {
    await this.#storage!.putJson("quotas/config", config);
    this.configured = true;
    this.#apply(config);
  }

  list(): string[] {
    return [...this.#quotas.keys()].sort();
  }

  get(name: string): RateLimitQuota | undefined {
    return this.#quotas.get(name);
  }

  get active(): boolean {
    return this.#quotas.size > 0;
  }

  hasRoleQuotas(): boolean {
    for (const quota of this.#quotas.values()) if (quota.role) return true;
    return false;
  }

  async set(quota: RateLimitQuota): Promise<void> {
    for (const other of this.#quotas.values()) {
      if (other.name !== quota.name && other.path === quota.path && other.role === quota.role) throw badRequest(`quota rule with similar properties exists under the name ${quote(other.name)}`);
    }
    await this.#storage!.putJson(`quotas/rate-limit/${quota.name}`, quota);
    this.#quotas.set(quota.name, quota);
    for (const key of this.#buckets.keys()) if (key.startsWith(`${quota.name}\0`)) this.#buckets.delete(key);
  }

  async delete(name: string): Promise<void> {
    await this.#storage!.delete(`quotas/rate-limit/${name}`);
    this.#quotas.delete(name);
  }

  /** The most specific rule for a request: role, exact path, longest path pattern, mount, namespace, everything. */
  #find(namespacePath: string, mount: string, path: string, role: string): RateLimitQuota | undefined {
    const full = namespacePath + path;
    const mountPath = namespacePath + mount;
    let best: RateLimitQuota | undefined;
    let score = -1;
    for (const quota of this.#quotas.values()) {
      let points: number;
      if (quota.path === "") points = 0;
      else if (quota.role) points = quota.path === mountPath && quota.role === role ? 5_000_000 : -1;
      else if (quota.path === mountPath) points = 2_000_000;
      else if (quota.path === full) points = 4_000_000;
      else if (quota.path.endsWith("*") && full.startsWith(quota.path.slice(0, -1))) points = 3_000_000 + quota.path.length;
      else if (quota.path === namespacePath) points = 1_000_000;
      else if (quota.inheritable && namespacePath.startsWith(quota.path)) points = quota.path.length;
      else points = -1;
      if (points > score) {
        score = points;
        best = quota;
      }
    }
    return score < 0 ? undefined : best;
  }

  check(request: { namespacePath: string; mount: string; path: string; role: string; address: string; entityId: string }): QuotaCheck {
    if (this.#quotas.size === 0 || this.#exempt.matches(request.namespacePath + request.path)) return { allowed: true };
    const quota = this.#find(request.namespacePath, request.mount, request.path, request.role);
    if (!quota) return { allowed: true };
    let group: string;
    let rate = quota.rate;
    switch (quota.group_by) {
      case "none": group = ""; break;
      case "entity_then_ip": group = request.entityId ? `e:${request.entityId}` : request.address; if (!request.entityId && quota.secondary_rate) rate = quota.secondary_rate; break;
      case "entity_then_none": group = request.entityId ? `e:${request.entityId}` : ""; if (!request.entityId && quota.secondary_rate) rate = quota.secondary_rate; break;
      default: group = request.address;
    }
    const id = `${quota.name}\0${group}`;
    const now = Date.now();
    let bucket = this.#buckets.get(id);
    if (!bucket) {
      if (this.#buckets.size > 100_000) this.#sweep(now);
      bucket = { tokens: Math.ceil(rate), at: now, blockedUntil: 0 };
      this.#buckets.set(id, bucket);
    }
    const interval = quota.interval * 1000;
    // A window that starts with the first request, so the full rate is there again after one interval.
    if (now - bucket.at >= interval) {
      bucket.tokens = Math.ceil(rate);
      bucket.at = now;
    }
    const reset = Math.ceil((bucket.at + interval - now) / 1000);
    if (bucket.blockedUntil > now) return { allowed: false, quota, limit: Math.ceil(rate), remaining: 0, retryAfter: Math.ceil((bucket.blockedUntil - now) / 1000), reset };
    if (bucket.tokens < 1) {
      if (quota.block_interval > 0) bucket.blockedUntil = now + quota.block_interval * 1000;
      return { allowed: false, quota, limit: Math.ceil(rate), remaining: 0, retryAfter: quota.block_interval || Math.max(1, reset), reset };
    }
    bucket.tokens -= 1;
    return { allowed: true, quota, limit: Math.ceil(rate), remaining: Math.floor(bucket.tokens), reset };
  }

  #sweep(now: number): void {
    const longest = Math.max(1, ...[...this.#quotas.values()].map((q) => Math.max(q.interval, q.block_interval))) * 1000;
    for (const [key, bucket] of this.#buckets) if (now - bucket.at > longest && bucket.blockedUntil < now) this.#buckets.delete(key);
  }
}
