import { randomBytes } from "node:crypto";
import type { Barrier } from "../barrier/barrier.ts";
import type { Storage } from "../logical/storage.ts";
import { nowRfc3339 } from "../util/duration.ts";
import { LogicalError, badRequest, multiError } from "../util/errors.ts";
import { LruCache } from "../util/lru.ts";
import { base62, hmacSha256Hex, uuid } from "../util/random.ts";
import { KeyedMutex } from "../util/sync.ts";
import type { NamespaceRecord, TokenEntry } from "./types.ts";

export const SERVICE_PREFIX = "hvs.";
export const BATCH_PREFIX = "hvb.";
export const RECOVERY_PREFIX = "hvr.";
const BATCH_PATH = "sys/token/batch";

export interface NewToken {
  /** Fixed token text, for the root token of a dev server or a caller with sudo. */
  id?: string | undefined;
  parent?: string;
  policies: string[];
  path: string;
  meta?: Record<string, string> | null | undefined;
  displayName: string;
  numUses?: number;
  ttl: number;
  explicitMaxTtl?: number;
  period?: number;
  role?: string;
  type?: "service" | "batch";
  entityId?: string;
  boundCidrs?: string[];
  namespace: NamespaceRecord;
  noIdentityPolicies?: boolean;
  inlinePolicy?: string;
  internalMeta?: Record<string, string>;
}

export interface TokenHooks {
  storage(namespaceId: string): Storage | undefined;
  /** Ends the leases a token holds and its own lease. */
  revokeLeases(entry: TokenEntry): Promise<void>;
  /** True once the time of a token is over. Taking it away may last longer. */
  isOver(entry: TokenEntry): boolean;
  /** Deletes the private storage of a token. */
  clearCubbyhole(entry: TokenEntry): Promise<void>;
}

/** Creates, finds and revokes tokens. Only keyed hashes of tokens reach the storage. */
export class TokenStore {
  readonly #barrier: Barrier;
  readonly #hooks: TokenHooks;
  readonly #locks = new KeyedMutex();
  readonly #cache = new LruCache<string, TokenEntry>(20_000);
  #salt = "";

  constructor(barrier: Barrier, hooks: TokenHooks) {
    this.#barrier = barrier;
    this.#hooks = hooks;
  }

  async load(root: Storage): Promise<void> {
    const saved = await root.get("token/salt");
    if (saved) this.#salt = saved.toString();
    else {
      this.#salt = randomBytes(32).toString("hex");
      await root.put("token/salt", this.#salt);
    }
  }

  unload(): void {
    this.#salt = "";
    this.#cache.clear();
  }

  hash(token: string): string {
    if (!this.#salt) throw new Error("token store is not loaded");
    return `h${hmacSha256Hex(this.#salt, token)}`;
  }

  #storage(namespaceId: string): Storage {
    const storage = this.#hooks.storage(namespaceId);
    if (!storage) throw new Error("namespace not found");
    return storage.view("token/");
  }

  /** Makes a token and stores it. Returns the token text, which can't be shown again later. */
  async create(spec: NewToken): Promise<{ token: string; entry: TokenEntry }> {
    const suffix = spec.namespace.id === "root" ? "" : `.${spec.namespace.id}`;
    const now = Date.now();
    const entry: TokenEntry = {
      hash: "", accessor: "", parent: spec.parent ?? "", policies: spec.policies, path: spec.path,
      meta: spec.meta ?? null, displayName: spec.displayName, numUses: spec.numUses ?? 0,
      creationTime: now, issueTime: nowRfc3339(), ttl: spec.ttl, explicitMaxTtl: spec.explicitMaxTtl ?? 0, period: spec.period ?? 0,
      role: spec.role ?? "", type: spec.type ?? "service", entityId: spec.entityId ?? "", boundCidrs: spec.boundCidrs ?? [],
      namespaceId: spec.namespace.id, cubbyholeId: "", ...(spec.noIdentityPolicies ? { noIdentityPolicies: true } : {}),
      ...(spec.inlinePolicy ? { inlinePolicy: spec.inlinePolicy } : {}), ...(spec.internalMeta ? { internalMeta: spec.internalMeta } : {}),
    };
    if (entry.type === "batch") {
      entry.issueTime = `${entry.issueTime.slice(0, 19)}Z`;
      const box = this.#barrier.encrypt(BATCH_PATH, Buffer.from(JSON.stringify(entry)));
      return { token: `${BATCH_PREFIX}${box.toString("base64url")}${suffix}`, entry };
    }
    const token = spec.id ? `${spec.id}${suffix}` : `${SERVICE_PREFIX}${base62(24)}${suffix}`;
    entry.hash = this.hash(token);
    entry.accessor = base62(24) + suffix;
    entry.cubbyholeId = uuid();
    const storage = this.#storage(entry.namespaceId);
    if (spec.id && (await storage.get(`id/${entry.hash}`))) throw badRequest("cannot create a token with a duplicate ID");
    if (entry.parent !== "") {
      // Take the parent's lock, so that a child can't slip in while the parent is being revoked.
      await this.#locks.run(entry.parent, async () => {
        const parent = await this.byHash(entry.parent);
        if (!parent || parent.revoking) throw badRequest("parent token not found");
        await this.#store(storage, entry, true);
      });
    } else await this.#store(storage, entry, true);
    this.#cache.set(entry.hash, entry);
    return { token, entry };
  }

  async #store(storage: Storage, entry: TokenEntry, isNew: boolean): Promise<void> {
    const ops = [{ key: `id/${entry.hash}`, value: Buffer.from(JSON.stringify(entry)) }];
    if (isNew) {
      ops.push({ key: `accessor/${this.hash(entry.accessor)}`, value: Buffer.from(JSON.stringify({ hash: entry.hash, accessor: entry.accessor })) });
      if (entry.parent) ops.push({ key: `parent/${entry.parent}/${entry.hash}`, value: Buffer.from("1") });
    }
    await storage.write(ops);
  }

  /** Finds the entry for a token text. Batch tokens carry their entry inside themselves. */
  async lookup(token: string): Promise<TokenEntry | undefined> {
    if (!token || token.length > 8192) return undefined;
    if (token.startsWith(BATCH_PREFIX)) return this.#openBatch(token);
    return this.byHash(this.hash(token), namespaceOf(token));
  }

  async #openBatch(token: string): Promise<TokenEntry | undefined> {
    let entry: TokenEntry;
    try {
      entry = JSON.parse(this.#barrier.decrypt(BATCH_PATH, Buffer.from(token.slice(BATCH_PREFIX.length).split(".")[0]!, "base64url")).toString()) as TokenEntry;
    } catch {
      return undefined;
    }
    if (entry.ttl > 0 && Date.now() >= entry.creationTime + entry.ttl * 1000) return undefined;
    if (namespaceOf(token) !== entry.namespaceId || !this.#hooks.storage(entry.namespaceId)) return undefined;
    // A batch token dies with the token that made it.
    if (entry.parent && !(await this.byHash(entry.parent))) return undefined;
    return entry;
  }

  async byHash(hash: string, namespaceId?: string): Promise<TokenEntry | undefined> {
    const cached = this.#cache.get(hash);
    if (cached) return this.#usable(cached);
    const places = namespaceId === undefined ? this.#namespaceIds() : [namespaceId];
    for (const id of places) {
      const storage = this.#hooks.storage(id);
      const entry = await storage?.view("token/").getJson<TokenEntry>(`id/${hash}`);
      if (!entry) continue;
      const newer = this.#cache.get(hash);
      if (newer) return this.#usable(newer);
      this.#cache.set(hash, entry);
      return this.#usable(entry);
    }
    return undefined;
  }

  #usable(entry: TokenEntry): TokenEntry | undefined {
    return entry.revoking || this.#hooks.isOver(entry) ? undefined : entry;
  }

  #namespaceIds: () => string[] = () => ["root"];

  /** Tells the store which namespaces exist, for lookups that only know a hash. */
  setNamespaces(list: () => string[]): void {
    this.#namespaceIds = list;
  }

  async byAccessor(accessor: string): Promise<TokenEntry | undefined> {
    if (!accessor) return undefined;
    const namespaceId = namespaceOf(accessor, true);
    const storage = this.#hooks.storage(namespaceId);
    if (!storage) throw new LogicalError(500, multiError("no namespace"));
    const pointer = await storage.view("token/").getJson<{ hash: string }>(`accessor/${this.hash(accessor)}`);
    return pointer && this.byHash(pointer.hash, namespaceId);
  }

  async listAccessors(namespaceId: string): Promise<string[]> {
    const storage = this.#storage(namespaceId);
    const found: string[] = [];
    for (const key of await storage.list("accessor/")) {
      const pointer = await storage.getJson<{ accessor: string }>(`accessor/${key}`);
      if (pointer) found.push(pointer.accessor);
    }
    return found;
  }

  /**
   * Counts one use of a token with a limited number of uses. Returns the entry to work with, or undefined
   * when no use is left. The last use leaves -1, and the caller revokes the token afterwards.
   */
  async use(entry: TokenEntry): Promise<TokenEntry | undefined> {
    if (entry.type === "batch" || entry.numUses === 0) return entry;
    return this.#locks.run(entry.hash, async () => {
      const current = await this.byHash(entry.hash, entry.namespaceId);
      if (!current || current.numUses < 0) return undefined;
      if (current.numUses === 0) return current;
      const next: TokenEntry = { ...current, numUses: current.numUses === 1 ? -1 : current.numUses - 1 };
      await this.#store(this.#storage(next.namespaceId), next, false);
      this.#cache.set(next.hash, next);
      return next;
    });
  }

  /** Changes stored fields of a token. */
  async update(entry: TokenEntry, change: Partial<TokenEntry>): Promise<TokenEntry | undefined> {
    return this.#locks.run(entry.hash, async () => {
      const current = await this.byHash(entry.hash, entry.namespaceId);
      if (!current) return undefined;
      const next = { ...current, ...change };
      await this.#store(this.#storage(next.namespaceId), next, false);
      this.#cache.set(next.hash, next);
      return next;
    });
  }

  /** Revokes a token, all its leases and, unless told otherwise, every token made with it. */
  async revoke(hash: string, options: { orphanChildren?: boolean } = {}): Promise<void> {
    const entry = await this.#locks.run(hash, async () => {
      const current = this.#cache.get(hash) ?? (await this.byHash(hash)) ?? (await this.#halfRevoked(hash));
      if (!current) return undefined;
      // From here on nobody can use the token, even if the rest fails and has to be tried again.
      const marked: TokenEntry = { ...current, revoking: true };
      if (!current.revoking) await this.#store(this.#storage(marked.namespaceId), marked, false);
      this.#cache.set(hash, marked);
      return marked;
    });
    if (!entry) return;
    await this.#hooks.revokeLeases(entry);
    const storage = this.#storage(entry.namespaceId);
    // A child may live in another namespace than its parent, so the index is read from all of them.
    for (const namespaceId of this.#namespaceIds()) {
      const place = this.#hooks.storage(namespaceId)?.view("token/");
      if (!place) continue;
      for (const child of await place.list(`parent/${hash}/`)) {
        if (options.orphanChildren) await this.#makeOrphan(child, namespaceId, hash);
        else await this.revoke(child);
        await place.delete(`parent/${hash}/${child}`);
      }
    }
    await this.#hooks.clearCubbyhole(entry);
    await storage.write([
      { key: `id/${hash}`, value: undefined },
      { key: `accessor/${this.hash(entry.accessor)}`, value: undefined },
      ...(entry.parent ? [{ key: `parent/${entry.parent}/${hash}`, value: undefined }] : []),
    ]);
    // The mark stays in the cache: a lookup that read the entry just before the delete must not bring it back.
  }

  async #halfRevoked(hash: string): Promise<TokenEntry | undefined> {
    for (const id of this.#namespaceIds()) {
      const entry = await this.#hooks.storage(id)?.view("token/").getJson<TokenEntry>(`id/${hash}`);
      if (entry) return entry;
    }
    return undefined;
  }

  async #makeOrphan(hash: string, namespaceId: string, parent: string): Promise<void> {
    await this.#locks.run(hash, async () => {
      const child = await this.byHash(hash, namespaceId);
      if (!child || child.parent !== parent) return;
      const next = { ...child, parent: "" };
      await this.#store(this.#storage(namespaceId), next, false);
      this.#cache.set(hash, next);
    });
  }

  /** Removes index entries whose token is gone. Returns how many were dropped. */
  async tidy(): Promise<number> {
    let dropped = 0;
    for (const namespaceId of this.#namespaceIds()) {
      const storage = this.#hooks.storage(namespaceId)?.view("token/");
      if (!storage) continue;
      for (const key of await storage.list("accessor/")) {
        const pointer = await storage.getJson<{ hash: string }>(`accessor/${key}`);
        if (pointer && (await storage.get(`id/${pointer.hash}`))) continue;
        await storage.delete(`accessor/${key}`);
        dropped++;
      }
      for (const parent of await storage.list("parent/")) {
        for (const child of await storage.list(`parent/${parent}`)) {
          if (await storage.get(`id/${child}`)) continue;
          await storage.delete(`parent/${parent}${child}`);
          dropped++;
        }
      }
    }
    return dropped;
  }
}

/** Namespace id at the end of a token or accessor. */
export function namespaceOf(token: string, isAccessor = false): string {
  const parts = token.split(".");
  const prefixed = !isAccessor && /^(hv[sbr]|[sbr])\./.test(token);
  const index = prefixed ? 2 : 1;
  return parts[index] || "root";
}

/** Lower case, trimmed, sorted and without repeats. "root" stands alone. */
/** Refuses lists with an empty name, which is most likely a variable without a value. */
export function checkPolicyNames(policies: readonly string[], field: string): void {
  if (policies.some((name) => name.trim() === "")) throw badRequest(`invalid policy name "" in ${field}: policy name cannot be empty`);
}

export function cleanPolicies(policies: readonly string[], addDefault: boolean): string[] {
  const set = new Set(policies.map((p) => p.trim().toLowerCase()).filter((p) => p !== ""));
  if (set.has("root")) return ["root"];
  if (addDefault) set.add("default");
  return [...set].sort();
}
