import type { Barrier } from "../barrier/barrier.ts";
import type { Storage } from "../logical/storage.ts";
import { LogicalError, badRequest, errorMessage } from "../util/errors.ts";
import type { Logger } from "../util/logger.ts";
import { base62, uuid } from "../util/random.ts";
import { Mutex } from "../util/sync.ts";
import type { NamespaceRecord } from "./types.ts";
import { quote } from "../util/quote.ts";

export const ROOT_NAMESPACE: NamespaceRecord = { id: "root", uuid: "00000000-0000-0000-0000-000000000000", path: "", custom_metadata: {}, tainted: false, locked: false };
const RESERVED = new Set(["root", "sys", "audit", "auth", "cubbyhole", "identity"]);

export interface NamespaceHooks {
  /** Mounts the standard engines of a new namespace. */
  setup(namespace: NamespaceRecord): Promise<void>;
  /** Revokes and unmounts everything in a namespace. */
  teardown(namespace: NamespaceRecord): Promise<void>;
}

/** Keeps the tree of namespaces. */
export class NamespaceManager {
  readonly #barrier: Barrier;
  readonly #byPath = new Map<string, NamespaceRecord>();
  readonly #byId = new Map<string, NamespaceRecord>();
  readonly #hooks: NamespaceHooks;
  readonly #log: Logger;
  readonly #lock = new Mutex();
  readonly #deleting = new Map<string, Promise<void>>();

  constructor(barrier: Barrier, hooks: NamespaceHooks, log: Logger) {
    this.#barrier = barrier;
    this.#hooks = hooks;
    this.#log = log;
  }

  get #store(): Storage {
    return this.#barrier.view("sys/namespaces/");
  }

  async load(): Promise<NamespaceRecord[]> {
    this.unload();
    this.#track(ROOT_NAMESPACE);
    for (const key of await this.#store.list("")) {
      const record = await this.#store.getJson<NamespaceRecord>(key);
      if (record) this.#track(record);
    }
    return this.all();
  }

  /** Continues deletions that a restart cut short. */
  resumeDeletions(): void {
    for (const record of this.all()) if (record.tainted) void this.#finishDelete(record);
  }

  unload(): void {
    this.#byPath.clear();
    this.#byId.clear();
  }

  #track(record: NamespaceRecord): void {
    this.#byPath.set(record.path, record);
    this.#byId.set(record.id, record);
  }

  all(): NamespaceRecord[] {
    return [...this.#byPath.values()].sort((a, b) => (a.path < b.path ? -1 : 1));
  }

  ids(): string[] {
    return [...this.#byId.keys()];
  }

  byId(id: string): NamespaceRecord | undefined {
    return this.#byId.get(id);
  }

  byPath(path: string): NamespaceRecord | undefined {
    return this.#byPath.get(path);
  }

  /** Storage area of a namespace. */
  storage(id: string): Storage | undefined {
    const record = this.#byId.get(id);
    if (!record) return undefined;
    return record.id === "root" ? this.#barrier.view("") : this.#barrier.view(`namespaces/${record.uuid}/`);
  }

  /** Splits the namespace off the front of a request path. The header, when given, comes first. */
  resolve(header: string, path: string): { namespace: NamespaceRecord; path: string } {
    const prefix = header.replace(/^\/+|\/+$/g, "");
    let base = "";
    if (prefix !== "" && prefix !== "root") {
      base = `${prefix}/`;
      if (!this.#byPath.has(base)) throw new LogicalError(404, "namespace not found");
    }
    let namespace = this.#byPath.get(base)!;
    let rest = path;
    if (this.#byPath.size > 1) {
      for (;;) {
        const slash = rest.indexOf("/");
        if (slash < 0) break;
        const next = this.#byPath.get(namespace.path + rest.slice(0, slash + 1));
        if (!next) break;
        namespace = next;
        rest = rest.slice(slash + 1);
      }
    }
    return { namespace, path: rest };
  }

  /** True when `inner` is `outer` or somewhere below it. */
  static contains(outer: NamespaceRecord, inner: NamespaceRecord): boolean {
    return inner.path.startsWith(outer.path);
  }

  children(parent: NamespaceRecord, deep: boolean): NamespaceRecord[] {
    return this.all().filter((n) => n.path !== parent.path && n.path.startsWith(parent.path) && (deep || n.path.slice(parent.path.length).split("/").length === 2));
  }

  static cleanName(name: string): string {
    const clean = name.replace(/^\/+|\/+$/g, "");
    if (clean === "") throw badRequest("path must not be empty");
    if (clean.includes("/")) throw badRequest("namespace name cannot contain /");
    if (RESERVED.has(clean)) throw badRequest(`${quote(`${clean}/`)} is a reserved path and cannot be used as a namespace name`);
    if (/\s/.test(clean)) throw badRequest(`${quote(clean)} contains space characters that cannot be used in a namespace name`);
    const wild = /[+*]/.exec(clean);
    if (wild) throw badRequest(`${quote(clean)} contains wildcard characters that cannot be used in a namespace name: '${wild[0]}'`);
    if ( clean === "." || clean === "..") throw badRequest(`${quote(clean)} contains characters that cannot be used in a namespace name`);
    return clean;
  }

  async create(parent: NamespaceRecord, name: string, metadata: Record<string, string>, mountAt: (path: string) => string | undefined): Promise<NamespaceRecord> {
    const path = `${parent.path}${NamespaceManager.cleanName(name)}/`;
    return this.#lock.run(async () => {
      const existing = this.#byPath.get(path);
      if (existing) {
        if (existing.tainted) throw badRequest("namespace with that name exists and is currently tainted");
        return existing;
      }
      if (parent.tainted) throw badRequest("parent namespace is being deleted");
      const mount = mountAt(path.slice(parent.path.length));
      if (mount !== undefined) throw badRequest(`failed to insert namespace entry: cannot mount namespace over existing mount ${quote(mount)}`);
      let id: string;
      do id = base62(6);
      while (this.#byId.has(id));
      const record: NamespaceRecord = { id, uuid: uuid(), path, custom_metadata: metadata, tainted: false, locked: false };
      await this.#store.putJson(record.uuid, record);
      this.#track(record);
      try {
        await this.#hooks.setup(record);
      } catch (error) {
        this.#byPath.delete(path);
        this.#byId.delete(id);
        await this.#store.delete(record.uuid).catch(() => undefined);
        throw error;
      }
      return record;
    });
  }

  async update(record: NamespaceRecord, change: Partial<Pick<NamespaceRecord, "custom_metadata" | "locked" | "unlock_key_hash">>): Promise<void> {
    await this.#lock.run(async () => {
      const next = { ...record, ...change };
      await this.#store.putJson(record.uuid, next);
      Object.assign(record, change);
    });
  }

  /** Starts to delete a namespace. Everything in it is revoked in the background. */
  async delete(record: NamespaceRecord): Promise<"in-progress"> {
    await this.#lock.run(async () => {
      if (record.tainted) return;
      if (this.children(record, true).length > 0) throw badRequest("unable to delete namespace containing child namespaces");
      await this.#store.putJson(record.uuid, { ...record, tainted: true });
      record.tainted = true;
    });
    void this.#finishDelete(record);
    return "in-progress";
  }

  #finishDelete(record: NamespaceRecord): Promise<void> {
    let work = this.#deleting.get(record.uuid);
    if (!work) {
      work = this.#delete(record).catch((error: unknown) => {
        this.#log.error("namespace could not be deleted, will be tried again", { path: record.path, error: errorMessage(error) });
      }).finally(() => this.#deleting.delete(record.uuid));
      this.#deleting.set(record.uuid, work);
    }
    return work;
  }

  async #delete(record: NamespaceRecord): Promise<void> {
    await this.#hooks.teardown(record);
    await this.storage(record.id)?.deleteAll();
    await this.#store.delete(record.uuid);
    this.#byPath.delete(record.path);
    this.#byId.delete(record.id);
  }
}
