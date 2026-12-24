import { BackendRouter } from "../logical/framework.ts";
import type { Storage } from "../logical/storage.ts";
import { LogicalError, badRequest, errorMessage } from "../util/errors.ts";
import type { Logger } from "../util/logger.ts";
import { randomHex, uuid } from "../util/random.ts";
import { KeyedMutex } from "../util/sync.ts";
import { mountPoint, type BackendConfig, type BackendType, type Mount, type MountRecord, type MountTable, type NamespaceRecord, type SystemView } from "./types.ts";
import { quote } from "../util/quote.ts";

export interface MountHooks {
  storage(namespaceId: string): Storage | undefined;
  systemView(namespace: NamespaceRecord, record: () => MountRecord): SystemView;
  /** Engines that belong to the server itself. */
  builtin(type: string, namespace: NamespaceRecord, config: BackendConfig): ReturnType<BackendType["factory"]> | undefined;
  revokeLeases(namespace: NamespaceRecord, prefix: string, force: boolean): Promise<void>;
  removed(namespace: NamespaceRecord, record: MountRecord): Promise<void>;
  namespaceAt(parent: NamespaceRecord, name: string): boolean;
}

export interface NewMount {
  table: MountTable;
  path: string;
  type: string;
  description?: string;
  local?: boolean;
  seal_wrap?: boolean;
  external_entropy_access?: boolean;
  options?: Record<string, string> | null;
  config?: Partial<MountRecord["config"]>;
  plugin_version?: string;
}

const PROTECTED: Record<MountTable, string[]> = { secret: ["sys/", "cubbyhole/", "identity/", "auth/", "audit/"], auth: ["token/"] };
/** Types with exactly one instance per namespace. */
const SINGLETONS = new Set(["system", "identity", "cubbyhole", "token"]);

/** Engines and login methods of all namespaces, and which requests they get. */
export class MountManager {
  readonly #hooks: MountHooks;
  readonly #log: Logger;
  readonly types: Record<MountTable, ReadonlyMap<string, BackendType>>;
  readonly #byNamespace = new Map<string, Map<string, Mount>>();
  readonly #byAccessor = new Map<string, Mount>();
  readonly #locks = new KeyedMutex();

  constructor(hooks: MountHooks, types: Record<MountTable, ReadonlyMap<string, BackendType>>, log: Logger) {
    this.#hooks = hooks;
    this.types = types;
    this.#log = log;
  }

  #store(namespaceId: string): Storage {
    const storage = this.#hooks.storage(namespaceId);
    if (!storage) throw new Error("namespace not found");
    return storage.view("mounts/");
  }

  async load(namespace: NamespaceRecord): Promise<void> {
    const mounts = new Map<string, Mount>();
    this.#byNamespace.set(namespace.id, mounts);
    const store = this.#store(namespace.id);
    const records: MountRecord[] = [];
    for (const key of await store.list("")) {
      const record = await store.getJson<MountRecord>(key);
      if (record) records.push(record);
    }
    if (records.length === 0) {
      for (const record of standardMounts()) {
        await store.putJson(record.uuid, record);
        records.push(record);
      }
    }
    // The server's own engines come first, because others look things up in them.
    records.sort((a, b) => Number(SINGLETONS.has(b.type)) - Number(SINGLETONS.has(a.type)));
    for (const record of records) {
      try {
        this.#track(await this.#start(namespace, record));
      } catch (error) {
        if (SINGLETONS.has(record.type)) throw error;
        this.#log.error("engine could not be started and is skipped", { path: mountPoint(record), type: record.type, error: errorMessage(error) });
      }
    }
  }

  async unload(namespaceId?: string): Promise<void> {
    const ids = namespaceId === undefined ? [...this.#byNamespace.keys()] : [namespaceId];
    for (const id of ids) {
      const mounts = [...(this.#byNamespace.get(id)?.values() ?? [])];
      this.#byNamespace.delete(id);
      for (const mount of mounts) {
        this.#byAccessor.delete(mount.record.accessor);
        await mount.router.backend.close?.();
      }
    }
  }

  #track(mount: Mount): void {
    this.#byNamespace.get(mount.namespace.id)?.set(mountPoint(mount.record), mount);
    this.#byAccessor.set(mount.record.accessor, mount);
  }

  async #start(namespace: NamespaceRecord, record: MountRecord): Promise<Mount> {
    const storage = this.#hooks.storage(namespace.id)!.view(`${record.table === "auth" ? "auth" : "logical"}/${record.uuid}/`);
    const holder: { record: MountRecord } = { record };
    const config: BackendConfig = {
      storage, record, options: record.options ?? {},
      system: this.#hooks.systemView(namespace, () => holder.record),
      logger: this.#log.child(`${record.table === "auth" ? "auth" : "secrets"}.${record.type}.${record.accessor}`),
    };
    const type = this.types[record.table].get(record.type);
    const backend = await (this.#hooks.builtin(record.type, namespace, config) ?? type?.factory(config));
    if (!backend) throw badRequest(`plugin not found in the catalog: ${record.type}`);
    const mount: Mount = {
      get record() { return holder.record; },
      set record(next: MountRecord) { holder.record = next; },
      namespace, storage, router: new BackendRouter(backend),
    };
    await backend.initialize?.();
    return mount;
  }

  /** The mount with the longest path that fits. */
  route(namespaceId: string, path: string): Mount | undefined {
    const mounts = this.#byNamespace.get(namespaceId);
    if (!mounts) return undefined;
    let found: Mount | undefined;
    for (let at = path.indexOf("/"); at >= 0; at = path.indexOf("/", at + 1)) found = mounts.get(path.slice(0, at + 1)) ?? found;
    return found ?? mounts.get(`${path}/`);
  }

  get(namespaceId: string, point: string): Mount | undefined {
    return this.#byNamespace.get(namespaceId)?.get(point);
  }

  byAccessor(accessor: string): Mount | undefined {
    return this.#byAccessor.get(accessor);
  }

  list(namespaceId: string, table?: MountTable): Mount[] {
    return [...(this.#byNamespace.get(namespaceId)?.values() ?? [])].filter((m) => !table || m.record.table === table).sort((a, b) => (a.record.path < b.record.path ? -1 : 1));
  }

  all(): Mount[] {
    return [...this.#byAccessor.values()];
  }

  #checkFree(namespace: NamespaceRecord, table: MountTable, path: string): void {
    const point = table === "auth" ? `auth/${path}` : path;
    for (const mount of this.#byNamespace.get(namespace.id)?.values() ?? []) {
      if (mount.record.table !== table) continue;
      const other = mountPoint(mount.record);
      if (point.startsWith(other) || other.startsWith(point)) throw badRequest(`path is already in use at ${other.replace(/^auth\//, "")}`);
    }
    const [first = ""] = point.split("/");
    if (this.#hooks.namespaceAt(namespace, first)) throw badRequest(`path is already in use by a namespace at ${first}/`);
  }

  static cleanPath(table: MountTable, path: string): string {
    const clean = `${path.replace(/^\/+|\/+$/g, "")}/`;
    if (clean === "/") throw badRequest("mount path must be specified");
    if (clean.split("/").some((part) => part === ".." || part === ".") || /[\0-\x1f]/.test(clean) || clean.includes("//")) throw badRequest(`invalid mount path ${quote(clean)}`);
    for (const reserved of PROTECTED[table]) {
      if (clean.startsWith(reserved)) throw badRequest(table === "auth" ? `cannot mount ${quote(`auth/${clean}`)}` : `cannot mount ${quote(clean)}`);
    }
    return clean;
  }

  async mount(namespace: NamespaceRecord, spec: NewMount): Promise<Mount> {
    const path = MountManager.cleanPath(spec.table, spec.path);
    if (spec.type === "token") throw badRequest("token credential backend cannot be instantiated");
    if (SINGLETONS.has(spec.type) || spec.type.startsWith("ns_")) throw badRequest(`mount type of ${quote(spec.type)} is not mountable`);
    return this.#locks.run(namespace.id, async () => {
      if (namespace.tainted) throw badRequest("namespace is being deleted");
      this.#checkFree(namespace, spec.table, path);
      if (!this.types[spec.table].has(spec.type)) throw badRequest(`plugin not found in the catalog: ${spec.type}`);
      const version = spec.options?.["version"];
      if (spec.type === "kv" && version !== undefined && version !== "1" && version !== "2") throw badRequest(`invalid kv version ${quote(version)}`);
      const record: MountRecord = {
        table: spec.table, path, type: spec.type, uuid: uuid(), accessor: `${spec.table === "auth" ? "auth_" : ""}${spec.type}_${randomHex(4)}`,
        description: spec.description ?? "", local: spec.local ?? false, seal_wrap: spec.seal_wrap ?? false, external_entropy_access: spec.external_entropy_access ?? false,
        options: spec.options ?? null, config: { default_lease_ttl: 0, max_lease_ttl: 0, force_no_cache: false, ...(spec.table === "auth" ? { token_type: "default-service" as const } : {}), ...spec.config },
        ...(spec.plugin_version ? { plugin_version: spec.plugin_version } : {}),
      };
      const mount = await this.#start(namespace, record);
      try {
        await this.#store(namespace.id).putJson(record.uuid, record);
      } catch (error) {
        await mount.router.backend.close?.();
        throw error;
      }
      this.#track(mount);
      this.#log.info("successful mount", { namespace: namespace.path, path: mountPoint(record), type: record.type });
      return mount;
    });
  }

  /** Saves changes of a mount. With `restart`, the engine starts anew with its new options. */
  async update(mount: Mount, change: Partial<MountRecord>, restart = false): Promise<void> {
    await this.#locks.run(mount.namespace.id, async () => {
      const next = { ...mount.record, ...change };
      if (restart) {
        const fresh = await this.#start(mount.namespace, next);
        await this.#store(mount.namespace.id).putJson(next.uuid, next);
        this.#track(fresh);
        await mount.router.backend.close?.();
      } else {
        await this.#store(mount.namespace.id).putJson(next.uuid, next);
        mount.record = next;
      }
    });
  }

  /** Takes a mount away with all its leases and data. */
  async unmount(namespace: NamespaceRecord, table: MountTable, path: string, options: { system?: boolean } = {}): Promise<boolean> {
    const clean = `${path.replace(/^\/+|\/+$/g, "")}/`;
    if (!options.system) {
      if (table === "auth" && clean === "token/") throw badRequest("token credential backend cannot be disabled");
      if (table === "secret" && (PROTECTED.secret.some((p) => clean === p) || clean.startsWith("auth/"))) throw badRequest(`cannot unmount ${quote(clean)}`);
    }
    const point = table === "auth" ? `auth/${clean}` : clean;
    return this.#locks.run(namespace.id, async () => {
      const mount = this.get(namespace.id, point);
      if (!mount || mount.record.table !== table) return false;
      const tainted = { ...mount.record, tainted: true };
      await this.#store(namespace.id).putJson(tainted.uuid, tainted);
      mount.record = tainted;
      await this.#hooks.revokeLeases(namespace, point, false);
      await mount.router.backend.unmount?.();
      await mount.router.backend.close?.();
      await mount.storage.deleteAll();
      await this.#store(namespace.id).delete(tainted.uuid);
      this.#byNamespace.get(namespace.id)?.delete(point);
      this.#byAccessor.delete(tainted.accessor);
      await this.#hooks.removed(namespace, tainted);
      this.#log.info("successful unmount", { namespace: namespace.path, path: point });
      return true;
    });
  }

  /** Moves a mount to another path, also into another namespace. Its leases end. */
  async move(from: { namespace: NamespaceRecord; point: string }, to: { namespace: NamespaceRecord; point: string }): Promise<void> {
    const table = from.point.startsWith("auth/") ? "auth" : "secret";
    if (to.point.startsWith("auth/") !== (table === "auth")) throw badRequest("cannot remount between the auth and the secrets tables");
    const strip = (point: string): string => (table === "auth" ? point.slice(5) : point);
    const target = MountManager.cleanPath(table, strip(to.point));
    const mount = this.get(from.namespace.id, from.point);
    if (!mount) throw badRequest(`no matching mount at ${quote(from.point)}`);
    if (SINGLETONS.has(mount.record.type)) throw badRequest(`cannot remount ${quote(from.point)}`);
    await this.#locks.run("\0move", async () => {
      this.#checkFree(to.namespace, table, target);
      const before = mount.record;
      mount.record = { ...before, tainted: true };
      try {
        await this.#hooks.revokeLeases(from.namespace, from.point, false);
        const record: MountRecord = { ...before, path: target };
        if (from.namespace.id === to.namespace.id) {
          await this.#store(from.namespace.id).putJson(record.uuid, record);
          this.#byNamespace.get(from.namespace.id)?.delete(from.point);
          mount.record = record;
          this.#track(mount);
          return;
        }
        const area = `${table === "auth" ? "auth" : "logical"}/${record.uuid}/`;
        const target_ = this.#hooks.storage(to.namespace.id)!.view(area);
        for (const key of await mount.storage.listAll()) await target_.put(key, (await mount.storage.get(key))!);
        await this.#store(to.namespace.id).putJson(record.uuid, record);
        const moved = await this.#start(to.namespace, record);
        this.#byNamespace.get(from.namespace.id)?.delete(from.point);
        await this.#store(from.namespace.id).delete(record.uuid);
        await mount.router.backend.close?.();
        await mount.storage.deleteAll();
        this.#track(moved);
      } catch (error) {
        mount.record = before;
        throw error;
      }
    });
  }

  /** Runs the regular chores of every engine, one after the other. */
  async periodic(stop: AbortSignal): Promise<void> {
    for (const mount of this.all()) {
      if (stop.aborted) return;
      try {
        if (!mount.record.tainted) await mount.router.backend.periodic?.();
      } catch (error) {
        if (!stop.aborted) this.#log.warn("periodic work of an engine failed", { path: mountPoint(mount.record), error: errorMessage(error) });
      }
    }
  }
}

function standardMounts(): MountRecord[] {
  const base = (table: MountTable, path: string, type: string, description: string, extra: Partial<MountRecord> = {}): MountRecord => ({
    table, path, type, description, uuid: uuid(), accessor: `${table === "auth" ? "auth_" : ""}${type}_${randomHex(4)}`, local: false, seal_wrap: false,
    external_entropy_access: false, options: null, config: { default_lease_ttl: 0, max_lease_ttl: 0, force_no_cache: false }, ...extra,
  });
  return [
    base("secret", "sys/", "system", "system endpoints used for control, policy and debugging", { seal_wrap: true, config: { default_lease_ttl: 0, max_lease_ttl: 0, force_no_cache: false, passthrough_request_headers: ["Accept"] } }),
    base("secret", "identity/", "identity", "identity store", { config: { default_lease_ttl: 0, max_lease_ttl: 0, force_no_cache: false, passthrough_request_headers: ["Authorization"], allowed_response_headers: ["Location"] } }),
    base("secret", "cubbyhole/", "cubbyhole", "per-token private secret storage", { local: true }),
    base("auth", "token/", "token", "token based credentials", { config: { default_lease_ttl: 0, max_lease_ttl: 0, force_no_cache: false, token_type: "default-service" } }),
  ];
}

export function mountNotFound(): LogicalError {
  return badRequest("no matching mount");
}
