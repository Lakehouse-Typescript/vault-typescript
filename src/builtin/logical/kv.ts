import type { BackendConfig } from "../../core/types.ts";
import { listResponse, mergeMaps, rest, type Backend, type FieldData, type FieldSpec, type PathSpec } from "../../logical/framework.ts";
import type { Storage } from "../../logical/storage.ts";
import type { Request, Response } from "../../logical/types.ts";
import type { StorageOp } from "../../storage/physical.ts";
import { formatDuration, formatTimeNs, nowNs, parseTtl } from "../../util/duration.ts";
import { LogicalError, badRequest, multiError, notFound, unsupportedOperation } from "../../util/errors.ts";
import { isObject, isRawNumber, parseJson, plainNumber } from "../../util/json.ts";
import { sha256Hex } from "../../util/random.ts";
import { KeyedMutex } from "../../util/sync.ts";
import { PAGE_FIELDS, pageOf } from "../token.ts";
import { quote } from "../../util/quote.ts";

const DEFAULT_VERSIONS = 10;

/** Plain keys and values, or versioned ones with the option version=2. */
export async function kvBackend(config: BackendConfig): Promise<Backend> {
  return config.options["version"] === "2" ? versioned(config) : plain(config);
}

function folder(path: string): string {
  return path === "" || path.endsWith("/") ? path : `${path}/`;
}

async function scanAll(storage: Storage, prefix: string): Promise<string[]> {
  // The recursive walk already visits paths in storage order.
  return (await storage.listAll(prefix)).map((key) => key.slice(prefix.length));
}

// ---- Version 1 --------------------------------------------------------------------------------------------------

function plain(config: BackendConfig): Backend {
  const storage = config.storage.view("kv/");
  return {
    help: "The key/value engine stores secrets as you write them.",
    paths: [{
      pattern: rest("path"), summary: "Reads, writes, lists and deletes secrets.", takesArbitraryInput: true, unchecked: true, fields: { path: { type: "string" }, ...PAGE_FIELDS },
      exists: async (r) => r.path !== "" && !r.path.endsWith("/") && (await storage.get(r.path)) !== undefined,
      operations: {
        read: async (r) => {
          const data = r.path === "" || r.path.endsWith("/") ? undefined : await readRaw(storage, r.path);
          if (!data) throw notFound();
          // The secret may name its own refresh time.
          let seconds = 0;
          try {
            const own = plainNumber(data["ttl"] ?? data["lease"] ?? 0);
            seconds = typeof own === "number" ? Math.trunc(own) : typeof own === "string" ? parseTtl(own) : 0;
          } catch { /* Not a duration, so it is only data. */ }
          return { data, leaseDuration: seconds > 0 ? seconds : config.system.defaultTtl() };
        },
        update: async (r) => {
          if (r.path === "" || r.path.endsWith("/")) throw badRequest("cannot write to a path ending in '/'");
          if (Object.keys(r.data).length === 0) throw badRequest("missing data fields");
          await storage.put(r.path, JSON.stringify(r.data));
        },
        delete: async (r) => {
          if (r.path !== "" && !r.path.endsWith("/")) await storage.delete(r.path);
        },
        list: async (r, d) => listResponse(await storage.list(folder(r.path), pageOf(d))),
        scan: async (r) => listResponse(await scanAll(storage, folder(r.path))),
      },
    }],
  };
}

async function readRaw(storage: Storage, path: string): Promise<Record<string, unknown> | undefined> {
  const saved = await storage.get(path);
  return saved && (parseJson(saved.toString()) as Record<string, unknown>);
}

// ---- Version 2 --------------------------------------------------------------------------------------------------

interface Actor {
  actor: string;
  operation: string;
  entity_id?: string;
  client_id: string;
}

interface Version {
  created_time: string;
  deletion_time: string;
  destroyed: boolean;
  created_by: Actor | null;
  deleted_by: Actor | null;
}

interface Meta {
  created_time: string;
  updated_time: string;
  current_version: number;
  oldest_version: number;
  max_versions: number;
  cas_required: boolean;
  /** Seconds. Zero leaves it to the settings of the mount. */
  delete_version_after: number;
  custom_metadata: Record<string, string> | null;
  last_updated_by: Actor | null;
  versions: Record<string, Version>;
}

interface Settings {
  max_versions: number;
  cas_required: boolean;
  delete_version_after: number;
}

const VERSIONS_FIELD: Record<string, FieldSpec> = { path: { type: "string" }, versions: { type: "comma-int-list", description: "Version numbers." } };

async function versioned(config: BackendConfig): Promise<Backend> {
  const { storage } = config;
  const locks = new KeyedMutex();
  let settings: Settings = (await storage.getJson<Settings>("config")) ?? { max_versions: 0, cas_required: false, delete_version_after: 0 };

  const metaKey = (path: string): string => `meta/${path}`;
  const dataKey = (path: string, version: number): string => `data/${sha256Hex(path)}/${version}`;
  const readMeta = (path: string): Promise<Meta | undefined> => storage.getJson<Meta>(metaKey(path));

  const actor = (request: Request, operation = request.operation as string): Actor => ({
    actor: request.displayName, operation, ...(request.entityId ? { entity_id: request.entityId } : {}), client_id: request.clientId,
  });

  const newMeta = (now: string): Meta => ({
    created_time: now, updated_time: now, current_version: 0, oldest_version: 0, max_versions: 0, cas_required: false, delete_version_after: 0, custom_metadata: null, last_updated_by: null, versions: {},
  });

  const isGone = (version: Version): boolean => version.destroyed || (version.deletion_time !== "" && Date.parse(version.deletion_time) <= Date.now());

  const lifetime = (meta: Meta): number => {
    if (settings.delete_version_after < 0) return 0;
    const own = meta.delete_version_after;
    if (own === 0) return settings.delete_version_after;
    return settings.delete_version_after === 0 ? own : Math.min(own, settings.delete_version_after);
  };

  /** When a version that starts now deletes itself, or an empty text. */
  const endOfLife = (meta: Meta, now: bigint): string => {
    const life = lifetime(meta);
    return life > 0 ? formatTimeNs(now + BigInt(life) * 1_000_000_000n) : "";
  };

  const checkCas = (meta: Meta | undefined, options: Record<string, unknown>): void => {
    const cas = options["cas"];
    if (cas === undefined) {
      if (settings.cas_required || meta?.cas_required) throw badRequest("check-and-set parameter required for this call");
      return;
    }
    const value = cas === null ? 0 : plainNumber(cas);
    const wanted = typeof value === "string" && /^\d+$/.test(value) ? Number(value) : value;
    if (typeof wanted !== "number" || !Number.isInteger(wanted)) throw badRequest("error parsing check-and-set parameter");
    if (wanted !== (meta?.current_version ?? 0)) throw badRequest("check-and-set parameter did not match the current version");
  };

  /** Adds a version and drops those that are too old, in one step. */
  const store = async (path: string, meta: Meta | undefined, data: Record<string, unknown> | null, by: Actor): Promise<Response> => {
    const now = nowNs();
    const time = formatTimeNs(now);
    const next: Meta = meta ?? newMeta(time);
    const number = next.current_version + 1;
    const version: Version = { created_time: time, deletion_time: endOfLife(next, now), destroyed: false, created_by: by, deleted_by: null };
    next.current_version = number;
    next.updated_time = time;
    next.last_updated_by = by;
    next.versions[number] = version;
    const keep = next.max_versions || settings.max_versions || DEFAULT_VERSIONS;
    const ops: StorageOp[] = [{ key: dataKey(path, number), value: Buffer.from(JSON.stringify(data)) }];
    const oldest = number - keep + 1;
    if (oldest > 1) {
      for (const old of Object.keys(next.versions).map(Number)) {
        if (old >= oldest) continue;
        ops.push({ key: dataKey(path, old), value: undefined });
        delete next.versions[old];
      }
      next.oldest_version = Math.max(next.oldest_version, oldest);
    }
    ops.push({ key: metaKey(path), value: Buffer.from(JSON.stringify(next)) });
    await storage.write(ops);
    return { data: describe(next, number) };
  };

  const describe = (meta: Meta, number: number): Record<string, unknown> => {
    const version = meta.versions[number]!;
    return { created_time: version.created_time, custom_metadata: meta.custom_metadata, deletion_time: version.deletion_time, destroyed: version.destroyed, version: number };
  };

  const checkPath = (request: Request): string => {
    const path = request.path.slice(request.path.indexOf("/") + 1);
    if (path === "" || path.endsWith("/")) throw badRequest("cannot write to a path ending in '/'");
    return path;
  };

  const write = async (request: Request, data: FieldData): Promise<Response> => {
    const path = checkPath(request);
    if (!Object.hasOwn(request.data, "data")) throw badRequest("no data provided");
    const value = data.has("data") ? (floats(data.map("data")) as Record<string, unknown>) : null;
    return locks.run(path, async () => {
      const meta = await readMeta(path);
      checkCas(meta, data.map("options"));
      return store(path, meta, value, actor(request, meta && request.operation === "create" ? "update" : request.operation));
    });
  };

  const patch = async (request: Request, data: FieldData): Promise<Response | undefined> => {
    const path = checkPath(request);
    if (!Object.hasOwn(request.data, "data")) throw badRequest("no data provided");
    return locks.run(path, async () => {
      const meta = await readMeta(path);
      if (!meta) return { status: 404 };
      checkCas(meta, data.map("options"));
      if (meta.current_version === 0) return { status: 404 };
      const current = meta.versions[meta.current_version];
      if (!current || isGone(current)) return { status: 404, data: describe(meta, meta.current_version) };
      const before = await storage.getJson<Record<string, unknown>>(dataKey(path, meta.current_version));
      return store(path, meta, mergePatch(before ?? {}, floats(data.map("data"))) as Record<string, unknown>, actor(request));
    });
  };

  const read = async (request: Request, data: FieldData): Promise<{ meta: Meta; number: number; value: Record<string, unknown> | null; gone: boolean }> => {
    const path = data.string("path");
    if (path === "" || path.endsWith("/")) throw notFoundHint(request);
    const meta = await readMeta(path);
    const number = data.number("version") > 0 ? data.number("version") : (meta?.current_version ?? 0);
    const version = meta?.versions[number];
    if (!meta || !version) throw notFound();
    const gone = isGone(version);
    return { meta, number, gone, value: gone ? null : ((await storage.getJson<Record<string, unknown>>(dataKey(path, number))) ?? null) };
  };

  /** Changes the state of several versions. */
  const each = (change: (version: Version, number: number, path: string, request: Request, meta: Meta) => StorageOp | undefined, missing: string, changed?: string) => async (request: Request, data: FieldData): Promise<undefined> => {
    const path = checkPath(request);
    const versions = data.list("versions") as unknown as number[];
    if (versions.length === 0) throw badRequest(missing);
    return locks.run(path, async () => {
      const meta = await readMeta(path);
      if (!meta) return undefined;
      const ops: StorageOp[] = [];
      for (const number of versions) {
        const version = meta.versions[number];
        const op = version && change(version, number, path, request, meta);
        if (op) ops.push(op);
      }
      if (changed) meta.last_updated_by = actor(request, changed);
      await storage.write([...ops, { key: metaKey(path), value: Buffer.from(JSON.stringify(meta)) }]);
      return undefined;
    });
  };

  const markDeleted = (version: Version, by: Actor): void => {
    if (isGone(version)) return;
    version.deletion_time = formatTimeNs(nowNs());
    version.deleted_by = by;
  };

  const customMetadata = (sent: unknown): Record<string, string> => {
    const value = mergeMaps(sent);
    const wrong = (text: string): LogicalError => badRequest(multiError(`custom_metadata validation failed: ${text}`));
    if (!isObject(value)) throw badRequest("custom_metadata validation failed: '' expected a map");
    const entries = Object.entries(value);
    if (entries.length > 64) throw wrong("payload must contain at most 64 keys, provided " + entries.length);
    return Object.fromEntries(entries.map(([key, raw]) => {
      if (raw !== null && typeof raw === "object" && !isRawNumber(raw)) {
        throw badRequest(`custom_metadata validation failed: '' expected type 'string', got unconvertible type '${Array.isArray(raw) ? "[]interface {}" : "map[string]interface {}"}', value: '${goText(raw)}'`);
      }
      const text = raw === null ? "" : typeof raw === "boolean" ? (raw ? "1" : "0") : isRawNumber(raw) ? raw.rawJSON : String(raw);
      if (key.length === 0 || key.length > 128) throw wrong(`length of key ${quote(key)} is ${key.length} but must be 0 < len(key) <= 128`);
      if (text.length === 0 || text.length > 512) throw wrong(`length of value for key ${quote(key)} is ${text.length} but must be 0 < len(value) <= 512`);
      if (/[^\x20-\x7e]/.test(key)) throw wrong(`key ${quote(key)} contains unprintable characters`);
      if (/\p{Cc}/u.test(text)) throw wrong(`value for key ${quote(key)} contains unprintable characters`);
      return [key, text];
    }));
  };

  const changeMeta = async (request: Request, data: FieldData): Promise<Response | undefined> => {
    const path = checkPath(request);
    const isPatch = request.operation === "patch";
    const known = ["max_versions", "cas_required", "delete_version_after", "custom_metadata"].filter((name) => Object.hasOwn(request.data, name) && (name !== "delete_version_after" || data.has(name)));
    const patch = isPatch ? mergeMaps(request.data["custom_metadata"]) : undefined;
    if (isObject(patch)) customMetadata(Object.fromEntries(Object.entries(patch).filter(([, value]) => value !== null)));
    return locks.run(path, async () => {
      let meta = await readMeta(path);
      if (!meta) {
        if (isPatch) return { status: 404 };
        if (known.length === 0) return undefined;
        meta = newMeta(formatTimeNs(nowNs()));
      }
      if (data.has("max_versions")) meta.max_versions = data.number("max_versions") >>> 0;
      else if (isPatch && request.data["max_versions"] === null) meta.max_versions = 0;
      if (data.has("cas_required")) meta.cas_required = data.bool("cas_required");
      else if (isPatch && request.data["cas_required"] === null) meta.cas_required = false;
      if (data.has("delete_version_after")) meta.delete_version_after = data.number("delete_version_after");
      if (Object.hasOwn(request.data, "custom_metadata")) {
        const wanted = mergeMaps(request.data["custom_metadata"]);
        if (isPatch) {
          const merged: Record<string, unknown> = { ...meta.custom_metadata };
          for (const [key, value] of Object.entries(isObject(wanted) ? wanted : {})) if (value === null) delete merged[key]; else merged[key] = value;
          meta.custom_metadata = wanted === null ? null : customMetadata(merged);
        } else meta.custom_metadata = wanted === null ? null : customMetadata(wanted);
        if (meta.custom_metadata && Object.keys(meta.custom_metadata).length === 0) meta.custom_metadata = null;
      }
      await storage.putJson(metaKey(path), meta);
      const ignored = Object.hasOwn(request.data, "cas_required") && settings.cas_required && !meta.cas_required;
      return ignored ? { warnings: ['"cas_required" set to false, but is mandated by backend config. This value will be ignored.'] } : undefined;
    });
  };

  const showMeta = (meta: Meta): Record<string, unknown> => ({
    cas_required: meta.cas_required, created_time: meta.created_time, current_version: meta.current_version, custom_metadata: meta.custom_metadata,
    delete_version_after: formatDuration(meta.delete_version_after), last_updated_by: meta.last_updated_by, max_versions: meta.max_versions, oldest_version: meta.oldest_version,
    updated_time: meta.updated_time, versions: Object.fromEntries(Object.entries(meta.versions).map(([number, v]) => [number, {
      created_by: v.created_by, created_time: v.created_time, deleted_by: v.deleted_by, deletion_time: v.deletion_time, destroyed: v.destroyed,
    }])),
  });

  const listMeta = async (data: FieldData, deep: boolean, detailed: boolean): Promise<Response> => {
    const prefix = `meta/${folder(data.string("path"))}`;
    const exclude = data.bool("exclude_deleted");
    const page = deep ? {} : pageOf(data);
    let batch = deep ? await scanAll(storage, prefix) : await storage.list(prefix, page);
    if (!exclude && !detailed) return listResponse(batch);

    const keys: string[] = [];
    const info: Record<string, unknown> | undefined = detailed ? {} : undefined;
    let size = page.limit;
    for (;;) {
      // Bound concurrent reads and use the same metadata for filtering and details.
      for (let i = 0; i < batch.length; i += 64) {
        const group = batch.slice(i, i + 64);
        const metadata = await Promise.all(group.map((key) => key.endsWith("/") ? undefined : storage.getJson<Meta>(prefix + key)));
        for (const [index, key] of group.entries()) {
          const meta = metadata[index];
          const current = meta?.versions[meta.current_version];
          if (exclude && current && isGone(current)) continue;
          keys.push(key);
          if (info) info[key] = meta ? showMeta(meta) : {};
          if (keys.length === page.limit) return listResponse(keys, info);
        }
      }
      if (size === undefined || batch.length < size) break;
      // Deleted versions don't count towards the limit. Resume after the last key examined.
      size = Math.min(size * 2, 1000);
      batch = await storage.list(prefix, { after: batch.at(-1), limit: size });
    }
    return listResponse(keys, info);
  };

  const gone = (body: Record<string, unknown>, missing: boolean): Response => (missing ? { status: 404, data: body } : { data: body });

  const noFolder = (): never => {
    const error = new LogicalError(404, [], null);
    error.warnings = ["Non-listing operations on the root of a K/V v2 mount are not supported."];
    throw error;
  };

  const paths: PathSpec[] = [
    {
      pattern: "(?:data|metadata|delete|undelete|destroy)", summary: "Explains requests without a path.", takesArbitraryInput: true, unchecked: true,
      operations: { read: noFolder, update: noFolder, patch: noFolder, delete: noFolder },
    },
    {
      pattern: "config", summary: "Settings for every key.", fields: { max_versions: { type: "int" }, cas_required: { type: "bool" }, delete_version_after: { type: "signed-duration" } },
      operations: {
        read: () => ({ data: { cas_required: settings.cas_required, delete_version_after: formatDuration(settings.delete_version_after), max_versions: settings.max_versions } }),
        update: async (_r, d) => {
          const next = { ...settings };
          if (d.has("max_versions")) next.max_versions = d.number("max_versions") >>> 0;
          if (d.has("cas_required")) next.cas_required = d.bool("cas_required");
          if (d.has("delete_version_after")) next.delete_version_after = Math.max(-1, d.number("delete_version_after")); // negative: never
          await storage.putJson("config", next);
          settings = next;
        },
      },
    },
    {
      pattern: `data/${rest("path")}`, summary: "Writes, reads, patches and deletes a secret.",
      fields: { path: { type: "string" }, version: { type: "int", description: "Version to read. The newest one by default." }, options: { type: "map", description: "'cas' makes the write depend on the current version." }, data: { type: "map", description: "The secret." } },
      exists: async (_r, d) => {
        const meta = await readMeta(d.string("path"));
        return meta !== undefined && meta.current_version > 0;
      },
      operations: {
        create: write, update: write, patch,
        read: async (r, d) => {
          const { meta, number, value, gone: missing } = await read(r, d);
          return gone({ data: value, metadata: describe(meta, number) }, missing);
        },
        delete: async (r, d) => {
          const path = d.string("path");
          if (path === "" || path.endsWith("/")) throw notFoundHint(r);
          await locks.run(path, async () => {
            const meta = await readMeta(path);
            const current = meta?.versions[meta.current_version];
            if (!meta || !current) return;
            markDeleted(current, actor(r));
            meta.last_updated_by = actor(r);
            await storage.putJson(metaKey(path), meta);
          });
        },
      },
    },
    {
      pattern: `subkeys/${rest("path")}`, summary: "Shows the structure of a secret without its values.", fields: { path: { type: "string" }, version: { type: "int" }, depth: { type: "int" } },
      operations: {
        read: async (r, d) => {
          if (/(?:^|\/)$/.test(d.string("path"))) throw notFound();
          const { meta, number, value, gone: missing } = await read(r, d);
          const depth = d.number("depth");
          return gone({ metadata: describe(meta, number), subkeys: value && subkeys(value, depth > 0 ? depth : Infinity) }, missing);
        },
      },
    },
    { pattern: `delete/${rest("path")}`, summary: "Marks versions as deleted.", fields: VERSIONS_FIELD, operations: { update: each((v, _n, _p, r) => (markDeleted(v, actor(r)), undefined), "No version number provided", "update") } },
    {
      pattern: `undelete/${rest("path")}`, summary: "Brings deleted versions back.", fields: VERSIONS_FIELD, operations: {
        update: each((v, _n, _p, _r, meta) => {
          if (!v.destroyed) {
            // The version gets a full life again.
            v.deletion_time = endOfLife(meta, nowNs());
            v.deleted_by = null;
          }
          return undefined;
        }, "No version number provided", "undelete"),
      },
    },
    {
      pattern: `destroy/${rest("path")}`, summary: "Removes versions for good.", fields: VERSIONS_FIELD, operations: {
        update: each((v, number, path) => {
          v.destroyed = true;
          return { key: dataKey(path, number), value: undefined };
        }, "no version number provided"),
      },
    },
    {
      pattern: `metadata(?:/${rest("path")})?`, summary: "Reads and changes the settings of a key, or lists keys.",
      fields: {
        path: { type: "string" }, max_versions: { type: "int" }, cas_required: { type: "bool" }, delete_version_after: { type: "duration" }, custom_metadata: { type: "map" },
        exclude_deleted: { type: "bool" }, ...PAGE_FIELDS,
      },
      exists: async (_r, d) => (await readMeta(d.string("path"))) !== undefined,
      operations: {
        create: changeMeta, update: changeMeta, patch: changeMeta,
        read: async (_r, d) => {
          const path = d.string("path");
          const meta = path === "" || path.endsWith("/") ? undefined : await readMeta(path);
          if (!meta) throw notFound();
          return { data: showMeta(meta) };
        },
        delete: async (r, d) => {
          const path = d.string("path");
          if (path === "") return;
          // "a/" is not another way to write "a", because policies tell them apart.
          checkPath(r);
          await locks.run(path, async () => {
            const meta = await readMeta(path);
            if (!meta) return;
            await storage.write([...Object.keys(meta.versions).map((n) => ({ key: dataKey(path, Number(n)), value: undefined })), { key: metaKey(path), value: undefined }]);
          });
        },
        list: (_r, d) => listMeta(d, false, false),
        scan: (_r, d) => listMeta(d, true, false),
      },
    },
    {
      pattern: `detailed-metadata(?:/${rest("path")})?`, summary: "Lists keys together with their settings.", fields: { path: { type: "string" }, exclude_deleted: { type: "bool" }, ...PAGE_FIELDS },
      operations: { list: (_r, d) => listMeta(d, false, true), scan: (_r, d) => listMeta(d, true, true) },
    },
    {
      pattern: "config|(?:subkeys|delete|undelete|destroy)(?:/.*)?", summary: "Refuses what these paths don't offer.", takesArbitraryInput: true, unchecked: true,
      operations: Object.fromEntries((["read", "update", "patch", "delete", "list"] as const).map((op) => [op, (r: Request) => {
        // A list always asks for a folder, and "config" is none.
        if (op === "list" ? r.path.startsWith("config") : r.path === "subkeys") throw notFoundHint(r);
        throw unsupportedOperation();
      }])),
    },
    {
      // Everything else is most likely a request meant for version 1.
      pattern: ".*", summary: "Explains the paths of a versioned engine.", takesArbitraryInput: true, unchecked: true,
      operations: Object.fromEntries((["read", "update", "patch", "delete", "list"] as const).map((op) => [op, (r: Request) => {
        throw notFoundHint(r);
      }])),
    },
  ];

  return {
    help: "The versioned key/value engine keeps older versions of every secret.",
    paths,
    async initialize() {
      // Data written while the engine was unversioned becomes version 1.
      const old = storage.view("kv/");
      const keys = await old.listAll();
      if (keys.length === 0) return;
      config.logger.info("upgrading to versioned secrets", { keys: keys.length });
      for (const path of keys) {
        const saved = await old.getJson<Record<string, unknown>>(path);
        const time = formatTimeNs(nowNs());
        const meta: Meta = { ...newMeta(time), current_version: 1, versions: { 1: { created_time: time, deletion_time: "", destroyed: false, created_by: null, deleted_by: null } } };
        await storage.write([
          { key: dataKey(path, 1), value: Buffer.from(JSON.stringify(saved)) }, { key: metaKey(path), value: Buffer.from(JSON.stringify(meta)) }, { key: `kv/${path}`, value: undefined },
        ]);
      }
    },
  };
}

function notFoundHint(request: Request): LogicalError {
  const verb = ({ read: "get", list: "list", delete: "delete", patch: "patch" } as Record<string, string>)[request.operation] ?? "put";
  const error = new LogicalError(404, [], null);
  error.warnings = [`Invalid path for a versioned K/V secrets engine. See the API docs for the appropriate API endpoints to use. If using the Vault CLI, use 'vault kv ${verb}' for this operation.`];
  return error;
}

/** Versioned secrets keep numbers as doubles, like every JSON reader does. */
function floats(value: unknown): unknown {
  const plain = plainNumber(value);
  if (Array.isArray(plain)) return plain.map(floats);
  if (isObject(plain)) return Object.fromEntries(Object.entries(plain).map(([k, v]) => [k, floats(v)]));
  return plain;
}

/** RFC 7396: null removes a key, objects are merged, everything else replaces. */
export function mergePatch(target: unknown, change: unknown): unknown {
  if (!isObject(change)) return change;
  const out: Record<string, unknown> = isObject(target) ? { ...target } : {};
  for (const [key, value] of Object.entries(change)) {
    if (value === null) delete out[key];
    else out[key] = mergePatch(out[key], value);
  }
  return out;
}

function subkeys(value: Record<string, unknown>, depth: number): Record<string, unknown> {
  return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, depth > 1 && isObject(v) && Object.keys(v).length > 0 ? subkeys(v, depth - 1) : null]));
}

/** The way error texts show a nested value. */
function goText(value: unknown): string {
  if (isRawNumber(value)) return value.rawJSON;
  if (Array.isArray(value)) return `[${value.map(goText).join(" ")}]`;
  if (isObject(value)) return `map[${Object.keys(value).sort().map((k) => `${k}:${goText(value[k])}`).join(" ")}]`;
  return value === null ? "<nil>" : String(value);
}
