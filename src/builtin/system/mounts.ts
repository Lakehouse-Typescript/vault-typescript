import { Acl } from "../../core/policy.ts";
import type { MountConfig, Mount, MountRecord, MountTable, NamespaceRecord } from "../../core/types.ts";
import { mountPoint } from "../../core/types.ts";
import { convertField, goText, type FieldData, type FieldSpec, type PathSpec } from "../../logical/framework.ts";
import type { Request, Response } from "../../logical/types.ts";
import { parseTtl } from "../../util/duration.ts";
import { LogicalError, badRequest, errorMessage, notFound, permissionDenied } from "../../util/errors.ts";
import { isObject, plainNumber } from "../../util/json.ts";
import { uuid } from "../../util/random.ts";
import { BUILTIN_VERSION } from "../../version.ts";
import { MountManager } from "../../core/mounts.ts";
import { fullVersion } from "../plugin-version.ts";
import { on, type SystemContext } from "./shared.ts";
import { quote } from "../../util/quote.ts";

const OWN_TYPES = new Set(["system", "identity", "cubbyhole", "token"]);
/** Logins with a password that can be guessed. */
const WITH_LOCKOUT = new Set(["userpass", "ldap", "approle"]);
const VISIBILITY = new Set(["", "hidden", "unauth"]);
const TOKEN_TYPES = new Set(["default-service", "default-batch", "service", "batch"]);

/** A mount the way sys/mounts shows it. With `effective`, defaults are filled in. */
export function showMount(ctx: SystemContext, record: MountRecord, effective = false): Record<string, unknown> {
  const { user_lockout_config: lockout, ...plain } = record.config;
  const ttl = effective ? { default: plain.default_lease_ttl || ctx.core.defaultTtl, max: ctx.core.mountTtl(record).max } : { default: plain.default_lease_ttl, max: plain.max_lease_ttl };
  const config: Record<string, unknown> = Object.fromEntries(Object.entries({ ...plain, default_lease_ttl: ttl.default, max_lease_ttl: ttl.max }).filter(([k, v]) => v !== undefined && !(Array.isArray(v) && v.length === 0) && v !== "" && !(k === "trim_request_trailing_slashes" && v === false)));
  if (lockout) config["user_lockout_config"] = showLockout(lockout);
  return {
    accessor: record.accessor, config, ...(OWN_TYPES.has(record.type) ? {} : { deprecation_status: "supported" }), description: record.description, external_entropy_access: record.external_entropy_access,
    local: record.local, options: record.options, plugin_version: record.plugin_version ?? "", running_plugin_version: BUILTIN_VERSION, running_sha256: "", seal_wrap: record.seal_wrap,
    type: shownType(ctx.namespace, record), uuid: record.uuid,
  };
}

/** The standard mounts of a namespace carry a name of their own. */
const shownType = (namespace: NamespaceRecord, record: MountRecord): string => (namespace.id !== "root" && OWN_TYPES.has(record.type) ? `ns_${record.type}` : record.type);

function showLockout(lockout: NonNullable<MountConfig["user_lockout_config"]>): Record<string, unknown> {
  return {
    user_lockout_counter_reset_duration: lockout.user_lockout_counter_reset_duration ?? 0, user_lockout_disable: lockout.user_lockout_disable ?? false,
    user_lockout_duration: lockout.user_lockout_duration ?? 0, user_lockout_threshold: lockout.user_lockout_threshold ?? 0,
  };
}

/** What the settings of a new mount have to be. Numbers count as text. */
const SETTING_KINDS: Readonly<Record<string, "text" | "bool" | "list">> = {
  default_lease_ttl: "text", max_lease_ttl: "text", listing_visibility: "text", token_type: "text", identity_token_key: "text", plugin_version: "text", force_no_cache: "bool", trim_request_trailing_slashes: "bool",
  audit_non_hmac_request_keys: "list", audit_non_hmac_response_keys: "list", passthrough_request_headers: "list", allowed_response_headers: "list",
};
const LISTS = ["audit_non_hmac_request_keys", "audit_non_hmac_response_keys", "passthrough_request_headers", "allowed_response_headers"] as const;

const isText = (value: unknown): boolean => typeof value === "string" || typeof plainNumber(value) === "number";
const textOf = (value: unknown): string => (typeof value === "string" ? value : goText(value));

/** Refuses a new mount with a setting of another type, before anything else is looked at. */
function checkKinds(raw: Record<string, unknown>, table: MountTable): void {
  const refuse = (): Error => badRequest(`unable to convert given ${table === "auth" ? "auth" : "mount"} config information`);
  for (const [name, kind] of Object.entries(SETTING_KINDS)) {
    const value = raw[name];
    if (value === undefined || value === null) continue;
    if (kind === "text" ? !isText(value) : kind === "bool" ? typeof value !== "boolean" : typeof value !== "string" && (!Array.isArray(value) || value.some((v) => Array.isArray(v) || isObject(v)))) throw refuse();
  }
  const lockout = raw["user_lockout_config"];
  if (lockout === undefined || lockout === null) return;
  if (!isObject(lockout)) throw refuse();
  const { lockout_threshold: threshold, lockout_duration: duration, lockout_disable: off } = lockout;
  const whole = (value: unknown, pattern: RegExp): boolean => value === undefined || value === null || (typeof plainNumber(value) === "number" && pattern.test(goText(value)));
  if (!whole(threshold, /^\d{1,19}$/) || !whole(duration, /^-?\d{1,18}$/) || (off !== undefined && off !== null && typeof off !== "boolean")) throw refuse();
}

/** Lease times of a mount in seconds. 0, "system" and -1 stand for the time of the server. */
function readTtl(text: string): number {
  const seconds = text === "system" ? 0 : parseTtl(text);
  return seconds === -1 ? 0 : seconds;
}

function readLockout(raw: Record<string, unknown>, current: MountConfig["user_lockout_config"]): NonNullable<MountConfig["user_lockout_config"]> {
  const next = { ...current };
  const { lockout_threshold: threshold, lockout_duration: duration, lockout_counter_reset_duration: reset, lockout_disable: off } = raw;
  const given = (value: unknown): boolean => value !== undefined && value !== null;
  if ([threshold, duration, reset].some((value) => given(value) && !isText(value)) || (given(off) && typeof off !== "boolean")) throw badRequest("unable to convert given user lockout config information");
  if (given(threshold) && threshold !== "") {
    const text = textOf(threshold);
    const why = !/^\d+$/.test(text) ? "invalid syntax" : BigInt(text) >= 2n ** 64n ? "value out of range" : undefined;
    if (why) throw badRequest(`unable to parse user lockout threshold: strconv.ParseUint: parsing ${quote(text)}: ${why}`);
    next.user_lockout_threshold = Number(text);
  }
  if (given(duration) && duration !== "") next.user_lockout_duration = parseTtl(duration);
  if (given(reset) && reset !== "") next.user_lockout_counter_reset_duration = parseTtl(reset);
  if (typeof off === "boolean") next.user_lockout_disable = off;
  return next;
}

/** Reads the settings of a new mount that are checked before its type is. */
function newLimits(raw: Record<string, unknown>, table: MountTable, systemMax: number): Partial<MountConfig> {
  checkKinds(raw, table);
  const out: Partial<MountConfig> = {};
  for (const [name, label] of [["default_lease_ttl", "default"], ["max_lease_ttl", "max"]] as const) {
    if (raw[name] === undefined || raw[name] === null || raw[name] === "") continue;
    const text = textOf(raw[name]);
    try {
      out[name] = readTtl(text);
    } catch (error) {
      throw badRequest(`unable to parse ${label} TTL of ${text}: ${errorMessage(error)}`);
    }
  }
  const { default_lease_ttl: standard = 0, max_lease_ttl: max = 0 } = out;
  if (max !== 0 && standard > max) throw badRequest("given default lease TTL greater than given max lease TTL");
  if (standard > systemMax && max === 0) throw badRequest(`given default lease TTL greater than system max lease TTL of ${systemMax}`);
  if (standard < 0) throw badRequest("default TTL cannot be negative");
  if (table === "auth" && raw["token_type"] !== undefined && raw["token_type"] !== null && raw["token_type"] !== "") out.token_type = tokenType(textOf(raw["token_type"]));
  return out;
}

/** Reads the other settings of a new mount. */
function newRest(raw: Record<string, unknown>, table: MountTable, type: string): Partial<MountConfig> {
  const out: Partial<MountConfig> = {};
  if (raw["plugin_version"] !== undefined && raw["plugin_version"] !== null && raw["plugin_version"] !== "") {
    const version = fullVersion(textOf(raw["plugin_version"]));
    if (table === "secret" && /^kv(?:-v[12])?$/.test(type)) throw badRequest("cannot select non-builtin version of secrets plugin kv");
    if (version !== BUILTIN_VERSION) throw badRequest(`plugin not found in the catalog: ${type}, version=${version}`);
  }
  if (table === "secret" && typeof raw["force_no_cache"] === "boolean") out.force_no_cache = raw["force_no_cache"];
  if (typeof raw["trim_request_trailing_slashes"] === "boolean") out.trim_request_trailing_slashes = raw["trim_request_trailing_slashes"];
  for (const name of LISTS) if (raw[name] !== undefined && raw[name] !== null) out[name] = convertField(name, "comma-string-list", raw[name]) as string[];
  if (raw["listing_visibility"] !== undefined && raw["listing_visibility"] !== null) out.listing_visibility = visibility(textOf(raw["listing_visibility"]));
  if (raw["identity_token_key"] !== undefined && raw["identity_token_key"] !== null) out.identity_token_key = textOf(raw["identity_token_key"]);
  const lockout = raw["user_lockout_config"];
  if (table === "auth" && WITH_LOCKOUT.has(type) && isObject(lockout) && Object.keys(lockout).length > 0) out.user_lockout_config = readLockout(lockout, undefined);
  return out;
}

function tokenType(text: string): MountConfig["token_type"] & string {
  if (!TOKEN_TYPES.has(text)) throw badRequest("invalid value for 'token_type'");
  return text as MountConfig["token_type"] & string;
}

function visibility(text: string): string {
  if (!VISIBILITY.has(text)) throw badRequest(`invalid listing_visibility ${text}`);
  return text;
}

/** Reads the times and the lockout out of a change. These are the settings that are checked before all others. */
function changedLimits(raw: Record<string, unknown>, table: MountTable, type: string, current: MountConfig): Partial<MountConfig> {
  const out: Partial<MountConfig> = {};
  for (const name of ["default_lease_ttl", "max_lease_ttl"] as const) {
    if (raw[name] === undefined || raw[name] === null) continue;
    const text = convertField(name, "string", raw[name]) as string;
    if (text !== "") out[name] = readTtl(text);
  }
  const { default_lease_ttl: standard, max_lease_ttl: max } = { ...current, ...out };
  if (max !== 0 && standard > max) throw badRequest(`backend max lease TTL of ${max} would be less than backend default lease TTL of ${standard}`);
  if (standard < 0) throw badRequest("default TTL cannot be negative");
  const lockout = raw["user_lockout_config"];
  if (isObject(lockout) && Object.keys(lockout).length > 0) {
    if (table !== "auth" || !WITH_LOCKOUT.has(type)) throw badRequest(`tuning of user lockout configuration for auth type ${quote(type)} not allowed`);
    out.user_lockout_config = readLockout(lockout, current.user_lockout_config);
  }
  return out;
}

/** Reads the other settings out of a change. What was sent as null goes back to nothing. */
function changedRest(raw: Record<string, unknown>, table: MountTable): Partial<MountConfig> {
  const out: Partial<MountConfig> = {};
  const text = (name: string): string => (raw[name] === null ? "" : convertField(name, "string", raw[name]) as string);
  for (const name of LISTS) if (raw[name] !== undefined) out[name] = raw[name] === null ? [] : convertField(name, "comma-string-list", raw[name]) as string[];
  if (raw["listing_visibility"] !== undefined) out.listing_visibility = visibility(text("listing_visibility"));
  const trim = raw["trim_request_trailing_slashes"];
  if (trim !== undefined) out.trim_request_trailing_slashes = trim !== null && (convertField("trim_request_trailing_slashes", "bool", trim) as boolean);
  if (raw["token_type"] !== undefined) {
    if (table !== "auth") throw badRequest("'token_type' can only be modified on auth mounts");
    out.token_type = tokenType(text("token_type") || "default-service");
  }
  return out;
}

const MOUNT_FIELDS: Record<string, FieldSpec> = {
  path: { type: "string" }, type: { type: "string", description: "Kind of engine, such as 'kv'." }, description: { type: "string", description: "Text for people." },
  config: { type: "map", description: "Settings such as default_lease_ttl and max_lease_ttl." }, local: { type: "bool" }, seal_wrap: { type: "bool" }, external_entropy_access: { type: "bool" },
  options: { type: "kv-pairs", description: "Options of the engine, such as version=2 for kv." }, plugin_name: { type: "string" }, plugin_version: { type: "string" },
};

const TUNE_FIELDS: Record<string, FieldSpec> = {
  path: { type: "string" }, default_lease_ttl: { type: "string" }, max_lease_ttl: { type: "string" }, description: { type: "string" }, options: { type: "kv-pairs" }, force_no_cache: { type: "any" },
  audit_non_hmac_request_keys: { type: "comma-string-list" }, audit_non_hmac_response_keys: { type: "comma-string-list" }, listing_visibility: { type: "string" },
  passthrough_request_headers: { type: "comma-string-list" }, allowed_response_headers: { type: "comma-string-list" }, token_type: { type: "string" }, user_lockout_config: { type: "map" },
  plugin_version: { type: "string" }, identity_token_key: { type: "string" }, trim_request_trailing_slashes: { type: "bool" },
};

export function mountPaths(ctx: SystemContext): PathSpec[] {
  const { core, namespace } = ctx;
  const migrations = new Map<string, { source_mount: string; target_mount: string; status: string }>();

  const checkKey = async (config: Partial<MountConfig>): Promise<void> => {
    if (config.identity_token_key && !(await core.identity.hasKey(namespace, config.identity_token_key))) throw badRequest(`key ${quote(config.identity_token_key)} does not exist`);
  };

  const clean = (data: FieldData): string => `${data.string("path").replace(/^\/+|\/+$/g, "")}/`;
  const find = (table: MountTable, path: string): Mount | undefined => core.mounts.get(namespace.id, table === "auth" ? `auth/${path}` : path);

  const table = (kind: MountTable): Response => ({ data: Object.fromEntries(core.mounts.list(namespace.id, kind).map((m) => [m.record.path, showMount(ctx, m.record)])) });

  const read = (kind: MountTable) => (_r: Request, data: FieldData): Response => {
    const path = clean(data);
    const mount = find(kind, path);
    if (!mount) throw badRequest(kind === "auth" ? `No auth engine at ${path}` : `No secret engine mount at ${path}`);
    return { data: showMount(ctx, mount.record) };
  };

  const enable = (kind: MountTable) => async (_r: Request, data: FieldData): Promise<undefined> => {
    let type = data.string("type");
    const raw = data.map("config");
    const limits = newLimits(raw, kind, core.maxTtl);
    if (type === "plugin") type = data.string("plugin_name") || (typeof raw["plugin_name"] === "string" ? raw["plugin_name"] : "");
    if (!type) throw badRequest("backend type must be specified as a string");
    const options: Record<string, string> = data.has("options") ? { ...data.pairs("options") } : {};
    if (options["version"] && !(kind === "secret" && /^kv(?:-v[12])?$/.test(type))) throw badRequest(`${kind === "auth" ? "auth method" : "secrets engine"} ${quote(type)} does not allow setting a version`);
    if (kind === "secret" && /^kv-v[12]$/.test(type)) {
      options["version"] = type.slice(4);
      type = "kv";
    }
    const config = { ...limits, ...newRest(raw, kind, type) };
    await checkKey(config);
    await core.mounts.mount(namespace, {
      table: kind, path: data.string("path"), type, description: data.string("description"), local: data.bool("local"), seal_wrap: data.bool("seal_wrap"),
      external_entropy_access: data.bool("external_entropy_access"), options: data.raw["options"] === null && Object.keys(options).length === 0 ? null : options, config,
    });
    return undefined;
  };

  const disable = (kind: MountTable) => async (_r: Request, data: FieldData): Promise<undefined> => {
    await core.mounts.unmount(namespace, kind, data.string("path"));
    return undefined;
  };

  /** `sys/mounts/auth/x/tune` and `sys/auth/x/tune` are the same thing. */
  const tuned = (kind: MountTable, data: FieldData, change = false): Mount => {
    const path = clean(data);
    const mount = kind === "secret" && path.startsWith("auth/") ? find("auth", path.slice(5)) : find(kind, path);
    if (change && kind === "secret" && (path === "sys/" || path === "cubbyhole/")) throw badRequest(`cannot tune ${quote(path)}`);
    if (!mount) throw badRequest(change ? `tune of path ${quote(kind === "auth" ? `auth/${path}` : path)} failed: no mount entry found` : "invalid request");
    return mount;
  };

  const readTune = (kind: MountTable) => (_r: Request, data: FieldData): Response => {
    const { record } = tuned(kind, data);
    const shown = showMount(ctx, record, true)["config"] as Record<string, unknown>;
    delete shown["user_lockout_config"];
    return {
      data: {
        ...shown, description: record.description, ...(record.external_entropy_access ? { external_entropy_access: true } : {}), ...(record.config.user_lockout_config ? showLockout(record.config.user_lockout_config) : {}),
        ...(record.options && Object.keys(record.options).length > 0 ? { options: record.options } : {}), ...(record.plugin_version ? { plugin_version: record.plugin_version } : {}),
      },
    };
  };

  const tune = (kind: MountTable) => async (request: Request, data: FieldData): Promise<Response | undefined> => {
    const mount = tuned(kind, data, true);
    const { record } = mount;
    const change: Partial<MountRecord> = {};
    const raw = request.data;
    const limits = changedLimits(raw, record.table, record.type, record.config);
    if (data.has("plugin_version")) {
      const version = fullVersion(data.string("plugin_version"));
      if (version !== BUILTIN_VERSION) throw badRequest(`plugin not found in the catalog: ${record.type}, version=${version}`);
      change.plugin_version = version;
    }
    const key = raw["identity_token_key"] === undefined ? {} : { identity_token_key: data.string("identity_token_key") };
    await checkKey(key);
    change.config = { ...record.config, ...limits, ...key, ...changedRest(raw, record.table) };
    if (data.has("description")) change.description = data.string("description");
    let restart = false;
    const upgraded = record.options?.["version"] !== "2"; // before the change
    if (data.has("options")) {
      const next = { ...record.options, ...data.pairs("options") };
      for (const [key, value] of Object.entries(next)) if (value === "") delete next[key];
      if (record.type === "kv") {
        const before = record.options?.["version"] ?? "1";
        const after = next["version"] ?? "1";
        if (data.pairs("options")["version"] === "") throw badRequest("invalid version provided: 0");
        if (after !== "1" && after !== "2") throw badRequest(`invalid version provided: ${after}`);
        if (before === "2" && after === "1") throw badRequest("cannot downgrade mount from version 2");
      }
      restart = JSON.stringify(next) !== JSON.stringify(record.options ?? {});
      change.options = next;
    }
    await core.mounts.update(mount, change, restart);
    return upgraded && change.options?.["version"] === "2" ? {} : undefined;
  };

  /** Splits a full path in the namespace it lies in and the mount below it. */
  const locate = (path: string): { namespace: NamespaceRecord; point: string } => {
    const { namespace: home, path: point } = core.namespaces.resolve("", namespace.path + path);
    return { namespace: home, point };
  };

  const remount = (_r: Request, data: FieldData): Response => {
    const from = data.string("from");
    const to = data.string("to");
    if (!from || !to) throw badRequest("both 'from' and 'to' path must be specified as a string");
    if (from.trim() !== from) throw badRequest("'from' path cannot contain trailing whitespace");
    if (to.trim() !== to) throw badRequest("'to' path cannot contain trailing whitespace");
    const source = locate(`${from.replace(/^\/+|\/+$/g, "")}/`);
    const target = locate(`${to.replace(/^\/+|\/+$/g, "")}/`);
    if (target.point.startsWith("auth/") !== source.point.startsWith("auth/")) throw badRequest(`cannot remount to destination ${target.point}`);
    const kind = source.point.startsWith("auth/") ? "auth" : "secret";
    try {
      MountManager.cleanPath(kind, kind === "auth" ? target.point.slice(5) : target.point);
    } catch {
      throw badRequest(`cannot remount to destination ${target.point}`);
    }
    const mount = core.mounts.get(source.namespace.id, source.point);
    if (!mount) throw badRequest(`no matching mount at ${quote(source.namespace.path + source.point)}`);
    if (OWN_TYPES.has(mount.record.type)) throw badRequest(`cannot remount ${quote(source.point)}`);
    if (core.mounts.get(target.namespace.id, target.point)) throw badRequest(`path already in use at ${quote(target.namespace.path + target.point)}`);
    const id = uuid();
    const state = { source_mount: source.namespace.path + source.point, target_mount: target.namespace.path + target.point, status: "in-progress" };
    migrations.set(id, state);
    if (migrations.size > 1000) migrations.delete(migrations.keys().next().value!);
    void core.mounts.move(source, target).then(() => {
      state.status = "success";
      ctx.config.logger.info("mount migration completed", { migration_id: id, ...state });
    }, (error: unknown) => {
      state.status = "failure";
      ctx.config.logger.error("mount migration failed", { migration_id: id, error: errorMessage(error) });
    });
    return { data: { migration_id: id }, warnings: ["Mount move has been queued. Progress will be reported in Vault's server log, tagged with the returned migration_id"] };
  };

  /** What the caller may see of a mount: everything it has some right on, plus what is public. */
  const viewer = async (request: Request): Promise<Acl | undefined> =>
    request.clientToken ? core.aclOf(await core.authenticate(request.clientToken, namespace, request.connection?.remoteAddress)) : undefined;

  const uiMounts = async (request: Request): Promise<Response> => {
    const acl = await viewer(request);
    const show = (kind: MountTable): Record<string, unknown> => Object.fromEntries(core.mounts.list(namespace.id, kind).flatMap(({ record }) => {
      if (acl?.hasAccessBelow(namespace.path + mountPoint(record))) return [[record.path, showMount(ctx, record, true)]];
      return !acl && record.config.listing_visibility === "unauth" ? [[record.path, { description: record.description, options: record.options, type: record.type }]] : [];
    }));
    return { data: { auth: show("auth"), secret: show("secret") }, plainMount: true };
  };

  const uiMount = async (request: Request, data: FieldData): Promise<Response> => {
    const path = `${data.string("path").replace(/^\/+|\/+$/g, "")}/`;
    const acl = await viewer(request);
    if (!acl) throw permissionDenied();
    const mount = core.mounts.route(namespace.id, path);
    if (!mount || !acl.hasAccessBelow(namespace.path + mountPoint(mount.record))) {
      throw new LogicalError(403, `preflight capability check returned 403, please ensure client's policies grant access to path ${quote(path)}`);
    }
    return { data: { ...showMount(ctx, mount.record, true), path: mount.record.path }, plainMount: true };
  };

  const paths: PathSpec[] = [];
  for (const [kind, base] of [["secret", "mounts"], ["auth", "auth"]] as const) {
    paths.push(
      { pattern: base, summary: kind === "auth" ? "Lists the login methods." : "Lists the secrets engines.", operations: { read: () => table(kind) } },
      { pattern: `${base}/(?<path>.+?)/tune/?`, summary: "Reads and changes the settings of a mount.", fields: TUNE_FIELDS, operations: { read: readTune(kind), update: tune(kind) } },
      { pattern: `${base}/(?<path>.+?)/?`, summary: "Enables, shows and disables a mount.", fields: MOUNT_FIELDS, operations: { read: read(kind), update: enable(kind), delete: disable(kind) } },
    );
  }
  paths.push(
    { pattern: "remount", summary: "Moves a mount to another path.", fields: { from: { type: "string" }, to: { type: "string" } }, operations: { update: remount } },
    {
      pattern: "remount/status/(?<migration_id>.+)", summary: "Shows how far a move is.", fields: { migration_id: { type: "string" } },
      operations: {
        read: (_r, d) => {
          const state = migrations.get(d.string("migration_id"));
          if (!state) throw notFound();
          return { data: { migration_id: d.string("migration_id"), migration_info: { ...state } } };
        },
      },
    },
    { pattern: "internal/ui/mounts", summary: "Mounts the caller can see.", operations: { read: uiMounts } },
    { pattern: "internal/ui/mounts/(?<path>.+)", summary: "Shows the mount a path belongs to.", fields: { path: { type: "string" } }, operations: { read: uiMount } },
    {
      pattern: "internal/ui/resultant-acl", summary: "All rights of the caller.", operations: on(["read"], async (request) => {
        const caller = (await core.tokens.lookup(request.clientToken!))!;
        if (caller.numUses < 0) throw permissionDenied("invalid token");
        const acl = core.aclOf(caller);
        const { exact_paths, glob_paths, root } = acl.describe();
        return { data: { chroot_namespace: "", ...(root ? {} : { exact_paths, glob_paths }), root } };
      }),
    },
  );
  return paths;
}
