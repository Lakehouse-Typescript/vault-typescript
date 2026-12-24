import type { BackendConfig } from "../../core/types.ts";
import { FieldData, listResponse, named, type Backend, type FieldSpec, type PathSpec } from "../../logical/framework.ts";
import type { Request, Response } from "../../logical/types.ts";
import { LogicalError, badRequest, errorMessage, internalError, notFound, unsupportedPath } from "../../util/errors.ts";
import { formatDuration } from "../../util/duration.ts";
import { isObject } from "../../util/json.ts";
import { randomHex, uuid } from "../../util/random.ts";
import { TOKEN_FIELDS, applyTokenParams, emptyTokenParams, parseCidrs, parsePolicies, readTokenParams, showTokenParams, type TokenParams } from "../token-fields.ts";
import { PAGE_FIELDS, pageOf } from "../token.ts";
import { Roles, badCidr, isSubset, type Role } from "./approle/roles.ts";
import { SecretIds, addressProblem, showSecretId, type NewSecretId } from "./approle/secret-ids.ts";
import { ALIAS_METADATA, LEGACY_FIELDS, checkTokenAddress, hasEntries, readLegacy, showLegacy, type LegacyNames } from "./common.ts";
import { quote } from "../../util/quote.ts";

const LEGACY: LegacyNames = { policies: "token_policies", period: "token_period" };
const NAME: FieldSpec = { type: "lowercase-string", description: "Name of the role." };
const CIDRS: FieldSpec = { type: "comma-string-list", description: "Networks from which a secret ID may be used." };
const SECRET_ID: Record<string, FieldSpec> = { role_name: NAME, secret_id: { type: "string", description: "The secret ID." } };
const ACCESSOR: Record<string, FieldSpec> = { role_name: NAME, secret_id_accessor: { type: "string", description: "Accessor of the secret ID." } };
const NEW_SECRET_ID: Record<string, FieldSpec> = {
  role_name: NAME, metadata: { type: "string", description: "Text to keep with the secret ID and its tokens, as a JSON object of strings." }, cidr_list: CIDRS, token_bound_cidrs: TOKEN_FIELDS.token_bound_cidrs,
  num_uses: { type: "int", description: "How often the secret ID works. 0 means without limit." }, ttl: { type: "duration", description: "How long the secret ID works." },
};
const ROLE_FIELDS: Record<string, FieldSpec> = {
  role_name: NAME, role_id: { type: "string", description: "Identifier of the role for logins. Made up when left out." },
  bind_secret_id: { type: "bool", default: true, description: "Whether a login needs a secret ID." },
  bound_cidr_list: { ...CIDRS, deprecated: true }, secret_id_bound_cidrs: CIDRS,
  secret_id_num_uses: { type: "int", description: "How often a new secret ID works. 0 means without limit." }, secret_id_ttl: { type: "duration", description: "How long a new secret ID works." },
  local_secret_ids: { type: "bool", description: "Keep secret IDs on this cluster only. Can't be changed later." },
  policies: LEGACY_FIELDS.policies, period: LEGACY_FIELDS.period, alias_metadata: ALIAS_METADATA, ...TOKEN_FIELDS,
};

const DAY = 86_400_000;

function checkCidrs(list: readonly string[], fail: (text: string) => LogicalError, label = "CIDR"): void {
  const bad = badCidr(list);
  if (bad !== undefined) throw fail(`failed to validate ${label} blocks: invalid CIDR address: ${bad}`);
}

/** Reads metadata as a JSON object of strings or as "key=value" pairs. */
function parseMetadata(text: string): Record<string, string> {
  const trimmed = text.trim();
  if (trimmed === "") return {};
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (isObject(parsed) && Object.values(parsed).every((v) => typeof v === "string")) return parsed as Record<string, string>;
  } catch { /* Not JSON, so it has to be pairs. */ }
  const pairs = trimmed.split(",").map((item) => /^([^=]+)=(.*)$/s.exec(item.trim()));
  if (pairs.includes(null)) throw badRequest("failed to parse metadata: failed to parse the input: invalid <key,value> format");
  return Object.fromEntries(pairs.map((pair) => [pair![1]!.trim(), pair![2]!.trim()]));
}

/** What the paths below a role can read, change and reset. */
interface Setting {
  readonly path: string;
  readonly fields: Record<string, FieldSpec>;
  readonly summary: string;
  read(role: Role): Response;
  update?(role: Role, data: FieldData): void;
  reset?(role: Role): void;
}

function requireField(data: FieldData, name: string, label = name): void {
  if (!data.has(name)) throw badRequest(`missing ${label}`);
}

/** A setting under its old and new name, kept in `params`. */
function sharedSetting(path: string, current: "token_policies" | "token_period", missing: string, empty: TokenParams, check?: (role: Role, data: FieldData) => void): Setting {
  const old = current.slice("token_".length);
  const names = { [old]: current };
  return {
    path, fields: { [old]: ROLE_FIELDS[old]!, [current]: ROLE_FIELDS[current]! }, summary: `Setting '${current}' of a role.`,
    read: (role) => ({ data: { [current]: role.params[current], ...showLegacy(names, role.params, role.legacy) } }),
    update: (role, data) => {
      if (!data.has(old)) requireField(data, current, missing);
      role.legacy = readLegacy(data, LEGACY, role.params, role.legacy);
      if (data.has(current)) Object.assign(role.params, { [current]: current === "token_policies" ? parsePolicies(data.list(current)) : data.any(current) });
      check?.(role, data);
    },
    reset: (role) => {
      Object.assign(role.params, { [current]: empty[current] });
      role.legacy = role.legacy.filter((name) => name !== old);
    },
  };
}

function settings(maxTtl: () => number): Setting[] {
  const empty = emptyTokenParams();
  const simple = (name: string, read: (role: Role) => unknown): Pick<Setting, "path" | "fields" | "summary" | "read"> => ({
    path: name.replaceAll("_", "-"), fields: { [name]: ROLE_FIELDS[name]! }, summary: `Setting '${name}' of a role.`, read: (role) => ({ data: { [name]: read(role) } }),
  });
  const secretCidrs = (role: Role, data: FieldData, name: string): void => {
    if (!data.has(name)) return;
    const list = data.list(name);
    if (list.length === 0) throw badRequest("missing bound_cidr_list");
    checkCidrs(list, badRequest);
    role.secretIdBoundCidrs = list;
  };
  return [
    sharedSetting("policies", "token_policies", "token_policies", empty),
    sharedSetting("period", "token_period", "period", empty, (role, data) => {
      if (role.params.token_period > maxTtl()) throw periodTooLong(data, maxTtl());
    }),
    {
      ...simple("bound_cidr_list", () => null),
      read: () => ({ data: { bound_cidr_list: null }, warnings: ['The "bound_cidr_list" field is deprecated and will be removed. Please use "secret_id_bound_cidrs" instead.'] }),
      // The networks have moved to the setting below, which is the one to delete.
      update: (role, data) => secretCidrs(role, data, "bound_cidr_list"), reset: () => undefined,
    },
    {
      ...simple("secret_id_bound_cidrs", (role) => role.secretIdBoundCidrs),
      update: (role, data) => secretCidrs(role, data, "secret_id_bound_cidrs"), reset: (role) => { role.secretIdBoundCidrs = null; },
    },
    {
      ...simple("token_bound_cidrs", (role) => (role.params.token_bound_cidrs.length > 0 ? role.params.token_bound_cidrs : null)),
      update: (role, data) => {
        try {
          if (data.has("token_bound_cidrs")) role.params.token_bound_cidrs = parseCidrs(data.list("token_bound_cidrs"));
        } catch (error) {
          throw badRequest(`failed to parse token_bound_cidrs: ${errorMessage(error)}`);
        }
      },
      reset: (role) => { role.params.token_bound_cidrs = []; },
    },
    {
      ...simple("bind_secret_id", (role) => role.bindSecretId),
      update: (role, data) => { requireField(data, "bind_secret_id"); role.bindSecretId = data.bool("bind_secret_id"); }, reset: (role) => { role.bindSecretId = true; },
    },
    {
      ...simple("secret_id_num_uses", (role) => role.secretIdNumUses),
      update: (role, data) => { requireField(data, "secret_id_num_uses"); role.secretIdNumUses = usesOf(data, "secret_id_num_uses"); }, reset: (role) => { role.secretIdNumUses = 0; },
    },
    {
      ...simple("secret_id_ttl", (role) => role.secretIdTtl),
      update: (role, data) => { requireField(data, "secret_id_ttl"); role.secretIdTtl = data.number("secret_id_ttl"); }, reset: (role) => { role.secretIdTtl = 0; },
    },
    {
      ...simple("token_num_uses", (role) => role.params.token_num_uses),
      update: (role, data) => {
        requireField(data, "token_num_uses");
        if (data.number("token_num_uses") < 0) throw badRequest("'token_num_uses' cannot be negative");
        role.params.token_num_uses = data.number("token_num_uses");
      },
      reset: (role) => { role.params.token_num_uses = 0; },
    },
    {
      ...simple("token_ttl", (role) => role.params.token_ttl),
      update: (role, data) => {
        requireField(data, "token_ttl");
        const ttl = data.number("token_ttl");
        if (role.params.token_max_ttl > 0 && ttl > role.params.token_max_ttl) throw badRequest("token_ttl should not be greater than token_max_ttl");
        role.params.token_ttl = ttl;
      },
      reset: (role) => { role.params.token_ttl = 0; },
    },
    {
      ...simple("token_max_ttl", (role) => role.params.token_max_ttl),
      update: (role, data) => {
        requireField(data, "token_max_ttl");
        const max = data.number("token_max_ttl");
        if (max > 0 && role.params.token_ttl > max) throw badRequest("token_max_ttl should be greater than or equal to token_ttl");
        role.params.token_max_ttl = max;
      },
      reset: (role) => { role.params.token_max_ttl = 0; },
    },
    simple("local_secret_ids", (role) => role.localSecretIds),
  ];
}

/** What a write that uses the old name asks for. The new name wins. */
const oldPeriod = (data: FieldData): number => data.number(data.has("token_period") ? "token_period" : "period");

/** The text shows no value when only the new name was sent, as clients know it. */
function periodTooLong(data: FieldData, max: number): LogicalError {
  return badRequest(`period of "${formatDuration(data.has("period") ? oldPeriod(data) : 0)}" is greater than the backend's maximum lease TTL of "${formatDuration(max)}"`);
}

function usesOf(data: FieldData, name: string): number {
  const uses = data.number(name);
  if (uses < 0) throw badRequest(`${name} cannot be negative`);
  return uses;
}

/** The approle login method: machines log in with a role ID and, as a rule, a secret ID. */
export function approleBackend(config: BackendConfig): Backend {
  const { storage, logger } = config;
  const roles = new Roles(storage);
  const secrets = new SecretIds(storage);
  const stop = new AbortController();
  let tidying = false;
  let lastSweep = 0;

  /** Changes a role that has to exist. */
  const change = (name: string, missing: () => LogicalError, work: (role: Role) => void): Promise<void> => roles.locked(name, async () => {
    const role = await roles.get(name);
    if (!role) throw missing();
    const before = role.roleId;
    work(role);
    await roles.save(role, before);
  });

  const roleOf = async (data: FieldData, missing: (text: string) => LogicalError): Promise<Role> => {
    const role = await roles.get(data.string("role_name"));
    if (!role) throw missing(`role ${quote(data.string("role_name"))} does not exist`);
    return role;
  };

  const writeRole = async (data: FieldData): Promise<Response | undefined> => {
    const name = data.string("role_name");
    return roles.locked(name, async () => {
      const found = await roles.get(name);
      const role: Role = found ?? {
        name, uid: uuid(), hmacKey: randomHex(32), roleId: uuid(), bindSecretId: true, secretIdBoundCidrs: null, secretIdNumUses: 0, secretIdTtl: 0, localSecretIds: false,
        params: emptyTokenParams(), aliasMetadata: {}, legacy: [],
      };
      const before = found?.roleId;
      const warnings: string[] = [];
      const asked = data.string("token_type");
      if (data.has("token_type") && (asked === "default-batch" || asked === "default-service")) {
        const meant = asked.slice(8);
        data = new FieldData({ ...data.raw, token_type: meant }, data.specs);
        warnings.push(`${asked} has no useful meaning; adjusting to ${meant}`);
      }
      readTokenParams(data, role.params);
      if (data.has("local_secret_ids")) {
        if (found) throw badRequest("local_secret_ids can only be modified during role creation");
        role.localSecretIds = data.bool("local_secret_ids");
      }
      role.legacy = readLegacy(data, LEGACY, role.params, role.legacy);
      if (data.has("period") && oldPeriod(data) > config.system.maxTtl()) throw periodTooLong(data, config.system.maxTtl());
      if (data.has("role_id")) {
        role.roleId = data.string("role_id");
        if (role.roleId === "") throw badRequest("invalid role_id supplied, or failed to generate a role_id");
      }
      if (data.has("bind_secret_id")) role.bindSecretId = data.bool("bind_secret_id");
      const networks = ["secret_id_bound_cidrs", "bound_cidr_list"].find((field) => data.has(field));
      if (networks) {
        checkCidrs(data.list(networks), internalError);
        role.secretIdBoundCidrs = data.list(networks);
      }
      if (data.has("secret_id_num_uses")) role.secretIdNumUses = usesOf(data, "secret_id_num_uses");
      if (data.has("secret_id_ttl")) role.secretIdTtl = data.number("secret_id_ttl");
      role.aliasMetadata = data.pairs("alias_metadata");
      await roles.save(role, before);
      if (role.params.token_max_ttl > config.system.maxTtl()) warnings.push("token_max_ttl is greater than the backend mount's maximum TTL value; issued tokens' max TTL value will be truncated");
      return warnings.length > 0 ? { warnings } : undefined;
    });
  };

  const showRole = (role: Role): Record<string, unknown> => ({
    ...showTokenParams(role.params), ...showLegacy(LEGACY, role.params, role.legacy), alias_metadata: role.aliasMetadata, bind_secret_id: role.bindSecretId, local_secret_ids: role.localSecretIds,
    secret_id_bound_cidrs: role.secretIdBoundCidrs, secret_id_num_uses: role.secretIdNumUses, secret_id_ttl: role.secretIdTtl,
  });

  const removeRole = async (name: string): Promise<void> => {
    const role = await roles.locked(name, async () => {
      const found = await roles.get(name);
      if (found) await roles.delete(found);
      return found;
    });
    // Without the role its secret IDs are worthless already. If this stops half way, the next sweep goes on.
    if (role) await secrets.destroyAll(role.uid);
  };

  const newSecretId = async (data: FieldData, secretId: string): Promise<Response> => {
    if (secretId === "") throw badRequest("missing secret_id");
    const role = await roleOf(data, (text) => new LogicalError(404, text));
    if (!role.bindSecretId) throw badRequest("bind_secret_id is not set on the role");
    const wanted = readNewSecretId(role, data, config.system.maxTtl());
    const entry = await secrets.create(role, secretId, wanted);
    if (!entry) throw internalError("failed to store secret_id: SecretID is already registered");
    return { data: { secret_id: secretId, secret_id_accessor: entry.accessor, secret_id_num_uses: entry.numUses, secret_id_ttl: entry.ttl } };
  };

  const login = async (request: Request, data: FieldData): Promise<Response> => {
    const roleId = data.string("role_id");
    if (roleId === "") throw badRequest("missing role_id");
    const role = await roles.byRoleId(roleId);
    if (!role) throw badRequest("invalid role or secret ID");
    const address = request.connection?.remoteAddress ?? "";
    let metadata: Record<string, string> = {};
    let networks = role.params.token_bound_cidrs;
    if (role.bindSecretId) {
      const secretId = data.string("secret_id");
      if (secretId === "") throw badRequest("missing secret_id");
      const entry = await secrets.use(role, secretId);
      if (!entry) throw new LogicalError(400, "invalid role or secret ID", { invalidCredentials: true });
      const problem = addressProblem(address, role, entry);
      if (problem) throw badRequest(problem);
      metadata = entry.metadata;
      if (entry.tokenBoundCidrs.length > 0) networks = parseCidrs(entry.tokenBoundCidrs);
    } else {
      const problem = addressProblem(address, role, undefined);
      if (problem) throw badRequest(problem);
      // Without a secret ID the networks are all that guards the role.
      checkTokenAddress(address, networks);
    }
    const shown = { ...metadata, role_name: role.name };
    const auth = applyTokenParams(role.params, {
      metadata: shown, internalData: { role_name: role.name }, renewable: true,
      alias: { name: role.roleId, metadata: shown, ...(hasEntries(role.aliasMetadata) ? { customMetadata: role.aliasMetadata } : {}) },
    });
    auth.boundCidrs = networks;
    return { auth };
  };

  const sweep = async (): Promise<void> => {
    if (tidying) return;
    tidying = true;
    try {
      const live = async (): Promise<Set<string>> => {
        const all = await Promise.all((await roles.names()).map((name) => roles.get(name)));
        return new Set(all.flatMap((role) => (role ? [role.uid] : [])));
      };
      const dropped = await secrets.tidy(live, stop.signal);
      if (dropped > 0) logger.info("removed secret IDs that were out of date", { count: dropped });
    } finally {
      tidying = false;
      lastSweep = Date.now();
    }
  };

  const at = `role/${named("role_name")}`;
  const roleExists = async (_request: Request, data: FieldData): Promise<boolean> => (await roles.get(data.string("role_name"))) !== undefined;

  const settingPath = (setting: Setting): PathSpec => ({
    pattern: `${at}/${setting.path}`, fields: { role_name: NAME, ...setting.fields }, summary: setting.summary,
    operations: {
      read: async (_request, data) => setting.read(await roleOf(data, notFound)),
      ...(setting.update ? { update: (_request, data) => change(data.string("role_name"), unsupportedPath, (role) => setting.update!(role, data)) } : {}),
      ...(setting.reset ? {
        delete: async (_request, data) => {
          if (await roles.get(data.string("role_name"))) await change(data.string("role_name"), notFound, (role) => setting.reset!(role));
        },
      } : {}),
    },
  });

  const paths: PathSpec[] = [
    {
      pattern: "login", summary: "Log in with a role ID and a secret ID.",
      fields: { role_id: { type: "string", required: true, description: "Identifier of the role." }, secret_id: { type: "string", default: "", description: "A secret ID of the role." } },
      operations: {
        update: login,
        "alias-lookahead": (_request, data) => (data.string("role_id") === "" ? undefined : { auth: { alias: { name: data.string("role_id") } } }),
        "resolve-role": async (_request, data) => {
          const role = await roles.byRoleId(data.string("role_id"));
          return role && { data: { role: role.name } };
        },
      },
    },
    {
      pattern: "role", fields: PAGE_FIELDS, summary: "Lists the roles.", operations: { list: async (_request, data) => listResponse(await roles.names(pageOf(data))) },
    },
    {
      pattern: at, fields: ROLE_FIELDS, exists: roleExists, summary: "Manages a role.",
      operations: {
        read: async (_request, data) => ({ data: showRole(await roleOf(data, notFound)) }),
        update: (_request, data) => writeRole(data),
        delete: (_request, data) => removeRole(data.string("role_name")),
      },
    },
    {
      pattern: `${at}/role-id`, fields: { role_name: NAME, role_id: ROLE_FIELDS["role_id"]! }, summary: "Reads or changes the role ID.",
      operations: {
        read: async (_request, data) => ({ data: { role_id: (await roleOf(data, notFound)).roleId } }),
        update: (_request, data) => change(data.string("role_name"), unsupportedPath, (role) => {
          role.roleId = data.string("role_id");
          if (role.roleId === "") throw badRequest("missing role_id");
        }),
      },
    },
    {
      pattern: `${at}/secret-id`, fields: { ...NEW_SECRET_ID, ...PAGE_FIELDS }, summary: "Makes secret IDs and lists their accessors.",
      operations: {
        update: (_request, data) => newSecretId(data, uuid()),
        list: async (_request, data) => listResponse(pageThrough(await secrets.accessors(await roleOf(data, badRequest)), data)),
      },
    },
    {
      pattern: `${at}/custom-secret-id`, fields: { ...NEW_SECRET_ID, ...SECRET_ID }, summary: "Registers a secret ID chosen by the caller.",
      operations: { update: (_request, data) => newSecretId(data, data.string("secret_id")) },
    },
    {
      pattern: `${at}/secret-id/lookup`, fields: SECRET_ID, summary: "Shows what is known about a secret ID.",
      operations: {
        update: async (_request, data) => {
          if (data.string("secret_id") === "") throw badRequest("missing secret_id");
          const entry = await secrets.find(await roleOf(data, internalError), data.string("secret_id"));
          return entry && { data: showSecretId(entry) };
        },
      },
    },
    {
      pattern: `${at}/secret-id/destroy`, fields: SECRET_ID, summary: "Destroys a secret ID.", operations: both(async (data) => {
        if (data.string("secret_id") === "") throw badRequest("missing secret_id");
        await secrets.destroy(await roleOf(data, internalError), data.string("secret_id"));
      }),
    },
    {
      pattern: `${at}/secret-id-accessor/lookup`, fields: ACCESSOR, summary: "Shows what is known about the secret ID of an accessor.",
      operations: {
        update: async (_request, data) => {
          const accessor = accessorOf(data);
          const found = await secrets.byAccessor(await roleOf(data, internalError), accessor);
          if (!found) return { status: 404, data: { error: `failed to find accessor entry for secret_id_accessor: ${quote(accessor)}` }, plainMount: true };
          return found.entry && { data: showSecretId(found.entry) };
        },
      },
    },
    {
      pattern: `${at}/secret-id-accessor/destroy`, fields: ACCESSOR, summary: "Destroys the secret ID of an accessor.", operations: both(async (data) => {
        const accessor = accessorOf(data);
        const role = await roleOf(data, internalError);
        const found = await secrets.byAccessor(role, accessor);
        if (!found) throw internalError(`failed to find accessor entry for secret_id_accessor: ${quote(accessor)}`);
        if (found.foreign) throw new LogicalError(403, "invalid secret id accessor");
        await secrets.destroyHash(role, found.hash);
      }),
    },
    {
      pattern: "tidy/secret-id", summary: "Removes secret IDs that are out of date.",
      operations: {
        update: () => {
          if (tidying) return { warnings: ["Tidy operation already in progress."] };
          void sweep().catch((error: unknown) => logger.error("the clean-up of secret IDs failed", { error: errorMessage(error) }));
          return { status: 202, warnings: ["Tidy operation successfully started. Any information from the operation will be printed to Vault's server logs."] };
        },
      },
    },
    ...settings(() => config.system.maxTtl()).map(settingPath),
  ];

  return {
    help: "Logs machines and services in by a role ID and a secret ID.",
    paths,
    special: { unauthenticated: ["login"] },
    renewAuth: async (_request, auth) => {
      const name = String(auth.internalData["role_name"] ?? "");
      const role = await roles.get(name);
      if (!role) throw badRequest(`role ${quote(name)} does not exist during renewal`);
      return { auth: { ttl: role.params.token_ttl, maxTtl: role.params.token_max_ttl, period: role.params.token_period } };
    },
    periodic: async () => {
      if (Date.now() - lastSweep >= DAY / 24) await sweep();
    },
    close: () => stop.abort(),
  };
}

function accessorOf(data: FieldData): string {
  if (data.string("secret_id_accessor") === "") throw badRequest("missing secret_id_accessor");
  return data.string("secret_id_accessor");
}

/** The same work for a write and a delete. */
function both(work: (data: FieldData) => Promise<void>): PathSpec["operations"] {
  return { update: (_request, data) => work(data), delete: (_request, data) => work(data) };
}

function pageThrough(names: string[], data: FieldData): string[] {
  const { after, limit } = pageOf(data);
  const start = after ? names.filter((name) => name > after) : names;
  return limit ? start.slice(0, limit) : start;
}

/** Limits of a new secret ID. The role sets the upper bounds. */
function readNewSecretId(role: Role, data: FieldData, maxTtl: number): NewSecretId {
  const within = (list: string[], outer: readonly string[]): string[] => {
    if (outer.length > 0 && !isSubset(outer, list)) {
      const show = (cidrs: readonly string[]): string => `[${cidrs.map((c) => JSON.stringify(c)).join(" ")}]`;
      throw internalError(`failed to verify subset relationship between CIDR blocks on the role ${show(outer)} and CIDR blocks on the secret ID ${show(list)}`);
    }
    return list;
  };
  const cidrList = data.list("cidr_list");
  checkCidrs(cidrList, internalError);
  within(cidrList, role.secretIdBoundCidrs ?? []);
  const tokenBoundCidrs = data.list("token_bound_cidrs");
  checkCidrs(tokenBoundCidrs, internalError, "token CIDR");
  within(tokenBoundCidrs, role.params.token_bound_cidrs);
  let numUses = role.secretIdNumUses;
  if (data.has("num_uses")) {
    numUses = data.number("num_uses");
    if (numUses < 0) throw badRequest("num_uses cannot be negative");
    if (role.secretIdNumUses > 0 && (numUses === 0 || numUses > role.secretIdNumUses)) throw badRequest("num_uses cannot be higher than the role's secret_id_num_uses");
  }
  let ttl = role.secretIdTtl;
  if (data.has("ttl")) {
    ttl = data.number("ttl");
    if (role.secretIdTtl > 0 && (ttl === 0 || ttl > role.secretIdTtl)) throw badRequest("ttl cannot be longer than the role's secret_id_ttl");
  }
  return { numUses, ttl: Math.min(ttl, maxTtl), metadata: parseMetadata(data.string("metadata")), cidrList, tokenBoundCidrs };
}
