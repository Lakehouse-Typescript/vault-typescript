import type { Core } from "../core/core.ts";
import { effectiveTtl } from "../core/leases.ts";
import { checkPolicyNames, cleanPolicies, namespaceOf } from "../core/tokens.ts";
import type { BackendConfig, NamespaceRecord, TokenEntry } from "../core/types.ts";
import { isWrappingJwt } from "../core/wrapping.ts";
import { listResponse, named, type Backend, type FieldData, type FieldSpec } from "../logical/framework.ts";
import { pageNames } from "../storage/memory.ts";
import type { Auth, Request, Response, TokenType } from "../logical/types.ts";
import { parseTtl, unixNow } from "../util/duration.ts";
import { LogicalError, badRequest, errorMessage, internalError, multiError, notFound, permissionDenied } from "../util/errors.ts";
import { globListContains } from "../util/glob.ts";
import { parseCidrs, parseTokenType } from "./token-fields.ts";
import { quote } from "../util/quote.ts";

interface Role {
  name: string;
  allowed_policies: string[];
  allowed_policies_glob: string[];
  disallowed_policies: string[];
  disallowed_policies_glob: string[];
  allowed_entity_aliases: string[] | null;
  /** The networks again when they came in under their old name, which a read then shows as well. */
  bound_cidrs?: string[];
  orphan: boolean;
  renewable: boolean;
  path_suffix: string;
  period: number;
  explicit_max_ttl: number;
  token_bound_cidrs: string[];
  token_explicit_max_ttl: number;
  token_no_default_policy: boolean;
  token_num_uses: number;
  token_period: number;
  token_type: TokenType;
}

const CREATE_FIELDS: Record<string, FieldSpec> = {
  id: { type: "string", description: "Value for the token. Needs sudo." },
  display_name: { type: "string", description: "Name shown with the token." },
  policies: { type: "string-list", description: "Policies of the token." },
  meta: { type: "kv-pairs", description: "Arbitrary text to keep with the token. Shows up in the audit log." },
  no_parent: { type: "bool", description: "Make a token without a parent." },
  no_default_policy: { type: "bool", description: "Leave the 'default' policy out." },
  renewable: { type: "bool", default: true, description: "Whether the token can be renewed." },
  ttl: { type: "string", description: "Life of the token, such as '1h'." },
  lease: { type: "string", deprecated: true, description: "Use 'ttl' instead." },
  type: { type: "string", description: "'service' or 'batch'." },
  explicit_max_ttl: { type: "string", description: "Hard limit for the life of the token." },
  period: { type: "string", description: "Makes a periodic token." },
  num_uses: { type: "int", description: "How often the token may be used." },
  entity_alias: { type: "string", description: "Name of the entity alias to tie the token to. Works with a role." },
};

const TOKEN_FIELD: Record<string, FieldSpec> = { token: { type: "string", description: "The token." } };
const ACCESSOR_FIELD: Record<string, FieldSpec> = { accessor: { type: "string", description: "Accessor of the token." } };
const INCREMENT: FieldSpec = { type: "duration", default: 0, description: "How long the token should live from now on." };

const quoted = (list: readonly string[]): string => `[${list.map((p) => quote(p)).join(" ")}]`;

/** The token login method at auth/token/. Every namespace has one. */
export function tokenBackend(core: Core, namespace: NamespaceRecord, config: BackendConfig): Backend {
  const { storage } = config;

  const caller = async (request: Request): Promise<TokenEntry> => {
    const entry = await core.tokens.lookup(request.clientToken ?? "");
    if (!entry) throw new LogicalError(400, "parent token lookup failed: no parent found");
    return entry;
  };

  /** Tokens are found from everywhere by whoever holds them, accessors only at home. */
  const findAccessor = (accessor: string): Promise<TokenEntry | undefined> => {
    const home = core.namespaces.byId(namespaceOf(accessor, true));
    if (home && home.id !== namespace.id) throw internalError("cannot lookup token in different namespace");
    return core.tokens.byAccessor(accessor);
  };

  const create = async (request: Request, data: FieldData, options: { orphan?: boolean; role?: string } = {}): Promise<Response> => {
    const parent = await caller(request);
    if (parent.numUses < 0) throw badRequest("parent token lookup failed: no parent found");
    if (parent.type === "batch") throw badRequest("batch tokens cannot create more tokens");
    if (parent.numUses !== 0) throw badRequest("restricted use token cannot generate child tokens");
    const rights = core.aclOf(parent).check({ operation: request.operation === "create" ? "create" : "update", path: namespace.path + request.mountPoint + request.path, data: request.data });
    const isSudo = rights.sudo || rights.root;
    let role: Role | undefined;
    if (options.role !== undefined) {
      role = await storage.getJson<Role>(`roles/${options.role}`);
      if (!role) throw badRequest(`unknown role ${options.role}`);
    }
    checkPolicyNames(data.list("policies"), "policies");
    const warnings: string[] = [];
    const parentIsRoot = parent.policies.includes("root");
    const foreign = parent.namespaceId !== namespace.id;
    // Policies of the same name mean something else over there, so the rights of the parent are no measure.
    if (foreign && !isSudo) throw badRequest("root or sudo privileges required to directly generate a token in a child namespace");

    // Kind
    const kinds: Record<string, "service" | "batch"> = { "": "service", service: "service", batch: "batch" };
    const wanted = kinds[data.string("type")];
    if (!wanted) throw badRequest("invalid 'token_type' value");
    let type = wanted;
    if (role) {
      switch (role.token_type) {
        case "service": case "batch": type = role.token_type; break;
        case "default-batch": type = data.string("type") ? wanted : "batch"; break;
        default:
      }
    }
    let numUses = data.number("num_uses");
    if (type === "batch") {
      const sent = (name: string): boolean => {
        try {
          return parseTtl(data.string(name)) !== 0;
        } catch {
          throw badRequest(`"${name}" value could not be parsed`);
        }
      };
      if (sent("explicit_max_ttl")) throw badRequest('batch tokens cannot have "explicit_max_ttl" set');
      if (numUses !== 0) throw badRequest('batch tokens cannot have "num_uses" set');
      if (sent("period")) throw badRequest('batch tokens cannot have "period" set');
    }
    if (numUses < 0) throw badRequest("number of uses cannot be negative");

    const alias = data.string("entity_alias");
    let entityId = "";
    if (alias) {
      if (!role) throw badRequest("'entity_alias' is only allowed in combination with token role");
      if (!(role.allowed_entity_aliases ?? []).some((a) => a.toLowerCase() === alias.toLowerCase()) && !globListContains((role.allowed_entity_aliases ?? []).map((a) => a.toLowerCase()), alias.toLowerCase())) throw badRequest("invalid 'entity_alias' value");
      const login = await core.identity.login(namespace, config.record, { name: alias, mountAccessor: config.record.accessor, mountType: "token" }, []);
      if (login.disabled) throw badRequest("entity from the given entity alias is disabled");
      entityId = login.entityId;
    }

    // Policies
    const noDefault = data.bool("no_default_policy");
    const asked = data.list("policies");
    const refuses = (p: string): boolean => role !== undefined && (role.disallowed_policies.includes(p) || globListContains(role.disallowed_policies_glob, p));
    const allowedSome = role !== undefined && role.allowed_policies.length + role.allowed_policies_glob.length > 0;
    const deniedSome = role !== undefined && role.disallowed_policies.length + role.disallowed_policies_glob.length > 0;
    const addDefault = !noDefault && !role?.token_no_default_policy && !refuses("default");
    let policies: string[];
    if (role && allowedSome) {
      const known = cleanPolicies(role.allowed_policies, addDefault);
      policies = asked.length === 0 ? known : cleanPolicies(asked, addDefault);
      if (!policies.every((p) => known.includes(p) || globListContains(role.allowed_policies_glob, p))) {
        throw badRequest(`token policies (${quoted(policies)}) must be subset of the role's allowed policies (${quoted(known)}) or glob policies (${quoted(role.allowed_policies_glob)})`);
      }
    } else if (asked.length === 0) policies = foreign ? ["default"] : [...parent.policies];
    else if (deniedSome) policies = cleanPolicies(asked, addDefault);
    else {
      policies = cleanPolicies(asked, false);
      if (!isSudo && !policies.every((p) => parent.policies.includes(p) || (!role && p === "default"))) throw badRequest("child policies must be subset of parent");
      policies = cleanPolicies(policies, !noDefault && (isSudo || parent.policies.includes("default")));
    }
    const refused = policies.find(refuses);
    if (refused !== undefined) throw badRequest(`token policy ${quote(refused)} is disallowed by this role`);
    if (noDefault) policies = policies.filter((p) => p !== "default");
    if (policies.includes("response-wrapping")) throw badRequest(`cannot assign policy "response-wrapping"`);
    if (policies.includes("root")) {
      if (!parentIsRoot) throw badRequest("root tokens may not be created without parent token being root");
      if (foreign || namespace.id !== "root") throw badRequest("root tokens may not be created from a parent namespace");
    }

    // Parent
    let orphan = options.orphan ?? false;
    if (data.string("id") && !isSudo) throw badRequest("root or sudo privileges required to specify token id");
    if (data.string("id") && namespace.id !== "root") throw badRequest("token IDs can only be manually specified in the root namespace");
    if (role?.orphan) orphan = true;
    else if (!role && data.bool("no_parent")) {
      if (!isSudo) throw badRequest("root or sudo privileges required to create orphan token");
      orphan = true;
    }
    if (type === "batch" && policies.includes("root")) throw badRequest("batch tokens cannot be root tokens");

    // Times and uses
    if (role && type !== "batch" && role.token_num_uses > 0 && (numUses === 0 || numUses > role.token_num_uses)) numUses = role.token_num_uses;
    const seconds = (name: string): number => {
      if (!data.string(name)) return 0;
      try {
        return parseTtl(data.string(name));
      } catch (error) {
        throw badRequest(errorMessage(error));
      }
    };
    let explicitMax = seconds("explicit_max_ttl");
    if (explicitMax < 0) throw badRequest("explicit_max_ttl must be positive");
    let period = seconds("period");
    if (period < 0) throw badRequest("period must be positive");
    if (period > 0 && !isSudo) throw badRequest("root or sudo privileges required to create periodic token");
    // The entry keeps what the caller asked for. What a role adds is looked up again with every renewal.
    const own = { explicitMaxTtl: explicitMax, period };
    const ttlName = data.string("ttl") ? "ttl" : "lease";
    const ttl = seconds(ttlName);
    if (ttl < 0) throw badRequest(`${ttlName} must be positive`);
    const id = data.string("id");
    if (id && type !== "batch") {
      if (/^(?:s|hvs)\./.test(id)) throw badRequest(`custom token ID cannot have the '${id.startsWith("s.") ? "s" : "hvs"}.' prefix`);
      if (id.includes(".")) throw badRequest("custom token ID cannot have a '.' in the value");
    }
    // What a role says about these is for service tokens alone.
    if (role && type !== "batch") {
      const roleMax = role.token_explicit_max_ttl || role.explicit_max_ttl;
      if (roleMax > 0) {
        const both = explicitMax > 0;
        explicitMax = both ? Math.min(explicitMax, roleMax) : roleMax;
        if (both) warnings.push(`Explicit max TTL specified both during creation call and in role; using the lesser value of ${explicitMax} seconds`);
      }
      const rolePeriod = role.token_period || role.period;
      if (rolePeriod > 0) {
        const both = period > 0;
        period = both ? Math.min(period, rolePeriod) : rolePeriod;
        if (both) warnings.push(`Period specified both during creation call and in role; using the lesser value of ${period} seconds`);
      }
    }

    const isRootToken = policies.includes("root");
    const limits = core.mountTtl(config.record);
    let life = ttl;
    let renewable = data.bool("renewable") && (role?.renewable ?? true);
    if (isRootToken && ttl === 0 && period === 0) {
      if (explicitMax === 0) {
        if (parent.ttl > 0) throw badRequest("expiring root tokens cannot create non-expiring root tokens");
        renewable = false;
      }
      life = explicitMax;
    } else {
      const effective = effectiveTtl({ ttl, maxTtl: 0, period, explicitMaxTtl: explicitMax, mountDefault: limits.default, mountMax: limits.max, age: 0 });
      life = effective.ttl;
      warnings.push(...effective.warnings);
    }
    if (!isRootToken) for (const name of policies) if (!core.policies.get(namespace.id, name)) warnings.push(`Policy ${quote(name)} does not exist`);

    const givenName = data.string("display_name");
    const { token, entry } = await core.tokens.create({
      id: type === "batch" ? undefined : id || undefined, parent: orphan ? "" : parent.hash, policies, meta: data.has("meta") && data.raw["meta"] !== null ? data.pairs("meta") : null,
      path: role ? `auth/token/create/${role.name}${role.path_suffix ? `/${role.path_suffix}` : ""}` : options.orphan ? "auth/token/create-orphan" : "auth/token/create", displayName: givenName ? `token-${givenName.replace(/[^a-zA-Z0-9-]/gu, "-")}`.replace(/-$/, "") : "token",
      numUses, ttl: life, ...own, role: role?.name ?? "", type, entityId: entityId || (orphan && options.orphan ? "" : role?.orphan ? "" : parent.entityId),
      boundCidrs: role?.token_bound_cidrs.length ? role.token_bound_cidrs : orphan ? [] : parent.boundCidrs, namespace,
    });
    const mount = core.mounts.get(namespace.id, "auth/token/")!;
    const auth: Auth = { displayName: entry.displayName, policies, renewable, internalData: role ? { role: role.name, period: seconds("period") } : {} };
    await core.leaseToken(entry, namespace, mount, auth, life);
    core.describeAuth(auth, entry, token, life);
    // The answer names what the role says, and a batch token has no such limit.
    if (type === "batch" && role) auth.numUses = role.token_num_uses;
    return { auth, ...(warnings.length > 0 ? { warnings } : {}) };
  };

  const describe = async (entry: TokenEntry, token: string): Promise<Response> => {
    const lease = core.leases.forToken(entry.hash);
    const now = Date.now();
    const identity = core.policiesOf({ ...entry, policies: [] });
    const here = identity.get(entry.namespaceId) ?? [];
    identity.delete(entry.namespaceId);
    const external = Object.fromEntries([...identity].filter(([, names]) => names.length > 0));
    const ttl = entry.type === "batch"
      ? Math.max(0, Math.ceil((entry.creationTime + entry.ttl * 1000 - now) / 1000))
      : lease && lease.expireTime > 0 ? Math.max(0, Math.floor((lease.expireTime - now) / 1000)) : 0;
    const home = core.namespaces.byId(entry.namespaceId);
    const batchEnd = entry.type === "batch" && entry.ttl > 0 ? `${new Date(entry.creationTime + entry.ttl * 1000).toISOString().slice(0, 19)}Z` : null;
    return {
      data: {
        accessor: entry.accessor, ...(entry.boundCidrs.length > 0 ? { bound_cidrs: entry.boundCidrs } : {}), creation_time: Math.floor(entry.creationTime / 1000), creation_ttl: entry.ttl,
        display_name: entry.displayName, entity_id: entry.entityId, expire_time: lease ? lease.expireTimeText || null : batchEnd, explicit_max_ttl: entry.explicitMaxTtl,
        ...(here.length > 0 || Object.keys(external).length > 0 ? { external_namespace_policies: external } : {}), id: token, ...(here.length > 0 ? { identity_policies: here } : {}), issue_time: lease?.issueTimeText || entry.issueTime,
        ...(lease?.lastRenewal ? { last_renewal: lease.lastRenewal, last_renewal_time: Math.floor(Date.parse(lease.lastRenewal) / 1000) } : {}),
        meta: entry.meta, ...(home && home.id !== "root" ? { namespace_path: home.path } : {}), num_uses: entry.numUses, orphan: entry.parent === "", path: entry.path,
        ...(entry.period > 0 ? { period: entry.period } : {}), policies: entry.inlinePolicy && entry.policies.length === 0 ? null : entry.policies, renewable: lease ? lease.renewable : false, ...(entry.role ? { role: entry.role } : {}), ttl, type: entry.type,
      },
    };
  };

  const renew = async (request: Request, entry: TokenEntry, token: string, increment: number): Promise<Response | undefined> => {
    // A token on its last use is as good as gone.
    if (entry.numUses < 0) throw badRequest("token not found");
    const { auth, warnings } = await core.renewToken(entry, increment, request.connection);
    if (!auth) return undefined;
    auth.clientToken = token;
    return { auth, ...(warnings.length > 0 ? { warnings } : {}) };
  };

  const byToken = async (data: FieldData): Promise<{ entry: TokenEntry | undefined; token: string }> => {
    const token = data.string("token");
    if (!token) throw badRequest("missing token ID");
    return { entry: await core.tokens.lookup(token), token };
  };

  const byAccessor = async (data: FieldData): Promise<TokenEntry> => {
    const accessor = data.string("accessor");
    if (!accessor) throw badRequest(multiError("missing accessor"));
    const entry = await findAccessor(accessor);
    if (!entry) throw badRequest(multiError("invalid accessor"));
    return entry;
  };

  const end = async (entry: TokenEntry): Promise<void> => {
    if (entry.type === "batch") throw badRequest("batch tokens cannot be revoked");
    await core.tokens.revoke(entry.hash);
  };

  const saveRole = async (_request: Request, data: FieldData): Promise<Response | undefined> => {
    const name = data.string("role_name");
    for (const key of ["allowed_policies", "disallowed_policies", "allowed_policies_glob", "disallowed_policies_glob"]) checkPolicyNames(data.list(key), key);
    const role: Role = (await storage.getJson<Role>(`roles/${name}`)) ?? {
      name, allowed_policies: [], allowed_policies_glob: [], disallowed_policies: [], disallowed_policies_glob: [], allowed_entity_aliases: null, orphan: false, renewable: true, path_suffix: "",
      period: 0, explicit_max_ttl: 0, token_bound_cidrs: [], token_explicit_max_ttl: 0, token_no_default_policy: false, token_num_uses: 0, token_period: 0, token_type: "default-service",
    };
    const warnings: string[] = [];
    const old = (name: "period" | "explicit_max_ttl" | "bound_cidrs", current: string): boolean => {
      if (!data.has(name)) return false;
      if (!data.has(current)) return true;
      warnings.push(`Both '${current}' and deprecated '${name}' value supplied, ignoring the deprecated value`);
      return false;
    };
    for (const key of ["allowed_policies", "disallowed_policies"] as const) if (data.has(key)) role[key] = cleanPolicies(data.list(key), false);
    for (const key of ["allowed_policies_glob", "disallowed_policies_glob"] as const) if (data.has(key)) role[key] = cleanPolicies(data.list(key), false);
    if (data.has("allowed_entity_aliases")) role.allowed_entity_aliases = [...new Set(data.list("allowed_entity_aliases").map((a) => a.trim().toLowerCase()))].filter((a) => a !== "").sort();
    if (data.has("orphan")) role.orphan = data.bool("orphan");
    if (data.has("renewable")) role.renewable = data.bool("renewable");
    if (data.has("token_no_default_policy")) role.token_no_default_policy = data.bool("token_no_default_policy");
    if (data.has("token_num_uses")) role.token_num_uses = data.number("token_num_uses");
    // The value under the new name takes the place of an old one.
    if (data.has("token_period")) {
      role.token_period = data.number("token_period");
      role.period = 0;
    }
    const period = role.token_period;
    if (old("period", "token_period")) role.period = role.token_period = data.number("period");
    if (data.has("token_explicit_max_ttl")) {
      role.token_explicit_max_ttl = data.number("token_explicit_max_ttl");
      role.explicit_max_ttl = 0;
    }
    if (old("explicit_max_ttl", "token_explicit_max_ttl")) role.explicit_max_ttl = role.token_explicit_max_ttl = data.number("explicit_max_ttl");
    if (data.has("path_suffix")) {
      const suffix = data.string("path_suffix");
      if (suffix && !/^\w[\w.-]+\w$/.test(suffix)) throw badRequest("given role path suffix contains invalid characters; must match \\w[\\w-.]+\\w");
      role.path_suffix = suffix;
    }
    const cidrs = (name: string, label: string): string[] => {
      try {
        return parseCidrs(data.list(name));
      } catch (error) {
        throw badRequest(`error parsing ${label}: ${errorMessage(error)}`);
      }
    };
    if (data.has("token_bound_cidrs")) {
      role.token_bound_cidrs = cidrs("token_bound_cidrs", "role fields");
      delete role.bound_cidrs;
    }
    if (role.token_num_uses < 0) throw badRequest("error parsing role fields: 'token_num_uses' cannot be negative");
    // A type that comes with the request is looked at further down.
    if (!data.has("token_type") && (role.token_type === "batch" || role.token_type === "default-batch")) {
      if (period !== 0) throw badRequest("error parsing role fields: 'token_type' cannot be 'batch' or 'default_batch' when set to generate periodic tokens");
      if (role.token_num_uses !== 0) throw badRequest("error parsing role fields: 'token_type' cannot be 'batch' or 'default_batch' when set to generate tokens with limited use count");
    }
    if (data.has("token_type")) {
      if (data.raw["token_type"] === null) throw badRequest("Invalid 'token_type' value: null");
      if (["", "default"].includes(data.string("token_type"))) throw badRequest(`invalid 'token_type' value ${quote(data.string("token_type"))}`);
      role.token_type = parseTokenType(data.string("token_type"));
    }
    if (old("bound_cidrs", "token_bound_cidrs")) role.token_bound_cidrs = role.bound_cidrs = cidrs("bound_cidrs", "bound_cidrs");
    if (role.token_type === "default") role.token_type = "default-service";
    if (role.token_type === "batch") {
      if (!role.orphan) throw badRequest("'token_type' cannot be 'batch' when role is set to generate non-orphan tokens");
      if (role.token_period > 0) throw badRequest("'token_type' cannot be 'batch' when role is set to generate periodic tokens");
      if (role.renewable) throw badRequest("'token_type' cannot be 'batch' when role is set to generate renewable tokens");
      if (role.token_explicit_max_ttl > 0) throw badRequest("'token_type' cannot be 'batch' when role is set to generate tokens with an explicit max TTL");
    }
    const max = core.mountTtl(config.record).max;
    const spoken = data.has("token_explicit_max_ttl") || role.explicit_max_ttl > 0;
    if (spoken && role.token_explicit_max_ttl > max) warnings.push(`Given explicit max TTL of ${role.token_explicit_max_ttl} is greater than system/mount allowed value of ${max} seconds; until this is fixed attempting to create tokens against this role will result in an error`);
    await storage.putJson(`roles/${name}`, role);
    return warnings.length > 0 ? { warnings } : undefined;
  };

  return {
    help: "The token login method makes, reads, renews and revokes tokens.",
    special: { sudo: ["revoke-orphan", "accessors", "accessors/"] },
    async renewAuth(_request, leased) {
      const { role: name, period: asked = 0 } = leased.internalData as { role?: string; period?: number };
      if (!name) return undefined;
      const role = await storage.getJson<Role>(`roles/${name}`);
      if (!role) throw badRequest(`original token role ${quote(name)} could not be found, not renewing`);
      // The role as it is now decides, so that a new period reaches tokens that already exist.
      const period = role.token_period || role.period;
      const cap = role.token_explicit_max_ttl || role.explicit_max_ttl;
      return { auth: { period: period > 0 ? period : asked, ...(cap > 0 ? { explicitMaxTtl: cap } : {}) } };
    },
    paths: [
      { pattern: "create-orphan", summary: "Makes a token without a parent.", fields: CREATE_FIELDS, operations: { update: (r, d) => create(r, d, { orphan: true }) } },
      { pattern: `create/${named("role_name")}`, summary: "Makes a token by the rules of a role.", fields: { ...CREATE_FIELDS, role_name: { type: "string" } }, operations: { update: (r, d) => create(r, d, { role: d.string("role_name") }) } },
      { pattern: "create", summary: "Makes a token.", fields: CREATE_FIELDS, operations: { update: (r, d) => create(r, d) } },
      {
        pattern: "lookup", summary: "Shows the properties of a token.", fields: TOKEN_FIELD, operations: Object.fromEntries((["read", "update"] as const).map((op) => [op, async (r: Request, d: FieldData) => {
          const token = d.string("token") || r.clientToken!;
          const entry = await core.tokens.lookup(token);
          if (!entry) throw new LogicalError(403, "bad token");
          return describe(entry, token);
        }])),
      },
      {
        pattern: "lookup-self", summary: "Shows the properties of the caller's token.", fields: TOKEN_FIELD, operations: Object.fromEntries((["read", "update"] as const).map((op) => [op, async (r: Request) => {
          const entry = await core.tokens.lookup(r.clientToken!);
          if (!entry) throw permissionDenied();
          return describe(entry, r.clientToken!);
        }])),
      },
      { pattern: "lookup-accessor", summary: "Shows the properties of a token by its accessor.", fields: ACCESSOR_FIELD, operations: { update: async (_r, d) => describe(await byAccessor(d), "") } },
      {
        pattern: "renew-accessor", summary: "Extends a token by its accessor.", fields: { ...ACCESSOR_FIELD, increment: INCREMENT },
        operations: {
          update: async (r, d) => {
            const entry = await byAccessor(d);
            if (entry.numUses < 0) throw badRequest(multiError("invalid request"));
            return renew(r, entry, "", d.number("increment"));
          },
        },
      },
      {
        pattern: "renew-self", summary: "Extends the caller's token.", fields: { ...TOKEN_FIELD, increment: INCREMENT },
        operations: { update: async (r, d) => renew(r, await caller(r), r.clientToken!, d.number("increment")) },
      },
      {
        pattern: "renew", summary: "Extends a token.", fields: { ...TOKEN_FIELD, increment: INCREMENT },
        operations: {
          update: async (r, d) => {
            const { entry, token } = await byToken(d);
            if (!entry) throw badRequest("token not found");
            if (entry.namespaceId === "root" && namespace.id !== "root") throw internalError("cannot renew a token across namespaces");
            return renew(r, entry, token, d.number("increment"));
          },
        },
      },
      {
        pattern: "revoke-accessor", summary: "Revokes a token and its children by its accessor.", fields: ACCESSOR_FIELD,
        operations: {
          update: async (_r, d) => {
            if (!d.string("accessor")) throw badRequest(multiError("missing accessor"));
            const entry = await findAccessor(d.string("accessor"));
            if (!entry) return { warnings: ["No token found with this accessor"] };
            if (entry.numUses < 0) throw badRequest("token not found");
            await end(entry);
            return undefined;
          },
        },
      },
      {
        pattern: "revoke-self", summary: "Revokes the caller's token and its children.", fields: TOKEN_FIELD, operations: { update: async (r) => end(await caller(r)) },
      },
      {
        pattern: "revoke-orphan", summary: "Revokes a token and keeps its children as orphans.", fields: TOKEN_FIELD,
        operations: {
          update: async (_r, d) => {
            const { entry } = await byToken(d);
            if (!entry || entry.numUses < 0) throw badRequest("token to revoke not found");
            if (entry.type === "batch") throw badRequest("batch tokens cannot be revoked");
            await core.tokens.revoke(entry.hash, { orphanChildren: true });
          },
        },
      },
      {
        pattern: "revoke", summary: "Revokes a token and its children.", fields: TOKEN_FIELD,
        operations: {
          update: async (_r, d) => {
            const { entry, token } = await byToken(d);
            if (entry) await end(entry);
            // Nothing would be revoked here, and nobody should believe it was.
            else if (isWrappingJwt(token)) throw new LogicalError(500, "no namespace");
          },
        },
      },
      {
        pattern: "roles", summary: "Lists the token roles.", operations: { list: async (_r, d) => listResponse(await storage.list("roles/", pageOf(d))) }, fields: PAGE_FIELDS,
      },
      {
        pattern: `roles/${named("role_name")}`, summary: "Manages a token role.",
        fields: {
          role_name: { type: "string" }, allowed_policies: { type: "comma-string-list" }, allowed_policies_glob: { type: "comma-string-list" }, disallowed_policies: { type: "comma-string-list" },
          disallowed_policies_glob: { type: "comma-string-list" }, allowed_entity_aliases: { type: "comma-string-list" }, orphan: { type: "bool" }, renewable: { type: "bool", default: true },
          path_suffix: { type: "string" }, period: { type: "duration", deprecated: true }, explicit_max_ttl: { type: "duration", deprecated: true }, bound_cidrs: { type: "comma-string-list", deprecated: true },
          token_bound_cidrs: { type: "comma-string-list" }, token_explicit_max_ttl: { type: "duration" }, token_no_default_policy: { type: "bool" }, token_num_uses: { type: "int" },
          token_period: { type: "duration" }, token_type: { type: "string", default: "default-service" },
        },
        exists: async (_r, d) => (await storage.get(`roles/${d.string("role_name")}`)) !== undefined,
        operations: {
          create: saveRole, update: saveRole,
          read: async (_r, d) => {
            const role = await storage.getJson<Role>(`roles/${d.string("role_name")}`);
            if (!role) throw notFound();
            return {
              data: {
                allowed_entity_aliases: role.allowed_entity_aliases, allowed_policies: role.allowed_policies, allowed_policies_glob: role.allowed_policies_glob,
                ...((role.bound_cidrs ?? []).length > 0 ? { bound_cidrs: role.bound_cidrs } : {}),
                disallowed_policies: role.disallowed_policies, disallowed_policies_glob: role.disallowed_policies_glob, explicit_max_ttl: role.explicit_max_ttl, name: role.name, orphan: role.orphan,
                path_suffix: role.path_suffix, period: role.period, renewable: role.renewable, ...(role.token_bound_cidrs.length > 0 ? { token_bound_cidrs: role.token_bound_cidrs } : {}),
                token_explicit_max_ttl: role.token_explicit_max_ttl, token_no_default_policy: role.token_no_default_policy, ...(role.token_num_uses > 0 ? { token_num_uses: role.token_num_uses } : {}),
                token_period: role.token_period, token_type: role.token_type,
              },
            };
          },
          delete: async (_r, d) => storage.delete(`roles/${d.string("role_name")}`),
        },
      },
      {
        pattern: "accessors", summary: "Lists the accessors of all tokens.", fields: PAGE_FIELDS,
        operations: { list: async (_r, d) => listResponse(pageNames(await core.tokens.listAccessors(namespace.id), pageOf(d))) },
      },
      {
        pattern: "tidy", summary: "Removes index entries that are left over.",
        operations: {
          update: () => {
            const started = unixNow();
            void core.tokens.tidy().then((dropped) => config.logger.info("tidy finished", { dropped, seconds: unixNow() - started }), (error: unknown) => config.logger.error("tidy failed", { error: errorMessage(error) }));
            return { status: 202, warnings: ["Tidy operation successfully started. Any information from the operation will be printed to Vault's server logs."] };
          },
        },
      },
    ],
  };
}

/** Paging for lists: `after` is the last name of the previous page. */
export const PAGE_FIELDS: Record<string, FieldSpec> = {
  after: { type: "string", query: true, description: "Name after which the page starts." },
  limit: { type: "int", query: true, default: -1, description: "Most names to return." },
};

export function pageOf(data: FieldData): { after?: string; limit?: number } {
  const after = data.string("after");
  const limit = data.number("limit");
  return { ...(after ? { after } : {}), ...(limit > 0 ? { limit } : {}) };
}
