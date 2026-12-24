import type { FieldData, FieldSpec, PathSpec } from "../../logical/framework.ts";
import { listResponse, named, rest } from "../../logical/framework.ts";
import type { Response } from "../../logical/types.ts";
import { LogicalError, badRequest, multiError, notFound } from "../../util/errors.ts";
import { DEFAULT_CORS_HEADERS } from "../../core/core.ts";
import { mountPoint } from "../../core/types.ts";
import type { RateLimitQuota } from "../../core/quotas.ts";
import { parseLogLevel, type LogLevel } from "../../util/logger.ts";
import { enterprise, on, type SystemContext } from "./shared.ts";
import { quote } from "../../util/quote.ts";

/** The usual spelling of a header: "x-frame-options" becomes "X-Frame-Options". */
function headerName(name: string): string {
  return name.toLowerCase().replace(/(^|-)([a-z])/g, (_all, before: string, letter: string) => before + letter.toUpperCase());
}

/** Audit devices, headers, CORS and quotas: settings of the whole server. */
export function settingPaths(ctx: SystemContext): PathSpec[] {
  const { core, namespace } = ctx;

  const auditPath = (d: FieldData): string => `${d.string("path").replace(/^\/+|\/+$/g, "")}/`;
  const uiHeaders = core.systemStorage.view("ui-headers/");

  const quotaFields: Record<string, FieldSpec> = {
    name: { type: "string" }, type: { type: "string" }, path: { type: "string", description: "Mount or namespace the limit is for. Empty for the whole server." }, role: { type: "string" },
    rate: { type: "float", description: "Requests per interval." }, interval: { type: "duration", default: 1 }, block_interval: { type: "duration", description: "How long a client is locked out after it went over the limit." },
    inheritable: { type: "bool" }, group_by: { type: "string", default: "ip" }, secondary_rate: { type: "float" },
  };

  const setQuota = async (d: FieldData): Promise<undefined> => {
    const name = d.string("name");
    const rate = d.number("rate");
    const interval = d.number("interval") || 1;
    const block = d.number("block_interval");
    const groupBy = d.string("group_by") || "ip";
    if (!["ip", "none", "entity_then_ip", "entity_then_none"].includes(groupBy)) throw badRequest(`invalid grouping mode ${quote(groupBy)}`);
    if (!(rate > 0)) throw badRequest("'rate' is invalid");
    const secondary = d.number("secondary_rate");
    if (secondary !== 0 && !groupBy.startsWith("entity_")) throw badRequest("secondary rate is only valid when using entity-based grouping");
    if (secondary < 0) throw badRequest("'secondary_rate' is invalid");
    let path = d.string("path").replace(/^\/+/, "");
    const role = d.string("role");
    if (path !== "") {
      const { namespace: home, path: point } = core.namespaces.resolve("", `${path.replace(/\/+$/, "")}/`);
      if (point === "") {
        path = home.path;
        if (role) throw badRequest('Mount path "" is not a valid auth method and therefore unsuitable for use with role-based quotas');
      } else {
        const mount = core.mounts.route(home.id, point);
        if (!mount) throw badRequest(`invalid mount path ${quote(home.path + point)}`);
        const at = home.path + mountPoint(mount.record);
        path = `${path.replace(/\/+$/, "")}/` === at ? at : path;
        if (role && path !== at) throw badRequest("Quotas cannot contain both a path suffix and a role. If a role is provided, path must be a valid auth mount with a concept of roles");
        if (role && mount.record.table !== "auth") throw badRequest(`Mount path ${quote(at)} is not a valid auth method and therefore unsuitable for use with role-based quotas`);
        if (role && !mount.router.backend.paths.some((p) => p.operations["resolve-role"])) throw badRequest(`Mount path ${quote(at)} does not support use with role-based quotas`);
      }
    }
    if (role && path === "") throw badRequest('Mount path "" is not a valid auth method and therefore unsuitable for use with role-based quotas');
    const quota: RateLimitQuota = {
      name, type: "rate-limit", path, role, rate, interval, block_interval: block, group_by: groupBy, secondary_rate: secondary,
      inheritable: d.has("inheritable") ? d.bool("inheritable") : path === "",
    };
    if (quota.path === "" && !quota.inheritable) throw badRequest("all global quotas must be inheritable");
    if (quota.path !== "" && quota.inheritable && core.namespaces.resolve("", quota.path).path !== "") throw badRequest("only namespace quotas can be configured as inheritable");
    await core.quotas.set(quota);
    return undefined;
  };

  return [
    {
      pattern: "audit", summary: "Lists the audit devices.",
      operations: { read: () => ({ data: Object.fromEntries(core.audit.list().map((r) => [r.path, { description: r.description, local: r.local, options: r.options, path: r.path, type: r.type }])) }) },
    },
    {
      pattern: `audit/${rest("path")}`, summary: "Enables and disables an audit device.",
      fields: { path: { type: "string" }, type: { type: "string", description: "'file', 'socket' or 'syslog'." }, description: { type: "string" }, options: { type: "kv-pairs" }, local: { type: "bool" } },
      operations: {
        update: async (_r, d) => {
          const path = auditPath(d);
          if (path === "/") throw badRequest("missing path");
          const options = d.pairs("options");
          if (options["prefix"] && !core.options.allowAuditPrefix) throw badRequest("audit log prefixing is not allowed by the configuration of this server");
          await core.audit.enable({ path, type: d.string("type"), description: d.string("description"), options, local: d.bool("local") });
        },
        delete: async (_r, d) => {
          await core.audit.disable(auditPath(d));
        },
      },
    },
    {
      pattern: `audit-hash/${rest("path")}`, summary: "Shows how a value looks in an audit log.", fields: { path: { type: "string" }, input: { type: "string" } },
      operations: {
        update: (_r, d) => {
          if (!d.string("input")) throw badRequest("the \"input\" parameter is empty");
          return { data: { hash: core.audit.hash(auditPath(d), d.string("input")) } };
        },
      },
    },
    { pattern: "config/auditing/request-headers", summary: "Lists the request headers that are audited.", operations: { read: () => ({ data: { headers: Object.fromEntries(core.audit.headerSettings()) } }) } },
    {
      pattern: "config/auditing/request-headers/(?<header>.+)", summary: "Chooses a request header to audit.", fields: { header: { type: "string" }, hmac: { type: "bool" } },
      operations: {
        read: (_r, d) => {
          const setting = core.audit.headerSettings().get(d.string("header").toLowerCase());
          if (!setting) throw badRequest("Could not find header in config");
          return { data: { [d.string("header")]: setting } };
        },
        update: (_r, d) => core.audit.setHeader(d.string("header").toLowerCase(), { hmac: d.bool("hmac") }),
        delete: (_r, d) => core.audit.setHeader(d.string("header").toLowerCase(), undefined),
      },
    },
    {
      pattern: "config/cors", summary: "Lets web pages of other origins call this server.",
      fields: { enable: { type: "bool" }, allowed_origins: { type: "comma-string-list" }, allowed_headers: { type: "comma-string-list" } },
      operations: {
        read: () => ({
          data: core.cors.enabled ? { allowed_headers: [...DEFAULT_CORS_HEADERS, ...core.cors.allowed_headers], allowed_origins: core.cors.allowed_origins, enabled: true } : { enabled: false },
        }),
        update: async (_r, d) => {
          const origins = d.list("allowed_origins");
          if (origins.length === 0) throw new LogicalError(500, multiError("at least one origin or the wildcard must be provided"));
          if (origins.length > 1 && origins.includes("*")) throw new LogicalError(500, multiError("to allow all origins the '*' must be the only value for allowed_origins"));
          const headers = d.list("allowed_headers").filter((name) => !DEFAULT_CORS_HEADERS.includes(name));
          await core.setCors({ enabled: true, allowed_origins: origins, allowed_headers: headers });
        },
        delete: () => core.setCors({ enabled: false, allowed_origins: [], allowed_headers: [] }),
      },
    },
    { pattern: "config/ui/headers", summary: "Lists extra headers for the web interface.", operations: { list: async () => listResponse(await uiHeaders.list("")) } },
    {
      pattern: `config/ui/headers/${named("header")}`, summary: "Manages an extra header for the web interface.", fields: { header: { type: "string" }, values: { type: "string-list" }, multivalue: { type: "bool" } },
      operations: {
        read: async (_r, d) => {
          const values = await uiHeaders.getJson<string[]>(headerName(d.string("header")));
          if (!values) throw notFound();
          return { data: d.bool("multivalue") ? { values } : { value: values[0] ?? "" } };
        },
        update: async (_r, d): Promise<Response> => {
          const header = headerName(d.string("header"));
          if (d.list("values").length === 0) throw badRequest("header and values must be specified");
          if (header.startsWith("X-Vault-")) throw badRequest("X-Vault headers cannot be set");
          await uiHeaders.putJson(header, d.list("values"));
          return {};
        },
        delete: (_r, d) => uiHeaders.delete(headerName(d.string("header"))),
      },
    },
    { pattern: "config/state/sanitized", summary: "The configuration of this server without secrets.", operations: { read: () => ({ data: core.options.sanitizedConfig ?? {} }) } },
    enterprise("config/group-policy-application", "Settings of the paid edition.", "read", "update"),

    {
      pattern: "quotas/config", summary: "Settings of the rate limits.",
      fields: {
        rate_limit_exempt_paths: { type: "string-list" }, absolute_rate_limit_exempt_paths: { type: "string-list" }, enable_rate_limit_audit_logging: { type: "bool" }, enable_rate_limit_response_headers: { type: "bool" },
      },
      operations: {
        read: () => {
          const c = core.quotas.config;
          return {
            data: {
              absolute_rate_limit_exempt_paths: core.quotas.configured ? c.absolute_rate_limit_exempt_paths : null, enable_rate_limit_audit_logging: c.enable_rate_limit_audit_logging,
              enable_rate_limit_response_headers: c.enable_rate_limit_response_headers, rate_limit_exempt_paths: c.rate_limit_exempt_paths,
            },
          };
        },
        // Every write sets all of them. What it leaves out goes back to empty.
        update: (_r, d) => core.quotas.setConfig({
          rate_limit_exempt_paths: d.list("rate_limit_exempt_paths"), absolute_rate_limit_exempt_paths: d.list("absolute_rate_limit_exempt_paths"),
          enable_rate_limit_audit_logging: d.bool("enable_rate_limit_audit_logging"), enable_rate_limit_response_headers: d.bool("enable_rate_limit_response_headers"),
        }),
      },
    },
    { pattern: "quotas/rate-limit", summary: "Lists the rate limits.", operations: { list: () => listResponse(core.quotas.list()) } },
    {
      pattern: `quotas/rate-limit/${named("name")}`, summary: "Manages a rate limit.", fields: quotaFields,
      operations: {
        read: (_r, d) => {
          const quota = core.quotas.get(d.string("name"));
          if (!quota) throw notFound();
          return { data: { ...quota } };
        },
        update: (_r, d) => setQuota(d),
        delete: (_r, d) => core.quotas.delete(d.string("name")),
      },
    },
    enterprise("quotas/lease-count/?", "Lease limits of the paid edition.", "list"),
    enterprise(`quotas/lease-count/${named("name")}`, "Lease limits of the paid edition.", "read", "update", "delete"),
    {
      pattern: "locked-users", summary: "Counts the users that are locked out.", fields: { mount_accessor: { type: "string" } },
      operations: {
        read: (_r, d) => {
          const wanted = d.string("mount_accessor");
          const users = core.lockedUsers().filter((u) => u.namespace.path.startsWith(namespace.path) && (!wanted || u.accessor === wanted));
          if (wanted && users.length === 0) return { data: { by_namespace: [{ counts: 0, mount_accessors: [{ alias_identifiers: null, counts: 0, mount_accessor: wanted }], namespace_id: namespace.id, namespace_path: namespace.path }], total: 0 } };
          const byNamespace = new Map<string, typeof users>();
          for (const user of users) byNamespace.set(user.namespace.id, [...(byNamespace.get(user.namespace.id) ?? []), user]);
          return {
            data: {
              by_namespace: [...byNamespace.values()].map((list) => {
                const accessors = [...new Set(list.map((u) => u.accessor))];
                return {
                  counts: list.length, namespace_id: list[0]!.namespace.id, namespace_path: list[0]!.namespace.path,
                  mount_accessors: accessors.map((accessor) => ({ alias_identifiers: list.filter((u) => u.accessor === accessor).map((u) => u.alias).sort(), counts: list.filter((u) => u.accessor === accessor).length, mount_accessor: accessor })),
                };
              }),
              total: users.length,
            },
          };
        },
      },
    },
    {
      pattern: "locked-users/(?<mount_accessor>.+)/unlock/(?<alias_identifier>.+)", summary: "Lets a locked out user log in again.", fields: { mount_accessor: { type: "string" }, alias_identifier: { type: "string" } },
      operations: { update: (_r, d) => core.unlockUser(namespace.id, d.string("mount_accessor"), d.string("alias_identifier")) },
    },

    {
      pattern: "loggers", summary: "Reads and changes how much is logged.", fields: { level: { type: "string" } },
      operations: {
        read: () => ({ data: core.log.levels() }),
        update: (_r, d) => core.log.setLevel(logLevel(d)),
        delete: () => core.log.setLevel(undefined),
      },
    },
    {
      pattern: "loggers/(?<name>.+)", summary: "Reads and changes how much one part logs.", fields: { name: { type: "string" }, level: { type: "string" } },
      operations: on(["read", "update", "delete"], (request, d) => {
        const levels = core.log.levels();
        const name = d.string("name");
        const known = Object.hasOwn(levels, name);
        if (request.operation === "read") return known ? { data: { [name]: levels[name] } } : { data: {}, warnings: [] };
        const level = request.operation === "delete" ? undefined : logLevel(d);
        if (!known) throw badRequest(`logger ${quote(name)} not found`);
        core.log.setLevel(level, name);
        return undefined;
      }),
    },
  ];
}

function logLevel(d: FieldData): LogLevel {
  if (!Object.hasOwn(d.raw, "level")) throw badRequest("level is required");
  const text = d.string("level");
  if (text === "") throw badRequest("level is empty");
  const level = parseLogLevel(text);
  if (!level) throw badRequest(`invalid level provided: unknown log level: ${text.trim()}`);
  return level;
}
