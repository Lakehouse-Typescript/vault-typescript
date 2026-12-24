import { cpus, freemem, hostname, loadavg, networkInterfaces, platform, release, totalmem, uptime } from "node:os";
import { statfsSync } from "node:fs";
import { mountPoint } from "../../core/types.ts";
import type { FieldData, PathSpec } from "../../logical/framework.ts";
import { listResponse } from "../../logical/framework.ts";
import { openApiDocument, openApiPaths } from "../../logical/openapi.ts";
import type { Request, Response } from "../../logical/types.ts";
import { decodeBase64 } from "../../util/base64.ts";
import { LogicalError, badRequest, errorMessage, multiError, notFound } from "../../util/errors.ts";
import { formatDuration } from "../../util/duration.ts";
import { parseLogLevel } from "../../util/logger.ts";
import { BUILD_DATE } from "../../version.ts";
import { PAGE_FIELDS, pageOf } from "../token.ts";
import { enterprise, enterpriseOnly, on, type SystemContext } from "./shared.ts";
import { quote } from "../../util/quote.ts";

const DAY = 86_400;
const MONTHS_KEPT = 48;
const MOST_MONTHS = 60;

/** State of the server, keys of the barrier and other things operators look at. */
export function infoPaths(ctx: SystemContext): PathSpec[] {
  const { core, namespace } = ctx;
  const raw = core.barrier.view("");
  const empty = (): Response => ({ data: {} });

  const rotation: PathSpec = {
    pattern: "rotate(?:/keyring)?/config", summary: "Settings for the automatic change of the encryption key.",
    fields: { enabled: { type: "bool" }, max_operations: { type: "int64" }, interval: { type: "duration" } },
    operations: {
      read: () => {
        const { enabled, interval, max_operations } = core.barrier.rotation;
        return { data: { enabled, interval: interval === 0 ? 0 : formatDuration(interval / 1e9), max_operations } };
      },
      update: async (_r, d) => {
        const next = { ...core.barrier.rotation };
        if (d.has("max_operations")) {
          next.max_operations = d.number("max_operations");
          if (next.max_operations < 1_000_000 || next.max_operations > 3_865_470_566) throw badRequest("max_operations must be in the range [1000000,3865470566]");
        }
        if (d.has("interval")) {
          const seconds = d.number("interval");
          if (seconds !== 0 && seconds < DAY) throw badRequest("interval must be greater or equal to 24h0m0s");
          next.interval = seconds * 1e9;
        }
        if (d.has("enabled")) next.enabled = d.bool("enabled");
        await core.barrier.setRotation(next);
      },
    },
  };

  const rawPath = (d: FieldData): string => {
    const path = d.string("path");
    if (/^core\/(?:keyring|seal|root)/.test(path)) throw badRequest(`cannot access ${quote(path)}`);
    return path;
  };
  const rawPaths: PathSpec[] = core.options.rawStorageEndpoint ? [{
    pattern: "raw(?:/(?<path>.*))?", summary: "Reads and writes the storage below all engines.",
    fields: { path: { type: "string" }, value: { type: "string" }, encoding: { type: "string" }, compressed: { type: "bool", default: true }, compression_type: { type: "string" }, ...PAGE_FIELDS },
    operations: {
      read: async (_r, d) => {
        const value = await raw.get(rawPath(d));
        if (!value) throw notFound();
        return { data: { value: value.toString(d.string("encoding") === "base64" ? "base64" : "utf8") } };
      },
      list: async (_r, d) => {
        const path = d.string("path");
        return listResponse(await raw.list(path === "" || path.endsWith("/") ? path : `${path}/`, pageOf(d)));
      },
      update: (_r, d) => raw.put(rawPath(d), Buffer.from(d.string("value"), d.string("encoding") === "base64" ? "base64" : "utf8")),
      delete: (_r, d) => raw.delete(rawPath(d)),
    },
  }] : [];

  const inspect: PathSpec[] = core.options.introspectionEndpoint ? [{
    pattern: "internal/inspect/router/(?<tag>root|uuid|accessor|storage)", summary: "Shows where requests go.", fields: { tag: { type: "string" } },
    operations: {
      read: (_r, d) => {
        const tag = d.string("tag");
        return {
          data: {
            [tag]: core.mounts.all().map(({ record, namespace: ns }) => ({
              accessor: record.accessor, mount_namespace: ns.path, mount_path: record.path, mount_type: record.type, uuid: record.uuid,
              ...(tag === "root" || tag === "storage" ? { storage_prefix: `${record.table === "auth" ? "auth" : "logical"}/${record.uuid}/`, tainted: record.tainted ?? false } : {}),
            })),
          },
        };
      },
    },
  }] : [];

  return [
    ...rawPaths, ...inspect, rotation,
    {
      pattern: "rotate(?:/keyring)?", summary: "Changes the key that encrypts the storage from now on.",
      operations: {
        update: async () => {
          await core.barrier.rotate();
        },
      },
    },
    {
      pattern: "key-status", summary: "The key that encrypts the storage now.",
      operations: {
        read: () => {
          const { term, installTime, encryptions } = core.barrier.activeKey;
          return { data: { encryptions, install_time: installTime, term } };
        },
      },
    },
    {
      pattern: "seal", summary: "Seals the server.",
      operations: {
        // The request itself needs the parts that sealing takes away.
        update: () => ({ status: 204, afterwards: () => core.sealNow() }),
      },
    },
    { pattern: "step-down", summary: "Lets another server become active.", operations: { update: () => core.options.ha?.stepDown() } },
    { pattern: "ha-status", summary: "The servers of the cluster.", operations: { read: () => ({ data: { nodes: core.nodes() } }) } },
    {
      pattern: "version-history", summary: "Versions that ran on this storage.", fields: PAGE_FIELDS,
      operations: {
        list: async () => {
          const versions = (await core.systemStorage.getJson<{ version: string; timestamp_installed: string; previous_version: string | null }[]>("versions")) ?? [];
          return listResponse(versions.map((v) => v.version), Object.fromEntries(versions.map((v) => [v.version, { build_date: BUILD_DATE, previous_version: v.previous_version, timestamp_installed: v.timestamp_installed }])));
        },
      },
    },
    { pattern: "replication/status", summary: "State of replication.", operations: { read: () => ({ data: { mode: "disabled" }, plainMount: true }) } },
    { pattern: "replication/(?:dr|performance)/status", summary: "Replication of the paid edition.", operations: { read: enterpriseOnly } },
    { pattern: "replication/performance/primary/dynamic-filter/.+", summary: "Replication of the paid edition.", operations: { read: enterpriseOnly } },
    enterprise("replication/performance/primary/paths-filter/.+", "Replication of the paid edition.", "read", "update", "delete"),
    {
      pattern: `replication/(?:recover|reindex|(?:dr|performance)/primary/(?:enable|demote|disable|secondary-token|revoke-secondary)|dr/secondary/(?:recover|reindex|operation-token/delete)|performance/secondary/generate-public-key|(?:dr|performance)/secondary/(?:enable|disable|promote|update-primary))`,
      summary: "Replication of the paid edition.", operations: { update: enterpriseOnly },
    },
    enterprise("license/status", "License of the paid edition.", "read"),
    enterprise("managed-keys/[^/]+/?", "Keys kept outside of the server.", "list"),
    enterprise("managed-keys/[^/]+/[^/]+", "Keys kept outside of the server.", "read", "update", "delete"),
    enterprise("managed-keys/[^/]+/[^/]+/test/sign", "Keys kept outside of the server.", "update"),
    enterprise("sealwrap/rewrap", "Seal wrapping of the paid edition.", "read", "update"),
    enterprise("storage/raft/snapshot-auto/config/?", "Snapshots on a schedule, in the paid edition.", "list"),
    enterprise("storage/raft/snapshot-auto/config/[^/]+", "Snapshots on a schedule, in the paid edition.", "read", "update", "delete"),
    enterprise("storage/raft/snapshot-auto/status/[^/]+", "Snapshots on a schedule, in the paid edition.", "read"),
    enterprise("reporting/scan", "Reports of the paid edition.", "update"),
    enterprise("control-group/(?:request|authorize)", "Control groups of the paid edition.", "update"),
    enterprise("config/control-group", "Control groups of the paid edition.", "read", "update", "delete"),
    {
      pattern: "host-info", summary: "The machine this server runs on.",
      operations: {
        read: () => {
          const total = totalmem();
          const free = freemem();
          const disk = statfsSync("/");
          const load = loadavg();
          return {
            data: {
              timestamp: new Date().toISOString(),
              cpu: cpus().map((c, i) => ({ cpu: i, vendorId: "", family: "", model: "", stepping: 0, physicalId: "", coreId: String(i), cores: 1, modelName: c.model, mhz: c.speed, cacheSize: 0, flags: [], microcode: "" })),
              cpu_times: cpus().map((c, i) => ({ cpu: `cpu${i}`, user: c.times.user / 1000, system: c.times.sys / 1000, idle: c.times.idle / 1000, nice: c.times.nice / 1000, irq: c.times.irq / 1000 })),
              disk: [{ path: "/", fstype: "", total: disk.blocks * disk.bsize, free: disk.bavail * disk.bsize, used: (disk.blocks - disk.bfree) * disk.bsize }],
              host: { hostname: hostname(), uptime: Math.floor(uptime()), os: platform(), kernelVersion: release(), kernelArch: process.arch, loadavg: load, interfaces: Object.keys(networkInterfaces()) },
              memory: { total, available: free, used: total - free, usedPercent: ((total - free) / total) * 100, free },
            },
          };
        },
      },
    },
    { pattern: "in-flight-req", summary: "Requests that are being worked on.", operations: { read: () => ({ raw: { status: 200, contentType: "application/json", body: JSON.stringify(Object.fromEntries([...core.inFlight].map(([id, { started, ...rest }]) => [id, { start_time: new Date(started).toISOString(), ...rest }]))) } }) } },
    {
      pattern: "metrics", summary: "Numbers for monitoring.", fields: { format: { type: "string", query: true } },
      operations: {
        read: (request, d) => {
          const accept = String(request.headers["accept"] ?? "");
          const format = d.string("format") || (/openmetrics|text\/plain/.test(accept) ? "prometheus" : "");
          if (format === "prometheus") return { raw: { status: 200, contentType: "text/plain; version=0.0.4; charset=utf-8", body: core.metrics.toPrometheus() } };
          if (format !== "") return { raw: { status: 400, contentType: "text/plain", body: `metric response format ${quote(format)} unknown` } };
          return { raw: { status: 200, contentType: "application/json", body: JSON.stringify(core.metrics.toJSON()) } };
        },
      },
    },
    {
      pattern: "monitor", summary: "Follows the server log.", fields: { log_level: { type: "string", query: true }, log_format: { type: "string", query: true, default: "standard" } },
      operations: {
        read: (_r, d) => {
          const level = parseLogLevel(d.string("log_level"));
          if (!level) throw badRequest("unknown log level");
          const format = d.string("log_format");
          if (format !== "standard" && format !== "json") throw badRequest("unknown log format");
          return { raw: { status: 200, contentType: "text/plain; charset=utf-8", body: followLog(core, level, format) } };
        },
      },
    },
    {
      pattern: "pprof/cmdline", summary: "The command that started this server.",
      operations: { read: () => ({ raw: { status: 200, contentType: "text/plain; charset=utf-8", body: process.argv.join("\0") } }) },
    },
    {
      pattern: "decode-token", summary: "Decodes a root token that was made with a one-time password.", fields: { encoded_token: { type: "string" }, otp: { type: "string" } },
      operations: { update: (_r, d) => decodeToken(d) },
    },
    { pattern: "experiments", summary: "Experimental features.", operations: { read: () => ({ data: { available: [], enabled: [] } }) } },
    { pattern: "activation-flags", summary: "Features that are switched on once.", operations: { read: () => ({ data: { activated: [] } }) } },
    { pattern: "well-known/?", summary: "Lists registered well-known addresses.", operations: { read: empty, list: () => listResponse([]) } },
    { pattern: "well-known/.+", summary: "One registered well-known address.", operations: { read: () => { throw notFound(); } } },
    { pattern: "billing/config", summary: "How long usage numbers are kept.", operations: { read: () => ({ data: { attribution_retention_months: 37, retention_months: 37 } }) } },
    {
      pattern: "internal/counters/activity", summary: "Clients in past months.", fields: { start_time: { type: "time" }, end_time: { type: "time" }, limit_namespaces: { type: "int" }, current_billing_period: { type: "bool" } },
      operations: { read: (_r, d) => activity(core, d) },
    },
    { pattern: "internal/counters/activity/(?:monthly|export)", summary: "Clients of this month.", operations: { read: () => undefined } },
    {
      pattern: "internal/counters/config", summary: "Settings for counting clients.", fields: { enabled: { type: "string", default: "default" }, retention_months: { type: "int" }, default_report_months: { type: "int", deprecated: true } },
      operations: {
        read: async () => {
          const saved = await core.systemStorage.getJson<{ enabled: string; retention: number }>("counters-config");
          return {
            data: {
              billing_start_timestamp: "0001-01-01T00:00:00Z", enabled: saved?.enabled ?? "default-disabled", minimum_retention_months: 0, queries_available: false, reporting_enabled: false,
              retention_months: saved?.retention ?? MONTHS_KEPT,
            },
          };
        },
        update: async (_r, d) => {
          const saved = (await core.systemStorage.getJson<{ enabled: string; retention: number }>("counters-config")) ?? { enabled: "default-disabled", retention: MONTHS_KEPT };
          const warnings: string[] = [];
          if ("default_report_months" in d.raw) warnings.push("default_report_months is deprecated: defaulting to billing start time");
          if (d.has("retention_months")) {
            saved.retention = d.number("retention_months");
            if (saved.retention < 0) throw badRequest("retention_months must be greater than or equal to 0");
            if (saved.retention > MOST_MONTHS) {
              saved.retention = MOST_MONTHS;
              warnings.push(`retention_months cannot be greater than ${MOST_MONTHS}; capped to ${MOST_MONTHS}.`);
            }
          }
          if (d.has("enabled")) {
            const before = saved.enabled;
            const value = d.string("enabled");
            if (!["default", "enable", "disable"].includes(value)) throw badRequest('enabled must be one of "default", "enable", "disable"');
            saved.enabled = value === "default" ? "default-disabled" : value;
            if (before === "enable" && value !== "enable") warnings.push("the current monthly segment will be deleted because the activity log was disabled");
          }
          if (saved.enabled === "enable" && saved.retention === 0) throw badRequest("retention_months cannot be 0 while enabled");
          await core.systemStorage.putJson("counters-config", saved);
          return warnings.length > 0 ? { warnings } : undefined;
        },
      },
    },
    { pattern: "internal/counters/entities", summary: "Number of entities.", operations: { read: () => ({ data: { counters: { entities: { total: core.identity.count(namespace.id) } } } }) } },
    { pattern: "internal/counters/requests", summary: "Counts nothing any more.", operations: { read: () => { throw new LogicalError(404, "The functionality has been removed on this path"); } } },
    {
      pattern: "internal/ui/feature-flags", summary: "Flags for the web interface.",
      operations: { read: () => ({ raw: { status: 200, contentType: "application/json", body: '{"feature_flags":null}' } }) },
    },
    { pattern: "internal/ui/(?:un)?authenticated-messages", summary: "Messages for the web interface.", operations: { read: () => ({ data: {}, plainMount: true }) } },
    { pattern: "internal/ui/settings", summary: "Settings of the web interface.", operations: { read: () => ({ data: { ui_telemetry_enabled: false } }) } },
    {
      pattern: "internal/specs/openapi", summary: "Describes every endpoint the caller may use.", fields: { context: { type: "string", query: true }, generic_mount_paths: { type: "bool", query: true } },
      operations: on(["read", "update"], async (request) => ({ raw: { status: 200, contentType: "application/json", body: JSON.stringify(await openApi(ctx, request)) } })),
    },
    {
      pattern: "mfa/validate", summary: "Finishes a login that waits for a second factor.", fields: { mfa_request_id: { type: "string" }, mfa_payload: { type: "map" } },
      operations: {
        update: async (request, d) => {
          if (!d.string("mfa_request_id")) throw badRequest("missing request ID");
          const payload = Object.fromEntries(Object.entries(d.map("mfa_payload")).map(([name, credentials]) => {
            if (!Array.isArray(credentials)) throw badRequest("invalid mfa payload");
            return [name, credentials.map(String)];
          }));
          return core.validateLogin(namespace, d.string("mfa_request_id"), payload, request.connection);
        },
      },
    },
    enterprise("mfa/method/?", "Second factors of the paid edition.", "list"),
    enterprise("mfa/method/(?:totp|duo|okta|pingid)/[^/]+", "Second factors of the paid edition.", "read", "update", "delete"),
    enterprise("mfa/method/totp/[^/]+/generate", "Second factors of the paid edition.", "read"),
    enterprise("mfa/method/totp/[^/]+/admin-(?:generate|destroy)", "Second factors of the paid edition.", "update"),
    {
      pattern: "wrapping/wrap", summary: "Hides the given data behind a token that works once.", takesArbitraryInput: true, unchecked: true,
      operations: {
        update: (request) => {
          if (!request.wrapped) throw badRequest("endpoint requires response wrapping to be used");
          return { data: request.data };
        },
      },
    },
    {
      pattern: "config/reload/(?<subsystem>.+)", summary: "Reads a part of the configuration again.", fields: { subsystem: { type: "string" } },
      operations: { update: () => { throw new LogicalError(404, multiError("unsupported path")); } },
    },
  ];
}

function decodeToken(d: FieldData): Response {
  const [encoded, otp] = [d.string("encoded_token"), Buffer.from(d.string("otp"))];
  const fail = (why: string): LogicalError => new LogicalError(500, why);
  if (otp.length === 0) {
    if (encoded === "") throw fail("error xoring token: decoded first base64 value is nil or empty");
    try {
      decodeBase64(encoded);
    } catch (error) {
      throw fail(`error xoring token: error decoding first base64 value: ${errorMessage(error)}`);
    }
    throw fail("error xoring token: decoded second base64 value is nil or empty");
  }
  let token: Buffer;
  try {
    token = decodeBase64(encoded, false);
  } catch (error) {
    throw fail(`error decoding base64'd token: ${errorMessage(error)}`);
  }
  if (token.length !== otp.length) throw fail(`error xoring token: length of byte slices is not equivalent: ${token.length} != ${otp.length}`);
  return { data: { token: Buffer.from(token.map((byte, i) => byte ^ otp[i]!)).toString() }, plainMount: true };
}

async function activity(core: SystemContext["core"], d: FieldData): Promise<Response> {
  void core;
  const now = new Date();
  const end = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1) - 1000);
  const start = d.has("start_time") ? new Date(Number((d.any("start_time") as bigint) / 1_000_000n)).toISOString().replace(/\.\d+Z$/, "Z") : "0001-01-01T00:00:00Z";
  return {
    data: {
      by_namespace: [], end_time: end.toISOString().replace(/\.\d+Z$/, "Z"), months: [], start_time: start,
      total: { acme_clients: 0, clients: 0, entity_clients: 0, non_entity_clients: 0, secret_syncs: 0 },
    },
    warnings: ["end_time parameter can only be used to specify a date until the end of previous month. The value provided for this parameter was in the current month or in the future date and was therefore ignored. The response includes data until the end of the previous month."],
  };
}

async function* followLog(core: SystemContext["core"], level: Parameters<SystemContext["core"]["log"]["listen"]>[0], format: "standard" | "json"): AsyncGenerator<Uint8Array> {
  const waiting: string[] = [];
  let wake: (() => void) | undefined;
  let dropped = 0;
  const stop = core.log.listen(level, format, (line) => {
    if (waiting.length < 10_000) waiting.push(line);
    else dropped++;
    wake?.();
  });
  const timer = setInterval(() => wake?.(), 1000);
  timer.unref();
  try {
    yield Buffer.alloc(0);
    while (!core.sealed) {
      if (waiting.length === 0) await new Promise<void>((resolve) => (wake = resolve));
      wake = undefined;
      const text = waiting.splice(0).join("") + (dropped > 0 ? `Monitor dropped ${dropped} logs during monitor request\n` : "");
      dropped = 0;
      yield Buffer.from(text);
    }
  } finally {
    clearInterval(timer);
    stop();
  }
}

/** Everything the caller has some right on, as one OpenAPI document. */
async function openApi(ctx: SystemContext, request: Request): Promise<Record<string, unknown>> {
  const { core, namespace } = ctx;
  const entry = request.clientToken ? await core.tokens.lookup(request.clientToken) : undefined;
  const acl = entry && core.aclOf(entry);
  const paths: Record<string, unknown> = {};
  for (const mount of core.mounts.list(namespace.id)) {
    const point = mountPoint(mount.record);
    if (!acl?.hasAccessBelow(namespace.path + point)) continue;
    Object.assign(paths, openApiPaths(mount.router.backend, `/${point.slice(0, -1)}`));
  }
  return openApiDocument(Object.fromEntries(Object.entries(paths).sort(([a], [b]) => (a < b ? -1 : 1))));
}
