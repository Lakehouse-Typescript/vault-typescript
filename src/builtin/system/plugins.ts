import { mountPoint, type BackendType, type Mount } from "../../core/types.ts";
import type { FieldSpec, PathSpec } from "../../logical/framework.ts";
import { listResponse, named, type FieldData } from "../../logical/framework.ts";
import { LogicalError, badRequest, multiError, notFound } from "../../util/errors.ts";
import { uuid } from "../../util/random.ts";
import { BUILTIN_VERSION } from "../../version.ts";
import type { Response } from "../../logical/types.ts";
import { fullVersion } from "../plugin-version.ts";
import { enterpriseOnly, on, type SystemContext } from "./shared.ts";
import { quote } from "../../util/quote.ts";

const KINDS = ["auth", "database", "secret"] as const;
type Kind = (typeof KINDS)[number];

/** What a request for an engine from outside may hold. */
const REGISTRATION: Record<string, FieldSpec> = {
  name: { type: "string" }, sha256: { type: "string" }, sha_256: { type: "string" }, command: { type: "string" }, args: { type: "string-list" }, env: { type: "string-list" }, version: { type: "string" },
  oci_image: { type: "string" }, runtime: { type: "string" },
};

/** The catalog of engines. All of them are built in. */
export function pluginPaths(ctx: SystemContext): PathSpec[] {
  const { core, namespace } = ctx;
  const catalog: Record<Kind, ReadonlyMap<string, Pick<BackendType, "version">>> = { auth: core.mounts.types.auth, secret: core.mounts.types.secret, database: new Map((core.options.databasePlugins ?? []).map((name) => [name, {}])) };
  const versionOf = (type: Pick<BackendType, "version">): string => type.version ?? BUILTIN_VERSION;
  // Real servers leave these two out of the list as well: one is an old name, the other the frame for the database plugins.
  const names = (kind: Kind): string[] => [...catalog[kind].keys()].filter((name) => kind !== "secret" || (name !== "generic" && name !== "database")).sort();
  const kindOf = (text: string): Kind => {
    if (!KINDS.includes(text as Kind)) throw badRequest(`${quote(text)} is not a supported plugin type`);
    return text as Kind;
  };
  /** Engines from outside cannot run here. A request for one is checked like any other and then turned down. */
  const refuse = (_r: unknown, d: FieldData): never => {
    const sum = d.string("sha256") || d.string("sha_256");
    if (sum === "" && d.string("version") === "") throw badRequest("must provide at least one of sha256 or version: use sha256 for binary registration (version optional) or version only for artifact registration");
    if (sum !== "" && d.string("command") === "" && d.string("oci_image") === "") throw badRequest("must provide at least one of command or oci_image");
    const wrong = /[^\da-f]/i.exec(sum)?.[0];
    if (wrong) throw badRequest(`Could not decode SHA256 value from Hex ${sum}: encoding/hex: invalid byte: U+${wrong.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")} '${wrong}'`);
    if (d.string("version") !== "") fullVersion(d.string("version"), true);
    throw new LogicalError(500, multiError("could not set plugin, plugin directory is not configured"));
  };

  const checkScope = (d: FieldData): void => {
    if (!["", "global"].includes(d.string("scope"))) throw badRequest("reload scope must be omitted or 'global'");
  };
  const mountsOf = (kind: string, type: string): Mount[] => core.mounts.list(namespace.id).filter(({ record }) => record.type === type && (kind === "" || kind === "unknown" || kind === (record.table === "auth" ? "auth" : "secret")));
  const reload = async (d: FieldData, mounts: readonly Mount[]): Promise<Response> => {
    checkScope(d);
    for (const mount of mounts) await core.mounts.update(mount, {}, true);
    return { data: { reload_id: uuid() }, ...(mounts.length === 0 ? { warnings: ["no plugins were reloaded"] } : {}), ...(d.string("scope") === "global" ? { status: 202, plainMount: true } : {}) };
  };

  return [
    {
      pattern: "plugins/catalog", summary: "Lists all engines.",
      operations: {
        read: () => ({
          data: {
            ...Object.fromEntries(KINDS.map((kind) => [kind, names(kind)])),
            detailed: KINDS.flatMap((kind) => names(kind).map((name) => ({ builtin: true, deprecation_status: "supported", name, type: kind, version: versionOf(catalog[kind].get(name)!) }))),
          },
        }),
      },
    },
    { pattern: "plugins/catalog/(?<type>auth|database|secret)", summary: "Lists the engines of a kind.", fields: { type: { type: "string" } }, operations: { list: (_r, d) => listResponse(names(kindOf(d.string("type")))) } },
    {
      pattern: "plugins/catalog/(?<type>auth|database|secret)/(?<name>.+)", summary: "Shows an engine.", takesArbitraryInput: true,
      fields: { type: { type: "string" }, ...REGISTRATION },
      operations: {
        read: (_r, d) => {
          const kind = kindOf(d.string("type"));
          const type = catalog[kind].get(d.string("name"));
          if (!type || (d.string("version") !== "" && d.string("version") !== versionOf(type)) || !names(kind).includes(d.string("name"))) throw notFound();
          return { data: { args: null, builtin: true, command: "", deprecation_status: "supported", name: d.string("name"), sha256: "", version: versionOf(type) } };
        },
        update: refuse,
        delete: () => undefined,
      },
    },
    {
      pattern: "plugins/catalog/(?<name>.+)", summary: "Old address of the catalog.", fields: REGISTRATION, takesArbitraryInput: true,
      operations: {
        read: (_r, d) => ({ warnings: [`Deprecated API endpoint, cannot read plugin information from catalog for ${quote(d.string("name"))}`] }),
        update: refuse, delete: (_r, d) => ({ warnings: [`Deprecated API endpoint, cannot deregister plugin from catalog for ${quote(d.string("name"))}`] }),
      },
    },
    { pattern: "plugins/pins", summary: "Lists pinned versions.", operations: { read: () => ({ data: { pinned_versions: [] } }) } },
    {
      pattern: `plugins/pins/(?<type>auth|database|secret)/${named("name")}`, summary: "Pins the version of an engine from outside.", fields: { type: { type: "string" }, name: { type: "string" }, version: { type: "string" } },
      operations: {
        read: () => { throw new LogicalError(404, multiError("no pinned version for this plugin")); },
        update: (_r, d) => {
          if (d.string("version") === "") throw badRequest("missing plugin version");
          const version = fullVersion(d.string("version"), true);
          if (/\+(?:.*\.)?builtin(?:\.|$)/.test(version)) throw badRequest(`cannot pin a builtin plugin: ${quote(version)}`);
          throw badRequest(`plugin not found in the catalog; ${d.string("type")} plugin ${quote(d.string("name"))} version ${version} does not exist`);
        },
        delete: () => ({}),
      },
    },
    { pattern: "plugins/runtimes/catalog/?", summary: "Lists the runtimes for plugins.", operations: on(["read", "list"], () => ({ data: { runtimes: [] } })) },
    {
      pattern: `plugins/runtimes/catalog/container/${named("name")}`, summary: "A runtime for engines from outside.", fields: { name: { type: "string" } }, takesArbitraryInput: true,
      operations: {
        read: () => { throw notFound(); },
        update: () => { throw badRequest("container runtimes are for engines from outside, and all engines of this server are built in"); },
        delete: () => undefined,
      },
    },
    {
      pattern: "plugins/reload/backend", summary: "Starts engines again.", fields: { plugin: { type: "string" }, mounts: { type: "comma-string-list" }, scope: { type: "string" } },
      operations: {
        update: async (_r, d) => {
          const given = d.list("mounts");
          checkScope(d);
          if (d.string("plugin") === "" && given.length === 0) throw badRequest("plugin or mounts must be provided");
          if (d.string("plugin") !== "" && given.length > 0) throw badRequest("plugin and mounts cannot be set at the same time");
          if (given.length === 0) return reload(d, mountsOf("", d.string("plugin")));
          const known = new Map(core.mounts.list(namespace.id).map((mount) => [mountPoint(mount.record), mount]));
          const paths = given.map((path) => (path.endsWith("/") ? path : `${path}/`));
          const missing = paths.filter((path) => !known.has(path));
          if (missing.length > 0) throw new LogicalError(500, multiError(...missing.map((path) => `cannot fetch mount entry on ${quote(path)}`)));
          return reload(d, [...new Set(paths)].map((path) => known.get(path)!));
        },
      },
    },
    { pattern: "plugins/reload/backend/status", summary: "Progress of a restart on all servers, in the paid edition.", fields: { reload_id: { type: "string" } }, operations: { read: enterpriseOnly } },
    {
      pattern: `plugins/reload/(?<type>auth|database|secret|unknown)/${named("name")}`, summary: "Starts the engines of one type again.", fields: { type: { type: "string" }, name: { type: "string" }, scope: { type: "string" } },
      operations: { update: (_r, d) => reload(d, mountsOf(d.string("type"), d.string("name"))) },
    },
  ];
}
