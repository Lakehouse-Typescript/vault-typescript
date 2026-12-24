import type { Backend, FieldSpec, FieldType, PathSpec } from "./framework.ts";
import { PathMatcher } from "./framework.ts";
import { VAULT_VERSION } from "../version.ts";

type Schema = Record<string, unknown>;

const SCHEMAS: Record<FieldType, Schema> = {
  "string": { type: "string" }, "lowercase-string": { type: "string", format: "lowercase" }, "name": { type: "string" }, "int": { type: "integer" }, "int64": { type: "integer", format: "int64" }, "float": { type: "number", format: "float" },
  "bool": { type: "boolean" }, "map": { type: "object", format: "map" }, "kv-pairs": { type: "object", format: "kvpairs" }, "header": { type: "object", format: "header" },
  "duration": { type: "string", format: "duration" }, "signed-duration": { type: "string", format: "duration" }, "time": { type: "string", format: "date-time" },
  "list": { type: "array", items: { type: "object" } }, "string-list": { type: "array", items: { type: "string" } }, "comma-string-list": { type: "array", items: { type: "string" } },
  "comma-int-list": { type: "array", items: { type: "integer" } }, "any": { type: "object" },
};

const GO_TYPES: Partial<Record<FieldType, string>> = {
  "duration": "duration (sec)", "signed-duration": "duration (sec)", "kv-pairs": "keypair", "list": "slice", "string-list": "slice", "comma-string-list": "slice", "comma-int-list": "slice",
  "float": "float", "lowercase-string": "string", "name": "string",
};

/** Splits a pattern at the top level of its brackets. */
function alternatives(pattern: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let start = 0;
  let set = false;
  for (let i = 0; i < pattern.length; i++) {
    const char = pattern[i]!;
    if (char === "\\") i++;
    else if (set) set = char !== "]";
    else if (char === "[") set = true;
    else if (char === "(") depth++;
    else if (char === ")") depth--;
    else if (char === "|" && depth === 0) {
      out.push(pattern.slice(start, i));
      start = i + 1;
    }
  }
  return [...out, pattern.slice(start)];
}

function closing(pattern: string, open: number): number {
  let depth = 0;
  let set = false;
  for (let i = open; i < pattern.length; i++) {
    const char = pattern[i]!;
    if (char === "\\") i++;
    else if (set) set = char !== "]";
    else if (char === "[") set = true;
    else if (char === "(") depth++;
    else if (char === ")" && --depth === 0) return i;
  }
  return pattern.length;
}

/** Turns a path pattern into the paths people would write, such as "creds/{name}". */
export function readablePaths(pattern: string): string[] {
  const expand = (text: string): string[] => alternatives(text).flatMap((branch) => {
    let paths = [""];
    const add = (choices: string[]): void => {
      paths = paths.flatMap((p) => choices.map((c) => p + c));
    };
    for (let i = 0; i < branch.length; i++) {
      const char = branch[i]!;
      if (char === "(") {
        const end = closing(branch, i);
        const inner = branch.slice(i + 1, end);
        const optional = branch[end + 1] === "?";
        const name = /^\?<(\w+)>/.exec(inner)?.[1];
        const choices = name ? [`{${name}}`] : expand(inner.replace(/^\?:/, ""));
        add(optional ? ["", ...choices] : choices);
        i = end + (optional ? 1 : 0);
      } else if (char === "\\") add([branch[++i]!]);
      else if (branch[i + 1] === "?") i++;
      else if (char === "." && branch[i + 1] === "*") i++;
      else add([char]);
    }
    return paths;
  });
  return [...new Set(expand(pattern))];
}

/** The OpenAPI paths of one engine. `prefix` is the mount with slashes, such as "/auth/token". */
export function openApiPaths(backend: Backend, prefix: string, specs: readonly PathSpec[] = backend.paths): Record<string, unknown> {
  const sudo = new PathMatcher(backend.special?.sudo ?? []);
  const open = new PathMatcher(backend.special?.unauthenticated ?? []);
  const tag = prefix.startsWith("/auth/") ? "auth" : prefix === "/sys" ? "system" : prefix === "/identity" ? "identity" : "secrets";
  const paths: Record<string, unknown> = {};
  for (const spec of specs) {
    for (const path of readablePaths(spec.pattern)) {
      const inPath = [...path.matchAll(/\{(\w+)\}/g)].map((m) => m[1]!);
      const parameter = (name: string, place: string, field: FieldSpec | undefined): Schema => ({
        name, ...(field?.description ? { description: field.description } : {}), in: place, schema: { ...SCHEMAS[field?.type ?? "string"] }, ...(place === "path" ? { required: true } : {}), ...(field?.deprecated ? { deprecated: true } : {}),
      });
      const fields = Object.entries(spec.fields ?? {}).filter(([name]) => !inPath.includes(name));
      const properties = Object.fromEntries(fields.filter(([, f]) => !f.query).map(([name, f]) => [name, {
        ...SCHEMAS[f.type], ...(f.description ? { description: f.description } : {}), ...(f.default !== undefined ? { default: f.default } : {}), ...(f.allowed ? { enum: f.allowed } : {}), ...(f.deprecated ? { deprecated: true } : {}),
      }]));
      const body = { required: true, content: { "application/json": { schema: { type: "object", properties } } } };
      const query = fields.map(([name, f]) => parameter(name, "query", f));
      const answer = { responses: { "200": { description: "OK" } }, tags: [tag] };
      const item: Record<string, unknown> = {
        ...(spec.summary ? { description: spec.summary } : {}), ...(inPath.length > 0 ? { parameters: inPath.map((name) => parameter(name, "path", spec.fields?.[name])) } : {}),
        ...(sudo.matches(path) ? { "x-vault-sudo": true } : {}), ...(open.matches(path) ? { "x-vault-unauthenticated": true } : {}), ...(spec.exists ? { "x-vault-createSupported": true } : {}),
      };
      const { operations } = spec;
      const listing = operations.list !== undefined;
      const operation = (method: string): Schema => ({ summary: spec.summary, operationId: `${method}-${`${prefix}/${path}`.replace(/[^A-Za-z0-9]+/g, "-").replace(/^-|-$/g, "")}`, ...answer });
      if (operations.read) item["get"] = { ...operation("read"), ...(query.length > 0 || listing ? { parameters: [...query, ...(listing ? [{ name: "list", description: "Return a list if `true`", in: "query", schema: { type: "string" } }] : [])] } : {}) };
      else if (listing) item["get"] = { ...operation("list"), parameters: [{ name: "list", description: "Must be set to `true`", in: "query", schema: { type: "string", enum: ["true"] }, required: true }, ...query] };
      if (operations.update ?? operations.create) item["post"] = { ...operation("write"), ...(Object.keys(properties).length > 0 ? { requestBody: body } : {}) };
      if (operations.patch) item["patch"] = { ...operation("patch"), requestBody: { ...body, content: { "application/merge-patch+json": { schema: { type: "object", properties } } } } };
      if (operations.delete) item["delete"] = operation("delete");
      if (["get", "post", "patch", "delete"].some((m) => item[m])) paths[`${prefix}/${path}${!operations.read && listing && !path.endsWith("/") ? "/" : ""}`] = item;
    }
  }
  return paths;
}

export function openApiDocument(paths: Record<string, unknown>): Record<string, unknown> {
  return {
    openapi: "3.0.2",
    info: { title: "Vault API", description: "HTTP API of the server. All routes start with `/v1/`.", version: VAULT_VERSION, license: { name: "Apache-2.0", url: "https://www.apache.org/licenses/LICENSE-2.0" } },
    paths, components: { schemas: {} },
  };
}

function indent(text: string, width: number): string {
  return text.split("\n").map((line) => (line ? " ".repeat(width) + line : line)).join("\n");
}

const goPattern = (spec: PathSpec): string => `^${spec.pattern.replaceAll("(?<", "(?P<")}$`;

/** What `vault path-help` prints. */
export function helpFor(backend: Backend, path: string, spec: PathSpec | undefined): Record<string, unknown> {
  let help: string;
  if (path === "" || !spec) {
    const lines = [...backend.paths].sort((a, b) => (goPattern(a) < goPattern(b) ? -1 : 1)).map((p) => `${indent(goPattern(p), 4)}\n${indent(p.summary, 8)}\n`);
    help = `## DESCRIPTION\n\n${backend.help}\n\n## PATHS\n\nThe following paths are supported by this backend. To view help for\nany of the paths below, use the help command with any route matching\nthe path pattern. Note that depending on the policy of your auth token,\nyou may or may not be able to access certain paths.\n\n${lines.join("\n")}`;
  } else {
    const fields = Object.entries(spec.fields ?? {}).sort(([a], [b]) => (a < b ? -1 : 1));
    const parameters = fields.map(([name, f]) => `${indent(`${name} (${GO_TYPES[f.type] ?? f.type})`, 4)}\n\n${indent(`${f.deprecated ? "(DEPRECATED) " : ""}${f.description ?? "<no description>"}`, 8)}\n`);
    help = `Request:        ${path}\nMatching Route: ${goPattern(spec)}\n\n${spec.summary || "<no synopsis>"}\n\n${parameters.length > 0 ? `## PARAMETERS\n\n${parameters.join("\n")}\n` : ""}## DESCRIPTION\n\n${spec.description ?? spec.summary}`;
  }
  const paths = openApiPaths(backend, "", path === "" || !spec ? undefined : [spec]);
  return { help: help.trimEnd(), openapi: openApiDocument(paths), see_also: null };
}
