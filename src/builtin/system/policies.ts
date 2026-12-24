import type { FieldData, PathSpec } from "../../logical/framework.ts";
import { listResponse, rest } from "../../logical/framework.ts";
import type { Request, Response } from "../../logical/types.ts";
import type { TokenEntry } from "../../core/types.ts";
import { generatePassword, parsePasswordPolicy } from "../../core/passwords.ts";
import { namespaceOf } from "../../core/tokens.ts";
import { pageNames } from "../../storage/memory.ts";
import { LogicalError, badRequest, internalError, multiError, notFound, permissionDenied } from "../../util/errors.ts";
import { PAGE_FIELDS, pageOf } from "../token.ts";
import { enterprise, type SystemContext } from "./shared.ts";

/** Policies may arrive in base64, which some tools do to keep shells away from the text. */
function decodePolicy(text: string): string {
  if (/^[A-Za-z0-9+/\s]+={0,2}\s*$/.test(text)) {
    const compact = text.replace(/\s+/g, "");
    if (compact.length % 4 === 0) {
      const decoded = Buffer.from(compact, "base64");
      if (decoded.toString("base64") === compact) return decoded.toString();
    }
  }
  return text;
}

export function policyPaths(ctx: SystemContext): PathSpec[] {
  const { core, namespace } = ctx;
  const passwords = core.namespaces.storage(namespace.id)!.view("sys/policy/password/");

  const read = (field: "rules" | "policy") => (_r: Request, d: FieldData): Response => {
    const policy = core.policies.get(namespace.id, d.string("name"));
    if (!policy) throw notFound();
    return { data: { name: policy.name, [field]: policy.raw } };
  };
  const write = async (_r: Request, d: FieldData): Promise<Response | undefined> => {
    const old = d.string("policy") === "" && d.specs["rules"] !== undefined && d.string("rules") !== "";
    const text = decodePolicy(old ? d.string("rules") : d.string("policy"));
    if (!text.trim()) throw badRequest("'policy' parameter not supplied or empty");
    await core.policies.set(namespace.id, d.string("name"), text);
    return old ? { warnings: ["'rules' is deprecated, please use 'policy' instead"] } : undefined;
  };
  const drop = (_r: Request, d: FieldData): Promise<void> => core.policies.delete(namespace.id, d.string("name"));
  const list = (_r: Request, d: FieldData): Response => listResponse(pageNames(core.policies.names(namespace.id), pageOf(d)));

  const fields = { name: { type: "string" }, policy: { type: "string", description: "The rules in HCL or JSON." } } as const;

  const capabilities = (d: FieldData, entry: TokenEntry): Response => {
    if (entry.numUses < 0) throw badRequest(multiError("invalid token"));
    const paths = pathsOf(d);
    const acl = core.aclOf(entry);
    const answer: Record<string, unknown> = Object.fromEntries(paths.map((path) => [path, acl.capabilities(namespace.path + path.replace(/^\/+/, ""))]));
    if (paths.length === 1) answer["capabilities"] = answer[paths[0]!];
    return { data: answer };
  };
  const pathsOf = (d: FieldData): string[] => {
    const paths = d.list("paths").length > 0 ? d.list("paths") : d.list("path");
    if (paths.length === 0) throw badRequest("paths must be supplied");
    if (paths.includes("")) throw badRequest(multiError("missing path"));
    return paths;
  };
  const capabilityFields = { paths: { type: "comma-string-list" }, path: { type: "comma-string-list", deprecated: true } } as const;

  return [
    {
      pattern: "policy/?", summary: "Lists the access policies.", fields: PAGE_FIELDS,
      operations: {
        read: (_r, d) => {
          const names = pageNames(core.policies.names(namespace.id), pageOf(d));
          return { data: { keys: names, policies: names } };
        },
        list: (_r, d) => {
          const names = pageNames(core.policies.names(namespace.id), pageOf(d));
          return { data: { keys: names, policies: names } };
        },
      },
    },
    { pattern: `policy/${rest("name")}`, summary: "Manages an access policy.", fields: { ...fields, rules: { type: "string", deprecated: true } }, operations: { read: read("rules"), update: write, delete: drop } },
    { pattern: "policies/acl", summary: "Lists the access policies.", fields: PAGE_FIELDS, operations: { list } },
    { pattern: `policies/acl/${rest("name")}`, summary: "Manages an access policy.", fields, operations: { read: read("policy"), update: write, delete: drop } },
    { pattern: "policies/password", summary: "Lists the password policies.", fields: PAGE_FIELDS, operations: { list: async (_r, d) => listResponse(await passwords.list("", pageOf(d))) } },
    {
      pattern: "policies/password/(?<name>.+)/generate", summary: "Makes a password by a policy.", fields: { name: { type: "string" } },
      operations: {
        read: async (_r, d) => {
          const saved = await passwords.get(d.string("name"));
          if (!saved) throw new LogicalError(404, multiError("policy does not exist"));
          return { data: { password: generatePassword(parsePasswordPolicy(saved.toString())) } };
        },
      },
    },
    {
      pattern: "policies/password/(?<name>.+)", summary: "Manages a password policy.", fields: { name: { type: "string" }, policy: { type: "string" } },
      operations: {
        read: async (_r, d) => {
          const saved = await passwords.get(d.string("name"));
          if (!saved) throw new LogicalError(404, multiError("policy does not exist"));
          return { data: { policy: saved.toString() } };
        },
        update: async (_r, d) => {
          const text = decodePolicy(d.string("policy"));
          if (!text) throw badRequest(multiError("missing policy"));
          generatePassword(parsePasswordPolicy(text));
          await passwords.put(d.string("name"), text);
        },
        delete: (_r, d) => passwords.delete(d.string("name")),
      },
    },
    enterprise("policies/(?:egp|rgp)/?", "Policies of the paid edition.", "list"),
    enterprise("policies/(?:egp|rgp)/.+", "Policies of the paid edition.", "read", "update", "delete"),
    {
      pattern: "capabilities", summary: "Rights of a token on paths.", fields: { ...capabilityFields, token: { type: "string" } },
      operations: {
        update: async (_r, d) => {
          if (!d.string("token") || typeof d.raw["token"] !== "string") throw new LogicalError(500, multiError("no token found"));
          pathsOf(d);
          const entry = await core.tokens.lookup(d.string("token"));
          if (!entry) throw badRequest(multiError("invalid token"));
          return capabilities(d, entry);
        },
      },
    },
    {
      pattern: "capabilities-accessor", summary: "Rights of a token, found by its accessor, on paths.", fields: { ...capabilityFields, accessor: { type: "string" } },
      operations: {
        update: async (_r, d) => {
          if (!d.string("accessor")) throw badRequest("missing accessor");
          const home = core.namespaces.byId(namespaceOf(d.string("accessor"), true));
          if (home && home.id !== namespace.id) throw internalError("cannot lookup token in different namespace");
          const entry = await core.tokens.byAccessor(d.string("accessor"));
          if (!entry) throw badRequest(multiError("invalid accessor"));
          return capabilities(d, entry);
        },
      },
    },
    {
      pattern: "capabilities-self", summary: "Rights of the caller on paths.", fields: { ...capabilityFields, token: { type: "string" } },
      operations: {
        update: async (r, d) => {
          const entry = await core.tokens.lookup(r.clientToken!);
          if (!entry) throw permissionDenied();
          return capabilities(d, entry);
        },
      },
    },
  ];
}
