import { createHash, timingSafeEqual } from "node:crypto";
import { NamespaceManager } from "../../core/namespaces.ts";
import type { NamespaceRecord } from "../../core/types.ts";
import type { FieldData, FieldSpec, PathSpec } from "../../logical/framework.ts";
import { listResponse } from "../../logical/framework.ts";
import type { Request, Response } from "../../logical/types.ts";
import { pageNames } from "../../storage/memory.ts";
import { LogicalError, badRequest, notFound } from "../../util/errors.ts";
import { base62 } from "../../util/random.ts";
import { mergePatch } from "../logical/kv.ts";
import { PAGE_FIELDS, pageOf } from "../token.ts";
import { on, type SystemContext } from "./shared.ts";
import { quote } from "../../util/quote.ts";

function show(record: NamespaceRecord): Record<string, unknown> {
  return { custom_metadata: record.custom_metadata, id: record.id, locked: record.locked, path: record.path, tainted: record.tainted, uuid: record.uuid };
}

const digest = (key: string): string => createHash("sha256").update(key).digest("hex");

export function namespacePaths(ctx: SystemContext): PathSpec[] {
  const { core, namespace } = ctx;
  const manager = core.namespaces;

  const find = (d: FieldData): NamespaceRecord | undefined => {
    const name = d.string("path").replace(/^\/+|\/+$/g, "");
    if (name.includes("/")) throw badRequest("namespace name cannot contain /");
    return manager.byPath(`${namespace.path}${name}/`);
  };
  const list = (deep: boolean) => (_r: Request, d: FieldData): Response => {
    const found = new Map(manager.children(namespace, deep).map((n) => [n.path.slice(namespace.path.length), n]));
    const names = pageNames([...found.keys()], pageOf(d));
    return listResponse(names, Object.fromEntries(names.map((name) => [name, show(found.get(name)!)])));
  };
  /** The namespace a lock is for: this one, or one below it. */
  const target = (d: FieldData): NamespaceRecord => {
    const name = d.string("path").replace(/^\/+|\/+$/g, "");
    const record = name === "" ? namespace : manager.byPath(`${namespace.path}${name}/`);
    if (!record) throw badRequest("requested namespace does not exist");
    if (record.id === "root") throw badRequest("root namespace cannot be locked/unlocked");
    return record;
  };

  const fields: Record<string, FieldSpec> = { path: { type: "string" }, custom_metadata: { type: "map", description: "Notes for people." } };
  return [
    {
      pattern: "namespaces/api-lock/lock(?:/(?<path>.+))?", summary: "Refuses every request to a namespace until it is unlocked.", fields: { path: { type: "string" } },
      operations: {
        update: async (_r, d) => {
          const record = target(d);
          if (record.locked) throw badRequest(`cannot lock namespace ${quote(record.path)}: is already locked`);
          const key = base62(24);
          await manager.update(record, { locked: true, unlock_key_hash: digest(key) });
          return { data: { unlock_key: key } };
        },
      },
    },
    {
      pattern: "namespaces/api-lock/unlock(?:/(?<path>.+))?", summary: "Unlocks a namespace.", fields: { path: { type: "string" }, unlock_key: { type: "string" } },
      operations: {
        update: async (request, d) => {
          const record = target(d);
          const above = manager.all().find((one) => one.locked && one.id !== record.id && record.path.startsWith(one.path));
          if (above) throw badRequest(`cannot unlock ${quote(record.path)} with namespace ${quote(above.path)} being locked`);
          if (!record.locked) throw badRequest(`namespace ${quote(record.path)} is not locked`);
          const key = d.string("unlock_key");
          if (key !== "") {
            if (!timingSafeEqual(Buffer.from(digest(key)), Buffer.from(record.unlock_key_hash ?? ""))) throw badRequest("incorrect unlock key");
            await manager.update(record, { locked: false, unlock_key_hash: "" });
            return undefined;
          }
          const caller = await core.tokens.lookup(request.clientToken ?? "");
          const path = `${namespace.path}sys/${request.path}`;
          if (!caller || !core.aclOf(caller).check({ operation: "update", path }).sudo) throw badRequest("unlock key must be provided");
          await manager.update(record, { locked: false, unlock_key_hash: "" });
          return { warnings: ["Namespace unlocked using sudo capabilities"] };
        },
      },
    },
    { pattern: "namespaces", summary: "Lists the namespaces below this one.", fields: PAGE_FIELDS, operations: { list: list(false), scan: list(true) } },
    {
      pattern: "namespaces/(?<path>.+)", summary: "Manages a namespace.", fields,
      operations: {
        read: (_r, d) => {
          const record = find(d);
          if (!record) throw notFound();
          return { data: show(record) };
        },
        ...on(["update"], async (_r, d) => {
          const sent = Object.entries(d.map("custom_metadata"));
          if (sent.some(([, value]) => typeof value !== "string")) throw badRequest("custom_metadata values must be strings");
          const metadata = Object.fromEntries(sent) as Record<string, string>;
          const record = await manager.create(namespace, d.string("path"), metadata, (path) => core.mounts.list(namespace.id, "secret").find((mount) => mount.record.path.startsWith(path))?.record.path);
          if (JSON.stringify(record.custom_metadata) !== JSON.stringify(metadata)) await manager.update(record, { custom_metadata: metadata });
          return { data: show(record) };
        }),
        patch: async (_r, d) => {
          const record = find(d);
          if (!record) throw badRequest("namespace not found");
          const change = d.map("custom_metadata");
          if (Object.values(change).some((value) => value !== null && typeof value !== "string")) throw badRequest("metadata patch can only have string or null values");
          // A null for the field itself removes all of them.
          const cleared = "custom_metadata" in d.raw && d.raw["custom_metadata"] === null;
          await manager.update(record, { custom_metadata: cleared ? {} : (mergePatch(record.custom_metadata, change) as Record<string, string>) });
          return { data: show(record) };
        },
        delete: async (_r, d) => {
          const record = find(d);
          if (!record) return { warnings: ["requested namespace does not exist"] };
          return { data: { status: await manager.delete(record) } };
        },
      },
    },
    {
      pattern: "internal/ui/namespaces", summary: "Namespaces the caller can choose.",
      operations: {
        read: async (r) => {
          if (!r.clientToken) throw new LogicalError(500, "client token empty");
          // A token from further down finds the way to its own namespace.
          const home = core.namespaces.byId((await core.tokens.lookup(r.clientToken))?.namespaceId ?? "");
          const from = home && NamespaceManager.contains(namespace, home) ? home : namespace;
          const acl = core.aclOf(await core.authenticate(r.clientToken, from, r.connection?.remoteAddress));
          const below = manager.children(namespace, false);
          if (namespace.id === "root" && below.length === 0) return { data: { keys: [""] }, plainMount: true };
          const keys = below.filter((n) => acl.hasAccessBelow(n.path)).map((n) => n.path.slice(namespace.path.length));
          return { data: keys.length > 0 ? { keys } : {}, plainMount: true };
        },
      },
    },
  ];
}
