import { listResponse, named, type FieldData, type FieldSpec, type PathSpec } from "../../../logical/framework.ts";
import { internalError, badRequest, notFound } from "../../../util/errors.ts";
import { uuid } from "../../../util/random.ts";
import { LIST_FIELDS, page } from "../shared.ts";
import type { MfaContext } from "./methods.ts";
import type { Enforcement } from "./space.ts";

const FIELDS: Record<string, FieldSpec> = {
  name: { type: "string", description: "Name of the enforcement." },
  mfa_method_ids: { type: "comma-string-list", description: "Methods that satisfy the enforcement. Any one of them will do." },
  auth_method_accessors: { type: "comma-string-list", description: "Applies to logins at these mounts." },
  auth_method_types: { type: "comma-string-list", description: "Applies to logins at login methods of these types." },
  identity_group_ids: { type: "comma-string-list", description: "Applies to members of these groups." },
  identity_entity_ids: { type: "comma-string-list", description: "Applies to these entities." },
};

export function enforcementPaths(ctx: MfaContext): PathSpec[] {
  const { core, store, registry, namespace, mfa: { enforcements } } = ctx;
  const describe = (row: Enforcement): Record<string, unknown> => ({
    auth_method_accessors: row.accessors, auth_method_types: row.types, id: row.id, identity_entity_ids: row.entityIds, identity_group_ids: row.groupIds, mfa_method_ids: row.methodIds,
    name: row.name, namespace_id: namespace.id, namespace_path: namespace.path,
  });

  const save = async (data: FieldData): Promise<void> => {
    const name = data.string("name");
    const known = enforcements.get(name);
    if (!data.has("mfa_method_ids")) throw badRequest("missing method ids");
    const methodIds = data.list("mfa_method_ids");
    const wrong = methodIds.find((id) => !registry.method(namespace, id));
    if (wrong !== undefined) throw wrong === "" ? internalError("missing config id") : badRequest("one of the provided method ids doesn't exist");
    const mounts = [namespace, ...core.namespaces.children(namespace, true)].flatMap(({ id }) => core.mounts.list(id, "auth"));
    const accessors = new Set(mounts.map((mount) => mount.record.accessor));
    const types = new Set(mounts.map((mount) => mount.record.type));
    const pick = (field: string, current: readonly string[] | undefined, good: (value: string) => boolean, problem: string): readonly string[] => {
      if (!data.has(field)) return current ?? [];
      const values = data.list(field);
      if (!values.every(good)) throw badRequest(problem);
      return values;
    };
    const next: Enforcement = {
      id: known?.id ?? uuid(), name, namespaceId: namespace.id, methodIds,
      accessors: pick("auth_method_accessors", known?.accessors, (value) => accessors.has(value), "one of the auth method accessors provided is invalid"),
      types: pick("auth_method_types", known?.types, (value) => types.has(value), "one of the auth method types provided is invalid"),
      groupIds: pick("identity_group_ids", known?.groupIds, (value) => store.group(value) !== undefined, "one of the provided group ids doesn't exist"),
      entityIds: pick("identity_entity_ids", known?.entityIds, (value) => store.entity(value) !== undefined, "one of the provided entity ids doesn't exist"),
    };
    const sent = ["auth_method_accessors", "auth_method_types", "identity_group_ids", "identity_entity_ids"].some((field) => data.has(field));
    if (!sent) throw badRequest("One of auth_method_accessors, auth_method_types, identity_group_ids, identity_entity_ids must be specified");
    await enforcements.put(next);
  };

  return [
    {
      pattern: "mfa/login-enforcement", summary: "Lists login enforcements.", fields: LIST_FIELDS,
      operations: {
        list: (_r, d) => {
          const rows = page(enforcements.all(), (row) => row.name, d);
          return listResponse(rows.map((row) => row.name), Object.fromEntries(rows.map((row) => [row.name, describe(row)])));
        },
      },
    },
    {
      pattern: `mfa/login-enforcement/${named("name")}`, summary: "Reads, writes or deletes a login enforcement.", fields: FIELDS,
      operations: {
        read: (_r, d) => {
          const row = enforcements.get(d.string("name"));
          if (!row) throw notFound();
          return { data: describe(row) };
        },
        update: (_r, d) => registry.lock.run(() => save(d)),
        delete: (_r, d) => registry.lock.run(() => enforcements.delete(d.string("name"))),
      },
    },
  ];
}
