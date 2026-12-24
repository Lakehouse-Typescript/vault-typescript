import type { FieldData, FieldSpec, PathSpec } from "../../logical/framework.ts";
import { badRequest } from "../../util/errors.ts";
import { describeEntity, describeGroup, type IdentityContext } from "./shared.ts";

const FIELDS: Record<string, FieldSpec> = {
  name: { type: "string", description: "Name to look for." },
  id: { type: "string", description: "Id to look for." },
  alias_id: { type: "string", description: "Id of an alias." },
  alias_name: { type: "string", description: "Name of an alias. Goes together with 'alias_mount_accessor'." },
  alias_mount_accessor: { type: "string", description: "Mount of the alias. Goes together with 'alias_name'." },
};

type Query = { by: "id" | "name" | "alias"; value: string } | { by: "factors"; name: string; accessor: string };

function readQuery(data: FieldData): Query {
  const id = data.string("id");
  const name = data.string("name");
  const alias = data.string("alias_id");
  const aliasName = data.string("alias_name");
  const accessor = data.string("alias_mount_accessor");
  // Fields count as soon as they are sent, even without a value.
  const given = Object.keys(FIELDS).filter((field) => data.raw[field] !== undefined);
  if (given.length === 0) throw badRequest("query parameter not supplied");
  if (given.length > (aliasName && accessor ? 2 : 1)) throw badRequest("query parameter conflict; please supply distinct set of query parameters");
  if (aliasName && accessor) return { by: "factors", name: aliasName, accessor };
  if (aliasName || accessor) throw badRequest("both 'alias_name' and 'alias_mount_accessor' needs to be set");
  if (name) return { by: "name", value: name };
  return alias ? { by: "alias", value: alias } : { by: "id", value: id };
}

export function lookupPaths(ctx: IdentityContext): PathSpec[] {
  const { store, namespace } = ctx;
  return [
    {
      pattern: "lookup/entity", summary: "Finds an entity by its id, name or alias.", fields: FIELDS,
      operations: {
        update: (_r, d) => {
          const query = readQuery(d);
          const alias = query.by === "factors" ? store.aliasByFactors(query.accessor, query.name) : query.by === "alias" ? store.alias(query.value) : undefined;
          const entity = query.by === "id" ? store.entity(query.value) : query.by === "name" ? store.entityByName(namespace.id, query.value) : alias && store.entity(alias.canonicalId);
          return entity?.namespaceId === namespace.id ? { data: describeEntity(ctx, entity) } : undefined;
        },
      },
    },
    {
      pattern: "lookup/group", summary: "Finds a group by its id, name or alias.", fields: FIELDS,
      operations: {
        update: (_r, d) => {
          const query = readQuery(d);
          const alias = query.by === "factors" ? store.groupAliasByFactors(query.accessor, query.name) : query.by === "alias" ? store.groupAlias(query.value) : undefined;
          const group = query.by === "id" ? store.group(query.value) : query.by === "name" ? store.groupByName(namespace.id, query.value) : alias && store.group(alias.canonicalId);
          return group?.namespaceId === namespace.id ? { data: describeGroup(ctx, group) } : undefined;
        },
      },
    },
  ];
}
