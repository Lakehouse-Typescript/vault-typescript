import { listResponse, type FieldData, type FieldSpec, type Handler, type PathSpec, named } from "../../logical/framework.ts";
import type { Response } from "../../logical/types.ts";
import { nowRfc3339 } from "../../util/duration.ts";
import { internalError, LogicalError, badRequest, notFound } from "../../util/errors.ts";
import { readMetadata, readPolicies, wasSent } from "./labels.ts";
import { mergeEntities } from "./merge.ts";
import { LIST_FIELDS, describeEntity, mountFields, page, settleEntity, touchGroup, type IdentityContext } from "./shared.ts";
import type { EntityRecord, GroupRecord } from "./store.ts";

const FIELDS: Record<string, FieldSpec> = {
  id: { type: "string", description: "Id of the entity to change. Leave it out to make one or to find it by name." },
  name: { type: "string", description: "Name of the entity." },
  metadata: { type: "kv-pairs", description: "Text values to keep with the entity." },
  policies: { type: "comma-string-list", description: "Policies for every token of the entity." },
  disabled: { type: "bool", description: "Refuse all tokens of the entity without revoking them." },
  external_id: { type: "string", description: "Id of the entity in another directory." },
  scim_client_id: { type: "string", description: "Directory client that manages the entity." },
};

/** Takes entities out of the internal groups that list them. */
export function withoutMembers(ctx: IdentityContext, gone: ReadonlySet<string>): GroupRecord[] {
  const touched = new Map<string, GroupRecord>();
  for (const id of gone) for (const group of ctx.store.membership(id).direct) if (group.type === "internal") touched.set(group.id, group);
  return [...touched.values()].map((group) => touchGroup(group, { members: group.members.filter((id) => !gone.has(id)) }));
}

export function entityPaths(ctx: IdentityContext): { paths: PathSpec[]; savePersona: { create: Handler; update: Handler } } {
  const { store, namespace } = ctx;
  const own = (entity: EntityRecord | undefined): EntityRecord | undefined => (entity?.namespaceId === namespace.id ? entity : undefined);

  const save = (existing: EntityRecord | undefined, data: FieldData): Promise<Response> => store.lock.write(async () => {
    if (wasSent(data, "policies")) readPolicies(data);
    const current = existing && store.entity(existing.id);
    if (existing && !current) throw badRequest(`entity not found from id: ${existing.id}`);
    const name = data.string("name") || current?.name || store.freeName("entity", namespace.id);
    const other = store.entityByName(namespace.id, name);
    if (data.string("scim_client_id")) throw new LogicalError(403, `cannot ${current || other ? "update" : "set"} scim_client_id`);
    if (other && other.id !== current?.id) {
      if (current) throw badRequest(`entity name '${name}' is already in use`);
      return write(other, name, data);
    }
    return write(current, name, data);
  });

  const write = async (current: EntityRecord | undefined, name: string, data: FieldData): Promise<Response> => {
    const base = current ?? store.newEntity(namespace.id);
    const next: EntityRecord = {
      ...settleEntity(base), name, updated: current ? nowRfc3339() : base.updated,
      ...(wasSent(data, "metadata") ? { metadata: readMetadata(data, "entity") } : {}), ...(wasSent(data, "policies") ? { policies: readPolicies(data) } : {}),
      ...(wasSent(data, "disabled") ? { disabled: data.bool("disabled") } : {}), ...(data.string("external_id") ? { externalId: data.string("external_id") } : {}),
    };
    await store.commit({ entities: [next] });
    return current ? {} : { data: { aliases: null, id: next.id, name } };
  };

  const byId = (id: string): EntityRecord => {
    const entity = own(store.entity(id));
    if (!entity) throw badRequest(`entity not found from id: ${id}`);
    return entity;
  };

  const remove = (ids: readonly string[]): Promise<void> => store.lock.write(async () => {
    const found = [...new Set(ids)].map((id) => own(store.entity(id))).filter((entity) => entity !== undefined);
    if (found.length > 0) await store.commit({ removedEntities: found, groups: withoutMembers(ctx, new Set(found.map((entity) => entity.id))) });
  });

  const show = (entity: EntityRecord | undefined): Response => {
    if (!entity) throw notFound();
    return { data: describeEntity(ctx, entity) };
  };

  const row = (entity: EntityRecord): Record<string, unknown> => ({
    ...(entity.aliases.length > 0 ? { aliases: entity.aliases.map((a) => ({ creation_time: a.created, id: a.id, last_update_time: a.updated, ...mountFields(ctx.core, a.mountAccessor), name: a.name })) } : {}),
    creation_time: entity.created, disabled: entity.disabled, last_update_time: entity.updated, name: entity.name,
  });

  const saveAny: Handler = (_r, d) => save(d.string("id") ? byId(d.string("id")) : undefined, d);
  const saveById: Handler = (_r, d) => save(byId(d.string("id")), d);
  const paths: PathSpec[] = [
    {
      pattern: "entity", summary: "Makes an entity, or changes one that is named by id or name.", fields: FIELDS,
      operations: { update: saveAny },
    },
    {
      pattern: "entity/merge", summary: "Joins entities into one.",
      fields: {
        from_entity_ids: { type: "comma-string-list", description: "Entities that go away." }, to_entity_id: { type: "string", description: "Entity that takes everything over." },
        force: { type: "bool", description: "Keep the MFA secrets of the target when both sides have one for the same method." },
        conflicting_alias_ids_to_keep: { type: "comma-string-list", description: "Aliases to keep when both sides have one for the same mount." },
      },
      operations: { update: (_r, d) => mergeEntities(ctx, d) },
    },
    {
      pattern: "entity/batch-delete", summary: "Deletes several entities.", fields: { entity_ids: { type: "comma-string-list", description: "Ids of the entities." } },
      operations: {
        update: async (_r, d) => {
          if (d.list("entity_ids").length === 0) throw badRequest("missing entity ids to delete");
          if (d.list("entity_ids").includes("")) throw internalError("missing entity id");
          await remove(d.list("entity_ids"));
        },
      },
    },
    {
      pattern: "entity/id", summary: "Lists entities by id.", fields: LIST_FIELDS,
      operations: {
        list: (_r, d) => {
          const rows = page(store.entitiesOf(namespace.id), (entity) => entity.id, d);
          return listResponse(rows.map((entity) => entity.id), Object.fromEntries(rows.map((entity) => [entity.id, row(entity)])));
        },
      },
    },
    {
      pattern: `entity/id/${named("id")}`, summary: "Reads, changes or deletes an entity by its id.", fields: FIELDS,
      operations: {
        read: (_r, d) => show(own(store.entity(d.string("id")))),
        update: saveById,
        delete: async (_r, d) => remove([d.string("id")]),
      },
    },
    {
      pattern: "entity/name", summary: "Lists entities by name.", fields: LIST_FIELDS,
      operations: { list: (_r, d) => listResponse(page(store.entitiesOf(namespace.id), (entity) => entity.name, d).map((entity) => entity.name)) },
    },
    {
      pattern: "entity/name/(?<name>.+)", summary: "Reads, makes, changes or deletes an entity by its name.", fields: FIELDS,
      operations: {
        read: (_r, d) => show(store.entityByName(namespace.id, d.string("name"))),
        update: (_r, d) => {
          const named = store.entityByName(namespace.id, d.string("name"));
          if (d.string("id") && d.string("id") !== named?.id) throw badRequest("invalid id for entity name path");
          return save(named, d);
        },
        delete: async (_r, d) => {
          const entity = store.entityByName(namespace.id, d.string("name"));
          if (entity) await remove([entity.id]);
        },
      },
    },
  ];
  return { paths, savePersona: { create: saveAny, update: saveById } };
}
