import { listResponse, type FieldData, type FieldSpec, type Handler, type PathSpec, named } from "../../logical/framework.ts";
import type { Response } from "../../logical/types.ts";
import { nowRfc3339 } from "../../util/duration.ts";
import { LogicalError, badRequest, notFound } from "../../util/errors.ts";
import { readCustomMetadata, wasSent } from "./labels.ts";
import { LIST_FIELDS, describeAliasRow, describeEntityAlias, page, sameLabels, settleEntity, type IdentityContext } from "./shared.ts";
import type { AliasRecord, EntityRecord, Labels } from "./store.ts";
import { quote } from "../../util/quote.ts";

const ALIAS_FIELDS: Record<string, FieldSpec> = {
  id: { type: "string", description: "Id of the alias to change." },
  name: { type: "string", description: "Name of the client at the login method." },
  canonical_id: { type: "string", description: "Entity the alias belongs to." },
  entity_id: { type: "string", deprecated: true, description: "Use 'canonical_id' instead." },
  mount_accessor: { type: "string", description: "Accessor of the login method." },
};
const FIELDS: Record<string, FieldSpec> = {
  ...ALIAS_FIELDS,
  external_id: { type: "string", description: "Subject of the client at an outside identity provider." },
  issuer: { type: "string", description: "Address of the outside identity provider." },
  custom_metadata: { type: "kv-pairs", description: "Text values to keep with the alias." },
  profile_name: { type: "string", description: "Name of a resource server profile." },
  config_id: { type: "string", description: "Id of a resource server profile." },
};
/** Fields of the oldest name of these endpoints. */
const PERSONA_FIELDS: Record<string, FieldSpec> = {
  id: ALIAS_FIELDS["id"]!, name: ALIAS_FIELDS["name"]!, mount_accessor: ALIAS_FIELDS["mount_accessor"]!, entity_id: { type: "string", description: "Entity the alias belongs to." },
  metadata: { type: "kv-pairs", description: "Text values to keep." },
};

/** The text of a field, which the older names of these endpoints may not have. */
const textOf = (data: FieldData, name: string): string => (data.specs[name] ? data.string(name) : "");

/** Profiles of resource servers belong to the paid edition, but their fields are still checked in order. */
function checkProfile(data: FieldData): void {
  const given = ["profile_name", "config_id"].filter((name) => textOf(data, name));
  if (given.length === 0) return;
  if (given.length === 2) throw badRequest("'profile_name' and 'config_id' are mutually exclusive; provide only one");
  if (data.string("mount_accessor")) throw badRequest(`'${given[0]}' and 'mount_accessor' are mutually exclusive; provide only one`);
  if (!textOf(data, "external_id")) throw badRequest(`'${given[0]}' requires 'external_id' to also be provided`);
  throw badRequest("'profile_name' and 'config_id' require Vault Enterprise");
}

export function aliasPaths(ctx: IdentityContext, savePersona: { create: Handler; update: Handler }): PathSpec[] {
  const { core, store, namespace } = ctx;

  const ownAlias = (id: string): AliasRecord | undefined => {
    const alias = store.alias(id);
    return alias && store.entity(alias.canonicalId)?.namespaceId === namespace.id ? alias : undefined;
  };
  const ownEntity = (id: string): EntityRecord | undefined => {
    const entity = store.resolve(id);
    return entity?.namespaceId === namespace.id ? entity : undefined;
  };
  const wantedEntity = (data: FieldData): string => data.string("canonical_id") || data.string("entity_id");
  const mountFor = (accessor: string): { local: boolean } => {
    const mount = core.mounts.byAccessor(accessor);
    if (!mount) throw badRequest(`invalid mount accessor ${quote(accessor)}`);
    if (mount.namespace.id !== namespace.id) throw new LogicalError(403, "matching mount is in a different namespace than request");
    return mount.record;
  };
  const answer = (alias: AliasRecord): Response => ({ data: { canonical_id: alias.canonicalId, id: alias.id } });

  const create = (data: FieldData): Promise<Response> => store.lock.write(async () => {
    const labels = data.specs["custom_metadata"] ? readCustomMetadata(data) : {};
    const name = data.string("name");
    const accessor = data.string("mount_accessor");
    const [issuer, externalId] = [textOf(data, "issuer"), textOf(data, "external_id")];
    if (!name) throw badRequest("'name' must be provided");
    checkProfile(data);
    if (!accessor && !(issuer && externalId)) throw badRequest("'mount_accessor', 'profile_name' or 'config_id' with 'external_id', or both 'issuer' and 'external_id' must be provided");
    const mount = mountFor(accessor);
    const known = store.aliasByFactors(accessor, name);
    if (known) return update(known, data, labels);

    const wanted = wantedEntity(data);
    const entity = wanted ? ownEntity(wanted) : store.newEntity(namespace.id, { name: store.freeName("entity", namespace.id) });
    if (!entity) throw badRequest("invalid canonical ID");
    if (entity.aliases.some((alias) => alias.mountAccessor === accessor)) throw badRequest("alias already exists for requested entity and mount accessor");
    const alias = store.newAlias(entity.id, accessor, name, { local: mount.local, customMetadata: labels, ...(issuer ? { issuer } : {}), ...(externalId ? { externalId } : {}) });
    const settled = settleEntity(entity);
    await store.commit({ entities: [{ ...settled, updated: nowRfc3339(), aliases: [...settled.aliases, alias] }] });
    return answer(alias);
  });

  /** Runs with the lock held. */
  const update = async (alias: AliasRecord, data: FieldData, labels: Labels | undefined): Promise<Response> => {
    for (const [field, fixed] of [["issuer", alias.issuer], ["external_id", alias.externalId]] as const) {
      if (textOf(data, field) && textOf(data, field) !== (fixed ?? "")) throw badRequest(`changes to ${field} after alias creation are prohibited`);
    }
    const from = store.entity(alias.canonicalId)!;
    const name = data.string("name") || alias.name;
    const accessor = data.string("mount_accessor") || alias.mountAccessor;
    const wanted = wantedEntity(data);
    const local = accessor === alias.mountAccessor ? alias.local : mountFor(accessor).local;
    const taken = store.aliasByFactors(accessor, name);
    if (taken && taken.id !== alias.id) throw badRequest("alias with combination of mount accessor and name already exists");
    if (accessor !== alias.mountAccessor && from.aliases.some((other) => other.id !== alias.id && other.mountAccessor === accessor)) throw badRequest("alias cannot be updated as the entity already has an alias for the given 'mount_accessor' ");
    const to = wanted && wanted !== from.id ? ownEntity(wanted) : from;
    if (!to) throw badRequest("given 'canonical_id' is not associated with an entity");
    if (to.id !== from.id && to.aliases.some((other) => other.mountAccessor === accessor)) throw badRequest("alias cannot be updated as the given entity already has an alias for this mount ");

    const now = nowRfc3339();
    const source = settleEntity(from);
    const next: AliasRecord = { ...source.aliases.find((other) => other.id === alias.id)!, name, mountAccessor: accessor, local, canonicalId: to.id, updated: now, ...(labels ? { customMetadata: labels } : {}) };
    if (to.id === from.id) await store.commit({ entities: [{ ...source, updated: now, aliases: source.aliases.map((other) => (other.id === alias.id ? next : other)) }] });
    else {
      const target = settleEntity(to);
      await store.commit({ entities: [{ ...source, updated: now, aliases: source.aliases.filter((other) => other.id !== alias.id) }, { ...target, updated: now, aliases: [...target.aliases, next] }] });
    }
    return answer(next);
  };

  const change = (id: string, data: FieldData): Promise<Response | undefined> => store.lock.write(async () => {
    const labels = data.specs["custom_metadata"] && wasSent(data, "custom_metadata") ? readCustomMetadata(data) : undefined;
    const alias = ownAlias(id);
    if (!alias) throw badRequest("invalid alias ID provided");
    for (const field of ["profile_name", "config_id"]) if (textOf(data, field)) throw badRequest(`'${field}' is valid only on alias creation, not on updates by ID`);
    const known: [string, string | undefined][] = [["name", alias.name], ["canonical_id", alias.canonicalId], ["entity_id", alias.canonicalId], ["mount_accessor", alias.mountAccessor], ["issuer", alias.issuer], ["external_id", alias.externalId]];
    const changes = known.some(([field, value]) => textOf(data, field) && textOf(data, field) !== value) || (labels && !sameLabels(labels, alias.customMetadata ?? {}));
    return changes ? update(alias, data, labels) : undefined;
  });

  const remove = (id: string): Promise<void> => store.lock.write(async () => {
    const alias = ownAlias(id);
    const entity = alias && store.entity(alias.canonicalId);
    if (!entity) return;
    const settled = settleEntity(entity);
    await store.commit({ entities: [{ ...settled, updated: nowRfc3339(), aliases: settled.aliases.filter((other) => other.id !== id) }] });
  });

  const family = (word: string, fields: Record<string, FieldSpec>, make: Handler, modify: Handler): PathSpec[] => [
    { pattern: word, summary: "Makes an alias, which ties a login to an entity.", fields, operations: { update: make } },
    {
      pattern: `${word}/id`, summary: "Lists aliases by id.", fields: LIST_FIELDS,
      operations: {
        list: (_r, d) => {
          const all = store.entitiesOf(namespace.id).flatMap((entity) => entity.aliases).sort((a, b) => (a.id < b.id ? -1 : 1));
          const rows = page(all, (alias) => alias.id, d);
          return listResponse(rows.map((alias) => alias.id), Object.fromEntries(rows.map((alias) => [alias.id, describeAliasRow(core, alias)])));
        },
      },
    },
    {
      pattern: `${word}/id/${named("id")}`, summary: "Reads, changes or deletes an alias.", fields,
      operations: {
        read: (_r, d) => {
          const alias = ownAlias(d.string("id"));
          if (!alias) throw notFound();
          return { data: { ...describeEntityAlias(core, alias), external_id: alias.externalId ?? "", issuer: alias.issuer ?? "", namespace_id: namespace.id } };
        },
        update: modify,
        delete: (_r, d) => remove(d.string("id")),
      },
    },
  ];
  const make: Handler = (_r, d) => (d.string("id") ? change(d.string("id"), d) : create(d));
  const modify: Handler = (_r, d) => change(d.string("id"), d);
  // Writes to the oldest name have long been writes of entities.
  return [...family("entity-alias", FIELDS, make, modify), ...family("alias", ALIAS_FIELDS, make, modify), ...family("persona", PERSONA_FIELDS, savePersona.create, savePersona.update)];
}
