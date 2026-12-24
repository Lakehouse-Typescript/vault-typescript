import type { FieldData } from "../../logical/framework.ts";
import type { Response } from "../../logical/types.ts";
import { nowRfc3339 } from "../../util/duration.ts";
import { LogicalError, badRequest, internalError, multiError } from "../../util/errors.ts";
import { mountFields, settleEntity, touchGroup, type IdentityContext } from "./shared.ts";
import type { AliasRecord, EntityRecord, GroupRecord, TotpSecret } from "./store.ts";

interface Clash {
  readonly from: EntityRecord;
  readonly ours: AliasRecord;
  readonly theirs: AliasRecord;
}

function clashes(target: EntityRecord, sources: readonly EntityRecord[]): Clash[] {
  const found: Clash[] = [];
  for (const from of sources) for (const theirs of from.aliases) {
    const ours = target.aliases.find((alias) => alias.mountAccessor === theirs.mountAccessor);
    if (ours) found.push({ from, ours, theirs });
  }
  return found;
}

/** The refusal that tells the caller which aliases stand in the way. */
function clashError({ core }: IdentityContext, target: EntityRecord, found: readonly Clash[]): LogicalError {
  const lines = found.map(({ from, ours, theirs }) =>
    `mountAccessor: ${ours.mountAccessor}, toEntity ID: ${target.id}, fromEntity ID: ${from.id}, conflicting toEntity alias ID: ${ours.id}, conflicting fromEntity alias ID: ${theirs.id}`);
  const row = (entity: EntityRecord, alias: AliasRecord): Record<string, unknown> => {
    const mount = mountFields(core, alias.mountAccessor);
    return { alias: alias.name, entity: entity.name, entity_id: entity.id, mount: mount["mount_type"] ?? "", mount_path: mount["mount_path"] ?? "" };
  };
  return new LogicalError(400, multiError("toEntity and at least one fromEntity have aliases with the same mount accessor, repeat the merge request specifying exactly one fromEntity, clashes: ", ...lines), {
    data: found.flatMap(({ from, ours, theirs }) => [row(target, ours), row(from, theirs)]),
  });
}

/** Joins the secrets for second factors. The target wins when the caller agrees to that. */
function joinSecrets(target: EntityRecord, sources: readonly EntityRecord[], force: boolean): Record<string, TotpSecret> | undefined {
  const joined: Record<string, TotpSecret> = { ...target.totp };
  for (const from of sources) for (const [method, secret] of Object.entries(from.totp ?? {})) {
    if (!joined[method]) joined[method] = secret;
    else if (!force) throw internalError(`conflicting MFA config ID "${method}" in entity ID "${from.id}"`);
  }
  return Object.keys(joined).length > 0 ? joined : undefined;
}

/** Moves aliases, groups and second factors of several entities to one and deletes the rest. */
export function mergeEntities(ctx: IdentityContext, data: FieldData): Promise<Response | undefined> {
  const { store, namespace } = ctx;
  return store.lock.write(async () => {
    const targetId = data.string("to_entity_id");
    const sourceIds = [...new Set(data.list("from_entity_ids"))];
    const keep = data.list("conflicting_alias_ids_to_keep");
    if (!targetId) throw badRequest("missing entity id to merge to");
    if (sourceIds.length === 0) throw badRequest("missing entity ids to merge from");
    if (sourceIds.includes("")) throw internalError("missing entity id");
    const target = store.entity(targetId);
    if (!target || target.namespaceId !== namespace.id) throw badRequest("entity id to merge to is invalid");
    if (sourceIds.includes(targetId)) throw badRequest("to_entity_id should not be present in from_entity_ids");
    const sources = sourceIds.map((id) => {
      const entity = store.entity(id);
      if (!entity || entity.namespaceId !== namespace.id) throw badRequest("entity id to merge from is invalid");
      return entity;
    });

    const found = clashes(target, sources);
    const dropped = new Set<string>();
    if (found.length > 0) {
      if (sources.length > 1 || keep.length === 0) throw clashError(ctx, target, found);
      for (const { ours, theirs } of found) {
        if (keep.includes(theirs.id)) dropped.add(ours.id);
        else if (keep.includes(ours.id)) dropped.add(theirs.id);
        else throw badRequest(`conflicting mount accessors in following alias IDs and neither were present in conflicting_alias_ids_to_keep: ${theirs.id}, ${ours.id}`);
      }
    }
    const totp = joinSecrets(target, sources, data.bool("force"));

    const now = nowRfc3339();
    const moved = sources.flatMap((from) => from.aliases.map((alias): AliasRecord => ({ ...alias, canonicalId: target.id, mergedFrom: [...(alias.mergedFrom ?? []), from.id], updated: now })));
    const merged: EntityRecord = {
      ...settleEntity(target), updated: now, aliases: [...settleEntity(target).aliases, ...moved].filter((alias) => !dropped.has(alias.id)),
      mergedIds: [...(target.mergedIds ?? []), ...sources.flatMap((from) => [...(from.mergedIds ?? []), from.id])],
      externalGroups: [...new Set([target, ...sources].flatMap((entity) => entity.externalGroups))], ...(totp ? { totp } : {}),
    };
    const gone = new Set(sourceIds);
    const groups = new Map<string, GroupRecord>();
    for (const from of sources) for (const group of store.membership(from.id).direct) {
      if (group.type === "internal") groups.set(group.id, touchGroup(group, { members: [...new Set(group.members.map((id) => (gone.has(id) ? target.id : id)))] }));
    }
    await store.commit({ entities: [merged], removedEntities: sources, groups: [...groups.values()] });
    return undefined;
  });
}
