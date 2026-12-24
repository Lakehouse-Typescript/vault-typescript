import { listResponse, type FieldData, type FieldSpec, type PathSpec, named } from "../../logical/framework.ts";
import type { Response } from "../../logical/types.ts";
import { nowRfc3339 } from "../../util/duration.ts";
import { LogicalError, badRequest, internalError, notFound } from "../../util/errors.ts";
import { LIST_FIELDS, describeAliasRow, describeGroup, describeGroupAlias, mountFields, page, touchGroup, type IdentityContext } from "./shared.ts";
import { readMetadata, readPolicies, wasSent } from "./labels.ts";
import type { AliasRecord, GroupRecord } from "./store.ts";
import { quote } from "../../util/quote.ts";

const FIELDS: Record<string, FieldSpec> = {
  id: { type: "string", description: "Id of the group to change." },
  name: { type: "string", description: "Name of the group." },
  type: { type: "string", description: "'internal' for members you choose, 'external' for members that come with their logins." },
  metadata: { type: "kv-pairs", description: "Text values to keep with the group." },
  policies: { type: "comma-string-list", description: "Policies for every member." },
  member_group_ids: { type: "comma-string-list", description: "Groups whose members also belong to this one." },
  member_entity_ids: { type: "comma-string-list", description: "Entities in this group." },
  scim_client_id: { type: "string", description: "Directory client that manages the group." },
};

const ALIAS_FIELDS: Record<string, FieldSpec> = {
  id: { type: "string", description: "Id of the alias to change." },
  name: { type: "string", description: "Name of the group at the login method." },
  mount_accessor: { type: "string", description: "Accessor of the login method." },
  canonical_id: { type: "string", description: "Group the alias belongs to." },
};

export function groupPaths(ctx: IdentityContext): PathSpec[] {
  const { core, store, namespace } = ctx;
  const own = (id: string): GroupRecord | undefined => {
    const group = store.group(id);
    return group?.namespaceId === namespace.id ? group : undefined;
  };

  const idsOf = (data: FieldData, field: string): string[] => [...new Set(data.list(field))].filter((id) => id !== "").sort();

  /** Members of other namespaces need the operator's consent. */
  const mayJoin = (member: { namespaceId: string } | undefined): boolean => member !== undefined && (core.options.crossNamespaceIdentity === true || member.namespaceId === namespace.id);

  const save = (id: string, data: FieldData, known?: GroupRecord): Promise<Response | undefined> => store.lock.write(async () => {
    let current = known && own(known.id);
    if (id && !(current = own(id))) throw badRequest("invalid group ID");
    const sentName = data.string("name");
    const same = sentName ? store.groupByName(namespace.id, sentName) : undefined;
    if (!current) current = same;
    else if (same && same.id !== current.id) throw badRequest("group name is already in use");
    return write(current, data);
  });

  const write = async (current: GroupRecord | undefined, data: FieldData): Promise<Response | undefined> => {
    if (data.has("name") && data.string("name") === "") throw badRequest("empty group name");
    const type = data.string("type");
    const policies = wasSent(data, "policies") ? readPolicies(data) : undefined;
    if (current && data.has("type") && type !== current.type) throw badRequest("group type cannot be changed");
    if (type && type !== "internal" && type !== "external") throw badRequest(`invalid group type ${quote(type)}`);
    const base = current ?? store.newGroup(namespace.id, { name: data.string("name") || store.freeName("group", namespace.id), type: type === "external" ? "external" : "internal" });
    const external = base.type === "external";
    if (external && wasSent(data, "member_group_ids")) throw badRequest("member groups can't be set for external groups");
    if (external && wasSent(data, "member_entity_ids")) throw badRequest("member entities can't be set manually for external groups");
    if (data.string("scim_client_id") !== "") throw badRequest(`cannot ${current ? "update" : "set"} scim_client_id`);
    const members = wasSent(data, "member_entity_ids") ? idsOf(data, "member_entity_ids") : base.members;
    const labels = wasSent(data, "metadata") ? { metadata: readMetadata(data, "group") } : {};
    if (members !== base.members) for (const id of members) if (!mayJoin(store.entity(id))) throw internalError(`invalid entity ID ${quote(id)}`);

    const changed = touchGroup(base, { name: data.string("name") || base.name, members, ...(policies ? { policies } : {}), ...labels });
    const next = current ? changed : { ...changed, updated: base.created };
    const children = wasSent(data, "member_group_ids") ? childChanges(next, idsOf(data, "member_group_ids")) : [];
    await store.commit({ groups: [next, ...children] });
    return current ? undefined : { data: { id: next.id, name: next.name } };
  };

  /** Member groups know their parents, so new members and former members change. */
  const childChanges = (group: GroupRecord, wanted: readonly string[]): GroupRecord[] => {
    const have = store.memberGroups(group.id);
    const changed: GroupRecord[] = [];
    for (const id of wanted) {
      if (id === group.id) throw internalError(`member group ID ${quote(id)} is same as the ID of the group`);
      const child = store.group(id);
      if (!child || !mayJoin(child)) throw internalError(`invalid member group ID ${quote(id)}`);
      if (have.includes(id)) continue;
      if (store.isBelow(id, group.id)) throw badRequest(`cyclic relationship detected for member group ID ${quote(id)}`);
      changed.push(touchGroup(child, { parents: [...child.parents, group.id] }));
    }
    for (const id of have) {
      const child = wanted.includes(id) ? undefined : store.group(id);
      if (child) changed.push(touchGroup(child, { parents: child.parents.filter((parent) => parent !== group.id) }));
    }
    return changed;
  };

  const remove = (find: () => GroupRecord | undefined): Promise<void> => store.lock.write(async () => {
    const group = find();
    if (group) await store.commit({ removedGroups: [group], groups: childChanges(group, []) });
  });

  const show = (group: GroupRecord | undefined): Response => {
    if (!group) throw notFound();
    return { data: describeGroup(ctx, group) };
  };

  const row = (group: GroupRecord): Record<string, unknown> => ({
    ...(group.alias ? { alias: { id: group.alias.id, ...mountFields(core, group.alias.mountAccessor), name: group.alias.name } } : {}),
    name: group.name, num_member_entities: store.memberEntities(group).length, num_parent_groups: group.parents.length,
  });

  return [
    { pattern: "group", summary: "Makes a group, or changes one that is named by id or name.", fields: FIELDS, operations: {
      update: (_r, d) => {
        if (d.raw["id"] !== undefined && d.string("id") === "") throw badRequest("empty group ID");
        return save(d.string("id"), d);
      },
    } },
    {
      pattern: "group/id", summary: "Lists groups by id.", fields: LIST_FIELDS,
      operations: {
        list: (_r, d) => {
          const rows = page(store.groupsOf(namespace.id), (group) => group.id, d);
          return listResponse(rows.map((group) => group.id), Object.fromEntries(rows.map((group) => [group.id, row(group)])));
        },
      },
    },
    {
      pattern: `group/id/${named("id")}`, summary: "Reads, changes or deletes a group by its id.", fields: FIELDS,
      operations: {
        read: (_r, d) => show(own(d.string("id"))), update: (_r, d) => save(d.string("id"), d), delete: (_r, d) => remove(() => own(d.string("id"))),
      },
    },
    {
      pattern: "group/name", summary: "Lists groups by name.", fields: LIST_FIELDS,
      operations: { list: (_r, d) => listResponse(page(store.groupsOf(namespace.id), (group) => group.name, d).map((group) => group.name)) },
    },
    {
      pattern: "group/name/(?<name>.+)", summary: "Reads, makes, changes or deletes a group by its name.", fields: FIELDS,
      operations: {
        read: (_r, d) => show(store.groupByName(namespace.id, d.string("name"))), update: (_r, d) => save("", d),
        delete: (_r, d) => remove(() => store.groupByName(namespace.id, d.string("name"))),
      },
    },
    ...groupAliasPaths(ctx, own),
  ];
}

function groupAliasPaths(ctx: IdentityContext, own: (id: string) => GroupRecord | undefined): PathSpec[] {
  const { core, store, namespace } = ctx;
  const find = (id: string): { alias: AliasRecord; group: GroupRecord } | undefined => {
    const alias = store.groupAlias(id);
    const group = alias && own(alias.canonicalId);
    return group && { alias, group };
  };

  const save = (id: string, data: FieldData): Promise<Response> => store.lock.write(async () => {
    if (id === "" && data.raw["id"] !== undefined) throw badRequest("empty group alias ID");
    const current = id ? find(id) : undefined;
    if (id && !current) throw badRequest("invalid group alias ID");
    const name = data.string("name");
    const accessor = data.string("mount_accessor");
    if (!name) throw badRequest("missing alias name");
    if (!accessor) throw badRequest("missing mount_accessor");
    const wanted = data.string("canonical_id");
    let group = wanted ? own(wanted) : current?.group;
    if (wanted && !group) throw badRequest("invalid group ID given in 'canonical_id'");
    const mount = core.mounts.byAccessor(accessor);
    if (!mount) throw badRequest(`invalid mount accessor ${quote(accessor)}`);
    if (mount.namespace.id !== namespace.id) throw new LogicalError(403, "matching mount is in a different namespace than request");
    const taken = store.groupAliasByFactors(accessor, name);
    const now = nowRfc3339();
    group ??= taken ? own(taken.canonicalId) : store.newGroup(namespace.id, { type: "external", name: store.freeName("group", namespace.id) });
    if (!group) throw badRequest("invalid group ID given in 'canonical_id'");
    if (group.type !== "external") throw badRequest("alias can't be set on an internal group");
    if (taken && taken.id !== current?.alias.id && taken.canonicalId !== group.id) throw badRequest("combination of mount and group alias name is already in use");

    const base = current?.alias ?? group.alias ?? store.newAlias(group.id, accessor, name);
    const alias: AliasRecord = { ...base, name, mountAccessor: accessor, canonicalId: group.id, local: mount.record.local, updated: base.created === base.updated && !current && !group.alias ? base.updated : now };
    const former = current && current.group.id !== group.id ? [touchGroup(current.group, { alias: undefined })] : [];
    await store.commit({ groups: [...former, touchGroup(group, { alias })] });
    return { data: { canonical_id: group.id, id: alias.id } };
  });

  return [
    { pattern: "group-alias", summary: "Ties a group of a login method to an external group.", fields: ALIAS_FIELDS, operations: { update: (_r, d) => save(d.string("id"), d) } },
    {
      pattern: "group-alias/id", summary: "Lists group aliases by id.", fields: LIST_FIELDS,
      operations: {
        list: (_r, d) => {
          const all = store.groupsOf(namespace.id).flatMap((group) => group.alias ?? []).sort((a, b) => (a.id < b.id ? -1 : 1));
          const rows = page(all, (alias) => alias.id, d);
          return listResponse(rows.map((alias) => alias.id), Object.fromEntries(rows.map((alias) => [alias.id, describeAliasRow(core, alias)])));
        },
      },
    },
    {
      pattern: `group-alias/id/${named("id")}`, summary: "Reads, changes or deletes a group alias.", fields: ALIAS_FIELDS,
      operations: {
        read: (_r, d) => {
          const found = find(d.string("id"));
          if (!found) throw notFound();
          return { data: describeGroupAlias(core, found.alias) };
        },
        update: (_r, d) => save(d.string("id"), d),
        delete: (_r, d) => store.lock.write(async () => {
          const found = find(d.string("id"));
          if (found) await store.commit({ groups: [touchGroup(found.group, { alias: undefined })] });
        }),
      },
    },
  ];
}
