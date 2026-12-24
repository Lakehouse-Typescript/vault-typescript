import type { Core } from "../../core/core.ts";
import { mountPoint, type MountRecord, type NamespaceRecord } from "../../core/types.ts";
import type { FieldData, FieldSpec } from "../../logical/framework.ts";
import type { Storage } from "../../logical/storage.ts";
import type { Logger } from "../../util/logger.ts";
import { nowRfc3339 } from "../../util/duration.ts";
import { PAGE_FIELDS, pageOf } from "../token.ts";
import type { AliasRecord, EntityRecord, GroupRecord, IdentityStore, Labels } from "./store.ts";

/** What the endpoints of one namespace share. */
export interface IdentityContext {
  readonly core: Core;
  readonly store: IdentityStore;
  readonly namespace: NamespaceRecord;
  readonly storage: Storage;
  readonly log: Logger;
}

export const LIST_FIELDS: Record<string, FieldSpec> = PAGE_FIELDS;

/** The page of a list the caller asked for. Pages need rows in the order of their keys, a full list stays as it is. */
export function page<T>(rows: readonly T[], key: (row: T) => string, data: FieldData): readonly T[] {
  const { after, limit } = pageOf(data);
  if (after === undefined && limit === undefined) return rows;
  const sorted = rows.filter((row) => after === undefined || key(row) > after).sort((a, b) => (key(a) < key(b) ? -1 : 1));
  return limit === undefined ? sorted : sorted.slice(0, limit);
}

export function sameLabels(a: Labels | null, b: Labels | null): boolean {
  if (a === null || b === null) return a === b;
  const names = Object.keys(a);
  return names.length === Object.keys(b).length && names.every((name) => a[name] === b[name]);
}

const orNone = (labels: Labels | null): Labels | null => (labels && Object.keys(labels).length > 0 ? labels : null);

/** An entity on its way through a change. Empty maps turn into none, as clients are used to. */
export function settleEntity(entity: EntityRecord): EntityRecord {
  return { ...entity, metadata: orNone(entity.metadata), aliases: entity.aliases.map((alias) => (alias.customMetadata && !orNone(alias.customMetadata) ? { ...alias, customMetadata: null } : alias)) };
}

/** A group with a change applied and counted. */
export function touchGroup(group: GroupRecord, change: Partial<GroupRecord> = {}): GroupRecord {
  return { ...group, policies: group.policies?.length ? group.policies : null, metadata: orNone(group.metadata), ...change, updated: nowRfc3339(), modifyIndex: group.modifyIndex + 1 };
}

export function mountOf(core: Core, accessor: string): MountRecord | undefined {
  return core.mounts.byAccessor(accessor)?.record;
}

/** Where an alias comes from. Nothing is shown once the mount is gone. */
export function mountFields(core: Core, accessor: string): Record<string, string> {
  const mount = mountOf(core, accessor);
  return mount ? { mount_accessor: accessor, mount_path: mountPoint(mount), mount_type: mount.type } : { mount_accessor: accessor };
}

export function describeEntityAlias(core: Core, alias: AliasRecord): Record<string, unknown> {
  return {
    canonical_id: alias.canonicalId, creation_time: alias.created, custom_metadata: alias.customMetadata, id: alias.id, last_update_time: alias.updated, local: alias.local,
    merged_from_canonical_ids: alias.mergedFrom, metadata: alias.metadata, ...mountFields(core, alias.mountAccessor), name: alias.name, scim_client_id: "",
  };
}

export function describeGroupAlias(core: Core, alias: AliasRecord): Record<string, unknown> {
  return {
    canonical_id: alias.canonicalId, creation_time: alias.created, id: alias.id, last_update_time: alias.updated, merged_from_canonical_ids: alias.mergedFrom, metadata: alias.metadata,
    ...mountFields(core, alias.mountAccessor), name: alias.name,
  };
}

export function describeEntity({ core, store }: IdentityContext, entity: EntityRecord): Record<string, unknown> {
  const { direct, inherited } = store.membership(entity.id);
  const ids = (groups: readonly GroupRecord[]): string[] => groups.map((group) => group.id);
  return {
    aliases: entity.aliases.map((alias) => describeEntityAlias(core, alias)), creation_time: entity.created, direct_group_ids: ids(direct), disabled: entity.disabled, group_ids: [...ids(direct), ...ids(inherited)],
    id: entity.id, inherited_group_ids: ids(inherited), last_update_time: entity.updated, merged_entity_ids: entity.mergedIds, metadata: entity.metadata, name: entity.name, namespace_id: entity.namespaceId,
    policies: entity.policies, scim_client_id: "",
  };
}

export function describeGroup({ core, store }: IdentityContext, group: GroupRecord): Record<string, unknown> {
  const some = (list: readonly string[]): readonly string[] | null => (list.length > 0 ? list : null);
  return {
    alias: group.alias ? describeGroupAlias(core, group.alias) : {}, creation_time: group.created, id: group.id, last_update_time: group.updated, member_entity_ids: some(store.memberEntities(group)),
    member_group_ids: some(store.memberGroups(group.id).toSorted()), metadata: group.metadata, modify_index: group.modifyIndex, name: group.name, namespace_id: group.namespaceId, parent_group_ids: some(group.parents),
    policies: group.policies, scim_client_id: "", type: group.type,
  };
}

/** Row of an alias in a list. */
export function describeAliasRow(core: Core, alias: AliasRecord): Record<string, unknown> {
  return { canonical_id: alias.canonicalId, custom_metadata: alias.customMetadata, local: alias.local, metadata: alias.metadata, ...mountFields(core, alias.mountAccessor), name: alias.name };
}
