import type { NamespaceRecord } from "../../core/types.ts";
import type { Storage } from "../../logical/storage.ts";
import type { StorageOp } from "../../storage/physical.ts";
import { nowRfc3339 } from "../../util/duration.ts";
import { randomHex, uuid } from "../../util/random.ts";
import { RwLock } from "../../util/sync.ts";

export type Labels = Record<string, string>;

/** Records are never changed in place. A change makes a copy, stores it and then swaps it in. */
export interface AliasRecord {
  readonly id: string;
  readonly name: string;
  /** Entity or group the alias belongs to. */
  readonly canonicalId: string;
  readonly mountAccessor: string;
  readonly local: boolean;
  readonly metadata: Labels | null;
  readonly customMetadata: Labels | null;
  readonly mergedFrom: readonly string[] | null;
  /** Where an outside identity provider knows the client. Fixed once the alias exists. */
  readonly issuer?: string;
  readonly externalId?: string;
  readonly created: string;
  readonly updated: string;
}

/** Shared secret of an entity for one TOTP method. */
export interface TotpSecret {
  readonly secret: string;
  readonly algorithm: string;
  readonly digits: number;
  readonly period: number;
  readonly skew: number;
  readonly issuer: string;
  readonly account: string;
  readonly keySize: number;
}

export interface EntityRecord {
  readonly id: string;
  readonly name: string;
  readonly namespaceId: string;
  readonly metadata: Labels | null;
  readonly policies: readonly string[];
  readonly disabled: boolean;
  readonly created: string;
  readonly updated: string;
  readonly mergedIds: readonly string[] | null;
  readonly aliases: readonly AliasRecord[];
  /** External groups the last logins put the entity in. Kept here so that no group record grows with its members. */
  readonly externalGroups: readonly string[];
  readonly externalId?: string;
  /** By method id. */
  readonly totp?: Readonly<Record<string, TotpSecret>>;
}

export interface GroupRecord {
  readonly id: string;
  readonly name: string;
  readonly namespaceId: string;
  readonly type: "internal" | "external";
  readonly metadata: Labels | null;
  /** Null until somebody sets them. */
  readonly policies: readonly string[] | null;
  /** Entities of an internal group. */
  readonly members: readonly string[];
  readonly parents: readonly string[];
  readonly created: string;
  readonly updated: string;
  readonly modifyIndex: number;
  readonly alias?: AliasRecord | undefined;
}

/** Identities of one namespace. */
export interface Space {
  readonly namespace: NamespaceRecord;
  readonly storage: Storage;
  /** By name in lower case. */
  readonly entities: Map<string, EntityRecord>;
  readonly groups: Map<string, GroupRecord>;
}

export interface Change {
  entities?: readonly EntityRecord[];
  removedEntities?: readonly EntityRecord[];
  groups?: readonly GroupRecord[];
  removedGroups?: readonly GroupRecord[];
}

const factors = (accessor: string, name: string): string => `${accessor}\0${name.toLowerCase()}`;

/** Ids outside of the root namespace name their namespace, like tokens do. */
const newId = (namespaceId: string): string => (namespaceId === "root" ? uuid() : `${uuid()}.${namespaceId}`);

/** All entities and groups: in memory for lookups, in the storage of their namespace for good. */
export class IdentityStore {
  /** Logins that make a new entity read, everything that touches more than one record writes. */
  readonly lock = new RwLock();
  readonly spaces = new Map<string, Space>();
  readonly #entities = new Map<string, EntityRecord>();
  readonly #groups = new Map<string, GroupRecord>();
  readonly #aliases = new Map<string, AliasRecord>();
  readonly #aliasFactors = new Map<string, AliasRecord>();
  readonly #groupAliases = new Map<string, AliasRecord>();
  readonly #groupFactors = new Map<string, AliasRecord>();
  /** Old id of a merged entity to the one that took over. */
  readonly #merged = new Map<string, string>();
  readonly #groupsOfEntity = new Map<string, Set<string>>();
  readonly #childGroups = new Map<string, Set<string>>();
  readonly #externalMembers = new Map<string, Set<string>>();
  /** Names given to entities that are being stored right now. */
  readonly #reserved = new Set<string>();
  epoch = 0;

  open(namespace: NamespaceRecord, storage: Storage): Space {
    const space: Space = { namespace, storage, entities: new Map(), groups: new Map() };
    this.spaces.set(namespace.id, space);
    return space;
  }

  async load(namespaceId: string): Promise<void> {
    const space = this.space(namespaceId);
    const read = async <T>(folder: string, track: (record: T) => void): Promise<void> => {
      const names = await space.storage.list(folder);
      for (let i = 0; i < names.length; i += 64) {
        const records = await Promise.all(names.slice(i, i + 64).map((name) => space.storage.getJson<T>(folder + name)));
        for (const record of records) if (record) track(record);
      }
    };
    await read<GroupRecord>("group/", (group) => this.#addGroup(group));
    await read<EntityRecord>("entity/", (entity) => this.#addEntity(entity));
    this.epoch++;
  }

  unload(namespaceId?: string): void {
    this.epoch++;
    if (namespaceId !== undefined) {
      const space = this.spaces.get(namespaceId);
      for (const entity of space?.entities.values() ?? []) this.#dropEntity(entity);
      for (const group of space?.groups.values() ?? []) this.#dropGroup(group);
      this.spaces.delete(namespaceId);
      return;
    }
    this.spaces.clear();
    for (const map of [this.#entities, this.#groups, this.#aliases, this.#aliasFactors, this.#groupAliases, this.#groupFactors, this.#merged, this.#groupsOfEntity, this.#childGroups, this.#externalMembers]) map.clear();
  }

  space(namespaceId: string): Space {
    const space = this.spaces.get(namespaceId);
    if (!space) throw new Error("the identities of this namespace are not loaded");
    return space;
  }

  // ---- Lookups ------------------------------------------------------------------------------------------------

  entity(id: string): EntityRecord | undefined {
    return this.#entities.get(id);
  }

  /** Like `entity`, and the id of an entity that was merged leads to the one that took over. */
  resolve(id: string): EntityRecord | undefined {
    let entity = this.#entities.get(id);
    for (let next = this.#merged.get(id), steps = 0; !entity && next !== undefined && steps < 100; next = this.#merged.get(next), steps++) entity = this.#entities.get(next);
    return entity;
  }

  entityByName(namespaceId: string, name: string): EntityRecord | undefined {
    return this.space(namespaceId).entities.get(name.toLowerCase());
  }

  alias(id: string): AliasRecord | undefined {
    return this.#aliases.get(id);
  }

  aliasByFactors(accessor: string, name: string): AliasRecord | undefined {
    return this.#aliasFactors.get(factors(accessor, name));
  }

  group(id: string): GroupRecord | undefined {
    return this.#groups.get(id);
  }

  groupByName(namespaceId: string, name: string): GroupRecord | undefined {
    return this.space(namespaceId).groups.get(name.toLowerCase());
  }

  groupAlias(id: string): AliasRecord | undefined {
    return this.#groupAliases.get(id);
  }

  groupAliasByFactors(accessor: string, name: string): AliasRecord | undefined {
    return this.#groupFactors.get(factors(accessor, name));
  }

  /** Records of a namespace in the order of their ids. */
  entitiesOf(namespaceId: string): EntityRecord[] {
    return [...this.space(namespaceId).entities.values()].sort((a, b) => (a.id < b.id ? -1 : 1));
  }

  groupsOf(namespaceId: string): GroupRecord[] {
    return [...this.space(namespaceId).groups.values()].sort((a, b) => (a.id < b.id ? -1 : 1));
  }

  memberEntities(group: GroupRecord): string[] {
    return group.type === "internal" ? [...group.members] : [...(this.#externalMembers.get(group.id) ?? [])];
  }

  memberGroups(groupId: string): string[] {
    return [...(this.#childGroups.get(groupId) ?? [])];
  }

  /** Groups an entity is a member of, and those it only belongs to through other groups. */
  membership(entityId: string): { direct: GroupRecord[]; inherited: GroupRecord[] } {
    const seen = new Set<string>();
    const pick = (ids: Iterable<string>): GroupRecord[] => {
      const found: GroupRecord[] = [];
      for (const id of [...ids].sort()) {
        const group = seen.has(id) ? undefined : this.#groups.get(id);
        seen.add(id);
        if (group) found.push(group);
      }
      return found;
    };
    const direct = pick(this.#groupsOfEntity.get(entityId) ?? []);
    const inherited: GroupRecord[] = [];
    for (let level = direct; level.length > 0;) {
      level = pick(level.flatMap((group) => group.parents));
      inherited.push(...level);
    }
    return { direct, inherited };
  }

  /** True when `candidate` can be reached from `start` by going down through member groups. */
  isBelow(start: string, candidate: string): boolean {
    const seen = new Set<string>([start]);
    for (const id of seen) {
      if (id === candidate) return true;
      for (const child of this.#childGroups.get(id) ?? []) seen.add(child);
    }
    return false;
  }

  // ---- New records --------------------------------------------------------------------------------------------

  /** Makes up a name that nothing in the namespace has yet. */
  freeName(kind: "entity" | "group", namespaceId: string): string {
    const space = this.space(namespaceId);
    const taken = kind === "entity" ? space.entities : space.groups;
    let name: string;
    do name = `${kind}_${randomHex(4)}`;
    while (taken.has(name) || this.#reserved.has(`${namespaceId}\0${name}`));
    return name;
  }

  newEntity(namespaceId: string, change: Partial<EntityRecord> = {}): EntityRecord {
    const now = nowRfc3339();
    return {
      id: newId(namespaceId), name: "", namespaceId, metadata: null, policies: [], disabled: false, created: now, updated: now, mergedIds: null, aliases: [], externalGroups: [], ...change,
    };
  }

  newAlias(canonicalId: string, mountAccessor: string, name: string, change: Partial<AliasRecord> = {}): AliasRecord {
    const now = nowRfc3339();
    return { id: uuid() + canonicalId.slice(36), name, canonicalId, mountAccessor, local: false, metadata: null, customMetadata: null, mergedFrom: null, created: now, updated: now, ...change };
  }

  newGroup(namespaceId: string, change: Partial<GroupRecord> = {}): GroupRecord {
    const now = nowRfc3339();
    return { id: newId(namespaceId), name: "", namespaceId, type: "internal", metadata: null, policies: null, members: [], parents: [], created: now, updated: now, modifyIndex: 0, ...change };
  }

  /** Stores an entity with a made-up name. Several of these may run at once. */
  async addNamed(entity: EntityRecord): Promise<EntityRecord> {
    const named = { ...entity, name: this.freeName("entity", entity.namespaceId) };
    const key = `${entity.namespaceId}\0${named.name}`;
    this.#reserved.add(key);
    try {
      await this.commit({ entities: [named] }, false);
    } finally {
      this.#reserved.delete(key);
    }
    return named;
  }

  // ---- Changes ------------------------------------------------------------------------------------------------

  /** Stores a change in one step per namespace and then shows it to everybody. */
  async commit(change: Change, affectsRights = true): Promise<void> {
    const byNamespace = new Map<string, StorageOp[]>();
    const add = (record: { id: string; namespaceId: string }, folder: string, value: Uint8Array | undefined): void => {
      const ops = byNamespace.get(record.namespaceId) ?? [];
      byNamespace.set(record.namespaceId, ops);
      ops.push({ key: folder + record.id, value });
    };
    for (const group of change.groups ?? []) add(group, "group/", Buffer.from(JSON.stringify(group)));
    for (const group of change.removedGroups ?? []) add(group, "group/", undefined);
    for (const entity of change.entities ?? []) add(entity, "entity/", Buffer.from(JSON.stringify(entity)));
    for (const entity of change.removedEntities ?? []) add(entity, "entity/", undefined);
    for (const [namespaceId, ops] of byNamespace) await this.space(namespaceId).storage.write(ops);

    for (const entity of change.removedEntities ?? []) this.#dropEntity(this.#entities.get(entity.id) ?? entity);
    for (const group of change.removedGroups ?? []) this.#dropGroup(this.#groups.get(group.id) ?? group);
    // Old states go first, so that two records can swap a name or an alias.
    for (const entity of change.entities ?? []) this.#dropEntity(this.#entities.get(entity.id));
    for (const group of change.groups ?? []) this.#dropGroup(this.#groups.get(group.id));
    for (const entity of change.entities ?? []) this.#addEntity(entity);
    for (const group of change.groups ?? []) this.#addGroup(group);
    if (affectsRights) this.epoch++;
  }

  #addEntity(entity: EntityRecord): void {
    this.#entities.set(entity.id, entity);
    this.spaces.get(entity.namespaceId)?.entities.set(entity.name.toLowerCase(), entity);
    for (const alias of entity.aliases) {
      this.#aliases.set(alias.id, alias);
      this.#aliasFactors.set(factors(alias.mountAccessor, alias.name), alias);
    }
    for (const old of entity.mergedIds ?? []) this.#merged.set(old, entity.id);
    for (const id of entity.externalGroups) {
      link(this.#groupsOfEntity, entity.id, id);
      link(this.#externalMembers, id, entity.id);
    }
  }

  #dropEntity(entity: EntityRecord | undefined): void {
    if (!entity) return;
    this.#entities.delete(entity.id);
    const names = this.spaces.get(entity.namespaceId)?.entities;
    if (names?.get(entity.name.toLowerCase())?.id === entity.id) names.delete(entity.name.toLowerCase());
    for (const alias of entity.aliases) {
      if (this.#aliases.get(alias.id)?.canonicalId === entity.id) this.#aliases.delete(alias.id);
      const key = factors(alias.mountAccessor, alias.name);
      if (this.#aliasFactors.get(key)?.id === alias.id) this.#aliasFactors.delete(key);
    }
    for (const old of entity.mergedIds ?? []) if (this.#merged.get(old) === entity.id) this.#merged.delete(old);
    for (const id of entity.externalGroups) {
      unlink(this.#groupsOfEntity, entity.id, id);
      unlink(this.#externalMembers, id, entity.id);
    }
  }

  #addGroup(group: GroupRecord): void {
    this.#groups.set(group.id, group);
    this.spaces.get(group.namespaceId)?.groups.set(group.name.toLowerCase(), group);
    if (group.alias) {
      this.#groupAliases.set(group.alias.id, group.alias);
      this.#groupFactors.set(factors(group.alias.mountAccessor, group.alias.name), group.alias);
    }
    for (const id of group.members) link(this.#groupsOfEntity, id, group.id);
    for (const id of group.parents) link(this.#childGroups, id, group.id);
  }

  #dropGroup(group: GroupRecord | undefined): void {
    if (!group) return;
    this.#groups.delete(group.id);
    const names = this.spaces.get(group.namespaceId)?.groups;
    if (names?.get(group.name.toLowerCase())?.id === group.id) names.delete(group.name.toLowerCase());
    if (group.alias) {
      if (this.#groupAliases.get(group.alias.id)?.canonicalId === group.id) this.#groupAliases.delete(group.alias.id);
      const key = factors(group.alias.mountAccessor, group.alias.name);
      if (this.#groupFactors.get(key)?.id === group.alias.id) this.#groupFactors.delete(key);
    }
    for (const id of group.members) unlink(this.#groupsOfEntity, id, group.id);
    for (const id of group.parents) unlink(this.#childGroups, id, group.id);
  }
}

function link(index: Map<string, Set<string>>, from: string, to: string): void {
  const set = index.get(from);
  if (set) set.add(to);
  else index.set(from, new Set([to]));
}

function unlink(index: Map<string, Set<string>>, from: string, to: string): void {
  const set = index.get(from);
  set?.delete(to);
  if (set?.size === 0) index.delete(from);
}
