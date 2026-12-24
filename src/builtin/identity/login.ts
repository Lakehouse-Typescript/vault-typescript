import type { LoginIdentity, MountRecord, NamespaceRecord } from "../../core/types.ts";
import type { AuthAlias } from "../../logical/types.ts";
import { nowRfc3339 } from "../../util/duration.ts";
import { KeyedMutex } from "../../util/sync.ts";
import { sameLabels, settleEntity, touchGroup } from "./shared.ts";
import type { AliasRecord, EntityRecord, GroupRecord, IdentityStore, Labels } from "./store.ts";

const labelsOf = (alias: AuthAlias): Labels | null => (alias.metadata && Object.keys(alias.metadata).length > 0 ? { ...alias.metadata } : null);

/** Finds the entity behind a login. A login that changes nothing takes no lock and writes nothing. */
export class LoginResolver {
  readonly #store: IdentityStore;
  readonly #making = new KeyedMutex();

  constructor(store: IdentityStore) {
    this.#store = store;
  }

  async login(namespace: NamespaceRecord, mount: MountRecord, alias: AuthAlias, groupAliases: readonly AuthAlias[]): Promise<LoginIdentity> {
    const known = this.#known(mount, alias);
    const entity = known?.entity ?? (await this.#make(namespace, mount, alias));
    if (entity.disabled) return { entityId: entity.id, disabled: true };
    const stale = known !== undefined && !sameLabels(known.alias.metadata, labelsOf(alias));
    if (!stale && !this.#groupChange(entity, mount, groupAliases)) return { entityId: entity.id, disabled: false };
    // When the entity went away in the meantime, the login starts over.
    return (await this.#refresh(mount, alias, groupAliases)) ?? this.login(namespace, mount, alias, groupAliases);
  }

  #known(mount: MountRecord, alias: AuthAlias): { alias: AliasRecord; entity: EntityRecord } | undefined {
    const found = this.#store.aliasByFactors(mount.accessor, alias.name);
    const entity = found && this.#store.entity(found.canonicalId);
    return entity && { alias: found, entity };
  }

  /** Several logins of one new client at the same time end up with the same entity. */
  #make(namespace: NamespaceRecord, mount: MountRecord, alias: AuthAlias): Promise<EntityRecord> {
    return this.#store.lock.read(() => this.#making.run(`${mount.accessor}\0${alias.name.toLowerCase()}`, async () => {
      const known = this.#known(mount, alias);
      if (known) return known.entity;
      const fresh = this.#store.newEntity(namespace.id);
      return this.#store.addNamed({ ...fresh, aliases: [this.#store.newAlias(fresh.id, mount.accessor, alias.name, { local: mount.local, metadata: labelsOf(alias), ...(alias.customMetadata ? { customMetadata: alias.customMetadata } : {}) })] });
    }));
  }

  /** External groups of this mount the login adds or takes away. Groups of other mounts are none of its business. */
  #groupChange(entity: EntityRecord, mount: MountRecord, groupAliases: readonly AuthAlias[]): { next: string[]; touched: GroupRecord[] } | undefined {
    const store = this.#store;
    const wanted = new Set<string>();
    for (const alias of groupAliases) {
      const found = alias.name ? store.groupAliasByFactors(mount.accessor, alias.name) : undefined;
      if (found) wanted.add(found.canonicalId);
    }
    const added = [...wanted].filter((id) => !entity.externalGroups.includes(id));
    const removed = entity.externalGroups.filter((id) => !wanted.has(id) && store.group(id)?.alias?.mountAccessor === mount.accessor);
    if (added.length === 0 && removed.length === 0) return undefined;
    // Ids of groups that are gone leave with this write.
    const kept = entity.externalGroups.filter((id) => store.group(id) && !removed.includes(id));
    return { next: [...kept, ...added], touched: [...added, ...removed].map((id) => store.group(id)!) };
  }

  #refresh(mount: MountRecord, alias: AuthAlias, groupAliases: readonly AuthAlias[]): Promise<LoginIdentity | undefined> {
    return this.#store.lock.write(async () => {
      const known = this.#known(mount, alias);
      if (!known) return undefined;
      const { entity } = known;
      if (entity.disabled) return { entityId: entity.id, disabled: true };
      const now = nowRfc3339();
      const labels = labelsOf(alias);
      const stale = !sameLabels(known.alias.metadata, labels);
      const groups = this.#groupChange(entity, mount, groupAliases);
      if (stale || groups) {
        const settled = settleEntity(entity);
        await this.#store.commit({
          entities: [{
            ...settled, updated: stale ? now : entity.updated, externalGroups: groups?.next ?? entity.externalGroups,
            aliases: stale ? settled.aliases.map((other) => (other.id === known.alias.id ? { ...other, metadata: labels, updated: now } : other)) : settled.aliases,
          }],
          groups: (groups?.touched ?? []).map((group) => touchGroup(group)),
        });
      }
      return { entityId: entity.id, disabled: false };
    });
  }
}
