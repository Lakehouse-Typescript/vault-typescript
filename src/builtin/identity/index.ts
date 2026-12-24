import type { Core } from "../../core/core.ts";
import { NamespaceManager } from "../../core/namespaces.ts";
import type { BackendConfig, EntityInfo, IdentityService, LoginIdentity, MfaLogin, MountRecord, NamespaceRecord } from "../../core/types.ts";
import type { TemplateIdentity } from "../../core/policy.ts";
import type { Backend } from "../../logical/framework.ts";
import type { AuthAlias, Connection, MfaRequirement } from "../../logical/types.ts";
import { aliasPaths } from "./aliases.ts";
import { entityPaths } from "./entities.ts";
import { groupPaths } from "./groups.ts";
import { LoginResolver } from "./login.ts";
import { lookupPaths } from "./lookup.ts";
import { enforcementPaths } from "./mfa/enforcements.ts";
import { MfaGate } from "./mfa/gate.ts";
import { methodPaths, type MfaContext } from "./mfa/methods.ts";
import { MfaRegistry } from "./mfa/space.ts";
import type { OidcContext } from "./oidc/common.ts";
import { OidcFlow, deniedUserinfo } from "./oidc/flow.ts";
import { rotateDue } from "./oidc/keys.ts";
import { providerConfigPaths } from "./oidc/provider-config.ts";
import { OidcSpace } from "./oidc/space.ts";
import { tokenPaths } from "./oidc/tokens.ts";
import { IdentityStore } from "./store.ts";

/** Entities, groups, second factors and identity tokens of all namespaces. */
class Identity implements IdentityService {
  readonly #core: Core;
  readonly #store = new IdentityStore();
  readonly #logins = new LoginResolver(this.#store);
  readonly #policies = new Map<string, ReadonlyMap<string, readonly string[]>>();
  readonly #oidc = new Map<string, OidcSpace>();
  readonly #mfa = new MfaRegistry();
  readonly #gate = new MfaGate(this.#mfa, this.#store, (entityId) => this.template(entityId));
  #policiesEpoch = -1;

  constructor(core: Core) {
    this.#core = core;
  }

  get epoch(): number {
    return this.#store.epoch;
  }

  createBackend(namespace: NamespaceRecord, config: BackendConfig): Backend {
    const { storage } = this.#store.open(namespace, config.storage);
    const space = new OidcSpace(storage);
    this.#oidc.set(namespace.id, space);
    const ctx: OidcContext & MfaContext = { core: this.#core, store: this.#store, namespace, storage, log: config.logger, space, registry: this.#mfa, mfa: this.#mfa.open(namespace, storage) };
    const entities = entityPaths(ctx);
    return {
      help: "The identity engine knows who is behind a token: entities, their aliases at the login methods, and groups.",
      paths: [...entities.paths, ...aliasPaths(ctx, entities.savePersona), ...groupPaths(ctx), ...lookupPaths(ctx), ...new OidcFlow(ctx).paths(), ...providerConfigPaths(ctx), ...tokenPaths(ctx), ...enforcementPaths(ctx), ...methodPaths(ctx)],
      special: { sudo: ["entity/merge"], unauthenticated: ["oidc/.well-known/*", "oidc/+/.well-known/*", "oidc/provider/+/.well-known/*", "oidc/provider/+/token"] },
      headersPassed: ["x-vault-token"],
      periodic: () => rotateDue(space),
      denied: deniedUserinfo,
    };
  }

  async load(namespace: NamespaceRecord): Promise<void> {
    await this.#store.load(namespace.id);
    await this.#oidc.get(namespace.id)?.load();
    await this.#mfa.load(namespace.id);
  }

  unload(namespaceId?: string): void {
    this.#store.unload(namespaceId);
    this.#mfa.unload(namespaceId);
    if (namespaceId === undefined) this.#oidc.clear();
    else this.#oidc.delete(namespaceId);
  }

  login(namespace: NamespaceRecord, mount: MountRecord, alias: AuthAlias, groupAliases: readonly AuthAlias[]): Promise<LoginIdentity> {
    return this.#logins.login(namespace, mount, alias, groupAliases);
  }

  entity(entityId: string): EntityInfo | undefined {
    return this.#store.resolve(entityId);
  }

  count(namespaceId: string): number {
    return this.#store.spaces.get(namespaceId)?.entities.size ?? 0;
  }

  policies(entityId: string): ReadonlyMap<string, readonly string[]> {
    if (this.#policiesEpoch !== this.#store.epoch || this.#policies.size > 10_000) {
      this.#policies.clear();
      this.#policiesEpoch = this.#store.epoch;
    }
    let found = this.#policies.get(entityId);
    if (!found) {
      found = this.#collectPolicies(entityId);
      this.#policies.set(entityId, found);
    }
    return found;
  }

  #collectPolicies(entityId: string): Map<string, string[]> {
    const all = new Map<string, string[]>();
    const entity = this.#store.resolve(entityId);
    if (!entity) return all;
    const { direct, inherited } = this.#store.membership(entity.id);
    // An identity has no rights above or beside its own namespace, whatever groups it is in.
    const home = this.#core.namespaces.byId(entity.namespaceId);
    const inside = (id: string): boolean => {
      const other = this.#core.namespaces.byId(id);
      return home !== undefined && other !== undefined && NamespaceManager.contains(home, other);
    };
    for (const { namespaceId, policies } of [...direct, ...inherited]) if (policies?.length && inside(namespaceId)) all.set(namespaceId, [...(all.get(namespaceId) ?? []), ...policies]);
    for (const [namespaceId, names] of all) all.set(namespaceId, [...new Set(names)].sort());
    // Those of the entity itself come first.
    if (entity.policies.length > 0) all.set(entity.namespaceId, [...new Set([...entity.policies, ...(all.get(entity.namespaceId) ?? [])])]);
    return all;
  }

  template(entityId: string): TemplateIdentity {
    const entity = this.#store.resolve(entityId);
    if (!entity) return { groups: [] };
    const { direct, inherited } = this.#store.membership(entity.id);
    return {
      entity: {
        id: entity.id, name: entity.name, metadata: entity.metadata,
        aliases: entity.aliases.map((a) => ({ mountAccessor: a.mountAccessor, id: a.id, name: a.name, metadata: a.metadata, customMetadata: a.customMetadata })),
      },
      groups: [...direct, ...inherited].map(({ id, name, metadata, namespaceId }) => ({ id, name, metadata, namespaceId })),
    };
  }

  /** Aliases stay, as entities may be merged or audited by them later. Without their mount nobody can log in with them. */
  async hasKey(namespace: NamespaceRecord, name: string): Promise<boolean> {
    return this.#oidc.get(namespace.id)?.keys.get(name) !== undefined;
  }

  mountRemoved(_namespace: NamespaceRecord, _accessor: string): Promise<void> {
    return Promise.resolve();
  }

  mfaRequirement(login: MfaLogin): MfaRequirement | undefined {
    return this.#gate.requirement(login);
  }

  validateMfa(login: MfaLogin, _requirement: MfaRequirement, payload: Record<string, string[]>, connection: Connection | undefined): Promise<void> {
    return this.#gate.validate(login, payload, connection);
  }
}

export function createIdentity(core: Core): IdentityService {
  return new Identity(core);
}
