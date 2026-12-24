import { Area, Collection, DetailedCollection, Setting, absent, typed } from "./area.ts";
import type { VaultConnection } from "./connection.ts";
import type { CallOptions, Duration, WithRaw } from "./types.ts";
import { checkName, fromWire, isPlainObject } from "./wire.ts";

type Notes = Readonly<Record<string, string>>;

/** One person or service, with an alias for each way it logs in. */
export interface Entity {
  readonly id: string;
  readonly name: string;
  readonly policies: readonly string[] | null;
  readonly metadata: Notes | null;
  readonly disabled: boolean;
  readonly aliases: readonly EntityAlias[];
  readonly directGroupIds: readonly string[];
  readonly groupIds: readonly string[];
  readonly inheritedGroupIds: readonly string[];
  readonly mergedEntityIds: readonly string[] | null;
  readonly creationTime: string;
  readonly lastUpdateTime: string;
  readonly namespaceId?: string;
}

/** Settings of an entity. */
export interface EntitySettings {
  readonly name?: string;
  readonly policies?: readonly string[];
  readonly metadata?: Notes;
  /** Stops all tokens of the entity. */
  readonly disabled?: boolean;
}

/** The name of an entity in one login method. */
export interface EntityAlias {
  readonly id: string;
  readonly canonicalId: string;
  readonly name: string;
  readonly mountAccessor: string;
  readonly mountPath: string;
  readonly mountType: string;
  readonly metadata: Notes | null;
  readonly customMetadata?: Notes | null;
  readonly creationTime: string;
  readonly lastUpdateTime: string;
  readonly local?: boolean;
}

/** Which login belongs to an entity. */
export interface EntityAliasSettings {
  readonly name: string;
  /** Accessor of the login method, from `vault.sys.auth.list()`. */
  readonly mountAccessor: string;
  /** Id of the entity. A new one is made when left out. */
  readonly canonicalId?: string;
  readonly customMetadata?: Notes;
}

/** Entities that share policies. */
export interface Group {
  readonly id: string;
  readonly name: string;
  readonly type: "internal" | "external";
  readonly policies: readonly string[] | null;
  readonly metadata: Notes | null;
  readonly memberEntityIds: readonly string[] | null;
  readonly memberGroupIds: readonly string[] | null;
  readonly parentGroupIds: readonly string[] | null;
  readonly alias: Partial<GroupAlias>;
  readonly creationTime: string;
  readonly lastUpdateTime: string;
  readonly modifyIndex: number;
  readonly namespaceId?: string;
}

/** Settings and members of a group. */
export interface GroupSettings {
  readonly name?: string;
  /** "external" groups take their members from a login method. */
  readonly type?: "internal" | "external";
  readonly policies?: readonly string[];
  readonly metadata?: Notes;
  readonly memberEntityIds?: readonly string[];
  readonly memberGroupIds?: readonly string[];
}

/** The name of an external group in a login method. */
export interface GroupAlias {
  readonly id: string;
  readonly canonicalId: string;
  readonly name: string;
  readonly mountAccessor: string;
  readonly mountPath?: string;
  readonly mountType?: string;
  readonly metadata: Notes | null;
  readonly creationTime: string;
  readonly lastUpdateTime: string;
}

/** Finds an entity or a group by one of its names. */
export type IdentityLookup =
  | { readonly id: string } | { readonly name: string } | { readonly aliasId: string }
  | { readonly aliasName: string; readonly aliasMountAccessor: string };

/** Entities or groups. They have an id and a name, and both can be used to reach them. */
export class IdentityStore<Info, Settings extends object, Summary> extends Area {
  readonly #kind: string;

  /** @internal */
  constructor(vault: VaultConnection, kind: string) {
    super(vault, "identity");
    this.#kind = kind;
  }

  /** Creates one and returns its id. */
  async create(settings: Settings, options?: CallOptions): Promise<string> {
    return (await this.call<{ id: string }>("POST", this.#kind, settings, options)).id;
  }

  /** Changes the given fields, or creates one under this name. */
  write(name: string, settings: Omit<Settings, "name">, options?: CallOptions): Promise<void> {
    return this.tell("POST", `${this.#kind}/name/${checkName(name)}`, settings, options, true);
  }

  /** Changes the given fields of the one with this id. */
  writeById(id: string, settings: Settings, options?: CallOptions): Promise<void> {
    return this.tell("POST", `${this.#kind}/id/${checkName(id)}`, settings, options, true);
  }

  read(name: string, options?: CallOptions): Promise<WithRaw<Info> | undefined> {
    return this.find<Info>(`${this.#kind}/name/${checkName(name)}`, options);
  }

  readById(id: string, options?: CallOptions): Promise<WithRaw<Info> | undefined> {
    return this.find<Info>(`${this.#kind}/id/${checkName(id)}`, options);
  }

  /** Finds one by its id, its name or an alias. */
  async lookup(by: IdentityLookup, options?: CallOptions): Promise<WithRaw<Info> | undefined> {
    const answer = await absent(this.send("POST", `lookup/${this.#kind}`, by, options, { idempotent: true }));
    return isPlainObject(answer?.data) ? typed<Info>(fromWire(answer.data), answer.raw) : undefined;
  }

  /** All names. */
  list(options?: CallOptions): Promise<string[]> {
    return this.names(`${this.#kind}/name`, options);
  }

  /** All of them by id, with a short description of each. */
  listDetails(options?: CallOptions): Promise<Record<string, Summary>> {
    return this.details<Summary>(`${this.#kind}/id`, options);
  }

  delete(name: string, options?: CallOptions): Promise<void> {
    return this.tell("DELETE", `${this.#kind}/name/${checkName(name)}`, undefined, options);
  }

  deleteById(id: string, options?: CallOptions): Promise<void> {
    return this.tell("DELETE", `${this.#kind}/id/${checkName(id)}`, undefined, options);
  }
}

/** One entity in a list. */
export interface EntitySummary {
  readonly name: string;
  readonly disabled?: boolean;
  readonly creationTime?: string;
  readonly lastUpdateTime?: string;
  readonly aliases: readonly { readonly id: string; readonly name: string; readonly mountAccessor: string; readonly mountPath: string; readonly mountType: string }[];
}

/** One group in a list. */
export interface GroupSummary {
  readonly name: string;
  readonly numMemberEntities: number;
  readonly numParentGroups: number;
}

/** Entities, with what only they can do. */
export class Entities extends IdentityStore<Entity, EntitySettings, EntitySummary> {
  /** @internal */
  constructor(vault: VaultConnection) {
    super(vault, "entity");
  }

  /** Makes one entity out of several. Aliases and groups move to the first one. */
  merge(toEntityId: string, fromEntityIds: readonly string[], options?: CallOptions & { readonly force?: boolean; readonly conflictingAliasIdsToKeep?: readonly string[] }): Promise<void> {
    return this.tell("POST", "entity/merge", { toEntityId, fromEntityIds, force: options?.force, conflictingAliasIdsToKeep: options?.conflictingAliasIdsToKeep }, options);
  }

  deleteMany(entityIds: readonly string[], options?: CallOptions): Promise<void> {
    return this.tell("POST", "entity/batch-delete", { entityIds }, options, true);
  }
}

/** Aliases of entities or groups, by id. */
export class IdentityAliases<Info, Settings extends object> extends DetailedCollection<Info, Settings, Readonly<Record<string, unknown>>> {
  readonly #kind: string;

  /** @internal */
  constructor(vault: VaultConnection, kind: "entity-alias" | "group-alias") {
    super(vault, "identity", `${kind}/id`);
    this.#kind = kind;
  }

  /** Creates an alias and returns its id. */
  async create(settings: Settings, options?: CallOptions): Promise<string> {
    return (await this.call<{ id: string }>("POST", this.#kind, settings, options)).id;
  }
}

/** Settings of a second factor with codes from an app. */
export interface TotpMethodSettings {
  readonly methodName?: string;
  readonly issuer?: string;
  readonly period?: Duration;
  readonly algorithm?: "SHA1" | "SHA256" | "SHA512";
  readonly digits?: 6 | 8;
  readonly skew?: 0 | 1;
  readonly keySize?: number;
  readonly qrSize?: number;
  readonly maxValidationAttempts?: number;
  readonly enableSelfEnrollment?: boolean;
}

/** A rule that says which logins need which factors. */
export interface MfaEnforcement {
  readonly name: string;
  readonly mfaMethodIds: readonly string[];
  readonly authMethodAccessors: readonly string[];
  readonly authMethodTypes: readonly string[];
  readonly identityEntityIds: readonly string[];
  readonly identityGroupIds: readonly string[];
}

/** Second factors for logins. */
export class IdentityMfa extends Area {
  /** Which logins need which factors. */
  readonly enforcements: DetailedCollection<MfaEnforcement, Omit<Partial<MfaEnforcement>, "name">, MfaEnforcement>;

  /** @internal */
  constructor(vault: VaultConnection) {
    super(vault, "identity");
    this.enforcements = new DetailedCollection(vault, "identity", "mfa/login-enforcement");
  }

  /** Creates a factor and returns its id. For the type "totp" see `TotpMethodSettings`. */
  async createMethod(type: "totp", settings: TotpMethodSettings, options?: CallOptions): Promise<string>;
  async createMethod(type: "duo" | "okta" | "pingid", settings: Readonly<Record<string, unknown>>, options?: CallOptions): Promise<string>;
  async createMethod(type: string, settings: object, options?: CallOptions): Promise<string> {
    return (await this.call<{ methodId: string }>("POST", `mfa/method/${checkName(type)}`, settings, options)).methodId;
  }

  readMethod(id: string, options?: CallOptions): Promise<WithRaw<Readonly<Record<string, unknown>>> | undefined> {
    return this.find(`mfa/method/${checkName(id)}`, options);
  }

  /** All factors by id. */
  listMethods(options?: CallOptions): Promise<Record<string, { readonly type: string; readonly name?: string }>> {
    return this.details("mfa/method", options);
  }

  deleteMethod(type: "totp" | "duo" | "okta" | "pingid", id: string, options?: CallOptions): Promise<void> {
    return this.tell("DELETE", `mfa/method/${type}/${checkName(id)}`, undefined, options);
  }

  /** Makes the TOTP key of the entity that calls. */
  generateTotp(methodId: string, options?: CallOptions): Promise<WithRaw<{ readonly url: string; readonly barcode: string }>> {
    return this.call("POST", "mfa/method/totp/generate", { methodId }, options);
  }

  /** Makes the TOTP key of another entity. */
  adminGenerateTotp(methodId: string, entityId: string, options?: CallOptions): Promise<WithRaw<{ readonly url: string; readonly barcode: string }>> {
    return this.call("POST", "mfa/method/totp/admin-generate", { methodId, entityId }, options);
  }

  adminDestroyTotp(methodId: string, entityId: string, options?: CallOptions): Promise<void> {
    return this.tell("POST", "mfa/method/totp/admin-destroy", { methodId, entityId }, options, true);
  }
}

/** A key that signs identity tokens. */
export interface OidcKey {
  readonly algorithm: string;
  /** Seconds. */
  readonly rotationPeriod: number;
  readonly verificationTtl: number;
  readonly allowedClientIds: readonly string[];
}

/** A stored role for identity tokens. */
export interface OidcRole {
  readonly key: string;
  readonly clientId: string;
  readonly template: string;
  /** Seconds. */
  readonly ttl: number;
}

/** An application that logs its users in through this server. */
export interface OidcClient {
  readonly clientId: string;
  readonly clientSecret?: string;
  readonly clientType: "confidential" | "public";
  readonly key: string;
  readonly redirectUris: readonly string[];
  readonly assignments: readonly string[];
  /** Seconds. */
  readonly idTokenTtl: number;
  readonly accessTokenTtl: number;
  /** OpenBao: which grants the application may use. */
  readonly authorizationCode?: boolean;
  readonly clientCredentials?: boolean;
}

/** Signed identity tokens, and the server as an OpenID provider. */
export class IdentityOidc extends Area {
  readonly config: Setting<{ readonly issuer: string }>;
  readonly keys: Collection<OidcKey, Omit<Partial<OidcKey>, "rotationPeriod" | "verificationTtl"> & { readonly rotationPeriod?: Duration; readonly verificationTtl?: Duration }>;
  readonly roles: Collection<OidcRole, { readonly key?: string; readonly template?: string; readonly ttl?: Duration; readonly clientId?: string }>;
  readonly clients: Collection<OidcClient, Omit<Partial<OidcClient>, "clientId" | "clientSecret" | "idTokenTtl" | "accessTokenTtl"> & { readonly idTokenTtl?: Duration; readonly accessTokenTtl?: Duration }>;
  readonly providers: Collection<{ readonly issuer: string; readonly allowedClientIds: readonly string[]; readonly scopesSupported: readonly string[] }>;
  readonly scopes: Collection<{ readonly template: string; readonly description: string }>;
  readonly assignments: Collection<{ readonly entityIds: readonly string[]; readonly groupIds: readonly string[] }>;

  /** @internal */
  constructor(vault: VaultConnection) {
    super(vault, "identity/oidc");
    this.config = new Setting(vault, this.mount, "config");
    this.keys = new Collection(vault, this.mount, "key");
    this.roles = new Collection(vault, this.mount, "role");
    this.clients = new Collection(vault, this.mount, "client");
    this.providers = new Collection(vault, this.mount, "provider");
    this.scopes = new Collection(vault, this.mount, "scope");
    this.assignments = new Collection(vault, this.mount, "assignment");
  }

  /** A signed token that tells other services who the caller is. */
  createToken(role: string, options?: CallOptions): Promise<WithRaw<{ readonly token: string; readonly clientId: string; readonly ttl: number }>> {
    return this.call("GET", `token/${checkName(role)}`, undefined, options);
  }

  /** True while a signed token is good. */
  async introspect(token: string, options?: CallOptions & { readonly clientId?: string }): Promise<boolean> {
    return (await this.call<{ active: boolean }>("POST", "introspect", { token, clientId: options?.clientId }, options, { idempotent: true })).active;
  }

  rotateKey(name: string, options?: CallOptions & { readonly verificationTtl?: Duration }): Promise<void> {
    return this.tell("POST", `key/${checkName(name)}/rotate`, { verificationTtl: options?.verificationTtl }, options);
  }
}

/**
 * People, services and groups behind the logins.
 *
 * @example
 * ```ts
 * const { entities, groups } = vault.identity;
 * const id = await entities.create({ name: "ada", policies: ["dev"] });
 * await groups.write("team-a", { policies: ["team-a"], memberEntityIds: [id] });
 * ```
 */
export class Identity {
  readonly entities: Entities;
  readonly entityAliases: IdentityAliases<EntityAlias, EntityAliasSettings>;
  readonly groups: IdentityStore<Group, GroupSettings, GroupSummary>;
  readonly groupAliases: IdentityAliases<GroupAlias, { readonly name: string; readonly mountAccessor: string; readonly canonicalId?: string }>;
  readonly mfa: IdentityMfa;
  readonly oidc: IdentityOidc;

  constructor(vault: VaultConnection) {
    this.entities = new Entities(vault);
    this.entityAliases = new IdentityAliases(vault, "entity-alias");
    this.groups = new IdentityStore(vault, "group");
    this.groupAliases = new IdentityAliases(vault, "group-alias");
    this.mfa = new IdentityMfa(vault);
    this.oidc = new IdentityOidc(vault);
  }
}
