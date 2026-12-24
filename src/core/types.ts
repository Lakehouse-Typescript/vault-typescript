import type { Backend, BackendRouter } from "../logical/framework.ts";
import type { Storage } from "../logical/storage.ts";
import type { Auth, AuthAlias, Connection, MfaRequirement, Response, TokenType } from "../logical/types.ts";
import type { Logger } from "../util/logger.ts";
import type { TemplateIdentity } from "./policy.ts";

export interface NamespaceRecord {
  /** Short name used at the end of tokens and leases. "root" for the top. */
  id: string;
  uuid: string;
  /** "" for the root namespace, otherwise ends in "/". */
  path: string;
  custom_metadata: Record<string, string>;
  tainted: boolean;
  locked: boolean;
  unlock_key_hash?: string;
}

export interface MountConfig {
  default_lease_ttl: number;
  max_lease_ttl: number;
  force_no_cache: boolean;
  token_type?: TokenType;
  audit_non_hmac_request_keys?: string[];
  audit_non_hmac_response_keys?: string[];
  listing_visibility?: string;
  passthrough_request_headers?: string[];
  allowed_response_headers?: string[];
  identity_token_key?: string;
  trim_request_trailing_slashes?: boolean;
  user_lockout_config?: { user_lockout_threshold?: number; user_lockout_duration?: number; user_lockout_counter_reset_duration?: number; user_lockout_disable?: boolean };
}

export type MountTable = "secret" | "auth";

export interface MountRecord {
  table: MountTable;
  /** Relative to the table, with "/" at the end: "approle/" for auth/approle/. */
  path: string;
  type: string;
  uuid: string;
  accessor: string;
  description: string;
  local: boolean;
  seal_wrap: boolean;
  external_entropy_access: boolean;
  options: Record<string, string> | null;
  config: MountConfig;
  plugin_version?: string;
  tainted?: boolean;
}

/** An engine or login method in use. */
export interface Mount {
  record: MountRecord;
  readonly namespace: NamespaceRecord;
  readonly storage: Storage;
  readonly router: BackendRouter;
}

/** Path of a mount as requests see it, such as "auth/approle/". */
export function mountPoint(record: MountRecord): string {
  return record.table === "auth" ? `auth/${record.path}` : record.path;
}

/** What engines can ask the server for. */
export interface SystemView {
  /** Effective limits of the mount in seconds. */
  defaultTtl(): number;
  maxTtl(): number;
  /** Makes a password by a named password policy of the namespace. */
  generatePassword(policyName: string): Promise<string>;
  /** Identity facts of an entity, for templates. */
  templateIdentity(entityId: string): TemplateIdentity;
  /** Names of the policies in the namespace that exist. */
  readonly version: string;
  readonly clusterId: () => string;
  /** API address of the active node, for URLs in answers. May be empty. */
  readonly apiAddress: () => string;
  readonly namespace: NamespaceRecord;
  /** Finds a mount of the same namespace by its accessor. */
  mountByAccessor(accessor: string): MountRecord | undefined;
  /** Revokes all leases whose path starts with the prefix, relative to the mount. */
  revokeLeases(prefix: string): Promise<void>;
}

export interface BackendConfig {
  readonly storage: Storage;
  readonly record: MountRecord;
  readonly options: Readonly<Record<string, string>>;
  readonly system: SystemView;
  readonly logger: Logger;
}

export type BackendFactory = (config: BackendConfig) => Backend | Promise<Backend>;

export interface BackendType {
  readonly factory: BackendFactory;
  /** Version shown in the plugin catalog. */
  readonly version?: string;
}

/** One entry of a token as it is stored. The token itself is never kept, only its keyed hash. */
export interface TokenEntry {
  /** Keyed hash of the token. Empty for batch tokens. */
  hash: string;
  accessor: string;
  /** Hash of the token that made this one. Empty for orphans. */
  parent: string;
  policies: string[];
  /** Request path that made the token. */
  path: string;
  meta: Record<string, string> | null;
  internalMeta?: Record<string, string>;
  displayName: string;
  numUses: number;
  /** Milliseconds since 1970. */
  creationTime: number;
  /** RFC 3339 with nanoseconds. */
  issueTime: string;
  ttl: number;
  explicitMaxTtl: number;
  period: number;
  role: string;
  type: "service" | "batch";
  entityId: string;
  boundCidrs: string[];
  namespaceId: string;
  /** Folder of this token inside the cubbyhole. */
  cubbyholeId: string;
  /** Set while the token is being taken apart. */
  revoking?: boolean;
  /** Policies are fixed; those of the entity don't apply. */
  noIdentityPolicies?: boolean;
  /** Text of a policy that only this token has. */
  inlinePolicy?: string;
}

export interface EntityInfo {
  readonly id: string;
  readonly name: string;
  readonly disabled: boolean;
}

export interface LoginIdentity {
  readonly entityId: string;
  readonly disabled: boolean;
}

/** The part of the identity engine the core relies on. Lookups are synchronous because identities live in memory. */
export interface IdentityService {
  /** Grows with every change that can affect rights, so cached decisions can be dropped. */
  readonly epoch: number;
  /** Backend for the identity/ mount of a namespace. Called once per namespace, before `load`. */
  createBackend(namespace: NamespaceRecord, config: BackendConfig): Backend;
  /** Reads everything a namespace has stored into memory. */
  load(namespace: NamespaceRecord): Promise<void>;
  /** Forgets a namespace, or everything when none is given. */
  unload(namespaceId?: string): void;
  /** Finds or makes the entity for a login and refreshes its external groups. */
  login(namespace: NamespaceRecord, mount: MountRecord, alias: AuthAlias, groupAliases: readonly AuthAlias[]): Promise<LoginIdentity>;
  entity(entityId: string): EntityInfo | undefined;
  /** Number of entities in a namespace. */
  count(namespaceId: string): number;
  /** Policies from the entity and its groups, per namespace id. */
  policies(entityId: string): ReadonlyMap<string, readonly string[]>;
  template(entityId: string): TemplateIdentity;
  /** Whether a namespace has a key for identity tokens with this name. */
  hasKey(namespace: NamespaceRecord, name: string): Promise<boolean>;
  /** Removes the aliases that belong to a login method that is gone. */
  mountRemoved(namespace: NamespaceRecord, accessor: string): Promise<void>;
  /** Second factors a login has to pass, or undefined when it needs none. */
  mfaRequirement(login: MfaLogin): MfaRequirement | undefined;
  /** Checks the factors. Throws when one fails. `payload` maps method id or name to passcodes. */
  validateMfa(login: MfaLogin, requirement: MfaRequirement, payload: Record<string, string[]>, connection: Connection | undefined): Promise<void>;
}

export interface MfaLogin {
  readonly namespace: NamespaceRecord;
  readonly mount: MountRecord;
  readonly entityId: string;
}

/** A request as the HTTP layer hands it to the core. */
export interface IncomingRequest {
  id: string;
  operation: "read" | "update" | "patch" | "delete" | "list" | "scan" | "help" | "recover" | "header";
  /** Everything after /v1/, decoded. */
  path: string;
  /** Value of X-Vault-Namespace. */
  namespace: string;
  token: string;
  data: Record<string, unknown>;
  /** Query parameters of a write. Only fields that ask for it see them. */
  query?: Record<string, unknown> | undefined;
  rawBody?: Buffer | undefined;
  bodyStream?: AsyncIterable<Uint8Array> | undefined;
  /** The listener lets everybody use this path. */
  trusted?: boolean | undefined;
  headers: Record<string, string | string[] | undefined>;
  connection?: Connection | undefined;
  /** Seconds, from X-Vault-Wrap-TTL. */
  wrapTtl?: number | undefined;
  wrapFormat?: string | undefined;
}

export interface WrapInfo {
  token: string;
  accessor: string;
  ttl: number;
  creation_time: string;
  creation_path: string;
  wrapped_accessor?: string;
}

/** The core's answer with everything the JSON envelope needs. */
export interface CoreResponse {
  response: Response | undefined;
  leaseId: string;
  leaseDuration: number;
  renewable: boolean;
  auth: Auth | undefined;
  wrapInfo: WrapInfo | undefined;
  mountType: string;
  /** True for sys/, whose fields also appear at the top level. */
  flatten: boolean;
}
