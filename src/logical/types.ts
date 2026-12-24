import type { TLSSocket } from "node:tls";
import type { Storage } from "./storage.ts";

export type Operation = "create" | "read" | "update" | "patch" | "delete" | "list" | "scan" | "recover" | "help" | "renew" | "revoke" | "rollback" | "header" | "alias-lookahead" | "resolve-role";

/** Where a request came from. */
export interface Connection {
  readonly remoteAddress: string;
  readonly remotePort: number;
  readonly protocol: string;
  /** The TLS socket, for engines that look at the client certificate. */
  readonly tls?: TLSSocket | undefined;
  /** Certificates of the client in DER, leaf first. Filled in when the request was forwarded or arrived over TLS. */
  readonly peerCertificates?: readonly Uint8Array[] | undefined;
}

/** A login result: who it is and what the token will look like. */
export interface Auth {
  displayName?: string;
  policies?: string[];
  metadata?: Record<string, string> | undefined;
  /** Kept with the token for renewals, never shown. */
  internalData?: Record<string, unknown>;
  /** Seconds. Zero takes the default of the mount. */
  ttl?: number;
  maxTtl?: number;
  explicitMaxTtl?: number;
  period?: number;
  renewable?: boolean;
  numUses?: number;
  tokenType?: TokenType;
  noDefaultPolicy?: boolean;
  boundCidrs?: string[];
  alias?: AuthAlias | undefined;
  groupAliases?: AuthAlias[];
  /** Filled in by the core. */
  clientToken?: string;
  accessor?: string;
  tokenPolicies?: string[];
  identityPolicies?: string[];
  entityId?: string;
  orphan?: boolean;
  mfaRequirement?: MfaRequirement | undefined;
}

export type TokenType = "default" | "service" | "batch" | "default-service" | "default-batch";

export interface AuthAlias {
  name: string;
  metadata?: Record<string, string> | undefined;
  /** Shown as `custom_metadata` of the alias. */
  customMetadata?: Record<string, string> | undefined;
  mountType?: string;
  mountAccessor?: string;
}

export interface MfaRequirement {
  mfa_request_id: string;
  mfa_constraints: Record<string, { any?: { type: string; id: string; uses_passcode?: boolean; name?: string }[] }>;
}

/** A dynamic secret that ends when its lease does. */
export interface Secret {
  /** Name of the entry in `Backend.secrets` that renews and revokes it. */
  type: string;
  internalData: Record<string, unknown>;
  /** Seconds. Zero takes the default of the mount. */
  ttl?: number;
  maxTtl?: number;
  renewable?: boolean;
}

/** What an engine gets to see of a request. */
export interface Request {
  readonly id: string;
  operation: Operation;
  /** Path below the mount. */
  path: string;
  /** Mount path with a "/" at the end, without the namespace, such as "auth/approle/". */
  readonly mountPoint: string;
  readonly mountType: string;
  readonly mountAccessor: string;
  /** Raw body and query fields as they came in. */
  data: Record<string, unknown>;
  readonly storage: Storage;
  readonly headers: Readonly<Record<string, string | string[] | undefined>>;
  readonly connection: Connection | undefined;
  readonly clientToken: string | undefined;
  readonly clientTokenAccessor: string | undefined;
  readonly displayName: string;
  readonly entityId: string;
  /** Stable name of the client for counters and history: its entity, or a hash when it has none. */
  readonly clientId: string;
  readonly namespace: { readonly id: string; readonly path: string };
  /** Set for renew and revoke. */
  readonly secret?: LeasedSecret | undefined;
  readonly auth?: LeasedAuth | undefined;
  /** Seconds the client asked for in a renewal. */
  readonly increment?: number | undefined;
  /** Raw body for paths that don't take JSON. */
  readonly rawBody?: Buffer | undefined;
  readonly bodyStream?: AsyncIterable<Uint8Array> | undefined;
  readonly query?: Readonly<Record<string, unknown>> | undefined;
  /** True when no token was needed for this path. */
  readonly unauthenticated: boolean;
  /** True when the answer will be wrapped. */
  readonly wrapped: boolean;
  /** Effective TTL limits of the mount in seconds. */
  readonly mountTtl: { readonly default: number; readonly max: number };
}

export interface LeasedSecret {
  readonly type: string;
  readonly internalData: Record<string, unknown>;
  readonly issueTime: number;
  readonly ttl: number;
  readonly maxTtl: number;
}

export interface LeasedAuth {
  readonly internalData: Record<string, unknown>;
  readonly displayName: string;
  readonly policies: readonly string[];
  readonly tokenPolicies: readonly string[];
  readonly metadata: Record<string, string> | undefined;
  readonly issueTime: number;
  readonly ttl: number;
  readonly maxTtl: number;
  readonly period: number;
  readonly entityId: string;
  readonly alias: AuthAlias | undefined;
}

/** What an engine answers. An empty response becomes 204. */
export interface Response {
  data?: Record<string, unknown> | undefined;
  warnings?: string[];
  secret?: Secret;
  /** An existing lease the answer is about. */
  lease?: { id: string; duration: number; renewable: boolean };
  /** Seconds shown as `lease_duration` for data that is not leased but should be read again some day. */
  leaseDuration?: number;
  auth?: Auth;
  /** Full control over the HTTP answer, for certificates, metrics and the like. */
  raw?: RawResponse;
  headers?: Record<string, string | string[]>;
  /** Leaves the kind of mount out of the answer. */
  plainMount?: boolean;
  /** Leaves the id of the request empty, as some answers do. */
  noRequestId?: boolean;
  /** Status to use instead of 200. */
  status?: number;
  /** Runs once the request is over and audited, but before the client gets the answer. */
  afterwards?: () => Promise<void>;
}

export interface RawResponse {
  status: number;
  contentType?: string;
  body?: string | Uint8Array | AsyncIterable<Uint8Array>;
}
