import { Area, Collection, absent } from "../area.ts";
import type { VaultConnection } from "../connection.ts";
import { VaultError, isVaultError } from "../errors.ts";
import type { AuthInfo, CallOptions, Duration, VaultResponse, WithRaw } from "../types.ts";
import { checkName } from "../wire.ts";

/** Settings of a new token. */
export interface TokenRequest {
  readonly policies?: readonly string[];
  readonly ttl?: Duration;
  readonly explicitMaxTtl?: Duration;
  readonly period?: Duration;
  readonly numUses?: number;
  readonly renewable?: boolean;
  readonly displayName?: string;
  readonly meta?: Readonly<Record<string, string>>;
  readonly noDefaultPolicy?: boolean;
  /** Lets the token outlive the one that makes it. */
  readonly noParent?: boolean;
  readonly type?: "service" | "batch";
  readonly entityAlias?: string;
  /** Your own token text. For root tokens only. */
  readonly id?: string;
}

/** What the server knows about a token. */
export interface TokenInfo {
  /** The token. Empty when you look it up by its accessor. */
  readonly id: string;
  readonly accessor: string;
  readonly displayName: string;
  readonly policies: readonly string[];
  readonly identityPolicies?: readonly string[];
  readonly meta: Readonly<Record<string, string>> | null;
  readonly path: string;
  readonly type: string;
  readonly entityId: string;
  readonly orphan: boolean;
  readonly role?: string;
  readonly renewable?: boolean;
  /** Seconds that are left. 0 means that it never expires. */
  readonly ttl: number;
  readonly creationTtl: number;
  /** Unix seconds. */
  readonly creationTime: number;
  readonly issueTime?: string;
  readonly expireTime: string | null;
  readonly lastRenewal?: string;
  readonly explicitMaxTtl: number;
  readonly period?: number;
  readonly numUses: number;
  readonly boundCidrs?: readonly string[];
  readonly namespacePath?: string;
}

/** A stored role for new tokens. */
export interface TokenRole {
  readonly name: string;
  readonly allowedPolicies: readonly string[];
  readonly disallowedPolicies: readonly string[];
  readonly allowedPoliciesGlob: readonly string[];
  readonly disallowedPoliciesGlob: readonly string[];
  readonly allowedEntityAliases: readonly string[] | null;
  readonly orphan: boolean;
  readonly renewable: boolean;
  readonly pathSuffix: string;
  readonly tokenType: string;
  /** Seconds. */
  readonly tokenPeriod: number;
  readonly tokenExplicitMaxTtl: number;
  readonly tokenNoDefaultPolicy: boolean;
  readonly tokenNumUses?: number;
  readonly tokenBoundCidrs?: readonly string[];
}

/** Limits for all tokens made with a role. */
export interface TokenRoleSettings {
  readonly allowedPolicies?: readonly string[];
  readonly disallowedPolicies?: readonly string[];
  readonly allowedPoliciesGlob?: readonly string[];
  readonly disallowedPoliciesGlob?: readonly string[];
  readonly allowedEntityAliases?: readonly string[];
  readonly orphan?: boolean;
  readonly renewable?: boolean;
  readonly pathSuffix?: string;
  readonly tokenType?: "service" | "batch" | "default-service" | "default-batch";
  readonly tokenPeriod?: Duration;
  readonly tokenExplicitMaxTtl?: Duration;
  readonly tokenNoDefaultPolicy?: boolean;
  readonly tokenNumUses?: number;
  readonly tokenBoundCidrs?: readonly string[];
}

/**
 * Creates, checks, renews and revokes tokens.
 *
 * @example
 * ```ts
 * const child = await vault.auth.token.create({ policies: ["app"], ttl: "1h" });
 * const me = await vault.auth.token.lookupSelf();
 * await vault.auth.token.revoke(child.clientToken);
 * ```
 */
export class TokenAuth extends Area {
  readonly roles: Collection<TokenRole, TokenRoleSettings>;

  constructor(vault: VaultConnection) {
    super(vault, "auth/token");
    this.roles = new Collection(vault, this.mount, "roles");
  }

  /** Makes a child token of the current one, or a token of a role. */
  async create(request: TokenRequest = {}, options?: CallOptions & { readonly role?: string }): Promise<AuthInfo> {
    return auth(await this.send("POST", options?.role === undefined ? "create" : `create/${checkName(options.role)}`, request, options));
  }

  /** Makes a token without a parent, which lives on when the current one ends. */
  async createOrphan(request: TokenRequest = {}, options?: CallOptions): Promise<AuthInfo> {
    return auth(await this.send("POST", "create-orphan", request, options));
  }

  /** What the server knows about the token of this client. */
  lookupSelf(options?: CallOptions): Promise<WithRaw<TokenInfo>> {
    return this.call<TokenInfo>("GET", "lookup-self", undefined, options);
  }

  /** What the server knows about a token, or undefined when the token is unknown or expired. */
  lookup(token: string, options?: CallOptions): Promise<WithRaw<TokenInfo> | undefined> {
    return known(this.call<TokenInfo>("POST", "lookup", { token }, options, { idempotent: true }));
  }

  lookupAccessor(accessor: string, options?: CallOptions): Promise<WithRaw<TokenInfo> | undefined> {
    return known(this.call<TokenInfo>("POST", "lookup-accessor", { accessor }, options, { idempotent: true }));
  }

  /** Extends the token of this client. `vault.login` does that on its own. */
  async renewSelf(increment?: Duration, options?: CallOptions): Promise<AuthInfo> {
    return auth(await this.send("POST", "renew-self", { increment }, options, { idempotent: true }));
  }

  async renew(token: string, increment?: Duration, options?: CallOptions): Promise<AuthInfo> {
    return auth(await this.send("POST", "renew", { token, increment }, options, { idempotent: true }));
  }

  async renewAccessor(accessor: string, increment?: Duration, options?: CallOptions): Promise<AuthInfo> {
    return auth(await this.send("POST", "renew-accessor", { accessor, increment }, options, { idempotent: true }));
  }

  /** Revokes the token of this client, with its children and leases. */
  revokeSelf(options?: CallOptions): Promise<void> {
    return this.tell("POST", "revoke-self", undefined, options);
  }

  /** Revokes a token with its children and leases. */
  revoke(token: string, options?: CallOptions): Promise<void> {
    return this.tell("POST", "revoke", { token }, options, true);
  }

  revokeAccessor(accessor: string, options?: CallOptions): Promise<void> {
    return this.tell("POST", "revoke-accessor", { accessor }, options, true);
  }

  /** Revokes a token and leaves its children alive. */
  revokeOrphan(token: string, options?: CallOptions): Promise<void> {
    return this.tell("POST", "revoke-orphan", { token }, options, true);
  }

  /** Accessors of all tokens. */
  listAccessors(options?: CallOptions): Promise<string[]> {
    return this.names("accessors", options);
  }

  /** Cleans leftovers in the token store. The work goes on in the background. */
  tidy(options?: CallOptions): Promise<void> {
    return this.tell("POST", "tidy", undefined, options, true);
  }
}

function auth(answer: VaultResponse): AuthInfo {
  if (!answer.auth) throw new VaultError("INVALID_RESPONSE", "The server gave no token.", { status: answer.status });
  return answer.auth;
}

/** Turns "bad token" and "invalid accessor" into undefined. */
async function known<T>(call: Promise<T>): Promise<T | undefined> {
  try {
    return await absent(call);
  } catch (error) {
    if (isVaultError(error) && error.errors.some((text) => /bad token|invalid accessor/i.test(text))) return undefined;
    throw error;
  }
}
