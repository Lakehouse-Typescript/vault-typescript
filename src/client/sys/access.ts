import { Area, Collection, Setting, missing } from "../area.ts";
import type { VaultConnection } from "../connection.ts";
import { VaultError, invalidArgument } from "../errors.ts";
import type { CallOptions, Duration, Lease, VaultResponse, WithRaw, WrappedToken } from "../types.ts";
import { checkName, fromWire } from "../wire.ts";

/**
 * Access policies, written in HCL or JSON.
 *
 * @example
 * ```ts
 * await vault.sys.policies.write("app", 'path "secret/data/app/*" { capabilities = ["read"] }');
 * const text = await vault.sys.policies.read("app");
 * ```
 */
export class Policies extends Area {
  /** The text of a policy, or undefined when it does not exist. */
  async read(name: string, options?: CallOptions): Promise<string | undefined> {
    return (await this.find<{ policy: string }>(`policies/acl/${checkName(name)}`, options))?.policy;
  }

  async readOrThrow(name: string, options?: CallOptions): Promise<string> {
    const found = await this.read(name, options);
    if (found === undefined) throw missing(`sys/policies/acl/${name}`);
    return found;
  }

  /** Stores a policy as HCL text, or as an object with the same fields. */
  write(name: string, policy: string | object, options?: CallOptions): Promise<void> {
    return this.tell("POST", `policies/acl/${checkName(name)}`, { policy: typeof policy === "string" ? policy : JSON.stringify(policy) }, options, true);
  }

  list(options?: CallOptions): Promise<string[]> {
    return this.names("policies/acl", options);
  }

  delete(name: string, options?: CallOptions): Promise<void> {
    return this.tell("DELETE", `policies/acl/${checkName(name)}`, undefined, options);
  }
}

/** Rules for passwords that the server makes. */
export class PasswordPolicies extends Area {
  async read(name: string, options?: CallOptions): Promise<string | undefined> {
    return (await this.find<{ policy: string }>(`policies/password/${checkName(name)}`, options))?.policy;
  }

  async write(name: string, policy: string, options?: CallOptions): Promise<void> {
    await this.tell("POST", `policies/password/${checkName(name)}`, { policy }, options, true);
  }

  list(options?: CallOptions): Promise<string[]> {
    return this.names("policies/password", options);
  }

  delete(name: string, options?: CallOptions): Promise<void> {
    return this.tell("DELETE", `policies/password/${checkName(name)}`, undefined, options);
  }

  /** A fresh password that follows the policy. */
  async generate(name: string, options?: CallOptions): Promise<string> {
    return (await this.call<{ password: string }>("GET", `policies/password/${checkName(name)}/generate`, undefined, options)).password;
  }
}

/** What the server knows about a lease. */
export interface LeaseInfo {
  readonly id: string;
  readonly issueTime: string;
  readonly expireTime: string | null;
  readonly lastRenewal: string | null;
  readonly renewable: boolean;
  /** Seconds that are left. */
  readonly ttl: number;
  readonly path?: string;
}

/** Leases of secrets and logins. `vault.keepLease()` renews one on its own. */
export class Leases extends Area {
  /** What the server knows about a lease, or undefined when it has ended. */
  async lookup(leaseId: string, options?: CallOptions): Promise<WithRaw<LeaseInfo> | undefined> {
    try {
      return await this.call<LeaseInfo>("POST", "leases/lookup", { leaseId }, options, { idempotent: true });
    } catch (error) {
      if (error instanceof VaultError && error.errors.some((text) => /invalid lease/.test(text))) return undefined;
      throw error;
    }
  }

  /** Extends a lease. The server may give less than you ask for. */
  async renew(leaseId: string, increment?: Duration, options?: CallOptions): Promise<Lease> {
    const answer = await this.send("POST", "leases/renew", { leaseId, increment }, options, { idempotent: true });
    if (!answer.lease) throw new VaultError("INVALID_RESPONSE", "The server renewed the lease and sent none back.");
    return answer.lease;
  }

  /** Ends a lease, and the secret with it. */
  revoke(leaseId: string, options?: CallOptions & { /** Waits until the secret is gone. On by default; otherwise the server does it in the background. */ readonly sync?: boolean }): Promise<void> {
    return this.tell("POST", "leases/revoke", { leaseId, sync: options?.sync ?? true }, options, true);
  }

  /** Ends all leases below a prefix such as "database/creds/app". */
  revokePrefix(prefix: string, options?: CallOptions & { /** Waits until all are gone. On by default. */ readonly sync?: boolean }): Promise<void> {
    return this.tell("POST", `leases/revoke-prefix/${filled(prefix)}`, { sync: options?.sync }, options, true);
  }

  /** Forgets all leases below a prefix, also when their secrets cannot be removed. */
  revokeForce(prefix: string, options?: CallOptions): Promise<void> {
    return this.tell("POST", `leases/revoke-force/${filled(prefix)}`, undefined, options, true);
  }

  /** Lease ids and folders below a prefix. */
  list(prefix = "", options?: CallOptions): Promise<string[]> {
    return this.names(`leases/lookup/${prefix}`, options);
  }

  /** Cleans leftovers of the lease store. The work goes on in the background. */
  tidy(options?: CallOptions): Promise<void> {
    return this.tell("POST", "leases/tidy", undefined, options, true);
  }
}

function filled(prefix: string): string {
  if (prefix.replace(/\//g, "") === "") throw invalidArgument("The prefix is empty. It names the leases to end, such as \"database/creds/app\".");
  return prefix;
}

/** A stored limit for the number of calls. */
export interface RateLimit {
  readonly name: string;
  readonly path: string;
  readonly rate: number;
  /** Seconds. */
  readonly interval: number;
  readonly blockInterval: number;
  readonly role: string;
  readonly inheritable: boolean;
  readonly groupBy?: string;
  readonly secondaryRate?: number;
  readonly type: string;
}

/** How many calls a path may take in an interval. */
export interface RateLimitSettings {
  /** Requests per interval. */
  readonly rate: number;
  /** Mount, namespace or path that the limit covers. Everything by default. */
  readonly path?: string;
  readonly interval?: Duration;
  /** How long a client that is over the limit stays blocked. */
  readonly blockInterval?: Duration;
  readonly role?: string;
  readonly inheritable?: boolean;
  /** "ip" by default. */
  readonly groupBy?: "ip" | "none" | "entity_then_ip" | "entity_then_none";
  readonly secondaryRate?: number;
}

/** Settings for all limits. */
export interface QuotaConfig {
  readonly rateLimitExemptPaths: readonly string[];
  readonly absoluteRateLimitExemptPaths?: readonly string[] | null;
  readonly enableRateLimitAuditLogging: boolean;
  readonly enableRateLimitResponseHeaders: boolean;
}

/** Limits on requests and leases. */
export class Quotas {
  readonly rateLimits: Collection<RateLimit, RateLimitSettings>;
  /** For servers that offer it. */
  readonly leaseCounts: Collection<{ readonly name: string; readonly path: string; readonly maxLeases: number }, { readonly maxLeases: number; readonly path?: string; readonly role?: string; readonly inheritable?: boolean }>;
  readonly config: Setting<QuotaConfig>;

  /** @internal */
  constructor(vault: VaultConnection) {
    this.rateLimits = new Collection(vault, "sys", "quotas/rate-limit");
    this.leaseCounts = new Collection(vault, "sys", "quotas/lease-count");
    this.config = new Setting(vault, "sys", "quotas/config");
  }
}

/** A namespace. */
export interface NamespaceInfo {
  readonly id: string;
  readonly path: string;
  readonly customMetadata: Readonly<Record<string, string>> | null;
  readonly uuid?: string;
  readonly locked?: boolean;
  readonly tainted?: boolean;
}

/**
 * Namespaces, for servers that have them. `vault.with({ namespace })` works inside one.
 *
 * @example
 * ```ts
 * await vault.sys.namespaces.create("team-a", { customMetadata: { owner: "ada" } });
 * const team = vault.with({ namespace: "team-a" });
 * ```
 */
export class Namespaces extends Area {
  create(path: string, settings: { readonly customMetadata?: Readonly<Record<string, string>> } = {}, options?: CallOptions): Promise<WithRaw<NamespaceInfo>> {
    return this.call<NamespaceInfo>("POST", `namespaces/${inside(path)}`, settings, options);
  }

  read(path: string, options?: CallOptions): Promise<WithRaw<NamespaceInfo> | undefined> {
    return this.find<NamespaceInfo>(`namespaces/${inside(path)}`, options);
  }

  /** Changes some notes and keeps the others. */
  patch(path: string, settings: { readonly customMetadata: Readonly<Record<string, string | null>> }, options?: CallOptions): Promise<WithRaw<NamespaceInfo>> {
    return this.call<NamespaceInfo>("PATCH", `namespaces/${inside(path)}`, settings, options, { idempotent: true });
  }

  /** Paths of the namespaces right below the current one. */
  list(options?: CallOptions): Promise<string[]> {
    return this.names("namespaces", options);
  }

  delete(path: string, options?: CallOptions): Promise<void> {
    return this.tell("DELETE", `namespaces/${inside(path)}`, undefined, options);
  }
}

function inside(path: string): string {
  const clean = path.replace(/^\/+|\/+$/g, "");
  if (clean === "") throw invalidArgument("The path of the namespace is empty.");
  return clean;
}

/**
 * Tokens that hold an answer for one reader. `vault.wrap()` puts any call into one.
 *
 * @example
 * ```ts
 * const wrapped = await vault.wrap("5m", (v) => v.auth.approle().generateSecretId("app"));
 * const { data } = await vault.sys.wrapping.unwrap<{ secret_id: string }>(wrapped.token);
 * ```
 */
export class Wrapping extends Area {
  /** Puts your own data into a wrapped token. */
  async wrap(data: object, ttl: Duration, options?: CallOptions): Promise<WrappedToken> {
    const answer = await this.vault.request("POST", "sys/wrapping/wrap", { ...options, headers: { ...options?.headers, "X-Vault-Wrap-TTL": String(ttl) }, body: data });
    return wrapped(answer);
  }

  /** Where a wrapped token comes from. The token stays good. */
  lookup(token: string, options?: CallOptions): Promise<WithRaw<{ readonly creationPath: string; readonly creationTime: string; readonly creationTtl: number }>> {
    return this.call("POST", "wrapping/lookup", { token }, options, { idempotent: true });
  }

  /**
   * Opens a wrapped token. That works once, and the client needs no token of its own for it.
   * The answer keeps the field names of the server. With `creationPath` the token must come from that path, which shows whether somebody swapped it.
   */
  async unwrap<T = unknown>(token: string, options?: CallOptions & { readonly creationPath?: string }): Promise<VaultResponse<T>> {
    if (options?.creationPath !== undefined) {
      const { creationPath } = await this.lookup(token, { ...options, token: null });
      if (creationPath !== options.creationPath) throw new VaultError("INVALID_DATA", `The wrapped token comes from ${creationPath}, not from ${options.creationPath}.`);
    }
    return this.vault.request<T>("POST", "sys/wrapping/unwrap", { signal: options?.signal, timeout: options?.timeout, namespace: options?.namespace, headers: options?.headers, retries: options?.retries, token });
  }

  /** Moves the content into a new token with a fresh life. */
  async rewrap(token: string, options?: CallOptions): Promise<WrappedToken> {
    return wrapped(await this.send("POST", "wrapping/rewrap", { token }, options));
  }
}

function wrapped(answer: VaultResponse): WrappedToken {
  if (!answer.wrapInfo) throw new VaultError("INVALID_RESPONSE", "The server wrapped nothing.", { status: answer.status });
  return fromWire<WrappedToken>(answer.wrapInfo);
}
