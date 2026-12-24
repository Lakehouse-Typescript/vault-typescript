import { AppRoleAuth, type AppRoleCredentials } from "./auth/approle.ts";
import { CertAuth, JwtAuth, KubernetesAuth, LdapAuth, UserpassAuth, type JwtCredentials, type KubernetesCredentials, type PasswordCredentials } from "./auth/methods.ts";
import type { VaultConnection } from "./connection.ts";
import { VaultError, invalidArgument } from "./errors.ts";
import { startSession, type LoginOptions, type TokenSession } from "./session.ts";
import type { AuthInfo, CallOptions } from "./types.ts";

/** Values, or a function that fetches them for every new login, such as a token file that changes. */
export type Fresh<T> = T | (() => T | Promise<T>);

function fresh<T extends object>(value: Fresh<T>): Promise<T> {
  return Promise.resolve(typeof value === "function" ? (value as () => T | Promise<T>)() : value);
}

/**
 * Logs in and keeps the login good: the client uses the new token, renews it in time, and logs in again when it cannot live longer.
 *
 * @example
 * ```ts
 * await using vault = new VaultClient({ address: "https://vault.example.com:8200" });
 * await vault.login.approle({ roleId: "…", secretId: "…" });
 * const secret = await vault.kv().read("app");
 * ```
 */
export class Login {
  readonly #vault: VaultConnection;

  /** @internal */
  constructor(vault: VaultConnection) {
    this.#vault = vault;
  }

  approle(credentials: Fresh<AppRoleCredentials>, options: LoginOptions = {}): Promise<TokenSession> {
    const method = new AppRoleAuth(this.#vault, options.mount);
    return startSession(this.#vault, async (call) => method.login(await fresh(credentials), call), options);
  }

  userpass(credentials: Fresh<PasswordCredentials>, options: LoginOptions = {}): Promise<TokenSession> {
    const method = new UserpassAuth(this.#vault, options.mount);
    return startSession(this.#vault, async (call) => method.login(await fresh(credentials), call), options);
  }

  ldap(credentials: Fresh<PasswordCredentials>, options: LoginOptions = {}): Promise<TokenSession> {
    const method = new LdapAuth(this.#vault, options.mount);
    return startSession(this.#vault, async (call) => method.login(await fresh(credentials), call), options);
  }

  /** With a signed token. A function reads it again for each login. */
  jwt(credentials: Fresh<JwtCredentials>, options: LoginOptions = {}): Promise<TokenSession> {
    const method = new JwtAuth(this.#vault, options.mount);
    return startSession(this.#vault, async (call) => method.login(await fresh(credentials), call), options);
  }

  /**
   * As a pod, with its service account.
   *
   * @example
   * ```ts
   * import { readFile } from "node:fs/promises";
   *
   * const file = "/var/run/secrets/kubernetes.io/serviceaccount/token";
   * await vault.login.kubernetes(async () => ({ role: "app", jwt: await readFile(file, "utf8") }));
   * ```
   */
  kubernetes(credentials: Fresh<KubernetesCredentials>, options: LoginOptions = {}): Promise<TokenSession> {
    const method = new KubernetesAuth(this.#vault, options.mount);
    return startSession(this.#vault, async (call) => method.login(await fresh(credentials), call), options);
  }

  /** With the client certificate of the connection. */
  cert(credentials: { readonly name?: string | undefined } = {}, options: LoginOptions = {}): Promise<TokenSession> {
    const method = new CertAuth(this.#vault, options.mount);
    return startSession(this.#vault, (call) => method.login(credentials, call), options);
  }

  /** Uses an existing token and renews it in time. It is not revoked on close unless you say so. */
  token(token: string, options: LoginOptions = {}): Promise<TokenSession> {
    if (token.trim() === "") throw invalidArgument("The token is empty.");
    return startSession(this.#vault, async (call) => {
      const { data } = await this.#vault.request<Record<string, unknown>>("GET", "auth/token/lookup-self", { ...call, token });
      const policies = (data["policies"] ?? []) as string[];
      return {
        clientToken: token, accessor: String(data["accessor"]), policies, tokenPolicies: policies, metadata: (data["meta"] ?? null) as AuthInfo["metadata"], leaseDuration: Number(data["ttl"] ?? 0),
        renewable: data["renewable"] === true, entityId: String(data["entity_id"] ?? ""), tokenType: String(data["type"]), orphan: data["orphan"] === true, numUses: Number(data["num_uses"] ?? 0),
      };
    }, { revokeOnClose: false, ...options }, false);
  }

  /**
   * With any other method. Your function logs in and returns what the server gave.
   *
   * @example
   * ```ts
   * await vault.login.custom(async (call) => {
   *   const { auth } = await vault.request("POST", "auth/github/login", { ...call, token: null, body: { token: "…" } });
   *   return auth;
   * });
   * ```
   */
  custom(enter: (options: CallOptions) => Promise<AuthInfo | undefined>, options: LoginOptions = {}): Promise<TokenSession> {
    return startSession(this.#vault, async (call) => {
      const info = await enter(call);
      if (!info) throw new VaultError("INVALID_RESPONSE", "The login gave no token.");
      return info;
    }, options);
  }
}
