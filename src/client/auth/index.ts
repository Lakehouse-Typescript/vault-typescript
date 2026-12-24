import type { VaultConnection } from "../connection.ts";
import { AppRoleAuth } from "./approle.ts";
import { CertAuth, JwtAuth, KubernetesAuth, LdapAuth, UserpassAuth } from "./methods.ts";
import { TokenAuth } from "./token.ts";

/**
 * Tokens and the settings of login methods. Each method takes the path it is mounted at.
 * To log this client in, use `vault.login`, which also renews the token.
 *
 * @example
 * ```ts
 * await vault.auth.approle().roles.write("app", { tokenPolicies: ["app"], tokenTtl: "1h" });
 * const roleId = await vault.auth.approle().readRoleId("app");
 * ```
 */
export class Auth {
  readonly token: TokenAuth;
  readonly #vault: VaultConnection;

  constructor(vault: VaultConnection) {
    this.#vault = vault;
    this.token = new TokenAuth(vault);
  }

  approle(mount?: string): AppRoleAuth {
    return new AppRoleAuth(this.#vault, mount);
  }

  userpass(mount?: string): UserpassAuth {
    return new UserpassAuth(this.#vault, mount);
  }

  /** JWT and OIDC. An OIDC mount is usually at "oidc". */
  jwt(mount?: string): JwtAuth {
    return new JwtAuth(this.#vault, mount);
  }

  ldap(mount?: string): LdapAuth {
    return new LdapAuth(this.#vault, mount);
  }

  cert(mount?: string): CertAuth {
    return new CertAuth(this.#vault, mount);
  }

  kubernetes(mount?: string): KubernetesAuth {
    return new KubernetesAuth(this.#vault, mount);
  }
}
