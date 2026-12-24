import { Collection, missing } from "../area.ts";
import type { VaultConnection } from "../connection.ts";
import type { AuthInfo, CallOptions, Duration, WithRaw } from "../types.ts";
import { checkName } from "../wire.ts";
import { LoginArea, type TokenFields, type TokenSettings } from "./shared.ts";

/** What a service logs in with: its role id, and a secret id unless the role works without. */
export interface AppRoleCredentials {
  readonly roleId: string;
  /** Roles with `bindSecretId: false` need none. */
  readonly secretId?: string | undefined;
}

/** A stored role for services. */
export interface AppRole extends TokenFields {
  readonly bindSecretId: boolean;
  readonly localSecretIds: boolean;
  readonly secretIdBoundCidrs: readonly string[] | null;
  readonly secretIdNumUses: number;
  /** Seconds. */
  readonly secretIdTtl: number;
}

/** Settings of a role for services. */
export interface AppRoleSettings extends TokenSettings {
  /** Asks for a secret id at login. On by default. */
  readonly bindSecretId?: boolean;
  /** Networks that may log in. */
  readonly secretIdBoundCidrs?: readonly string[];
  /** Logins that a secret id is good for. 0 means no limit. */
  readonly secretIdNumUses?: number;
  readonly secretIdTtl?: Duration;
  /** Your own role id instead of a random one. */
  readonly roleId?: string;
}

/** Limits and notes for a new secret id. */
export interface SecretIdRequest {
  /** Notes that end up in the token. */
  readonly metadata?: Readonly<Record<string, string>>;
  /** Networks that may log in with it. */
  readonly cidrList?: readonly string[];
  /** Networks that may use the tokens. */
  readonly tokenBoundCidrs?: readonly string[];
  readonly numUses?: number;
  readonly ttl?: Duration;
}

/** A new secret id. The server shows it once. */
export interface SecretId {
  readonly secretId: string;
  readonly secretIdAccessor: string;
  readonly secretIdNumUses: number;
  /** Seconds. 0 means no end. */
  readonly secretIdTtl: number;
}

/** What the server tells about a secret id. */
export interface SecretIdInfo {
  readonly secretIdAccessor: string;
  readonly secretIdNumUses: number;
  readonly secretIdTtl: number;
  readonly creationTime: string;
  readonly expirationTime: string;
  readonly lastUpdatedTime: string;
  readonly metadata: Readonly<Record<string, string>>;
  readonly cidrList: readonly string[];
  readonly tokenBoundCidrs: readonly string[];
}

/** One secret id, by its value or by its accessor. */
export type SecretIdRef = { readonly secretId: string } | { readonly accessor: string };

/**
 * Logins for services, with a role id and a secret id.
 *
 * @example
 * ```ts
 * const approle = vault.auth.approle();
 * await approle.roles.write("app", { tokenPolicies: ["app"], tokenTtl: "1h" });
 * const roleId = await approle.readRoleId("app");
 * const { secretId } = await approle.generateSecretId("app");
 * await vault.login.approle({ roleId, secretId });
 * ```
 */
export class AppRoleAuth extends LoginArea {
  readonly roles: Collection<AppRole, AppRoleSettings>;

  constructor(vault: VaultConnection, mount = "approle") {
    super(vault, `auth/${mount}`);
    this.roles = new Collection(vault, this.mount, "role");
  }

  /** Logs in and returns the token. `vault.login.approle` also uses and renews it. */
  login(credentials: AppRoleCredentials, options?: CallOptions): Promise<AuthInfo> {
    return this.enter("login", credentials, options);
  }

  async readRoleId(role: string, options?: CallOptions): Promise<string> {
    const found = await this.find<{ roleId: string }>(`role/${checkName(role)}/role-id`, options);
    if (!found) throw missing(this.at(`role/${role}`));
    return found.roleId;
  }

  writeRoleId(role: string, roleId: string, options?: CallOptions): Promise<void> {
    return this.tell("POST", `role/${checkName(role)}/role-id`, { roleId }, options, true);
  }

  /** Makes a random secret id. `vault.wrap` keeps it out of sight on its way to the service. */
  generateSecretId(role: string, request: SecretIdRequest = {}, options?: CallOptions): Promise<WithRaw<SecretId>> {
    return this.call<SecretId>("POST", `role/${checkName(role)}/secret-id`, wire(request), options);
  }

  /** Stores a secret id of your own. */
  writeSecretId(role: string, secretId: string, request: SecretIdRequest = {}, options?: CallOptions): Promise<WithRaw<SecretId>> {
    return this.call<SecretId>("POST", `role/${checkName(role)}/custom-secret-id`, { ...wire(request), secretId }, options);
  }

  /** Accessors of all secret ids of a role. */
  listSecretIdAccessors(role: string, options?: CallOptions): Promise<string[]> {
    return this.names(`role/${checkName(role)}/secret-id`, options);
  }

  async lookupSecretId(role: string, ref: SecretIdRef, options?: CallOptions): Promise<WithRaw<SecretIdInfo> | undefined> {
    const answer = await this.call<SecretIdInfo>("POST", `role/${checkName(role)}/${place(ref)}/lookup`, named(ref), options, { idempotent: true });
    return answer.secretIdAccessor === undefined ? undefined : answer;
  }

  destroySecretId(role: string, ref: SecretIdRef, options?: CallOptions): Promise<void> {
    return this.tell("POST", `role/${checkName(role)}/${place(ref)}/destroy`, named(ref), options, true);
  }

  /** Removes expired secret ids. The work goes on in the background. */
  tidySecretIds(options?: CallOptions): Promise<void> {
    return this.tell("POST", "tidy/secret-id", undefined, options, true);
  }
}

function wire(request: SecretIdRequest): object {
  // The server takes these notes as JSON inside a text.
  return { ...request, metadata: request.metadata === undefined ? undefined : JSON.stringify(request.metadata) };
}

function place(ref: SecretIdRef): string {
  return "accessor" in ref ? "secret-id-accessor" : "secret-id";
}

function named(ref: SecretIdRef): object {
  return "accessor" in ref ? { secretIdAccessor: ref.accessor } : { secretId: ref.secretId };
}
