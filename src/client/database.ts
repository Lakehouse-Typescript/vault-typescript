import { Area, Collection, leased } from "./area.ts";
import type { VaultConnection } from "./connection.ts";
import type { CallOptions, Duration, Lease, WithRaw } from "./types.ts";
import { checkName } from "./wire.ts";

/** A stored connection. Its password is left out. */
export interface DatabaseConnection {
  readonly pluginName: string;
  readonly pluginVersion: string;
  readonly allowedRoles: readonly string[];
  /** What the plugin knows about the connection. Passwords are left out. */
  readonly connectionDetails: Readonly<Record<string, unknown>>;
  readonly passwordPolicy: string;
  readonly rootCredentialsRotateStatements: readonly string[];
  readonly skipStaticRoleImportRotation?: boolean;
}

/** How the server reaches a database. Fields of the plugin, such as `connectionUrl`, go next to the common ones. */
export interface DatabaseConnectionSettings {
  /** Such as "postgresql-database-plugin" or "mysql-database-plugin". */
  readonly pluginName: string;
  readonly pluginVersion?: string;
  /** Roles that may use this connection. "*" allows all. */
  readonly allowedRoles?: readonly string[];
  /** Address with room for the login, such as "postgresql://{{username}}:{{password}}@db:5432/app". */
  readonly connectionUrl?: string;
  readonly username?: string;
  readonly password?: string;
  readonly passwordPolicy?: string;
  /** Tries the connection before it is stored. On by default. */
  readonly verifyConnection?: boolean;
  readonly rootRotationStatements?: readonly string[];
  readonly maxOpenConnections?: number;
  readonly maxIdleConnections?: number;
  readonly maxConnectionLifetime?: Duration;
  readonly usernameTemplate?: string;
  readonly disableEscaping?: boolean;
  readonly tlsCa?: string;
  readonly tlsCertificate?: string;
  readonly privateKey?: string;
  readonly passwordAuthentication?: "password" | "scram-sha-256" | (string & {});
  /** Further settings of the plugin, in camelCase. */
  readonly [setting: string]: unknown;
}

/** A stored role for users on demand. */
export interface DatabaseRole {
  readonly dbName: string;
  readonly creationStatements: readonly string[];
  readonly revocationStatements: readonly string[];
  readonly rollbackStatements: readonly string[];
  readonly renewStatements: readonly string[];
  readonly credentialType: DatabaseCredentialType;
  readonly credentialConfig?: Readonly<Record<string, unknown>> | null;
  /** Seconds. */
  readonly defaultTtl: number;
  /** Seconds. */
  readonly maxTtl: number;
}

/** What the engine creates for a user. */
export type DatabaseCredentialType = "password" | "rsa_private_key" | "client_certificate" | (string & {});

/** How the server creates and removes users of a role. */
export interface DatabaseRoleSettings {
  /** Name of the connection. */
  readonly dbName?: string;
  /** Statements that create the user. `{{name}}`, `{{password}}` and `{{expiration}}` are filled in. */
  readonly creationStatements?: readonly string[];
  readonly revocationStatements?: readonly string[];
  readonly rollbackStatements?: readonly string[];
  readonly renewStatements?: readonly string[];
  readonly defaultTtl?: Duration;
  readonly maxTtl?: Duration;
  readonly credentialType?: DatabaseCredentialType;
  readonly credentialConfig?: Readonly<Record<string, unknown>>;
}

/** A stored role for one existing user. */
export interface DatabaseStaticRole {
  readonly dbName: string;
  readonly username: string;
  readonly rotationStatements: readonly string[];
  readonly credentialType: DatabaseCredentialType;
  readonly credentialConfig?: Readonly<Record<string, unknown>> | null;
  /** Seconds. */
  readonly rotationPeriod?: number;
  readonly rotationSchedule?: string;
  readonly rotationWindow?: number;
  readonly lastVaultRotation?: string;
  readonly skipImportRotation?: boolean;
}

/** Which existing user the server looks after, and how often it changes the password. */
export interface DatabaseStaticRoleSettings {
  readonly dbName?: string;
  /** An existing user of the database, whose password the server changes from time to time. */
  readonly username?: string;
  readonly rotationPeriod?: Duration;
  /** A cron schedule instead of a period. */
  readonly rotationSchedule?: string;
  readonly rotationWindow?: Duration;
  readonly rotationStatements?: readonly string[];
  readonly credentialType?: DatabaseCredentialType;
  readonly credentialConfig?: Readonly<Record<string, unknown>>;
  /** Keeps the password that the user has now until the first rotation. */
  readonly skipImportRotation?: boolean;
}

/** A database user that lives as long as its lease. */
export interface DatabaseCredentials {
  readonly username: string;
  readonly password: string;
  /** For the credential type "rsa_private_key", in PEM. */
  readonly rsaPrivateKey?: string;
  readonly lease: Lease;
}

/** The current password of an existing user, and the seconds until the next one. */
export interface DatabaseStaticCredentials {
  readonly username: string;
  readonly password: string;
  readonly rsaPrivateKey?: string;
  /** Seconds until the next change of the password. */
  readonly ttl: number;
  readonly lastVaultRotation: string;
  readonly rotationPeriod?: number;
  readonly rotationSchedule?: string;
}

/**
 * Database users made on demand. Get it with `vault.database()`.
 *
 * @example
 * ```ts
 * const database = vault.database();
 * await database.connections.write("main", {
 *   pluginName: "postgresql-database-plugin", allowedRoles: ["app"],
 *   connectionUrl: "postgresql://{{username}}:{{password}}@db:5432/app", username: "vault", password: "…",
 * });
 * const { username, password, lease } = await database.createCredentials("app");
 * ```
 */
export class Database extends Area {
  readonly connections: Collection<DatabaseConnection, DatabaseConnectionSettings>;
  readonly roles: Collection<DatabaseRole, DatabaseRoleSettings>;
  /** Roles for users that already exist. */
  readonly staticRoles: Collection<DatabaseStaticRole, DatabaseStaticRoleSettings>;

  constructor(vault: VaultConnection, mount = "database") {
    super(vault, mount);
    this.connections = new Collection(vault, mount, "config");
    this.roles = new Collection(vault, mount, "roles");
    this.staticRoles = new Collection(vault, mount, "static-roles");
  }

  /** Makes a new user. `vault.watchSecret()` keeps it alive and replaces it in time. */
  async createCredentials(role: string, options?: CallOptions): Promise<WithRaw<DatabaseCredentials>> {
    // A second try after a lost answer would leave a user behind.
    return leased<DatabaseCredentials>(await this.send("GET", `creds/${checkName(role)}`, undefined, options, { idempotent: false }));
  }

  /** The current password of a static role. */
  readStaticCredentials(role: string, options?: CallOptions): Promise<WithRaw<DatabaseStaticCredentials> | undefined> {
    return this.find<DatabaseStaticCredentials>(`static-creds/${checkName(role)}`, options);
  }

  /** Changes the password of a static role now. */
  rotateStaticRole(role: string, options?: CallOptions): Promise<void> {
    return this.tell("POST", `rotate-role/${checkName(role)}`, undefined, options);
  }

  /** Changes the password of the connection. From then on only the server knows it. */
  rotateRoot(connection: string, options?: CallOptions): Promise<void> {
    return this.tell("POST", `rotate-root/${checkName(connection)}`, undefined, options);
  }

  /** Closes a connection and opens it again with its stored settings. */
  resetConnection(connection: string, options?: CallOptions): Promise<void> {
    return this.tell("POST", `reset/${checkName(connection)}`, undefined, options, true);
  }

  /** Resets every connection of a plugin. */
  reloadPlugin(plugin: string, options?: CallOptions): Promise<void> {
    return this.tell("POST", `reload/${checkName(plugin)}`, undefined, options, true);
  }
}
