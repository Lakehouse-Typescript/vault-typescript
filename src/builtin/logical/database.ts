import type { BackendConfig } from "../../core/types.ts";
import { listResponse, named, type Backend, type FieldData, type FieldSpec } from "../../logical/framework.ts";
import type { LeasedSecret, Request, Response } from "../../logical/types.ts";
import { badRequest, internalError, notFound } from "../../util/errors.ts";
import { KeyedMutex } from "../../util/sync.ts";
import { PAGE_FIELDS, pageOf } from "../token.ts";
import { Connections, databaseProblem, roleAllowed } from "./database/connections.ts";
import { readCredentials, type CredentialSettings } from "./database/credentials.ts";
import { StaticRoles } from "./database/static-roles.ts";
import { quote } from "../../util/quote.ts";

/** A role that makes a new user for every request. */
interface Role {
  db_name: string;
  creation: string[];
  revocation: string[];
  rollback: string[];
  renew: string[];
  default_ttl: number;
  max_ttl: number;
  credentials: CredentialSettings;
}

/** Users end a little later in the database than their lease does here. */
const GRACE_MS = 5000;

const STATEMENTS = { creation_statements: "creation", revocation_statements: "revocation", rollback_statements: "rollback", renew_statements: "renew" } as const;

const NAME = { name: { type: "string", description: "Name of the entry." } } as const satisfies Record<string, FieldSpec>;

const CONFIG_FIELDS: Readonly<Record<string, FieldSpec>> = {
  ...NAME,
  plugin_name: { type: "string", description: "Kind of database, such as postgresql-database-plugin." },
  plugin_version: { type: "string", description: "Version of the plugin. Only the built-in one is there." },
  verify_connection: { type: "bool", default: true, description: "Connect once to see that the settings work." },
  allowed_roles: { type: "comma-string-list", description: "Roles that may use the connection. \"*\" stands for any text." },
  root_rotation_statements: { type: "string-list", description: "Statements that change the password of the root user." },
  password_policy: { type: "string", description: "Password policy for new passwords." },
  rotation_schedule: { type: "string", description: "Reserved for automatic rotation of the root user. Leave it out." },
  rotation_window: { type: "duration", description: "Goes with rotation_schedule." },
  rotation_period: { type: "duration", description: "Reserved for automatic rotation of the root user. Leave it out." },
  rotation_policy: { type: "string", description: "Name of a rotation policy. It needs a rotation_schedule or a rotation_period." },
  disable_automated_rotation: { type: "bool", description: "Stored and shown. Root passwords are only rotated on request." },
};

const ROLE_FIELDS: Readonly<Record<string, FieldSpec>> = {
  ...NAME,
  db_name: { type: "string", description: "Name of the connection to use." },
  creation_statements: { type: "string-list", description: "Statements that make a user." },
  revocation_statements: { type: "string-list", description: "Statements that remove a user." },
  rollback_statements: { type: "string-list", description: "Statements that clean up when making a user failed." },
  renew_statements: { type: "string-list", description: "Statements that extend the life of a user." },
  default_ttl: { type: "duration", description: "Usual lifetime of a user." },
  max_ttl: { type: "duration", description: "Longest lifetime of a user." },
  credential_type: { type: "string", default: "password", description: "password, rsa_private_key or client_certificate." },
  credential_config: { type: "kv-pairs", description: "Settings for the kind of credential." },
};

const STATIC_FIELDS: Readonly<Record<string, FieldSpec>> = {
  ...NAME,
  db_name: { type: "string", description: "Name of the connection to use." },
  username: { type: "string", description: "User in the database whose password is managed." },
  rotation_period: { type: "duration", description: "Time between two rotations." },
  rotation_schedule: { type: "string", description: "Rotation times in cron form, in UTC." },
  rotation_window: { type: "duration", description: "Time after a scheduled rotation in which it may still happen." },
  rotation_statements: { type: "string-list", description: "Statements that change the password." },
  credential_type: { type: "string", default: "password", description: "password, rsa_private_key or client_certificate." },
  credential_config: { type: "kv-pairs", description: "Settings for the kind of credential." },
  self_managed_password: { type: "string", description: "Reserved for users that change their own password. Leave it out.", deprecated: true },
};

/** Makes users in databases on request, removes them when their lease ends, and rotates passwords. */
export async function databaseBackend(config: BackendConfig): Promise<Backend> {
  const { storage, system } = config;
  const connections = new Connections(config);
  const staticRoles = new StaticRoles(config, connections);
  /** Dynamic and static roles share their names. */
  const nameLocks = new KeyedMutex();

  const roleOf = (name: string): Promise<Role | undefined> => storage.getJson<Role>(`role/${name}`);

  const writeRole = (data: FieldData): Promise<void> => {
    const name = data.string("name");
    return nameLocks.run(name, async () => {
      if (await staticRoles.exists(name)) throw badRequest("Role and Static Role names must be unique");
      await storage.putJson(`role/${name}`, readRole(data, await roleOf(name)));
    });
  };

  const credentials = async (request: Request, data: FieldData): Promise<Response> => {
    const name = data.string("name");
    const role = await roleOf(name);
    if (!role) throw badRequest(`unknown role: ${name}`);
    const connection = await connections.require(role.db_name);
    if (!roleAllowed(connection.allowed_roles, name)) throw internalError(`${quote(name)} is not an allowed role`);
    if (role.credentials.type !== "password") throw badRequest(`unsupported credential_type: ${quote(role.credentials.type)}`);
    const password = await connections.newPassword(String(role.credentials.config["password_policy"] ?? "") || connection.password_policy);
    const maxTtl = role.max_ttl > 0 ? Math.min(role.max_ttl, system.maxTtl()) : system.maxTtl();
    const ttl = Math.min(role.default_ttl || system.defaultTtl(), maxTtl);
    const expiration = new Date(Date.now() + ttl * 1000 + GRACE_MS);
    let username: string;
    try {
      username = await connections.use(role.db_name, (database) => database.newUser({ displayName: request.displayName, roleName: name, statements: role.creation, rollback: role.rollback, password, expiration }));
    } catch (error) {
      throw databaseProblem(error, { password });
    }
    return {
      data: { password, username },
      secret: { type: "creds", ttl: role.default_ttl, maxTtl: role.max_ttl, renewable: true, internalData: { username, role: name, db_name: role.db_name, revocation_statements: role.revocation } },
    };
  };

  const renew = async (request: Request, secret: LeasedSecret): Promise<Response> => {
    const lease = readLease(secret);
    const role = await roleOf(lease.role);
    if (!role) throw new Error(`error during renew: could not find role with name ${quote(lease.role)}`);
    const now = Date.now();
    const maxTtl = role.max_ttl > 0 ? Math.min(role.max_ttl, system.maxTtl()) : system.maxTtl();
    const end = Math.min(now + (request.increment || role.default_ttl || system.defaultTtl()) * 1000, secret.issueTime + maxTtl * 1000);
    if (end > now) {
      try {
        await connections.use(role.db_name, (database) => database.renewUser(lease.username, role.renew, new Date(end + GRACE_MS)));
      } catch (error) {
        throw databaseProblem(error);
      }
    }
    return { secret: { type: "creds", internalData: secret.internalData, ttl: role.default_ttl, maxTtl: role.max_ttl } };
  };

  const revoke = async (_request: Request, secret: LeasedSecret): Promise<void> => {
    const lease = readLease(secret);
    // Without the role, the statements that were kept with the lease still know what to do.
    const role = await roleOf(lease.role);
    await connections.use(role?.db_name ?? lease.database, (database) => database.deleteUser(lease.username, role?.revocation ?? lease.statements));
  };

  return {
    help: "The database engine makes database users on request, removes them in time and rotates the passwords of long-lived ones.",
    secrets: { creds: { renew, revoke } },
    initialize: () => staticRoles.start(),
    close: () => {
      staticRoles.stop();
      connections.close();
    },
    paths: [
      { pattern: "config/?", summary: "Lists the connections.", fields: PAGE_FIELDS, operations: { list: async (_r, d) => listResponse(await connections.names(pageOf(d))) } },
      {
        pattern: `config/${named("name")}`, summary: "Manages the connection to a database.", fields: CONFIG_FIELDS, takesArbitraryInput: true,
        exists: async (_r, d) => (await connections.record(d.string("name"))) !== undefined,
        operations: {
          read: async (_r, d) => {
            const record = await connections.record(d.string("name"));
            if (!record) throw notFound();
            return { data: connections.describe(record) };
          },
          update: (_r, d) => connections.write(d.string("name"), d),
          delete: (_r, d) => connections.delete(d.string("name")),
        },
      },
      { pattern: `reset/${named("name")}`, summary: "Closes the connections to a database and starts over.", fields: NAME, operations: { update: (_r, d) => connections.reset(d.string("name")) } },
      {
        pattern: `reload/${named("plugin_name")}`, summary: "Starts over with all connections of one kind of database.", fields: { plugin_name: { type: "string", description: "Kind of database." } },
        operations: { update: (_r, d) => connections.reload(d.string("plugin_name")) },
      },
      { pattern: `rotate-root/${named("name")}`, summary: "Gives the root user of a connection a new password.", fields: NAME, operations: { update: (_r, d) => connections.rotateRoot(d.string("name")) } },
      { pattern: `rotate-role/${named("name")}`, summary: "Rotates the password of a static role now.", fields: NAME, operations: { update: (_r, d) => staticRoles.rotateNow(d.string("name")) } },
      { pattern: "roles/?", summary: "Lists the roles.", fields: PAGE_FIELDS, operations: { list: async (_r, d) => listResponse(await storage.list("role/", pageOf(d))) } },
      {
        pattern: `roles/${named("name")}`, summary: "Manages a role that makes users.", fields: ROLE_FIELDS,
        exists: async (_r, d) => (await roleOf(d.string("name"))) !== undefined,
        operations: {
          read: async (_r, d) => {
            const role = await roleOf(d.string("name"));
            if (!role) throw notFound();
            return { data: describeRole(role) };
          },
          update: (_r, d) => writeRole(d),
          delete: (_r, d) => nameLocks.run(d.string("name"), () => storage.delete(`role/${d.string("name")}`)),
        },
      },
      { pattern: "static-roles/?", summary: "Lists the static roles.", fields: PAGE_FIELDS, operations: { list: async (_r, d) => listResponse(await staticRoles.names(pageOf(d))) } },
      {
        pattern: `static-roles/${named("name")}`, summary: "Manages a user whose password is rotated.", fields: STATIC_FIELDS,
        exists: (_r, d) => staticRoles.exists(d.string("name")),
        operations: {
          read: async (_r, d) => ({ data: await staticRoles.describe(d.string("name")) }),
          update: (_r, d) => nameLocks.run(d.string("name"), () => staticRoles.write(d.string("name"), d, async () => (await roleOf(d.string("name"))) !== undefined)),
          delete: (_r, d) => staticRoles.delete(d.string("name")),
        },
      },
      { pattern: `creds/${named("name")}`, summary: "Makes a user with the rights of a role.", fields: NAME, operations: { read: credentials } },
      { pattern: `static-creds/${named("name")}`, summary: "Shows the current password of a static role.", fields: NAME, operations: { read: async (_r, d) => ({ data: await staticRoles.credentials(d.string("name")) }) } },
    ],
  };
}

function readLease(secret: LeasedSecret): { username: string; role: string; database: string; statements: string[] } {
  const data = secret.internalData;
  const statements = data["revocation_statements"];
  return { username: String(data["username"]), role: String(data["role"]), database: String(data["db_name"]), statements: Array.isArray(statements) ? statements.map(String) : [] };
}

function describeRole(role: Role): Record<string, unknown> {
  const { credentials } = role;
  return {
    creation_statements: role.creation, ...(Object.keys(credentials.config).length > 0 ? { credential_config: credentials.config } : {}), credential_type: credentials.type, db_name: role.db_name,
    default_ttl: role.default_ttl, max_ttl: role.max_ttl, renew_statements: role.renew, revocation_statements: role.revocation, rollback_statements: role.rollback,
  };
}

function readRole(data: FieldData, old: Role | undefined): Role {
  const database = data.has("db_name") ? data.string("db_name") : old?.db_name ?? "";
  if (database === "") throw badRequest("database name is required");
  const sentConfig = data.has("credential_config") ? data.pairs("credential_config") : {};
  const credentials = data.has("credential_type") || !old
    ? readCredentials(data.string("credential_type"), sentConfig)
    : data.has("credential_config") ? readCredentials(old.credentials.type, sentConfig) : old.credentials;
  const number = (field: "default_ttl" | "max_ttl"): number => data.has(field) ? data.number(field) : old?.[field] ?? 0;
  const lists = Object.fromEntries(Object.entries(STATEMENTS).map(([field, key]) => [key, data.has(field) ? (key === "revocation" ? data.list(field).filter(Boolean) : data.list(field)) : old?.[key] ?? []])) as Record<(typeof STATEMENTS)[keyof typeof STATEMENTS], string[]>;
  return { db_name: database, ...lists, default_ttl: number("default_ttl"), max_ttl: number("max_ttl"), credentials };
}
