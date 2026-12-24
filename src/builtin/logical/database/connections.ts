import type { BackendConfig } from "../../../core/types.ts";
import type { FieldData } from "../../../logical/framework.ts";
import type { Response } from "../../../logical/types.ts";
import type { StorageOp } from "../../../storage/physical.ts";
import { badRequest, errorMessage, internalError, multiError } from "../../../util/errors.ts";
import { KeyedMutex } from "../../../util/sync.ts";
import { fullVersion } from "../../plugin-version.ts";
import { NO_ROTATION, rotationProblem, wantsRotation, type RotationSettings } from "../../rotation.ts";
import { StatementError, type Database, type Details, type Driver } from "./driver.ts";
import { mysqlDriver, mysqlLegacyDriver } from "./mysql.ts";
import { postgresDriver } from "./postgres.ts";
import { redisDriver } from "./redis.ts";
import { ConnectionError } from "./stream.ts";
import { UsernameTemplate } from "./template.ts";
import { quote } from "../../../util/quote.ts";

export const DRIVERS: Readonly<Record<string, Driver>> = {
  "postgresql-database-plugin": postgresDriver,
  "mysql-database-plugin": mysqlDriver,
  "mysql-aurora-database-plugin": mysqlLegacyDriver,
  "mysql-rds-database-plugin": mysqlLegacyDriver,
  "mysql-legacy-database-plugin": mysqlLegacyDriver,
  "redis-database-plugin": redisDriver,
  "valkey-database-plugin": redisDriver,
};

export interface ConnectionRecord extends RotationSettings {
  plugin_name: string;
  /** Set once somebody asked for a version, which can only be ours. */
  pinned: boolean;
  details: Record<string, unknown>;
  allowed_roles: string[];
  root_statements: string[];
  password_policy: string;
  verify_connection: boolean;
}

/**
 * Written before the password of the root user is changed. When the server stops in between, or an answer of the
 * database gets lost, one of two passwords is right: the one in the configuration or this one. The note stays
 * until it is settled, so we never lock ourselves out.
 */
interface RootNote {
  password: string;
  /** Milliseconds since 1970. */
  time: number;
}

/** Settings that are never shown. */
const HIDDEN = new Set(["password", "private_key", "tls_certificate_key", "service_account_json"]);

/** Fields that belong to the engine. Everything else in a request is handed on to the database as a setting. */
const ENGINE_FIELDS = new Set([
  "name", "plugin_name", "plugin_version", "verify_connection", "allowed_roles", "root_rotation_statements", "password_policy", "rotation_schedule", "rotation_window", "rotation_period", "disable_automated_rotation",
  "skip_static_role_import_rotation",
]);

/** After this time a lost statement can't take effect any more. */
const LOST_MS = 5 * 60_000;

const PASSWORD_IN_URL = "Password found in connection_url, use a templated url to enable root rotation and prevent read access to password information.";

const recordKey = (name: string): string => `config/${name}`;
const noteKey = (name: string): string => `note/root/${name}`;

/** Takes secrets out of a message. Databases like to quote the piece of a statement they stumbled over. */
export function redact(message: string, secrets: Readonly<Record<string, unknown>>): string {
  let out = message;
  for (const [name, secret] of Object.entries(secrets)) if (typeof secret === "string" && secret !== "") out = out.replaceAll(secret, `[${name}]`);
  return out;
}

/** The configured databases of one mount and their open connections. */
export class Connections {
  readonly #config: BackendConfig;
  readonly #open = new Map<string, Promise<Database>>();
  readonly #locks = new KeyedMutex();
  /** Databases with an unfinished rotation of the root user that could not be settled yet. */
  readonly #unsettled = new Set<string>();
  #closed = false;

  constructor(config: BackendConfig) {
    this.#config = config;
  }

  record(name: string): Promise<ConnectionRecord | undefined> {
    return this.#config.storage.getJson<ConnectionRecord>(recordKey(name));
  }

  async require(name: string): Promise<ConnectionRecord> {
    const record = await this.record(name);
    if (!record) throw internalError(`failed to find entry for connection with name: ${quote(name)}`);
    return record;
  }

  names(options?: { after?: string; limit?: number }): Promise<string[]> {
    return this.#config.storage.list("config/", options);
  }

  describe(record: ConnectionRecord): Record<string, unknown> {
    const details = Object.fromEntries(Object.entries(record.details).filter(([name]) => !HIDDEN.has(name)));
    if (typeof details["connection_url"] === "string") details["connection_url"] = hidePassword(details["connection_url"]);
    return {
      allowed_roles: record.allowed_roles, connection_details: details, disable_automated_rotation: record.disable_automated_rotation, password_policy: record.password_policy, plugin_name: record.plugin_name, plugin_version: "",
      ...(record.pinned ? { running_plugin_version: this.#version() } : {}), root_credentials_rotate_statements: record.root_statements, rotation_period: record.rotation_period ?? 0, rotation_policy: record.rotation_policy,
      rotation_schedule: record.rotation_schedule ?? "", rotation_window: record.rotation_window ?? 0, skip_static_role_import_rotation: false, verify_connection: record.verify_connection,
    };
  }

  #version(): string {
    return `v${this.#config.system.version.replace(/^v|\+.*$/g, "")}+builtin`;
  }

  // ---- Configuration ----

  write(name: string, data: FieldData): Promise<Response | undefined> {
    return this.#locks.run(name, async () => {
      if (!data.has("password")) await this.#settle(name);
      const old = await this.record(name);
      const record = this.#merge(old, data);
      const database = this.#make(record);
      try {
        if (record.verify_connection) await database.verify();
      } catch (error) {
        database.close();
        throw creationFailed(error, record.details);
      }
      // A new password from the operator ends the doubt about an unfinished rotation.
      const ops: StorageOp[] = [{ key: recordKey(name), value: Buffer.from(JSON.stringify(record)) }];
      if (data.has("password")) ops.push({ key: noteKey(name), value: undefined });
      try {
        await this.#config.storage.write(ops);
      } catch (error) {
        database.close();
        throw error;
      }
      this.#replace(name, database);
      const warnings = warningsFor(record.details);
      return warnings.length > 0 ? { warnings } : undefined;
    });
  }

  #merge(old: ConnectionRecord | undefined, data: FieldData): ConnectionRecord {
    const text = (field: string, before = ""): string => data.has(field) ? data.string(field) : before;
    const plugin = text("plugin_name", old?.plugin_name);
    if (plugin === "") throw badRequest("empty plugin name");
    const version = text("plugin_version") && fullVersion(text("plugin_version"));
    // The times belong together: naming one of them sets all.
    const timed = data.has("rotation_schedule") || data.has("rotation_period") || data.has("rotation_window");
    const rotation: RotationSettings = {
      rotation_schedule: timed ? data.string("rotation_schedule") : old?.rotation_schedule ?? "", rotation_period: timed ? data.number("rotation_period") : old?.rotation_period ?? 0,
      rotation_window: timed ? data.number("rotation_window") : old?.rotation_window ?? 0, rotation_policy: text("rotation_policy", old?.rotation_policy),
      disable_automated_rotation: data.has("disable_automated_rotation") ? data.bool("disable_automated_rotation") : old?.disable_automated_rotation ?? false,
    };
    const problem = rotationProblem(rotation);
    if (problem !== undefined) throw badRequest(problem);
    if (!Object.hasOwn(DRIVERS, plugin) || (version !== "" && version !== this.#version())) {
      const problem = `plugin not found in the catalog: ${plugin}${version ? `, version=${version}` : ""}`;
      throw badRequest(`error creating database object: invalid database version: ${multiError(problem, problem)}`);
    }
    const details = { ...old?.details, ...Object.fromEntries(Object.entries(data.raw).filter(([name]) => !ENGINE_FIELDS.has(name))) };
    const record: ConnectionRecord = {
      plugin_name: plugin, pinned: (old?.pinned ?? false) || version !== "", details,
      allowed_roles: data.has("allowed_roles") ? data.list("allowed_roles") : old?.allowed_roles ?? [],
      root_statements: data.has("root_rotation_statements") ? data.list("root_rotation_statements") : old?.root_statements ?? [],
      password_policy: text("password_policy", old?.password_policy), verify_connection: data.has("verify_connection") ? data.bool("verify_connection") : old?.verify_connection ?? true,
      ...rotation,
    };
    if (wantsRotation(record)) {
      this.#make(record).close();
      throw badRequest(NO_ROTATION);
    }
    return record;
  }

  #make(record: ConnectionRecord): Database {
    const driver = DRIVERS[record.plugin_name];
    if (!driver) throw badRequest(`error creating database object: plugin not found in the catalog: ${record.plugin_name}`);
    try {
      return driver.open(record.details);
    } catch (error) {
      throw creationFailed(error, record.details);
    }
  }

  #replace(name: string, database?: Database): void {
    const before = this.#open.get(name);
    if (database && !this.#closed) this.#open.set(name, Promise.resolve(database));
    else {
      this.#open.delete(name);
      database?.close();
    }
    void before?.then((old) => old.close(), () => undefined);
  }

  delete(name: string): Promise<void> {
    return this.#locks.run(name, async () => {
      await this.#config.storage.write([{ key: recordKey(name), value: undefined }, { key: noteKey(name), value: undefined }]);
      this.#replace(name);
    });
  }

  // ---- Use ----

  /** Runs work on a database. It is opened on first use. */
  async use<T>(name: string, work: (database: Database) => Promise<T>): Promise<T> {
    const { opened, database } = await this.#ready(name);
    try {
      return await work(database);
    } finally {
      // The next request finds out again which password is right.
      if (this.#unsettled.has(name) && this.#open.get(name) === opened) this.#replace(name);
    }
  }

  async #ready(name: string): Promise<{ opened: Promise<Database>; database: Database }> {
    for (;;) {
      const opened = this.#open.get(name) ?? this.#start(name);
      let database: Database;
      try {
        database = await opened;
      } catch (error) {
        if (this.#open.get(name) === opened) this.#open.delete(name);
        throw error;
      }
      // The configuration may have changed while we waited, and this one is closed then.
      if (this.#open.get(name) === opened) return { opened, database };
    }
  }

  #start(name: string): Promise<Database> {
    if (this.#closed) throw new ConnectionError("sql: database is closed");
    const opened = this.#locks.run(name, () => this.#connect(name));
    this.#open.set(name, opened);
    return opened;
  }

  /** Opens a database and settles which password is right when a rotation was cut short. */
  async #connect(name: string): Promise<Database> {
    const record = await this.require(name);
    const note = await this.#config.storage.getJson<RootNote>(noteKey(name));
    const database = this.#make(record);
    this.#unsettled.delete(name);
    if (!note) return database;
    if (await this.#logsIn(database)) {
      if (Date.now() - note.time > LOST_MS) await this.#config.storage.delete(noteKey(name));
      else this.#unsettled.add(name);
      return database;
    }
    const changed = withPassword(record, note.password);
    const other = this.#make(changed);
    if (!(await this.#logsIn(other))) {
      other.close();
      this.#unsettled.add(name);
      return database;
    }
    database.close();
    await this.#saveRotated(name, changed);
    return other;
  }

  /** Finds out which password is right before the configuration is changed without a new one. */
  async #settle(name: string): Promise<void> {
    if ((await this.#config.storage.get(noteKey(name))) && (await this.record(name))) (await this.#connect(name)).close();
  }

  async #logsIn(database: Database): Promise<boolean> {
    try {
      await database.verify();
      return true;
    } catch {
      return false;
    }
  }

  #saveRotated(name: string, record: ConnectionRecord): Promise<void> {
    return this.#config.storage.write([{ key: recordKey(name), value: Buffer.from(JSON.stringify(record)) }, { key: noteKey(name), value: undefined }]);
  }

  // ---- Upkeep ----

  /** Drops the connections of a database. The next request opens new ones. */
  async reset(name: string): Promise<void> {
    await this.#locks.run(name, async () => {
      this.#make(await this.require(name)).close();
      this.#replace(name);
    });
  }

  async reload(plugin: string): Promise<Response> {
    const done: string[] = [];
    const warnings: string[] = [];
    for (const name of await this.names()) {
      if ((await this.record(name))?.plugin_name !== plugin) continue;
      try {
        await this.reset(name);
        done.push(name);
      } catch (error) {
        warnings.push(`failed to reload connection ${quote(name)}: ${errorMessage(error)}`);
      }
    }
    return { data: { connections: done, count: done.length }, ...(warnings.length > 0 ? { warnings } : {}) };
  }

  /** Gives the root user a new password that only this server knows. */
  async rotateRoot(name: string): Promise<void> {
    await this.require(name);
    // Settles an older rotation first.
    await this.use(name, async () => undefined);
    await this.#locks.run(name, async () => {
      const record = await this.require(name);
      const username = record.details["username"];
      if (typeof username !== "string" || username === "") throw internalError("unable to rotate root credentials: no username in configuration");
      const oldPassword = record.details["password"];
      if (typeof oldPassword !== "string" || oldPassword === "") throw internalError("unable to rotate root credentials: no password in configuration");
      // A password that may have arrived already must not be forgotten, so it is used again.
      const note = await this.#config.storage.getJson<RootNote>(noteKey(name));
      const password = note?.password ?? await this.newPassword(record.password_policy);
      await this.#config.storage.putJson(noteKey(name), { password, time: Date.now() } satisfies RootNote);
      try {
        await this.#changeRoot(name, record, username, password);
      } finally {
        this.#replace(name);
      }
    });
  }

  async #changeRoot(name: string, record: ConnectionRecord, username: string, password: string): Promise<void> {
    const changed = withPassword(record, password);
    const database = this.#make(record);
    try {
      await database.setPassword(username, password, record.root_statements);
    } catch (error) {
      // An error does not say that the old password still counts.
      const other = this.#make(changed);
      const wasChanged = await this.#logsIn(other);
      other.close();
      if (!wasChanged) {
        if (error instanceof StatementError && (await this.#logsIn(database))) await this.#config.storage.delete(noteKey(name));
        throw internalError(`failed to update user: ${settingFailed(redact(errorMessage(error), { ...secretsOf(record.details), password }))}`);
      }
    } finally {
      database.close();
    }
    await this.#saveRotated(name, changed);
  }

  async newPassword(policy: string): Promise<string> {
    try {
      return await this.#config.system.generatePassword(policy);
    } catch (error) {
      const message = errorMessage(error);
      throw internalError(`failed to generate password: ${message.includes("policy does not exist") ? "no password policy found" : message}`);
    }
  }

  close(): void {
    this.#closed = true;
    for (const name of [...this.#open.keys()]) this.#replace(name);
  }
}

const withPassword = (record: ConnectionRecord, password: string): ConnectionRecord => ({ ...record, details: { ...record.details, password } });

function secretsOf(details: Details): Record<string, unknown> {
  return Object.fromEntries(Object.entries(details).filter(([name]) => HIDDEN.has(name)));
}

function creationFailed(error: unknown, details: Details): Error {
  return badRequest(`error creating database object: ${redact(errorMessage(error), secretsOf(details))}`);
}

/** Problems of PostgreSQL come as a list of one, those of the others as they are. Clients of the original know them like this. */
export function settingFailed(message: string): string {
  return /^(?:failed to execute query|user does not appear)/.test(message) ? multiError(message) : message;
}

/** Text of a problem while talking to a database, for answers and logs. */
export function databaseProblem(error: unknown, secrets: Readonly<Record<string, unknown>> = {}): Error {
  if (error instanceof StatementError || error instanceof ConnectionError) return internalError(redact(error.message, secrets));
  return error instanceof Error ? error : new Error(String(error));
}

const IS_URL = /^[a-z][a-z0-9+.-]*:\/\//i;
/** Places of a password in the connection strings of all databases: before "@" in a URL, in its query, in pairs, and in the form of MySQL. */
const URL_PASSWORD = /^([a-z][a-z0-9+.-]*:\/\/[^:@/?#]*:)([^/?#]*)(?=@)/i;
const QUERY_PASSWORD = /([?&](?:ssl)?password=)([^&#]*)/g;
const PAIR_PASSWORD = /((?:^|\s)(?:ssl)?password\s*=\s*)('(?:[^'\\]|\\.)*'|[^\s']+)/g;
const DSN_PASSWORD = /^([^:@/]*:)(.*)(?=@[^@]*$)/s;

/** Hides a password that was typed into the connection string instead of using a placeholder. */
function hidePassword(url: string): string {
  const hide = (all: string, before: string, password: string): string => password.includes("{{password}}") ? all : `${before}xxxxx`;
  if (IS_URL.test(url)) return url.replace(URL_PASSWORD, hide).replace(QUERY_PASSWORD, hide);
  return /^\s*\w+\s*=/.test(url) ? url.replace(PAIR_PASSWORD, hide) : url.replace(DSN_PASSWORD, hide);
}

function warningsFor(details: Details): string[] {
  const warnings: string[] = [];
  const url = details["connection_url"];
  if (typeof url === "string" && hidePassword(url) !== url) warnings.push(PASSWORD_IN_URL);
  const template = details["username_template"];
  if (typeof template === "string" && template !== "" && new UsernameTemplate(template).unbounded().includes("DisplayName")) {
    warnings.push("username_template references .DisplayName without a truncate function. Consider applying the truncate function to bound the generated username length. Example : {{.DisplayName | truncate 16}}).");
  }
  return warnings;
}

/** Whether a role may use a connection. An entry may hold "*" for any text. */
export function roleAllowed(allowed: readonly string[], role: string): boolean {
  return allowed.some((pattern) => {
    if (!pattern.includes("*")) return pattern === role;
    const parts = pattern.split("*");
    const [first, last] = [parts[0]!, parts.at(-1)!];
    if (role.length < first.length + last.length || !role.startsWith(first) || !role.endsWith(last)) return false;
    let at = first.length;
    for (const part of parts.slice(1, -1)) {
      const found = role.indexOf(part, at);
      if (found < 0 || found + part.length > role.length - last.length) return false;
      at = found + part.length;
    }
    return true;
  });
}
