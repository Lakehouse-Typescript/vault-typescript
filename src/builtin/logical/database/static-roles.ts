import type { BackendConfig } from "../../../core/types.ts";
import type { FieldData } from "../../../logical/framework.ts";
import { formatTimeNs, nowNs, parseTimeNs } from "../../../util/duration.ts";
import { badRequest, errorMessage, internalError, multiError, notFound } from "../../../util/errors.ts";
import { KeyedMutex } from "../../../util/sync.ts";
import { redact, roleAllowed, settingFailed, type Connections } from "./connections.ts";
import { readCredentials, type CredentialSettings } from "./credentials.ts";
import { parseSchedule, type Schedule } from "./cron.ts";
import { StatementError } from "./driver.ts";
import { quote } from "../../../util/quote.ts";

/** A user that exists in the database and gets a new password from time to time. */
interface StaticRole {
  username: string;
  db_name: string;
  credentials: CredentialSettings;
  statements: string[];
  /** Seconds. Zero when a schedule is used. */
  period: number;
  schedule: string;
  window: number;
  password: string;
  last_rotation: string;
}

/**
 * Written before the password is changed, so that a password the database already took is never lost. The next
 * attempt sets the same one again.
 */
interface RotationNote {
  password: string;
}

const MIN_PERIOD = 5;
const MIN_WINDOW = 3600;
/** How often the queue looks for work. */
const TICK_MS = 1000;
const RETRY_MS = 10_000;
const LONGEST_RETRY_MS = 60_000;
const PARALLEL = 4;

const SELF_MANAGED = "unable to get static connection from cache: self-managed static roles only available in Vault Enterprise";

const roleKey = (name: string): string => `static-role/${name}`;
const noteKey = (name: string): string => `note/static/${name}`;
const encode = (value: unknown): Buffer => Buffer.from(JSON.stringify(value));

interface Due {
  at: number;
  /** End of the rotation window. A missed one waits for the next time in the schedule. */
  until: number;
  failures: number;
}

export class StaticRoles {
  readonly #config: BackendConfig;
  readonly #connections: Connections;
  readonly #locks = new KeyedMutex();
  readonly #queue = new Map<string, Due>();
  readonly #running = new Set<string>();
  #timer: NodeJS.Timeout | undefined;

  constructor(config: BackendConfig, connections: Connections) {
    this.#config = config;
    this.#connections = connections;
  }

  // ---- Queue ----

  /** Fills the queue from storage and begins to rotate. Only the active node calls this. */
  async start(): Promise<void> {
    const { storage } = this.#config;
    const names = await storage.list("static-role/");
    const known = new Set(names);
    const notes = new Set(await storage.list("note/static/"));
    // A role that was never saved has no owner for its note.
    for (const name of notes) if (!known.has(name)) await storage.delete(noteKey(name));
    for (const name of names) {
      const role = await this.#read(name);
      if (role) this.#plan(name, role, notes.has(name));
    }
    this.#timer = setInterval(() => this.#tick(), TICK_MS);
    this.#timer.unref();
  }

  stop(): void {
    clearInterval(this.#timer);
    this.#timer = undefined;
    this.#queue.clear();
  }

  #plan(name: string, role: StaticRole, unfinished = false): void {
    const at = unfinished ? Date.now() : nextRotation(role);
    if (at === undefined) this.#queue.delete(name);
    else this.#queue.set(name, { at, until: role.window > 0 && !unfinished ? at + role.window * 1000 : Infinity, failures: 0 });
  }

  #tick(): void {
    const now = Date.now();
    for (const [name, due] of this.#queue) {
      if (this.#running.size >= PARALLEL) return;
      if (due.at > now || this.#running.has(name)) continue;
      this.#running.add(name);
      void this.#rotateDue(name, due).finally(() => this.#running.delete(name));
    }
  }

  async #rotateDue(name: string, due: Due): Promise<void> {
    try {
      await this.#locks.run(name, async () => {
        // Somebody may have rotated or removed the role while we waited.
        if (this.#queue.get(name) !== due) return;
        const role = await this.#read(name);
        if (!role) this.#queue.delete(name);
        else if (Date.now() > due.until) this.#skipTo(name, role);
        else await this.#rotate(name, role);
      });
    } catch (error) {
      this.#retryLater(name);
      this.#config.logger.error("could not rotate the password of a static role", { role: name, error: errorMessage(error) });
    }
  }

  #skipTo(name: string, role: StaticRole): void {
    const at = scheduleOf(role)?.next(Date.now());
    if (at === undefined) this.#queue.delete(name);
    else this.#queue.set(name, { at, until: at + role.window * 1000, failures: 0 });
  }

  #retryLater(name: string): void {
    const due = this.#queue.get(name);
    if (!due) return;
    this.#queue.set(name, { ...due, at: Date.now() + Math.min(RETRY_MS * 2 ** Math.min(due.failures, 10), LONGEST_RETRY_MS), failures: due.failures + 1 });
  }

  // ---- Rotation ----

  /** Changes the password in the database and saves it: note first, then the change, then the role. */
  async #rotate(name: string, role: StaticRole): Promise<void> {
    const { storage } = this.#config;
    const connection = await this.#connections.require(role.db_name);
    if (!roleAllowed(connection.allowed_roles, name)) throw internalError(`${quote(name)} is not an allowed role`);
    if (role.credentials.type !== "password") throw internalError(`unsupported credential_type: ${quote(role.credentials.type)}`);
    const saved = await storage.getJson<RotationNote>(noteKey(name));
    const password = saved?.password ?? await this.#connections.newPassword(String(role.credentials.config["password_policy"] ?? "") || connection.password_policy);
    if (!saved) await storage.putJson(noteKey(name), { password } satisfies RotationNote);
    try {
      await this.#connections.use(role.db_name, (database) => database.setPassword(role.username, password, role.statements));
    } catch (error) {
      // The database refused this password, so the next attempt needs another one.
      if (error instanceof StatementError) await storage.delete(noteKey(name));
      throw internalError(`error setting credentials: ${settingFailed(redact(errorMessage(error), { password, old_password: role.password }))}`);
    }
    const next: StaticRole = { ...role, password, last_rotation: formatTimeNs(nowNs()) };
    await storage.write([{ key: roleKey(name), value: encode(next) }, { key: noteKey(name), value: undefined }]);
    this.#plan(name, next);
  }

  async rotateNow(name: string): Promise<void> {
    await this.#locks.run(name, async () => {
      const role = await this.#read(name);
      if (!role) throw badRequest("no static role found for role name");
      try {
        await this.#rotate(name, role);
      } catch (error) {
        this.#retryLater(name);
        const due = this.#queue.get(name);
        // A role that was not due yet is tried again soon, because its password may be half changed.
        if (due) this.#queue.set(name, { ...due, until: Infinity });
        throw internalError(`unable to finish rotating credentials; retries will continue in the background but it is also safe to retry manually: ${inner(error)}`);
      }
    });
  }

  // ---- Roles ----

  #read(name: string): Promise<StaticRole | undefined> {
    return this.#config.storage.getJson<StaticRole>(roleKey(name));
  }

  async exists(name: string): Promise<boolean> {
    return (await this.#config.storage.get(roleKey(name))) !== undefined;
  }

  names(options?: { after?: string; limit?: number }): Promise<string[]> {
    return this.#config.storage.list("static-role/", options);
  }

  async describe(name: string): Promise<Record<string, unknown>> {
    const role = await this.#read(name);
    if (!role) throw notFound();
    return {
      credential_type: role.credentials.type, ...(Object.keys(role.credentials.config).length > 0 ? { credential_config: role.credentials.config } : {}), db_name: role.db_name, last_vault_rotation: role.last_rotation,
      ...timing(role), rotation_statements: role.statements, skip_import_rotation: false, username: role.username,
    };
  }

  async credentials(name: string): Promise<Record<string, unknown>> {
    const role = await this.#read(name);
    if (!role) throw badRequest(`unknown role: ${name}`);
    const next = nextRotation(role) ?? Date.now();
    return { last_vault_rotation: role.last_rotation, password: role.password, ...timing(role), ttl: Math.max(0, Math.round((next - Date.now()) / 1000)), username: role.username };
  }

  /** `taken` tells whether a dynamic role has the name already. */
  write(name: string, data: FieldData, taken: () => Promise<boolean>): Promise<void> {
    return this.#locks.run(name, async () => {
      if (await taken()) throw badRequest("Role and Static Role names must be unique");
      const old = await this.#read(name);
      const role = readStaticRole(data, old);
      if (!old) {
        if (data.string("self_managed_password") !== "") throw internalError(`error setting credentials: ${multiError(SELF_MANAGED)}`);
        return this.#create(name, role);
      }
      const connection = await this.#connections.require(role.db_name);
      if (!roleAllowed(connection.allowed_roles, name)) throw internalError(`${quote(name)} is not an allowed role`);
      if (data.has("self_managed_password")) throw badRequest(`updating password not allowed after rotation: role=${name}, lastVaultRotation=${role.last_rotation}`);
      if (role.credentials.type !== "password") throw internalError(`unsupported credential_type: ${quote(role.credentials.type)}`);
      await this.#config.storage.putJson(roleKey(name), role);
      const unfinished = (await this.#config.storage.get(noteKey(name))) !== undefined;
      this.#plan(name, role, unfinished);
    });
  }

  async #create(name: string, role: StaticRole): Promise<void> {
    try {
      await this.#rotate(name, role);
    } catch (error) {
      // Nobody owns the note of a role that was not saved.
      await this.#config.storage.delete(noteKey(name));
      throw error;
    }
  }

  async delete(name: string): Promise<void> {
    await this.#locks.run(name, async () => {
      this.#queue.delete(name);
      await this.#config.storage.write([{ key: roleKey(name), value: undefined }, { key: noteKey(name), value: undefined }]);
    });
  }
}

function timing(role: StaticRole): Record<string, unknown> {
  if (role.schedule === "") return { rotation_period: role.period };
  return { rotation_schedule: role.schedule, ...(role.window > 0 ? { rotation_window: role.window } : {}) };
}

const scheduleOf = (role: StaticRole): Schedule | undefined => role.schedule === "" ? undefined : parseSchedule(role.schedule);

/** Milliseconds since 1970 of the next rotation. */
function nextRotation(role: StaticRole): number | undefined {
  const last = Number((parseTimeNs(role.last_rotation) ?? 0n) / 1_000_000n);
  return role.schedule === "" ? last + role.period * 1000 : scheduleOf(role)!.next(last);
}

/** Text of an internal error without the list around it. */
function inner(error: unknown): string {
  return errorMessage(error).replace(/^1 error occurred:\n\t\* /, "").replace(/\n\n$/, "");
}

function readStaticRole(data: FieldData, old: StaticRole | undefined): StaticRole {
  const database = data.has("db_name") ? data.string("db_name") : old?.db_name ?? "";
  if (database === "") throw badRequest("database name is a required field");
  const username = data.string("username");
  if (username === "" && !old) throw badRequest("username is a required field to create a static account");
  if (old && username !== old.username) throw badRequest("cannot update static account username");
  const sentConfig = data.has("credential_config") ? data.pairs("credential_config") : {};
  const credentials = data.has("credential_type") || !old
    ? readCredentials(data.string("credential_type"), sentConfig)
    : data.has("credential_config") ? readCredentials(old.credentials.type, sentConfig) : old.credentials;
  return {
    username, db_name: database, credentials, statements: data.has("rotation_statements") ? data.list("rotation_statements") : old?.statements ?? [], ...readTiming(data, old), password: old?.password ?? "", last_rotation: old?.last_rotation ?? "",
  };
}

function readTiming(data: FieldData, old: StaticRole | undefined): Pick<StaticRole, "period" | "schedule" | "window"> {
  const [hasPeriod, hasSchedule] = [data.has("rotation_period"), data.has("rotation_schedule")];
  if (hasPeriod && hasSchedule) throw badRequest("mutually exclusive fields rotation_period and rotation_schedule were both specified; only one of them can be provided");
  if (!hasPeriod && !hasSchedule) {
    if (!old) throw badRequest("one of rotation_schedule or rotation_period must be provided to create a static account");
    return { period: old.period, schedule: old.schedule, window: old.window };
  }
  if (hasPeriod) {
    const period = data.number("rotation_period");
    if (period < MIN_PERIOD) throw badRequest(`rotation_period must be ${MIN_PERIOD} seconds or more`);
    if (data.has("rotation_window")) throw badRequest("rotation_window is invalid with use of rotation_period");
    return { period, schedule: "", window: 0 };
  }
  const schedule = data.string("rotation_schedule");
  try {
    parseSchedule(schedule);
  } catch (error) {
    // The odd middle part is what clients of the original get to see.
    throw badRequest(`could not parse rotation_schedule%!(EXTRA string=error, *errors.errorString=${errorMessage(error)})`);
  }
  // Without a new window the old one stays, as long as there was a schedule before.
  if (!data.has("rotation_window")) return { period: 0, schedule, window: old && old.schedule !== "" ? old.window : 0 };
  const window = data.number("rotation_window");
  if (window < MIN_WINDOW) throw badRequest(`rotation_window is invalid%!(EXTRA string=error, *errors.errorString=rotation_window must be ${MIN_WINDOW} seconds or more)`);
  return { period: 0, schedule, window };
}
