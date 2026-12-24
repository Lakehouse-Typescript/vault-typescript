import { readDuration } from "../../../util/duration.ts";
import { isRawNumber } from "../../../util/json.ts";
import { UsernameTemplate } from "./template.ts";
import { errorMessage } from "../../../util/errors.ts";
import { plainName } from "./statements.ts";
import { quote } from "../../../util/quote.ts";

export interface NewUser {
  readonly displayName: string;
  readonly roleName: string;
  readonly statements: readonly string[];
  readonly rollback: readonly string[];
  readonly password: string;
  readonly expiration: Date;
}

/** A configured database that users can be made in. */
export interface Database {
  /** Connects and logs in, to see that the settings work. */
  verify(): Promise<void>;
  /** Makes a user and returns its name. */
  newUser(user: NewUser): Promise<string>;
  renewUser(username: string, statements: readonly string[], expiration: Date): Promise<void>;
  setPassword(username: string, password: string, statements: readonly string[]): Promise<void>;
  /** Removes a user. It is fine when the user is gone already, unless own statements say otherwise. */
  deleteUser(username: string, statements: readonly string[]): Promise<void>;
  close(): void;
}

/** Connection settings as the operator sent them, plus the ones of an earlier write. */
export type Details = Readonly<Record<string, unknown>>;

export interface Driver {
  /** Checks the settings and makes a database of them, without connecting. */
  open(details: Details): Database;
}

/** The database answered with an error, so a statement is known to have failed. */
export class StatementError extends Error {
  override readonly name: string = "StatementError";
}

/** Reads loosely typed settings and collects what is wrong with them. */
export class Settings {
  readonly #details: Details;
  readonly #problems: string[] = [];

  constructor(details: Details) {
    this.#details = details;
  }

  text(name: string): string {
    const value = this.#plain(name);
    if (value === undefined) return "";
    if (typeof value === "string") return value;
    if (typeof value === "number") return String(value);
    if (typeof value === "boolean") return value ? "1" : "0";
    this.#problems.push(`'${name}' expected type 'string', got unconvertible type`);
    return "";
  }

  int(name: string): number {
    const value = this.#plain(name);
    if (value === undefined || value === "") return 0;
    if (typeof value === "boolean") return value ? 1 : 0;
    const number = typeof value === "number" ? Math.trunc(value) : typeof value === "string" && /^[+-]?\d{1,15}$/.test(value) ? Number(value) : Number.NaN;
    if (Number.isSafeInteger(number)) return number;
    this.#problems.push(typeof value === "string" ? `cannot parse '${name}' as int: strconv.ParseInt: parsing ${quote(value)}: invalid syntax` : `'${name}' expected type 'int', got unconvertible type`);
    return 0;
  }

  bool(name: string): boolean {
    const value = this.#plain(name);
    if (value === undefined || value === "") return false;
    if (typeof value === "boolean") return value;
    if (typeof value === "number") return value !== 0;
    if (typeof value === "string") {
      if (/^(?:1|t|T|TRUE|true|True)$/.test(value)) return true;
      if (/^(?:0|f|F|FALSE|false|False)$/.test(value)) return false;
      this.#problems.push(`cannot parse '${name}' as bool: strconv.ParseBool: parsing ${quote(value)}: invalid syntax`);
    } else this.#problems.push(`'${name}' expected type 'bool', got unconvertible type`);
    return false;
  }

  /** Milliseconds, from "5s" or a number of seconds. */
  duration(name: string): number {
    const value = this.#plain(name);
    if (value === undefined || value === "" || value === null) return 0;
    if (typeof value === "number") return value * 1000;
    const ns = readDuration(String(value));
    if (typeof ns === "string") throw new Error(`invalid ${name}: ${ns}`);
    return Number(ns / 1_000_000n);
  }

  /** Throws when a value had the wrong type. Call it after the last read. */
  check(): void {
    if (this.#problems.length > 0) throw new Error(`${this.#problems.length} error(s) decoding:\n\n${[...this.#problems].sort().map((problem) => `* ${problem}`).join("\n")}`);
  }

  #plain(name: string): unknown {
    const value = this.#details[name];
    if (value === null) return undefined;
    return isRawNumber(value) ? Number(value.rawJSON) : value;
  }
}

/** Makes usernames from the template of the operator, or the usual one. */
export class UsernameMaker {
  readonly #template: UsernameTemplate;

  constructor(text: string, standard: string) {
    try {
      this.#template = new UsernameTemplate(text || standard);
    } catch (error) {
      throw new Error(`unable to initialize username template: ${errorMessage(error)}`);
    }
    try {
      this.#template.render({ DisplayName: "", RoleName: "" });
    } catch (error) {
      throw new Error(`invalid username template: ${errorMessage(error)}`);
    }
  }

  make(displayName: string, roleName: string): string {
    return this.#template.render({ DisplayName: plainName(displayName), RoleName: plainName(roleName) });
  }
}
