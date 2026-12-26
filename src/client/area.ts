import type { VaultConnection } from "./connection.ts";
import { VaultError, isVaultError } from "./errors.ts";
import type { CallOptions, Lease, QueryValues, RawAnswer, RequestMethod, VaultResponse, WithRaw } from "./types.ts";
import { cleanMount, checkName, fromWire, isPlainObject, mapFromWire, toWire } from "./wire.ts";

/** How many names come with each page of `entries`. */
export interface PageOptions extends CallOptions {
  /** Names per call. Servers without paging send all of them at once. 1 000 by default. */
  readonly pageSize?: number | undefined;
}

/** Keeps the settings of a call and drops everything else that a method took. */
export function callOptions(options: CallOptions | undefined): CallOptions {
  if (!options) return {};
  const { signal, timeout, retries, token, namespace, headers } = options;
  return { signal, timeout, retries, token, namespace, headers };
}

/** The base of every area. It turns field names around and adds `raw`. */
export abstract class Area {
  /** Where this area is mounted, without slashes at the ends. */
  readonly mount: string;
  protected readonly vault: VaultConnection;

  constructor(vault: VaultConnection, mount: string) {
    this.vault = vault;
    this.mount = cleanMount(mount);
  }

  protected at(path: string): string {
    return path === "" ? this.mount : `${this.mount}/${path}`;
  }

  /** Calls the server and returns its data with the names of this client. */
  protected async call<T>(method: RequestMethod, path: string, body: object | undefined, options: CallOptions | undefined, extra: { query?: QueryValues; idempotent?: boolean } = {}): Promise<WithRaw<T>> {
    const answer = await this.vault.request(method, this.at(path), { ...callOptions(options), ...extra, ...(body === undefined ? {} : { body: toWire(body) }) });
    return typed<T>(fromWire(answer.data ?? {}), answer.raw);
  }

  /** Like `call`, for calls whose answer nobody needs. */
  protected async tell(method: RequestMethod, path: string, body: object | undefined, options: CallOptions | undefined, idempotent?: boolean): Promise<void> {
    await this.vault.request(method, this.at(path), { ...callOptions(options), ...(idempotent === undefined ? {} : { idempotent }), ...(body === undefined ? {} : { body: toWire(body) }) });
  }

  protected send(method: RequestMethod, path: string, body: object | undefined, options: CallOptions | undefined, extra: { query?: QueryValues; idempotent?: boolean } = {}): Promise<VaultResponse> {
    return this.vault.request(method, this.at(path), { ...callOptions(options), ...extra, ...(body === undefined ? {} : { body: toWire(body) }) });
  }

  /** Reads something that may be missing. */
  protected find<T>(path: string, options: CallOptions | undefined, query: QueryValues = {}): Promise<WithRaw<T> | undefined> {
    return absent(this.call<T>("GET", path, undefined, options, { query }));
  }

  protected async names(path: string, options: CallOptions | undefined, query: QueryValues = {}): Promise<string[]> {
    const answer = await absent(this.vault.request<{ keys?: string[] }>("LIST", this.at(path), { ...callOptions(options), query }));
    return answer?.data?.keys ?? [];
  }

  /** What a list says about each entry, by name or id. */
  protected async details<T>(path: string, options: CallOptions | undefined): Promise<Record<string, T>> {
    const answer = await absent(this.vault.request<{ key_info?: unknown }>("LIST", this.at(path), callOptions(options)));
    return mapFromWire<T>(answer?.data?.key_info);
  }

  /** The names below a path, page by page. */
  protected async *pages(path: string, options: PageOptions = {}): AsyncGenerator<string, void, undefined> {
    const limit = options.pageSize ?? 1000;
    let first: string | undefined;
    let after: string | undefined;
    for (;;) {
      const page = await this.names(path, options, { limit, after });
      // Detect a restart or an ignored cursor without assuming JavaScript's sort order.
      if (!page.length || page[0] === first || (after !== undefined && page.includes(after))) return;
      first ??= page[0];
      yield* page;
      if (page.length !== limit) return;
      after = page.at(-1);
    }
  }
}

/** Turns "not found" into undefined. A wrong mount stays an error. */
export async function absent<T>(call: Promise<T>): Promise<T | undefined> {
  try {
    return await call;
  } catch (error) {
    if (isVaultError(error, "NOT_FOUND")) return undefined;
    throw error;
  }
}

/** Adds the answer of the server as the hidden field `raw`. */
export function typed<T>(data: unknown, raw: RawAnswer): WithRaw<T> {
  const target = isPlainObject(data) ? data : { value: data };
  Object.defineProperty(target, "raw", { value: raw, enumerable: false, configurable: true });
  return target as WithRaw<T>;
}

/** The error for something that is not there. */
export function missing(path: string): VaultError {
  return new VaultError("NOT_FOUND", `${path} does not exist`, { status: 404, path });
}

/**
 * Named things of one kind, such as roles or keys. Every such collection of this client has the same methods.
 *
 * @example
 * ```ts
 * const roles = vault.database().roles;
 * await roles.write("app", { dbName: "main", creationStatements: ["CREATE ROLE …"] });
 * const role = await roles.read("app");
 * const names = await roles.list();
 * await roles.delete("app");
 * ```
 */
export class Collection<Info, Settings extends object = Partial<Info>> extends Area {
  readonly #folder: string;
  readonly #encode: (settings: Settings) => object;

  /** @internal */
  constructor(vault: VaultConnection, mount: string, folder: string, encode: (settings: Settings) => object = (settings) => settings) {
    super(vault, mount);
    this.#folder = folder;
    this.#encode = encode;
  }

  protected path(name: string): string {
    return `${this.#folder}/${checkName(name)}`;
  }

  /** Reads one entry, or returns undefined when it does not exist. */
  read(name: string, options?: CallOptions): Promise<WithRaw<Info> | undefined> {
    return this.find<Info>(this.path(name), options);
  }

  /** Reads one entry, and throws `NOT_FOUND` when it does not exist. */
  async readOrThrow(name: string, options?: CallOptions): Promise<WithRaw<Info>> {
    const found = await this.read(name, options);
    if (!found) throw missing(this.at(this.path(name)));
    return found;
  }

  /** Creates an entry or changes the given fields of an existing one. */
  write(name: string, settings: Settings, options?: CallOptions): Promise<void> {
    return this.tell("POST", this.path(name), this.#encode(settings), options, true);
  }

  /** The names of all entries. */
  list(options?: CallOptions): Promise<string[]> {
    return this.names(this.#folder, options);
  }

  /** The names of all entries, page by page, for long lists. */
  entries(options?: PageOptions): AsyncIterable<string> {
    return this.pages(this.#folder, options);
  }

  delete(name: string, options?: CallOptions): Promise<void> {
    return this.tell("DELETE", this.path(name), undefined, options);
  }
}

/** A collection whose list also says something about each entry. */
export class DetailedCollection<Info, Settings extends object, Summary> extends Collection<Info, Settings> {
  readonly #place: string;

  /** @internal */
  constructor(vault: VaultConnection, mount: string, folder: string, encode?: (settings: Settings) => object) {
    super(vault, mount, folder, encode);
    this.#place = folder;
  }

  /** All entries with a short description of each, by name or id. */
  listDetails(options?: CallOptions): Promise<Record<string, Summary>> {
    return this.details<Summary>(this.#place, options);
  }
}

/** Joins lists into the comma separated text that some fields want. */
export function joined(settings: object, ...fields: readonly string[]): object {
  const wire: Record<string, unknown> = { ...settings };
  for (const field of fields) if (Array.isArray(wire[field])) wire[field] = wire[field].join(",");
  return wire;
}

/** One group of settings of an engine or of the server. */
export class Setting<Info, Settings extends object = Partial<Info>> extends Area {
  readonly #path: string;

  /** @internal */
  constructor(vault: VaultConnection, mount: string, path: string) {
    super(vault, mount);
    this.#path = path;
  }

  /** The current settings, or undefined when nobody has written any. */
  read(options?: CallOptions): Promise<WithRaw<Info> | undefined> {
    return this.find<Info>(this.#path, options);
  }

  /** Changes the given fields. */
  write(settings: Settings, options?: CallOptions): Promise<void> {
    return this.tell("POST", this.#path, settings, options, true);
  }
}

/** Settings that can also be removed. */
export class RemovableSetting<Info, Settings extends object = Partial<Info>> extends Setting<Info, Settings> {
  readonly #place: string;

  /** @internal */
  constructor(vault: VaultConnection, mount: string, path: string) {
    super(vault, mount, path);
    this.#place = path;
  }

  delete(options?: CallOptions): Promise<void> {
    return this.tell("DELETE", this.#place, undefined, options);
  }
}

/** The data of an answer together with its lease, for secrets that end. */
export function leased<T extends { readonly lease: Lease }>(answer: VaultResponse): WithRaw<T> {
  return typed<T>({ ...fromWire<object>(answer.data ?? {}), lease: answer.lease ?? { id: "", duration: 0, renewable: false } }, answer.raw);
}
