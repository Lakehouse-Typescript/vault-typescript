import { Area, Setting, absent, callOptions, missing, typed, type PageOptions } from "./area.ts";
import type { VaultConnection } from "./connection.ts";
import { isVaultError, VaultError } from "./errors.ts";
import { validate, type InferOutput, type StandardSchema } from "./schema.ts";
import { backoff, sleep, unless } from "./timers.ts";
import type { CallOptions, Duration, WithRaw } from "./types.ts";
import { fromWire, isPlainObject } from "./wire.ts";

/** One version of a secret, without its content. */
export interface KvVersion {
  readonly version: number;
  readonly createdTime: string;
  /** When the version was or will be deleted. Empty when it stays. */
  readonly deletionTime: string;
  readonly destroyed: boolean;
  readonly customMetadata: Readonly<Record<string, string>> | null;
}

/** A secret of the versioned engine. */
export interface KvSecret<T> extends KvVersion {
  readonly data: T;
}

/** Everything about a secret except its content. */
export interface KvMetadata {
  readonly currentVersion: number;
  readonly oldestVersion: number;
  readonly createdTime: string;
  readonly updatedTime: string;
  /** Versions to keep. 0 means the setting of the engine. */
  readonly maxVersions: number;
  readonly casRequired: boolean;
  readonly deleteVersionAfter: string;
  readonly customMetadata: Readonly<Record<string, string>> | null;
  readonly lastUpdatedBy?: KvActor | null;
  /** By version number. */
  readonly versions: Readonly<Record<string, KvVersionInfo>>;
  /** OpenBao: number of changes to the metadata, and whether they need it. */
  readonly currentMetadataVersion?: number;
  readonly metadataCasRequired?: boolean;
}

/** One version in the metadata of a secret. */
export interface KvVersionInfo {
  readonly createdTime: string;
  readonly deletionTime: string;
  readonly destroyed: boolean;
  readonly createdBy?: KvActor | null;
  readonly deletedBy?: KvActor | null;
}

/** Who changed a secret. */
export interface KvActor {
  readonly actor: string;
  readonly operation: string;
  readonly entityId?: string;
  readonly clientId: string;
}

/** Limits and notes for one secret. */
export interface KvMetadataSettings {
  /** Versions to keep. The oldest ones go first. */
  readonly maxVersions?: number;
  /** Lets writes through only when they name the current version. */
  readonly casRequired?: boolean;
  /** Deletes each version this long after its creation. */
  readonly deleteVersionAfter?: Duration;
  /** Your own notes on the secret, as text. */
  readonly customMetadata?: Readonly<Record<string, string | null>>;
  /** OpenBao: changes to the metadata need the number of the last one. */
  readonly metadataCasRequired?: boolean;
}

/** Settings for all secrets of the engine. */
export interface KvConfig {
  readonly maxVersions: number;
  readonly casRequired: boolean;
  readonly deleteVersionAfter: string;
  /** OpenBao: changes to the metadata need the number of the last one. */
  readonly metadataCasRequired?: boolean;
}

/** Call options and the version to read. The newest one by default. */
export interface KvReadOptions extends CallOptions {
  /** An older version. The newest one by default. */
  readonly version?: number | undefined;
}

/** Call options and the version that the write replaces. */
export interface KvWriteOptions extends CallOptions {
  /** Writes only when this is the current version. 0 means that the secret must not exist yet. Otherwise the call throws `CAS_MISMATCH`. */
  readonly cas?: number | undefined;
}

/** The keys of a secret without its values. */
export interface KvSubkeys extends KvVersion {
  /** Nested objects show their keys; every value is null. */
  readonly subkeys: Readonly<Record<string, unknown>>;
}

interface SecretWire {
  readonly data: Record<string, unknown> | null;
  readonly metadata: Record<string, unknown>;
}

/**
 * The versioned key/value engine (version 2). Get it with `vault.kv("secret")`.
 *
 * @example
 * ```ts
 * const kv = vault.kv("secret");
 * await kv.write("app/db", { user: "app", password: "s3cret" });
 * const secret = await kv.read<{ user: string; password: string }>("app/db");
 * console.log(secret?.data.user, secret?.version);
 * ```
 */
export class Kv extends Area {
  /** Settings of the whole engine. */
  readonly config: Setting<KvConfig, { readonly maxVersions?: number; readonly casRequired?: boolean; readonly deleteVersionAfter?: Duration }>;

  constructor(vault: VaultConnection, mount = "secret") {
    super(vault, mount);
    this.config = new Setting(vault, mount, "config");
  }

  /**
   * Reads a secret. Missing and deleted ones give undefined.
   * With a schema (Zod, Valibot, ArkType …) the data is checked, and its type comes from the schema.
   *
   * @example
   * ```ts
   * import { z } from "zod";
   *
   * const login = z.object({ user: z.string(), password: z.string() });
   * const secret = await vault.kv().read("app/db", { schema: login });
   * ```
   */
  read<S extends StandardSchema>(path: string, options: KvReadOptions & { readonly schema: S }): Promise<WithRaw<KvSecret<InferOutput<S>>> | undefined>;
  read<T = Record<string, unknown>>(path: string, options?: KvReadOptions): Promise<WithRaw<KvSecret<T>> | undefined>;
  async read(path: string, options: KvReadOptions & { readonly schema?: StandardSchema } = {}): Promise<WithRaw<KvSecret<unknown>> | undefined> {
    const answer = await absent(this.vault.request<SecretWire>("GET", this.at(`data/${secretPath(path)}`), { ...callOptions(options), query: { version: options.version } }));
    if (!answer?.data?.data) return undefined;
    const { data, metadata } = answer.data;
    return typed({ ...fromWire<KvVersion>(metadata), data: options.schema ? await validate(options.schema, data, this.at(path)) : data }, answer.raw);
  }

  /** Like `read`, and throws `NOT_FOUND` when the secret is missing or deleted. */
  readOrThrow<S extends StandardSchema>(path: string, options: KvReadOptions & { readonly schema: S }): Promise<WithRaw<KvSecret<InferOutput<S>>>>;
  readOrThrow<T = Record<string, unknown>>(path: string, options?: KvReadOptions): Promise<WithRaw<KvSecret<T>>>;
  async readOrThrow(path: string, options: KvReadOptions & { readonly schema?: StandardSchema } = {}): Promise<WithRaw<KvSecret<unknown>>> {
    const found = await this.read(path, options as KvReadOptions & { readonly schema: StandardSchema });
    if (!found) throw missing(this.at(path));
    return found;
  }

  /** Writes a new version with exactly this data. */
  write(path: string, data: object, options?: KvWriteOptions): Promise<WithRaw<KvVersion>> {
    return this.#store("POST", path, data, options);
  }

  /** Changes some fields and keeps the others. A field with the value null is removed. The secret must exist. */
  patch(path: string, data: object, options?: KvWriteOptions): Promise<WithRaw<KvVersion>> {
    return this.#store("PATCH", path, data, options);
  }

  async #store(method: "POST" | "PATCH", path: string, data: object, options: KvWriteOptions | undefined): Promise<WithRaw<KvVersion>> {
    const body = { data, ...(options?.cas === undefined ? {} : { options: { cas: options.cas } }) };
    const answer = await this.vault.request(method, this.at(`data/${secretPath(path)}`), { ...callOptions(options), body });
    return typed(fromWire(answer.data), answer.raw);
  }

  /**
   * Changes a secret safely while others write too: reads it, calls your function, and writes the result only when nobody was faster.
   * Otherwise it starts again with the new content. The function gets undefined when there is no secret yet.
   * One timeout covers reading, changing, writing and waiting between conflicting writes.
   *
   * @example
   * ```ts
   * await vault.kv().update<{ hits: number }>("stats", (now) => ({ hits: (now?.hits ?? 0) + 1 }));
   * ```
   */
  async update<T extends object = Record<string, unknown>>(path: string, change: (current: T | undefined) => T | Promise<T>, options?: CallOptions): Promise<WithRaw<KvVersion>> {
    const scope = this.vault.callScope(options);
    const call = callOptions(options);
    try {
      for (let round = 1; ; round++) {
        const { data, version } = await this.#current<T>(path, { ...call, timeout: scope.remaining() });
        scope.remaining();
        const next = await unless(scope.signal, change(data));
        try {
          return await this.write(path, next, { ...call, timeout: scope.remaining(), cas: version });
        } catch (error) {
          if (round >= 20 || !isVaultError(error, "CAS_MISMATCH")) throw error;
          await sleep(backoff(round, 10, 500), scope.signal);
        }
      }
    } catch (error) {
      // Requests already report their method and whether a write may have happened.
      if (!scope.stopped || error !== scope.signal.reason) throw error;
      const name = this.at(`data/${secretPath(path)}`);
      const details = { path: name, cause: scope.signal.reason };
      if (scope.stopped === "timeout") throw new VaultError("TIMEOUT", `Update ${name}: the time limit is over`, details);
      throw new VaultError("ABORTED", `Update ${name}: stopped by its signal`, details);
    } finally {
      scope.close();
    }
  }

  /** The newest data and version. A deleted secret still has a version, which the next write has to name. */
  async #current<T>(path: string, options: CallOptions | undefined): Promise<{ data: T | undefined; version: number }> {
    let wire: unknown;
    try {
      wire = (await this.vault.request("GET", this.at(`data/${secretPath(path)}`), callOptions(options))).data;
    } catch (error) {
      if (!isVaultError(error, "NOT_FOUND")) throw error;
      wire = (error.raw as { data?: unknown } | undefined)?.data;
    }
    const secret = (isPlainObject(wire) ? wire : {}) as Partial<SecretWire>;
    return { data: (secret.data ?? undefined) as T | undefined, version: Number(secret.metadata?.["version"] ?? 0) };
  }

  /** Names below a folder. Names of folders end with a slash. */
  list(folder = "", options?: CallOptions): Promise<string[]> {
    return this.names(folderPath(folder), options);
  }

  /** Names below a folder, page by page, for long lists. */
  entries(folder = "", options?: PageOptions): AsyncIterable<string> {
    return this.pages(folderPath(folder), options);
  }

  /**
   * The full paths of all secrets below a folder, with those in its sub folders.
   *
   * @example
   * ```ts
   * for await (const path of vault.kv().walk("team-a")) console.log(path);
   * ```
   */
  async *walk(folder = "", options?: PageOptions): AsyncGenerator<string, void, undefined> {
    const base = folder === "" || folder.endsWith("/") ? folder : `${folder}/`;
    for await (const name of this.entries(base, options)) {
      if (name.endsWith("/")) yield* this.walk(base + name, options);
      else yield base + name;
    }
  }

  /** Deletes the newest version, or the given versions. `undelete` brings them back. */
  delete(path: string, options?: CallOptions & { readonly versions?: readonly number[] }): Promise<void> {
    if (options?.versions) return this.tell("POST", `delete/${secretPath(path)}`, { versions: options.versions }, options, true);
    // Somebody may write a new version in between, and a second try would delete that one.
    return this.tell("DELETE", `data/${secretPath(path)}`, undefined, options, false);
  }

  /** Brings deleted versions back. */
  undelete(path: string, versions: readonly number[], options?: CallOptions): Promise<void> {
    return this.tell("POST", `undelete/${secretPath(path)}`, { versions }, options, true);
  }

  /** Removes the data of versions for good. */
  destroy(path: string, versions: readonly number[], options?: CallOptions): Promise<void> {
    return this.tell("POST", `destroy/${secretPath(path)}`, { versions }, options, true);
  }

  /** Removes a secret with all versions and metadata for good. */
  deleteAll(path: string, options?: CallOptions): Promise<void> {
    return this.tell("DELETE", `metadata/${secretPath(path)}`, undefined, options);
  }

  /** The versions and settings of a secret. */
  async readMetadata(path: string, options?: CallOptions): Promise<WithRaw<KvMetadata> | undefined> {
    return this.find<KvMetadata>(`metadata/${secretPath(path)}`, options);
  }

  writeMetadata(path: string, settings: KvMetadataSettings, options?: CallOptions): Promise<void> {
    return this.tell("POST", `metadata/${secretPath(path)}`, settings, options, true);
  }

  /** Changes some settings and some notes, and keeps the others. A note with the value null is removed. */
  patchMetadata(path: string, settings: KvMetadataSettings, options?: CallOptions): Promise<void> {
    return this.tell("PATCH", `metadata/${secretPath(path)}`, settings, options, true);
  }

  /** The keys of a secret without its values, for tools that must not see them. */
  async readSubkeys(path: string, options: KvReadOptions & { /** Levels to show. 0 means all. */ readonly depth?: number } = {}): Promise<WithRaw<KvSubkeys> | undefined> {
    const answer = await absent(this.vault.request<{ subkeys: Record<string, unknown> | null; metadata: object }>("GET", this.at(`subkeys/${secretPath(path)}`), { ...callOptions(options), query: { version: options.version, depth: options.depth } }));
    if (!answer?.data?.subkeys) return undefined;
    return typed({ ...fromWire<KvVersion>(answer.data.metadata), subkeys: answer.data.subkeys }, answer.raw);
  }
}

/** A secret of the plain engine. */
export interface KvV1Secret<T> {
  readonly data: T;
  /** Seconds after which readers should look again. */
  readonly leaseDuration: number;
}

/**
 * The plain key/value engine (version 1), which keeps only the last value. Get it with `vault.kvV1("kv")`.
 *
 * @example
 * ```ts
 * await vault.kvV1("kv").write("app", { color: "blue" });
 * const secret = await vault.kvV1("kv").read<{ color: string }>("app");
 * ```
 */
export class KvV1 extends Area {
  constructor(vault: VaultConnection, mount = "kv") {
    super(vault, mount);
  }

  /** Reads a secret, or returns undefined when there is none. */
  read<S extends StandardSchema>(path: string, options: CallOptions & { readonly schema: S }): Promise<WithRaw<KvV1Secret<InferOutput<S>>> | undefined>;
  read<T = Record<string, unknown>>(path: string, options?: CallOptions): Promise<WithRaw<KvV1Secret<T>> | undefined>;
  async read(path: string, options: CallOptions & { readonly schema?: StandardSchema } = {}): Promise<WithRaw<KvV1Secret<unknown>> | undefined> {
    const answer = await absent(this.vault.request("GET", this.at(secretPath(path)), callOptions(options)));
    if (!answer?.data) return undefined;
    return typed({ data: options.schema ? await validate(options.schema, answer.data, this.at(path)) : answer.data, leaseDuration: Number(answer.raw["lease_duration"] ?? 0) }, answer.raw);
  }

  readOrThrow<S extends StandardSchema>(path: string, options: CallOptions & { readonly schema: S }): Promise<WithRaw<KvV1Secret<InferOutput<S>>>>;
  readOrThrow<T = Record<string, unknown>>(path: string, options?: CallOptions): Promise<WithRaw<KvV1Secret<T>>>;
  async readOrThrow(path: string, options: CallOptions & { readonly schema?: StandardSchema } = {}): Promise<WithRaw<KvV1Secret<unknown>>> {
    const found = await this.read(path, options as CallOptions & { readonly schema: StandardSchema });
    if (!found) throw missing(this.at(path));
    return found;
  }

  /** Replaces the whole secret. */
  async write(path: string, data: object, options?: CallOptions): Promise<void> {
    await this.vault.request("PUT", this.at(secretPath(path)), { ...callOptions(options), body: data, idempotent: true });
  }

  list(folder = "", options?: CallOptions): Promise<string[]> {
    return this.names(folder, options);
  }

  delete(path: string, options?: CallOptions): Promise<void> {
    return this.tell("DELETE", secretPath(path), undefined, options);
  }
}

function secretPath(path: string): string {
  const clean = path.replace(/^\/+/, "");
  if (clean === "") throw new VaultError("INVALID_ARGUMENT", "The path of the secret is empty.");
  if (clean.endsWith("/")) throw new VaultError("INVALID_ARGUMENT", `"${path}" is a folder. A secret has a name without a slash at its end.`);
  return clean;
}

function folderPath(folder: string): string {
  return `metadata/${folder.replace(/^\/+/, "")}`;
}
