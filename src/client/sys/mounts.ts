import { Area } from "../area.ts";
import type { VaultConnection } from "../connection.ts";
import { VaultError, isVaultError } from "../errors.ts";
import { sleep } from "../timers.ts";
import type { CallOptions, Duration, WithRaw } from "../types.ts";
import { checkName, cleanMount, mapFromWire } from "../wire.ts";

/** A secret engine or login method at its path. */
export interface MountInfo {
  readonly type: string;
  readonly description: string;
  readonly accessor: string;
  readonly uuid: string;
  readonly local: boolean;
  readonly sealWrap: boolean;
  readonly externalEntropyAccess: boolean;
  readonly options: Readonly<Record<string, string>> | null;
  readonly config: MountTuning;
  readonly pluginVersion: string;
  readonly runningPluginVersion: string;
  readonly runningSha256: string;
  readonly deprecationStatus?: string;
}

/** Settings that apply to everything under a mount. Durations are seconds. */
export interface MountTuning {
  readonly defaultLeaseTtl: number;
  readonly maxLeaseTtl: number;
  readonly forceNoCache: boolean;
  readonly description?: string;
  readonly options?: Readonly<Record<string, string>> | null;
  readonly listingVisibility?: "unauth" | "hidden" | (string & {});
  readonly tokenType?: string;
  readonly auditNonHmacRequestKeys?: readonly string[];
  readonly auditNonHmacResponseKeys?: readonly string[];
  readonly passthroughRequestHeaders?: readonly string[];
  readonly allowedResponseHeaders?: readonly string[];
  readonly allowedManagedKeys?: readonly string[];
  readonly delegatedAuthAccessors?: readonly string[];
  readonly identityTokenKey?: string;
  readonly pluginVersion?: string;
  readonly trimRequestTrailingSlashes?: boolean;
  readonly userLockoutDisable?: boolean;
  readonly userLockoutThreshold?: number;
  readonly userLockoutDuration?: number;
  readonly userLockoutCounterResetDuration?: number;
}

/** Settings that can change while an engine runs. */
export interface MountTuningSettings {
  readonly defaultLeaseTtl?: Duration;
  readonly maxLeaseTtl?: Duration;
  readonly description?: string;
  /** Such as `{ version: "2" }` to add versions to a plain key/value mount. */
  readonly options?: Readonly<Record<string, string>>;
  /** "unauth" shows the mount before login. */
  readonly listingVisibility?: "unauth" | "hidden";
  readonly tokenType?: "default-service" | "default-batch" | "service" | "batch";
  /** Fields of requests that the audit log shows in clear text. */
  readonly auditNonHmacRequestKeys?: readonly string[];
  readonly auditNonHmacResponseKeys?: readonly string[];
  readonly passthroughRequestHeaders?: readonly string[];
  readonly allowedResponseHeaders?: readonly string[];
  readonly allowedManagedKeys?: readonly string[];
  readonly delegatedAuthAccessors?: readonly string[];
  readonly identityTokenKey?: string;
  readonly pluginVersion?: string;
  readonly trimRequestTrailingSlashes?: boolean;
  /** When too many failed logins lock a user out. */
  readonly userLockoutConfig?: { readonly lockoutThreshold?: string; readonly lockoutDuration?: string; readonly lockoutCounterReset?: string; readonly lockoutDisable?: boolean };
}

/** What to mount. */
export interface MountSettings {
  /** Such as "kv", "transit" or "approle". */
  readonly type: string;
  readonly description?: string;
  readonly config?: Omit<MountTuningSettings, "description" | "options"> & { readonly forceNoCache?: boolean };
  /** Such as `{ version: "2" }` for the versioned key/value engine. */
  readonly options?: Readonly<Record<string, string>>;
  readonly local?: boolean;
  readonly sealWrap?: boolean;
  readonly externalEntropyAccess?: boolean;
  readonly pluginVersion?: string;
}

/** The mounts of one kind: secret engines (`vault.sys.mounts`) or login methods (`vault.sys.auth`). */
export class Mounts extends Area {
  readonly #place: "mounts" | "auth";

  /** @internal */
  constructor(vault: VaultConnection, place: "mounts" | "auth") {
    super(vault, "sys");
    this.#place = place;
  }

  /** All mounts by path. Paths end with a slash. */
  async list(options?: CallOptions): Promise<Record<string, MountInfo>> {
    return mapFromWire<MountInfo>((await this.send("GET", this.#place, undefined, options)).data);
  }

  async read(path: string, options?: CallOptions): Promise<WithRaw<MountInfo> | undefined> {
    try {
      return await this.find<MountInfo>(`${this.#place}/${cleanMount(path)}`, options);
    } catch (error) {
      if (isVaultError(error, "BAD_REQUEST") && error.errors.some((text) => /^No (?:secret|auth) engine/.test(text))) return undefined;
      throw error;
    }
  }

  /**
   * Mounts an engine at a path.
   *
   * @example
   * ```ts
   * await vault.sys.mounts.enable("team-a", { type: "kv", options: { version: "2" } });
   * await vault.sys.auth.enable("approle", { type: "approle" });
   * ```
   */
  enable(path: string, settings: MountSettings, options?: CallOptions): Promise<void> {
    return this.tell("POST", `${this.#place}/${cleanMount(path)}`, settings, options);
  }

  /** Removes a mount with all its data. */
  disable(path: string, options?: CallOptions): Promise<void> {
    return this.tell("DELETE", `${this.#place}/${cleanMount(path)}`, undefined, options);
  }

  readTuning(path: string, options?: CallOptions): Promise<WithRaw<MountTuning>> {
    return this.call<MountTuning>("GET", `${this.#place}/${cleanMount(path)}/tune`, undefined, options);
  }

  /** Changes settings of a mount while it runs. */
  tune(path: string, settings: MountTuningSettings, options?: CallOptions): Promise<void> {
    return this.tell("POST", `${this.#place}/${cleanMount(path)}/tune`, settings, options, true);
  }

  /** Moves a mount to another path, and waits until it is there. */
  async move(from: string, to: string, options?: CallOptions): Promise<void> {
    const prefix = this.#place === "auth" ? "auth/" : "";
    const { migrationId } = await this.call<{ migrationId: string }>("POST", "remount", { from: prefix + cleanMount(from), to: prefix + cleanMount(to) }, options);
    for (let wait = 50; ; wait = Math.min(wait * 2, 1000)) {
      const { migrationInfo } = await this.call<{ migrationInfo: { status: string } }>("GET", `remount/status/${checkName(migrationId)}`, undefined, options);
      if (migrationInfo.status === "success") return;
      if (migrationInfo.status !== "in-progress") throw new VaultError("SERVER_ERROR", `The move of ${from} to ${to} ended with "${migrationInfo.status}".`);
      await sleep(wait, options?.signal);
    }
  }
}

/** A place where the server logs every call. */
export interface AuditDevice {
  readonly type: string;
  readonly path: string;
  readonly description: string;
  readonly local: boolean;
  readonly options: Readonly<Record<string, string>>;
}

/** Audit logs. */
export class AuditDevices extends Area {
  /** All audit logs by path. */
  async list(options?: CallOptions): Promise<Record<string, AuditDevice>> {
    return mapFromWire<AuditDevice>((await this.send("GET", "audit", undefined, options)).data);
  }

  /**
   * Starts an audit log.
   *
   * @example
   * ```ts
   * await vault.sys.audit.enable("file", { type: "file", options: { file_path: "/var/log/vault.log" } });
   * ```
   */
  enable(path: string, settings: { readonly type: "file" | "syslog" | "socket" | (string & {}); readonly description?: string; readonly options?: Readonly<Record<string, string>>; readonly local?: boolean }, options?: CallOptions): Promise<void> {
    return this.tell("POST", `audit/${cleanMount(path)}`, settings, options);
  }

  disable(path: string, options?: CallOptions): Promise<void> {
    return this.tell("DELETE", `audit/${cleanMount(path)}`, undefined, options);
  }

  /** The hash that an audit log shows for a value, to search for it. */
  async hash(path: string, input: string, options?: CallOptions): Promise<string> {
    return (await this.call<{ hash: string }>("POST", `audit-hash/${cleanMount(path)}`, { input }, options, { idempotent: true })).hash;
  }
}

/** Kinds of plugins. */
export type PluginType = "auth" | "database" | "secret";

/** A plugin that the server can run. */
export interface PluginInfo {
  readonly name: string;
  readonly version: string;
  readonly builtin: boolean;
  readonly command: string;
  readonly args: readonly string[] | null;
  readonly sha256: string;
  readonly ociImage?: string;
  readonly runtime?: string;
  readonly deprecationStatus?: string;
}

/** The plugins that the server knows. */
export class Plugins extends Area {
  /** Names of all plugins of a type. */
  list(type: PluginType, options?: CallOptions): Promise<string[]> {
    return this.names(`plugins/catalog/${type}`, options);
  }

  read(type: PluginType, name: string, options?: CallOptions & { readonly version?: string }): Promise<WithRaw<PluginInfo> | undefined> {
    return this.find<PluginInfo>(`plugins/catalog/${type}/${checkName(name)}`, options, { version: options?.version });
  }

  register(type: PluginType, name: string, settings: { /** File in the plugin directory of the server. */ readonly command?: string; readonly sha256: string; readonly args?: readonly string[]; readonly env?: readonly string[]; readonly version?: string; readonly ociImage?: string; readonly runtime?: string }, options?: CallOptions): Promise<void> {
    return this.tell("POST", `plugins/catalog/${type}/${checkName(name)}`, settings, options, true);
  }

  async deregister(type: PluginType, name: string, options?: CallOptions & { readonly version?: string }): Promise<void> {
    await this.send("DELETE", `plugins/catalog/${type}/${checkName(name)}`, undefined, options, { query: { version: options?.version } });
  }

  /** Starts a plugin again, for all its mounts. Returns the id of the reload. */
  async reload(type: PluginType | "unknown", name: string, options?: CallOptions & { /** "global" covers the whole cluster. */ readonly scope?: "global" }): Promise<string> {
    return (await this.call<{ reloadId: string }>("POST", `plugins/reload/${type}/${checkName(name)}`, { scope: options?.scope }, options, { idempotent: true })).reloadId;
  }

  /** Starts the plugins of single mounts again. */
  async reloadMounts(mounts: readonly string[], options?: CallOptions & { readonly scope?: "global" }): Promise<string> {
    return (await this.call<{ reloadId: string }>("POST", "plugins/reload/backend", { mounts, scope: options?.scope }, options, { idempotent: true })).reloadId;
  }

  /** Versions that the whole cluster is held to. */
  async listPins(options?: CallOptions): Promise<{ readonly name: string; readonly type: string; readonly version: string }[]> {
    return (await this.call<{ pinnedVersions: { name: string; type: string; version: string }[] | null }>("GET", "plugins/pins", undefined, options)).pinnedVersions ?? [];
  }

  pin(type: PluginType, name: string, version: string, options?: CallOptions): Promise<void> {
    return this.tell("POST", `plugins/pins/${type}/${checkName(name)}`, { version }, options, true);
  }

  unpin(type: PluginType, name: string, options?: CallOptions): Promise<void> {
    return this.tell("DELETE", `plugins/pins/${type}/${checkName(name)}`, undefined, options);
  }
}
