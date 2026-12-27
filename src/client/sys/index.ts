import { Area, RemovableSetting, Setting, callOptions, typed } from "../area.ts";
import { fromBase64, toBase64, type Bytes } from "../bytes.ts";
import type { VaultConnection } from "../connection.ts";
import { VaultError } from "../errors.ts";
import type { AuthInfo, CallOptions, Duration, MfaRequirement, WithRaw } from "../types.ts";
import { checkName, mapFromWire } from "../wire.ts";
import { Leases, Namespaces, PasswordPolicies, Policies, Quotas, Wrapping } from "./access.ts";
import type { Cors, HaNode, Health, KeyRotation, KeyStatus, Leader, LogLevel, SealStatus } from "./info.ts";
import { AuditDevices, Mounts, Plugins, type MountInfo } from "./mounts.ts";
import { GenerateRoot, Raft, Rekey, type InitResult, type InitSettings } from "./operator.ts";

/** Settings of the server itself. */
export class SysConfig extends Area {
  /** Web pages that may call the server from a browser. */
  readonly cors: RemovableSetting<Cors, { readonly enable?: boolean; readonly allowedOrigins: readonly string[]; readonly allowedHeaders?: readonly string[] }>;

  /** @internal */
  constructor(vault: VaultConnection) {
    super(vault, "sys");
    this.cors = new RemovableSetting(vault, "sys", "config/cors");
  }

  /** The configuration file of the server without its secrets. */
  readState(options?: CallOptions): Promise<WithRaw<Readonly<Record<string, unknown>>>> {
    return this.call("GET", "config/state/sanitized", undefined, options);
  }

  /** Reads part of the configuration file again, such as "license" or "logging". */
  reload(subsystem: string, options?: CallOptions): Promise<void> {
    return this.tell("POST", `config/reload/${checkName(subsystem)}`, undefined, options, true);
  }

  /** Request headers that the audit log shows. */
  async listAuditedHeaders(options?: CallOptions): Promise<Record<string, { readonly hmac: boolean }>> {
    const answer = await this.send("GET", "config/auditing/request-headers", undefined, options);
    return mapFromWire((answer.data as { headers?: unknown }).headers);
  }

  writeAuditedHeader(name: string, settings: { /** Hides the value behind a hash. */ readonly hmac: boolean }, options?: CallOptions): Promise<void> {
    return this.tell("POST", `config/auditing/request-headers/${checkName(name)}`, settings, options, true);
  }

  deleteAuditedHeader(name: string, options?: CallOptions): Promise<void> {
    return this.tell("DELETE", `config/auditing/request-headers/${checkName(name)}`, undefined, options);
  }

  /** Headers that the server adds to its web interface. */
  listUiHeaders(options?: CallOptions): Promise<string[]> {
    return this.names("config/ui/headers", options);
  }

  async readUiHeader(name: string, options?: CallOptions): Promise<readonly string[] | undefined> {
    return (await this.find<{ values: string[] }>(`config/ui/headers/${checkName(name)}`, options, { multivalue: true }))?.values;
  }

  writeUiHeader(name: string, values: readonly string[], options?: CallOptions): Promise<void> {
    return this.tell("POST", `config/ui/headers/${checkName(name)}`, { values }, options, true);
  }

  deleteUiHeader(name: string, options?: CallOptions): Promise<void> {
    return this.tell("DELETE", `config/ui/headers/${checkName(name)}`, undefined, options);
  }
}

/**
 * The server itself: init and unseal, mounts, policies, leases, audit, limits and the cluster.
 *
 * @example
 * ```ts
 * const { keys, rootToken } = await vault.sys.init({ secretShares: 1, secretThreshold: 1 });
 * await vault.sys.unseal(keys[0]!);
 * vault.setToken(rootToken);
 * await vault.sys.mounts.enable("secret", { type: "kv", options: { version: "2" } });
 * ```
 */
export class Sys extends Area {
  /** Secret engines. */
  readonly mounts: Mounts;
  /** Login methods. */
  readonly auth: Mounts;
  readonly audit: AuditDevices;
  readonly plugins: Plugins;
  readonly policies: Policies;
  readonly passwordPolicies: PasswordPolicies;
  readonly leases: Leases;
  readonly quotas: Quotas;
  readonly namespaces: Namespaces;
  readonly wrapping: Wrapping;
  readonly raft: Raft;
  readonly rekey: Rekey;
  readonly generateRoot: GenerateRoot;
  readonly config: SysConfig;
  /** When the server changes its encryption key on its own. */
  readonly keyRotation: Setting<KeyRotation, { readonly enabled?: boolean; readonly maxOperations?: number; readonly interval?: Duration }>;

  constructor(vault: VaultConnection) {
    super(vault, "sys");
    this.mounts = new Mounts(vault, "mounts");
    this.auth = new Mounts(vault, "auth");
    this.audit = new AuditDevices(vault, "sys");
    this.plugins = new Plugins(vault, "sys");
    this.policies = new Policies(vault, "sys");
    this.passwordPolicies = new PasswordPolicies(vault, "sys");
    this.leases = new Leases(vault, "sys");
    this.quotas = new Quotas(vault);
    this.namespaces = new Namespaces(vault, "sys");
    this.wrapping = new Wrapping(vault, "sys");
    this.raft = new Raft(vault, "sys");
    this.rekey = new Rekey(vault, "sys");
    this.generateRoot = new GenerateRoot(vault, "sys");
    this.config = new SysConfig(vault);
    this.keyRotation = new Setting(vault, "sys", "rotate/config");
  }

  // ---- State ----------------------------------------------------------------------------------------------------

  /** State of the node that answers. Sealed and new servers answer too, and standby nodes. */
  health(options?: CallOptions): Promise<WithRaw<Health>> {
    const query = { standbyok: true, perfstandbyok: true, sealedcode: 200, uninitcode: 200, drsecondarycode: 200 };
    return this.call<Health>("GET", "health", undefined, { ...options, token: null }, { query });
  }

  readSealStatus(options?: CallOptions): Promise<WithRaw<SealStatus>> {
    return this.call<SealStatus>("GET", "seal-status", undefined, { ...options, token: null });
  }

  /** Which node of the cluster is active. */
  async readLeader(options?: CallOptions): Promise<WithRaw<Leader>> {
    const answer = await this.call<Partial<Leader>>("GET", "leader", undefined, options);
    // OpenBao leaves most fields out on a server without a cluster.
    return typed<Leader>({ haEnabled: false, isSelf: false, leaderAddress: "", leaderClusterAddress: "", ...answer }, answer.raw);
  }

  /** The nodes of a cluster that can take over. */
  async listHaNodes(options?: CallOptions): Promise<readonly HaNode[]> {
    return (await this.call<{ nodes: HaNode[] }>("GET", "ha-status", undefined, options)).nodes;
  }

  async isInitialized(options?: CallOptions): Promise<boolean> {
    return (await this.call<{ initialized: boolean }>("GET", "init", undefined, { ...options, token: null })).initialized;
  }

  // ---- Init and unseal ------------------------------------------------------------------------------------------

  /** Sets up a new server. The answer is the only copy of the unseal key parts and the root token. */
  init(settings: InitSettings, options?: CallOptions): Promise<WithRaw<InitResult>> {
    return this.call<InitResult>("POST", "init", settings, { ...options, token: null });
  }

  /** Gives one part of the unseal key. `progress` says how many the server has. */
  unseal(key: string, options?: CallOptions & { /** Moves to another kind of seal. */ readonly migrate?: boolean }): Promise<WithRaw<SealStatus>> {
    return this.call<SealStatus>("POST", "unseal", { key, migrate: options?.migrate }, { ...options, token: null });
  }

  /** Forgets the parts given so far. */
  resetUnseal(options?: CallOptions): Promise<WithRaw<SealStatus>> {
    return this.call<SealStatus>("POST", "unseal", { reset: true }, { ...options, token: null }, { idempotent: true });
  }

  /** Closes the server. It answers nothing until enough holders unseal it again. */
  seal(options?: CallOptions): Promise<void> {
    return this.tell("POST", "seal", undefined, options);
  }

  /** Lets another node take over. */
  stepDown(options?: CallOptions): Promise<void> {
    return this.tell("POST", "step-down", undefined, options);
  }

  // ---- Encryption key -------------------------------------------------------------------------------------------

  readKeyStatus(options?: CallOptions): Promise<WithRaw<KeyStatus>> {
    return this.call<KeyStatus>("GET", "key-status", undefined, options);
  }

  /** Starts a new encryption key for everything that is written from now on. */
  rotateKey(options?: CallOptions): Promise<void> {
    return this.tell("POST", "rotate", undefined, options);
  }

  // ---- Rights ---------------------------------------------------------------------------------------------------

  /**
   * What a token may do on each path. The token of this client by default.
   *
   * @example
   * ```ts
   * const rights = await vault.sys.capabilities(["secret/data/app"]);
   * console.log(rights["secret/data/app"]); // ["read", "update"]
   * ```
   */
  async capabilities(paths: readonly string[], options?: CallOptions & { readonly of?: { readonly token: string } | { readonly accessor: string } }): Promise<Record<string, string[]>> {
    const of = options?.of;
    const path = of === undefined ? "capabilities-self" : "accessor" in of ? "capabilities-accessor" : "capabilities";
    const { data } = await this.send("POST", path, { ...of, paths }, options, { idempotent: true });
    const all = data as Record<string, string[]>;
    return Object.fromEntries(paths.map((one) => [one, all[one] ?? []]));
  }

  /** Secret engines and login methods that the current token can see. */
  async listVisibleMounts(options?: CallOptions): Promise<{ readonly secret: Record<string, MountInfo>; readonly auth: Record<string, MountInfo> }> {
    const { data } = await this.send("GET", "internal/ui/mounts", undefined, options);
    const { secret, auth } = data as { secret?: unknown; auth?: unknown };
    return { secret: mapFromWire(secret), auth: mapFromWire(auth) };
  }

  /** Ends a login that asked for a second factor. `vault.login` does that with its option `mfa`. */
  async validateMfa(requirement: MfaRequirement, payload: Readonly<Record<string, readonly string[]>>, options?: CallOptions): Promise<AuthInfo> {
    const answer = await this.vault.request("POST", "sys/mfa/validate", { ...callOptions(options), token: null, body: { mfa_request_id: requirement.mfaRequestId, mfa_payload: payload } });
    if (!answer.auth) throw new VaultError("INVALID_RESPONSE", "The server gave no token.", { status: answer.status });
    return answer.auth;
  }

  /** Users that too many failed logins locked out. */
  async listLockedUsers(options?: CallOptions): Promise<WithRaw<{ readonly total: number; readonly byNamespace: readonly unknown[] }>> {
    return this.call("GET", "locked-users", undefined, options);
  }

  unlockUser(mountAccessor: string, alias: string, options?: CallOptions): Promise<void> {
    return this.tell("POST", `locked-users/${checkName(mountAccessor)}/unlock/${checkName(alias)}`, undefined, options, true);
  }

  // ---- Tools ----------------------------------------------------------------------------------------------------

  /** Random bytes. */
  async random(bytes = 32, options?: CallOptions): Promise<Uint8Array> {
    return fromBase64((await this.call<{ randomBytes: string }>("POST", "tools/random", { bytes }, options, { idempotent: true })).randomBytes);
  }

  /** A hash in hex. */
  async hash(input: Bytes, options?: CallOptions & { readonly algorithm?: string }): Promise<string> {
    return (await this.call<{ sum: string }>("POST", "tools/hash", { input: toBase64(input), algorithm: options?.algorithm }, options, { idempotent: true })).sum;
  }

  // ---- Watching the server --------------------------------------------------------------------------------------

  /** Metrics in the text format of Prometheus. */
  async readMetrics(options?: CallOptions): Promise<string> {
    return (await this.vault.request("GET", "sys/metrics", { ...callOptions(options), query: { format: "prometheus" }, as: "text" })).data;
  }

  /**
   * The log of the server as it happens, line by line. It ends when you leave the loop.
   *
   * @example
   * ```ts
   * for await (const line of vault.sys.monitor({ logLevel: "debug" })) console.log(line);
   * ```
   */
  async *monitor(options?: CallOptions & { readonly logLevel?: LogLevel; readonly logFormat?: "standard" | "json" }): AsyncGenerator<string, void, undefined> {
    const { data } = await this.vault.request("GET", "sys/monitor", { ...callOptions(options), query: { log_level: options?.logLevel, log_format: options?.logFormat }, as: "stream" });
    const reader = data.getReader();
    const decoder = new TextDecoder();
    const signal = options?.signal;
    const cancel = (): void => { void reader.cancel(signal?.reason).catch(() => undefined); };
    signal?.addEventListener("abort", cancel, { once: true });
    // Only scan newly received text. A long log entry can span many reads.
    let rest = "";
    try {
      for (;;) {
        signal?.throwIfAborted();
        const { done, value } = await reader.read();
        signal?.throwIfAborted();
        const text = decoder.decode(value, { stream: !done });
        let start = 0;
        for (let end = text.indexOf("\n"); end !== -1; end = text.indexOf("\n", start)) {
          signal?.throwIfAborted();
          const line = rest + text.slice(start, end);
          rest = "";
          start = end + 1;
          yield line.endsWith("\r") ? line.slice(0, -1) : line;
        }
        rest += text.slice(start);
        if (done) {
          if (rest !== "") yield rest;
          return;
        }
      }
    } finally {
      signal?.removeEventListener("abort", cancel);
      cancel();
      reader.releaseLock();
    }
  }

  /** Log levels by part of the server. */
  async readLogLevels(options?: CallOptions): Promise<Record<string, string>> {
    return (await this.send("GET", "loggers", undefined, options)).data as Record<string, string>;
  }

  /** Changes the log level of one part, or of all. */
  writeLogLevel(level: LogLevel, options?: CallOptions & { readonly logger?: string }): Promise<void> {
    return this.tell("POST", options?.logger === undefined ? "loggers" : `loggers/${checkName(options.logger)}`, { level }, options, true);
  }

  /** Goes back to the log levels of the configuration. */
  resetLogLevels(options?: CallOptions & { readonly logger?: string }): Promise<void> {
    return this.tell("DELETE", options?.logger === undefined ? "loggers" : `loggers/${checkName(options.logger)}`, undefined, options);
  }

  /** Versions that ran on this storage. */
  listVersions(options?: CallOptions): Promise<Record<string, { readonly timestampInstalled: string; readonly buildDate: string; readonly previousVersion: string | null }>> {
    return this.details("version-history", options);
  }

  /** Processor, memory and disks of the server. */
  readHostInfo(options?: CallOptions): Promise<WithRaw<Readonly<Record<string, unknown>>>> {
    return this.call("GET", "host-info", undefined, options);
  }

  /** Clients that used the server in a time span. */
  readActivity(options?: CallOptions & { readonly startTime?: string; readonly endTime?: string }): Promise<WithRaw<Readonly<Record<string, unknown>>> | undefined> {
    return this.find("internal/counters/activity", options, { start_time: options?.startTime, end_time: options?.endTime });
  }

  /** The OpenAPI document of everything that is mounted. */
  async readOpenApi(options?: CallOptions): Promise<Readonly<Record<string, unknown>>> {
    return (await this.vault.request<Record<string, unknown>>("GET", "sys/internal/specs/openapi", callOptions(options))).data;
  }
}
