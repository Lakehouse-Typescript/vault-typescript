import { hostname } from "node:os";
import { createHash, randomBytes } from "node:crypto";
import { BlockList, isIPv6 } from "node:net";
import { Barrier } from "../barrier/barrier.ts";
import type { Backend, PathSpec } from "../logical/framework.ts";
import { helpFor } from "../logical/openapi.ts";
import type { Storage } from "../logical/storage.ts";
import type { Auth, Connection, LeasedAuth, MfaRequirement, Operation, Request, Response } from "../logical/types.ts";
import { SealManager, ShareCollector, checkShares, makeShares, type AutoSeal, type SealConfig } from "../seal/seal.ts";
import type { PhysicalStorage } from "../storage/physical.ts";
import { formatTimeNs, nowNs, nowRfc3339 } from "../util/duration.ts";
import { LogicalError, badRequest, errorMessage, internalError, multiError, permissionDenied, unsupportedPath } from "../util/errors.ts";
import { Logger } from "../util/logger.ts";
import { LruCache } from "../util/lru.ts";
import { randomHex, uuid, sha256Hex } from "../util/random.ts";
import { Mutex, sleep } from "../util/sync.ts";
import { BUILTIN_VERSION, VAULT_VERSION } from "../version.ts";
import { AuditBroker, type AuditEntry, type AuditMask } from "./audit.ts";
import { LeaseManager, effectiveTtl, type Lease } from "./leases.ts";
import { MountManager } from "./mounts.ts";
import { NamespaceManager, ROOT_NAMESPACE } from "./namespaces.ts";
import { Metrics } from "../util/metrics.ts";
import { DEFAULT_PASSWORD_POLICY, generatePassword, parsePasswordPolicy } from "./passwords.ts";
import { PolicyStore } from "./policies.ts";
import { Acl, type AclResult, type NamespacedPolicy, parsePolicy } from "./policy.ts";
import { QuotaManager, type QuotaCheck } from "./quotas.ts";
import { TokenStore, cleanPolicies } from "./tokens.ts";
import { mountPoint, type BackendConfig, type BackendType, type CoreResponse, type IdentityService, type IncomingRequest, type Mount, type MountRecord, type NamespaceRecord, type SystemView, type TokenEntry, type WrapInfo } from "./types.ts";
import { WrappingJwt, isWrappingJwt } from "./wrapping.ts";
import { quote } from "../util/quote.ts";

/** The side of the core that the storage talks to. `active` and `standby` run one after the other, never at the same time. */
export interface HaHost {
  active(): Promise<void>;
  standby(): Promise<void>;
  /** The storage has new content. False when the keys in memory don't open it. */
  reload(): Promise<boolean>;
  /** Forgets the keys, because this server can't go on. */
  seal(reason: string): void;
  /** Encrypted storage for the needs of the cluster. */
  storage(): Storage;
  activeTime(): string;
}

/** Storage that is shared by several servers and picks one of them to work. */
export interface HighAvailability {
  /** Starts to take part. */
  start(host: HaHost): Promise<void>;
  stop(): Promise<void>;
  /** Set while this server waits for an unseal key to join a cluster. */
  readonly joining?: boolean;
  completeJoin?(seal: SealManager, unsealKey: Uint8Array | undefined): Promise<void>;
  /** Set once the cluster took this server out. */
  readonly removed?: boolean;
  /** Resolves once it is certain that no other server is active. Fails if there may be one. */
  confirm?(): Promise<void>;
  /** Extra fields for sys/health. */
  health?(): Record<string, unknown>;
  /** Rows for sys/ha-status. */
  nodes(): Record<string, unknown>[];
  leader(): { isSelf: boolean; address: string; clusterAddress: string; activeTime: string } | undefined;
  /** Gives up being active. */
  stepDown(): Promise<void>;
  /** Sends a request to the active server and returns its answer. */
  forward?(request: ForwardedCall): Promise<ForwardedAnswer>;
  /** Handles the body of sys/storage/raft/join. */
  joinCluster?(body: Record<string, unknown>): Promise<Record<string, unknown>>;
  /** Extra fields for sys/leader. */
  progress?(): Record<string, unknown>;
}

/** An HTTP request on its way from a standby to the active server. */
export interface ForwardedCall {
  id: string;
  method: string;
  url: string;
  headers: Record<string, string | string[]>;
  body: AsyncIterable<Uint8Array>;
  remoteAddress: string;
  remotePort: number;
  peerCertificates: readonly Uint8Array[] | undefined;
}

/** What the active server says to a forwarded request. */
export interface ForwardedAnswer {
  status: number;
  headers?: Record<string, string | string[]> | undefined;
  contentType?: string | undefined;
  body?: Uint8Array | AsyncIterable<Uint8Array> | undefined;
}

export interface CoreOptions {
  physical: PhysicalStorage;
  autoSeal?: AutoSeal | undefined;
  ha?: HighAvailability | undefined;
  logical: ReadonlyMap<string, BackendType>;
  credential: ReadonlyMap<string, BackendType>;
  /** Engines made for this very server: system, token and cubbyhole. */
  internal: Record<"system" | "token" | "cubbyhole", (core: Core, namespace: NamespaceRecord, config: BackendConfig) => Backend>;
  identity: (core: Core) => IdentityService;
  logger?: Logger | undefined;
  clusterName?: string | undefined;
  /** Seconds. */
  defaultLeaseTtl?: number | undefined;
  maxLeaseTtl?: number | undefined;
  apiAddress?: string | undefined;
  clusterAddress?: string | undefined;
  cacheSize?: number | undefined;
  rawStorageEndpoint?: boolean | undefined;
  introspectionEndpoint?: boolean | undefined;
  allowAuditPrefix?: boolean | undefined;
  denySlashInTemplates?: boolean | undefined;
  /** Groups may have members of other namespaces. */
  crossNamespaceIdentity?: boolean | undefined;
  /** Endpoint families that work without a token: "rekey", "generate-root". */
  unauthenticatedAccess?: readonly string[] | undefined;
  userLockout?: Record<string, UserLockout> | undefined;
  /** More endpoints below sys/, such as those of the storage. */
  systemPaths?: ((core: Core, namespace: NamespaceRecord) => PathSpec[]) | undefined;
  /** Names for the plugin catalog. */
  databasePlugins?: readonly string[] | undefined;
  /** Sanitized configuration for sys/config/state/sanitized. */
  sanitizedConfig?: Record<string, unknown> | undefined;
}

export interface UserLockout {
  threshold: number;
  duration: number;
  counterReset: number;
  disabled: boolean;
}

export interface InitRequest {
  shares: number;
  threshold: number;
  recoveryShares?: number;
  recoveryThreshold?: number;
}

export interface InitResult {
  keys: Buffer[];
  recoveryKeys: Buffer[];
  rootToken: string;
}

/** Logins that may wait for a second factor. The oldest gives way to a new one. */
const MAX_PENDING_LOGINS = 50_000;
const MAX_FAILED_LOGINS = 100_000;
/** Paths with the name of a policy at the end. */
const POLICY_PATH = /^sys\/(?:policies\/acl|policy)\/./;

/** What is known about a request so far, for the audit log. */
interface Trail {
  /** The lines that were written. */
  request: boolean;
  response: boolean;
  namespace: NamespaceRecord;
  path: string;
  operation: Operation;
  mount: Mount | undefined;
  entry: TokenEntry | undefined;
}

/** Name of a login in the list of failed ones. Long names are cut to a hash, as anybody can send them. */
function failureKey(namespaceId: string, accessor: string, alias: string): string {
  return `${namespaceId}\0${accessor}\0${alias.length > 256 ? sha256Hex(alias) : alias}`;
}

interface PendingLogin {
  auth: Auth;
  mount: Mount;
  path: string;
  requirement: MfaRequirement;
  expires: number;
}

export interface CorsConfig {
  enabled: boolean;
  allowed_origins: string[];
  allowed_headers: string[];
}

/** Headers that web pages may always send. */
export const DEFAULT_CORS_HEADERS = [
  "Content-Type", "X-Requested-With", "X-Vault-AWS-IAM-Server-ID", "X-Vault-MFA", "X-Vault-No-Request-Forwarding", "X-Vault-Wrap-Format", "X-Vault-Wrap-TTL", "X-Vault-Policy-Override",
  "Authorization", "X-Vault-Token",
];

const NO_CORS: CorsConfig = { enabled: false, allowed_origins: [], allowed_headers: [] };
/** Paths that act on the token in the body. */
const NOT_HERE = "operation only available in root namespace";
const SELF_SERVICE = /^auth\/token\/(?:lookup|renew|revoke)-self$/;
const TAKES_TOKEN = /^auth\/token\/(?:lookup|renew|revoke|revoke-orphan)$/;
const WRAPPING_POLICY = "response-wrapping";
/** Headers every engine gets to see. */
const ALWAYS_PASSED = ["user-agent", "content-type", "accept"];
const LOCKABLE = new Set(["userpass", "ldap", "approle"]);
const SECOND = 1000;

/** The server without its network side: keys, mounts, tokens, leases and the way of every request. */
export class Core {
  readonly options: CoreOptions;
  readonly log: Logger;
  readonly barrier: Barrier;
  readonly seal: SealManager;
  readonly namespaces: NamespaceManager;
  readonly mounts: MountManager;
  readonly policies: PolicyStore;
  readonly tokens: TokenStore;
  readonly leases: LeaseManager;
  readonly audit: AuditBroker;
  readonly quotas = new QuotaManager();
  readonly metrics = new Metrics();
  readonly identity: IdentityService;
  readonly startTime = Date.now();
  readonly inFlight = new Map<string, { started: number; client_remote_address: string; request_path: string; request_method: string; client_id: string }>();

  #shares = new ShareCollector();
  #state: "sealed" | "standby" | "active" = "sealed";
  #activeTime = "";
  readonly #lifecycle = new Mutex();
  #stop: AbortController | undefined;
  readonly #aclCache = new LruCache<string, Acl>(2_000);
  readonly #cidrs = new LruCache<string, BlockList>(1_000);
  readonly #clientIds = new LruCache<string, string>(2_000);
  readonly #pendingLogins = new Map<string, PendingLogin>();
  readonly #wrappingJwt = new WrappingJwt(() => this.systemStorage);
  readonly #trails = new WeakMap<IncomingRequest, Trail>();
  readonly #failedLogins = new Map<string, { count: number; at: number; lockedUntil: number; info: { namespace: NamespaceRecord; accessor: string; alias: string } }>();
  #cluster: { name: string; id: string } | undefined;
  readonly #sealListeners: (() => void)[] = [];

  cors: CorsConfig = NO_CORS;

  constructor(options: CoreOptions) {
    this.options = options;
    this.log = options.logger ?? new Logger();
    this.barrier = new Barrier(options.physical, options.cacheSize);
    this.seal = new SealManager(options.physical, options.autoSeal);
    const storage = (id: string): Storage | undefined => {
      const base = this.namespaces.storage(id);
      return base?.view("sys/");
    };
    this.namespaces = new NamespaceManager(this.barrier, {
      setup: (ns) => this.#openNamespace(ns),
      teardown: (ns) => this.#clearNamespace(ns),
    }, this.log.child("namespace"));
    this.policies = new PolicyStore(storage);
    this.tokens = new TokenStore(this.barrier, {
      storage,
      revokeLeases: async (entry) => {
        for (const lease of this.leases.ofToken(entry.hash)) await this.leases.revoke(lease.id);
        const own = this.leases.forToken(entry.hash);
        if (own) await this.leases.drop(own.id);
      },
      isOver: (entry) => {
        const end = this.leases.forToken(entry.hash)?.expireTime ?? 0;
        return end > 0 && end <= Date.now();
      },
      clearCubbyhole: async (entry) => {
        if (entry.cubbyholeId) await this.mounts.get(entry.namespaceId, "cubbyhole/")?.storage.deleteAll(`${entry.cubbyholeId}/`);
      },
    });
    this.tokens.setNamespaces(() => this.namespaces.ids());
    this.leases = new LeaseManager({ storage, revoke: (lease) => this.#revokeLease(lease) }, this.log.child("expiration"));
    this.audit = new AuditBroker(this.log.child("audit"));
    this.identity = options.identity(this);
    this.mounts = new MountManager({
      storage: (id) => this.namespaces.storage(id),
      systemView: (ns, record) => this.#systemView(ns, record),
      builtin: (type, ns, config) => {
        if (type === "identity") return this.identity.createBackend(ns, config);
        if (type === "system" || type === "token" || type === "cubbyhole") return options.internal[type](this, ns, config);
        return undefined;
      },
      revokeLeases: async (ns, prefix, force) => this.leases.revokePrefix(ns.id, prefix, { force }),
      removed: (ns, record) => this.identity.mountRemoved(ns, record.accessor),
      namespaceAt: (parent, name) => this.namespaces.byPath(`${parent.path}${name}/`) !== undefined,
    }, { secret: options.logical, auth: options.credential }, this.log);
    this.metrics.gauges(() => this.#gauges());
  }

  #gauges(): { name: string; labels?: Record<string, string>; value: number }[] {
    const cluster = { cluster: this.#cluster?.name ?? "" };
    const memory = process.memoryUsage();
    const rows: { name: string; labels?: Record<string, string>; value: number }[] = [
      { name: "core.unsealed", labels: cluster, value: this.sealed ? 0 : 1 }, { name: "core.active", labels: cluster, value: this.active ? 1 : 0 }, { name: "core.in_flight_requests", value: this.inFlight.size },
      { name: "runtime.alloc_bytes", value: memory.heapUsed }, { name: "runtime.sys_bytes", value: memory.rss },
    ];
    if (this.active) {
      const mounts = this.mounts.all();
      for (const type of ["auth", "logical"]) for (const local of [true, false]) {
        rows.push({ name: "core.mount_table.num_entries", labels: { ...cluster, local: String(local), type }, value: mounts.filter((m) => (m.record.table === "auth") === (type === "auth") && m.record.local === local).length });
      }
      rows.push({ name: "core.locked_users", value: this.lockedUsers().length }, { name: "expire.num_leases", value: this.leases.size }, { name: "expire.num_irrevocable_leases", value: this.leases.irrevocable });
    }
    return rows;
  }

  // ---- State -------------------------------------------------------------------------------------------------

  get sealed(): boolean {
    return this.#state === "sealed";
  }

  get active(): boolean {
    return this.#state === "active";
  }

  get activeTime(): string {
    return this.#activeTime;
  }

  get cluster(): { name: string; id: string } | undefined {
    return this.#cluster;
  }

  get defaultTtl(): number {
    return this.options.defaultLeaseTtl ?? 2_764_800;
  }

  get maxTtl(): number {
    return this.options.maxLeaseTtl ?? 2_764_800;
  }

  /** Storage of the server's own settings. */
  get systemStorage(): Storage {
    return this.barrier.view("sys/");
  }

  async setCors(config: CorsConfig): Promise<void> {
    await this.systemStorage.putJson("cors", config);
    this.cors = config;
  }

  /** The servers of the cluster for sys/ha-status. */
  nodes(): Record<string, unknown>[] {
    return this.options.ha?.nodes() ?? [{
      hostname: hostname(), api_address: this.options.apiAddress ?? "", cluster_address: this.options.clusterAddress ?? "", active_node: true, last_echo: null, version: VAULT_VERSION,
      echo_duration_ms: 0, clock_skew_ms: 0, replication_primary_canary_age_ms: 0,
    }];
  }

  /** Signal that fires when this server stops being active. */
  get stopSignal(): AbortSignal {
    return this.#stop?.signal ?? AbortSignal.abort();
  }

  onSeal(listener: () => void): void {
    this.#sealListeners.push(listener);
  }

  async initialized(): Promise<boolean> {
    return this.options.ha?.joining === true || this.barrier.initialized();
  }

  /** Creates the keys and the first root token, then leaves the server sealed. */
  async initialize(request: InitRequest): Promise<InitResult> {
    return this.#lifecycle.run(async () => {
      if (await this.initialized()) throw badRequest("Vault is already initialized");
      const auto = this.seal.auto !== undefined;
      if (!auto) checkShares(request.shares, request.threshold);
      const recoveryShares = request.recoveryShares ?? 5;
      const recoveryThreshold = request.recoveryThreshold ?? 3;
      if (auto) checkShares(recoveryShares, recoveryThreshold);
      const rootKey = randomBytes(32);
      let keys: Buffer[] = [];
      let recoveryKeys: Buffer[] = [];
      if (auto) {
        const recovery = makeShares(recoveryShares, recoveryThreshold);
        recoveryKeys = recovery.shares;
        await this.seal.write(await this.seal.autoOps(rootKey, { key: recovery.key, config: { type: "shamir", secret_shares: recoveryShares, secret_threshold: recoveryThreshold } }));
      } else {
        const unseal = makeShares(request.shares, request.threshold);
        keys = unseal.shares;
        await this.seal.write(this.seal.shamirOps(rootKey, unseal.key, { type: "shamir", secret_shares: request.shares, secret_threshold: request.threshold }));
      }
      await this.barrier.initialize(rootKey);
      await this.barrier.unseal(rootKey);
      let rootToken: string;
      try {
        const name = this.options.clusterName || `vault-cluster-${randomHex(4)}`;
        await this.systemStorage.putJson("cluster", { name, id: uuid() });
        await this.namespaces.load();
        await this.tokens.load(this.systemStorage);
        rootToken = (await this.createRootToken()).token;
      } finally {
        this.tokens.unload();
        this.namespaces.unload();
        this.barrier.seal();
      }
      this.log.info("security barrier initialized", { shares: request.shares, threshold: request.threshold });
      return { keys, recoveryKeys, rootToken };
    });
  }

  createRootToken(id?: string, path = "auth/token/root"): Promise<{ token: string; entry: TokenEntry }> {
    return this.tokens.create({ id, policies: ["root"], path, displayName: path === "auth/token/root" ? "root" : "token", ttl: 0, namespace: ROOT_NAMESPACE });
  }

  /** Makes a root token with a chosen id and ends the one it was made with. */
  async replaceRootToken(id: string, old: string): Promise<void> {
    const { entry } = await this.createRootToken(id, "auth/token/create");
    await this.leaseToken(entry, ROOT_NAMESPACE, this.mounts.get("root", "auth/token/")!, { renewable: false }, 0);
    const previous = await this.tokens.lookup(old);
    if (previous) await this.tokens.revoke(previous.hash);
  }

  get unsealProgress(): { progress: number; nonce: string } {
    return { progress: this.#shares.progress, nonce: this.#shares.progress > 0 ? this.#shares.nonce : "" };
  }

  resetUnseal(): void {
    this.#shares.reset();
    this.#shares = new ShareCollector();
  }

  /** Takes one unseal key share. Returns true once the server is unsealed. */
  async submitShare(share: Buffer): Promise<boolean> {
    if (!(await this.initialized())) throw badRequest("Vault is not initialized");
    if (share.length < 16) throw badRequest("invalid key: key is shorter than minimum 16 bytes");
    if (share.length > 33) throw badRequest("invalid key: key is longer than maximum 33 bytes");
    return this.#lifecycle.run(async () => {
      if (!this.sealed) return true;
      if (this.seal.auto) throw badRequest("this server unseals itself; shares are not used");
      const config = await this.seal.config();
      if (!config) throw badRequest("Vault is not initialized");
      let key: Buffer | undefined;
      try {
        key = this.#shares.add(share, config.secret_threshold);
      } catch (error) {
        this.resetUnseal();
        throw badRequest(`invalid key: ${errorMessage(error)}`);
      }
      if (!key) return false;
      this.resetUnseal();
      if (this.options.ha?.joining) await this.options.ha.completeJoin!(this.seal, key);
      const rootKey = await this.seal.openWithKey(key);
      key.fill(0);
      await this.#unseal(rootKey);
      return true;
    });
  }

  /** Unseals with the automatic seal. */
  async autoUnseal(): Promise<void> {
    await this.#lifecycle.run(async () => {
      if (!this.sealed || !(await this.initialized())) return;
      if (this.options.ha?.joining) await this.options.ha.completeJoin!(this.seal, undefined);
      await this.#unseal(await this.seal.openWithAuto());
    });
  }

  async #unseal(rootKey: Buffer): Promise<void> {
    if (this.options.ha?.removed) throw badRequest("node was removed from a HA cluster");
    await this.barrier.unseal(rootKey);
    this.#cluster = await this.systemStorage.getJson<{ name: string; id: string }>("cluster");
    this.#state = "standby";
    try {
      if (this.options.ha) {
        await this.options.ha.start({
          active: () => this.#activate(), standby: () => this.#deactivate(), reload: () => this.#reload(), storage: () => this.systemStorage, activeTime: () => this.#activeTime,
          seal: (reason) => {
            this.log.error("this server seals itself", { reason });
            void this.sealNow();
          },
        });
      } else await this.#activate();
    } catch (error) {
      this.log.error("could not start after unsealing", { error: errorMessage(error) });
      await this.#shutDown();
      throw error;
    }
    this.log.info("vault is unsealed");
  }

  /** Reads the keys again after the storage got new content. */
  async #reload(): Promise<boolean> {
    try {
      this.barrier.purgeCache();
      await this.barrier.reloadKeyring();
      this.#cluster = await this.systemStorage.getJson<{ name: string; id: string }>("cluster");
      return true;
    } catch (error) {
      this.log.warn("the keys in memory don't fit the new data", { error: errorMessage(error) });
      return false;
    }
  }

  async #activate(): Promise<void> {
    if (this.#state === "active") return;
    this.barrier.purgeCache();
    await this.barrier.reloadKeyring();
    const stop = (this.#stop = new AbortController());
    this.#cluster = await this.systemStorage.getJson<{ name: string; id: string }>("cluster");
    await this.audit.load(this.systemStorage);
    await this.quotas.load(this.systemStorage);
    this.cors = (await this.systemStorage.getJson<CorsConfig>("cors")) ?? NO_CORS;
    const namespaces = await this.namespaces.load();
    await this.tokens.load(this.systemStorage);
    this.leases.start();
    for (const namespace of namespaces) await this.#openNamespace(namespace);
    await this.#noteVersion();
    this.leases.loaded = true;
    this.#activeTime = nowRfc3339();
    this.#state = "active";
    this.namespaces.resumeDeletions();
    void this.#housekeeping(stop.signal);
    this.log.info("post-unseal setup complete");
  }

  async #openNamespace(namespace: NamespaceRecord): Promise<void> {
    await this.policies.load(namespace.id);
    await this.mounts.load(namespace);
    await this.identity.load(namespace);
    await this.leases.load(namespace.id);
  }

  async #clearNamespace(namespace: NamespaceRecord): Promise<void> {
    for (const lease of this.leases.withPrefix(namespace.id, "")) {
      if (lease.auth) await this.tokens.revoke(lease.auth.tokenHash);
      else await this.leases.revoke(lease.id, { force: true });
    }
    for (const mount of this.mounts.list(namespace.id)) await this.mounts.unmount(namespace, mount.record.table, mount.record.path, { system: true });
    await this.mounts.unload(namespace.id);
    this.identity.unload(namespace.id);
    this.policies.unload(namespace.id);
  }

  async #deactivate(): Promise<void> {
    if (this.#state === "active") this.#state = "standby";
    this.#stop?.abort();
    // What still runs belongs to the past and must not write into a later time as the active server.
    this.barrier.endPhase();
    this.leases.stop();
    await this.mounts.unload();
    this.identity.unload();
    this.policies.unload();
    this.tokens.unload();
    this.quotas.unload();
    await this.audit.unload();
    this.namespaces.unload();
    this.#aclCache.clear();
    this.#pendingLogins.clear();
    this.#failedLogins.clear();
    this.#wrappingJwt.unload();
    this.#activeTime = "";
    this.barrier.purgeCache();
  }

  async #shutDown(): Promise<void> {
    this.#state = "sealed";
    await this.options.ha?.stop();
    await this.#deactivate();
    this.#state = "sealed";
    this.barrier.seal();
    this.resetUnseal();
    for (const listener of this.#sealListeners) listener();
  }

  /** Forgets all keys. Nothing works until the server is unsealed again. */
  async sealNow(): Promise<void> {
    await this.#lifecycle.run(async () => {
      if (this.sealed) return;
      await this.#shutDown();
      this.log.info("vault is sealed");
    });
  }

  async close(): Promise<void> {
    await this.sealNow();
    await this.options.physical.close();
  }

  async #noteVersion(): Promise<void> {
    const history = (await this.systemStorage.getJson<Record<string, unknown>[]>("versions")) ?? [];
    if (history.at(-1)?.["version"] === VAULT_VERSION) return;
    history.push({ version: VAULT_VERSION, timestamp_installed: `${new Date().toISOString().slice(0, 19)}Z`, previous_version: history.at(-1)?.["version"] ?? null });
    await this.systemStorage.putJson("versions", history);
  }

  async #housekeeping(stop: AbortSignal): Promise<void> {
    while (!stop.aborted) {
      await sleep(60 * SECOND, stop);
      if (stop.aborted) return;
      try {
        if (await this.barrier.maintain()) this.log.info("encryption key was rotated", { term: this.barrier.activeKey.term });
        const now = Date.now();
        for (const [id, login] of this.#pendingLogins) if (login.expires < now) this.#pendingLogins.delete(id);
        for (const [key, failed] of this.#failedLogins) if (failed.lockedUntil < now && now - failed.at > 3_600_000) this.#failedLogins.delete(key);
        await this.mounts.periodic(stop);
      } catch (error) {
        if (!stop.aborted) this.log.warn("housekeeping failed", { error: errorMessage(error) });
      }
    }
  }

  // ---- Helpers for engines ------------------------------------------------------------------------------------

  #systemView(namespace: NamespaceRecord, record: () => MountRecord): SystemView {
    return {
      defaultTtl: () => this.mountTtl(record()).default,
      maxTtl: () => this.mountTtl(record()).max,
      generatePassword: async (name) => {
        if (!name) return generatePassword(DEFAULT_PASSWORD_POLICY);
        const stored = await this.namespaces.storage(namespace.id)?.view("sys/policy/password/").get(name);
        if (!stored) throw badRequest(multiError("policy does not exist"));
        return generatePassword(parsePasswordPolicy(stored.toString()));
      },
      templateIdentity: (entityId) => this.identity.template(entityId),
      version: VAULT_VERSION,
      clusterId: () => this.#cluster?.id ?? "",
      apiAddress: () => this.options.apiAddress ?? "",
      namespace,
      mountByAccessor: (accessor) => {
        const mount = this.mounts.byAccessor(accessor);
        return mount?.namespace.id === namespace.id ? mount.record : undefined;
      },
      revokeLeases: (prefix) => this.leases.revokePrefix(namespace.id, mountPoint(record()) + prefix),
    };
  }

  /** Effective lease limits of a mount in seconds. */
  mountTtl(record: MountRecord): { default: number; max: number } {
    const max = record.config.max_lease_ttl || this.maxTtl;
    return { default: Math.min(record.config.default_lease_ttl || this.defaultTtl, max), max };
  }

  // ---- Rights -------------------------------------------------------------------------------------------------

  /** Policy names of a token together with those its identity adds, by namespace id. */
  policiesOf(entry: TokenEntry): Map<string, string[]> {
    const all = new Map<string, string[]>([[entry.namespaceId, [...entry.policies]]]);
    if (entry.entityId && !entry.noIdentityPolicies) {
      for (const [namespaceId, names] of this.identity.policies(entry.entityId)) {
        const have = all.get(namespaceId) ?? [];
        for (const name of names) if (name !== "root" && !have.includes(name)) have.push(name);
        all.set(namespaceId, have);
      }
    }
    return all;
  }

  aclOf(entry: TokenEntry): Acl {
    const names = this.policiesOf(entry);
    // Names may hold any character, so the parts have to stay apart.
    const key = JSON.stringify([this.policies.epoch, this.identity.epoch, entry.entityId, [...names], entry.inlinePolicy ?? ""]);
    let acl = this.#aclCache.get(key);
    if (!acl) {
      const list: NamespacedPolicy[] = [];
      for (const [namespaceId, policies] of names) {
        const namespace = this.namespaces.byId(namespaceId);
        if (!namespace) continue;
        for (const name of policies) {
          const policy = name === WRAPPING_POLICY ? undefined : this.policies.get(namespaceId, name);
          if (policy) list.push({ policy, namespacePath: namespace.path });
          else if (name === "root") list.push({ policy: { name: "root", raw: "", rules: [], templated: false }, namespacePath: namespace.path });
        }
      }
      const home = this.namespaces.byId(entry.namespaceId);
      if (entry.inlinePolicy && home) list.push({ policy: parsePolicy("inline policy", entry.inlinePolicy), namespacePath: home.path });
      acl = new Acl(list, entry.entityId ? this.identity.template(entry.entityId) : undefined, this.options.denySlashInTemplates);
      this.#aclCache.set(key, acl);
    }
    return acl;
  }

  /** Checks that an address is inside one of the given networks. */
  addressAllowed(address: string | undefined, cidrs: readonly string[]): boolean {
    if (cidrs.length === 0) return true;
    if (!address) return false;
    const key = cidrs.join(",");
    let list = this.#cidrs.get(key);
    if (!list) {
      list = new BlockList();
      for (const cidr of cidrs) {
        const [ip, bits] = cidr.split("/") as [string, string | undefined];
        const family = isIPv6(ip) ? "ipv6" : "ipv4";
        list.addSubnet(ip, bits === undefined ? (family === "ipv6" ? 128 : 32) : Number(bits), family);
      }
      this.#cidrs.set(key, list);
    }
    const plain = address.replace(/^::ffff:(?=\d+\.)/, "");
    return list.check(plain, isIPv6(plain) ? "ipv6" : "ipv4");
  }

  /** Finds the token of a request and checks everything that does not depend on the path. */
  async authenticate(token: string, namespace: NamespaceRecord, address: string | undefined): Promise<TokenEntry> {
    if (!token) throw new LogicalError(403, "permission denied");
    const entry = await this.tokens.lookup(token);
    if (!entry || entry.numUses < 0) throw permissionDenied("invalid token");
    if (!this.addressAllowed(address, entry.boundCidrs)) throw permissionDenied();
    const home = this.namespaces.byId(entry.namespaceId);
    if (!home || !NamespaceManager.contains(home, namespace)) {
      // A group of the target namespace may still give rights to this identity.
      if (!home || !entry.entityId || !this.identity.policies(entry.entityId).has(namespace.id)) throw permissionDenied();
    }
    if (entry.entityId) {
      const entity = this.identity.entity(entry.entityId);
      if (!entity || entity.disabled) throw new LogicalError(403, "permission denied");
    }
    return entry;
  }

  /** Lets a caller through to an endpoint that is served outside of `handle`. */
  async authorize(request: IncomingRequest, operation: Operation, sudo: boolean): Promise<TokenEntry> {
    if (!this.active) throw new LogicalError(503, "Vault is sealed");
    return this.#followed(request, (trail) => this.#authorize(request, operation, sudo, trail));
  }

  async #authorize(request: IncomingRequest, operation: Operation, sudo: boolean, trail: Trail): Promise<TokenEntry> {
    trail.operation = operation;
    const { namespace, path } = this.namespaces.resolve(request.namespace, request.path);
    Object.assign(trail, { namespace, path });
    const entry = trail.entry = await this.authenticate(request.token, namespace, request.connection?.remoteAddress);
    const result = this.aclOf(entry).check({ operation, path: namespace.path + path, data: request.data });
    const allowed = namespace.id === "root" && result.allowed && (!sudo || result.sudo);
    await this.#auditRequest(request, operation, namespace, undefined, path, entry, allowed ? undefined : "permission denied");
    if (!allowed) throw permissionDenied();
    const used = await this.tokens.use(entry);
    if (!used) throw permissionDenied("invalid token");
    if (used.numUses < 0) await this.#endToken(used.hash);
    return used;
  }

  // ---- Requests -----------------------------------------------------------------------------------------------

  /** Takes a request the whole way: rights, audit, engine, leases and wrapping. */
  async handle(request: IncomingRequest): Promise<CoreResponse> {
    if (!this.active) throw new LogicalError(503, "Vault is sealed");
    parseMfaHeader(request.headers["x-vault-mfa"]);
    return this.#followed(request, (trail) => this.#dispatch(request, trail));
  }

  /** Makes sure that a request that ends early, at a wrong token for example, still gets both of its lines in the audit log. */
  async #followed<T>(request: IncomingRequest, work: (trail: Trail) => Promise<T>): Promise<T> {
    const trail: Trail = { request: false, response: false, namespace: this.namespaces.byId("root")!, path: request.path, operation: request.operation, mount: undefined, entry: undefined };
    this.#trails.set(request, trail);
    try {
      return await work(trail);
    } catch (error) {
      const { namespace, path, operation, mount, entry } = trail;
      if (!trail.request) await this.#auditRequest(request, operation, namespace, mount, path, entry, error instanceof LogicalError && error.status === 404 ? undefined : errorMessage(error));
      if (!trail.response) await this.#auditResponse(request, operation, namespace, mount, path, entry, undefined, error);
      throw error;
    }
  }

  async #dispatch(request: IncomingRequest, trail: Trail): Promise<CoreResponse> {
    const resolved = this.namespaces.resolve(request.namespace, request.path);
    const namespace = await this.#ownNamespace(request, resolved);
    // A list is about a folder, whether or not the client wrote the slash.
    const listing = request.operation === "list" || request.operation === "scan";
    const plain = listing && !resolved.path.endsWith("/") ? `${resolved.path}/` : resolved.path;
    // "Admin" and "admin" are the same policy, so rules about one hold for the other.
    const path = POLICY_PATH.test(plain) ? plain.toLowerCase() : plain;
    Object.assign(trail, { namespace, path });
    if (namespace.tainted) throw new LogicalError(404, "namespace not found");
    this.#checkLocked(namespace, path);
    if ((request.operation === "update" || request.operation === "patch") && path.endsWith("/")) throw badRequest("cannot write to a path ending in '/'");
    if (TAKES_TOKEN.test(path) && request.data["token"] !== undefined && typeof request.data["token"] !== "string") throw new LogicalError(403, "invalid token");
    if (path === "sys/wrapping/unwrap" || path === "sys/wrapping/lookup" || path === "sys/wrapping/rewrap") return this.#handleWrapping(request, namespace, path);

    const mount = this.mounts.route(namespace.id, path);
    const relative = mount ? relativePath(mount, path) : "";
    trail.mount = mount;
    const open = mount !== undefined && !mount.record.tainted && (mount.router.isUnauthenticated(relative) || incomingTrusted(request, mount)) && request.operation !== "help";
    if (open) return this.#handleOpen(request, namespace, mount, path, relative);
    try {
      const answer = await this.#handleWithToken(request, namespace, mount, path, relative, trail);
      if (path === plain || request.operation !== "update") return answer;
      const warnings = [`policy name was converted to ${path.replace(/^sys\/(?:policies\/acl|policy)\//, "")}`, ...(answer.response?.warnings ?? [])];
      return { ...answer, response: { ...answer.response, warnings } };
    } catch (error) {
      const response = error instanceof LogicalError && error.status === 403 ? mount?.router.backend.denied?.(relative) : undefined;
      if (!response) throw error;
      return { response, leaseId: "", leaseDuration: 0, renewable: false, auth: undefined, wrapInfo: undefined, mountType: "", flatten: false };
    }
  }

  /** What a token does to itself happens in its own namespace, wherever the request points. */
  async #ownNamespace(request: IncomingRequest, { namespace, path }: { namespace: NamespaceRecord; path: string }): Promise<NamespaceRecord> {
    if (!SELF_SERVICE.test(path) || this.namespaces.ids().length === 1) return namespace;
    const entry = await this.tokens.lookup(request.token);
    return (entry && this.namespaces.byId(entry.namespaceId)) ?? namespace;
  }

  #checkLocked(namespace: NamespaceRecord, path: string): void {
    if (namespace.id === "root") return;
    for (const candidate of this.namespaces.all()) {
      if (!candidate.locked || !namespace.path.startsWith(candidate.path)) continue;
      if (candidate.id === namespace.id && path.startsWith("sys/namespaces/api-lock/unlock")) continue;
      throw new LogicalError(503, `API access to this namespace has been locked by an administrator - ${quote(candidate.path)} must be unlocked to gain access.`);
    }
  }

  /** True for paths whose body goes to the engine as it is. */
  takesBinary(request: IncomingRequest): boolean {
    try {
      const { namespace, path } = this.namespaces.resolve(request.namespace, request.path);
      const mount = this.mounts.route(namespace.id, path);
      return mount !== undefined && mount.router.isBinary(relativePath(mount, path));
    } catch {
      return false;
    }
  }

  /** Rate limits. Runs before anything costly. */
  async quota(request: IncomingRequest): Promise<QuotaCheck> {
    if (!this.active || !this.quotas.active) return { allowed: true };
    let resolved: { namespace: NamespaceRecord; path: string };
    try {
      resolved = this.namespaces.resolve(request.namespace, request.path);
    } catch {
      return { allowed: true };
    }
    const mount = this.mounts.route(resolved.namespace.id, resolved.path);
    const role = mount?.record.table === "auth" && this.quotas.hasRoleQuotas() ? await this.#roleOfLogin(request, resolved.namespace, mount, resolved.path) : "";
    return this.quotas.check({
      namespacePath: resolved.namespace.path, mount: mount ? mountPoint(mount.record) : "", path: resolved.path, role,
      address: request.connection?.remoteAddress ?? "", entityId: "",
    });
  }

  /** The role a login is for, or "" for other requests. */
  async #roleOfLogin(incoming: IncomingRequest, namespace: NamespaceRecord, mount: Mount, path: string): Promise<string> {
    const relative = path.slice(mountPoint(mount.record).length);
    const answer = await mount.router.handle(this.#request(incoming, namespace, mount, relative, "resolve-role", undefined)).catch(() => undefined);
    const role = answer?.data?.["role"];
    return typeof role === "string" ? role : "";
  }

  #request(incoming: IncomingRequest, namespace: NamespaceRecord, mount: Mount, relative: string, operation: Operation, entry: TokenEntry | undefined, extra: Partial<Request> = {}): Request {
    const headers: Record<string, string | string[] | undefined> = {};
    const pass = (name: string): void => {
      if (incoming.headers[name] !== undefined) headers[name] = incoming.headers[name];
    };
    ALWAYS_PASSED.forEach(pass);
    mount.record.config.passthrough_request_headers?.forEach((name) => pass(name.toLowerCase()));
    mount.router.backend.headersPassed?.forEach(pass);
    return {
      id: incoming.id, operation, path: relative, mountPoint: mountPoint(mount.record), mountType: mount.record.type, mountAccessor: mount.record.accessor,
      data: incoming.data, storage: mount.storage, headers, connection: incoming.connection, clientToken: entry || mount.record.type === "system" ? incoming.token || undefined : undefined,
      clientTokenAccessor: entry?.accessor, displayName: entry?.displayName ?? "", entityId: entry?.entityId ?? "", clientId: entry ? this.clientId(entry) : "", namespace, rawBody: incoming.rawBody, bodyStream: incoming.bodyStream, query: incoming.query,
      unauthenticated: entry === undefined, wrapped: (incoming.wrapTtl ?? 0) > 0, mountTtl: this.mountTtl(mount.record), ...extra,
    };
  }

  async #handleWithToken(incoming: IncomingRequest, namespace: NamespaceRecord, mount: Mount | undefined, path: string, relative: string, trail: Trail): Promise<CoreResponse> {
    const entry = trail.entry = await this.authenticate(incoming.token, namespace, incoming.connection?.remoteAddress);
    const flying = this.inFlight.get(incoming.id);
    if (flying) flying.client_id = this.clientId(entry);
    const wrapping = entry.policies.length === 1 && entry.policies[0] === WRAPPING_POLICY;
    if (wrapping && path !== "cubbyhole/response") throw permissionDenied();
    if (!mount || mount.record.tainted) {
      const counted = await this.tokens.use(entry);
      if (!counted) throw permissionDenied("invalid token");
      if (counted.numUses < 0) await this.#endToken(counted.hash);
      // Only somebody who may use the path learns that nothing is there.
      if (!this.aclOf(entry).check({ operation: incoming.operation === "help" ? "read" : incoming.operation, path: namespace.path + path, data: incoming.data }).allowed) throw permissionDenied();
      throw new LogicalError(404, `no handler for route ${quote(path)}. route entry not found.`);
    }
    let operation: Operation = incoming.operation;
    if (operation === "update") operation = await mount.router.writeOperation(this.#request(incoming, namespace, mount, relative, "update", entry));
    const wrapTtl = incoming.wrapTtl;
    let rights: AclResult = { allowed: true, sudo: false, root: false, paginationLimit: 0 };
    let denied = false;
    if (!wrapping) {
      // A write to the bare path of a mount counts as one to its top folder.
      const writing = operation === "create" || operation === "update";
      rights = this.aclOf(entry).check({ operation, path: namespace.path + path + (writing && relative === "" && !path.endsWith("/") ? "/" : ""), data: incoming.data, wrapTtl });
      denied = !rights.allowed || (mount.router.needsSudo(relative) && !rights.sudo && operation !== "help");
    }
    const misplaced = !denied && namespace.id !== "root" && mount.record.type === "system" && isRootOnly(relative);
    // Refused requests count as well.
    const used = await this.tokens.use(entry);
    if (!used) throw permissionDenied("invalid token");
    const last = used.numUses < 0;
    try {
      await this.#auditRequest(incoming, operation, namespace, mount, path, used, denied ? multiError("permission denied") : misplaced ? NOT_HERE : undefined);
      if (denied) throw permissionDenied();
      if (misplaced) throw badRequest(NOT_HERE);
      if ((operation === "list" || operation === "scan") && (rights.paginationLimit > 0 || /^max$/i.test(String(incoming.data["limit"])))) incoming.data = { ...incoming.data, limit: rights.paginationLimit };
      const request = this.#request(incoming, namespace, mount, relative, operation, used);
      return await this.#run(incoming, request, namespace, mount, path, used, operation, last);
    } finally {
      if (last) await this.#endToken(used.hash);
    }
  }

  async #endToken(hash: string): Promise<void> {
    try {
      await this.tokens.revoke(hash);
    } catch (error) {
      this.log.warn("a used up token could not be revoked", { error: errorMessage(error) });
    }
  }

  /** Runs the engine, then turns secrets into leases, wraps the answer and writes the second audit line. */
  async #run(incoming: IncomingRequest, request: Request, namespace: NamespaceRecord, mount: Mount, path: string, entry: TokenEntry | undefined, operation: Operation, lastUse: boolean): Promise<CoreResponse> {
    const result: CoreResponse = { response: undefined, leaseId: "", leaseDuration: 0, renewable: false, auth: undefined, wrapInfo: undefined, mountType: mount.record.type, flatten: mount.record.type === "system" && FLAT.test(request.path) };
    try {
      const response = operation === "help" ? helpAnswer(mount, request.path) : await mount.router.handle(request);
      result.response = response;
      if (response?.plainMount || (response?.status === 202 && !response.data) || (!entry && mount.record.type !== "system")) result.mountType = "";
      if (response?.secret && entry) {
        if (lastUse) {
          // The lease would end with the token right away, so handing the secret out would only mislead.
          const spare = await this.#registerSecret(response.secret, namespace, mount, path, entry);
          await this.leases.revoke(spare.id);
          throw badRequest("Secret cannot be returned; token had one use left, so leased credentials were immediately revoked.");
        }
        const lease = await this.#registerSecret(response.secret, namespace, mount, path, entry);
        result.leaseId = lease.id;
        result.leaseDuration = lease.ttl;
        result.renewable = lease.renewable;
      } else if (response?.lease) {
        result.leaseId = response.lease.id;
        result.leaseDuration = response.lease.duration;
        result.renewable = response.lease.renewable;
      } else if (response?.leaseDuration) result.leaseDuration = response.leaseDuration;
      if (response?.auth) {
        if (response.auth.clientToken === undefined && response.auth.mfaRequirement === undefined) await this.#completeLogin(response.auth, response, incoming, namespace, mount, path);
        result.auth = response.auth;
      }
      if (incoming.wrapTtl !== undefined && incoming.wrapTtl > 0 && response && !response.raw) {
        result.wrapInfo = await this.#wrap(result, incoming, namespace, path);
      }
    } catch (error) {
      await this.#auditResponse(incoming, operation, namespace, mount, path, entry, result, error);
      throw error;
    }
    await this.#auditResponse(incoming, operation, namespace, mount, path, entry, result, undefined);
    return result;
  }

  async #registerSecret(secret: NonNullable<Response["secret"]>, namespace: NamespaceRecord, mount: Mount, path: string, entry: TokenEntry): Promise<Lease> {
    const limits = this.mountTtl(mount.record);
    const { ttl } = effectiveTtl({ ttl: secret.ttl ?? 0, maxTtl: secret.maxTtl ?? 0, period: 0, explicitMaxTtl: 0, mountDefault: limits.default, mountMax: limits.max, age: 0 });
    const lease = {
      namespaceId: namespace.id, path, mountAccessor: mount.record.accessor, ttl, maxTtl: secret.maxTtl ?? 0, renewable: secret.renewable ?? true,
      tokenHash: entry.hash || entry.parent, secret: { type: secret.type, internalData: secret.internalData },
    };
    try {
      return await this.leases.register(lease);
    } catch (error) {
      // Nobody will ever revoke a secret without a lease, so take it back now.
      const now = Date.now();
      await this.#revokeLease({ ...lease, id: "", issueTime: now, issueTimeText: "", expireTime: 0, expireTimeText: "", lastRenewal: undefined }).catch((problem: unknown) => {
        this.log.error("a secret without a lease could not be revoked", { path, error: errorMessage(problem) });
      });
      throw error;
    }
  }

  // ---- Logins -------------------------------------------------------------------------------------------------

  /** Paths without a token. Their errors come without the "1 error occurred" around them. */
  async #handleOpen(incoming: IncomingRequest, namespace: NamespaceRecord, mount: Mount, path: string, relative: string): Promise<CoreResponse> {
    try {
      return await this.#runOpen(incoming, namespace, mount, path, relative);
    } catch (error) {
      const bare = error instanceof LogicalError && error.errors.length === 1 ? /^1 error occurred:\n\t\* ([^]*)\n\n$/.exec(error.errors[0]!) : null;
      throw bare ? new LogicalError((error as LogicalError).status, bare[1]!, (error as LogicalError).data) : error;
    }
  }

  async #runOpen(incoming: IncomingRequest, namespace: NamespaceRecord, mount: Mount, path: string, relative: string): Promise<CoreResponse> {
    let operation: Operation = incoming.operation;
    if (operation === "update") operation = await mount.router.writeOperation(this.#request(incoming, namespace, mount, relative, "update", undefined));
    await this.#auditRequest(incoming, operation, namespace, mount, path, undefined, undefined);
    const request = this.#request(incoming, namespace, mount, relative, operation, undefined);
    const login = mount.record.table === "auth";
    const lock = login && LOCKABLE.has(mount.record.type) && !this.#lockout(mount).disabled ? await this.#lockKey(request, namespace, mount) : undefined;
    if (lock && (this.#failedLogins.get(lock)?.lockedUntil ?? 0) > Date.now()) throw new LogicalError(403, "permission denied");
    let result: CoreResponse;
    try {
      result = await this.#run(incoming, request, namespace, mount, path, undefined, operation, false);
    } catch (error) {
      if (lock && error instanceof LogicalError && (error.status === 400 || error.status === 403) && error.data?.["invalidCredentials"]) this.#noteFailure(lock, namespace, mount, lock.split("\0")[2]!);
      throw error;
    }
    if (lock) this.#failedLogins.delete(lock);
    return result;
  }

  #lockout(mount: Mount): UserLockout {
    const base = this.options.userLockout?.[mount.record.type] ?? this.options.userLockout?.["all"] ?? { threshold: 5, duration: 900, counterReset: 900, disabled: false };
    const own = mount.record.config.user_lockout_config;
    return {
      threshold: own?.user_lockout_threshold || base.threshold, duration: own?.user_lockout_duration || base.duration,
      counterReset: own?.user_lockout_counter_reset_duration || base.counterReset, disabled: own?.user_lockout_disable ?? base.disabled,
    };
  }

  async #lockKey(request: Request, namespace: NamespaceRecord, mount: Mount): Promise<string> {
    const answer = await mount.router.handle({ ...request, operation: "alias-lookahead" }).catch(() => undefined);
    const alias = answer?.auth?.alias?.name;
    if (!alias) throw new LogicalError(500, "failed to determine alias name from login request");
    return failureKey(namespace.id, mount.record.accessor, alias);
  }

  #noteFailure(key: string, namespace: NamespaceRecord, mount: Mount, alias: string): void {
    const rules = this.#lockout(mount);
    const now = Date.now();
    let failed = this.#failedLogins.get(key);
    if (!failed || now - failed.at > rules.counterReset * SECOND || (failed.lockedUntil > 0 && failed.lockedUntil <= now)) failed = { count: 0, at: now, lockedUntil: 0, info: { namespace, accessor: mount.record.accessor, alias } };
    failed.count++;
    failed.at = now;
    if (failed.count >= rules.threshold) failed.lockedUntil = now + rules.duration * SECOND;
    this.#failedLogins.delete(key);
    this.#failedLogins.set(key, failed);
    // Anybody can try names, so there is a limit to what is remembered. The oldest go first.
    if (this.#failedLogins.size > MAX_FAILED_LOGINS) this.#failedLogins.delete(this.#failedLogins.keys().next().value!);
  }

  lockedUsers(): { namespace: NamespaceRecord; accessor: string; alias: string }[] {
    const now = Date.now();
    return [...this.#failedLogins.values()].filter((f) => f.lockedUntil > now).map((f) => f.info);
  }

  unlockUser(namespaceId: string, accessor: string, alias: string): void {
    this.#failedLogins.delete(failureKey(namespaceId, accessor, alias));
  }

  async #completeLogin(auth: Auth, response: Response, incoming: IncomingRequest, namespace: NamespaceRecord, mount: Mount, path: string): Promise<void> {
    const accessor = mount.record.accessor;
    if (auth.alias) {
      if (!auth.alias.name) throw badRequest("missing name in alias");
      const alias = { ...auth.alias, mountAccessor: accessor, mountType: mount.record.type };
      const groups = (auth.groupAliases ?? []).map((g) => ({ ...g, mountAccessor: accessor, mountType: mount.record.type }));
      const identity = await this.identity.login(namespace, mount.record, alias, groups);
      if (identity.disabled) throw new LogicalError(403, "permission denied");
      auth.alias = alias;
      auth.entityId = identity.entityId;
      const login = { namespace, mount: mount.record, entityId: identity.entityId };
      const requirement = this.identity.mfaRequirement(login);
      if (requirement) {
        if (incoming.headers["x-vault-mfa"]) {
          await this.identity.validateMfa(login, requirement, parseMfaHeader(incoming.headers["x-vault-mfa"]), incoming.connection).catch(() => {
            this.log.info("a login failed at its second factor", { mount: mount.record.path });
            throw new LogicalError(403, "permission denied");
          });
        } else {
          this.#pendingLogins.set(requirement.mfa_request_id, { auth: { ...auth }, mount, path, requirement, expires: Date.now() + 300 * SECOND });
          if (this.#pendingLogins.size > MAX_PENDING_LOGINS) this.#pendingLogins.delete(this.#pendingLogins.keys().next().value!);
          response.auth = { mfaRequirement: requirement };
          (response.warnings ??= []).push("A login request was issued that is subject to MFA validation. Please make sure to validate the login by sending another request to mfa/validate endpoint.");
          return;
        }
      } else if (incoming.headers["x-vault-mfa"]) (response.warnings ??= []).push("Found MFA header but failed to find MFA Enforcement Config");
    }
    await this.issueLoginToken(auth, response, namespace, mount, path);
  }

  /** Finishes a login that waits for its second factor. */
  async validateLogin(namespace: NamespaceRecord, requestId: string, payload: Record<string, string[]>, connection: IncomingRequest["connection"]): Promise<Response> {
    const pending = this.#pendingLogins.get(requestId);
    if (!pending || pending.expires < Date.now() || pending.mount.namespace.id !== namespace.id || !this.mounts.byAccessor(pending.mount.record.accessor)) throw badRequest("invalid request ID");
    await this.identity.validateMfa({ namespace, mount: pending.mount.record, entityId: pending.auth.entityId ?? "" }, pending.requirement, payload, connection);
    // Of two requests that got this far, only the first one gets a token.
    if (!this.#pendingLogins.delete(requestId)) throw badRequest("invalid request ID");
    const response: Response = { auth: pending.auth, plainMount: true };
    await this.issueLoginToken(pending.auth, response, namespace, pending.mount, pending.path);
    return response;
  }

  /** Makes the token for a login and fills in what the client gets to see. */
  async issueLoginToken(auth: Auth, response: Response, namespace: NamespaceRecord, mount: Mount, path: string): Promise<void> {
    const policies = cleanPolicies(auth.policies ?? [], !auth.noDefaultPolicy);
    if (policies.includes("root")) throw badRequest("auth methods cannot create root tokens");
    const limits = this.mountTtl(mount.record);
    const { ttl, warnings } = effectiveTtl({ ttl: auth.ttl ?? 0, maxTtl: auth.maxTtl ?? 0, period: auth.period ?? 0, explicitMaxTtl: auth.explicitMaxTtl ?? 0, mountDefault: limits.default, mountMax: limits.max, age: 0 });
    if (warnings.length > 0) response.warnings = [...warnings, ...(response.warnings ?? [])];
    const type = tokenKind(auth.tokenType, mount.record.config.token_type);
    const prefix = mount.record.path.slice(0, -1).replaceAll("/", "-");
    const { token, entry } = await this.tokens.create({
      policies, path, meta: auth.metadata, displayName: auth.displayName ? `${prefix}-${auth.displayName}` : prefix, numUses: auth.numUses ?? 0, ttl,
      explicitMaxTtl: auth.explicitMaxTtl ?? 0, period: auth.period ?? 0, type, entityId: auth.entityId ?? "", boundCidrs: auth.boundCidrs ?? [], namespace,
    });
    await this.leaseToken(entry, namespace, mount, auth, ttl);
    this.describeAuth(auth, entry, token, ttl);
  }

  /** Puts a new token on the clock. If that fails the token goes away again. */
  async leaseToken(entry: TokenEntry, namespace: NamespaceRecord, mount: Mount, auth: Auth, ttl: number): Promise<void> {
    if (entry.type === "batch") return;
    try {
      await this.leases.register({
        namespaceId: namespace.id, path: entry.path, mountAccessor: mount.record.accessor, ttl, maxTtl: auth.maxTtl ?? 0, renewable: auth.renewable ?? true, tokenHash: "", idSuffix: entry.hash + (namespace.id === "root" ? "" : `.${namespace.id}`),
        auth: {
          tokenHash: entry.hash, internalData: auth.internalData ?? {}, displayName: auth.displayName ?? "", policies: auth.policies ?? [], tokenPolicies: entry.policies,
          metadata: auth.metadata, period: entry.period, explicitMaxTtl: entry.explicitMaxTtl, numUses: entry.numUses, entityId: entry.entityId, alias: auth.alias,
        },
      });
    } catch (error) {
      await this.tokens.revoke(entry.hash).catch(() => undefined);
      throw error;
    }
  }

  /** Fills the public part of an auth block from a token. */
  describeAuth(auth: Auth, entry: TokenEntry, token: string, ttl: number): void {
    const identity = (this.policiesOf({ ...entry, policies: [] }).get(entry.namespaceId) ?? []).sort();
    auth.clientToken = token;
    auth.accessor = entry.accessor;
    auth.tokenPolicies = entry.policies;
    auth.identityPolicies = identity;
    auth.policies = [...new Set([...entry.policies, ...identity])].sort();
    auth.metadata = entry.meta ?? undefined;
    auth.ttl = ttl;
    auth.entityId = entry.entityId;
    auth.tokenType = entry.type;
    auth.orphan = entry.parent === "";
    auth.numUses = Math.max(0, entry.numUses);
    auth.renewable = entry.type === "batch" ? false : (auth.renewable ?? true);
  }

  // ---- Leases -------------------------------------------------------------------------------------------------

  async #revokeLease(lease: Lease): Promise<void> {
    if (lease.auth) {
      await this.tokens.revoke(lease.auth.tokenHash);
      return;
    }
    const mount = this.mounts.byAccessor(lease.mountAccessor);
    if (!mount) throw new Error(`no mount left for lease ${lease.id}`);
    const type = mount.router.backend.secrets?.[lease.secret!.type];
    if (!type) throw new Error(`the engine does not know secrets of type ${lease.secret!.type}`);
    try {
      await type.revoke(this.#leaseRequest(lease, mount, "revoke"), { type: lease.secret!.type, internalData: lease.secret!.internalData, issueTime: lease.issueTime, ttl: lease.ttl, maxTtl: lease.maxTtl });
    } catch (error) {
      throw badRequest(`failed to revoke entry: resp: (*logical.Response)(nil) err: ${errorMessage(error)}`);
    }
  }

  #leaseRequest(lease: Lease, mount: Mount, operation: "renew" | "revoke", increment?: number, connection?: Connection): Request {
    const incoming: IncomingRequest = { id: uuid(), operation: "update", path: lease.path, namespace: "", token: "", data: {}, headers: {}, connection };
    return this.#request(incoming, mount.namespace, mount, relativePath(mount, lease.path), operation, undefined, { increment, entityId: lease.auth?.entityId ?? "" });
  }

  /** Extends a leased secret and returns its new state together with what the engine wants to say. */
  async renewLease(lease: Lease, increment: number): Promise<{ lease: Lease; response: Response | undefined }> {
    if (lease.auth) throw badRequest("lease is not renewable");
    if (!lease.renewable) throw badRequest("lease is not renewable");
    if (lease.expireTime > 0 && lease.expireTime <= Date.now()) throw badRequest("lease expired");
    const mount = this.mounts.byAccessor(lease.mountAccessor);
    if (!mount) throw badRequest("lease not found");
    const type = mount.router.backend.secrets?.[lease.secret!.type];
    let response: Response | undefined;
    try {
      response = (await type?.renew?.(this.#leaseRequest(lease, mount, "renew", increment), { type: lease.secret!.type, internalData: lease.secret!.internalData, issueTime: lease.issueTime, ttl: lease.ttl, maxTtl: lease.maxTtl })) ?? undefined;
    } catch (error) {
      throw badRequest(`failed to renew entry: resp: (*logical.Response)(nil) err: ${errorMessage(error)}`);
    }
    const limits = this.mountTtl(mount.record);
    const age = Math.floor((Date.now() - lease.issueTime) / SECOND);
    const { ttl, warnings } = effectiveTtl({ ttl: response?.secret?.ttl ?? 0, maxTtl: response?.secret?.maxTtl ?? lease.maxTtl, period: 0, explicitMaxTtl: 0, mountDefault: limits.default, mountMax: limits.max, age, increment });
    const next = await this.leases.extend(lease, ttl, (l) => {
      if (response?.secret) {
        l.secret = { type: l.secret!.type, internalData: response.secret.internalData };
        l.maxTtl = response.secret.maxTtl ?? l.maxTtl;
      }
    });
    return { lease: next, response: warnings.length > 0 || response ? { ...response, warnings: [...(response?.warnings ?? []), ...warnings] } : undefined };
  }

  /** Extends a token. Asks the login method first whether the login is still good. */
  async renewToken(entry: TokenEntry, increment: number, connection?: Connection): Promise<{ auth: Auth | undefined; warnings: string[] }> {
    if (entry.type === "batch") throw badRequest("batch tokens cannot be renewed");
    const lease = this.leases.forToken(entry.hash);
    if (!lease) {
      // A root token without an end has nothing to extend.
      if (entry.ttl === 0) throw badRequest("lease is not renewable");
      throw badRequest("lease not found");
    }
    if (!lease.renewable) throw badRequest("lease is not renewable");
    const mount = this.mounts.byAccessor(lease.mountAccessor);
    if (!mount) throw badRequest("lease not found");
    const saved = lease.auth!;
    const age = Math.floor(Date.now() / SECOND) - Math.floor(lease.issueTime / SECOND);
    const limits = this.mountTtl(mount.record);
    const leased: LeasedAuth = {
      internalData: saved.internalData, displayName: saved.displayName, policies: saved.policies, tokenPolicies: saved.tokenPolicies, metadata: saved.metadata,
      issueTime: lease.issueTime, ttl: lease.ttl, maxTtl: lease.maxTtl, period: saved.period, entityId: saved.entityId, alias: saved.alias,
    };
    let answer: Response | undefined;
    try {
      answer = (await mount.router.backend.renewAuth?.(this.#leaseRequest(lease, mount, "renew", increment, connection), leased)) ?? undefined;
    } catch (error) {
      if (!(error instanceof LogicalError)) this.log.error("a login method failed to renew a token", { path: lease.path, error: errorMessage(error) });
      if (error instanceof LogicalError && error.data?.["asIs"] === true) throw error;
      const refused = error instanceof LogicalError && error.data?.["invalidCredentials"] === true;
      const text = `failed to renew entry: ${errorMessage(error)}`;
      throw refused ? new LogicalError(error.status, text) : internalError(text);
    }
    // The login is gone for good: the token lives on until its time is up.
    if (answer?.status === 204) return { auth: undefined, warnings: [] };
    const fresh = answer?.auth;
    if (fresh?.alias && fresh.groupAliases) await this.identity.login(mount.namespace, mount.record, { ...fresh.alias, mountAccessor: mount.record.accessor }, fresh.groupAliases.map((g) => ({ ...g, mountAccessor: mount.record.accessor })));
    const period = fresh?.period ?? saved.period;
    const caps = [entry.explicitMaxTtl, fresh?.explicitMaxTtl ?? 0].filter((cap) => cap > 0);
    const { ttl, warnings } = effectiveTtl({
      ttl: fresh?.ttl ?? lease.ttl, maxTtl: fresh?.maxTtl ?? lease.maxTtl, period, explicitMaxTtl: caps.length > 0 ? Math.min(...caps) : 0, mountDefault: limits.default, mountMax: limits.max, age, increment,
    });
    await this.leases.extend(lease, ttl, (l) => {
      l.auth = { ...l.auth!, period, internalData: fresh?.internalData ?? l.auth!.internalData };
      if (fresh?.maxTtl !== undefined) l.maxTtl = fresh.maxTtl;
    });
    const auth: Auth = {};
    this.describeAuth(auth, entry, "", ttl);
    auth.numUses = saved.numUses ?? auth.numUses;
    return { auth, warnings: [...(answer?.warnings ?? []), ...warnings] };
  }

  // ---- Wrapping -----------------------------------------------------------------------------------------------

  /** Hides an answer behind a token that works once. */
  async #wrap(result: CoreResponse, incoming: IncomingRequest, namespace: NamespaceRecord, path: string, creationPath = path): Promise<WrapInfo> {
    const ttl = incoming.wrapTtl!;
    const body = JSON.stringify(envelope(result, incoming.id));
    const info = await this.wrapText(body, ttl, namespace, creationPath);
    if (result.auth?.accessor) info.wrapped_accessor = result.auth.accessor;
    else if (result.response?.data?.["secret_id"] && result.response.data["secret_id_accessor"]) info.wrapped_accessor = String(result.response.data["secret_id_accessor"]);
    if (incoming.wrapFormat === "jwt" && path !== "sys/wrapping/wrap") info.token = await this.#wrappingJwt.sign(info.token, result.auth?.accessor ?? "", this.options.apiAddress ?? "", ttl);
    return info;
  }

  async wrapText(body: string, ttl: number, namespace: NamespaceRecord, creationPath: string): Promise<WrapInfo> {
    const now = nowNs();
    const { token, entry } = await this.tokens.create({ policies: [WRAPPING_POLICY], path: creationPath, displayName: "wrapped", numUses: 1, ttl, explicitMaxTtl: ttl, namespace, noIdentityPolicies: true });
    const info: WrapInfo = { token, accessor: entry.accessor, ttl, creation_time: formatTimeNs(now), creation_path: creationPath };
    const hole = this.mounts.get(namespace.id, "cubbyhole/")!.storage;
    try {
      await hole.write([
        { key: `${entry.cubbyholeId}/response`, value: Buffer.from(JSON.stringify({ response: body })) },
        { key: `${entry.cubbyholeId}/wrapinfo`, value: Buffer.from(JSON.stringify({ creation_ttl: ttl, creation_time: info.creation_time, creation_path: creationPath })) },
      ]);
      await this.leases.register({
        namespaceId: namespace.id, path: creationPath, mountAccessor: this.mounts.get(namespace.id, "auth/token/")!.record.accessor, ttl, maxTtl: ttl, renewable: false, tokenHash: "", idSuffix: entry.hash,
        auth: { tokenHash: entry.hash, internalData: {}, displayName: "wrapped", policies: entry.policies, tokenPolicies: entry.policies, metadata: undefined, period: 0, explicitMaxTtl: ttl, entityId: "", alias: undefined },
      });
    } catch (error) {
      await this.tokens.revoke(entry.hash).catch(() => undefined);
      throw error;
    }
    return info;
  }

  async #handleWrapping(incoming: IncomingRequest, namespace: NamespaceRecord, path: string): Promise<CoreResponse> {
    const mount = this.mounts.get(namespace.id, "sys/")!;
    const operation: Operation = incoming.operation;
    const invalid = (): LogicalError => badRequest("wrapping token is not valid or does not exist");
    const refused = (why: string): LogicalError => new LogicalError(403, `error validating wrapping token: ${why}`);
    const given = incoming.data["token"] ?? undefined;
    if (given === "") throw refused("empty token in request body");
    if (given !== undefined && typeof given !== "string") throw refused("could not decode token in request body");
    const lookup = path === "sys/wrapping/lookup";
    if (operation !== "update" && !(lookup && operation === "read")) throw new LogicalError(405, multiError("unsupported operation"));
    const wrapToken = given ?? incoming.token;
    if (!wrapToken) throw refused("token is empty");
    const entry = await this.tokens.lookup(isWrappingJwt(wrapToken) ? await this.#wrappingJwt.open(wrapToken) : wrapToken);
    const good = entry?.policies[0] === WRAPPING_POLICY;
    let caller: TokenEntry | undefined;
    // A wrapping token may stand for itself, but it can't be used to make another one.
    if (good && (path === "sys/wrapping/rewrap" || (given && !lookup))) {
      caller = await this.authenticate(incoming.token, namespace, incoming.connection?.remoteAddress);
      const allowed = this.aclOf(caller).check({ operation: "update", path: namespace.path + path, data: incoming.data }).allowed;
      const spent = allowed || caller.policies[0] === WRAPPING_POLICY;
      if (spent) caller = await this.tokens.use(caller);
      await this.#auditRequest(incoming, operation, namespace, mount, path, caller, allowed ? undefined : multiError("permission denied"));
      if (!allowed && spent && caller && caller.numUses < 0) await this.#endToken(caller.hash);
      if (!allowed || !caller) throw permissionDenied();
    } else await this.#auditRequest(incoming, operation, namespace, mount, path, undefined, undefined);
    const result: CoreResponse = { response: undefined, leaseId: "", leaseDuration: 0, renewable: false, auth: undefined, wrapInfo: undefined, mountType: "", flatten: false };
    try {
      const home = entry && this.namespaces.byId(entry.namespaceId);
      const hole = home && this.mounts.get(home.id, "cubbyhole/")?.storage;
      if (!good || !hole) throw invalid();
      const info = await hole.getJson<{ creation_ttl: number; creation_time: string; creation_path: string }>(`${entry.cubbyholeId}/wrapinfo`);
      if (!info) throw invalid();
      if (lookup) result.response = { data: { creation_path: info.creation_path, creation_time: info.creation_time, creation_ttl: info.creation_ttl } };
      else {
        const content = await hole.getJson<{ response: string }>(`${entry.cubbyholeId}/response`);
        // Counting the use first makes sure that of two callers at once only one gets the content.
        const used = await this.tokens.use(entry);
        if (!content || !used) throw invalid();
        if (path === "sys/wrapping/rewrap") result.wrapInfo = await this.wrapText(content.response, info.creation_ttl, home, info.creation_path);
        else result.response = { raw: { status: 200, contentType: "application/json", body: content.response } };
        await this.#endToken(entry.hash);
      }
    } catch (error) {
      await this.#auditResponse(incoming, operation, namespace, mount, path, caller, result, error);
      throw error;
    } finally {
      if (caller && caller.numUses < 0) await this.#endToken(caller.hash);
    }
    await this.#auditResponse(incoming, operation, namespace, mount, path, caller, result, undefined);
    return result;
  }

  // ---- Audit --------------------------------------------------------------------------------------------------

  #mask(mount: Mount | undefined): AuditMask {
    return { requestKeys: mount?.record.config.audit_non_hmac_request_keys ?? [], responseKeys: mount?.record.config.audit_non_hmac_response_keys ?? [] };
  }

  #auditAuth(entry: TokenEntry | undefined, token: string, denied: boolean): Record<string, unknown> | undefined {
    if (!entry) return { token_type: "default" };
    const names = this.policiesOf({ ...entry, policies: [] });
    const identity = names.get(entry.namespaceId) ?? [];
    return {
      ...(entry.accessor ? { accessor: entry.accessor } : {}), client_token: token, display_name: entry.displayName,
      ...(entry.entityId ? { entity_id: entry.entityId } : {}), ...(identity.length > 0 ? { identity_policies: identity } : {}), ...(entry.meta ? { metadata: entry.meta } : {}),
      ...(entry.numUses > 0 ? { remaining_uses: entry.numUses } : {}),
      policies: [...new Set([...entry.policies, ...identity])].sort(),
      policy_results: { allowed: !denied },
      token_policies: entry.policies, token_issue_time: `${new Date(entry.creationTime).toISOString().slice(0, 19)}Z`, ...(entry.ttl > 0 ? { token_ttl: entry.ttl } : {}), token_type: entry.type,
    };
  }

  /** Name of a client in counters and logs: its entity, or a hash of its policies when it has none. */
  clientId(entry: TokenEntry): string {
    if (entry.entityId) return entry.entityId;
    // The same id as Vault gives, so that logs and counters of both fit together.
    const key = [...entry.policies, entry.namespaceId].join("\0");
    let id = this.#clientIds.get(key);
    if (id === undefined) this.#clientIds.set(key, id = createHash("sha256").update(key).digest("base64"));
    return id;
  }

  #auditSection(incoming: IncomingRequest, operation: Operation, namespace: NamespaceRecord, mount: Mount | undefined, path: string, entry: TokenEntry | undefined): Record<string, unknown> {
    const headers = this.audit.pickHeaders(incoming.headers);
    return {
      ...(entry ? { client_id: this.clientId(entry), client_token: incoming.token, ...(entry.accessor ? { client_token_accessor: entry.accessor } : {}) } : {}),
      ...(Object.keys(incoming.data).length > 0 ? { data: incoming.data } : {}), ...(headers ? { headers } : {}), id: incoming.id,
      ...(mount ? {
        mount_accessor: mount.record.accessor, mount_class: mount.record.table, mount_point: mountPoint(mount.record), mount_running_version: BUILTIN_VERSION, mount_type: mount.record.type,
      } : {}),
      namespace: { id: namespace.id, ...(namespace.path ? { path: namespace.path } : {}) }, operation, path,
      ...(incoming.connection ? { remote_address: incoming.connection.remoteAddress, remote_port: incoming.connection.remotePort } : {}),
      ...(incoming.wrapTtl ? { wrap_ttl: incoming.wrapTtl } : {}),
    };
  }

  async #log(entry: AuditEntry, mask: AuditMask, path: string, incoming?: IncomingRequest): Promise<void> {
    try {
      await this.audit.log(entry, mask);
    } catch (error) {
      // There is no use in more lines after this one.
      const trail = incoming && this.#trails.get(incoming);
      if (trail) trail.request = trail.response = true;
      this.log.error("failed to audit, so the request is refused", { path, error: errorMessage(error) });
      throw internalError("internal error");
    }
  }

  #noteLine(incoming: IncomingRequest, line: "request" | "response"): void {
    const trail = this.#trails.get(incoming);
    if (trail) trail[line] = true;
  }

  async #auditRequest(incoming: IncomingRequest, operation: Operation, namespace: NamespaceRecord, mount: Mount | undefined, path: string, entry: TokenEntry | undefined, error: string | undefined): Promise<void> {
    if (!this.audit.enabled) return;
    this.#noteLine(incoming, "request");
    await this.#log({ time: nowRfc3339(), type: "request", auth: this.#auditAuth(entry, incoming.token, error !== undefined), request: this.#auditSection(incoming, operation, namespace, mount, path, entry), error }, this.#mask(mount), path, incoming);
  }

  async #auditResponse(incoming: IncomingRequest, operation: Operation, namespace: NamespaceRecord, mount: Mount | undefined, path: string, entry: TokenEntry | undefined, result: CoreResponse | undefined, failure: unknown): Promise<void> {
    if (!this.audit.enabled) return;
    this.#noteLine(incoming, "response");
    let response: Record<string, unknown> | undefined;
    let error: string | undefined;
    if (failure !== undefined) {
      const known = failure instanceof LogicalError;
      error = known && failure.status >= 400 && failure.status < 500 && failure.status !== 403 ? multiError("invalid request") : errorMessage(failure);
      if (known && failure.errors.length > 0) response = { data: { error: failure.errors.join("; ") } };
    } else if (result) {
      const { response: answer, auth, wrapInfo } = result;
      response = {};
      if (answer?.data) response["data"] = answer.data;
      if (answer?.warnings?.length) response["warnings"] = answer.warnings;
      if (auth?.clientToken) {
        response["auth"] = {
          client_token: auth.clientToken, accessor: auth.accessor, display_name: auth.displayName, policies: auth.policies, token_policies: auth.tokenPolicies,
          ...(auth.metadata ? { metadata: auth.metadata } : {}), ...(auth.entityId ? { entity_id: auth.entityId } : {}), token_type: auth.tokenType, token_ttl: auth.ttl,
        };
      }
      if (result.leaseId) response["secret"] = { lease_id: result.leaseId };
      if (wrapInfo) {
        response["wrap_info"] = wrapInfo;
        delete response["data"];
        delete response["auth"];
      }
    }
    if (response && mount) Object.assign(response, { mount_accessor: mount.record.accessor, mount_class: mount.record.table, mount_point: mountPoint(mount.record), mount_running_plugin_version: BUILTIN_VERSION, mount_type: mount.record.type });
    await this.#log({ time: nowRfc3339(), type: "response", auth: this.#auditAuth(entry, incoming.token, failure instanceof LogicalError && failure.status === 403), request: this.#auditSection(incoming, operation, namespace, mount, path, entry), response, error }, this.#mask(mount), path, incoming);
  }

  /** The configuration people's key shares belong to. */
  operatorSeal(): Promise<SealConfig | undefined> {
    return this.seal.operatorConfig();
  }
}

/** Parts of sys/ that concern the whole server and exist only in the root namespace. */
const ROOT_ONLY = /^(?:audit(?:$|\/)|audit-hash\/|rotate|key-status|rekey|generate-root|generate-recovery|raw(?:$|\/)|storage\/|seal|unseal|step-down|init|config\/(?:cors|auditing|ui|state|reload)|host-info|in-flight|loggers|metrics|monitor|pprof|plugins\/|replication|ha-status|version-history|internal\/(?:counters|inspect)|quotas(?:$|\/))/;

/** Old parts of sys/ whose answers also carry their fields at the top level. */
const FLAT = /^(?:mounts|auth|remount$|policy|capabilities(?:-self|-accessor)?|audit|audit-hash|key-status|ha-status|config\/(?:cors|auditing))(?:$|\/)/;

function helpAnswer(mount: Mount, path: string): Response {
  const spec = path === "" ? undefined : mount.router.describe(path);
  if (path !== "" && !spec) throw unsupportedPath();
  return { raw: { status: 200, contentType: "application/json", body: JSON.stringify(helpFor(mount.router.backend, path, spec)) } };
}

function incomingTrusted(request: IncomingRequest, mount: Mount): boolean {
  return request.trusted === true && mount.record.type === "system";
}

function isRootOnly(path: string): boolean {
  return ROOT_ONLY.test(path);
}

function relativePath(mount: Mount, path: string): string {
  const point = mountPoint(mount.record);
  return path.startsWith(point) ? path.slice(point.length) : "";
}


function tokenKind(wanted: Auth["tokenType"], mountType: Auth["tokenType"]): "service" | "batch" {
  if (mountType === "service" || mountType === "batch") return mountType;
  if (wanted === "service" || wanted === "batch") return wanted;
  if (wanted === "default-batch" || (!wanted || wanted === "default" ? mountType === "default-batch" : false)) return "batch";
  return "service";
}

/** Reads "method:passcode" headers. Several of them arrive as one with commas in between. */
function parseMfaHeader(value: string | string[] | undefined): Record<string, string[]> {
  const out: Record<string, string[]> = Object.create(null) as Record<string, string[]>;
  const fail = (what: string): LogicalError => badRequest(`failed to parse X-Vault-MFA header: invalid data in header "X-Vault-MFA"; missing ${what}`);
  for (const item of (Array.isArray(value) ? value : [value ?? ""]).flatMap((text) => text.split(", "))) {
    if (item === "") continue;
    const at = item.indexOf(":");
    const name = at < 0 ? item : item.slice(0, at);
    if (name === "") throw fail("method name or ID");
    if (at === item.length - 1) throw fail("method value");
    (out[name] ??= []).push(...(at < 0 ? [] : [item.slice(at + 1)]));
  }
  return out;
}

/** The JSON every client knows. */
export function envelope(result: CoreResponse, requestId: string): Record<string, unknown> {
  const { response, auth } = result;
  const body: Record<string, unknown> = {
    request_id: response?.noRequestId ? "" : requestId, lease_id: result.leaseId, renewable: result.renewable, lease_duration: result.leaseDuration, data: response?.data ?? null, wrap_info: null,
    warnings: response?.warnings?.length ? response.warnings : null, auth: auth ? describe(auth) : null, mount_type: result.mountType,
  };
  if (result.flatten && response?.data) return { ...response.data, ...body };
  return body;
}

function describe(auth: Auth): Record<string, unknown> {
  return {
    client_token: auth.clientToken ?? "", accessor: auth.accessor ?? "", policies: auth.mfaRequirement ? null : (auth.policies ?? []), ...(auth.tokenPolicies?.length ? { token_policies: auth.tokenPolicies } : {}),
    ...(auth.identityPolicies?.length ? { identity_policies: auth.identityPolicies } : {}), metadata: auth.metadata ?? null, lease_duration: auth.ttl ?? 0, renewable: auth.renewable ?? false,
    entity_id: auth.entityId ?? "", token_type: auth.tokenType ?? "default", orphan: auth.orphan ?? false, mfa_requirement: auth.mfaRequirement ?? null, num_uses: auth.numUses ?? 0,
  };
}
