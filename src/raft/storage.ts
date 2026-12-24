import { createHash, createHmac, randomBytes } from "node:crypto";
import { closeSync, createReadStream, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, readdirSync, renameSync, rmSync, statSync, writeSync } from "node:fs";
import type { DatabaseSync } from "node:sqlite";
import { hostname } from "node:os";
import { join } from "node:path";
import type { ForwardedAnswer, ForwardedCall, HaHost, HighAvailability } from "../core/core.ts";
import { deriveKey, unwrap, wrap, type SealConfig, type SealManager } from "../seal/seal.ts";
import type { ListOptions, PhysicalStorage, StorageOp } from "../storage/physical.ts";
import { checkKey } from "../storage/physical.ts";
import { loadSqlite } from "../storage/sqlite.ts";
import { LogicalError, badRequest, errorMessage } from "../util/errors.ts";
import { httpCall } from "../util/http-client.ts";
import type { Logger } from "../util/logger.ts";
import { safeEqual, uuid } from "../util/random.ts";
import { sleep, withTimeout } from "../util/sync.ts";
import { VAULT_VERSION } from "../version.ts";
import { readArchive, writeArchive } from "./archive.ts";
import { Autopilot } from "./autopilot.ts";
import { createAuthority, createIdentity, type ClusterAuthority } from "./identity.ts";
import { ENTRY, RaftLog, syncDirectory } from "./log.ts";
import { NotLeaderError, RaftNode, type Member, type MemberInfo, type MessageKind } from "./node.ts";
import { RaftState, decodeRows, encodeOps } from "./state.ts";
import { joinTarget } from "./paths.ts";
import { TermStore, writeFileDurable } from "./term-store.ts";
import { ClusterClient, ClusterListener, collect, type Incoming, type Outgoing } from "./transport.ts";
import { quote } from "../util/quote.ts";

/** A challenge holds for this long, and up to twice as long at most. */
const CHALLENGE_MS = 120_000;
const KEYRING_PATH = "core/keyring";
const SEAL_CONFIG_PATH = "core/seal-config";
const AUTHORITY_PATH = "cluster-authority";

/** Where and how to reach a server that is already in the cluster. */
export interface JoinTarget {
  readonly leaderApiAddress: string;
  readonly caCert?: string | undefined;
  readonly clientCert?: string | undefined;
  readonly clientKey?: string | undefined;
  readonly serverName?: string | undefined;
}

export interface RaftOptions {
  /** Directory for the log and the state. */
  readonly path: string;
  /** Unique in the cluster. Made up and saved on first start when missing. */
  readonly nodeId?: string | undefined;
  /** "host:port" pairs to listen on for other servers. */
  readonly clusterListen: readonly string[];
  /** How the others reach this server: "https://host:port" or "host:port". */
  readonly clusterAddress: string;
  readonly apiAddress: string;
  /** Higher numbers wait longer before a new leader is elected. */
  readonly performanceMultiplier?: number | undefined;
  /** Entries kept after a compaction, for servers that are a little behind. */
  readonly trailingLogs?: number | undefined;
  /** Entries that have to be there before a compaction. */
  readonly snapshotThreshold?: number | undefined;
  /** Seconds between two looks at the size of the log. */
  readonly snapshotInterval?: number | undefined;
  /** Largest value in bytes. */
  readonly maxEntrySize?: number | undefined;
  readonly retryJoin?: readonly JoinTarget[] | undefined;
  /** This server only keeps a copy and never votes. */
  readonly observer?: boolean | undefined;
  readonly logger: Logger;
}

interface NodeFile {
  id: string;
  joinedAt: number;
  removed: boolean;
}

interface PendingJoin {
  readonly target: JoinTarget;
  readonly sealConfig: SealConfig;
  readonly observer: boolean;
}

/** Address without the scheme, the way the members list has it. */
function hostPort(address: string): string {
  return address.replace(/^https?:\/\//, "").replace(/\/+$/, "");
}

/** Storage that is kept in step on several servers, together with the election of the one that works. */
export class RaftStorage implements PhysicalStorage, HighAvailability {
  readonly type = "raft";
  readonly autopilot: Autopilot;
  /** Answers requests that a standby passes on. Set by the server. */
  serveForwarded: ((call: ForwardedCall) => Promise<ForwardedAnswer>) | undefined;
  /** Called once a cluster accepts this server, which then only needs its unseal key. */
  onJoining: (() => void) | undefined;

  readonly #options: RaftOptions;
  readonly #logger: Logger;
  readonly #lock: DatabaseSync;
  readonly #address: string;
  readonly #terms: TermStore;
  readonly #state: RaftState;
  #log: RaftLog;
  #file: NodeFile;
  #node: RaftNode | undefined;
  #listener: ClusterListener | undefined;
  #client: ClusterClient | undefined;
  #authority: ClusterAuthority | undefined;
  #host: HaHost | undefined;
  #pending: PendingJoin | undefined;
  #tasks: Promise<void> = Promise.resolve();
  #compactTimer: NodeJS.Timeout | undefined;
  #compacting = false;
  #starting: Promise<void> | undefined;
  #closed = false;
  readonly #stopJoin = new AbortController();
  readonly #challengeKey = randomBytes(32);
  /** How often each server was taken in. An answer only works once. */
  readonly #admissions = new Map<string, number>();

  constructor(options: RaftOptions) {
    this.#options = options;
    this.#logger = options.logger;
    this.#address = hostPort(options.clusterAddress);
    mkdirSync(options.path, { recursive: true, mode: 0o700 });
    this.#lock = lockDirectory(options.path);
    try {
      this.#file = this.#loadFile();
      this.#terms = new TermStore(options.path);
      this.#log = new RaftLog(join(options.path, "log"));
      this.#state = new RaftState(join(options.path, "state"), {
        changed: () => undefined,
        replaced: () => this.#dataReplaced(),
        restore: (id) => this.#openRestore(id),
      });
    } catch (error) {
      this.#lock.close();
      throw error;
    }
    this.autopilot = new Autopilot(options.logger.child("autopilot"));
  }

  #loadFile(): NodeFile {
    const file = join(this.#options.path, "node.json");
    if (existsSync(file)) {
      const saved = JSON.parse(readFileSync(file, "utf8")) as NodeFile;
      const { nodeId } = this.#options;
      if (nodeId && nodeId !== saved.id) throw new Error(`the data in ${this.#options.path} belongs to node_id ${quote(saved.id)}, but the configuration says ${quote(nodeId)}`);
      return saved;
    }
    const fresh: NodeFile = { id: this.#options.nodeId || uuid(), joinedAt: 0, removed: false };
    writeFileDurable(file, JSON.stringify(fresh));
    return fresh;
  }

  #saveFile(changes: Partial<NodeFile>): void {
    this.#file = { ...this.#file, ...changes };
    writeFileDurable(join(this.#options.path, "node.json"), JSON.stringify(this.#file));
  }

  // ---- Storage ------------------------------------------------------------------------------------------------

  get nodeId(): string {
    return this.#file.id;
  }

  get node(): RaftNode | undefined {
    return this.#node;
  }

  get removed(): boolean {
    return this.#file.removed;
  }

  async get(key: string): Promise<Uint8Array | undefined> {
    if (this.#pending && key === SEAL_CONFIG_PATH && !this.#state.get(key)) return Buffer.from(JSON.stringify(this.#pending.sealConfig));
    return this.#state.get(key);
  }

  async list(prefix: string, options?: ListOptions): Promise<string[]> {
    return this.#state.list(prefix, options);
  }

  async commit(ops: readonly StorageOp[]): Promise<void> {
    const limit = this.#options.maxEntrySize ?? 1_048_576;
    for (const op of ops) {
      checkKey(op.key);
      if (op.value && op.value.length > limit) throw new LogicalError(500, `put failed due to value being too large; got ${op.value.length} bytes, max: ${limit} bytes`);
    }
    if (!this.#node) await this.#bootstrap();
    await this.#node!.propose(ENTRY.change, encodeOps(ops));
  }

  async close(): Promise<void> {
    if (this.#closed) return;
    this.#closed = true;
    this.#stopJoin.abort();
    await this.stop();
    await this.#log.close();
    await this.#state.close();
    this.#lock.close();
  }

  // ---- Life ---------------------------------------------------------------------------------------------------

  get #timing(): { electionMs: number; heartbeatMs: number } {
    const factor = Math.min(Math.max(this.#options.performanceMultiplier || 5, 1), 10);
    return { electionMs: factor * 400, heartbeatMs: factor * 80 };
  }

  #info(): MemberInfo {
    return { hostname: hostname(), apiAddress: this.#options.apiAddress, clusterAddress: `https://${this.#address}`, version: VAULT_VERSION };
  }

  async #createNode(): Promise<RaftNode> {
    if (this.#log.failure) {
      await this.#log.close();
      this.#log = new RaftLog(join(this.#options.path, "log"));
    }
    const { applied } = this.#state;
    if (this.#log.firstIndex > applied.index + 1) throw new Error("the log starts after the end of the state; restore this server from the others by joining again with an empty directory");
    // The state only contains confirmed entries, so it wins over a log that lost its end.
    if (this.#log.term(applied.index) !== applied.term) await this.#log.reset(applied.index, applied.term);
    const node = new RaftNode({
      id: this.#file.id, address: this.#address, joinedAt: this.#file.joinedAt, log: this.#log, terms: this.#terms, machine: this.#state,
      transport: { call: (to, kind, message, timeoutMs, signal) => this.#client ? this.#client.call(to, kind, message, timeoutMs, signal) : Promise.reject(new Error("no connection to the cluster yet")) },
      timing: this.#timing, info: () => this.#info(), logger: this.#logger,
    });
    node.on("leading", (term) => this.#enqueue(() => this.#becomeActive(node, term)));
    node.on("following", () => {
      this.autopilot.stop();
      this.#enqueue(async () => this.#host?.standby());
    });
    node.on("removed", () => {
      this.#saveFile({ removed: true });
      this.#host?.seal("this server was removed from the cluster");
    });
    node.on("failed", (error) => this.#host?.seal(`the storage failed: ${error.message}`));
    this.#node = node;
    this.#compactTimer = setInterval(() => void this.#compact(), Math.max(1, this.#options.snapshotInterval ?? 120) * 1000);
    this.#compactTimer.unref();
    return node;
  }

  /** The first write to an empty server starts a new cluster with it as the only member. */
  async #bootstrap(): Promise<void> {
    this.#starting ??= (async () => {
      if (this.#state.applied.members.length > 0 || this.#log.lastIndex > 0 || this.#pending) throw new NotLeaderError("the storage can't be changed while the server is sealed");
      const node = await this.#createNode();
      await node.bootstrap();
      const leading = new Promise<void>((resolve) => node.once("leading", () => resolve()));
      node.start();
      await leading;
    })().finally(() => { this.#starting = undefined; });
    await this.#starting;
  }

  /** Runs one thing after the other. */
  #enqueue(work: () => Promise<void> | void): void {
    this.#tasks = this.#tasks.then(work).catch((error: unknown) => this.#logger.error("a change of the role failed", { error: errorMessage(error) }));
  }

  async start(host: HaHost): Promise<void> {
    if (this.#file.removed) throw badRequest("node was removed from a HA cluster");
    this.#host = host;
    this.#authority ??= await host.storage().getJson<ClusterAuthority>(AUTHORITY_PATH);
    // The port comes first: a server that others can't reach stays out of elections.
    if (this.#authority) await this.#openCluster(this.#authority);
    const existing = this.#node;
    const node = existing ?? (await this.#createNode());
    if (existing) {
      if (node.isLeader && node.appliedIndex >= node.commitIndex) this.#enqueue(() => this.#becomeActive(node, node.term));
    } else node.start();
    this.#announceAddress(node);
  }

  async stop(): Promise<void> {
    const node = this.#node;
    this.#host = undefined;
    this.autopilot.stop();
    clearInterval(this.#compactTimer);
    if (node) {
      node.removeAllListeners();
      if (node.isLeader && node.members.length > 1) await node.stepDown().catch(() => undefined);
      await node.stop();
    }
    this.#node = undefined;
    await this.#listener?.close();
    this.#client?.close();
    this.#listener = this.#client = this.#authority = undefined;
    await this.#tasks;
  }

  async #openCluster(authority: ClusterAuthority): Promise<void> {
    if (this.#listener) return;
    const identity = createIdentity(authority, this.#file.id);
    const listener = new ClusterListener(this.#logger.child("listener"), (message) => this.#receive(message));
    try {
      await listener.listen(this.#options.clusterListen, identity);
    } catch (error) {
      await listener.close();
      throw new Error(`the cluster address can't be used: ${errorMessage(error)}`, { cause: error });
    }
    this.#client = new ClusterClient(identity);
    this.#listener = listener;
  }

  async #becomeActive(node: RaftNode, term: number): Promise<void> {
    const host = this.#host;
    const current = (): boolean => node.isLeader && node.term === term && this.#host === host;
    if (!host || !current()) return;
    try {
      if (!this.#authority) {
        const storage = host.storage();
        let authority = await storage.getJson<ClusterAuthority>(AUTHORITY_PATH);
        if (!authority) await storage.putJson(AUTHORITY_PATH, (authority = createAuthority()));
        this.#authority = authority;
      }
      await this.#openCluster(this.#authority);
      await host.active();
      if (!current()) return;
      node.activeTime = host.activeTime();
      await this.autopilot.start(node, host.storage());
    } catch (error) {
      if (!current()) return;
      this.#logger.error("this server could not become active", { error: errorMessage(error) });
      this.#enqueue(() => host.standby());
      void node.stepDown();
    }
  }

  /** The whole state was replaced by a snapshot or a restore. */
  #dataReplaced(): void {
    this.#enqueue(async () => {
      const host = this.#host;
      const node = this.#node;
      if (!host || !node) return;
      const working = node.isLeader;
      await host.standby();
      const known = this.#authority;
      if (!(await host.reload()) || (known && (await host.storage().getJson<ClusterAuthority>(AUTHORITY_PATH))?.cert !== known.cert)) {
        host.seal("the data now belongs to other keys");
        return;
      }
      if (working && node.isLeader) await this.#becomeActive(node, node.term);
    });
  }

  /** Tells the others when this server moved to another address. */
  #announceAddress(node: RaftNode): void {
    const own = (): Member | undefined => node.members.find((m) => m.id === this.#file.id);
    if (!own() || own()!.address === this.#address) return;
    void (async () => {
      while (this.#node === node && own() && own()!.address !== this.#address) {
        try {
          if (node.isLeader) await node.changeMembers((list) => list.map((m) => (m.id === this.#file.id ? { ...m, address: this.#address } : m)));
          else for (const member of node.members) if (member.id !== this.#file.id) await this.#client?.call(member, "moved", { header: { address: this.#address } }, 3000).catch(() => undefined);
        } catch (error) {
          this.#logger.debug("the new address could not be announced yet", { error: errorMessage(error) });
        }
        await sleep(2000);
      }
    })();
  }

  // ---- Compaction ---------------------------------------------------------------------------------------------

  async #compact(force = false): Promise<void> {
    if (this.#compacting || !this.#node) return;
    const trailing = this.#options.trailingLogs ?? 10_000;
    const count = this.#state.applied.index - this.#log.firstIndex;
    if (!force && count < trailing + (this.#options.snapshotThreshold ?? 8192) && this.#log.size < 256 * 1024 * 1024) return;
    this.#compacting = true;
    try {
      const log = this.#log;
      log.roll();
      const { index } = await this.#state.save();
      // A big log goes even if it is short.
      log.compact(force || log.size > 256 * 1024 * 1024 ? index : index - trailing);
      for (const name of readdirSync(this.#options.path)) {
        const file = join(this.#options.path, name);
        if (/^restore-|^upload-/.test(name) && Date.now() - statSync(file).mtimeMs > 86_400_000) rmSync(file, { force: true });
      }
    } catch (error) {
      this.#logger.debug("the log could not be shortened yet", { error: errorMessage(error) });
    } finally {
      this.#compacting = false;
    }
  }

  // ---- High availability --------------------------------------------------------------------------------------

  leader(): { isSelf: boolean; address: string; clusterAddress: string; activeTime: string } | undefined {
    const leader = this.#node?.leader;
    if (!leader) return undefined;
    return { isSelf: leader.id === this.#file.id, address: leader.info?.apiAddress ?? "", clusterAddress: leader.info?.clusterAddress ?? "", activeTime: leader.activeTime };
  }

  progress(): Record<string, unknown> {
    return { raft_committed_index: this.#node?.commitIndex ?? 0, raft_applied_index: this.#state.applied.index };
  }

  async confirm(): Promise<void> {
    if (!this.#node) throw new NotLeaderError();
    if (!this.#node.hasLease) await this.#node.confirmLeadership();
  }

  async stepDown(): Promise<void> {
    await this.#node?.stepDown();
  }

  health(): Record<string, unknown> {
    const standby = this.#node !== undefined && !this.#node.isLeader && !this.removed;
    const echo = this.#node?.lastEcho;
    return {
      ...(standby ? { ha_connection_healthy: this.#node!.silentFor < 10_000, last_request_forwarding_heartbeat_ms: echo && echo.at > 0 ? Date.now() - echo.at : 0, echo_duration_ms: echo?.ms ?? 0 } : {}),
      removed_from_cluster: this.removed,
    };
  }

  nodes(): Record<string, unknown>[] {
    const node = this.#node;
    if (!node) return [];
    const row = (info: MemberInfo | undefined, fallback: string, active: boolean, seen: number, echo: number, skew: number): Record<string, unknown> => ({
      hostname: info?.hostname ?? "", api_address: info?.apiAddress ?? "", cluster_address: info?.clusterAddress ?? `https://${fallback}`, active_node: active, last_echo: active || seen === 0 ? null : new Date(seen).toISOString(),
      version: info?.version ?? "", upgrade_version: info?.version ?? "", echo_duration_ms: Math.round(echo), clock_skew_ms: skew, replication_primary_canary_age_ms: 0,
    });
    if (!node.isLeader) return [row(this.#info(), this.#address, false, 0, 0, 0)];
    return [
      row(this.#info(), this.#address, true, 0, 0, 0),
      ...node.peers().filter((p) => p.seen > 0 && p.silentFor < 30_000).map((p) => row(p.info, p.member.address, false, p.seen, p.echoMs, p.clockSkewMs)),
    ];
  }

  async forward(call: ForwardedCall): Promise<ForwardedAnswer> {
    const id = this.#node?.leader?.id;
    const member = this.#node?.members.find((m) => m.id === id);
    if (!member || !this.#client || id === this.#file.id) throw new NotLeaderError("there is no active server right now");
    const { body, peerCertificates, ...rest } = call;
    const answer = await this.#client.request(member, "forward", { header: { ...rest, peerCertificates: peerCertificates?.map((c) => Buffer.from(c).toString("base64")) }, body }, 0);
    const { size, ...facts } = answer.header as unknown as Omit<ForwardedAnswer, "body"> & { size: number | null };
    // Answers of a known size travel on with that size. Null stands for a stream.
    return { ...facts, body: size === null ? answer.body : size < 0 ? undefined : await collect(answer.body) };
  }

  async #receive(message: Incoming): Promise<Outgoing> {
    const { from, kind, header, body } = message;
    const node = this.#node;
    if (!node) throw new Error("this server does not take part");
    switch (kind) {
      case "forward": {
        if (!node.isLeader || !node.members.some((m) => m.id === from) || !this.serveForwarded) throw new NotLeaderError();
        const { peerCertificates, ...rest } = header as unknown as Omit<ForwardedCall, "body" | "peerCertificates"> & { peerCertificates?: string[] };
        const answer = await this.serveForwarded({ ...rest, body, peerCertificates: peerCertificates?.map((c) => Buffer.from(c, "base64")) });
        const { body: content, ...facts } = answer;
        return { header: { ...facts, size: content === undefined ? -1 : content instanceof Uint8Array ? content.length : null }, body: content };
      }
      case "stage": {
        if (header["fetch"] === true) {
          const file = this.#restoreFile(String(header["id"]));
          if (!existsSync(file)) throw new Error("not here");
          return { header: {}, body: createReadStream(file, { highWaterMark: 262_144 }) };
        }
        if (Number(header["term"]) !== node.term || node.leader?.id !== from) throw new NotLeaderError("only the leader can prepare a restore");
        await this.#stage(String(header["id"]), String(header["sha256"]), body);
        return { header: { ok: true } };
      }
      case "moved": {
        const address = String(header["address"]);
        if (node.isLeader) await node.changeMembers((list) => list.map((m) => (m.id === from ? { ...m, address } : m)));
        return { header: { ok: node.isLeader } };
      }
      default: {
        const answer = await node.receive(from, kind as MessageKind, { header, body: kind === "append" ? await collect(body) : body });
        return { header: answer };
      }
    }
  }

  async joinCluster(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (!this.#empty || this.#pending) return { joined: true };
    const target = joinTarget(body);
    return { joined: await this.join(target.leaderApiAddress ? [target] : [], { retry: body["retry"] === true, observer: body["non_voter"] === true }) };
  }

  // ---- Joining a cluster --------------------------------------------------------------------------------------

  /** True from the moment a cluster was found until its data arrived. */
  get joining(): boolean {
    return this.#pending !== undefined;
  }

  get #empty(): boolean {
    return this.#state.applied.index === 0 && this.#log.lastIndex === 0 && !this.#state.get(KEYRING_PATH);
  }

  async #ask(target: JoinTarget, path: string, body: Record<string, unknown>): Promise<Record<string, unknown>> {
    const answer = await httpCall(`${target.leaderApiAddress.replace(/\/+$/, "")}/v1/sys/storage/raft/bootstrap/${path}`, {
      method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), ca: target.caCert, cert: target.clientCert, key: target.clientKey, serverName: target.serverName, timeoutMs: 30_000, redirects: 3,
    });
    let parsed: { data?: Record<string, unknown>; errors?: string[] };
    try {
      parsed = JSON.parse(answer.body.toString()) as typeof parsed;
    } catch {
      throw new Error(`unexpected answer with status ${answer.status}`);
    }
    if (answer.status !== 200 || !parsed.data) throw new Error(parsed.errors?.join("; ") || `unexpected answer with status ${answer.status}`);
    return parsed.data;
  }

  /** Looks for a cluster and gets ready to join it with the next unseal. */
  async join(targets: readonly JoinTarget[], { retry = false, observer = false }: { retry?: boolean; observer?: boolean } = {}): Promise<boolean> {
    if (!this.#empty || this.#pending) return true;
    if (targets.length === 0) throw badRequest("leader_api_addr must be provided");
    const attempt = async (): Promise<void> => {
      const problems: string[] = [];
      for (const target of targets) {
        try {
          const data = await this.#ask(target, "challenge", { server_id: this.#file.id });
          if (!this.#empty) return;
          this.#pending = { target, sealConfig: data["seal_config"] as SealConfig, observer: observer || this.#options.observer === true };
          this.#logger.info("found the cluster to join", { leader_api_addr: target.leaderApiAddress });
          this.onJoining?.();
          return;
        } catch (error) {
          problems.push(`error during raft bootstrap init call: ${errorMessage(error)}`);
        }
      }
      throw new LogicalError(500, `failed to join raft cluster: ${problems.join("; ")}`);
    };
    if (!retry) {
      await attempt();
      return true;
    }
    void (async () => {
      const { signal } = this.#stopJoin;
      while (!signal.aborted && this.#empty && !this.#pending) {
        try {
          await attempt();
          return;
        } catch (error) {
          this.#logger.warn("no cluster to join yet", { error: errorMessage(error) });
        }
        await sleep(2000, signal);
      }
    })();
    return true;
  }

  /** Starts with the configured `retry_join` blocks, if this server is empty. */
  async retryJoin(): Promise<void> {
    if (this.#options.retryJoin?.length && this.#empty) await this.join(this.#options.retryJoin, { retry: true });
  }

  /** Proves to the cluster that this server has the unseal key, and waits for the data. */
  async completeJoin(seal: SealManager, unsealKey: Uint8Array | undefined): Promise<void> {
    const pending = this.#pending;
    if (!pending) return;
    const { target } = pending;
    const id = this.#file.id;
    const data = await this.#ask(target, "challenge", { server_id: id });
    let nonce: Buffer;
    try {
      nonce = await seal.openForJoin(Buffer.from(String(data["challenge"]), "base64"), unsealKey);
    } catch {
      throw badRequest("invalid key: failed to decrypt keys from storage: message authentication failed");
    }
    const answer = await this.#ask(target, "answer", {
      server_id: id, cluster_addr: this.#address, answer: createHmac("sha256", nonce).update(`${id}\n${this.#address}`).digest("base64"), non_voter: pending.observer,
    });
    const reply = JSON.parse(unwrap(deriveKey(nonce, "join reply"), Buffer.from(String(answer["box"]), "base64")).toString()) as { authority: ClusterAuthority; joinedAt: number };
    this.#saveFile({ joinedAt: reply.joinedAt, removed: false });
    this.#authority = reply.authority;
    if (this.#node) {
      // An earlier attempt left this one behind. It still waits for its data.
      await this.#node.stop();
      await this.#listener?.close();
      this.#client?.close();
      this.#listener = undefined;
    }
    const node = await this.#createNode();
    await this.#openCluster(reply.authority);
    node.start();
    this.#logger.info("joined the cluster, waits for the data");
    await withTimeout(node.waitForApplied(reply.joinedAt), 600_000, "the cluster did not send its data in time");
    this.#pending = undefined;
  }

  /** First half of the handshake on the active server: something only a server with the right key can read. */
  async challenge(seal: SealManager, rootKey: Uint8Array, serverId: string): Promise<Record<string, unknown>> {
    const nonce = this.#nonceFor(serverId, 0);
    return { challenge: (await seal.sealForJoin(nonce, rootKey)).toString("base64"), seal_config: { ...(await seal.config()), pgp_keys: null, nonce: "", backup: false, stored_shares: 1, name: "" } };
  }

  /** Worked out anew each time. Nothing is kept for a stranger, so nobody can push out the challenge of somebody else. */
  #nonceFor(id: string, age: number): Buffer {
    const time = Math.floor(Date.now() / CHALLENGE_MS) - age;
    return createHmac("sha256", this.#challengeKey).update(JSON.stringify([id, this.#admissions.get(id) ?? 0, time])).digest();
  }

  /** Second half: checks the proof and takes the server in. */
  async admit(body: { serverId: string; address: string; answer: string; observer: boolean }): Promise<Record<string, unknown>> {
    const { serverId: id, address, observer } = body;
    const nonce = [0, 1].map((age) => this.#nonceFor(id, age)).find((one) => safeEqual(createHmac("sha256", one).update(`${id}\n${address}`).digest("base64"), body.answer));
    if (!nonce) throw badRequest("invalid answer given");
    this.#admissions.set(id, (this.#admissions.get(id) ?? 0) + 1);
    const node = this.#node;
    if (!node?.isLeader || !this.#authority) throw new NotLeaderError();
    const change = async (work: (list: readonly Member[]) => readonly Member[]): Promise<void> => {
      // Another change may be on its way for a moment.
      for (let attempt = 0; ; attempt++) {
        try {
          return await node.changeMembers(work);
        } catch (error) {
          if (error instanceof NotLeaderError || attempt >= 50) throw error;
          await sleep(100);
        }
      }
    };
    if (id === node.id) throw badRequest(`${quote(id)} is the id of the active server`);
    // It comes with an empty disk, so what the cluster believed about it no longer holds.
    if (node.members.some((m) => m.id === id)) await change((list) => list.filter((m) => m.id !== id));
    await change((list) => [...list, { id, address: hostPort(address), voter: false, ...(observer ? { observer: true } : {}) }]);
    this.#logger.info("a server joined", { server: id, address });
    return { box: wrap(deriveKey(nonce, "join reply"), Buffer.from(JSON.stringify({ authority: this.#authority, joinedAt: node.membersIndex }))).toString("base64") };
  }

  async removeMember(id: string): Promise<void> {
    const node = this.#node;
    if (!node?.isLeader) throw new NotLeaderError();
    if (!node.members.some((m) => m.id === id)) return;
    if (node.members.filter((m) => m.voter && m.id !== id).length === 0) throw new LogicalError(500, `1 error occurred:\n\t* need at least one voter in configuration: {[]}\n\n`);
    await node.changeMembers((list) => list.filter((m) => m.id !== id));
  }

  async setVoter(id: string, voter: boolean): Promise<void> {
    const node = this.#node;
    if (!node?.isLeader) throw new NotLeaderError();
    if (!node.members.some((m) => m.id === id)) throw badRequest(`server ${quote(id)} is not a member of the cluster`);
    await node.changeMembers((list) => list.map((m) => (m.id === id ? { id: m.id, address: m.address, voter, ...(voter ? {} : { observer: true }) } : m)));
  }

  configuration(): Record<string, unknown> {
    const node = this.#node;
    const leader = node?.leader?.id;
    return { config: { servers: (node?.members ?? []).map((m) => ({ node_id: m.id, address: m.address, leader: m.id === leader, protocol_version: "3", voter: m.voter })), index: 0 } };
  }

  // ---- Snapshots ----------------------------------------------------------------------------------------------

  async *saveSnapshot(rootKey: Uint8Array): AsyncGenerator<Uint8Array> {
    const key = deriveKey(rootKey, "snapshot");
    const snapshot = this.#state.snapshot();
    try {
      yield* writeArchive({ meta: snapshot.meta, size: await snapshot.size(), content: snapshot.content, seal: async (sums) => wrap(key, sums) });
    } finally {
      // An open reader keeps the log of the database from being cleaned up.
      snapshot.close();
    }
  }

  #restoreFile(id: string): string {
    if (!/^[\w-]+$/.test(id)) throw new Error("bad id of a restore");
    return join(this.#options.path, `restore-${id}`);
  }

  /** Writes the content of a restore to the disk and checks it. Nothing changes until the cluster agrees. */
  async #stage(id: string, sha256: string, content: AsyncIterable<Uint8Array>): Promise<void> {
    const file = this.#restoreFile(id);
    const draft = `${file}.${uuid()}.tmp`;
    const fd = openSync(draft, "wx", 0o600);
    const hash = createHash("sha256");
    try {
      for await (const chunk of content) {
        hash.update(chunk);
        writeSync(fd, chunk);
      }
      if (hash.digest("hex") !== sha256) throw new Error("the content of the restore was damaged on its way");
      fsyncSync(fd);
    } catch (error) {
      rmSync(draft, { force: true });
      throw error;
    } finally {
      closeSync(fd);
    }
    renameSync(draft, file);
    syncDirectory(this.#options.path);
  }

  /** The content of a confirmed restore, from the own disk or from any other server that has it. */
  async #openRestore(data: Buffer): Promise<AsyncIterable<Uint8Array> | undefined> {
    const { id, sha256 } = JSON.parse(data.toString()) as { id: string; sha256: string };
    const file = this.#restoreFile(id);
    for (const member of existsSync(file) ? [] : (this.#node?.members ?? [])) {
      if (member.id === this.#file.id || !this.#client) continue;
      try {
        const { body } = await this.#client.request(member, "stage", { header: { fetch: true, id } }, 30_000);
        await this.#stage(id, sha256, body);
        break;
      } catch (error) {
        this.#logger.debug("this server does not have the content of the restore", { peer: member.id, error: errorMessage(error) });
      }
    }
    return existsSync(file) ? createReadStream(file, { highWaterMark: 262_144 }) : undefined;
  }

  /** Replaces the data of the whole cluster. Without `force`, the snapshot has to come from this cluster. */
  async restoreSnapshot(input: AsyncIterable<Uint8Array>, rootKey: Uint8Array, force: boolean): Promise<void> {
    const node = this.#node;
    if (!node?.isLeader) throw new NotLeaderError();
    const id = uuid();
    const upload = join(this.#options.path, `upload-${id}`);
    const fd = openSync(upload, "wx", 0o600);
    try {
      const hash = createHash("sha256");
      const facts = await readArchive(input, { write: async (chunk) => { hash.update(chunk); writeSync(fd, chunk); } });
      const sha256 = hash.digest("hex");
      if (!force) {
        let same = false;
        try {
          same = unwrap(deriveKey(rootKey, "snapshot"), facts.sealed).equals(facts.sums);
        } catch {
          same = false;
        }
        if (!same) throw badRequest("could not verify hash file, possibly the snapshot is using a different set of unseal keys; use the snapshot-force API to bypass this check");
      }
      let usable = false;
      let count = 0;
      for await (const { key, value } of decodeRows(createReadStream(upload, { highWaterMark: 262_144 }))) {
        // The first byte is the format of the encryption, which differs in snapshots of other products.
        if (key === KEYRING_PATH && value[0] === 1) usable = true;
        if (++count % 5000 === 0) await new Promise((resolve) => setImmediate(resolve));
      }
      if (!usable) throw badRequest("this snapshot was not made by vault-typescript");
      const source = (): AsyncIterable<Uint8Array> => createReadStream(upload, { highWaterMark: 262_144 });
      await this.#stage(id, sha256, source());
      const { term } = node;
      const others = node.members.filter((m) => m.id !== node.id);
      const done = new Set([node.id]);
      await Promise.all(others.map(async (member) => {
        try {
          await this.#client!.request(member, "stage", { header: { id, sha256, term }, body: source() }, 600_000);
          done.add(member.id);
        } catch (error) {
          this.#logger.warn("a server did not take the content of the restore yet", { peer: member.id, error: errorMessage(error) });
        }
      }));
      const voters = node.members.filter((m) => m.voter);
      if (voters.filter((m) => done.has(m.id)).length * 2 <= voters.length) throw new LogicalError(500, "the restore was not started, because most servers could not save its content");
      await node.propose(ENTRY.restore, Buffer.from(JSON.stringify({ id, sha256 })));
      this.#logger.info("the snapshot was restored", { rows: count });
    } finally {
      closeSync(fd);
      rmSync(upload, { force: true });
    }
  }
}

/** Keeps a second server away from the same directory for as long as this process lives. */
function lockDirectory(path: string): DatabaseSync {
  const { DatabaseSync } = loadSqlite();
  const db = new DatabaseSync(join(path, "lock.db"), { timeout: 0 });
  try {
    db.exec("PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE;");
  } catch (error) {
    db.close();
    throw new Error(`another server already uses ${path}`, { cause: error });
  }
  return db;
}
