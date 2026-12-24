import type { Storage } from "../logical/storage.ts";
import { formatDuration, parseTtl } from "../util/duration.ts";
import { badRequest, errorMessage } from "../util/errors.ts";
import type { Logger } from "../util/logger.ts";
import type { Member, RaftNode } from "./node.ts";

export interface AutopilotConfig {
  cleanup_dead_servers: boolean;
  /** All times in seconds. */
  last_contact_threshold: number;
  dead_server_last_contact_threshold: number;
  max_trailing_logs: number;
  min_quorum: number;
  server_stabilization_time: number;
  disable_upgrade_migration: boolean;
}

const DEFAULTS: AutopilotConfig = {
  cleanup_dead_servers: false, last_contact_threshold: 10, dead_server_last_contact_threshold: 86_400, max_trailing_logs: 1000, min_quorum: 0, server_stabilization_time: 10, disable_upgrade_migration: false,
};
const DURATIONS = ["last_contact_threshold", "dead_server_last_contact_threshold", "server_stabilization_time"] as const;
const CONFIG_PATH = "raft-autopilot";

interface Health {
  healthy: boolean;
  /** When `healthy` last changed. */
  since: number;
}

/** Go's way to write a short time, such as "1.45s" or "312.5ms". */
function goTime(ms: number): string {
  if (ms <= 0) return "0s";
  if (ms < 1000) return `${Number(ms.toFixed(3))}ms`;
  const seconds = ms / 1000;
  return seconds < 60 ? `${Number(seconds.toFixed(3))}s` : formatDuration(Math.round(seconds));
}

/** Watches the servers of a cluster on the leader: promotes new ones and drops those that are gone for long. */
export class Autopilot {
  readonly #logger: Logger;
  readonly #health = new Map<string, Health>();
  #config = DEFAULTS;
  #timer: NodeJS.Timeout | undefined;
  #node: RaftNode | undefined;
  #busy = false;

  constructor(logger: Logger) {
    this.#logger = logger;
  }

  get config(): AutopilotConfig {
    return this.#config;
  }

  async start(node: RaftNode, storage: Storage): Promise<void> {
    this.stop();
    this.#config = { ...DEFAULTS, ...(await storage.getJson<Partial<AutopilotConfig>>(CONFIG_PATH)) };
    this.#node = node;
    this.#look();
    this.#timer = setInterval(() => {
      this.#look();
      void this.#act();
    }, 1000);
    this.#timer.unref();
  }

  stop(): void {
    clearInterval(this.#timer);
    this.#node = undefined;
    this.#health.clear();
  }

  async configure(storage: Storage, body: Record<string, unknown>): Promise<void> {
    const next = { ...this.#config };
    for (const name of DURATIONS) {
      if (body[name] === undefined) continue;
      try {
        next[name] = parseTtl(body[name]);
      } catch (error) {
        throw badRequest(errorMessage(error));
      }
    }
    for (const name of ["max_trailing_logs", "min_quorum"] as const) if (body[name] !== undefined) next[name] = Number(body[name]);
    for (const name of ["cleanup_dead_servers", "disable_upgrade_migration"] as const) if (body[name] !== undefined) next[name] = body[name] === true || body[name] === "true";
    if (next.disable_upgrade_migration) throw badRequest("disable_upgrade_migration is only available in Vault Enterprise");
    if (next.dead_server_last_contact_threshold < 60) throw badRequest(`dead_server_last_contact_threshold should not be set to less than 1m; received: ${next.dead_server_last_contact_threshold}`);
    if (next.cleanup_dead_servers && next.min_quorum < 3) throw badRequest(`min_quorum must be set when cleanup_dead_servers is set and it should at least be 3; cleanup_dead_servers: true, min_quorum: 0x${next.min_quorum.toString(16)}`);
    await storage.putJson(CONFIG_PATH, next);
    this.#config = next;
  }

  describe(): Record<string, unknown> {
    const config = this.#config;
    return { ...config, ...Object.fromEntries(DURATIONS.map((name) => [name, formatDuration(config[name])])) };
  }

  #rows(): { member: Member; healthy: boolean; silentFor: number; lastTerm: number; lastIndex: number; version: string }[] {
    const node = this.#node!;
    const peers = new Map(node.peers().map((p) => [p.member.id, p]));
    return node.members.map((member) => {
      if (member.id === node.id) return { member, healthy: true, silentFor: 0, lastTerm: node.term, lastIndex: node.commitIndex, version: node.leader?.info?.version ?? "" };
      const peer = peers.get(member.id);
      const silentFor = peer && peer.seen > 0 ? peer.silentFor : Infinity;
      const healthy = peer !== undefined && silentFor < this.#config.last_contact_threshold * 1000 && peer.lastTerm === node.term && peer.match + this.#config.max_trailing_logs >= node.commitIndex;
      return { member, healthy, silentFor, lastTerm: peer?.lastTerm ?? 0, lastIndex: peer?.match ?? 0, version: peer?.info?.version ?? "" };
    });
  }

  #look(): void {
    const node = this.#node;
    if (!node?.isLeader) return;
    const now = Date.now();
    const rows = this.#rows();
    for (const id of this.#health.keys()) if (!rows.some((r) => r.member.id === id)) this.#health.delete(id);
    for (const { member, healthy } of rows) {
      const known = this.#health.get(member.id);
      if (!known) this.#health.set(member.id, { healthy, since: now });
      else if (known.healthy !== healthy) {
        known.healthy = healthy;
        known.since = now;
      }
    }
  }

  async #act(): Promise<void> {
    const node = this.#node;
    if (this.#busy || !node?.isLeader) return;
    this.#busy = true;
    try {
      const now = Date.now();
      const rows = this.#rows();
      const ready = rows.find(({ member }) => {
        const health = this.#health.get(member.id);
        return !member.voter && !member.observer && health?.healthy && now - health.since >= this.#config.server_stabilization_time * 1000;
      });
      if (ready) {
        await node.changeMembers((list) => list.map((m) => (m.id === ready.member.id ? { ...m, voter: true } : m)));
        this.#logger.info("a server became a voter", { server: ready.member.id });
        return;
      }
      if (!this.#config.cleanup_dead_servers) return;
      const dead = rows.find(({ member, silentFor }) => {
        const health = this.#health.get(member.id);
        // A new leader has not heard from anybody yet, so its own watch has to last that long too.
        const least = this.#config.dead_server_last_contact_threshold * 1000;
        return health && !health.healthy && silentFor > least && now - health.since > least;
      });
      if (!dead) return;
      const voters = rows.filter((r) => r.member.voter);
      const left = voters.filter((r) => r !== dead);
      if (left.length < this.#config.min_quorum || left.filter((r) => r.healthy).length * 2 <= voters.length) return;
      await node.changeMembers((list) => list.filter((m) => m.id !== dead.member.id));
      this.#logger.warn("a server was gone for too long and is no longer a member", { server: dead.member.id });
    } catch (error) {
      this.#logger.debug("autopilot could not change the members", { error: errorMessage(error) });
    } finally {
      this.#busy = false;
    }
  }

  state(): Record<string, unknown> {
    const node = this.#node;
    if (!node?.isLeader) return {};
    this.#look();
    const rows = this.#rows();
    const voters = rows.filter((r) => r.member.voter);
    const quorum = Math.floor(voters.length / 2) + 1;
    return {
      healthy: rows.every((r) => r.healthy),
      failure_tolerance: Math.max(0, voters.filter((r) => r.healthy).length - quorum),
      leader: node.id,
      voters: voters.map((r) => r.member.id),
      servers: Object.fromEntries(rows.map((r) => [r.member.id, {
        id: r.member.id, name: r.member.id, address: r.member.address, node_status: r.silentFor > this.#config.last_contact_threshold * 1000 ? "failed" : "alive",
        last_contact: r.silentFor === Infinity ? "0s" : goTime(r.silentFor), last_term: r.lastTerm, last_index: r.lastIndex, healthy: r.healthy, stable_since: new Date(this.#health.get(r.member.id)?.since ?? Date.now()).toISOString(),
        status: r.member.id === node.id ? "leader" : r.member.voter ? "voter" : "non-voter", version: r.version, node_type: r.member.voter ? "voter" : "non-voter",
      }])),
    };
  }
}
