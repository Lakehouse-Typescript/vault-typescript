import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { TestContext } from "node:test";
import { ENTRY, RaftLog } from "../../src/raft/log.ts";
import { RaftNode, type Member, type Message, type MessageKind, type RaftTransport } from "../../src/raft/node.ts";
import { RaftState, encodeOps } from "../../src/raft/state.ts";
import { TermStore } from "../../src/raft/term-store.ts";
import { Logger } from "../../src/util/logger.ts";

// Long enough for a busy machine: most tests expect the leader to stay.
const TIMING = { electionMs: 1000, heartbeatMs: 50 };

/** A network that can lose, delay and cut. */
export class Network {
  readonly servers = new Map<string, Server>();
  readonly cuts = new Set<string>();
  loss = 0;
  /** Picks messages that get lost, by where they go. */
  lose: (to: string) => boolean = () => false;
  delayMs = 0;
  readonly directory = mkdtempSync(join(tmpdir(), "raft-test-"));
  readonly timing: { electionMs: number; heartbeatMs: number };

  constructor(timing = TIMING) {
    this.timing = timing;
  }

  isolate(id: string): void {
    for (const other of this.servers.keys()) if (other !== id) this.cut(id, other);
  }

  cut(a: string, b: string): void {
    this.cuts.add(`${a}>${b}`).add(`${b}>${a}`);
  }

  heal(): void {
    this.cuts.clear();
  }

  async #wire(from: string, to: string): Promise<void> {
    if (this.delayMs > 0) await new Promise((resolve) => setTimeout(resolve, Math.random() * this.delayMs));
    if (this.cuts.has(`${from}>${to}`) || Math.random() < this.loss || this.lose(to)) throw new Error("lost");
  }

  transport(from: string): RaftTransport {
    return {
      call: async (to: Member, kind: MessageKind, message: Message, timeoutMs: number, signal?: AbortSignal) => {
        const work = (async () => {
          await this.#wire(from, to.id);
          const server = this.servers.get(to.id);
          if (!server?.node) throw new Error("server is down");
          const answer = await server.node.receive(from, kind, JSON.parse(JSON.stringify({ header: message.header })).header ? { header: JSON.parse(JSON.stringify(message.header)) as Record<string, unknown>, body: message.body } : message);
          await this.#wire(to.id, from);
          return JSON.parse(JSON.stringify(answer)) as Record<string, unknown>;
        })();
        const gone = Promise.withResolvers<never>();
        const timer = setTimeout(() => gone.reject(new Error("timeout")), timeoutMs || 60_000);
        const abort = (): void => gone.reject(new Error("aborted"));
        signal?.addEventListener("abort", abort);
        try {
          return await Promise.race([work, gone.promise]);
        } finally {
          clearTimeout(timer);
          signal?.removeEventListener("abort", abort);
          work.catch(() => undefined);
          gone.promise.catch(() => undefined);
        }
      },
    };
  }

  add(id: string): Server {
    const server = new Server(this, id);
    this.servers.set(id, server);
    return server;
  }

  leader(): Server | undefined {
    return [...this.servers.values()].filter((s) => s.node?.isLeader && s.leading).sort((a, b) => b.node!.term - a.node!.term)[0];
  }

  async close(): Promise<void> {
    await Promise.all([...this.servers.values()].map((s) => s.stop()));
    rmSync(this.directory, { recursive: true, force: true });
  }
}

export class Server {
  readonly id: string;
  readonly #network: Network;
  readonly directory: string;
  node: RaftNode | undefined;
  log!: RaftLog;
  state!: RaftState;
  leading = false;
  removed = false;
  joinedAt = 0;

  constructor(network: Network, id: string) {
    this.#network = network;
    this.id = id;
    this.directory = join(network.directory, id);
  }

  start(): RaftNode {
    this.log = new RaftLog(join(this.directory, "log"));
    this.state = new RaftState(join(this.directory, "state"), { changed: () => undefined, replaced: () => undefined });
    const { applied } = this.state;
    if (this.log.lastIndex < applied.index || this.log.term(applied.index) !== applied.term) void this.log.reset(applied.index, applied.term);
    const node = new RaftNode({
      id: this.id, address: this.id, joinedAt: this.joinedAt, log: this.log, terms: new TermStore(this.directory), machine: this.state, transport: this.#network.transport(this.id), timing: this.#network.timing,
      info: () => ({ hostname: "h", apiAddress: `http://${this.id}`, clusterAddress: this.id, version: "1" }), logger: new Logger(this.id, { level: (process.env["RAFT_LOG"] ?? "off") as "off" }),
    });
    node.on("leading", () => { this.leading = true; });
    node.on("following", () => { this.leading = false; });
    node.on("removed", () => { this.removed = true; });
    this.node = node;
    return node;
  }

  /** Stops without any goodbye. */
  async stop(): Promise<void> {
    const { node } = this;
    if (!node) return;
    this.node = undefined;
    this.leading = false;
    await node.stop();
    await this.log.close();
    await this.state.close();
  }

  put(key: string, value: string): Promise<number> {
    return this.node!.propose(ENTRY.change, encodeOps([{ key, value: Buffer.from(value) }]));
  }

  get(key: string): string | undefined {
    const value = this.state.get(key);
    return value && Buffer.from(value).toString();
  }
}

export async function until<T>(check: () => T | undefined | false, what: string, ms = 10_000): Promise<T> {
  const end = Date.now() + ms;
  for (;;) {
    const found = check();
    if (found) return found;
    if (Date.now() > end) throw new Error(`waited too long for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

/** A running cluster of voters. It closes with the test, also after a failure. */
export async function cluster(t: Pick<TestContext, "after"> | undefined, size: number, timing = TIMING): Promise<Network> {
  const network = new Network(timing);
  t?.after(() => network.close());
  const first = network.add("s1");
  const node = first.start();
  await node.bootstrap();
  node.start();
  await until(() => network.leader(), "the first leader");
  for (let i = 2; i <= size; i++) await join2(network, `s${i}`);
  return network;
}

export async function join2(network: Network, id: string): Promise<Server> {
  const server = network.servers.get(id) ?? network.add(id);
  // As real servers do, it asks again when the answer got lost or somebody else leads by now: the change may have worked.
  const change = async (edit: (members: readonly Member[]) => readonly Member[]): Promise<Server> => {
    for (;;) {
      const leader = await until(() => network.leader(), "a leader");
      try {
        await leader.node!.changeMembers(edit);
        return leader;
      } catch {
        await new Promise((resolve) => setTimeout(resolve, 20));
      }
    }
  };
  const leader = await change((list) => (list.some((m) => m.id === id) ? list : [...list, { id, address: id, voter: false }]));
  server.joinedAt = leader.node!.membersIndex;
  server.start().start();
  await until(() => {
    const node = network.leader()?.node;
    return node?.peers().some((p) => p.member.id === id && p.match >= node.commitIndex && p.match > 0);
  }, `${id} to catch up`);
  await change((list) => (list.some((m) => m.id === id && m.voter) ? list : list.map((m) => (m.id === id ? { ...m, voter: true } : m))));
  return server;
}
