import { EventEmitter } from "node:events";
import { errorMessage } from "../util/errors.ts";
import type { Logger } from "../util/logger.ts";
import { Mutex, withTimeout } from "../util/sync.ts";
import { ENTRY, decodeEntries, encodeEntry, type Entry, type EntryType, type RaftLog } from "./log.ts";
import type { TermStore } from "./term-store.ts";

export interface Member {
  readonly id: string;
  /** Host and port of the cluster listener. */
  readonly address: string;
  /** Others only receive data and don't count for a majority. */
  readonly voter: boolean;
  /** Never becomes a voter on its own. */
  readonly observer?: boolean;
}

/** What a server tells the others about itself with every heartbeat. */
export interface MemberInfo {
  readonly hostname: string;
  readonly apiAddress: string;
  readonly clusterAddress: string;
  readonly version: string;
}

export interface SnapshotMeta {
  readonly index: number;
  readonly term: number;
  readonly members: readonly Member[];
  readonly membersIndex: number;
}

export interface SnapshotSource {
  readonly meta: SnapshotMeta;
  /** Entries of the state as length, key and value. */
  readonly content: AsyncIterable<Uint8Array>;
  close(): void;
}

/** The replicated state. Calls never overlap. */
export interface StateMachine {
  readonly applied: SnapshotMeta;
  apply(entries: readonly Entry[], applied: SnapshotMeta): void | Promise<void>;
  snapshot(): SnapshotSource;
  /** Replaces the whole state. */
  install(meta: SnapshotMeta, content: AsyncIterable<Uint8Array>): Promise<void>;
}

export type MessageKind = "vote" | "heartbeat" | "append" | "snapshot" | "take-over";

export interface Message {
  readonly header: Record<string, unknown>;
  readonly body?: Buffer | AsyncIterable<Uint8Array> | undefined;
}

export interface RaftTransport {
  /** Sends a message to another server and waits for its answer. */
  call(to: Member, kind: MessageKind, message: Message, timeoutMs: number, signal?: AbortSignal): Promise<Record<string, unknown>>;
}

export interface RaftTiming {
  /** Shortest wait for a sign of the leader, in milliseconds. The longest is twice as much. */
  electionMs: number;
  heartbeatMs: number;
}

export interface RaftNodeOptions {
  readonly id: string;
  readonly address: string;
  /** Entry that made this server a member. Older entries may still talk about a former life of the same name. */
  readonly joinedAt: number;
  readonly log: RaftLog;
  readonly terms: TermStore;
  readonly machine: StateMachine;
  readonly transport: RaftTransport;
  readonly timing: RaftTiming;
  readonly info: () => MemberInfo;
  readonly logger: Logger;
}

export class NotLeaderError extends Error {
  override readonly name = "NotLeaderError";
  constructor(message = "this server is not the leader") {
    super(message);
  }
}

/** Thrown by a state machine that lacks something the entry refers to. */
export class NeedsSnapshotError extends Error {
  override readonly name = "NeedsSnapshotError";
}

interface Peer {
  member: Member;
  next: number;
  match: number;
  /** When the newest answered message was sent. */
  contactAt: number;
  /** Wall clock of the last answer. */
  seen: number;
  info: MemberInfo | undefined;
  appliedIndex: number;
  lastTerm: number;
  echoMs: number;
  clockSkewMs: number;
  wake: () => void;
  readonly stop: AbortController;
  /** The member is gone and this only delivers the news. */
  leaving: boolean;
  /** The other server can't go on with the log alone. */
  needsSnapshot: boolean;
  failing: boolean;
}

export interface PeerStatus {
  readonly member: Member;
  readonly match: number;
  readonly appliedIndex: number;
  readonly lastTerm: number;
  /** Milliseconds since the last contact. */
  readonly silentFor: number;
  readonly seen: number;
  readonly info: MemberInfo | undefined;
  readonly echoMs: number;
  readonly clockSkewMs: number;
}

type Role = "follower" | "candidate" | "leader" | "stopped";

interface Proposal {
  readonly term: number;
  resolve(index: number): void;
  reject(error: Error): void;
}

interface Events {
  /** This server leads and has applied everything that was confirmed before. */
  leading: [term: number];
  /** This server no longer leads. Sent before anything else happens in the new term. */
  following: [];
  /** This server was taken out of the cluster. */
  removed: [];
  /** The log can't be written any more. */
  failed: [error: Error];
}

const now = (): number => performance.now();

/**
 * Raft consensus: elections with a pre-vote, a leader lease for reads, batched replication, snapshots for servers
 * that are far behind, members that change one at a time and hand-over of the leadership.
 */
export class RaftNode extends EventEmitter<Events> {
  readonly #options: RaftNodeOptions;
  readonly #log: RaftLog;
  readonly #logger: Logger;
  #role: Role = "follower";
  #leader: { id: string; info: MemberInfo | undefined; activeTime: string } | undefined;
  #commit: number;
  /** Members by the index of the entry that named them, newest last. */
  #members: { index: number; list: readonly Member[] }[];
  readonly #peers = new Map<string, Peer>();
  readonly #proposals = new Map<number, Proposal>();
  /** Order of everything that changes the log from outside. */
  readonly #inbox = new Mutex();
  #lastContact = now();
  #electionTimer: NodeJS.Timeout | undefined;
  #heartbeatTimer: NodeJS.Timeout | undefined;
  #applying: Promise<void> | undefined;
  #flushing = false;
  #leadingSince = 0;
  #firstOwnIndex = 0;
  #announced = false;
  #handingOver = false;
  #activeTime = "";
  /** No candidacy before this moment, after a hand-over or trouble with the disk. */
  #quietUntil = 0;
  #removed = false;
  #waitingForApply: { index: number; resolve: () => void; reject: (error: Error) => void }[] = [];

  constructor(options: RaftNodeOptions) {
    super();
    this.#options = options;
    this.#log = options.log;
    this.#logger = options.logger;
    const applied = options.machine.applied;
    this.#commit = applied.index;
    this.#members = [{ index: applied.membersIndex, list: applied.members }];
    for (let index = Math.max(applied.index + 1, this.#log.firstIndex); index <= this.#log.lastIndex;) {
      const entries = this.#log.read(index);
      for (const entry of entries) if (entry.type === ENTRY.members) this.#members.push({ index: entry.index, list: decodeMembers(entry.data) });
      index += entries.length;
    }
  }

  // ---- What others may ask ------------------------------------------------------------------------------------

  get id(): string {
    return this.#options.id;
  }

  get term(): number {
    return this.#options.terms.state.term;
  }

  get role(): Role {
    return this.#role;
  }

  get isLeader(): boolean {
    return this.#role === "leader";
  }

  get commitIndex(): number {
    return this.#commit;
  }

  get appliedIndex(): number {
    return this.#options.machine.applied.index;
  }

  get members(): readonly Member[] {
    return this.#members.at(-1)!.list;
  }

  get membersIndex(): number {
    return this.#members.at(-1)!.index;
  }

  get leader(): { id: string; info: MemberInfo | undefined; activeTime: string } | undefined {
    return this.#role === "leader" ? { id: this.id, info: this.#options.info(), activeTime: this.#activeTime } : this.#leader;
  }

  set activeTime(time: string) {
    this.#activeTime = time;
  }

  /** Milliseconds since the leader was heard, or since the majority was heard on the leader. */
  get silentFor(): number {
    return now() - (this.isLeader ? this.#majorityContact() : this.#lastContact);
  }

  peers(): PeerStatus[] {
    return [...this.#peers.values()].map((peer) => ({
      member: peer.member, match: peer.match, appliedIndex: peer.appliedIndex, lastTerm: peer.lastTerm, silentFor: now() - peer.contactAt, seen: peer.seen, info: peer.info, echoMs: peer.echoMs, clockSkewMs: peer.clockSkewMs,
    }));
  }

  // ---- Life ---------------------------------------------------------------------------------------------------

  /** Turns an empty server into the first member of a new cluster. */
  async bootstrap(): Promise<void> {
    if (this.#log.lastIndex > 0 || this.members.length > 0) throw new Error("cluster already has state");
    const list: Member[] = [{ id: this.id, address: this.#options.address, voter: true }];
    this.#options.terms.save({ term: 1, votedFor: this.id });
    this.#log.append([{ index: 1, term: 1, type: ENTRY.members, data: encodeMembers(list) }]);
    await this.#log.flush();
    this.#members.push({ index: 1, list });
  }

  start(): void {
    this.#lastContact = now();
    if (this.members.length === 1 && this.members[0]!.id === this.id && this.members[0]!.voter) void this.#campaign(false);
    else this.#resetElectionTimer();
  }

  async stop(): Promise<void> {
    if (this.#role === "stopped") return;
    this.#leave("stopped");
    clearTimeout(this.#electionTimer);
    await this.#inbox.run(() => undefined);
    await this.#applying?.catch(() => undefined);
    for (const waiting of this.#waitingForApply.splice(0)) waiting.reject(new NotLeaderError("this server stops"));
  }

  #isVoter(): boolean {
    return this.members.some((m) => m.id === this.id && m.voter);
  }

  get #voters(): readonly Member[] {
    return this.members.filter((m) => m.voter);
  }

  // ---- Elections ----------------------------------------------------------------------------------------------

  #resetElectionTimer(): void {
    clearTimeout(this.#electionTimer);
    if (this.#role === "stopped" || this.#role === "leader") return;
    const { electionMs } = this.#options.timing;
    const wait = Math.max(electionMs * (1 + Math.random()), this.#quietUntil - now());
    this.#electionTimer = setTimeout(() => {
      // When this process was the one that stood still, the leader's messages wait in the sockets. Read them first.
      const before = this.#lastContact;
      setTimeout(() => {
        if (this.#role === "stopped" || this.#role === "leader") return;
        if (this.#lastContact !== before && now() - this.#lastContact < electionMs) this.#resetElectionTimer();
        else void this.#campaign(true);
      }, 20);
    }, wait);
  }

  /** Asks for votes. The first round changes nothing, so a server that comes back doesn't disturb a working cluster. */
  async #campaign(preVote: boolean, handedOver = false): Promise<void> {
    if (this.#role === "stopped" || this.#role === "leader") return;
    this.#resetElectionTimer();
    this.#leader = undefined;
    const others = this.members.filter((m) => m.id !== this.id);
    const { terms, transport, timing } = this.#options;
    const real = !preVote && this.#isVoter();
    if (!preVote && !real) return;
    const term = this.term + 1;
    if (real) {
      try {
        terms.save({ term, votedFor: this.id });
      } catch (error) {
        this.#logger.error("the vote can't be saved", { error: errorMessage(error) });
        return;
      }
      this.#role = "candidate";
      this.#logger.info("asks for votes", { term });
    }
    const header = { term, lastIndex: this.#log.lastIndex, lastTerm: this.#log.lastTerm, membersIndex: Math.max(this.membersIndex, this.#options.joinedAt), preVote, handedOver };
    const granted = new Set([this.id]);
    const removedBy = new Set<string>();
    const won = Promise.withResolvers<boolean>();
    const count = (): void => {
      const voters = this.#voters;
      if (this.#isVoter() && voters.filter((m) => granted.has(m.id)).length * 2 > voters.length) won.resolve(true);
    };
    count();
    void Promise.all(others.map(async (member) => {
      try {
        const answer = await transport.call(member, "vote", { header }, timing.electionMs);
        if (answer["removed"] === true) removedBy.add(member.id);
        if (answer["granted"] === true) granted.add(member.id);
        else if (Number(answer["term"]) > this.term) this.#seeTerm(Number(answer["term"]));
        count();
      } catch (error) {
        this.#logger.debug("no answer to a request for a vote", { peer: member.id, error: errorMessage(error) });
      }
    })).then(() => won.resolve(false));
    const success = await won.promise;
    if (removedBy.size > 0 && !success && removedBy.size * 2 >= others.filter((m) => m.voter).length) {
      this.#markRemoved();
      return;
    }
    if (!success || (this.#role as Role) === "stopped" || (this.#role as Role) === "leader") return;
    if (preVote) {
      if (this.term === term - 1 && now() - this.#lastContact >= timing.electionMs) await this.#campaign(false);
    } else if (this.term === term && this.#role === "candidate") this.#lead();
  }

  #markRemoved(): void {
    if (this.#removed) return;
    this.#removed = true;
    this.#logger.error("this server was removed from the cluster");
    this.#leave("stopped");
    clearTimeout(this.#electionTimer);
    this.emit("removed");
  }

  #seeTerm(term: number): void {
    if (term <= this.term) return;
    this.#options.terms.save({ term, votedFor: "" });
    this.#leave("follower");
  }

  /** Stops leading or asking for votes. */
  #leave(role: "follower" | "stopped"): void {
    const led = this.#role === "leader";
    this.#role = role;
    this.#handingOver = false;
    if (led) {
      clearInterval(this.#heartbeatTimer);
      for (const peer of this.#peers.values()) peer.stop.abort();
      this.#peers.clear();
      this.#leader = undefined;
      this.#activeTime = "";
      this.#lastContact = now();
      if (this.#announced) {
        this.#announced = false;
        this.emit("following");
      }
      const error = new NotLeaderError("this server lost the leadership; whether the change was saved is unknown");
      for (const proposal of this.#proposals.values()) proposal.reject(error);
      this.#proposals.clear();
      this.#logger.info("no longer leads", { term: this.term });
    }
    this.#resetElectionTimer();
  }

  #lead(): void {
    clearTimeout(this.#electionTimer);
    this.#role = "leader";
    this.#leadingSince = now();
    this.#leader = undefined;
    this.#logger.info("leads the cluster", { term: this.term });
    this.#syncPeers();
    this.#heartbeatTimer = setInterval(() => this.#tick(), this.#options.timing.heartbeatMs);
    this.#tick();
    // Entries of earlier terms only count once one of this term is confirmed.
    this.#firstOwnIndex = this.#log.lastIndex + 1;
    try {
      this.#appendOwn(ENTRY.empty, Buffer.alloc(0));
    } catch (error) {
      this.#diskTrouble(error);
    }
  }

  #tick(): void {
    if (this.#role !== "leader") return;
    const { electionMs } = this.#options.timing;
    if (this.silentFor > electionMs * 2 && now() - this.#leadingSince > electionMs * 2) {
      this.#logger.warn("lost contact to the majority");
      this.#leave("follower");
      return;
    }
    if (this.#log.stalledFor > electionMs * 5 && this.#voters.length > 1) {
      this.#logger.error("the disk does not answer");
      this.#quietUntil = now() + electionMs * 10;
      this.#leave("follower");
      return;
    }
    for (const peer of this.#peers.values()) void this.#beat(peer);
  }

  async #beat(peer: Peer): Promise<void> {
    const { transport, timing, info } = this.#options;
    const sentAt = now();
    const clock = Date.now();
    try {
      const answer = await transport.call(peer.member, "heartbeat", { header: { term: this.term, leader: this.id, info: info(), activeTime: this.#activeTime, commit: Math.min(this.#commit, peer.match), lastEcho: peer.seen, echoMs: Math.round(peer.echoMs) } }, timing.electionMs, peer.stop.signal);
      if (!this.isLeader) return;
      if (Number(answer["term"]) > this.term) this.#seeTerm(Number(answer["term"]));
      else {
        this.#heard(peer, sentAt);
        peer.info = answer["info"] as MemberInfo;
        peer.appliedIndex = Number(answer["applied"]);
        peer.lastTerm = Number(answer["lastTerm"]);
        peer.needsSnapshot = answer["needsSnapshot"] === true;
        if (peer.needsSnapshot) peer.wake();
        peer.echoMs = now() - sentAt;
        peer.clockSkewMs = Math.round(Number(answer["clock"]) - (clock + peer.echoMs / 2));
      }
    } catch (error) {
      if (!peer.stop.signal.aborted && !peer.failing) this.#logger.debug("no answer to a heartbeat", { peer: peer.member.id, error: errorMessage(error) });
    }
  }

  #heard(peer: Peer, sentAt: number): void {
    if (sentAt > peer.contactAt) peer.contactAt = sentAt;
    peer.seen = Date.now();
  }

  /** The moment at which more than half of the voters still followed this leader. */
  #majorityContact(): number {
    const voters = this.#voters;
    const times = voters.map((m) => (m.id === this.id ? now() : (this.#peers.get(m.id)?.contactAt ?? 0))).sort((a, b) => b - a);
    return times[Math.floor(voters.length / 2)] ?? 0;
  }

  /**
   * Whether no other server can lead right now. Followers refuse votes for `electionMs` after a sign of the
   * leader, so reads from memory are safe a little shorter than that.
   */
  get hasLease(): boolean {
    return this.isLeader && !this.#handingOver && now() - this.#majorityContact() < this.#options.timing.electionMs * 0.9;
  }

  /** Waits until this server is known to still lead. */
  async confirmLeadership(): Promise<void> {
    const deadline = now() + this.#options.timing.electionMs * 2;
    while (!this.hasLease) {
      if (!this.isLeader || now() > deadline) throw new NotLeaderError();
      for (const peer of this.#peers.values()) void this.#beat(peer);
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
  }

  // ---- Writing ------------------------------------------------------------------------------------------------

  /** Adds an entry and resolves once it is confirmed by the majority and applied here. */
  propose(type: EntryType, data: Buffer): Promise<number> {
    if (!this.isLeader || this.#handingOver) return Promise.reject(new NotLeaderError());
    return new Promise((resolve, reject) => {
      let index: number;
      try {
        index = this.#appendOwn(type, data);
      } catch (error) {
        reject(error as Error);
        return;
      }
      this.#proposals.set(index, { term: this.term, resolve, reject });
    });
  }

  #appendOwn(type: EntryType, data: Buffer): number {
    const index = this.#log.lastIndex + 1;
    this.#log.append([{ index, term: this.term, type, data }]);
    if (type === ENTRY.members) this.#setMembers(index, decodeMembers(data));
    if (!this.#flushing) {
      this.#flushing = true;
      // Everything proposed in this turn of the event loop goes out together.
      setImmediate(() => void this.#flushOwn());
    }
    return index;
  }

  async #flushOwn(): Promise<void> {
    for (const peer of this.#peers.values()) peer.wake();
    try {
      while (this.isLeader && this.#log.durableIndex < this.#log.lastIndex) {
        await this.#log.flush();
        if (this.#troubles.size > 0) this.#recovered(LOG_TROUBLE, "the log can be written again");
        this.#advanceCommit();
        for (const peer of this.#peers.values()) peer.wake();
      }
    } catch (error) {
      this.#diskTrouble(error);
    } finally {
      this.#flushing = false;
    }
    if (this.isLeader && this.#log.durableIndex < this.#log.lastIndex && !this.#flushing) {
      this.#flushing = true;
      setImmediate(() => void this.#flushOwn());
    }
  }

  /** Problems that go on. Each is logged when it starts and when it ends, not with every attempt. */
  readonly #troubles = new Set<string>();

  #trouble(what: string, error: unknown): void {
    if (this.#troubles.has(what)) return;
    this.#troubles.add(what);
    this.#logger.error(what, { error: errorMessage(error) });
  }

  #recovered(what: string, news: string): void {
    if (this.#troubles.delete(what)) this.#logger.info(news);
  }

  #diskTrouble(error: unknown): void {
    this.#trouble(LOG_TROUBLE, error);
    this.#dropLostMembers();
    const failure = this.#log.failure;
    if (!failure && this.isLeader && this.#announced && this.#peers.size === 0) {
      // Nobody else has seen the lost entries, so this server can simply go on.
      for (const [index, proposal] of this.#proposals) {
        if (index <= this.#log.lastIndex) continue;
        this.#proposals.delete(index);
        proposal.reject(error instanceof Error ? error : new Error(String(error)));
      }
      return;
    }
    this.#quietUntil = now() + this.#options.timing.electionMs * (this.#voters.length > 1 ? 10 : 1);
    if (this.#role !== "stopped") this.#leave(failure ? "stopped" : "follower");
    if (failure) this.emit("failed", failure);
  }

  #dropLostMembers(): void {
    while (this.#members.length > 1 && this.#members.at(-1)!.index > this.#log.lastIndex) this.#members.pop();
  }

  #advanceCommit(): void {
    if (!this.isLeader) return;
    const voters = this.#voters;
    const matches = voters.map((m) => (m.id === this.id ? this.#log.durableIndex : (this.#peers.get(m.id)?.match ?? 0))).sort((a, b) => b - a);
    const index = matches[Math.floor(voters.length / 2)] ?? 0;
    if (index > this.#commit && this.#log.term(index) === this.term) {
      this.#commit = index;
      this.#apply();
    }
  }

  /** Brings the state up to the confirmed end of the log. */
  #apply(): void {
    if (this.#installing) return;
    this.#applying ??= this.#applyAll().catch((error: unknown) => {
      if (error instanceof NeedsSnapshotError) this.#needsSnapshot = true;
      else this.#trouble(APPLY_TROUBLE, error);
      if (this.#log.failure) {
        this.#leave("stopped");
        this.emit("failed", this.#log.failure);
      } else if (this.isLeader) {
        this.#quietUntil = now() + this.#options.timing.electionMs * 10;
        this.#leave("follower");
      }
      return new Promise<void>((resolve) => setTimeout(resolve, 500));
    }).finally(() => {
      this.#applying = undefined;
      if (this.#role !== "stopped" && this.appliedIndex < this.#commit) this.#apply();
    });
  }

  async #applyAll(): Promise<void> {
    const { machine } = this.#options;
    while (machine.applied.index < this.#commit) {
      const entries = this.#log.read(machine.applied.index + 1, 2_097_152, this.#commit);
      // A restore replaces everything, so it never shares a step with other entries.
      const restore = entries.findIndex((entry) => entry.type === ENTRY.restore);
      if (restore >= 0) entries.length = Math.max(restore, 1);
      const last = entries.at(-1);
      if (!last) throw new Error(`entry ${machine.applied.index + 1} is missing`);
      const members = this.#members.findLast((m) => m.index <= last.index)!;
      await machine.apply(entries, { index: last.index, term: last.term, members: members.list, membersIndex: members.index });
      for (const { index } of entries) {
        const proposal = this.#proposals.get(index);
        if (!proposal) continue;
        this.#proposals.delete(index);
        proposal.resolve(index);
      }
      if (this.#troubles.size > 0) this.#recovered(APPLY_TROUBLE, "confirmed changes can be applied again");
      this.#afterApply(last.index);
      // Requests get their turn between two batches.
      if (machine.applied.index < this.#commit) await new Promise((resolve) => setImmediate(resolve));
    }
  }

  #afterApply(index: number): void {
    this.#waitingForApply = this.#waitingForApply.filter((waiting) => {
      if (waiting.index > index) return true;
      waiting.resolve();
      return false;
    });
    while (this.#members.length > 1 && this.#members[1]!.index <= index) this.#members.shift();
    if (this.isLeader && !this.#announced && index >= this.#firstOwnIndex) {
      this.#announced = true;
      this.emit("leading", this.term);
    }
    if (this.membersIndex <= index && this.membersIndex > this.#options.joinedAt && !this.members.some((m) => m.id === this.id)) {
      // A leader that took itself out leaves once the others know.
      setTimeout(() => this.#markRemoved(), this.isLeader ? this.#options.timing.heartbeatMs * 2 : 0);
    }
  }

  /** Resolves once the state contains an entry. */
  waitForApplied(index: number): Promise<void> {
    if (this.appliedIndex >= index) return Promise.resolve();
    if (this.#role === "stopped") return Promise.reject(new NotLeaderError("this server stops"));
    return new Promise((resolve, reject) => this.#waitingForApply.push({ index, resolve, reject }));
  }

  // ---- Members ------------------------------------------------------------------------------------------------

  #setMembers(index: number, list: readonly Member[]): void {
    this.#members.push({ index, list });
    if (this.isLeader) this.#syncPeers();
  }

  #syncPeers(): void {
    for (const member of this.members) {
      if (member.id === this.id) continue;
      const known = this.#peers.get(member.id);
      // A server that comes back after its removal may have lost its data, so nothing known about it counts.
      if (known && !known.leaving && known.member.address === member.address) known.member = member;
      else {
        known?.stop.abort();
        const peer: Peer = { member, next: this.#log.lastIndex + 1, match: 0, contactAt: 0, seen: 0, info: undefined, appliedIndex: 0, lastTerm: 0, echoMs: 0, clockSkewMs: 0, wake: () => undefined, stop: new AbortController(), leaving: false, needsSnapshot: false, failing: false };
        this.#peers.set(member.id, peer);
        void this.#replicate(peer);
      }
    }
    for (const [id, peer] of this.#peers) {
      if (peer.leaving || this.members.some((m) => m.id === id)) continue;
      peer.leaving = true;
      // The one who leaves should hear about it, so it gets the log for a little longer.
      setTimeout(() => {
        if (this.#peers.get(id) !== peer) return;
        peer.stop.abort();
        this.#peers.delete(id);
      }, this.#options.timing.electionMs).unref();
    }
  }

  /** Changes one member. Waits while another change is on its way. */
  async changeMembers(change: (members: readonly Member[]) => readonly Member[]): Promise<void> {
    if (!this.isLeader) throw new NotLeaderError();
    const end = now() + this.#options.timing.electionMs * 4;
    for (;;) {
      const pending = Math.max(this.#firstOwnIndex, this.membersIndex);
      if (this.#commit >= pending) break;
      await withTimeout(this.waitForApplied(pending), Math.max(1, end - now()), "another change of the members is on its way");
      if (!this.isLeader) throw new NotLeaderError();
    }
    const before = this.members;
    const next = change(before);
    if (next === before) return;
    const different = [...before, ...next].filter((m) => !before.some((o) => sameMember(o, m)) || !next.some((o) => sameMember(o, m)));
    if (new Set(different.map((m) => m.id)).size > 1) throw new Error("only one member can change at a time");
    if (!next.some((m) => m.voter)) throw new Error("a cluster needs a voter");
    await this.propose(ENTRY.members, encodeMembers(next));
  }

  // ---- Replication --------------------------------------------------------------------------------------------

  async #replicate(peer: Peer): Promise<void> {
    const { signal } = peer.stop;
    const { timing } = this.#options;
    let pause = 0;
    while (!signal.aborted && this.isLeader) {
      if (peer.next > this.#log.lastIndex && peer.match === this.#log.lastIndex && peer.appliedIndex >= this.#commit) await this.#sleepPeer(peer, timing.electionMs);
      else if (pause > 0) await this.#sleepPeer(peer, pause);
      if (signal.aborted || !this.isLeader) return;
      try {
        await this.#send(peer);
        if (peer.failing) this.#logger.info("a server can be reached again", { peer: peer.member.id });
        peer.failing = false;
        pause = peer.next > this.#log.lastIndex ? timing.heartbeatMs : 0;
      } catch (error) {
        if (signal.aborted) return;
        if (!peer.failing) this.#logger.warn("a server can't be reached", { peer: peer.member.id, error: errorMessage(error) });
        peer.failing = true;
        // Without this, a new entry would wake the loop over and over while the other server is away.
        await new Promise((resolve) => setTimeout(resolve, timing.heartbeatMs / 2));
        pause = timing.heartbeatMs;
      }
    }
  }

  #sleepPeer(peer: Peer, ms: number): Promise<void> {
    return new Promise((resolve) => {
      const done = (): void => {
        clearTimeout(timer);
        peer.stop.signal.removeEventListener("abort", done);
        peer.wake = () => undefined;
        resolve();
      };
      const timer = setTimeout(done, ms);
      peer.stop.signal.addEventListener("abort", done);
      peer.wake = done;
    });
  }

  async #send(peer: Peer): Promise<void> {
    const { transport, timing } = this.#options;
    const prevIndex = peer.next - 1;
    const prevTerm = this.#log.term(prevIndex);
    if (prevTerm === undefined || peer.next < this.#log.firstIndex || peer.needsSnapshot) return this.#sendSnapshot(peer);
    const entries = this.#log.read(peer.next);
    const term = this.term;
    const sentAt = now();
    const commit = this.#commit;
    const answer = await transport.call(peer.member, "append", {
      header: { term, leader: this.id, prevIndex, prevTerm, commit }, body: Buffer.concat(entries.map(encodeEntry)),
    }, Math.max(timing.electionMs * 4, 10_000), peer.stop.signal);
    if (!this.isLeader || this.term !== term) return;
    if (Number(answer["term"]) > term) {
      this.#seeTerm(Number(answer["term"]));
      return;
    }
    this.#heard(peer, sentAt);
    if (answer["ok"] === true) {
      const match = prevIndex + entries.length;
      peer.appliedIndex = Math.max(peer.appliedIndex, Math.min(commit, match));
      if (match >= peer.match) {
        peer.match = match;
        peer.next = match + 1;
      }
      this.#advanceCommit();
      return;
    }
    if (answer["error"]) throw new Error(String(answer["error"]));
    // The other log differs. Skip back over a whole term at once.
    const conflictTerm = Number(answer["conflictTerm"] ?? 0);
    let next = Number(answer["conflictIndex"]);
    if (conflictTerm > 0) {
      let index = Math.min(prevIndex, this.#log.lastIndex);
      while (index >= this.#log.firstIndex && this.#log.term(index)! > conflictTerm) index--;
      if (this.#log.term(index) === conflictTerm) next = index + 1;
    }
    peer.next = Math.max(peer.match + 1, Math.min(next, prevIndex));
  }

  async #sendSnapshot(peer: Peer): Promise<void> {
    const snapshot = this.#options.machine.snapshot();
    this.#logger.info("sends a snapshot", { peer: peer.member.id, index: snapshot.meta.index });
    try {
      const answer = await this.#options.transport.call(peer.member, "snapshot", { header: { term: this.term, leader: this.id, snapshot: snapshot.meta }, body: snapshot.content }, 0, peer.stop.signal);
      if (!this.isLeader) return;
      if (Number(answer["term"]) > this.term) this.#seeTerm(Number(answer["term"]));
      else if (answer["ok"] === true) {
        peer.match = Math.max(peer.match, snapshot.meta.index);
        peer.next = peer.match + 1;
        peer.needsSnapshot = false;
        this.#advanceCommit();
      } else throw new Error(String(answer["error"] ?? "the snapshot was refused"));
    } finally {
      snapshot.close();
    }
  }

  // ---- Messages from other servers ----------------------------------------------------------------------------

  async receive(from: string, kind: MessageKind, message: Message): Promise<Record<string, unknown>> {
    if (this.#role === "stopped") throw new Error("this server does not take part");
    const { header } = message;
    switch (kind) {
      case "vote": return this.#receiveVote(from, header);
      case "heartbeat": return this.#receiveHeartbeat(header);
      case "append": return this.#receiveAppend(header, message.body as Buffer);
      case "snapshot": return this.#receiveSnapshot(header, message.body as AsyncIterable<Uint8Array>);
      case "take-over":
        if (Number(header["term"]) !== this.term) return { term: this.term, ok: false };
        // The old leader stopped serving before it sent this.
        this.#quietUntil = 0;
        void this.#campaign(false, true);
        return { term: this.term, ok: true };
    }
  }

  #receiveVote(from: string, header: Record<string, unknown>): Record<string, unknown> {
    const term = Number(header["term"]);
    const { terms, timing } = this.#options;
    // Judge by what the majority agreed on, unless the other one knows something newer. With the same entry it may only miss that it is confirmed.
    const agreed = this.#options.machine.applied;
    if (agreed.membersIndex >= Number(header["membersIndex"]) && !agreed.members.some((m) => m.id === from)) return { term: this.term, granted: false, removed: true };
    if (term < this.term) return { term: this.term, granted: false };
    const leaderAlive = this.isLeader ? this.silentFor < timing.electionMs : now() - this.#lastContact < timing.electionMs;
    if (leaderAlive && header["handedOver"] !== true) return { term: this.term, granted: false };
    const newer = Number(header["lastTerm"]) > this.#log.lastTerm || (Number(header["lastTerm"]) === this.#log.lastTerm && Number(header["lastIndex"]) >= this.#log.lastIndex);
    if (header["preVote"] === true) return { term: this.term, granted: newer && term > this.term };
    if (term > this.term) {
      terms.save({ term, votedFor: "" });
      this.#leave("follower");
    }
    const { votedFor } = terms.state;
    if (!newer || (votedFor !== "" && votedFor !== from)) return { term: this.term, granted: false };
    terms.save({ term, votedFor: from });
    this.#lastContact = now();
    this.#resetElectionTimer();
    return { term, granted: true };
  }

  /** Accepts the sender as leader when its term is current. */
  #follow(header: Record<string, unknown>): boolean {
    const term = Number(header["term"]);
    if (term < this.term) return false;
    if (term > this.term) this.#seeTerm(term);
    else if (this.#role === "candidate") this.#leave("follower");
    else if (this.#role === "leader") throw new Error("two leaders in one term");
    const id = String(header["leader"]);
    if (this.#leader?.id !== id) {
      this.#leader = { id, info: undefined, activeTime: "" };
      this.#logger.info("follows a leader", { leader: id, term });
    }
    this.#lastContact = now();
    this.#resetElectionTimer();
    return true;
  }

  #receiveHeartbeat(header: Record<string, unknown>): Record<string, unknown> {
    if (!this.#follow(header)) return { term: this.term };
    this.#leader = { id: String(header["leader"]), info: header["info"] as MemberInfo, activeTime: String(header["activeTime"]) };
    this.#echo = { at: Date.now(), ms: Number(header["echoMs"] ?? 0) };
    this.#raiseCommit(Number(header["commit"]));
    return { term: this.term, applied: this.appliedIndex, lastTerm: this.#log.lastTerm, info: this.#options.info(), clock: Date.now(), needsSnapshot: this.#needsSnapshot };
  }

  /** Set while the next confirmed entry can only be followed with a snapshot of the leader. */
  #needsSnapshot = false;
  #installing = false;

  #echo = { at: 0, ms: 0 };

  /** Last heartbeat of the leader, for the health endpoint. */
  get lastEcho(): { readonly at: number; readonly ms: number } {
    return this.#echo;
  }

  #raiseCommit(index: number): void {
    if (index <= this.#commit) return;
    this.#commit = Math.max(this.#commit, Math.min(index, this.#log.durableIndex));
    if (this.appliedIndex < this.#commit) this.#apply();
  }

  async #receiveAppend(header: Record<string, unknown>, body: Buffer): Promise<Record<string, unknown>> {
    if (!this.#follow(header)) return { term: this.term, ok: false };
    const entries = decodeEntries(body);
    return this.#inbox.run(async () => {
      const term = Number(header["term"]);
      if (term !== this.term || this.#role === "stopped") return { term: this.term, ok: false };
      const log = this.#log;
      const prevIndex = Number(header["prevIndex"]);
      if (prevIndex > log.lastIndex) return { term, ok: false, conflictIndex: log.lastIndex + 1 };
      const known = log.term(prevIndex);
      if (known === undefined ? prevIndex > this.#commit : known !== Number(header["prevTerm"])) {
        let first = prevIndex;
        while (first > log.firstIndex && first > this.#commit + 1 && log.term(first - 1) === known) first--;
        return { term, ok: false, conflictIndex: first, conflictTerm: known ?? 0 };
      }
      try {
        const fresh = entries.filter((entry) => entry.index >= log.firstIndex && log.term(entry.index) !== entry.term);
        if (fresh.length > 0) {
          const first = fresh[0]!.index;
          if (first <= log.lastIndex) {
            if (first <= this.#commit) throw new Error(`the leader wants to replace the confirmed entry ${first}`);
            await log.truncateAfter(first - 1);
            this.#dropLostMembers();
          }
          log.append(fresh);
          for (const entry of fresh) if (entry.type === ENTRY.members) this.#setMembers(entry.index, decodeMembers(entry.data));
        }
        await log.flush();
        if (fresh.length > 0) this.#recovered(LOG_TROUBLE, "the log can be written again");
      } catch (error) {
        this.#diskTrouble(error);
        return { term, ok: false, error: errorMessage(error) };
      }
      this.#raiseCommit(Math.min(Number(header["commit"]), prevIndex + entries.length));
      return { term, ok: true };
    });
  }

  async #receiveSnapshot(header: Record<string, unknown>, content: AsyncIterable<Uint8Array>): Promise<Record<string, unknown>> {
    if (!this.#follow(header)) return { term: this.term, ok: false };
    const meta = header["snapshot"] as SnapshotMeta;
    return this.#inbox.run(async () => {
      this.#installing = true;
      try {
        await this.#applying?.catch(() => undefined);
        return await this.#install(meta, content);
      } finally {
        this.#installing = false;
        if (this.appliedIndex < this.#commit) this.#apply();
      }
    });
  }

  async #install(meta: SnapshotMeta, content: AsyncIterable<Uint8Array>): Promise<Record<string, unknown>> {
    if (meta.index <= this.appliedIndex) return { term: this.term, ok: true };
    this.#logger.info("receives a snapshot", { index: meta.index });
    try {
      await this.#options.machine.install(meta, content);
      // Entries behind the snapshot stay when they belong to the same history.
      if (this.#log.term(meta.index) === meta.term) this.#log.compact(meta.index);
      else await this.#log.reset(meta.index, meta.term);
    } catch (error) {
      this.#logger.error("a snapshot can't be installed", { error: errorMessage(error) });
      return { term: this.term, ok: false, error: errorMessage(error) };
    }
    this.#members = [{ index: meta.membersIndex, list: meta.members }, ...this.#members.filter((m) => m.index > meta.index && m.index <= this.#log.lastIndex)];
    this.#commit = Math.max(this.#commit, meta.index);
    this.#needsSnapshot = false;
    this.#afterApply(meta.index);
    return { term: this.term, ok: true };
  }

  // ---- Hand-over ----------------------------------------------------------------------------------------------

  /** Gives the leadership to the best other voter. Without one, this server pauses and may lead again. */
  async stepDown(): Promise<void> {
    if (!this.isLeader) return;
    const { transport, timing } = this.#options;
    const best = [...this.#peers.values()].filter((p) => p.member.voter && now() - p.contactAt < timing.electionMs).sort((a, b) => b.match - a.match)[0];
    this.#handingOver = true;
    this.#quietUntil = now() + timing.electionMs * 4;
    if (best) {
      const deadline = now() + timing.electionMs;
      while (best.match < this.#log.lastIndex && now() < deadline && this.isLeader) {
        best.wake();
        await new Promise((resolve) => setTimeout(resolve, 5));
      }
      if (!this.isLeader) return;
      const { term } = this;
      const ready = best.match === this.#log.lastIndex;
      // Stop serving first: from here on somebody else may lead.
      this.#leave("follower");
      if (ready) await transport.call(best.member, "take-over", { header: { term } }, timing.electionMs).catch(() => undefined);
    } else this.#leave("follower");
  }
}

const LOG_TROUBLE = "the log can't be written";
const APPLY_TROUBLE = "a confirmed change can't be applied yet";

function sameMember(a: Member, b: Member): boolean {
  return a.id === b.id && a.address === b.address && a.voter === b.voter && a.observer === b.observer;
}

export function encodeMembers(list: readonly Member[]): Buffer {
  return Buffer.from(JSON.stringify(list));
}

export function decodeMembers(data: Buffer): Member[] {
  return JSON.parse(data.toString()) as Member[];
}
