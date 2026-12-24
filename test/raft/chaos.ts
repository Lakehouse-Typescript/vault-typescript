/**
 * Random faults against a simulated cluster: cut networks, lost and slow messages, crashes, hand-overs, new and
 * removed members, compaction. Checks that no confirmed write disappears, that reads under the lease are never old
 * and that all servers end with the same state.
 *
 * Usage: node test/raft/chaos.ts [seconds] [servers]
 */
import { cluster, join2, until, type Server } from "./network.ts";

const seconds = Number(process.argv[2] ?? 20);
const size = Number(process.argv[3] ?? 5);
const network = await cluster(undefined, size);
const end = Date.now() + seconds * 1000;
const pick = <T>(list: readonly T[]): T => list[Math.floor(Math.random() * list.length)]!;
const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

/** Newest confirmed and newest attempted number of every key. Each key has one writer, numbers only grow. */
const confirmed = new Map<string, number>();
const attempted = new Map<string, number>();
const counts = { writes: 0, unknown: 0, reads: 0, elections: 0, faults: {} as Record<string, number> };
let problem: string | undefined;
const fail = (text: string): void => { problem ??= text; };

async function writer(key: string): Promise<void> {
  for (let n = 1; Date.now() < end && !problem; n++) {
    const leaders = [...network.servers.values()].filter((s) => s.node?.isLeader && s.leading);
    if (leaders.length === 0) {
      await sleep(5);
      n--;
      continue;
    }
    attempted.set(key, n);
    try {
      // Clients give up at some point, and only then notice that somebody else leads.
      await Promise.race([pick(leaders).put(key, `${n}`), sleep(100).then(() => { throw new Error("gave up"); })]);
      confirmed.set(key, n);
      counts.writes++;
    } catch {
      counts.unknown++;
      await sleep(2);
    }
  }
}

async function reader(): Promise<void> {
  while (Date.now() < end && !problem) {
    for (const server of network.servers.values()) {
      if (!server.node || !server.leading) continue;
      const key = pick([...confirmed.keys()]) ?? "none";
      const least = confirmed.get(key) ?? 0;
      if (!server.node.hasLease) continue;
      const value = Number(server.get(key) ?? 0);
      if (!server.node.hasLease) continue;
      counts.reads++;
      if (value < least) fail(`old read of ${key} on ${server.id}: ${value}, confirmed ${least}`);
      if (value > (attempted.get(key) ?? 0)) fail(`read of ${key} from the future`);
    }
    await sleep(1);
  }
}

const down = new Set<Server>();
let extra = size;
async function trouble(): Promise<void> {
  const servers = [...network.servers.values()].filter((s) => !s.removed);
  const faults: Record<string, () => Promise<void> | void> = {
    isolate: () => network.isolate(pick(servers).id),
    isolateLeader: () => { const l = network.leader(); if (l) network.isolate(l.id); },
    halves: () => {
      const side = new Set(servers.filter(() => Math.random() < 0.5));
      for (const a of side) for (const b of servers) if (!side.has(b)) network.cut(a.id, b.id);
    },
    oneWay: () => { const [a, b] = [pick(servers), pick(servers)]; if (a !== b) network.cuts.add(`${a.id}>${b.id}`); },
    heal: () => { network.heal(); network.loss = 0; network.delayMs = 0; },
    heal2: () => { network.heal(); network.loss = 0; network.delayMs = 0; },
    loss: () => { network.loss = Math.random() * 0.3; },
    slow: () => { network.delayMs = Math.random() * 60; },
    crash: async () => {
      const server = pick(servers);
      if (down.has(server) || down.size >= Math.floor(size / 2)) return;
      down.add(server);
      await server.stop();
    },
    restart: () => { for (const server of down) { down.delete(server); server.start().start(); break; } },
    restart2: () => { for (const server of down) { down.delete(server); server.start().start(); break; } },
    handOver: async () => { await network.leader()?.node!.stepDown(); },
    compact: async () => {
      const server = pick(servers);
      if (!server.node) return;
      const { log, state } = server;
      log.roll();
      const { index } = await state.save();
      if (server.node && server.log === log) log.compact(index);
    },
    swapMember: async () => {
      const leader = network.leader();
      if (!leader || extra >= size + 6) return;
      const gone = pick(servers);
      const id = `s${++extra}`;
      await Promise.race([(async () => {
        await join2(network, id);
        await leader.node!.changeMembers((list) => list.filter((m) => m.id !== gone.id));
      })().catch(() => undefined), sleep(3000)]);
    },
  };
  while (Date.now() < end && !problem) {
    const name = pick(Object.keys(faults));
    counts.faults[name] = (counts.faults[name] ?? 0) + 1;
    try {
      await faults[name]!();
    } catch (error) {
      if (!/leader|another change|log is closed|state is closed|reader holds|not open/.test(String(error))) fail(`${name}: ${error instanceof Error ? error.stack : String(error)}`);
    }
    await sleep(Math.random() * 400);
  }
}

await Promise.all([...Array.from({ length: 8 }, (_, i) => writer(`k${i}`)), reader(), trouble()]);
network.heal();
network.loss = network.delayMs = 0;
for (const server of down) server.start().start();
try {
  if (!problem) {
    const leader = await until(() => network.leader(), "a leader at the end", 20_000);
    await leader.put("end", "1");
    await until(() => {
      const now = network.leader();
      return now && now.node!.members.every((m) => { const s = network.servers.get(m.id); return s?.node && s.node.appliedIndex >= now.node!.commitIndex; });
    }, "everyone to catch up", 20_000);
    const last = network.leader()!;
    for (const member of last.node!.members) {
      const server = network.servers.get(member.id)!;
      for (const [key, n] of confirmed) {
        const value = Number(server.get(key) ?? 0);
        if (value < n) fail(`${key} on ${server.id} is ${value}, but ${n} was confirmed`);
        if (server.get(key) !== last.get(key)) fail(`${key} differs between ${server.id} and ${last.id}`);
      }
    }
    counts.elections = last.node!.term;
  }
} catch (error) {
  fail(String(error));
  for (const s of network.servers.values()) console.log(s.id, s.removed ? "removed" : "", s.node ? `${s.node.role} term ${s.node.term} commit ${s.node.commitIndex} applied ${s.node.appliedIndex} last ${s.log.lastIndex} members ${s.node.members.map((m) => `${m.id}${m.voter ? "" : "*"}`).join(",")}` : "down");
}
console.log(JSON.stringify(counts));
console.log(problem ? `FAILED: ${problem}` : "ok");
await Promise.race([network.close(), sleep(3000)]);
process.exit(problem ? 1 : 0);
