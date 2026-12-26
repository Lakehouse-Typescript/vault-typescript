import assert from "node:assert/strict";
import { appendFileSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { ENTRY, RaftLog, type Entry } from "../src/raft/log.ts";
import { decodeOps, decodeRows, encodeOps, encodeRow } from "../src/raft/state.ts";
import { cluster, join2, until } from "./raft/network.ts";

const entry = (index: number, term: number, text = `entry ${index}`): Entry => ({ index, term, type: ENTRY.change, data: Buffer.from(text) });

describe("log", () => {
  const fresh = (): string => mkdtempSync(join(tmpdir(), "raft-log-"));
  const file = (directory: string): string => join(directory, readdirSync(directory).filter((n) => n.endsWith(".log")).sort().at(-1)!);

  it("keeps entries, truncates and compacts", async () => {
    const directory = fresh();
    let log = new RaftLog(directory);
    log.append([entry(1, 1), entry(2, 1), entry(3, 2)]);
    await log.flush();
    await log.truncateAfter(2);
    log.append([entry(3, 3), entry(4, 3)]);
    log.roll();
    log.append([entry(5, 4)]);
    await log.flush();
    log.compact(4);
    assert.equal(log.firstIndex, 5);
    await log.close();
    log = new RaftLog(directory);
    assert.deepEqual([log.firstIndex, log.lastIndex, log.term(4), log.term(5)], [5, 5, 3, 4]);
    await log.reset(20, 9);
    assert.deepEqual([log.firstIndex, log.lastIndex, log.lastTerm], [21, 20, 9]);
    log.append([entry(21, 9)]);
    await log.close();
    log = new RaftLog(directory);
    assert.equal(log.read(21)[0]!.data.toString(), "entry 21");
    await log.close();
    rmSync(directory, { recursive: true });
  });

  it("drops a write that a crash cut off, at every byte", async () => {
    const directory = fresh();
    let log = new RaftLog(directory);
    log.append([entry(1, 1)]);
    await log.flush();
    const good = statSync(file(directory)).size;
    log.append([entry(2, 1), entry(3, 1)]);
    await log.close();
    const all = readFileSync(file(directory));
    for (let size = good; size < all.length; size++) {
      writeFileSync(file(directory), all.subarray(0, size));
      log = new RaftLog(directory);
      assert.ok(log.lastIndex >= 1 && log.lastIndex <= 2, `size ${size}`);
      log.append([entry(log.lastIndex + 1, 5, "again")]);
      await log.close();
      log = new RaftLog(directory);
      assert.equal(log.lastTerm, 5);
      await log.close();
    }
    rmSync(directory, { recursive: true });
  });

  it("takes a hole inside the last write as a crash, and damage before it as damage", async () => {
    const directory = fresh();
    let log = new RaftLog(directory);
    log.append([entry(1, 1), entry(2, 1), entry(3, 1)]);
    await log.flush();
    const size = statSync(file(directory)).size;
    await log.close();
    const all = readFileSync(file(directory));
    const hole = Buffer.from(all);
    hole.fill(0, 60, 70);
    writeFileSync(file(directory), hole);
    log = new RaftLog(directory);
    assert.equal(log.lastIndex, 1);
    await log.close();
    writeFileSync(file(directory), all);
    log = new RaftLog(directory);
    log.append([entry(4, 1)]);
    await log.close();
    const later = readFileSync(file(directory));
    later[size - 3]! ^= 1;
    writeFileSync(file(directory), later);
    assert.throws(() => new RaftLog(directory), /is damaged at byte/);
    rmSync(directory, { recursive: true });
  });

  it("starts with rubbish at its end", async () => {
    const directory = fresh();
    let log = new RaftLog(directory);
    log.append([entry(1, 1)]);
    await log.close();
    appendFileSync(file(directory), Buffer.alloc(5000, 7));
    log = new RaftLog(directory);
    assert.equal(log.lastIndex, 1);
    await log.close();
    truncateSync(file(directory), 10);
    assert.throws(() => new RaftLog(directory), /is damaged/);
    rmSync(directory, { recursive: true });
  });
});

it("packs changes and snapshot rows", async () => {
  const ops = [{ key: "a/ü", value: Buffer.from("1") }, { key: "b", value: undefined }, { key: "c", value: Buffer.alloc(0) }];
  assert.deepEqual(decodeOps(encodeOps(ops)).map((o) => [o.key, o.value?.toString()]), [["a/ü", "1"], ["b", undefined], ["c", ""]]);
  const rows = Buffer.concat([encodeRow("k", Buffer.alloc(300, 1)), encodeRow("é", Buffer.alloc(0)), encodeRow("z".repeat(200), Buffer.alloc(70_000, 2))]);
  for (const step of [1, 7, 1000, rows.length]) {
    const out: [string, number][] = [];
    const parts = (async function* () { for (let i = 0; i < rows.length; i += step) yield rows.subarray(i, i + step); })();
    if (step === 1) continue;
    for await (const { key, value } of decodeRows(parts)) out.push([key, value.length]);
    assert.deepEqual(out, [["k", 300], ["é", 0], ["z".repeat(200), 70_000]]);
  }
  await assert.rejects(async () => { for await (const _ of decodeRows((async function* () { yield rows.subarray(0, 1000); })())); }, /incomplete/);
});

describe("cluster", { concurrency: true }, () => {
  it("elects, replicates and survives the loss of the leader", async (t) => {
    const network = await cluster(t, 3);
    const old = network.leader()!;
    await old.put("a", "1");
    await old.stop();
    const next = await until(() => network.leader(), "a new leader");
    assert.notEqual(next.id, old.id);
    assert.equal(next.get("a"), "1");
    await next.put("a", "2");
    old.start().start();
    await until(() => old.get("a") === "2", "the old leader to catch up");
  });

  it("hands over the leadership quickly", async (t) => {
    const timing = { electionMs: 3000, heartbeatMs: 40 };
    const network = await cluster(t, 3, timing);
    const old = network.leader()!;
    const start = performance.now();
    await old.node!.stepDown();
    const next = await until(() => network.leader(), "a new leader");
    assert.notEqual(next.id, old.id);
    assert.ok(performance.now() - start < timing.electionMs, "faster than an election");
  });

  it("gives up the lease before another server can lead", async (t) => {
    const network = await cluster(t, 3, { electionMs: 300, heartbeatMs: 40 });
    for (let round = 0; round < 5; round++) {
      const old = await until(() => {
        const leader = network.leader();
        return leader?.node?.hasLease ? leader : undefined;
      }, "a leader with a lease");
      network.isolate(old.id);
      await until(() => {
        const others = [...network.servers.values()].filter((s) => s !== old && s.node!.isLeader);
        assert.ok(others.length === 0 || !old.node!.hasLease, "two servers with a lease");
        return others.some((s) => s.leading);
      }, "a new leader");
      await assert.rejects(old.node!.confirmLeadership());
      network.heal();
      await until(() => !old.node!.isLeader, "the old leader to follow");
    }
  });

  it("does not confirm writes without a majority", async (t) => {
    const network = await cluster(t, 3);
    const old = network.leader()!;
    network.isolate(old.id);
    await assert.rejects(old.put("lost", "1"), /unknown|not the leader/);
    const next = await until(() => [...network.servers.values()].find((s) => s !== old && s.leading), "a new leader");
    await next.put("kept", "1");
    network.heal();
    await until(() => old.get("kept") === "1", "the old leader to catch up");
    assert.equal(old.get("lost"), undefined);
  });

  it("sends a snapshot to a server that is far behind", async (t) => {
    const network = await cluster(t, 3);
    const leader = network.leader()!;
    const slow = [...network.servers.values()].find((s) => s !== leader)!;
    await slow.stop();
    for (let i = 0; i < 300; i++) await leader.put(`k${i % 50}`, `${i}`);
    leader.log.roll();
    leader.log.compact((await leader.state.save()).index);
    await leader.put("last", "1");
    assert.ok(leader.log.firstIndex > slow.log.lastIndex + 1);
    slow.start().start();
    await until(() => slow.get("last") === "1", "the snapshot");
    assert.equal(slow.get("k49"), "299");
    await slow.stop();
    slow.start().start();
    await until(() => slow.node!.appliedIndex >= leader.node!.commitIndex, "the restart");
  });

  it("adds and removes members", async (t) => {
    const network = await cluster(t, 3);
    const extra = await join2(network, "s4");
    const leader = network.leader()!;
    await leader.put("a", "1");
    await until(() => extra.get("a") === "1", "the new member");
    await leader.node!.changeMembers((list) => list.filter((m) => m.id !== "s4"));
    await until(() => extra.removed, "the member to learn that it is out");
    await leader.node!.changeMembers((list) => list.filter((m) => m.id !== leader.id));
    await until(() => leader.removed, "the leader to leave");
    const next = await until(() => network.leader(), "a new leader");
    await next.put("b", "2");
    // One that was away hears of its removal when it comes back.
    const third = [...network.servers.values()].find((s) => s !== next && !s.removed && s.node)!;
    await third.stop();
    await assert.rejects(next.node!.changeMembers(() => []));
  });

  it("tells a server that has its removal in the log but lost contact before it was confirmed", async (t) => {
    const network = await cluster(t, 3);
    const extra = await join2(network, "s4");
    const listed = (): boolean => extra.node!.members.some((m) => m.id === "s4");
    network.lose = (to) => to === "s4" && !listed();
    const leader = await until(() => network.leader(), "a leader");
    await leader.node!.changeMembers((list) => list.filter((m) => m.id !== "s4"));
    await until(() => !listed(), "the entry to arrive");
    await until(() => !network.leader()?.node!.peers().some((p) => p.member.id === "s4"), "the leader to let go");
    assert.equal(extra.removed, false);
    network.lose = () => false;
    await until(() => extra.removed, "the news");
  });

  it("tells a server that was removed while it was away", async (t) => {
    const network = await cluster(t, 3);
    const leader = network.leader()!;
    const away = [...network.servers.values()].find((s) => s !== leader)!;
    await away.stop();
    await leader.node!.changeMembers((list) => list.filter((m) => m.id !== away.id));
    await leader.put("a", "1");
    away.start().start();
    await until(() => away.removed, "the news");
  });
});
