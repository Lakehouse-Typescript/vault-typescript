import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { join } from "node:path";
import { describe, test, type TestContext } from "node:test";
import { writeArchive } from "../src/raft/archive.ts";
import { startServer, type AutoSeal, type ServerConfig, type VaultServer } from "../src/server/index.ts";
import { createCipheriv, createDecipheriv } from "node:crypto";
import { api, freePorts, temporary, until, type Answer, type CallOptions } from "./helpers.ts";

interface Node {
  readonly id: string;
  readonly url: string;
  readonly path: string;
  server: VaultServer | undefined;
  start(extra?: Partial<Parameters<typeof startServer>[0]>): Promise<void>;
  call(method: string, path: string, options?: CallOptions): Promise<Answer>;
}

class Cluster {
  readonly nodes: Node[] = [];
  readonly logs: string[] = [];
  readonly #home: string;
  readonly #storage: Partial<Extract<ServerConfig["storage"], { type: "raft" }>>;
  token = "";
  key = "";

  constructor(t: TestContext, storage: Partial<Extract<ServerConfig["storage"], { type: "raft" }>> = {}) {
    this.#home = temporary(t);
    this.#storage = storage;
    t.after(async () => {
      await Promise.all(this.nodes.map((n) => n.server?.close()));
    });
  }

  async node(id = `n${this.nodes.length + 1}`, settings: Partial<ServerConfig> = {}, listener: Partial<ServerConfig["listeners"][number]> = {}): Promise<Node> {
    const port = await freePorts();
    const url = `http://127.0.0.1:${port}`;
    const first = this.nodes[0]?.url;
    const cluster = this;
    const node: Node = {
      id, url, path: join(this.#home, id), server: undefined,
      async start(extra) {
        node.server = await startServer({
          config: {
            storage: { type: "raft", path: node.path, nodeId: id, performanceMultiplier: 1, retryJoin: first ? [{ leaderApiAddress: first }] : undefined, ...cluster.#storage }, listeners: [{ address: `127.0.0.1:${port}`, ...listener }], apiAddress: url, ...settings,
          },
          logLevel: "debug", onLog: (line) => cluster.logs.push(`${id} ${line}`), ...extra,
        });
      },
      call: (method, path, options = {}) => api(url, method, path, { token: cluster.token, ...options }),
    };
    this.nodes.push(node);
    return node;
  }

  async first(): Promise<Node> {
    const node = await this.node();
    await node.start();
    const { body } = await node.call("PUT", "sys/init", { token: "", body: { secret_shares: 1, secret_threshold: 1 } });
    this.token = body.root_token;
    this.key = body.keys[0];
    await this.unseal(node);
    await this.leader();
    await node.call("POST", "sys/mounts/kv", { body: { type: "kv" } });
    await node.call("POST", "sys/storage/raft/autopilot/configuration", { body: { server_stabilization_time: "200ms" } });
    return node;
  }

  async unseal(node: Node): Promise<void> {
    await until(`${node.id} to unseal`, async () => (await node.call("PUT", "sys/unseal", { token: "", body: { key: this.key } })).body.sealed === false);
  }

  async grow(count: number): Promise<Node[]> {
    const added = await Promise.all(Array.from({ length: count }, async (_, i) => {
      const node = await this.node(`n${this.nodes.length + 1 + i}`);
      await node.start();
      await this.unseal(node);
      return node;
    }));
    await this.voters(this.nodes.length);
    return added;
  }

  async servers(): Promise<{ node_id: string; leader: boolean; voter: boolean }[]> {
    return (await this.any("GET", "sys/storage/raft/configuration")).body.data.config.servers;
  }

  voters(count: number): Promise<unknown> {
    return until(`${count} voters`, async () => (await this.servers()).filter((s) => s.voter).length === count, 30_000);
  }

  any(method: string, path: string, options?: CallOptions): Promise<Answer> {
    return this.nodes.find((n) => n.server)!.call(method, path, options);
  }

  leader(): Promise<Node> {
    return until("a leader", async () => {
      for (const node of this.nodes) if (node.server && (await node.call("GET", "sys/health")).status === 200) return node;
      return undefined;
    });
  }

  async stop(node: Node): Promise<void> {
    await node.server?.close();
    node.server = undefined;
  }
}

/** Stands in for a key service that can be away. */
class ServiceSeal implements AutoSeal {
  readonly type = "transit";
  static readonly key = randomBytes(32);
  away = false;
  async encrypt(plain: Uint8Array): Promise<Buffer> {
    if (this.away) throw new Error("the key service is away");
    const nonce = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", ServiceSeal.key, nonce);
    return Buffer.concat([nonce, cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
  }
  async decrypt(box: Uint8Array): Promise<Buffer> {
    if (this.away) throw new Error("the key service is away");
    const decipher = createDecipheriv("aes-256-gcm", ServiceSeal.key, box.subarray(0, 12)).setAuthTag(box.subarray(-16));
    return Buffer.concat([decipher.update(box.subarray(12, -16)), decipher.final()]);
  }
}

describe("cluster", { concurrency: 4 }, () => {
  test("servers join, share their data and take over from each other", async (t) => {
    const cluster = new Cluster(t);
    const first = await cluster.first();
    assert.equal((await first.call("PUT", "kv/before", { body: { v: "1" } })).status, 204);
    const [second] = await cluster.grow(2);

    assert.deepEqual((await second!.call("GET", "kv/before")).body.data, { v: "1" }, "a standby answers with the data of the leader");
    assert.equal((await second!.call("PUT", "kv/through", { body: { v: "2" } })).status, 204);
    assert.deepEqual((await first.call("GET", "kv/through")).body.data, { v: "2" });

    const refused = await second!.call("GET", "kv/through", { headers: { "X-Vault-No-Request-Forwarding": "true" } });
    assert.equal(refused.status, 307);
    assert.equal(refused.headers["location"], `${first.url}/v1/kv/through`);

    const health = await second!.call("GET", "sys/health");
    assert.equal(health.status, 429);
    assert.equal(health.body.standby, true);
    assert.equal((await second!.call("GET", "sys/health?standbyok=true")).status, 200);
    assert.equal((await second!.call("GET", "sys/leader")).body.leader_address, first.url);

    await cluster.stop(first);
    const next = await cluster.leader();
    assert.notEqual(next, first);
    assert.deepEqual((await next.call("GET", "kv/through")).body.data, { v: "2" });
    assert.equal((await next.call("PUT", "kv/later", { body: { v: "3" } })).status, 204);

    await first.start();
    await cluster.unseal(first);
    assert.deepEqual((await until("the old leader to follow", async () => { const a = await first.call("GET", "kv/later"); return a.status === 200 && a; })).body.data, { v: "3" });
  });

  test("the rules of a listener count for requests that are passed on", async (t) => {
    const cluster = new Cluster(t);
    const first = await cluster.first();
    await first.call("POST", "sys/namespaces/team");
    const strict = await cluster.node("strict", {}, { maxRequestSize: 1000, chrootNamespace: "team/" });
    const wide = await cluster.node("wide", {}, { maxRequestSize: 0 });
    await Promise.all([strict, wide].map(async (node) => {
      await node.start();
      await cluster.unseal(node);
    }));
    await cluster.voters(3);

    assert.equal((await strict.call("POST", "sys/mounts/kv", { body: { type: "kv" } })).status, 204);
    assert.equal((await strict.call("PUT", "kv/who", { body: { v: "team" } })).status, 204);
    assert.equal((await strict.call("PUT", "kv/big", { body: { v: "x".repeat(1000) } })).status, 413);
    assert.equal((await first.call("GET", "team/kv/who")).body.data.v, "team");
    assert.equal((await first.call("GET", "kv/who")).status, 404);
    assert.equal((await wide.call("PUT", "kv/big", { body: { v: "x".repeat(100_000) } })).status, 204);
    assert.equal((await strict.call("GET", "sys/health")).status, 429);
  });

  test("a server comes back at another address", async (t) => {
    const cluster = new Cluster(t);
    const first = await cluster.first();
    const [, third] = await cluster.grow(2);
    await cluster.stop(third!);
    const port = await freePorts();
    await first.call("PUT", "kv/a", { body: { v: "1" } });
    await third!.start({ config: { storage: { type: "raft", path: third!.path, nodeId: third!.id, performanceMultiplier: 1 }, listeners: [{ address: new URL(third!.url).host, clusterAddress: `127.0.0.1:${port}` }], apiAddress: third!.url, clusterAddress: `https://127.0.0.1:${port}` } });
    await cluster.unseal(third!);
    assert.equal((await until("the server to follow", async () => { const a = await third!.call("GET", "kv/a"); return a.status === 200 && a; }, 20_000)).body.data.v, "1");
    await until("the new address on the list", async () => (await cluster.any("GET", "sys/storage/raft/configuration")).body.data.config.servers.some((s: { address: string }) => s.address === `127.0.0.1:${port}`), 20_000);
  });

  test("sys/step-down hands the leadership over without a pause to speak of", async (t) => {
    const cluster = new Cluster(t, { performanceMultiplier: 10 });
    const first = await cluster.first();
    await cluster.grow(2);
    const start = performance.now();
    assert.equal((await first.call("PUT", "sys/step-down")).status, 204);
    assert.notEqual(await cluster.leader(), first);
    // An election would take more than four seconds with this multiplier.
    assert.ok(performance.now() - start < 3000, `took ${performance.now() - start} ms`);
  });

  test("leases, tokens and mounts survive a change of the leader", async (t) => {
    const cluster = new Cluster(t);
    const first = await cluster.first();
    await cluster.grow(2);
    await first.call("PUT", "sys/policies/acl/reader", { body: { policy: 'path "kv/*" { capabilities = ["read"] }' } });
    await first.call("PUT", "kv/a", { body: { v: "1" } });
    const short = (await first.call("POST", "auth/token/create", { body: { policies: ["reader"], ttl: "3s" } })).body.auth.client_token as string;
    const long = (await first.call("POST", "auth/token/create", { body: { policies: ["reader"], ttl: "1h", num_uses: 3 } })).body.auth.client_token as string;
    assert.equal((await first.call("GET", "kv/a", { token: long })).status, 200);
    await cluster.stop(first);
    const next = await cluster.leader();
    assert.equal((await next.call("GET", "kv/a", { token: long })).status, 200);
    assert.equal((await next.call("PUT", "kv/a", { token: long, body: {} })).status, 403);
    assert.equal((await next.call("GET", "kv/a", { token: long })).status, 403, "all three uses are gone");
    await until("the short token to end", async () => (await next.call("GET", "kv/a", { token: short })).status === 403, 6000);
  });

  test("a snapshot brings the data back, on all servers", async (t) => {
    const cluster = new Cluster(t);
    const first = await cluster.first();
    const others = await cluster.grow(2);
    await first.call("PUT", "kv/a", { body: { v: "old" } });
    const saved = await first.call("GET", "sys/storage/raft/snapshot", { raw: new Uint8Array() });
    assert.equal(saved.status, 200);
    assert.equal(saved.headers["content-type"], "application/gzip");
    assert.equal((await others[0]!.call("GET", "sys/storage/raft/snapshot", { raw: new Uint8Array() })).status, 307);
    await first.call("PUT", "kv/a", { body: { v: "new" } });
    await first.call("PUT", "kv/b", { body: { v: "new" } });

    const damaged = Buffer.from(saved.body);
    assert.equal((await first.call("POST", "sys/storage/raft/snapshot", { raw: damaged.subarray(0, damaged.length >> 1) })).status, 500);
    assert.equal((await first.call("GET", "kv/b")).status, 200, "a damaged snapshot changes nothing");

    assert.equal((await first.call("POST", "sys/storage/raft/snapshot", { raw: saved.body })).status, 204);
    for (const node of cluster.nodes) {
      assert.deepEqual((await until("the restored data", async () => { const a = await node.call("GET", "kv/a"); return a.status === 200 && a; })).body.data, { v: "old" });
      assert.equal((await node.call("GET", "kv/b")).status, 404);
    }
    await cluster.stop(first);
    const next = await cluster.leader();
    assert.deepEqual((await next.call("GET", "kv/a")).body.data, { v: "old" });
    assert.equal((await next.call("PUT", "kv/c", { body: { v: "1" } })).status, 204);
  });

  test("a snapshot nobody waits for ends right away", async () => {
    let closed = false;
    const content = (async function* () {
      try {
        for (let i = 0; i < 500; i++) yield randomBytes(100_000);
      } finally {
        closed = true;
      }
    })();
    for await (const part of writeArchive({ meta: { index: 1, term: 1, members: [], membersIndex: 0 }, size: 50_000_000, content, seal: async (sums) => Buffer.from(sums) })) {
      assert.ok(part.length > 0);
      break;
    }
    await until("the content to be closed", () => closed, 2000);
  });

  test("a stranger can't keep a server from joining", async (t) => {
    const cluster = new Cluster(t);
    const first = await cluster.first();
    let joined = false;
    // Asks for the challenge of the new server all the time, which anybody may do.
    const strangers = Array.from({ length: 8 }, async () => {
      while (!joined) assert.equal((await first.call("PUT", "sys/storage/raft/bootstrap/challenge", { token: "", body: { server_id: "n2" } })).status, 200);
    });
    await cluster.grow(1).finally(() => { joined = true; });
    await Promise.all(strangers);
    assert.equal((await first.call("PUT", "sys/storage/raft/bootstrap/answer", { token: "", body: { server_id: "n3", cluster_addr: "https://127.0.0.1:1", answer: randomBytes(32).toString("base64") } })).status, 400);
  });

  test("a snapshot of another cluster needs force and its own keys", async (t) => {
    const [from, to] = [new Cluster(t), new Cluster(t)];
    const [source, target] = [await from.first(), await to.first()];
    await source.call("PUT", "kv/who", { body: { v: "source" } });
    const saved = (await source.call("GET", "sys/storage/raft/snapshot", { raw: new Uint8Array() })).body as Buffer;
    const refused = await target.call("POST", "sys/storage/raft/snapshot", { raw: saved });
    assert.equal(refused.status, 400);
    assert.match(refused.body.toString(), /could not verify hash file, possibly the snapshot is using a different set of unseal keys/);
    assert.equal((await target.call("POST", "sys/storage/raft/snapshot-force", { raw: saved })).status, 204);
    await until("the server to seal itself", async () => (await target.call("GET", "sys/seal-status")).body.sealed === true);
    to.key = from.key;
    to.token = from.token;
    await to.unseal(target);
    await until("the data of the other cluster", async () => (await target.call("GET", "kv/who")).body?.data?.v === "source");
  });

  test("a removed server stops, and joins again after its data is gone", async (t) => {
    const cluster = new Cluster(t);
    const first = await cluster.first();
    const [, third] = await cluster.grow(2);
    assert.equal((await first.call("POST", "sys/storage/raft/remove-peer", { body: { server_id: third!.id } })).status, 204);
    await until("the server to notice", async () => (await third!.call("GET", "sys/health")).status === 530);
    assert.equal((await third!.call("GET", "sys/seal-status")).body.removed_from_cluster, true);
    assert.deepEqual((await third!.call("PUT", "sys/unseal", { body: { key: cluster.key } })).body, { errors: ["node was removed from a HA cluster"] });
    await cluster.stop(third!);
    await first.call("PUT", "kv/meanwhile", { body: { v: "1" } });
    rmSync(third!.path, { recursive: true });
    await third!.start();
    await cluster.unseal(third!);
    await cluster.voters(3);
    assert.deepEqual((await third!.call("GET", "kv/meanwhile")).body.data, { v: "1" });
    const alone = new Cluster(t);
    const only = await alone.first();
    assert.equal((await only.call("POST", "sys/storage/raft/remove-peer", { body: { server_id: only.id } })).status, 500);
  });

  test("a server that was away for long gets a snapshot instead of the log", async (t) => {
    const cluster = new Cluster(t, { snapshotThreshold: 50, trailingLogs: 20, snapshotInterval: 1 });
    const first = await cluster.first();
    const [, third] = await cluster.grow(2);
    await cluster.stop(third!);
    for (let i = 0; i < 40; i++) await Promise.all(Array.from({ length: 10 }, (_, j) => first.call("PUT", `kv/${i}-${j}`, { body: { v: randomBytes(200).toString("hex") } })));
    await first.call("PUT", "kv/last", { body: { v: "end" } });
    await new Promise((resolve) => setTimeout(resolve, 1500));
    await third!.start();
    await cluster.unseal(third!);
    await cluster.stop(cluster.nodes[1]!);
    // Now the third one is needed for the majority, so it has to have caught up.
    assert.equal((await first.call("PUT", "kv/after", { body: { v: "1" } })).status, 204);
    await cluster.stop(first);
    await cluster.nodes[1]!.start();
    await cluster.unseal(cluster.nodes[1]!);
    const next = await cluster.leader();
    assert.deepEqual((await next.call("GET", "kv/last")).body.data, { v: "end" });
    assert.equal((await next.call("LIST", "kv/")).body.data.keys.length, 402);
  });

  test("without a majority nothing is confirmed, and nothing is lost once it is back", async (t) => {
    const cluster = new Cluster(t);
    const first = await cluster.first();
    const others = await cluster.grow(2);
    for (const node of others) await cluster.stop(node);
    const attempt = await first.call("PUT", "kv/alone", { body: { v: "1" }, timeoutMs: 20_000 }).catch(() => undefined);
    assert.notEqual(attempt?.status, 204);
    await until("the lonely server to step down", async () => (await first.call("GET", "sys/health")).status !== 200);
    for (const node of others) {
      await node.start();
      await cluster.unseal(node);
    }
    const leader = await cluster.leader();
    assert.equal((await leader.call("PUT", "kv/together", { body: { v: "1" } })).status, 204);
  });

  test("with an automatic seal servers join and restart without anybody's help", async (t) => {
    const cluster = new Cluster(t);
    const seal = new ServiceSeal();
    const first = await cluster.node();
    await first.start({ autoSeal: seal });
    const { body } = await first.call("PUT", "sys/init", { body: { recovery_shares: 1, recovery_threshold: 1 } });
    assert.deepEqual(body.keys, []);
    assert.equal(body.recovery_keys.length, 1);
    cluster.token = body.root_token;
    await cluster.leader();
    const second = await cluster.node();
    await second.start({ autoSeal: seal });
    await until("the second server", async () => (await second.call("GET", "sys/health")).status === 429);

    await cluster.stop(second);
    seal.away = true;
    await second.start({ autoSeal: seal });
    await new Promise((resolve) => setTimeout(resolve, 300));
    assert.equal((await second.call("GET", "sys/health")).status, 503);
    seal.away = false;
    await until("the key service to be back", async () => (await second.call("GET", "sys/health")).status === 429);
  });

  test("a server waits for its cluster port and then takes part", async (t) => {
    const cluster = new Cluster(t);
    const node = await cluster.node();
    const occupied = createServer();
    await new Promise<void>((resolve) => occupied.listen(Number(new URL(node.url).port) + 1, "127.0.0.1", resolve));
    await node.start();
    const { body } = await node.call("PUT", "sys/init", { token: "", body: { secret_shares: 1, secret_threshold: 1 } });
    [cluster.token, cluster.key] = [body.root_token, body.keys[0]];
    await cluster.unseal(node);
    await until("the message", async () => cluster.logs.some((line) => line.includes("the cluster address can't be used")));
    assert.notEqual((await node.call("GET", "sys/health")).status, 200);
    await new Promise((resolve) => occupied.close(resolve));
    await cluster.leader();
    await cluster.grow(1);

    // The same after a restart, when the certificates already exist.
    await cluster.stop(cluster.nodes[1]!);
    await cluster.stop(node);
    await new Promise<void>((resolve) => occupied.listen(Number(new URL(node.url).port) + 1, "127.0.0.1", resolve));
    await node.start();
    const refused = await node.call("PUT", "sys/unseal", { token: "", body: { key: cluster.key } });
    assert.ok(refused.status >= 500, JSON.stringify(refused));
    await new Promise((resolve) => occupied.close(resolve));
    await cluster.unseal(node);
    await cluster.nodes[1]!.start();
    await cluster.unseal(cluster.nodes[1]!);
    await cluster.leader();
  });

  test("the static seal rotates its key", async (t) => {
    const directory = temporary(t);
    const [old, next] = [randomBytes(32), randomBytes(32)];
    writeFileSync(join(directory, "old"), old);
    const listeners = [{ address: "127.0.0.1:0" }];
    const storage = { type: "file", path: join(directory, "data") } as const;
    const one = await startServer({ config: { storage, listeners, seal: { type: "static", currentKeyId: "1", currentKey: `file://${join(directory, "old")}` } } });
    await api(one.url, "PUT", "sys/init", { body: { recovery_shares: 1, recovery_threshold: 1 } });
    assert.equal((await api(one.url, "GET", "sys/health")).status, 200);
    await one.close();
    await assert.rejects(startServer({ config: { storage, listeners, seal: { type: "static", currentKeyId: "2", currentKey: "short" } } }), /32 bytes/);
    const two = await startServer({ config: { storage, listeners, seal: { type: "static", currentKeyId: "2", currentKey: next.toString("base64"), previousKeyId: "1", previousKey: old.toString("hex") } } });
    t.after(() => two.close());
    await until("the server to unseal", async () => (await api(two.url, "GET", "sys/health")).status === 200);
  });
});
