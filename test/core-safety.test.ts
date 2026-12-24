import assert from "node:assert/strict";
import { readFileSync, rmSync, statSync } from "node:fs";
import { createServer } from "node:net";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { describe, test, type TestContext } from "node:test";
import { Barrier } from "../src/barrier/barrier.ts";
import { parseBody } from "../src/http/body.ts";
import type { BackendType } from "../src/core/types.ts";
import { startServer, type VaultServer } from "../src/server/index.ts";
import { MemoryStorage } from "../src/storage/memory.ts";
import { hclToValue, parseHcl } from "../src/util/hcl.ts";
import { api, temporary, type Answer, type CallOptions } from "./helpers.ts";

const token = "root";

async function devServer(t: TestContext, options: Partial<Parameters<typeof startServer>[0]> = {}): Promise<{ server: VaultServer; call: (method: string, path: string, options?: CallOptions) => Promise<Answer> }> {
  const server = await startServer({ dev: { listenAddress: "127.0.0.1:0", rootToken: token }, logLevel: "off", ...options });
  t.after(() => server.close());
  return { server, call: (method, path, more = {}) => api(server.urls[0]!, method, path, { token, ...more }) };
}

describe("text from outside", () => {
  test("a name in a policy never reaches the prototype of all objects", async (t) => {
    const parse = (text: string): unknown => hclToValue(parseHcl(text));
    parse('a "__proto__" "polluted" { b = 1 }');
    parse('"__proto__" "polluted" { b = 1 }');
    parse('a = { "__proto__" = { polluted = 1 }, "constructor" "prototype" { polluted = 1 } }');
    assert.equal(({} as Record<string, unknown>)["polluted"], undefined);
    assert.deepEqual(Object.keys(parse('a = { "__proto__" = 1, "constructor" = 2 }') as object), ["a"]);
    assert.deepEqual(parse("a b { x = 1 }\na c { y = 2 }"), { a: { b: { x: 1 }, c: { y: 2 } } });
    const { call } = await devServer(t);
    const policy = 'path "x" { capabilities = ["create"] allowed_parameters = { "a" = [{ "__proto__" "signal" { a = 1 } }] } }';
    assert.equal((await call("POST", "sys/policies/acl/p", { body: { policy } })).status, 204);
    assert.equal((await call("GET", "sys/health")).status, 200);
  });

  test("a form with one name many times is read in no time", () => {
    const start = performance.now();
    const { a, b, __proto__: odd } = parseBody(Buffer.from(`${"a=1&".repeat(200_000)}b=2&__proto__=3`), "application/x-www-form-urlencoded", { depth: 1, stringLength: 1, objectEntries: 1, arrayElements: 1, tokens: 1 }) as Record<string, unknown>;
    assert.equal((a as string[]).length, 200_000);
    assert.equal(b, "2");
    assert.equal(odd, "3");
    assert.ok(performance.now() - start < 1500);
  });

  test("policy names mean the same in capitals", async (t) => {
    const { call } = await devServer(t);
    await call("POST", "sys/policies/acl/boss", { body: { policy: 'path "a" { capabilities = ["read"] }' } });
    await call("POST", "sys/policies/acl/helper", { body: { policy: 'path "sys/policies/acl/*" { capabilities = ["read", "delete"] }\npath "sys/policies/acl/boss" { capabilities = ["deny"] }' } });
    const { client_token: helper } = (await call("POST", "auth/token/create", { body: { policies: ["helper"] } })).body.auth;
    for (const name of ["boss", "BOSS", "Boss", "BOSS/"]) assert.equal((await call("DELETE", `sys/policies/acl/${name}`, { token: helper })).status, 403, name);
    assert.equal((await call("GET", "sys/policies/acl/BOSS")).status, 200);
  });
});

describe("keys", () => {
  test("rotations at the same time keep every value readable", async () => {
    class SlowDisk extends MemoryStorage {
      override async commit(ops: Parameters<MemoryStorage["commit"]>[0]): Promise<void> {
        await sleep(Math.random() * 4);
        await super.commit(ops);
      }
    }
    const disk = new SlowDisk();
    const root = Buffer.alloc(32, 1);
    const barrier = new Barrier(disk);
    await barrier.initialize(root);
    await barrier.unseal(root);
    const view = barrier.view("x/");
    await Promise.all([
      ...Array.from({ length: 6 }, () => barrier.rotate()), barrier.maintain(), barrier.setRotation({ enabled: true, interval: 0, max_operations: 2_000_000 }),
      ...Array.from({ length: 200 }, async (_, i) => {
        await sleep(Math.random() * 20);
        await view.put(`k${i}`, `v${i}`);
      }),
    ]);
    const again = new Barrier(disk);
    await again.unseal(root);
    for (let i = 0; i < 200; i++) assert.equal((await again.view("x/").get(`k${i}`))?.toString(), `v${i}`);
    assert.equal(again.activeKey.term, 7);
  });

  test("shares come in whole numbers", async (t) => {
    const server = await startServer({ config: { storage: { type: "inmem" }, listeners: [{ address: "127.0.0.1:0" }] }, logLevel: "off" });
    t.after(() => server.close());
    const init = (body: unknown): Promise<Answer> => api(server.urls[0]!, "PUT", "sys/init", { body });
    for (const [secret_shares, secret_threshold] of [[2.5, 2.5], [3, 2.5], [1.5, 1], [2.5, 2]]) assert.equal((await init({ secret_shares, secret_threshold })).status, 400);
    const { body } = await init({ secret_shares: 1, secret_threshold: 1 });
    await api(server.urls[0]!, "PUT", "sys/unseal", { body: { key: body.keys[0] } });
    assert.equal((await api(server.urls[0]!, "PUT", "sys/rekey/init", { token: body.root_token, body: { secret_shares: 2.5, secret_threshold: 2 } })).status, 500);
  });
});

describe("tokens", () => {
  test("a token ends on time, even when nothing can be revoked", async (t) => {
    let open = (): void => undefined;
    const gate = new Promise<void>((resolve) => { open = resolve; });
    const stuck: BackendType = {
      factory: () => ({
        help: "", paths: [{ pattern: "make", summary: "", operations: { read: () => ({ data: {}, secret: { type: "slow", internalData: {}, ttl: 1 } }) } }], secrets: { slow: { revoke: () => gate } },
      }),
    };
    const { call } = await devServer(t, { secretsEngines: { stuck } });
    t.after(() => open());
    assert.equal((await call("POST", "sys/mounts/stuck", { body: { type: "stuck" } })).status, 204);
    const leases = await Promise.all(Array.from({ length: 80 }, () => call("GET", "stuck/make")));
    assert.ok(leases.every((l) => l.body.lease_id));
    const { client_token: short } = (await call("POST", "auth/token/create", { body: { ttl: "2s", policies: ["default"] } })).body.auth;
    assert.equal((await call("GET", "auth/token/lookup-self", { token: short })).status, 200);
    await sleep(2200);
    assert.equal((await call("GET", "auth/token/lookup-self", { token: short })).status, 403);
    assert.equal((await call("POST", "auth/token/lookup", { body: { token: short } })).status, 403);
    open();
  });

  test("a child is bound to the addresses of its parent", async (t) => {
    const { call } = await devServer(t);
    await call("POST", "auth/token/roles/here", { body: { token_bound_cidrs: "127.0.0.1/32", allowed_policies: "root" } });
    await call("POST", "auth/token/roles/wide", { body: { token_bound_cidrs: "127.0.0.0/8" } });
    const { client_token: parent } = (await call("POST", "auth/token/create/here")).body.auth;
    const bound = async (path: string, body: unknown = {}): Promise<unknown> => {
      const { client_token: child } = (await call("POST", path, { token: parent, body })).body.auth;
      return (await call("GET", "auth/token/lookup-self", { token: child })).body.data.bound_cidrs;
    };
    assert.deepEqual(await bound("auth/token/create"), ["127.0.0.1"]);
    assert.deepEqual(await bound("auth/token/create", { type: "batch", policies: ["default"] }), ["127.0.0.1"]);
    assert.deepEqual(await bound("auth/token/create/wide"), ["127.0.0.0/8"]);
    assert.equal(await bound("auth/token/create-orphan"), undefined);
  });

  test("the rights of a parent say nothing about policies of another namespace", async (t) => {
    const { call } = await devServer(t);
    const there = { "X-Vault-Namespace": "ns1" };
    await call("POST", "sys/namespaces/ns1");
    await call("POST", "sys/policies/acl/ops", { headers: there, body: { policy: 'path "*" { capabilities = ["read", "sudo"] }' } });
    await call("POST", "sys/policies/acl/ops", { body: { policy: 'path "ns1/auth/token/create" { capabilities = ["update"] }' } });
    await call("POST", "sys/policies/acl/admin", { body: { policy: 'path "ns1/auth/token/*" { capabilities = ["update", "sudo"] }' } });
    const make = async (policy: string): Promise<string> => (await call("POST", "auth/token/create", { body: { policies: [policy] } })).body.auth.client_token;
    const [ops, admin] = [await make("ops"), await make("admin")];
    for (const body of [{ policies: ["ops"] }, {}]) assert.equal((await call("POST", "auth/token/create", { token: ops, headers: there, body })).status, 400);
    assert.deepEqual((await call("POST", "auth/token/create", { token: admin, headers: there, body: {} })).body.auth.policies, ["default"]);
    // Neither do tokens of the root namespace belong to those who run a smaller one.
    const { client_token: boss } = (await call("POST", "auth/token/create", { headers: there, body: { policies: ["ops"] } })).body.auth;
    const { accessor, client_token: own } = (await call("POST", "auth/token/create", { body: { policies: ["default"], ttl: "1h" } })).body.auth;
    await call("POST", "sys/policies/acl/ops", { headers: there, body: { policy: 'path "*" { capabilities = ["read", "update", "sudo"] }' } });
    assert.equal((await call("POST", "auth/token/renew", { token: boss, headers: there, body: { token: own } })).status, 500);
    assert.equal((await call("POST", "sys/capabilities-accessor", { token: boss, headers: there, body: { accessor, path: "a" } })).status, 500);
  });

  test("login methods are only changed with sudo", async (t) => {
    const { call } = await devServer(t);
    await call("POST", "sys/auth/userpass", { body: { type: "userpass" } });
    await call("POST", "sys/policies/acl/mounts", { body: { policy: 'path "sys/mounts/*" { capabilities = ["create", "read", "update", "delete"] }' } });
    const { client_token: limited } = (await call("POST", "auth/token/create", { body: { policies: ["mounts"] } })).body.auth;
    assert.equal((await call("POST", "sys/mounts/auth/userpass/tune", { token: limited, body: { description: "x" } })).status, 403);
    assert.equal((await call("DELETE", "sys/mounts/auth/userpass", { token: limited })).status, 400);
    assert.ok((await call("GET", "sys/auth")).body.data["userpass/"]);
    assert.equal((await call("POST", "sys/mounts/auth/userpass/tune", { body: { description: "x" } })).status, 204);
  });
});

describe("audit", () => {
  test("requests that are turned away leave both of their lines", async (t) => {
    const { call } = await devServer(t);
    const file = join(temporary(t), "audit.log");
    await call("POST", "sys/audit/file", { body: { type: "file", options: { file_path: file } } });
    const { client_token: plain } = (await call("POST", "auth/token/create", { body: { policies: ["default"] } })).body.auth;
    const { token: wrapped } = (await call("GET", "sys/mounts", { headers: { "X-Vault-Wrap-TTL": "60s" } })).body.wrap_info;
    const attempts: [string, string, CallOptions][] = [
      ["GET", "secret/data/a", { token: "wrong" }], ["GET", "secret/data/b", { token: "" }], ["GET", "secret/data/c", { token: plain }], ["GET", "nowhere/d", {}], ["GET", "secret/data/e", { token: wrapped }],
      ["GET", "secret/data/f", { headers: { "X-Vault-Namespace": "missing" } }], ["PUT", "sys/seal", { token: plain }], ["PUT", "sys/generate-root/attempt", { token: "" }],
    ];
    for (const [method, path, options] of attempts) {
      const from = statSync(file).size;
      const { status } = await call(method, path, options);
      assert.ok(status >= 400, path);
      const lines = readFileSync(file).subarray(from).toString().trim().split("\n").map((line) => JSON.parse(line));
      assert.deepEqual(lines.map((l) => l.type), ["request", "response"], path);
      assert.ok(lines[1].error, path);
      assert.ok(lines[1].request.path.endsWith(path), path);
      assert.equal(readFileSync(file, "utf8").includes('"wrong"'), false, "tokens are never readable");
    }
  });

  test("a device that stopped reading does not hold up the others", async (t) => {
    const { call } = await devServer(t);
    const sockets: { destroy(): void }[] = [];
    const listener = createServer((socket) => {
      socket.pause();
      sockets.push(socket);
    });
    await new Promise<void>((resolve) => listener.listen(0, "127.0.0.1", resolve));
    t.after(() => {
      for (const socket of sockets) socket.destroy();
      listener.close();
    });
    await call("POST", "sys/audit/file", { body: { type: "file", options: { file_path: "discard" } } });
    const { port } = listener.address() as { port: number };
    await call("POST", "sys/audit/socket", { body: { type: "socket", options: { address: `127.0.0.1:${port}`, write_timeout: "1s" } } });
    // Enough to fill the buffers in between.
    const value = "x".repeat(1_000_000);
    await call("POST", "sys/mounts/secret/tune", { body: { audit_non_hmac_request_keys: ["data"] } });
    let slowest = 0;
    for (let i = 0; i < 12; i++) {
      const start = performance.now();
      assert.equal((await call("POST", "secret/data/a", { body: { data: { value } } })).status, 200);
      slowest = Math.max(slowest, performance.now() - start);
    }
    // Two lines a request, two tries a line, a second each. How often that happens depends on the buffers of the system.
    assert.ok(slowest > 900 && slowest < 5000, `${slowest} ms`);
  });
});

test("a socket file of a killed server makes way for the next one", { skip: process.platform === "win32" }, async (t) => {
  const file = join(temporary(t), "v.sock");
  const config = { storage: { type: "inmem" as const }, listeners: [{ address: `unix:${file}` }] };
  const { spawnSync } = await import("node:child_process");
  spawnSync(process.execPath, ["-e", `require("node:net").createServer().listen(${JSON.stringify(file)}, () => process.kill(process.pid, "SIGKILL"))`]);
  assert.ok(statSync(file).isSocket());
  const first = await startServer({ config, logLevel: "off" });
  await assert.rejects(startServer({ config, logLevel: "off" }), /EADDRINUSE|address already in use/);
  await first.close();
  rmSync(file, { force: true });
});
