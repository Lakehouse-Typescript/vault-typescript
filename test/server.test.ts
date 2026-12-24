import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { request } from "node:http";
import { connect as connectTls } from "node:tls";
import { join } from "node:path";
import { describe, test } from "node:test";
import { ConfigError, loadConfig, parseConfig, startServer } from "../src/server/index.ts";
import { createDevCertificates } from "../src/server/dev-tls.ts";
import { api, freePorts, temporary, until } from "./helpers.ts";

const dev = { listenAddress: "127.0.0.1:0", rootToken: "root" };
const token = "root";

describe("configuration", () => {
  test("files in HCL and JSON mean the same", () => {
    const hcl = parseConfig(`
      # comment
      storage "raft" {
        path = "/data"
        node_id = "a"
        max_entry_size = 2097152
        autopilot_reconcile_interval = "5s"
        retry_join { leader_api_addr = "https://one:8200" }
        retry_join { leader_api_addr = "https://two:8200" }
      }
      listener "tcp" {
        address = "0.0.0.0:8200"
        tls_disable = "true"
        x_forwarded_for_authorized_addrs = "10.0.0.0/8, 192.168.0.0/16"
        telemetry { unauthenticated_metrics_access = true }
        custom_response_headers { "default" = { "X-A" = ["1", "2"] } "404" = { "X-B" = ["3"] } }
      }
      listener "unix" { address = "/run/v.sock" socket_mode = "660" }
      api_addr = "https://me:8200"
      default_lease_ttl = "1h"
      max_lease_ttl = 7200
      user_lockout "all" { lockout_threshold = "3" lockout_duration = "10m" }
      user_lockout "userpass" { disable_lockout = true }
      disable_mlock = true
    `);
    const json = parseConfig(JSON.stringify({
      storage: { raft: { path: "/data", node_id: "a", max_entry_size: "2097152", autopilot_reconcile_interval: "5s", retry_join: [{ leader_api_addr: "https://one:8200" }, { leader_api_addr: "https://two:8200" }] } },
      listener: [
        { tcp: { address: "0.0.0.0:8200", tls_disable: true, x_forwarded_for_authorized_addrs: ["10.0.0.0/8", "192.168.0.0/16"], telemetry: { unauthenticated_metrics_access: true }, custom_response_headers: { default: { "X-A": ["1", "2"] }, 404: { "X-B": ["3"] } } } },
        { unix: { address: "/run/v.sock", socket_mode: "660" } },
      ],
      api_addr: "https://me:8200", default_lease_ttl: "1h", max_lease_ttl: "2h", user_lockout: { all: { lockout_threshold: 3, lockout_duration: "600s" }, userpass: { disable_lockout: "true" } }, disable_mlock: true,
    }));
    assert.deepEqual(hcl.config, json.config);
    assert.deepEqual(hcl.warnings, []);
    const { config } = hcl;
    assert.ok(config.storage.type === "raft");
    assert.deepEqual(config.storage.retryJoin?.map((j) => j.leaderApiAddress), ["https://one:8200", "https://two:8200"]);
    assert.equal(config.defaultLeaseTtl, 3600);
    assert.equal(config.maxLeaseTtl, 7200);
    assert.equal(config.listeners[1]!.socketMode, 0o660);
    assert.deepEqual(config.listeners[0]!.customResponseHeaders, { default: { "X-A": ["1", "2"] }, 404: { "X-B": ["3"] } });
    assert.equal(config.userLockout!["userpass"]!.disabled, true);
    assert.equal(config.userLockout!["userpass"]!.threshold, 3, "a type takes what it does not say from all");
  });

  test("several files make one configuration", (t) => {
    const directory = temporary(t);
    writeFileSync(join(directory, "a.hcl"), 'storage "inmem" {}\nlog_level = "warn"');
    writeFileSync(join(directory, "b.json"), '{"listener": {"tcp": {"tls_disable": 1}}, "log_level": "debug"}');
    writeFileSync(join(directory, "notes.txt"), "this is no configuration");
    const { config } = loadConfig([directory]);
    assert.equal(config.logLevel, "debug");
    assert.equal(config.listeners[0]!.address, "127.0.0.1:8200");
  });

  test("mistakes are named", (t) => {
    const directory = temporary(t);
    const attempt = (text: string) => () => {
      const file = join(directory, "x.hcl");
      writeFileSync(file, text);
      return loadConfig([file]);
    };
    const tcp = 'listener "tcp" { tls_disable = 1 }';
    assert.throws(attempt(tcp), { name: "ConfigError", message: "A storage backend must be specified" });
    assert.throws(attempt(`storage "nope" {}\n${tcp}`), { message: "Unknown storage type nope" });
    assert.throws(attempt(`storage "raft" {}\n${tcp}`), { message: "Error initializing storage of type raft: 'path' must be set" });
    assert.throws(attempt(`storage "inmem" {`), /x\.hcl: At 1:/);
    assert.throws(attempt(`storage "inmem" {}\ndefault_lease_ttl = "50x"\n${tcp}`), /x\.hcl: default_lease_ttl: time: unknown unit "x"/);
    assert.throws(attempt(`storage "inmem" {}\nlistener "tcp" {}`), /tls_cert_file/);
    assert.throws(attempt(`storage "inmem" {}\nlistener "tcp" { tls_disable = 1 max_request_size = "big" }`), /max_request_size has to be a whole number/);
    assert.throws(() => loadConfig([join(directory, "none")]), ConfigError);
    assert.match(attempt(`storage "inmem" {}\n${tcp}\nfoo = 1`)().warnings[0]!, /unknown or unsupported field foo .*:3:1/);
  });
});

describe("server", { concurrency: true }, () => {
  test("a development server is ready to use", async (t) => {
    const server = await startServer({ dev: { ...dev, rootToken: "my-token" } });
    t.after(() => server.close());
    assert.equal(server.rootToken, "my-token");
    assert.equal((await api(server.url, "POST", "secret/data/a", { token: "my-token", body: { data: { b: 1 } } })).status, 200);
    assert.deepEqual((await api(server.url, "GET", "secret/data/a", { token: "my-token" })).body.data.data, { b: 1 });
    const old = await startServer({ dev: { ...dev, kvV1: true } });
    t.after(() => old[Symbol.asyncDispose]());
    assert.equal((await api(old.url, "PUT", "secret/a", { token, body: { b: 1 } })).status, 204);
  });

  test("HTTPS, HTTP/2 and a certificate that changes while the server runs", async (t) => {
    const directory = temporary(t);
    const server = await startServer({ dev: { ...dev, tls: true, tlsDirectory: directory } });
    t.after(() => server.close());
    const ca = readFileSync(server.caFile!, "utf8");
    assert.equal((await api(server.url, "GET", "sys/health", { ca })).status, 200);
    await assert.rejects(api(server.url, "GET", "sys/health"), /certificate/);
    const port = Number(new URL(server.url).port);
    const serial = (alpn: string[]): Promise<{ serial: string; protocol: string | false | null }> => new Promise((resolve, reject) => {
      const socket = connectTls({ port, host: "127.0.0.1", ca: readFileSync(server.caFile!, "utf8"), ALPNProtocols: alpn }, () => {
        resolve({ serial: socket.getPeerCertificate().serialNumber, protocol: socket.alpnProtocol });
        socket.destroy();
      });
      socket.on("error", reject);
    });
    const before = await serial(["h2", "http/1.1"]);
    assert.equal(before.protocol, "h2");
    createDevCertificates(directory, []);
    await server.reload();
    assert.notEqual((await serial(["http/1.1"])).serial, before.serial);
    writeFileSync(join(directory, "vault-cert.pem"), "broken");
    await server.reload();
    assert.ok((await serial(["http/1.1"])).serial, "a broken file leaves the old certificate in place");
  });

  test("TLS files that don't fit stop the start with a reason", async (t) => {
    const [a, b] = [join(temporary(t), "a"), join(temporary(t), "b")];
    const [one, two] = [createDevCertificates(a, []), createDevCertificates(b, [])];
    const start = (certFile: string, keyFile: string) => startServer({ config: { storage: { type: "inmem" }, listeners: [{ address: "127.0.0.1:0", tls: { certFile, keyFile } }] } });
    await assert.rejects(start(one.certFile, two.keyFile), /private key does not match public key/);
    await assert.rejects(start("/none.pem", two.keyFile), /error loading TLS cert: open \/none\.pem: no such file or directory/);
  });

  test("a socket file with its rights", { skip: process.platform === "win32" }, async (t) => {
    const file = join(temporary(t), "v.sock");
    const server = await startServer({ dev, config: { storage: { type: "inmem" }, listeners: [{ address: `unix:${file}`, socketMode: 0o600 }] } });
    t.after(() => server.close());
    assert.equal(statSync(file).mode & 0o777, 0o600);
    const status = await new Promise((resolve, reject) => request({ socketPath: file, path: "/v1/sys/health" }, (r) => { r.resume(); resolve(r.statusCode); }).on("error", reject).end());
    assert.equal(status, 200);
  });

  test("addresses from a proxy count only when the proxy is trusted", async (t) => {
    const forwarded = { authorizedAddrs: ["127.0.0.1/32"], hopSkips: 0, rejectNotPresent: true, rejectNotAuthorized: true, clientCertDecoders: [] };
    const listener = (settings: object) => ({ address: "127.0.0.1:0", ...settings });
    const server = await startServer({ dev, config: { storage: { type: "inmem" }, listeners: [listener({ forwarded }), listener({ forwarded: { ...forwarded, authorizedAddrs: ["10.0.0.0/8"] } }), listener({})] } });
    t.after(() => server.close());
    const { body } = await api(server.url, "POST", "auth/token/create", { token, body: { policies: ["root"], ttl: "1h", bound_cidrs: ["1.2.3.4/32"] } }).then(async () => {
      await api(server.url, "PUT", "auth/token/roles/r", { token, body: { token_bound_cidrs: ["1.2.3.4/32"], allowed_policies: ["default"] } });
      return api(server.url, "POST", "auth/token/create/r", { token, body: {} });
    });
    const bound = body.auth.client_token as string;
    const [, trusted, distrusted, plain] = server.urls;
    const look = (url: string, address?: string) => api(url, "GET", "auth/token/lookup-self", { token: bound, headers: address ? { "X-Forwarded-For": address } : {} });
    assert.equal((await look(trusted!, "1.2.3.4")).status, 200);
    assert.equal((await look(trusted!, "1.2.3.4, 9.9.9.9")).status, 403, "the last address is the one the proxy saw");
    assert.equal((await look(trusted!)).status, 400);
    assert.equal((await look(distrusted!, "1.2.3.4")).status, 400);
    assert.equal((await look(plain!, "1.2.3.4")).status, 403, "without trust the header means nothing");
  });

  test("limits and settings of one listener", async (t) => {
    const server = await startServer({
      dev, config: {
        storage: { type: "inmem" }, listeners: [{
          address: "127.0.0.1:0", maxRequestSize: 1000, maxTokenHeaderSize: 100, redactVersion: true, redactClusterName: true, jsonLimits: { depth: 3 }, chrootNamespace: "team/", unauthenticatedMetrics: true,
          customResponseHeaders: { default: { "X-All": ["yes"] }, "4xx": { "X-Bad": ["very"] } },
        }],
      },
    });
    t.after(() => server.close());
    const [url, limited] = server.urls;
    await api(url!, "POST", "sys/namespaces/team", { token });
    const health = await api(limited!, "GET", "sys/health");
    assert.equal(health.body.version, "");
    assert.equal(health.headers["x-all"], "yes");
    assert.equal((await api(limited!, "GET", "sys/metrics?format=prometheus")).status, 200);
    assert.equal((await api(url!, "GET", "sys/metrics?format=prometheus")).status, 403);
    assert.equal((await api(limited!, "PUT", "sys/policies/acl/x", { token, body: { policy: "#".repeat(2000) } })).status, 413);
    assert.equal((await api(limited!, "GET", "sys/mounts", { token: "x".repeat(200) })).status, 431);
    assert.equal((await api(limited!, "POST", "sys/mounts/a", { token, body: { a: { b: { c: { d: 1 } } } } })).status, 400);
    assert.equal((await api(limited!, "POST", "sys/mounts/inner", { token, body: { type: "kv" } })).status, 204);
    assert.equal((await api(url!, "GET", "sys/mounts/inner", { token, headers: { "X-Vault-Namespace": "team" } })).status, 200, "the listener shows its namespace as the root");
    const missing = await api(limited!, "GET", "inner/none", { token });
    assert.equal(missing.status, 404);
    assert.equal(missing.headers["x-bad"], "very");
  });

  test("log files start anew and old ones go", async (t) => {
    const directory = join(temporary(t), "logs/");
    const server = await startServer({ dev, onLog: () => undefined, config: { storage: { type: "inmem" }, listeners: [], logFile: directory, logRotateBytes: 400, logRotateMaxFiles: 2, logLevel: "debug" } });
    for (let i = 0; i < 8; i++) await api(server.url, "POST", `sys/mounts/m${i}`, { token, body: { type: "kv" } });
    await server.close();
    const files = readdirSync(directory).sort();
    assert.equal(files.length, 3, files.join());
    assert.ok(files.includes("vault.log"));
    for (const file of files) assert.ok(statSync(join(directory, file)).size < 700);
  });

  test("data in a file storage survives, and two servers can't share it", async (t) => {
    const path = join(temporary(t), "data");
    const config = { storage: { type: "file", path }, listeners: [{ address: "127.0.0.1:0" }] } as const;
    const first = await startServer({ config });
    const { body } = await api(first.url, "PUT", "sys/init", { body: { secret_shares: 1, secret_threshold: 1 } });
    await api(first.url, "PUT", "sys/unseal", { body: { key: body.keys[0] } });
    await api(first.url, "POST", "sys/mounts/kv", { token: body.root_token, body: { type: "kv" } });
    await api(first.url, "PUT", "kv/a", { token: body.root_token, body: { b: "secret-value" } });
    await assert.rejects(startServer({ config }), /already|in use|lock/i);
    await first.close();
    for (const name of readdirSync(path)) assert.ok(!readFileSync(join(path, name)).includes("secret-value"), "nothing is readable on the disk");
    const second = await startServer({ config });
    t.after(() => second.close());
    assert.equal((await api(second.url, "GET", "sys/health")).status, 503);
    await api(second.url, "PUT", "sys/unseal", { body: { key: body.keys[0] } });
    assert.deepEqual((await api(second.url, "GET", "kv/a", { token: body.root_token })).body.data, { b: "secret-value" });
  });

  test("a port that is taken stops the start and leaves nothing behind", async (t) => {
    const server = await startServer({ dev });
    t.after(() => server.close());
    const path = join(temporary(t), "data");
    const config = { storage: { type: "file", path }, listeners: [{ address: new URL(server.url).host }] } as const;
    await assert.rejects(startServer({ config }), /EADDRINUSE/);
    await (await startServer({ config: { ...config, listeners: [{ address: "127.0.0.1:0" }] } })).close();
  });

  test("the command serves, reloads and ends with its signals", { skip: process.platform === "win32" }, async (t) => {
    const directory = temporary(t);
    const port = await freePorts();
    const tls = join(directory, "tls");
    mkdirSync(tls);
    const files = createDevCertificates(tls, []);
    writeFileSync(join(directory, "c.hcl"), `storage "raft" { path = "${join(directory, "data")}" node_id = "a" }\nlistener "tcp" { address = "127.0.0.1:${port}" tls_cert_file = "${files.certFile}" tls_key_file = "${files.keyFile}" }\napi_addr = "https://127.0.0.1:${port}"\ncluster_addr = "https://127.0.0.1:${port + 1}"\npid_file = "${join(directory, "pid")}"\n`);
    const entry = new URL("../src/server/index.ts", import.meta.url).href;
    const child = spawn(process.execPath, ["--input-type=module", "-e", `import { runServerCommand } from ${JSON.stringify(entry)}; process.exitCode = await runServerCommand({ configPaths: [${JSON.stringify(join(directory, "c.hcl"))}] });`], { stdio: ["ignore", "pipe", "pipe"] });
    t.after(() => child.kill("SIGKILL"));
    let text = "";
    child.stdout.on("data", (c) => { text += c; });
    child.stderr.on("data", (c) => { text += c; });
    const ca = readFileSync(files.caFile, "utf8");
    const url = `https://127.0.0.1:${port}`;
    await until("the server", async () => (await api(url, "GET", "sys/health", { ca })).status === 501);
    assert.equal(readFileSync(join(directory, "pid"), "utf8"), String(child.pid));
    assert.match(text, /==> Vault server started!/);
    copyFileSync(files.caFile, join(directory, "old-ca.pem"));
    const next = createDevCertificates(tls, []);
    child.kill("SIGHUP");
    await until("the new certificate", async () => (await api(url, "GET", "sys/health", { ca: readFileSync(next.caFile, "utf8") })).status === 501);
    const { body } = await api(url, "PUT", "sys/init", { ca: readFileSync(next.caFile, "utf8"), body: { secret_shares: 1, secret_threshold: 1 } });
    await api(url, "PUT", "sys/unseal", { ca: readFileSync(next.caFile, "utf8"), body: { key: body.keys[0] } });
    const ended = new Promise((resolve) => child.once("exit", (code, signal) => resolve(code ?? signal)));
    child.kill("SIGTERM");
    assert.equal(await ended, 0, text);
    assert.match(text, /==> Vault shutdown triggered/);
    assert.ok(!existsSync(join(directory, "pid")));
  });
});

test("answers tell how much of a rate limit is left, also when they refuse", async (t) => {
  const server = await startServer({ dev });
  t.after(() => server.close());
  const { url } = server;
  await api(url, "POST", "sys/quotas/config", { token, body: { enable_rate_limit_response_headers: true } });
  await api(url, "POST", "sys/quotas/rate-limit/kv", { token, body: { path: "secret/", rate: 2, interval: "1h" } });
  const left = [];
  for (let i = 0; i < 3; i++) {
    const { status, headers } = await api(url, "GET", "secret/data/none", { token });
    left.push([status, headers["x-ratelimit-limit"], headers["x-ratelimit-remaining"], headers["retry-after"] !== undefined]);
  }
  assert.deepEqual(left, [[404, "2", "1", false], [404, "2", "0", false], [429, "2", "0", true]]);
});
