/**
 * Real server processes with random kill -9, freezes, restarts, lost disks, hand-overs and snapshots, while clients
 * write and read through all of them. Checks that no confirmed write disappears and that no read is older than a
 * write that was confirmed before the read started.
 *
 * Usage: node test/raft/processes.ts [seconds] [servers] [first port]
 */
import { spawn, type ChildProcess } from "node:child_process";
import { closeSync, mkdtempSync, openSync, rmSync, writeFileSync } from "node:fs";
import { Agent, request } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";

const seconds = Number(process.argv[2] ?? 40);
const size = Number(process.argv[3] ?? 3);
const base = Number(process.argv[4] ?? 19700);
const home = mkdtempSync(join(tmpdir(), "vault-processes-"));
const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));
const pick = <T>(list: readonly T[]): T => list[Math.floor(Math.random() * list.length)]!;
const agent = new Agent({ keepAlive: true });

interface Answer { status: number; body: any }
interface Server { id: string; port: number; child?: ChildProcess | undefined; frozen: boolean }

function call(server: Server, method: string, path: string, body?: unknown, timeout = 4000): Promise<Answer> {
  return new Promise((resolve, reject) => {
    const r = request({ host: "127.0.0.1", port: server.port, method, path: `/v1/${path}`, agent, headers: { "X-Vault-Token": token } }, (response) => {
      const chunks: Buffer[] = [];
      response.on("data", (c: Buffer) => chunks.push(c)).on("error", reject).on("end", () => {
        const text = Buffer.concat(chunks).toString();
        try { resolve({ status: response.statusCode!, body: text === "" ? undefined : JSON.parse(text) }); } catch (error) { reject(error as Error); }
      });
    });
    r.on("error", reject);
    r.setTimeout(timeout, () => r.destroy(new Error("timed out")));
    r.end(body === undefined ? undefined : JSON.stringify(body));
  });
}

let token = "";
let key = "";
const entry = new URL("../../src/server/index.ts", import.meta.url).href;
const starter = join(home, "serve.mjs");
writeFileSync(starter, `import { runServerCommand } from ${JSON.stringify(entry)};\nprocess.exitCode = await runServerCommand({ configPaths: [process.argv[2]], logLevel: "debug" });\n`);
const servers: Server[] = Array.from({ length: size }, (_, i) => ({ id: `n${i + 1}`, port: base + i * 10, frozen: false }));

function start(server: Server): void {
  const others = servers.filter((s) => s !== server).map((s) => `retry_join { leader_api_addr = "http://127.0.0.1:${s.port}" }`).join("\n");
  const file = join(home, `${server.id}.hcl`);
  writeFileSync(file, `storage "raft" {\npath = "${join(home, server.id)}"\nnode_id = "${server.id}"\nperformance_multiplier = 1\nsnapshot_threshold = 500\ntrailing_logs = 200\n${servers.length > 0 && token ? others : ""}\n}
listener "tcp" { address = "127.0.0.1:${server.port}" tls_disable = true }\napi_addr = "http://127.0.0.1:${server.port}"\ncluster_addr = "https://127.0.0.1:${server.port + 1}"\n`);
  const log = openSync(join(home, `${server.id}.log`), "a");
  const child = spawn(process.execPath, [starter, file], { stdio: ["ignore", log, log] });
  closeSync(log);
  child.on("exit", (code, signal) => {
    if (server.child === child) {
      server.child = undefined;
      if (signal !== "SIGKILL" && code !== 0) fail(`${server.id} ended with ${signal ?? code}`);
    }
  });
  server.child = child;
  server.frozen = false;
}

async function until(what: string, ms: number, check: () => Promise<boolean>): Promise<void> {
  const end = Date.now() + ms;
  while (!(await check().catch(() => false))) {
    if (Date.now() > end) throw new Error(`waited too long for ${what}`);
    await sleep(30);
  }
}

async function unseal(server: Server): Promise<void> {
  await until(`${server.id} to unseal`, 30_000, async () => (await call(server, "PUT", "sys/unseal", { key })).body.sealed === false);
}

let problem: string | undefined;
function fail(text: string): void { problem ??= text; }
const confirmed = new Map<string, number>();
const attempted = new Map<string, number>();
const counts = { writes: 0, failedWrites: 0, reads: 0, failedReads: 0, longestPauseMs: 0, faults: {} as Record<string, number> };
let running = true;
let lastWrite = Date.now();

async function writer(name: string): Promise<void> {
  for (let n = 1; running && !problem; n++) {
    attempted.set(name, n);
    try {
      const { status } = await call(pick(servers), "PUT", `kv/${name}`, { n: String(n) });
      if (status === 204) {
        confirmed.set(name, n);
        counts.writes++;
        counts.longestPauseMs = Math.max(counts.longestPauseMs, Date.now() - lastWrite);
        lastWrite = Date.now();
        continue;
      }
    } catch { /* unknown whether it was written */ }
    counts.failedWrites++;
    await sleep(20);
  }
}

async function reader(): Promise<void> {
  while (running && !problem) {
    const name = pick([...confirmed.keys()]);
    if (!name) { await sleep(20); continue; }
    const least = confirmed.get(name)!;
    const server = pick(servers);
    try {
      const { status, body } = await call(server, "GET", `kv/${name}`);
      if (status === 200 || status === 404) {
        const value = Number(body?.data?.n ?? 0);
        counts.reads++;
        if (value < least) fail(`old read of ${name} through ${server.id}: ${value}, but ${least} was confirmed before`);
        if (value > attempted.get(name)!) fail(`read of ${name} from the future`);
        continue;
      }
    } catch { /* tries another server */ }
    counts.failedReads++;
    await sleep(20);
  }
}

const healthy = async (): Promise<boolean> => {
  const states = await Promise.all(servers.map(async (s) => (s.child && !s.frozen ? (await call(s, "GET", "sys/health", undefined, 1000).catch(() => undefined))?.status : undefined)));
  return states.every((status) => status === 200 || status === 429) && states.includes(200);
};

async function voters(): Promise<number> {
  const { body } = await call(pick(servers), "GET", "sys/storage/raft/configuration");
  return body.data.config.servers.filter((s: { voter: boolean }) => s.voter).length;
}

async function crash(server: Server): Promise<void> {
  const { child } = server;
  if (!child) return;
  const ended = new Promise((resolve) => child.once("exit", resolve));
  child.kill("SIGKILL");
  await ended;
}

async function trouble(end: number): Promise<void> {
  const some = async (): Promise<Server> => {
    // The leader is the most interesting one.
    if (Math.random() < 0.6) for (const s of servers) if (s.child && !s.frozen && (await call(s, "GET", "sys/health", undefined, 500).catch(() => undefined))?.status === 200) return s;
    return pick(servers);
  };
  const faults: Record<string, () => Promise<void>> = {
    kill: async () => { const s = await some(); await crash(s); await sleep(Math.random() * 1500); start(s); await unseal(s); },
    killAll: async () => { await Promise.all(servers.map(crash)); servers.forEach(start); await Promise.all(servers.map(unseal)); },
    freeze: async () => { const s = await some(); s.child!.kill("SIGSTOP"); s.frozen = true; await sleep(500 + Math.random() * 3000); s.child!.kill("SIGCONT"); s.frozen = false; },
    stop: async () => { const s = await some(); const child = s.child!; const ended = new Promise((resolve) => child.once("exit", resolve)); child.kill("SIGTERM"); await Promise.race([ended, sleep(15_000)]); if (s.child === child) throw new Error(`${s.id} does not stop`); start(s); await unseal(s); },
    handOver: async () => { await call(pick(servers), "PUT", "sys/step-down").catch(() => undefined); },
    loseDisk: async () => {
      if (size < 3) return;
      const s = await some();
      await crash(s);
      const other = servers.find((o) => o !== s)!;
      await until("the removal", 20_000, async () => (await call(other, "POST", "sys/storage/raft/remove-peer", { server_id: s.id })).status === 204);
      rmSync(join(home, s.id), { recursive: true });
      start(s);
      await unseal(s);
      await until("a voter again", 40_000, async () => (await voters()) === size);
    },
  };
  while (Date.now() < end && !problem) {
    const name = pick(Object.keys(faults));
    counts.faults[name] = (counts.faults[name] ?? 0) + 1;
    try {
      await faults[name]!();
      await until(`a healthy cluster after ${name}`, 30_000, healthy);
    } catch (error) {
      fail(`${name}: ${String(error)}`);
    }
    await sleep(Math.random() * 800);
  }
}

process.once("SIGTERM", () => {
  for (const { child } of servers) child?.kill("SIGKILL");
  console.log(`stopped from outside; logs are in ${home}`, JSON.stringify(counts));
  process.exit(1);
});

try {
  start(servers[0]!);
  await until("the first server", 10_000, async () => (await call(servers[0]!, "GET", "sys/seal-status")).status === 200);
  const made = (await call(servers[0]!, "PUT", "sys/init", { secret_shares: 1, secret_threshold: 1 })).body;
  token = made.root_token;
  key = made.keys[0];
  await unseal(servers[0]!);
  await until("the kv engine", 10_000, async () => (await call(servers[0]!, "POST", "sys/mounts/kv", { type: "kv" })).status === 204);
  await call(servers[0]!, "POST", "sys/storage/raft/autopilot/configuration", { server_stabilization_time: "1s" });
  for (const server of servers.slice(1)) start(server);
  await Promise.all(servers.slice(1).map(unseal));
  await until("all voters", 30_000, async () => (await voters()) === size);
  lastWrite = Date.now();
  await Promise.all([trouble(Date.now() + seconds * 1000).finally(() => { running = false; }), ...Array.from({ length: 8 }, (_, i) => writer(`k${i}`)), ...Array.from({ length: 4 }, () => reader())]);
  if (!problem) {
    await until("a healthy cluster", 30_000, healthy);
    for (const [name, n] of confirmed) {
      const { body } = await call(pick(servers), "GET", `kv/${name}`);
      const value = Number(body?.data?.n ?? 0);
      if (value < n) fail(`${name} is ${value}, but ${n} was confirmed`);
    }
  }
} catch (error) {
  fail(String(error));
}
console.log(JSON.stringify(counts));
console.log(problem ? `FAILED: ${problem}\nlogs are in ${home}` : "ok");
for (const { child } of servers) child?.kill("SIGKILL");
if (!problem) rmSync(home, { recursive: true, force: true, maxRetries: 5 });
process.exit(problem ? 1 : 0);
