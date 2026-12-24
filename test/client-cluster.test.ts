// Runs the client against a cluster of two real nodes with TLS:
//   VAULT_TEST_BINARY=/usr/bin/vault VAULT_TEST_PORT=27020 node --test test/client-cluster.test.ts
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, it } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { VaultClient, isVaultError } from "../src/client/index.ts";
import { createDevCertificates } from "../src/server/dev-tls.ts";
import { shape } from "./client-support.ts";

const binary = process.env["VAULT_TEST_BINARY"];
const port = Number(process.env["VAULT_TEST_PORT"] ?? 27020);
const nodes: ChildProcess[] = [];
const hold = setInterval(() => undefined, 60_000);
let directory = "";

after(async () => {
  clearInterval(hold);
  await Promise.all(nodes.filter((node) => node.exitCode === null && node.signalCode === null).map((node) => new Promise((resolve) => { node.once("exit", resolve); node.kill("SIGKILL"); })));
  if (directory !== "") rmSync(directory, { recursive: true, force: true });
});

async function until<T>(what: () => Promise<T | undefined | false>): Promise<T> {
  let last: unknown;
  for (let i = 0; i < 100; i++) {
    try {
      const value = await what();
      if (value) return value;
    } catch (error) {
      last = error;
    }
    await delay(200);
  }
  throw new Error("This took too long", { cause: last });
}

it("runs a cluster from init to snapshot", { skip: binary === undefined && "VAULT_TEST_BINARY is not set", timeout: 90_000 }, async () => {
  directory = mkdtempSync(join(process.env["VAULT_TEST_DIR"] ?? tmpdir(), "vault-client-"));
  const files = createDevCertificates(join(directory, "tls"), []);
  const start = (index: number): string => {
    const [api, cluster] = [port + index * 2, port + index * 2 + 1];
    mkdirSync(join(directory, `data${index}`), { recursive: true });
    writeFileSync(join(directory, `node${index}.hcl`), `
storage "raft" { path = "${directory}/data${index}"
  node_id = "node_${index}" }
listener "tcp" { address = "127.0.0.1:${api}"
  cluster_address = "127.0.0.1:${cluster}"
  tls_cert_file = "${files.certFile}"
  tls_key_file = "${files.keyFile}" }
api_addr = "https://127.0.0.1:${api}"
cluster_addr = "https://127.0.0.1:${cluster}"
disable_mlock = true
`);
    const log = openSync(join(directory, `node${index}.log`), "a");
    nodes[index] = spawn(binary!, ["server", `-config=${join(directory, `node${index}.hcl`)}`], { stdio: ["ignore", log, log], env: { ...process.env, HOME: directory } });
    return `https://127.0.0.1:${api}`;
  };
  const [a, b] = [start(0), start(1)];
  const env = { VAULT_ADDR: a, VAULT_CACERT: files.caFile, VAULT_CLIENT_TIMEOUT: "20s" };
  const first = VaultClient.fromEnv({}, env);
  const second = VaultClient.fromEnv({ address: b }, env);

  assert.equal(await until(async () => await first.sys.isInitialized() === false), true);
  const { keys, rootToken, ...rest } = await first.sys.init({ secretShares: 2, secretThreshold: 2 });
  assert.deepEqual([keys.length, rest.keysBase64.length], [2, 2]);
  assert.equal((await first.sys.health()).sealed, true);
  await assert.rejects(first.with({ token: rootToken }).sys.mounts.list({ retries: 0 }), (error) => isVaultError(error, "SEALED"));
  assert.equal((await first.sys.unseal(keys[0]!)).progress, 1);
  assert.equal((await first.sys.resetUnseal()).progress, 0);
  await first.sys.unseal(keys[0]!);
  shape("SealStatus", await first.sys.unseal(keys[1]!), ["removedFromCluster"]);
  first.setToken(rootToken);
  second.setToken(rootToken);
  await until(async () => (await first.sys.readLeader()).isSelf);
  const { sys } = first;

  assert.equal(await until(() => second.sys.raft.join({ leaderApiAddr: a, leaderCaCert: readFileSync(files.caFile, "utf8") })), true);
  await until(async () => { for (const key of keys) await second.sys.unseal(key); return !(await second.sys.readSealStatus()).sealed; });
  const servers = await until(async () => { const all = await sys.raft.listServers(); return all.length === 2 && all.every((server) => server.voter) && all; });
  servers.forEach((server) => shape("RaftServer", server));
  for (const node of await sys.listHaNodes()) shape("HaNode", node, ["redundancyZone", "replicationPrimaryCanaryAgeMs"]);
  shape("Leader", await sys.readLeader(), ["performanceStandbyLastRemoteWal"]);
  const state = shape("AutopilotState", await sys.raft.readAutopilotState(), ["optimisticFailureTolerance"]);
  assert.deepEqual(Object.keys(state.servers).sort(), ["node_0", "node_1"]);
  shape("AutopilotServer", state.servers["node_0"]!);
  shape("AutopilotConfig", await sys.raft.readAutopilotConfig());
  await sys.raft.writeAutopilotConfig({ maxTrailingLogs: 500 });
  assert.equal((await sys.raft.readAutopilotConfig())?.maxTrailingLogs, 500);

  const { rekey, generateRoot } = sys;
  const cancelled = shape("RekeyStatus", await rekey.start({ secretShares: 1, secretThreshold: 1 }), ["verificationNonce"]);
  await rekey.cancel({ nonce: cancelled.nonce });
  assert.equal((await rekey.readStatus()).started, false);
  const { nonce } = await rekey.start({ secretShares: 1, secretThreshold: 1, requireVerification: true });
  assert.equal((await rekey.submit(keys[0]!, nonce)).progress, 1);
  const done = shape("RekeyUpdate", await rekey.submit(keys[1]!, nonce));
  assert.equal(done.complete, true);
  assert.equal((await rekey.verify(done.keys![0]!, done.verificationNonce!)).complete, true);
  const key = done.keys![0]!;
  const attempt = shape("GenerateRootStatus", await generateRoot.start());
  const { encodedToken, complete } = await generateRoot.submit(key, attempt.nonce);
  assert.equal(complete, true);
  const made = generateRoot.decode(encodedToken, attempt.otp);
  assert.deepEqual((await first.with({ token: made }).auth.token.lookupSelf()).policies, ["root"]);

  await sys.mounts.enable("secret", { type: "kv", options: { version: "2" } });
  const both = VaultClient.fromEnv({ address: [b, a], token: rootToken }, env);
  await until(() => both.kv().write("x", { n: 1 }));
  assert.equal((await both.kv().read("x"))?.data["n"], 1);

  const parts: Uint8Array[] = [];
  for await (const part of await sys.raft.snapshot()) parts.push(part);
  assert.ok(Buffer.concat(parts).length > 1000);
  await both.kv().write("x", { n: 2 });
  await sys.raft.restore(new Blob(parts as BlobPart[]));
  await until(async () => (await both.kv().read("x"))?.data["n"] === 1);
  async function* chunks(): AsyncGenerator<Uint8Array> { yield* parts; }
  await until(async () => { await sys.raft.restore(chunks(), { force: true }); return true; });
  await until(async () => (await both.kv().read("x"))?.data["n"] === 1);

  await until(async () => { await sys.stepDown(); return true; });
  await until(async () => (await second.sys.readLeader()).isSelf);
  // The first node only passes requests on now, and the client does not care.
  await both.kv().write("x", { n: 3 });
  nodes[0]!.kill("SIGKILL");
  assert.equal(await second.sys.readLeader().then((leader) => leader.leaderAddress), b);
  // Half of a cluster of two cannot decide anything. This call ends by its own time limit or the answer of the node.
  const error = await both.kv().write("x", { n: 4 }, { timeout: 3000 }).catch((reason: unknown) => reason);
  assert.ok(isVaultError(error, "TIMEOUT", "SERVER_ERROR", "UNAVAILABLE", "NETWORK"), String(error));
  await Promise.all([first.close(), second.close(), both.close()]);
});
