import { existsSync, readFileSync } from "node:fs";
import { access, constants, readFile, stat, statfs } from "node:fs/promises";
import type { PhysicalStorage, StorageOp } from "../../storage/physical.ts";
import type { ListenerConfig, ServerConfig, StorageConfig } from "../../server/config.ts";
import { commandFlags, type Command, type Context } from "../command.ts";
import { Fail, reason } from "../fail.ts";
import { flag } from "../flags.ts";
import { fileProblem } from "../http.ts";
import { ordered, toJson } from "../values.ts";
import { versionText } from "../version.ts";

const LOCK = "core/migration";
/** Keys that belong to a running server and not to its data. */
const TRANSIENT = /^core\/(?:migration$|lock$|leader\/)/;
const BATCH = 128;

interface Side {
  readonly label: string;
  readonly values: Record<string, unknown>;
}

/** The two blocks of the file for `migrate`. */
async function readMigration(path: string): Promise<{ source: Side; destination: Side; clusterAddress: string | undefined }> {
  const { parseHcl, hclBlocks, hclToValue } = await import("../../util/hcl.ts");
  const text = await readFile(path, "utf8").catch((error: unknown) => {
    throw new Error(fileProblem("stat", path, error));
  });
  const tree = parseHcl(text);
  const block = (name: string): Side => {
    const found = hclBlocks(tree, name, true);
    if (found.length !== 1) throw new Error(`exactly one "${name}" block is required`);
    return { label: found[0]!.label ?? "", values: hclToValue(found[0]!.body) as Record<string, unknown> };
  };
  const address = (hclToValue(tree) as Record<string, unknown>)["cluster_addr"];
  return { source: block("storage_source"), destination: block("storage_destination"), clusterAddress: process.env["VAULT_CLUSTER_ADDR"] || (typeof address === "string" ? address : undefined) };
}

async function toStorageConfig(side: Side): Promise<StorageConfig> {
  if (!["file", "raft"].includes(side.label)) throw new Error(`no Vault storage backend named: ${JSON.stringify(side.label)}`);
  if (!side.values["path"]) throw new Error("'path' must be set");
  const { parseConfig } = await import("../../server/config.ts");
  return parseConfig(JSON.stringify({ storage: { [side.label]: side.values } })).config.storage;
}

async function openStorage(side: Side, clusterAddress: string | undefined, create: boolean): Promise<PhysicalStorage> {
  const config = await toStorageConfig(side);
  if (config.type === "file") {
    if (!create && !existsSync(`${config.path}/vault.db`)) throw new Error(`there is no data in ${config.path}`);
    const { FileStorage } = await import("../../storage/sqlite.ts");
    const { mkdir } = await import("node:fs/promises");
    if (create) await mkdir(config.path, { recursive: true, mode: 0o700 });
    return new FileStorage(config.path);
  }
  if (config.type !== "raft") throw new Error("this storage keeps nothing");
  if (!clusterAddress) throw new Error("cluster_addr config not set");
  if (!create && !existsSync(`${config.path}/node.json`)) throw new Error(`there is no data in ${config.path}`);
  const { RaftStorage } = await import("../../raft/storage.ts");
  const { Logger } = await import("../../util/logger.ts");
  const { type: _type, ...settings } = config;
  const storage = new RaftStorage({ ...settings, clusterListen: [], clusterAddress, apiAddress: clusterAddress, logger: new Logger("", { level: "off", format: "standard", write: () => undefined }) });
  if (create || (await isComplete(config.path))) return storage;
  await storage.close();
  throw new Error("the server was not stopped cleanly. Start it once more, unseal it, and stop it again");
}

/** After a crash the end of the log may not be in the state yet. Only a running server can put it there. */
async function isComplete(path: string): Promise<boolean> {
  const { RaftLog } = await import("../../raft/log.ts");
  const { openReader } = await import("../../storage/sqlite.ts");
  const log = new RaftLog(`${path}/log`);
  const end = log.lastIndex;
  await log.close();
  const reader = openReader(`${path}/state/${readFileSync(`${path}/state/current`, "utf8").trim()}`);
  try {
    const applied = reader.applied ? (JSON.parse(Buffer.from(reader.applied).toString()) as { index: number }).index : 0;
    return applied >= end;
  } finally {
    reader.close();
  }
}

async function* keysBelow(storage: PhysicalStorage, prefix = ""): AsyncGenerator<string> {
  for (const name of await storage.list(prefix)) {
    if (name.endsWith("/")) yield* keysBelow(storage, prefix + name);
    else yield prefix + name;
  }
}

async function copyAll(from: PhysicalStorage, to: PhysicalStorage, start: string, copied: (key: string) => void): Promise<void> {
  let batch: StorageOp[] = [];
  const flush = async (): Promise<void> => {
    if (batch.length === 0) return;
    await to.commit(batch);
    for (const { key } of batch) copied(key);
    batch = [];
  };
  for await (const key of keysBelow(from)) {
    if (key < start || TRANSIENT.test(key)) continue;
    const value = await from.get(key);
    if (value === undefined) continue;
    batch.push({ key, value });
    if (batch.length >= BATCH) await flush();
  }
  await flush();
}

export const migrate: Command = {
  synopsis: "Copy the data to another storage", usage: "[options]", local: true,
  about: "Copies all data of a server from one storage to another. The server must be off. The data stays encrypted as it is, so the\nkey shares stay the same.\n\nThe file names both sides:\n\n    storage_source \"file\" {\n      path = \"/var/lib/vault\"\n    }\n    storage_destination \"raft\" {\n      path    = \"/var/lib/vault-raft\"\n      node_id = \"node1\"\n    }\n    cluster_addr = \"https://10.0.0.1:8201\"\n\n    $ {vault} operator migrate -config=migrate.hcl",
  flags: [commandFlags(
    flag("config", "string", "File with the two storages."), flag("log-level", "string", "How much to tell: trace, debug, info, warn or error.", { env: "VAULT_LOG_LEVEL", initial: "info" }), flag("max-parallel", "int", "Kept for scripts. The keys are copied in batches.", { initial: "10" }),
    flag("reset", "bool", "Only remove the mark that a copy which was cut off has left."), flag("start", "string", "Begin with this key, to go on after a copy that was cut off."),
  )],
  async run(context) {
    const { flags } = context;
    const path = flags.string("config");
    if ((flags.number("max-parallel") ?? 10) < 1) throw new Fail("Argument to flag -max-parallel must be between 1 and 9223372036854775807", 1);
    if (path === "") throw new Fail("Must specify exactly one config path using -config", 1);
    const plan = await readMigration(path).catch((error: unknown) => {
      throw new Fail(`Error loading configuration from ${path}: ${reason(error)}`, 1);
    });
    const show = ["trace", "debug", "info"].includes(flags.string("log-level").toLowerCase());
    try {
      await migrateData(context, plan, (key) => {
        if (show) context.warn(`${new Date().toISOString()} [INFO]  copied key: path=${key}`);
      });
    } catch (error) {
      throw new Fail(`Error migrating: ${reason(error)}`, 2);
    }
    context.print(flags.bool("reset") ? "Success! Migration lock reset (if it was set)." : "Success! All of the keys have been migrated.");
  },
};

async function migrateData(context: Context, plan: { source: Side; destination: Side; clusterAddress: string | undefined }, copied: (key: string) => void): Promise<void> {
  const mount = (name: "source" | "destination"): Promise<PhysicalStorage> => openStorage(plan[name], plan.clusterAddress, name === "destination").catch((error: unknown) => {
    throw new Error(`error mounting 'storage_${name}': ${reason(error)}`, { cause: error });
  });
  const from = await mount("source");
  // A raft directory has a lock of its own and takes changes only from its leader.
  const mark = async (value: Buffer | undefined): Promise<void> => {
    if (plan.source.label !== "raft") await from.commit([{ key: LOCK, value }]);
  };
  try {
    if (context.flags.bool("reset")) return await mark(undefined);
    const start = context.flags.string("start");
    const to = await mount("destination");
    try {
      const lock = await from.get(LOCK);
      if (lock) throw new Error(`storage migration in progress, started: ${String((JSON.parse(Buffer.from(lock).toString()) as { start: string }).start)}`);
      if (plan.destination.label === "raft" && start === "" && (await to.list("")).length > 0) throw new Error("error mounting 'storage_destination': raft destination already contains state; use -start to resume migration from a checkpoint");
      await mark(Buffer.from(JSON.stringify({ start: new Date().toISOString() })));
      try {
        await copyAll(from, to, start, copied);
      } finally {
        await mark(undefined);
      }
    } finally {
      await to.close();
    }
  } finally {
    await from.close();
  }
}

// ---- Diagnose ---------------------------------------------------------------------------------------------------

type Outcome = "ok" | "warn" | "error" | "invalid";
const RANK: readonly Outcome[] = ["invalid", "ok", "warn", "error"];
const LABELS: Record<Outcome, [string, number]> = { ok: ["success", 32], warn: ["warning", 33], error: ["failure", 31], invalid: ["skipped", 90] };

/** One line of the report. Its state is the worst one of itself and of what is below it. */
class Check {
  readonly name: string;
  readonly time = new Date().toISOString();
  readonly children: Check[] = [];
  #outcome: Outcome;
  message: string;
  advice: string;
  constructor(name: string, outcome: Outcome = "ok", message = "", advice = "") {
    [this.name, this.#outcome, this.message, this.advice] = [name, outcome, message, advice];
  }

  get outcome(): Outcome {
    return this.children.map((child) => child.outcome).reduce((worst, next) => (RANK.indexOf(next) > RANK.indexOf(worst) ? next : worst), this.#outcome);
  }

  add(name: string, outcome: Outcome = "ok", message = "", advice = ""): Check {
    const check = new Check(name, outcome, message, advice);
    this.children.push(check);
    return check;
  }

  text(depth = 0): string[] {
    const pad = "  ".repeat(depth);
    const [label, colour] = LABELS[this.outcome];
    return [`${pad}\x1b[${colour}m[ ${label} ]\x1b[0m ${this.name}${this.message ? `: ${this.message}` : ""}`, ...(this.advice ? [`${pad}  \x1b[35m${this.advice}\x1b[0m`] : []), ...this.children.flatMap((child) => child.text(depth + 1))];
  }

  json(): unknown {
    const warns = this.outcome === "warn" && this.message !== "" && this.children.length === 0;
    return ordered({
      time: this.time, name: this.name, status: this.outcome, ...(warns ? { warnings: [this.message] } : this.message ? { message: this.message } : {}), Advice: this.advice, ...(this.children.length > 0 ? { children: this.children.map((child) => child.json()) } : {}),
    });
  }
}

async function checkSystem(report: Check, paths: readonly string[]): Promise<void> {
  const system = report.add("Check Operating System");
  const limits = await readFile("/proc/self/limits", "utf8").catch(() => "");
  const files = /^Max open files\s+(\d+)/m.exec(limits)?.[1];
  if (files === undefined) system.add("Check Open File Limits", "invalid", "The limit cannot be read on this system.");
  else if (Number(files) < 1024) system.add("Check Open File Limits", "warn", `Open file limits are set to ${files}.`, "These limits may be too low for many clients.");
  else system.add("Check Open File Limits", "ok", `Open file limits are set to ${files}.`);
  for (const path of new Set(["/", ...paths.filter((name) => existsSync(name))])) {
    try {
      const disk = await statfs(path);
      const free = disk.bavail * disk.bsize;
      const share = disk.blocks === 0 ? 0 : 100 - (disk.bavail / disk.blocks) * 100;
      if (share > 95) system.add("Check Disk Usage", "warn", `${path} is ${share.toFixed(2)} percent full.`, "It is recommended to have more than five percent of the partition free.");
      else if (free < 2 ** 30) system.add("Check Disk Usage", "warn", `${path} has ${Math.floor(free / 2 ** 20)} MB free.`, "It is recommended to have at least 1 GB of space free per partition.");
      else system.add("Check Disk Usage", "ok", `${path} usage ok.`);
    } catch (error) {
      system.add("Check Disk Usage", "warn", `${path}: ${reason(error)}`);
    }
  }
}

async function checkStorage(report: Check, config: ServerConfig): Promise<void> {
  const check = report.add("Check Storage");
  const { storage } = config;
  if (storage.type === "inmem") return void check.add("Create Storage Backend", "warn", "The data is lost when the server stops.", "Use the storage raft or file.");
  if (storage.type === "raft" && !config.clusterAddress) return void check.add("Create Storage Backend", "error", "Cluster address must be set when using raft storage");
  try {
    if (!(await stat(storage.path)).isDirectory()) throw new Error(`${storage.path} is no directory`);
    await access(storage.path, constants.R_OK | constants.W_OK | constants.X_OK);
    check.add("Create Storage Backend");
  } catch (error) {
    return void check.add("Create Storage Backend", "error", fileProblem("open", storage.path, error));
  }
  const { mode } = await stat(storage.path);
  if ((mode & 0o007) !== 0) check.add("Check Storage Permissions", "warn", `${storage.path} is open to other users (mode ${(mode & 0o777).toString(8)}).`, "Take the rights of other users away.");
  const file = storage.type === "file" ? `${storage.path}/vault.db` : `${storage.path}/node.json`;
  if (!existsSync(file)) return void check.add("Check Storage Access", "ok", "There is no data yet.");
  try {
    await access(file, constants.R_OK | constants.W_OK);
    check.add("Check Storage Access");
  } catch (error) {
    check.add("Check Storage Access", "error", fileProblem("open", file, error));
  }
}

async function checkSeal(report: Check, config: ServerConfig): Promise<void> {
  const { seal } = config;
  if (seal?.type !== "transit") return void report.add("Create Vault Server Configuration Seals");
  const check = report.add("Create Vault Server Configuration Seals");
  try {
    const answer = await fetch(`${seal.address.replace(/\/+$/, "")}/v1/sys/health?standbyok=true`, { signal: AbortSignal.timeout(5000) });
    await answer.body?.cancel();
    if (answer.status >= 400) check.add("Check Transit Seal", "error", `The server at ${seal.address} answers with status ${answer.status}.`);
    else check.add("Check Transit Seal", "ok", `The server at ${seal.address} answers.`);
  } catch (error) {
    check.add("Check Transit Seal", "error", `The server at ${seal.address} cannot be reached: ${reason((error as Error).cause ?? error)}`);
  }
}

async function checkCertificate(check: Check, listener: ListenerConfig): Promise<void> {
  const { tls } = listener;
  const where = `Listener at address ${listener.address}`;
  if (!tls) return void check.add("Check Listener TLS", listener.address.startsWith("unix:") ? "ok" : "warn", listener.address.startsWith("unix:") ? "" : `${where}: TLS is disabled in a listener config stanza.`);
  try {
    const { X509Certificate, createPrivateKey } = await import("node:crypto");
    const certificate = new X509Certificate(readFileSync(tls.certFile));
    if (!certificate.checkPrivateKey(createPrivateKey(readFileSync(tls.keyFile)))) throw new Error("the key does not belong to the certificate");
    const [from, until] = [Date.parse(certificate.validFrom), Date.parse(certificate.validTo)];
    if (until < Date.now()) throw new Error("the certificate has expired");
    if (from > Date.now()) throw new Error("the certificate is not valid yet");
    if (until - Date.now() < 30 * 86_400_000) check.add("Check Listener TLS", "warn", `${where}: the certificate expires at ${new Date(until).toISOString()}.`);
    else check.add("Check Listener TLS");
  } catch (error) {
    check.add("Check Listener TLS", "error", `${where}: ${reason(error)}`);
  }
}

async function checkListeners(report: Check, config: ServerConfig): Promise<void> {
  const check = report.add("Start Listeners");
  const { createServer } = await import("node:net");
  for (const listener of config.listeners) {
    await checkCertificate(check, listener);
    if (listener.address.startsWith("unix:")) continue;
    const at = listener.address.lastIndexOf(":");
    const failure = await new Promise<string>((resolve) => {
      const probe = createServer();
      probe.once("error", (error: NodeJS.ErrnoException) => resolve(error.code === "EADDRINUSE" ? "bind: address already in use" : reason(error)));
      probe.listen({ host: listener.address.slice(0, at).replace(/^\[|\]$/g, "") || "0.0.0.0", port: Number(listener.address.slice(at + 1)) }, () => probe.close(() => resolve("")));
    });
    if (failure) check.add("Create Listeners", "error", `Error initializing listener of type tcp: listen tcp ${listener.address}: ${failure}`);
    else check.add("Create Listeners");
  }
}

const EXITS: Record<Outcome, number> = { ok: 0, invalid: 0, warn: 2, error: 4 };

export const diagnose: Command = {
  synopsis: "Check the configuration of a server", usage: "[options]", local: true,
  about: "Looks for problems that keep a server from starting: in the configuration, the storage, the certificates and the addresses.\nThe server must be off.\n\n    $ {vault} operator diagnose -config=/etc/vault/config.hcl\n\nThe exit code is 0 without problems, 2 with warnings and 4 when something would fail.",
  flags: [commandFlags(
    flag("config", "list", "File or directory with the configuration. Can be given several times.", { whole: true }), flag("debug", "bool", "Kept for scripts."), flag("format", "string", "table or json.", { initial: "table" }), flag("skip", "list", "Parts to leave out: disk, storage, seal, listener."),
  )],
  async run(context) {
    const paths = context.flags.list("config");
    const skip = new Set(context.flags.list("skip").map((name) => name.toLowerCase()));
    if (paths.length === 0) throw new Fail("Must specify a configuration file using -config.", 3);
    const report = new Check("Vault Diagnose");
    let config: ServerConfig | undefined;
    const parse = new Check("Parse Configuration");
    try {
      for (const path of paths) await stat(path).catch((error: unknown) => { throw new Error(fileProblem("stat", path, error)); });
      const { loadConfig } = await import("../../server/config.ts");
      const loaded = loadConfig(paths);
      ({ config } = loaded);
      for (const warning of loaded.warnings) parse.add("Check Fields", "warn", warning);
    } catch (error) {
      parse.add("Read Files", "error", reason(error));
    }
    const storage = config?.storage;
    if (!skip.has("disk")) await checkSystem(report, storage && "path" in storage ? [storage.path] : []);
    report.children.push(parse);
    if (config) {
      if (!skip.has("storage")) await checkStorage(report, config);
      if (!skip.has("seal")) await checkSeal(report, config);
      if (!skip.has("listener")) await checkListeners(report, config);
    }
    if (context.flags.string("format") === "json") context.print(toJson(report.json(), true));
    else context.print(`${versionText()}\n\nResults:\n${report.text().join("\n")}`);
    return EXITS[report.outcome];
  },
};
