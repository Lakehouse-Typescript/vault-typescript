import { createWriteStream } from "node:fs";
import { access, mkdir, mkdtemp, open, rm, stat, writeFile, type FileHandle } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { parseJson } from "../../util/json.ts";
import { VAULT_VERSION } from "../../version.ts";
import { commandFlags, type Command, type Context } from "../command.ts";
import { Fail, reason } from "../fail.ts";
import { flag } from "../flags.ts";
import type { CliClient, Fields, Query } from "../http.ts";
import { durationText, ordered, sortedKeys, toJson, toText } from "../values.ts";

const TARGETS = ["config", "host", "requests", "metrics", "pprof", "replication-status", "server-status", "log"] as const;
type Target = (typeof TARGETS)[number];

const LEAST = 5_000_000_000n;
const HEALTH: Query = Object.fromEntries(["drsecondarycode", "haunhealthycode", "performancestandbycode", "removedcode", "sealedcode", "standbycode", "uninitcode"].map((name) => [name, "299"]));
const PROFILES: readonly (readonly [target: string, file: string, path: string, query?: Query])[] = [
  ["allocs", "allocs.prof", "allocs"], ["block", "block.prof", "block"], ["goroutine", "goroutine.prof", "goroutine"], ["goroutines-text", "goroutines.txt", "goroutine", { debug: "2" }], ["heap", "heap.prof", "heap"], ["mutex", "mutex.prof", "mutex"],
  ["threadcreate", "threadcreate.prof", "threadcreate"],
];
/** These take as long as the time they look at. */
const LONG_PROFILES = [["profile", "profile.prof"], ["trace", "trace.out"]] as const;

const seconds = (time: bigint): number => Number(time) / 1e9;
const second = (date: Date): string => date.toISOString().replace(/\.\d+Z$/, "Z");

/** The directory everything is written to, and the list of what is there. */
class Bundle {
  readonly directory: string;
  readonly files = new Map<string, Set<string>>();
  readonly errors: unknown[] = [];
  readonly #open = new Map<string, FileHandle>();
  constructor(directory: string) {
    this.directory = directory;
  }

  fail(target: string, error: unknown): void {
    this.errors.push(ordered({ error: reason(error), target, timestamp: new Date().toISOString() }));
  }

  note(folder: string, file: string): void {
    this.files.get(folder)?.add(file) ?? this.files.set(folder, new Set([file]));
  }

  async folder(name: string): Promise<void> {
    if (this.files.has(name)) return;
    this.files.set(name, new Set());
    await mkdir(join(this.directory, name), { mode: 0o700 });
  }

  /** Adds a sample to a file that holds a list of them. */
  async sample(file: string, value: unknown): Promise<void> {
    let handle = this.#open.get(file);
    const first = !handle;
    if (!handle) {
      handle = await open(join(this.directory, file), "w", 0o600);
      this.#open.set(file, handle);
      this.note("", file);
    }
    await handle.write(`${first ? "[\n" : ",\n"}${toJson(value, true).replace(/^/gm, "  ")}`);
  }

  async close(index: Fields): Promise<void> {
    for (const handle of this.#open.values()) {
      await handle.write("\n]");
      await handle.close();
    }
    const output: Fields = {};
    for (const [folder, files] of this.files) {
      const names = [...files].sort();
      if (folder === "") output["files"] = names;
      else output[folder] = ordered({ files: names, timestamp: folder.replace(/T(\d\d)-(\d\d)-/, "T$1:$2:") });
    }
    output["files"] ??= [];
    await writeFile(join(this.directory, "index.json"), toJson(ordered({ ...index, output: ordered(Object.fromEntries(sortedKeys(output).map((name) => [name, output[name]]))), errors: this.errors }), true), { mode: 0o600 });
  }
}

interface Plan {
  readonly context: Context;
  readonly client: CliClient;
  readonly bundle: Bundle;
  readonly targets: readonly Target[];
  /** Nanoseconds. */
  readonly duration: bigint;
  readonly interval: bigint;
  readonly metricsInterval: bigint;
  /** Set when the user wants to end early. */
  readonly stop: AbortSignal;
  log(text: string): void;
}

async function data(plan: Plan, path: string, query?: Query): Promise<Fields> {
  const secret = await plan.client.json("GET", path, { query, signal: plan.stop });
  return (secret?.data ?? secret ?? {}) as Fields;
}

const sorted = (fields: Fields): unknown => ordered(Object.fromEntries(sortedKeys(fields).map((name) => [name, fields[name]])));
const now = (): string => new Date().toISOString();

async function plain(plan: Plan, path: string, query?: Query): Promise<unknown> {
  return parseJson(await (await plan.client.call("GET", path, { query, signal: plan.stop })).text());
}

/** What is asked for again and again, except for the profiles. */
const SAMPLES: Partial<Record<Target, { file: string; what: string; read(plan: Plan): Promise<unknown> }>> = {
  host: { file: "host_info.json", what: "host information", read: async (plan) => sorted({ ...(await data(plan, "sys/host-info")), timestamp: now() }) },
  requests: { file: "requests.json", what: "in-flight request status", read: async (plan) => ordered({ in_flight_requests: await plain(plan, "sys/in-flight-req"), timestamp: now() }) },
  metrics: { file: "metrics.json", what: "metrics", read: async (plan) => sorted({ ...((await plain(plan, "sys/metrics")) as Fields) }) },
  "replication-status": { file: "replication_status.json", what: "replication status", read: async (plan) => sorted({ ...(await data(plan, "sys/replication/status")), timestamp: now() }) },
  "server-status": { file: "server_status.json", what: "server status", read: async (plan) => ordered({ health: ordered((await plain(plan, "sys/health", HEALTH)) as Fields), seal: ordered((await plain(plan, "sys/seal-status")) as Fields), timestamp: now() }) },
};

async function captureConfig(plan: Plan): Promise<void> {
  plan.log("capturing configuration state");
  try {
    await plan.bundle.sample("config.json", ordered({ config: await data(plan, "sys/config/state/sanitized"), timestamp: now() }));
  } catch (error) {
    plan.bundle.fail("config", error);
  }
}

async function captureProfiles(plan: Plan, last: boolean): Promise<void> {
  const folder = second(new Date()).replaceAll(":", "-");
  await plan.bundle.folder(folder);
  const save = async (target: string, file: string, path: string, query?: Query): Promise<void> => {
    try {
      const { body } = await plan.client.call("GET", `sys/pprof/${path}`, { query, signal: plan.stop, endless: true });
      if (body) await pipeline(Readable.fromWeb(body as Parameters<typeof Readable.fromWeb>[0]), createWriteStream(join(plan.bundle.directory, folder, file), { mode: 0o600 }));
      plan.bundle.note(folder, file);
    } catch (error) {
      if (!plan.stop.aborted) plan.bundle.fail(`pprof.${target}`, error);
    }
  };
  const long = last ? [] : LONG_PROFILES;
  await Promise.all([...PROFILES.map(([target, file, path, query]) => save(target, file, path, query)), ...long.map(([name, file]) => save(name, file, name, { seconds: String(Math.floor(seconds(plan.interval))) }))]);
}

/** Calls `work` at the start and then in steps until the time is over, never twice at once. */
async function repeat(plan: Plan, step: bigint, what: string, work: (last: boolean) => Promise<void>): Promise<void> {
  const started = performance.now();
  const rounds = Number(plan.duration / step);
  for (let count = 0; count <= rounds && !plan.stop.aborted; count++) {
    await sleep(started + count * seconds(step) * 1000 - performance.now(), plan.stop);
    if (plan.stop.aborted) break;
    plan.log(`capturing ${what}: count=${count}`);
    await work(count === rounds);
  }
}

function sleep(ms: number, stop: AbortSignal): Promise<void> {
  if (stop.aborted || ms <= 0) return Promise.resolve();
  return new Promise((done) => {
    const end = (): void => {
      clearTimeout(timer);
      stop.removeEventListener("abort", end);
      done();
    };
    const timer = setTimeout(end, ms);
    stop.addEventListener("abort", end);
  });
}

async function captureLog(plan: Plan): Promise<void> {
  const over = AbortSignal.any([plan.stop, AbortSignal.timeout(seconds(plan.duration) * 1000)]);
  const { context, bundle } = plan;
  await writeFile(join(bundle.directory, "vault.log"), "", { mode: 0o600 });
  bundle.note("", "vault.log");
  try {
    const { body } = await plan.client.call("GET", "sys/monitor", { query: { log_format: context.flags.string("log-format"), log_level: "trace" }, signal: over, endless: true });
    if (body) await pipeline(Readable.fromWeb(body as Parameters<typeof Readable.fromWeb>[0]), createWriteStream(join(bundle.directory, "vault.log"), { mode: 0o600 }), { signal: over });
  } catch (error) {
    if (!over.aborted) bundle.fail("log", error);
  }
}

async function capture(plan: Plan): Promise<void> {
  const { context, targets } = plan;
  context.print("\n==> Capturing static information...");
  if (targets.includes("config")) await captureConfig(plan);
  context.print("\n==> Capturing dynamic information...");
  await Promise.all(targets.map((target) => {
    if (target === "log") return captureLog(plan);
    if (target === "pprof") return repeat(plan, plan.interval, "pprof data", (last) => captureProfiles(plan, last));
    const sample = SAMPLES[target];
    if (!sample) return undefined;
    return repeat(plan, target === "metrics" ? plan.metricsInterval : plan.interval, sample.what, async () => {
      try {
        await plan.bundle.sample(sample.file, await sample.read(plan));
      } catch (error) {
        if (!plan.stop.aborted) plan.bundle.fail(target, error);
      }
    });
  }));
}

/** One time from the flags, moved into the range that makes sense. */
function times(context: Context): { duration: bigint; interval: bigint; metricsInterval: bigint } {
  const { flags } = context;
  const names = ["duration", "interval", "metrics-interval"] as const;
  const [duration, ...others] = names.map((name) => {
    const value = flags.duration(name)!;
    if (value >= LEAST) return value;
    context.print(`Overwriting ${name.replace("-", " ")} value "${durationText(value)}" to the minimum value of "5s"`);
    return LEAST;
  }) as [bigint, bigint, bigint];
  const [interval, metricsInterval] = others.map((value, i) => {
    if (value <= duration) return value;
    context.print(`Overwriting ${names[i + 1]!.replace("-", " ")} value "${durationText(value)}" to the duration value "${durationText(duration)}"`);
    return duration;
  }) as [bigint, bigint];
  return { duration, interval, metricsInterval };
}

function chooseTargets(context: Context): Target[] {
  const wanted = context.flags.list("target");
  if (wanted.length === 0) return [...TARGETS];
  const known = (name: string): name is Target => (TARGETS as readonly string[]).includes(name);
  const wrong = wanted.filter((name) => !known(name));
  if (wrong.length > 0) context.print(`Ignoring invalid targets: ${wrong.join(", ")}`);
  return [...new Set(wanted.filter(known))];
}

/** Packs the directory under the name of the output. */
async function pack(directory: string, name: string, output: string): Promise<void> {
  const { packDirectory } = await import("../tar.ts");
  const { createGzip } = await import("node:zlib");
  await pipeline(Readable.from(packDirectory(directory, name)), createGzip(), createWriteStream(output, { mode: 0o600, flags: "wx" }));
}

const FLAGS = [commandFlags(
  flag("compress", "bool", "Pack everything into one file, otherwise leave a directory.", { initial: "true" }), flag("duration", "duration", "How long to watch the server.", { initial: "2m" }), flag("interval", "duration", "Time between two looks.", { initial: "30s" }),
  flag("log-format", "string", "Format of the log: standard or json.", { initial: "standard" }), flag("metrics-interval", "duration", "Time between two looks at the metrics.", { initial: "10s" }), flag("output", "string", "File or directory to write."), flag("target", "list", `What to collect: ${TARGETS.join(", ")}. Everything by default.`),
)];

const exists = (path: string): Promise<boolean> => access(path).then(() => true, () => false);

export const debug: Command = {
  synopsis: "Collect data about a server into an archive", usage: "[options]",
  about: "Watches a server for some time and writes what it says about its state, its machine, its settings and its log into one file.\nThe token needs rights on the paths below sys/ that this comes from. What it may not read is missing in the file, and index.json\nthere tells why.\n\n    $ {vault} debug\n    $ {vault} debug -duration=1m -interval=10s -target=metrics -target=server-status\n\nWith Ctrl+C it stops early and keeps what it has.\n\nThe file holds no secrets of the engines, but names, addresses and paths. Look through it before you give it away.",
  flags: FLAGS,
  async run(context) {
    const { args, flags, io } = context;
    if (args.length > 0) throw new Fail(`Too many arguments (expected 0, got ${args.length})`, 1);
    const spans = times(context);
    const client = await context.client();
    const health = (await context.attempt("Error during validation: unable to connect to the server", client.json("GET", "sys/health", { query: HEALTH }), 1)) as Fields | undefined;
    const started = new Date();
    const compress = flags.bool("compress");
    const given = flags.string("output") || `vault-debug-${second(started).replaceAll(":", "-")}`;
    const output = !compress || /\.(?:tar\.gz|tgz)$/.test(given) ? given : `${given}.tar.gz`;
    if (await exists(output)) throw new Fail(`Error during validation: output ${compress ? "file" : (await stat(output)).isDirectory() ? "directory" : "file"} already exists: ${output}`, 1);
    const targets = chooseTargets(context);
    const facts: [string, string][] = [
      ["Vault Address", client.address], ["Client Version", VAULT_VERSION], ["Server Version", toText(health?.["version"] ?? "")], ["Duration", durationText(spans.duration)], ["Interval", durationText(spans.interval)], ["Metrics Interval", durationText(spans.metricsInterval)],
      ["Targets", targets.join(", ")], ["Output", output],
    ];
    context.print(`==> Starting debug capture...\n${facts.map(([name, value]) => `${name.padStart(22)}: ${value}`).join("\n")}`);
    await mkdir(compress ? dirname(output) : output, { recursive: true, mode: 0o700 });
    const work = compress ? await mkdtemp(join(tmpdir(), "vault-debug-")) : output;
    const stop = new AbortController();
    const interrupt = (): void => stop.abort();
    process.on("SIGINT", interrupt).on("SIGTERM", interrupt);
    try {
      const bundle = new Bundle(work);
      const json = flags.string("log-format") === "json";
      const log = (text: string): void => io.err(json ? `${JSON.stringify({ "@level": "info", "@message": text, "@timestamp": now() })}\n` : `${now()} [INFO]  ${text}\n`);
      await capture({ context, client, bundle, targets, ...spans, stop: stop.signal, log });
      context.print("Finished capturing information, bundling files...");
      await bundle.close({
        version: 1, vault_address: client.address, client_version: VAULT_VERSION, server_version: health?.["version"] ?? "", timestamp: started.toISOString(), duration_seconds: Math.floor(seconds(spans.duration)), interval_seconds: Math.floor(seconds(spans.interval)),
        metrics_interval_seconds: Math.floor(seconds(spans.metricsInterval)), compress, raw_args: flags.words, targets,
      });
      if (compress) await pack(work, basename(output).replace(/\.(?:tar\.gz|tgz)$/, ""), output);
    } finally {
      process.off("SIGINT", interrupt).off("SIGTERM", interrupt);
      if (compress) await rm(work, { recursive: true, force: true });
    }
    context.print(`Success! Bundle written to: ${output}`);
  },
};

const LEVELS = ["trace", "debug", "info", "warn", "error"];
const LOG_FORMATS = ["standard", "json"];

export const monitor: Command = {
  synopsis: "Follow the log of a server", usage: "[options]", about: "Shows the log of a server while it is written, until Ctrl+C. The level here can be lower than the one of the server.\n\n    $ {vault} monitor -log-level=debug",
  flags: [commandFlags(flag("log-format", "string", "Format of the lines: standard or json.", { initial: "standard" }), flag("log-level", "string", `Least level to show: ${LEVELS.join(", ")}.`, { initial: "info" }))],
  async run(context) {
    const { args, flags, io } = context;
    if (args.length > 0) throw new Fail(`Too many arguments (expected 0, got ${args.length})`, 1);
    const level = flags.string("log-level").trim().toLowerCase();
    if (!LEVELS.includes(level)) throw new Fail(`${level} is an unknown log level. Valid log levels are: [${LEVELS.join(" ")}]`, 1);
    const format = flags.string("log-format").trim().toLowerCase();
    if (!LOG_FORMATS.includes(format)) throw new Fail(`${format} is an unknown log format. Valid log formats are: [${LOG_FORMATS.join(" ")}]`, 1);
    const stop = new AbortController();
    const interrupt = (): void => stop.abort();
    process.on("SIGINT", interrupt).on("SIGTERM", interrupt);
    try {
      const client = await context.client();
      const { body } = await context.attempt("Error starting monitor", client.call("GET", "sys/monitor", { query: { log_format: format, log_level: level }, signal: stop.signal, endless: true }), 1);
      if (body) for await (const chunk of body as unknown as AsyncIterable<Uint8Array>) io.out(chunk);
    } catch (error) {
      if (!stop.signal.aborted) throw error;
    } finally {
      process.off("SIGINT", interrupt).off("SIGTERM", interrupt);
    }
  },
};
