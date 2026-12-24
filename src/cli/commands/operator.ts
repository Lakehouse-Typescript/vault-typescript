import { commandFlags, entries, FORMAT_FLAG, outputFlags, type Command, type CommandGroup, type Context, type Entry } from "../command.ts";
import { flag } from "../flags.ts";
import { Fail } from "../fail.ts";
import type { Fields } from "../http.ts";
import { printSecret, printStructured, printTable } from "../output.ts";
import { table } from "../table.ts";
import { pick, toText } from "../values.ts";

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

function shortTime(text: string): string {
  const time = new Date(text);
  if (Number.isNaN(time.getTime())) return text;
  const two = (value: number): string => String(value).padStart(2, "0");
  return `${two(time.getUTCDate())} ${MONTHS[time.getUTCMonth()]} ${two(time.getUTCFullYear() % 100)} ${two(time.getUTCHours())}:${two(time.getUTCMinutes())} UTC`;
}

async function printKeyStatus(context: Context, state: Fields): Promise<void> {
  if (context.format !== "table") return printStructured(context, pick(state, ["term", "install_time", "encryptions"]));
  context.print(table([["Key Term", toText(state["term"])], ["Install Time", shortTime(toText(state["install_time"]))], ["Encryption Count", toText(state["encryptions"])]]));
}

const keyStatus: Command = {
  synopsis: "Show details of the encryption key", usage: "[options]", about: "Shows how old the key is that encrypts the storage, and how often it was used.\n\n    $ {vault} operator key-status", flags: [outputFlags(FORMAT_FLAG)],
  async run(context) {
    context.expect(0, 0);
    const client = await context.client();
    await printKeyStatus(context, (await context.attempt("Error reading key status", client.json("GET", "sys/key-status"))) ?? {});
  },
};

const rotate: Command = {
  synopsis: "Begin a new encryption key", usage: "[options]", about: "Makes a new key for the storage. All later writes use it. Older keys are kept, so that older data stays readable. The key\nshares do not change.\n\n    $ {vault} operator rotate", flags: [outputFlags(FORMAT_FLAG)],
  async run(context) {
    context.expect(0, 0);
    const client = await context.client();
    await context.attempt("Error rotating key", client.json("POST", "sys/rotate"));
    const state = (await context.attempt("Error reading key status", client.json("GET", "sys/key-status"))) ?? {};
    if (context.format === "table") context.print("Success! Rotated key\n");
    await printKeyStatus(context, state);
  },
};

const seal: Command = {
  synopsis: "Seal the server", usage: "[options]", about: "Seals the server. It forgets the root key and answers no requests until it is unsealed again.\n\n    $ {vault} operator seal",
  async run(context) {
    context.expect(0, 0);
    const client = await context.client();
    await context.attempt("Error sealing", client.json("PUT", "sys/seal"));
    context.print("Success! Vault is sealed.");
  },
};

const stepDown: Command = {
  synopsis: "Give up the lead of a cluster", usage: "[options]", about: "Makes the active server give up its role, so that another one takes over.\n\n    $ {vault} operator step-down",
  async run(context) {
    context.expect(0, 0);
    const client = await context.client();
    await context.attempt("Error stepping down", client.json("PUT", "sys/step-down"));
    context.print(`Success! Stepped down: ${client.address}`);
  },
};

const NODE_FIELDS = ["hostname", "api_address", "cluster_address", "active_node", "last_echo", "echo_duration_ms", "clock_skew_ms", "version", "upgrade_version?", "redundancy_zone?", "replication_primary_canary_age_ms"];

const members: Command = {
  synopsis: "List the servers of the cluster", usage: "", about: "Lists all servers of a cluster and when each of them was last heard of.\n\n    $ {vault} operator members", flags: [outputFlags(FORMAT_FLAG)],
  async run(context) {
    const client = await context.client();
    const answer = await context.attempt("Error making API request", client.json("GET", "sys/ha-status"));
    const nodes = ((answer?.data?.["nodes"] ?? answer?.["nodes"] ?? []) as Fields[]);
    if (context.format !== "table") return printStructured(context, { Nodes: nodes.map((node) => pick({ echo_duration_ms: 0, clock_skew_ms: 0, replication_primary_canary_age_ms: 0, ...node }, NODE_FIELDS)) });
    const fields = ["hostname", "api_address", "cluster_address", "active_node", "version", "upgrade_version", "redundancy_zone", "last_echo"];
    await printTable(context, ["Host Name", "API Address", "Cluster Address", "Active Node", "Version", "Upgrade Version", "Redundancy Zone", "Last Echo"], nodes.map((node) => fields.map((name) => toText(node[name] ?? ""))));
  },
};

const COUNTS = ["entity_clients", "non_entity_clients", "secret_syncs", "acme_clients", "clients"];

const usage: Command = {
  synopsis: "Show how many clients use the server", usage: "", about: "Shows for each namespace how many clients there were in a period.\n\n    $ {vault} operator usage -start-time=2026-01 -end-time=2026-06",
  flags: [outputFlags(FORMAT_FLAG), commandFlags(flag("end-time", "time", "End of the period, as 2026-06, 2026-06-30 or a full time."), flag("start-time", "time", "Begin of the period."))],
  async run(context) {
    const query = { ...(context.flags.string("start-time") ? { start_time: context.flags.string("start-time") } : {}), ...(context.flags.string("end-time") ? { end_time: context.flags.string("end-time") } : {}) };
    const client = await context.client();
    const answer = await context.attempt("Error retrieving client counts", client.json("GET", "sys/internal/counters/activity", { query }));
    const data = answer?.data;
    if (!answer || !data) return context.warn("No data is available for the given time range.");
    if (context.format !== "table") return printSecret(context, answer);
    if (answer.warnings?.length) context.warn(answer.warnings.join("\n"));
    const row = (name: string, counts: Fields): string[] => [name, ...COUNTS.map((count) => toText(counts[count] ?? 0))];
    const spaces = ((data["by_namespace"] ?? []) as Fields[]).map((space) => row(toText(space["namespace_path"]) || "[root]", (space["counts"] ?? {}) as Fields));
    context.print(`Period start: ${toText(data["start_time"])}\nPeriod end: ${toText(data["end_time"])}\n`);
    const headings = ["Namespace path", "Entity Clients", "Non-Entity clients", "Secret syncs", "ACME clients", "Active clients"];
    context.print(table([headings, headings.map((heading) => "-".repeat(heading.length)), ...spaces, headings.map(() => ""), row("Total", (data["total"] ?? {}) as Fields)], "   ", "").replace(/^ +$/m, "$& "));
  },
};

const utilization: Command = {
  synopsis: "Collect usage data for a report", usage: "[options]", about: "Asks the server for a usage report and writes it to a file. Servers of the community edition answer that they do not have it.",
  flags: [commandFlags(flag("message", "string", "Text to put into the report."), flag("output", "string", "File to write."), flag("today-only", "maybe", "Take new numbers only."))],
  async run(context) {
    context.expect(0, 0);
    const { flags } = context;
    const { mkdir, writeFile, stat } = await import("node:fs/promises");
    const { dirname, join } = await import("node:path");
    const name = `vault-utilization-${new Date().toISOString().slice(0, 19).replace(/:/g, "-")}Z.json`;
    const found = await stat(flags.string("output") || ".").catch(() => undefined);
    const file = found?.isDirectory() ? join(flags.string("output"), name) : flags.string("output") || name;
    if (found?.isFile()) throw new Fail(`Error during validation: output file already exists: ${file}`, 1);
    const client = await context.client();
    const [message, today] = [flags.string("message"), flags.maybe("today-only")];
    const answer = await context.attempt("Error capturing license utilization reporting data: error getting license utilization reporting data", client.json("PUT", "sys/utilization", { json: { ...(message ? { message } : {}), ...(today === undefined ? {} : { today_only: today }) } }), 1);
    await mkdir(dirname(file), { recursive: true, mode: 0o700 });
    await writeFile(file, Buffer.from(toText(answer?.data?.["utilization_bundle"] ?? ""), "base64"), { mode: 0o400 });
    context.print(`Success! License utilization reporting bundle written to: ${file}`);
  },
};

function later(synopsis: string, load: Entry["load"]): Entry {
  return { synopsis, load };
}

export const operator: CommandGroup = {
  synopsis: "Run a server: unseal, keys, storage",
  about: "Commands for those who run a server.\n\nSet up a new one:\n\n    $ {vault} operator init\n\nUnseal it:\n\n    $ {vault} operator unseal",
  commands: {
    diagnose: later("Check the configuration of a server", async () => (await import("./operator-local.ts")).diagnose), "generate-root": later("Make a new root token from key shares", async () => (await import("./operator-keys.ts")).generateRoot),
    init: later("Set up a new server", async () => (await import("./operator-keys.ts")).init), ...entries({ "key-status": keyStatus, members }), migrate: later("Copy the data to another storage", async () => (await import("./operator-local.ts")).migrate),
    raft: later("Manage a cluster with built-in storage", async () => (await import("./operator-raft.ts")).raft), rekey: later("Make new key shares", async () => (await import("./operator-keys.ts")).rekey), ...entries({ rotate, seal, "step-down": stepDown }),
    unseal: later("Give a key share to a sealed server", async () => (await import("./operator-keys.ts")).unseal), ...entries({ usage, utilization }),
  },
};

