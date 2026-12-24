import { createReadStream } from "node:fs";
import { open, readFile, stat } from "node:fs/promises";
import type { FileHandle } from "node:fs/promises";
import { commandFlags, entries, FORMAT_FLAG, outputFlags, type Command, type CommandGroup, type Context } from "../command.ts";
import { Fail, reason } from "../fail.ts";
import { flag } from "../flags.ts";
import { fileProblem, type Fields } from "../http.ts";
import { printSecret, printStructured, printTable } from "../output.ts";
import { ordered, toText, type Ordered } from "../values.ts";

const DR_TOKEN = flag("dr-token", "string", "Token for a secondary cluster.");

function oneArgument(context: Context): string {
  if (context.args.length !== 1) throw new Fail(`Incorrect arguments (expected 1, got ${context.args.length})`, 1);
  return context.args[0]!.trim();
}

const listPeers: Command = {
  synopsis: "List the servers of the cluster", usage: "", about: "Lists the servers that share the data, and which one leads.\n\n    $ {vault} operator raft list-peers", flags: [outputFlags(FORMAT_FLAG), commandFlags(DR_TOKEN)],
  async run(context) {
    const client = await context.client();
    const dr = context.flags.string("dr-token");
    const secret = await context.attempt("Error reading the raft cluster configuration", dr ? client.json("PUT", "sys/storage/raft/configuration", { json: { dr_operation_token: dr } }) : client.json("GET", "sys/storage/raft/configuration"));
    if (!secret?.data) throw new Fail("No raft cluster configuration found", 2);
    if (context.format !== "table") return printSecret(context, secret);
    const servers = ((secret.data["config"] as Fields | undefined)?.["servers"] ?? []) as Fields[];
    await printTable(context, ["Node", "Address", "State", "Voter"], servers.map((server) => [toText(server["node_id"]), toText(server["address"]), server["leader"] === true ? "leader" : "follower", String(server["voter"] === true)]));
  },
};

const removePeer: Command = {
  synopsis: "Remove a server from the cluster", usage: "[options] SERVER_ID", about: "Takes a server out of the cluster. It can only come back with empty storage.\n\n    $ {vault} operator raft remove-peer node1", flags: [outputFlags(FORMAT_FLAG), commandFlags(DR_TOKEN)],
  async run(context) {
    const id = oneArgument(context);
    const client = await context.client();
    await context.attempt("Error removing the peer from raft cluster", client.json("PUT", "sys/storage/raft/remove-peer", { json: { dr_operation_token: context.flags.string("dr-token"), server_id: id } }));
    context.print("Peer removed successfully!");
  },
};

const join: Command = {
  synopsis: "Make this server a member of a cluster", usage: "[options] [LEADER_API_ADDRESS]",
  about: "Tells a new server to join the cluster of another one. The new server has to be unsealed afterwards with the shares of\nthat cluster.\n\n    $ {vault} operator raft join https://other.example.com:8200\n\nA value for a certificate that begins with \"@\" names a file. The address can also be a search in the form of go-discover,\nif the server supports that.",
  flags: [outputFlags(FORMAT_FLAG), commandFlags(
    flag("auto-join-port", "uint", "Port for addresses that a search finds.", { initial: "0" }), flag("auto-join-scheme", "string", "http or https, for addresses that a search finds."), flag("leader-ca-cert", "string", "Certificate of the CA of the other server."),
    flag("leader-client-cert", "string", "Certificate to show to the other server."), flag("leader-client-key", "string", "Key of that certificate."), flag("non-voter", "bool", "Follow only, without a vote."), flag("retry", "bool", "Go on trying when it fails."),
  )],
  async run(context) {
    context.expect(0, 1, "0-1");
    const { flags } = context;
    const pem = async (name: string, what: string): Promise<string> => {
      const text = flags.string(name).trim();
      if (!text.startsWith("@")) return text;
      return readFile(text.slice(1), "utf8").catch((error: unknown) => {
        throw new Fail(`Failed to parse ${what}: error reading file: ${fileProblem("open", text.slice(1), error)}`, 1);
      });
    };
    const [ca, certificate, key] = [await pem("leader-ca-cert", "leader CA certificate"), await pem("leader-client-cert", "leader client certificate"), await pem("leader-client-key", "leader client key")];
    const target = context.args[0]?.trim() ?? "";
    const search = target.includes("provider=");
    const client = await context.client();
    const answer = await context.attempt("Error joining the node to the Raft cluster", client.json("POST", "sys/storage/raft/join", {
      json: {
        auto_join: search ? target : "", auto_join_scheme: flags.string("auto-join-scheme"), auto_join_port: flags.number("auto-join-port") ?? 0, leader_api_addr: search ? "" : target, leader_ca_cert: ca, leader_client_cert: certificate, leader_client_key: key,
        retry: flags.bool("retry"), non_voter: flags.bool("non-voter"),
      },
    }));
    const joined = answer?.["joined"] === true;
    if (context.format !== "table") return printStructured(context, { joined });
    await printTable(context, ["Key", "Value"], [["Joined", String(joined)]]);
  },
};

const save: Command = {
  synopsis: "Save all data to a file", usage: "[options] SNAPSHOT_FILE", about: "Writes the data of the cluster to a file. The content stays encrypted with the keys of the cluster.\n\n    $ {vault} operator raft snapshot save backup.snap", flags: [outputFlags(FORMAT_FLAG), commandFlags(DR_TOKEN)],
  async run(context) {
    const path = oneArgument(context);
    if (path === "") throw new Fail("Output file name is required", 1);
    const client = await context.client();
    const dr = context.flags.string("dr-token");
    const reply = await context.attempt("Error taking the snapshot", dr ? client.call("PUT", "sys/storage/raft/snapshot", { json: { dr_operation_token: dr }, endless: true }) : client.call("GET", "sys/storage/raft/snapshot", { endless: true }));
    let file: FileHandle;
    try {
      file = await open(path, "w", 0o600);
    } catch (error) {
      await reply.body?.cancel();
      throw new Fail(`Error taking the snapshot: ${fileProblem("open", path, error)}`, 2);
    }
    try {
      let last: Buffer = Buffer.alloc(0);
      for await (const chunk of reply.body ?? []) {
        await file.writeFile(chunk);
        last = Buffer.concat([last, chunk]).subarray(-8);
      }
      if (last.length === 0) throw new Error("the server sent nothing");
      await file.sync();
    } catch (error) {
      throw new Fail(`Error taking the snapshot: ${reason(error)}`, 2);
    } finally {
      await file.close();
    }
  },
};

const restore: Command = {
  synopsis: "Replace all data by a snapshot", usage: "[options] SNAPSHOT_FILE", about: "Puts the data of a snapshot in place of all data of the cluster.\n\n    $ {vault} operator raft snapshot restore backup.snap",
  flags: [outputFlags(FORMAT_FLAG), commandFlags(flag("force", "bool", "Also accept a snapshot of another cluster. The shares of that cluster are needed to unseal afterwards."))],
  async run(context) {
    const path = oneArgument(context);
    if (path === "") throw new Fail("Snapshot file name is required", 1);
    await stat(path).catch((error: unknown) => {
      throw new Fail(`Error opening policy file: ${fileProblem("open", path, error)}`, 2);
    });
    const client = await context.client();
    await context.attempt("Error installing the snapshot", client.call("POST", `sys/storage/raft/${context.flags.bool("force") ? "snapshot-force" : "snapshot"}`, { body: createReadStream(path), endless: true }));
  },
};

interface KeyCount {
  Name: string;
  Count: number;
  Size: number;
}

function sizeText(size: number): string {
  for (const [unit, factor] of [["TB", 2 ** 40], ["GB", 2 ** 30], ["MB", 2 ** 20], ["KB", 2 ** 10]] as const) if (size >= factor) return `${(size / factor).toFixed(1).replace(/\.0$/, "")}${unit}`;
  return `${size}B`;
}

const varintSize = (value: number): number => {
  let size = 1;
  for (let rest = value; rest > 127; rest = Math.floor(rest / 128)) size++;
  return size;
};

/** Counts the keys of a snapshot, grouped by the first `depth` parts of their names. */
async function readSnapshot(path: string, depth: number, filter: string, details: boolean): Promise<{ meta: Fields; counts: KeyCount[]; total: number; size: number }> {
  const { readArchive } = await import("../../raft/archive.ts");
  const { decodeRows } = await import("../../raft/state.ts");
  const { PassThrough } = await import("node:stream");
  const { once } = await import("node:events");
  const content = new PassThrough();
  const groups = new Map<string, KeyCount>();
  let [total, size] = [0, 0];
  const counting = (async () => {
    for await (const { key, value } of decodeRows(content)) {
      if (!details || !key.startsWith(filter)) continue;
      const name = depth > 0 ? key.split("/").slice(0, depth).join("/") : key;
      const bytes = 2 + varintSize(Buffer.byteLength(key)) + Buffer.byteLength(key) + varintSize(value.length) + value.length;
      const group = groups.get(name) ?? { Name: name, Count: 0, Size: 0 };
      group.Count++;
      group.Size += bytes;
      total++;
      size += bytes;
      groups.set(name, group);
    }
  })();
  counting.catch(() => content.destroy());
  try {
    const facts = await readArchive(createReadStream(path), { write: async (chunk) => { if (!content.write(chunk)) await Promise.race([once(content, "drain"), counting]); } });
    content.end();
    await counting;
    const counts = [...groups.values()].sort((a, b) => b.Count - a.Count || (a.Name < b.Name ? -1 : 1));
    return { meta: facts.meta, counts, total, size };
  } catch (error) {
    content.destroy();
    await counting.catch(() => undefined);
    throw error;
  }
}

const inspect: Command = {
  synopsis: "Show what a snapshot holds", usage: "[options] SNAPSHOT_FILE", about: "Shows the facts about a snapshot file and how many keys it has below which path. It needs no server.\n\n    $ {vault} operator raft snapshot inspect backup.snap", local: true,
  flags: [outputFlags(FORMAT_FLAG), commandFlags(
    flag("depth", "int", "How many parts of the names of the keys make a group. 0 shows every key.", { initial: "2" }), flag("details", "bool", "Show the keys.", { initial: "true" }), flag("filter", "string", "Only keys that begin with this text."),
  )],
  async run(context) {
    const path = context.args[0];
    if (path === undefined) throw new Fail("Missing FILE argument", 1);
    context.expect(1, 1);
    await stat(path).catch((error: unknown) => {
      throw new Fail(`Error opening snapshot file: ${fileProblem("open", path, error)}`, 1);
    });
    const details = context.flags.bool("details");
    const facts = await readSnapshot(path, context.flags.number("depth") ?? 2, context.flags.string("filter"), details).catch((error: unknown) => {
      throw new Fail(`Error reading snapshot: ${reason(error)}`, 1);
    });
    const meta = { ID: facts.meta["ID"], Size: facts.meta["Size"], Index: facts.meta["Index"], Term: facts.meta["Term"], Version: facts.meta["Version"] };
    if (context.format !== "table") {
      return printStructured(context, ordered({ Meta: ordered(meta), StatsKV: facts.counts.length > 0 ? facts.counts.map((count) => ordered({ ...count })) : null, TotalCountKV: facts.total, TotalSizeKV: facts.size }));
    }
    context.print(`${Object.entries(meta).map(([name, value]) => ` ${name.padEnd(13)}${toText(value)}`).join("\n")}\n`);
    if (facts.counts.length === 0) return;
    context.print("");
    const width = Math.max(10, ...facts.counts.map((count) => count.Name.length)) + 6;
    const row = (name: string, count: string, size: string): string => ` ${name.padEnd(width)}${count.padEnd(11)}${size}`;
    context.print([row("Key Name", "Count", "Size"), row("----", "----", "----"), ...facts.counts.map((count) => row(count.Name, String(count.Count), sizeText(count.Size))), ` ${"----".padEnd(width)}----`, ` ${"Total Size".padEnd(width + 8)}${sizeText(facts.size)}`].join("\n"));
  },
};

const CONFIG_ROWS = [
  ["cleanup_dead_servers", "Cleanup Dead Servers"], ["last_contact_threshold", "Last Contact Threshold"], ["dead_server_last_contact_threshold", "Dead Server Last Contact Threshold"], ["server_stabilization_time", "Server Stabilization Time"], ["min_quorum", "Min Quorum"],
  ["max_trailing_logs", "Max Trailing Logs"], ["disable_upgrade_migration", "Disable Upgrade Migration"],
] as const;

const getConfig: Command = {
  synopsis: "Show the settings of autopilot", usage: "[options]", about: "Shows the settings of autopilot, which watches over the servers of a cluster.\n\n    $ {vault} operator raft autopilot get-config", flags: [outputFlags(FORMAT_FLAG), commandFlags(DR_TOKEN)],
  async run(context) {
    context.expect(0, 0);
    const client = await context.client();
    const dr = context.flags.string("dr-token");
    const answer = await context.attempt("", client.json(dr ? "POST" : "GET", "sys/storage/raft/autopilot/configuration", dr ? { json: { dr_operation_token: dr } } : {}));
    const data = answer?.data;
    if (!data) return;
    if (context.format !== "table") return printStructured(context, data);
    await printTable(context, ["Key", "Value"], CONFIG_ROWS.map(([name, title]) => [title, toText(data[name])]));
  },
};

const setConfig: Command = {
  synopsis: "Change the settings of autopilot", usage: "[options]", about: "Changes the settings that are given and keeps the others.\n\n    $ {vault} operator raft autopilot set-config -cleanup-dead-servers=true -min-quorum=3",
  flags: [outputFlags(FORMAT_FLAG), commandFlags(
    flag("cleanup-dead-servers", "maybe", "Remove servers that stay away. Needs -min-quorum."), flag("dead-server-last-contact-threshold", "duration", "How long a server has to be away to count as dead."), flag("disable-upgrade-migration", "maybe", "Enterprise only."), DR_TOKEN,
    flag("last-contact-threshold", "duration", "How long a healthy server may be silent."), flag("max-trailing-logs", "uint", "How far a healthy server may be behind."), flag("min-quorum", "uint", "Never remove a server when fewer than this many would be left."),
    flag("server-stabilization-time", "duration", "How long a new server has to be healthy before it gets a vote."),
  )],
  async run(context) {
    context.expect(0, 0);
    const { flags } = context;
    const { durationText } = await import("../values.ts");
    const body: Fields = {};
    for (const [name] of CONFIG_ROWS) {
      const title = name.replaceAll("_", "-");
      if (title === "cleanup-dead-servers" || title === "disable-upgrade-migration") {
        const value = flags.maybe(title);
        if (value !== undefined) body[name] = value;
      } else if (title === "min-quorum" || title === "max-trailing-logs") {
        const value = flags.number(title);
        if (value) body[name] = value;
      } else {
        const value = flags.duration(title);
        if (value) body[name] = durationText(value);
      }
    }
    if (flags.string("dr-token")) body["dr_operation_token"] = flags.string("dr-token");
    const client = await context.client();
    await context.attempt("", client.json("PUT", "sys/storage/raft/autopilot/configuration", { json: body }));
  },
};

/** Names of the fields in the answer and in the output for programs. */
const SERVER_FIELDS = [
  ["ID", "id"], ["Name", "name"], ["Address", "address"], ["NodeStatus", "node_status"], ["LastContact", "last_contact"], ["LastTerm", "last_term"], ["LastIndex", "last_index"], ["Healthy", "healthy"], ["StableSince", "stable_since"], ["Status", "status"], ["Version", "version"],
  ["UpgradeVersion", "upgrade_version"], ["RedundancyZone", "redundancy_zone"], ["NodeType", "node_type"],
] as const;

function stateText(data: Fields): string {
  const lines = [`Healthy:                         ${toText(data["healthy"])}`, `Failure Tolerance:               ${toText(data["failure_tolerance"])}`, `Leader:                          ${toText(data["leader"])}`, "Voters:"];
  for (const id of (data["voters"] ?? []) as unknown[]) lines.push(`   ${toText(id)}`);
  const others = (data["non_voters"] ?? []) as unknown[];
  if (others.length > 0) lines.push("Non Voters:", ...others.map((id) => `   ${toText(id)}`));
  lines.push("Servers:");
  const servers = (data["servers"] ?? {}) as Record<string, Fields>;
  for (const id of Object.keys(servers).sort()) {
    const server = servers[id]!;
    const line = (title: string, name: string): string => `      ${`${title}:`.padEnd(19)}${toText(server[name] ?? "")}`;
    lines.push(`   ${id}`, line("Name", "name"), line("Address", "address"), line("Status", "status"), line("Node Status", "node_status"), line("Healthy", "healthy"), line("Last Contact", "last_contact"), line("Last Term", "last_term"), line("Last Index", "last_index"));
    lines.push(line("Version", "version"));
    if (server["upgrade_version"] && server["upgrade_version"] !== server["version"]) lines.push(line("Upgrade Version", "upgrade_version"));
    if (server["redundancy_zone"]) lines.push(line("Redundancy Zone", "redundancy_zone"));
    lines.push(line("Node Type", "node_type"));
  }
  return `${lines.join("\n")}\n`;
}

const state: Command = {
  synopsis: "Show the health of the cluster", usage: "[options]", about: "Shows what autopilot knows about the servers of the cluster.\n\n    $ {vault} operator raft autopilot state", flags: [outputFlags(FORMAT_FLAG), commandFlags(DR_TOKEN)],
  async run(context) {
    context.expect(0, 0);
    const client = await context.client();
    const dr = context.flags.string("dr-token");
    const answer = await context.attempt("Error checking autopilot state", client.json(dr ? "POST" : "GET", "sys/storage/raft/autopilot/state", dr ? { json: { dr_operation_token: dr } } : {}));
    const data = answer?.data;
    if (!data) return;
    if (context.format === "table") return context.print(stateText(data));
    const servers = (data["servers"] ?? {}) as Record<string, Fields>;
    const server = (fields: Fields): Ordered => ordered(Object.fromEntries(SERVER_FIELDS.map(([title, name]) => [title, fields[name] ?? (name === "upgrade_version" || name === "redundancy_zone" ? "" : null)])));
    await printStructured(context, ordered({
      Healthy: data["healthy"], FailureTolerance: data["failure_tolerance"], Servers: Object.fromEntries(Object.entries(servers).map(([id, fields]) => [id, server(fields)])), Leader: data["leader"], Voters: data["voters"] ?? null, NonVoters: data["non_voters"] ?? null,
      RedundancyZones: data["redundancy_zones"] ?? null, Upgrade: data["upgrade_info"] ?? null, OptimisticFailureTolerance: data["optimistic_failure_tolerance"] ?? 0,
    }));
  },
};

export const raft: CommandGroup = {
  synopsis: "Manage a cluster with built-in storage", about: "Commands for clusters that keep their data themselves.\n\n    $ {vault} operator raft list-peers",
  commands: {
    autopilot: { synopsis: "Look after the servers of a cluster", load: async () => ({ synopsis: "Look after the servers of a cluster", about: "Commands for autopilot.\n\n    $ {vault} operator raft autopilot state", commands: entries({ "get-config": getConfig, "set-config": setConfig, state }) }) },
    ...entries({ join, "list-peers": listPeers, "remove-peer": removePeer }),
    snapshot: { synopsis: "Save and restore all data", load: async () => ({ synopsis: "Save and restore all data", about: "Commands for snapshots.\n\n    $ {vault} operator raft snapshot save backup.snap", commands: entries({ inspect, restore, save }) }) },
  },
};
