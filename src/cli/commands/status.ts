import { FORMAT_FLAG, outputFlags, type Command, type Context } from "../command.ts";
import { ApiError, cleanPath, type CliClient, type Fields } from "../http.ts";
import { printStructured } from "../output.ts";
import { headed, table } from "../table.ts";
import { pick, toText, type Ordered } from "../values.ts";

const ZERO_TIME = "0001-01-01T00:00:00Z";

function sealRows(state: Fields): string[][] {
  const sealed = state["sealed"] === true;
  const recovery = state["recovery_seal"] === true;
  return [
    ["Seal Type", toText(state["type"])], ...(recovery ? [["Recovery Seal Type", toText(state["recovery_seal_type"] ?? "")]] : []),
    ["Initialized", toText(state["initialized"])], ["Sealed", String(sealed)], [recovery ? "Total Recovery Shares" : "Total Shares", toText(state["n"])], ["Threshold", toText(state["t"])],
    ...(sealed ? [["Unseal Progress", `${toText(state["progress"])}/${toText(state["t"])}`], ["Unseal Nonce", toText(state["nonce"])]] : []),
    ...(state["migration"] ? [["Seal Migration in Progress", "true"]] : []),
    ["Version", toText(state["version"])], ["Build Date", toText(state["build_date"])], ["Storage Type", toText(state["storage_type"])],
    ...(state["cluster_name"] && state["cluster_id"] ? [["Cluster Name", toText(state["cluster_name"])], ["Cluster ID", toText(state["cluster_id"])]] : []),
    ...(typeof state["removed_from_cluster"] === "boolean" ? [["Removed From Cluster", String(state["removed_from_cluster"])]] : []),
  ];
}

/** Prints the state of the server, for `status` and `operator unseal`. */
export async function printState(context: Context, state: Fields, leader: Fields): Promise<void> {
  if (context.format !== "table") return printStructured(context, statusFields(state, leader));
  const warnings = state["warnings"] as unknown[] | undefined;
  context.print(headed(["Key", "Value"], [...sealRows(state), ...leaderRows(leader, state["sealed"] === true), ...(warnings?.length ? [["Warnings", toText(warnings)]] : [])]));
}

/** The state of the cluster. A sealed server, or one that is about to join a cluster, does not tell it. */
export async function readLeader(context: Context, client: CliClient, code: number): Promise<Fields> {
  const answer = client.json("GET", "sys/leader").catch((error: unknown) => {
    if (error instanceof ApiError && error.message.includes("Vault is sealed")) return { ha_enabled: true };
    throw error;
  });
  return (await context.attempt("Error checking leader status", answer, code)) ?? {};
}

function leaderRows(leader: Fields, sealed: boolean): string[][] {
  const enabled = leader["ha_enabled"] === true;
  const self = leader["is_self"] === true;
  const time = String(leader["active_time"] ?? ZERO_TIME);
  const number = (title: string, name: string): string[][] => (leader[name] ? [[title, toText(leader[name])]] : []);
  const cluster = (): string[][] => [
    ["HA Cluster", toText(leader["leader_cluster_address"] || "n/a")], ["HA Mode", self ? "active" : "standby"],
    ...(self && time !== ZERO_TIME ? [["Active Since", time]] : []), ...(self ? [] : [["Active Node Address", toText(leader["leader_address"] || "<none>")]]),
    ...(leader["performance_standby"] === true ? [["Performance Standby Node", "true"], ["Performance Standby Last Remote WAL", toText(leader["performance_standby_last_remote_wal"] ?? 0)]] : []),
  ];
  return [
    ["HA Enabled", String(enabled)], ...(enabled && !sealed ? cluster() : []),
    ...number("Raft Committed Index", "raft_committed_index"), ...number("Raft Applied Index", "raft_applied_index"), ...number("Last WAL", "last_wal"),
  ];
}

const STATUS_FIELDS = [
  "type", "initialized", "sealed", "t", "n", "progress", "nonce", "version", "build_date", "migration", "cluster_name?", "cluster_id?", "recovery_seal", "recovery_seal_type?", "storage_type", "removed_from_cluster", "warnings?", "ha_enabled", "is_self?", "active_time",
  "leader_address?", "leader_cluster_address?", "performance_standby?", "performance_standby_last_remote_wal?", "last_wal?", "raft_committed_index?", "raft_applied_index?",
];

/** Both states as one object for programs. */
function statusFields(state: Fields, leader: Fields): Ordered {
  const all = { migration: false, recovery_seal: false, ha_enabled: false, ...state, ...leader, active_time: leader["active_time"] || ZERO_TIME };
  return pick(all, STATUS_FIELDS.filter((name) => name !== "removed_from_cluster" || state[name] !== undefined));
}

export const status: Command = {
  synopsis: "Show whether the server is sealed", usage: "[options]",
  about: "Shows the state of the server: seal, version, storage and cluster. No token is needed.\n\nThe exit code tells the state as well:\n\n    0   unsealed\n    1   error\n    2   sealed",
  flags: [outputFlags(FORMAT_FLAG)],
  async run(context) {
    context.expect(0, 0);
    const client = await context.client();
    const state = (await context.attempt("Error checking seal status", client.json("GET", "sys/seal-status"), 1)) ?? {};
    const leader = await readLeader(context, client, state["sealed"] === true ? 2 : 1);
    await printState(context, state, leader);
    return state["sealed"] === true ? 2 : 0;
  },
};

export const pathHelp: Command = {
  synopsis: "Show the help of a path", usage: "[options] PATH",
  about: "Shows what a path does and which parameters it takes. For the start of a mount it lists all paths below.\n\n    $ {vault} path-help transit/keys/app",
  flags: [outputFlags(FORMAT_FLAG)],
  async run(context) {
    context.expect(1, 1);
    const client = await context.client();
    const answer = (await context.attempt("Error retrieving help", client.json("GET", cleanPath(context.args[0]!), { query: { help: "1" } }))) ?? {};
    if (context.format === "table") context.print(String(answer["help"] ?? ""));
    else {
      const { toJson } = await import("../values.ts");
      context.print(toJson(answer["openapi"]));
    }
  },
};

export const versionHistory: Command = {
  synopsis: "Show which versions the server has run", usage: "",
  about: "Lists the versions the server has run and when each one started for the first time.",
  flags: [outputFlags(FORMAT_FLAG)],
  async run(context) {
    const client = await context.client();
    const answer = await context.attempt("Error listing version history", client.list("sys/version-history"));
    const { Fail } = await import("../fail.ts");
    if (!answer?.data) throw new Fail("Invalid response returned from Vault", 2);
    context.warn("\nNote:\nUse of this command requires a server running Vault 1.10.0 or greater.\nVersion tracking was added in 1.9.0. Earlier versions have not been tracked.\n\n");
    if (context.format === "json") {
      const { secretFields } = await import("../output.ts");
      return printStructured(context, secretFields(answer));
    }
    const { keys, key_info: info } = answer.data as { keys: string[]; key_info: Record<string, Fields> };
    context.print(table([["Version", "Installation Time", "Build Date"], ["-------", "-----------------", "----------"], ...keys.map((name) => [name, toText(info[name]?.["timestamp_installed"]), toText(info[name]?.["build_date"] ?? "")])], "  ", ""));
  },
};

export const printToken: Command = {
  synopsis: "Show the token in use", usage: "", local: true,
  about: "Prints the token that commands send: the one in VAULT_TOKEN, or else the one of the last sign-in.",
  async run(context) {
    const { readToken } = await import("../token-helper.ts");
    context.print(context.io.env["VAULT_TOKEN"] || (await readToken(context.io.env)));
  },
};
