import { commandFlags, entries, FIELD_FLAG, FORMAT_FLAG, outputFlags, type Command, type CommandGroup } from "../command.ts";
import { Fail } from "../fail.ts";
import { flag } from "../flags.ts";
import { ApiError, type Fields } from "../http.ts";
import { printRaw, printSecret, printStructured, printTable } from "../output.ts";
import { table } from "../table.ts";
import { ordered, pick, sortedKeys, toText } from "../values.ts";

const TYPES = ["auth", "database", "secret"];

function pluginType(text: string): string {
  const type = text.trim().toLowerCase();
  if (![...TYPES, "unknown"].includes(type)) throw new Fail(`Error parsing type: ${JSON.stringify(type)} is not a supported plugin type`, 2);
  return type;
}

/** TYPE and NAME. The type can be left out for commands that find it on their own. */
function typeAndName(args: readonly string[], context: { expect(min: number, max: number, expected?: string): void }, short = false): [string, string] {
  context.expect(short ? 1 : 2, 2, short ? "1 or 2" : "2");
  return args.length === 1 ? ["unknown", args[0]!.trim()] : [pluginType(args[0]!), args[1]!.trim()];
}

const VERSION_FLAG = flag("version", "string", "Version of the plugin.");

const list: Command = {
  synopsis: "List plugins", usage: "[options] [TYPE]", about: "Lists the plugins the server knows. TYPE is auth, database or secret.\n\n    $ {vault} plugin list database",
  flags: [outputFlags(FORMAT_FLAG), commandFlags(flag("detailed", "bool", "Also show whether a plugin is on its way out."))],
  async run(context) {
    context.expect(0, 1, "0 or 1");
    const type = context.args.length === 1 ? pluginType(context.args[0]!) : "unknown";
    const client = await context.client();
    const secret = await context.attempt("Error listing available plugins", client.json("GET", "sys/plugins/catalog"));
    const data = secret?.data ?? {};
    const all = (Array.isArray(data["detailed"]) ? data["detailed"] : []) as Fields[];
    const details = all.filter((plugin) => type === "unknown" || plugin["type"] === type);
    const detailed = context.flags.bool("detailed");
    if (context.format !== "table") {
      const names = Object.fromEntries((type === "unknown" ? TYPES : [type]).filter((name) => Array.isArray(data[name])).map((name) => [name, data[name]]));
      const fields = ["type", "name", "version", "oci_image?", "runtime?", "sha256?", "builtin", "deprecation_status?"];
      return printStructured(context, detailed ? names : ordered({ details: details.map((plugin) => pick(plugin, fields)) }));
    }
    const version = (plugin: Fields): string => toText(plugin["version"] ?? "") + (plugin["pinned_version"] ? " (pinned)" : "");
    if (detailed) return printTable(context, ["Name", "Type", "Version", "Container", "Deprecation Status"], details.map((plugin) => [toText(plugin["name"]), toText(plugin["type"]), version(plugin), String(Boolean(plugin["oci_image"])), toText(plugin["deprecation_status"] ?? "")]));
    if (type === "unknown") return printTable(context, ["Name", "Type", "Version"], details.map((plugin) => [toText(plugin["name"]), toText(plugin["type"]), version(plugin)]));
    await printTable(context, ["Name", "Version"], details.map((plugin) => [toText(plugin["name"]), version(plugin)]));
  },
};

function versionQuery(version: string): Record<string, string> {
  return version === "" ? {} : { version };
}

const info: Command = {
  synopsis: "Show details of a plugin", usage: "[options] TYPE NAME", about: "Shows what the catalog holds about a plugin.\n\n    $ {vault} plugin info auth userpass",
  flags: [outputFlags(FIELD_FLAG, FORMAT_FLAG), commandFlags(VERSION_FLAG)],
  async run(context) {
    const [type, name] = typeAndName(context.args, context);
    const client = await context.client();
    const secret = await context.attempt(`Error reading plugin named ${name}`, client.json("GET", `sys/plugins/catalog/${type}/${name}`, { query: versionQuery(context.flags.string("version")) }));
    const data = { oci_image: "", runtime: "", deprecation_status: "", ...(secret?.data ?? {}) } as Fields;
    const field = context.flags.string("field");
    if (field !== "") {
      if (data[field] === undefined) throw new Fail(`Field ${JSON.stringify(field)} not present in secret`, 1);
      return printRaw(context, data[field] ?? []);
    }
    if (context.format !== "table") return printStructured(context, data);
    await printTable(context, ["Key", "Value"], sortedKeys(data).map((key) => [key, key === "args" ? toText(data[key] ?? []) : toText(data[key])]));
  },
};

const register: Command = {
  synopsis: "Add a plugin to the catalog", usage: "[options] TYPE NAME",
  about: "Adds a plugin to the catalog. Its file has to be in the plugin directory of the server.\n\n    $ {vault} plugin register -sha256=d3f0a8b... auth my-custom-plugin",
  flags: [commandFlags(
    flag("args", "list", "Argument for the plugin when it starts.", { whole: true }), flag("command", "string", "Name of the program, when it differs from the name of the plugin."), flag("download", "bool", "Let the server download the plugin."),
    flag("env", "list", "Environment variable for the plugin, as name=value.", { whole: true }), flag("oci_image", "string", "Container image that holds the plugin."), flag("runtime", "string", "Container runtime for the plugin."),
    flag("sha256", "string", "SHA-256 of the program or image, in hex."), VERSION_FLAG,
  )],
  async run(context) {
    const { flags } = context;
    const [type, name] = typeAndName(context.args, context, true);
    const [sha256, version] = [flags.string("sha256"), flags.string("version")];
    if (sha256 === "" && version === "") throw new Fail("One of -sha256 or -version is required. If registering with a binary, please provide at least -sha256 (-version optional).If registering with an artifact, please provide -version only.", 1);
    const body = {
      type, command: flags.string("command") || (flags.string("oci_image") === "" ? name : ""), ...(sha256 ? { sha256 } : {}), ...(version ? { version } : {}), ...(flags.list("args").length ? { args: flags.list("args") } : {}), ...(flags.list("env").length ? { env: flags.list("env") } : {}),
      ...(flags.string("oci_image") ? { oci_image: flags.string("oci_image") } : {}), ...(flags.string("runtime") ? { runtime: flags.string("runtime") } : {}), ...(flags.bool("download") ? { download: true } : {}),
    };
    const client = await context.client();
    const secret = await context.attempt(`Error registering plugin ${name}`, client.json("PUT", `sys/plugins/catalog/${type}/${name}`, { json: body }));
    context.print(`Success! Registered plugin: ${name}`);
    context.warnings(secret?.warnings);
  },
};

const deregister: Command = {
  synopsis: "Remove a plugin from the catalog", usage: "[options] TYPE NAME", about: "Removes a plugin from the catalog. Mounts that use it stop working.\n\n    $ {vault} plugin deregister auth my-custom-plugin",
  flags: [commandFlags(VERSION_FLAG)],
  async run(context) {
    const [type, name] = typeAndName(context.args, context);
    const version = context.flags.string("version");
    const client = await context.client();
    const path = `sys/plugins/catalog/${type}/${name}`;
    const query = versionQuery(version);
    const found = await client.json("GET", path, { query, always: true }).catch((error: unknown) => {
      if (error instanceof ApiError && error.status === 404) return undefined;
      return context.attempt(`Error reading plugin catalog`, Promise.reject(error instanceof Error ? error : new Error(String(error))));
    });
    const shown = `Plugin ${JSON.stringify(name)} (type: ${JSON.stringify(type)}`;
    if (!found) return context.print(`${shown}, version ${JSON.stringify(version)}) does not exist in the catalog`);
    if (found.data?.["builtin"] === true) throw new Fail(`${shown}) is a builtin plugin and cannot be deregistered`, 2);
    await context.attempt(`Error deregistering plugin named ${name}`, client.json("DELETE", path, { query: { version } }));
    context.print(`Success! Deregistered ${type} plugin: ${name}`);
  },
};

const reload: Command = {
  synopsis: "Start a plugin anew", usage: "[options]", about: "Starts the processes of a plugin anew, for all its mounts or for some.\n\n    $ {vault} plugin reload -type=auth -plugin=my-custom-plugin",
  flags: [commandFlags(
    flag("mounts", "list", "Path of a mount to reload."), flag("plugin", "string", "Name of the plugin."), flag("scope", "string", "\"global\" reloads on all clusters."), flag("type", "string", "Type of the plugin."),
  )],
  async run(context) {
    const { flags } = context;
    const [plugin, mounts, scope] = [flags.string("plugin"), flags.list("mounts"), flags.string("scope")];
    if (plugin === "" && mounts.length === 0) throw new Fail("No plugins specified, must specify exactly one of -plugin or -mounts", 1);
    if (plugin !== "" && mounts.length > 0) throw new Fail("Must specify exactly one of -plugin or -mounts", 1);
    if (scope !== "" && scope !== "global") throw new Fail(`Invalid reload scope: ${scope}`, 1);
    const client = await context.client();
    const type = flags.string("type") === "" ? "unknown" : pluginType(flags.string("type"));
    const secret = await context.attempt("Error reloading plugin/mounts", plugin === "" ? client.json("PUT", "sys/plugins/reload/backend", { json: { plugin, mounts, scope } })
      : client.json("PUT", `sys/plugins/reload/${type}/${plugin}`, { json: scope === "" ? {} : { scope } }));
    const what = plugin === "" ? `mounts: ${toText(mounts)}` : `plugin: ${plugin}`;
    const id = secret?.data?.["reload_id"];
    context.print(id && scope !== "" ? `Success! Reloading ${what}, reload_id: ${toText(id)}` : `Success! Reloaded ${what}`);
  },
};

const reloadStatus: Command = {
  synopsis: "Show how far a reload is", usage: "RELOAD_ID", about: "Shows for each server whether a global reload has worked.",
  async run(context) {
    context.expect(1, 1);
    const client = await context.client();
    const secret = await context.attempt("Error retrieving plugin reload status", client.json("GET", "sys/plugins/reload/backend/status", { query: { reload_id: context.args[0]!.trim() } }));
    const results = (secret?.data?.["results"] ?? {}) as Record<string, Fields>;
    context.print(table([["Time", "Participant", "Success", "Message"], ["----", "-----------", "-------", "-------"], ...sortedKeys(results).map((name) => [toText(results[name]!["timestamp"]), name, String(!results[name]!["error"]), toText(results[name]!["error"] ?? "")])]));
  },
};

const RUNTIME_TYPE = flag("type", "string", "Type of the runtime. There is one: container.");

function runtimeType(text: string, purpose: string): string {
  if (text === "") throw new Fail(`-type is required for plugin runtime ${purpose}`, 1);
  if (text !== "container") throw new Fail(`${JSON.stringify(text)} is not a supported plugin runtime type`, 2);
  return text;
}

const runtimeRegister: Command = {
  synopsis: "Add a runtime", usage: "[options] NAME", about: "Adds a container runtime that plugins can use.\n\n    $ {vault} plugin runtime register -type=container -oci_runtime=runsc my-runtime",
  flags: [commandFlags(
    flag("cgroup_parent", "string", "Parent cgroup for the containers."), flag("cpu_nanos", "int", "CPU limit per container, in billionths of a CPU."), flag("memory_bytes", "int", "Memory limit per container in bytes."),
    flag("oci_runtime", "string", "Name of the OCI runtime."), flag("rootless", "bool", "The container runs without root rights."), RUNTIME_TYPE,
  )],
  async run(context) {
    context.expect(1, 1);
    const { flags } = context;
    const type = runtimeType(flags.string("type"), "registration");
    const name = context.args[0]!.trim();
    const body = {
      type: 1, ...(flags.string("oci_runtime") ? { oci_runtime: flags.string("oci_runtime") } : {}), ...(flags.string("cgroup_parent") ? { cgroup_parent: flags.string("cgroup_parent") } : {}), ...(flags.number("cpu_nanos") ? { cpu_nanos: flags.number("cpu_nanos") } : {}),
      ...(flags.number("memory_bytes") ? { memory_bytes: flags.number("memory_bytes") } : {}), ...(flags.bool("rootless") ? { rootless: true } : {}),
    };
    const client = await context.client();
    await context.attempt(`Error registering plugin runtime ${name}`, client.json("PUT", `sys/plugins/runtimes/catalog/${type}/${name}`, { json: body }));
    context.print(`Success! Registered plugin runtime: ${name}`);
  },
};

const runtimeDeregister: Command = {
  synopsis: "Remove a runtime", usage: "[options] NAME", about: "Removes a runtime that no plugin uses any more.",
  flags: [outputFlags(FIELD_FLAG, FORMAT_FLAG), commandFlags(RUNTIME_TYPE)],
  async run(context) {
    context.expect(1, 1);
    const type = runtimeType(context.flags.string("type"), "deregistration");
    const name = context.args[0]!.trim();
    const client = await context.client();
    await context.attempt(`Error deregistering plugin runtime named ${name}`, client.json("DELETE", `sys/plugins/runtimes/catalog/${type}/${name}`));
    context.print(`Success! Deregistered plugin runtime: ${name}`);
  },
};

const runtimeInfo: Command = {
  synopsis: "Show details of a runtime", usage: "[options] NAME", about: "Shows the settings of a runtime.",
  flags: [outputFlags(FIELD_FLAG, FORMAT_FLAG), commandFlags(RUNTIME_TYPE)],
  async run(context) {
    context.expect(1, 1);
    const type = runtimeType(context.flags.string("type"), "info retrieval");
    const name = context.args[0]!.trim();
    const client = await context.client();
    const secret = await context.attempt(`Error reading plugin runtime named ${name}`, client.json("GET", `sys/plugins/runtimes/catalog/${type}/${name}`));
    const { rootless: _, ...data } = secret?.data ?? {};
    const field = context.flags.string("field");
    if (field === "") return context.format === "table" ? printSecret(context, { data }) : printStructured(context, data);
    if (data[field] === undefined) throw new Fail(`Field ${JSON.stringify(field)} not present in secret`, 1);
    await printRaw(context, data[field]);
  },
};

const runtimeList: Command = {
  synopsis: "List runtimes", usage: "[options]", about: "Lists the runtimes plugins can use.",
  flags: [outputFlags(FORMAT_FLAG), commandFlags(RUNTIME_TYPE)],
  async run(context) {
    context.expect(0, 0);
    const wanted = context.flags.string("type");
    const client = await context.client();
    const secret = await context.attempt("Error listing available plugin runtimes", client.json("GET", "sys/plugins/runtimes/catalog"));
    const all = ((secret?.data?.["runtimes"] ?? []) as Fields[]).filter((runtime) => wanted === "" || runtime["type"] === wanted);
    if (context.format !== "table") return printStructured(context, { runtimes: all });
    await printTable(context, ["Name", "Type", "OCI Runtime", "Parent Cgroup", "CPU Nanos", "Memory Bytes"], all.map((runtime) => ["name", "type", "oci_runtime", "cgroup_parent", "cpu_nanos", "memory_bytes"].map((name) => toText(runtime[name] ?? ""))));
  },
};

const runtime: CommandGroup = {
  synopsis: "Manage container runtimes for plugins", about: "Commands for the runtimes that run plugins in containers.\n\n    $ {vault} plugin runtime list",
  commands: entries({ deregister: runtimeDeregister, info: runtimeInfo, list: runtimeList, register: runtimeRegister }),
};

export const plugin: CommandGroup = {
  synopsis: "Manage plugins", about: "Commands for the plugin catalog.\n\nList all plugins:\n\n    $ {vault} plugin list\n\nShow one:\n\n    $ {vault} plugin info auth userpass",
  commands: entries({ deregister, info, list, register, reload, "reload-status": reloadStatus, runtime }),
};
