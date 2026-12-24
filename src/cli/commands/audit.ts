import { commandFlags, entries, FORMAT_FLAG, outputFlags, type Command, type CommandGroup } from "../command.ts";
import { Exit, Fail } from "../fail.ts";
import { flag } from "../flags.ts";
import type { Fields } from "../http.ts";
import { readPairs } from "../input.ts";
import { printStructured, printTable } from "../output.ts";
import { Ordered, pick, sortedKeys, toText } from "../values.ts";
import { withSlash } from "./mounts.ts";

const enable: Command = {
  synopsis: "Add an audit device", usage: "[options] TYPE [CONFIG K=V...]",
  about: "Adds a place where the server logs every request and answer. TYPE is file, socket or syslog. While a device can't be\nwritten to and no other one works, the server answers no requests.\n\n    $ {vault} audit enable file file_path=/var/log/audit.log",
  flags: [commandFlags(flag("description", "string", "Text for people."), flag("local", "bool", "Do not replicate the device."), flag("path", "string", "Name of the device. The type is the default."))],
  async run(context) {
    const [first, ...rest] = context.args;
    if (first === undefined) throw new Fail("Error enabling audit device: audit type missing. Valid types include 'file', 'socket' and 'syslog'.", 1);
    const type = first.trim();
    const path = withSlash(context.flags.string("path") || type);
    const options = (await readPairs(rest, context.io)) ?? {};
    const client = await context.client();
    await context.attempt("Error enabling audit device", client.json("PUT", `sys/audit/${path.replace(/^\/+|\/+$/g, "")}`, { json: { type, description: context.flags.string("description"), options, local: context.flags.bool("local") } }));
    context.print(`Success! Enabled the ${type} audit device at: ${path}`);
  },
};

const disable: Command = {
  synopsis: "Remove an audit device", usage: "[options] PATH", about: "Removes an audit device. Values in its old log can then no longer be compared, since the salt of the hashes is deleted.\n\n    $ {vault} audit disable file/",
  async run(context) {
    context.expect(1, 1);
    const path = withSlash(context.args[0]!.trim());
    const client = await context.client();
    await context.attempt("Error disabling audit device", client.json("DELETE", `sys/audit/${path.replace(/^\/+|\/+$/g, "")}`));
    context.print(`Success! Disabled audit device (if it was enabled) at: ${path}`);
  },
};

const list: Command = {
  synopsis: "List audit devices", usage: "[options]", about: "Lists all audit devices.\n\n    $ {vault} audit list -detailed",
  flags: [outputFlags(FORMAT_FLAG), commandFlags(flag("detailed", "bool", "Also show the options of each device."))],
  async run(context) {
    context.expect(0, 0);
    const client = await context.client();
    const secret = await context.attempt("Error listing audits", client.json("GET", "sys/audit"));
    const devices = (secret?.data ?? {}) as Record<string, Fields>;
    const paths = sortedKeys(devices);
    if (context.format !== "table") return printStructured(context, new Ordered(paths.map((path) => [path, pick(devices[path]!, ["type", "description", "options", "local", "path"])])));
    if (paths.length === 0) {
      context.print("No audit devices are enabled.");
      throw new Exit(2);
    }
    const text = (path: string, name: string): string => toText(devices[path]![name] ?? "");
    const options = (path: string): string => {
      const found = (devices[path]!["options"] ?? {}) as Fields;
      return sortedKeys(found).map((name) => `${name}=${toText(found[name])}`).join(" ");
    };
    if (!context.flags.bool("detailed")) return printTable(context, ["Path", "Type", "Description"], paths.map((path) => [path, text(path, "type"), text(path, "description")]));
    await printTable(context, ["Path", "Type", "Description", "Replication", "Options"], paths.map((path) => [path, text(path, "type"), text(path, "description"), devices[path]!["local"] === true ? "local" : "replicated", options(path)]));
  },
};

export const audit: CommandGroup = {
  synopsis: "Manage audit devices", about: "Commands for audit devices.\n\nList them:\n\n    $ {vault} audit list\n\nLog to a file:\n\n    $ {vault} audit enable file file_path=/var/log/audit.log",
  commands: entries({ disable, enable, list }),
};
