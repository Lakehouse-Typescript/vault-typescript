import { entries, FORMAT_FLAG, outputFlags, type Command, type CommandGroup } from "../command.ts";
import { Fail, reason } from "../fail.ts";
import { cleanPath, fileProblem } from "../http.ts";
import { printStructured } from "../output.ts";

function policyName(name: string): string {
  return name.trim().toLowerCase();
}

const list: Command = {
  synopsis: "List policies", usage: "[options]", about: "Lists the names of all policies.\n\n    $ {vault} policy list",
  flags: [outputFlags(FORMAT_FLAG)],
  async run(context) {
    context.expect(0, 0);
    const client = await context.client();
    const secret = await context.attempt("Error listing policies", client.list("sys/policies/acl"));
    const names = (secret?.data?.["keys"] ?? []) as string[];
    if (context.format !== "table") return printStructured(context, names);
    for (const name of names) context.print(name);
  },
};

const read: Command = {
  synopsis: "Show a policy", usage: "[options] [NAME]", about: "Prints the text of a policy.\n\n    $ {vault} policy read my-policy",
  flags: [outputFlags(FORMAT_FLAG)],
  async run(context) {
    context.expect(1, 1);
    const name = policyName(context.args[0]!);
    const client = await context.client();
    const secret = await context.attempt(`Error reading policy named ${name}`, client.read(`sys/policies/acl/${name}`));
    const text = String(secret?.data?.["policy"] ?? "");
    if (text === "") throw new Fail(`No policy named: ${name}`, 2);
    if (context.format === "table") context.print(text.trim());
    else await printStructured(context, { policy: text });
  },
};

const write: Command = {
  synopsis: "Store a policy", usage: "[options] NAME PATH", about: "Stores a policy from a file, or from standard input when PATH is \"-\". A policy with that name is replaced.\n\n    $ {vault} policy write my-policy /tmp/policy.hcl",
  async run(context) {
    context.expect(2, 2);
    const given = context.args[0]!.trim();
    const name = policyName(given);
    const path = context.args[1]!.trim();
    let text: string;
    if (path === "-") text = (await context.io.readStdin()).toString("utf8");
    else {
      const { readFile } = await import("node:fs/promises");
      text = await context.attempt("Error opening policy file", readFile(path, "utf8").catch((error: unknown) => {
        throw new Error(fileProblem("open", path, error));
      }));
    }
    if (name !== given) context.warn(`Policy name was converted from ${JSON.stringify(given)} to ${JSON.stringify(name)}`);
    const client = await context.client();
    await context.attempt("Error uploading policy", client.json("PUT", `sys/policies/acl/${cleanPath(name)}`, { json: { policy: text } }));
    context.print(`Success! Uploaded policy: ${name}`);
  },
};

const remove: Command = {
  synopsis: "Delete a policy", usage: "[options] NAME", about: "Deletes a policy. Tokens that have it lose at once what it allowed.\n\n    $ {vault} policy delete my-policy",
  async run(context) {
    context.expect(1, 1);
    const name = policyName(context.args[0]!);
    const client = await context.client();
    await context.attempt(`Error deleting ${name}`, client.json("DELETE", `sys/policies/acl/${name}`));
    context.print(`Success! Deleted policy: ${name}`);
  },
};

const fmt: Command = {
  synopsis: "Lay out a policy file", usage: "[options] PATH", about: "Checks a policy file and lays it out in the usual style. The file is changed in place.\n\n    $ {vault} policy fmt my-policy.hcl", local: true,
  async run(context) {
    context.expect(1, 1);
    const { readFile, writeFile } = await import("node:fs/promises");
    const path = context.args[0]!.trim();
    const text = await context.attempt("Error reading source file", readFile(path, "utf8").catch((error: unknown) => {
      throw new Error(fileProblem("open", path, error));
    }), 1);
    const { parsePolicy } = await import("../../core/policy.ts");
    try {
      parsePolicy("", text);
    } catch (error) {
      const why = reason(error);
      throw new Fail(why.startsWith("failed to parse policy") ? why : `failed to parse policy: ${why}`, 1);
    }
    const { formatHcl } = await import("../hcl-format.ts");
    let result: string;
    try {
      result = formatHcl(text);
    } catch (error) {
      throw new Fail(`Error printing result: ${reason(error)}`, 1);
    }
    await context.attempt("Error writing result", writeFile(path, result), 1);
    context.print(`Success! Formatted policy: ${path}`);
  },
};

export const policy: CommandGroup = {
  synopsis: "Manage policies",
  about: "Commands for policies. A policy says what a token may do with which paths.\n\nList them:\n\n    $ {vault} policy list\n\nStore one from a file:\n\n    $ {vault} policy write my-policy ./policy.hcl",
  commands: entries({ delete: remove, fmt, list, read, write }),
};
