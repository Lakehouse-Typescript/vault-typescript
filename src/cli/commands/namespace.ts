import { commandFlags, entries, FIELD_FLAG, FORMAT_FLAG, outputFlags, type Command, type CommandGroup, type Context } from "../command.ts";
import { Exit, Fail } from "../fail.ts";
import { flag } from "../flags.ts";
import { ApiError, cleanPath, type Secret } from "../http.ts";
import { printAnswer, printKeys, printStructured } from "../output.ts";

const METADATA_FLAG = flag("custom-metadata", "pairs", "Data to keep with the namespace.");

async function printNamespace(context: Context, secret: Secret | undefined): Promise<void> {
  if (secret) await printAnswer(context, secret);
}

const create: Command = {
  synopsis: "Create a namespace", usage: "[options] PATH", about: "Creates a namespace below the one in use.\n\n    $ {vault} namespace create team-a\n\nCreate one further below:\n\n    $ {vault} namespace create -namespace=team-a apps",
  flags: [outputFlags(FIELD_FLAG, FORMAT_FLAG), commandFlags(METADATA_FLAG)],
  async run(context) {
    context.expect(1, 1);
    const path = cleanPath(context.args[0]!);
    const client = await context.client();
    await printNamespace(context, await context.attempt("Error creating namespace", client.json("PUT", `sys/namespaces/${path}`, { json: { custom_metadata: context.flags.pairs("custom-metadata") } })));
  },
};

const patch: Command = {
  synopsis: "Change the data of a namespace", usage: "[options] PATH", about: "Sets or removes data that is kept with a namespace.\n\n    $ {vault} namespace patch -custom-metadata=owner=ops team-a",
  flags: [outputFlags(FIELD_FLAG, FORMAT_FLAG), commandFlags(METADATA_FLAG, flag("remove-custom-metadata", "list", "Name of a value to remove."))],
  async run(context) {
    context.expect(1, 1);
    const path = cleanPath(context.args[0]!);
    const metadata = { ...context.flags.pairs("custom-metadata"), ...Object.fromEntries(context.flags.list("remove-custom-metadata").map((name) => [name, null])) };
    const client = await context.client();
    const secret = await context.attempt("Error patching namespace", client.json("PATCH", `sys/namespaces/${path}`, { json: { custom_metadata: metadata } }).catch((error: unknown) => {
      if (error instanceof ApiError && error.status === 404) throw new Fail("Namespace not found", 2);
      throw error;
    }));
    await printNamespace(context, secret);
  },
};

const remove: Command = {
  synopsis: "Delete a namespace", usage: "[options] PATH", about: "Deletes a namespace with everything in it. Namespaces below it have to go first.\n\n    $ {vault} namespace delete team-a",
  async run(context) {
    context.expect(1, 1);
    const path = cleanPath(context.args[0]!);
    const client = await context.client();
    const secret = await context.attempt("Error deleting namespace", client.json("DELETE", `sys/namespaces/${path}`));
    if (secret && ((secret.warnings?.length ?? 0) > 0 || Object.keys(secret.data ?? {}).length > 0)) return printAnswer(context, secret);
    context.print(`Success! Namespace deleted at: ${path}/`);
  },
};

const lookup: Command = {
  synopsis: "Show details of a namespace", usage: "[options] PATH", about: "Shows the ID, the path and the data of a namespace.\n\n    $ {vault} namespace lookup team-a",
  flags: [outputFlags(FORMAT_FLAG)],
  async run(context) {
    context.expect(1, 1);
    const client = await context.client();
    const secret = await context.attempt("Error looking up namespace", client.read(`sys/namespaces/${cleanPath(context.args[0]!)}`));
    if (!secret) throw new Fail("Namespace not found", 2);
    await printAnswer(context, secret);
  },
};

const list: Command = {
  synopsis: "List namespaces", usage: "[options]", about: "Lists the namespaces right below the one in use.\n\n    $ {vault} namespace list",
  flags: [outputFlags(FORMAT_FLAG), commandFlags(flag("detailed", "bool", "Also show the ID and the data of each namespace."))],
  async run(context) {
    context.expect(0, 0);
    const client = await context.client();
    const secret = await context.attempt("Error listing namespaces", client.list("sys/namespaces"));
    const { keys, key_info: info } = secret?.data ?? {};
    if (!Array.isArray(keys) || keys.length === 0) {
      if (context.format === "table") throw new Fail("No namespaces found", 2);
      await printStructured(context, {});
      throw new Exit(2);
    }
    if (!context.flags.bool("detailed")) return printKeys(context, keys);
    if (context.format !== "table") return printStructured(context, info);
    const { printDetails } = await import("../details.ts");
    await printDetails(context, keys as string[], info as Record<string, Record<string, unknown>>);
  },
};

const lock: Command = {
  synopsis: "Close the API of a namespace", usage: "PATH", about: "Closes the API of a namespace and of those below it. The answer holds the key that opens it again.\n\n    $ {vault} namespace lock team-a",
  flags: [outputFlags(FORMAT_FLAG)],
  async run(context) {
    context.expect(0, 1, "0 or 1");
    const client = await context.client();
    const path = cleanPath(context.args[0] ?? "");
    await printNamespace(context, await context.attempt("Error locking namespace", client.json("PUT", `sys/namespaces/api-lock/lock/${path}`, { json: null })));
  },
};

const unlock: Command = {
  synopsis: "Open the API of a namespace again", usage: "[options] PATH", about: "Opens the API of a namespace that was locked.\n\n    $ {vault} namespace unlock -unlock-key=gLtUkrLxhVhBZxLT8RjM team-a",
  flags: [outputFlags(FORMAT_FLAG)],
  async run(context) {
    context.expect(0, 1, "0 or 1");
    const client = await context.client();
    const path = cleanPath(context.args[0] ?? "");
    const key = context.flags.string("unlock-key");
    await printNamespace(context, await context.attempt("Error unlocking namespace", client.json("PUT", `sys/namespaces/api-lock/unlock/${path}`, { json: { unlock_key: key } })));
  },
};

export const namespace: CommandGroup = {
  synopsis: "Manage namespaces",
  about: "Commands for namespaces. A namespace has its own policies, tokens, auth methods and engines.\n\nList those below the current one:\n\n    $ {vault} namespace list",
  commands: entries({ create, delete: remove, list, lock, lookup, patch, unlock }),
};
