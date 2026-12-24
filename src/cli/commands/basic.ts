import { commandFlags, FIELD_FLAG, FORMAT_FLAG, outputFlags, SNAPSHOT_FLAG, type Command, type Context } from "../command.ts";
import { Exit, Fail } from "../fail.ts";
import { flag } from "../flags.ts";
import { ApiError, cleanPath, type Secret } from "../http.ts";
import { readPairs, readQuery } from "../input.ts";
import { done, printAnswer, printKeys, printSecret, printStructured } from "../output.ts";

function snapshot(context: Context): Record<string, string> {
  const id = context.flags.string("snapshot-id");
  return id === "" ? {} : { read_snapshot_id: id };
}

export function nothingAt(path: string): Fail {
  return new Fail(`No value found at ${path}`, 2);
}

export const read: Command = {
  synopsis: "Read a path", usage: "[options] PATH [DATA K=V...]", raw: true,
  about: "Reads a path: a secret, a setting, or credentials that the server makes on the spot. Pairs after the path become\nparameters of the request.\n\nLook at your own token:\n\n    $ {vault} read auth/token/lookup-self\n\nRead one field:\n\n    $ {vault} read -field=password database/creds/app",
  flags: [outputFlags(FIELD_FLAG, FORMAT_FLAG, SNAPSHOT_FLAG)],
  async run(context) {
    context.expect(1, Infinity);
    const path = cleanPath(context.args[0]!);
    const query = { ...(await readQuery(context.args.slice(1), context.io)), ...snapshot(context) };
    const client = await context.client();
    if (context.format === "raw") {
      const reply = await context.attempt(`Error reading: ${path}`, client.call("GET", path, { query }));
      context.print(await reply.text());
      return;
    }
    const secret = await context.attempt(`Error reading ${path}`, client.read(path, query));
    if (!secret) throw nothingAt(path);
    await printAnswer(context, secret);
  },
};

const FORCE_FLAG = flag("force", "bool", "Go on without any data.", { aliases: ["f"] });

async function change(context: Context, method: "PUT" | "PATCH"): Promise<void> {
  context.expect(1, Infinity);
  if (context.args.length === 1 && !context.flags.bool("force")) throw new Fail("Must supply data or use -force", 1);
  const path = cleanPath(context.args[0]!);
  const data = context.args.length === 1 ? null : await readPairs(context.args.slice(1), context.io);
  const client = await context.client();
  const secret = await context.attempt(`Error writing data to ${path}`, client.json(method, path, { json: data }));
  if (secret) await printAnswer(context, secret);
  else if (context.flags.string("field") === "") done(context, `Success! Data written to: ${path}`);
}

export const write: Command = {
  synopsis: "Write to a path", usage: "[options] PATH [DATA K=V...]",
  about: "Writes data to a path. What happens then depends on what is mounted there.\n\nData comes as pairs. \"key=@file\" reads the value from a file and \"key=-\" from standard input. \"@file\" and \"-\"\nalone stand for a JSON object. A value that starts with @ is written as \"\\@value\".\n\n    $ {vault} write auth/userpass/users/sally password=@password.txt\n\nSome paths need no data:\n\n    $ {vault} write -force transit/keys/app",
  flags: [outputFlags(FIELD_FLAG, FORMAT_FLAG), commandFlags(FORCE_FLAG)],
  run: (context) => change(context, "PUT"),
};

export const patch: Command = {
  synopsis: "Change some fields of a path", usage: "[options] PATH [DATA K=V...]",
  about: "Sends only the fields that change. Fields that are not named keep their value. Data is given as for `{vault} write`.\n\n    $ {vault} patch pki/roles/web allow_localhost=false",
  flags: [outputFlags(FIELD_FLAG, FORMAT_FLAG), commandFlags(FORCE_FLAG)],
  run: (context) => change(context, "PATCH"),
};

export const remove: Command = {
  synopsis: "Delete a path", usage: "[options] PATH",
  about: "Deletes what is stored at a path. Deleting something that does not exist counts as success.\n\n    $ {vault} delete auth/userpass/users/sally",
  flags: [outputFlags(FIELD_FLAG, FORMAT_FLAG)],
  async run(context) {
    context.expect(1, Infinity, "at least 1");
    const path = cleanPath(context.args[0]!);
    const query = await readQuery(context.args.slice(1), context.io, "Failed to parse string list data");
    const client = await context.client();
    const secret = await context.attempt(`Error deleting ${path}`, client.json("DELETE", path, { query }));
    if (!secret) return done(context, `Success! Data deleted (if it existed) at: ${path}`);
    await printAnswer(context, secret);
  },
};

/** Prints the names of a list answer, or ends the command when there are none. */
export async function printList(context: Context, secret: Secret | undefined, path: string, detailed = false): Promise<void> {
  if (secret?.wrap_info) return printSecret(context, secret);
  if (!secret || secret.data === null || secret.data === undefined) {
    if (context.format === "table") throw nothingAt(path);
    await printStructured(context, {});
    throw new Exit(2);
  }
  const { keys, key_info: info } = secret.data;
  if (!Array.isArray(keys)) throw new Fail(`No entries found at ${path}`, 2);
  if (detailed && info && context.format === "table") {
    const { printDetails } = await import("../details.ts");
    return printDetails(context, keys as string[], info as Record<string, Record<string, unknown>>);
  }
  await printKeys(context, keys);
  if (context.format === "table") context.warnings(secret.warnings);
}

export const list: Command = {
  synopsis: "List what is below a path", usage: "[options] PATH",
  about: "Lists the names below a path. Names that end with a slash are folders.\n\n    $ {vault} list secret/metadata/apps",
  flags: [outputFlags(flag("detailed", "bool", "Also show what the server knows about each name, in the format table.", { env: "VAULT_DETAILED" }), FORMAT_FLAG, SNAPSHOT_FLAG)],
  async run(context) {
    context.expect(1, 1);
    const path = cleanPath(context.args[0]!);
    const client = await context.client();
    const secret = await context.attempt(`Error listing ${path}`, client.list(path, snapshot(context)));
    await printList(context, secret, path, context.flags.bool("detailed"));
  },
};

export const unwrap: Command = {
  synopsis: "Open a wrapped answer", usage: "[options] [TOKEN]",
  about: "Shows what is behind a wrapping token. This works once. Without an argument the token of VAULT_TOKEN or of the last\nsign-in is taken.\n\n    $ {vault} unwrap hvs.CAESI...",
  flags: [outputFlags(FIELD_FLAG, FORMAT_FLAG)],
  async run(context) {
    context.expect(0, 1, "0-1");
    const client = await context.client();
    const token = context.args[0]?.trim() ?? "";
    const own = client.token === "" || token === "" || token === client.token;
    const secret = await context.attempt("Error unwrapping", client.json("PUT", "sys/wrapping/unwrap", { wrapTtl: "", ...(own ? { token: token || client.token, json: null } : { json: { token } }) }).catch((error: unknown) => {
      if (error instanceof ApiError && error.status === 404) return undefined;
      throw error;
    }));
    if (!secret) throw new Fail("Could not find wrapped response", 2);
    await printAnswer(context, secret);
  },
};
