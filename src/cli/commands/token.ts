import { commandFlags, entries, FIELD_FLAG, FORMAT_FLAG, outputFlags, type Command, type CommandGroup, type Context } from "../command.ts";
import { Fail } from "../fail.ts";
import { flag } from "../flags.ts";
import type { Secret } from "../http.ts";
import { printAnswer, printStructured } from "../output.ts";
import { durationText, ordered, toText } from "../values.ts";

const ACCESSOR_FLAG = flag("accessor", "bool", "The argument is an accessor, not a token. The answer then does not contain the token.");

function seconds(ns: bigint | undefined): number {
  return Number((ns ?? 0n) / 1_000_000_000n);
}

const create: Command = {
  synopsis: "Create a token", usage: "[options]",
  about: "Creates a token. It is a child of the token in use and gets the same policies, unless the flags say otherwise.\n\n    $ {vault} token create -policy=app -ttl=1h\n\nA token that can be renewed without an end:\n\n    $ {vault} token create -policy=app -period=30m",
  flags: [outputFlags(FIELD_FLAG, FORMAT_FLAG), commandFlags(
    flag("display-name", "string", "Name for logs. The server puts \"token-\" in front."),
    flag("entity-alias", "string", "Name of an entity alias to connect the token with. Works with -role only."),
    flag("explicit-max-ttl", "duration", "Time after which the token ends, whatever is renewed."),
    flag("id", "string", "Value of the token. Needs the capability sudo. By default the server picks one."),
    flag("metadata", "pairs", "Data to keep with the token. It is written to the audit log."),
    flag("no-default-policy", "bool", "Leave out the policy \"default\"."),
    flag("orphan", "bool", "Create a token without a parent, so that it does not end with the token in use."),
    flag("period", "duration", "Lifetime that every renewal starts anew."),
    flag("policy", "list", "Name of a policy for the token.", { whole: true }),
    flag("renewable", "bool", "Allow renewals.", { initial: "true" }),
    flag("role", "string", "Token role to use."),
    flag("ttl", "duration", "Lifetime of the token."),
    flag("type", "string", "Kind of token: service or batch.", { initial: "service" }),
    flag("use-limit", "int", "Number of requests the token is good for. 0 means no limit."),
  )],
  async run(context) {
    context.expect(0, 0);
    const { flags } = context;
    const text = (name: string): string => durationText(flags.duration(name) ?? 0n);
    const metadata = flags.pairs("metadata");
    const body = ordered({
      ...(flags.string("id") ? { id: flags.string("id") } : {}), ...(flags.list("policy").length ? { policies: flags.list("policy") } : {}), ...(Object.keys(metadata).length ? { meta: metadata } : {}),
      ttl: text("ttl"), explicit_max_ttl: text("explicit-max-ttl"), period: text("period"), ...(flags.bool("orphan") ? { no_parent: true } : {}), ...(flags.bool("no-default-policy") ? { no_default_policy: true } : {}),
      display_name: flags.string("display-name"), num_uses: flags.number("use-limit") ?? 0, renewable: flags.bool("renewable") && flags.string("type") !== "batch", type: flags.string("type"), entity_alias: flags.string("entity-alias"),
    });
    const client = await context.client();
    const role = flags.string("role");
    const path = role !== "" ? `auth/token/create/${role}` : "auth/token/create";
    const secret = await context.attempt("Error creating token", client.json("POST", path, { json: body }));
    await printAnswer(context, secret ?? {});
  },
};

const lookup: Command = {
  synopsis: "Show details of a token", usage: "[options] [TOKEN | ACCESSOR]",
  about: "Shows what the server knows about a token: policies, lifetime, parent. Without an argument it is the token in use.\n\n    $ {vault} token lookup -accessor 9793c9b3-e04a-46f3-e7b8-748d7da248da",
  flags: [outputFlags(FORMAT_FLAG), commandFlags(ACCESSOR_FLAG)],
  async run(context) {
    const accessor = context.flags.bool("accessor");
    if (accessor && context.args.length === 0) throw new Fail("Not enough arguments with -accessor (expected 1, got 0)", 1);
    if (accessor && context.args.length > 1) throw new Fail(`Too many arguments with -accessor (expected 1, got ${context.args.length})`, 1);
    context.expect(0, 1, "0-1");
    const value = context.args[0]?.trim();
    const client = await context.client();
    const call = accessor ? client.json("POST", "auth/token/lookup-accessor", { json: { accessor: value } }) : value === undefined ? client.json("GET", "auth/token/lookup-self") : client.json("POST", "auth/token/lookup", { json: { token: value } });
    await printAnswer(context, (await context.attempt("Error looking up token", call)) ?? {});
  },
};

const renew: Command = {
  synopsis: "Extend the life of a token", usage: "[options] [TOKEN]",
  about: "Renews a token. Without an argument it is the token in use.\n\n    $ {vault} token renew -increment=30m",
  flags: [outputFlags(FORMAT_FLAG), commandFlags(
    ACCESSOR_FLAG,
    flag("fail-if-not-fulfilled", "bool", "End with an error when the server grants less time than asked for."),
    flag("increment", "duration", "Time to ask for. The server may grant less.", { aliases: ["i"] }),
  )],
  async run(context) {
    context.expect(0, 1);
    const { flags } = context;
    const increment = seconds(flags.duration("increment"));
    const value = context.args[0]?.trim();
    const client = await context.client();
    const call = value === undefined ? client.json("PUT", "auth/token/renew-self", { json: { increment } })
      : flags.bool("accessor") ? client.json("POST", "auth/token/renew-accessor", { json: { accessor: value, increment } }) : client.json("PUT", "auth/token/renew", { json: { token: value, increment } });
    const secret = (await context.attempt("Error renewing token", call)) ?? {};
    if (flags.bool("fail-if-not-fulfilled") && increment !== 0 && Number(secret.auth?.["lease_duration"] ?? 0) < increment) {
      context.print("Token renewal completed with capped duration, failing the command because of --fail-if-not-fulfilled");
      return 1;
    }
    await printAnswer(context, secret);
    return 0;
  },
};

const revoke: Command = {
  synopsis: "End a token", usage: "[options] [TOKEN | ACCESSOR]",
  about: "Ends a token together with its children and leases.\n\nEnd a token but keep its children:\n\n    $ {vault} token revoke -mode=orphan 96ddf4bc-d217-f3ba-f9bd-017055595017",
  flags: [commandFlags(
    ACCESSOR_FLAG,
    flag("mode", "string", "What to end: \"orphan\" leaves the children alone, \"path\" ends all tokens made by the auth method at the path in the argument."),
    flag("self", "bool", "End the token in use."),
  )],
  async run(context) {
    const { flags, args } = context;
    const [self, accessor, mode] = [flags.bool("self"), flags.bool("accessor"), flags.string("mode")];
    if (!self && args.length < 1) throw new Fail(`Not enough arguments (expected 1 or -self, got ${args.length})`, 1);
    if (!self && args.length > 1) throw new Fail(`Too many arguments (expected 1 or -self, got ${args.length})`, 1);
    if (self && args.length > 0) throw new Fail(`Too many arguments with -self (expected 0, got ${args.length})`, 1);
    if (self && accessor) throw new Fail("Cannot use -self with -accessor!", 1);
    if (self && mode !== "") throw new Fail("Cannot use -self with -mode!", 1);
    if (accessor && (mode === "orphan" || mode === "path")) throw new Fail(`Cannot use -accessor with -mode=${mode}!`, 1);
    if (!["", "orphan", "path"].includes(mode)) throw new Fail(`Invalid mode: ${mode}`, 1);
    const value = args[0]?.trim() ?? "";
    const client = await context.client();
    const call = self ? client.json("PUT", "auth/token/revoke-self") : accessor ? client.json("POST", "auth/token/revoke-accessor", { json: { accessor: value } })
      : mode === "orphan" ? client.json("PUT", "auth/token/revoke-orphan", { json: { token: value } }) : mode === "path" ? client.json("PUT", `sys/leases/revoke-prefix/${value}`) : client.json("PUT", "auth/token/revoke", { json: { token: value } });
    await context.attempt("Error revoking token", call);
    context.print("Success! Revoked token (if it existed)");
  },
};

async function printCapabilities(context: Context, secret: Secret | undefined): Promise<void> {
  const found = secret?.data?.["capabilities"] ?? secret?.["capabilities"];
  const names = (Array.isArray(found) ? found.map(toText) : []).sort();
  if (context.format === "table") context.print(names.join(", "));
  else await printStructured(context, names);
}

const capabilities: Command = {
  synopsis: "Show what a token may do with a path", usage: "[options] [TOKEN | ACCESSOR] PATH",
  about: "Shows the capabilities of a token on a path. With one argument it is the token in use.\n\n    $ {vault} token capabilities 96ddf4bc-d217-f3ba-f9bd-017055595017 database/creds/readonly",
  flags: [outputFlags(FORMAT_FLAG), commandFlags(ACCESSOR_FLAG)],
  async run(context) {
    const { args } = context;
    const accessor = context.flags.bool("accessor");
    if (accessor && args.length !== 2 && args.length > 0) throw new Fail(`${args.length < 2 ? "Not enough" : "Too many"} arguments with -accessor (expected 2, got ${args.length})`, 1);
    context.expect(1, 2, "1-2");
    const client = await context.client();
    const [first = "", second] = args.map((arg) => arg.trim());
    const call = second === undefined ? client.json("POST", "sys/capabilities-self", { json: { token: client.token, path: first } })
      : accessor ? client.json("POST", "sys/capabilities-accessor", { json: { accessor: first, path: second } }) : client.json("POST", "sys/capabilities", { json: { token: first, path: second } });
    await printCapabilities(context, await context.attempt("Error listing capabilities", call));
  },
};

export const token: CommandGroup = {
  synopsis: "Create, look up, renew and revoke tokens",
  about: "Commands for tokens.\n\nCreate a token:\n\n    $ {vault} token create\n\nEnd a token:\n\n    $ {vault} token revoke 96ddf4bc-d217-f3ba-f9bd-017055595017",
  commands: entries({ capabilities, create, lookup, renew, revoke }),
};
