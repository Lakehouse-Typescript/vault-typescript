import { entries, type Command, type CommandGroup } from "../command.ts";
import { Fail } from "../fail.ts";
import type { Fields } from "../http.ts";
import { DETAILED_LIST, disable, enable, enableFlags, list, move, tune, tuneFlags, withSlash, type MountKind } from "./mounts.ts";

const METHODS: MountKind = { api: "sys/auth", noun: "auth method", auth: true };

const enableMethod: Command = {
  synopsis: "Mount an auth method", usage: "[options] TYPE",
  about: "Mounts an auth method, so that users or machines can sign in with it.\n\n    $ {vault} auth enable userpass\n\nMount it at another path:\n\n    $ {vault} auth enable -path=staff userpass",
  flags: [enableFlags(METHODS)], run: (context) => enable(context, METHODS),
};

const tuneMethod: Command = {
  synopsis: "Change the settings of an auth method", usage: "[options] PATH",
  about: "Changes how the server treats an auth method. PATH is where it is mounted, not its type.\n\n    $ {vault} auth tune -default-lease-ttl=72h github/",
  flags: [tuneFlags(METHODS)], run: (context) => tune(context, METHODS),
};

const disableMethod: Command = {
  synopsis: "Remove an auth method", usage: "[options] PATH", about: "Removes an auth method. All tokens that came from it end at once.\n\n    $ {vault} auth disable userpass/",
  run: (context) => disable(context, METHODS),
};

const moveMethod: Command = {
  synopsis: "Move an auth method to another path", usage: "[options] SOURCE DESTINATION", about: "Moves an auth method. Tokens that came from it end, settings stay. Both paths start with \"auth/\".\n\n    $ {vault} auth move auth/userpass auth/staff",
  run: (context) => move(context, METHODS),
};

const listMethods: Command = { ...DETAILED_LIST, synopsis: "List auth methods", about: "Lists all mounted auth methods.\n\n    $ {vault} auth list -detailed", run: (context) => list(context, METHODS) };

const help: Command = {
  synopsis: "Show how to sign in with a method", usage: "[options] TYPE | PATH",
  about: "Shows which settings `{vault} login` takes for a type of auth method, or for the one mounted at a path.\n\n    $ {vault} auth help userpass",
  async run(context) {
    context.expect(1, 1);
    const { methodHelp } = await import("../login/methods.ts");
    const name = context.args[0]!.trim();
    const direct = methodHelp(name, context.program);
    if (direct !== undefined) return context.print(direct);
    const client = await context.client();
    const secret = await context.attempt("Error listing auth methods", client.json("GET", "sys/auth"));
    const path = withSlash(name);
    const type = String(((secret?.data ?? {}) as Record<string, Fields>)[path]?.["type"] ?? "");
    if (type === "") throw new Fail(`No auth method available on the server at ${JSON.stringify(path)}`, 1);
    const text = methodHelp(type, context.program);
    if (text === undefined) throw new Fail(`No method-specific CLI handler available for auth method ${JSON.stringify(type)}`, 2);
    context.print(text);
  },
};

export const auth: CommandGroup = {
  synopsis: "Manage auth methods",
  about: "Commands for auth methods. To sign in with one, use `{vault} login`.\n\nList them:\n\n    $ {vault} auth list\n\nMount one:\n\n    $ {vault} auth enable userpass",
  commands: entries({ disable: disableMethod, enable: enableMethod, help, list: listMethods, move: moveMethod, tune: tuneMethod }),
};
