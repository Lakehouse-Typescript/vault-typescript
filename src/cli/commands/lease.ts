import { commandFlags, entries, FORMAT_FLAG, outputFlags, type Command, type CommandGroup } from "../command.ts";
import { Fail } from "../fail.ts";
import { flag } from "../flags.ts";
import { printSecret } from "../output.ts";

function leaseId(args: readonly string[]): string {
  if (args.length === 0) throw new Fail("Missing ID!", 1);
  if (args.length > 1) throw new Fail(`Too many arguments (expected 1, got ${args.length})`, 1);
  return args[0]!.trim();
}

const lookup: Command = {
  synopsis: "Show details of a lease", usage: "ID", about: "Shows when a lease was given out, when it ends and whether it can be renewed.\n\n    $ {vault} lease lookup database/creds/readonly/2f6a614c...",
  flags: [outputFlags(FORMAT_FLAG)],
  async run(context) {
    const id = leaseId(context.args);
    const client = await context.client();
    await printSecret(context, (await context.attempt(`error looking up lease id ${id}`, client.json("PUT", "sys/leases/lookup", { json: { lease_id: id } }))) ?? {});
  },
};

const renew: Command = {
  synopsis: "Extend a lease", usage: "[options] ID", about: "Renews the lease of a secret so that it can be used for longer.\n\n    $ {vault} lease renew -increment=1h database/creds/readonly/2f6a614c...",
  flags: [outputFlags(FORMAT_FLAG), commandFlags(flag("increment", "duration", "Time to ask for. The server may grant less."))],
  async run(context) {
    const id = leaseId(context.args);
    const increment = Number((context.flags.duration("increment") ?? 0n) / 1_000_000_000n);
    const client = await context.client();
    await printSecret(context, (await context.attempt(`Error renewing ${id}`, client.json("PUT", "sys/leases/renew", { json: { lease_id: id, increment } }))) ?? {});
  },
};

const revoke: Command = {
  synopsis: "End leases", usage: "[options] ID", about: "Ends a lease, and with it the secret it stands for.\n\nEnd all leases below a path:\n\n    $ {vault} lease revoke -prefix aws/creds/deploy",
  flags: [commandFlags(
    flag("force", "bool", "Forget the leases also when the secrets behind them can't be removed. They may then stay valid. Needs -prefix.", { aliases: ["f"] }),
    flag("prefix", "bool", "The argument is the start of lease IDs, not a whole one."),
    flag("sync", "bool", "Wait until the work is done."),
  )],
  async run(context) {
    context.expect(1, 1);
    const id = context.args[0]!.trim();
    const [force, prefix, sync] = ["force", "prefix", "sync"].map((name) => context.flags.bool(name));
    if (force && !prefix) throw new Fail("Specifying -force requires also specifying -prefix", 1);
    const client = await context.client();
    if (force) {
      context.warn("Warning! Force-removing leases can cause Vault to become out of sync with\nsecret engines!");
      await context.attempt(`Error force revoking leases with prefix ${id}`, client.json("PUT", `sys/leases/revoke-force/${id}`));
      return context.print(`Success! Force revoked any leases with prefix: ${id}`);
    }
    if (prefix) await context.attempt(`Error revoking leases with prefix ${id}`, client.json("PUT", `sys/leases/revoke-prefix/${id}`, { json: { sync } }));
    else await context.attempt(`Error revoking lease ${id}`, client.json("PUT", `sys/leases/revoke/${id}`, { json: { sync } }));
    context.print(!sync ? "All revocation operations queued successfully!" : prefix ? `Success! Revoked any leases with prefix: ${id}` : `Success! Revoked lease: ${id}`);
  },
};

export const lease: CommandGroup = {
  synopsis: "Look up, renew and revoke leases",
  about: "Commands for leases. Secrets that the server makes on the spot come with one.\n\nEnd a lease:\n\n    $ {vault} lease revoke database/creds/readonly/2f6a614c...",
  commands: entries({ lookup, renew, revoke }),
};
