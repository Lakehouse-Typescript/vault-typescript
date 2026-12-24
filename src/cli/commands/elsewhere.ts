import { entries, type Command, type CommandGroup } from "../command.ts";
import { commandFlags } from "../command.ts";
import { ApiError } from "../http.ts";
import { Fail } from "../fail.ts";
import { flag } from "../flags.ts";

/** A command that only says where else to look. */
function elsewhere(synopsis: string, text: string, code = 1): Command {
  return {
    synopsis, usage: "", about: text, local: true, passArguments: true,
    async run() {
      throw new Fail(text, code);
    },
  };
}

export const agent = elsewhere("Start an agent", "This program has no agent. The client library of vault-typescript signs in, renews tokens and leases and fetches secrets again\ninside your own program. For other programs use the agent of the original.");
export const proxy = elsewhere("Start a proxy", "This program has no proxy. Programs can talk to the server directly, or through the proxy of the original.");
export const tpm = elsewhere("Sign in with a TPM", "This program cannot use a TPM. The cert auth method takes keys from files.");

export const hcp: CommandGroup = {
  synopsis: "Connect to the HashiCorp Cloud Platform", about: "This program does not sign in to the HashiCorp Cloud Platform. Set VAULT_ADDR, VAULT_NAMESPACE and VAULT_TOKEN to use a server\nthere.",
  commands: entries({
    connect: elsewhere("Connect to a server there", "This program does not sign in to the HashiCorp Cloud Platform. Set VAULT_ADDR, VAULT_NAMESPACE and VAULT_TOKEN to use a server\nthere."),
    disconnect: { synopsis: "Forget the connection", usage: "", about: "Does nothing, as there is no connection to forget.", local: true, async run() {} },
  }),
};

const subscribe: Command = {
  synopsis: "Follow events", usage: "[options] TYPE", about: "Shows events of a server as they happen. Only the Enterprise edition sends events, others answer that there are none.\n\n    $ {vault} events subscribe 'kv*'",
  flags: [commandFlags(flag("filter", "string", "Expression that chooses events."), flag("namespaces", "list", "Pattern for namespaces."))],
  async run(context) {
    context.expect(1, 1);
    const client = await context.client();
    const query = { json: "true", ...(context.flags.string("filter") ? { filter: context.flags.string("filter") } : {}), ...(context.flags.list("namespaces").length > 0 ? { namespaces: context.flags.list("namespaces") } : {}) };
    try {
      const answer = await client.call("GET", `sys/events/subscribe/${context.args[0]}`, { query, headers: { "X-Vault-Namespace": context.flags.string("namespace") } });
      await answer.body?.cancel();
    } catch (error) {
      if (!(error instanceof ApiError)) throw new Fail((error as Error).message, 1);
      if (error.status === 404) throw new Fail("events endpoint not found; check `vault read sys/experiments` to see if an events experiment is available but disabled", 1);
      throw new Fail(error.message, 1);
    }
    throw new Fail("This server sends events, but this program cannot show them", 1);
  },
};

export const events: CommandGroup = { synopsis: "Follow events of a server", about: "Shows what happens on a server.", commands: entries({ subscribe }) };
