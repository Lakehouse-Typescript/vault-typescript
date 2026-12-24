import { commandFlags, FIELD_FLAG, FORMAT_FLAG, outputFlags, type Command, type Context } from "../command.ts";
import { Fail } from "../fail.ts";
import { flag } from "../flags.ts";
import type { Secret } from "../http.ts";
import { readPairs } from "../input.ts";
import { printAnswer, printField, printSecret } from "../output.ts";
import { wrap } from "../table.ts";
import { toText } from "../values.ts";

const FLAGS = commandFlags(
  flag("method", "string", "Type of the auth method, such as userpass or oidc.", { initial: "token" }), flag("no-print", "bool", "Print nothing. The token is still kept."), flag("no-store", "bool", "Do not keep the token."),
  flag("path", "string", "Where the auth method is mounted. The type is the default."), flag("token-only", "bool", "Print the token and nothing else, and do not keep it."),
);

/** The token can stand alone as the first argument, or as "-" for standard input. */
async function readConfig(context: Context, method: string): Promise<Record<string, string>> {
  const args = [...context.args];
  if (method === "token" && args[0] !== undefined && !args[0].includes("=")) args[0] = `token=${args[0]}`;
  const pairs = (await readPairs(args, context.io, "Error parsing configuration")) ?? {};
  return Object.fromEntries(Object.entries(pairs).map(([name, value]) => [name, toText(value)]));
}

async function authenticate(context: Context, method: string, config: Record<string, string>): Promise<Secret> {
  const { findMethod } = await import("../login/methods.ts");
  let found;
  try {
    found = findMethod(method);
  } catch (error) {
    if (error instanceof Fail) throw new Fail(wrap(error.message.replaceAll("{vault}", context.program), 78), error.code);
    throw error;
  }
  const client = await context.client();
  const mount = (config["mount"] || context.flags.string("path") || found.mount).replace(/^\/+|\/+$/g, "");
  let secret = await context.attempt("Error authenticating", found.login({ client, io: context.io, config, mount, interactive: !context.flags.bool("non-interactive") }));
  if (secret.wrap_info && !secret.auth) {
    const wrapped = toText(secret.wrap_info["token"]);
    secret = (await context.attempt("Error unwrapping token", client.json("PUT", "sys/wrapping/unwrap", { token: wrapped, wrapTtl: "", json: null }))) ?? {};
  }
  return secret;
}

export const login: Command = {
  synopsis: "Sign in and keep the token", usage: "[options] [AUTH K=V...]",
  about: "Signs in and keeps the token in ~/.vault-token, where all other commands find it. Without -method the argument is a token.\n\n    $ {vault} login s.3jnbMAKl1i4YS3QoKdbHzGXq\n\nSign in with a name and a password:\n\n    $ {vault} login -method=userpass username=my-username\n\nThe settings of a method are shown by:\n\n    $ {vault} auth help userpass",
  flags: [outputFlags(FIELD_FLAG, FORMAT_FLAG), FLAGS],
  async run(context) {
    const { flags } = context;
    const [tokenOnly, noPrint] = [flags.bool("token-only"), flags.bool("no-print")];
    const noStore = flags.bool("no-store") || tokenOnly;
    if (noStore && noPrint) throw new Fail("-no-store and -no-print cannot be used together", 1);
    const method = flags.string("method") || "token";
    const secret = await authenticate(context, method, await readConfig(context, method));
    if (secret.auth?.["mfa_requirement"] && !secret.auth["client_token"]) {
      const { validateFactor } = await import("../login/mfa.ts");
      const validated = await validateFactor(context, secret);
      return validated ? finish(context, validated, { tokenOnly, noPrint, noStore }) : printAnswer(context, secret);
    }
    return finish(context, secret, { tokenOnly, noPrint, noStore });
  },
};

async function finish(context: Context, secret: Secret, { tokenOnly, noPrint, noStore }: { tokenOnly: boolean; noPrint: boolean; noStore: boolean }): Promise<void> {
  const token = toText(secret.auth?.["client_token"] ?? "");
  if (token === "") throw new Fail("Vault returned a secret, but the secret has no authentication information attached. This should never happen and is likely a bug.", 2);
  if (tokenOnly) return printField(context, secret, "token");
  if (!noStore) {
    const { storeToken } = await import("../token-helper.ts");
    await context.attempt("Error storing token", storeToken(context.io.env, token));
    if (context.io.env["VAULT_TOKEN"]) context.warn("WARNING! The VAULT_TOKEN environment variable is set! The value of this\nvariable will take precedence; if this is unwanted please unset VAULT_TOKEN or\nupdate its value accordingly.\n");
  } else context.warn("The token was not stored in token helper. Set the VAULT_TOKEN environment\nvariable or pass the token below with each request to Vault.\n");
  if (noPrint) return;
  const field = context.flags.string("field");
  if (field !== "") return printField(context, secret, field);
  if (context.format === "table") context.print(`Success! You are now authenticated. The token information displayed below\nis already stored in the token helper. You do NOT need to run "${context.program} login"\nagain. Future Vault requests will automatically use this token.\n`);
  await printSecret(context, secret);
}
