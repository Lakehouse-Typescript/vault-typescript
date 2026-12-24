import { ApiError, CliClient } from "./http.ts";
import { Exit, Fail, reason } from "./fail.ts";
import { flag, Flags, type FlagGroup, type FlagSpec } from "./flags.ts";
import type { Io } from "./io.ts";
import { wrap } from "./table.ts";

export interface Command {
  /** One line for the list of commands. */
  readonly synopsis: string;
  /** What follows the name, such as "[options] PATH". */
  readonly usage: string;
  /** Text of the help, lines start in the first column. `{vault}` stands for the name of the program. */
  readonly about: string;
  /** Flags besides those for the connection. */
  readonly flags?: readonly FlagGroup[] | undefined;
  /** Commands that never talk to a server have no flags for it. */
  readonly local?: boolean | undefined;
  /** Knows the format "raw". */
  readonly raw?: boolean | undefined;
  /** The arguments are for another program, so flags among them are fine. */
  readonly passArguments?: boolean | undefined;
  /** Text after the flags. */
  readonly more?: string | undefined;
  /** Exit code of the program. */
  run(context: Context): Promise<number | void>;
}

export interface CommandGroup {
  readonly synopsis: string;
  readonly about: string;
  readonly commands: Readonly<Record<string, Entry>>;
}

export type Node = Command | CommandGroup;

/** A command, or how to get it when it is needed. */
export interface Entry {
  readonly synopsis: string;
  load(): Promise<Node>;
}

export function isGroup(node: Node): node is CommandGroup {
  return "commands" in node;
}

/** Commands of one module as entries of a group. */
export function entries(commands: Readonly<Record<string, Node>>): Record<string, Entry> {
  return Object.fromEntries(Object.entries(commands).map(([name, node]) => [name, { synopsis: node.synopsis, load: async () => node }]));
}

export const HTTP_FLAGS: FlagGroup = {
  title: "HTTP Options",
  flags: [
    flag("address", "string", "Address of the server.", { env: "VAULT_ADDR", initial: "https://127.0.0.1:8200" }),
    flag("agent-address", "string", "Address of an agent to talk to instead of the server.", { env: "VAULT_AGENT_ADDR" }),
    flag("ca-cert", "string", "PEM file with the authority that signed the certificate of the server. Goes before -ca-path.", { env: "VAULT_CACERT" }),
    flag("ca-path", "string", "Directory with PEM files of authorities to trust.", { env: "VAULT_CAPATH" }),
    flag("client-cert", "string", "PEM file with a certificate to show to the server. Needs -client-key.", { env: "VAULT_CLIENT_CERT" }),
    flag("client-key", "string", "PEM file with the key of -client-cert.", { env: "VAULT_CLIENT_KEY" }),
    flag("disable-redirects", "bool", "Do not follow a redirect of the server.", { env: "VAULT_DISABLE_REDIRECTS" }),
    flag("header", "pairs", "Header to send with every request. Names that start with X-Vault- are reserved."),
    flag("mfa", "list", "Second factor for the header X-Vault-MFA.", { env: "VAULT_MFA", whole: true }),
    flag("namespace", "string", "Namespace to work in.", { env: "VAULT_NAMESPACE", aliases: ["ns"] }),
    flag("non-interactive", "bool", "Never ask for input on the terminal."),
    flag("output-curl-string", "bool", "Print the request as a curl command and do not send it."),
    flag("output-policy", "bool", "Print the policy that the request needs and do not send it."),
    flag("policy-override", "bool", "Override a policy whose enforcement level allows that."),
    flag("tls-server-name", "string", "Name to expect in the certificate of the server.", { env: "VAULT_TLS_SERVER_NAME" }),
    flag("tls-skip-verify", "bool", "Accept every certificate. Anyone on the way can then read the traffic, so use this for tests only.", { env: "VAULT_SKIP_VERIFY" }),
    flag("tpm-device-path", "string", "Accepted for compatibility.", { hidden: true }),
    flag("tpm-state-dir", "string", "Accepted for compatibility.", { hidden: true }),
    flag("unlock-key", "string", "Key that unlocks a namespace.", { initial: "(not set)" }),
    flag("wrap-ttl", "duration", "Puts the answer behind a token that works once and for this long. `{vault} unwrap` opens it.", { env: "VAULT_WRAP_TTL" }),
  ],
};

export const FIELD_FLAG = flag("field", "string", "Print only this field, without a line break at the end when the output goes to a file or program.");
export const FORMAT_FLAG = flag("format", "string", "How to print: table, json, yaml or pretty. `{vault} read` also knows raw.", { env: "VAULT_FORMAT", initial: "table" });
export const SNAPSHOT_FLAG = flag("snapshot-id", "string", "Read from this loaded snapshot.");

export function outputFlags(...flags: FlagSpec[]): FlagGroup {
  return { title: "Output Options", flags };
}

export function commandFlags(...flags: FlagSpec[]): FlagGroup {
  return { title: "Command Options", flags };
}

export type Format = "table" | "json" | "yaml" | "pretty" | "raw";

export interface ContextOptions {
  readonly io: Io;
  readonly flags: Flags;
  readonly program: string;
  readonly format: Format;
}

/** What a command gets to work with. */
export class Context {
  readonly io: Io;
  readonly flags: Flags;
  readonly program: string;
  readonly format: Format;
  #client: Promise<CliClient> | undefined;

  constructor(options: ContextOptions) {
    this.io = options.io;
    this.flags = options.flags;
    this.program = options.program;
    this.format = options.format;
  }

  get args(): string[] {
    return this.flags.args;
  }

  /** Checks the number of arguments. `expected` is how the message names it. */
  expect(min: number, max: number, expected = String(min)): void {
    if (this.args.length < min) throw new Fail(`Not enough arguments (expected ${expected}, got ${this.args.length})`, 1);
    if (this.args.length > max) throw new Fail(`Too many arguments (expected ${expected}, got ${this.args.length})`, 1);
  }

  client(): Promise<CliClient> {
    this.#client ??= (async () => {
      const { readToken } = await import("./token-helper.ts");
      const token = this.io.env["VAULT_TOKEN"] || (await readToken(this.io.env));
      return CliClient.create({ flags: this.flags, env: this.io.env, token, out: this.io.out, program: this.program });
    })();
    return this.#client;
  }

  async close(): Promise<void> {
    await (await this.#client?.catch(() => undefined))?.close();
  }

  /** Runs a call and puts `what` before the text of a failure. Warnings of a refused call are shown as well. */
  async attempt<T>(what: string, work: Promise<T>, code = 2): Promise<T> {
    try {
      return await work;
    } catch (error) {
      if (error instanceof Fail || error instanceof Exit) throw error;
      this.error(what === "" ? reason(error) : `${what}: ${reason(error)}`);
      if (error instanceof ApiError && error.status === 404) this.warnings(error.secret?.warnings);
      throw new Exit(code);
    }
  }

  print(text: string): void {
    this.io.out(`${text}\n`);
  }

  #paint(text: string, color: number): string {
    const plain = !this.io.stderrIsTty || this.format !== "table" || this.io.env["NO_COLOR"] || this.io.env["VAULT_CLI_NO_COLOR"];
    return plain ? `${text}\n` : `\x1b[${color}m${text}\x1b[0m\n`;
  }

  error(text: string): void {
    this.io.err(this.#paint(text, 91));
  }

  warn(text: string): void {
    this.io.err(this.#paint(text, 93));
  }

  warnings(list: readonly string[] | null | undefined): void {
    if (list?.length) this.warn(warningText(list));
  }
}

function warningText(list: readonly string[]): string {
  return `WARNING! The following warnings were returned from Vault:\n\n${list.map((text) => wrap(`* ${text.trim().replace(/\s/g, " ")}`, 78, "  ")).join("\n\n")}\n`;
}
