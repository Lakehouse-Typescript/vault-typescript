import { Context, HTTP_FLAGS, isGroup, type Command, type CommandGroup, type Entry, type Format, type Node } from "./command.ts";
import { Exit, Fail, reason } from "./fail.ts";
import { Flags, type FlagGroup } from "./flags.ts";
import type { Io } from "./io.ts";
import { wrap } from "./table.ts";
import { COMMON, OTHER } from "./tree.ts";

const FORMATS: Record<string, Format> = { table: "table", json: "json", yaml: "yaml", yml: "yaml", pretty: "pretty", raw: "raw" };

/** The format wins wherever it stands, also after the arguments. */
function findFormat(args: readonly string[], env: Io["env"]): Format {
  let name = env["VAULT_FORMAT"] || "table";
  for (const [i, arg] of args.entries()) {
    const found = /^--?format(?:=(.*))?$/s.exec(arg);
    if (found) name = found[1] ?? args[i + 1] ?? "";
  }
  const format = FORMATS[name.toLowerCase()];
  if (!format) throw new Fail(`Invalid output format: ${name}`, 1);
  return format;
}

function commandList(commands: Readonly<Record<string, Entry>>, sort = true): string {
  const names = Object.keys(commands).filter((name) => commands[name]!.synopsis !== "");
  const width = Math.max(...names.map((name) => name.length));
  return (sort ? names.sort() : names).map((name) => `    ${name.padEnd(width)}    ${commands[name]!.synopsis}`).join("\n");
}

function rootHelp(program: string): string {
  return `Usage: ${program} <command> [args]\n\nCommon commands:\n${commandList(COMMON, false)}\n\nOther commands:\n${commandList(OTHER)}\n\nGlobal options:\n    -h, --help       Show this help\n    -v, --version    Print the installed version\n\nExample:\n    ${program} status -format=json`;
}

function groupHelp(program: string, path: readonly string[], group: CommandGroup): string {
  return `Usage: ${program} ${path.join(" ")} <subcommand> [options] [args]\n\n${aboutText(group.about, program)}\n\nSubcommands:\n${commandList(group.commands)}`;
}

/** Paragraphs are filled, indented lines are examples and stay. */
function aboutText(text: string, program: string): string {
  return text.trim().replaceAll("{vault}", program).replace(/^(\S.*)\n(?=\S)/gm, "$1 ").split("\n").map((line) => (/^\s/.test(line) ? `  ${line}` : wrap(line, 78, "  "))).join("\n");
}

async function commandHelp(program: string, path: readonly string[], command: Command): Promise<string> {
  const { describeFlags } = await import("./flags.ts");
  const flags = describeFlags(flagGroups(command)).replaceAll("{vault}", program);
  const usage = command.usage.replaceAll("{vault}", program);
  return [`Usage: ${program} ${path.join(" ")}${usage === "" ? "" : ` ${usage}`}`, aboutText(command.about, program), flags, aboutText(command.more ?? "", program)].filter((part) => part !== "").join("\n\n");
}

function flagGroups(command: Command): FlagGroup[] {
  return [...(command.local ? [] : [HTTP_FLAGS]), ...(command.flags ?? [])];
}

interface Found { path: string[]; node: Node | undefined; rest: string[] }

/** Follows the words of a command as far as they name something. */
async function find(args: readonly string[]): Promise<Found> {
  const path: string[] = [];
  let commands: Readonly<Record<string, Entry>> = { ...COMMON, ...OTHER };
  let node: Node | undefined;
  for (const [i, word] of args.entries()) {
    if (!Object.hasOwn(commands, word)) return { path, node, rest: args.slice(i) };
    node = await commands[word]!.load();
    path.push(word);
    if (!isGroup(node)) return { path, node, rest: args.slice(i + 1) };
    commands = node.commands;
  }
  return { path, node, rest: [] };
}

/** Says when something that looks like a flag comes too late to be one. */
function lateFlags(context: Context): void {
  const late = context.args.filter((arg) => arg.startsWith("-") && arg !== "-" && !/^--?(?:format|output-curl-string|output-policy)/.test(arg));
  if (late.length > 0) context.warn(`Command flags must be provided before positional arguments. The following arguments will not be parsed as flags: [${late.join(",")}]`);
}

/** Runs one command line and gives its exit code. */
export async function run(args: readonly string[], io: Io, program = "vault"): Promise<number> {
  const end = args.indexOf("--");
  const before = end < 0 ? args : args.slice(0, end);
  const help = before.some((arg) => /^--?(?:h|help)$/.test(arg) && arg !== "--h");
  if (/^(?:-v|--?version|version)$/.test(before[0] ?? "") && !help) {
    const { versionText } = await import("./version.ts");
    io.out(`${versionText()}\n`);
    return 0;
  }
  const { path, node, rest } = await find(args.filter((arg) => !(help && /^--?(?:h|help)$/.test(arg))));
  if (!node && !help && args[0]?.startsWith("-")) {
    const command = await find(args.slice(args.findIndex((arg) => !arg.startsWith("-"))));
    if (command.node) {
      io.err("Invalid flags before the subcommand. If these flags are for\nthe subcommand, please put them after the subcommand.\n\n");
      io.err(`${isGroup(command.node) ? groupHelp(program, command.path, command.node) : await commandHelp(program, command.path, command.node)}\n`);
      return 1;
    }
    if (args.length === 1) {
      io.err(`Unknown option ${args[0].split("=")[0]}. Run ${program} --help for usage.\n`);
      return 127;
    }
  }
  if (!node) {
    (help ? io.out : io.err)(`${rootHelp(program)}\n`);
    return help ? 0 : 127;
  }
  if (isGroup(node)) {
    (help ? io.out : io.err)(`${groupHelp(program, path, node)}\n`);
    return help ? 0 : 1;
  }
  if (help) {
    io.out(`${await commandHelp(program, path, node)}\n`);
    return 0;
  }
  return runCommand(node, rest, io, program);
}

async function runCommand(command: Command, args: readonly string[], io: Io, program: string): Promise<number> {
  const code = await execute(command, args, io, program);
  if (code !== 0 && args.some((arg) => /^--?output-curl-string$/.test(arg))) io.err("Unable to generate cURL string from command\n");
  else if (code !== 0 && args.some((arg) => /^--?output-policy$/.test(arg))) io.err("Unable to generate policy from command\n");
  return code;
}

async function execute(command: Command, args: readonly string[], io: Io, program: string): Promise<number> {
  const flags = new Flags(flagGroups(command), io.env);
  let context = new Context({ io, flags, program, format: "table" });
  try {
    context = new Context({ io, flags, program, format: findFormat(args, io.env) });
    try {
      flags.parse(args);
    } finally {
      if (!command.passArguments) lateFlags(context);
    }
    if (context.format === "raw" && !command.raw) throw new Fail("This command does not support the -format=raw option.", 1);
    return (await command.run(context)) ?? 0;
  } catch (error) {
    if (error instanceof Exit) return error.code;
    if (!(error instanceof Error)) throw error;
    context.error(io.env["VAULT_TS_DEBUG"] ? (error.stack ?? reason(error)) : reason(error));
    return error instanceof Fail ? error.code : 2;
  } finally {
    await context.close();
  }
}
