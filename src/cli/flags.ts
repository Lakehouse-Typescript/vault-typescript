import { parseTimeNs, readDuration } from "../util/duration.ts";
import { Fail } from "./fail.ts";
import { durationText, quote } from "./values.ts";
import { wrap } from "./table.ts";

/** "maybe" is a yes or no that can also be left open, "list" and "pairs" may be given more than once. */
export type FlagKind = "string" | "bool" | "maybe" | "int" | "uint" | "duration" | "time" | "list" | "pairs";

export interface FlagSpec {
  readonly name: string;
  readonly kind: FlagKind;
  readonly help: string;
  /** Environment variable that gives the value when the flag is missing. */
  readonly env?: string | undefined;
  /** Value without flag and variable, as text. */
  readonly initial?: string | undefined;
  /** Other names, not shown in the help. */
  readonly aliases?: readonly string[] | undefined;
  /** Shown between < and > in the help. */
  readonly hint?: string | undefined;
  /** For lists: a comma does not split. */
  readonly whole?: boolean | undefined;
  readonly hidden?: boolean | undefined;
}

export interface FlagGroup {
  readonly title: string;
  readonly flags: readonly FlagSpec[];
}

export function flag(name: string, kind: FlagKind, help: string, more: Omit<FlagSpec, "name" | "kind" | "help"> = {}): FlagSpec {
  return { name, kind, help, ...more };
}

type FlagValue = string | boolean | number | bigint | string[] | Record<string, string>;

const TRUE = /^(?:1|t|T|TRUE|true|True)$/;
const FALSE = /^(?:0|f|F|FALSE|false|False)$/;

export function parseBool(text: string): boolean | undefined {
  return TRUE.test(text) ? true : FALSE.test(text) ? false : undefined;
}

function convert(spec: FlagSpec, text: string, before: FlagValue | undefined): FlagValue {
  const refuse = (reason: string): never => {
    throw new Fail(`invalid value ${quote(text)} for flag -${spec.name}: ${reason}`, 1);
  };
  switch (spec.kind) {
    case "string": return text;
    case "bool":
    case "maybe": {
      const value = parseBool(text);
      if (value === undefined) throw new Fail(`invalid boolean value ${quote(text)} for -${spec.name}: strconv.ParseBool: parsing ${quote(text)}: invalid syntax`, 1);
      return value;
    }
    case "int":
    case "uint": {
      const name = spec.kind === "int" ? "ParseInt" : "ParseUint";
      if (!(spec.kind === "int" ? /^[+-]?\d+$/ : /^\d+$/).test(text)) return refuse(`strconv.${name}: parsing ${quote(text)}: invalid syntax`);
      const value = BigInt(text);
      if (spec.kind === "int" ? value !== BigInt.asIntN(64, value) : value !== BigInt.asUintN(64, value)) return refuse(`strconv.${name}: parsing ${quote(text)}: value out of range`);
      return Number(value);
    }
    case "duration": {
      const value = readDuration(text);
      return typeof value === "string" ? refuse(value) : value;
    }
    case "time": {
      if (/^\d+$/.test(text)) return new Date(Number(text) * 1000).toISOString().replace(".000Z", "Z");
      if (/^\d{4}-\d\d(?:-\d\d)?$/.test(text) && !Number.isNaN(Date.parse(text))) return new Date(Date.parse(text)).toISOString().replace(".000Z", "Z");
      return parseTimeNs(text) === undefined ? refuse("Could not parse as absolute time.") : text;
    }
    case "list": return [...((before as string[] | undefined) ?? []), ...(spec.whole ? [text] : text.split(",").map((part) => part.trim()))];
    case "pairs": {
      const at = text.indexOf("=");
      if (at < 0) return refuse(`missing = in KV pair: ${quote(text)}`);
      return { ...(before as Record<string, string> | undefined), [text.slice(0, at)]: text.slice(at + 1) };
    }
  }
}

/** The flags of one call. Reading a flag that the command does not declare is a mistake in the command. */
export class Flags {
  readonly #specs = new Map<string, FlagSpec>();
  readonly #values = new Map<string, FlagValue>();
  readonly #given = new Set<string>();
  /** Arguments after the flags. */
  args: string[] = [];
  /** Everything that `parse` got. */
  words: readonly string[] = [];

  constructor(groups: readonly FlagGroup[], env: Readonly<Record<string, string | undefined>>) {
    for (const spec of groups.flatMap((group) => group.flags)) {
      for (const name of [spec.name, ...(spec.aliases ?? [])]) this.#specs.set(name, spec);
      const fromEnv = spec.env === undefined ? undefined : env[spec.env];
      if (spec.initial !== undefined) this.#values.set(spec.name, convert(spec, spec.initial, undefined));
      if (fromEnv) {
        try {
          this.#values.set(spec.name, convert(spec, fromEnv, undefined));
        } catch { /* A variable with a wrong value counts as missing. */ }
      }
    }
  }

  /** Reads flags up to the first argument that is none. */
  parse(args: readonly string[]): void {
    this.words = args;
    this.args = [...args];
    while (this.args.length > 0) {
      const word = this.args[0]!;
      if (word.length < 2 || !word.startsWith("-")) return;
      if (word === "--") {
        this.args.shift();
        return;
      }
      const body = word.slice(word.startsWith("--") ? 2 : 1);
      if (/^(?:[-=]|$)/.test(body)) throw new Fail(`bad flag syntax: ${word}`, 1);
      this.args.shift();
      const at = body.indexOf("=", 1);
      const name = at < 0 ? body : body.slice(0, at);
      const spec = this.#specs.get(name);
      if (!spec) throw new Fail(`flag provided but not defined: -${name}`, 1);
      let value = at < 0 ? undefined : body.slice(at + 1);
      if (value === undefined && (spec.kind === "bool" || spec.kind === "maybe")) value = "true";
      if (value === undefined) {
        if (this.args.length === 0) throw new Fail(`flag needs an argument: -${name}`, 1);
        value = this.args.shift()!;
      }
      this.#values.set(spec.name, convert(name === spec.name ? spec : { ...spec, name }, value, this.#given.has(spec.name) ? this.#values.get(spec.name) : undefined));
      this.#given.add(spec.name);
    }
  }

  #get(name: string): FlagValue | undefined {
    if (!this.#specs.has(name)) throw new Error(`the flag -${name} is not declared`);
    return this.#values.get(name);
  }

  declares(name: string): boolean {
    return this.#specs.has(name);
  }

  /** True when the flag was on the command line. */
  given(name: string): boolean {
    return this.#given.has(name);
  }

  string(name: string): string {
    return (this.#get(name) as string | undefined) ?? "";
  }

  bool(name: string): boolean {
    return this.#get(name) === true;
  }

  maybe(name: string): boolean | undefined {
    return this.#get(name) as boolean | undefined;
  }

  number(name: string): number | undefined {
    return this.#get(name) as number | undefined;
  }

  /** Nanoseconds. */
  duration(name: string): bigint | undefined {
    return this.#get(name) as bigint | undefined;
  }

  list(name: string): string[] {
    return (this.#get(name) as string[] | undefined) ?? [];
  }

  pairs(name: string): Record<string, string> {
    return (this.#get(name) as Record<string, string> | undefined) ?? {};
  }
}

const HINTS: Partial<Record<FlagKind, string>> = { string: "string", maybe: "*bool", int: "int", uint: "uint", duration: "duration", time: "time", list: "string", pairs: "key=value" };

function describeFlag(spec: FlagSpec): string {
  const hint = spec.hint ?? HINTS[spec.kind];
  const initial = spec.kind === "duration" && spec.initial !== undefined ? durationText(readDuration(spec.initial) as bigint) : spec.kind === "bool" ? spec.initial ?? "false" : spec.initial;
  const text = [
    spec.help,
    ...(initial ? [`The default is ${initial}.`] : []),
    ...(spec.env ? [`The environment variable ${spec.env} does the same.`] : []),
    ...(spec.kind === "list" || spec.kind === "pairs" ? ["Can be given several times."] : []),
    ...(spec.aliases?.length ? [`Short form: ${spec.aliases.map((name) => `-${name}`).join(", ")}.`] : []),
  ].join(" ");
  return `  -${spec.name}${hint === undefined ? "" : `=<${hint}>`}\n${wrap(text, 78, "      ")}`;
}

/** The part of the help that lists flags. */
export function describeFlags(groups: readonly FlagGroup[]): string {
  return groups.map((group) => {
    const flags = group.flags.filter((spec) => !spec.hidden).sort((a, b) => (a.name < b.name ? -1 : 1));
    return flags.length === 0 ? "" : `${group.title}:\n\n${flags.map(describeFlag).join("\n\n")}`;
  }).filter((text) => text !== "").join("\n\n");
}
