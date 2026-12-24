import { createHash } from "node:crypto";
import { errorMessage } from "../../../util/errors.ts";
import { base62, uuid } from "../../../util/random.ts";

/**
 * Username templates: the part of the Go template language that makes sense for a single name, with the
 * functions the documentation lists. A template is parsed once and then used for every name.
 */

type Value = string | number | bigint | boolean;

type Expression =
  | { kind: "value"; value: Value; at: number; source: string }
  | { kind: "field"; name: string; at: number }
  | { kind: "call"; name: string; args: Expression[]; at: number; source: string };

type Node =
  | { kind: "text"; text: string }
  | { kind: "print"; expression: Expression }
  | { kind: "if"; condition: Expression; then: Node[]; otherwise: Node[] };

export type TemplateData = Readonly<Record<string, string>>;

/** Limits that no sensible name comes near. */
const MAX_LENGTH = 4096;
const MAX_DEPTH = 50;

class TemplateError extends Error {
  override readonly name = "TemplateError";
}

const parseProblem = (text: string): TemplateError => new TemplateError(`unable to parse template: template: template:1: ${text}`);

export class UsernameTemplate {
  readonly #nodes: readonly Node[];
  readonly #text: string;

  constructor(text: string) {
    if (text.length > MAX_LENGTH) throw parseProblem("the template is too long");
    this.#text = text;
    this.#nodes = new Parser(text).parse();
  }

  /** Makes a name. Throws when the template asks for something that doesn't exist. */
  render(data: TemplateData): string {
    try {
      const out = renderNodes(this.#nodes, data);
      if (out.length > MAX_LENGTH) throw new TemplateError("the result is too long");
      return out;
    } catch (error) {
      throw new TemplateError(`unable to apply template: template: template:1:${this.#place(error)}`);
    }
  }

  #place(error: unknown): string {
    if (!(error instanceof RunError)) return ` executing "template": ${errorMessage(error)}`;
    return `${error.at}: executing "template" at <${error.what || this.#text.slice(error.at, error.at + 20)}>: ${error.message}`;
  }

  /** Fields that are used without a limit on their length somewhere. */
  unbounded(): string[] {
    const found = new Set<string>();
    const visit = (node: Expression, bounded: boolean): void => {
      if (node.kind === "field" && !bounded) found.add(node.name);
      if (node.kind === "call") for (const arg of node.args) visit(arg, bounded || node.name === "truncate" || node.name === "truncate_sha256" || node.name === "sha256");
    };
    const walk = (nodes: readonly Node[]): void => {
      for (const node of nodes) {
        if (node.kind === "print") visit(node.expression, false);
        if (node.kind === "if") {
          walk(node.then);
          walk(node.otherwise);
        }
      }
    };
    walk(this.#nodes);
    return [...found];
  }
}

// ---- Parsing ----------------------------------------------------------------------------------------------------

type Token = { type: "string" | "number" | "name" | "field" | "(" | ")" | "|"; text: string; at: number; raw: string };

const TOKEN = /\s*(?:(?<string>"(?:[^"\\\n]|\\.)*"|`[^`]*`)|(?<number>[+-]?\d+(?:\.\d+)?)|(?<field>\.\w*)|(?<name>[A-Za-z_]\w*)|(?<punct>[()|]))/y;

function tokens(text: string, offset: number): Token[] {
  const out: Token[] = [];
  const end = text.trimEnd().length;
  let at = 0;
  while (at < end) {
    TOKEN.lastIndex = at;
    const match = TOKEN.exec(text);
    if (!match) {
      const char = text.slice(at).trim()[0]!;
      if (char === '"') throw parseProblem("unterminated quoted string");
      if (char === "`") throw parseProblem("unterminated raw quoted string");
      if (char === "$") throw parseProblem("variables are not supported in usernames");
      throw parseProblem(`bad character U+${char.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")} '${char}'`);
    }
    const groups = match.groups!;
    const raw = match[0].trimStart();
    const start = offset + TOKEN.lastIndex - raw.length;
    if (groups["string"] !== undefined) out.push({ type: "string", text: unquote(groups["string"]), at: start, raw });
    else if (groups["number"] !== undefined) out.push({ type: "number", text: groups["number"], at: start, raw });
    else if (groups["field"] !== undefined) out.push({ type: "field", text: groups["field"], at: start, raw });
    else if (groups["name"] !== undefined) out.push({ type: "name", text: groups["name"], at: start, raw });
    else out.push({ type: groups["punct"] as "(" | ")" | "|", text: groups["punct"]!, at: start, raw });
    at = TOKEN.lastIndex;
  }
  return out;
}

function unquote(text: string): string {
  if (text.startsWith("`")) return text.slice(1, -1);
  return text.slice(1, -1).replace(/\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|.)/g, (_all, code: string) => {
    if (code.length > 1) return String.fromCharCode(Number.parseInt(code.slice(1), 16));
    const known: Record<string, string> = { n: "\n", t: "\t", r: "\r", '"': '"', "\\": "\\", "'": "'" };
    if (known[code] === undefined) throw parseProblem("invalid syntax in a quoted string");
    return known[code];
  });
}

class Parser {
  readonly #text: string;
  #at = 0;
  #depth = 0;

  constructor(text: string) {
    this.#text = text;
  }

  parse(): Node[] {
    const { nodes, end } = this.#block();
    if (end) throw parseProblem(`unexpected {{${end}}}`);
    return nodes;
  }

  /** Reads up to the end of the text or to an `else` or `end`, which is returned as `end`. */
  #block(): { nodes: Node[]; end: string } {
    if (++this.#depth > MAX_DEPTH) throw parseProblem("the template is nested too deeply");
    const nodes: Node[] = [];
    let trimNext = false;
    for (;;) {
      const open = this.#text.indexOf("{{", this.#at);
      let text = this.#text.slice(this.#at, open < 0 ? undefined : open);
      if (trimNext) text = text.trimStart();
      if (open < 0) {
        this.#at = this.#text.length;
        if (text) nodes.push({ kind: "text", text });
        this.#depth--;
        return { nodes, end: "" };
      }
      const action = this.#action(open);
      if (action.trimBefore) text = text.trimEnd();
      if (text) nodes.push({ kind: "text", text });
      trimNext = action.trimAfter;
      if (/^\s*\/\*.*\*\/\s*$/s.test(action.body)) continue;
      const word = /^\s*(if|else|end|range|with|define|template|block|break|continue)\b/.exec(action.body)?.[1];
      if (word === "else" || word === "end") {
        this.#depth--;
        return { nodes, end: action.body.trim() };
      }
      if (word === "if") nodes.push(this.#condition(action.body.replace(/^\s*if/, ""), action.at));
      else if (word) throw parseProblem(`${word} is not supported in usernames`);
      else nodes.push({ kind: "print", expression: parsePipeline(tokens(action.body, action.at)) });
    }
  }

  #condition(text: string, at: number): Node {
    const condition = parsePipeline(tokens(text, at));
    const then = this.#block();
    if (then.end === "end") return { kind: "if", condition, then: then.nodes, otherwise: [] };
    const again = /^else\s+if\b(.*)$/s.exec(then.end);
    if (again) return { kind: "if", condition, then: then.nodes, otherwise: [this.#condition(again[1]!, this.#at)] };
    if (then.end !== "else") throw parseProblem("unexpected EOF");
    const otherwise = this.#block();
    if (otherwise.end !== "end") throw parseProblem("unexpected EOF");
    return { kind: "if", condition, then: then.nodes, otherwise: otherwise.nodes };
  }

  #action(open: number): { body: string; at: number; trimBefore: boolean; trimAfter: boolean } {
    let start = open + 2;
    const trimBefore = /^-\s/.test(this.#text.slice(start, start + 2));
    if (trimBefore) start += 1;
    // Braces inside of quotes don't end the action.
    let quote = "";
    let end = start;
    for (; end < this.#text.length; end++) {
      const char = this.#text[end]!;
      if (quote) {
        if (char === "\\" && quote === '"') end++;
        else if (char === quote) quote = "";
      } else if (char === '"' || char === "`") quote = char;
      else if (this.#text.startsWith("}}", end)) break;
    }
    if (end >= this.#text.length) {
      const body = this.#text.slice(start);
      if (!quote) tokens(body, start);
      throw parseProblem(quote ? "unterminated quoted string" : "unclosed action");
    }
    this.#at = end + 2;
    let body = this.#text.slice(start, end);
    const trimAfter = /\s-$/.test(body);
    if (trimAfter) body = body.slice(0, -1);
    return { body, at: start, trimBefore, trimAfter };
  }
}

function parsePipeline(list: Token[], nested = 0): Expression {
  if (nested > MAX_DEPTH) throw parseProblem("the template is nested too deeply");
  if (list.length === 0) throw parseProblem("missing value for command");
  let result: Expression | undefined;
  for (;;) {
    const args: Expression[] = [];
    const source: string[] = [];
    let head: Token | undefined;
    while (list.length > 0 && list[0]!.type !== "|" && list[0]!.type !== ")") {
      const token = list.shift()!;
      source.push(token.raw);
      if (args.length === 0 && !head && token.type === "name" && token.text !== "true" && token.text !== "false") {
        if (!Object.hasOwn(FUNCTIONS, token.text)) throw parseProblem(`function "${token.text}" not defined`);
        head = token;
      } else args.push(parseOperand(token, list, nested));
    }
    if (!head && args.length === 0) throw parseProblem(result ? "missing value for command" : "missing value for parenthesized pipeline");
    if (result) args.push(result);
    if (head) result = { kind: "call", name: head.text, args, at: head.at, source: source.join(" ") };
    else if (args.length === 1) result = args[0]!;
    else throw parseProblem("can't give argument to non-function");
    if (list[0]?.type !== "|") break;
    list.shift();
  }
  if (list.length > 0 && nested === 0) throw parseProblem("unexpected right paren");
  return result;
}

function parseOperand(token: Token, list: Token[], nested: number): Expression {
  switch (token.type) {
    case "string": return { kind: "value", value: token.text, at: token.at, source: token.raw };
    case "number": return { kind: "value", value: Number(token.text), at: token.at, source: token.raw };
    case "field": return { kind: "field", name: token.text.slice(1), at: token.at };
    case "name":
      if (token.text === "true" || token.text === "false") return { kind: "value", value: token.text === "true", at: token.at, source: token.raw };
      if (!Object.hasOwn(FUNCTIONS, token.text)) throw parseProblem(`function "${token.text}" not defined`);
      return { kind: "call", name: token.text, args: [], at: token.at, source: token.raw };
    case "(": {
      const inner = parsePipeline(list, nested + 1);
      if (list.shift()?.type !== ")") throw parseProblem("unclosed left paren");
      return inner;
    }
    default: throw parseProblem(`unexpected "${token.text}" in operand`);
  }
}

// ---- Running ----------------------------------------------------------------------------------------------------

class RunError extends Error {
  readonly at: number;
  readonly what: string;

  constructor(at: number, what: string, message: string) {
    super(message);
    this.at = at;
    this.what = what;
  }
}

function renderNodes(nodes: readonly Node[], data: TemplateData): string {
  let out = "";
  for (const node of nodes) {
    if (node.kind === "text") out += node.text;
    else if (node.kind === "print") out += show(run(node.expression, data));
    else out += renderNodes(truth(run(node.condition, data)) ? node.then : node.otherwise, data);
  }
  return out;
}

const show = (value: Value): string => String(value);
const truth = (value: Value): boolean => value !== "" && value !== 0 && value !== 0n && value !== false;

function run(node: Expression, data: TemplateData): Value {
  if (node.kind === "value") return node.value;
  if (node.kind === "field") {
    if (node.name === "") return `{${data.DisplayName} ${data.RoleName}}`;
    if (!Object.hasOwn(data, node.name)) throw new RunError(node.at, `.${node.name}`, `can't evaluate field ${node.name} in type dbplugin.UsernameMetadata`);
    return data[node.name]!;
  }
  const spec = FUNCTIONS[node.name]!;
  const args = node.args.map((arg) => run(arg, data));
  if (args.length < spec.min || args.length > (spec.max ?? spec.min)) throw new RunError(node.at, node.name, `wrong number of args for ${node.name}: want ${spec.max === Infinity ? `at least ${spec.min}` : spec.min} got ${args.length}`);
  const first = node.args[0];
  if (spec.counts && first?.kind === "value" && typeof first.value !== "number") throw new RunError(first.at, first.source, `expected integer; found ${first.source}`);
  try {
    const result = spec.run(args);
    if (typeof result === "string" && result.length > MAX_LENGTH) throw new Error("the result is too long");
    return result;
  } catch (error) {
    throw new RunError(node.at, node.source, `error calling ${node.name}: ${errorMessage(error)}`);
  }
}

interface FunctionSpec {
  readonly min: number;
  readonly max?: number;
  /** The first argument is a length. */
  readonly counts?: boolean;
  readonly run: (args: readonly Value[]) => Value;
}

/** A length above `least`, but not so long that it would only waste memory. */
const count = (value: Value, least: number): number => {
  const number = Number(value);
  if (typeof value !== "number" || !Number.isInteger(number)) throw new Error(`wrong type for value; expected int; got ${typeof value}`);
  if (number <= least) throw new Error(`max length must be > ${least} but was ${number}`);
  if (number > MAX_LENGTH) throw new Error("length is too large");
  return number;
};

const compare = (test: (order: number) => boolean) => (args: readonly Value[]): Value => {
  const [a, b] = args as [Value, Value];
  if (typeof a !== typeof b) throw new Error("incompatible types for comparison");
  return test(a < b ? -1 : a > b ? 1 : 0);
};

/** Cuts by characters, not by bytes or half surrogates. */
const cut = (text: string, length: number): string => [...text].slice(0, length).join("");

const FUNCTIONS: Readonly<Record<string, FunctionSpec>> = {
  lowercase: { min: 1, run: ([text]) => show(text!).toLowerCase() },
  uppercase: { min: 1, run: ([text]) => show(text!).toUpperCase() },
  replace: { min: 3, run: ([find, by, text]) => show(text!).replaceAll(show(find!), () => show(by!)) },
  truncate: { min: 2, counts: true, run: ([length, text]) => cut(show(text!), count(length!, 0)) },
  truncate_sha256: {
    min: 2, counts: true,
    run: ([length, text]) => {
      const max = count(length!, 8);
      const chars = [...show(text!)];
      if (chars.length <= max) return show(text!);
      return chars.slice(0, max - 8).join("") + createHash("sha256").update(chars.slice(max - 8).join("")).digest("hex").slice(0, 8);
    },
  },
  random: { min: 1, counts: true, run: ([length]) => base62(count(length!, -1)) },
  timestamp: { min: 1, run: ([layout]) => goTime(new Date(), show(layout!)) },
  unix_time: { min: 0, run: () => String(Math.floor(Date.now() / 1000)) },
  unix_time_millis: { min: 0, run: () => String(Date.now()) },
  uuid: { min: 0, run: () => uuid() },
  base64: { min: 1, run: ([text]) => Buffer.from(show(text!)).toString("base64") },
  sha256: { min: 1, run: ([text]) => createHash("sha256").update(show(text!)).digest("hex") },
  printf: { min: 1, max: Infinity, run: ([format, ...args]) => goPrintf(show(format!), args) },
  print: { min: 0, max: Infinity, run: (args) => args.map((arg, i) => (i > 0 && typeof arg !== "string" && typeof args[i - 1] !== "string" ? " " : "") + show(arg)).join("") },
  println: { min: 0, max: Infinity, run: (args) => `${args.map(show).join(" ")}\n` },
  len: { min: 1, run: ([text]) => Buffer.byteLength(show(text!)) },
  slice: { min: 1, max: 3, run: ([text, from, to]) => Buffer.from(show(text!)).subarray(Number(from ?? 0), to === undefined ? undefined : Number(to)).toString() },
  eq: { min: 2, max: Infinity, run: ([first, ...others]) => others.some((other) => other === first) },
  ne: { min: 2, run: ([a, b]) => a !== b },
  lt: { min: 2, run: compare((order) => order < 0) },
  le: { min: 2, run: compare((order) => order <= 0) },
  gt: { min: 2, run: compare((order) => order > 0) },
  ge: { min: 2, run: compare((order) => order >= 0) },
  and: { min: 1, max: Infinity, run: (args) => args.find((arg) => !truth(arg)) ?? args.at(-1)! },
  or: { min: 1, max: Infinity, run: (args) => args.find(truth) ?? args.at(-1)! },
  not: { min: 1, run: ([value]) => !truth(value!) },
};

const typeName = (value: Value): string => typeof value === "string" ? "string" : typeof value === "boolean" ? "bool" : Number.isInteger(value) ? "int" : "float64";

/** The verbs of Go's Printf that suit names. */
function goPrintf(format: string, args: readonly Value[]): string {
  let next = 0;
  const out = format.replace(/%([-+# 0]*)(\d{0,3})(?:\.(\d{1,3}))?([a-zA-Z%])/g, (_all, flags: string, width: string, precision: string | undefined, verb: string) => {
    if (verb === "%") return "%";
    if (next >= args.length) return `%!${verb}(MISSING)`;
    const value = args[next++]!;
    let text: string;
    switch (verb) {
      case "s": case "v":
        if (verb === "s" && typeof value !== "string") return `%!s(${typeName(value)}=${show(value)})`;
        text = precision === undefined ? show(value) : cut(show(value), Number(precision));
        break;
      case "d":
        if (typeof value !== "number") return `%!d(${typeName(value)}=${show(value)})`;
        text = show(value);
        break;
      case "q": text = JSON.stringify(show(value)); break;
      case "x": text = typeof value === "number" ? value.toString(16) : Buffer.from(show(value)).toString("hex"); break;
      case "X": text = (typeof value === "number" ? value.toString(16) : Buffer.from(show(value)).toString("hex")).toUpperCase(); break;
      case "t":
        if (typeof value !== "boolean") return `%!t(${typeName(value)}=${show(value)})`;
        text = show(value);
        break;
      default: return `%!${verb}(${typeName(value)}=${show(value)})`;
    }
    const size = Number(width || 0);
    if (flags.includes("-")) return text.padEnd(size);
    return text.padStart(size, flags.includes("0") && verb !== "s" && verb !== "v" ? "0" : " ");
  });
  const extra = args.slice(next);
  return extra.length > 0 ? `${out}%!(EXTRA ${extra.map((value) => `${typeName(value)}=${show(value)}`).join(", ")})` : out;
}

const MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
const DAYS = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];

/** Formats a time in UTC by a layout in the style of Go, which spells out Mon Jan 2 15:04:05 2006. */
export function goTime(time: Date, layout: string): string {
  const two = (value: number): string => String(value).padStart(2, "0");
  const hour12 = time.getUTCHours() % 12 || 12;
  const dayOfYear = Math.floor((time.getTime() - Date.UTC(time.getUTCFullYear(), 0, 1)) / 86_400_000) + 1;
  const parts: Record<string, () => string> = {
    January: () => MONTHS[time.getUTCMonth()]!, Jan: () => MONTHS[time.getUTCMonth()]!.slice(0, 3),
    Monday: () => DAYS[time.getUTCDay()]!, Mon: () => DAYS[time.getUTCDay()]!.slice(0, 3), MST: () => "UTC",
    "2006": () => String(time.getUTCFullYear()), "06": () => two(time.getUTCFullYear() % 100), "01": () => two(time.getUTCMonth() + 1), "1": () => String(time.getUTCMonth() + 1),
    "002": () => String(dayOfYear).padStart(3, "0"), "02": () => two(time.getUTCDate()), _2: () => String(time.getUTCDate()).padStart(2), "2": () => String(time.getUTCDate()),
    "15": () => two(time.getUTCHours()), "03": () => two(hour12), "3": () => String(hour12), "04": () => two(time.getUTCMinutes()), "4": () => String(time.getUTCMinutes()),
    "05": () => two(time.getUTCSeconds()), "5": () => String(time.getUTCSeconds()), PM: () => time.getUTCHours() < 12 ? "AM" : "PM", pm: () => time.getUTCHours() < 12 ? "am" : "pm",
    "-070000": () => "+000000", "-07:00:00": () => "+00:00:00", "-0700": () => "+0000", "-07:00": () => "+00:00", "-07": () => "+00", Z070000: () => "Z", "Z07:00:00": () => "Z", Z0700: () => "Z", "Z07:00": () => "Z", Z07: () => "Z",
  };
  return layout.replace(/January|Jan|Monday|Mon|MST|-07:00:00|-070000|-07:00|-0700|-07|Z07:00:00|Z070000|Z07:00|Z0700|Z07|2006|002|0[1-6]|_2|15|PM|pm|[1-5]|[.,](?:0+|9+)(?!\d)/g, (part) => {
    const known = parts[part];
    if (known) return known();
    const digits = String(time.getUTCMilliseconds()).padStart(3, "0").padEnd(9, "0").slice(0, part.length - 1);
    if (part[1] === "0") return part[0]! + digits;
    const short = digits.replace(/0+$/, "");
    return short ? part[0]! + short : "";
  });
}
