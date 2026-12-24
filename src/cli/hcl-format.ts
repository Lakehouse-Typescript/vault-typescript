import { HclError } from "../util/hcl.ts";

type Kind = "word" | "string" | "heredoc" | "comment" | "{" | "}" | "[" | "]" | "=" | "," | "eof";
interface Token {
  readonly kind: Kind;
  readonly text: string;
  readonly line: number;
  readonly column: number;
  /** Line of the last character. */
  readonly end: number;
}

/** Comments on lines that follow each other. */
interface Remark {
  readonly text: string[];
  readonly line: number;
  end: number;
}
interface Item {
  readonly keys: string[];
  readonly assigned: boolean;
  readonly value: Value;
  readonly line: number;
  readonly end: number;
  readonly above: string[];
  beside: string;
}
interface Element {
  readonly value: Value;
  readonly above: string[];
  beside: string;
}
type Value =
  | { readonly kind: "literal"; readonly text: string }
  | { readonly kind: "list"; readonly elements: Element[]; readonly rest: string[]; readonly long: boolean }
  | { readonly kind: "object"; readonly body: Body };
type Body = ({ readonly item: Item } | { readonly remark: Remark })[];

const NAMES: Partial<Record<Kind, string>> = { "{": "LBRACE", "}": "RBRACE", "[": "LBRACK", "]": "RBRACK", "=": "ASSIGN", ",": "COMMA", eof: "EOF", word: "IDENT", string: "STRING", heredoc: "HEREDOC" };
const TOKEN = /[ \t\r\n\ufeff]+|(#[^\n]*|\/\/[^\n]*|\/\*[\s\S]*?\*\/)|(<<-?([\w.]+)[ \t]*\n[\s\S]*?\n?[ \t]*\3(?=\n|$))|("(?:\\[\s\S]|\$\{(?:[^{}"]|"[^"]*")*\}|[^"\\\n])*")|([{}[\]=,])|([\p{L}\p{N}_.+-][\p{L}\p{N}_.+-]*)/uy;

function tokens(source: string): Token[] {
  const found: Token[] = [];
  let line = 1;
  let lineStart = 0;
  TOKEN.lastIndex = 0;
  for (let at = 0; at < source.length; at = TOKEN.lastIndex) {
    const match = TOKEN.exec(source);
    const column = at - lineStart + 1;
    if (!match) throw new HclError(line, column, `illegal character`);
    const [text, comment, heredoc, , string, sign, word] = match;
    const breaks = text.split("\n").length - 1;
    const kind: Kind | undefined = comment ? "comment" : heredoc ? "heredoc" : string ? "string" : sign ? (sign as Kind) : word ? "word" : undefined;
    if (kind) found.push({ kind, text: text.trimEnd(), line, column, end: line + breaks });
    line += breaks;
    if (breaks > 0) lineStart = at + text.lastIndexOf("\n") + 1;
  }
  found.push({ kind: "eof", text: "", line, column: source.length - lineStart + 1, end: line });
  return found;
}

const MAX_DEPTH = 100;

class Reader {
  readonly #tokens: Token[];
  #at = 0;
  #depth = 0;

  constructor(source: string) {
    this.#tokens = tokens(source);
  }

  get #next(): Token {
    return this.#tokens[this.#at]!;
  }

  #fail(expected: string): never {
    const { line, column, kind } = this.#next;
    throw new HclError(line, column, `expected: ${expected} got: ${NAMES[kind] ?? kind}`);
  }

  /** The comment that stands behind something on the same line. */
  #beside(line: number): string {
    const next = this.#next;
    if (next.kind !== "comment" || next.line !== line) return "";
    this.#at++;
    return next.text;
  }

  #remarks(): Remark[] {
    const found: Remark[] = [];
    for (; this.#next.kind === "comment"; this.#at++) {
      const { text, line, end } = this.#next;
      const last = found.at(-1);
      if (last && last.end + 1 === line) {
        last.text.push(text);
        last.end = end;
      } else found.push({ text: [text], line, end });
    }
    return found;
  }

  body(until: "}" | "eof"): Body {
    if (++this.#depth > MAX_DEPTH) throw new HclError(this.#next.line, this.#next.column, "too many levels");
    const body: Body = [];
    for (;;) {
      const remarks = this.#remarks();
      const above = remarks.length > 0 && remarks.at(-1)!.end + 1 === this.#next.line && this.#next.kind !== until && this.#next.kind !== "eof" ? remarks.pop()!.text : [];
      body.push(...remarks.map((remark) => ({ remark })));
      if (this.#next.kind === until) break;
      const item = this.#item(above);
      if (this.#next.kind === ",") {
        if (until === "eof") this.#fail("IDENT | STRING");
        this.#at++;
      }
      item.beside = this.#beside(item.end);
      body.push({ item });
    }
    this.#depth--;
    return body;
  }

  #item(above: string[]): Item {
    const { line } = this.#next;
    const keys: string[] = [];
    while (this.#next.kind === "word" || this.#next.kind === "string") {
      keys.push(this.#next.text);
      this.#at++;
    }
    if (keys.length === 0) this.#fail("IDENT | STRING");
    const assigned = this.#next.kind === "=";
    if (assigned) this.#at++;
    else if (this.#next.kind !== "{") this.#fail("ASSIGN | LBRACE");
    const value = this.#value();
    return { keys, assigned, value, line, end: this.#tokens[this.#at - 1]!.end, above, beside: "" };
  }

  #value(): Value {
    const { kind, text, line } = this.#next;
    this.#at++;
    if (kind === "word" || kind === "string" || kind === "heredoc") return { kind: "literal", text };
    if (kind === "{") {
      const body = this.body("}");
      this.#at++;
      return { kind: "object", body };
    }
    if (kind === "[") return this.#list(line);
    this.#at--;
    return this.#fail("value");
  }

  #list(line: number): Value {
    const elements: Element[] = [];
    let long = false;
    for (;;) {
      const above = this.#remarks().flatMap((remark) => remark.text);
      if (this.#next.kind === "]") {
        this.#at++;
        return { kind: "list", elements, rest: above, long };
      }
      long ||= this.#next.line !== line;
      const element: Element = { value: this.#value(), above, beside: "" };
      const { end } = this.#tokens[this.#at - 1]!;
      element.beside = this.#beside(end);
      if (this.#next.kind === ",") {
        this.#at++;
        element.beside ||= this.#beside(end);
      } else if (!["]", "comment"].includes(this.#next.kind)) this.#fail("COMMA | RBRACK");
      elements.push(element);
    }
  }
}

function indented(text: string): string {
  return `  ${text}`;
}

/** Lines of a value. The first one goes behind the key. */
function valueLines(value: Value): string[] {
  if (value.kind === "literal") return [value.text];
  if (value.kind === "object") {
    const lines = bodyLines(value.body, true);
    return lines.length === 0 ? ["{}"] : ["{", ...lines.map((line) => (line === "" ? "" : indented(line))), "}"];
  }
  const { elements, rest, long } = value;
  if (elements.length === 0 && rest.length === 0) return ["[]"];
  const spread = rest.length > 0 || (long && elements.length > 0) || elements.some((element) => element.value.kind !== "literal" || element.above.length > 0 || element.beside !== "");
  if (!spread) return [`[${elements.map((element) => valueLines(element.value)[0]).join(", ")}]`];
  const lines = elements.flatMap(({ value: inner, above, beside }, i) => {
    const text = valueLines(inner);
    text[text.length - 1] += `,${beside === "" ? "" : ` ${beside}`}`;
    const gap = i > 0 && (above.length > 0 || elements[i - 1]!.above.length > 0) ? [""] : [];
    return [...gap, ...above, ...text];
  });
  return ["[", ...[...lines, ...(rest.length > 0 && elements.length > 0 ? [""] : []), ...rest].map((line) => (line === "" ? "" : indented(line))), "]"];
}

/** Items on lines that follow each other line up their "=". */
function run(body: Body, from: number): Item[] {
  const found: Item[] = [];
  for (let i = from; i < body.length; i++) {
    const entry = body[i]!;
    if (!("item" in entry) || entry.item.keys.length > 1 || entry.item.line !== entry.item.end || valueLines(entry.item.value).length > 1) break;
    const last = found.at(-1);
    if (last && (last.line + 1 !== entry.item.line || entry.item.above.length > 0)) break;
    found.push(entry.item);
  }
  return found;
}

function bodyLines(body: Body, inner: boolean): string[] {
  const groups: string[][] = [];
  for (let i = 0; i < body.length;) {
    const entry = body[i]!;
    if ("remark" in entry) {
      groups.push(entry.remark.text);
      i++;
      continue;
    }
    const items = inner ? run(body, i) : [];
    if (items.length > 1) {
      const keyWidth = Math.max(...items.map((item) => item.keys[0]!.length));
      const values = items.map((item) => valueLines(item.value)[0]!);
      const valueWidth = Math.max(...values.map((value) => value.length));
      groups.push([...items[0]!.above, ...items.map((item, n) => `${item.keys[0]!.padEnd(keyWidth)} = ${item.beside === "" ? values[n]! : `${values[n]!.padEnd(valueWidth)} ${item.beside}`}`)]);
      i += items.length;
      continue;
    }
    const { keys, assigned, value, above, beside } = entry.item;
    const [first, ...rest] = valueLines(value);
    const lines = [`${keys.join(" ")}${assigned ? " =" : ""} ${first}`, ...rest];
    if (beside !== "") lines[lines.length - 1] += ` ${beside}`;
    groups.push([...above, ...lines]);
    i++;
  }
  return groups.flatMap((group, i) => (i === 0 ? group : ["", ...group]));
}

/** Lays out an HCL document in the usual style. Comments stay where they are. */
export function formatHcl(source: string): string {
  const body = new Reader(source.replaceAll("\r\n", "\n")).body("eof");
  const last = body.at(-1);
  return `${bodyLines(body, false).join("\n")}\n${last && "remark" in last ? "\n" : ""}`;
}
