/** Reader for HCL version 1, the format of policies and server configuration. JSON input works as well. */

export interface HclKey {
  readonly text: string;
  readonly line: number;
  readonly column: number;
}

export interface HclItem {
  readonly keys: readonly HclKey[];
  readonly value: HclValue;
}

export type HclValue =
  | { readonly kind: "string"; readonly value: string; readonly line: number; readonly column: number }
  | { readonly kind: "number"; readonly value: number; readonly text: string; readonly line: number; readonly column: number }
  | { readonly kind: "bool"; readonly value: boolean; readonly line: number; readonly column: number }
  | { readonly kind: "list"; readonly items: readonly HclValue[]; readonly line: number; readonly column: number }
  | { readonly kind: "object"; readonly items: readonly HclItem[]; readonly line: number; readonly column: number };

export type HclObject = Extract<HclValue, { kind: "object" }>;

export class HclError extends Error {
  readonly line: number;
  readonly column: number;
  constructor(line: number, column: number, message: string) {
    super(`At ${line}:${column}: ${message}`);
    this.name = "HclError";
    this.line = line;
    this.column = column;
  }
}

type TokenKind = "ident" | "string" | "number" | "bool" | "{" | "}" | "[" | "]" | "=" | "," | ":" | "-" | "+" | "eof";
interface Token { kind: TokenKind; text: string; line: number; column: number; raw: string }

const NAMES: Record<string, string> = { "{": "LBRACE", "}": "RBRACE", "[": "LBRACK", "]": "RBRACK", "=": "ASSIGN", ",": "COMMA", ":": "COLON", "-": "SUB", "+": "ADD", eof: "EOF", ident: "IDENT", string: "STRING", number: "NUMBER", bool: "BOOL" };
const nameOf = (token: Token): string => (token.kind === "number" && /[.eE]/.test(token.text) && !/^-?0x/i.test(token.text) ? "FLOAT" : NAMES[token.kind]!);
const ESCAPES: Record<string, string> = { n: "\n", t: "\t", r: "\r", a: "\x07", b: "\b", f: "\f", v: "\v", "\\": "\\", '"': '"', "/": "/" };

class Scanner {
  readonly #text: string;
  readonly #json: boolean;
  #at = 0;
  #line = 1;
  #column = 1;
  /** How far behind the text the end is reported. It depends on the last token. */
  #tail = 0;

  constructor(text: string, json: boolean) {
    this.#text = text;
    this.#json = json;
  }

  #step(): string {
    const char = this.#text[this.#at++]!;
    if (char === "\n") {
      this.#line++;
      this.#column = 1;
    } else this.#column++;
    return char;
  }

  #skip(): void {
    while (this.#at < this.#text.length) {
      const char = this.#text[this.#at]!;
      if (/\s/.test(char)) this.#step();
      else if (!this.#json && (char === "#" || this.#text.startsWith("//", this.#at))) {
        while (this.#at < this.#text.length && this.#text[this.#at] !== "\n") this.#step();
      } else if (!this.#json && this.#text.startsWith("/*", this.#at)) {
        const end = this.#text.indexOf("*/", this.#at + 2);
        if (end < 0) throw this.#atEnd("comment not terminated");
        while (this.#at < end + 2) this.#step();
      } else return;
    }
  }

  /** An error at the end of the text, for everything that is never closed. */
  #atEnd(message: string): HclError {
    while (this.#at < this.#text.length) this.#step();
    return new HclError(this.#line, this.#column, message);
  }

  next(): Token {
    const before = this.#at;
    this.#skip();
    const line = this.#line;
    const column = this.#column;
    const start = this.#at;
    const token = (kind: TokenKind, text: string): Token => ({ kind, text, line, column, raw: this.#text.slice(start, this.#at) });
    if (this.#at >= this.#text.length) return { kind: "eof", text: "", line, column: column + (before === this.#at ? this.#tail : 0), raw: "" };
    this.#tail = 0;
    const char = this.#text[this.#at]!;
    if ("{}[]=,".includes(char) || (this.#json && char === ":")) {
      this.#step();
      return token(char as TokenKind, char);
    }
    if (char === '"') return token("string", this.#string());
    if (!this.#json && char === "<" && this.#text[this.#at + 1] === "<") return token("string", this.#heredoc(line, column));
    const rest = this.#text.slice(this.#at, this.#at + 400);
    const number = /^-?(?:0[xX][0-9a-fA-F]+|\d+(?:\.\d*)?(?:[eE][+-]?\d*)?|\.\d+)/.exec(rest);
    if (number) {
      for (let i = 0; i < number[0].length; i++) this.#step();
      this.#tail = 2;
      return token("number", number[0]);
    }
    if (!this.#json && (char === "-" || char === "+")) {
      this.#step();
      return token(char, char);
    }
    const ident = /^[\p{L}_][\p{L}\p{Nd}_.\-]*/u.exec(rest);
    if (ident) {
      for (let i = 0; i < ident[0].length; i++) this.#step();
      this.#tail = 1;
      return token(ident[0] === "true" || ident[0] === "false" ? "bool" : "ident", ident[0]);
    }
    if (char === "\0") throw new HclError(line, column, "unexpected null character (0x00)");
    if (char === "/" && !this.#json) throw new HclError(line, column, "expected '/' for comment");
    throw new HclError(line, column, "illegal char");
  }

  #string(): string {
    this.#step();
    let out = "";
    let depth = 0;
    for (;;) {
      if (this.#at >= this.#text.length) throw this.#atEnd("literal not terminated");
      const char = this.#step();
      if (depth === 0 && char === '"') return out;
      if (depth === 0 && char === "\n") throw this.#atEnd("literal not terminated");
      if (!this.#json && char === "$" && this.#text[this.#at] === "{") depth++, (out += char + this.#step());
      else if (depth > 0) {
        if (char === "{") depth++;
        if (char === "}") depth--;
        out += char;
      } else if (char === "\\") {
        const next = this.#step();
        if (next === "u" || next === "U" || next === "x") {
          const size = next === "u" ? 4 : next === "U" ? 8 : 2;
          const hex = this.#text.slice(this.#at, this.#at + size);
          if (!new RegExp(`^[0-9a-fA-F]{${size}}$`).test(hex)) throw this.#atEnd("literal not terminated");
          for (let i = 0; i < size; i++) this.#step();
          out += next === "U" ? String.fromCodePoint(parseInt(hex, 16)) : String.fromCharCode(parseInt(hex, 16));
        } else if (ESCAPES[next] !== undefined) out += ESCAPES[next];
        else throw this.#atEnd("literal not terminated");
      } else out += char;
    }
  }

  #heredoc(line: number, column: number): string {
    const head = /^<<(-?)([\p{L}\p{Nd}_]+)[ \t]*\r?\n/u.exec(this.#text.slice(this.#at));
    if (!head) throw new HclError(line, column, "heredoc expected a marker");
    for (let i = 0; i < head[0].length; i++) this.#step();
    const lines: string[] = [];
    for (;;) {
      if (this.#at >= this.#text.length) throw this.#atEnd("heredoc not terminated");
      let text = "";
      while (this.#at < this.#text.length && this.#text[this.#at] !== "\n") text += this.#step();
      if (text.trim() === head[2]) break;
      if (this.#at < this.#text.length) this.#step();
      lines.push(text.replace(/\r$/, ""));
    }
    if (head[1] === "-") {
      const indent = Math.min(...lines.filter((l) => l.trim() !== "").map((l) => /^[ \t]*/.exec(l)![0].length));
      return lines.map((l) => `${l.slice(Number.isFinite(indent) ? indent : 0)}\n`).join("");
    }
    return lines.map((l) => `${l}\n`).join("");
  }
}

class Parser {
  readonly #scanner: Scanner;
  #token: Token;

  constructor(text: string, json: boolean) {
    this.#scanner = new Scanner(text, json);
    this.#token = this.#scanner.next();
  }

  #take(): Token {
    const token = this.#token;
    this.#token = this.#scanner.next();
    return token;
  }

  file(): HclObject {
    const items = this.#items("eof");
    return { kind: "object", items, line: 1, column: 1 };
  }

  json(): HclObject {
    const value = this.#value(true);
    if (value.kind !== "object") throw new HclError(value.line, value.column, "object expected");
    if (this.#token.kind !== "eof") throw new HclError(this.#token.line, this.#token.column, "unexpected text after the document");
    return value;
  }

  #items(end: "}" | "eof"): HclItem[] {
    const items: HclItem[] = [];
    for (;;) {
      const token = this.#token;
      if (token.kind === end) return items;
      if (token.kind === "eof") throw new HclError(token.line, token.column + 1, "object expected closing RBRACE got: EOF");
      items.push(this.#item());
      if (this.#token.kind === ",") this.#take();
    }
  }

  #item(): HclItem {
    const keys: HclKey[] = [];
    const shown: string[] = [];
    for (;;) {
      const token = this.#token;
      if (token.kind === "ident" || token.kind === "string" || (token.kind === "bool" && keys.length === 0)) {
        keys.push({ text: token.text, line: token.line, column: token.column });
        shown.push(token.raw);
        this.#take();
        continue;
      }
      if (token.kind === "=") {
        if (keys.length > 1) throw new HclError(token.line, token.column, "nested object expected: LBRACE got: ASSIGN");
        if (keys.length === 0) throw new HclError(token.line, token.column, "expected to find at least one object key");
        this.#take();
        return { keys, value: this.#value(false) };
      }
      if (token.kind === "{") {
        if (keys.length === 0) throw new HclError(token.line, token.column, "expected: IDENT | STRING got: LBRACE");
        return { keys, value: this.#value(false) };
      }
      if (keys.length === 0) throw new HclError(token.line, token.column, `expected: IDENT | STRING | ASSIGN | LBRACE got: ${nameOf(token)}`);
      if (token.kind !== "eof" && token.kind !== "}") throw new HclError(token.line, token.column, `expected: IDENT | STRING | ASSIGN | LBRACE got: ${nameOf(token)}`);
      throw new HclError(token.line, token.column, `key '${shown.join(" ")}' expected start of object ('{') or assignment ('=')`);
    }
  }

  #value(json: boolean): HclValue {
    const token = this.#take();
    const at = { line: token.line, column: token.column };
    switch (token.kind) {
      case "string": return { kind: "string", value: token.text, ...at };
      case "number": return { kind: "number", value: Number(token.text), text: token.text, ...at };
      case "bool": return { kind: "bool", value: token.text === "true", ...at };
      case "{": {
        if (!json) {
          const items = this.#items("}");
          this.#take();
          return { kind: "object", items, ...at };
        }
        const items: HclItem[] = [];
        while (this.#token.kind !== "}") {
          const key = this.#take();
          if (key.kind !== "string") throw new HclError(key.line, key.column, `expected: STRING got: ${NAMES[key.kind]}`);
          const colon = this.#take();
          if (colon.kind !== ":") throw new HclError(colon.line, colon.column, `expected: COLON got: ${NAMES[colon.kind]}`);
          items.push({ keys: [{ text: key.text, line: key.line, column: key.column }], value: this.#value(true) });
          const next = this.#token;
          if (next.kind === ",") this.#take();
          else if (next.kind !== "}") throw new HclError(next.line, next.column, `object expected closing RBRACE got: ${NAMES[next.kind]}`);
        }
        this.#take();
        return { kind: "object", items, ...at };
      }
      case "[": {
        const items: HclValue[] = [];
        let comma = true;
        while (this.#token.kind !== "]") {
          const next = this.#token;
          if (comma && ["}", "eof", "ident", "=", ":"].includes(next.kind) && !(json && next.text === "null")) throw new HclError(next.line, next.column, `unexpected token while parsing list: ${nameOf(next)}`);
          if (next.kind === "," && !comma) {
            this.#take();
            comma = true;
            continue;
          }
          if (!comma || next.kind === "," || next.kind === "}" || next.kind === "eof") {
            throw new HclError(next.line, next.column, `error parsing list, expected comma or list end, got: ${nameOf(next)}`);
          }
          items.push(this.#value(json));
          comma = false;
        }
        this.#take();
        return { kind: "list", items, ...at };
      }
      default:
        if (json && token.text === "null") return { kind: "string", value: "", ...at };
        throw new HclError(token.line, token.column, `Unknown token: ${token.line}:${token.column} ${nameOf(token)} ${token.text}`.trim());
    }
  }
}

export function parseHcl(text: string): HclObject {
  const clean = text.replace(/^\u{feff}/u, "");
  return clean.trimStart().startsWith("{") ? new Parser(clean, true).json() : new Parser(clean, false).file();
}

export interface HclBlock {
  readonly label: string | undefined;
  readonly key: HclKey;
  readonly body: HclValue;
}

/**
 * All blocks with a given name. `path "a" {}` and the JSON form `{"path": {"a": {}}}` give the same result
 * when `labelled` is set.
 */
export function hclBlocks(object: HclObject, name: string, labelled: boolean): HclBlock[] {
  const blocks: HclBlock[] = [];
  const add = (keys: readonly HclKey[], value: HclValue): void => {
    const key = keys[0]!;
    if (value.kind === "list") {
      for (const item of value.items) add(keys, item);
    } else if (!labelled || keys.length > 1) {
      let body = value;
      // More than two keys nest: `a "b" "c" {}` is `a "b" { "c" {} }`.
      for (let i = keys.length - 1; i > (labelled ? 1 : 0); i--) body = { kind: "object", items: [{ keys: [keys[i]!], value: body }], line: key.line, column: key.column };
      blocks.push({ label: labelled ? keys[1]!.text : undefined, key, body });
    } else if (value.kind === "object") {
      for (const item of value.items) add([key, ...item.keys], item.value);
    }
  };
  for (const item of object.items) if (item.keys[0]!.text === name) add(item.keys, item.value);
  return blocks;
}

/** Plain JavaScript value for a node. Objects that repeat a key keep the last one. */
export function hclToValue(node: HclValue): unknown {
  switch (node.kind) {
    case "list": return node.items.map(hclToValue);
    case "object": {
      const out: Record<string, unknown> = {};
      // Names come from outside, so "__proto__" has to be a name like any other.
      const set = (target: Record<string, unknown>, name: string, value: unknown): void => {
        Object.defineProperty(target, name, { value, enumerable: true, configurable: true, writable: true });
      };
      for (const item of node.items) {
        let target = out;
        for (const { text } of item.keys.slice(0, -1)) {
          const next = Object.hasOwn(target, text) ? target[text] : undefined;
          if (typeof next !== "object" || next === null) set(target, text, {});
          target = target[text] as Record<string, unknown>;
        }
        set(target, item.keys[item.keys.length - 1]!.text, hclToValue(item.value));
      }
      return out;
    }
    default: return node.value;
  }
}
