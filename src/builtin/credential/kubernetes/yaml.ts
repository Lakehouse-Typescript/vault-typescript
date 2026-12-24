/** A value of a YAML document. Whole numbers are bigint, so that none loses digits. */
export type Yaml = null | string | boolean | number | bigint | Yaml[] | Map<string, Yaml>;

/** The text is no YAML, or uses a part of YAML that nobody needs here. */
export class YamlError extends Error {
  override readonly name = "YamlError";
}

const MAX_DEPTH = 100;
const MAX_NODES = 100_000;
const ESCAPES: Record<string, string> = { "0": "\0", a: "\x07", b: "\b", t: "\t", "\t": "\t", n: "\n", v: "\v", f: "\f", r: "\r", e: "\x1b", " ": " ", '"': '"', "/": "/", "\\": "\\", N: "\x85", _: "\xa0", L: "\u2028", P: "\u2029" };
const ESCAPE_LENGTHS: Record<string, number> = { x: 2, u: 4, U: 8 };
const TRUE = /^(?:y|Y|yes|Yes|YES|on|On|ON|true|True|TRUE)$/;
const FALSE = /^(?:n|N|no|No|NO|off|Off|OFF|false|False|FALSE)$/;
/** Stands for the key that merges other maps. In quotes, the same characters are an ordinary key. */
const MERGE = "\0<<";

/** Numbers of more than 64 bits lose digits, or are no numbers at all when they are not decimal. */
const whole = (value: bigint, text: string): bigint | number | string => (value < 1n << 64n && value >= -(1n << 63n) ? value : /^[-+]?[1-9]/.test(text) ? Number(value) : text);

/** A fraction the way Go prints it with single precision, which is what ends up in a label. */
function floatText(value: number): string {
  const single = Math.fround(value);
  if (Number.isNaN(single)) return "NaN";
  if (!Number.isFinite(single)) return single > 0 ? "+Inf" : "-Inf";
  if (single === 0) return Object.is(single, -0) ? "-0" : "0";
  let digits = 1;
  while (digits < 9 && Math.fround(Number(single.toPrecision(digits))) !== single) digits++;
  const [mantissa = "", exponent = ""] = single.toExponential(digits - 1).split("e");
  if (Number(exponent) >= -4 && Number(exponent) < 6) return Number(single.toPrecision(digits)).toLocaleString("en-US", { useGrouping: false, maximumFractionDigits: 20 });
  return `${mantissa}e${exponent[0]}${exponent.slice(1).padStart(2, "0")}`;
}

/** Meaning of a value without quotes, by the rules of YAML 1.1 that most tools around Kubernetes follow. */
function resolve(text: string): Yaml {
  if (text === "" || text === "~" || text === "null" || text === "Null" || text === "NULL") return null;
  if (TRUE.test(text)) return true;
  if (FALSE.test(text)) return false;
  const digits = text.startsWith("_") ? text : text.replaceAll("_", "");
  const sign = digits.startsWith("-") ? -1n : 1n;
  const bare = digits.replace(/^[-+]/, "");
  if (/^(?:0|[1-9]\d*|0x[\da-fA-F]+|0b[01]+|0o[0-7]+)$/.test(bare)) return whole(sign * BigInt(bare), text);
  if (/^0[0-7]+$/.test(bare)) return whole(sign * BigInt(`0o${bare.slice(1)}`), text);
  if (/^[-+]?(?:\.\d+|\d+(?:\.\d*)?)(?:[eE][-+]?\d+)?$/.test(digits)) return Number.isFinite(Number(digits)) ? Number(digits) : text;
  if (/^[-+]?\.(?:inf|Inf|INF)$/.test(text)) return text.startsWith("-") ? -Infinity : Infinity;
  return /^\.(?:nan|NaN|NAN)$/.test(text) ? NaN : text;
}

/** Text of a plain value, as a key of a map or as a label. */
export function scalarText(value: null | string | boolean | number | bigint): string {
  return value === null ? "" : typeof value === "number" ? floatText(value) : String(value);
}

export const isScalar = (value: Yaml): value is null | string | boolean | number | bigint => typeof value !== "object" || value === null;

/** Meaning of a key without quotes. */
const resolveKey = (text: string): Yaml => (text === "<<" ? MERGE : resolve(text));

interface Properties { anchor: string | undefined; type: string }

class Reader {
  readonly #text: string;
  readonly #anchors = new Map<string, Yaml>();
  #pos = 0;
  #lineStart = 0;
  #depth = 0;
  #nodes = 0;

  constructor(text: string) {
    this.#text = text;
  }

  #fail(why: string): never {
    throw new YamlError(`${why} at character ${this.#pos + 1}`);
  }

  /** The character here, or nothing at the end. A method, as its answer changes with every step. */
  #peek(): string {
    return this.#text[this.#pos] ?? "";
  }

  get #column(): number {
    return this.#pos - this.#lineStart;
  }

  #at(text: string): boolean {
    return this.#text.startsWith(text, this.#pos);
  }

  /** Whether a mark such as "-" or ":" stands here on its own. */
  #mark(mark: string): boolean {
    return this.#peek() === mark && " \t\n".includes(this.#text[this.#pos + 1] ?? "\n");
  }

  #newLine(): void {
    this.#pos++;
    this.#lineStart = this.#pos;
  }

  #blanks(): void {
    while (this.#peek() === " " || this.#peek() === "\t") this.#pos++;
  }

  /** Goes on to the next thing that is no space and no comment. Returns whether that is on another line. */
  #skip(): boolean {
    const line = this.#lineStart;
    for (;;) {
      this.#blanks();
      if (this.#peek() === "#" && (this.#column === 0 || " \t".includes(this.#text[this.#pos - 1]!))) this.#comment();
      if (this.#peek() !== "\n") break;
      this.#newLine();
    }
    return this.#lineStart !== line;
  }

  #comment(): void {
    while (this.#peek() !== "" && this.#peek() !== "\n") this.#pos++;
  }

  /** Whether nothing but spaces stands before this place on its line. */
  get #startsLine(): boolean {
    return this.#text.slice(this.#lineStart, this.#pos).trim() === "";
  }

  get #documentMark(): boolean {
    return this.#column === 0 && (this.#at("---") || this.#at("...")) && " \t\n".includes(this.#text[this.#pos + 3] ?? "\n");
  }

  get #ended(): boolean {
    return this.#peek() === "" || this.#documentMark;
  }

  /** Reads the first document. Others may follow. */
  document(): Yaml {
    this.#skip();
    if (this.#at("---") && this.#documentMark) this.#pos += 3;
    else if (this.#documentMark || this.#at("---")) this.#fail("unexpected mark of a document");
    const fresh = this.#skip() || this.#column === 0;
    const value = this.#block(-1, fresh, false);
    this.#skip();
    if (!this.#ended) this.#fail("unexpected text");
    return value;
  }

  /** Reads an object in braces and leaves alone what comes after it. */
  object(): Yaml {
    this.#skip();
    return this.#flow();
  }

  #enter<T>(read: () => T): T {
    if (++this.#depth > MAX_DEPTH) this.#fail("too many levels");
    this.#count(1);
    const value = read();
    this.#depth--;
    return value;
  }

  #count(nodes: number): void {
    this.#nodes += nodes;
    if (this.#nodes > MAX_NODES) this.#fail("too many values");
  }

  /** Marks before a value: an anchor to use it again, and a type. */
  #properties(): Properties {
    const found: Properties = { anchor: undefined, type: "" };
    while (this.#peek() === "&" || this.#peek() === "!") {
      const [word = ""] = /^[^\s,[\]{}]+/.exec(this.#text.slice(this.#pos, this.#pos + 200)) ?? [];
      if (word === "&") this.#fail("missing name");
      if (word.startsWith("&")) found.anchor = word.slice(1);
      else found.type = word;
      this.#pos += word.length;
      this.#blanks();
    }
    return found;
  }

  #typed(text: string, type: string): Yaml {
    if (type === "!!str" || type === "!") return text;
    const value = resolve(text);
    if (/^!!(?:int|float|bool|null|map|seq)$/.test(type) && typeof value === "string") this.#fail("wrong type");
    return value;
  }

  #keep(anchor: string | undefined, value: Yaml): void {
    if (anchor !== undefined) this.#anchors.set(anchor, value);
  }

  #alias(): Yaml {
    const [word = ""] = /^\*[^\s,[\]{}]+/.exec(this.#text.slice(this.#pos, this.#pos + 200)) ?? [];
    if (!this.#anchors.has(word.slice(1))) this.#fail("unknown alias");
    this.#pos += word.length;
    return this.#anchors.get(word.slice(1))!;
  }

  // ---- Blocks -----------------------------------------------------------------------------------------------------

  /**
   * Reads the value that starts here, as long as it is further to the right than its parent.
   * `fresh` says that nothing but spaces stands before it on its line, so that a map or a list may start here.
   */
  #block(parent: number, fresh: boolean, listAtParent: boolean): Yaml {
    return this.#enter(() => {
      const atParent = listAtParent && this.#column === parent && this.#mark("-");
      if (this.#ended || (fresh && this.#column <= parent && !atParent)) return null;
      if (fresh && this.#text.slice(this.#lineStart, this.#pos).includes("\t")) this.#fail("tab in front of a value");
      const column = this.#column;
      const properties = this.#properties();
      let value: Yaml;
      if (this.#column !== column && this.#skip()) value = this.#block(parent, true, listAtParent);
      else value = this.#ended ? null : this.#content(parent, column, fresh, properties);
      this.#keep(properties.anchor, value);
      return value;
    });
  }

  #content(parent: number, column: number, fresh: boolean, properties: Properties): Yaml {
    if (this.#mark("-")) return fresh ? this.#list(column) : this.#fail("a list can't start here");
    if (this.#mark("?")) return fresh ? this.#map(column, undefined) : this.#fail("a map can't start here");
    if (this.#peek() === "|" || this.#peek() === ">") return this.#scalarBlock(parent);
    const line = this.#lineStart;
    const quoted = `"'[{*`.includes(this.#peek());
    const first = quoted ? this.#flow() : this.#plainLine(false);
    this.#blanks();
    if (this.#lineStart === line && this.#mark(":")) {
      if (!fresh) this.#fail("a map can't start here");
      const key = quoted ? first : resolveKey(first as string);
      this.#keep(properties.anchor, key);
      properties.anchor = undefined;
      return this.#map(column, key);
    }
    if (!quoted) return this.#typed(this.#moreLines(first as string, parent), properties.type);
    if (this.#peek() === "#") this.#comment();
    if (this.#peek() !== "" && this.#peek() !== "\n") this.#fail("unexpected text");
    return first;
  }

  /** The rest of a plain value that goes on in the next lines. */
  #moreLines(first: string, parent: number): string {
    let text = first;
    for (;;) {
      const back = { pos: this.#pos, line: this.#lineStart };
      if (this.#peek() !== "\n") return text;
      let breaks = 0;
      while (this.#peek() === "\n") {
        this.#newLine();
        breaks++;
        this.#blanks();
      }
      if (this.#ended || this.#column <= parent || this.#peek() === "#") {
        this.#pos = back.pos;
        this.#lineStart = back.line;
        return text;
      }
      text += (breaks > 1 ? "\n".repeat(breaks - 1) : " ") + this.#plainLine(true);
      this.#blanks();
      if (this.#mark(":")) this.#fail("a map can't start here");
    }
  }

  #list(column: number): Yaml[] {
    const list: Yaml[] = [];
    while (!this.#ended && this.#column === column && this.#mark("-")) {
      this.#pos++;
      this.#skip();
      // What follows the dash on the same line counts as the start of a line.
      list.push(this.#block(column, true, false));
      this.#skip();
    }
    if (!this.#ended && this.#column > column) this.#fail("wrong indentation");
    return list;
  }

  #map(column: number, first: Yaml | undefined): Map<string, Yaml> {
    const pairs: [string, Yaml][] = [];
    let key = first;
    for (;;) {
      let explicit = false;
      if (key === undefined) {
        if (this.#mark("?")) {
          this.#pos++;
          this.#skip();
          key = this.#block(column, true, false);
          this.#skip();
          explicit = true;
        } else key = this.#key();
      }
      let value: Yaml = null;
      if (this.#mark(":") && (!explicit || this.#column === column)) {
        this.#pos++;
        const fresh = this.#skip();
        value = this.#block(column, fresh || explicit, true);
      } else if (!explicit) this.#fail("missing ':'");
      pairs.push([this.#keyText(key), value]);
      this.#skip();
      if (this.#ended || this.#column < column) break;
      if (this.#column > column || !this.#startsLine) this.#fail("wrong indentation");
      key = undefined;
    }
    return this.#mapOf(pairs);
  }

  #key(): Yaml {
    const { anchor } = this.#properties();
    const line = this.#lineStart;
    const quoted = `"'[{*`.includes(this.#peek());
    const text = quoted ? this.#flow() : this.#plainLine(false);
    const key = quoted ? text : resolveKey(text as string);
    this.#keep(anchor, key);
    if (this.#lineStart !== line) this.#fail("key over several lines");
    this.#blanks();
    return key;
  }

  #keyText(key: Yaml): string {
    return isScalar(key) && key !== null ? scalarText(key) : this.#fail("a key has to be a text");
  }

  /** Later pairs win, and so do those of a map that is merged later. Of several maps in one merge, the first wins. */
  #mapOf(pairs: readonly [string, Yaml][]): Map<string, Yaml> {
    const out = new Map<string, Yaml>();
    for (const [key, value] of pairs) {
      if (key !== MERGE) {
        out.set(key, value);
        continue;
      }
      for (const other of Array.isArray(value) ? value.toReversed() : [value]) {
        if (!(other instanceof Map)) return this.#fail("only maps can be merged");
        this.#count(other.size);
        for (const [name, item] of other) out.set(name, item);
      }
    }
    return out;
  }

  /** Text after "|" or ">". */
  #scalarBlock(parent: number): string {
    const [head = "", style, marks = ""] = /^([|>])([-+\d]{0,2})[ \t]*(?:#[^\n]*)?(?=\n|$)/.exec(this.#text.slice(this.#pos, this.#text.indexOf("\n", this.#pos) >>> 0)) ?? this.#fail("unexpected text");
    this.#pos += head.length;
    const lines: string[] = [];
    let indent = /\d/.test(marks) ? Math.max(parent, 0) + Number(/\d/.exec(marks)![0]) : 0;
    while (this.#peek() === "\n") {
      const start = this.#pos + 1;
      if (start >= this.#text.length) {
        this.#newLine();
        break;
      }
      const end = this.#text.indexOf("\n", start) >>> 0;
      const line = this.#text.slice(start, end);
      const spaces = /^ */.exec(line)![0].length;
      if (spaces < line.length) {
        if (indent === 0) indent = spaces;
        if (spaces <= parent || spaces < indent) break;
      }
      lines.push(line.slice(indent));
      this.#newLine();
      this.#pos = Math.min(end, this.#text.length);
    }
    const text = style === "|" ? lines.join("\n") : fold(lines);
    if (marks.includes("+")) return `${text}\n`;
    const trimmed = text.replace(/\n+$/, "");
    return marks.includes("-") || trimmed === "" ? trimmed : `${trimmed}\n`;
  }

  // ---- Values within a line ---------------------------------------------------------------------------------------

  /** A value without quotes, up to the end of the line. */
  #plainLine(goesOn: boolean, inFlow = false): string {
    const start = this.#pos;
    const next = this.#text[start + 1] ?? "\n";
    if (!goesOn && ("[]{},#&*!|>'\"%@`".includes(this.#peek()) || ("-?:".includes(this.#peek()) && (" \t\n".includes(next) || (inFlow && ",[]{}".includes(next)))))) this.#fail("unexpected character");
    let end = start;
    for (; ; this.#pos++) {
      const char = this.#peek();
      if (char === "" || char === "\n" || (inFlow && ",[]{}".includes(char))) break;
      if (char === "#" && this.#pos > start && " \t".includes(this.#text[this.#pos - 1]!)) break;
      if (char === ":" && (" \t\n".includes(this.#text[this.#pos + 1] ?? "\n") || (inFlow && ",[]{}".includes(this.#text[this.#pos + 1]!)))) break;
      if (char !== " " && char !== "\t") end = this.#pos + 1;
    }
    this.#pos = end;
    return this.#text.slice(start, end);
  }

  #flow(): Yaml {
    return this.#enter(() => {
      const { anchor, type } = this.#properties();
      const value = this.#flowContent(type);
      this.#keep(anchor, value);
      return value;
    });
  }

  #flowContent(type: string): Yaml {
    if (this.#peek() === "[") return this.#flowList();
    if (this.#peek() === "{") return this.#flowMap();
    if (this.#peek() === '"') return this.#doubleQuoted();
    if (this.#peek() === "'") return this.#singleQuoted();
    if (this.#peek() === "*") return this.#alias();
    let text = this.#plainLine(false, true);
    for (;;) {
      const pos = this.#pos;
      if (!this.#skip() || this.#peek() === "" || ",[]{}:#".includes(this.#peek())) return text === "<<" ? MERGE : this.#typed(text, type);
      if (this.#pos === pos) this.#fail("unexpected text");
      text += ` ${this.#plainLine(true, true)}`;
    }
  }

  #flowList(): Yaml[] {
    const list: Yaml[] = [];
    this.#pos++;
    for (;;) {
      this.#skip();
      if (this.#peek() === "]") break;
      const value = this.#flow();
      this.#skip();
      if (this.#peek() === ":") {
        this.#pos++;
        this.#skip();
        list.push(this.#mapOf([[this.#keyText(value), this.#flowValue()]]));
        this.#skip();
      } else list.push(value);
      if (this.#peek() === ",") this.#pos++;
      else if (this.#peek() !== "]") this.#fail("unclosed list");
    }
    this.#pos++;
    return list;
  }

  #flowMap(): Map<string, Yaml> {
    const pairs: [string, Yaml][] = [];
    this.#pos++;
    for (;;) {
      this.#skip();
      if (this.#peek() === "}") break;
      if (this.#mark("?")) {
        this.#pos++;
        this.#skip();
      }
      const key = this.#keyText(this.#flow());
      this.#skip();
      let value: Yaml = null;
      if (this.#peek() === ":") {
        this.#pos++;
        this.#skip();
        value = this.#flowValue();
        this.#skip();
      }
      pairs.push([key, value]);
      if (this.#peek() === ",") this.#pos++;
      else if (this.#peek() !== "}") this.#fail("unclosed map");
    }
    this.#pos++;
    return this.#mapOf(pairs);
  }

  #flowValue(): Yaml {
    return this.#peek() === "," || this.#peek() === "}" || this.#peek() === "]" ? null : this.#flow();
  }

  #singleQuoted(): string {
    let text = "";
    this.#pos++;
    for (;;) {
      if (this.#peek() === "") this.#fail("unclosed text");
      if (this.#at("''")) {
        text += "'";
        this.#pos += 2;
      } else if (this.#peek() === "'") {
        this.#pos++;
        return text;
      } else if (this.#peek() === "\n") text = this.#foldBreak(text);
      else text += this.#text[this.#pos++];
    }
  }

  #doubleQuoted(): string {
    let text = "";
    this.#pos++;
    for (;;) {
      const char = this.#peek();
      if (char === "") this.#fail("unclosed text");
      if (char === '"') {
        this.#pos++;
        return text;
      }
      if (char === "\n") text = this.#foldBreak(text);
      else if (char === "\\") text += this.#escape();
      else {
        text += char;
        this.#pos++;
      }
    }
  }

  #escape(): string {
    const kind = this.#text[++this.#pos] ?? "";
    this.#pos++;
    if (kind === "\n") {
      this.#lineStart = this.#pos;
      this.#blanks();
      return "";
    }
    const length = ESCAPE_LENGTHS[kind];
    if (length === undefined) return ESCAPES[kind] ?? this.#fail("unknown escape");
    const code = this.#text.slice(this.#pos, this.#pos + length);
    if (code.length !== length || !/^[\da-fA-F]+$/.test(code) || parseInt(code, 16) > 0x10ffff) this.#fail("unknown escape");
    this.#pos += length;
    return String.fromCharCode(...(kind === "U" ? [...String.fromCodePoint(parseInt(code, 16))].flatMap((char) => char.split("")).map((unit) => unit.charCodeAt(0)) : [parseInt(code, 16)]));
  }

  /** A line break within quotes is a space, and every further one a line break. */
  #foldBreak(text: string): string {
    let breaks = 0;
    while (this.#peek() === "\n") {
      this.#newLine();
      breaks++;
      this.#blanks();
    }
    return text.trimEnd() + (breaks > 1 ? "\n".repeat(breaks - 1) : " ");
  }
}

/** Joins lines with spaces, except around empty and indented ones. */
function fold(lines: readonly string[]): string {
  let text = lines[0] ?? "";
  for (let i = 1; i < lines.length; i++) {
    const before = lines[i - 1]!;
    const line = lines[i]!;
    const keeps = /^[ \t]/.test(before) || /^[ \t]/.test(line);
    text += (keeps || line === "" ? "\n" : before === "" ? (text.endsWith("\n") ? "" : "\n") : " ") + line;
  }
  return text;
}

/** Reads one document. An object in braces may have anything after it, as JSON readers commonly allow. */
export function parseYaml(text: string): Yaml {
  const plain = text.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
  return /^\s*\{/.test(plain) ? new Reader(plain).object() : new Reader(plain).document();
}
