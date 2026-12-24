import { quote } from "./quote.ts";
/** Limits for JSON from clients, so that a small request can't cost a lot of memory. Zero means no limit. */
export interface JsonLimits {
  depth: number;
  stringLength: number;
  objectEntries: number;
  arrayElements: number;
  tokens: number;
}

export const DEFAULT_JSON_LIMITS: JsonLimits = { depth: 300, stringLength: 1_048_576, objectEntries: 10_000, arrayElements: 10_000, tokens: 500_000 };

const QUOTE = 34, BACKSLASH = 92, OPEN_OBJECT = 123, CLOSE_OBJECT = 125, OPEN_ARRAY = 91, CLOSE_ARRAY = 93, COMMA = 44, COLON = 58, MINUS = 45;
const NUMBER = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;

type Expect = "value" | "first-key" | "key" | "colon" | "after-value" | "first-element";

/** Walks over a JSON text and throws for anything broken, for a key that appears twice and for sizes over the limits. */
export function checkJson(text: string, limits: JsonLimits = DEFAULT_JSON_LIMITS): void {
  const stack: { keys: Set<string> | undefined; count: number }[] = [];
  let tokens = 0;
  let i = 0;
  let expect: Expect = "value";
  const shown = (at: number): string => {
    const char = String.fromCodePoint(text.codePointAt(at)!);
    return char === '"' ? "'\"'" : `'${char}'`;
  };
  const token = (): void => {
    if (limits.tokens > 0 && ++tokens > limits.tokens) throw new Error("JSON payload exceeds allowed token count");
  };
  const string = (): string => {
    const start = ++i;
    let escaped = false;
    for (;; i++) {
      const code = text.charCodeAt(i);
      if (Number.isNaN(code)) throw new Error("malformed JSON, unclosed string");
      if (code === QUOTE) break;
      if (code === BACKSLASH) {
        escaped = true;
        i++;
        const next = text[i];
        if (next === undefined) throw new Error("malformed JSON, unclosed string");
        if (next === "u") {
          for (let k = 1; k <= 4; k++) {
            if (text[i + k] === undefined) throw new Error("malformed JSON, unclosed string");
            if (!/[\da-fA-F]/.test(text[i + k]!)) throw new Error(`invalid character ${shown(i + k)} in \\u hexadecimal character escape`);
          }
          i += 4;
        } else if (!'"\\/bfnrt'.includes(next)) throw new Error(`invalid character ${shown(i)} in string escape code`);
      } else if (code < 32) throw new Error(`invalid character ${quote(text[i]!).replace(/^"|"$/g, "'")} in string literal`);
    }
    const raw = text.slice(start, i++);
    // One character is at least one byte, so only long strings need a closer look.
    if (limits.stringLength > 0 && raw.length * 3 > limits.stringLength && Buffer.byteLength(raw) > limits.stringLength) throw new Error("JSON string value exceeds allowed length");
    if (!escaped) return raw;
    const plain = JSON.parse(`"${raw}"`) as string;
    if (/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/.test(plain)) throw new Error("malformed JSON, unterminated surrogate pair in string");
    return plain;
  };
  const closed = (): void => {
    stack.pop();
    expect = "after-value";
    i++;
  };
  const element = (): void => {
    const top = stack.at(-1);
    if (!top || top.keys) return;
    if (limits.arrayElements > 0 && ++top.count > limits.arrayElements) throw new Error("JSON array exceeds allowed element count");
  };

  for (;;) {
    while (i < text.length && (text.charCodeAt(i) === 32 || (text.charCodeAt(i) >= 9 && text.charCodeAt(i) <= 13 && text.charCodeAt(i) !== 11 && text.charCodeAt(i) !== 12))) i++;
    if (i >= text.length) {
      if (stack.length > 0) throw new Error("malformed JSON, unclosed containers");
      if (expect === "after-value") return;
      throw new Error("unexpected end of JSON input");
    }
    const code = text.charCodeAt(i);
    if (expect === "after-value") {
      const top = stack.at(-1);
      if (!top) throw new Error(`invalid character ${shown(i)} after top-level value`);
      if (code === COMMA) {
        i++;
        expect = top.keys ? "key" : "value";
        // A comma has to be followed by something.
        let next = i;
        while (/\s/.test(text[next] ?? "")) next++;
        if (text.charCodeAt(next) === (top.keys ? CLOSE_OBJECT : CLOSE_ARRAY)) throw new Error(`invalid character ${shown(next)} after ${top.keys ? "object key-value pair" : "array element"}`);
      } else if (code === (top.keys ? CLOSE_OBJECT : CLOSE_ARRAY)) closed();
      else throw new Error(`invalid character ${shown(i)} after ${top.keys ? "object key:value pair" : "array element"}`);
      continue;
    }
    if (expect === "colon") {
      if (code !== COLON) throw new Error(`invalid character ${shown(i)} after object key`);
      i++;
      expect = "value";
      continue;
    }
    if (expect === "first-key" || expect === "key") {
      if (expect === "first-key" && code === CLOSE_OBJECT) {
        closed();
        continue;
      }
      if (code !== QUOTE) throw new Error(`invalid character ${shown(i)} looking for beginning of ${expect === "key" ? "object key string" : "value"}`);
      token();
      const key = string();
      const top = stack.at(-1)!;
      if (top.keys!.has(key)) throw new Error(`duplicate key '${key}' in object`);
      top.keys!.add(key);
      if (limits.objectEntries > 0 && ++top.count > limits.objectEntries) throw new Error("JSON object exceeds allowed entry count");
      expect = "colon";
      continue;
    }
    if (expect === "first-element" && code === CLOSE_ARRAY) {
      closed();
      continue;
    }
    token();
    element();
    if (code === OPEN_OBJECT || code === OPEN_ARRAY) {
      if (limits.depth > 0 && stack.length >= limits.depth) throw new Error("JSON input exceeds allowed nesting depth");
      stack.push({ keys: code === OPEN_OBJECT ? new Set() : undefined, count: 0 });
      expect = code === OPEN_OBJECT ? "first-key" : "first-element";
      i++;
    } else if (code === QUOTE) {
      string();
      expect = "after-value";
    } else if (code === MINUS || (code >= 48 && code <= 57)) {
      NUMBER.lastIndex = i;
      const number = NUMBER.exec(text)?.[0];
      if (!number || !Number.isFinite(Number(number))) throw new Error(`malformed JSON, invalid number syntax for '${/^[-+.\w]*/.exec(text.slice(i, i + 50))![0]}'`);
      i += number.length;
      expect = "after-value";
    } else {
      const word = ["true", "false", "null"].find((w) => w[0] === text[i]);
      if (!word) throw new Error(`invalid character ${shown(i)} looking for beginning of value`);
      for (let k = 1; k < word.length; k++) {
        if (text[i + k] === undefined) throw new Error("malformed JSON, unclosed containers");
        if (text[i + k] !== word[k]) throw new Error(`invalid character ${shown(i + k)} in literal ${word} (expecting '${word[k]}')`);
      }
      i += word.length;
      expect = "after-value";
    }
  }
}
