import { isUtf8 } from "node:buffer";
import { quote } from "./quote.ts";

const SPACE = new Set([" ", "\t", "\r", "\n"]);

function shown(char: string, bytes = false): string {
  if (bytes && char > "\x7f") return `'\\x${char.charCodeAt(0).toString(16)}'`;
  if (char === "'") return "'\\''";
  if (char === '"') return "'\"'";
  return `'${quote(char).slice(1, -1)}'`;
}

/** Says what is wrong with a JSON text, or returns undefined for a good one. With `bytes`, the text was no UTF-8 and has one byte per character. */
export function jsonProblem(text: string, bytes = false): string | undefined {
  try {
    JSON.parse(text);
    return undefined;
  } catch { /* The walk below finds the words for it. */ }
  // One entry per open container: true for an object.
  const open: boolean[] = [];
  let state = "value" as "value" | "first-value" | "key" | "first-key" | "colon" | "after";
  let i = 0;
  const bad = (where: string): string => `invalid character ${shown(String.fromCodePoint(text.codePointAt(i)!), bytes)} ${where}`;
  for (;;) {
    while (SPACE.has(text[i] ?? "")) i++;
    const char = text[i];
    if (char === undefined) return "unexpected end of JSON input";
    if (state === "after") {
      const inside = open.at(-1);
      if (inside === undefined) return bad("after top-level value");
      if (char === ",") state = inside ? "key" : "value";
      else if (char === (inside ? "}" : "]")) open.pop();
      else return bad(inside ? "after object key:value pair" : "after array element");
      i++;
    } else if (state === "colon") {
      if (char !== ":") return bad("after object key");
      state = "value";
      i++;
    } else if ((state === "first-key" && char === "}") || (state === "first-value" && char === "]")) {
      open.pop();
      state = "after";
      i++;
    } else if (char === '"') {
      state = state === "key" || state === "first-key" ? "colon" : "after";
      for (i++; text[i] !== '"'; i++) {
        if (text[i] === undefined) return "unexpected end of JSON input";
        if (text[i]! < " ") return bad("in string literal");
        if (text[i] === "\\") {
          i++;
          if (text[i] === undefined) return "unexpected end of JSON input";
          if (text[i] === "u") {
            const digits = /^[\da-fA-F]{0,4}/.exec(text.slice(i + 1, i + 5))![0].length;
            i += digits;
            if (digits === 4) continue;
            i++;
            return text[i] === undefined ? "unexpected end of JSON input" : bad("in \\u hexadecimal character escape");
          }
          if (!'"\\/bfnrt'.includes(text[i]!)) return `invalid escape sequence \`\\${text[i]}\` in string`;
        }
      }
      i++;
    } else if (state === "key" || state === "first-key") return bad("looking for beginning of object key string");
    else if (char === "{" || char === "[") {
      open.push(char === "{");
      state = char === "{" ? "first-key" : "first-value";
      i++;
    } else if (/[-\d]/.test(char)) {
      const number = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;
      number.lastIndex = i;
      const found = number.exec(text);
      i += found ? found[0].length : 1;
      // A dot goes on only from whole digits, an exponent only when there was none.
      const goesOn = found && (/[eE]/.test(found[0]) ? false : (found[0].includes(".") ? /[eE]/ : /[.eE]/).test(text[i] ?? ""));
      if (goesOn) i += /^[eE][+-]/.test(text.slice(i, i + 2)) ? 2 : 1;
      else if (found) {
        state = "after";
        continue;
      }
      if (text[i] === undefined) return "unexpected end of JSON input";
      return bad(!found ? "in numeric literal" : text[i - 1] === "." ? "after decimal point in numeric literal" : "in exponent of numeric literal");
    } else {
      const word = ["true", "false", "null"].find((w) => w[0] === char);
      if (!word) return bad("looking for beginning of value");
      for (let k = 1; k < word.length; k++) {
        i++;
        if (text[i] === undefined) return "unexpected end of JSON input";
        if (text[i] !== word[k]) return bad(`in literal ${word} (expecting ${shown(word[k]!)})`);
      }
      i++;
      state = "after";
    }
  }
}

/** The same for a text that is known to be bad, even when only its shape is wrong. */
export const jsonError = (text: string): string => jsonProblem(text) ?? "unexpected value";

/** The words of a reader that takes one value from a stream, for bytes that may be no text at all. */
export function streamError(data: Uint8Array | string): string {
  const bytes = Buffer.from(data);
  const latin = bytes.toString("latin1");
  if (latin.trim() === "") return "EOF";
  const problem = isUtf8(bytes) ? jsonError(bytes.toString()) : jsonProblem(latin, true) ?? "unexpected value";
  return problem.replace("unexpected end of JSON input", "unexpected EOF");
}
