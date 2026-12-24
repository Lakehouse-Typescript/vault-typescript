import { isObject } from "../util/json.ts";
import { Fail } from "./fail.ts";
import { numberText, Ordered, sortedKeys } from "./values.ts";

const WIDTH = 80;
const RESERVED = /^(?:y|Y|yes|Yes|YES|on|On|ON|n|N|no|No|NO|off|Off|OFF|true|True|TRUE|false|False|FALSE|null|Null|NULL|~|)$/;
const NUMBER = /^[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?$/;
const SPECIAL_FLOAT = /^(?:[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))$/;
const WHOLE = /^[-+]?(?:0[bB][01]+|0[oO][0-7]+|0[xX][0-9a-fA-F]+|[0-9]+)$/;
const CLOCK = /^[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+(?:\.[0-9_]*)?$/;
const TIME = /^\d{4}-(\d{1,2})-(\d{1,2})(?:[Tt](\d{1,2}):(\d{1,2}):(\d{1,2})(?:\.\d+)?(?:Z|[-+]\d\d:\d\d)|[ ](\d{1,2}):(\d{1,2}):(\d{1,2})(?:\.\d+)?)?$/;
const TIME_LIMITS = [12, 31, 23, 59, 59, 23, 59, 59];
// Characters that can't stand first in text without quotes.
const INDICATOR_FIRST = /^[#,[\]{}&*!|>'"%@`]/;
const DASHES = /^(?:-(?=[\s\u0085\u2028\u2029]|$)|[?:](?=[\s\u0085\u2028\u2029]|$)|---|\.\.\.)/;

/** Says whether a reader would take the text for something other than a string. */
function readsAsOther(text: string): boolean {
  if (RESERVED.test(text) || CLOCK.test(text)) return true;
  if (!/^[-+.0-9]/.test(text)) return false;
  const plain = text.replaceAll("_", "");
  if (SPECIAL_FLOAT.test(plain) || NUMBER.test(plain) || WHOLE.test(plain)) return true;
  const time = TIME.exec(text);
  return time !== null && Number(time[1]) > 0 && Number(time[2]) > 0 && TIME_LIMITS.every((limit, i) => Number(time[i + 1] ?? 0) <= limit);
}

function isPrintable(code: number): boolean {
  return code === 0x0a || (code >= 0x20 && code <= 0x7e) || (code >= 0xa0 && code <= 0xd7ff) || (code >= 0xe000 && code <= 0xfffd && code !== 0xfeff) || code === 0x85;
}

type Style = "plain" | "single" | "double" | "literal";

function styleOf(text: string, key: boolean): Style {
  const chars = [...text];
  if (readsAsOther(text)) return "double";
  const special = chars.some((char) => !isPrintable(char.codePointAt(0)!));
  const breaks = /[\n\r\u0085\u2028\u2029]/.test(text);
  const spaceBreak = /[ ][\n\r\u0085\u2028\u2029]/.test(text);
  const breakSpace = /[\n\r\u0085\u2028\u2029][ ]/.test(text);
  if (text.includes("\n") && !key) return special || spaceBreak ? "double" : "literal";
  if (special) return "double";
  const edge = text.startsWith(" ") || text.endsWith(" ");
  if (!breaks && !edge && !INDICATOR_FIRST.test(text) && !DASHES.test(text) && !/:(?:\s|$)|[\s]#/.test(text)) return "plain";
  return spaceBreak || breakSpace || (key && breaks) ? "double" : "single";
}

function hex(code: number): string {
  if (code <= 0xff) return `\\x${code.toString(16).toUpperCase().padStart(2, "0")}`;
  if (code <= 0xffff) return `\\u${code.toString(16).toUpperCase().padStart(4, "0")}`;
  return `\\U${code.toString(16).toUpperCase().padStart(8, "0")}`;
}

const SHORT: Record<number, string> = { 0: "\\0", 7: "\\a", 8: "\\b", 9: "\\t", 10: "\\n", 11: "\\v", 12: "\\f", 13: "\\r", 27: "\\e", 34: '\\"', 92: "\\\\", 0x85: "\\N", 0xa0: "\\_", 0x2028: "\\L", 0x2029: "\\P" };

/** Text on one or more lines; `column` is where it starts and `indent` where the next line does. */
function scalar(text: string, column: number, indent: number, key = false): string {
  const style = styleOf(text, key);
  if (style === "literal") return literal(text, indent);
  const chars = [...text];
  // A mark at the start makes the usual writer escape everything that follows.
  const marked = text.startsWith("\ufeff");
  let out = style === "plain" ? "" : style === "single" ? "'" : '"';
  let at = column + out.length;
  let wasSpace = false;
  let wasBreak = false;
  for (const [i, char] of chars.entries()) {
    const code = char.codePointAt(0)!;
    if (style === "single" && (code === 0x85 || code === 0x2028 || code === 0x2029)) {
      out += char;
      wasBreak = true;
      continue;
    }
    if (wasBreak) {
      out += " ".repeat(indent);
      at = indent;
      wasBreak = false;
    }
    if (char === " " && !(style === "double" && marked)) {
      const fold = !key && !wasSpace && at > WIDTH && i > 0 && i < chars.length - 1 && (style === "double" || chars[i + 1] !== " ");
      if (fold) {
        out += `\n${" ".repeat(indent)}`;
        at = indent;
        if (style === "double" && chars[i + 1] === " ") {
          out += "\\";
          at++;
        }
      } else {
        out += char;
        at++;
      }
      wasSpace = true;
      continue;
    }
    let piece = char;
    if (style === "single" && char === "'") piece = "''";
    else if (style === "double" && (marked || !isPrintable(code) || code === 0x22 || code === 0x5c || code === 0x0a || code === 0x85 || code === 0x2028 || code === 0x2029)) piece = SHORT[code] ?? hex(code);
    out += piece;
    at += [...piece].length;
    wasSpace = false;
  }
  return out + (style === "plain" ? "" : style === "single" ? "'" : '"');
}

function literal(text: string, indent: number): string {
  const hint = /^[ \n]/.test(text) ? "2" : "";
  const chomp = !text.endsWith("\n") ? "-" : text === "\n" || text.endsWith("\n\n") ? "+" : "";
  const lines = text.split("\n");
  if (text.endsWith("\n")) lines.pop();
  return `|${hint}${chomp}\n${lines.map((line) => (line === "" ? "" : " ".repeat(indent) + line)).join("\n")}`;
}

function floatText(source: string): string {
  if (/^-?\d+$/.test(source)) {
    const whole = BigInt(source);
    if (whole >= -(2n ** 63n) && whole < 2n ** 64n) return whole.toString();
  }
  const value = Number(source);
  if (!Number.isFinite(value)) return value > 0 ? ".inf" : "-.inf";
  if (value === 0) return source.startsWith("-") ? "-0" : "0";
  const [digits = "", exponent = "0"] = value.toExponential().split("e");
  const power = Number(exponent);
  if (power >= -4 && power < 21 && (power < 6 || digits.replace(/[-.]/g, "").length > 21)) return plainDecimal(value);
  return `${digits}e${power < 0 ? "-" : "+"}${String(Math.abs(power)).padStart(2, "0")}`;
}

function plainDecimal(value: number): string {
  const text = String(value);
  return text.includes("e") ? value.toFixed(20).replace(/0+$/, "") : text;
}

function node(value: unknown, column: number, indent: number): string {
  const number = numberText(value);
  if (number !== undefined) return floatText(number);
  if (typeof value === "string") return scalar(value, column, indent);
  if (value === null || value === undefined) return "null";
  return String(value);
}

function isLeaf(value: unknown): boolean {
  if (Array.isArray(value)) return value.length === 0;
  return !isObject(value) || Object.keys(value).length === 0;
}

function plain(value: unknown): unknown {
  if (value instanceof Ordered) return Object.fromEntries(value.entries.map(([key, item]) => [key, plain(item)]));
  if (Array.isArray(value)) return value.map(plain);
  return isObject(value) ? Object.fromEntries(Object.entries(value).map(([key, item]) => [key, plain(item)])) : value;
}

/** Lines of a collection. The first one is written without its indentation, for use after "- ". */
function block(value: unknown, indent: number): string {
  const pad = " ".repeat(indent);
  if (Array.isArray(value)) {
    return value.map((item) => {
      if (Array.isArray(item) && item.length === 0) return "- []";
      if (isObject(item) && Object.keys(item).length === 0) return "- {}";
      return isLeaf(item) ? `- ${node(item, indent + 2, indent + 2)}` : `- ${block(item, indent + 2)}`;
    }).join(`\n${pad}`);
  }
  const object = value as Record<string, unknown>;
  return sortedNaturally(object).map((key) => {
    const name = scalar(key, indent, indent, true);
    const item = object[key];
    if (Array.isArray(item)) return item.length === 0 ? `${name}: []` : `${name}:\n${pad}${block(item, indent)}`;
    if (isObject(item)) return Object.keys(item).length === 0 ? `${name}: {}` : `${name}:\n${pad}  ${block(item, indent + 2)}`;
    return `${name}: ${node(item, indent + name.length + 2, indent + 2)}`;
  }).join(`\n${pad}`);
}

const LETTER = /\p{L}/u;
const DIGIT = /\p{Nd}/u;

/** Order of keys: digits count as numbers and come before letters, other characters first. */
function compareKeys(a: string, b: string): number {
  const left = [...a];
  const right = [...b];
  let digits = false;
  for (let i = 0; i < left.length && i < right.length; i++) {
    const x = left[i]!;
    const y = right[i]!;
    if (x === y) {
      digits = DIGIT.test(x);
      continue;
    }
    const xLetter = LETTER.test(x);
    const yLetter = LETTER.test(y);
    if (xLetter && yLetter) return x < y ? -1 : 1;
    if (xLetter || yLetter) return digits ? (xLetter ? 1 : -1) : xLetter ? 1 : -1;
    const run = (chars: string[], from: number): string => /^\d*/.exec(chars.slice(from).join(""))![0];
    const xRun = run(left, i);
    const yRun = run(right, i);
    if (xRun !== "" && yRun !== "" && Number(xRun) !== Number(yRun)) return Number(xRun) - Number(yRun);
    if (xRun.length !== yRun.length) return xRun.length - yRun.length;
    return x < y ? -1 : 1;
  }
  return left.length - right.length;
}

function sortedNaturally(object: Record<string, unknown>): string[] {
  return sortedKeys(object).sort(compareKeys);
}

/** Says whether a text holds characters that YAML has no place for. */
function hasForbidden(value: unknown): boolean {
  if (typeof value === "string") return /[\x7f-\x84\x86-\x9f\ufffe\uffff]/.test(value);
  if (Array.isArray(value)) return value.some(hasForbidden);
  return isObject(value) && Object.entries(value).some(([key, item]) => hasForbidden(key) || hasForbidden(item));
}

/** YAML text for a JSON value, with a line break at the end. */
export function toYaml(input: unknown): string {
  const value = plain(input);
  if (hasForbidden(value)) throw new Fail("Could not parse output: error converting JSON to YAML: yaml: control characters are not allowed", 1);
  if (Array.isArray(value) && value.length === 0) return "[]\n";
  if (isObject(value) && Object.keys(value).length === 0) return "{}\n";
  return `${isLeaf(value) ? node(value, 0, 2) : block(value, 0)}\n`;
}
