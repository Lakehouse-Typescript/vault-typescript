import { isObject, isRawNumber } from "../util/json.ts";

/** An object whose fields keep their order when printed as JSON. Plain objects are printed with sorted keys. */
export class Ordered {
  readonly entries: readonly (readonly [string, unknown])[];
  constructor(entries: readonly (readonly [string, unknown])[]) {
    this.entries = entries;
  }
}

export function ordered(fields: Record<string, unknown>): Ordered {
  return new Ordered(Object.entries(fields).filter(([, value]) => value !== undefined));
}

/** Picks fields in the given order. Names that end with "?" are left out when empty. */
export function pick(source: Readonly<Record<string, unknown>>, names: readonly string[]): Ordered {
  return new Ordered(names.flatMap((name) => {
    const optional = name.endsWith("?");
    const key = optional ? name.slice(0, -1) : name;
    const value = source[key];
    return optional && isEmpty(value) ? [] : [[key, value ?? null] as const];
  }));
}

function isEmpty(value: unknown): boolean {
  return value === undefined || value === null || value === "" || value === false || value === 0 || (Array.isArray(value) && value.length === 0) || (isObject(value) && Object.keys(value).length === 0);
}

/** Sorts by code point, so that the order does not depend on UTF-16. */
export function sortedKeys(value: Readonly<Record<string, unknown>>): string[] {
  const keys = Object.keys(value).sort();
  return keys.some((key) => /[\ud800-\udfff]/.test(key)) ? keys.sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b))) : keys;
}

/** The digits of a number as the server sent them. */
export function numberText(value: unknown): string | undefined {
  if (typeof value === "number" || typeof value === "bigint") return Object.is(value, -0) ? "-0" : String(value);
  return isRawNumber(value) ? value.rawJSON : undefined;
}

const JSON_ESCAPES: Record<string, string> = { "<": "\\u003c", ">": "\\u003e", "&": "\\u0026", "\u2028": "\\u2028", "\u2029": "\\u2029" };

function jsonString(text: string): string {
  return JSON.stringify(text.isWellFormed() ? text : text.toWellFormed()).replace(/[<>&\u2028\u2029]/g, (char) => JSON_ESCAPES[char]!);
}

/** JSON text. With `indent` it spans lines, two spaces per level. */
export function toJson(value: unknown, indent = false, level = 0): string {
  if (value === null || value === undefined) return "null";
  const number = numberText(value);
  if (number !== undefined) return number;
  if (typeof value === "string") return jsonString(value);
  if (typeof value === "boolean") return String(value);
  const open = indent ? `\n${"  ".repeat(level + 1)}` : "";
  const close = indent ? `\n${"  ".repeat(level)}` : "";
  if (Array.isArray(value)) return value.length === 0 ? "[]" : `[${open}${value.map((item) => toJson(item, indent, level + 1)).join(`,${open}`)}${close}]`;
  const entries = value instanceof Ordered ? value.entries : sortedKeys(value as Record<string, unknown>).map((key) => [key, (value as Record<string, unknown>)[key]] as const);
  if (entries.length === 0) return "{}";
  return `{${open}${entries.map(([key, item]) => `${jsonString(key)}:${indent ? " " : ""}${toJson(item, indent, level + 1)}`).join(`,${open}`)}${close}}`;
}

/** One-line text for a value in a table: `[a b]`, `map[key:value]`, `<nil>`. */
export function toText(value: unknown): string {
  if (value === null || value === undefined) return "<nil>";
  const number = numberText(value);
  if (number !== undefined) return number;
  if (Array.isArray(value)) return `[${value.map(toText).join(" ")}]`;
  if (value instanceof Ordered) return toText(Object.fromEntries(value.entries));
  if (isObject(value)) return `map[${sortedKeys(value).map((key) => `${key}:${toText(value[key])}`).join(" ")}]`;
  return String(value);
}

/** A list with every text in quotes: `["a" "b"]`. */
export function quotedList(value: unknown): string {
  return `[${(Array.isArray(value) ? value : []).map((item) => quote(String(item))).join(" ")}]`;
}

const QUOTE_ESCAPES: Record<string, string> = { "\n": "\\n", "\r": "\\r", "\t": "\\t", "\b": "\\b", "\f": "\\f", "\v": "\\v", "\x07": "\\a", '"': '\\"', "\\": "\\\\" };

/** Text in double quotes, with escapes for what a terminal would not show. */
export function quote(text: string): string {
  // eslint-disable-next-line no-control-regex
  return `"${text.replace(/["\\\x00-\x1f\x7f]/g, (char) => QUOTE_ESCAPES[char] ?? `\\x${char.charCodeAt(0).toString(16).padStart(2, "0")}`)}"`;
}

/** A duration like "1h30m0s", "250ms" or "0s". */
export function durationText(ns: bigint): string {
  if (ns === 0n) return "0s";
  const sign = ns < 0n ? "-" : "";
  const size = ns < 0n ? -ns : ns;
  const decimal = (value: bigint, scale: bigint, digits: number): string => {
    const rest = (value % scale).toString().padStart(digits, "0").replace(/0+$/, "");
    return `${value / scale}${rest === "" ? "" : `.${rest}`}`;
  };
  if (size < 1_000n) return `${sign}${size}ns`;
  if (size < 1_000_000n) return `${sign}${decimal(size, 1_000n, 3)}µs`;
  if (size < 1_000_000_000n) return `${sign}${decimal(size, 1_000_000n, 6)}ms`;
  const minutes = size / 60_000_000_000n;
  const seconds = decimal(size % 60_000_000_000n, 1_000_000_000n, 9);
  if (minutes === 0n) return `${sign}${seconds}s`;
  if (minutes < 60n) return `${sign}${minutes}m${seconds}s`;
  return `${sign}${minutes / 60n}h${minutes % 60n}m${seconds}s`;
}

/** The same without parts that are zero at the end: "1h30m", "768h". */
export function shortDuration(ns: bigint): string {
  const text = durationText(ns);
  if (text.endsWith("m0s")) return text.endsWith("h0m0s") ? text.slice(0, -4) : text.slice(0, -2);
  return text;
}

export function shortSeconds(seconds: number): string {
  return shortDuration(BigInt(Math.trunc(seconds)) * 1_000_000_000n);
}
