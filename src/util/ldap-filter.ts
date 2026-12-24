import { explicit, implicit, octetString, sequence } from "../crypto/asn1.ts";

/** Search filters (RFC 4515) and names (RFC 4514) in their text form. */

export class FilterError extends Error {
  override readonly name = "FilterError";
}

const MAX_DEPTH = 64;
const HEX = /^[0-9a-fA-F]{2}$/;

/** A value made safe for use inside of a filter. */
export function escapeFilter(value: string): string {
  let out = "";
  for (const byte of Buffer.from(value)) {
    const plain = byte >= 0x20 && byte < 0x7f && byte !== 0x28 && byte !== 0x29 && byte !== 0x2a && byte !== 0x5c;
    out += plain ? String.fromCharCode(byte) : `\\${byte.toString(16).padStart(2, "0")}`;
  }
  return out;
}

/** A value made safe for use inside of a distinguished name. */
export function escapeDn(value: string): string {
  return [...value].map((char, index, all) => {
    if ('\\,+"<>;=#'.includes(char)) return `\\${char}`;
    if (char === " " && (index === 0 || index === all.length - 1)) return "\\ ";
    if (char < " " || char === "\x7f") return `\\${char.charCodeAt(0).toString(16).padStart(2, "0")}`;
    return char;
  }).join("");
}

/** The parts of a name, leaf first. Undefined when the text is not a name. */
export function parseDn(text: string): { type: string; value: string }[] | undefined {
  const out: { type: string; value: string }[] = [];
  let at = 0;
  while (at < text.length) {
    const equals = text.indexOf("=", at);
    if (equals < 0) return undefined;
    const type = text.slice(at, equals).trim();
    if (!/^[A-Za-z0-9][A-Za-z0-9.-]*$/.test(type)) return undefined;
    const part = readDnValue(text, equals + 1);
    if (!part) return undefined;
    out.push({ type, value: part.value });
    at = part.end;
  }
  return out;
}

/** Reads up to the next separator that is not escaped. */
function readDnValue(text: string, start: number): { value: string; end: number } | undefined {
  const bytes: Buffer[] = [];
  let at = start;
  while (text[at] === " ") at++;
  // Spaces at the end only count when they are escaped.
  let kept = 0;
  while (at < text.length && !",;+".includes(text[at]!)) {
    if (text[at] === "\\") {
      const hex = text.slice(at + 1, at + 3);
      if (HEX.test(hex)) bytes.push(Buffer.from(hex, "hex"));
      else if (at + 1 < text.length) bytes.push(Buffer.from(text[at + 1]!));
      else return undefined;
      at += HEX.test(hex) ? 3 : 2;
      kept = bytes.length;
      continue;
    }
    const char = String.fromCodePoint(text.codePointAt(at)!);
    bytes.push(Buffer.from(char));
    if (char !== " ") kept = bytes.length;
    at += char.length;
  }
  return { value: Buffer.concat(bytes.slice(0, kept)).toString(), end: at + 1 };
}

/** The binary form of a filter, as searches send it. */
export function compileFilter(text: string): Buffer {
  const { bytes, end } = readFilter(text, 0, 0);
  if (end !== text.length) throw new FilterError("unexpected text after the filter");
  return bytes;
}

interface Compiled {
  readonly bytes: Buffer;
  readonly end: number;
}

function readFilter(text: string, start: number, depth: number): Compiled {
  if (text[start] !== "(") throw new FilterError("filter does not start with an '('");
  if (depth > MAX_DEPTH) throw new FilterError("filter is nested too deeply");
  const kind = text[start + 1];
  if (kind !== "&" && kind !== "|" && kind !== "!") return readItem(text, start + 1);
  const parts: Buffer[] = [];
  let at = start + 2;
  while (text[at] === "(") {
    const part = readFilter(text, at, depth + 1);
    parts.push(part.bytes);
    at = part.end;
  }
  if (text[at] !== ")") throw new FilterError("unexpected end of filter");
  if (kind === "!" && parts.length !== 1) throw new FilterError("'!' takes exactly one filter");
  return { bytes: explicit(kind === "&" ? 0 : kind === "|" ? 1 : 2, ...parts), end: at + 1 };
}

/** One comparison, up to its closing bracket. */
function readItem(text: string, start: number): Compiled {
  const close = text.indexOf(")", start);
  if (close < 0) throw new FilterError("unexpected end of filter");
  const item = text.slice(start, close);
  if (item.includes("(")) throw new FilterError("unexpected '(' in a filter");
  const equals = item.indexOf("=");
  if (equals <= 0) throw new FilterError("filter has no comparison");
  const value = item.slice(equals + 1);
  const mark = item[equals - 1]!;
  const attribute = item.slice(0, "<>~:".includes(mark) ? equals - 1 : equals).trim();
  if (mark === ":") return { bytes: readMatchingRule(attribute, value), end: close + 1 };
  if (!/^[A-Za-z0-9][A-Za-z0-9;.-]*$/.test(attribute)) throw new FilterError("filter has an invalid attribute name");
  const name = octetString(Buffer.from(attribute));
  const tag = { ">": 5, "<": 6, "~": 8 }[mark];
  if (tag !== undefined) return { bytes: explicit(tag, name, octetString(unescape(value))), end: close + 1 };
  if (value === "*") return { bytes: implicit(7, Buffer.from(attribute)), end: close + 1 };
  if (!value.includes("*")) return { bytes: explicit(3, name, octetString(unescape(value))), end: close + 1 };
  return { bytes: explicit(4, name, substrings(value)), end: close + 1 };
}

function substrings(value: string): Buffer {
  const pieces = value.split("*");
  const parts = pieces.flatMap((piece, index) => {
    if (piece === "") return [];
    return [implicit(index === 0 ? 0 : index === pieces.length - 1 ? 2 : 1, unescape(piece))];
  });
  if (parts.length === 0) throw new FilterError("filter has an empty pattern");
  return sequence(...parts);
}

/** `attribute:dn:rule:=value`, of which only one of attribute and rule has to be there. */
function readMatchingRule(left: string, value: string): Buffer {
  const [attribute = "", ...rest] = left.split(":");
  const dn = rest[0]?.toLowerCase() === "dn";
  const rules = dn ? rest.slice(1) : rest;
  const rule = rules[0] ?? "";
  if (rules.length > 1 || (!attribute && !rule) || !/^[A-Za-z0-9;.-]*$/.test(attribute + rule)) throw new FilterError("filter has an invalid matching rule");
  return explicit(9,
    ...(rule ? [implicit(1, Buffer.from(rule))] : []),
    ...(attribute ? [implicit(2, Buffer.from(attribute))] : []),
    implicit(3, unescape(value)),
    ...(dn ? [implicit(4, Buffer.from([0xff]))] : []));
}

function unescape(value: string): Buffer {
  const parts: Buffer[] = [];
  let at = 0;
  for (;;) {
    const slash = value.indexOf("\\", at);
    parts.push(Buffer.from(value.slice(at, slash < 0 ? undefined : slash)));
    if (slash < 0) return Buffer.concat(parts);
    const hex = value.slice(slash + 1, slash + 3);
    if (!HEX.test(hex)) throw new FilterError("invalid characters for escape in filter");
    parts.push(Buffer.from(hex, "hex"));
    at = slash + 3;
  }
}
