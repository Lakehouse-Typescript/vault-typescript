/** Names in orders. */
import { isIP } from "node:net";
import { domainToUnicode, domainToASCII } from "node:url";
import { decodeIp, encodeIp } from "../../../../crypto/x509.ts";
import { isObject } from "../../../../util/json.ts";
import { refuse, type AcmeError } from "./errors.ts";
import type { Identifier } from "./store.ts";
import { quote } from "../../../../util/quote.ts";

const MOST_NAMES = 100;

/** Reads the names of a new order. */
export function identifiersFrom(payload: Readonly<Record<string, unknown>> | undefined): Identifier[] {
  const given = payload?.["identifiers"];
  if (given === undefined) throw refuse("malformed", "missing required identifiers argument");
  if (!Array.isArray(given)) throw refuse("malformed", `invalid type (${typeName(given)}) for field 'identifiers'`);
  if (given.length === 0) throw refuse("malformed", "no parsed identifiers were found");
  if (given.length > MOST_NAMES) throw refuse("malformed", `an order may have ${MOST_NAMES} identifiers at most`);
  return given.map(identifierFrom);
}

export function typeName(value: unknown): string {
  if (value === null) return "<nil>";
  if (Array.isArray(value)) return "[]interface {}";
  return { string: "string", number: "float64", boolean: "bool" }[typeof value as string] ?? "map[string]interface {}";
}

function identifierFrom(given: unknown): Identifier {
  if (!isObject(given)) throw refuse("malformed", `invalid type (${typeName(given)}) for value in 'identifiers'`);
  const text = (name: string): string => {
    const value = given[name];
    if (value === undefined) throw refuse("malformed", `missing ${name} argument for value in 'identifiers'`);
    if (typeof value !== "string") throw refuse("malformed", `invalid type for ${name} argument (${typeName(value)}) for value in 'identifiers'`);
    return value;
  };
  const [type, value] = [text("type"), text("value")];
  if (value === "") throw refuse("malformed", "value argument for value in 'identifiers' can not be blank");
  if (type === "ip") {
    if (isIP(value) === 0 || value.includes("%")) throw refuse("malformed", `value argument (${value}) failed validation: failed parsing as IP`);
    return { type, value };
  }
  if (type !== "dns") throw refuse("unsupportedIdentifier", `unsupported identifier type ${type}`);
  if (isIP(value) !== 0) throw refuse("malformed", `refusing to accept argument (${value}) as DNS type identifier: parsed OK as IP address`);
  checkDomain(value);
  return { type, value };
}

/** Only plain lower-case host names, with one star in front at most. */
function checkDomain(name: string): void {
  const fail = (why: string): AcmeError => refuse("malformed", `value argument (${name}) failed validation: ${why}`);
  if (/[^\x00-\x7f]/.test(name)) throw refuse("malformed", `value argument (${name}) failed IDNA round-tripping to ASCII`);
  if (name === "*") throw fail("invalid wildcard: wildcard must not be entire domain name; need at least two domain labels");
  const labels = name.split(".");
  if (labels.slice(1).some((label) => label.includes("*"))) throw fail("invalid wildcard: expected wildcard to only be present in left-most domain label");
  if (labels[0]!.includes("*") && labels[0] !== "*") throw fail("invalid wildcard: wildcard must be entire left-most label");
  const plain = labels[0] === "*" ? labels.slice(1) : labels;
  const odd = [...plain.join(".")].find((char) => !/[a-z0-9.-]/.test(char));
  if (odd !== undefined) throw fail(`idna: disallowed rune U+${odd.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}`);
  const domain = plain.join(".");
  if (domain.length > 253 || plain.some((label) => label === "" || label.length > 63 || label.startsWith("-") || label.endsWith("-"))) throw fail(`idna: invalid label ${quote(domain)}`);
  if (plain.some((label) => label.startsWith("xn--")) && domainToASCII(domainToUnicode(domain)) !== domain) throw fail(`idna: invalid label ${quote(domain)}`);
}

export const sameIp = (text: string): string => decodeIp(encodeIp(text));
