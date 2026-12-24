/** Signs revocation lists that the caller puts together. */
import { parsePem, oid } from "../../../crypto/asn1.ts";
import { createCrl, crlEntry, crlNumber, crlPem, deltaOf, parseCrl, type ParsedCrl } from "../../../crypto/crl.ts";
import { OID, extension, type Extension } from "../../../crypto/x509.ts";
import { type FieldData, type PathSpec, named } from "../../../logical/framework.ts";
import type { Response } from "../../../logical/types.ts";
import { parseTimeNs, parseTtl } from "../../../util/duration.ts";
import { badRequest, errorMessage } from "../../../util/errors.ts";
import { isObject, plainNumber } from "../../../util/json.ts";
import { authorityId, compareSerials } from "./crl.ts";
import { issuerField, type Fields } from "./fields.ts";
import { revocationSignature, signerFor, type CaStore, type Signer } from "./state.ts";
import { quote } from "../../../util/quote.ts";

const COMMON: Fields = {
  ...issuerField, crl_number: { type: "int", description: "Number of the list." }, delta_crl_base_number: { type: "int", description: "Number of the full list this delta list builds on.", default: -1 },
  format: { type: "string", description: "Format of the answer: pem or der.", default: "pem" }, next_update: { type: "string", description: "How long the list is good for.", default: "72h" },
};

interface Options {
  readonly number: number;
  readonly base: number;
  readonly lifetime: number;
  readonly der: boolean;
}

function options(data: FieldData, formatFirst: boolean): Options {
  const [number, base, format] = [data.number("crl_number"), data.number("delta_crl_base_number"), data.string("format").toLowerCase()];
  const checkFormat = (): void => {
    if (format !== "pem" && format !== "der") throw badRequest(`unknown format value of ${data.string("format")}`);
  };
  if (formatFirst) checkFormat();
  let lifetime: number;
  try {
    lifetime = parseTtl(data.string("next_update"));
  } catch (error) {
    throw badRequest(`invalid value for next_update: ${errorMessage(error)}`);
  }
  if (number < 0) throw badRequest("crl_number parameter must be 0 or greater");
  if (base < -1) throw badRequest("delta_crl_base_number parameter must be -1 or greater");
  if (lifetime <= 0) throw badRequest("next_update parameter must be greater than 0");
  checkFormat();
  return { number, base, lifetime, der: format === "der" };
}

interface Entry {
  readonly serial: Buffer;
  readonly der: Buffer;
}

function signList(signer: Signer, given: Options, entries: Entry[], more: readonly Extension[]): Response {
  const now = new Date();
  const der = createCrl({
    issuer: signer.certificate.subjectDer, thisUpdate: now, nextUpdate: new Date(now.getTime() + given.lifetime * 1000), entries: entries.map((entry) => entry.der),
    extensions: [extension.authorityKeyId(authorityId(signer)), crlNumber(given.number), ...(given.base >= 0 ? [deltaOf(given.base)] : []), ...more],
  }, signer.key.key, revocationSignature(signer));
  return { data: { crl: given.der ? der.toString("base64") : `${crlPem(der)}\n` } };
}

export function listPaths(ca: CaStore): PathSpec[] {
  const signer = async (data: FieldData): Promise<Signer> => {
    try {
      return signerFor(await ca.state(), data.string("issuer_ref"), "crl-signing");
    } catch (error) {
      throw badRequest(`failed to resolve issuer issuer_ref: ${errorMessage(error)}`);
    }
  };
  return [
    {
      pattern: `issuer/${named("issuer_ref")}/sign-revocation-list`, summary: "Signs a revocation list with the given entries.",
      fields: {
        ...COMMON, revoked_certs: { type: "list", description: "Entries with serial_number, revocation_time and extensions." }, extensions: { type: "list", description: "Extensions of the list with id, critical and value." },
      },
      operations: {
        update: async (_r, data) => {
          const given = options(data, false);
          const entries = objects(data.any("revoked_certs")).map(entryFrom);
          const more = extensionsFrom(data.any("extensions"), [[OID.crlNumber, "crl number"], [OID.deltaCrl, "delta crl"], [OID.authorityKeyId, "authority key"]]);
          return signList(await signer(data), given, entries, more);
        },
      },
    },
    {
      pattern: `issuer/${named("issuer_ref")}/resign-crls`, summary: "Puts several revocation lists of an issuer together and signs the result.", fields: { ...COMMON, crls: { type: "string-list", description: "Revocation lists in PEM." } },
      operations: {
        update: async (_r, data) => {
          const given = options(data, true);
          const lists = data.list("crls").map(readList);
          const issuer = await signer(data);
          const wrong = lists.findIndex((list) => !list.isSignedBy(issuer.certificate.publicKey));
          if (wrong >= 0) throw badRequest(`CRL index: ${wrong} was not signed by requested issuer`);
          const merged = new Map<string, Entry>();
          for (const list of lists) for (const one of list.entries) if (!merged.has(one.serial.toString("hex"))) merged.set(one.serial.toString("hex"), { serial: one.serial, der: crlEntry(one.serial, one.revoked) });
          return signList(issuer, given, [...merged.values()].sort((a, b) => compareSerials(a.serial, b.serial)), []);
        },
      },
    },
  ];
}

function readList(text: string, index: number): ParsedCrl {
  const blocks = parsePem(text);
  if (blocks.length !== 1) throw badRequest(`failed decoding crl ${index}: invalid crl; should be one PEM block only`);
  if (blocks[0]!.label.endsWith("CERTIFICATE")) throw badRequest(`failed decoding crl ${index}: x509: unsupported crl version`);
  try {
    return parseCrl(blocks[0]!.der);
  } catch (error) {
    throw badRequest(`failed decoding crl ${index}: ${errorMessage(error)}`);
  }
}

/** The objects of a list. Anything else in it is passed over. */
const objects = (given: unknown): Record<string, unknown>[] => (Array.isArray(given) ? given : []).filter(isObject);

function entryFrom(given: Record<string, unknown>, index: number): Entry {
  const fail = (field: string, why: string): Error => badRequest(`failed parsing ${field} from entry ${index}: ${why}`);
  if (given["serial_number"] === undefined) throw fail("serial_number", "missing 'serial_number' field");
  const hex = String(given["serial_number"]).replaceAll(/[:-]/g, "");
  const bad = [...hex].find((char) => !/[\da-fA-F]/.test(char));
  if (bad !== undefined) throw fail("serial_number", `'serial_number' failed converting to bytes: encoding/hex: invalid byte: U+${bad.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")} '${bad}'`);
  if (hex.length % 2 !== 0 || hex === "") throw fail("serial_number", "'serial_number' failed converting to bytes: encoding/hex: odd length hex string");
  const time = plainNumber(given["revocation_time"]);
  if (time === undefined) throw fail("revocation_time", "missing 'revocation_time' field");
  const ns = typeof time === "number" ? BigInt(Math.trunc(time)) * 1_000_000_000n : /^\d+$/.test(String(time)) ? BigInt(String(time)) * 1_000_000_000n : parseTimeNs(String(time));
  if (ns === undefined) throw fail("revocation_time", `failed parsing time ${String(time)}: could not parse string as date and time`);
  let extensions: Extension[];
  try {
    extensions = extensionsFrom(given["extensions"], []);
  } catch (error) {
    throw badRequest(`failed parsing extensions from entry ${index}: ${errorMessage(error)}`);
  }
  let bytes = Buffer.from(hex, "hex");
  while (bytes.length > 1 && bytes[0] === 0) bytes = bytes.subarray(1);
  return { serial: bytes, der: crlEntry(bytes, new Date(Number(ns / 1_000_000n)), extensions) };
}

function extensionsFrom(given: unknown, reserved: readonly (readonly [string, string])[]): Extension[] {
  const seen = new Set<string>();
  const list: unknown[] = Array.isArray(given) ? given : [];
  return list.map((one, index) => {
    if (!isObject(one)) throw badRequest(`extension entry ${index} not a map`);
    const fail = (why: string): Error => badRequest(`failed parsing extension entry ${index}: ${why}`);
    if (typeof one["id"] !== "string") throw fail("missing id field");
    const id = one["id"];
    const badPart = id.split(".").findIndex((part) => !/^\d+$/.test(part));
    if (badPart >= 0) throw fail(`failed parsing asn1 index element ${badPart} value ${id.split(".")[badPart]!}: strconv.Atoi: parsing ${quote(id.split(".")[badPart]!)}: invalid syntax`);
    try {
      oid(id);
    } catch {
      throw fail(`${id} is not a valid object identifier`);
    }
    const taken = reserved.find(([known]) => known === id);
    if (taken) throw fail(`${taken[1]} object identifier (${id}) is reserved`);
    if (seen.has(id)) throw badRequest(`duplicate extension id: ${id}`);
    seen.add(id);
    const critical = criticalFrom(one["critical"], fail);
    if (one["value"] === undefined) throw fail("missing 'value' field");
    const text = String(one["value"]);
    const wrong = text.search(/[^A-Za-z0-9+/=]/);
    if (wrong >= 0 || text.length % 4 !== 0) throw fail(`failed base64 decoding 'value' field: illegal base64 data at input byte ${Math.max(0, wrong >= 0 ? wrong : text.length - (text.length % 4))}`);
    return { oid: id, critical, value: Buffer.from(text, "base64") };
  });
}

function criticalFrom(value: unknown, fail: (why: string) => Error): boolean {
  const plain = plainNumber(value);
  if (plain === undefined || typeof plain === "boolean") return plain === true;
  if (typeof plain === "number") return plain !== 0;
  if (["1", "t", "T", "TRUE", "true", "True"].includes(String(plain))) return true;
  if (["0", "f", "F", "FALSE", "false", "False", ""].includes(String(plain))) return false;
  throw fail(`critical field value failed to be parsed: cannot parse '' as bool: strconv.ParseBool: parsing ${quote(String(plain))}: invalid syntax`);
}
