import { quote } from "../util/quote.ts";
/** Reading and writing DER, the binary form of certificates, keys and LDAP messages. */

export interface Asn1Node {
  /** First byte: class, constructed bit and number. */
  readonly tag: number;
  /** Content without tag and length. */
  readonly content: Buffer;
  /** Tag, length and content. */
  readonly raw: Buffer;
}

export const TAG = {
  boolean: 0x01, integer: 0x02, bitString: 0x03, octetString: 0x04, null: 0x05, oid: 0x06, enumerated: 0x0a, utf8String: 0x0c, printableString: 0x13, teletexString: 0x14, ia5String: 0x16,
  utcTime: 0x17, generalizedTime: 0x18, visibleString: 0x1a, universalString: 0x1c, bmpString: 0x1e, sequence: 0x30, set: 0x31,
} as const;

export class Asn1Error extends Error {
  override readonly name = "Asn1Error";
}

// ---- Writing ----------------------------------------------------------------------------------------------------

function lengthBytes(length: number): Buffer {
  if (length < 0x80) return Buffer.from([length]);
  const bytes: number[] = [];
  for (let rest = length; rest > 0; rest = Math.floor(rest / 256)) bytes.unshift(rest % 256);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

/** One value with any tag. */
export function tlv(tag: number, ...content: readonly Uint8Array[]): Buffer {
  const length = content.reduce((sum, part) => sum + part.length, 0);
  return Buffer.concat([Buffer.from([tag]), lengthBytes(length), ...content]);
}

export const sequence = (...items: readonly Uint8Array[]): Buffer => tlv(TAG.sequence, ...items);

/** A SET OF, sorted the way DER asks for. */
export const setOf = (...items: readonly Uint8Array[]): Buffer => tlv(TAG.set, ...[...items].sort(Buffer.compare));

export const octetString = (content: Uint8Array): Buffer => tlv(TAG.octetString, content);
export const bitString = (content: Uint8Array, unusedBits = 0): Buffer => tlv(TAG.bitString, Buffer.from([unusedBits]), content);
export const boolean = (value: boolean): Buffer => tlv(TAG.boolean, Buffer.from([value ? 0xff : 0]));
export const nullValue = (): Buffer => tlv(TAG.null);
export const utf8String = (text: string): Buffer => tlv(TAG.utf8String, Buffer.from(text));
export const ia5String = (text: string): Buffer => tlv(TAG.ia5String, Buffer.from(text, "latin1"));

/** [n] with other values inside. */
export const explicit = (number: number, ...items: readonly Uint8Array[]): Buffer => tlv(0xa0 | number, ...items);
/** [n] in place of the usual tag of a simple value. */
export const implicit = (number: number, content: Uint8Array): Buffer => tlv(0x80 | number, content);

export function integer(value: number | bigint | Uint8Array): Buffer {
  let bytes: Buffer;
  if (typeof value === "object") bytes = Buffer.from(value);
  else {
    let number = BigInt(value);
    if (number < 0n) {
      let size = 1;
      while (number < -(1n << BigInt(size * 8 - 1))) size++;
      number += 1n << BigInt(size * 8);
      return tlv(TAG.integer, Buffer.from(number.toString(16).padStart(size * 2, "0"), "hex"));
    }
    const hex = number.toString(16);
    bytes = Buffer.from(hex.length % 2 === 1 ? `0${hex}` : hex, "hex");
  }
  // Unsigned bytes become a positive number of the shortest form.
  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0) start++;
  bytes = bytes.subarray(start);
  if (bytes.length === 0) bytes = Buffer.from([0]);
  return tlv(TAG.integer, bytes[0]! >= 0x80 ? Buffer.concat([Buffer.from([0]), bytes]) : bytes);
}

export const enumerated = (value: number): Buffer => {
  const number = integer(value);
  number[0] = TAG.enumerated;
  return number;
};

export function oid(text: string): Buffer {
  if (!/^[0-2](?:\.\d+)+$/.test(text)) throw new Asn1Error(`invalid object identifier ${quote(text)}`);
  const parts = text.split(".").map(BigInt);
  if (parts[0]! < 2n && parts[1]! > 39n) throw new Asn1Error(`invalid object identifier ${quote(text)}`);
  const bytes: number[] = [];
  for (const part of [parts[0]! * 40n + parts[1]!, ...parts.slice(2)]) {
    const group = [Number(part & 0x7fn)];
    for (let rest = part >> 7n; rest > 0n; rest >>= 7n) group.unshift(Number(rest & 0x7fn) | 0x80);
    bytes.push(...group);
  }
  return tlv(TAG.oid, Buffer.from(bytes));
}

/** Certificate times use two-digit years up to 2049. */
export function time(date: Date): Buffer {
  const year = date.getUTCFullYear();
  return year >= 1950 && year < 2050 ? tlv(TAG.utcTime, Buffer.from(digitsOf(date).slice(2))) : generalizedTime(date);
}

export const generalizedTime = (date: Date): Buffer => tlv(TAG.generalizedTime, Buffer.from(digitsOf(date)));

function digitsOf(date: Date): string {
  return `${date.toISOString().replace(/[-:T]/g, "").slice(0, 14)}Z`;
}

// ---- Reading ----------------------------------------------------------------------------------------------------

/** Reads one value at the start of the bytes, or undefined when more bytes are needed. */
export function readNode(data: Buffer, offset = 0): { node: Asn1Node; end: number } | undefined {
  if (data.length < offset + 2) return undefined;
  const tag = data[offset]!;
  if ((tag & 0x1f) === 0x1f) throw new Asn1Error("tags above 30 are not supported");
  let at = offset + 1;
  let length = data[at++]!;
  if (length === 0x80) throw new Asn1Error("indefinite lengths are not supported");
  if (length > 0x80) {
    const count = length & 0x7f;
    if (count > 6) throw new Asn1Error("length is too large");
    if (data.length < at + count) return undefined;
    length = data.readUIntBE(at, count);
    at += count;
  }
  if (data.length < at + length) return undefined;
  return { node: { tag, content: data.subarray(at, at + length), raw: data.subarray(offset, at + length) }, end: at + length };
}

/** Reads one value and expects nothing after it. */
export function parseDer(data: Uint8Array): Asn1Node {
  const buffer = Buffer.from(data.buffer, data.byteOffset, data.byteLength);
  const found = readNode(buffer);
  if (!found) throw new Asn1Error("data is truncated");
  if (found.end !== buffer.length) throw new Asn1Error("trailing data");
  return found.node;
}

/** The values inside a constructed one. */
export function children(node: Asn1Node): Asn1Node[] {
  const out: Asn1Node[] = [];
  let at = 0;
  while (at < node.content.length) {
    const found = readNode(node.content, at);
    if (!found) throw new Asn1Error("data is truncated");
    out.push(found.node);
    at = found.end;
  }
  return out;
}

/** The values inside, after a check of the tag. */
export function inside(node: Asn1Node | undefined, tag: number): Asn1Node[] {
  return children(expect(node, tag));
}

export function expect(node: Asn1Node | undefined, tag: number): Asn1Node {
  if (!node) throw new Asn1Error("a value is missing");
  if (node.tag !== tag) throw new Asn1Error(`unexpected tag 0x${node.tag.toString(16)}, expected 0x${tag.toString(16)}`);
  return node;
}

export function readInteger(node: Asn1Node): bigint {
  if (node.content.length === 0) throw new Asn1Error("empty number");
  const value = BigInt(`0x${node.content.toString("hex")}`);
  return node.content[0]! >= 0x80 ? value - (1n << BigInt(node.content.length * 8)) : value;
}

/** Longest identifier and longest part of one. A part of 19 bytes holds a UUID, the largest number in use. */
const OID_BYTES = 256;
const OID_PART_BYTES = 19;

/** The limits matter: turning one endless number into decimal digits would stop the server for minutes. */
export function readOid(node: Asn1Node): string {
  const { content } = node;
  if (content.length === 0 || content.length > OID_BYTES || content.at(-1)! >= 0x80) throw new Asn1Error("invalid object identifier");
  const out: bigint[] = [];
  let value = 0n;
  let size = 0;
  for (const byte of content) {
    if (++size > OID_PART_BYTES || (size === 1 && byte === 0x80)) throw new Asn1Error("invalid object identifier");
    value = (value << 7n) | BigInt(byte & 0x7f);
    if (byte >= 0x80) continue;
    if (out.length === 0) out.push(value < 40n ? 0n : value < 80n ? 1n : 2n, value < 40n ? value : value < 80n ? value - 40n : value - 80n);
    else out.push(value);
    value = 0n;
    size = 0;
  }
  return out.join(".");
}

export function readBitString(node: Asn1Node): Buffer {
  return node.content.subarray(1);
}

/** A signature or key, which always fills its bytes. */
export function readBytes(node: Asn1Node | undefined): Buffer {
  const { content } = expect(node, TAG.bitString);
  if (content[0] !== 0) throw new Asn1Error("a bit string that has to fill its bytes does not");
  return content.subarray(1);
}

/** Text of any of the string types. */
export function readText(node: Asn1Node): string {
  if (node.tag === TAG.bmpString) return Buffer.from(node.content).swap16().toString("utf16le");
  if (node.tag === TAG.teletexString) return node.content.toString("latin1");
  return node.content.toString("utf8");
}

export function readTime(node: Asn1Node): Date {
  const text = node.content.toString("latin1");
  const match = node.tag === TAG.utcTime ? /^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?Z$/.exec(text) : /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(?:\.\d+)?Z$/.exec(text);
  if (!match) throw new Asn1Error(`invalid time ${quote(text)}`);
  const [, year, ...rest] = match;
  const [month, day, hour, minute, second = 0] = rest.map((part) => Number(part ?? 0));
  const full = year!.length === 2 ? Number(year) + (Number(year) >= 50 ? 1900 : 2000) : Number(year);
  return new Date(Date.UTC(full, month! - 1, day, hour, minute, second));
}

// ---- PEM --------------------------------------------------------------------------------------------------------

export interface PemBlock {
  readonly label: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly der: Buffer;
}

export function toPem(label: string, der: Uint8Array): string {
  return `-----BEGIN ${label}-----\n${Buffer.from(der).toString("base64").replace(/.{64}(?=.)/g, "$&\n")}\n-----END ${label}-----`;
}

/** All PEM blocks in a text. Reads the text once, however many blocks lack an end. */
export function parsePem(text: string): PemBlock[] {
  const out: PemBlock[] = [];
  let at = 0;
  let end = -1;
  for (;;) {
    const start = text.indexOf("-----BEGIN ", at);
    if (start < 0) return out;
    if (end < start) end = text.indexOf("-----END ", start);
    if (end < 0) return out;
    at = start + 11;
    const labelEnd = text.indexOf("-----", at);
    const label = text.slice(at, Math.min(labelEnd, at + 100));
    const again = text.indexOf("-----BEGIN ", at);
    // A new beginning before the end: this one was never finished.
    if (labelEnd > end || (again >= 0 && again < end) || !text.startsWith(`${label}-----`, end + 9)) continue;
    const block = readPemBody(label, text.slice(labelEnd + 5, end));
    if (block) out.push(block);
    at = end + 9;
  }
}

function readPemBody(label: string, body: string): PemBlock | undefined {
  const headers: Record<string, string> = {};
  const base64 = body.split(/\r?\n/).filter((line) => {
    const colon = line.indexOf(":");
    if (colon > 0) headers[line.slice(0, colon)] = line.slice(colon + 1).trim();
    return colon <= 0;
  }).join("").replace(/\s+/g, "");
  return /^[A-Za-z0-9+/]*={0,2}$/.test(base64) ? { label, headers, der: Buffer.from(base64, "base64") } : undefined;
}
