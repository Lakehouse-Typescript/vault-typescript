import { createHmac, randomBytes } from "node:crypto";
import { encodeQr, qrPng } from "../util/qr.ts";
import { safeEqual } from "../util/random.ts";

/** Time-based one-time passwords (RFC 6238). */

export const TOTP_ALGORITHMS = { SHA1: "sha1", SHA256: "sha256", SHA512: "sha512" } as const;
export type TotpAlgorithm = keyof typeof TOTP_ALGORITHMS;

export function isTotpAlgorithm(name: string): name is TotpAlgorithm {
  return Object.hasOwn(TOTP_ALGORITHMS, name);
}

export interface TotpKey {
  /** Shared secret in base32. */
  readonly secret: string;
  readonly algorithm: TotpAlgorithm;
  /** 6 or 8. */
  readonly digits: number;
  /** Seconds a code lasts. */
  readonly period: number;
  /** Periods before and after the current one whose codes are accepted too. */
  readonly skew: number;
}

const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function encodeBase32(data: Uint8Array): string {
  let out = "";
  let bits = 0;
  let value = 0;
  for (const byte of data) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += BASE32[(value >> bits) & 31];
    }
    value &= 0xff;
  }
  return bits > 0 ? out + BASE32[(value << (5 - bits)) & 31] : out;
}

/** Decodes base32 in any case, with or without "=" at the end. Throws on anything else and names the byte that is wrong. */
export function decodeBase32(text: string): Buffer {
  const bytes = Buffer.from(text);
  const padded = Buffer.concat([bytes, Buffer.alloc((8 - (bytes.length % 8)) % 8, "=")]).toString("latin1").replace(/[\r\n]/g, "");
  const bad = (at: number): Error => new Error(`illegal base32 data at input byte ${at}`);
  const out: number[] = [];
  let bits = 0;
  let value = 0;
  for (let i = 0; i < padded.length; i++) {
    const char = padded[i]!;
    const place = i % 8;
    if (char === "=" && place >= 2 && padded.length - i <= 8) {
      if (padded.length % 8 !== 0) throw bad(padded.length);
      const other = /[^=]/.exec(padded.slice(i));
      if (other) throw bad(i + other.index - 1);
      if (place === 3 || place === 6) throw bad(i);
      return Buffer.from(out);
    }
    const digit = BASE32.indexOf(char >= "a" && char <= "z" ? char.toUpperCase() : char);
    if (digit < 0) throw bad(i);
    value = ((value << 5) | digit) & 0xfff;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((value >> bits) & 0xff);
    }
    if (place === 7) bits = value = 0;
  }
  if (padded.length % 8 !== 0) throw bad(padded.length);
  return Buffer.from(out);
}

/** A new shared secret in base32 without padding. */
export function generateTotpSecret(bytes = 20): string {
  return encodeBase32(randomBytes(bytes));
}

/** The code of one counter value (RFC 4226). */
export function hotpCode(key: TotpKey, counter: number): string {
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt(counter));
  const mac = createHmac(TOTP_ALGORITHMS[key.algorithm], decodeBase32(key.secret)).update(message).digest();
  const number = mac.readUInt32BE(mac.at(-1)! & 15) & 0x7fffffff;
  return String(number % 10 ** key.digits).padStart(key.digits, "0");
}

export function totpCounter(key: TotpKey, now = Date.now()): number {
  return Math.floor(now / 1000 / key.period);
}

export function totpCode(key: TotpKey, now = Date.now()): string {
  return hotpCode(key, totpCounter(key, now));
}

/**
 * Checks a code and returns the counter it belongs to, or undefined when it is wrong.
 * The caller has to remember accepted counters for `period * (2 * skew + 1)` seconds, so that no code works twice.
 */
export function validateTotp(key: TotpKey, code: string, now = Date.now()): number | undefined {
  const current = totpCounter(key, now);
  let found: number | undefined;
  for (let counter = Math.max(0, current - key.skew); counter <= current + key.skew; counter++) {
    if (safeEqual(hotpCode(key, counter), code)) found ??= counter;
  }
  return found;
}

/** Percent-encoding for both halves of the address. Authenticator apps expect "%20" for a space, not "+". */
function escape(text: string, keep: RegExp): string {
  let out = "";
  for (const char of text) out += keep.test(char) ? char : [...Buffer.from(char)].map((byte) => `%${byte.toString(16).toUpperCase().padStart(2, "0")}`).join("");
  return out;
}

/** The otpauth:// address that authenticator apps read. */
export function otpauthUrl(key: TotpKey, issuer: string, account: string): string {
  const label = escape(`${issuer}:${account}`, /[A-Za-z0-9$&+,\-./:;=@_~]/);
  return `otpauth://totp/${label}?algorithm=${key.algorithm}&digits=${key.digits}&issuer=${escape(issuer, /[A-Za-z0-9$&+\-.:=@_~]/)}&period=${key.period}&secret=${key.secret}`;
}

/** Larger pictures would keep the server busy for seconds. */
export const MAX_QR_SIZE = 8192;

/** QR code of an address as a square PNG in base64. Throws a QrError when it does not fit. */
export function totpBarcode(url: string, pixels = 200): string {
  return qrPng(encodeQr(url), pixels).toString("base64");
}
