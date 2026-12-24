import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";

const BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/** Uniform choice from an alphabet of up to 256 characters. Bytes that would skew the choice are thrown away. */
export function randomFrom(alphabet: string, length: number): string {
  const letters = Array.from(alphabet);
  if (letters.length === 0 || letters.length > 256) throw new RangeError("an alphabet needs 1 to 256 characters");
  const limit = 256 - (256 % letters.length);
  let out = "";
  for (let count = 0; count < length;) {
    for (const byte of randomBytes((length - count) * 2)) {
      if (byte >= limit || count === length) continue;
      out += letters[byte % letters.length];
      count++;
    }
  }
  return out;
}

export function base62(length: number): string {
  return randomFrom(BASE62, length);
}

/** Random identifier in 8-4-4-4-12 layout. */
export function uuid(): string {
  return randomUUID();
}

export function formatUuid(bytes: Uint8Array): string {
  const hex = Buffer.from(bytes).toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

export function randomHex(bytes: number): string {
  return randomBytes(bytes).toString("hex");
}

export function sha256Hex(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

export function hmacSha256Hex(key: string | Uint8Array, data: string | Uint8Array): string {
  return createHmac("sha256", key).update(data).digest("hex");
}

/** Compares without leaking where the first difference is. */
export function safeEqual(a: string | Uint8Array, b: string | Uint8Array): boolean {
  const left = Buffer.from(a as Uint8Array);
  const right = Buffer.from(b as Uint8Array);
  if (left.length !== right.length) {
    timingSafeEqual(left, left);
    return false;
  }
  return timingSafeEqual(left, right);
}
