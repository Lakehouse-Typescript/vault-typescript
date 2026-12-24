import { randomBytes } from "node:crypto";
import { safeEqual } from "../util/random.ts";

const ALPHABET = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const FORMAT = /^\$2[aby]\$(\d\d)\$([./A-Za-z0-9]{22})([./A-Za-z0-9]{31})$/;
/** "OrpheanBeholderScryDoubt" as big-endian words. */
const MAGIC = [0x4f727068, 0x65616e42, 0x65686f6c, 0x64657253, 0x63727944, 0x6f756274];
/** Milliseconds of work before other events get their turn. */
const SLICE = 3;

/** Blowfish starts from the digits of pi after the point: 18 words for the key schedule and 1024 for the substitution boxes. */
function piWords(count: number): Int32Array {
  const bits = BigInt(count * 32);
  const one = 1n << (bits + 64n);
  const arctan = (divisor: bigint): bigint => {
    const square = divisor * divisor;
    let power = one / divisor;
    let sum = power;
    for (let n = 3n, sign = -1n; power > 0n; n += 2n, sign = -sign) {
      power /= square;
      sum += sign * (power / n);
    }
    return sum;
  };
  const fraction = ((16n * arctan(5n) - 4n * arctan(239n)) & (one - 1n)) >> 64n;
  const bytes = Buffer.from(fraction.toString(16).padStart(count * 8, "0"), "hex");
  return Int32Array.from({ length: count }, (_, i) => bytes.readInt32BE(i * 4));
}

let start: Int32Array | undefined;

/** Encrypts the two words at `at` in place. */
function encipher(p: Int32Array, s: Int32Array, words: Int32Array, at: number): void {
  let left = words[at]! ^ p[0]!;
  let right = words[at + 1]!;
  for (let i = 1; i < 17; i += 2) {
    right ^= (((s[left >>> 24]! + s[256 | ((left >>> 16) & 255)]!) ^ s[512 | ((left >>> 8) & 255)]!) + s[768 | (left & 255)]!) ^ p[i]!;
    left ^= (((s[right >>> 24]! + s[256 | ((right >>> 16) & 255)]!) ^ s[512 | ((right >>> 8) & 255)]!) + s[768 | (right & 255)]!) ^ p[i + 1]!;
  }
  words[at] = right ^ p[17]!;
  words[at + 1] = left;
}

/** The first 72 bytes of the key, repeated as often as needed. */
function keyWords(key: Uint8Array): Int32Array {
  return Int32Array.from({ length: 18 }, (_, i) => [0, 1, 2, 3].reduce((word, j) => (word << 8) | key[(i * 4 + j) % key.length]!, 0));
}

function expand(p: Int32Array, s: Int32Array, key: Int32Array, salt: Int32Array | undefined): void {
  for (let i = 0; i < 18; i++) p[i]! ^= key[i]!;
  const block = new Int32Array(2);
  let turn = 0;
  for (const target of [p, s]) {
    for (let i = 0; i < target.length; i += 2) {
      if (salt) {
        block[0]! ^= salt[turn]!;
        block[1]! ^= salt[turn + 1]!;
        turn ^= 2;
      }
      encipher(p, s, block, 0);
      target[i] = block[0]!;
      target[i + 1] = block[1]!;
    }
  }
}

function encode(bytes: Uint8Array): string {
  const bits = [...bytes].map((b) => b.toString(2).padStart(8, "0")).join("");
  return (bits.match(/.{1,6}/g) ?? []).map((group) => ALPHABET[parseInt(group.padEnd(6, "0"), 2)]!).join("");
}

function decode(text: string, length: number): Buffer {
  const bits = [...text].map((char) => ALPHABET.indexOf(char).toString(2).padStart(6, "0")).join("");
  return Buffer.from(Array.from({ length }, (_, i) => parseInt(bits.slice(i * 8, i * 8 + 8), 2)));
}

/** 23 bytes for a password, a salt of 16 bytes and a cost. Gives way to other events while it runs. */
async function digest(password: string, saltBytes: Buffer, cost: number): Promise<Buffer> {
  start ??= piWords(18 + 1024);
  const p = start.slice(0, 18);
  const s = start.slice(18);
  const key = keyWords(Buffer.concat([Buffer.from(password), Buffer.from([0])]));
  const salt = Int32Array.from({ length: 4 }, (_, i) => saltBytes.readInt32BE(i * 4));
  const saltKey = keyWords(saltBytes);
  expand(p, s, key, salt);
  let since = performance.now();
  for (let round = 2 ** cost; round > 0; round--) {
    expand(p, s, key, undefined);
    expand(p, s, saltKey, undefined);
    if ((round & 7) === 0 && performance.now() - since > SLICE) {
      await new Promise((resolve) => setImmediate(resolve));
      since = performance.now();
    }
  }
  const words = Int32Array.from(MAGIC);
  for (let i = 0; i < 64; i++) for (let at = 0; at < 6; at += 2) encipher(p, s, words, at);
  const out = Buffer.alloc(24);
  words.forEach((word, i) => out.writeInt32BE(word, i * 4));
  return out.subarray(0, 23);
}

export async function bcryptHash(password: string, cost = 10, salt: Uint8Array = randomBytes(16)): Promise<string> {
  const bytes = Buffer.from(salt);
  return `$2a$${String(cost).padStart(2, "0")}$${encode(bytes)}${encode(await digest(password, bytes, cost))}`;
}

/** Cost of a hash in bcrypt format, or undefined for anything else. */
export function bcryptCost(hash: string): number | undefined {
  const cost = FORMAT.exec(hash)?.[1];
  return cost === undefined ? undefined : Number(cost);
}

/** Checks a password. A hash that is not in order fits no password. */
export async function bcryptVerify(password: string, hash: string): Promise<boolean> {
  const [, cost = "", salt = "", key = ""] = FORMAT.exec(hash) ?? [];
  if (Number(cost) < 4 || Number(cost) > 31) return false;
  return safeEqual(await digest(password, decode(salt, 16), Number(cost)), decode(key, 23));
}
