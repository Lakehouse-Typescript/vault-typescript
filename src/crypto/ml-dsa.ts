/**
 * ML-DSA, the signatures of FIPS 204 that quantum computers can't forge.
 *
 * Node 22 has SHAKE but not the scheme itself, so it stands here. Keys look like those of Node where it matters.
 */
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { TAG, bitString, children, expect, implicit, inside, integer, octetString, oid, parseDer, readBitString, readOid, sequence } from "./asn1.ts";

const Q = 8_380_417;
const Q_INVERSE = 1 / Q;
const N = 256;
/** Bits that are cut off the public key. */
const D = 13;

interface Parameters {
  readonly k: number;
  readonly l: number;
  readonly eta: number;
  readonly tau: number;
  readonly omega: number;
  readonly gamma1Bits: number;
  readonly gamma2: number;
  /** Bytes of the challenge. */
  readonly challenge: number;
  readonly oid: string;
}

const SETS = {
  "ml-dsa-44": { k: 4, l: 4, eta: 2, tau: 39, omega: 80, gamma1Bits: 17, gamma2: (Q - 1) / 88, challenge: 32, oid: "2.16.840.1.101.3.4.3.17" },
  "ml-dsa-65": { k: 6, l: 5, eta: 4, tau: 49, omega: 55, gamma1Bits: 19, gamma2: (Q - 1) / 32, challenge: 48, oid: "2.16.840.1.101.3.4.3.18" },
  "ml-dsa-87": { k: 8, l: 7, eta: 2, tau: 60, omega: 75, gamma1Bits: 19, gamma2: (Q - 1) / 32, challenge: 64, oid: "2.16.840.1.101.3.4.3.19" },
} as const satisfies Record<string, Parameters>;

export type MlDsaSet = keyof typeof SETS;
export const ML_DSA_SETS = Object.keys(SETS) as MlDsaSet[];
export const isMlDsaSet = (name: string): name is MlDsaSet => Object.hasOwn(SETS, name);
export const mlDsaOid = (set: MlDsaSet): string => SETS[set].oid;
export const mlDsaSetOf = (id: string): MlDsaSet | undefined => ML_DSA_SETS.find((set) => SETS[set].oid === id);

type Poly = Int32Array;

// ---- Arithmetic ------------------------------------------------------------------------------------------------

/** Both factors are below 2^23, so the product is exact and the quotient is off by one at most. */
function multiply(a: number, b: number): number {
  const product = a * b;
  const rest = product - Math.floor(product * Q_INVERSE) * Q;
  return rest === Q ? 0 : rest;
}

const reduce = (a: number): number => ((a % Q) + Q) % Q;
/** The same number between -q/2 and q/2. */
const centered = (a: number): number => (a > (Q - 1) / 2 ? a - Q : a);

const ZETAS = ((): Int32Array => {
  const powers = new Int32Array(N);
  for (let i = 0, power = 1; i < N; i++, power = multiply(power, 1753)) powers[i] = power;
  return Int32Array.from({ length: N }, (_, i) => {
    let reversed = 0;
    for (let bit = 0; bit < 8; bit++) reversed |= ((i >> bit) & 1) << (7 - bit);
    return powers[reversed]!;
  });
})();

/** In place. Takes and gives numbers from 0 to q - 1. */
function ntt(w: Poly): Poly {
  for (let half = 128, m = 0; half >= 1; half >>= 1) {
    for (let start = 0; start < N; start += 2 * half) {
      const zeta = ZETAS[++m]!;
      for (let j = start; j < start + half; j++) {
        const t = multiply(zeta, w[j + half]!);
        const u = w[j]!;
        w[j + half] = u < t ? u - t + Q : u - t;
        w[j] = u + t >= Q ? u + t - Q : u + t;
      }
    }
  }
  return w;
}

function inverseNtt(w: Poly): Poly {
  for (let half = 1, m = N; half < N; half <<= 1) {
    for (let start = 0; start < N; start += 2 * half) {
      const zeta = Q - ZETAS[--m]!;
      for (let j = start; j < start + half; j++) {
        const [u, v] = [w[j]!, w[j + half]!];
        w[j] = u + v >= Q ? u + v - Q : u + v;
        w[j + half] = multiply(zeta, u < v ? u - v + Q : u - v);
      }
    }
  }
  for (let j = 0; j < N; j++) w[j] = multiply(8_347_681, w[j]!);
  return w;
}

/** Product of two transformed polynomials, added to a sum. */
function addProduct(sum: Poly, a: Poly, b: Poly): void {
  for (let i = 0; i < N; i++) {
    const next = sum[i]! + multiply(a[i]!, b[i]!);
    sum[i] = next >= Q ? next - Q : next;
  }
}

/** Matrix times vector. Both are transformed, the result is not. */
function apply(matrix: readonly (readonly Poly[])[], vector: readonly Poly[]): Poly[] {
  return matrix.map((row) => {
    const sum = new Int32Array(N);
    for (const [i, entry] of row.entries()) addProduct(sum, entry, vector[i]!);
    return inverseNtt(sum);
  });
}

function times(a: Poly, b: Poly): Poly {
  const out = new Int32Array(N);
  addProduct(out, a, b);
  return inverseNtt(out);
}

/** Largest distance from zero. */
function norm(vector: readonly Poly[]): number {
  let most = 0;
  for (const poly of vector) for (let i = 0; i < N; i++) most = Math.max(most, Math.abs(centered(poly[i]!)));
  return most;
}

/** Splits into a multiple of 2 * gamma2 and a small rest. */
function split(r: number, gamma2: number): { high: number; low: number } {
  const step = 2 * gamma2;
  let low = r % step;
  if (low > gamma2) low -= step;
  return r - low === Q - 1 ? { high: 0, low: low - 1 } : { high: (r - low) / step, low };
}

// ---- Hashes and sampling ---------------------------------------------------------------------------------------

function shake(bits: 128 | 256, length: number, ...parts: readonly Uint8Array[]): Buffer {
  const hash = createHash(`shake${bits}`, { outputLength: length });
  for (const part of parts) hash.update(part);
  return hash.digest();
}

const h = (length: number, ...parts: readonly Uint8Array[]): Buffer => shake(256, length, ...parts);
const u16 = (value: number): Uint8Array => Uint8Array.of(value & 255, value >> 8);

/** Takes bytes from an endless hash until the work is done. */
function sample(bits: 128 | 256, length: number, seed: readonly Uint8Array[], work: (bytes: Buffer) => Poly | undefined): Poly {
  for (let size = length; ; size *= 2) {
    const done = work(shake(bits, size, ...seed));
    if (done) return done;
  }
}

function uniform(rho: Uint8Array, column: number, row: number): Poly {
  return sample(128, 840, [rho, Uint8Array.of(column, row)], (bytes) => {
    const out = new Int32Array(N);
    let count = 0;
    for (let i = 0; i + 2 < bytes.length && count < N; i += 3) {
      const value = bytes[i]! | (bytes[i + 1]! << 8) | ((bytes[i + 2]! & 127) << 16);
      if (value < Q) out[count++] = value;
    }
    return count === N ? out : undefined;
  });
}

/** Small numbers from -eta to eta. */
function small(seed: Uint8Array, index: number, eta: number): Poly {
  return sample(256, 544, [seed, u16(index)], (bytes) => {
    const out = new Int32Array(N);
    let count = 0;
    for (let i = 0; i < 2 * bytes.length && count < N; i++) {
      const half = i % 2 === 0 ? bytes[i >> 1]! & 15 : bytes[i >> 1]! >> 4;
      if (eta === 2 && half < 15) out[count++] = reduce(2 - (half % 5));
      else if (eta === 4 && half < 9) out[count++] = reduce(4 - half);
    }
    return count === N ? out : undefined;
  });
}

/** A polynomial with tau entries of 1 or -1. */
function challengeOf(seed: Uint8Array, tau: number): Poly {
  return sample(256, 272, [seed], (bytes) => {
    const out = new Int32Array(N);
    let at = 8;
    for (let i = N - tau; i < N; i++) {
      while (at < bytes.length && bytes[at]! > i) at++;
      if (at >= bytes.length) return undefined;
      const j = bytes[at++]!;
      out[i] = out[j]!;
      const sign = i + tau - N;
      out[j] = (bytes[sign >> 3]! >> (sign & 7)) & 1 ? Q - 1 : 1;
    }
    return out;
  });
}

const expandMatrix = (rho: Uint8Array, { k, l }: Parameters): Poly[][] => Array.from({ length: k }, (_, row) => Array.from({ length: l }, (_, column) => uniform(rho, column, row)));

// ---- Bytes -----------------------------------------------------------------------------------------------------

function pack(poly: Poly, bits: number, value: (coefficient: number) => number): Buffer {
  const out = Buffer.alloc((N * bits) / 8);
  let [held, count, at] = [0, 0, 0];
  for (let i = 0; i < N; i++) {
    // At most 20 new bits on top of 7 that wait.
    held |= value(poly[i]!) << count;
    for (count += bits; count >= 8; count -= 8, held >>>= 8) out[at++] = held & 255;
  }
  return out;
}

function unpack(bytes: Uint8Array, bits: number, value: (packed: number) => number): Poly {
  const out = new Int32Array(N);
  let [held, count, at] = [0, 0, 0];
  for (let i = 0; i < N; i++) {
    for (; count < bits; count += 8) held |= bytes[at++]! << count;
    out[i] = value(held & ((1 << bits) - 1));
    held >>>= bits;
    count -= bits;
  }
  return out;
}

const chunk = (bytes: Uint8Array, index: number, bits: number): Uint8Array => bytes.subarray(index * 32 * bits, (index + 1) * 32 * bits);

function packHints(hints: readonly Uint8Array[], omega: number): Buffer {
  const out = Buffer.alloc(omega + hints.length);
  let at = 0;
  for (const [i, row] of hints.entries()) {
    for (let j = 0; j < N; j++) if (row[j]) out[at++] = j;
    out[omega + i] = at;
  }
  return out;
}

/** Only one way of writing the hints is valid, otherwise others could change a signature. */
function unpackHints(bytes: Uint8Array, k: number, omega: number): Uint8Array[] | undefined {
  const hints: Uint8Array[] = [];
  let at = 0;
  for (let i = 0; i < k; i++) {
    const end = bytes[omega + i]!;
    if (end < at || end > omega) return undefined;
    const row = new Uint8Array(N);
    for (const first = at; at < end; at++) {
      if (at > first && bytes[at - 1]! >= bytes[at]!) return undefined;
      row[bytes[at]!] = 1;
    }
    hints.push(row);
  }
  return bytes.subarray(at, omega).some((byte) => byte !== 0) ? undefined : hints;
}

const encodeHigh = (w1: readonly Poly[], gamma2: number): Buffer => Buffer.concat(w1.map((poly) => pack(poly, gamma2 === (Q - 1) / 88 ? 6 : 4, (c) => c)));

// ---- The scheme ------------------------------------------------------------------------------------------------

interface Expanded {
  readonly matrix: readonly (readonly Poly[])[];
  readonly publicKey: Buffer;
  /** Hash of the public key. */
  readonly tr: Buffer;
  readonly secret: Buffer;
  /** All transformed. */
  readonly s1: readonly Poly[];
  readonly s2: readonly Poly[];
  readonly t0: readonly Poly[];
}

function expandSeed(seed: Uint8Array, p: Parameters): Expanded {
  const all = h(128, seed, Uint8Array.of(p.k, p.l));
  const [rho, noise, secret] = [all.subarray(0, 32), all.subarray(32, 96), all.subarray(96)];
  const matrix = expandMatrix(rho, p);
  const s1 = Array.from({ length: p.l }, (_, i) => ntt(small(noise, i, p.eta)));
  const s2 = Array.from({ length: p.k }, (_, i) => small(noise, p.l + i, p.eta));
  const t = apply(matrix, s1).map((poly, i) => poly.map((c, j) => (c + s2[i]![j]!) % Q));
  // The upper part is public. The lower one lies between -2^12 and 2^12.
  const high = t.map((poly) => poly.map((c) => (c + (1 << (D - 1)) - 1) >> D));
  const t0 = t.map((poly, i) => ntt(poly.map((c, j) => reduce(c - (high[i]![j]! << D)))));
  const publicKey = Buffer.concat([rho, ...high.map((poly) => pack(poly, 23 - D, (c) => c))]);
  return { matrix, publicKey, tr: h(64, publicKey), secret, s1, s2: s2.map(ntt), t0 };
}

const messageParts = (context: Uint8Array): Uint8Array => Buffer.concat([Uint8Array.of(0, context.length), context]);

function signWith(key: Expanded, p: Parameters, mu: Uint8Array, random: Uint8Array): Buffer {
  const gamma1 = 1 << p.gamma1Bits;
  const [beta, bits] = [p.tau * p.eta, p.gamma1Bits + 1];
  const nonce = h(64, key.secret, random, mu);
  for (let round = 0; ; round += p.l) {
    const y = Array.from({ length: p.l }, (_, i) => unpack(h(32 * bits, nonce, u16(round + i)), bits, (c) => reduce(gamma1 - c)));
    const w = apply(key.matrix, y.map((poly) => ntt(poly.slice())));
    const seed = h(p.challenge, mu, encodeHigh(w.map((poly) => poly.map((c) => split(c, p.gamma2).high)), p.gamma2));
    const c = ntt(challengeOf(seed, p.tau));
    const z = key.s1.map((s, i) => { const cs = times(c, s); return cs.map((v, j) => (v + y[i]![j]!) % Q); });
    if (norm(z) >= gamma1 - beta) continue;
    const rest = key.s2.map((s, i) => { const cs = times(c, s); return cs.map((v, j) => reduce(w[i]![j]! - v)); });
    if (rest.some((poly) => poly.some((r) => Math.abs(split(r, p.gamma2).low) >= p.gamma2 - beta))) continue;
    const ct0 = key.t0.map((t) => times(c, t));
    if (norm(ct0) >= p.gamma2) continue;
    let count = 0;
    const hints = rest.map((poly, i) => Uint8Array.from(poly, (r, j) => {
      const hint = split((r + ct0[i]![j]!) % Q, p.gamma2).high !== split(r, p.gamma2).high ? 1 : 0;
      count += hint;
      return hint;
    }));
    if (count > p.omega) continue;
    return Buffer.concat([seed, ...z.map((poly) => pack(poly, bits, (v) => gamma1 - centered(v))), packHints(hints, p.omega)]);
  }
}

function verifyWith(publicKey: Uint8Array, p: Parameters, message: readonly Uint8Array[], signature: Uint8Array): boolean {
  const gamma1 = 1 << p.gamma1Bits;
  const bits = p.gamma1Bits + 1;
  const zBytes = p.l * 32 * bits;
  if (signature.length !== p.challenge + zBytes + p.omega + p.k) return false;
  const seed = signature.subarray(0, p.challenge);
  const z = Array.from({ length: p.l }, (_, i) => unpack(chunk(signature.subarray(p.challenge), i, bits), bits, (c) => reduce(gamma1 - c)));
  const hints = unpackHints(signature.subarray(p.challenge + zBytes), p.k, p.omega);
  if (!hints || norm(z) >= gamma1 - p.tau * p.eta) return false;
  const mu = h(64, h(64, publicKey), ...message);
  const c = ntt(challengeOf(seed, p.tau));
  const matrix = expandMatrix(publicKey.subarray(0, 32), p);
  const zHat = z.map(ntt);
  const count = (Q - 1) / (2 * p.gamma2);
  const w1 = matrix.map((row, i) => {
    const sum = new Int32Array(N);
    for (const [j, entry] of row.entries()) addProduct(sum, entry, zHat[j]!);
    const t1 = ntt(unpack(chunk(publicKey.subarray(32), i, 23 - D), 23 - D, (v) => v << D));
    for (let j = 0; j < N; j++) sum[j] = reduce(sum[j]! - multiply(c[j]!, t1[j]!));
    return inverseNtt(sum).map((r, j) => {
      const { high, low } = split(r, p.gamma2);
      return hints[i]![j] ? (high + (low > 0 ? 1 : count - 1)) % count : high;
    });
  });
  return timingSafeEqual(seed, h(p.challenge, mu, encodeHigh(w1, p.gamma2)));
}

// ---- Keys ------------------------------------------------------------------------------------------------------

/** Has the members of a key of Node that the rest of the code asks for. */
export class MlDsaKey {
  readonly type: "private" | "public";
  readonly asymmetricKeyType: MlDsaSet;
  readonly asymmetricKeyDetails = undefined;
  readonly #seed: Buffer | undefined;
  #expanded: Expanded | undefined;
  #publicKey: Buffer | undefined;

  private constructor(set: MlDsaSet, seed: Uint8Array | undefined, publicKey?: Uint8Array) {
    this.type = seed ? "private" : "public";
    this.asymmetricKeyType = set;
    this.#seed = seed && Buffer.from(seed);
    this.#publicKey = publicKey && Buffer.from(publicKey);
  }

  static generate(set: MlDsaSet): MlDsaKey {
    return new MlDsaKey(set, randomBytes(32));
  }

  static fromSeed(set: MlDsaSet, seed: Uint8Array): MlDsaKey {
    if (seed.length !== 32) throw new Error("the seed of an ML-DSA key has 32 bytes");
    return new MlDsaKey(set, seed);
  }

  static fromPublicKey(set: MlDsaSet, publicKey: Uint8Array): MlDsaKey {
    const size = 32 + SETS[set].k * 320;
    if (publicKey.length !== size) throw new Error(`a public key of type ${set} has ${size} bytes`);
    return new MlDsaKey(set, undefined, publicKey);
  }

  /** Reads a SubjectPublicKeyInfo, or gives undefined for a key of another kind. */
  static fromSpki(der: Uint8Array): MlDsaKey | undefined {
    const [algorithm, key] = inside(parseDer(der), TAG.sequence);
    const set = mlDsaSetOf(readOid(expect(inside(algorithm, TAG.sequence)[0], TAG.oid)));
    return set && MlDsaKey.fromPublicKey(set, readBitString(expect(key, TAG.bitString)));
  }

  /** Reads PKCS #8, or gives undefined for a key of another kind. The seed has to be there, alone or next to the long form. */
  static fromPkcs8(der: Uint8Array): MlDsaKey | undefined {
    const [, algorithm, content] = inside(parseDer(der), TAG.sequence);
    const set = mlDsaSetOf(readOid(expect(inside(algorithm, TAG.sequence)[0], TAG.oid)));
    if (!set) return undefined;
    const inner = parseDer(expect(content, TAG.octetString).content);
    if (inner.tag === 0x80) return MlDsaKey.fromSeed(set, inner.content);
    if (inner.tag !== TAG.sequence) throw new Error("an ML-DSA key without its seed is not supported");
    const [seed, long] = children(inner).map((part) => expect(part, TAG.octetString).content);
    const key = MlDsaKey.fromSeed(set, seed ?? Buffer.alloc(0));
    const { publicKey, secret, tr } = key.#secret;
    if (!long || !Buffer.concat([publicKey.subarray(0, 32), secret, tr]).equals(long.subarray(0, 128))) throw new Error("the two forms of the ML-DSA key do not belong together");
    return key;
  }

  get #secret(): Expanded {
    if (!this.#seed) throw new Error("this needs the private key");
    return (this.#expanded ??= expandSeed(this.#seed, SETS[this.asymmetricKeyType]));
  }

  /** Without the frame around it. */
  get rawPublicKey(): Buffer {
    return (this.#publicKey ??= this.#secret.publicKey);
  }

  toPublic(): MlDsaKey {
    return this.type === "public" ? this : new MlDsaKey(this.asymmetricKeyType, undefined, this.rawPublicKey);
  }

  /** Two signatures of the same message differ, unless the random part is given. */
  sign(message: Uint8Array, options: { readonly context?: Uint8Array; readonly random?: Uint8Array } = {}): Buffer {
    const key = this.#secret;
    const mu = h(64, key.tr, messageParts(options.context ?? new Uint8Array()), message);
    return signWith(key, SETS[this.asymmetricKeyType], mu, options.random ?? randomBytes(32));
  }

  verify(message: Uint8Array, signature: Uint8Array, context: Uint8Array = new Uint8Array()): boolean {
    return verifyWith(this.rawPublicKey, SETS[this.asymmetricKeyType], [messageParts(context), message], signature);
  }

  equals(other: { readonly type: string }): boolean {
    return other instanceof MlDsaKey && other.type === this.type && other.asymmetricKeyType === this.asymmetricKeyType && other.rawPublicKey.equals(this.rawPublicKey);
  }

  /** SubjectPublicKeyInfo of RFC 9881. */
  spki(): Buffer {
    return sequence(sequence(oid(SETS[this.asymmetricKeyType].oid)), bitString(this.rawPublicKey));
  }

  /** PKCS #8 with the seed alone, which RFC 9881 recommends. */
  pkcs8(): Buffer {
    if (!this.#seed) throw new Error("this needs the private key");
    return sequence(integer(0), sequence(oid(SETS[this.asymmetricKeyType].oid)), octetString(implicit(0, this.#seed)));
  }
}
