import { createHash } from "node:crypto";

/**
 * Ed25519 signatures with a password as the secret, as the `ed25519` login of MariaDB wants them. node:crypto only
 * takes secrets of 32 bytes, so the curve is written out here (RFC 8032). It is not hardened against measuring its
 * running time, which only the database server at the other end could try, and that knows the public key anyway.
 */

const P = 2n ** 255n - 19n;
const ORDER = 2n ** 252n + 27742317777372353535851937790883648493n;

const mod = (value: bigint, by = P): bigint => {
  const rest = value % by;
  return rest < 0n ? rest + by : rest;
};

function power(base: bigint, exponent: bigint): bigint {
  let result = 1n;
  for (let b = mod(base), e = exponent; e > 0n; e >>= 1n, b = mod(b * b)) if (e & 1n) result = mod(result * b);
  return result;
}

const D = mod(-121665n * power(121666n, P - 2n));

/** Extended coordinates: x = X/Z, y = Y/Z, xy = T/Z. */
type Point = readonly [x: bigint, y: bigint, z: bigint, t: bigint];

const ZERO: Point = [0n, 1n, 1n, 0n];
const BASE_X = 15112221349535400772501151409588531511454012693041857206046113283949847762202n;
const BASE_Y = 46316835694926478169428394003475163141307993866256225615783033603165251855960n;
const BASE: Point = [BASE_X, BASE_Y, 1n, mod(BASE_X * BASE_Y)];

function add(p: Point, q: Point): Point {
  const a = mod((p[1] - p[0]) * (q[1] - q[0]));
  const b = mod((p[1] + p[0]) * (q[1] + q[0]));
  const c = mod(2n * p[3] * q[3] * D);
  const d = mod(2n * p[2] * q[2]);
  const [e, f, g, h] = [b - a, d - c, d + c, b + a];
  return [mod(e * f), mod(g * h), mod(f * g), mod(e * h)];
}

function multiply(scalar: bigint): Point {
  let result = ZERO;
  for (let bit = 255n; bit >= 0n; bit--) {
    result = add(result, result);
    const more = add(result, BASE);
    if ((scalar >> bit) & 1n) result = more;
  }
  return result;
}

function encode(point: Point): Buffer {
  const inverse = power(point[2], P - 2n);
  const x = mod(point[0] * inverse);
  return littleEndian(mod(point[1] * inverse) | ((x & 1n) << 255n));
}

const littleEndian = (value: bigint): Buffer => Buffer.from(value.toString(16).padStart(64, "0"), "hex").reverse();
const numberOf = (bytes: Uint8Array): bigint => BigInt(`0x${Buffer.from(bytes).reverse().toString("hex")}`);
const sha512 = (...parts: Uint8Array[]): Buffer => parts.reduce((hash, part) => hash.update(part), createHash("sha512")).digest();

export function signWithPassword(password: Uint8Array, message: Uint8Array): Buffer {
  const secret = sha512(password);
  const scalar = Buffer.from(secret.subarray(0, 32));
  scalar[0]! &= 248;
  scalar[31]! &= 63;
  scalar[31]! |= 64;
  const a = numberOf(scalar);
  const publicKey = encode(multiply(a));
  const r = mod(numberOf(sha512(secret.subarray(32), message)), ORDER);
  const first = encode(multiply(r));
  const k = mod(numberOf(sha512(first, publicKey, message)), ORDER);
  return Buffer.concat([first, littleEndian(mod(r + k * a, ORDER))]);
}
