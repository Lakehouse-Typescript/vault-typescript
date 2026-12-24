/** Signatures over a digest that the caller computed. Node only signs data that it hashes itself. */
import { constants, createECDH, createHash, createPublicKey, privateEncrypt, publicDecrypt, randomBytes, verify as nodeVerify, type KeyObject } from "node:crypto";
import { TAG, expect, inside, integer, nullValue, octetString, oid, readInteger, readNode, sequence } from "../../../crypto/asn1.ts";
import { safeEqual } from "../../../util/random.ts";
import { digestBytes } from "./cipher.ts";
import { Problem } from "./types.ts";

// ---- ECDSA ------------------------------------------------------------------------------------------------------

interface Curve {
  readonly prime: bigint;
  /** Number of points. */
  readonly order: bigint;
  readonly bytes: number;
  /** Start of the DER of a public key, up to the point. */
  readonly prefix: Buffer;
}

const CURVES: Readonly<Record<string, Curve>> = {
  prime256v1: {
    prime: 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn, order: 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n, bytes: 32,
    prefix: Buffer.from("3059301306072a8648ce3d020106082a8648ce3d030107034200", "hex"),
  },
  secp384r1: {
    prime: 2n ** 384n - 2n ** 128n - 2n ** 96n + 2n ** 32n - 1n, order: 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n, bytes: 48,
    prefix: Buffer.from("3076301006072a8648ce3d020106052b81040022036200", "hex"),
  },
  secp521r1: {
    prime: 2n ** 521n - 1n, order: 0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409n, bytes: 66,
    prefix: Buffer.from("30819b301006072a8648ce3d020106052b8104002303818600", "hex"),
  },
};

const curveOf = (key: KeyObject): Curve & { name: string } => {
  const name = key.asymmetricKeyDetails!.namedCurve!;
  return { ...CURVES[name]!, name };
};

const toNumber = (bytes: Uint8Array): bigint => BigInt(`0x0${Buffer.from(bytes).toString("hex")}`);
const toBytes = (value: bigint, length: number): Buffer => Buffer.from(value.toString(16).padStart(length * 2, "0"), "hex");
const modulo = (value: bigint, by: bigint): bigint => ((value % by) + by) % by;

function inverse(value: bigint, by: bigint): bigint {
  let [a, b, x, y] = [modulo(value, by), by, 1n, 0n];
  while (b !== 0n) {
    const times = a / b;
    [a, b, x, y] = [b, a - times * b, y, x - times * y];
  }
  return modulo(x, by);
}

/** The leftmost bits of a digest as a number, as many as the order of the curve has. */
function digestNumber(digest: Buffer, curve: Curve): bigint {
  const head = digest.subarray(0, curve.bytes);
  const surplus = head.length * 8 - curve.order.toString(2).length;
  return surplus > 0 ? toNumber(head) >> BigInt(surplus) : toNumber(head);
}

/** Signs a digest and answers r and s, both with the full length of the curve. */
export function ecdsaSignDigest(key: KeyObject, digest: Buffer): Buffer {
  const curve = curveOf(key);
  const { name, order, bytes } = curve;
  const secret = toNumber(Buffer.from(key.export({ format: "jwk" }).d!, "base64url"));
  for (;;) {
    // OpenSSL picks the one-time number and multiplies the point. What is left here is arithmetic on blinded numbers.
    const once = createECDH(name);
    const point = once.generateKeys();
    const r = toNumber(point.subarray(1, 1 + bytes)) % order;
    const blind = (toNumber(randomBytes(bytes + 8)) % (order - 1n)) + 1n;
    const hidden = inverse((toNumber(once.getPrivateKey()) * blind) % order, order);
    const s = ((blind * digestNumber(digest, curve) + ((blind * r) % order) * secret) * hidden) % order;
    if (r !== 0n && s !== 0n) return Buffer.concat([toBytes(r, bytes), toBytes(s, bytes)]);
  }
}

/**
 * Checks a signature of a digest. A signature (r, s) of the number z under the key Q is also one of z' under
 * Q + ((z - z') / r) G. With z' from a message of our own, OpenSSL can do the check.
 */
export function ecdsaVerifyDigest(key: KeyObject, digest: Buffer, signature: Buffer): boolean {
  const curve = curveOf(key);
  if (digest.length === 0) throw new Problem("supplied signature is invalid");
  if (signature.length !== 2 * curve.bytes) return false;
  const r = toNumber(signature.subarray(0, curve.bytes));
  if (r === 0n || r >= curve.order) return false;
  const stand = createHash("sha256").digest();
  const shift = modulo((digestNumber(digest, curve) - digestNumber(stand, curve)) * inverse(r, curve.order), curve.order);
  const point = key.export({ format: "der", type: "spki" }).subarray(curve.prefix.length);
  const moved = shift === 0n ? point : addPoints(curve, point, multiplied(curve, shift));
  if (!moved) return false;
  const other = createPublicKey({ key: Buffer.concat([curve.prefix, moved]), format: "der", type: "spki" });
  return nodeVerify("sha256", Buffer.alloc(0), { key: other, dsaEncoding: "ieee-p1363" }, signature);
}

function multiplied(curve: Curve & { name: string }, factor: bigint): Buffer {
  const pair = createECDH(curve.name);
  pair.setPrivateKey(toBytes(factor, curve.bytes));
  return pair.getPublicKey();
}

/** Adds two public points in their uncompressed form. The point at infinity comes back as undefined. */
function addPoints({ prime, bytes }: Curve, left: Buffer, right: Buffer): Buffer | undefined {
  const at = (point: Buffer): [bigint, bigint] => [toNumber(point.subarray(1, 1 + bytes)), toNumber(point.subarray(1 + bytes))];
  const [[x1, y1], [x2, y2]] = [at(left), at(right)];
  if (x1 === x2 && y1 !== y2) return undefined;
  const slope = x1 === x2 ? (3n * x1 * x1 - 3n) * inverse(2n * y1, prime) : (y2 - y1) * inverse(x2 - x1, prime);
  const x = modulo(slope * slope - x1 - x2, prime);
  return Buffer.concat([Buffer.from([4]), toBytes(x, bytes), toBytes(modulo(slope * (x1 - x) - y1, prime), bytes)]);
}

/** r and s side by side, from the DER form. Numbers out of range become zeros, which no check accepts. */
export function ecdsaFromDer(key: KeyObject, der: Buffer): Buffer {
  const { bytes, order } = curveOf(key);
  const invalid = new Problem("supplied signature is invalid");
  let numbers: bigint[];
  try {
    const found = readNode(der);
    if (found && found.end !== der.length) throw new Problem("supplied signature contains extra data");
    const [r, s] = inside(found?.node, TAG.sequence).map((part) => expect(part, TAG.integer));
    if (!r || !s || !isShortest(r.content) || !isShortest(s.content)) throw invalid;
    numbers = [readInteger(r), readInteger(s)];
  } catch (error) {
    throw error instanceof Problem ? error : invalid;
  }
  if (numbers.some((n) => n <= 0n || n >= order)) return Buffer.alloc(2 * bytes);
  return Buffer.concat(numbers.map((n) => toBytes(n, bytes)));
}

/** DER allows only one way to write a number. */
const isShortest = ([first, second]: Buffer): boolean => second === undefined || !((first === 0 && second < 0x80) || (first === 0xff && second >= 0x80));

export const ecdsaToDer = (signature: Buffer): Buffer => sequence(integer(signature.subarray(0, signature.length / 2)), integer(signature.subarray(signature.length / 2)));

// ---- RSA --------------------------------------------------------------------------------------------------------

const HASH_IDS: Readonly<Record<string, string>> = {
  sha1: "1.3.14.3.2.26", sha224: "2.16.840.1.101.3.4.2.4", sha256: "2.16.840.1.101.3.4.2.1", sha384: "2.16.840.1.101.3.4.2.2", sha512: "2.16.840.1.101.3.4.2.3",
  "sha3-224": "2.16.840.1.101.3.4.2.7", "sha3-256": "2.16.840.1.101.3.4.2.8", "sha3-384": "2.16.840.1.101.3.4.2.9", "sha3-512": "2.16.840.1.101.3.4.2.10",
};

const TOO_LONG = "crypto/rsa: message too long for RSA key size";
const keyBytes = (key: KeyObject): number => Math.ceil(key.asymmetricKeyDetails!.modulusLength! / 8);

/** The content of a PKCS #1 signature. Without a hash the digest stands alone. */
function pkcs1Content(digest: Buffer, hash: string | undefined): Buffer {
  if (hash === undefined) return digest;
  if (digest.length !== digestBytes(hash)) throw new Problem("crypto/rsa: input must be hashed message", "server");
  return sequence(sequence(oid(HASH_IDS[hash]!), nullValue()), octetString(digest));
}

export function pkcs1SignDigest(key: KeyObject, digest: Buffer, hash: string | undefined): Buffer {
  const content = pkcs1Content(digest, hash);
  if (content.length > keyBytes(key) - 11) throw new Problem(TOO_LONG, "server");
  return privateEncrypt({ key, padding: constants.RSA_PKCS1_PADDING }, content);
}

export function pkcs1VerifyDigest(key: KeyObject, digest: Buffer, hash: string | undefined, signature: Buffer): boolean {
  if (signature.length !== keyBytes(key)) return false;
  const content = pkcs1Content(digest, hash);
  try {
    return safeEqual(publicDecrypt({ key, padding: constants.RSA_PKCS1_PADDING }, signature), content);
  } catch {
    return false;
  }
}

function mask(seed: Buffer, length: number, hash: string): Buffer {
  const blocks: Buffer[] = [];
  for (let i = 0; i * digestBytes(hash) < length; i++) {
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(i);
    blocks.push(createHash(hash).update(seed).update(counter).digest());
  }
  return Buffer.concat(blocks).subarray(0, length);
}

const xor = (left: Buffer, right: Buffer): Buffer => Buffer.from(left.map((byte, i) => byte ^ right[i]!));
const pssHash = (hash: string, digest: Buffer, salt: Buffer): Buffer => createHash(hash).update(Buffer.alloc(8)).update(digest).update(salt).digest();

/** Largest salt that fits, or a negative number when not even the digest does. */
export const longestSalt = (key: KeyObject, hash: string): number => Math.ceil((key.asymmetricKeyDetails!.modulusLength! - 1) / 8) - digestBytes(hash) - 2;

/** PSS as in RFC 8017, section 9.1.1, with the hash also inside the mask. */
export function pssSignDigest(key: KeyObject, digest: Buffer, hash: string, saltLength: number): Buffer {
  const bits = key.asymmetricKeyDetails!.modulusLength! - 1;
  const salt = randomBytes(saltLength);
  const inner = pssHash(hash, digest, salt);
  const data = Buffer.concat([Buffer.alloc(longestSalt(key, hash) - saltLength), Buffer.from([1]), salt]);
  const masked = xor(data, mask(inner, data.length, hash));
  masked[0]! &= 0xff >> (8 * Math.ceil(bits / 8) - bits);
  const block = Buffer.concat([Buffer.alloc(keyBytes(key) - Math.ceil(bits / 8)), masked, inner, Buffer.from([0xbc])]);
  return privateEncrypt({ key, padding: constants.RSA_NO_PADDING }, block);
}

/** Without a salt length any fits. */
export function pssVerifyDigest(key: KeyObject, digest: Buffer, hash: string, saltLength: number | undefined, signature: Buffer): boolean {
  if (signature.length !== keyBytes(key) || digest.length !== digestBytes(hash)) return false;
  let block: Buffer;
  try {
    block = publicDecrypt({ key, padding: constants.RSA_NO_PADDING }, signature);
  } catch {
    return false;
  }
  const bits = key.asymmetricKeyDetails!.modulusLength! - 1;
  const encoded = block.subarray(block.length - Math.ceil(bits / 8));
  const end = encoded.length - digestBytes(hash) - 1;
  if (end < 1 || encoded.at(-1) !== 0xbc || block.subarray(0, block.length - encoded.length).some((byte) => byte !== 0)) return false;
  const [masked, inner] = [encoded.subarray(0, end), encoded.subarray(end, -1)];
  const spare = 0xff >> (8 * encoded.length - bits);
  if ((masked[0]! & ~spare) !== 0) return false;
  const data = xor(masked, mask(inner, masked.length, hash));
  data[0]! &= spare;
  const one = data.findIndex((byte) => byte !== 0);
  if (one < 0 || data[one] !== 1) return false;
  const salt = data.subarray(one + 1);
  return (saltLength === undefined || salt.length === saltLength) && safeEqual(pssHash(hash, digest, salt), inner);
}
