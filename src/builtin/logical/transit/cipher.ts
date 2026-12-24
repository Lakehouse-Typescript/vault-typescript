import { constants, createCipheriv, createDecipheriv, createHmac, privateDecrypt, publicEncrypt, randomBytes, type CipherGCM, type CipherGCMTypes, type DecipherGCM, type KeyObject } from "node:crypto";
import { decodeBase64 } from "../../../util/base64.ts";
import type { KeyVersion, TransitKey } from "./keyring.ts";
import { derive } from "./material.ts";
import { Problem, canEncrypt, decoded, type KeyType } from "./types.ts";

const NONCE_BYTES = 12;
const TAG_BYTES = 16;
const NOTHING = Buffer.alloc(0);

/** What comes with a plaintext or ciphertext. All of it is optional. */
export interface CipherExtras {
  readonly context?: Buffer | undefined;
  readonly nonce?: Buffer | undefined;
  /** Still in base64. */
  readonly associatedData?: string | undefined;
  /** RSA only. */
  readonly padding?: string | undefined;
  /** Node's name of the OAEP hash. */
  readonly hash?: string | undefined;
}

export interface Encrypted {
  readonly ciphertext: string;
  readonly key_version: number;
}

export async function encrypt(key: TransitKey, requested: number, plaintext: Buffer, extras: CipherExtras): Promise<Encrypted> {
  const version = await key.forWriting(requested, "encryption");
  if (!canEncrypt(key.type)) throw new Problem(`message encryption not supported for key type ${key.type.name}`);
  const bytes = key.type.kind === "rsa" ? rsaEncrypt(version, plaintext, extras) : seal(key, version, plaintext, extras);
  return { ciphertext: `vault:v${version.number}:${bytes.toString("base64")}`, key_version: version.number };
}

export async function decrypt(key: TransitKey, { number, body }: Versioned, extras: CipherExtras): Promise<Buffer> {
  // The first keys had no number in their ciphertexts; zero stands for version 1.
  const version = await key.forReading(number || 1, "ciphertext");
  if (!canEncrypt(key.type)) throw new Problem(`message decryption not supported for key type ${key.type.name}`);
  let bytes: Buffer;
  try {
    bytes = decodeBase64(body);
  } catch {
    throw new Problem("invalid ciphertext: could not decode base64");
  }
  return key.type.kind === "rsa" ? rsaDecrypt(version, bytes, extras) : open(key, version, bytes, extras);
}

export interface Versioned {
  readonly number: number;
  readonly body: string;
}

/** Takes "vault:v3:…" apart. Signatures have the same form. */
export function splitVersioned(text: string): Versioned {
  if (!text.startsWith("vault:v")) throw new Problem("invalid ciphertext: no prefix");
  const colon = text.indexOf(":", 7);
  if (colon < 0) throw new Problem("wrong number of fields delimited by ':', got 1 expected 2");
  const digits = text.slice(7, colon);
  const number = wholeNumber(digits);
  if (number === undefined) throw new Problem(`key version number ${digits.slice(0, 100)} count not be decoded`);
  if (number < 0) throw new Problem(`key version cannot be negative: ${number}`);
  return { number, body: text.slice(colon + 1) };
}

/** Reads a whole number of at most 63 bits. */
export function wholeNumber(text: string): number | undefined {
  if (!/^[+-]?\d{1,30}$/.test(text)) return undefined;
  const value = Number(text);
  return Math.abs(value) < 2 ** 63 ? value : undefined;
}

// ---- Ciphers with a tag -----------------------------------------------------------------------------------------

/** 0 for a random nonce, otherwise the way of convergent encryption that goes for this version. */
function convergence(key: TransitKey, version: KeyVersion): number {
  if (key.record.convergent === 0) return 0;
  return version.stored.convergent ?? (key.record.convergent > 0 ? key.record.convergent : 3);
}

function sessionKeys(key: TransitKey, version: KeyVersion, context: Buffer): { cipherKey: Buffer; nonceKey: Buffer } {
  if (!key.record.derived) return { cipherKey: version.secret, nonceKey: NOTHING };
  const length = key.type.keyBytes!;
  const bytes = derive(version.secret, context, length + 32);
  return { cipherKey: bytes.subarray(0, length), nonceKey: bytes.subarray(length) };
}

let nonces = NOTHING;

/** Takes nonces from a bigger piece of random bytes, because asking for each one takes as long as the encryption. */
function randomNonce(): Buffer {
  if (nonces.length === 0) nonces = randomBytes(NONCE_BYTES * 340);
  const nonce = nonces.subarray(0, NONCE_BYTES);
  nonces = nonces.subarray(NONCE_BYTES);
  return nonce;
}

const associated = ({ associatedData }: CipherExtras): Buffer | undefined => associatedData ? decoded(associatedData, "unable to get associated_data/additional_data from factory[0]: ", "server") : undefined;

function seal(key: TransitKey, version: KeyVersion, plaintext: Buffer, extras: CipherExtras): Buffer {
  const { cipherKey, nonceKey } = sessionKeys(key, version, extras.context ?? NOTHING);
  const more = associated(extras);
  const way = convergence(key, version);
  const given = extras.nonce ?? NOTHING;
  if (way === 1 && given.length !== NONCE_BYTES) throw new Problem(`base64-decoded nonce must be ${NONCE_BYTES} bytes long when using convergent encryption with this key`);
  if (way !== 1 && given.length > 0) throw new Problem("provided nonce not allowed for this key");
  if (way === 2) throw new Problem("this key version is only good for decryption, rotate the key to encrypt again", "server");
  // The associated data does not change the nonce, as with other servers of this API.
  const nonce = way === 1 ? given : way === 3 ? createHmac("sha256", nonceKey).update(plaintext).digest().subarray(0, NONCE_BYTES) : randomNonce();
  const cipher = createCipheriv(key.type.cipher as CipherGCMTypes, cipherKey, nonce, { authTagLength: TAG_BYTES }) as CipherGCM;
  if (more) cipher.setAAD(more, { plaintextLength: plaintext.length });
  const body = cipher.update(plaintext);
  const end = cipher.final();
  return Buffer.concat(way === 1 ? [body, end, cipher.getAuthTag()] : [nonce, body, end, cipher.getAuthTag()]);
}

function open(key: TransitKey, version: KeyVersion, bytes: Buffer, extras: CipherExtras): Buffer {
  const { cipherKey } = sessionKeys(key, version, extras.context ?? NOTHING);
  const more = associated(extras);
  const outside = convergence(key, version) === 1;
  if (outside && extras.nonce?.length !== NONCE_BYTES) throw new Problem("invalid convergent nonce supplied");
  if (!outside && bytes.length < NONCE_BYTES) throw new Problem("invalid ciphertext length");
  const nonce = outside ? extras.nonce! : bytes.subarray(0, NONCE_BYTES);
  const sealed = outside ? bytes : bytes.subarray(NONCE_BYTES);
  if (sealed.length < TAG_BYTES) throw new Problem(key.type.refusal!);
  const decipher = createDecipheriv(key.type.cipher as CipherGCMTypes, cipherKey, nonce, { authTagLength: TAG_BYTES }) as DecipherGCM;
  const body = sealed.subarray(0, -TAG_BYTES);
  if (more) decipher.setAAD(more, { plaintextLength: body.length });
  decipher.setAuthTag(sealed.subarray(-TAG_BYTES));
  try {
    return Buffer.concat([decipher.update(body), decipher.final()]);
  } catch {
    throw new Problem(key.type.refusal!);
  }
}

// ---- RSA --------------------------------------------------------------------------------------------------------

export const PADDINGS: ReadonlySet<string> = new Set(["oaep", "pkcs1v15"]);

const DIGEST_BYTES: Readonly<Record<string, number>> = {
  sha1: 20, sha224: 28, sha256: 32, sha384: 48, sha512: 64, "sha3-224": 28, "sha3-256": 32, "sha3-384": 48, "sha3-512": 64,
};
export const digestBytes = (hash: string): number => DIGEST_BYTES[hash]!;

export const rsaBytes = (type: KeyType): number => type.bits! / 8;

function rsaEncrypt(version: KeyVersion, plaintext: Buffer, extras: CipherExtras): Buffer {
  if (extras.nonce && extras.nonce.length > 0) throw new Problem("provided nonce not allowed for this key");
  const hash = extras.hash ?? "sha256";
  const plain = extras.padding === "pkcs1v15";
  const size = version.publicKey.asymmetricKeyDetails!.modulusLength! / 8;
  if (plaintext.length > size - (plain ? 11 : 2 * digestBytes(hash) + 2)) throw new Problem("failed to RSA encrypt the plaintext: crypto/rsa: message too long for RSA key size", "server");
  return publicEncrypt({ key: version.publicKey, ...(plain ? { padding: constants.RSA_PKCS1_PADDING } : { padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: hash }) }, plaintext);
}

function rsaDecrypt(version: KeyVersion, bytes: Buffer, extras: CipherExtras): Buffer {
  if (!version.hasPrivate) throw new Problem("requested version for decryption does not contain a private part", "server");
  try {
    if (extras.padding === "pkcs1v15") return withoutPadding(version.privateKey, bytes);
    return privateDecrypt({ key: version.privateKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: extras.hash ?? "sha256" }, bytes);
  } catch {
    throw new Problem("failed to RSA decrypt the ciphertext: crypto/rsa: decryption error", "server");
  }
}

/**
 * Decrypts PKCS #1 v1.5 by hand: newer OpenSSL answers a wrong padding with random bytes, which would hide the
 * failure from the caller. The time does not depend on where the padding is wrong.
 */
function withoutPadding(key: KeyObject, bytes: Buffer): Buffer {
  const block = privateDecrypt({ key, padding: constants.RSA_NO_PADDING }, bytes);
  let looking = 1;
  let end = 0;
  let good = isZero(block[0]!) & isZero(block[1]! ^ 2);
  for (let i = 2; i < block.length; i++) {
    const zero = isZero(block[i]!);
    end |= -(looking & zero) & i;
    looking &= zero ^ 1;
  }
  good &= (looking ^ 1) & ((9 - end) >>> 31);
  if (good !== 1) throw new Error("decryption error");
  return block.subarray(end + 1);
}

/** 1 for zero and 0 for any other byte, without a branch. */
function isZero(byte: number): number {
  return ((byte - 1) >>> 8) & 1;
}
