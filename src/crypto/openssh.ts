import { createHash, createPrivateKey, createPublicKey, generateKeyPair, randomBytes, sign as nodeSign, verify as nodeVerify, type KeyObject } from "node:crypto";
import { promisify } from "node:util";
import { decodeBase64 } from "../util/base64.ts";
import { parsePem, toPem } from "./asn1.ts";
import { quote } from "../util/quote.ts";

/** Keys, signatures and certificates of the SSH protocol (RFC 4251 to 4253, 5656, 8332, 8709 and PROTOCOL.certkeys of OpenSSH). */

// ---- Wire format ------------------------------------------------------------------------------------------------

export class SshError extends Error {
  override readonly name = "SshError";
}

export function uint32(value: number): Buffer {
  const out = Buffer.alloc(4);
  out.writeUInt32BE(value);
  return out;
}

export function uint64(value: bigint): Buffer {
  const out = Buffer.alloc(8);
  out.writeBigUInt64BE(value);
  return out;
}

export function sshString(value: string | Uint8Array): Buffer {
  const bytes = typeof value === "string" ? Buffer.from(value) : value;
  return Buffer.concat([uint32(bytes.length), bytes]);
}

/** A positive number in the shortest two's complement form. */
export function mpint(bytes: Uint8Array): Buffer {
  let start = 0;
  while (start < bytes.length && bytes[start] === 0) start++;
  const short = bytes.subarray(start);
  return sshString(short.length > 0 && short[0]! >= 0x80 ? Buffer.concat([Buffer.from([0]), short]) : short);
}

export class SshReader {
  readonly #data: Buffer;
  #at = 0;

  constructor(data: Uint8Array) {
    this.#data = Buffer.from(data.buffer, data.byteOffset, data.byteLength);
  }

  get left(): number {
    return this.#data.length - this.#at;
  }

  get done(): boolean {
    return this.#at >= this.#data.length;
  }

  #take(length: number): Buffer {
    if (this.#data.length - this.#at < length) throw new SshError("ssh: short read");
    this.#at += length;
    return this.#data.subarray(this.#at - length, this.#at);
  }

  uint32(): number {
    return this.#take(4).readUInt32BE();
  }

  uint64(): bigint {
    return this.#take(8).readBigUInt64BE();
  }

  string(): Buffer {
    return this.#take(this.uint32());
  }

  text(): string {
    return this.string().toString("utf8");
  }

  /** Bytes of a positive number without leading zeros. */
  mpint(): Buffer {
    const bytes = this.string();
    if (bytes.length > 0 && bytes[0]! >= 0x80) throw new SshError("ssh: number is negative");
    let start = 0;
    while (start < bytes.length && bytes[start] === 0) start++;
    return bytes.subarray(start);
  }

}

// ---- Public keys ------------------------------------------------------------------------------------------------

const CURVES: Readonly<Record<string, { bits: number; jwk: string; hash: string; node: string }>> = {
  nistp256: { bits: 256, jwk: "P-256", hash: "sha256", node: "prime256v1" },
  nistp384: { bits: 384, jwk: "P-384", hash: "sha384", node: "secp384r1" },
  nistp521: { bits: 521, jwk: "P-521", hash: "sha512", node: "secp521r1" },
};

/** Kinds of keys that can go into a certificate, with the name the certificate gets. */
const CERTIFICATE_TYPES: Readonly<Record<string, string>> = {
  "ssh-rsa": "ssh-rsa-cert-v01@openssh.com", "ssh-ed25519": "ssh-ed25519-cert-v01@openssh.com",
  "ecdsa-sha2-nistp256": "ecdsa-sha2-nistp256-cert-v01@openssh.com", "ecdsa-sha2-nistp384": "ecdsa-sha2-nistp384-cert-v01@openssh.com", "ecdsa-sha2-nistp521": "ecdsa-sha2-nistp521-cert-v01@openssh.com",
  "sk-ssh-ed25519@openssh.com": "sk-ssh-ed25519-cert-v01@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com": "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
};

export interface SshPublicKey {
  /** Name of the algorithm, such as "ssh-ed25519". */
  readonly type: string;
  /** The whole key in wire format. */
  readonly blob: Buffer;
  /** Everything after the name of the algorithm. */
  readonly body: Buffer;
  readonly bits: number;
  /** Set for keys Node can check signatures with. */
  readonly key: KeyObject | undefined;
}

const url = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64url");

function bitLength(bytes: Uint8Array): number {
  return bytes.length === 0 ? 0 : (bytes.length - 1) * 8 + (32 - Math.clz32(bytes[0]!));
}

function importPublic(jwk: JsonWebKey, problem: string): KeyObject {
  try {
    return createPublicKey({ key: jwk, format: "jwk" });
  } catch {
    throw new SshError(problem);
  }
}

function readEc(reader: SshReader, curveName: string): { key: KeyObject; bits: number } {
  const curve = CURVES[curveName];
  if (!curve) throw new SshError("ssh: unsupported curve");
  const found = reader.text();
  if (found !== curveName) throw new SshError(CURVES[found] ? `ssh: algorithm type mismatch: expected "ecdsa-sha2-${curveName}", found curve "${found}" (type "ecdsa-sha2-${found}")` : "ssh: unsupported curve");
  const point = reader.string();
  const size = Math.ceil(curve.bits / 8);
  if (point.length !== 1 + 2 * size || point[0] !== 4) throw new SshError("ssh: invalid curve point");
  return { key: importPublic({ kty: "EC", crv: curve.jwk, x: url(point.subarray(1, 1 + size)), y: url(point.subarray(1 + size)) }, "ssh: invalid curve point"), bits: curve.bits };
}

function readEd25519(reader: SshReader): KeyObject {
  const bytes = reader.string();
  if (bytes.length !== 32) throw new SshError(`invalid size ${bytes.length} for Ed25519 public key`);
  return importPublic({ kty: "OKP", crv: "Ed25519", x: url(bytes) }, "invalid Ed25519 public key");
}

const unknownAlgorithm = (type: string): SshError => new SshError(`ssh: unknown key algorithm: ${quote(type.slice(0, 100))}`);

/** Reads the fields of a key of the given type. */
function readFields(type: string, reader: SshReader): { key: KeyObject | undefined; bits: number } {
  if (reader.done && Object.hasOwn(CERTIFICATE_TYPES, type)) throw new SshError("ssh: parse error in message type 0");
  switch (type) {
    case "ssh-rsa": {
      const e = reader.mpint();
      const n = reader.mpint();
      if (e.length > 3) throw new SshError("ssh: exponent too large");
      const exponent = e.length === 0 ? 0 : e.readUIntBE(0, e.length);
      if (exponent < 3 || exponent % 2 === 0) throw new SshError("ssh: incorrect exponent");
      return { key: importPublic({ kty: "RSA", n: url(n), e: url(e) }, "ssh: invalid RSA key"), bits: bitLength(n) };
    }
    case "ecdsa-sha2-nistp256": case "ecdsa-sha2-nistp384": case "ecdsa-sha2-nistp521": return readEc(reader, type.slice("ecdsa-sha2-".length));
    case "ssh-ed25519": return { key: readEd25519(reader), bits: 256 };
    case "sk-ssh-ed25519@openssh.com": {
      readEd25519(reader);
      reader.string();
      return { key: undefined, bits: 256 };
    }
    case "sk-ecdsa-sha2-nistp256@openssh.com": {
      readEc(reader, "nistp256");
      reader.string();
      return { key: undefined, bits: 256 };
    }
    default: throw unknownAlgorithm(type);
  }
}

/** Reads a public key in wire format. A certificate is a public key too, but not one that can be used here. */
export function parsePublicKey(blob: Uint8Array): SshPublicKey {
  const whole = Buffer.from(blob);
  const reader = new SshReader(whole);
  const type = reader.text();
  const body = whole.subarray(whole.length - reader.left);
  if (Object.values(CERTIFICATE_TYPES).includes(type)) {
    const inner = decodeCertificate(whole);
    return { type, blob: whole, body, bits: inner.keyBits, key: undefined };
  }
  const { key, bits } = readFields(type, reader);
  if (!reader.done) throw new SshError("ssh: trailing junk in public key");
  return { type, blob: whole, body, bits, key };
}

/** Reads "ssh-rsa AAAA... comment", or only the part in base64. */
export function parsePublicKeyLine(text: string): SshPublicKey {
  const [first = "", second] = text.split(" ", 2);
  return parsePublicKey(decodeBase64(second ?? first));
}

/** The one-line form of a key in wire format, without a comment and with a line break. */
export function publicKeyLine(blob: Uint8Array): string {
  return `${new SshReader(blob).text()} ${Buffer.from(blob).toString("base64")}\n`;
}

/** "SHA256:..." as ssh-keygen prints it. */
export function fingerprint(blob: Uint8Array): string {
  return `SHA256:${createHash("sha256").update(blob).digest("base64").replace(/=+$/, "")}`;
}

const bytesOf = (value: string | undefined): Buffer => Buffer.from(value ?? "", "base64url");

/** The public half of a key in wire format. */
export function publicBlob(key: KeyObject): Buffer {
  const jwk = (key.type === "private" ? createPublicKey(key) : key).export({ format: "jwk" });
  if (jwk.kty === "RSA") return Buffer.concat([sshString("ssh-rsa"), mpint(bytesOf(jwk.e)), mpint(bytesOf(jwk.n))]);
  if (jwk.kty === "OKP" && jwk.crv === "Ed25519") return Buffer.concat([sshString("ssh-ed25519"), sshString(bytesOf(jwk.x))]);
  const curve = Object.entries(CURVES).find(([, c]) => jwk.kty === "EC" && c.jwk === jwk.crv);
  if (!curve) throw new SshError("ssh: unsupported key type");
  return Buffer.concat([sshString(`ecdsa-sha2-${curve[0]}`), sshString(curve[0]), sshString(Buffer.concat([Buffer.from([4]), bytesOf(jwk.x), bytesOf(jwk.y)]))]);
}

// ---- Private keys -----------------------------------------------------------------------------------------------

const MAGIC = Buffer.from("openssh-key-v1\0");

const makePair = promisify(generateKeyPair);

/** Makes a private key away from the main thread, because big RSA keys take seconds. */
export async function generateKey(type: "rsa" | "ec" | "ed25519", bits: number): Promise<KeyObject> {
  if (type === "rsa") return (await makePair("rsa", { modulusLength: bits, publicExponent: 0x10001 })).privateKey;
  if (type === "ed25519") return (await makePair("ed25519", {})).privateKey;
  return (await makePair("ec", { namedCurve: CURVES[`nistp${bits}`]!.node })).privateKey;
}

function modulo(bytes: Uint8Array, by: Uint8Array): Buffer {
  const big = (b: Uint8Array): bigint => BigInt(`0x${Buffer.from(b).toString("hex") || "0"}`);
  const hex = (big(bytes) % (big(by) - 1n)).toString(16);
  return Buffer.from(hex.length % 2 === 1 ? `0${hex}` : hex, "hex");
}

function readOpenSshKey(der: Buffer): KeyObject {
  if (!der.subarray(0, MAGIC.length).equals(MAGIC)) throw new SshError("ssh: invalid openssh private key format");
  const outer = new SshReader(der.subarray(MAGIC.length));
  const cipher = outer.text();
  const kdf = outer.text();
  outer.string();
  if (outer.uint32() !== 1) throw new SshError("ssh: multi-key files are not supported");
  outer.string();
  if (cipher !== "none" || kdf !== "none") throw new SshError("ssh: this private key is passphrase protected");
  const inner = new SshReader(outer.string());
  if (inner.uint32() !== inner.uint32()) throw new SshError("ssh: malformed OpenSSH key");
  const type = inner.text();
  const load = (jwk: JsonWebKey): KeyObject => {
    try {
      return createPrivateKey({ key: jwk, format: "jwk" });
    } catch {
      throw new SshError("ssh: malformed OpenSSH key");
    }
  };
  if (type === "ssh-rsa") {
    const [n, e, d, qi, p, q] = [inner.mpint(), inner.mpint(), inner.mpint(), inner.mpint(), inner.mpint(), inner.mpint()] as const;
    if (p.length === 0 || q.length === 0) throw new SshError("ssh: malformed OpenSSH key");
    return load({ kty: "RSA", n: url(n), e: url(e), d: url(d), p: url(p), q: url(q), qi: url(qi), dp: url(modulo(d, p)), dq: url(modulo(d, q)) });
  }
  if (type === "ssh-ed25519") {
    const x = inner.string();
    const both = inner.string();
    if (x.length !== 32 || both.length !== 64) throw new SshError("ssh: private key unexpected length");
    return load({ kty: "OKP", crv: "Ed25519", x: url(x), d: url(both.subarray(0, 32)) });
  }
  const curve = type.startsWith("ecdsa-sha2-") ? CURVES[type.slice("ecdsa-sha2-".length)] : undefined;
  if (!curve) throw new SshError("ssh: unhandled key type");
  inner.string();
  const point = inner.string();
  const d = inner.mpint();
  const size = Math.ceil(curve.bits / 8);
  if (point.length !== 1 + 2 * size || d.length > size) throw new SshError("ssh: malformed OpenSSH key");
  const padded = Buffer.concat([Buffer.alloc(size - d.length), d]);
  return load({ kty: "EC", crv: curve.jwk, x: url(point.subarray(1, 1 + size)), y: url(point.subarray(1 + size)), d: url(padded) });
}

const PRIVATE_LABELS = new Set(["RSA PRIVATE KEY", "EC PRIVATE KEY", "PRIVATE KEY", "OPENSSH PRIVATE KEY"]);

/** Reads a private key without a passphrase, as ssh-keygen or OpenSSL write it. */
export function parsePrivateKey(text: string): KeyObject {
  const block = parsePem(text)[0];
  if (!block) throw new SshError("ssh: no key found");
  if (/ENCRYPTED/.test(block.headers["Proc-Type"] ?? "")) throw new SshError("ssh: this private key is passphrase protected");
  if (!PRIVATE_LABELS.has(block.label)) throw new SshError(`ssh: unsupported key type ${quote(block.label)}`);
  if (block.label === "OPENSSH PRIVATE KEY") return readOpenSshKey(block.der);
  let key: KeyObject;
  try {
    key = createPrivateKey({ key: toPem(block.label, block.der), format: "pem" });
  } catch {
    throw new SshError("asn1: the key could not be read");
  }
  publicBlob(key);
  return key;
}

/** Writes a private key the way ssh and ssh-keygen read it: the classic form for RSA and EC, OpenSSH's own for Ed25519. */
export function privateKeyText(key: KeyObject): string {
  if (key.asymmetricKeyType === "rsa") return key.export({ type: "pkcs1", format: "pem" }) as string;
  if (key.asymmetricKeyType === "ec") return key.export({ type: "sec1", format: "pem" }) as string;
  const jwk = key.export({ format: "jwk" });
  const blob = publicBlob(key);
  const check = randomBytes(4);
  const x = bytesOf(jwk.x);
  let secret = Buffer.concat([check, check, blob, sshString(Buffer.concat([bytesOf(jwk.d), x])), sshString("")]);
  const padding = (8 - (secret.length % 8)) % 8;
  secret = Buffer.concat([secret, Buffer.from(Array.from({ length: padding }, (_, i) => i + 1))]);
  const body = Buffer.concat([MAGIC, sshString("none"), sshString("none"), sshString(""), uint32(1), sshString(blob), sshString(secret)]);
  return `-----BEGIN OPENSSH PRIVATE KEY-----\n${body.toString("base64").replace(/.{64}(?=.)/g, "$&\n")}\n-----END OPENSSH PRIVATE KEY-----\n`;
}

// ---- Signatures -------------------------------------------------------------------------------------------------

const RSA_HASHES: Readonly<Record<string, string>> = { "ssh-rsa": "sha1", "rsa-sha2-256": "sha256", "rsa-sha2-512": "sha512" };

/** Signs with a key and returns the signature in wire format. RSA keys use SHA-256 unless told otherwise. */
export function signSsh(key: KeyObject, data: Uint8Array, rsaAlgorithm = "rsa-sha2-256"): Buffer {
  if (key.asymmetricKeyType === "rsa") return Buffer.concat([sshString(rsaAlgorithm), sshString(nodeSign(RSA_HASHES[rsaAlgorithm]!, data, key))]);
  if (key.asymmetricKeyType === "ed25519") return Buffer.concat([sshString("ssh-ed25519"), sshString(nodeSign(null, data, key))]);
  const curve = Object.entries(CURVES).find(([, c]) => c.node === key.asymmetricKeyDetails?.namedCurve);
  if (!curve) throw new SshError("ssh: unsupported key type");
  const pair = nodeSign(curve[1].hash, data, { key, dsaEncoding: "ieee-p1363" });
  const half = pair.length / 2;
  return Buffer.concat([sshString(`ecdsa-sha2-${curve[0]}`), sshString(Buffer.concat([mpint(pair.subarray(0, half)), mpint(pair.subarray(half))]))]);
}

/** Checks a signature in wire format. */
export function verifySsh(signer: SshPublicKey, data: Uint8Array, signature: Uint8Array): boolean {
  if (!signer.key) return false;
  const reader = new SshReader(signature);
  const format = reader.text();
  const value = reader.string();
  if (signer.type === "ssh-rsa") return RSA_HASHES[format] !== undefined && nodeVerify(RSA_HASHES[format], data, signer.key, value);
  if (format !== signer.type) return false;
  if (signer.type === "ssh-ed25519") return nodeVerify(null, data, signer.key, value);
  const curve = CURVES[signer.type.slice("ecdsa-sha2-".length)]!;
  const size = Math.ceil(curve.bits / 8);
  const inner = new SshReader(value);
  const [r, s] = [inner.mpint(), inner.mpint()];
  if (r.length > size || s.length > size) return false;
  return nodeVerify(curve.hash, data, { key: signer.key, dsaEncoding: "ieee-p1363" }, Buffer.concat([Buffer.alloc(size - r.length), r, Buffer.alloc(size - s.length), s]));
}

// ---- Certificates -----------------------------------------------------------------------------------------------

export interface SshCertificateSpec {
  readonly key: SshPublicKey;
  readonly serial: bigint;
  readonly type: "user" | "host";
  readonly keyId: string;
  readonly principals: readonly string[];
  /** Seconds since 1970. */
  readonly validAfter: number;
  readonly validBefore: number;
  readonly criticalOptions: Readonly<Record<string, string>>;
  readonly extensions: Readonly<Record<string, string>>;
}

export interface SshCertificate extends Omit<SshCertificateSpec, "key"> {
  /** Type of the key inside, such as "ssh-ed25519". */
  readonly keyType: string;
  readonly keyBits: number;
  readonly nonce: Buffer;
  readonly signer: SshPublicKey;
  readonly signatureFormat: string;
  /** Whether the signature is good. */
  readonly verified: boolean;
}

/** Names in byte order; a value goes in as a string inside a string, no value as an empty one. */
function encodeOptions(options: Readonly<Record<string, string>>): Buffer {
  const names = Object.keys(options).sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
  return sshString(Buffer.concat(names.flatMap((name) => [sshString(name), sshString(options[name] === "" ? "" : sshString(options[name]!))])));
}

/** Makes a certificate and returns it in wire format. */
export function encodeCertificate(spec: SshCertificateSpec, signer: KeyObject, rsaAlgorithm?: string): Buffer {
  const name = CERTIFICATE_TYPES[spec.key.type];
  if (!name) throw new SshError(`unknown certificate type for key type ${spec.key.type}`);
  const content = Buffer.concat([
    sshString(name), sshString(randomBytes(32)), spec.key.body, uint64(spec.serial), uint32(spec.type === "user" ? 1 : 2), sshString(spec.keyId),
    sshString(Buffer.concat(spec.principals.map(sshString))), uint64(BigInt(spec.validAfter)), uint64(BigInt(spec.validBefore)),
    encodeOptions(spec.criticalOptions), encodeOptions(spec.extensions), sshString(""), sshString(publicBlob(signer)),
  ]);
  return Buffer.concat([content, sshString(signSsh(signer, content, rsaAlgorithm))]);
}

function decodeOptions(bytes: Buffer): Record<string, string> {
  const reader = new SshReader(bytes);
  const out: Record<string, string> = {};
  while (!reader.done) {
    const name = reader.text();
    const value = reader.string();
    out[name] = value.length === 0 ? "" : new SshReader(value).text();
  }
  return out;
}

/** Reads a certificate in wire format and checks its signature. */
export function decodeCertificate(blob: Uint8Array): SshCertificate {
  const whole = Buffer.from(blob);
  const reader = new SshReader(whole);
  const name = reader.text();
  const keyType = Object.entries(CERTIFICATE_TYPES).find(([, value]) => value === name)?.[0];
  if (!keyType) throw unknownAlgorithm(name);
  const nonce = reader.string();
  const { bits: keyBits } = readFields(keyType, reader);
  const serial = reader.uint64();
  const type = reader.uint32() === 2 ? "host" : "user";
  const keyId = reader.text();
  const names = new SshReader(reader.string());
  const principals: string[] = [];
  while (!names.done) principals.push(names.text());
  const validAfter = Number(reader.uint64());
  const validBefore = Number(reader.uint64());
  const criticalOptions = decodeOptions(reader.string());
  const extensions = decodeOptions(reader.string());
  reader.string();
  const signerBlob = reader.string();
  // Checked first, because a certificate in the place of the signer could go on forever.
  if (Object.values(CERTIFICATE_TYPES).includes(new SshReader(signerBlob).text())) throw new SshError("ssh: the signature key must not be a certificate");
  const signer = parsePublicKey(signerBlob);
  const signature = reader.string();
  if (!reader.done) throw new SshError("ssh: trailing junk in public key");
  const signed = whole.subarray(0, whole.length - signature.length - 4);
  return { keyType, keyBits, nonce, serial, type, keyId, principals, validAfter, validBefore, criticalOptions, extensions, signer, signatureFormat: new SshReader(signature).text(), verified: verifySsh(signer, signed, signature) };
}
