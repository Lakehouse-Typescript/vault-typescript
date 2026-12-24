/** Bundles of certificates with a key that are locked with a password: PKCS #12 (RFC 7292, RFC 9579) and Java key stores. */
import { createCipheriv, createHash, createHmac, pbkdf2Sync, randomBytes } from "node:crypto";
import { explicit, implicit, integer, nullValue, octetString, oid, sequence, setOf } from "./asn1.ts";
import { privateKeyDer } from "./pkcs.ts";
import type { AnyKey } from "./x509.ts";

export interface KeyStoreContent {
  readonly key: AnyKey | undefined;
  /** Certificates in DER, that of the key first. */
  readonly certificates: readonly Uint8Array[];
}

/** "modern2026" protects the bundle with PBMAC1, "modern2023" with the key derivation of PKCS #12, which older programs can read too. */
export type Pkcs12Encoder = "modern2026" | "modern2023";

const ID = {
  data: "1.2.840.113549.1.7.1", encryptedData: "1.2.840.113549.1.7.6", keyBag: "1.2.840.113549.1.12.10.1.2", certBag: "1.2.840.113549.1.12.10.1.3", x509: "1.2.840.113549.1.9.22.1", localKeyId: "1.2.840.113549.1.9.21",
  pbes2: "1.2.840.113549.1.5.13", pbkdf2: "1.2.840.113549.1.5.12", pbmac1: "1.2.840.113549.1.5.14", hmacSha256: "1.2.840.113549.2.9", aes256: "2.16.840.1.101.3.4.1.42", sha256: "2.16.840.1.101.3.4.2.1",
  javaKeyProtector: "1.3.6.1.4.1.42.2.17.1.1",
};
const ROUNDS = 2048;

// ---- PKCS #12 ---------------------------------------------------------------------------------------------------

export function createPkcs12(content: KeyStoreContent, password: string, encoder: Pkcs12Encoder = "modern2026"): Buffer {
  const [leaf, ...others] = content.certificates;
  const link = leaf && content.key ? [setOf(sequence(oid(ID.localKeyId), setOf(octetString(createHash("sha1").update(leaf).digest()))))] : [];
  const certBag = (der: Uint8Array, attributes: Buffer[]): Buffer => sequence(oid(ID.certBag), explicit(0, sequence(oid(ID.x509), explicit(0, octetString(der)))), ...attributes);
  const certificates = encrypt(sequence(...(leaf ? [certBag(leaf, link)] : []), ...others.map((der) => certBag(der, []))), password);
  const parts = [sequence(oid(ID.encryptedData), explicit(0, sequence(integer(0), sequence(oid(ID.data), certificates.algorithm, implicit(0, certificates.data)))))];
  if (content.key) {
    const key = encrypt(privateKeyDer(content.key, true).der, password);
    parts.push(plainData(sequence(sequence(oid(ID.keyBag), explicit(0, sequence(key.algorithm, octetString(key.data))), ...link))));
  }
  const safe = sequence(...parts);
  return sequence(integer(3), plainData(safe), encoder === "modern2026" ? pbmac1(safe, password) : classicMac(safe, password));
}

const plainData = (content: Buffer): Buffer => sequence(oid(ID.data), explicit(0, octetString(content)));

function encrypt(content: Buffer, password: string): { algorithm: Buffer; data: Buffer } {
  const [salt, iv] = [randomBytes(16), randomBytes(16)];
  const cipher = createCipheriv("aes-256-cbc", pbkdf2Sync(password, salt, ROUNDS, 32, "sha256"), iv);
  const derivation = sequence(oid(ID.pbkdf2), sequence(octetString(salt), integer(ROUNDS), sequence(oid(ID.hmacSha256), nullValue())));
  return { algorithm: sequence(oid(ID.pbes2), sequence(derivation, sequence(oid(ID.aes256), octetString(iv)))), data: Buffer.concat([cipher.update(content), cipher.final()]) };
}

function pbmac1(content: Buffer, password: string): Buffer {
  const salt = randomBytes(16);
  const mac = createHmac("sha256", pbkdf2Sync(password, salt, ROUNDS, 32, "sha256")).update(content).digest();
  const algorithm = sequence(oid(ID.pbmac1), sequence(sequence(oid(ID.pbkdf2), sequence(octetString(salt), integer(ROUNDS), integer(32), sequence(oid(ID.hmacSha256), nullValue()))), sequence(oid(ID.hmacSha256), nullValue())));
  return sequence(sequence(algorithm, octetString(mac)), octetString(Buffer.alloc(0)), integer(1));
}

function classicMac(content: Buffer, password: string): Buffer {
  const salt = randomBytes(16);
  const mac = createHmac("sha256", pkcs12Key(password, salt)).update(content).digest();
  return sequence(sequence(sequence(oid(ID.sha256), nullValue()), octetString(mac)), octetString(salt), integer(ROUNDS));
}

/** Key for the MAC by RFC 7292, appendix B, with SHA-256. One round of the hash is as long as the key. */
function pkcs12Key(password: string, salt: Buffer): Buffer {
  const block = 64;
  const stretch = (bytes: Buffer): Buffer => {
    const out = Buffer.alloc(bytes.length === 0 ? 0 : block * Math.ceil(bytes.length / block));
    for (let i = 0; i < out.length; i++) out[i] = bytes[i % bytes.length]!;
    return out;
  };
  let hash = createHash("sha256").update(Buffer.alloc(block, 3)).update(stretch(salt)).update(stretch(bigEndian16(`${password}\0`))).digest();
  for (let i = 1; i < ROUNDS; i++) hash = createHash("sha256").update(hash).digest();
  return hash;
}

const bigEndian16 = (text: string): Buffer => Buffer.from(text, "utf16le").swap16();

// ---- Java -------------------------------------------------------------------------------------------------------

export function createJavaKeyStore(content: KeyStoreContent, password: string, alias = "1", now = Date.now()): Buffer {
  const text = (value: string): Buffer => {
    const bytes = Buffer.from(value);
    return Buffer.concat([uint(bytes.length, 2), bytes]);
  };
  const block = (bytes: Uint8Array): Buffer => Buffer.concat([uint(bytes.length, 4), bytes]);
  const certificate = (der: Uint8Array): Buffer => Buffer.concat([text("X.509"), block(der)]);
  const created = Buffer.alloc(8);
  created.writeBigUInt64BE(BigInt(now));
  const { key, certificates } = content;
  // With a key there is one entry with the whole chain, else one for each certificate.
  const entries = key
    ? [Buffer.concat([uint(1, 4), text(alias), created, block(protectForJava(key, password)), uint(certificates.length, 4), ...certificates.map(certificate)])]
    : certificates.map((der, i) => Buffer.concat([uint(2, 4), text(String(i + 1)), created, certificate(der)]));
  const store = Buffer.concat([Buffer.from("feedfeed00000002", "hex"), uint(entries.length, 4), ...entries]);
  return Buffer.concat([store, createHash("sha1").update(bigEndian16(password)).update("Mighty Aphrodite").update(store).digest()]);
}

function uint(value: number, bytes: number): Buffer {
  const out = Buffer.alloc(bytes);
  out.writeUIntBE(value, 0, bytes);
  return out;
}

/** The key is mixed with a chain of SHA-1 hashes, the only way this format has. */
function protectForJava(key: AnyKey, password: string): Buffer {
  const plain = privateKeyDer(key, true).der;
  const secret = bigEndian16(password);
  const salt = randomBytes(20);
  const mixed = Buffer.from(plain);
  let hash: Buffer = salt;
  for (let at = 0; at < mixed.length; at++) {
    if (at % 20 === 0) hash = createHash("sha1").update(secret).update(hash).digest();
    mixed[at]! ^= hash[at % 20]!;
  }
  return sequence(sequence(oid(ID.javaKeyProtector), nullValue()), octetString(Buffer.concat([salt, mixed, createHash("sha1").update(secret).update(plain).digest()])));
}
