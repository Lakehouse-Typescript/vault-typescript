import { createHash, createPublicKey, randomBytes, sign as nodeSign, verify as nodeVerify, constants, type KeyObject } from "node:crypto";
import { isIPv4, isIPv6 } from "node:net";
import {
  Asn1Error, TAG, bitString, boolean, children, expect, explicit, ia5String, implicit, inside, integer, nullValue, octetString, oid, parseDer, readBitString, readBytes, readInteger, readOid, readText, readTime,
  sequence, setOf, time, tlv, toPem, utf8String, type Asn1Node,
} from "./asn1.ts";
import { ML_DSA_SETS, MlDsaKey, mlDsaOid, mlDsaSetOf } from "./ml-dsa.ts";
import { quote } from "../util/quote.ts";

/** Keys that certificates can have. Node 22 has no ML-DSA of its own. */
export type AnyKey = KeyObject | MlDsaKey;

/** Reads a SubjectPublicKeyInfo. */
export const readPublicKey = (der: Buffer): AnyKey => MlDsaKey.fromSpki(der) ?? createPublicKey({ key: der, format: "der", type: "spki" });

/** Object identifiers used in certificates. */
export const OID = {
  commonName: "2.5.4.3", serialNumber: "2.5.4.5", country: "2.5.4.6", locality: "2.5.4.7", province: "2.5.4.8", streetAddress: "2.5.4.9", organization: "2.5.4.10", organizationalUnit: "2.5.4.11",
  postalCode: "2.5.4.17", userId: "0.9.2342.19200300.100.1.1", email: "1.2.840.113549.1.9.1",
  subjectKeyId: "2.5.29.14", keyUsage: "2.5.29.15", subjectAltName: "2.5.29.17", basicConstraints: "2.5.29.19", crlNumber: "2.5.29.20", crlReason: "2.5.29.21", deltaCrl: "2.5.29.27", issuingDistributionPoint: "2.5.29.28",
  nameConstraints: "2.5.29.30", crlDistributionPoints: "2.5.29.31", certificatePolicies: "2.5.29.32", authorityKeyId: "2.5.29.35", extKeyUsage: "2.5.29.37", authorityInfoAccess: "1.3.6.1.5.5.7.1.1",
  ocsp: "1.3.6.1.5.5.7.48.1", caIssuers: "1.3.6.1.5.5.7.48.2", extensionRequest: "1.2.840.113549.1.9.14",
  rsa: "1.2.840.113549.1.1.1", rsaPss: "1.2.840.113549.1.1.10", mgf1: "1.2.840.113549.1.1.8", ecPublicKey: "1.2.840.10045.2.1", ed25519: "1.3.101.112",
  sha1: "1.3.14.3.2.26", sha256: "2.16.840.1.101.3.4.2.1", sha384: "2.16.840.1.101.3.4.2.2", sha512: "2.16.840.1.101.3.4.2.3",
  serverAuth: "1.3.6.1.5.5.7.3.1", clientAuth: "1.3.6.1.5.5.7.3.2", codeSigning: "1.3.6.1.5.5.7.3.3", emailProtection: "1.3.6.1.5.5.7.3.4", timeStamping: "1.3.6.1.5.5.7.3.8", ocspSigning: "1.3.6.1.5.5.7.3.9",
} as const;

export type HashName = "sha256" | "sha384" | "sha512";

const RSA_SIGNATURES: Record<HashName, string> = { sha256: "1.2.840.113549.1.1.11", sha384: "1.2.840.113549.1.1.12", sha512: "1.2.840.113549.1.1.13" };
const EC_SIGNATURES: Record<HashName, string> = { sha256: "1.2.840.10045.4.3.2", sha384: "1.2.840.10045.4.3.3", sha512: "1.2.840.10045.4.3.4" };

export interface SignOptions {
  /** Picked by the size of the key when left out. */
  readonly hash?: HashName | undefined;
  readonly pss?: boolean | undefined;
}

function hashFor(key: AnyKey): HashName {
  if (key.asymmetricKeyType !== "ec") return "sha256";
  const curve = key.asymmetricKeyDetails?.namedCurve;
  return curve === "secp384r1" ? "sha384" : curve === "secp521r1" ? "sha512" : "sha256";
}

const DIGEST_BYTES: Record<HashName, number> = { sha256: 32, sha384: 48, sha512: 64 };

/** The algorithm to write next to a signature of this key. */
export function signatureAlgorithm(key: AnyKey, options: SignOptions = {}): Buffer {
  if (key instanceof MlDsaKey) return sequence(oid(mlDsaOid(key.asymmetricKeyType)));
  if (key.asymmetricKeyType === "ed25519") return sequence(oid(OID.ed25519));
  const hash = options.hash ?? hashFor(key);
  if (key.asymmetricKeyType === "ec") return sequence(oid(EC_SIGNATURES[hash]));
  if (key.asymmetricKeyType !== "rsa") throw new Error(`cannot sign with a key of type ${key.asymmetricKeyType}`);
  if (!options.pss) return sequence(oid(RSA_SIGNATURES[hash]), nullValue());
  const digest = sequence(oid(OID[hash]), nullValue());
  return sequence(oid(OID.rsaPss), sequence(explicit(0, digest), explicit(1, sequence(oid(OID.mgf1), digest)), explicit(2, integer(DIGEST_BYTES[hash]))));
}

/** Signs something in the way of X.509 and returns the algorithm to write next to the signature. */
export function signDer(content: Uint8Array, key: AnyKey, options: SignOptions = {}): { algorithm: Buffer; signature: Buffer } {
  const algorithm = signatureAlgorithm(key, options);
  if (key instanceof MlDsaKey) return { algorithm, signature: key.sign(content) };
  if (key.asymmetricKeyType === "ed25519") return { algorithm, signature: nodeSign(null, content, key) };
  const hash = options.hash ?? hashFor(key);
  const pss = key.asymmetricKeyType === "rsa" && options.pss;
  return { algorithm, signature: nodeSign(hash, content, pss ? { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: DIGEST_BYTES[hash] } : key) };
}

/** Wraps a body, its algorithm and its signature: the outline of certificates, requests and revocation lists. */
export function signedDer(body: Uint8Array, key: AnyKey, options: SignOptions = {}): Buffer {
  const { algorithm, signature } = signDer(body, key, options);
  return sequence(body, algorithm, bitString(signature));
}

const NAMED: Record<string, { hash: string | null; name: string }> = {
  "1.2.840.113549.1.1.5": { hash: "sha1", name: "SHA1-RSA" }, [RSA_SIGNATURES.sha256]: { hash: "sha256", name: "SHA256-RSA" }, [RSA_SIGNATURES.sha384]: { hash: "sha384", name: "SHA384-RSA" },
  [RSA_SIGNATURES.sha512]: { hash: "sha512", name: "SHA512-RSA" }, "1.2.840.10045.4.1": { hash: "sha1", name: "ECDSA-SHA1" }, [EC_SIGNATURES.sha256]: { hash: "sha256", name: "ECDSA-SHA256" },
  [EC_SIGNATURES.sha384]: { hash: "sha384", name: "ECDSA-SHA384" }, [EC_SIGNATURES.sha512]: { hash: "sha512", name: "ECDSA-SHA512" }, [OID.ed25519]: { hash: null, name: "Ed25519" },
  ...Object.fromEntries(ML_DSA_SETS.map((set) => [mlDsaOid(set), { hash: null, name: set.toUpperCase() }])),
};

/** Name of a signature algorithm, such as "SHA256-RSA", or its number when it is not known. */
export function signatureName(algorithm: Asn1Node): string {
  const id = readOid(inside(algorithm, TAG.sequence)[0]!);
  return NAMED[id]?.name ?? id;
}

/** Checks a signature made in the way of X.509. */
export function verifyDer(content: Uint8Array, algorithm: Asn1Node, signature: Uint8Array, key: AnyKey): boolean {
  try {
    const [id, params] = inside(algorithm, TAG.sequence);
    const name = readOid(expect(id, TAG.oid));
    if (key instanceof MlDsaKey) return mlDsaSetOf(name) === key.asymmetricKeyType && params === undefined && key.verify(content, signature);
    if (name === OID.rsaPss) {
      const fields = params ? children(params) : [];
      const hashOid = fields.find((f) => f.tag === 0xa0);
      const salt = fields.find((f) => f.tag === 0xa2);
      const wanted = hashOid ? readOid(children(children(hashOid)[0]!)[0]!) : OID.sha1;
      const hash = Object.entries(OID).find(([, value]) => value === wanted)?.[0] ?? "sha1";
      return nodeVerify(hash, content, { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: salt ? Number(readInteger(children(salt)[0]!)) : 20 }, signature);
    }
    const known = NAMED[name];
    return known !== undefined && nodeVerify(known.hash, content, key, signature);
  } catch {
    return false;
  }
}

// ---- Names ------------------------------------------------------------------------------------------------------

/** One part of a name, such as [commonName, "example.com"]. */
export type NamePart = readonly [oid: string, value: string];

const PRINTABLE = /^[A-Za-z0-9 '()+,\-./:=?]*$/;

/** Encodes a name. Parts in an inner list go into one group. */
export function encodeName(parts: readonly (NamePart | readonly NamePart[])[], options: { readonly mailAsText?: boolean } = {}): Buffer {
  const one = ([type, value]: NamePart): Buffer =>
    sequence(oid(type), type === OID.email && !options.mailAsText ? ia5String(value) : PRINTABLE.test(value) ? tlv(TAG.printableString, Buffer.from(value)) : utf8String(value));
  return sequence(...parts.map((part) => (typeof part[0] === "string" ? setOf(one(part as NamePart)) : setOf(...(part as readonly NamePart[]).map(one)))));
}

export function decodeName(node: Asn1Node): NamePart[] {
  return children(node).flatMap((group) => children(group).map((pair): NamePart => {
    const [type, value] = children(pair);
    return [readOid(type!), readText(value!)];
  }));
}

// ---- Alternative names ------------------------------------------------------------------------------------------

export type GeneralName =
  | { readonly type: "dns" | "email" | "uri" | "ip" | "rid"; readonly value: string }
  | { readonly type: "other"; readonly oid: string; readonly value: string }
  | { readonly type: "directory"; readonly name: readonly NamePart[] };

export function encodeIp(text: string): Buffer {
  if (isIPv4(text)) return Buffer.from(text.split(".").map(Number));
  if (!isIPv6(text)) throw new Asn1Error(`invalid IP address ${quote(text)}`);
  const v4 = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(text);
  const full = v4 ? `${v4[1]}${encodeIp(v4[2]!).toString("hex").replace(/^(.{4})/, "$1:")}` : text.replace(/%.*$/, "");
  const [head = "", tail] = full.split("::");
  const left = head ? head.split(":") : [];
  const right = tail ? tail.split(":") : [];
  const groups = tail === undefined ? left : [...left, ...Array<string>(8 - left.length - right.length).fill("0"), ...right];
  return Buffer.from(groups.map((group) => group.padStart(4, "0")).join(""), "hex");
}

/** Shortest text of an address, as in RFC 5952. */
export function decodeIp(bytes: Uint8Array): string {
  if (bytes.length === 4) return bytes.join(".");
  if (bytes.length !== 16) return Buffer.from(bytes).toString("hex");
  const groups = Array.from({ length: 8 }, (_, i) => ((bytes[i * 2]! << 8) | bytes[i * 2 + 1]!).toString(16));
  if (groups.slice(0, 5).every((g) => g === "0") && groups[5] === "ffff") return bytes.slice(12).join(".");
  let best = { start: -1, length: 1 };
  for (let i = 0; i < 8; i++) {
    let length = 0;
    while (groups[i + length] === "0") length++;
    if (length > best.length) best = { start: i, length };
  }
  return best.start < 0 ? groups.join(":") : `${groups.slice(0, best.start).join(":")}::${groups.slice(best.start + best.length).join(":")}`;
}

export function encodeGeneralName(name: GeneralName): Buffer {
  switch (name.type) {
    case "email": return implicit(1, Buffer.from(name.value, "latin1"));
    case "dns": return implicit(2, Buffer.from(name.value, "latin1"));
    case "uri": return implicit(6, Buffer.from(name.value, "latin1"));
    case "ip": return implicit(7, encodeIp(name.value));
    case "rid": return implicit(8, parseDer(oid(name.value)).content);
    case "directory": return explicit(4, encodeName(name.name));
    case "other": return explicit(0, oid(name.oid), explicit(0, utf8String(name.value)));
  }
}

export function decodeGeneralNames(nodes: readonly Asn1Node[]): GeneralName[] {
  return nodes.flatMap((node): GeneralName[] => {
    switch (node.tag & 0x1f) {
      case 0: {
        const [type, value] = children(node);
        const text = value && children(value)[0];
        return type && text ? [{ type: "other", oid: readOid(type), value: readText(text) }] : [];
      }
      case 1: return [{ type: "email", value: node.content.toString("latin1") }];
      case 2: return [{ type: "dns", value: node.content.toString("latin1") }];
      case 4: return [{ type: "directory", name: decodeName(children(node)[0]!) }];
      case 6: return [{ type: "uri", value: node.content.toString("latin1") }];
      case 7: return [{ type: "ip", value: decodeIp(node.content) }];
      case 8: return [{ type: "rid", value: readOid(node) }];
      default: return [];
    }
  });
}

// ---- Extensions -------------------------------------------------------------------------------------------------

export interface Extension {
  readonly oid: string;
  readonly critical: boolean;
  /** DER of the value. */
  readonly value: Buffer;
}

export function encodeExtension(extension: Extension): Buffer {
  return sequence(oid(extension.oid), ...(extension.critical ? [boolean(true)] : []), octetString(extension.value));
}

export function decodeExtensions(list: Asn1Node): Extension[] {
  return children(list).map((item) => {
    const parts = children(item);
    const critical = parts.length === 3 && parts[1]!.content[0] !== 0;
    return { oid: readOid(expect(parts[0], TAG.oid)), critical, value: Buffer.from(expect(parts.at(-1), TAG.octetString).content) };
  });
}

export const KEY_USAGES = ["DigitalSignature", "ContentCommitment", "KeyEncipherment", "DataEncipherment", "KeyAgreement", "CertSign", "CRLSign", "EncipherOnly", "DecipherOnly"] as const;
export type KeyUsage = (typeof KEY_USAGES)[number];

export const extension = {
  subjectKeyId: (id: Uint8Array): Extension => ({ oid: OID.subjectKeyId, critical: false, value: octetString(id) }),
  authorityKeyId: (id: Uint8Array): Extension => ({ oid: OID.authorityKeyId, critical: false, value: sequence(implicit(0, id)) }),
  basicConstraints: (ca: boolean, maxPathLength?: number): Extension => ({ oid: OID.basicConstraints, critical: true, value: sequence(...(ca ? [boolean(true)] : []), ...(ca && maxPathLength !== undefined && maxPathLength >= 0 ? [integer(maxPathLength)] : [])) }),
  keyUsage: (usages: readonly KeyUsage[]): Extension => {
    const bits = usages.map((usage) => KEY_USAGES.indexOf(usage));
    const bytes = Buffer.alloc(bits.some((bit) => bit > 7) ? 2 : 1);
    for (const bit of bits) bytes[bit >> 3]! |= 0x80 >> (bit & 7);
    const last = bytes.at(-1)!;
    let unused = 0;
    while (unused < 7 && ((last >> unused) & 1) === 0) unused++;
    return { oid: OID.keyUsage, critical: true, value: bitString(bytes, unused) };
  },
  extKeyUsage: (oids: readonly string[]): Extension => ({ oid: OID.extKeyUsage, critical: false, value: sequence(...oids.map(oid)) }),
  subjectAltName: (names: readonly GeneralName[], critical = false): Extension => ({ oid: OID.subjectAltName, critical, value: sequence(...names.map(encodeGeneralName)) }),
  authorityInfoAccess: (ocsp: readonly string[], issuers: readonly string[]): Extension => ({
    oid: OID.authorityInfoAccess, critical: false,
    value: sequence(...ocsp.map((url) => sequence(oid(OID.ocsp), encodeGeneralName({ type: "uri", value: url }))), ...issuers.map((url) => sequence(oid(OID.caIssuers), encodeGeneralName({ type: "uri", value: url })))),
  }),
  crlDistributionPoints: (urls: readonly string[]): Extension => ({ oid: OID.crlDistributionPoints, critical: false, value: sequence(...urls.map((url) => sequence(explicit(0, explicit(0, encodeGeneralName({ type: "uri", value: url })))))) }),
};

// ---- Certificates -----------------------------------------------------------------------------------------------

const EC_CURVES: Readonly<Record<string, string>> = { "P-256": "1.2.840.10045.3.1.7", "P-384": "1.3.132.0.34", "P-521": "1.3.132.0.35" };
const knownDer = new WeakMap<AnyKey, Buffer>();

export function publicKeyDer(key: AnyKey): Buffer {
  let der = knownDer.get(key);
  if (!der) knownDer.set(key, der = key instanceof MlDsaKey ? key.spki() : exportPublic(key.type === "private" ? createPublicKey(key) : key));
  return der;
}

/** Node takes many times longer for this format than for the coordinates of a point. */
function exportPublic(key: KeyObject): Buffer {
  if (key.asymmetricKeyType === "ec" && /^(?:prime256v1|secp384r1|secp521r1)$/.test(key.asymmetricKeyDetails?.namedCurve ?? "")) {
    const { crv, x, y } = key.export({ format: "jwk" });
    return sequence(sequence(oid("1.2.840.10045.2.1"), oid(EC_CURVES[crv!]!)), bitString(Buffer.concat([Buffer.from([4]), Buffer.from(x!, "base64url"), Buffer.from(y!, "base64url")])));
  }
  return key.export({ type: "spki", format: "der" });
}

/** SHA-1 of the bare public key, the usual key identifier. */
export function keyId(key: AnyKey): Buffer {
  return createHash("sha1").update(readBitString(inside(parseDer(publicKeyDer(key)), TAG.sequence)[1]!)).digest();
}

/** A random positive serial number of 20 bytes. */
export function randomSerial(): Buffer {
  const bytes = randomBytes(20);
  bytes[0] = (bytes[0]! & 0x7f) | 0x40;
  return bytes;
}

export interface CertificateSpec {
  readonly serial: Uint8Array;
  /** DER of the names, see `encodeName`. */
  readonly issuer: Uint8Array;
  readonly subject: Uint8Array;
  readonly notBefore: Date;
  readonly notAfter: Date;
  readonly publicKey: AnyKey;
  readonly extensions: readonly Extension[];
}

/** Makes a signed certificate and returns its DER. */
export function createCertificate(spec: CertificateSpec, signingKey: AnyKey, options: SignOptions = {}): Buffer {
  const body = sequence(
    explicit(0, integer(2)), integer(spec.serial), signatureAlgorithm(signingKey, options), spec.issuer, sequence(time(spec.notBefore), time(spec.notAfter)), spec.subject, publicKeyDer(spec.publicKey),
    ...(spec.extensions.length > 0 ? [explicit(3, sequence(...spec.extensions.map(encodeExtension)))] : []),
  );
  return signedDer(body, signingKey, options);
}

export interface ParsedCertificate {
  readonly der: Buffer;
  readonly body: Buffer;
  readonly version: number;
  /** Bytes of the number without a leading zero. */
  readonly serial: Buffer;
  readonly issuer: readonly NamePart[];
  readonly issuerDer: Buffer;
  readonly subject: readonly NamePart[];
  readonly subjectDer: Buffer;
  readonly notBefore: Date;
  readonly notAfter: Date;
  readonly publicKeyDer: Buffer;
  readonly publicKey: AnyKey;
  readonly signatureAlgorithm: Asn1Node;
  readonly signature: Buffer;
  readonly extensions: readonly Extension[];
}

export function parseCertificate(der: Uint8Array): ParsedCertificate {
  const [bodyNode, signatureAlgorithm, signature] = inside(parseDer(der), TAG.sequence);
  const parts = inside(bodyNode, TAG.sequence);
  let at = 0;
  let version = 1;
  if (parts[0]?.tag === 0xa0) version = Number(readInteger(children(parts[at++]!)[0]!)) + 1;
  const serialNode = expect(parts[at++], TAG.integer);
  at++;
  const issuer = expect(parts[at++], TAG.sequence);
  const [notBefore, notAfter] = inside(parts[at++], TAG.sequence);
  const subject = expect(parts[at++], TAG.sequence);
  const spki = expect(parts[at++], TAG.sequence);
  const list = parts.slice(at).find((part) => part.tag === 0xa3);
  let publicKey: AnyKey | undefined;
  return {
    der: Buffer.from(der), body: bodyNode!.raw, version, serial: serialNode.content.length > 1 && serialNode.content[0] === 0 ? serialNode.content.subarray(1) : serialNode.content,
    issuer: decodeName(issuer), issuerDer: issuer.raw, subject: decodeName(subject), subjectDer: subject.raw, notBefore: readTime(notBefore!), notAfter: readTime(notAfter!), publicKeyDer: spki.raw,
    get publicKey() { return (publicKey ??= readPublicKey(spki.raw)); },
    signatureAlgorithm: signatureAlgorithm!, signature: readBytes(signature), extensions: list ? decodeExtensions(children(list)[0]!) : [],
  };
}

export function findExtension(certificate: { readonly extensions: readonly Extension[] }, id: string): Extension | undefined {
  return certificate.extensions.find((e) => e.oid === id);
}

export function altNames(certificate: { readonly extensions: readonly Extension[] }): GeneralName[] {
  const found = findExtension(certificate, OID.subjectAltName);
  return found ? decodeGeneralNames(children(parseDer(found.value))) : [];
}

export function isCa(certificate: ParsedCertificate): boolean {
  const found = findExtension(certificate, OID.basicConstraints);
  const [first] = found ? children(parseDer(found.value)) : [];
  // Some issuers spell out the default, FALSE.
  return first?.tag === TAG.boolean && (first.content[0] ?? 0) !== 0;
}

export function subjectKeyId(certificate: { readonly extensions: readonly Extension[] }): Buffer | undefined {
  const found = findExtension(certificate, OID.subjectKeyId);
  return found && parseDer(found.value).content;
}

export function authorityKeyId(certificate: { readonly extensions: readonly Extension[] }): Buffer | undefined {
  const found = findExtension(certificate, OID.authorityKeyId);
  return found && children(parseDer(found.value)).find((part) => part.tag === 0x80)?.content;
}

/** SHA-1 is broken, so a signature with it proves nothing. */
export function signedWithSha1(certificate: ParsedCertificate): boolean {
  const [id, params] = inside(certificate.signatureAlgorithm, TAG.sequence);
  const name = readOid(expect(id, TAG.oid));
  if (name !== OID.rsaPss) return NAMED[name]?.hash === "sha1";
  const hash = params && children(params).find((field) => field.tag === 0xa0);
  return !hash || readOid(children(children(hash)[0]!)[0]!) === OID.sha1;
}

/** Whether `issuer` signed `certificate`. */
export function isSignedBy(certificate: ParsedCertificate, issuer: ParsedCertificate): boolean {
  return certificate.issuerDer.equals(issuer.subjectDer) && verifyDer(certificate.body, certificate.signatureAlgorithm, certificate.signature, issuer.publicKey);
}

/** Value of the first part with this type, or "". */
export function namePart(name: readonly NamePart[], type: string): string {
  return name.find(([id]) => id === type)?.[1] ?? "";
}

/** Serial number as pairs of hex digits, "1f:2a:…". */
export function serialText(serial: Uint8Array, separator = ":"): string {
  return Buffer.from(serial).toString("hex").replace(/..(?=.)/g, `$&${separator}`);
}

export const certificatePem = (der: Uint8Array): string => toPem("CERTIFICATE", der);
