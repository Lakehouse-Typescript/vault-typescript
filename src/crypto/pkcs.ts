/** Certificate requests and private keys in their PEM and DER forms. */
import { createPrivateKey } from "node:crypto";
import { Asn1Error, TAG, children, expect, inside, integer, oid, parseDer, readBytes, readInteger, readOid, sequence, setOf, tlv, toPem, type Asn1Node, type PemBlock } from "./asn1.ts";
import { MlDsaKey } from "./ml-dsa.ts";
import { OID, decodeExtensions, decodeName, encodeExtension, publicKeyDer, readPublicKey, signedDer, verifyDer, type AnyKey, type Extension, type NamePart, type SignOptions } from "./x509.ts";

export interface RequestSpec {
  /** DER of the name, see `encodeName`. */
  readonly subject: Uint8Array;
  readonly extensions: readonly Extension[];
}

/** Makes a certificate request (PKCS #10) and returns its DER. */
export function createRequest(spec: RequestSpec, key: AnyKey, options: SignOptions = {}): Buffer {
  const wanted = spec.extensions.length > 0 ? [sequence(oid(OID.extensionRequest), setOf(sequence(...spec.extensions.map(encodeExtension))))] : [];
  return signedDer(sequence(integer(0), spec.subject, publicKeyDer(key), tlv(0xa0, ...wanted)), key, options);
}

export interface ParsedRequest {
  readonly der: Buffer;
  readonly subject: readonly NamePart[];
  readonly subjectDer: Buffer;
  readonly publicKeyDer: Buffer;
  readonly publicKey: AnyKey;
  readonly extensions: readonly Extension[];
  readonly signedByOwnKey: boolean;
}

export function parseRequest(der: Uint8Array): ParsedRequest {
  const [body, algorithm, signature] = inside(parseDer(der), TAG.sequence);
  const [version, subject, spki, attributes] = inside(body, TAG.sequence);
  readInteger(expect(version, TAG.integer));
  const publicKey = readPublicKey(expect(spki, TAG.sequence).raw);
  return {
    der: Buffer.from(der), subject: decodeName(expect(subject, TAG.sequence)), subjectDer: subject!.raw, publicKeyDer: spki!.raw, publicKey,
    extensions: attributes?.tag === 0xa0 ? requestedExtensions(attributes) : [],
    get signedByOwnKey() { return verifyDer(body!.raw, expect(algorithm, TAG.sequence), readBytes(signature), publicKey); },
  };
}

function requestedExtensions(attributes: Asn1Node): Extension[] {
  for (const attribute of children(attributes)) {
    const [type, values] = inside(attribute, TAG.sequence);
    if (readOid(expect(type, TAG.oid)) !== OID.extensionRequest) continue;
    const list = inside(values, TAG.set)[0];
    if (!list) throw new Asn1Error("a value is missing");
    return decodeExtensions(list);
  }
  return [];
}

export const requestPem = (der: Uint8Array): string => toPem("CERTIFICATE REQUEST", der);

// ---- Private keys -----------------------------------------------------------------------------------------------

export type KeyType = "rsa" | "ec" | "ed25519" | "ml-dsa";

/** Kind of a key, or undefined for one that CAs don't take, such as a key on an unusual curve. */
export function keyTypeOf(key: AnyKey): KeyType | undefined {
  if (key instanceof MlDsaKey) return "ml-dsa";
  const type = key.asymmetricKeyType;
  return type === "rsa" || type === "ed25519" || (type === "ec" && keyBitsOf(key) > 0) ? type : undefined;
}

/** Size of an RSA key or of the field of a curve. */
export function keyBitsOf(key: AnyKey): number {
  if (key instanceof MlDsaKey) return 0;
  if (key.asymmetricKeyType === "rsa") return key.asymmetricKeyDetails?.modulusLength ?? 0;
  if (key.asymmetricKeyType !== "ec") return 0;
  return CURVE_BITS[key.asymmetricKeyDetails?.namedCurve ?? ""] ?? 0;
}

const CURVE_BITS: Record<string, number> = { secp224r1: 224, prime256v1: 256, secp384r1: 384, secp521r1: 521 };

export function curveOfBits(bits: number): string | undefined {
  return Object.entries(CURVE_BITS).find(([, size]) => size === bits)?.[0];
}

/** Reads a private key block of any of the usual kinds, or undefined for a block of something else. */
export function readPrivateKey(block: PemBlock): AnyKey | undefined {
  if (!block.label.endsWith("PRIVATE KEY")) return undefined;
  for (const type of block.label === "RSA PRIVATE KEY" ? ["pkcs1"] as const : block.label === "EC PRIVATE KEY" ? ["sec1"] as const : ["pkcs8", "pkcs1", "sec1"] as const) {
    try {
      return (type === "pkcs8" ? MlDsaKey.fromPkcs8(block.der) : undefined) ?? createPrivateKey({ key: block.der, format: "der", type });
    } catch { /* The next form may fit. */ }
  }
  return undefined;
}

/** DER of a private key: its own form for RSA and EC, PKCS #8 for the others or when asked for. */
export function privateKeyDer(key: AnyKey, pkcs8 = false): { label: string; der: Buffer } {
  if (key instanceof MlDsaKey) return { label: "PRIVATE KEY", der: key.pkcs8() };
  if (!pkcs8 && key.asymmetricKeyType === "rsa") return { label: "RSA PRIVATE KEY", der: key.export({ type: "pkcs1", format: "der" }) };
  if (!pkcs8 && key.asymmetricKeyType === "ec") return { label: "EC PRIVATE KEY", der: key.export({ type: "sec1", format: "der" }) };
  return { label: "PRIVATE KEY", der: key.export({ type: "pkcs8", format: "der" }) };
}

export function privateKeyPem(key: AnyKey, pkcs8 = false): string {
  const { label, der } = privateKeyDer(key, pkcs8);
  return toPem(label, der);
}
