/** Shows what transit answers contain without the parts that differ on every server: random keys, ciphertexts and signatures. */
import { createPrivateKey, createPublicKey, type KeyObject } from "node:crypto";
import { inside, readNode } from "../../src/crypto/asn1.ts";

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

/** Sizes of DER signatures for each curve. They change by a few bytes from one signature to the next. */
const DER_SIZES: readonly (readonly [low: number, high: number, name: string])[] = [[66, 72, "p256"], [98, 104, "p384"], [132, 139, "p521"]];

function sizeOf(bytes: Buffer): string {
  const curve = bytes[0] === 0x30 ? DER_SIZES.find(([low, high]) => bytes.length >= low && bytes.length <= high) : undefined;
  return curve ? `${curve[2]} signature` : `${bytes.length} bytes`;
}

const kindOf = ({ asymmetricKeyType, asymmetricKeyDetails }: KeyObject): string => `${asymmetricKeyType} ${asymmetricKeyDetails?.modulusLength ?? asymmetricKeyDetails?.namedCurve ?? ""}`;

function describePem(text: string): string {
  return text.replace(/-----BEGIN ([A-Z ]+)-----\n([A-Za-z0-9+/=\n]+)\n-----END \1-----/g, (all, label: string, body: string) => {
    const der = Buffer.from(body, "base64");
    if (label === "PUBLIC KEY") return `<public ${kindOf(createPublicKey({ key: der, format: "der", type: "spki" }))}>`;
    if (label !== "CERTIFICATE REQUEST") return `<${label} ${kindOf(createPrivateKey(all))}>`;
    // The signature behind the first part has no fixed size.
    return `<${label} ${inside(readNode(der)?.node, 0x30)[0]!.content.length}>`;
  });
}

const NUMBERS_IN_BACKUP = /^(?:ec_[xyd]|N|D|Dp|Dq|Qinv)$/;

function describeBackup(value: Json, key = ""): Json {
  if (NUMBERS_IN_BACKUP.test(key)) return "<number>";
  if (key === "Primes") return "<primes>";
  if (key === "creation_time" && value !== 0) return "<time>";
  if (Array.isArray(value)) return value.map((v) => describeBackup(v));
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, describeBackup(v, k)]));
  if (typeof value === "string") return /^[A-Za-z0-9+/]{20,}={0,2}$/.test(value) ? `<${Buffer.from(value, "base64").length} bytes>` : describePem(value);
  return value;
}

/** The shown form of a value, or undefined when nothing about it is special. */
export function describeTransit(key: string, value: string): string | undefined {
  const versioned = /^vault:v(\d+):([\w+/=-]{12,})$/.exec(value);
  if (versioned) return `vault:v${versioned[1]}:<${sizeOf(Buffer.from(versioned[2]!, "base64"))}>`;
  if (key === "backup" && value.startsWith("eyJ")) return JSON.stringify(describeBackup(JSON.parse(Buffer.from(value, "base64").toString()) as Json)).replace(/\d{4}-\d\d-\d\dT[\d:.]+Z/g, (time) => (time.startsWith("0001") ? "never" : "<time>"));
  if (/^-----BEGIN (?:PUBLIC KEY|EC PRIVATE KEY|RSA PRIVATE KEY|CERTIFICATE REQUEST)-----\n/.test(value)) return describePem(value);
  if (/^(?:plaintext|random_bytes|public_key|publickey|\d+)$/.test(key) && /^[A-Za-z0-9+/]{20,}={0,2}$/.test(value)) return `<${Buffer.from(value, "base64").length} bytes>`;
  return undefined;
}
