import { createPrivateKey, createPublicKey, generateKeyPair, generateKeyPairSync, hkdfSync, randomBytes, type KeyObject } from "node:crypto";
import { promisify } from "node:util";
import { parsePem, toPem } from "../../../crypto/asn1.ts";
import { keyBitsOf } from "../../../crypto/pkcs.ts";
import { formatTimeNs, nowNs } from "../../../util/duration.ts";
import type { KeyRecord, KeyVersion, StoredVersion } from "./keyring.ts";
import { NO_CONTEXT, Problem, type KeyType } from "./types.ts";

const generate = promisify(generateKeyPair);
const ED25519_PRIVATE = Buffer.from("302e020100300506032b657004220420", "hex");
const ED25519_PUBLIC = Buffer.from("302a300506032b6570032100", "hex");

export const ed25519Private = (seed: Uint8Array): KeyObject => createPrivateKey({ key: Buffer.concat([ED25519_PRIVATE, seed]), format: "der", type: "pkcs8" });
export const ed25519Public = (bytes: Uint8Array): KeyObject => createPublicKey({ key: Buffer.concat([ED25519_PUBLIC, bytes]), format: "der", type: "spki" });
export const ed25519Bytes = (key: KeyObject): Buffer => (key.type === "private" ? createPublicKey(key) : key).export({ format: "der", type: "spki" }).subarray(-32);

type Material = Pick<StoredVersion, "key" | "public">;

export function privateMaterial(type: KeyType, key: KeyObject): Material {
  const der = key.export({ format: "der", type: "pkcs8" });
  if (type.kind !== "ed25519") return { key: der.toString("base64"), public: createPublicKey(key).export({ format: "der", type: "spki" }).toString("base64") };
  const own = ed25519Bytes(key);
  return { key: Buffer.concat([der.subarray(16, 48), own]).toString("base64"), public: own.toString("base64") };
}

export function publicMaterial(type: KeyType, key: KeyObject): Material {
  return { public: (type.kind === "ed25519" ? ed25519Bytes(key) : key.export({ format: "der", type: "spki" })).toString("base64") };
}

async function newMaterial(type: KeyType, keySize: number): Promise<Material> {
  switch (type.kind) {
    case "aead": return { key: randomBytes(type.keyBytes!).toString("base64") };
    case "hmac": return { key: randomBytes(keySize).toString("base64") };
    case "ed25519": return privateMaterial(type, generateKeyPairSync("ed25519").privateKey);
    case "ecdsa": return privateMaterial(type, generateKeyPairSync("ec", { namedCurve: type.curve! }).privateKey);
    // Looking for primes takes long, so it happens away from the main thread.
    case "rsa": return privateMaterial(type, (await generate("rsa", { modulusLength: type.bits! })).privateKey);
  }
}

/** Adds what every version has besides its key. */
export function versionOf(type: KeyType, convergent: number, material: Material): StoredVersion {
  const now = nowNs();
  return {
    ...material, hmac: type.kind === "hmac" ? material.key! : randomBytes(32).toString("base64"), time: formatTimeNs(now), created: Number(now / 1_000_000_000n),
    ...(convergent !== 0 && convergent !== 1 ? { convergent: 3 } : {}),
  };
}

export async function newVersion(type: KeyType, record: Pick<KeyRecord, "convergent" | "key_size">): Promise<StoredVersion> {
  return versionOf(type, record.convergent, await newMaterial(type, record.key_size ?? 32));
}

/** Key bytes for one context by HKDF with SHA-256. */
export function derive(secret: Uint8Array, context: Uint8Array, length: number): Buffer {
  if (context.length === 0) throw new Problem(NO_CONTEXT);
  return Buffer.from(hkdfSync("sha256", secret, "", context, length));
}

/** Refuses a key that does not have the type and size the caller named. */
export function checkFits(type: KeyType, key: KeyObject): void {
  const found = key.asymmetricKeyType;
  const wanted = type.kind === "ecdsa" ? "ec" : type.kind;
  const side = key.type === "private" ? "PrivateKey" : "PublicKey";
  if (found !== wanted) throw new Error(`invalid key type: expected ${type.name}, got ${found === "rsa" ? "*rsa." : found === "ec" ? "*ecdsa." : `${found}.`}${side}`);
  if (type.kind === "ecdsa" && key.asymmetricKeyDetails?.namedCurve !== type.curve) throw new Error(`invalid curve: expected ${type.label}, got P-${keyBitsOf(key)}`);
  if (type.kind === "rsa" && keyBitsOf(key) !== type.bits) throw new Error(`invalid key size: expected ${type.bits! / 8} bytes, got ${Math.ceil(keyBitsOf(key) / 8)} bytes`);
}

/** The public key as answers show it: PEM, or base64 for ed25519. */
export function shownPublicKey(type: KeyType, version: KeyVersion): string {
  if (type.kind === "ed25519") return version.stored.public ?? "";
  return toPem("PUBLIC KEY", Buffer.from(version.stored.public ?? "", "base64"));
}

export function shownPrivateKey(type: KeyType, version: KeyVersion): string {
  if (!version.hasPrivate) return "";
  if (type.kind === "rsa") return `${toPem("RSA PRIVATE KEY", version.privateKey.export({ format: "der", type: "pkcs1" }))}\n`;
  if (type.kind === "ecdsa") return toPem("EC PRIVATE KEY", version.privateKey.export({ format: "der", type: "sec1" }));
  return version.stored.key!;
}

export function readPublicPem(text: string): KeyObject {
  const block = parsePem(text)[0];
  if (!block) throw new Error("error parsing public key: not in PEM format");
  try {
    return createPublicKey({ key: block.der, format: "der", type: "spki" });
  } catch {
    throw new Error("error parsing public key: not a public key in PKIX form");
  }
}
