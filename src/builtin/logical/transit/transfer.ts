import { constants, createCipheriv, createDecipheriv, createPrivateKey, createPublicKey, generateKeyPair, privateDecrypt, publicEncrypt, randomBytes, type KeyObject } from "node:crypto";
import { promisify } from "node:util";
import { toPem } from "../../../crypto/asn1.ts";
import { named, optional, type FieldData, type FieldSpec, type PathSpec } from "../../../logical/framework.ts";
import type { Storage } from "../../../logical/storage.ts";
import type { Request, Response } from "../../../logical/types.ts";
import { badRequest, errorMessage, internalError, notFound } from "../../../util/errors.ts";
import { Mutex } from "../../../util/sync.ts";
import { wholeNumber } from "./cipher.ts";
import type { Keyring, KeyVersion, StoredVersion, TransitKey } from "./keyring.ts";
import { KEY_SETTINGS, newRecord } from "./manage.ts";
import { checkFits, privateMaterial, publicMaterial, readPublicPem, shownPrivateKey, shownPublicKey, versionOf } from "./material.ts";
import { PAID_TYPES, Problem, answering, canEncrypt, canSign, decoded, keyType, type KeyType } from "./types.ts";

const generate = promisify(generateKeyPair);
const WRAPPING_BITS = 4096;
const WRAP = "id-aes256-wrap-pad";
/** Start value of AES key wrap with padding, RFC 5649. */
const WRAP_START = Buffer.from("a65959a6", "hex");

const OAEP_HASHES: Readonly<Record<string, string>> = { SHA1: "sha1", SHA224: "sha224", SHA256: "sha256", SHA384: "sha384", SHA512: "sha512" };

function oaepHash(name: string): string | undefined {
  const upper = name.toUpperCase();
  return Object.hasOwn(OAEP_HASHES, upper) ? OAEP_HASHES[upper] : undefined;
}

/** The RSA key that callers wrap their own keys with. It is made on first use. */
class WrappingKey {
  readonly #storage: Storage;
  readonly #lock = new Mutex();
  #key: KeyObject | undefined;

  constructor(storage: Storage) {
    this.#storage = storage;
  }

  async get(): Promise<KeyObject> {
    return this.#key ?? this.#lock.run(async () => {
      if (this.#key) return this.#key;
      const stored = await this.#storage.get("wrapping-key");
      if (stored) return (this.#key = createPrivateKey({ key: stored, format: "der", type: "pkcs8" }));
      const { privateKey } = await generate("rsa", { modulusLength: WRAPPING_BITS });
      await this.#storage.put("wrapping-key", privateKey.export({ format: "der", type: "pkcs8" }));
      return (this.#key = privateKey);
    });
  }

  /** Opens what a caller made: an AES key under this RSA key, followed by the wanted key under the AES key. */
  async unwrap(blob: Buffer, hash: string): Promise<Buffer> {
    const size = WRAPPING_BITS / 8;
    if (blob.length <= size) throw internalError("provided ciphertext is too short");
    const key = await this.get();
    let aes: Buffer;
    try {
      aes = privateDecrypt({ key, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: hash }, blob.subarray(0, size));
    } catch {
      throw internalError("crypto/rsa: decryption error");
    }
    try {
      const decipher = createDecipheriv(WRAP, aes, WRAP_START);
      return Buffer.concat([decipher.update(blob.subarray(size)), decipher.final()]);
    } catch {
      throw internalError("kwp: unwrap failed integrity check");
    } finally {
      aes.fill(0);
    }
  }
}

/** The opposite of `unwrap`, for a public key of another place. */
function wrapFor(publicKey: KeyObject, secret: Buffer, hash: string): string {
  const aes = randomBytes(32);
  const cipher = createCipheriv(WRAP, aes, WRAP_START);
  const wrapped = Buffer.concat([publicEncrypt({ key: publicKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: hash }, aes), cipher.update(secret), cipher.final()]);
  aes.fill(0);
  return wrapped.toString("base64");
}

type Material = Pick<StoredVersion, "key" | "public">;

function fromPrivate(type: KeyType, bytes: Buffer): Material {
  if (type.kind === "aead" || type.kind === "hmac") {
    const fits = type.kind === "hmac" ? bytes.length >= 32 && bytes.length <= 512 : bytes.length === type.keyBytes;
    if (!fits) throw new Error(`invalid key size ${bytes.length} bytes for key type ${type.name}`);
    return { key: bytes.toString("base64") };
  }
  let key: KeyObject;
  try {
    key = createPrivateKey({ key: bytes, format: "der", type: "pkcs8" });
  } catch {
    throw new Error("error parsing asymmetric key: private key must be encoded as PKCS#8");
  }
  checkFits(type, key);
  return privateMaterial(type, key);
}

function fromPublic(type: KeyType, pem: string): Material {
  const key = readPublicPem(pem);
  checkFits(type, key);
  return publicMaterial(type, key);
}

const text = (description: string): FieldSpec => ({ type: "string", description });
const VERSION = text("A number, or 'latest'. All versions when left out.");
const IMPORT_FIELDS: Record<string, FieldSpec> = {
  ciphertext: text("The key in base64, wrapped for the key of 'wrapping_key'."), public_key: text("A public key in PEM form, when there is no private one."),
  hash_function: { type: "string", default: "SHA256", description: "Hash of the OAEP step: SHA1, SHA224, SHA256, SHA384 or SHA512." },
};

/** Which version numbers a request asks for, after a check against the settings of the key. */
async function chosen(key: TransitKey, version: string): Promise<KeyVersion[]> {
  const { min_decryption, latest } = key.record;
  if (version === "") return key.versions(min_decryption, latest);
  const number = version === "latest" ? latest : wholeNumber(version);
  if (number === undefined) throw badRequest("invalid key version");
  if (number < min_decryption) throw badRequest("version for export is below minimum decryption version");
  const found = number > latest ? undefined : await key.version(number);
  if (!found) throw badRequest("version does not exist or cannot be found");
  return [found];
}

function exported(key: TransitKey, kind: string): (version: KeyVersion) => string {
  const { type } = key;
  switch (kind) {
    case "encryption-key":
      if (!canEncrypt(type)) throw badRequest("encryption not supported for the key");
      return (version) => shownPrivateKey(type, version);
    case "signing-key":
      if (!canSign(type)) throw badRequest("signing not supported for the key");
      return (version) => shownPrivateKey(type, version);
    case "hmac-key": return (version) => version.stored.hmac;
    case "public-key":
      if (!canSign(type)) throw internalError(`unknown key type ${type.name} for export type public-key`);
      return (version) => shownPublicKey(type, version) + (type.kind === "rsa" ? "\n" : "");
    default:
      if (!canSign(type)) throw badRequest("certificate chain not supported for keys that do not support signing");
      return (version) => {
        if (!version.stored.chain) throw internalError("selected key version does not have a certificate chain imported");
        return version.stored.chain.map((der) => `${toPem("CERTIFICATE", Buffer.from(der, "base64"))}\n`).join("").trim();
      };
  }
}

const EXPORTS: ReadonlySet<string> = new Set(["encryption-key", "signing-key", "hmac-key", "public-key", "certificate-chain"]);

/** Getting keys in and out. */
export function transferPaths(keys: Keyring, storage: Storage): PathSpec[] {
  const wrapping = new WrappingKey(storage);

  /** The key bytes of an import request. */
  const material = async (data: FieldData, type: KeyType): Promise<Material> => {
    if (!data.has("ciphertext")) {
      if (!canSign(type)) throw internalError("provided type does not support public_key import");
      return fromPublic(type, data.string("public_key"));
    }
    const hash = oaepHash(data.string("hash_function"));
    if (!hash) throw badRequest(`unknown hash function: ${data.string("hash_function")}`);
    let blob: Buffer;
    try {
      blob = decoded(data.string("ciphertext"));
    } catch (error) {
      throw internalError(errorMessage(error));
    }
    const secret = await wrapping.unwrap(blob, hash);
    try {
      return fromPrivate(type, secret);
    } finally {
      secret.fill(0);
    }
  };

  const importKey = async (_request: Request, data: FieldData): Promise<void> => {
    const name = data.string("name");
    const autoRotate = data.number("auto_rotate_period");
    const rotation = data.bool("allow_rotation");
    if (autoRotate > 0 && !rotation) throw internalError("allow_rotation must be set to true if auto-rotation is enabled");
    const type = keyType(data.string("type"));
    if (!type) {
      const wanted = data.string("type");
      throw badRequest(PAID_TYPES.has(wanted) && /cbc|cmac/.test(wanted) ? `key type ${wanted} is only available in enterprise versions of Vault` : `unknown key type: ${wanted}`);
    }
    await keys.change(name, async (current, save) => {
      if (current) throw internalError("the import path cannot be used with an existing key; use import-version to rotate an existing imported key");
      const made = await problemText("error importing key: ", () => material(data, type));
      const derived = data.bool("derived");
      if (derived && type.kind === "ed25519" && made.key === undefined) throw internalError("error importing key: unable to import only public key for derived Ed25519 key: imported key should not be an Ed25519 key pair but is instead an HKDF key");
      const keySize = type.kind === "hmac" ? Buffer.from(made.key!, "base64").length : undefined;
      const record = { ...newRecord(name, { type: type.name, derived, exportable: data.bool("exportable"), plaintextBackup: data.bool("allow_plaintext_backup"), autoRotate, keySize }), imported: true, imported_rotation: rotation };
      await save(record, new Map([[1, versionOf(type, 0, made)]]));
    });
  };

  const importVersion = async (_request: Request, data: FieldData): Promise<void> => {
    const name = data.string("name");
    if (data.string("type") !== "") throw badRequest("key type can only be specified in enterprise versions of Vault");
    await keys.change(name, async (current, save) => {
      if (!current) throw internalError(`no key found with name ${name}; to import a new key, use the import/ endpoint`);
      if (!current.record.imported) throw internalError("the import_version endpoint can only be used with an imported key");
      const { record, type } = current;
      const made = await problemText("", () => material(data, type));
      // Without a number, a private key completes the latest version when that one has only the public part.
      const newest = await current.version(record.latest);
      const completes = made.key !== undefined && newest?.hasPrivate === false && newest.stored.public === made.public;
      const target = data.has("version") ? data.number("version") : completes ? record.latest : undefined;
      if (target === undefined) return save({ ...record, latest: record.latest + 1 }, new Map([[record.latest + 1, versionOf(type, record.convergent, made)]]));
      const version = target >= Math.max(1, record.min_available) && target <= record.latest ? await current.version(target) : undefined;
      if (!version) throw internalError("no such key version");
      if (!canSign(type)) throw internalError("provided type does not support importing key versions");
      if (version.hasPrivate) throw internalError("private key imported, key version cannot be updated");
      if (made.key === undefined) throw internalError("only a private key can be added to an existing version");
      if (version.stored.public !== made.public) throw internalError("cannot import key, key pair does not match");
      return save(record, new Map([[target, { ...version.stored, ...made }]]));
    });
  };

  const exportKey = async (_request: Request, data: FieldData): Promise<Response> => {
    const kind = data.string("type");
    if (kind === "cmac-key") throw badRequest("key type cmac-key is only available in enterprise versions of Vault");
    if (!EXPORTS.has(kind)) throw badRequest(`invalid export type: ${kind}`);
    const key = await keys.find(data.string("name"));
    if (!key) throw notFound();
    const show = kind === "public-key" || kind === "certificate-chain" ? exported(key, kind) : undefined;
    if (!show && !key.record.exportable) throw badRequest("private key material is not exportable");
    const print = show ?? exported(key, kind);
    const versions = await chosen(key, data.string("version"));
    return { data: { keys: Object.fromEntries(versions.map((version) => [version.number, print(version)])), name: key.record.name, type: key.type.name } };
  };

  const byokExport = async (_request: Request, data: FieldData): Promise<Response> => answering(async () => {
    const hash = oaepHash(data.string("hash"));
    const destination = await keys.find(data.string("destination"));
    if (!destination) throw internalError("no such destination key to export to");
    const source = await keys.find(data.string("source"));
    if (!source) throw internalError("no such source key for export");
    if (!source.record.exportable) throw badRequest("key is not exportable");
    const versions = await chosen(source, data.string("version"));
    if (!hash) throw internalError(`unknown hash function: ${data.string("hash")}`);
    if (!canSign(destination.type)) throw internalError(`message signing not supported for key type ${destination.type.name}`);
    if (destination.type.kind !== "rsa") throw internalError("unsupported key type in use; must be a rsa key");
    const target = (await destination.version(destination.record.latest))!.publicKey;
    const wrapped = versions.map((version): [number, string] => {
      if (!version.hasPrivate) throw new Problem("private key not imported for key version selected");
      const secret = source.type.kind === "aead" || source.type.kind === "hmac" ? version.secret : version.privateKey.export({ format: "der", type: "pkcs8" });
      return [version.number, wrapFor(target, secret, hash)];
    });
    return { data: { keys: Object.fromEntries(wrapped), name: source.record.name, type: source.type.name } };
  });

  return [
    {
      pattern: "wrapping_key", summary: "Answers the public key that wraps keys for an import.",
      operations: { read: async () => ({ data: { public_key: `${toPem("PUBLIC KEY", createPublicKey(await wrapping.get()).export({ format: "der", type: "spki" }))}\n` } }) },
    },
    {
      pattern: `keys/${named("name")}/import`, summary: "Creates a key from one that was made elsewhere.",
      fields: {
        ...KEY_SETTINGS, ...IMPORT_FIELDS, type: { type: "string", default: "aes256-gcm96", description: "Type of the key, such as 'aes256-gcm96', 'ed25519' or 'rsa-4096'." },
        allow_rotation: { type: "bool", description: "Lets the key be rotated here, with versions made here." },
        derived: { type: "bool", description: "Uses a separate key for each context." }, context: text("Has no effect on an import."),
      },
      operations: { update: importKey },
    },
    {
      pattern: `keys/${named("name")}/import_version`, summary: "Adds a version to an imported key, or a private key to a version.",
      fields: { name: KEY_SETTINGS.name, ...IMPORT_FIELDS, version: { type: "int", description: "Version that gets the private key it lacks." }, type: text("Paid editions only.") },
      operations: { update: importVersion },
    },
    {
      pattern: `export/${named("type")}/${named("name")}${optional("version")}`, summary: "Answers the bare key, if the key allows that.",
      fields: { type: text("'encryption-key', 'signing-key', 'hmac-key', 'public-key' or 'certificate-chain'."), name: KEY_SETTINGS.name, version: VERSION }, operations: { read: exportKey },
    },
    {
      pattern: `byok-export/${named("destination")}/${named("source")}${optional("version")}`, summary: "Answers a key wrapped for another key, ready for an import elsewhere.",
      fields: {
        destination: text("Name of the RSA key that wraps, usually the wrapping key of the other place."), source: text("Name of the key to export."), version: VERSION,
        hash: { type: "string", query: true, default: "SHA256", description: "Hash of the OAEP step: SHA1, SHA224, SHA256, SHA384 or SHA512." },
      },
      operations: { read: byokExport },
    },
  ];
}

/** Puts the text of an unexpected key into an answer. Answers that are ready pass as they are. */
async function problemText<T>(prefix: string, work: () => Promise<T>): Promise<T> {
  try {
    return await work();
  } catch (error) {
    if (error instanceof Error && error.name === "Error") throw internalError(prefix + error.message);
    throw error;
  }
}
