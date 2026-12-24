import { createPrivateKey, createPublicKey, type KeyObject } from "node:crypto";
import { toPem } from "../../../crypto/asn1.ts";
import { named, type FieldData, type FieldSpec, type PathSpec } from "../../../logical/framework.ts";
import type { Request, Response } from "../../../logical/types.ts";
import { decodeBase64 } from "../../../util/base64.ts";
import { ZERO_TIME, nowRfc3339, parseTimeNs } from "../../../util/duration.ts";
import { LogicalError, badRequest, errorMessage, internalError } from "../../../util/errors.ts";
import { isObject, isRawNumber, parseJson, plainNumber } from "../../../util/json.ts";
import { streamError } from "../../../util/json-problem.ts";
import { randomHex } from "../../../util/random.ts";
import type { BackupNote, KeyRecord, Keyring, KeyVersion, StoredVersion, TransitKey } from "./keyring.ts";
import { checkFits, privateMaterial, publicMaterial, readPublicPem, versionOf } from "./material.ts";
import { keyTypeById, type KeyType } from "./types.ts";
import { quote } from "../../../util/quote.ts";

/*
 * A backup is the layout that other servers of this API write: JSON in base64, with the big numbers of RSA and
 * elliptic curve keys as plain JSON numbers.
 */

type Json = Record<string, unknown>;
type Jwk = Readonly<Record<string, string>>;

const NANOSECONDS = 1e9;
const COORDINATE_BYTES: Readonly<Record<string, number>> = { prime256v1: 32, secp384r1: 48, secp521r1: 66 };
const JWK_CURVES: Readonly<Record<string, string>> = { prime256v1: "P-256", secp384r1: "P-384", secp521r1: "P-521" };

/** A number of any size in the JSON text. */
const big = (base64url: string): unknown => (JSON as unknown as { rawJSON(text: string): unknown }).rawJSON(BigInt(`0x0${Buffer.from(base64url, "base64url").toString("hex")}`).toString());

const jwkOf = (key: KeyObject): Jwk => key.export({ format: "jwk" }) as Jwk;

function rsaJson(jwk: Jwk): Json {
  const rsaPublic = { N: big(jwk.n!), E: Number(BigInt(`0x${Buffer.from(jwk.e!, "base64url").toString("hex")}`)) };
  if (!jwk.d) return { rsa_public_key: rsaPublic };
  return {
    rsa_key: { ...rsaPublic, D: big(jwk.d), Primes: [big(jwk.p!), big(jwk.q!)], Precomputed: { Dp: big(jwk.dp!), Dq: big(jwk.dq!), Qinv: big(jwk.qi!), CRTValues: [] } },
    rsa_public_key: rsaPublic,
  };
}

function versionJson(type: KeyType, version: KeyVersion): Json {
  const { stored } = version;
  const jwk = type.kind === "rsa" || type.kind === "ecdsa" ? jwkOf(version.hasPrivate ? version.privateKey : version.publicKey) : {};
  return {
    key: type.kind === "rsa" || type.kind === "ecdsa" ? null : stored.key ?? null, hmac_key: stored.hmac, time: stored.time,
    ...(type.kind === "ecdsa" ? { ec_x: big(jwk.x!), ec_y: big(jwk.y!), ...(jwk.d ? { ec_d: big(jwk.d) } : {}), public_key: `${toPem("PUBLIC KEY", Buffer.from(stored.public!, "base64"))}\n` } : {}),
    ...(type.kind === "rsa" ? rsaJson(jwk) : {}), ...(type.kind === "ed25519" ? { public_key: stored.public } : {}),
    ...(stored.convergent ? { convergent_version: stored.convergent } : {}), creation_time: stored.created, algorithm: type.id,
    ...(type.kind === "hmac" ? { key_size: version.secret.length } : {}), ...(stored.chain ? { certificate_chain: stored.chain } : {}),
  };
}

async function backupText(key: TransitKey): Promise<string> {
  const { record, type } = key;
  const first = Math.max(1, record.min_available);
  const versions = new Map((await key.versions(first, record.latest)).map((version) => [version.number, versionJson(type, version)]));
  const archive: Json[] = record.min_available === 0 ? [{ key: null, hmac_key: null, time: ZERO_TIME, creation_time: 0 }] : [];
  for (let number = first; number <= record.latest; number++) archive.push(versions.get(number) ?? { key: null, hmac_key: null, time: ZERO_TIME, creation_time: 0 });
  const policy = {
    name: record.name, ...(record.key_size ? { key_size: record.key_size } : {}), keys: Object.fromEntries([...versions].filter(([number]) => number >= record.min_decryption)),
    derived: record.derived, kdf: record.derived ? 1 : 0, convergent_encryption: record.convergent !== 0, exportable: record.exportable,
    min_decryption_version: record.min_decryption, min_encryption_version: record.min_encryption, latest_version: record.latest, archive_version: record.latest, archive_min_version: record.min_available,
    min_available_version: record.min_available, deletion_allowed: record.deletion_allowed, convergent_version: record.convergent, type: type.id, backup_info: record.backup_info ?? null,
    restore_info: record.restore_info ?? null, allow_plaintext_backup: record.plaintext_backup, version_template: "", storage_prefix: "", auto_rotate_period: record.auto_rotate * NANOSECONDS,
    Imported: record.imported, AllowImportedKeyRotation: record.imported_rotation, ParameterSet: "", HybridConfig: { PQCKeyType: 0, ECKeyType: 0 },
  };
  return `${JSON.stringify({ policy, archived_keys: { keys: archive } })}\n`;
}

// ---- Reading ----------------------------------------------------------------------------------------------------

const INVALID = "backup data does not contain a valid policy";

/** Access to the fields of a backup, which may come from anywhere. */
class Fields {
  readonly #json: Json;
  constructor(json: unknown) {
    if (!isObject(json)) throw new Error(INVALID);
    this.#json = json;
  }

  #get(name: string): unknown {
    const value = Object.hasOwn(this.#json, name) ? this.#json[name] : undefined;
    return value ?? undefined;
  }

  #typed<T>(name: string, wanted: string, value: unknown, empty: T): T {
    if (value === undefined) return empty;
    if (typeof value !== wanted) throw new Error(`the field ${name} of the backup is not a ${wanted}`);
    return value as T;
  }

  has(name: string): boolean {
    return this.#get(name) !== undefined;
  }

  text(name: string): string {
    return this.#typed(name, "string", this.#get(name), "");
  }

  flag(name: string): boolean {
    return this.#typed(name, "boolean", this.#get(name), false);
  }

  whole(name: string): number {
    const value = this.#typed(name, "number", plainNumber(this.#get(name)), 0);
    if (!Number.isInteger(value)) throw new Error(`the field ${name} of the backup is not a whole number`);
    return value;
  }

  bytes(name: string): Buffer {
    return decodeBase64(this.text(name));
  }

  /** A big number as JWK writes it. */
  jwk(name: string, length?: number): string {
    return jwkNumber(this.#get(name), length);
  }

  inner(name: string): Fields | undefined {
    const value = this.#get(name);
    return value === undefined ? undefined : new Fields(value);
  }

  list(name: string): unknown[] {
    const value = this.#get(name) ?? [];
    if (!Array.isArray(value)) throw new Error(`the field ${name} of the backup is not a list`);
    return value as unknown[];
  }

  entries(name: string): [string, unknown][] {
    const value = this.#get(name);
    return isObject(value) ? Object.entries(value) : [];
  }
}

function jwkNumber(value: unknown, length = 0): string {
  const digits = isRawNumber(value) ? value.rawJSON : String(value);
  if (!/^\d{1,2000}$/.test(digits)) throw new Error("a key of the backup is not a number");
  const hex = BigInt(digits).toString(16);
  return Buffer.from(hex.padStart(Math.max(length * 2, hex.length + (hex.length % 2)), "0"), "hex").toString("base64url");
}

function readMaterial(type: KeyType, fields: Fields): Pick<StoredVersion, "key" | "public"> {
  switch (type.kind) {
    case "aead": case "hmac": {
      const bytes = fields.bytes("key");
      if (type.kind === "hmac" ? bytes.length < 32 || bytes.length > 512 : bytes.length !== type.keyBytes) throw new Error(`invalid key size ${bytes.length} bytes for key type ${type.name}`);
      return { key: bytes.toString("base64") };
    }
    case "ed25519": {
      const [pair, own] = [fields.bytes("key"), fields.bytes("public_key")];
      if ((pair.length !== 64 && pair.length !== 0) || own.length !== 32) throw new Error("an ed25519 key of the backup has a wrong length");
      return { ...(pair.length > 0 ? { key: pair.toString("base64") } : {}), public: own.toString("base64") };
    }
    case "ecdsa": {
      const size = COORDINATE_BYTES[type.curve!]!;
      const secret = fields.has("ec_d") ? { d: fields.jwk("ec_d", size) } : undefined;
      if (!fields.has("ec_x")) {
        const key = readPublicPem(fields.text("public_key"));
        checkFits(type, key);
        return publicMaterial(type, key);
      }
      const jwk = { kty: "EC", crv: JWK_CURVES[type.curve!]!, x: fields.jwk("ec_x", size), y: fields.jwk("ec_y", size), ...secret };
      return secret ? privateMaterial(type, createPrivateKey({ key: jwk, format: "jwk" })) : publicMaterial(type, createPublicKey({ key: jwk, format: "jwk" }));
    }
    case "rsa": return readRsa(type, fields);
  }
}

function readRsa(type: KeyType, fields: Fields): Pick<StoredVersion, "key" | "public"> {
  const secret = fields.inner("rsa_key");
  const own = secret ?? fields.inner("rsa_public_key");
  if (!own) throw new Error("a version of the backup has no key");
  const jwk = { kty: "RSA", n: own.jwk("N"), e: own.jwk("E") };
  if (!secret) {
    const key = createPublicKey({ key: jwk, format: "jwk" });
    checkFits(type, key);
    return publicMaterial(type, key);
  }
  const more = secret.inner("Precomputed");
  const [p, q] = secret.list("Primes").map((prime) => jwkNumber(prime));
  if (!more || !p || !q) throw new Error("an RSA key of the backup is not complete");
  const key = createPrivateKey({ key: { ...jwk, d: secret.jwk("D"), p, q, dp: more.jwk("Dp"), dq: more.jwk("Dq"), qi: more.jwk("Qinv") }, format: "jwk" });
  checkFits(type, key);
  return privateMaterial(type, key);
}

function readVersion(type: KeyType, json: unknown): StoredVersion {
  const fields = new Fields(json);
  const hmac = fields.bytes("hmac_key");
  const time = fields.text("time");
  const chain = fields.list("certificate_chain").filter((der) => typeof der === "string");
  const convergent = fields.whole("convergent_version");
  return {
    ...versionOf(type, 0, readMaterial(type, fields)), ...(hmac.length > 0 ? { hmac: hmac.toString("base64") } : {}), time: parseTimeNs(time) === undefined ? ZERO_TIME : time, created: fields.whole("creation_time"),
    ...(convergent > 0 ? { convergent } : {}), ...(chain.length > 0 ? { chain } : {}),
  };
}

function readNote(fields: Fields | undefined): BackupNote | undefined {
  return fields && { time: fields.text("time"), version: fields.whole("version") };
}

interface Restored {
  readonly record: KeyRecord;
  readonly versions: Map<number, StoredVersion>;
}

function readPolicy(fields: Fields, archive: Fields | undefined, name: string): Restored {
  const type = keyTypeById(fields.whole("type"));
  const [minDecryption, minEncryption, minAvailable, latest] = [fields.whole("min_decryption_version"), fields.whole("min_encryption_version"), fields.whole("min_available_version"), fields.whole("latest_version")];
  if (minDecryption < 1) throw new Error(`minimum decryption version of ${minDecryption} is less than 1`);
  if (!type) throw new Error(`unknown key type ${fields.whole("type")}`);
  if (latest < minDecryption || minEncryption < 0 || minEncryption > latest || minAvailable < 0 || minAvailable > minDecryption) throw new Error("the version numbers of the backup don't fit together");
  const versions = new Map<number, StoredVersion>();
  const offset = archive ? fields.whole("archive_min_version") : 0;
  for (const [i, json] of (archive?.list("keys") ?? []).entries()) {
    const number = i + offset;
    // Version 0 is only a placeholder.
    if (number >= Math.max(1, minAvailable) && number <= latest && isObject(json) && json["hmac_key"] !== null) versions.set(number, readVersion(type, json));
  }
  // The archive can be older than the keys in use.
  for (const [number, json] of fields.entries("keys")) if (/^\d{1,9}$/.test(number) && Number(number) >= 1 && Number(number) <= latest) versions.set(Number(number), readVersion(type, json));
  let oldest = latest;
  while (versions.has(oldest - 1)) oldest--;
  if (!versions.has(latest) || oldest > minDecryption) throw new Error("a version is missing in the backup");
  for (const number of versions.keys()) if (number < oldest) versions.delete(number);
  const convergent = fields.flag("convergent_encryption") ? fields.whole("convergent_version") || -1 : 0;
  if (convergent < -1 || convergent > 3) throw new Error(`convergent encryption version ${convergent} is not supported`);
  const [derived, keySize, backupInfo] = [fields.flag("derived"), fields.whole("key_size"), readNote(fields.inner("backup_info"))];
  return {
    versions,
    record: {
      id: randomHex(12), name, type: type.name, derived, convergent, exportable: fields.flag("exportable"), plaintext_backup: fields.flag("allow_plaintext_backup"), deletion_allowed: fields.flag("deletion_allowed"),
      imported: fields.flag("Imported"), imported_rotation: fields.flag("AllowImportedKeyRotation"), min_decryption: minDecryption, min_encryption: minEncryption,
      min_available: oldest > Math.max(1, minAvailable) ? oldest : minAvailable, latest, auto_rotate: Math.max(0, Math.floor(fields.whole("auto_rotate_period") / NANOSECONDS)),
      ...(type.kind === "hmac" ? { key_size: keySize } : {}), ...(backupInfo ? { backup_info: backupInfo } : {}), restore_info: { time: nowRfc3339(), version: latest },
    },
  };
}

function parseBackup(encoded: string): Fields {
  let bytes: Buffer;
  try {
    bytes = decodeBase64(encoded);
  } catch (error) {
    throw internalError(errorMessage(error));
  }
  try {
    const json = parseJson(bytes.toString());
    const kind = Array.isArray(json) ? "array" : typeof json === "boolean" ? "bool" : typeof json === "string" ? "string" : typeof json === "number" || isRawNumber(json) ? "number" : undefined;
    if (kind) throw internalError(`json: cannot unmarshal ${kind} into Go value of type keysutil.KeyData`);
    return new Fields(json);
  } catch (error) {
    throw error instanceof LogicalError ? error : internalError(errorMessage(error) === INVALID ? INVALID : streamError(bytes));
  }
}

const NAME: FieldSpec = { type: "string", description: "Name of the key." };

/** Saving a key as text and bringing it back. */
export function backupPaths(keys: Keyring): PathSpec[] {
  const backup = async (_request: Request, data: FieldData): Promise<Response> => {
    const name = data.string("name");
    const text = await keys.change(name, async (current, save) => {
      if (!current) throw internalError(`key ${quote(name)} not found`);
      if (!current.record.exportable) throw internalError("exporting is disallowed on the policy");
      if (!current.record.plaintext_backup) throw internalError("plaintext backup is disallowed on the policy");
      return backupText(await save({ ...current.record, backup_info: { time: nowRfc3339(), version: current.record.latest } }));
    });
    return { data: { backup: Buffer.from(text).toString("base64") } };
  };

  const restore = async (_request: Request, data: FieldData): Promise<void> => {
    if (data.string("backup") === "") throw badRequest("'backup' must be supplied");
    if (data.string("name").includes("/")) throw internalError("key names cannot be paths");
    const fields = parseBackup(data.string("backup"));
    let [policy, name]: [Fields | undefined, string] = [undefined, ""];
    try {
      policy = fields.inner("policy");
      name = data.string("name") || (policy?.text("name") ?? "");
    } catch (error) {
      throw internalError(errorMessage(error));
    }
    if (!policy) throw internalError(INVALID);
    if (!/^\w(?:[\w.-]*\w)?$/.test(name)) throw internalError(`invalid key name ${quote(name)}`);
    await keys.change(name, async (current, save) => {
      if (current && !data.bool("force")) throw internalError(`key ${quote(name)} already exists`);
      let restored: Restored;
      try {
        restored = readPolicy(policy, fields.inner("archived_keys"), name);
      } catch (error) {
        throw internalError(`failed to restore the policy ${quote(name)}: ${errorMessage(error)}`);
      }
      await save(restored.record, restored.versions);
    });
  };

  return [
    { pattern: `backup/${named("name")}`, summary: "Answers a key with all its versions as text.", fields: { name: NAME }, operations: { read: backup } },
    {
      pattern: "restore(?:/(?<name>.+))?", summary: "Brings back a key from the text of a backup.",
      fields: { name: { type: "string", description: "New name of the key. Otherwise it keeps its own." }, backup: { type: "string", description: "What 'backup' answered." }, force: { type: "bool", description: "Replaces a key that has the name." } },
      operations: { update: restore },
    },
  ];
}
