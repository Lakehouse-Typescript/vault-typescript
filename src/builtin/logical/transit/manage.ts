import { listResponse, named, type FieldData, type FieldSpec, type PathSpec } from "../../../logical/framework.ts";
import type { Request, Response } from "../../../logical/types.ts";
import { badRequest, internalError, notFound } from "../../../util/errors.ts";
import { randomHex } from "../../../util/random.ts";
import { decodeBase64 } from "../../../util/base64.ts";
import { PAGE_FIELDS, pageOf } from "../../token.ts";
import type { KeyRecord, Keyring, KeyVersion, TransitKey } from "./keyring.ts";
import { derive, ed25519Bytes, ed25519Private, newVersion, shownPublicKey } from "./material.ts";
import { PAID_TYPES, paidTypeProblem, canDerive, canEncrypt, canSign, keyType, type KeyType, type PaidSettings } from "./types.ts";

const HOUR = 3600;

export interface NewKey {
  readonly type: string;
  readonly derived?: boolean;
  readonly convergent?: boolean;
  readonly exportable?: boolean;
  readonly plaintextBackup?: boolean;
  readonly autoRotate?: number;
  readonly keySize?: number | undefined;
}

/** A record of a key without versions. */
export function newRecord(name: string, spec: NewKey): KeyRecord {
  return {
    id: randomHex(12), name, type: spec.type, derived: spec.derived ?? false, convergent: spec.convergent ? -1 : 0, exportable: spec.exportable ?? false, plaintext_backup: spec.plaintextBackup ?? false,
    deletion_allowed: false, imported: false, imported_rotation: false, min_decryption: 1, min_encryption: 0, min_available: 0, latest: 1, auto_rotate: spec.autoRotate ?? 0,
    ...(spec.keySize ? { key_size: spec.keySize } : {}),
  };
}

/** The type of a key to make, or the reason why it can't be made. */
function typeFor(name: string, paid: PaidSettings): KeyType {
  const type = keyType(name);
  if (PAID_TYPES.has(name)) throw badRequest(paidTypeProblem(name, paid));
  if (!type && name !== "managed_key") throw badRequest(`unknown key type ${name}`);
  if (paid.keySize !== 0 && type?.kind !== "hmac") throw badRequest(`key_size is not valid for algorithm ${name}`);
  if (!type) throw internalError("managed keys are supported within enterprise edition only");
  return type;
}

const NOTHING_PAID: PaidSettings = { parameterSet: "", quantumSafe: "", partner: "", keySize: 0 };

/** Makes a key, or returns the one that already has the name. */
export async function createKey(keys: Keyring, name: string, spec: NewKey, paid = NOTHING_PAID): Promise<TransitKey> {
  const type = typeFor(spec.type, paid);
  if (spec.derived && !canDerive(type)) throw internalError(`key derivation and convergent encryption not supported for keys of type ${type.name}`);
  if (spec.convergent && type.kind !== "aead") throw internalError(`convergent encryption not supported for keys of type ${type.name}`);
  if (type.kind === "hmac" && !spec.keySize) throw internalError("invalid key size for HMAC key, must be between 32 and 512 bytes");
  return keys.change(name, async (current, save) => {
    if (current) return current;
    const record = newRecord(name, spec);
    return save(record, new Map([[1, await newVersion(type, record)]]));
  });
}

/** Adds a version. Runs inside `change`. */
export async function rotateKey(key: TransitKey, save: (record: KeyRecord, versions: ReadonlyMap<number, Awaited<ReturnType<typeof newVersion>>>) => Promise<TransitKey>): Promise<TransitKey> {
  const { record } = key;
  if (record.imported && !record.imported_rotation) throw internalError(`imported key ${record.name} does not allow rotation within Vault`);
  const latest = record.latest + 1;
  return save({ ...record, latest, imported: false }, new Map([[latest, await newVersion(key.type, record)]]));
}

function describeVersion(key: TransitKey, version: KeyVersion, context: Buffer): unknown {
  const { type, record } = key;
  if (type.kind === "aead") return version.stored.created;
  const chain = (version.stored.chain ?? []).map(certificate).join("\n");
  let publicKey = shownPublicKey(type, version);
  if (type.kind === "ed25519" && record.derived) publicKey = context.length === 0 ? "" : ed25519Bytes(ed25519Private(derive(version.secret, context, 32))).toString("base64");
  else if (type.kind !== "ed25519") publicKey += "\n";
  return { certificate_chain: chain, creation_time: version.stored.time, hybrid_public_key: "", name: type.label, public_key: publicKey };
}

const certificate = (der: string): string => `-----BEGIN CERTIFICATE-----\n${der.replace(/.{64}(?=.)/g, "$&\n")}\n-----END CERTIFICATE-----`;

/** What reading a key answers. */
export async function describeKey(key: TransitKey, context: Buffer = Buffer.alloc(0)): Promise<Record<string, unknown>> {
  const { record, type } = key;
  const shown = type.kind === "hmac" ? [] : await key.versions(Math.max(record.min_decryption, record.min_available), record.latest);
  return {
    allow_plaintext_backup: record.plaintext_backup, auto_rotate_period: record.auto_rotate, deletion_allowed: record.deletion_allowed, derived: record.derived, exportable: record.exportable, imported_key: record.imported,
    ...(record.backup_info ? { backup_info: record.backup_info } : {}), ...(record.restore_info ? { restore_info: record.restore_info } : {}),
    ...(record.imported ? { imported_key_allow_rotation: record.imported_rotation } : {}),
    ...(record.derived ? { kdf: "hkdf_sha256", convergent_encryption: record.convergent !== 0 } : {}), ...(record.convergent !== 0 ? { convergent_encryption_version: record.convergent } : {}),
    ...(record.key_size ? { key_size: record.key_size } : {}),
    ...(type.kind === "hmac" ? {} : { keys: Object.fromEntries(shown.map((version) => [version.number, describeVersion(key, version, context)])) }),
    key_usages: type.usages, latest_version: record.latest, latest_version_type: record.type, min_available_version: record.min_available, min_decryption_version: record.min_decryption, min_encryption_version: record.min_encryption,
    name: record.name, supports_decryption: canEncrypt(type), supports_derivation: canDerive(type), supports_encryption: canEncrypt(type), supports_signing: canSign(type), type: record.type,
  };
}

function rotationPeriod(data: FieldData): number {
  const seconds = data.number("auto_rotate_period");
  if (seconds !== 0 && seconds < HOUR) throw badRequest("auto rotate period must be 0 to disable or at least an hour");
  return seconds;
}

/** Applies a settings request to a record. */
function configured(record: KeyRecord, data: FieldData, warnings: string[]): KeyRecord {
  let { min_decryption, min_encryption } = record;
  if (data.has("min_decryption_version")) {
    let wanted = data.number("min_decryption_version");
    if (wanted < 0) throw badRequest("min decryption version cannot be negative");
    if (wanted === 0) {
      wanted = 1;
      warnings.push("since Vault 0.3, transit key numbering starts at 1; forcing minimum to 1");
    }
    if (wanted > record.latest) throw badRequest(`cannot set min decryption version of ${wanted}, latest key version is ${record.latest}`);
    min_decryption = wanted;
  }
  if (data.has("min_encryption_version")) {
    min_encryption = data.number("min_encryption_version");
    if (min_encryption < 0) throw badRequest("min encryption version cannot be negative");
    if (min_encryption > record.latest) throw badRequest(`cannot set min encryption version of ${min_encryption}, latest key version is ${record.latest}`);
  }
  if (min_encryption > 0 && min_encryption < min_decryption) throw badRequest(`cannot set min encryption/decryption values; min encryption version of ${min_encryption} must be greater than or equal to min decryption version of ${min_decryption}`);
  if (record.min_available > 0 && min_encryption < record.min_available) throw badRequest("min encryption version should not be less than min available version");
  if (min_decryption < record.min_available) throw badRequest("min decryption version should not be less then min available version");
  return {
    ...record, min_decryption, min_encryption, deletion_allowed: data.has("deletion_allowed") ? data.bool("deletion_allowed") : record.deletion_allowed,
    exportable: record.exportable || data.bool("exportable"), plaintext_backup: record.plaintext_backup || data.bool("allow_plaintext_backup"),
    auto_rotate: data.has("auto_rotate_period") ? rotationPeriod(data) : record.auto_rotate,
  };
}

const NAME: FieldSpec = { type: "string", description: "Name of the key." };
const EXPORTABLE: FieldSpec = { type: "bool", description: "Lets the key be exported. This can't be taken back." };
const PLAINTEXT_BACKUP: FieldSpec = { type: "bool", description: "Lets the key be saved with 'backup'. This can't be taken back." };
const PERIOD: FieldSpec = { type: "duration", default: 0, description: "Time after which the key gets a new version on its own, at least an hour. Zero turns it off." };
const managed: Record<string, FieldSpec> = { managed_key_name: { type: "string", description: "Paid editions only." }, managed_key_id: { type: "string", description: "Paid editions only." } };
export const KEY_SETTINGS = { name: NAME, exportable: EXPORTABLE, allow_plaintext_backup: PLAINTEXT_BACKUP, auto_rotate_period: PERIOD };

/** Making, reading, changing and deleting keys. */
export function managePaths(keys: Keyring): PathSpec[] {
  const create = async (_request: Request, data: FieldData): Promise<Response> => {
    const [type, derived, convergent, keySize] = [data.string("type"), data.bool("derived"), data.bool("convergent_encryption"), data.number("key_size")];
    if (convergent && !derived) throw badRequest("convergent encryption requires derivation to be enabled");
    const autoRotate = rotationPeriod(data);
    if (keySize !== 0 && type === "hmac" && (keySize < 32 || keySize > 512)) throw badRequest(`invalid key_size ${keySize}`);
    const spec: NewKey = { type, derived, convergent, exportable: data.bool("exportable"), plaintextBackup: data.bool("allow_plaintext_backup"), autoRotate, keySize };
    return { data: await describeKey(await createKey(keys, data.string("name"), spec, { parameterSet: data.string("parameter_set"), quantumSafe: data.string("hybrid_key_type_pqc"), partner: data.string("hybrid_key_type_ec"), keySize })) };
  };

  const read = async (_request: Request, data: FieldData): Promise<Response> => {
    const key = await keys.find(data.string("name"));
    if (!key) throw notFound();
    let context: Buffer;
    try {
      context = decodeBase64(data.string("context"));
    } catch {
      throw badRequest("failed to base64-decode context");
    }
    return { data: await describeKey(key, context) };
  };

  const remove = (_request: Request, data: FieldData): Promise<void> => {
    const name = data.string("name");
    return keys.change(name, async (key) => {
      if (!key) throw badRequest(`error deleting policy ${name}: could not delete key; not found`);
      if (!key.record.deletion_allowed) throw badRequest(`error deleting policy ${name}: deletion is not allowed for this key`);
      await keys.remove(key);
    });
  };

  const configure = async (_request: Request, data: FieldData): Promise<Response> => {
    const name = data.string("name");
    const warnings: string[] = [];
    const key = await keys.change(name, async (current, save) => {
      if (!current) throw badRequest(`no existing key named ${name} could be found`);
      return save(configured(current.record, data, warnings));
    });
    return { data: await describeKey(key), ...(warnings.length > 0 ? { warnings } : {}) };
  };

  const rotate = async (_request: Request, data: FieldData): Promise<Response> => {
    const key = await keys.change(data.string("name"), async (current, save) => {
      if (!current) throw badRequest("key not found");
      return rotateKey(current, save);
    });
    return { data: await describeKey(key) };
  };

  const trim = async (_request: Request, data: FieldData): Promise<Response> => {
    const key = await keys.change(data.string("name"), async (current, save) => {
      if (!current) throw badRequest("invalid key name");
      if (!data.has("min_available_version")) throw badRequest("missing min_available_version");
      const wanted = data.number("min_available_version");
      const { record } = current;
      if (wanted < record.min_available) throw badRequest("minimum available version cannot be decremented");
      if (record.min_encryption === 0) throw badRequest("minimum available version cannot be set when minimum encryption version is not set");
      if (wanted > record.min_encryption) throw badRequest("minimum available version cannot be greater than minmum encryption version");
      if (wanted > record.min_decryption) throw badRequest("minimum available version cannot be greater than minimum decryption version");
      const gone = new Map<number, undefined>();
      for (let number = Math.max(1, record.min_available); number < wanted; number++) gone.set(number, undefined);
      return save({ ...record, min_available: wanted }, gone);
    });
    return { data: await describeKey(key) };
  };

  return [
    { pattern: "keys", summary: "Lists the keys.", fields: PAGE_FIELDS, operations: { list: async (_r, d) => listResponse(await keys.list(pageOf(d))) } },
    {
      pattern: `keys/${named("name")}`, summary: "Creates, reads and deletes a key.",
      fields: {
        ...KEY_SETTINGS, ...managed, type: { type: "string", default: "aes256-gcm96", description: "Type of the key, such as 'aes256-gcm96', 'ed25519' or 'rsa-4096'." },
        derived: { type: "bool", description: "Uses a separate key for each context." },
        convergent_encryption: { type: "bool", description: "Gives the same ciphertext for the same plaintext and context. Needs 'derived'." },
        key_size: { type: "int", description: "HMAC only: bytes of the key, 32 to 512." },
        context: { type: "string", query: true, description: "Context in base64, to read the public key of a derived key." },
        parameter_set: { type: "string", description: "Paid editions only." }, hybrid_key_type_pqc: { type: "string", description: "Paid editions only." }, hybrid_key_type_ec: { type: "string", description: "Paid editions only." },
      },
      operations: { update: create, read, delete: remove },
    },
    {
      pattern: `keys/${named("name")}/config`, summary: "Changes the settings of a key.",
      fields: {
        ...KEY_SETTINGS, min_decryption_version: { type: "int", description: "Oldest version that decrypts and verifies." },
        min_encryption_version: { type: "int", description: "Oldest version that encrypts and signs. Zero allows only the latest unless a request names one." },
        deletion_allowed: { type: "bool", description: "Lets the key be deleted." }, key_usages: { type: "comma-string-list", description: "Set by the type of the key." },
      },
      operations: { update: configure },
    },
    { pattern: `keys/${named("name")}/rotate`, summary: "Adds a new version of a key.", fields: { name: NAME, ...managed }, operations: { update: rotate } },
    {
      pattern: `keys/${named("name")}/trim`, summary: "Deletes old versions of a key for good.",
      fields: { name: NAME, min_available_version: { type: "int", description: "Oldest version to keep." } }, operations: { update: trim },
    },
  ];
}

/** Rotates every key whose time has come. */
export async function rotateDueKeys(keys: Keyring, failed: (name: string, error: unknown) => void): Promise<void> {
  for (const name of await keys.due()) {
    try {
      await keys.change(name, async (current, save) => {
        // The plan may be older than the last change of the key.
        if ((await keys.plan(name, current)) && current) await rotateKey(current, save);
      });
    } catch (error) {
      failed(name, error);
    }
  }
}
