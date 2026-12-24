import { randomBytes } from "node:crypto";
import { named, type FieldData, type FieldSpec, type PathSpec } from "../../../logical/framework.ts";
import type { Request, Response } from "../../../logical/types.ts";
import { badRequest, internalError } from "../../../util/errors.ts";
import { BatchItem, batchAnswer, freeBatch, runBatch, strictBatch, type ItemKind } from "./batch.ts";
import { PADDINGS, decrypt, encrypt, splitVersioned, type CipherExtras } from "./cipher.ts";
import type { Keyring, TransitKey } from "./keyring.ts";
import { createKey } from "./manage.ts";
import { Problem, TRANSIT_HASHES, answering, decoded, keyType, type KeyType, type Severity } from "./types.ts";

const text = (description: string): FieldSpec => ({ type: "string", description });
const COMMON: Record<string, FieldSpec> = {
  name: text("Name of the key."),
  context: text("Context of a derived key, in base64."),
  nonce: text("Nonce in base64, for convergent keys of the first kind."),
  batch_input: { type: "any", description: "List of entries to work on in one request." },
};
const RSA_FIELDS: Record<string, FieldSpec> = {
  padding_scheme: text("RSA only: 'oaep', which is the default, or 'pkcs1v15'."),
  hash_algorithm: text("RSA with OAEP only: the hash, 'sha2-256' by default."),
};
const AEAD_FIELDS: Record<string, FieldSpec> = {
  associated_data: text("Data in base64 that is protected against changes but not stored."),
  partial_failure_response_code: { type: "int", description: "Status of the answer when some entries fail and others don't." },
};
const KEY_VERSION: FieldSpec = { type: "int", description: "Version of the key. Zero takes the latest." };

const SHARED_ITEM: Record<string, ItemKind> = { context: "string", nonce: "string", reference: "string", padding_scheme: "string", hash_algorithm: "string", associated_data: "string" };
const ENCRYPT_ITEM: Record<string, ItemKind> = { ...SHARED_ITEM, plaintext: "string", key_version: "int" };
const DECRYPT_ITEM: Record<string, ItemKind> = { ...SHARED_ITEM, ciphertext: "string" };
const REWRAP_ITEM: Record<string, ItemKind> = { context: "string", nonce: "string", reference: "string", ciphertext: "string", key_version: "int", decrypt_padding_scheme: "string", encrypt_padding_scheme: "string" };

const MIXED = "context should be set either in all the request blocks or in none";

/** The fields of a single request in the form of a batch entry. */
function single(data: FieldData, fields: Readonly<Record<string, ItemKind>>): BatchItem {
  const values = new Map<string, unknown>();
  for (const [name, kind] of Object.entries(fields)) if (data.has(name)) values.set(name, kind === "int" ? data.number(name) : data.string(name));
  return new BatchItem(values);
}

function paddingOf(item: BatchItem, field: string, type: KeyType, place: string): string | undefined {
  const padding = item.text(field);
  if (padding === "") return undefined;
  if (!PADDINGS.has(padding)) throw new Problem(`${place} invalid: unknown padding scheme: ${padding}`, "quiet");
  if (type.kind !== "rsa") throw new Problem(`${place} invalid: unsupported key type ${type.name} for padding scheme`, "quiet");
  return padding;
}

function hashOf(item: BatchItem, index: number, type: KeyType): string | undefined {
  const name = item.text("hash_algorithm");
  if (name === "") return undefined;
  const hash = TRANSIT_HASHES.get(name);
  if (!hash && name !== "none") throw new Problem(`'[${index}].hash_algorithm' invalid: unknown hash algorithm`, "quiet");
  if (type.kind !== "rsa") throw new Problem(`'[${index}].hash_algorithm' invalid: unsupported key type ${type.name} for hash algorithm`, "quiet");
  return hash;
}

const place = (item: BatchItem): Pick<CipherExtras, "context" | "nonce"> => ({ context: decoded(item.text("context")), nonce: decoded(item.text("nonce")) });

function refuseNonce(key: TransitKey, { nonce }: CipherExtras, severity: Severity = "caller"): void {
  if (nonce && nonce.length > 0 && key.record.convergent !== 1) throw new Problem("provided nonce not allowed for this key", severity);
}

/** Settings that fit only some types of keys. */
function settingsOf(item: BatchItem, index: number, type: KeyType): Pick<CipherExtras, "padding" | "hash" | "associatedData"> {
  const padding = paddingOf(item, "padding_scheme", type, `'[${index}].padding_scheme'`);
  const hash = hashOf(item, index, type);
  const associatedData = item.text("associated_data");
  if (associatedData !== "" && type.kind !== "aead") throw new Problem(`'[${index}].associated_data' provided for non-AEAD cipher suite ${type.name}`, "quiet");
  return { padding, hash, associatedData };
}

function refuseMixedContexts(items: readonly BatchItem[]): void {
  const first = items[0]?.text("context") === "";
  if (items.some((item) => (item.text("context") === "") !== first)) throw badRequest(MIXED);
}

const batchOf = (data: FieldData): unknown => data.any("batch_input");

function refuseEmpty(items: readonly BatchItem[]): void {
  if (items.length === 0) throw badRequest("missing batch input to process");
}

/** Encrypt, decrypt, rewrap and data keys. */
export function cipherPaths(keys: Keyring, upsertAllowed: () => Promise<boolean>): PathSpec[] {
  /** Finds the key, or makes it when that is allowed. */
  const keyFor = async (data: FieldData, derived: boolean): Promise<TransitKey> => {
    const name = data.string("name");
    const known = await keys.find(name);
    if (known) return known;
    const type = data.string("type");
    if (keyType(type)?.kind === "ecdsa") throw badRequest(`key type ${type} not supported for this operation`);
    if (type === "aes128-cbc" || type === "aes256-cbc") throw internalError(`key type ${type} is only available in enterprise versions of Vault`);
    if (type !== "managed_key" && !["aead", "rsa"].includes(keyType(type)?.kind ?? "")) throw badRequest(`unknown key type ${type}`);
    const convergent = data.bool("convergent_encryption");
    if (convergent && !derived) throw badRequest("convergent encryption requires derivation to be enabled, so context is required");
    if (!(await upsertAllowed())) return keys.need(name);
    return createKey(keys, name, { type, derived, convergent });
  };

  const encryptItem = async (key: TransitKey, item: BatchItem, index: number): Promise<Record<string, unknown>> => {
    const plaintext = decoded(item.text("plaintext"));
    const where = place(item);
    refuseNonce(key, where);
    return { ...(await encrypt(key, item.number("key_version"), plaintext, { ...where, ...settingsOf(item, index, key.type) })) };
  };

  const encryptHandler = async (_request: Request, data: FieldData): Promise<Response> => {
    data.validate();
    if (data.has("batch_input")) {
      const items = strictBatch(batchOf(data), ENCRYPT_ITEM, "plaintext", "plaintext to encrypt");
      refuseEmpty(items);
      const partial = data.has("partial_failure_response_code") ? data.number("partial_failure_response_code") : undefined;
      refuseMixedContexts(items);
      const key = await answering(() => keyFor(data, items[0]!.text("context") !== ""));
      return batchAnswer(await runBatch(items, {}, (item, i) => encryptItem(key, item, i)), partial);
    }
    if (!Object.hasOwn(data.raw, "plaintext")) throw badRequest("missing plaintext to encrypt");
    const item = single(data, ENCRYPT_ITEM);
    return { data: await answering(async () => encryptItem(await keyFor(data, item.text("context") !== ""), item, 0)) };
  };

  const decryptItem = async (key: TransitKey, item: BatchItem, index: number): Promise<Record<string, unknown>> => {
    const ciphertext = item.text("ciphertext");
    if (ciphertext === "") throw new Problem("missing ciphertext to decrypt");
    const where = place(item);
    const versioned = splitVersioned(ciphertext);
    return { plaintext: (await decrypt(key, versioned, { ...where, ...settingsOf(item, index, key.type) })).toString("base64") };
  };

  const decryptHandler = async (_request: Request, data: FieldData): Promise<Response> => {
    if (data.has("batch_input")) {
      const items = strictBatch(batchOf(data), DECRYPT_ITEM, "ciphertext", "ciphertext to decrypt");
      refuseEmpty(items);
      refuseMixedContexts(items);
      const key = await answering(() => keys.need(data.string("name")));
      return batchAnswer(await runBatch(items, { plaintext: "" }, (item, i) => decryptItem(key, item, i)), data.has("partial_failure_response_code") ? data.number("partial_failure_response_code") : undefined);
    }
    if (data.string("ciphertext") === "") throw badRequest("missing ciphertext to decrypt");
    return { data: await answering(async () => decryptItem(await keys.need(data.string("name")), single(data, DECRYPT_ITEM), 0)) };
  };

  const rewrapItem = async (key: TransitKey, item: BatchItem, index: number): Promise<Record<string, unknown>> => {
    const ciphertext = item.text("ciphertext");
    if (ciphertext === "") throw new Problem("missing ciphertext to decrypt");
    const where = place(item);
    const versioned = splitVersioned(ciphertext);
    const padding = paddingOf(item, "decrypt_padding_scheme", key.type, `'[${index}].decrypt_padding_scheme'`);
    refuseNonce(key, where);
    const plaintext = await decrypt(key, versioned, { ...where, padding });
    return { ...(await encrypt(key, item.number("key_version"), plaintext, { ...where, padding: paddingOf(item, "encrypt_padding_scheme", key.type, `'[${index}].encrypt_padding_scheme'`) })) };
  };

  const rewrapHandler = async (_request: Request, data: FieldData): Promise<Response> => answering(async () => {
    if (data.has("batch_input")) {
      const items = freeBatch(batchOf(data), REWRAP_ITEM);
      refuseEmpty(items);
      refuseMixedContexts(items);
      const key = await keys.need(data.string("name"));
      const { results } = await runBatch(items, {}, async (item, i) => {
        try {
          return await rewrapItem(key, item, i);
        } catch (error) {
          // Unlike with the other batches, a failure on the side of the server ends this one.
          throw error instanceof Problem && error.severity === "server" ? error.toAnswer() : error;
        }
      });
      return { data: { batch_results: results } };
    }
    if (data.string("ciphertext") === "") throw new Problem("missing ciphertext to decrypt");
    return { data: await rewrapItem(await keys.need(data.string("name")), single(data, REWRAP_ITEM), 0) };
  });

  const dataKeyHandler = async (_request: Request, data: FieldData): Promise<Response> => answering(async () => {
    const bytes = (name: string): Buffer => {
      try {
        return decoded(data.string(name));
      } catch {
        throw new Problem(`failed to base64-decode ${name}`);
      }
    };
    const [context, nonce] = [bytes("context"), bytes("nonce")];
    const bits = data.number("bits");
    if (![128, 256, 512].includes(bits)) throw new Problem("invalid bit length");
    const shown = data.string("plaintext");
    if (shown !== "plaintext" && shown !== "wrapped") throw new Problem("Invalid path, must be 'plaintext' or 'wrapped'");
    const key = await keys.need(data.string("name"));
    const secret = randomBytes(bits / 8);
    if (Object.hasOwn(data.raw, "padding_scheme") && data.string("padding_scheme") === "") throw new Problem("padding_scheme argument invalid: unknown padding scheme: ");
    const padding = paddingOf(single(data, { padding_scheme: "string" }), "padding_scheme", key.type, "padding_scheme argument");
    refuseNonce(key, { nonce }, "server");
    const made = await encrypt(key, data.number("key_version"), secret, { context, nonce, padding });
    return { data: { ...made, ...(shown === "plaintext" ? { plaintext: secret.toString("base64") } : {}) } };
  });

  return [
    {
      pattern: `encrypt/${named("name")}`, summary: "Encrypts data, or a list of it.", unchecked: true,
      exists: async (_r, d) => (await keys.find(d.string("name"))) !== undefined,
      fields: {
        ...COMMON, ...RSA_FIELDS, ...AEAD_FIELDS, key_version: KEY_VERSION, plaintext: text("Data in base64."),
        type: { type: "string", default: "aes256-gcm96", description: "Type of the key when the request makes it." },
        convergent_encryption: { type: "bool", description: "Gives a key that this request makes the same ciphertext for the same plaintext and context." },
        iv: text("Only for types of the paid editions."),
      },
      operations: { create: encryptHandler, update: encryptHandler },
    },
    { pattern: `decrypt/${named("name")}`, summary: "Decrypts data, or a list of it.", fields: { ...COMMON, ...RSA_FIELDS, ...AEAD_FIELDS, ciphertext: text("What encrypt answered.") }, operations: { update: decryptHandler } },
    {
      pattern: `rewrap/${named("name")}`, summary: "Encrypts a ciphertext again with the latest version of the key.",
      fields: { ...COMMON, key_version: KEY_VERSION, ciphertext: text("What encrypt answered."), decrypt_padding_scheme: text("RSA only: padding of the old ciphertext."), encrypt_padding_scheme: text("RSA only: padding of the new one.") },
      operations: { update: rewrapHandler },
    },
    {
      pattern: `datakey/${named("plaintext")}/${named("name")}`, summary: "Makes a new data key and encrypts it.",
      fields: {
        name: COMMON["name"]!, context: COMMON["context"]!, nonce: COMMON["nonce"]!, key_version: KEY_VERSION, padding_scheme: RSA_FIELDS["padding_scheme"]!,
        plaintext: text("'plaintext' answers the data key too, 'wrapped' only its ciphertext."), bits: { type: "int", default: 256, description: "128, 256 or 512." },
      },
      operations: { update: dataKeyHandler },
    },
  ];
}
