import { createPublicKey, generateKeyPair, generateKeyPairSync, hkdfSync, publicEncrypt, randomBytes, createCipheriv, diffieHellman, constants, type KeyObject } from "node:crypto";
import { promisify } from "node:util";
import { parsePem, toPem } from "../../../crypto/asn1.ts";
import { MlDsaKey, isMlDsaSet } from "../../../crypto/ml-dsa.ts";
import { curveOfBits, keyTypeOf, privateKeyDer, privateKeyPem, readPrivateKey, type KeyType } from "../../../crypto/pkcs.ts";
import { keyId, publicKeyDer, serialText, type AnyKey } from "../../../crypto/x509.ts";
import { listResponse, type FieldData, type PathSpec, named } from "../../../logical/framework.ts";
import type { Response } from "../../../logical/types.ts";
import { formatTimeNs, nowNs } from "../../../util/duration.ts";
import { badRequest, errorMessage, internalError } from "../../../util/errors.ts";
import { hmacSha256Hex } from "../../../util/random.ts";
import { PAGE_FIELDS } from "../../token.ts";
import { KEY_FIELDS, pick } from "./fields.ts";
import { checkedKeyBits } from "./roles.ts";
import { ReferenceError, checkName, findKey, hashOfBits, importedKey, newKeyRecord, type CaState, type CaStore, type Key, type KeyRecord } from "./state.ts";

const generate = promisify(generateKeyPair);

/** Makes a key. RSA takes long, so it is done beside the main thread. */
export async function makeKey(type: string, bits: number, set = ""): Promise<AnyKey> {
  const size = checkedKeyBits(type, bits, set);
  if (type === "ml-dsa") {
    if (!isMlDsaSet(set)) throw badRequest(`unsupported MLDSA parameter: ${set}`);
    return MlDsaKey.generate(set);
  }
  if (type === "rsa") return (await generate("rsa", { modulusLength: size })).privateKey;
  if (type === "ec") return generateKeyPairSync("ec", { namedCurve: curveOfBits(size)! }).privateKey;
  return generateKeyPairSync("ed25519").privateKey;
}

/** Text that was meant to be a file name comes from a common mistake. */
export const PASSED_A_PATH = "too short; perhaps a path was passed to the API rather than the contents of a PEM file";

export function keyName(data: FieldData, state: CaState): string {
  const name = data.string("key_name").trim();
  if (name === "" && data.has("key_name")) throw badRequest("key name contained invalid characters");
  checkName("key", name, state);
  return name;
}

const KEY_TYPES: readonly string[] = ["rsa", "ec", "ed25519", "ml-dsa"];

/** How the "exported" part of a path says where a key comes from. */
export type KeySource = "internal" | "exported" | "existing";

export function keySource(text: string): KeySource {
  if (text === "internal" || text === "exported" || text === "existing") return text;
  if (text === "kms") throw badRequest("unable to determine managed key id: missing argument managed_key_name or managed_key_id");
  throw badRequest('the "exported" path parameter must be "internal", "existing", exported" or "kms"');
}

/** The key for a new CA: a new one with its record, or one that is here already. */
export async function keyForCa(source: KeySource, state: CaState, data: FieldData): Promise<{ key: AnyKey; record: KeyRecord; isNew: boolean }> {
  if (source === "existing") {
    const { key, record } = existingKey(state, data);
    keyName(data, state);
    return { key, record, isNew: false };
  }
  const type = data.string("key_type");
  if (type === "any") {
    keyName(data, state);
    throw badRequest("unknown key type: any");
  }
  const key = await refuseWith400(() => makeKey(type, data.number("key_bits"), data.string("parameter_set")));
  return { key, record: newKeyRecord(key, type as KeyType, keyName(data, state), data.string("parameter_set")), isNew: true };
}

/** Checks the settings of a new key before anything else of the request. Only a certificate, and no request for one, says so by its signature. */
export function checkNewKey(data: FieldData, signs: boolean): void {
  const [type, hash] = [data.string("key_type"), data.number("signature_bits")];
  const known = KEY_TYPES.includes(type) || type === "any";
  if (signs && (!known || (type === "rsa" && hash !== 0 && !hashOfBits(hash)))) throw badRequest(`unsupported hash signature algorithm for keyType ${type}: ${hash}`);
  try {
    checkedKeyBits(type, data.number("key_bits"), data.string("parameter_set"));
  } catch (error) {
    throw badRequest(errorMessage(error));
  }
}

/** The key a request names. Settings of a new one have no place next to it. */
export function existingKey(state: CaState, data: FieldData): Key {
  if (data.has("key_type") || data.has("key_bits")) throw badRequest("invalid parameter for the kms/existing path parameter, key_type nor key_bits arguments can be set in this mode");
  const refuse = (why: string): Error => badRequest(`failed to lookup public key from existing key: ${why}`);
  const reference = data.string("key_ref").trim();
  if (reference === "") throw refuse("missing argument key_ref for existing type");
  try {
    return findKey(state, reference);
  } catch (error) {
    throw error instanceof ReferenceError ? refuse(error.message) : error;
  }
}

export async function refuseWith400<T>(work: () => Promise<T>): Promise<T> {
  try {
    return await work();
  } catch (error) {
    throw badRequest(errorMessage(error));
  }
}

const shown = ({ record }: Pick<Key, "record">): Record<string, unknown> => ({ key_id: record.id, key_name: record.name, key_type: record.type });

const REF = { key_ref: { type: "string", description: "Name or id of a key, or default.", default: "default" } } as const;

export function keyPaths(ca: CaStore): PathSpec[] {
  return [
    {
      pattern: "keys", summary: "Lists the keys of the CAs.", fields: PAGE_FIELDS,
      operations: {
        list: async (_r, data) => {
          const state = await ca.state();
          const keys = page([...state.keys.values()], data, (key) => key.record.id);
          return listResponse(keys.map((key) => key.record.id), Object.fromEntries(keys.map((key) => [key.record.id, { is_default: key.record.id === state.defaultKey, key_name: key.record.name }])));
        },
      },
    },
    {
      pattern: "keys/generate/(?<exported>internal|exported|kms)", summary: "Makes a key for later use by a CA.", fields: { exported: { type: "string", description: "internal keeps the key here, exported shows it once." }, ...KEY_FIELDS },
      operations: { update: (_r, data) => ca.change((state, save) => generateKey(state, save, data)) },
    },
    {
      pattern: "keys/import", summary: "Takes in one private key.",
      fields: { ...pick(KEY_FIELDS, "key_name"), pem_bundle: { type: "string", description: "The private key in PEM." }, wrapped_key: { type: "string", description: "A key that was exported in locked form. Needs Vault Enterprise." }, export_key_hmac: { type: "string", description: "Checksum that came with the locked key." } },
      operations: { update: (_r, data) => ca.change((state, save) => importKey(state, save, data)) },
    },
    {
      pattern: `keys/${named("key_id")}/export`, summary: "Exports a key, locked with the public key of the receiver.",
      fields: { key_id: { type: "string", description: "Id of the key." }, public_key: { type: "string", description: "Public key of the receiver in PEM: RSA or EC." } },
      operations: { update: async (_r, data) => exportKey(await ca.state(), data) },
    },
    {
      pattern: `key/${named("key_ref")}`, summary: "Manages a key.", fields: { ...REF, key_name: { type: "string", description: "New name of the key." } },
      operations: {
        read: async (_r, data) => {
          const key = findKey(await ca.state(), data.string("key_ref"));
          return { data: { ...shown(key), ...(key.record.parameter_set === "" ? {} : { parameter_set: key.record.parameter_set }), subject_key_id: serialText(keyId(key.key)) } };
        },
        update: (_r, data) => ca.change(async (state, save) => {
          const { record } = findKey(state, data.string("key_ref"));
          const name = data.string("key_name").trim();
          checkName("key", name, state, record.id);
          const next = { ...record, name };
          if (name !== record.name) await save({ keys: [next] });
          return { data: shown({ record: next }), ...(name === "" ? { warnings: [`Name successfully deleted, you will now need to reference this key by it's Id: ${record.id}`] } : {}) };
        }),
        delete: (_r, data) => ca.change((state, save) => deleteKey(state, save, data.string("key_ref"))),
      },
    },
  ];
}

type Save = Parameters<Parameters<CaStore["change"]>[0]>[1];

async function generateKey(state: CaState, save: Save, data: FieldData): Promise<Response> {
  if (data.string("exported") === "kms") throw internalError("missing argument managed_key_name or managed_key_id");
  const type = data.string("key_type");
  const name = keyName(data, state);
  const problem = "Validation for key_type, key_bits, parameter_set failed:";
  let key: AnyKey;
  try {
    key = await makeKey(type === "any" ? "unknown" : type, data.number("key_bits"), data.string("parameter_set"));
  } catch (error) {
    throw badRequest(`${problem} ${errorMessage(error).replace("type unknown", "type any")}`);
  }
  const record = newKeyRecord(key, type as KeyType, name, data.string("parameter_set"));
  await save({ keys: [record] });
  return { data: { ...shown({ record }), ...(type === "ml-dsa" ? { parameter_set: record.parameter_set } : {}), ...(data.string("exported") === "exported" ? { private_key: privateKeyPem(key).trimEnd() } : {}) } };
}

async function importKey(state: CaState, save: Save, data: FieldData): Promise<Response> {
  const [bundle, wrapped, hmac] = [data.string("pem_bundle"), data.string("wrapped_key"), data.string("export_key_hmac")];
  if (bundle !== "" && (wrapped !== "" || hmac !== "")) throw badRequest("cannot provide both pem_bundle and wrapped_key/export_key_hmac");
  if ((wrapped === "") !== (hmac === "")) throw badRequest("both wrapped_key and export_key_hmac must be provided together");
  if (bundle === "" && wrapped === "") throw badRequest("either pem_bundle or (wrapped_key and export_key_hmac) must be provided");
  const name = keyName(data, state);
  if (wrapped !== "") throw badRequest("secure key import with wrapped_key is only supported on Vault Enterprise");
  if (bundle.length < 100) throw badRequest(`provided data for import was ${PASSED_A_PATH}`);
  const keys = readKeys(bundle);
  if (keys.length !== 1) throw badRequest(keys.length > 1 ? "only a single key can be present within the pem_bundle for importing" : "no private key found in the pem_bundle");
  const known = [...state.keys.values()].find((one) => one.publicDer.equals(publicKeyDer(keys[0]!)));
  const record = known?.record ?? importedKey(keys[0]!, keyTypeOf(keys[0]!)!, name);
  // Issuers that were waiting for this key get it now.
  const waiting = [...state.issuers.values()].filter((issuer) => issuer.record.key_id === "" && issuer.certificate.publicKeyDer.equals(publicKeyDer(keys[0]!)));
  if (!known) await save({ keys: [record], issuers: waiting.map((issuer) => ({ ...issuer.record, key_id: record.id })) });
  return { data: { ...shown({ record }), parameter_set: record.type === "ml-dsa" ? record.parameter_set : "" }, ...(known ? { warnings: ["Key already imported, use key/ endpoint to update name."] } : {}) };
}

/** All private keys in a PEM text. Blocks of other kinds are refused. */
export function readKeys(text: string): AnyKey[] {
  const blocks = parsePem(text).filter((block) => !/PARAMETERS$/.test(block.label));
  if (blocks.length > 1) throw badRequest("only a single key can be present within the pem_bundle for importing");
  return blocks.map((block) => {
    const key = readPrivateKey(block);
    if (!key || !keyTypeOf(key)) throw badRequest("failed to parse PEM block: it holds no private key of a supported type");
    return key;
  });
}

async function deleteKey(state: CaState, save: Save, reference: string): Promise<Response | undefined> {
  let found: Key;
  try {
    found = findKey(state, reference);
  } catch {
    return undefined;
  }
  const { id } = found.record;
  const user = [...state.issuers.values()].find((issuer) => issuer.record.key_id === id);
  if (user) throw badRequest(`Failed to Delete Key.  Key in Use by Issuer: ${user.record.id}`);
  const wasDefault = state.defaultKey === id;
  await save({ removeKeys: [id], ...(wasDefault ? { defaultKey: "" } : {}) });
  if (!wasDefault) return undefined;
  return { data: undefined, warnings: [`Deleted key ${id} (via key_ref ${reference}); this was configured as the default key. Operations without an explicit key will not work until a new default is configured.`] };
}

/** Locks a key for its receiver: a fresh AES key that is passed on with RSA-OAEP or comes from an exchange on the curve. */
function exportKey(state: CaState, data: FieldData): Response {
  const given = data.string("public_key");
  if (given === "") throw badRequest("public_key is required");
  const id = data.string("key_id");
  const found = state.keys.get(id);
  if (!found) throw badRequest(`pki key id ${id} does not exist`);
  const [block] = parsePem(given);
  if (!block) throw badRequest("public_key: no PEM block found");
  let receiver: KeyObject;
  try {
    receiver = createPublicKey(toPem(block.label, block.der));
  } catch {
    throw badRequest("public_key: unable to parse the key");
  }
  const { label, der } = privateKeyDer(found.key);
  const locked = lock(Buffer.from(toPem(label, der)), receiver);
  return {
    data: {
      ca_key_uuid: id, export_key_hmac: `sha256:${hmacSha256Hex(found.record.private_key, publicKeyDer(receiver))}`, exported_at: formatTimeNs(nowNs()), wrapped_key: Buffer.from(JSON.stringify(locked)).toString("base64"),
    },
  };
}

function lock(plain: Buffer, receiver: KeyObject): Record<string, string> {
  const nonce = randomBytes(12);
  const seal = (key: Uint8Array): Record<string, string> => {
    const cipher = createCipheriv("aes-256-gcm", key, nonce);
    return { nonce: nonce.toString("base64"), ciphertext: Buffer.concat([cipher.update(plain), cipher.final(), cipher.getAuthTag()]).toString("base64") };
  };
  if (receiver.asymmetricKeyType === "rsa") {
    const key = randomBytes(32);
    return { alg: "RSA-OAEP-SHA256+AES256GCM", wrapped_cek: publicEncrypt({ key: receiver, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" }, key).toString("base64"), ...seal(key) };
  }
  if (receiver.asymmetricKeyType !== "ec") throw badRequest("public_key: unsupported key type");
  const own = generateKeyPairSync("ec", { namedCurve: receiver.asymmetricKeyDetails?.namedCurve ?? "prime256v1" });
  const shared = diffieHellman({ privateKey: own.privateKey, publicKey: receiver });
  const key = Buffer.from(hkdfSync("sha256", shared, publicKeyDer(own.publicKey), "vault pki key export", 32));
  return { alg: "ECDH-ES+AES256GCM", ephemeral_pub: publicKeyDer(own.publicKey).toString("base64"), ...seal(key) };
}

/** Takes one page out of a list that is sorted already. */
export function page<T>(all: readonly T[], data: FieldData, name: (item: T) => string): T[] {
  const [after, limit] = [data.string("after"), data.number("limit")];
  const from = after === "" ? all : all.filter((item) => name(item) > after);
  return limit > 0 ? from.slice(0, limit) : [...from];
}
