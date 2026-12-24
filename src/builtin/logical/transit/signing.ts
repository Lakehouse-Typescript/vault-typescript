import { constants, createHash, createHmac, sign as nodeSign, verify as nodeVerify, type KeyObject } from "node:crypto";
import { promisify } from "node:util";
import { named, optional, type FieldData, type FieldSpec, type PathSpec } from "../../../logical/framework.ts";
import type { Request, Response } from "../../../logical/types.ts";
import { badRequest } from "../../../util/errors.ts";
import { safeEqual } from "../../../util/random.ts";
import { BatchItem, lenientItem, looseEntries, runBatch, textBatch } from "./batch.ts";
import { digestBytes, splitVersioned, wholeNumber, type Versioned } from "./cipher.ts";
import { ecdsaFromDer, ecdsaSignDigest, ecdsaToDer, ecdsaVerifyDigest, longestSalt, pkcs1SignDigest, pkcs1VerifyDigest, pssSignDigest, pssVerifyDigest } from "./digests.ts";
import type { Keyring, KeyVersion, TransitKey } from "./keyring.ts";
import { derive, ed25519Bytes, ed25519Private, ed25519Public } from "./material.ts";
import { Problem, TOO_OLD, TRANSIT_HASHES, answering, canSign, decoded } from "./types.ts";
import { quote } from "../../../util/quote.ts";

const signAsync = promisify(nodeSign);

/** How to sign or verify, the same for all entries of a batch. */
interface Method {
  /** Node's name, or "none" for an input that is padded as it is. */
  readonly hash: string;
  readonly jws: boolean;
  /** A number, or "auto" or "hash". */
  readonly salt: number | "auto" | "hash";
  /** RSA only: "pss", "pkcs1v15", or something wrong. */
  readonly scheme: string;
  readonly prehashed: boolean;
  readonly signatureContext: boolean;
}

function readSalt(text: string): Method["salt"] {
  const name = text.toLowerCase();
  if (name === "auto" || name === "hash") return name;
  const length = wholeNumber(text);
  if (length === undefined) throw new Problem(`salt length neither 'auto', 'hash', nor an int: ${text}`);
  if (length < -1) throw new Problem(`salt length is invalid: ${length}`);
  return length === -1 ? "hash" : length === 0 ? "auto" : length;
}

function readMethod(data: FieldData): Method {
  const name = data.string("urlalgorithm") || data.string("hash_algorithm") || data.string("algorithm") || "sha2-256";
  const hash = name === "none" ? "none" : TRANSIT_HASHES.get(name);
  if (!hash) throw new Problem(`invalid hash algorithm ${quote(name)}`);
  const marshaling = data.string("marshaling_algorithm");
  if (marshaling !== "asn1" && marshaling !== "jws") throw new Problem(`invalid marshaling type ${quote(marshaling)}`);
  return {
    hash, jws: marshaling === "jws", salt: readSalt(data.string("salt_length")), scheme: data.string("signature_algorithm") || "pss",
    prehashed: data.bool("prehashed"), signatureContext: data.string("signature_context") !== "",
  };
}

function checkType({ type }: TransitKey): void {
  if (!canSign(type)) throw new Problem(`key type ${type.name} does not support signing`);
}

function checkMethod(key: TransitKey, method: Method): void {
  if (key.type.kind !== "ed25519") return;
  // Ed25519 has its own hash inside, so the other names of hashes are simply not used. The spelling is that of the reference.
  const wrong = method.prehashed ? "prehashed must be false" : method.hash === "sha512" ? "hash_alogithm should not be set" : method.signatureContext ? "signature_context must be empty" : undefined;
  if (wrong) throw new Problem(`failed to parse batch item: only Pure Ed25519 signatures supported, ${wrong}`);
}

function checkHash({ hash, prehashed, scheme }: Method): void {
  if (hash === "none" && (!prehashed || scheme !== "pkcs1v15")) throw new Problem("hash_algorithm=none requires both prehashed=true and signature_algorithm=pkcs1v15");
}

function saltLength(key: KeyObject, method: Method): number {
  const longest = longestSalt(key, method.hash);
  const wanted = method.salt === "auto" ? longest : method.salt === "hash" ? digestBytes(method.hash) : method.salt;
  if (wanted > longest || longest < 0) throw new Problem(`requested salt length ${wanted} is invalid`, "server");
  return wanted;
}

const context = (item: BatchItem): Buffer => {
  try {
    return decoded(item.text("context"));
  } catch {
    throw new Problem("failed to base64-decode context");
  }
};

/** The ed25519 pair of a derived key for one context. */
function derivedPair(version: KeyVersion, item: BatchItem): KeyObject {
  try {
    return ed25519Private(derive(version.secret, context(item), 32));
  } catch (error) {
    throw error instanceof Problem && !error.message.startsWith("failed to") ? new Problem(`error deriving key: ${error.message}`, "server") : error;
  }
}

function rsaDigest(method: Method, input: Buffer): Buffer {
  return method.prehashed ? input : createHash(method.hash).update(input).digest();
}

async function rsaSign(key: KeyObject, method: Method, input: Buffer): Promise<Buffer> {
  if (method.scheme !== "pss" && method.scheme !== "pkcs1v15") throw new Problem(`unsupported rsa signature algorithm ${method.scheme}`, "server");
  const pss = method.scheme === "pss";
  if (!method.prehashed) {
    const settings = pss ? { padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: saltLength(key, method) } : { padding: constants.RSA_PKCS1_PADDING };
    return signAsync(method.hash, input, { key, ...settings });
  }
  if (!pss) return pkcs1SignDigest(key, input, method.hash === "none" ? undefined : method.hash);
  if (input.length !== digestBytes(method.hash)) throw new Problem("crypto/rsa: input must be hashed with given hash", "server");
  return pssSignDigest(key, input, method.hash, saltLength(key, method));
}

function rsaVerify(key: KeyObject, method: Method, input: Buffer, signature: Buffer): boolean {
  if (method.scheme !== "pss" && method.scheme !== "pkcs1v15") throw new Problem(`unsupported rsa signature algorithm ${method.scheme}`, "server");
  if (method.scheme === "pkcs1v15") {
    const hash = method.hash === "none" ? undefined : method.hash;
    if (hash && method.prehashed && input.length !== digestBytes(hash)) return false;
    return pkcs1VerifyDigest(key, rsaDigest(method, input), hash, signature);
  }
  const wanted = method.salt === "auto" ? undefined : method.salt === "hash" ? digestBytes(method.hash) : method.salt;
  if (wanted !== undefined && wanted > longestSalt(key, method.hash)) throw new Problem(`requested salt length ${wanted} is invalid`);
  return pssVerifyDigest(key, rsaDigest(method, input), method.hash, wanted, signature);
}

function ecdsaSign(key: KeyObject, method: Method, input: Buffer): Buffer {
  if (method.prehashed) {
    const signature = ecdsaSignDigest(key, input);
    return method.jws ? signature : ecdsaToDer(signature);
  }
  return nodeSign(method.hash, input, { key, dsaEncoding: method.jws ? "ieee-p1363" : "der" });
}

function ecdsaVerify(key: KeyObject, method: Method, input: Buffer, signature: Buffer): boolean {
  const pair = method.jws ? signature : ecdsaFromDer(key, signature);
  return method.prehashed ? ecdsaVerifyDigest(key, input, pair) : nodeVerify(method.hash, input, { key, dsaEncoding: "ieee-p1363" }, pair);
}

async function signItem(key: TransitKey, method: Method, requested: number, item: BatchItem): Promise<{ signature: string; key_version: number; publicKey: string }> {
  const input = decoded(item.text("input"), "unable to decode input: ");
  const derived = key.record.derived && key.type.kind === "ed25519";
  if (item.text("context") !== "") context(item);
  checkMethod(key, method);
  const version = await key.forWriting(requested, "signing");
  if (!version.hasPrivate) throw new Problem("requested version for signing does not contain a private part", "server");
  if (key.type.kind === "ecdsa" && method.prehashed && input.length === 0) throw new Problem("there is no digest to sign");
  let bytes: Buffer;
  let publicKey = "";
  if (key.type.kind === "ed25519") {
    const pair = derived ? derivedPair(version, item) : version.privateKey;
    if (derived) publicKey = ed25519Bytes(pair).toString("base64");
    bytes = nodeSign(null, input, pair);
  } else bytes = key.type.kind === "ecdsa" ? ecdsaSign(version.privateKey, method, input) : await rsaSign(version.privateKey, method, input);
  return { signature: `vault:v${version.number}:${bytes.toString(method.jws ? "base64url" : "base64")}`, key_version: version.number, publicKey };
}

function signatureBytes(text: string, jws: boolean): Buffer {
  if (!jws) return decoded(text, "\0");
  if (!/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) throw new Problem("");
  return Buffer.from(text, "base64url");
}

async function verifyItem(key: TransitKey, method: Method, item: BatchItem): Promise<boolean> {
  const parsed = <T>(work: () => T): T => {
    try {
      return work();
    } catch (error) {
      throw error instanceof Problem ? new Problem(`failed to parse item: ${error.message}`) : error;
    }
  };
  const input = parsed(() => decoded(item.text("input"), "failed to parse input: "));
  const { number, body } = parsed(() => {
    const signature = item.text("signature");
    let versioned: Versioned;
    try {
      versioned = splitVersioned(signature);
    } catch (error) {
      throw error instanceof Problem ? new Problem(`failed to parse version from signature: ${error.message}`) : error;
    }
    checkType(key);
    decoded(item.text("context"), "failed to parse context: ");
    checkHash(method);
    checkMethod(key, method);
    return versioned;
  });
  if (number === 0) throw new Problem(TOO_OLD);
  const version = await key.forReading(number, "signature");
  let signature: Buffer;
  try {
    signature = signatureBytes(body, method.jws);
  } catch {
    throw new Problem("invalid base64 signature value");
  }
  if (key.type.kind === "ecdsa") return ecdsaVerify(version.publicKey, method, input, signature);
  if (key.type.kind === "rsa") return rsaVerify(version.publicKey, method, input, signature);
  const publicKey = key.record.derived ? ed25519Public(ed25519Bytes(derivedPair(version, item))) : version.publicKey;
  return signature.length === 64 && nodeVerify(null, input, publicKey, signature);
}

// ---- HMAC -------------------------------------------------------------------------------------------------------

function hmacHash(name: string): string {
  const hash = TRANSIT_HASHES.get(name);
  if (!hash) throw new Problem("unsupported algorithm '\\x00'");
  return hash;
}

const hmacInput = (item: BatchItem): Buffer => decoded(item.text("input"), "unable to decode input as base64: ");

async function hmacVersion(key: TransitKey, requested: number): Promise<KeyVersion> {
  const { latest, min_encryption } = key.record;
  if (requested !== 0 && min_encryption > 0 && requested < min_encryption) throw new Problem("cannot generate HMAC: version is too old (disallowed by policy)");
  if (requested < 0) throw new Problem("key version does not exist (cannot be negative)");
  if (requested > latest) throw new Problem(`key version does not exist; latest key version is ${latest}`);
  return key.forWriting(requested, "encryption");
}

async function verifyHmac(key: TransitKey, hash: string, item: BatchItem): Promise<boolean> {
  if (!item.has("input")) throw new Problem("missing input");
  const input = hmacInput(item);
  const text = item.text("hmac");
  if (!text.startsWith("vault:v")) throw new Problem("invalid HMAC to verify: no prefix");
  const colon = text.indexOf(":", 7);
  if (colon < 0) throw new Problem("invalid HMAC: wrong number of fields");
  const number = wholeNumber(text.slice(7, colon));
  if (number === undefined) throw new Problem("invalid HMAC: version number could not be decoded");
  const expected = decoded(text.slice(colon + 1), "unable to decode verification HMAC as base64: ");
  if (number > key.record.latest) throw new Problem("invalid HMAC: version is too new");
  if (number < key.record.min_decryption) throw new Problem("cannot verify HMAC: version is too old (disallowed by policy)");
  const version = await key.forReading(number, "signature");
  return safeEqual(createHmac(hash, version.hmacKey).update(input).digest(), expected);
}

// ---- Paths ------------------------------------------------------------------------------------------------------

const text = (description: string, value?: string): FieldSpec => ({ type: "string", description, ...(value === undefined ? {} : { default: value }) });
const NAME = text("Name of the key.");
const INPUT = text("Data in base64.");
const KEY_VERSION: FieldSpec = { type: "int", description: "Version of the key. Zero takes the latest." };
const BATCH: FieldSpec = { type: "any", description: "List of entries to work on in one request." };
const METHOD_FIELDS: Record<string, FieldSpec> = {
  name: NAME, input: INPUT, batch_input: BATCH, urlalgorithm: text("The hash, as part of the path."),
  context: text("Context of a derived key, in base64."),
  hash_algorithm: text("The hash, or 'none' together with 'prehashed' and 'pkcs1v15'. Ed25519 has its own.", "sha2-256"),
  algorithm: text("Older name of 'hash_algorithm'. Only HMACs still use it.", "sha2-256"),
  prehashed: { type: "bool", description: "The input is a digest already." },
  signature_algorithm: text("RSA only: 'pss', which is the default, or 'pkcs1v15'."),
  marshaling_algorithm: text("'asn1', or 'jws' for the form that JSON web tokens use.", "asn1"),
  salt_length: text("RSA with PSS only: 'auto', 'hash' or a number of bytes.", "auto"),
  signature_context: text("Paid editions only."),
};

/** The fields of a single request in the form of a batch entry. An absent input counts as an empty one. */
function single(data: FieldData): BatchItem {
  const values = new Map<string, unknown>([["input", ""]]);
  for (const name of ["input", "context", "signature", "hmac"]) if (data.has(name)) values.set(name, data.string(name));
  return new BatchItem(values);
}

function batchItems(data: FieldData): BatchItem[] {
  const items = textBatch(data.any("batch_input"));
  if (items.length === 0) throw new Problem("missing batch input to process");
  return items;
}

/** Signatures and HMACs, made and checked. */
export function signingPaths(keys: Keyring): PathSpec[] {
  const sign = async (_request: Request, data: FieldData): Promise<Response> => answering(async () => {
    const method = readMethod(data);
    const key = await keys.need(data.string("name"), "signing key not found");
    const requested = data.number("key_version");
    checkType(key);
    checkHash(method);
    if (data.has("batch_input")) {
      const { results } = await runBatch(batchItems(data), { key_version: 0 }, async (item) => {
        if (!item.has("input")) throw new Problem("missing input");
        const { publicKey, ...made } = await signItem(key, method, requested, item);
        return { ...made, ...(publicKey ? { publickey: publicKey } : {}) };
      });
      return { data: { batch_results: results } };
    }
    const { publicKey, ...made } = await signItem(key, method, requested, single(data));
    return { data: { ...made, ...(publicKey ? { public_key: publicKey } : {}) } };
  });

  /** Tells what a request wants to have checked. All entries of a batch have to agree. */
  const subject = (entries: readonly Record<string, unknown>[]): "signature" | "hmac" => {
    const found = entries.map((entry) => (["signature", "hmac", "cmac"] as const).find((kind) => Object.hasOwn(entry, kind)));
    const kind = found.find((one) => one !== undefined);
    if (!kind) throw badRequest("no batch_input elements have 'signature', 'hmac' or 'cmac'");
    if (found.some((one) => one !== undefined && one !== kind)) throw badRequest("elements of batch_input must all provide either 'signature', 'hmac' or 'cmac'");
    if (found.includes(undefined)) throw badRequest(`some elements of batch_input are missing '${kind}'`);
    if (kind === "cmac") throw badRequest("key type cmac is only available in enterprise versions of Vault");
    return kind;
  };

  const singleSubject = (data: FieldData): "signature" | "hmac" => {
    if (Object.hasOwn(data.raw, "signature")) return "signature";
    if (Object.hasOwn(data.raw, "hmac")) return "hmac";
    if (Object.hasOwn(data.raw, "cmac")) throw badRequest("key type cmac is only available in enterprise versions of Vault");
    throw badRequest("missing one of 'signature', 'hmac' or 'cmac' arguments to verify");
  };

  const verify = async (_request: Request, data: FieldData): Promise<Response> => {
    return answering(async () => {
      const entries = data.has("batch_input") ? looseEntries(data.any("batch_input"), "caller") : undefined;
      if (entries?.length === 0) throw new Problem("missing batch input to process");
      const kind = entries ? subject(entries) : singleSubject(data);
      let items = entries?.map(lenientItem);
      let check: (item: BatchItem) => Promise<boolean>;
      if (kind === "hmac") {
        const key = await keys.need(data.string("name"));
        const hash = hmacHash(data.string("urlalgorithm") || (data.has("hash_algorithm") ? data.string("hash_algorithm") : data.string("algorithm")));
        items &&= textBatch(entries);
        check = (item) => verifyHmac(key, hash, item);
      } else {
        const method = readMethod(data);
        const key = await keys.need(data.string("name"), "signature verification key not found");
        check = (item) => verifyItem(key, method, item);
      }
      if (!items) return { data: { valid: await check(single(data)) } };
      const { results } = await runBatch(items, { valid: false }, async (item) => ({ valid: await check(item) }));
      return { data: { batch_results: results } };
    });
  };

  const hmac = async (_request: Request, data: FieldData): Promise<Response> => answering(async () => {
    const key = await keys.need(data.string("name"));
    const version = await hmacVersion(key, data.number("key_version"));
    const hash = hmacHash(data.string("urlalgorithm") || data.string("algorithm"));
    const make = (item: BatchItem): string => {
      if (!item.has("input")) throw new Problem("missing input for HMAC");
      return `vault:v${version.number}:${createHmac(hash, version.hmacKey).update(hmacInput(item)).digest("base64")}`;
    };
    if (data.has("batch_input")) {
      const { results } = await runBatch(batchItems(data), { valid: false }, async (item) => ({ hmac: make(item), valid: false }));
      return { data: { batch_results: results } };
    }
    return { data: { hmac: make(new BatchItem(new Map(Object.hasOwn(data.raw, "input") ? [["input", data.string("input")]] : []))) } };
  });

  return [
    { pattern: `sign/${named("name")}${optional("urlalgorithm")}`, summary: "Signs data, or a list of it.", fields: { ...METHOD_FIELDS, key_version: KEY_VERSION }, operations: { update: sign } },
    {
      pattern: `verify/${named("name")}${optional("urlalgorithm")}`, summary: "Checks a signature or an HMAC, or a list of them.",
      fields: { ...METHOD_FIELDS, signature: text("The signature to check."), hmac: text("The HMAC to check."), cmac: text("Paid editions only."), mac_length: { type: "int", description: "Paid editions only." } },
      operations: { update: verify },
    },
    {
      pattern: `hmac/${named("name")}${optional("urlalgorithm")}`, summary: "Makes an HMAC of data, or of a list of it.",
      fields: { name: NAME, input: INPUT, batch_input: BATCH, key_version: KEY_VERSION, urlalgorithm: text("The hash, as part of the path."), algorithm: text("The hash.", "sha2-256") },
      operations: { update: hmac },
    },
  ];
}
