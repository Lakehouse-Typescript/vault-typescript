import { createPublicKey, type KeyObject, X509Certificate } from "node:crypto";
import { parsePem } from "../../../crypto/asn1.ts";
import { type Jwk, type Jws, jsonKind, keyFromJwk, verifyJws } from "../../../crypto/jwt.ts";
import { checkJson } from "../../../util/json-guard.ts";
import { isObject, parseJson } from "../../../util/json.ts";
import { sleep } from "../../../util/sync.ts";
import { callRemote, type RemoteAnswer } from "../remote.ts";
import { jsonError } from "../../../util/json-problem.ts";

/** Public keys of a PEM text: bare keys or the keys of certificates. */
export function publicKeys(pem: string): KeyObject[] {
  let blocks;
  try {
    blocks = parsePem(pem);
  } catch {
    return [];
  }
  return blocks.flatMap(({ label, der }) => {
    try {
      if (label === "CERTIFICATE") return [new X509Certificate(der).publicKey];
      return [createPublicKey({ key: der, format: "der", type: label === "RSA PUBLIC KEY" ? "pkcs1" : "spki" })];
    } catch {
      return [];
    }
  });
}

interface KnownKey { readonly kid: string; readonly key: KeyObject }

/** The answer of a key endpoint could not be used. */
export class KeysError extends Error {
  override readonly name = "KeysError";
}

function readKey(item: unknown): KnownKey | undefined {
  if (!isObject(item)) throw new KeysError(`json: cannot unmarshal ${jsonKind(item)} into Go value of type jose.rawJSONWebKey`);
  const { kid = "", kty } = item;
  if (typeof kid !== "string") throw new KeysError(`json: cannot unmarshal ${jsonKind(kid)} into Go value of type string`);
  // A shared secret is a valid key. It just can't sign anything we accept.
  if (kty === "oct") return undefined;
  if (kty === "RSA" && (!item["n"] || !item["e"])) throw new KeysError("go-jose/go-jose: invalid RSA key, missing n/e values");
  if (kty === "RSA" && item["d"] !== undefined && !(item["p"] && item["q"])) throw new KeysError("go-jose/go-jose: invalid RSA private key, missing P, Q value(s)");
  try {
    return { kid, key: keyFromJwk(item as Jwk) };
  } catch {
    throw new KeysError("go-jose/go-jose: unsupported key type, format, curve, or RSA modulus size");
  }
}

function readKeySet({ text, contentType }: RemoteAnswer): KnownKey[] {
  try {
    let content: unknown;
    try {
      checkJson(text);
      content = parseJson(text);
    } catch {
      throw new KeysError(jsonError(text));
    }
    if (!isObject(content)) throw new KeysError(`json: cannot unmarshal ${jsonKind(content)} into Go value of type jose.JSONWebKeySet`);
    const keys = content["keys"] ?? [];
    if (!Array.isArray(keys)) throw new KeysError(`json: cannot unmarshal ${jsonKind(keys)} into Go struct field JSONWebKeySet.keys of type []jose.JSONWebKey`);
    return keys.flatMap((item) => readKey(item) ?? []);
  } catch (error) {
    if (!(error instanceof KeysError)) throw error;
    throw new KeysError(`oidc: failed to decode keys: got Content-Type = ${contentType}, but could not unmarshal as JSON: ${error.message} ${text.slice(0, 2000)}`);
  }
}

/** Loads a key set once, to see whether the address is any good. */
export async function fetchJson(url: string, ca: string): Promise<unknown> {
  const answer = await callRemote(url, { ca: ca || undefined });
  if (answer.status !== 200) throw new KeysError(`${answer.statusText}: ${answer.text.slice(0, 2000)}`);
  try {
    return parseJson(answer.text);
  } catch {
    throw new KeysError(`invalid JSON from ${url}`);
  }
}

const BURST = 10;
const REFILL_MS = 1000;
const MAX_AGE_MS = 60 * 60 * 1000;

/**
 * Keys behind a URL. They are fetched when first needed and again when a token does not fit any of them, so a new
 * key works at once. Tokens can be made up by anybody, though: after a few fetches in a row there is only one more
 * per second, which everybody waits for together.
 */
export class RemoteKeys {
  readonly #url: string;
  readonly #ca: string;
  #keys: readonly KnownKey[] | undefined;
  #fetched = 0;
  #loading: Promise<readonly KnownKey[]> | undefined;
  #credit = BURST;
  #creditTime = Date.now();

  constructor(url: string, ca: string) {
    this.#url = url;
    this.#ca = ca;
  }

  async #fetch(): Promise<readonly KnownKey[]> {
    const now = Date.now();
    this.#credit = Math.min(BURST, this.#credit + (now - this.#creditTime) / REFILL_MS);
    this.#creditTime = now;
    if (this.#credit < 1) await sleep((1 - this.#credit) * REFILL_MS);
    this.#credit--;
    const answer = await callRemote(this.#url, { ca: this.#ca || undefined }).catch((error: Error) => { throw new KeysError(`oidc: get keys failed ${error.message}`); });
    if (answer.status !== 200) throw new KeysError(`oidc: get keys failed: ${answer.statusText} ${answer.text.slice(0, 2000)}`);
    this.#keys = readKeySet(answer);
    this.#fetched = Date.now();
    return this.#keys;
  }

  /** All callers that come while a fetch runs share it. */
  refresh(): Promise<readonly KnownKey[]> {
    this.#loading ??= this.#fetch().finally(() => { this.#loading = undefined; });
    return this.#loading;
  }

  /** Keys that were seen last. Old ones are fetched again, and kept when that fails. */
  async #known(): Promise<readonly KnownKey[] | undefined> {
    if (this.#keys && Date.now() - this.#fetched > MAX_AGE_MS) await this.refresh().catch(() => { this.#fetched = Date.now(); });
    return this.#keys;
  }

  async has(kid: string): Promise<boolean> {
    return (await this.#known())?.some((known) => known.kid === kid) ?? false;
  }

  async verify(token: Jws): Promise<boolean> {
    const fits = (keys: readonly KnownKey[] | undefined): boolean => keys?.some(({ kid, key }) => (token.kid === "" || token.kid === kid) && verifyJws(token, key)) ?? false;
    return fits(await this.#known()) || fits(await this.refresh());
  }
}
