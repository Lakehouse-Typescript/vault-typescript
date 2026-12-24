/** Signed requests, RFC 8555, section 6.2. */
import { createHash, createHmac, type KeyObject } from "node:crypto";
import { keyFromJwk, verifyJose, type Jwk } from "../../../../crypto/jwt.ts";
import { keyBitsOf } from "../../../../crypto/pkcs.ts";
import { errorMessage } from "../../../../util/errors.ts";
import { isObject } from "../../../../util/json.ts";
import { checkJson } from "../../../../util/json-guard.ts";
import { safeEqual } from "../../../../util/random.ts";
import { AcmeError, refuse, refuseWith } from "./errors.ts";
import type { EabKey } from "./store.ts";

const ALGORITHMS = ["RS256", "ES256", "ES384", "ES512", "EdDSA"];

export interface SignedRequest {
  readonly protected: string;
  readonly payload: string;
  readonly signature: string;
  readonly header: Readonly<Record<string, unknown>>;
  readonly kid: string;
  readonly jwk: Jwk | undefined;
}

const BASE64URL = /^[\w-]*$/;

function field(body: Readonly<Record<string, unknown>>, name: string): string {
  const value = body[name];
  if (value === undefined || value === null) throw refuse("malformed", `missing required field '${name}'`);
  if (typeof value !== "string") throw refuse("malformed", `failed to parse required field '${name}'`);
  return value;
}

function decode(text: string, name: string): Buffer {
  const at = text.search(/[^\w-]/);
  if (at >= 0 || text.length % 4 === 1) throw refuse("malformed", `failed to base64 parse '${name}': illegal base64 data at input byte ${at >= 0 ? at : text.length - 1}`);
  return Buffer.from(text, "base64url");
}

/** Parses JSON under the same limits as the body of a request. */
function parseJson(bytes: Buffer): unknown {
  const text = bytes.toString();
  checkJson(text);
  return JSON.parse(text) as unknown;
}

function headerOf(text: string): Record<string, unknown> {
  const bytes = decode(text, "protected");
  let header: unknown;
  try {
    header = parseJson(bytes);
  } catch (error) {
    throw new AcmeError("serverInternal", `failed to json unmarshal 'protected': ${errorMessage(error)}`);
  }
  if (!isObject(header)) throw new AcmeError("serverInternal", "failed to json unmarshal 'protected': it is no object");
  return header;
}

/** Takes a request apart and checks everything but the signature, the nonce and the account. */
export function parseSigned(body: Readonly<Record<string, unknown>>): SignedRequest {
  const header = headerOf(field(body, "protected"));
  const wrong = (why: string): AcmeError => refuse("malformed", `failed to json unmarshal 'protected': invalid header: ${why}`);
  for (const name of ["url", "nonce", "kid"]) {
    if (header[name] !== undefined && typeof header[name] !== "string") throw new AcmeError("serverInternal", `failed to json unmarshal 'protected': the value of '${name}' is no string`);
  }
  if (typeof header["alg"] !== "string" || !ALGORITHMS.includes(header["alg"])) throw wrong("unexpected value for 'algo'");
  const kid = (header["kid"] as string | undefined) ?? "";
  const jwk = header["jwk"];
  if (kid !== "" && jwk !== undefined) throw wrong("got both account 'kid' and 'jwk' in the same message; expected only one");
  if (kid === "" && jwk === undefined) throw wrong("got neither required fields of 'kid' nor 'jwk'");
  if (jwk !== undefined && !isObject(jwk)) throw new AcmeError("serverInternal", "failed to json unmarshal 'protected': the key is no object");
  return { protected: field(body, "protected"), payload: field(body, "payload"), signature: field(body, "signature"), header, kid, jwk: jwk as Jwk | undefined };
}

/** The key of a request that brings its own. */
export function keyOf(jwk: Jwk): KeyObject {
  let key: KeyObject;
  try {
    if (["d", "p", "q", "dp", "dq", "qi", "k"].some((name) => Object.hasOwn(jwk, name))) throw refuse("malformed", "failed to verify signature: error parsing signature: failed to unmarshal JWK: JWK contains private parameters");
    key = keyFromJwk(jwk);
  } catch (error) {
    throw error instanceof AcmeError ? error : new AcmeError("serverInternal", "failed to json unmarshal 'protected': unsupported key type, format, curve, or RSA modulus size");
  }
  if (key.asymmetricKeyType === "rsa" && (keyBitsOf(key) < 2048 || keyBitsOf(key) > 8192)) throw refuse("malformed", "the RSA key of the account has an unsupported size");
  return key;
}

/** Checks the signature and returns the payload. Without one the request only wants to read. */
export function verifySigned(request: SignedRequest, key: KeyObject): Record<string, unknown> | undefined {
  if (request.header["crit"] !== undefined) throw new AcmeError("serverInternal", "failed to verify signature: unsupported critical header");
  const signature = decode(request.signature, "signature");
  if (!BASE64URL.test(request.payload)) decode(request.payload, "payload");
  if (!verifyJose(`${request.protected}.${request.payload}`, signature, key, request.header["alg"] as string)) throw new AcmeError("serverInternal", "failed to verify signature: error in cryptographic primitive");
  if (request.payload === "") return undefined;
  const bytes = decode(request.payload, "payload");
  let payload: unknown;
  try {
    payload = parseJson(bytes);
  } catch (error) {
    throw refuse("malformed", `failed to verify signature: failed to json unmarshal 'payload': ${errorMessage(error)}`);
  }
  if (!isObject(payload)) throw refuse("malformed", "failed to verify signature: failed to json unmarshal 'payload': it is no object");
  return payload;
}

/** Fingerprint of a key by RFC 7638. */
export function thumbprintOf(key: KeyObject): string {
  const jwk = key.export({ format: "jwk" }) as Record<string, unknown>;
  const names = jwk["kty"] === "RSA" ? ["e", "kty", "n"] : jwk["kty"] === "OKP" ? ["crv", "kty", "x"] : ["crv", "kty", "x", "y"];
  return createHash("sha256").update(`{${names.map((name) => `"${name}":${JSON.stringify(jwk[name])}`).join(",")}}`).digest("base64url");
}

/** Beginning of the keys that clients get. It counts as part of the key. */
export const EAB_PREFIX = "vault-eab-0-";

export interface Binding { readonly protected: string; readonly payload: string; readonly signature: string }

/** Checks that a new account was signed with a key that this mount gave out, RFC 8555, section 7.3.4. */
export async function checkBinding(given: unknown, account: { url: string; thumbprint: string }, find: (id: string) => Promise<EabKey | undefined>): Promise<EabKey> {
  if (!isObject(given)) throw refuseWith("malformed", "externalAccountBinding field was unparseable");
  const parts = { protected: field(given, "protected"), payload: field(given, "payload"), signature: field(given, "signature") };
  const header = headerOf(parts.protected);
  const kid = typeof header["kid"] === "string" ? header["kid"] : "";
  if (header["nonce"] !== undefined) throw refuse("malformed", "nonce should not be provided in eab 'protected'");
  const eab = kid === "" ? undefined : await find(kid);
  if (!eab) throw refuseWith("unauthorized", "failed to verify eab");
  const signed = createHmac("sha256", Buffer.from(EAB_PREFIX + eab.key, "base64url")).update(`${parts.protected}.${parts.payload}`).digest();
  if (header["alg"] !== "HS256" || !safeEqual(signed, decode(parts.signature, "signature"))) throw new AcmeError("serverInternal", "error in cryptographic primitive");
  if (header["url"] !== account.url) throw refuse("unauthorized", `invalid value for 'url' in eab 'protected': got '${String(header["url"] ?? "")}' expected '${account.url}'`);
  let same = false;
  try {
    const jwk = parseJson(decode(parts.payload, "payload"));
    same = isObject(jwk) && safeEqual(thumbprintOf(keyFromJwk(jwk as Jwk)), account.thumbprint);
  } catch { /* It is no key then. */ }
  if (!same) throw refuse("malformed", "eab payload does not match outer JWK key");
  return eab;
}
