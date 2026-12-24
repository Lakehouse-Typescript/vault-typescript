import { constants, createPublicKey, sign as nodeSign, verify as nodeVerify, type JsonWebKeyInput, type KeyObject } from "node:crypto";
import { checkJson } from "../util/json-guard.ts";
import { isObject, parseJson, plainNumber } from "../util/json.ts";
import { quote } from "../util/quote.ts";

export type JwtAlgorithm = "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" | "ES256" | "ES384" | "ES512" | "EdDSA";

export const JWT_ALGORITHMS: readonly JwtAlgorithm[] = ["RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "EdDSA"];

export class JwtError extends Error {
  override readonly name = "JwtError";
}

export interface DecodedJwt {
  readonly header: Record<string, unknown> & { alg?: string; kid?: string };
  readonly payload: Record<string, unknown>;
  /** The two signed parts with the dot between. */
  readonly signed: string;
  readonly signature: Buffer;
}

export type Jwk = JsonWebKeyInput["key"] & { kid?: string; use?: string; alg?: string };

const CURVES: Record<string, string> = { ES256: "prime256v1", ES384: "secp384r1", ES512: "secp521r1" };

/** Signs bytes with the raw signature format that JOSE uses. */
export function signJose(content: string | Uint8Array, key: KeyObject, algorithm: JwtAlgorithm): Buffer {
  checkKey(key, algorithm);
  const data = typeof content === "string" ? Buffer.from(content) : content;
  if (algorithm === "EdDSA") return nodeSign(null, data, key);
  const hash = `sha${algorithm.slice(2)}`;
  if (algorithm.startsWith("ES")) return nodeSign(hash, data, { key, dsaEncoding: "ieee-p1363" });
  if (algorithm.startsWith("PS")) return nodeSign(hash, data, { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: constants.RSA_PSS_SALTLEN_DIGEST });
  return nodeSign(hash, data, key);
}

export function verifyJose(content: string | Uint8Array, signature: Uint8Array, key: KeyObject, algorithm: string): boolean {
  if (!JWT_ALGORITHMS.includes(algorithm as JwtAlgorithm)) return false;
  const data = typeof content === "string" ? Buffer.from(content) : content;
  try {
    checkKey(key, algorithm as JwtAlgorithm);
    if (algorithm === "EdDSA") return nodeVerify(null, data, key, signature);
    const hash = `sha${algorithm.slice(2)}`;
    if (algorithm.startsWith("ES")) return nodeVerify(hash, data, { key, dsaEncoding: "ieee-p1363" }, signature);
    if (algorithm.startsWith("PS")) return nodeVerify(hash, data, { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: constants.RSA_PSS_SALTLEN_DIGEST }, signature);
    return nodeVerify(hash, data, key, signature);
  } catch {
    return false;
  }
}

/** The algorithm in a token never decides alone: it has to fit the key. */
function checkKey(key: KeyObject, algorithm: JwtAlgorithm): void {
  const type = key.asymmetricKeyType;
  const fits = algorithm === "EdDSA" ? type === "ed25519" : algorithm.startsWith("ES") ? type === "ec" && key.asymmetricKeyDetails?.namedCurve === CURVES[algorithm] : type === "rsa" || (type === "rsa-pss" && algorithm.startsWith("PS"));
  if (!fits) throw new JwtError(`key of type ${type} does not fit ${algorithm}`);
}

export function signJwt(payload: Record<string, unknown>, key: KeyObject, algorithm: JwtAlgorithm, header: Record<string, unknown> = {}): string {
  const encode = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString("base64url");
  const signed = `${encode({ alg: algorithm, ...header })}.${encode(payload)}`;
  return `${signed}.${signJose(signed, key, algorithm).toString("base64url")}`;
}

/** Splits a token without checking its signature. */
export function decodeJwt(token: string): DecodedJwt {
  const parts = token.split(".");
  if (parts.length !== 3 || parts.some((part) => !/^[\w-]*$/.test(part)) || !parts[0] || !parts[1]) throw new JwtError("token is not a signed JWT");
  const read = (part: string): Record<string, unknown> => {
    let value: unknown;
    try {
      value = JSON.parse(Buffer.from(part, "base64url").toString());
    } catch {
      throw new JwtError("token is not a signed JWT");
    }
    if (typeof value !== "object" || value === null || Array.isArray(value)) throw new JwtError("token is not a signed JWT");
    return value as Record<string, unknown>;
  };
  return { header: read(parts[0]), payload: read(parts[1]), signed: `${parts[0]}.${parts[1]}`, signature: Buffer.from(parts[2]!, "base64url") };
}

export function publicJwk(key: KeyObject, extra: { kid?: string; use?: string; alg?: string } = {}): Jwk {
  return { ...extra, ...(key.type === "private" ? createPublicKey(key) : key).export({ format: "jwk" }) };
}

export function keyFromJwk(jwk: Jwk): KeyObject {
  return createPublicKey({ key: jwk, format: "jwk" });
}

/** A signed token taken apart. Nothing in it can be trusted before `verifyJws` said yes. */
export interface Jws {
  readonly header: Readonly<Record<string, unknown>>;
  readonly alg: string;
  readonly kid: string;
  readonly payload: Buffer;
  readonly signed: string;
  readonly signature: Buffer;
}

function decodePart(text: string): Buffer {
  const bad = text.search(/[^\w\r\n-]/);
  const clean = text.replace(/[\r\n]/g, "");
  const at = bad >= 0 ? bad : clean.length % 4 === 1 ? text.length - 1 : -1;
  if (at >= 0) throw new JwtError(`illegal base64 data at input byte ${at}`);
  return Buffer.from(clean, "base64url");
}

function parseObject(content: Buffer): Record<string, unknown> | undefined {
  const text = content.toString();
  try {
    checkJson(text);
    const value = parseJson(text);
    return isObject(value) ? value : undefined;
  } catch {
    return undefined;
  }
}

function checkHeaderKey(jwk: unknown): void {
  try {
    keyFromJwk(jwk as Jwk);
  } catch {
    throw new JwtError("failed to unmarshal JWK: go-jose/go-jose: unsupported key type, format, curve, or RSA modulus size");
  }
}

/** Takes a compact token apart, with the reason in the error when it can't be one. */
export function parseJws(token: string, allowed: readonly string[] = JWT_ALGORITHMS): Jws {
  const parts = token.split(".", 4);
  if (parts.length !== 3) throw new JwtError("go-jose/go-jose: compact JWS format must have three parts");
  const [head, payload, signature] = parts.map(decodePart) as [Buffer, Buffer, Buffer];
  const header = head.length === 0 ? {} : parseObject(head);
  if (!header) throw new JwtError("go-jose/go-jose: invalid protected header");
  const { kid = "", jwk } = header;
  if (typeof kid !== "string") throw new JwtError(`failed to unmarshal key ID: json: cannot unmarshal ${jsonKind(kid)} into Go value of type string: ${quote(JSON.stringify(kid))}`);
  if (jwk !== undefined) checkHeaderKey(jwk);
  const alg = typeof header["alg"] === "string" ? header["alg"] : "";
  if (!allowed.includes(alg)) throw new JwtError(`unexpected signature algorithm ${quote(alg)}; expected [${allowed.map((name) => JSON.stringify(name)).join(" ")}]`);
  return { header, alg, kid, payload, signed: `${parts[0]}.${parts[1]}`, signature };
}

/** The words a Go decoder has for the kinds of JSON values. */
export function jsonKind(value: unknown): string {
  if (Array.isArray(value)) return "array";
  if (value === null) return "null";
  return typeof value === "boolean" ? "bool" : typeof value === "object" && isObject(value) ? "object" : typeof plainNumber(value);
}

/** Checks the signature. Tokens that ask for extensions nobody here knows are refused. */
export function verifyJws(token: Jws, key: KeyObject): boolean {
  return token.header["crit"] === undefined && verifyJose(token.signed, token.signature, key, token.alg);
}

/** Claims of a token. Undefined when the payload is no JSON object or has a claim twice. Null means no claims. */
export function jwsClaims(token: Jws): Record<string, unknown> | undefined {
  return token.payload.toString() === "null" ? {} : parseObject(token.payload);
}
