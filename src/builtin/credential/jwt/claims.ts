import { jsonKind } from "../../../crypto/jwt.ts";
import { goText } from "../../../logical/framework.ts";
import { LogicalError, badRequest } from "../../../util/errors.ts";
import { globMatch } from "../../../util/glob.ts";
import { isObject, isRawNumber, plainNumber } from "../../../util/json.ts";
import { quote } from "../../../util/quote.ts";

export type Claims = Readonly<Record<string, unknown>>;

/** A token was refused. The message says why. */
export class ClaimError extends Error {
  override readonly name = "ClaimError";
}

// ---- Registered claims ----------------------------------------------------------------------------------------------

const REGISTERED = ["iss", "sub", "aud", "exp", "nbf", "iat", "jti"];
const DEFAULT_LEEWAY = 150;
const DEFAULT_SKEW = 60;

export interface Registered {
  readonly iss: string;
  readonly sub: string;
  readonly aud: readonly string[];
  /** Seconds since 1970. Zero when the claim is missing. */
  readonly exp: number;
  readonly nbf: number;
  readonly iat: number;
}

/** Reads the claims with a fixed meaning and refuses any that has the wrong type. */
export function readRegistered(claims: Claims): Registered {
  for (const key of Object.keys(claims)) {
    const plain = key.toLowerCase();
    if (key !== plain && REGISTERED.includes(plain)) throw new ClaimError(`ambiguous claim: key ${quote(key)} collides with registered claim ${quote(plain)} under case folding`);
  }
  const text = (name: string): string => {
    const value = claims[name] ?? "";
    if (typeof value !== "string") throw new ClaimError(`json: cannot unmarshal ${jsonKind(value)} into Go struct field Claims.${name} of type string`);
    return value;
  };
  const date = (name: string): number => {
    const value = claims[name];
    if (value === undefined || value === null) return 0;
    const seconds = plainNumber(value);
    if (typeof seconds !== "number" || !(Math.abs(seconds) < 2 ** 63)) throw new ClaimError("go-jose/go-jose/jwt: expected number value to unmarshal NumericDate");
    return Math.trunc(seconds);
  };
  const audience = (): string[] => {
    const value = claims["aud"];
    if (value === undefined) return [];
    if (typeof value === "string") return [value];
    if (Array.isArray(value) && value.every((item) => typeof item === "string")) return value;
    throw new ClaimError("go-jose/go-jose/jwt: expected string or array value to unmarshal to Audience");
  };
  text("jti");
  return { iss: text("iss"), sub: text("sub"), aud: audience(), exp: date("exp"), nbf: date("nbf"), iat: date("iat") };
}

export interface Expected {
  readonly algorithms?: readonly string[] | undefined;
  readonly issuer?: string | undefined;
  readonly issuers?: readonly string[] | undefined;
  readonly subject?: string | undefined;
  readonly audiences?: readonly string[] | undefined;
  /** Seconds. Zero takes the default, a negative number means none. */
  readonly expirationLeeway?: number;
  readonly notBeforeLeeway?: number;
  readonly clockSkew?: number;
}

const leeway = (value: number | undefined, fallback: number): number => (value === undefined || value === 0 ? fallback : Math.max(value, 0));

/** Checks who a token is from and for, and whether this is the time to use it. */
export function checkRegistered(token: Registered, alg: string, expected: Expected, now = Date.now() / 1000): void {
  if (expected.algorithms && expected.algorithms.length > 0 && !expected.algorithms.includes(alg)) throw new ClaimError("invalid algorithm (alg) header parameter: token signed with unexpected algorithm");
  if (expected.issuer && token.iss !== expected.issuer) throw new ClaimError("invalid issuer (iss) claim");
  if (expected.issuers && !expected.issuers.includes(token.iss)) throw new ClaimError("invalid issuer (iss) claim");
  if (expected.subject && token.sub !== expected.subject) throw new ClaimError("invalid subject (sub) claim");
  if (expected.audiences && expected.audiences.length > 0 && !token.aud.some((aud) => expected.audiences!.includes(aud))) throw new ClaimError("invalid audience (aud) claim: audience claim does not match any expected audience");
  checkTimes(token, expected, now);
}

/** A token with only some of the three dates gets the others from those it has. */
function checkTimes({ exp, nbf, iat }: Registered, expected: Expected, now: number): void {
  if (exp === 0 && nbf === 0 && iat === 0) throw new ClaimError("no issued at (iat), not before (nbf), or expiration time (exp) claims in token");
  const end = exp !== 0 ? exp : Math.max(iat, nbf) + leeway(expected.expirationLeeway, DEFAULT_LEEWAY);
  const start = nbf !== 0 ? nbf : iat !== 0 ? iat : end - leeway(expected.notBeforeLeeway, DEFAULT_LEEWAY);
  const skew = leeway(expected.clockSkew, DEFAULT_SKEW);
  if (now + skew < start) throw new ClaimError("invalid not before (nbf) claim: token not yet valid");
  if (now - skew > end) throw new ClaimError("invalid expiration time (exp) claim: token is expired");
  if (now + skew < iat) throw new ClaimError("invalid issued at (iat) claim: token issued in the future");
}

// ---- Other claims ---------------------------------------------------------------------------------------------------

/** Finds a claim by its name, or by a JSON pointer when the name starts with "/". Null counts as missing. */
export function findClaim(claims: Claims, name: string): unknown {
  if (!name.startsWith("/")) return Object.hasOwn(claims, name) ? (claims[name] ?? undefined) : undefined;
  let value: unknown = claims;
  for (const raw of name.slice(1).split("/")) {
    const part = raw.replaceAll("~1", "/").replaceAll("~0", "~");
    if (Array.isArray(value)) value = /^(?:0|[1-9]\d*)$/.test(part) ? value[Number(part)] : undefined;
    else value = isObject(value) && Object.hasOwn(value, part) ? value[part] : undefined;
  }
  return value ?? undefined;
}

export type BoundClaimsType = "string" | "glob";

/** Comparable form of a claim. Fractions never match anything. */
function scalar(value: unknown): string | undefined {
  if (typeof value === "string") return `s${value}`;
  if (typeof value === "boolean") return `b${value}`;
  const number = goText(value);
  return (typeof value === "number" || isRawNumber(value)) && /^-?\d+$/.test(number) ? `n${number}` : undefined;
}

const isValue = (value: unknown): boolean => typeof value !== "object" || isRawNumber(value) || Array.isArray(value);

/** Every bound claim has to be there with one of the values that are fine. */
export function checkBoundClaims(bound: Claims, type: BoundClaimsType, claims: Claims): void {
  const fail = (text: string): ClaimError => new ClaimError(`error validating claims: ${text}`);
  for (const name of Object.keys(bound).sort()) {
    const received = findClaim(claims, name);
    if (received === undefined) throw fail(`claim ${quote(name)} is missing`);
    if (!isValue(received)) throw fail(`received claim is not a string, bool, int or list: ${goText(received)}`);
    const allowed = bound[name];
    if (allowed === null || !isValue(allowed)) throw fail(`bound claim is not a string, bool, int or list: ${goText(allowed)}`);
    if (!matches(Array.isArray(received) ? received : [received], Array.isArray(allowed) ? allowed : [allowed], type, Array.isArray(received))) {
      throw fail(`claim ${quote(name)} does not match any associated bound claim values`);
    }
  }
}

function matches(received: readonly unknown[], allowed: readonly unknown[], type: BoundClaimsType, fromList: boolean): boolean {
  if (type === "glob") return received.some((have) => typeof have === "string" && allowed.some((pattern) => typeof pattern === "string" && globMatch(pattern, have)));
  const wanted = new Set(allowed.map(scalar));
  return received.some((have) => {
    const plain = scalar(have);
    // Numbers count when they stand alone, not inside of a list.
    return plain !== undefined && !(fromList && plain.startsWith("n")) && wanted.has(plain);
  });
}

/** Text of a claim that names the user. */
export function userName(claims: Claims, name: string, pointer: boolean): string {
  const value = pointer ? findClaim(claims, name) : Object.hasOwn(claims, name) ? claims[name] : undefined;
  if (value === undefined || value === null) throw badRequest(`claim ${quote(name)} not found in token`);
  if (typeof value !== "string") throw badRequest(`claim ${quote(name)} could not be converted to string`);
  return value;
}

/** Copies claims into the metadata of the token. Those that are missing are left out. */
export function mapClaims(claims: Claims, mappings: Readonly<Record<string, string>>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [source, target] of Object.entries(mappings)) {
    const value = findClaim(claims, source);
    if (value === undefined) continue;
    if (typeof value !== "string") throw badRequest(`error converting claim '${source}' to string`);
    out[target] = value;
  }
  return out;
}

/** Names of groups from a claim that is a list of texts or one text. */
export function groupNames(value: unknown, claim: string): string[] {
  if (value === undefined || value === null) throw badRequest(`failed to fetch groups: ${quote(claim)} claim not found in token`);
  if (isObject(value)) throw badRequest(`${quote(claim)} claim could not be converted to string list`);
  return (Array.isArray(value) ? value : [value]).flatMap((name: unknown) => {
    if (typeof name !== "string") throw badRequest(`value ${goText(name)} in groups claim could not be parsed as string`);
    return name === "" ? [] : [name];
  });
}

/** Errors about a token as clients get to see them. */
export function refused(error: unknown, prefix = ""): unknown {
  return error instanceof ClaimError ? new LogicalError(400, prefix + error.message) : error;
}
