import { JWT_ALGORITHMS, jsonKind, jwsClaims, parseJws, verifyJws } from "../../../crypto/jwt.ts";
import { goText } from "../../../logical/framework.ts";
import { LogicalError } from "../../../util/errors.ts";
import { isObject } from "../../../util/json.ts";
import { ClaimError, checkRegistered, readRegistered, type Claims } from "../jwt/claims.ts";
import { signingKeys, type KubernetesConfig } from "./config.ts";
import type { KubernetesRole } from "./roles.ts";

/** What a token says about its service account. */
export interface ServiceAccount {
  readonly name: string;
  readonly namespace: string;
  readonly uid: string;
  readonly secretName: string;
  readonly audiences: readonly string[];
}

const LEGACY_ISSUER = "kubernetes/serviceaccount";
const FLAT = "kubernetes.io/serviceaccount/";
const ALGORITHMS = JWT_ALGORITHMS.filter((name) => name !== "EdDSA");
const denied = (): LogicalError => new LogicalError(403, "permission denied");

/** Checks everything that can be checked here. Without keys the signature is left to the Kubernetes API. */
export function readToken(token: string, config: KubernetesConfig, role: KubernetesRole): ServiceAccount {
  const claims = verifiedClaims(token, config);
  try {
    const registered = readRegistered(claims);
    const dated = registered.exp !== 0 || registered.nbf !== 0 || registered.iat !== 0;
    const expected = { ...expectedIssuer(config, registered.iss), audiences: role.audience === "" ? [] : [role.audience] };
    // Old tokens have no dates at all.
    checkRegistered(dated ? registered : { ...registered, iat: Math.floor(Date.now() / 1000) }, "", expected);
    return describe(claims, registered.aud);
  } catch (error) {
    throw error instanceof ClaimError ? new LogicalError(403, error.message) : error;
  }
}

function verifiedClaims(token: string, config: KubernetesConfig): Claims {
  let claims;
  try {
    const parsed = parseJws(token, ALGORITHMS);
    if (config.pem_keys.length === 0 || config.pem_keys.flatMap(signingKeys).some((key) => verifyJws(parsed, key))) claims = jwsClaims(parsed);
  } catch {
    throw denied();
  }
  if (!claims) throw denied();
  return claims;
}

function expectedIssuer(config: KubernetesConfig, issuer: string): { issuer?: string; issuers?: string[] } {
  if (config.disable_iss_validation) return {};
  return config.issuer === "" ? { issuers: [LEGACY_ISSUER, issuer] } : { issuer: config.issuer };
}

/** New tokens have an object with everything about the account, old ones a claim for every part. The object wins. */
function describe(claims: Claims, audiences: readonly string[]): ServiceAccount {
  const problems: string[] = [];
  const text = (holder: Claims, key: string, path: string): string => {
    const value = holder[key] ?? "";
    if (typeof value === "string") return value;
    problems.push(`'${path}' expected type 'string', got unconvertible type '${goType(value)}', value: '${goText(value)}'`);
    return "";
  };
  const object = (holder: Claims, key: string, path: string): Claims => {
    const value = holder[key] ?? {};
    if (isObject(value) && jsonKind(value) === "object") return value;
    problems.push(`'${path}' expected a map, got '${goKind(value)}'`);
    return {};
  };
  if (typeof claims["aud"] === "string") problems.push("'aud': source data must be an array or slice, got string");
  const own = object(claims, "kubernetes.io", "kubernetes.io");
  const account = object(own, "serviceaccount", "kubernetes.io.serviceaccount");
  object(own, "pod", "kubernetes.io.pod");
  const flat = (name: string): string => text(claims, FLAT + name, FLAT + name);
  const old = { namespace: flat("namespace"), name: flat("service-account.name"), uid: flat("service-account.uid"), secretName: flat("secret.name") };
  const found = {
    ...old, audiences,
    ...((claims["kubernetes.io"] ?? null) !== null ? { namespace: text(own, "namespace", "kubernetes.io.namespace") } : {}),
    ...((own["serviceaccount"] ?? null) !== null ? { name: text(account, "name", "kubernetes.io.serviceaccount.name"), uid: text(account, "uid", "kubernetes.io.serviceaccount.uid") } : {}),
  };
  if (problems.length > 0) throw new LogicalError(500, `${problems.length} error(s) decoding:\n\n${problems.sort().map((line) => `* ${line}`).join("\n")}`);
  return found;
}

const goKind = (value: unknown): string => (Array.isArray(value) ? "slice" : typeof value === "string" ? "string" : typeof value === "boolean" ? "bool" : "float64");
const goType = (value: unknown): string => (Array.isArray(value) ? "[]interface {}" : jsonKind(value) === "object" ? "map[string]interface {}" : goKind(value));
