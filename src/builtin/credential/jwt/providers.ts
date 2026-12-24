import { createPrivateKey, type KeyObject } from "node:crypto";
import { readFile } from "node:fs/promises";
import { signJwt } from "../../../crypto/jwt.ts";
import { goText } from "../../../logical/framework.ts";
import { badRequest, errorMessage } from "../../../util/errors.ts";
import { isObject, plainNumber } from "../../../util/json.ts";
import { callRemote, type RemoteAnswer } from "../remote.ts";
import { jsonError } from "../../../util/json-problem.ts";
import { findClaim, type Claims } from "./claims.ts";
import { quote } from "../../../util/quote.ts";

type Settings = Readonly<Record<string, unknown>>;

/** Addresses of the two services that are called by name. Tests put their own servers here. */
export const OUTSIDE = { graph: "https://graph.microsoft.com", directory: "https://admin.googleapis.com" };

/** What a provider may need to find out more about a user. */
export interface Visitor {
  readonly claims: Claims;
  readonly userName: string;
  /** Token of the user for the services of the provider. Empty when there is none. */
  readonly accessToken: string;
}

const KINDS: Record<string, Readonly<Record<string, "bool" | "int" | "string">>> = {
  azure: { fetch_groups: "bool" },
  gsuite: {
    gsuite_service_account: "string", gsuite_admin_impersonate: "string", fetch_groups: "bool", fetch_user_info: "bool", groups_recurse_max_depth: "int", user_custom_schemas: "string", impersonate_principal: "string", domain: "string",
  },
  secureauth: {}, ibmisam: {},
};

const NATIVE: Record<string, string> = { boolean: "bool", string: "string", number: "json.Number", object: "map[string]interface {}" };

function typeOf(value: unknown): string {
  return Array.isArray(value) ? "[]interface {}" : typeof plainNumber(value) === "number" ? "json.Number" : (NATIVE[typeof value] ?? "string");
}

export async function checkProvider(settings: Settings): Promise<void> {
  if (Object.keys(settings).length === 0) return;
  const name = settings["provider"];
  if (typeof name !== "string") throw badRequest("invalid provider_config: 'provider' field not found in provider_config");
  const fields = Object.hasOwn(KINDS, name) ? KINDS[name]! : undefined;
  if (!fields) throw badRequest(`invalid provider_config: provider ${quote(name)} not found in custom providers`);
  const wrong = Object.entries(fields).flatMap(([field, type]) => {
    const value = plainNumber(settings[field]);
    if (value === undefined || value === null || typeof value === { bool: "boolean", int: "number", string: "string" }[type]) return [];
    return [`* '${field}' expected type '${type}', got unconvertible type '${typeOf(settings[field])}', value: '${goText(settings[field])}'`];
  });
  const fail = (text: string): Error => badRequest(`invalid provider_config: error initializing ${quote(name)} provider_config: ${text}`);
  if (wrong.length > 0) throw fail(`${wrong.length} error(s) decoding:\n\n${wrong.join("\n")}`);
  if (name === "gsuite") await serviceAccount(settings).catch((error: unknown) => { throw fail(errorMessage(error)); });
}

const text = (settings: Settings, name: string): string => (typeof settings[name] === "string" ? settings[name] : "");

/** Adds what the provider knows about a user besides the claims of the token. */
export async function completeClaims(settings: Settings, visitor: Visitor): Promise<Claims> {
  const schemas = text(settings, "user_custom_schemas");
  if (settings["provider"] !== "gsuite" || settings["fetch_user_info"] !== true || schemas === "") return visitor.claims;
  const query = new URLSearchParams({ alt: "json", customFieldMask: schemas, fields: "customSchemas", prettyPrint: "false", projection: "custom" });
  const answer = await askDirectory(`/admin/directory/v1/users/${encodeURIComponent(visitor.userName)}?${query}`, await googleToken(settings));
  const custom = isObject(answer["customSchemas"]) ? answer["customSchemas"] : {};
  if (!Object.values(custom).every(isObject)) throw badRequest("unexpected custom schemas in the answer of the directory");
  return { ...visitor.claims, ...custom };
}

/** Value of the groups claim, from the token or from the provider. */
export async function groupsOf(settings: Settings, claim: string, visitor: Visitor): Promise<unknown> {
  const value = findClaim(visitor.claims, claim);
  switch (settings["provider"]) {
    case "secureauth": return typeof value === "string" ? value.split(",") : value;
    case "ibmisam": return typeof value === "string" ? value.split(" ") : value;
    case "azure": return azureGroups(settings, claim, visitor, value);
    case "gsuite": return settings["fetch_groups"] === true ? googleGroups(settings, visitor.userName) : undefined;
    default: return value;
  }
}

// ---- Azure ----------------------------------------------------------------------------------------------------------

const noGroups = (why: string): Error => badRequest(`failed to fetch groups: ${why}`);

/** Users with many groups get a token that only says where to ask for them. */
async function azureGroups(settings: Settings, claim: string, visitor: Visitor, value: unknown): Promise<unknown> {
  if (settings["fetch_groups"] === true) {
    return graphGroups(`${OUTSIDE.graph}/v1.0/me/getMemberObjects`, visitor.accessToken).catch((error: unknown) => { throw noGroups(`unable to fetch groups from Microsoft Graph API: ${errorMessage(error)}`); });
  }
  if (value !== undefined) return value;
  const sources = (why: string): Error => noGroups(`unable to get claim sources: ${why}`);
  const source = findClaim(visitor.claims, `/_claim_names/${claim.replace(/^\//, "")}`);
  if (typeof source !== "string") throw sources(`unable to locate groups claim ${quote(claim)} in _claim_names`);
  const path = `/_claim_sources/${source}/endpoint`;
  const endpoint = findClaim(visitor.claims, path);
  if (typeof endpoint !== "string" || !URL.canParse(endpoint)) throw sources(`unable to locate ${path} in claims`);
  return graphGroups(graphUrl(endpoint), visitor.accessToken).catch((error: unknown) => { throw noGroups(`${quote(claim)} claim not found in token: ${errorMessage(error)}`); });
}

/** Tokens still name the old service, which is gone. The new one has the same path below its version. */
function graphUrl(endpoint: string): string {
  const url = new URL(endpoint);
  if (url.hostname === "graph.windows.net") return `${OUTSIDE.graph}/v1.0${url.pathname}${url.search}`;
  return url.origin === "https://graph.microsoft.com" ? `${OUTSIDE.graph}${url.pathname}${url.search}` : endpoint;
}

async function graphGroups(url: string, token: string): Promise<unknown[]> {
  if (token === "") throw new Error("access token is empty. Cannot call Microsoft Graph API");
  const answer = await callRemote(url, { method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" }, body: '{"securityEnabledOnly": false}' });
  if (answer.status !== 200) throw new Error(`failed to get groups: ${answer.text.slice(0, 2000)}`);
  const list = parseAnswer(answer, "unabled to decode response: ")["value"] ?? [];
  return Array.isArray(list) ? list : [list];
}

function parseAnswer({ text: body }: RemoteAnswer, prefix = ""): Record<string, unknown> {
  let value: unknown;
  try {
    value = JSON.parse(body);
  } catch {
    throw new Error(prefix + jsonError(body));
  }
  if (!isObject(value)) throw new Error(`${prefix}answer is no JSON object`);
  return value;
}

// ---- Google Workspace -----------------------------------------------------------------------------------------------

interface ServiceAccount { readonly email: string; readonly key: KeyObject; readonly keyId: string; readonly tokenUrl: string }

const SCOPES = "https://www.googleapis.com/auth/admin.directory.group.readonly https://www.googleapis.com/auth/admin.directory.user.readonly";

/** Reads the key file of a service account: its content, its path or the path in the usual variable. */
async function serviceAccount(settings: Settings): Promise<ServiceAccount> {
  let content = text(settings, "gsuite_service_account");
  if (content === "") {
    const path = process.env["GOOGLE_APPLICATION_CREDENTIALS"];
    if (!path) throw new Error("failed to find application default credentials: google: could not find default credentials. See https://cloud.google.com/docs/authentication/external/set-up-adc for more information");
    content = await readFile(path, "utf8");
  } else if (!content.trimStart().startsWith("{")) content = await readFile(content, "utf8").catch(() => content);
  let account: unknown;
  try {
    account = JSON.parse(content);
  } catch {
    throw new Error(`error parsing service account JSON: ${jsonError(content)}`);
  }
  const of = (name: string): string => (isObject(account) && typeof account[name] === "string" ? account[name] : "");
  if (of("type") !== "service_account") throw new Error(`error parsing service account JSON: google: read JWT from JSON credentials: 'type' field is ${quote(of("type"))} (expected "service_account")`);
  try {
    return { email: of("client_email"), key: createPrivateKey(of("private_key")), keyId: of("private_key_id"), tokenUrl: of("token_uri") || "https://oauth2.googleapis.com/token" };
  } catch {
    throw new Error("the private key of the service account can't be read");
  }
}

async function googleToken(settings: Settings): Promise<string> {
  const { email, key, keyId, tokenUrl } = await serviceAccount(settings);
  const now = Math.floor(Date.now() / 1000);
  const admin = text(settings, "gsuite_admin_impersonate");
  const assertion = signJwt({ iss: email, scope: SCOPES, aud: tokenUrl, exp: now + 3600, iat: now, ...(admin ? { sub: admin } : {}) }, key, "RS256", { typ: "JWT", kid: keyId });
  const body = new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion }).toString();
  const answer = await callRemote(tokenUrl, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body });
  const token = answer.status === 200 ? parseAnswer(answer)["access_token"] : undefined;
  if (typeof token !== "string") throw new Error(`auth: cannot fetch token: ${answer.status}\nResponse: ${answer.text.slice(0, 2000)}`);
  return token;
}

async function askDirectory(path: string, token: string): Promise<Record<string, unknown>> {
  const answer = await callRemote(OUTSIDE.directory + path, { headers: { Authorization: `Bearer ${token}` } });
  if (answer.status === 200) return parseAnswer(answer);
  let problem: unknown;
  try {
    problem = parseAnswer(answer)["error"];
  } catch { /* No reason given. */ }
  if (!isObject(problem) || typeof problem["message"] !== "string") throw badRequest(`googleapi: got HTTP response code ${answer.status} with body: ${answer.text.slice(0, 2000)}`);
  const first: unknown = Array.isArray(problem["errors"]) ? problem["errors"][0] : undefined;
  const reason = isObject(first) && typeof first["reason"] === "string" ? `, ${first["reason"]}` : "";
  throw badRequest(`googleapi: Error ${answer.status}: ${problem["message"]}${reason}`);
}

/** Groups of a user and, down to a depth, the groups these are in. */
async function googleGroups(settings: Settings, userName: string): Promise<string[]> {
  const depth = Number(plainNumber(settings["groups_recurse_max_depth"]) ?? 0);
  const found = new Set<string>();
  try {
    const token = await googleToken(settings);
    let level = [userName];
    for (let i = 0; i <= depth && level.length > 0; i++) {
      const next: string[] = [];
      for (const member of level) {
        for (const group of await directGroups(member, text(settings, "domain"), token)) {
          if (found.has(group)) continue;
          found.add(group);
          next.push(group);
        }
      }
      level = next;
    }
  } catch (error) {
    throw noGroups(errorMessage(error));
  }
  return [...found];
}

async function directGroups(member: string, domain: string, token: string): Promise<string[]> {
  const out: string[] = [];
  let page = "";
  do {
    const query = new URLSearchParams({ alt: "json", ...(domain ? { domain } : {}), fields: "nextPageToken,groups(email)", ...(page ? { pageToken: page } : {}), prettyPrint: "false", userKey: member });
    const answer = await askDirectory(`/admin/directory/v1/groups?${query}`, token);
    const groups = Array.isArray(answer["groups"]) ? answer["groups"] : [];
    out.push(...groups.flatMap((group) => (isObject(group) && typeof group["email"] === "string" ? [group["email"]] : [])));
    const next = typeof answer["nextPageToken"] === "string" ? answer["nextPageToken"] : "";
    page = next === page ? "" : next;
  } while (page !== "");
  return out;
}
