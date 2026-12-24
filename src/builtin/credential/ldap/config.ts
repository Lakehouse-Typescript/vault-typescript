import { X509Certificate, createPrivateKey } from "node:crypto";
import type { SecureVersion } from "node:tls";
import { parsePem, toPem, type PemBlock } from "../../../crypto/asn1.ts";
import type { FieldData, FieldSpec } from "../../../logical/framework.ts";
import { badRequest, internalError } from "../../../util/errors.ts";
import type { LdapDeref, LdapOptions } from "../../../util/ldap-client.ts";
import { TOKEN_FIELDS, emptyTokenParams, readTokenParams, showTokenParams, type TokenParams } from "../../token-fields.ts";
import { NO_ROTATION, rotationProblem, wantsRotation } from "../../rotation.ts";
import { ALIAS_METADATA } from "../common.ts";
import { quote } from "../../../util/quote.ts";

/** Settings of the directory as they are stored, under the names clients use. */
export interface LdapConfig {
  url: string;
  userdn: string;
  binddn: string;
  bindpass: string;
  /** Password of a rotation that has not been confirmed yet. */
  next_bindpass?: string;
  userattr: string;
  userfilter: string;
  upndomain: string;
  groupdn: string;
  groupfilter: string;
  groupattr: string;
  discoverdn: boolean;
  anonymous_group_search: boolean;
  use_token_groups: boolean;
  use_pre111_group_cn_behavior: boolean;
  enable_samaccountname_login: boolean;
  username_as_alias: boolean;
  case_sensitive_names: boolean;
  deny_null_bind: boolean;
  dereference_aliases: string;
  max_page_size: number;
  starttls: boolean;
  insecure_tls: boolean;
  tls_min_version: string;
  tls_max_version: string;
  certificate: string;
  client_tls_cert: string;
  client_tls_key: string;
  connection_timeout: number;
  request_timeout: number;
  schema: string;
  password_policy: string;
  rotation_url: string;
  rotation_policy: string;
  rotation_schedule: string;
  rotation_window: number;
  rotation_period: number;
  disable_automated_rotation: boolean;
  alias_metadata: Record<string, string>;
  token: TokenParams;
}

type Setting = Exclude<keyof LdapConfig, "token" | "next_bindpass">;

const DEFAULT_GROUP_FILTER = "(|(memberUid={{.Username}})(member={{.UserDN}})(uniqueMember={{.UserDN}}))";
const DEFAULT_USER_FILTER = "({{.UserAttr}}={{.Username}})";
const TLS_VERSIONS: Readonly<Record<string, SecureVersion>> = { tls10: "TLSv1", tls11: "TLSv1.1", tls12: "TLSv1.2", tls13: "TLSv1.3" };
/** Settings a read leaves out. */
const SECRET: ReadonlySet<string> = new Set(["bindpass", "client_tls_cert", "client_tls_key"]);

const SETTINGS: Readonly<Record<Setting, FieldSpec>> = {
  url: { type: "string", default: "ldap://127.0.0.1", description: "Servers to connect to, separated by commas and tried in this order." },
  userdn: { type: "string", description: "Where to look for users." },
  binddn: { type: "string", description: "Name to log in with for searches." },
  bindpass: { type: "string", description: "Password that goes with 'binddn'." },
  userattr: { type: "string", default: "cn", description: "Attribute that holds the name of a user." },
  userfilter: { type: "string", default: DEFAULT_USER_FILTER, description: "Filter that finds a user, with {{.UserAttr}} and {{.Username}}." },
  upndomain: { type: "string", description: "Domain of the names in Active Directory. Users log in as name@domain." },
  groupdn: { type: "string", description: "Where to look for groups. Groups are not looked up without it." },
  groupfilter: { type: "string", default: DEFAULT_GROUP_FILTER, description: "Filter that finds the groups of a user, with {{.UserDN}} and {{.Username}}." },
  groupattr: { type: "string", default: "cn", description: "Attribute that names the groups in what the filter finds." },
  discoverdn: { type: "bool", description: "Find users with an anonymous search." },
  anonymous_group_search: { type: "bool", default: false, description: "Find groups with an anonymous search." },
  use_token_groups: { type: "bool", default: false, description: "Take the groups from the tokenGroups attribute of Active Directory, which has nested ones." },
  use_pre111_group_cn_behavior: { type: "bool", description: "Take the common name out of a group name only when it is written 'CN' in capitals." },
  enable_samaccountname_login: { type: "bool", default: false, description: "Find users by sAMAccountName, too, when 'upndomain' is set." },
  username_as_alias: { type: "bool", default: false, description: "Name the entity alias after the name typed in, not after the attribute in the directory." },
  case_sensitive_names: { type: "bool", description: "Tell upper and lower case apart in the names of users and groups here." },
  deny_null_bind: { type: "bool", default: true, deprecated: true, description: "Has no effect: logins without a password are always refused." },
  dereference_aliases: { type: "string", default: "never", allowed: ["never", "finding", "searching", "always"], description: "When searches follow alias entries." },
  max_page_size: { type: "int", default: 0, description: "Ask for search results in pages of this size. 0 asks for everything at once." },
  starttls: { type: "bool", description: "Switch plain connections to TLS." },
  insecure_tls: { type: "bool", description: "Accept any certificate of the server. Not safe." },
  tls_min_version: { type: "string", default: "tls12", allowed: Object.keys(TLS_VERSIONS), description: "Lowest TLS version to use." },
  tls_max_version: { type: "string", default: "tls12", allowed: Object.keys(TLS_VERSIONS), description: "Highest TLS version to use." },
  certificate: { type: "string", description: "Certificates to trust for the server, as PEM." },
  client_tls_cert: { type: "string", description: "Certificate to show to the server, as PEM." },
  client_tls_key: { type: "string", description: "Key of 'client_tls_cert', as PEM." },
  connection_timeout: { type: "duration", default: "30s", description: "How long to wait for a connection before the next server is tried." },
  request_timeout: { type: "duration", default: "90s", description: "How long to wait for an answer." },
  schema: { type: "string", default: "openldap", description: "How the directory keeps passwords: 'openldap' or 'ad'." },
  password_policy: { type: "string", description: "Password policy for rotated passwords." },
  rotation_url: { type: "string", default: "", description: "Server for password rotation when it is not the one in 'url'." },
  rotation_policy: { type: "string", description: "Kept but not used." },
  rotation_schedule: { type: "string", description: "Schedule of automatic rotation, which this edition does not have." },
  rotation_window: { type: "duration", description: "Time in which a scheduled rotation may start." },
  rotation_period: { type: "duration", description: "Time between automatic rotations, which this edition does not have." },
  disable_automated_rotation: { type: "bool", description: "Turns automatic rotation off." },
  alias_metadata: ALIAS_METADATA,
};

export const CONFIG_FIELDS: Readonly<Record<string, FieldSpec>> = { ...SETTINGS, ...TOKEN_FIELDS };

/** The settings after a write: what was sent, over what was there or the defaults. */
export function readConfig(data: FieldData, before: LdapConfig | undefined, defaults: FieldData): LdapConfig {
  const values = Object.keys(SETTINGS).map((name) => [name, data.has(name) || !before || name === "alias_metadata" ? data.any(name) : before[name as Setting]] as const);
  // The times belong together: naming one of them sets all.
  const times = ["rotation_schedule", "rotation_period", "rotation_window"] as const;
  const timed = times.some((name) => data.has(name)) ? Object.fromEntries(times.map((name) => [name, data.any(name)])) : {};
  const config = { ...Object.fromEntries(values), ...timed, token: structuredClone(before?.token ?? emptyTokenParams()) } as LdapConfig;
  config.url = config.url.toLowerCase();
  config.userattr = config.userattr.toLowerCase();
  config.schema = (config.schema || defaults.string("schema")).trim().toLowerCase();
  if (before?.next_bindpass !== undefined && !data.has("bindpass") && !data.has("binddn")) config.next_bindpass = before.next_bindpass;
  checkTls(config);
  checkFilter("userfilter", config.userfilter);
  checkFilter("groupfilter", config.groupfilter);
  readTokenParams(data, config.token);
  checkRotation(config);
  return config;
}

export function showConfig(config: LdapConfig): Record<string, unknown> {
  const names = (Object.keys(SETTINGS) as Setting[]).filter((name) => !SECRET.has(name));
  return { ...Object.fromEntries(names.map((name) => [name, config[name]])), ...showTokenParams(config.token) };
}

export function configWarnings(config: LdapConfig): string[] {
  const { userfilter, userattr } = config;
  if (!userfilter || userfilter.includes("{{.UserAttr}}") || userfilter.includes(userattr)) return [];
  return ["userfilter configured does not consider userattr and may result in colliding entity aliases on logins"];
}

function checkTls(config: LdapConfig): void {
  if (config.certificate) {
    const blocks = parsePem(config.certificate).filter((block) => block.label === "CERTIFICATE");
    if (blocks.length === 0) throw badRequest("failed to parse server tls cert: failed to decode PEM block in the certificate");
    if (!certificateOf(blocks[0]!.der)) throw badRequest("failed to parse server tls cert: failed to parse certificate x509: malformed certificate");
  }
  if (Boolean(config.client_tls_cert) !== Boolean(config.client_tls_key)) throw badRequest("both client_tls_cert and client_tls_key must be set");
  const problem = config.client_tls_cert ? pairProblem(config.client_tls_cert, config.client_tls_key) : undefined;
  if (problem) throw badRequest(`failed to parse client X509 key pair: ${problem}`);
  const versions = Object.keys(TLS_VERSIONS);
  if (!versions.includes(config.tls_min_version)) throw badRequest("invalid 'tls_min_version'");
  if (!versions.includes(config.tls_max_version)) throw badRequest("invalid 'tls_max_version'");
  if (versions.indexOf(config.tls_max_version) < versions.indexOf(config.tls_min_version)) throw badRequest("'tls_max_version' must be greater than or equal to 'tls_min_version'");
}

/** The usable certificates of a bundle, as one that can't be read would spoil the connection. */
function authorities(bundle: string): string | undefined {
  const usable = parsePem(bundle).filter((block) => block.label === "CERTIFICATE" && certificateOf(block.der));
  return usable.length > 0 ? usable.map((block) => toPem(block.label, block.der)).join("") : undefined;
}

function certificateOf(source: Buffer | string): X509Certificate | undefined {
  try {
    return new X509Certificate(source);
  } catch {
    return undefined;
  }
}

/** Why a certificate and a key are no pair. */
function pairProblem(certificateText: string, keyText: string): string | undefined {
  const [certificates, keys] = [parsePem(certificateText), parsePem(keyText)];
  const isKey = (block: PemBlock): boolean => block.label.endsWith("PRIVATE KEY");
  const leaf = certificates.find((block) => block.label === "CERTIFICATE");
  if (!leaf) return certificates.some(isKey) ? "tls: failed to find certificate PEM data in certificate input, but did find a private key; PEM inputs may have been switched" : "tls: failed to find any PEM data in certificate input";
  const key = keys.find(isKey);
  if (!key) return keys.some((block) => block.label === "CERTIFICATE") ? "tls: found a certificate rather than a key in the PEM for the private key" : "tls: failed to find any PEM data in key input";
  const certificate = certificateOf(leaf.der);
  if (!certificate) return "x509: malformed certificate";
  try {
    const secret = createPrivateKey(toPem(key.label, key.der));
    if (secret.asymmetricKeyType !== certificate.publicKey.asymmetricKeyType) return "tls: private key type does not match public key type";
    return certificate.checkPrivateKey(secret) ? undefined : "tls: private key does not match public key";
  } catch {
    return "tls: failed to parse private key";
  }
}

function checkRotation(config: LdapConfig): void {
  const problem = rotationProblem(config);
  if (problem !== undefined) throw internalError(problem);
  if (wantsRotation(config)) throw badRequest(NO_ROTATION);
}

// ---- Filters ----------------------------------------------------------------------------------------------------

/** Splits a template into text at even places and expressions at odd ones. */
function splitTemplate(template: string): string[] {
  const out: string[] = [];
  let at = 0;
  for (;;) {
    const start = template.indexOf("{{", at);
    if (start < 0) return [...out, template.slice(at)];
    const end = template.indexOf("}}", start);
    if (end < 0) throw new Error("unclosed action");
    out.push(template.slice(at, start), template.slice(start + 2, end).trim());
    at = end + 2;
  }
}

function checkFilter(name: string, template: string): void {
  try {
    const wrong = splitTemplate(template).find((part, index) => index % 2 === 1 && !/^\.[A-Za-z]\w*$/.test(part));
    if (wrong !== undefined) throw new Error(`only fields such as {{.Username}} are supported, not ${quote(wrong)}`);
  } catch (error) {
    throw badRequest(`invalid ${name}: ${error instanceof Error ? error.message : "syntax error"}`);
  }
}

/** Fills a filter template in. The values have to be escaped already. */
export function fillFilter(template: string, values: Readonly<Record<string, string>>): string {
  return splitTemplate(template).map((part, index) => {
    if (index % 2 === 0) return part;
    const name = part.slice(1);
    if (!Object.hasOwn(values, name)) throw new Error(`the filter uses the unknown field ${quote(name)}`);
    return values[name]!;
  }).join("");
}

export const userFilter = (config: LdapConfig): string => config.userfilter || DEFAULT_USER_FILTER;
export const groupFilter = (config: LdapConfig): string => config.groupfilter || DEFAULT_GROUP_FILTER;

// ---- Connection settings ----------------------------------------------------------------------------------------

export function dereference(config: LdapConfig): LdapDeref {
  const mode = config.dereference_aliases;
  return mode === "finding" || mode === "searching" || mode === "always" ? mode : "never";
}

export function connectOptions(config: LdapConfig, url: string): LdapOptions {
  return {
    url, startTls: config.starttls,
    connectTimeout: (config.connection_timeout || 30) * 1000,
    requestTimeout: (config.request_timeout || 90) * 1000,
    tls: {
      ca: authorities(config.certificate), cert: config.client_tls_cert || undefined, key: config.client_tls_key || undefined,
      minVersion: TLS_VERSIONS[config.tls_min_version]!, maxVersion: TLS_VERSIONS[config.tls_max_version]!, insecure: config.insecure_tls,
    },
  };
}
