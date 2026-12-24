import { parseDer, parsePem, readText } from "../../../crypto/asn1.ts";
import { OID, altNames, authorityKeyId, findExtension, isCa, parseCertificate, serialText, subjectKeyId, type GeneralName, type ParsedCertificate } from "../../../crypto/x509.ts";
import type { FieldData, FieldSpec } from "../../../logical/framework.ts";
import { badRequest, internalError } from "../../../util/errors.ts";
import { globListContains, globMatch } from "../../../util/glob.ts";
import { TOKEN_FIELDS, emptyTokenParams, readTokenParams, showTokenParams, type TokenParams } from "../../token-fields.ts";
import { ALIAS_METADATA, LEGACY_FIELDS, readLegacy, showLegacy, type LegacyNames } from "../common.ts";
import { allowsClientAuth } from "./chain.ts";
import { serialNumber } from "./crls.ts";

const LISTS = [
  "allowed_names", "allowed_common_names", "allowed_dns_sans", "allowed_email_sans", "allowed_uri_sans", "allowed_organizational_units", "allowed_organizations",
  "required_extensions", "allowed_metadata_extensions", "ocsp_servers_override",
] as const;
type ListName = (typeof LISTS)[number];

/** Which certificates may log in, and what they get. */
export interface Role {
  certificate: string;
  display_name: string;
  /** A list nobody has set is null. */
  lists: Record<ListName, string[] | null>;
  ocsp_enabled: boolean;
  ocsp_ca_certificates: string;
  ocsp_fail_open: boolean;
  ocsp_query_all_servers: boolean;
  ocsp_max_retries: number;
  /** Seconds. */
  ocsp_this_update_max_age: number;
  aliasMetadata: Record<string, string>;
  params: TokenParams;
  /** Old names of settings that reads show next to the new ones. */
  legacy: string[];
}

export const LEGACY: LegacyNames = { policies: "token_policies", ttl: "token_ttl", max_ttl: "token_max_ttl", period: "token_period", bound_cidrs: "token_bound_cidrs" };

const list = (description: string, more: Partial<FieldSpec> = {}): FieldSpec => ({ type: "comma-string-list", description, ...more });

export const ROLE_FIELDS: Record<string, FieldSpec> = {
  name: { type: "lowercase-string", description: "Name of the entry." },
  certificate: { type: "string", description: "PEM of the trusted certificate. Every certificate below an authority may log in, or only this one when it is no authority." },
  display_name: { type: "string", description: "Name shown for the tokens. The name of the entry by default." },
  allowed_names: list("Patterns for the common name, the DNS names or the email addresses. One of them has to match.", { deprecated: true }),
  allowed_common_names: list("Patterns for the common name."),
  allowed_dns_sans: list("Patterns for the DNS names."),
  allowed_email_sans: list("Patterns for the email addresses."),
  allowed_uri_sans: list("Patterns for the URIs."),
  allowed_organizational_units: list("Patterns for the organizational units."),
  allowed_organizations: list("Patterns for the organizations."),
  required_extensions: list("Extensions the certificate has to have, as 'oid:pattern' for text or 'hex:oid:pattern' for the bytes in hex."),
  allowed_metadata_extensions: list("Numbers of extensions whose text goes into the metadata of the token."),
  ocsp_enabled: { type: "bool", description: "Ask OCSP responders whether the certificate was revoked." },
  ocsp_ca_certificates: { type: "string", description: "PEM of certificates of OCSP responders to trust next to those the issuer has authorized." },
  ocsp_servers_override: list("Responders to ask instead of those named in the certificate."),
  ocsp_fail_open: { type: "bool", default: false, description: "Let certificates in when no responder can say anything about them." },
  ocsp_query_all_servers: { type: "bool", default: false, description: "Ask all responders, not only until one knows. All of them have to agree." },
  ocsp_this_update_max_age: { type: "duration", default: 0, description: "Oldest age of an answer. 0 means that it only has to be in force." },
  ocsp_max_retries: { type: "int", default: 4, description: "How often to try again when a responder does not answer." },
  ...LEGACY_FIELDS,
  lease: { type: "int", deprecated: true, description: "Use 'token_ttl' instead." },
  alias_metadata: ALIAS_METADATA,
  ...TOKEN_FIELDS,
};

export function newRole(): Role {
  return {
    certificate: "", display_name: "", lists: Object.fromEntries(LISTS.map((name) => [name, null])) as Role["lists"], ocsp_enabled: false, ocsp_ca_certificates: "", ocsp_fail_open: false,
    ocsp_query_all_servers: false, ocsp_max_retries: 4, ocsp_this_update_max_age: 0, aliasMetadata: {}, params: emptyTokenParams(), legacy: [],
  };
}

export function changeRole(role: Role, name: string, data: FieldData): void {
  for (const field of LISTS) if (data.has(field)) role.lists[field] = data.list(field);
  for (const field of ["ocsp_enabled", "ocsp_fail_open", "ocsp_query_all_servers"] as const) if (data.has(field)) role[field] = data.bool(field);
  for (const field of ["certificate", "display_name", "ocsp_ca_certificates"] as const) if (data.has(field)) role[field] = data.string(field);
  if (data.has("ocsp_this_update_max_age")) role.ocsp_this_update_max_age = data.number("ocsp_this_update_max_age");
  if (data.has("ocsp_max_retries")) role.ocsp_max_retries = data.number("ocsp_max_retries");
  if (role.ocsp_max_retries < 0) throw internalError("ocsp_max_retries can not be a negative number");
  role.aliasMetadata = data.pairs("alias_metadata");
  readTokenParams(data, role.params);
  role.legacy = readLegacy(data, LEGACY, role.params, role.legacy);
  if (data.has("lease") && !data.has("ttl") && !data.has("token_ttl")) {
    role.params.token_ttl = data.number("lease");
    role.legacy = [...new Set([...role.legacy, "ttl"])];
  }
  if (role.display_name === "") role.display_name = name;
  const [first] = certificatesOf(role.certificate);
  if (!first) throw badRequest("failed to parse certificate");
  if (!isCa(first) && !allowsClientAuth(first)) throw badRequest("nonCA certificates should have TLS client authentication set as an extended key usage");
}

export function showRole(role: Role): Record<string, unknown> {
  const { certificate, display_name, lists, ocsp_enabled, ocsp_ca_certificates, ocsp_fail_open, ocsp_query_all_servers, ocsp_max_retries, ocsp_this_update_max_age, aliasMetadata, params, legacy } = role;
  return {
    certificate, display_name, ...lists, ocsp_enabled, ocsp_ca_certificates, ocsp_fail_open, ocsp_query_all_servers, ocsp_max_retries, ocsp_this_update_max_age, alias_metadata: aliasMetadata,
    ...showLegacy(LEGACY, params, legacy), ...showTokenParams(params),
  };
}

const parsed = new Map<string, readonly ParsedCertificate[]>();

/** The certificates in a PEM text. Blocks that hold something else do not count. */
export function certificatesOf(pem: string): readonly ParsedCertificate[] {
  let found = parsed.get(pem);
  if (!found) {
    found = parsePem(pem).flatMap((block) => {
      try {
        return block.label === "CERTIFICATE" ? [parseCertificate(block.der)] : [];
      } catch {
        return [];
      }
    });
    if (parsed.size >= 1000) parsed.clear();
    parsed.set(pem, found);
  }
  return found;
}

/** What roles look at in a client certificate. */
export interface Client {
  readonly certificate: ParsedCertificate;
  readonly names: readonly GeneralName[];
}

export function describeClient(certificate: ParsedCertificate): Client {
  return { certificate, names: altNames(certificate) };
}

/** The last one counts when there are several. */
export const commonName = ({ certificate }: Client): string => certificate.subject.findLast(([type]) => type === OID.commonName)?.[1] ?? "";

/** Whether the names and extensions of a certificate satisfy a role. */
export function satisfies(role: Role, client: Client): boolean {
  const { lists } = role;
  const cn = commonName(client);
  const alternative = (type: "dns" | "email" | "uri"): string[] => client.names.flatMap((name) => (name.type === type ? [name.value] : []));
  const inSubject = (id: string): string[] => client.certificate.subject.flatMap(([type, value]) => (type === id ? [value] : []));
  const one = (patterns: readonly string[] | null, values: readonly string[]): boolean => !patterns || patterns.length === 0 || values.some((value) => globListContains(patterns, value));
  return one(lists.allowed_names, [cn, ...alternative("dns"), ...alternative("email")]) && one(lists.allowed_common_names, [cn])
    && one(lists.allowed_dns_sans, alternative("dns")) && one(lists.allowed_email_sans, alternative("email")) && one(lists.allowed_uri_sans, alternative("uri"))
    && one(lists.allowed_organizational_units, inSubject(OID.organizationalUnit)) && one(lists.allowed_organizations, inSubject(OID.organization))
    && (lists.required_extensions ?? []).every((wanted) => hasExtension(client.certificate, wanted));
}

function hasExtension(certificate: ParsedCertificate, wanted: string): boolean {
  const hex = wanted.startsWith("hex:");
  const rest = hex ? wanted.slice(4) : wanted;
  const colon = rest.indexOf(":");
  const found = colon < 0 ? undefined : findExtension(certificate, rest.slice(0, colon));
  if (!found) return false;
  const pattern = rest.slice(colon + 1);
  return hex ? globMatch(pattern.toLowerCase(), found.value.toString("hex")) : globMatch(pattern, extensionText(found.value));
}

const TEXT_TAGS = new Set([0x0c, 0x12, 0x13, 0x14, 0x16, 0x1a, 0x1b, 0x1e]);

/** Text of an extension that holds a string, or "". */
function extensionText(value: Buffer): string {
  try {
    const node = parseDer(value);
    return TEXT_TAGS.has(node.tag) ? readText(node) : "";
  } catch {
    return "";
  }
}

/** Metadata that says which certificate a token was made for. */
export function clientMetadata(client: Client): Record<string, string> {
  const { certificate } = client;
  const id = (bytes: Buffer | undefined): string => (bytes ? serialText(bytes) : "");
  return { common_name: commonName(client), serial_number: serialNumber(certificate), subject_key_id: id(subjectKeyId(certificate)), authority_key_id: id(authorityKeyId(certificate)) };
}

export function extensionMetadata(role: Role, { certificate }: Client): Record<string, string> {
  return Object.fromEntries((role.lists.allowed_metadata_extensions ?? []).flatMap((id) => {
    const found = findExtension(certificate, id);
    return found ? [[id.replaceAll(".", "-"), extensionText(found.value)]] : [];
  }));
}
