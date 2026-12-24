/** Which names a role lets into a certificate. */
import { isIP } from "node:net";
import { domainToASCII } from "node:url";
import { renderTemplate, type TemplateIdentity } from "../../../core/policy.ts";
import type { GeneralName } from "../../../crypto/x509.ts";
import { badRequest, errorMessage } from "../../../util/errors.ts";
import { globListContains, globMatch } from "../../../util/glob.ts";
import type { Role } from "./roles.ts";
import { readUri } from "./uri.ts";
import { quote } from "../../../util/quote.ts";

/** What a role needs to know about the one who asks. */
export interface Caller {
  readonly displayName: string;
  readonly identity: TemplateIdentity | undefined;
}

const LABEL = /^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/;

/** Whether every label is one of a host name. Wildcards and a dot at the end are fine. */
export function isHostName(name: string, wildcards = true): boolean {
  if (name.length > 255) return false;
  const labels = (name.endsWith(".") ? name.slice(0, -1) : name).split(".");
  const first = labels[0]!;
  if (wildcards && first.includes("*") && labels.length > 1) {
    // One star, alone or as part of the first label.
    const [before = "", after = "", ...more] = first.split("*");
    if (more.length > 0 || (before !== "" && !/^[A-Za-z0-9][A-Za-z0-9-]*$/.test(before)) || (after !== "" && !/^[A-Za-z0-9-]*[A-Za-z0-9]$/.test(after))) return false;
    labels.shift();
  }
  return labels.every((label) => LABEL.test(label));
}

/** The form for DNS. Only names with other letters are changed, unless a star stands right next to such a letter. */
export function asciiName(name: string): string {
  const bare = name.endsWith(".") ? name.slice(0, -1) : name;
  if (name !== "" && bare.split(".").includes("")) throw badRequest(`idna: invalid label ${quote(bare)}`);
  const long = name.split(".").find((label) => label.length > 63);
  if (long !== undefined) throw badRequest(`idna: invalid label ${quote(long)}`);
  if (/^[\x00-\x7f]*$/.test(name) || name.split(".").some((label) => label.includes("*") && /[^\x00-\x7f]/.test(label))) return name;
  return domainToASCII(name) || name;
}

/** The names of this machine, with wildcards right below them, and everything below when the role allows subdomains. */
function isLocal(role: Role, host: string): boolean {
  return ["localhost", "localdomain"].some((local) => host === local || (host.includes("*") && host.slice(host.indexOf(".") + 1) === local) || (role.allow_subdomains && host.endsWith(`.${local}`)));
}

/** Whether the role allows one DNS name or email address. */
export function nameAllowed(role: Role, caller: Caller, given: string): boolean {
  const at = given.indexOf("@");
  if (at >= 0 && given.indexOf("@", at + 1) >= 0) return false;
  const isMail = at >= 0;
  let host = given.slice(at + 1);
  let ascii: string | undefined;
  try {
    ascii = asciiName(host);
  } catch {
    // Too long or with an empty part: no host name.
  }
  if (isMail) {
    if (host.includes("*")) return false;
    if (role.enforce_hostnames && host !== "" && !(ascii !== undefined && isHostName(ascii))) return false;
  } else {
    if (ascii === undefined) return false;
    host = ascii;
    if (host.includes("*") && (!role.allow_wildcard_certificates || !isWildcard(host))) return false;
    // A star without a dot is no host name, and still passes here.
    if (role.enforce_hostnames && !(host.includes("*") && !host.includes(".")) && !isHostName(host)) return false;
  }
  if (role.allow_any_name) return true;
  if (role.allow_localhost && isLocal(role, host)) return true;
  if (role.allow_token_displayname && caller.displayName !== "") {
    if (given === caller.displayName) return true;
    if (role.allow_subdomains && (host.endsWith(`.${caller.displayName}`) || (isMail && host === caller.displayName))) return true;
  }
  return role.allowed_domains.some((entry) => entry !== "" && domainAllows(role, caller, entry, { given, host, isMail }));
}

/** One star, and that in the first label. */
function isWildcard(host: string): boolean {
  return host.split(".")[0]!.includes("*") && host.indexOf("*") === host.lastIndexOf("*");
}

function domainAllows(role: Role, caller: Caller, entry: string, name: { given: string; host: string; isMail: boolean }): boolean {
  let domain = entry;
  if (role.allowed_domains_template && entry.includes("{{")) {
    const filled = renderTemplate(entry, caller.identity);
    if (filled === undefined) return false;
    domain = filled;
  }
  const same = (a: string, b: string): boolean => a.toLowerCase() === b.toLowerCase();
  if (role.allow_bare_domains && (same(name.given, domain) || (name.isMail && same(name.host, domain)))) return true;
  if (role.allow_subdomains && name.host.endsWith(`.${domain}`)) return true;
  return role.allow_glob_domains && domain.includes("*") && globMatch(domain.toLowerCase(), name.given.toLowerCase());
}

/** The names of a request in the order of the certificate, checked against the role. */
export interface RequestedNames {
  commonName: string;
  dns: string[];
  emails: string[];
  ips: string[];
  uris: string[];
  others: OtherName[];
}

/** The same as they were sent: addresses, URIs and other names are still texts. Names out of a request come ready. */
export interface SentNames extends Omit<RequestedNames, "others"> {
  others: readonly OtherName[];
  otherTexts: readonly string[];
}

export interface OtherName {
  readonly oid: string;
  readonly value: string;
}

/** Checks the common name of a request against the validations of the role. */
export function checkCommonName(role: Role, caller: Caller, name: string): void {
  if (name === "") return;
  const refuse = (): Error => badRequest(`common name ${name} not allowed by this role`);
  if (role.cn_validations.includes("disabled")) return;
  const isMail = name.includes("@");
  const fits = (isMail && role.cn_validations.includes("email")) || (!isMail && role.cn_validations.includes("hostname"));
  if (!fits || !nameAllowed(role, caller, name)) throw refuse();
}

/** Checks the alternative names one kind after the other: first whether the role allows them, then their form. */
export function checkNames(role: Role, caller: Caller, names: SentNames): RequestedNames {
  for (const name of names.dns) if (!nameAllowed(role, caller, name)) throw badRequest(`subject alternate name ${name} not allowed by this role`);
  for (const name of names.emails) if (!nameAllowed(role, caller, name)) throw badRequest(`email address ${name} not allowed by this role`);
  const others = [...names.others, ...otherNames(names.otherTexts)];
  for (const other of others) {
    const patterns = role.allowed_other_sans.includes("*") ? ["*"] : otherPatterns(role).get(other.oid);
    if (!patterns) throw badRequest(`other SAN OID ${other.oid} not allowed by this role`);
    if (!globListContains(patterns, other.value)) throw badRequest(`other SAN ${other.value} not allowed for OID ${other.oid} by this role`);
  }
  if (names.ips.length > 0 && !role.allow_ip_sans) throw badRequest(`IP Subject Alternative Names are not allowed in this role, but was provided [${names.ips.join(" ")}]`);
  const ips = checkIps(names.ips);
  checkUris(role, caller, names.uris);
  return { commonName: names.commonName, dns: names.dns, emails: names.emails, ips, uris: readUris(names.uris), others };
}

/** Authorities may have any email address, but none with a star. */
const FOR_AUTHORITIES = { allow_any_name: true, allow_wildcard_certificates: false, enforce_hostnames: false } as Role;
const NOBODY: Caller = { displayName: "", identity: undefined };

/** Gives the names of an authority their form. */
export function readNames(names: SentNames): RequestedNames {
  for (const name of names.emails) if (!nameAllowed(FOR_AUTHORITIES, NOBODY, name)) throw badRequest(`email address ${name} not allowed by this role`);
  const others = [...names.others, ...otherNames(names.otherTexts)];
  return { commonName: names.commonName, dns: names.dns, emails: names.emails, ips: checkIps(names.ips), uris: readUris(names.uris), others };
}

function readUris(texts: readonly string[]): string[] {
  return texts.map((given) => {
    const uri = readUri(given);
    if (uri === undefined) throw badRequest(`the provided URI Subject Alternative Name ${quote(given)} is not a valid URI`);
    return uri;
  });
}

function otherNames(texts: readonly string[]): OtherName[] {
  try {
    return parseOtherNames(texts);
  } catch (error) {
    throw badRequest(`could not parse requested other SAN: ${errorMessage(error)}`);
  }
}

function checkUris(role: Role, caller: Caller, uris: readonly string[]): void {
  if (uris.length === 0) return;
  if (role.allowed_uri_sans.length === 0) throw badRequest("URI Subject Alternative Names are not allowed in this role, but were provided via the API");
  const patterns = role.allowed_uri_sans.map((entry) => (role.allowed_uri_sans_template && entry.includes("{{") ? renderTemplate(entry, caller.identity) : entry)).filter((entry) => entry !== undefined);
  if (uris.some((uri) => !globListContains(patterns, uri))) throw badRequest("URI Subject Alternative Names were provided via the API which are not valid for this role");
}

function otherPatterns(role: Role): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const { oid, value } of parseOtherNames(role.allowed_other_sans)) out.set(oid, [...(out.get(oid) ?? []), value]);
  return out;
}

/** Reads names given as <oid>;UTF8:<text>. */
export function parseOtherNames(texts: readonly string[]): OtherName[] {
  return texts.map((text) => {
    const semicolon = text.indexOf(";");
    if (semicolon < 0 || text.indexOf(";", semicolon + 1) >= 0) throw badRequest(`expected a semicolon in other SAN ${quote(text)}`);
    const oid = text.slice(0, semicolon);
    const rest = text.slice(semicolon + 1);
    const colon = rest.indexOf(":");
    if (colon < 0) throw badRequest(`expected a colon in other SAN ${quote(text)}`);
    if (!/^utf-?8$/i.test(rest.slice(0, colon))) throw badRequest(`only utf8 other SANs are supported; found non-supported type in other SAN ${quote(text)}`);
    return { oid, value: rest.slice(colon + 1) };
  });
}

/** Splits "alt_names" into DNS names and email addresses. */
export function splitAltNames(text: string): { dns: string[]; emails: string[] } {
  const out = { dns: [] as string[], emails: [] as string[] };
  for (const name of text.split(",").map((part) => part.trim())) {
    if (name === "") continue;
    if (name.includes("@")) out.emails.push(name);
    else {
      const ascii = asciiName(name);
      if (!isHostName(ascii)) throw badRequest(`subject alternate name ${name} is not a valid DNS name and cannot be included as a SAN`);
      out.dns.push(ascii);
    }
  }
  return out;
}

/** The place of a common name among the alternative names, when it is one. */
export function commonNameAsAltName(name: string): GeneralName | undefined {
  if (name === "") return undefined;
  if (name.includes("@")) return { type: "email", value: name };
  const ascii = asciiName(name);
  return isHostName(ascii) ? { type: "dns", value: ascii } : undefined;
}

function checkIps(ips: readonly string[]): string[] {
  return ips.map((ip) => {
    if (isIP(ip) === 0) throw badRequest(`the value ${quote(ip)} is not a valid IP address`);
    return ip;
  });
}

/** Distinct values, sorted. */
export function tidyList(values: readonly string[]): string[] {
  return [...new Set(values)].sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
}
