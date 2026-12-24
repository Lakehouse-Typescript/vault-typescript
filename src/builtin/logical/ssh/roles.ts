import { isIPv4 } from "node:net";
import type { FieldData, FieldSpec } from "../../../logical/framework.ts";
import { badRequest, internalError } from "../../../util/errors.ts";
import { isObject, isRawNumber } from "../../../util/json.ts";
import { quote } from "../../../util/quote.ts";

export interface OtpRole {
  key_type: "otp";
  default_user: string;
  cidr_list: string;
  exclude_cidr_list: string;
  port: number;
  allowed_users: string;
}

export interface CaRole {
  key_type: "ca";
  algorithm_signer: string;
  allow_bare_domains: boolean;
  allow_empty_principals: boolean;
  allow_host_certificates: boolean;
  allow_subdomains: boolean;
  allow_user_certificates: boolean;
  allow_user_key_ids: boolean;
  allowed_critical_options: string;
  allowed_domains: string;
  allowed_domains_template: boolean;
  allowed_extensions: string;
  /** Sizes by kind of key. Null means that no size is right. */
  allowed_user_key_lengths: Record<string, number[] | null>;
  allowed_users: string;
  allowed_users_template: boolean;
  default_critical_options: Record<string, string>;
  default_extensions: Record<string, string>;
  default_extensions_template: boolean;
  default_user: string;
  default_user_template: boolean;
  key_id_format: string;
  max_ttl: number;
  not_before_duration: number;
  ttl: number;
}

export type SshRole = OtpRole | CaRole;

export const ROLE_FIELDS: Readonly<Record<string, FieldSpec>> = {
  role: { type: "string" },
  key_type: { type: "string", description: "Kind of credential: otp or ca." },
  default_user: { type: "string", description: "User name when the request has none." },
  default_user_template: { type: "bool", description: "Fill in {{identity...}} in default_user." },
  cidr_list: { type: "string", description: "Networks of the hosts an OTP role is for, separated by commas." },
  exclude_cidr_list: { type: "string", description: "Networks an OTP role is not for, separated by commas." },
  port: { type: "int", description: "Port the client should connect to. Only passed on." },
  allowed_users: { type: "string", description: "User names that may be asked for, separated by commas. * allows all." },
  allowed_users_template: { type: "bool", description: "Fill in {{identity...}} in allowed_users." },
  allowed_domains: { type: "string", description: "Domains for host certificates, separated by commas. * allows all." },
  allowed_domains_template: { type: "bool", description: "Fill in {{identity...}} in allowed_domains." },
  ttl: { type: "duration", description: "Usual lifetime of a certificate." },
  max_ttl: { type: "duration", description: "Longest lifetime of a certificate." },
  allowed_critical_options: { type: "string", description: "Critical options a request may set. Empty allows all." },
  allowed_extensions: { type: "string", description: "Extensions a request may set. * allows all." },
  default_critical_options: { type: "map", description: "Critical options when the request has none." },
  default_extensions: { type: "map", description: "Extensions when the request has none." },
  default_extensions_template: { type: "bool", description: "Fill in {{identity...}} in default_extensions." },
  allow_user_certificates: { type: "bool", description: "Sign certificates for users." },
  allow_host_certificates: { type: "bool", description: "Sign certificates for hosts." },
  allow_bare_domains: { type: "bool", description: "Host certificates may be for the allowed domains themselves." },
  allow_subdomains: { type: "bool", description: "Host certificates may be for names below the allowed domains." },
  allow_user_key_ids: { type: "bool", description: "A request may choose the key id." },
  key_id_format: { type: "string", description: "Key id with {{token_display_name}}, {{role_name}} and {{public_key_hash}} filled in." },
  allowed_user_key_lengths: { type: "map", description: "Kinds of keys and their sizes that may be signed." },
  algorithm_signer: { type: "string", allowed: ["", "default", "ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"], description: "Signature algorithm for an RSA authority." },
  not_before_duration: { type: "duration", default: 30, description: "How far the start of a certificate lies in the past." },
  allow_empty_principals: { type: "bool", description: "Sign certificates that are good for every name. Best left off." },
};

const ALGORITHMS = new Set(["", "default", "ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"]);

/** Splits a list, trims the parts and leaves out empty ones. */
export function splitList(text: string): string[] {
  return text.split(",").map((part) => part.trim()).filter((part) => part !== "");
}

export function splitCidr(text: string): { address: string; bits: number } | undefined {
  const match = /^([^/]+)\/(\d{1,3})$/.exec(text);
  if (!match) return undefined;
  return { address: match[1]!, bits: Number(match[2]) };
}

function checkCidrs(text: string, field: string): void {
  for (const item of text.split(",").map((part) => part.trim())) {
    const cidr = splitCidr(item);
    if (!cidr || !isCidr(cidr)) throw internalError(`failed to validate ${field}: invalid CIDR address: ${item}`);
  }
}

function isCidr({ address, bits }: { address: string; bits: number }): boolean {
  if (isIPv4(address)) return bits <= 32;
  return address.includes(":") && URL.canParse(`http://[${address}]/`) && bits <= 128;
}

/** Options as text. Numbers and booleans are fine too, as other clients may send them. */
export function optionMap(input: Record<string, unknown>): Record<string, string> {
  return Object.fromEntries(Object.entries(input).map(([key, value]) => [key, typeof value === "string" ? value : goText(value)]));
}

/** How a value prints in the text form that role options are kept in. */
function goText(value: unknown): string {
  if (value === null || value === undefined) return "<nil>";
  if (isRawNumber(value)) return value.rawJSON;
  if (Array.isArray(value)) return `[${value.map(goText).join(" ")}]`;
  if (isObject(value)) return `map[${Object.keys(value).sort().map((key) => `${key}:${goText(value[key])}`).join(" ")}]`;
  return String(value);
}

function sizes(value: unknown): number[] | null {
  if (value === null) return null;
  const one = (item: unknown): number => {
    if (typeof item === "boolean") return item ? 1 : 0;
    const text = isRawNumber(item) ? item.rawJSON : typeof item === "number" || typeof item === "string" ? String(item).trim() : undefined;
    if (text === undefined) throw badRequest("error processing allowed_user_key_lengths: could not parse value from input");
    if (!/^[+-]?\d+$/.test(text)) throw badRequest(`error processing allowed_user_key_lengths: strconv.ParseInt: parsing ${quote(text)}: invalid syntax`);
    return Number(text);
  };
  const list = Array.isArray(value) ? value : typeof value === "string" ? value.split(",") : [value];
  return list.length === 0 ? null : list.map(one);
}

function caRole(data: FieldData): CaRole {
  const role: CaRole = {
    key_type: "ca",
    algorithm_signer: data.string("algorithm_signer"),
    allow_bare_domains: data.bool("allow_bare_domains"),
    allow_empty_principals: data.bool("allow_empty_principals"),
    allow_host_certificates: data.bool("allow_host_certificates"),
    allow_subdomains: data.bool("allow_subdomains"),
    allow_user_certificates: data.bool("allow_user_certificates"),
    allow_user_key_ids: data.bool("allow_user_key_ids"),
    allowed_critical_options: data.string("allowed_critical_options"),
    allowed_domains: data.string("allowed_domains"),
    allowed_domains_template: data.bool("allowed_domains_template"),
    allowed_extensions: data.string("allowed_extensions"),
    allowed_user_key_lengths: {},
    allowed_users: data.string("allowed_users"),
    allowed_users_template: data.bool("allowed_users_template"),
    default_critical_options: {},
    default_extensions: {},
    default_extensions_template: data.bool("default_extensions_template"),
    default_user: data.string("default_user"),
    default_user_template: data.bool("default_user_template"),
    key_id_format: data.string("key_id_format"),
    max_ttl: data.number("max_ttl"),
    not_before_duration: data.number("not_before_duration"),
    ttl: data.number("ttl"),
  };
  if (!role.allow_user_certificates && !role.allow_host_certificates) throw badRequest("Either 'allow_user_certificates' or 'allow_host_certificates' must be set to 'true'");
  if (!ALGORITHMS.has(role.algorithm_signer)) throw internalError(`unknown algorithm signer ${quote(role.algorithm_signer)}`);
  if (role.algorithm_signer === "") role.algorithm_signer = "default";
  role.default_critical_options = optionMap(data.map("default_critical_options"));
  role.default_extensions = optionMap(data.map("default_extensions"));
  role.allowed_user_key_lengths = Object.fromEntries(Object.entries(data.map("allowed_user_key_lengths")).map(([kind, value]) => [kind, sizes(value)]));
  if (role.ttl !== 0 && role.max_ttl !== 0 && role.ttl > role.max_ttl) throw badRequest('"ttl" value must be less than "max_ttl" when both are specified');
  return role;
}

/** An OTP role allows no certificates, so asking it for one fails by the usual rules. */
export function asCaRole(role: SshRole): CaRole {
  if (role.key_type === "ca") return role;
  return {
    key_type: "ca", algorithm_signer: "default", allow_bare_domains: false, allow_empty_principals: false, allow_host_certificates: false, allow_subdomains: false, allow_user_certificates: false,
    allow_user_key_ids: false, allowed_critical_options: "", allowed_domains: "", allowed_domains_template: false, allowed_extensions: "", allowed_user_key_lengths: {}, allowed_users: "",
    allowed_users_template: false, default_critical_options: {}, default_extensions: {}, default_extensions_template: false, default_user: "", default_user_template: false, key_id_format: "", max_ttl: 0,
    not_before_duration: 0, ttl: 0,
  };
}

function otpRole(data: FieldData): OtpRole {
  const role: OtpRole = {
    key_type: "otp", default_user: data.string("default_user"), cidr_list: data.string("cidr_list"), exclude_cidr_list: data.string("exclude_cidr_list"),
    port: data.number("port") || 22, allowed_users: data.string("allowed_users"),
  };
  if (role.default_user === "") throw badRequest("missing default user");
  return role;
}

/** Makes a role from a request. A write replaces the role as a whole. */
export function readRole(data: FieldData): SshRole {
  if (data.string("cidr_list") !== "") checkCidrs(data.string("cidr_list").toLowerCase(), "cidr_list");
  if (data.string("exclude_cidr_list") !== "") checkCidrs(data.string("exclude_cidr_list").toLowerCase(), "exclude_cidr_list entry");
  const type = data.string("key_type").toLowerCase();
  switch (type) {
    case "": throw badRequest("missing key type");
    case "dynamic": throw badRequest("dynamic key type roles are no longer supported");
    case "otp": return otpRole(data);
    case "ca": return caRole(data);
    default: throw badRequest("invalid key type");
  }
}
