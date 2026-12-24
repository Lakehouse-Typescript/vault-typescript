import type { BackendConfig } from "../../../core/types.ts";
import { ia5String, oid, sequence, utf8String } from "../../../crypto/asn1.ts";
import { jsonKind } from "../../../crypto/jwt.ts";
import { isMlDsaSet } from "../../../crypto/ml-dsa.ts";
import { keyTypeOf } from "../../../crypto/pkcs.ts";
import { OID, type Extension } from "../../../crypto/x509.ts";
import { listResponse, named, type FieldData, type PathSpec } from "../../../logical/framework.ts";
import type { Response } from "../../../logical/types.ts";
import { LogicalError, badRequest, errorMessage, internalError, notFound } from "../../../util/errors.ts";
import { isObject } from "../../../util/json.ts";
import { checkJson } from "../../../util/json-guard.ts";
import { jsonError } from "../../../util/json-problem.ts";
import { PAGE_FIELDS, pageOf } from "../../token.ts";
import { BAD_OID, ROLE_FIELDS, countryWarnings, subjectParts, type SubjectParts } from "./fields.ts";
import { parseOtherNames } from "./names.ts";
import { findIssuer, type CaState, type CaStore } from "./state.ts";
import { quote } from "../../../util/quote.ts";

/** What is stored for a role, the same as what is shown. */
export interface Role extends SubjectParts {
  allow_any_name: boolean; allow_bare_domains: boolean; allow_glob_domains: boolean; allow_ip_sans: boolean; allow_localhost: boolean; allow_subdomains: boolean; allow_token_displayname: boolean;
  allow_wildcard_certificates: boolean; allowed_domains: string[]; allowed_domains_template: boolean; allowed_other_sans: string[]; allowed_serial_numbers: string[]; allowed_uri_sans: string[];
  allowed_uri_sans_template: boolean; allowed_user_ids: string[]; basic_constraints_valid_for_non_ca: boolean; client_flag: boolean; cn_validations: string[]; code_signing_flag: boolean;
  csr_extra_names_oids: string[]; email_protection_flag: boolean; enforce_hostnames: boolean; ext_key_usage: string[]; ext_key_usage_oids: string[]; generate_lease: boolean; issuer_ref: string; key_bits: number;
  key_type: string; key_usage: string[]; max_ttl: number; no_store: boolean; not_after: string; not_before_duration: number; parameter_set: string; policy_identifiers: string[]; require_cn: boolean;
  serial_number_source: string; server_flag: boolean; signature_bits: number; ttl: number; use_csr_common_name: boolean; use_csr_sans: boolean; use_pss: boolean;
}

const LEASE_WARNING = "it is encouraged to disable generate_lease and rely on PKI's native capabilities when possible; this option can cause Vault-wide issues with large numbers of issued certificates";

/** Sizes of keys that may be made or accepted, with the usual one for zero. */
export function checkedKeyBits(type: string, bits: number, parameterSet = ""): number {
  switch (type) {
    case "rsa": {
      const size = bits === 0 ? 2048 : bits;
      if (size < 2048) throw new Error(`RSA keys < 2048 bits are unsafe and not supported: got ${size}`);
      if (![2048, 3072, 4096, 8192].includes(size)) throw new Error(`unsupported bit length for RSA key: ${size}`);
      return size;
    }
    case "ec": {
      const size = bits === 0 ? 256 : bits;
      if (![224, 256, 384, 521].includes(size)) throw new Error(`unsupported bit length for EC key: ${size}`);
      return size;
    }
    case "ed25519": case "any": return bits;
    case "ml-dsa":
      if (!isMlDsaSet(parameterSet.toLowerCase())) throw new Error(`invalid parameter set: ${parameterSet}`);
      return bits;
    default: throw new Error(`unknown key type ${type}`);
  }
}

function roleFrom(data: FieldData): Role {
  const flag = (name: string): boolean => data.bool(name);
  const list = (name: string): string[] => data.list(name);
  return {
    allow_any_name: flag("allow_any_name"), allow_bare_domains: flag("allow_bare_domains"), allow_glob_domains: flag("allow_glob_domains"), allow_ip_sans: flag("allow_ip_sans"), allow_localhost: flag("allow_localhost"),
    allow_subdomains: flag("allow_subdomains"), allow_token_displayname: false, allow_wildcard_certificates: flag("allow_wildcard_certificates"), allowed_domains: list("allowed_domains"),
    allowed_domains_template: flag("allowed_domains_template"), allowed_other_sans: list("allowed_other_sans"), allowed_serial_numbers: list("allowed_serial_numbers"), allowed_uri_sans: list("allowed_uri_sans"),
    allowed_uri_sans_template: flag("allowed_uri_sans_template"), allowed_user_ids: list("allowed_user_ids"), basic_constraints_valid_for_non_ca: flag("basic_constraints_valid_for_non_ca"), client_flag: flag("client_flag"),
    cn_validations: list("cn_validations"), code_signing_flag: flag("code_signing_flag"), csr_extra_names_oids: list("csr_extra_names_oids"), email_protection_flag: flag("email_protection_flag"),
    enforce_hostnames: flag("enforce_hostnames"), ext_key_usage: list("ext_key_usage"), ext_key_usage_oids: list("ext_key_usage_oids"), generate_lease: flag("generate_lease"), issuer_ref: data.string("issuer_ref") || "default",
    key_bits: data.number("key_bits"), key_type: data.string("key_type"), key_usage: list("key_usage"), max_ttl: data.number("max_ttl"), no_store: flag("no_store"), not_after: data.string("not_after"),
    not_before_duration: data.number("not_before_duration"), parameter_set: data.string("parameter_set"), policy_identifiers: policyList(data), require_cn: flag("require_cn"),
    serial_number_source: data.string("serial_number_source"), server_flag: flag("server_flag"), signature_bits: data.number("signature_bits"), ttl: data.number("ttl"), use_csr_common_name: flag("use_csr_common_name"),
    use_csr_sans: flag("use_csr_sans"), use_pss: flag("use_pss"), ...subjectParts(data),
  };
}

function checkedValidations(names: readonly string[]): string[] {
  const out = [...new Set(names)];
  const unknown = out.find((name) => !["email", "hostname", "disabled"].includes(name));
  if (unknown !== undefined) throw badRequest(`cn_validations value incorrect: unknown type: \`${unknown}\``);
  if (out.includes("disabled") && out.length > 1) throw badRequest("cn_validations value incorrect: cannot specify `disabled` along with `email` or `hostname`");
  return out.length > 0 ? out.sort() : ["email", "hostname"];
}

/** Identifiers with commas between them, a list of them, or one text with a JSON list of objects. */
function policyList(data: FieldData): string[] {
  const given = data.raw["policy_identifiers"];
  if (typeof given === "string" && given.trimStart().startsWith("[")) {
    try {
      const parsed: unknown = JSON.parse(given);
      if (Array.isArray(parsed) && parsed.every(isObject)) return parsed.map((one) => JSON.stringify(one));
    } catch { /* Checked with the rest. */ }
  }
  return data.list("policy_identifiers");
}

/** The extension for the policies of a role. */
export function policyExtension(policies: readonly string[]): Extension | undefined {
  const given = policies.filter((policy) => policy !== "");
  return given.length === 0 ? undefined : { oid: OID.certificatePolicies, critical: false, value: sequence(...given.map(policyInformation)) };
}

const CPS = "1.3.6.1.5.5.7.2.1";
const USER_NOTICE = "1.3.6.1.5.5.7.2.2";

/** An identifier of a policy, with the two kinds of problems it can have. */
function policyOid(text: string): Buffer {
  for (const part of text.split(".")) {
    const why = !/^[+-]?\d+$/.test(part) ? "invalid syntax" : Math.abs(Number(part)) >= 2 ** 63 ? "value out of range" : undefined;
    if (why) throw new Error(`strconv.Atoi: parsing ${quote(part)}: ${why}`);
  }
  try {
    return oid(text);
  } catch {
    throw internalError(BAD_OID);
  }
}

function policyInformation(policy: string): Buffer {
  let problem: string;
  try {
    return sequence(policyOid(policy));
  } catch (error) {
    if (error instanceof LogicalError) throw error;
    problem = errorMessage(error);
  }
  let value: unknown;
  try {
    checkJson(policy);
    value = JSON.parse(policy);
  } catch {
    throw internalError(`Policy Identifier ${quote(policy)} is neither a valid OID: ${problem}, Nor JSON Policy Identifier: ${jsonError(policy)}`);
  }
  if (!isObject(value) && value !== null) throw internalError(`Policy Identifier ${quote(policy)} is neither a valid OID: ${problem}, Nor JSON Policy Identifier: json: cannot unmarshal ${jsonKind(value)} into Go value of type certutil.PolicyIdentifierWithQualifierEntry`);
  const text = (name: string): string => {
    const part = isObject(value) ? value[name] ?? "" : undefined;
    if (typeof part !== "string") throw internalError(`Policy Identifier ${quote(policy)} is neither a valid OID: ${problem}, Nor JSON Policy Identifier: '${name}' is not given as a text`);
    return part;
  };
  let type: Buffer;
  try {
    type = policyOid(text("oid"));
  } catch (error) {
    throw error instanceof LogicalError ? error : internalError(errorMessage(error));
  }
  const qualifiers = [
    ...(text("cps") === "" ? [] : [sequence(oid(CPS), ia5String(text("cps")))]),
    ...(text("notice") === "" ? [] : [sequence(oid(USER_NOTICE), sequence(utf8String(text("notice"))))]),
  ];
  return sequence(type, ...(qualifiers.length > 0 ? [sequence(...qualifiers)] : []));
}

/** Checks a role and returns what the caller should know about it. */
function check(role: Role, ca: CaStore): Promise<string[]> {
  if (role.key_type !== "any" && role.key_type !== "ml-dsa") role.parameter_set = "";
  else role.parameter_set ||= "ml-dsa-44";
  if (role.max_ttl > 0 && role.ttl > role.max_ttl) throw badRequest('"ttl" value must be less than "max_ttl" value');
  try {
    role.key_bits = checkedKeyBits(role.key_type, role.key_bits, role.parameter_set);
  } catch (error) {
    throw badRequest(`error setting keyBits ${role.key_bits} on role for keyType ${role.key_type}: ${errorMessage(error)}`);
  }
  if (!role.allowed_other_sans.includes("*")) {
    try {
      parseOtherNames(role.allowed_other_sans);
    } catch (error) {
      throw badRequest(`error parsing allowed_other_sans: ${errorMessage(error)}`);
    }
  }
  if (!["", "json-csr", "json"].includes(role.serial_number_source)) throw badRequest(`unknown serial_number_source ${role.serial_number_source}`);
  for (const id of role.ext_key_usage_oids) {
    // Only the numbers are looked at here. Whether they make an identifier shows when a certificate needs it.
    if (!id.split(".").every((part) => /^[+-]?\d{1,18}$/.test(part))) throw badRequest(`${quote(id)} could not be parsed as a valid oid for an extended key usage`);
  }
  policyExtension(role.policy_identifiers);
  role.cn_validations = checkedValidations(role.cn_validations);
  return warningsFor(role, ca);
}

/** Bits of the hash that a role shows: 256 when its issuer has an RSA key or is not there. */
function shownBits(role: Role, state: CaState): number {
  if (role.signature_bits !== 0) return role.signature_bits;
  try {
    return keyTypeOf(findIssuer(state, role.issuer_ref).certificate.publicKey) === "rsa" ? 256 : 0;
  } catch {
    return 256;
  }
}

async function warningsFor(role: Role, ca: CaStore): Promise<string[]> {
  const warnings = countryWarnings(role.country);
  if (role.generate_lease) warnings.push(role.no_store ? "mutually exclusive values no_store=true and generate_lease=true were both specified; no_store=true takes priority" : LEASE_WARNING);
  if (role.no_store) role.generate_lease = false;
  try {
    const issuer = findIssuer(await ca.state(), role.issuer_ref);
    if (role.signature_bits === 0 && keyTypeOf(issuer.certificate.publicKey) === "rsa") role.signature_bits = 256;
  } catch {
    role.signature_bits = 256;
    warnings.push(role.issuer_ref === "default" ? "Issuing Certificate was set to default, but no default issuing certificate (configurable at /config/issuers) is currently set" : `Issuing Certificate was set to ${role.issuer_ref} but no issuing certificate currently has that name`);
  }
  return warnings;
}

export class Roles {
  readonly #config: BackendConfig;
  readonly #ca: CaStore;

  constructor(config: BackendConfig, ca: CaStore) {
    this.#config = config;
    this.#ca = ca;
  }

  find(name: string): Promise<Role | undefined> {
    return this.#config.storage.getJson<Role>(`roles/${name}`);
  }

  /** How many roles use each of these names for their issuer. */
  async referring(references: readonly string[]): Promise<number[]> {
    const { storage } = this.#config;
    const counts = references.map(() => 0);
    const names = await storage.list("roles/");
    for (let i = 0; i < names.length; i += 64) {
      for (const role of await Promise.all(names.slice(i, i + 64).map((name) => this.find(name)))) {
        const at = role ? references.indexOf(role.issuer_ref) : -1;
        if (at >= 0) counts[at]!++;
      }
    }
    return counts;
  }

  /** Longest TTL a role gives, never above that of the mount. */
  limits(role: Pick<Role, "ttl" | "max_ttl">): { ttl: number; maxTtl: number } {
    const mountMax = this.#config.system.maxTtl();
    const maxTtl = role.max_ttl > 0 ? Math.min(role.max_ttl, mountMax) : mountMax;
    return { ttl: role.ttl > 0 ? role.ttl : 0, maxTtl };
  }

  async #save(name: string, role: Role): Promise<Response> {
    const warnings = await check(role, this.#ca);
    await this.#config.storage.putJson(`roles/${name}`, role);
    return { data: { ...role }, ...(warnings.length > 0 ? { warnings } : {}) };
  }

  paths(): PathSpec[] {
    const { storage } = this.#config;
    return [
      { pattern: "roles", summary: "Lists the roles.", fields: PAGE_FIELDS, operations: { list: async (_r, d) => listResponse(await storage.list("roles/", pageOf(d))) } },
      {
        pattern: `roles/${named("name")}`, summary: "Manages a role, the rules for the certificates of one use.", fields: { name: { type: "string" }, ...ROLE_FIELDS },
        operations: {
          read: async (_r, d) => {
            const role = await this.find(d.string("name"));
            if (!role) throw notFound();
            return { data: { ...role, signature_bits: shownBits(role, await this.#ca.state()) } };
          },
          update: (_r, d) => this.#save(d.string("name"), roleFrom(d)),
          patch: async (_r, d) => {
            const before = await this.find(d.string("name"));
            if (!before) throw badRequest("Unable to fetch role entry to patch");
            const next = roleFrom(d);
            const role = Object.fromEntries(Object.entries(before).map(([key, value]) => [key, d.has(key) ? next[key as keyof Role] : value])) as unknown as Role;
            return this.#save(d.string("name"), role);
          },
          delete: async (_r, d) => storage.delete(`roles/${d.string("name")}`),
        },
      },
    ];
  }
}

export function roleError(name: string): LogicalError {
  return badRequest(`unknown role: ${name}`);
}
