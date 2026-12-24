import { isIP } from "node:net";
import type { BackendConfig } from "../../../../core/types.ts";
import type { FieldData, PathSpec } from "../../../../logical/framework.ts";
import type { Response } from "../../../../logical/types.ts";
import { errorMessage, internalError } from "../../../../util/errors.ts";
import type { Role, Roles } from "../roles.ts";
import { findIssuer, type CaStore } from "../state.ts";
import type { Urls } from "../urls.ts";
import { refuseWith } from "./errors.ts";

export interface AcmeConfig {
  enabled: boolean; allowed_issuers: string[]; allowed_roles: string[]; allow_role_ext_key_usage: boolean; default_directory_policy: string; dns_resolver: string; eab_policy: string; max_ttl: number;
  challenge_permitted_ip_ranges: string[] | null; challenge_excluded_ip_ranges: string[] | null;
}

export const ACME_DEFAULTS: AcmeConfig = {
  allow_role_ext_key_usage: false, allowed_issuers: ["*"], allowed_roles: ["*"], challenge_excluded_ip_ranges: null, challenge_permitted_ip_ranges: null, default_directory_policy: "sign-verbatim", dns_resolver: "", eab_policy: "not-required",
  enabled: false, max_ttl: 7_776_000,
};

const EAB_POLICIES = ["not-required", "new-account-required", "always-required"];

/** What a directory without a role in its path does. */
export type DirectoryPolicy = { readonly kind: "verbatim" } | { readonly kind: "forbid" } | { readonly kind: "role"; readonly role: string };

export function directoryPolicy(text: string): DirectoryPolicy {
  if (text === "sign-verbatim") return { kind: "verbatim" };
  if (text === "forbid") return { kind: "forbid" };
  if (text === "external-policy" || text.startsWith("external-policy:")) throw new Error("external-policy is only available in enterprise versions of Vault");
  if (!text.startsWith("role:")) throw new Error(`invalid default_directory_policy: string ${text} not a valid Default Directory Policy`);
  const role = text.slice(5);
  if (role === "") throw new Error("invalid default_directory_policy: no role specified by policy role:");
  return { kind: "role", role };
}

/** Finds a role for ACME. Certificates have to be stored, or clients could not fetch them. */
export async function acmeRole(roles: Roles, name: string): Promise<Role> {
  const role = await roles.find(name);
  if (!role) throw refuseWith("malformed", "role does not exist");
  if (role.no_store) throw refuseWith("serverInternal", "role can not be used as NoStore is set to true");
  return role;
}

export class AcmeSettings {
  readonly #config: BackendConfig;
  readonly #ca: CaStore;
  readonly #urls: Urls;
  readonly #roles: Roles;
  #known: AcmeConfig | undefined;

  constructor(config: BackendConfig, ca: CaStore, urls: Urls, roles: Roles) {
    this.#config = config;
    this.#ca = ca;
    this.#urls = urls;
    this.#roles = roles;
  }

  async current(): Promise<AcmeConfig> {
    return (this.#known ??= { ...ACME_DEFAULTS, ...(await this.#config.storage.getJson<AcmeConfig>("config/acme")) });
  }

  /** The environment can demand bindings for every account. */
  async eabPolicy(): Promise<string> {
    return /^(?:1|t|true)$/i.test(process.env["VAULT_DISABLE_PUBLIC_ACME"] ?? "") ? "always-required" : (await this.current()).eab_policy;
  }

  async #update(data: FieldData): Promise<Response> {
    const next = { ...(await this.current()) };
    const take = <K extends keyof AcmeConfig>(name: K, value: () => AcmeConfig[K]): void => { if (data.has(name)) next[name] = value(); };
    take("enabled", () => data.bool("enabled"));
    take("allow_role_ext_key_usage", () => data.bool("allow_role_ext_key_usage"));
    for (const name of ["allowed_issuers", "allowed_roles", "challenge_permitted_ip_ranges", "challenge_excluded_ip_ranges"] as const) take(name, () => data.list(name));
    for (const name of ["default_directory_policy", "dns_resolver", "eab_policy"] as const) take(name, () => data.string(name));
    take("max_ttl", () => data.number("max_ttl"));
    await this.#check(next);
    await this.#config.storage.putJson("config/acme", next);
    this.#known = next;
    return { data: { ...next } };
  }

  async #check(config: AcmeConfig): Promise<void> {
    const fail = (why: string): Error => internalError(why);
    for (const name of ["allowed_roles", "allowed_issuers"] as const) {
      if (config[name].length === 0) throw fail(`${name} must take a non-zero length value; specify '*' as the value to allow anything or specify enabled=false to disable ACME entirely`);
    }
    await this.#checkReferences(config, fail);
    if (!EAB_POLICIES.includes(config.eab_policy)) throw fail("invalid eab policy name provided, valid values are 'not-required', 'new-account-required', 'always-required'");
    checkResolver(config.dns_resolver, fail);
    if (config.max_ttl <= 0) throw fail("invalid max_ttl value, must be greater than 0");
    for (const name of ["challenge_permitted_ip_ranges", "challenge_excluded_ip_ranges"] as const) {
      const bad = (config[name] ?? []).find((range) => !isRange(range));
      if (bad !== undefined) throw fail(`invalid CIDR or IP address in ${name}: ${bad}`);
    }
    if (config.enabled && (await this.#urls.settings()).cluster.path === "") throw fail("ACME feature requires local cluster 'path' field configuration to be set");
  }

  async #checkReferences(config: AcmeConfig, fail: (why: string) => Error): Promise<void> {
    if (config.allowed_roles.join() !== "*") {
      for (const [i, name] of config.allowed_roles.entries()) {
        if (name === "*") throw fail(`cannot use '*' as role name at index ${i}`);
        try {
          await acmeRole(this.#roles, name);
        } catch (error) {
          throw fail(`allowed_role ${name} is not a valid acme role: ${errorMessage(error)}`);
        }
      }
    }
    if (config.allowed_issuers.join() !== "*") {
      const state = await this.#ca.state();
      for (const [i, name] of config.allowed_issuers.entries()) {
        if (name === "*") throw fail(`cannot use '*' as issuer name at index ${i}`);
        // An empty name stands for an issuer without one.
        if (name === "" && [...state.issuers.values()].some(({ record }) => record.name === "")) continue;
        if (name === "") throw fail("failed validating allowed_issuers: unable to fetch issuer: : unable to find PKI issuer for reference: ");
        try {
          findIssuer(state, name);
        } catch (error) {
          throw fail(`failed validating allowed_issuers: unable to fetch issuer: ${name}: ${errorMessage(error)}`);
        }
      }
    }
    let policy: DirectoryPolicy;
    try {
      policy = directoryPolicy(config.default_directory_policy);
    } catch (error) {
      throw fail(errorMessage(error));
    }
    if (policy.kind !== "role") return;
    try {
      await acmeRole(this.#roles, policy.role);
    } catch (error) {
      throw fail(`default directory policy role ${policy.role} is not a valid ACME role: ${errorMessage(error)}`);
    }
    if (!config.allowed_roles.includes("*") && !config.allowed_roles.includes(policy.role)) throw fail(`default directory policy role ${policy.role} is not in the list of allowed roles`);
  }

  paths(): PathSpec[] {
    return [{
      pattern: "config/acme", summary: "Sets up the ACME server.",
      fields: {
        enabled: { type: "bool", description: "Turns ACME on." }, allowed_issuers: { type: "comma-string-list", description: "Issuers for ACME, or * for all.", default: ["*"] }, allowed_roles: { type: "comma-string-list", description: "Roles for ACME, or * for all.", default: ["*"] },
        allow_role_ext_key_usage: { type: "bool", description: "Takes the extended key usages of the role instead of only the one for servers." },
        default_directory_policy: { type: "string", description: "What a directory without a role does: sign-verbatim, role:<name> or forbid.", default: "sign-verbatim" },
        dns_resolver: { type: "string", description: "DNS server for challenges, as <ip>:<port>. Empty takes the one of the system." },
        eab_policy: { type: "string", description: "Which accounts need a binding: not-required, new-account-required or always-required.", default: "not-required" },
        max_ttl: { type: "duration", description: "Longest validity of a certificate.", default: ACME_DEFAULTS.max_ttl },
        challenge_permitted_ip_ranges: { type: "comma-string-list", description: "Address ranges that may be asked. Without any, all but local ones may." }, challenge_excluded_ip_ranges: { type: "comma-string-list", description: "Address ranges that are never asked." },
      },
      operations: { read: async () => ({ data: { ...(await this.current()) } }), update: (_r, data) => this.#update(data) },
    }];
  }
}

function isRange(text: string): boolean {
  const [address = "", bits, ...more] = text.split("/");
  const family = isIP(address);
  return family !== 0 && more.length === 0 && (bits === undefined || (/^\d{1,3}$/.test(bits) && Number(bits) <= (family === 6 ? 128 : 32)));
}

function checkResolver(text: string, fail: (why: string) => Error): void {
  if (text === "") return;
  const parts = /^(.*):(\d+)$/.exec(text);
  if (!parts || isIP(text) === 6) throw fail(`failed to parse DNS resolver address: address ${text}: missing port in address`);
  if (isIP(parts[1]!.replace(/^\[(.*)\]$/, "$1")) === 0) throw fail("failed to parse DNS resolver address: expected IPv4/IPv6 address, likely got hostname");
}
