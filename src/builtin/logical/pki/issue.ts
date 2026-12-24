/** Certificates for servers and clients, by the rules of a role. */
import type { BackendConfig } from "../../../core/types.ts";
import { keyBitsOf, keyTypeOf, type ParsedRequest } from "../../../crypto/pkcs.ts";
import { OID, altNames, extension, findExtension, isCa, subjectKeyId, type Extension, type GeneralName, type SignOptions } from "../../../crypto/x509.ts";
import { FieldData } from "../../../logical/framework.ts";
import type { Request, Response } from "../../../logical/types.ts";
import { badRequest, internalError } from "../../../util/errors.ts";
import { globListContains } from "../../../util/glob.ts";
import { altNameList, extKeyUsages, extensionsOf, fitToIssuer, keyUsages, plainSubject, signCertificate, signerOf, subjectDer, type Design, type Issued } from "./certificate.ts";
import { certOp, checkKeySize, issuerIn, lastPart, readRequest, sentNames, withRequested } from "./generate.ts";
import { makeKey } from "./keys.ts";
import { lifetimeOf } from "./lifetime.ts";
import { asciiName, checkCommonName, checkNames, tidyList, type Caller, type SentNames } from "./names.ts";
import { certificateOutput, outputOptions, type OutputOptions } from "./output.ts";
import { policyExtension, roleError, type Role, type Roles } from "./roles.ts";
import { colonSerial, dashSerial, hashOfBits, signerFor, signerProblem, type CaStore, type Issuer, type Signer } from "./state.ts";
import type { ResolvedUrls, Urls } from "./urls.ts";

export const LEASE_TYPE = "pki";
const IGNORED_CONSTRAINTS = "specified CSR contained a Basic Constraints extension that was ignored during issuance";

const DEFAULT_USAGES = ["DigitalSignature", "KeyAgreement", "KeyEncipherment"];
const NO_TTL = { ttl: { type: "duration" }, not_after: { type: "string" } } as const;

interface Chosen {
  readonly signer: Signer;
  readonly urls: ResolvedUrls;
}

/** A role for requests that are signed as they are. Only these settings of a named role count there. */
export function verbatimRole(named: Role | undefined): Role {
  return {
    allow_any_name: true, allow_bare_domains: false, allow_glob_domains: false, allow_ip_sans: true, allow_localhost: true, allow_subdomains: false, allow_token_displayname: false, allow_wildcard_certificates: true, allowed_domains: [],
    allowed_domains_template: false, allowed_other_sans: ["*"], allowed_serial_numbers: ["*"], allowed_uri_sans: ["*"], allowed_uri_sans_template: false, allowed_user_ids: ["*"], basic_constraints_valid_for_non_ca: false, client_flag: false,
    cn_validations: ["disabled"], code_signing_flag: false, country: [], csr_extra_names_oids: [], email_protection_flag: false, enforce_hostnames: false, ext_key_usage: [], ext_key_usage_oids: [], generate_lease: named?.generate_lease ?? false,
    issuer_ref: named?.issuer_ref ?? "default", key_bits: 0, key_type: "any", key_usage: [], locality: [], max_ttl: named?.max_ttl ?? 0, no_store: named?.no_store ?? false, not_after: "", not_before_duration: named?.not_before_duration ?? 30,
    organization: [], ou: [], parameter_set: "", policy_identifiers: [], postal_code: [], province: [], require_cn: false, serial_number_source: "json-csr", server_flag: false, signature_bits: 0, street_address: [], ttl: named?.ttl ?? 0,
    use_csr_common_name: true, use_csr_sans: true, use_pss: false,
  };
}

export class Issuance {
  readonly #config: BackendConfig;
  readonly #ca: CaStore;
  readonly #urls: Urls;
  readonly #roles: Roles;

  constructor(config: BackendConfig, ca: CaStore, urls: Urls, roles: Roles) {
    this.#config = config;
    this.#ca = ca;
    this.#urls = urls;
    this.#roles = roles;
  }

  /** The issuer from the path, or that of the role. */
  async choose(reference: string, role: Role): Promise<Chosen> {
    try {
      const signer = signerFor(await this.#ca.state(), reference === "" ? role.issuer_ref : reference, "issuing-certificates");
      return { signer, urls: await this.#urls.resolve(signer, signer.record.id) };
    } catch (error) {
      throw signerProblem(error);
    }
  }

  async role(data: FieldData): Promise<Role> {
    const name = data.string("role");
    const role = await this.#roles.find(name);
    if (!role) throw roleError(name);
    return role;
  }

  #caller(request: Request): Caller {
    return { displayName: request.displayName, identity: request.entityId ? this.#config.system.templateIdentity(request.entityId) : undefined };
  }

  /** Makes a key and a certificate for it. */
  async issue(request: Request, data: FieldData, issuer: string): Promise<Response> {
    const role = await this.role(data);
    if (role.key_type === "any") throw badRequest('role key type "any" not allowed for issuing certificates, only signing');
    refuseMetadata(data);
    const output = outputOptions(data);
    const { signer, urls } = await this.choose(issuer, role);
    const names = sentNames(data);
    const plan = this.#plan(role, this.#caller(request), names, data.string("serial_number"), data.list("user_ids"));
    const life = this.#lifetime(role, data);
    fitToIssuer(life.validity, signer, true);
    checkUsers(role, data.list("user_ids"));
    const key = await makeKey(role.key_type, role.key_bits, role.parameter_set);
    const design = { ...plan, publicKey: key };
    const issued = signCertificate(design, extensionsOf(design, signer, urls), life.validity, signerOf(signer), roleSignature(role));
    return this.#answer(role, issued, signer, { ...output, key, remove: data.bool("remove_roots_from_chain"), warnings: [...life.warnings, ...life.warnings] });
  }

  /** Makes a certificate for the key in a request. */
  async sign(request: Request, data: FieldData, issuer: string): Promise<Response> {
    const role = await this.role(data);
    refuseMetadata(data);
    const output = outputOptions(data);
    const { signer, urls } = await this.choose(issuer, role);
    const csr = readRequest(data.string("csr"));
    checkKey(role, csr);
    const { names, warnings, ignored } = signedNames(role, data, csr);
    const serialNumber = data.string("serial_number") || (role.serial_number_source === "json-csr" ? lastPart(csr.subject, OID.serialNumber) : "");
    const userIds = role.csr_extra_names_oids.includes(OID.userId) ? csr.subject.filter(([type]) => type === OID.userId).map(([, value]) => value) : data.list("user_ids");
    const design = { ...this.#plan(role, this.#caller(request), names, serialNumber, userIds), publicKey: csr.publicKey };
    const life = this.#lifetime(role, data);
    fitToIssuer(life.validity, signer, true);
    checkUsers(role, userIds);
    const issued = signCertificate(design, extensionsOf(design, signer, urls), life.validity, signerOf(signer), roleSignature(role));
    const twice = [...ignored, ...life.warnings];
    return this.#answer(role, issued, signer, { ...output, remove: data.bool("remove_roots_from_chain"), warnings: [...twice, ...warnings, ...twice] });
  }

  /** Signs a request with its own subject and extensions. Limits for names don't apply. */
  async signVerbatim(data: FieldData, issuer: string): Promise<Response> {
    const name = data.string("role");
    const named = name === "" ? undefined : await this.role(data);
    const role = verbatimRole(named);
    const reference = issuer === "" && name === "" ? issuerIn(data) : issuer;
    refuseMetadata(data);
    const output = outputOptions(data);
    const chosen = await this.choose(reference, role);
    const csr = readRequest(data.string("csr"));
    checkKeySize(csr.publicKey);
    const life = this.#lifetime(role, data);
    fitToIssuer(life.validity, chosen.signer, true);
    const issued = this.verbatim(csr, chosen, life.validity, {
      keyUsage: data.list("key_usage"), extKeyUsage: extKeyUsages(data.list("ext_key_usage"), data.list("ext_key_usage_oids")), options: signatureOptions(data.number("signature_bits"), data.bool("use_pss")),
    });
    return this.#answer(role, issued, chosen.signer, { ...output, remove: data.bool("remove_roots_from_chain"), warnings: [...life.warnings, ...unusedNames(data), ...life.warnings] });
  }

  verbatim(csr: ParsedRequest, chosen: Chosen, validity: Parameters<typeof signCertificate>[2], more: { keyUsage: readonly string[]; extKeyUsage: readonly string[]; options: SignOptions }): Issued {
    if (isCa({ extensions: csr.extensions } as Parameters<typeof isCa>[0])) throw badRequest("refusing to accept CSR with Basic Constraints extension setting isCA=true");
    const design: Design = { subject: plainSubject(csr.subject), publicKey: csr.publicKey, keyUsages: keyUsages(more.keyUsage), extKeyUsages: more.extKeyUsage, ca: undefined, names: [] };
    return signCertificate(design, withRequested(extensionsOf(design, chosen.signer, chosen.urls), othersLast(csr)), validity, signerOf(chosen.signer), more.options);
  }

  /** Issues for an ACME order. The names were proven, so only the rest of the role counts. */
  forOrder(directory: { readonly role: Role | undefined; readonly signer: Signer; readonly urls: ResolvedUrls }, csr: ParsedRequest, names: { readonly dns: readonly string[]; readonly ips: readonly string[] }, limits: { readonly ownUsages: boolean; readonly maxTtl: number }): Issued {
    const role = directory.role ?? { ...verbatimRole(undefined), key_usage: DEFAULT_USAGES };
    const { signer, urls } = directory;
    const commonName = lastPart(csr.subject, OID.commonName) || (directory.role ? names.dns[0] ?? "" : "");
    const sorted = { dns: tidyList(names.dns), emails: [], ips: tidyList(names.ips), uris: [], others: [] };
    const design: Design = {
      subject: subjectDer({ ...role, commonName, serialNumber: "" }), publicKey: csr.publicKey, keyUsages: keyUsages(role.key_usage), extKeyUsages: limits.ownUsages && directory.role ? roleExtKeyUsages(role) : [OID.serverAuth],
      ca: role.basic_constraints_valid_for_non_ca ? false : undefined, names: altNameList(sorted), policies: policyExtension(role.policy_identifiers),
    };
    const own = this.#roles.limits(role);
    const maxTtl = Math.min(own.maxTtl, limits.maxTtl);
    const { validity } = lifetimeOf(new FieldData({}, NO_TTL), { ttl: Math.min(own.ttl || this.#config.system.defaultTtl(), maxTtl), maxTtl, notAfter: role.not_after, notBeforeSeconds: role.not_before_duration || 30 });
    // Clients can't ask for a shorter time, so a certificate ends with its issuer at the latest.
    fitToIssuer(validity, signer, false);
    return signCertificate(design, extensionsOf(design, signer, urls), validity, signerOf(signer), roleSignature(role));
  }

  #lifetime(role: Role, data: FieldData): ReturnType<typeof lifetimeOf> {
    const { ttl, maxTtl } = this.#roles.limits(role);
    return lifetimeOf(data, { ttl: ttl > 0 ? ttl : Math.min(this.#config.system.defaultTtl(), maxTtl), maxTtl, notAfter: role.not_after, notBeforeSeconds: role.not_before_duration || 30 });
  }

  /** Everything but the key, checked against the role. */
  #plan(role: Role, caller: Caller, sent: SentNames, serialNumber: string, userIds: readonly string[]): Omit<Design, "publicKey"> {
    if (sent.commonName === "" && role.require_cn) throw badRequest('the common_name field is required, or must be provided in a CSR with "use_csr_common_name" set to true, unless "require_cn" is set to false');
    checkCommonName(role, caller, sent.commonName);
    if (serialNumber !== "" && !globListContains(role.allowed_serial_numbers, serialNumber)) throw badRequest(`serial_number ${serialNumber} not allowed by this role`);
    const names = checkNames(role, caller, sent);
    return {
      subject: subjectDer({ ...role, commonName: names.commonName, serialNumber, userIds }), keyUsages: keyUsages(role.key_usage), extKeyUsages: roleExtKeyUsages(role), ca: role.basic_constraints_valid_for_non_ca ? false : undefined,
      names: altNameList(names), policies: policyExtension(role.policy_identifiers),
    };
  }

  async #answer(role: Role, issued: Issued, signer: Signer, out: OutputOptions & { key?: Parameters<typeof certificateOutput>[0]["key"]; remove: boolean; warnings: string[] }): Promise<Response> {
    if (!role.no_store) await this.#config.storage.write([certOp(issued.serial, issued.der)]);
    const shownChain = out.remove ? signer.chain.filter((one) => !isSelfIssued(one)) : signer.chain;
    const authority = subjectKeyId(signer.certificate);
    const data = {
      ...(authority ? { authority_key_id: colonSerial(authority) } : {}), ...certificateOutput({ der: issued.der, key: out.key, chain: signer.chain, shownChain }, out), expiration: issued.expiration, serial_number: colonSerial(issued.serial),
    };
    const lease = role.generate_lease && !role.no_store ? { secret: { type: LEASE_TYPE, internalData: { serial_number: dashSerial(issued.serial) }, ttl: Math.max(1, Math.round(issued.expiration - Date.now() / 1000)), renewable: false } } : {};
    return { data, ...lease, ...(out.warnings.length > 0 ? { warnings: out.warnings } : {}) };
  }
}

function checkUsers(role: Role, ids: readonly string[]): void {
  const bad = ids.find((id) => !globListContains(role.allowed_user_ids, id));
  if (bad !== undefined) throw badRequest(`user_id ${bad} is not allowed by this role`);
}

const isSelfIssued = (issuer: Issuer): boolean => issuer.certificate.subjectDer.equals(issuer.certificate.issuerDer);

function refuseMetadata(data: FieldData): void {
  if ("cert_metadata" in data.raw) throw internalError("certificate metadata is only supported on Vault Enterprise");
}

const roleSignature = (role: Role): SignOptions => signatureOptions(role.signature_bits, role.use_pss);

function signatureOptions(bits: number, pss: boolean): SignOptions {
  const hash = hashOfBits(bits);
  return { ...(hash ? { hash } : {}), ...(pss ? { pss } : {}) };
}

export function roleExtKeyUsages(role: Role): string[] {
  const flags = [...(role.server_flag ? ["ServerAuth"] : []), ...(role.client_flag ? ["ClientAuth"] : []), ...(role.code_signing_flag ? ["CodeSigning"] : []), ...(role.email_protection_flag ? ["EmailProtection"] : [])];
  return extKeyUsages([...flags, ...role.ext_key_usage], role.ext_key_usage_oids);
}

export function checkKey(role: Role, csr: ParsedRequest): void {
  if (role.key_type !== "any" && keyTypeOf(csr.publicKey) !== role.key_type) throw badRequest(`role requires keys of type ${role.key_type}`);
  const bits = keyBitsOf(csr.publicKey);
  if ((role.key_type === "rsa" || role.key_type === "ec") && bits < role.key_bits) throw badRequest(`role requires a minimum of a ${role.key_bits}-bit key, but CSR's key is ${bits} bits`);
  checkKeySize(csr.publicKey);
}

/** Names from the caller that give way to those in the request. */
function unusedNames(data: FieldData, only?: string): string[] {
  return [["common_name", "use_csr_common_name"], ["alt_names", "use_csr_sans"]].filter(([field]) => (only ?? field) === field && data.string(field!) !== "").map(([field, option]) => `the ${field} field was provided but the role is set with "${option}" set to true`);
}

/** Names for a certificate from a request, where the role says so, and from the caller. */
function signedNames(role: Role, data: FieldData, csr: ParsedRequest): { names: SentNames; warnings: string[]; ignored: string[] } {
  const warnings: string[] = [];
  const ignored = findExtension(csr, OID.basicConstraints) ? [IGNORED_CONSTRAINTS] : [];
  const fromCsr = role.use_csr_common_name ? lastPart(csr.subject, OID.commonName) : "";
  const commonName = fromCsr || data.string("common_name");
  if (role.use_csr_common_name) warnings.push(...unusedNames(data, "common_name"));
  // Names in the request take the place of those from the caller, which then may be anything.
  const own = sentNames(data, commonName, role.use_csr_sans ? "" : undefined);
  if (!role.use_csr_sans) return { names: own, warnings, ignored };
  warnings.push(...unusedNames(data, "alt_names"));
  const names = altNames(csr);
  const pick = (type: GeneralName["type"]): string[] => names.flatMap((name) => (name.type === type && "value" in name && typeof name.value === "string" ? [name.value] : []));
  const cn = data.bool("exclude_cn_from_sans") ? { dns: [], emails: [] } : { dns: own.dns.filter((name) => isCommon(name, commonName)), emails: own.emails.filter((name) => name === commonName) };
  return {
    names: {
      commonName, dns: tidyList([...cn.dns, ...pick("dns")]), emails: tidyList([...cn.emails, ...pick("email")]), ips: pick("ip"), uris: pick("uri"),
      others: names.flatMap((name) => (name.type === "other" ? [{ oid: name.oid, value: name.value }] : [])), otherTexts: own.otherTexts,
    },
    warnings, ignored,
  };
}

function isCommon(name: string, commonName: string): boolean {
  try {
    return name === asciiName(commonName);
  } catch {
    return false;
  }
}

/** Alternative names with other names among them are written anew, at the end and with those first. */
function othersLast(csr: ParsedRequest): Extension[] {
  const names = altNames(csr);
  const others = names.filter((name) => name.type === "other");
  if (others.length === 0) return [...csr.extensions];
  return [...csr.extensions.filter((one) => one.oid !== OID.subjectAltName), extension.subjectAltName([...others, ...names.filter((name) => name.type !== "other")], csr.subject.length === 0)];
}
