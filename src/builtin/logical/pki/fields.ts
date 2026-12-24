/** The fields the paths of the engine take, in groups that several paths share. */
import type { FieldData, FieldSpec } from "../../../logical/framework.ts";

export type Fields = Readonly<Record<string, FieldSpec>>;

const TEXT = (description: string, fallback?: string): FieldSpec => ({ type: "string", description, ...(fallback === undefined ? {} : { default: fallback }) });
const LIST = (description: string, fallback?: string[]): FieldSpec => ({ type: "comma-string-list", description, ...(fallback ? { default: fallback } : {}) });
const YES = (description: string, fallback = false): FieldSpec => ({ type: "bool", description, default: fallback });

export const KEY_TYPES = ["rsa", "ec", "ed25519", "ml-dsa"];

const FORMAT: Fields = {
  format: { type: "string", description: "Format of the answer: pem, der, pem_bundle, pkcs12_bundle or jks_bundle.", default: "pem", allowed: ["pem", "der", "pem_bundle", "pkcs12_bundle", "jks_bundle"] },
  private_key_format: { type: "string", description: "Form of the private key: der or pem for the usual one of its type, pkcs8 for PKCS #8.", default: "der", allowed: ["", "der", "pem", "pkcs8"] },
  pkcs12_encoder: { type: "string", description: "Algorithms of a PKCS #12 bundle.", default: "modern2026", allowed: ["modern2026", "modern2023"] },
  pkcs12_password: TEXT("Password of a PKCS #12 bundle.", "changeit"),
  jks_password: TEXT("Password of a Java key store.", "changeit"),
};

const JKS_ALIAS: Fields = { jks_private_key_alias: TEXT("Name of the private key in a Java key store.", "1") };

const NAMES: Fields = {
  common_name: TEXT("Common name of the certificate."),
  alt_names: TEXT("More DNS names and email addresses, separated by commas."),
  ip_sans: LIST("IP addresses to put in."),
  uri_sans: LIST("URIs to put in."),
  other_sans: LIST("Other names, each as <oid>;UTF8:<text>."),
  exclude_cn_from_sans: YES("Leaves the common name out of the alternative names."),
  serial_number: TEXT("Serial number for the subject. This is not the number of the certificate."),
};

const LIFETIME: Fields = {
  ttl: { type: "duration", description: "How long the certificate is valid." },
  not_after: TEXT("Date when the certificate ends, as YYYY-MM-DDTHH:MM:SSZ. Instead of a TTL."),
};

export const LEAF_FIELDS: Fields = {
  ...NAMES, ...LIFETIME, ...FORMAT,
  user_ids: LIST("User ids for the subject."),
  remove_roots_from_chain: YES("Leaves self-signed certificates out of the chain."),
  cert_metadata: TEXT("Data to keep with the certificate. Needs Vault Enterprise."),
};

export const ISSUE_FIELDS: Fields = { ...LEAF_FIELDS, ...JKS_ALIAS };
export const CSR_FIELD: Fields = { csr: TEXT("Certificate request in PEM.", "") };
export const SIGN_FIELDS: Fields = { ...LEAF_FIELDS, ...CSR_FIELD };

export const VERBATIM_FIELDS: Fields = {
  ...SIGN_FIELDS,
  key_usage: LIST("Key usages for a request that brings none.", ["DigitalSignature", "KeyAgreement", "KeyEncipherment"]),
  ext_key_usage: LIST("Extended key usages for a request that brings none.", []),
  ext_key_usage_oids: LIST("Object identifiers of more extended key usages.", []),
  signature_bits: { type: "int", description: "Bits of the hash of the signature. Zero picks by the key.", default: 0 },
  use_pss: YES("Signs with RSA-PSS."),
};

const SUBJECT: Fields = {
  ou: LIST("Organizational units."), organization: LIST("Organizations."), country: LIST("Countries."), locality: LIST("Localities."), province: LIST("Provinces."),
  street_address: LIST("Street addresses."), postal_code: LIST("Postal codes."),
};

const NOT_BEFORE: Fields = { not_before_duration: { type: "duration", description: "How far the start of the certificate lies in the past.", default: 30 } };

export const KEY_FIELDS: Fields = {
  key_type: { type: "string", description: "Type of the key.", default: "rsa", allowed: KEY_TYPES },
  key_bits: { type: "int", description: "Size of the key. Zero takes the usual size of its type.", default: 0 },
  parameter_set: { type: "string", description: "Size of an ML-DSA key.", default: "ml-dsa-44", allowed: ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"] },
  key_name: TEXT("Name for the new key."),
  managed_key_name: TEXT("Name of a managed key. Needs Vault Enterprise."),
  managed_key_id: TEXT("Id of a managed key. Needs Vault Enterprise."),
};

const KEY_REF: Fields = { key_ref: TEXT("Name or id of an existing key.", "default") };

const CONSTRAINTS: Fields = {
  max_path_length: { type: "int", description: "How many CAs may follow below this one. Negative means any number.", default: -1 },
  permitted_dns_domains: LIST("Domains the CA may sign for."), excluded_dns_domains: LIST("Domains the CA may not sign for."),
  permitted_ip_ranges: LIST("IP ranges the CA may sign for."), excluded_ip_ranges: LIST("IP ranges the CA may not sign for."),
  permitted_email_addresses: LIST("Email addresses the CA may sign for."), excluded_email_addresses: LIST("Email addresses the CA may not sign for."),
  permitted_uri_domains: LIST("URI domains the CA may sign for."), excluded_uri_domains: LIST("URI domains the CA may not sign for."),
};

const CA_SIGNATURE: Fields = {
  signature_bits: { type: "int", description: "Bits of the hash of the signature. Zero picks by the key.", default: 0 },
  use_pss: YES("Signs with RSA-PSS."),
};

export const ROOT_FIELDS: Fields = {
  ...NAMES, ...LIFETIME, ...FORMAT, ...JKS_ALIAS, ...SUBJECT, ...NOT_BEFORE, ...KEY_FIELDS, ...KEY_REF, ...CONSTRAINTS, ...CA_SIGNATURE,
  key_usage: LIST("Key usages of the CA.", ["CertSign", "CRLSign"]),
  issuer_name: TEXT("Name for the new issuer."),
};

export const INTERMEDIATE_FIELDS: Fields = {
  ...NAMES, ...LIFETIME, ...SUBJECT, ...NOT_BEFORE, ...KEY_FIELDS, ...KEY_REF,
  format: { ...FORMAT["format"]!, allowed: ["pem", "der", "pem_bundle"] }, private_key_format: FORMAT["private_key_format"]!, ...CA_SIGNATURE,
  add_basic_constraints: YES("Asks for a CA certificate in the request itself."),
  key_usage: LIST("Key usages to ask for.", []),
};

export const SIGN_INTERMEDIATE_FIELDS: Fields = {
  ...NAMES, ...LIFETIME, ...FORMAT, ...CSR_FIELD, ...SUBJECT, ...NOT_BEFORE, ...CONSTRAINTS, ...CA_SIGNATURE,
  key_usage: LIST("Key usages of the CA.", ["CertSign", "CRLSign"]),
  issuer_name: TEXT("Name for the new issuer."),
  use_csr_values: YES("Takes subject and extensions from the request."),
  skid: TEXT("Subject key id in hex, for a CA that has its own way to make them.", ""),
  enforce_leaf_not_after_behavior: YES("Treats the end date as for other certificates, instead of cutting it to the end of the issuer."),
};

export const ROLE_FIELDS: Fields = {
  ttl: { type: "duration", description: "Validity of certificates when the request names none." },
  max_ttl: { type: "duration", description: "Longest validity." },
  not_after: TEXT("Fixed end date of all certificates, as YYYY-MM-DDTHH:MM:SSZ."),
  not_before_duration: { type: "duration", description: "How far the start of certificates lies in the past.", default: 30 },
  issuer_ref: TEXT("Name or id of the issuer.", "default"),
  allow_localhost: YES("Allows localhost as a name.", true),
  allowed_domains: LIST("Domains to issue for."),
  allowed_domains_template: YES("Fills in identity templates in the allowed domains."),
  allow_bare_domains: YES("Allows the listed domains themselves."),
  allow_subdomains: YES("Allows names below the listed domains."),
  allow_glob_domains: YES("Reads * in the listed domains as a pattern."),
  allow_wildcard_certificates: YES("Allows wildcard certificates.", true),
  allow_any_name: YES("Allows any name."),
  enforce_hostnames: YES("Names have to be valid host names or email addresses.", true),
  cn_validations: LIST("Checks for the common name: email, hostname or disabled.", ["email", "hostname"]),
  allow_ip_sans: YES("Allows IP addresses.", true),
  allowed_uri_sans: LIST("Patterns of URIs that are allowed."),
  allowed_uri_sans_template: YES("Fills in identity templates in the allowed URIs."),
  allowed_other_sans: LIST("Other names that are allowed, each as <oid>;UTF8:<pattern>."),
  allowed_serial_numbers: LIST("Patterns of serial numbers for the subject."),
  allowed_user_ids: LIST("Patterns of user ids for the subject."),
  server_flag: YES("Certificates are for servers.", true),
  client_flag: YES("Certificates are for clients.", true),
  code_signing_flag: YES("Certificates are for code signing."),
  email_protection_flag: YES("Certificates are for email."),
  key_type: { type: "string", description: "Type of the keys, or any for signing only.", default: "rsa", allowed: ["rsa", "ec", "ed25519", "ml-dsa", "any"] },
  key_bits: { type: "int", description: "Size of the keys. Zero takes the usual size of the type.", default: 0 },
  parameter_set: { type: "string", description: "Size of ML-DSA keys." },
  signature_bits: { type: "int", description: "Bits of the hash of the signature. Zero picks by the key of the issuer.", default: 0 },
  use_pss: YES("Signs with RSA-PSS."),
  key_usage: LIST("Key usages of the certificates.", ["DigitalSignature", "KeyAgreement", "KeyEncipherment"]),
  ext_key_usage: LIST("Extended key usages of the certificates.", []),
  ext_key_usage_oids: LIST("Object identifiers of more extended key usages."),
  use_csr_common_name: YES("Takes the common name from the request when signing.", true),
  use_csr_sans: YES("Takes the alternative names from the request when signing.", true),
  csr_extra_names_oids: LIST("Object identifiers of parts of the subject to take from the request."),
  serial_number_source: TEXT("Where the serial number of the subject may come from: json-csr or json.", "json-csr"),
  ...SUBJECT,
  generate_lease: { type: "bool", description: "Ties each certificate to a lease, so that it is revoked with its lease." },
  no_store: YES("Doesn't store issued certificates. They can then only be revoked with the certificate at hand."),
  require_cn: YES("Certificates need a common name.", true),
  policy_identifiers: LIST("Object identifiers of policies, or objects with oid, notice and cps as JSON."),
  basic_constraints_valid_for_non_ca: YES("Marks certificates as not being a CA."),
};

export function pick(fields: Fields, ...names: readonly string[]): Fields {
  return Object.fromEntries(names.map((name) => [name, fields[name]!]));
}

/** Text for identifiers that are numbers with dots, but not in the ranges these numbers have. */
export const BAD_OID = "asn1: structure error: invalid object identifier";

/** The first country that is no code of two letters. The certificate gets it all the same. */
export function countryWarnings(countries: readonly string[]): string[] {
  for (const country of countries) {
    if (Buffer.byteLength(country) !== 2) return [`country must be a 2 character ISO 3166 code, have: ${country}`];
    if (!/^[A-Za-z]{2}$/.test(country)) return [`country code characters must be between A and Z, have: ${country}`];
  }
  return [];
}

export const issuerField: Fields = { issuer_ref: TEXT("Name or id of an issuer, or default.", "default") };

/** The seven lists of a subject that roles and CAs have in common. */
export interface SubjectParts {
  ou: string[]; organization: string[]; country: string[]; locality: string[]; province: string[]; street_address: string[]; postal_code: string[];
}

export function subjectParts(data: FieldData): SubjectParts {
  return {
    ou: data.list("ou"), organization: data.list("organization"), country: data.list("country"), locality: data.list("locality"), province: data.list("province"), street_address: data.list("street_address"),
    postal_code: data.list("postal_code"),
  };
}
