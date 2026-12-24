/** Puts together the parts of certificates: subject, extensions and dates. */
import { children, implicit, parseDer, sequence, tlv } from "../../../crypto/asn1.ts";
import {
  KEY_USAGES, OID, createCertificate, encodeIp, encodeName, extension, keyId, randomSerial, subjectKeyId, type Extension, type GeneralName, type KeyUsage, type NamePart, type AnyKey, type SignOptions,
} from "../../../crypto/x509.ts";
import type { FieldData } from "../../../logical/framework.ts";
import { formatTimeNs, readTime } from "../../../util/duration.ts";
import { badRequest, internalError } from "../../../util/errors.ts";
import { BAD_OID, type SubjectParts } from "./fields.ts";
import { tidyList, type RequestedNames } from "./names.ts";
import type { Issuer, Signer } from "./state.ts";
import { checkEncodable, type Limit } from "./encodable.ts";
import type { ResolvedUrls } from "./urls.ts";
import { quote } from "../../../util/quote.ts";

// ---- Subject ----------------------------------------------------------------------------------------------------

export interface Subject extends SubjectParts {
  readonly commonName: string;
  readonly serialNumber: string;
  readonly userIds?: readonly string[];
}

/** DER of a subject. Several values of one kind stand side by side in one part. */
export function subjectDer(subject: Subject): Buffer {
  const groups: [string, readonly string[]][] = [
    [OID.country, subject.country], [OID.province, subject.province], [OID.locality, subject.locality], [OID.streetAddress, subject.street_address], [OID.postalCode, subject.postal_code],
    [OID.organization, subject.organization], [OID.organizationalUnit, subject.ou], [OID.commonName, [subject.commonName]], [OID.serialNumber, [subject.serialNumber]],
  ];
  const parts = groups.map(([type, values]): NamePart[] => tidyList(values.filter((value) => value !== "")).map((value) => [type, value]));
  return encodeName([...parts, ...(subject.userIds ?? []).map((id): NamePart[] => [[OID.userId, id]])].filter((group) => group.length > 0));
}

/** A subject from a request: the same parts in the same order, each on its own and in the usual string types. */
export const plainSubject = (parts: readonly NamePart[]): Buffer => encodeName(parts.map((part) => [part]), { mailAsText: true });

// ---- Usages -----------------------------------------------------------------------------------------------------

const EXT_USAGES: Readonly<Record<string, string>> = {
  any: "2.5.29.37.0", serverauth: OID.serverAuth, clientauth: OID.clientAuth, codesigning: OID.codeSigning, emailprotection: OID.emailProtection, ipsecendsystem: "1.3.6.1.5.5.7.3.5", ipsectunnel: "1.3.6.1.5.5.7.3.6",
  ipsecuser: "1.3.6.1.5.5.7.3.7", timestamping: OID.timeStamping, ocspsigning: OID.ocspSigning, microsoftservergatedcrypto: "1.3.6.1.4.1.311.10.3.3", netscapeservergatedcrypto: "2.16.840.1.113730.4.1",
  microsoftcommercialcodesigning: "1.3.6.1.4.1.311.2.1.22", microsoftkernelcodesigning: "1.3.6.1.4.1.311.61.1.1",
};

/** The known key usages among these names, in the order of their bits. */
export function keyUsages(names: readonly string[]): KeyUsage[] {
  const wanted = new Set(names.map((name) => name.trim().toLowerCase().replace(/^keyusage/, "")));
  return KEY_USAGES.filter((usage) => wanted.has(usage.toLowerCase()));
}

/** Object identifiers of the known extended key usages among these names, always in the same order. */
export function extKeyUsages(names: readonly string[], oids: readonly string[] = []): string[] {
  const wanted = new Set(names.map((name) => name.trim().toLowerCase().replace(/^extkeyusage/, "")));
  return [...new Set([...Object.entries(EXT_USAGES).filter(([name]) => wanted.has(name)).map(([, id]) => id), ...oids])];
}

// ---- Alternative names ------------------------------------------------------------------------------------------

/** Names in the order of a certificate. */
export function altNameList(names: Omit<RequestedNames, "commonName">): GeneralName[] {
  return [
    ...names.others.map((other): GeneralName => ({ type: "other", oid: other.oid, value: other.value })), ...names.dns.map((value): GeneralName => ({ type: "dns", value })),
    ...names.emails.map((value): GeneralName => ({ type: "email", value })), ...names.ips.map((value): GeneralName => ({ type: "ip", value })), ...names.uris.map((value): GeneralName => ({ type: "uri", value })),
  ];
}

// ---- Name constraints -------------------------------------------------------------------------------------------

export interface Constraints {
  readonly permitted: readonly Limit[];
  readonly excluded: readonly Limit[];
}

function ipRange(text: string, field: string): Buffer {
  const [address = "", size] = text.split("/");
  const problem = (): Error => badRequest(`invalid ${field} value: error parsing IP range ${quote(text)}: invalid CIDR address: ${text}`);
  let bytes: Buffer;
  try {
    bytes = encodeIp(address);
  } catch {
    throw problem();
  }
  const bits = Number(size);
  if (size === undefined || !/^\d{1,3}$/.test(size) || bits > bytes.length * 8) throw problem();
  const mask = Buffer.from(bytes.map((_, i) => (0xff00 >> Math.min(8, Math.max(0, bits - i * 8))) & 0xff));
  return Buffer.concat([Buffer.from(bytes.map((byte, i) => byte & mask[i]!)), mask]);
}

/** Reads the limits for names from a request for a CA certificate. */
export function constraintsFrom(data: FieldData): Constraints | undefined {
  const side = (word: "permitted" | "excluded"): Limit[] => {
    const all = (type: "dns" | "email" | "uri", tag: number, field: string): Limit[] => data.list(`${word}_${field}`).map((value) => ({ type, value, der: sequence(implicit(tag, Buffer.from(value))) }));
    const ranges = data.list(`${word}_ip_ranges`).map((value): Limit => ({ type: "ip", value, der: sequence(implicit(7, ipRange(value, `${word}_ip_ranges`))) }));
    return [...all("dns", 2, "dns_domains"), ...ranges, ...all("email", 1, "email_addresses"), ...all("uri", 6, "uri_domains")];
  };
  const found = { permitted: side("permitted"), excluded: side("excluded") };
  return found.permitted.length + found.excluded.length > 0 ? found : undefined;
}

// ---- Extensions -------------------------------------------------------------------------------------------------

export interface Design {
  readonly subject: Buffer;
  readonly publicKey: AnyKey;
  readonly keyUsages: readonly KeyUsage[];
  readonly extKeyUsages: readonly string[];
  /** For a CA the longest path, negative for any. False marks a certificate as no CA, undefined says nothing. */
  readonly ca: { readonly maxPathLength: number } | false | undefined;
  readonly subjectKeyId?: Uint8Array | undefined;
  readonly names: readonly GeneralName[];
  readonly constraints?: Constraints | undefined;
  readonly policies?: Extension | undefined;
  /** Written as they are, after all others. */
  readonly more?: readonly Extension[];
}

const FRESHEST_CRL = "2.5.29.46";
const EMPTY_NAME = Buffer.from([0x30, 0]);

function extKeyUsage(ids: readonly string[]): Extension {
  try {
    return extension.extKeyUsage(ids);
  } catch {
    throw internalError(`unable to create certificate: ${BAD_OID}`);
  }
}

export function extensionsOf(design: Design, signer: AnyKey | Issuer, urls: ResolvedUrls): Extension[] {
  const { names, ca } = design;
  const own = "record" in signer ? subjectKeyId(signer.certificate) ?? keyId(signer.certificate.publicKey) : keyId(signer);
  // Other names are written by hand, so the whole list comes last then.
  const late = names.some((name) => name.type === "other");
  const altNames = names.length > 0 ? [extension.subjectAltName(names, design.subject.equals(EMPTY_NAME))] : [];
  const { permitted, excluded } = design.constraints ?? { permitted: [], excluded: [] };
  return [
    ...(design.keyUsages.length > 0 ? [extension.keyUsage(design.keyUsages)] : []),
    ...(design.extKeyUsages.length > 0 ? [extKeyUsage(design.extKeyUsages)] : []),
    ...(ca === undefined ? [] : [extension.basicConstraints(ca !== false, ca === false ? undefined : ca.maxPathLength)]),
    extension.subjectKeyId(design.subjectKeyId ?? keyId(design.publicKey)), extension.authorityKeyId(own),
    ...(urls.ocsp.length + urls.issuers.length > 0 ? [extension.authorityInfoAccess(urls.ocsp, urls.issuers)] : []),
    ...(late ? [] : altNames),
    ...(design.constraints ? [{ oid: OID.nameConstraints, critical: true, value: sequence(...(permitted.length > 0 ? [tlv(0xa0, ...permitted.map(({ der }) => der))] : []), ...(excluded.length > 0 ? [tlv(0xa1, ...excluded.map(({ der }) => der))] : [])) }] : []),
    ...(urls.crl.length > 0 ? [extension.crlDistributionPoints(urls.crl)] : []),
    ...(design.policies ? [design.policies] : []),
    ...(late ? altNames : []),
    ...(urls.delta.length > 0 ? [{ ...extension.crlDistributionPoints(urls.delta), oid: FRESHEST_CRL }] : []),
    ...(design.more ?? []),
  ];
}

// ---- Dates ------------------------------------------------------------------------------------------------------

/** Start and end of a certificate in nanoseconds since 1970. */
export interface Validity {
  readonly notBefore: bigint;
  notAfter: bigint;
}

const SECOND = 1_000_000_000n;
export const seconds = (ns: bigint): number => Number(ns / SECOND);
export const dateOf = (ns: bigint): Date => new Date(Number(ns / 1_000_000n));
export const nsOf = (date: Date): bigint => BigInt(date.getTime()) * 1_000_000n;

/** The end date as clients write it. */
export function parseNotAfter(text: string): bigint {
  const ns = readTime(text);
  if (typeof ns === "string") throw badRequest(ns);
  return ns;
}

/** Holds the dates against those of the issuer. Returns true when the end was cut off. */
export function fitToIssuer(validity: Validity, issuer: Issuer, enforce: boolean): boolean {
  const { notBefore, notAfter } = issuer.certificate;
  const end = nsOf(notAfter);
  const checkStart = (): void => { if (validity.notBefore < nsOf(notBefore)) throw badRequest("notBefore before signer's notBefore"); };
  if (validity.notAfter <= end) {
    checkStart();
    return false;
  }
  const behavior = issuer.record.leaf_not_after_behavior;
  if (behavior === "always_enforce_err" || (enforce && behavior === "err")) {
    throw badRequest(`cannot satisfy request, as TTL would result in notAfter of ${formatTimeNs(validity.notAfter)} that is beyond the expiration of the CA certificate at ${formatTimeNs(end)}`);
  }
  checkStart();
  if (enforce && behavior === "permit") return false;
  validity.notAfter = end;
  return true;
}

// ---- Signing ----------------------------------------------------------------------------------------------------

export interface Issued {
  readonly der: Buffer;
  readonly serial: Buffer;
  readonly expiration: number;
}

export function checkOrder(validity: Validity): void {
  if (validity.notAfter < validity.notBefore) throw badRequest("notAfter before notBefore");
}

/** Signs a certificate. The options count for RSA only: other keys have one fitting hash. */
export function signCertificate(design: Design, extensions: readonly Extension[], validity: Validity, signer: { issuer: Uint8Array; key: AnyKey }, options: SignOptions = {}, serial = randomSerial()): Issued {
  checkOrder(validity);
  checkEncodable(design.names, design.constraints);
  const der = createCertificate({
    serial, issuer: signer.issuer, subject: design.subject, notBefore: dateOf(validity.notBefore), notAfter: dateOf(validity.notAfter), publicKey: design.publicKey, extensions,
  }, signer.key, signer.key.asymmetricKeyType === "rsa" ? options : {});
  return { der, serial, expiration: seconds(validity.notAfter) };
}

export const signerOf = (issuer: Signer): { issuer: Buffer; key: AnyKey } => ({ issuer: issuer.certificate.subjectDer, key: issuer.key.key });

/** Longest path a CA certificate allows below itself, or undefined for any. */
export function pathLimit(issuer: Issuer): number | undefined {
  const found = issuer.certificate.extensions.find((one) => one.oid === OID.basicConstraints);
  const limit = found && children(parseDer(found.value))[1];
  return limit && Number(BigInt(`0x${limit.content.toString("hex") || "0"}`));
}
