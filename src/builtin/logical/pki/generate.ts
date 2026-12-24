/** Makes and signs CA certificates and the requests for them. */
import type { BackendConfig } from "../../../core/types.ts";
import { parsePem } from "../../../crypto/asn1.ts";
import { MlDsaKey } from "../../../crypto/ml-dsa.ts";
import { createRequest, keyBitsOf, keyTypeOf, parseRequest, requestPem, type ParsedRequest } from "../../../crypto/pkcs.ts";
import {
  OID, extension, isCa, keyId, namePart, parseCertificate, subjectKeyId, type Extension, type NamePart, type ParsedCertificate, type AnyKey, type SignOptions,
} from "../../../crypto/x509.ts";
import type { FieldData } from "../../../logical/framework.ts";
import type { Response } from "../../../logical/types.ts";
import { badRequest, errorMessage, internalError } from "../../../util/errors.ts";
import { uuid } from "../../../util/random.ts";
import {
  altNameList, checkOrder, constraintsFrom, extensionsOf, fitToIssuer, keyUsages, pathLimit, plainSubject, signCertificate, signerOf, subjectDer, type Design,
} from "./certificate.ts";
import { checkEncodable } from "./encodable.ts";
import { countryWarnings, subjectParts } from "./fields.ts";
import { checkNewKey, existingKey, keyForCa, keySource } from "./keys.ts";
import { lifetimeOf } from "./lifetime.ts";
import { commonNameAsAltName, readNames, splitAltNames, tidyList, type RequestedNames, type SentNames } from "./names.ts";
import { certificateOutput, certificateText, outputOptions, privateKeyText } from "./output.ts";
import { SIGNATURE_NAMES, checkName, colonSerial, dashSerial, hashOfBits, newIssuerRecord, signerFor, signerProblem, type CaStore, type IssuerRecord, type Signer } from "./state.ts";
import { AIA_WARNING, NO_ADDRESSES, type Urls } from "./urls.ts";

const NO_SUBJECT = "This issuer certificate was generated without a Subject; this makes it likely that issuing leaf certs with this certificate will cause TLS validation libraries to reject this certificate.";
const NO_PATH = "Max path length of the generated certificate is zero. This certificate cannot be used to issue intermediate CA certificates.";
const NO_PATH_FURTHER = "Max path length of the generated certificate is zero. This CA certificate cannot be used to issue further intermediate CA certificates.";
const NO_PATH_SIGNED = "Max path length of the signed certificate is zero. This CA certificate cannot be used to issue intermediate CA certificates.";
const FIX_LATER = " Since this certificate is an intermediate, it might be useful to regenerate this certificate after fixing this problem for the root mount.";
/** Extensions that a self-issued certificate keeps or gets, in the order of all certificates here. */
const USUAL_ORDER = [
  OID.keyUsage, OID.extKeyUsage, OID.basicConstraints, OID.subjectKeyId, OID.authorityKeyId, OID.authorityInfoAccess, OID.subjectAltName, OID.certificatePolicies, OID.nameConstraints, OID.crlDistributionPoints,
];
export const TRUNCATED = "the signed intermediary CA certificate's notAfter was truncated to the issuer's notAfter";

/** Reads the alternative names of a request. The common name is one of them, unless it can't be or shouldn't be. */
export function sentNames(data: FieldData, commonName = data.string("common_name"), altNames = data.string("alt_names")): SentNames {
  const { dns, emails } = splitAltNames(altNames);
  const own = data.bool("exclude_cn_from_sans") ? undefined : commonNameAsAltName(commonName);
  if (own?.type === "dns") dns.unshift(own.value);
  if (own?.type === "email") emails.unshift(own.value);
  return { commonName, dns: tidyList(dns), emails: tidyList(emails), ips: data.list("ip_sans"), uris: data.list("uri_sans"), others: [], otherTexts: data.list("other_sans") };
}

function requestedNames(data: FieldData, commonName?: string): RequestedNames {
  return readNames(sentNames(data, commonName));
}

/** Key usages of a CA: always for certificates and lists, and for signatures when asked. Others are reported. */
function caUsages(data: FieldData): { usages: Design["keyUsages"]; problems: string[] } {
  const names = data.has("key_usage") ? data.list("key_usage") : [];
  const known = ["DigitalSignature", "CertSign", "CRLSign"];
  const problems = names.flatMap((name) => {
    const [usage] = keyUsages([name]);
    return usage === undefined ? [`unrecognized key usage ${name}`] : known.includes(usage) ? [] : [`key usage ${usage} is only valid for non-Ca certs`];
  });
  return { usages: keyUsages(["CertSign", "CRLSign", ...names.filter((name) => keyUsages([name])[0] === "DigitalSignature")]), problems };
}

function signOptions(data: FieldData, key: AnyKey): SignOptions {
  const hash = key.asymmetricKeyType === "rsa" ? hashOfBits(data.number("signature_bits")) : undefined;
  return { ...(hash ? { hash } : {}), ...(data.bool("use_pss") ? { pss: true } : {}) };
}

/** The name that `revocation_signature_algorithm` has for these options. */
function signatureNameOf(key: AnyKey, options: SignOptions): string {
  if (key instanceof MlDsaKey) return key.asymmetricKeyType.toUpperCase().replaceAll("-", "");
  const hash = key.asymmetricKeyType === "ec" ? ({ 384: "sha384", 521: "sha512" } as Record<number, string>)[keyBitsOf(key)] ?? "sha256" : options.hash ?? "sha256";
  const pss = key.asymmetricKeyType === "rsa" && options.pss === true;
  return Object.entries(SIGNATURE_NAMES).find(([, one]) => one.type === key.asymmetricKeyType && (one.type === "ed25519" || (one.options.hash === hash && (one.options.pss ?? false) === pss)))?.[0] ?? "";
}

/** Reads a certificate request in PEM and checks its key and signature. */
export function readRequest(text: string): ParsedRequest {
  if (text === "") throw badRequest('"csr" is empty');
  const [block] = parsePem(text);
  if (!block) throw badRequest("csr contains no data");
  let request: ParsedRequest;
  try {
    request = parseRequest(block.der);
  } catch (error) {
    throw badRequest(`certificate request could not be parsed: ${errorMessage(error)}`);
  }
  if (!keyTypeOf(request.publicKey)) throw badRequest(request.publicKey.asymmetricKeyType === "ec" ? "certificate request could not be parsed: x509: unsupported elliptic curve" : "refusing to sign a request whose key is of an unsupported kind");
  let good = false;
  try {
    good = request.signedByOwnKey;
  } catch { /* An unknown kind of signature. */ }
  if (!good) throw badRequest("request signature invalid");
  return request;
}

/** The issuer a request names. */
export function issuerIn(data: FieldData): string {
  const reference = data.string("issuer_ref").trim();
  if (reference === "") throw badRequest("missing issuer reference");
  return reference;
}

export const certOp = (serial: Uint8Array, der: Buffer): { key: string; value: Buffer } => ({ key: `certs/${dashSerial(serial)}`, value: der });

export class Generator {
  readonly #config: BackendConfig;
  readonly #ca: CaStore;
  readonly #urls: Urls;
  /** Called after issuers changed, so that the revocation lists follow. Returns warnings. */
  readonly #changed: () => Promise<string[]>;

  constructor(config: BackendConfig, ca: CaStore, urls: Urls, changed: () => Promise<string[]>) {
    this.#config = config;
    this.#ca = ca;
    this.#urls = urls;
    this.#changed = changed;
  }

  async #aiaWarnings(more = ""): Promise<string[]> {
    return (await this.#urls.missing()) ? [AIA_WARNING + more] : [];
  }

  #limits(data: FieldData, capped: boolean): Parameters<typeof lifetimeOf>[1] {
    const { system } = this.#config;
    return { ttl: system.defaultTtl(), maxTtl: capped ? system.maxTtl() : Number.MAX_SAFE_INTEGER, notBeforeSeconds: data.number("not_before_duration") || 30, anyEnd: true };
  }

  /** Makes a self-signed CA certificate with a new key or one that is here. */
  root(data: FieldData, source: string, naming: { issuerName?: string } = {}): Promise<Response> {
    return this.#ca.change(async (state, save) => {
      const kind = keySource(source);
      const output = outputOptions(data);
      if (kind === "existing") existingKey(state, data);
      else checkNewKey(data, true);
      const maxPathLength = pathAsked(data);
      if (data.has("issuer_name") && data.string("issuer_name").trim() === "") throw badRequest("expected non-empty issuer name");
      const name = (data.has("issuer_name") ? data.string("issuer_name") : naming.issuerName ?? "").trim();
      const taken = [...state.issuers.values()].some((issuer) => issuer.record.name === name);
      const issuerName = !data.has("issuer_name") && taken ? "" : name;
      checkName("issuer", issuerName, state);
      const { key, record: keyRecord, isNew } = await keyForCa(kind, state, data);
      const names = requestedNames(data);
      const { validity } = lifetimeOf(data, this.#limits(data, true));
      const { usages, problems } = caUsages(data);
      const options = signOptions(data, key);
      const subject = subjectDer({ ...subjectParts(data), commonName: names.commonName, serialNumber: data.string("serial_number") });
      const design: Design = { subject, publicKey: key, keyUsages: usages, extKeyUsages: [], ca: { maxPathLength }, names: altNameList(names), constraints: constraintsFrom(data) };
      const id = uuid();
      const urls = await this.#rootUrls();
      const issued = signCertificate(design, extensionsOf(design, key, urls ?? NO_ADDRESSES), validity, { issuer: subject, key }, options);
      const issuer: IssuerRecord = { ...newIssuerRecord(parseCertificate(issued.der), keyRecord.id, issuerName), id, revocation_signature_algorithm: signatureNameOf(key, options) };
      await save({ issuers: [issuer], ...(isNew ? { keys: [keyRecord] } : {}), more: [certOp(issued.serial, issued.der)], ...(state.followLatest ? { defaultIssuer: issuer.id } : {}) });
      const warnings = [
        ...countryWarnings(data.list("country")),
        ...(await this.#changed()), ...(data.has("key_usage") ? [`Invalid key usage will be ignored: ${problems.join("; ")}`] : []), ...(subject.length === 2 ? [NO_SUBJECT] : []), ...(urls ? await this.#aiaWarnings() : [AIA_WARNING]), ...(maxPathLength === 0 ? [NO_PATH] : []),
      ];
      const shown = certificateOutput({ der: issued.der, key: kind === "exported" ? key : undefined, chain: [] }, output);
      return {
        data: {
          ...shown, expiration: issued.expiration, issuer_id: issuer.id, issuer_name: issuer.name, key_id: keyRecord.id, key_name: keyRecord.name, serial_number: colonSerial(issued.serial),
          ...(kind === "exported" ? { private_key_parameter_set: keyRecord.parameter_set } : {}),
        },
        ...(warnings.length > 0 ? { warnings } : {}),
      };
    });
  }

  async #rootUrls(): ReturnType<Urls["forRoot"]> {
    try {
      return await this.#urls.forRoot();
    } catch (error) {
      throw internalError(errorMessage(error));
    }
  }

  /** Makes a request for a CA certificate that someone else signs. */
  intermediate(data: FieldData, source: string): Promise<Response> {
    return this.#ca.change(async (state, save) => {
      const kind = keySource(source);
      const format = data.string("format");
      if (format !== "pem" && format !== "der" && format !== "pem_bundle") throw badRequest('the "format" parameter must be "pem", "der" or "pem_bundle"');
      if (kind !== "existing") checkNewKey(data, false);
      const { key, record, isNew } = await keyForCa(kind, state, data);
      const requested = requestedNames(data);
      const { validity, warnings: cut } = lifetimeOf(data, this.#limits(data, true));
      checkOrder(validity);
      const names = altNameList(requested);
      checkEncodable(names);
      const usages = data.has("key_usage") ? keyUsages(data.list("key_usage")) : [];
      const extensions = [
        ...(names.length > 0 ? [extension.subjectAltName(names)] : []), ...(data.bool("add_basic_constraints") ? [extension.basicConstraints(true)] : []), ...(usages.length > 0 ? [extension.keyUsage(usages)] : []),
      ];
      const subject = subjectDer({ ...subjectParts(data), commonName: data.string("common_name"), serialNumber: data.string("serial_number") });
      const { hash } = signOptions(data, key);
      const der = createRequest({ subject, extensions }, key, hash ? { hash } : {});
      if (isNew) await save({ keys: [record] });
      const pkcs8 = data.string("private_key_format") === "pkcs8";
      const shownKey = kind === "exported" ? privateKeyText(key, { format, pkcs8 }) : undefined;
      const csr = format === "der" ? der.toString("base64") : requestPem(der).trimEnd();
      const warnings = [...countryWarnings(data.list("country")), ...(await this.#aiaWarnings(FIX_LATER)), ...cut];
      return {
        data: { csr: format === "pem_bundle" && shownKey !== undefined ? `${shownKey}\n${csr}` : csr, key_id: record.id, ...(shownKey === undefined ? {} : { private_key: shownKey, private_key_type: record.type, ...(record.type === "ml-dsa" ? { private_key_parameter_set: record.parameter_set } : {}) }) },
        ...(warnings.length > 0 ? { warnings } : {}),
      };
    });
  }

  async #signer(reference: string): Promise<{ signer: Signer; urls: Awaited<ReturnType<Urls["resolve"]>> }> {
    try {
      const signer = signerFor(await this.#ca.state(), reference, "issuing-certificates");
      return { signer, urls: await this.#urls.resolve(signer, signer.record.id) };
    } catch (error) {
      throw signerProblem(error);
    }
  }

  async signIntermediate(data: FieldData): Promise<Response> {
    const reference = issuerIn(data);
    const output = outputOptions(data);
    const { signer, urls } = await this.#signer(reference);
    pathAsked(data);
    const request = readRequest(data.string("csr"));
    checkKeySize(request.publicKey);
    const commonName = data.string("common_name") || lastPart(request.subject, OID.commonName);
    const names = altNameList(requestedNames(data, commonName));
    const { validity, warnings } = lifetimeOf(data, this.#limits(data, true));
    const maxPathLength = pathBelow(signer, data);
    if (fitToIssuer(validity, signer, data.bool("enforce_leaf_not_after_behavior"))) warnings.push(TRUNCATED);
    const { usages, problems } = caUsages(data);
    const id = data.string("skid") === "" ? undefined : hexId(data.string("skid"));
    const raw = data.bool("use_csr_values");
    const design: Design = {
      subject: raw ? plainSubject(request.subject) : subjectDer({ ...subjectParts(data), commonName, serialNumber: data.string("serial_number") || lastPart(request.subject, OID.serialNumber) }), publicKey: request.publicKey, keyUsages: usages, extKeyUsages: [],
      ca: { maxPathLength }, subjectKeyId: id, names: raw ? [] : names, constraints: raw ? undefined : constraintsFrom(data),
    };
    const extensions = raw ? withRequested(extensionsOf(design, signer, urls), request.extensions) : extensionsOf(design, signer, urls);
    checkOrder(validity);
    checkEncodable(design.names, design.constraints, "error signing cert: ");
    const issued = signCertificate(design, extensions, validity, signerOf(signer), signOptions(data, signer.key.key));
    await this.#config.storage.write([certOp(issued.serial, issued.der)]);
    if (maxPathLength === 0) warnings.push(NO_PATH_FURTHER);
    if (data.has("key_usage")) warnings.push(`Invalid key usage: ${problems.join("; ")}`);
    warnings.unshift(...(await this.#aiaWarnings()), ...(maxPathLength === 0 ? [NO_PATH_SIGNED] : []));
    return {
      data: { ...certificateOutput({ der: issued.der, chain: signer.chain, shownChain: signer.chain }, output), ca_chain: [issued.der, ...signer.chain.map((one) => one.certificate.der)].map((der) => certificateText(der, output)), expiration: issued.expiration, serial_number: colonSerial(issued.serial) }, ...(warnings.length > 0 ? { warnings } : {}),
    };
  }

  /** Signs the certificate of another root, so that it is trusted wherever this CA is. */
  async signSelfIssued(data: FieldData): Promise<Response> {
    const reference = issuerIn(data);
    const [block] = parsePem(data.string("certificate"));
    let given: ParsedCertificate;
    try {
      if (!block) throw new Error("invalid PEM");
      given = parseCertificate(block.der);
    } catch (error) {
      throw badRequest(`error parsing certificate: unable to parse certificate: ${errorMessage(error)}`);
    }
    if (!isCa(given)) throw badRequest("given certificate is not a CA certificate");
    if (!given.subjectDer.equals(given.issuerDer)) throw badRequest("given certificate is not self-issued");
    const { signer, urls } = await this.#signer(reference);
    const own = signer.key.key;
    if (data.bool("require_matching_certificate_algorithms") && given.publicKey.asymmetricKeyType !== own.asymmetricKeyType) throw badRequest("the certificate and the CA have keys of different types");
    const signerId = subjectKeyId(signer.certificate) ?? keyId(own);
    const added = [
      extension.authorityKeyId(signerId), ...(urls.ocsp.length + urls.issuers.length > 0 ? [extension.authorityInfoAccess(urls.ocsp, urls.issuers)] : []), ...(urls.crl.length > 0 ? [extension.crlDistributionPoints(urls.crl)] : []),
    ];
    const replaced: readonly string[] = [OID.authorityKeyId, OID.authorityInfoAccess, OID.crlDistributionPoints];
    // Extensions of other kinds are dropped: nobody here knows what they would promise.
    const extensions = USUAL_ORDER.flatMap((id) => (replaced.includes(id) ? added : given.extensions).filter((one) => one.oid === id));
    const design: Design = { subject: given.subjectDer, publicKey: given.publicKey, keyUsages: [], extKeyUsages: [], ca: undefined, names: [] };
    const validity = { notBefore: BigInt(given.notBefore.getTime()) * 1_000_000n, notAfter: BigInt(given.notAfter.getTime()) * 1_000_000n };
    const issued = signCertificate(design, extensions, validity, signerOf(signer), {}, given.serial);
    return { data: certificateOutput({ der: issued.der, chain: [signer] }, { format: "pem", pkcs8: false, encoder: "modern2026", pkcs12Password: "", jksPassword: "", alias: "" }) };
  }
}

/** Requests with keys that are too short are refused everywhere. */
export function checkKeySize(key: AnyKey): void {
  if (key.asymmetricKeyType === "rsa" && keyBitsOf(key) < 2048) throw badRequest("RSA keys < 2048 bits are unsafe and not supported");
}

/** The longest path a request asks for. -1 stands for any. */
function pathAsked(data: FieldData): number {
  const length = data.number("max_path_length");
  if (length < -1) throw badRequest(`requested max_path_length ${length} is invalid: must be a non-negative integer or -1 for no constraint`);
  return length;
}

/** Longest path below the new CA. It has to be shorter than that of its issuer. */
function pathBelow(signer: Signer, data: FieldData): number {
  const limit = pathLimit(signer);
  const asked = data.number("max_path_length");
  if (limit === undefined) return asked;
  if (limit === 0) throw badRequest("signing certificate has a max path length of zero, and cannot issue further CA certificates");
  if (asked < 0 && !data.has("max_path_length")) return limit - 1;
  if (asked < 0 || asked >= limit) throw badRequest(`requested max_path_length ${asked} is not allowed: the signing CA has a pathLenConstraint of ${limit}, so the intermediate's pathLenConstraint must be a non-negative value less than ${limit}`);
  return asked;
}

function hexId(text: string): Buffer {
  const hex = text.replaceAll(/[:-]/g, "");
  const bad = [...hex].find((char) => !/[\da-fA-F]/.test(char));
  if (bad !== undefined) throw badRequest(`cannot parse requested SKID value as hex: encoding/hex: invalid byte: U+${bad.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")} '${bad}'`);
  if (hex.length % 2 !== 0) throw badRequest("cannot parse requested SKID value as hex: encoding/hex: odd length hex string");
  return Buffer.from(hex, "hex");
}

/** The last value of its kind in a subject. */
export const lastPart = (subject: readonly NamePart[], type: string): string => namePart([...subject].reverse(), type);

/** Adds what a request brought along, as it is. Its key usages take the place of the usual ones. */
export function withRequested(own: readonly Extension[], requested: readonly Extension[]): Extension[] {
  const taken = requested.filter((one) => one.oid !== OID.basicConstraints);
  const isUsage = (one: Extension): boolean => one.oid === OID.keyUsage || one.oid === OID.extKeyUsage;
  return [...own.filter((one) => !isUsage(one) || !taken.some((given) => given.oid === one.oid)), ...taken.filter((one) => isUsage(one) || !own.some((had) => had.oid === one.oid))];
}
