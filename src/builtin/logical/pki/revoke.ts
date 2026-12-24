/** Paths that look up and revoke certificates, and those that give out the revocation lists. */
import type { BackendConfig } from "../../../core/types.ts";
import { parsePem } from "../../../crypto/asn1.ts";
import { crlPem } from "../../../crypto/crl.ts";
import { publicKeyDer, authorityKeyId, isSignedBy, parseCertificate, type ParsedCertificate } from "../../../crypto/x509.ts";
import { listResponse, type FieldData, type PathSpec, named } from "../../../logical/framework.ts";
import type { Response } from "../../../logical/types.ts";
import { formatTimeNs, nowNs } from "../../../util/duration.ts";
import { badRequest, errorMessage, internalError, notFound } from "../../../util/errors.ts";
import { PAGE_FIELDS, pageOf } from "../../token.ts";
import type { Revocations, Revoked } from "./crl.ts";
import { issuerField, type Fields } from "./fields.ts";
import { PASSED_A_PATH, readKeys } from "./keys.ts";
import { barePem } from "./output.ts";
import { colonSerial, dashSerial, findIssuer, noKeyFor, type CaState, type CaStore, type Issuer } from "./state.ts";

/** Reasons a client may give, by RFC 5280. Seven is not used there. */
const REASONS = [0, 1, 2, 3, 4, 5, 6, 8, 9, 10];
const NOT_REVOKED = { revocation_reason: 0, revocation_time: 0, revocation_time_rfc3339: "" };
const NO_CA = "no default issuer currently configured";

const FILES = { pem: "application/pem-certificate-chain", cert: "application/pkix-cert", crl: "application/pkix-crl", crlPem: "application/x-pem-file" };

/** The serial number in a storage key, or undefined when the text isn't one. */
export function storageSerial(text: string): string | undefined {
  const hex = text.replaceAll(/[:-]/g, "").toLowerCase();
  return hex.length > 0 && hex.length <= 128 && hex.length % 2 === 0 && /^[\da-f]+$/.test(hex) ? hex.replace(/..(?=.)/g, "$&-") : undefined;
}

export const revokedTimes = (time: bigint): Record<string, unknown> => ({ revocation_time: Number(time / 1_000_000_000n), revocation_time_rfc3339: formatTimeNs(time) });

/** Finds the issuer that signed a certificate. */
export function issuerOf(state: CaState, certificate: ParsedCertificate): Issuer | undefined {
  return [...state.issuers.values()].find((issuer) => isSignedBy(certificate, issuer.certificate));
}

const file = (contentType: string, body: string | Uint8Array): Response => ({ raw: { status: 200, contentType, body } });
/** Without a CA these paths have nothing to give out. */
const nothing = (contentType: string): Response => ({ raw: { status: 204, contentType, body: "" } });

export class Certificates {
  readonly #config: BackendConfig;
  readonly #ca: CaStore;
  readonly #revocations: Revocations;

  constructor(config: BackendConfig, ca: CaStore, revocations: Revocations) {
    this.#config = config;
    this.#ca = ca;
    this.#revocations = revocations;
  }

  async find(serial: string): Promise<Buffer | undefined> {
    const der = await this.#config.storage.get(`certs/${serial}`);
    return der && Buffer.from(der);
  }

  async isRevoked(serial: string): Promise<boolean> {
    return (await this.#revocations.find(serial)) !== undefined;
  }

  /** Revokes a certificate that was issued here. Its issuer may be gone by now. */
  async revoke(der: Buffer, reason: number): Promise<Response> {
    const certificate = parseCertificate(der);
    const state = await this.#ca.state();
    const own = [...state.issuers.values()].find((issuer) => issuer.certificate.der.equals(der));
    if (own && isSignedBy(certificate, certificate)) throw badRequest(`adding issuer (id: ${own.record.id}) to its own CRL is not allowed`);
    const known = await this.#revocations.find(dashSerial(certificate.serial));
    if (known) return revokedAnswer(known);
    if (certificate.notAfter.getTime() < Date.now()) return { data: undefined, status: 200, warnings: [`certificate with serial ${colonSerial(certificate.serial)} already expired; refusing to add to CRL`] };
    return revokedAnswer(await this.#revocations.revoke(certificate, issuerOf(state, certificate), reason, nowNs()));
  }

  /** The certificate a request names, by its number or itself. One that wasn't stored is stored now. */
  async #given(data: FieldData): Promise<Buffer> {
    if (data.has("serial_number")) {
      const given = data.string("serial_number");
      if (given === "") throw badRequest("The serial number must be provided");
      const key = storageSerial(given);
      const found = key === undefined ? undefined : await this.find(key);
      if (!found) throw badRequest(`certificate with serial ${given} not found.`);
      return found;
    }
    const text = data.string("certificate");
    if (text.length < 75) throw internalError(`provided certificate data was ${PASSED_A_PATH}`);
    const [block] = parsePem(text);
    if (!block) throw internalError("certificate contains no PEM data");
    let certificate: ParsedCertificate;
    try {
      certificate = parseCertificate(block.der);
    } catch (error) {
      throw internalError(`certificate could not be parsed: ${errorMessage(error)}`);
    }
    const serial = dashSerial(certificate.serial);
    const stored = await this.find(serial);
    if (stored?.equals(certificate.der)) return stored;
    if (!issuerOf(await this.#ca.state(), certificate)) throw internalError("unable to verify signature on presented cert from any present issuer in this mount; certificates from previous CAs will need to have their issuing CA and key re-imported if revocation is necessary");
    if (!stored) await this.#config.storage.put(`certs/${serial}`, certificate.der);
    return certificate.der;
  }

  async #revokeGiven(data: FieldData, withKey: boolean): Promise<Response> {
    if (!data.has("serial_number") && !data.has("certificate")) throw badRequest("The serial number or certificate to revoke must be provided.");
    if (data.has("serial_number") && data.has("certificate")) throw badRequest("Must provide either the certificate or the serial to revoke; not both.");
    const reason = data.number("revocation_reason");
    if (!REASONS.includes(reason)) throw badRequest("Invalid reason code provided, see RFC 5280 for valid codes.");
    const keyText = withKey ? data.string("private_key") : "";
    if (withKey && keyText === "") throw badRequest("Must have private key to revoke via the /revoke-with-key path.");
    if (withKey && keyText.length < 64) throw badRequest(`Provided data for private_key was ${PASSED_A_PATH}?`);
    const der = await this.#given(data);
    if (withKey) {
      const [key] = readKeys(keyText);
      if (!key) throw badRequest("failed to parse the provided private key");
      if (!publicKeyDer(key).equals(parseCertificate(der).publicKeyDer)) throw internalError("provided private key does not match certificate's public key");
    }
    return this.revoke(der, reason);
  }

  /** The certificate with this number and what is known about it. */
  async #read(text: string): Promise<{ der: Buffer; status: Record<string, unknown> }> {
    const key = storageSerial(text);
    const der = key === undefined ? undefined : await this.find(key);
    if (!der) throw notFound();
    const revoked = await this.#revocations.find(key!);
    const authority = authorityKeyId(parseCertificate(der));
    const status = revoked ? { revocation_reason: revoked.reason, ...(revoked.issuerId === "" ? {} : { issuer_id: revoked.issuerId }), ...revokedTimes(revoked.time) } : NOT_REVOKED;
    const own = revoked ? undefined : [...(await this.#ca.state()).issuers.values()].find((issuer) => issuer.record.revoked_at !== "" && issuer.certificate.der.equals(der));
    return { der, status: { ...(authority ? { authority_key_id: colonSerial(authority) } : {}), ...status, ...(own ? revokedTimes(BigInt(own.record.revoked_at)) : {}) } };
  }

  async #default(): Promise<Issuer | undefined> {
    const state = await this.#ca.state();
    return state.defaultIssuer === "" ? undefined : findIssuer(state, "default");
  }

  async #list(issuer: Issuer, reference: string, delta: boolean): Promise<Buffer> {
    let list: Buffer | undefined;
    try {
      list = await this.#revocations.list(issuer, delta);
    } catch (error) {
      throw internalError(errorMessage(error));
    }
    if (!list) throw internalError(`unable to find CRL for issuer: id:${issuer.record.id}/ref:${reference}`);
    return list;
  }

  async #rotate(delta: boolean): Promise<Response> {
    const settings = await this.#revocations.settings();
    const useless = delta && !settings.enable_delta;
    if (!useless) await (delta ? this.#revocations.publishDelta() : this.#revocations.publish());
    await this.#revocations.checkSize();
    return { data: { success: true }, ...(useless ? { warnings: ["requested rebuild of delta CRL when delta CRL is not enabled; this is a no-op"] } : {}) };
  }

  paths(): PathSpec[] {
    const given: Fields = {
      serial_number: { type: "string", description: "Serial number of the certificate, as hex with colons or hyphens." }, certificate: { type: "string", description: "The certificate in PEM, for one that wasn't stored." },
      revocation_reason: { type: "int", description: "Reason by RFC 5280, as a number.", default: 0 },
    };
    const { storage } = this.#config;
    const colons = (names: readonly string[]): string[] => names.map((name) => name.replaceAll("-", ":"));
    const listing = (pattern: string, folder: string, summary: string): PathSpec => ({
      pattern, summary, fields: PAGE_FIELDS,
      operations: {
        list: async (_r, data) => {
          const { after, ...options } = pageOf(data);
          return listResponse(colons(await storage.list(folder, { ...options, ...(after === undefined ? {} : { after: after.replaceAll(":", "-") }) })));
        },
      },
    });
    return [
      listing("certs", "certs/", "Lists the serial numbers of the stored certificates."), listing("certs/revoked", "revoked/", "Lists the serial numbers of the revoked certificates."),
      { pattern: "revoke", summary: "Revokes a certificate.", fields: given, operations: { update: (_r, data) => this.#revokeGiven(data, false) } },
      { pattern: "revoke-with-key", summary: "Revokes a certificate for the one who has its private key.", fields: { ...given, private_key: { type: "string", description: "Private key of the certificate in PEM." } }, operations: { update: (_r, data) => this.#revokeGiven(data, true) } },
      { pattern: "crl/rotate", summary: "Makes new revocation lists.", operations: { read: () => this.#rotate(false), update: () => this.#rotate(false) } },
      { pattern: "crl/rotate-delta", summary: "Makes new delta revocation lists.", operations: { read: () => this.#rotate(true), update: () => this.#rotate(true) } },
      ...this.#caFiles(), ...this.#certificatePaths(), ...this.#issuerLists(),
    ];
  }

  /** The default issuer and its lists as files. */
  #caFiles(): PathSpec[] {
    const certificate = (pattern: string, form: "der" | "pem" | "chain", summary: string): PathSpec => ({
      pattern, summary,
      operations: {
        read: async () => {
          const issuer = await this.#default();
          if (!issuer?.key) return nothing(form === "pem" ? FILES.pem : FILES.cert);
          return form === "der" ? file(FILES.cert, issuer.certificate.der) : form === "pem" ? file(FILES.pem, issuer.pem.trimEnd()) : file(FILES.cert, issuer.chain.map((one) => one.pem).join("").trimEnd());
        },
      },
    });
    return [
      certificate("ca", "der", "Gives out the CA certificate in DER."), certificate("ca/pem", "pem", "Gives out the CA certificate in PEM."), certificate("ca_chain", "chain", "Gives out the CA certificate and those above it in PEM."),
      certificate("cert/ca/raw", "der", "Gives out the CA certificate in DER."), certificate("cert/ca/raw/pem", "pem", "Gives out the CA certificate in PEM."),
      {
        pattern: "crl(?<delta>/delta)?(?<pem>/pem)?", summary: "Gives out the revocation list of the default issuer.", fields: { delta: { type: "string" }, pem: { type: "string" } },
        operations: {
          read: async (_r, data) => {
            const issuer = await this.#default();
            if (!issuer?.key) return nothing(data.string("pem") === "" ? FILES.crl : FILES.crlPem);
            const list = await this.#list(issuer, "default", data.string("delta") !== "");
            return data.string("pem") === "" ? file(FILES.crl, list) : file(FILES.crlPem, crlPem(list));
          },
        },
      },
    ];
  }

  #certificatePaths(): PathSpec[] {
    return [
      {
        pattern: "cert/(?<name>ca|ca_chain)", summary: "Shows the CA certificate.", fields: { name: { type: "string" } },
        operations: {
          read: async (_r, data) => {
            const issuer = await this.#default();
            if (!issuer) throw badRequest(NO_CA);
            if (!issuer.key) throw badRequest(noKeyFor(issuer.record));
            const authority = authorityKeyId(issuer.certificate);
            const chain = data.string("name") === "ca" ? undefined : issuer.chain.map((one) => one.pem).join("").trimEnd();
            return { data: { ...(authority ? { authority_key_id: colonSerial(authority) } : {}), ...(chain === undefined ? {} : { ca_chain: chain }), certificate: chain ?? issuer.pem.trimEnd(), ...NOT_REVOKED } };
          },
        },
      },
      {
        pattern: "cert/(?<name>crl|delta-crl)", summary: "Shows the revocation list of the default issuer.", fields: { name: { type: "string" } },
        operations: {
          read: async (_r, data) => {
            const issuer = await this.#default();
            if (!issuer) throw internalError(NO_CA);
            return { data: { certificate: crlPem(await this.#list(issuer, "default", data.string("name") === "delta-crl")), ...NOT_REVOKED } };
          },
        },
      },
      {
        pattern: "cert/(?<serial>[\\da-fA-F:-]+)", summary: "Shows a certificate.", fields: { serial: { type: "string", description: "Serial number of the certificate." } },
        operations: {
          read: async (_r, data) => {
            const { der, status } = await this.#read(data.string("serial"));
            return { data: { certificate: barePem(der), ...status } };
          },
        },
      },
      {
        pattern: "cert/(?<serial>[\\da-fA-F:-]+)/raw(?<pem>/pem)?", summary: "Gives out a certificate as a file.", fields: { serial: { type: "string", description: "Serial number of the certificate." }, pem: { type: "string" } },
        operations: {
          read: async (_r, data) => {
            const key = storageSerial(data.string("serial"));
            const der = key === undefined ? undefined : await this.find(key);
            if (!der) return nothing(data.string("pem") === "" ? FILES.cert : FILES.pem);
            return data.string("pem") === "" ? file(FILES.cert, der) : file(FILES.pem, barePem(der));
          },
        },
      },
    ];
  }

  #issuerLists(): PathSpec[] {
    return [{
      pattern: `issuer/${named("issuer_ref")}/crl(?<delta>/delta)?(?<form>/pem|/der)?`, summary: "Gives out the revocation list of an issuer.", fields: { ...issuerField, delta: { type: "string" }, form: { type: "string" } },
      operations: {
        read: async (_r, data) => {
          const reference = data.string("issuer_ref");
          const issuer = findIssuer(await this.#ca.state(), reference);
          const list = await this.#list(issuer, reference, data.string("delta") !== "");
          const form = data.string("form");
          return form === "" ? { data: { crl: `${crlPem(list)}\n` } } : form === "/pem" ? file(FILES.crlPem, `${crlPem(list)}\n`) : file(FILES.crl, list);
        },
      },
    }];
  }
}

const revokedAnswer = (revoked: Revoked): Response => ({ data: { ...revokedTimes(revoked.time), state: "revoked" } });
