import { generateKeyPairSync, type KeyObject } from "node:crypto";
import { children, explicit, implicit, integer, octetString, parseDer, sequence, tlv, utf8String } from "../src/crypto/asn1.ts";
import { crlEntry, crlPem, createCrl } from "../src/crypto/crl.ts";
import { OID, certificatePem, createCertificate, encodeName, extension, keyId, parseCertificate, randomSerial, type Extension, type GeneralName, type NamePart } from "../src/crypto/x509.ts";

/** Certificates for tests of logins with a client certificate. */

export interface TestCert {
  readonly der: Buffer;
  readonly pem: string;
  readonly key: KeyObject;
  readonly keyPem: string;
  /** Certificates between this one and the root, sent along with it. */
  readonly chain: readonly TestCert[];
}

export interface TestCertSpec {
  readonly cn?: string;
  readonly subject?: readonly NamePart[];
  readonly names?: readonly GeneralName[];
  readonly ca?: boolean;
  /** How many further authorities may stand below this one. */
  readonly depth?: number;
  /** Extended key usages. Client authentication by default for certificates that are no CA. */
  readonly usages?: readonly string[];
  readonly extensions?: readonly Extension[];
  readonly from?: Date;
  readonly to?: Date;
  readonly key?: KeyObject;
  readonly serial?: Buffer;
  readonly type?: "ec" | "rsa";
  /** Leaves out the identifiers of the keys. */
  readonly bare?: boolean;
}

const DAY = 86_400_000;

export function testCert(spec: TestCertSpec, issuer?: TestCert): TestCert {
  const key = spec.key ?? (spec.type === "rsa" ? generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey : generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey);
  const subject = encodeName([...(spec.cn === undefined ? [] : [[OID.commonName, spec.cn] as const]), ...(spec.subject ?? [])]);
  const signer = issuer ? parseCertificate(issuer.der) : undefined;
  const usages = spec.usages ?? (spec.ca ? [] : [OID.clientAuth]);
  const der = createCertificate({
    serial: spec.serial ?? randomSerial(), issuer: signer?.subjectDer ?? subject, subject, publicKey: key,
    notBefore: spec.from ?? new Date(Date.now() - DAY), notAfter: spec.to ?? new Date(Date.now() + 30 * DAY),
    extensions: [
      ...(spec.ca ? [extension.basicConstraints(true, spec.depth), extension.keyUsage(["CertSign", "CRLSign", "DigitalSignature"])] : [extension.keyUsage(["DigitalSignature"])]),
      ...(usages.length > 0 ? [extension.extKeyUsage(usages)] : []),
      ...(spec.bare ? [] : [extension.subjectKeyId(keyId(key)), extension.authorityKeyId(keyId(issuer?.key ?? key))]),
      ...(spec.names ? [extension.subjectAltName(spec.names)] : []), ...(spec.extensions ?? []),
    ],
  }, issuer?.key ?? key);
  return { der, pem: `${certificatePem(der)}\n`, key, keyPem: key.export({ type: "pkcs8", format: "pem" }).toString(), chain: issuer && issuer.chain !== undefined && signer && !signer.issuerDer.equals(signer.subjectDer) ? [issuer, ...issuer.chain] : [] };
}

export const textExtension = (oid: string, text: string): Extension => ({ oid, critical: false, value: utf8String(text) });
export const numberExtension = (oid: string, number: number): Extension => ({ oid, critical: false, value: integer(number) });

/** A critical extension that limits the names below an authority. Entries are DNS names, "@" ones email hosts, "ip:" ones hex of address and mask. */
export function nameConstraints(permitted: readonly string[], excluded: readonly string[] = []): Extension {
  const tree = (name: string): Buffer => sequence(name.startsWith("ip:") ? implicit(7, Buffer.from(name.slice(3), "hex")) : name.startsWith("uri:") ? implicit(6, Buffer.from(name.slice(4))) : implicit(name.startsWith("@") ? 1 : 2, Buffer.from(name.replace(/^@/, ""))));
  const part = (tag: number, names: readonly string[]): Buffer[] => (names.length > 0 ? [tlv(tag, ...names.map(tree))] : []);
  return { oid: OID.nameConstraints, critical: true, value: sequence(...part(0xa0, permitted), ...part(0xa1, excluded)) };
}

/** Puts certificates into an answer of an OCSP responder. They stand outside of what is signed. */
export function embedCertificates(response: Buffer, certificates: readonly TestCert[]): Buffer {
  const [status, body] = children(parseDer(response));
  const [type, inner] = children(children(body!)[0]!);
  const parts = children(parseDer(inner!.content)).map((part) => part.raw);
  return sequence(status!.raw, explicit(0, sequence(type!.raw, octetString(sequence(...parts, explicit(0, sequence(...certificates.map((cert) => cert.der))))))));
}

export function testCrl(issuer: TestCert, revoked: readonly TestCert[], to = new Date(Date.now() + DAY)): string {
  const entries = revoked.map((cert) => crlEntry(parseCertificate(cert.der).serial, new Date()));
  return `${crlPem(createCrl({ issuer: parseCertificate(issuer.der).subjectDer, thisUpdate: new Date(Date.now() - 1000), nextUpdate: to, entries, extensions: [] }, issuer.key))}\n`;
}

/** The leaf and what belongs to it, as a TLS client sends them. */
export const clientTls = (cert: TestCert): { cert: string; key: string } => ({ cert: [cert, ...cert.chain].map((one) => one.pem).join(""), key: cert.keyPem });
