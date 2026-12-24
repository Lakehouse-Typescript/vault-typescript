/** Messages of the online certificate status protocol, RFC 6960. */
import { createHash } from "node:crypto";
import { TAG, children, enumerated, expect, explicit, generalizedTime, implicit, inside, octetString, oid, parseDer, readBitString, readOid, sequence, type Asn1Node } from "./asn1.ts";
import { OID, signedDer, type AnyKey, type SignOptions } from "./x509.ts";

const HASHES: Record<string, string> = { [OID.sha1]: "sha1", [OID.sha256]: "sha256", [OID.sha384]: "sha384", [OID.sha512]: "sha512" };
const BASIC_RESPONSE = "1.3.6.1.5.5.7.48.1.1";

export const OCSP_STATUS = { successful: 0, malformedRequest: 1, internalError: 2, tryLater: 3, unauthorized: 6 } as const;

export interface OcspQuestion {
  /** The certificate as the client named it. It is copied into the answer. */
  readonly certId: Buffer;
  readonly hash: string;
  readonly issuerNameHash: Buffer;
  readonly issuerKeyHash: Buffer;
  /** Without a leading zero. */
  readonly serial: Buffer;
}

/** Reads the first certificate a client asks about. */
export function parseOcspRequest(der: Uint8Array): OcspQuestion {
  const [body] = inside(parseDer(der), TAG.sequence);
  const list = inside(body, TAG.sequence).find((part) => part.tag === TAG.sequence);
  return readCertId(expect(inside(inside(list, TAG.sequence)[0], TAG.sequence)[0], TAG.sequence));
}

export function readCertId(certId: Asn1Node): OcspQuestion {
  const [algorithm, name, key, serial] = children(certId);
  const hash = HASHES[readOid(expect(inside(algorithm, TAG.sequence)[0], TAG.oid))];
  if (!hash) throw new Error("unknown hash");
  const number = expect(serial, TAG.integer).content;
  return { certId: certId.raw, hash, issuerNameHash: expect(name, TAG.octetString).content, issuerKeyHash: expect(key, TAG.octetString).content, serial: number.length > 1 && number[0] === 0 ? number.subarray(1) : number };
}

/** Whether a question is about certificates of this issuer. */
export function asksAbout(question: OcspQuestion, issuerDer: Uint8Array, issuerKeyDer: Uint8Array): boolean {
  const digest = (data: Uint8Array): Buffer => createHash(question.hash).update(data).digest();
  const bits = readBitString(inside(parseDer(issuerKeyDer), TAG.sequence)[1]!);
  return digest(issuerDer).equals(question.issuerNameHash) && digest(bits).equals(question.issuerKeyHash);
}

export type OcspStatus = { readonly state: "good" | "unknown" } | { readonly state: "revoked"; readonly time: Date; readonly reason: number };

export interface OcspAnswer {
  readonly certId: Uint8Array;
  readonly status: OcspStatus;
  /** DER of the name of the one who signs. */
  readonly responder: Uint8Array;
  readonly producedAt: Date;
  readonly thisUpdate: Date;
  readonly nextUpdate: Date | undefined;
}

export function createOcspResponse(answer: OcspAnswer, key: AnyKey, options: SignOptions = {}): Buffer {
  const { status } = answer;
  const state = status.state === "revoked" ? explicit(1, generalizedTime(status.time), ...(status.reason === 0 ? [] : [explicit(0, enumerated(status.reason))]))
    : implicit(status.state === "good" ? 0 : 2, Buffer.alloc(0));
  const single = sequence(answer.certId, state, generalizedTime(answer.thisUpdate), ...(answer.nextUpdate ? [explicit(0, generalizedTime(answer.nextUpdate))] : []));
  const body = sequence(explicit(1, answer.responder), generalizedTime(answer.producedAt), sequence(single));
  return sequence(enumerated(OCSP_STATUS.successful), explicit(0, sequence(oid(BASIC_RESPONSE), octetString(signedDer(body, key, options)))));
}

/** An answer that only says why there is none. */
export function ocspFailure(status: number): Buffer {
  return sequence(enumerated(status));
}
