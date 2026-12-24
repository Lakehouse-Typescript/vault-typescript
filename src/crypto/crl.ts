/** Certificate revocation lists. */
import { TAG, children, enumerated, expect, explicit, inside, integer, parseDer, readBytes, readInteger, readTime, sequence, time, toPem, type Asn1Node } from "./asn1.ts";
import { OID, decodeExtensions, encodeExtension, signatureAlgorithm, signedDer, verifyDer, type AnyKey, type Extension, type SignOptions } from "./x509.ts";

export interface CrlSpec {
  /** DER of the name of the issuer. */
  readonly issuer: Uint8Array;
  readonly thisUpdate: Date;
  readonly nextUpdate: Date;
  /** Entries in DER, see `crlEntry`. There may be more than a call takes arguments. */
  readonly entries: readonly Uint8Array[];
  readonly extensions: readonly Extension[];
}

export function crlEntry(serial: Uint8Array, revoked: Date, extensions: readonly Extension[] = []): Buffer {
  return sequence(integer(serial), time(revoked), ...(extensions.length > 0 ? [sequence(...extensions.map(encodeExtension))] : []));
}

/** The reason of an entry. "Unspecified" is not written, as RFC 5280 asks. */
export function reasonExtensions(reason: number): Extension[] {
  return reason === 0 ? [] : [{ oid: OID.crlReason, critical: false, value: enumerated(reason) }];
}

export const crlNumber = (number: number): Extension => ({ oid: OID.crlNumber, critical: false, value: integer(number) });
export const deltaOf = (number: number): Extension => ({ oid: OID.deltaCrl, critical: true, value: integer(number) });

export function createCrl(spec: CrlSpec, key: AnyKey, options: SignOptions = {}): Buffer {
  return signedDer(sequence(
    integer(1), signatureAlgorithm(key, options), spec.issuer, time(spec.thisUpdate), time(spec.nextUpdate),
    ...(spec.entries.length > 0 ? [sequence(Buffer.concat(spec.entries))] : []), explicit(0, sequence(...spec.extensions.map(encodeExtension))),
  ), key, options);
}

export interface ParsedCrl {
  readonly issuerDer: Buffer;
  readonly thisUpdate: Date;
  readonly nextUpdate: Date | undefined;
  readonly entries: readonly { readonly serial: Buffer; readonly revoked: Date; readonly extensions: readonly Extension[] }[];
  readonly extensions: readonly Extension[];
  isSignedBy(key: AnyKey): boolean;
}

export function parseCrl(der: Uint8Array): ParsedCrl {
  const [body, algorithm, signature] = inside(parseDer(der), TAG.sequence);
  const parts = inside(body, TAG.sequence);
  let at = 0;
  if (parts[0]?.tag === TAG.integer) readInteger(parts[at++]!);
  expect(parts[at++], TAG.sequence);
  const issuer = expect(parts[at++], TAG.sequence);
  const thisUpdate = readTime(parts[at++] ?? expect(undefined, TAG.utcTime));
  const isTime = (node: Asn1Node | undefined): boolean => node?.tag === TAG.utcTime || node?.tag === TAG.generalizedTime;
  const nextUpdate = isTime(parts[at]) ? readTime(parts[at++]!) : undefined;
  const list = parts[at]?.tag === TAG.sequence ? children(parts[at++]!) : [];
  const more = parts[at]?.tag === 0xa0 ? children(parts[at]!)[0] : undefined;
  return {
    issuerDer: issuer.raw, thisUpdate, nextUpdate,
    entries: list.map((entry) => {
      const [serial, revoked, extensions] = inside(entry, TAG.sequence);
      return { serial: positive(expect(serial, TAG.integer).content), revoked: readTime(revoked!), extensions: extensions ? decodeExtensions(extensions) : [] };
    }),
    extensions: more ? decodeExtensions(more) : [],
    isSignedBy: (key) => verifyDer(body!.raw, expect(algorithm, TAG.sequence), readBytes(signature), key),
  };
}

function positive(bytes: Buffer): Buffer {
  return bytes.length > 1 && bytes[0] === 0 ? bytes.subarray(1) : bytes;
}

export const crlPem = (der: Uint8Array): string => toPem("X509 CRL", der);
