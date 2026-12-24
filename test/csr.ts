import { generateKeyPairSync, type KeyObject } from "node:crypto";
import { createRequest } from "../src/crypto/pkcs.ts";
import { OID, encodeName, extension, type Extension, type GeneralName } from "../src/crypto/x509.ts";

const TYPES: Record<string, string> = { CN: OID.commonName, O: OID.organization, OU: OID.organizationalUnit, C: OID.country, SERIAL: OID.serialNumber, UID: OID.userId };

/** DER of a certificate request for tests. */
export function testCsr(spec: { subject?: [string, string][]; names?: GeneralName[]; extensions?: Extension[]; key?: KeyObject }): Buffer {
  const key = spec.key ?? generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
  const extensions = [...(spec.names ? [extension.subjectAltName(spec.names)] : []), ...(spec.extensions ?? [])];
  return createRequest({ subject: encodeName((spec.subject ?? []).map(([type, value]) => [TYPES[type]!, value])), extensions }, key);
}
