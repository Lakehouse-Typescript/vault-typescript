import { X509Certificate, createPrivateKey, createPublicKey, generateKeyPairSync } from "node:crypto";
import { OID, certificatePem, createCertificate, encodeName, extension, keyId, parseCertificate, randomSerial } from "../crypto/x509.ts";
import { parsePem } from "../crypto/asn1.ts";

/** Common name in certificates. */
const COMMON_NAME = "2.5.4.3";
/** The clock of a server must never decide whether it can talk to the others, so these certificates don't run out. */
const VALID = { notBefore: new Date("2000-01-01T00:00:00Z"), notAfter: new Date("2150-01-01T00:00:00Z") };

/** The certificate authority of one cluster. Its key lives encrypted in the storage of the cluster. */
export interface ClusterAuthority {
  readonly cert: string;
  readonly key: string;
}

/** What a server shows to the others. */
export interface ServerIdentity {
  readonly ca: string;
  readonly cert: string;
  readonly key: string;
}

export function createAuthority(): ClusterAuthority {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const name = encodeName([[COMMON_NAME, "vault cluster"]]);
  const cert = createCertificate({
    serial: randomSerial(), issuer: name, subject: name, ...VALID, publicKey,
    extensions: [extension.basicConstraints(true, 0), extension.keyUsage(["CertSign", "DigitalSignature"]), extension.subjectKeyId(keyId(publicKey))],
  }, privateKey);
  return { cert: certificatePem(cert), key: privateKey.export({ type: "pkcs8", format: "pem" }) as string };
}

/** Makes a certificate that carries the id of a server. */
export function createIdentity(authority: ClusterAuthority, serverId: string): ServerIdentity {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const issuer = parseCertificate(parsePem(authority.cert)[0]!.der);
  const signer = createPrivateKey(authority.key);
  const cert = createCertificate({
    serial: randomSerial(), issuer: issuer.subjectDer, subject: encodeName([[COMMON_NAME, serverId]]), ...VALID, publicKey,
    extensions: [
      extension.basicConstraints(false), extension.keyUsage(["DigitalSignature", "KeyAgreement"]), extension.extKeyUsage([OID.serverAuth, OID.clientAuth]),
      extension.authorityKeyId(keyId(createPublicKey(signer))),
    ],
  }, signer);
  return { ca: authority.cert, cert: certificatePem(cert), key: privateKey.export({ type: "pkcs8", format: "pem" }) as string };
}

/** Id of the server a certificate was made for. */
export function serverIdOf(certificate: X509Certificate): string {
  return /^CN=(.*)$/m.exec(certificate.subject)?.[1] ?? "";
}
