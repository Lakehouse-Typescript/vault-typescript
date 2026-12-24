import { generateKeyPairSync } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { isIP } from "node:net";
import { hostname } from "node:os";
import { join } from "node:path";
import { OID, certificatePem, createCertificate, encodeName, extension, keyId, randomSerial, type GeneralName } from "../crypto/x509.ts";

const COMMON_NAME = "2.5.4.3";

/** Makes an authority and a server certificate for a development server, valid for one month. */
export function createDevCertificates(directory: string, hosts: readonly string[]): { caFile: string; certFile: string; keyFile: string } {
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  const notBefore = new Date(Date.now() - 60_000);
  const valid = { notBefore, notAfter: new Date(notBefore.getTime() + 30 * 86_400_000) };
  const authority = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const own = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const issuer = encodeName([[COMMON_NAME, "Vault dev CA"]]);
  const ca = createCertificate({
    serial: randomSerial(), issuer, subject: issuer, ...valid, publicKey: authority.publicKey,
    extensions: [extension.keyUsage(["CertSign", "CRLSign"]), extension.basicConstraints(true), extension.subjectKeyId(keyId(authority.publicKey))],
  }, authority.privateKey);
  const names = [...new Set(["localhost", "127.0.0.1", "::1", hostname(), ...hosts.filter((h) => h !== "" && h !== "0.0.0.0" && h !== "::")])];
  const cert = createCertificate({
    serial: randomSerial(), issuer, subject: encodeName([[COMMON_NAME, "localhost"]]), ...valid, publicKey: own.publicKey,
    extensions: [
      extension.keyUsage(["DigitalSignature", "KeyEncipherment", "KeyAgreement"]), extension.extKeyUsage([OID.serverAuth, OID.clientAuth]), extension.subjectKeyId(keyId(own.publicKey)),
      extension.authorityKeyId(keyId(authority.publicKey)), extension.subjectAltName(names.map((value): GeneralName => (isIP(value) ? { type: "ip", value } : { type: "dns", value }))),
    ],
  }, authority.privateKey);
  const files = { caFile: join(directory, "vault-ca.pem"), certFile: join(directory, "vault-cert.pem"), keyFile: join(directory, "vault-key.pem") };
  writeFileSync(files.caFile, certificatePem(ca));
  writeFileSync(files.certFile, certificatePem(cert));
  writeFileSync(files.keyFile, own.privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
  return files;
}
