/** The forms in which certificates and keys are handed out. */
import { createJavaKeyStore, createPkcs12, type Pkcs12Encoder } from "../../../crypto/keystore.ts";
import { MlDsaKey } from "../../../crypto/ml-dsa.ts";
import { keyTypeOf, privateKeyDer, privateKeyPem } from "../../../crypto/pkcs.ts";
import { certificatePem, type AnyKey } from "../../../crypto/x509.ts";
import type { FieldData } from "../../../logical/framework.ts";
import { badRequest } from "../../../util/errors.ts";
import type { Issuer } from "./state.ts";
import { quote } from "../../../util/quote.ts";

const FORMATS = ["pem", "der", "pem_bundle", "pkcs12_bundle", "jks_bundle"] as const;

export interface OutputOptions {
  readonly format: (typeof FORMATS)[number];
  readonly pkcs8: boolean;
  readonly encoder: Pkcs12Encoder;
  readonly pkcs12Password: string;
  readonly jksPassword: string;
  readonly alias: string;
}

export function outputOptions(data: FieldData): OutputOptions {
  const format = FORMATS.find((name) => name === data.string("format"));
  if (!format) throw badRequest('the "format" parameter must be "pem", "der", "pem_bundle", "pkcs12_bundle" or "jks_bundle"');
  const encoder = data.string("pkcs12_encoder");
  if (format === "pkcs12_bundle" && encoder !== "modern2026" && encoder !== "modern2023") throw badRequest(`invalid "pkcs12_encoder" parameter: encoder must be "modern2026" or "modern2023"; received: ${quote(encoder)}`);
  return { format, pkcs8: data.string("private_key_format") === "pkcs8", encoder: encoder === "modern2023" ? encoder : "modern2026", pkcs12Password: data.string("pkcs12_password"), jksPassword: data.string("jks_password"), alias: data.string("jks_private_key_alias") || "1" };
}

/** PEM without a line end, the way it stands in most answers. */
export const barePem = certificatePem;

export const certificateText = (der: Uint8Array, options: Pick<OutputOptions, "format">): string => (options.format === "der" ? Buffer.from(der).toString("base64") : barePem(der));

export interface CertificateOutput {
  readonly der: Buffer;
  readonly key?: AnyKey | undefined;
  /** What stands behind the certificate in a bundle. */
  readonly chain: readonly Issuer[];
  /** The chain without the parts the caller doesn't want. */
  readonly shownChain?: readonly Issuer[];
}

/** The fields of an answer that depend on the format. */
export function certificateOutput(out: CertificateOutput, options: OutputOptions): Record<string, unknown> {
  const shown = out.shownChain ?? out.chain;
  const issuer = out.chain[0]?.certificate.der ?? out.der;
  if (options.format === "pkcs12_bundle" || options.format === "jks_bundle") {
    const content = { key: out.key, certificates: [out.der, ...shown.map((one) => one.certificate.der)] };
    const store = options.format === "pkcs12_bundle" ? createPkcs12(content, options.pkcs12Password, options.encoder) : createJavaKeyStore(content, options.jksPassword, options.alias);
    return { certificate: store.toString("base64"), issuing_ca: barePem(issuer) };
  }
  const text = (der: Uint8Array): string => certificateText(der, options);
  const key = out.key ? { private_key: privateKeyText(out.key, options), private_key_type: keyTypeOf(out.key) ?? "", ...(out.key instanceof MlDsaKey ? { private_key_parameter_set: out.key.asymmetricKeyType } : {}) } : {};
  // The key in a bundle keeps its older form, whatever the option says.
  const bundle = options.format === "pem_bundle" ? [...(out.key ? [privateKeyText(out.key, { format: "pem", pkcs8: false })] : []), ...[out.der, ...out.chain.map((one) => one.certificate.der)].map(barePem)] : [];
  return {
    certificate: bundle.length > 0 ? bundle.join("\n") : text(out.der), issuing_ca: text(issuer), ...(out.shownChain && shown.length > 0 ? { ca_chain: shown.map((one) => text(one.certificate.der)) } : {}), ...key,
  };
}

/** A private key as PEM, or in base64 for the DER format. */
export function privateKeyText(key: AnyKey, options: Pick<OutputOptions, "format" | "pkcs8">): string {
  return options.format === "der" ? privateKeyDer(key, options.pkcs8).der.toString("base64") : privateKeyPem(key, options.pkcs8);
}
