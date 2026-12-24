import { X509Certificate, createPrivateKey } from "node:crypto";
import { badRequest, errorMessage } from "../../../util/errors.ts";
import { UsernameTemplate } from "./template.ts";
import { quote } from "../../../util/quote.ts";

export type CredentialType = "password" | "rsa_private_key" | "client_certificate";

/** Kind of credential of a role with its settings, in the types that a read shows. */
export interface CredentialSettings {
  type: CredentialType;
  config: Record<string, unknown>;
}

const invalid = (why: string): Error => badRequest(`credential_config validation failed: ${why}`);

export function readCredentials(type: string, config: Readonly<Record<string, string>>): CredentialSettings {
  switch (type) {
    case "password": return { type, config: config["password_policy"] ? { password_policy: config["password_policy"] } : {} };
    case "rsa_private_key": return { type, config: privateKeyConfig(config) };
    case "client_certificate": return { type, config: certificateConfig(config) };
    default: throw badRequest(`invalid credential_type ${quote(type)}`);
  }
}

function whole(config: Readonly<Record<string, string>>, name: string): number {
  const text = config[name] ?? "";
  if (text === "") return 0;
  if (!/^[+-]?\d{1,9}$/.test(text)) throw invalid(`1 error(s) decoding:\n\n* cannot parse '${name}' as int: strconv.ParseInt: parsing ${quote(text)}: invalid syntax`);
  return Number(text);
}

function privateKeyConfig(config: Readonly<Record<string, string>>): Record<string, unknown> {
  const bits = whole(config, "key_bits") || 2048;
  const format = config["format"] || "pkcs8";
  if (![2048, 3072, 4096].includes(bits)) throw invalid(`invalid key_bits: ${bits}`);
  if (format !== "pkcs8") throw invalid(`invalid format: ${format}`);
  return { format, key_bits: bits };
}

/** Sizes of keys and hashes by the type of the key. The first one is the default. */
const KEY_SIZES: Readonly<Record<string, readonly number[]>> = { rsa: [2048, 3072, 4096], ec: [256, 224, 384, 521], ed25519: [0] };

function certificateConfig(config: Readonly<Record<string, string>>): Record<string, unknown> {
  const type = config["key_type"] ?? "";
  if (!Object.hasOwn(KEY_SIZES, type)) throw invalid("invalid key_type");
  const sizes = KEY_SIZES[type]!;
  const bits = type === "ed25519" ? 0 : whole(config, "key_bits") || sizes[0]!;
  if (!sizes.includes(bits)) throw invalid("invalid key_bits");
  const signature = whole(config, "signature_bits") || 256;
  if (![256, 384, 512].includes(signature)) throw invalid("invalid signature_bits");
  const template = config["common_name_template"] ?? "";
  if (template === "") throw invalid("missing required common_name_template");
  try {
    new UsernameTemplate(template);
  } catch (error) {
    throw invalid(`failed to create template: ${errorMessage(error)}`);
  }
  const [certificate, key] = [config["ca_cert"] ?? "", config["ca_private_key"] ?? ""];
  if (certificate === "") throw invalid("missing required ca_cert");
  if (key === "") throw invalid("missing required ca_private_key");
  try {
    new X509Certificate(certificate);
    createPrivateKey(key);
  } catch {
    throw invalid("no data found in PEM block");
  }
  return { ca_cert: certificate, ca_private_key: key, common_name_template: template, key_bits: bits, key_type: type, signature_bits: signature };
}
