import { randomBytes, type KeyObject } from "node:crypto";
import type { BackendConfig } from "../../../core/types.ts";
import { encodeCertificate, generateKey, parsePublicKey, parsePublicKeyLine, privateKeyText, publicBlob, publicKeyLine, type SshPublicKey } from "../../../crypto/openssh.ts";
import type { FieldData, FieldSpec } from "../../../logical/framework.ts";
import type { Request, Response } from "../../../logical/types.ts";
import { badRequest, errorMessage, internalError } from "../../../util/errors.ts";
import { sha256Hex } from "../../../util/random.ts";
import { optionMap, splitList, type CaRole } from "./roles.ts";
import { fillIdentity, isTemplate } from "./template.ts";
import { quote } from "../../../util/quote.ts";

const COMMON: Readonly<Record<string, FieldSpec>> = {
  role: { type: "string" },
  ttl: { type: "duration", description: "Lifetime of the certificate." },
  valid_principals: { type: "string", description: "User or host names the certificate is good for, separated by commas." },
  cert_type: { type: "string", default: "user", description: "user or host." },
  key_id: { type: "string", description: "Key id, when the role lets requests choose it." },
  critical_options: { type: "map", description: "Critical options of the certificate." },
  extensions: { type: "map", description: "Extensions of the certificate." },
};

export const SIGN_FIELDS: Readonly<Record<string, FieldSpec>> = { ...COMMON, public_key: { type: "string", description: "Key to sign, as in a .pub file." } };

export const ISSUE_FIELDS: Readonly<Record<string, FieldSpec>> = {
  ...COMMON,
  key_type: { type: "string", default: "rsa", description: "rsa, ec or ed25519." },
  key_bits: { type: "int", description: "Size of the key. 0 picks a good one." },
};

/** Smallest and largest size of an RSA key we make. Bigger ones would keep the server busy for minutes. */
const MIN_RSA = 2048;
const MAX_RSA = 8192;

/** Makes a key pair from the names and sizes the API knows. */
export async function newKey(type: string, bits: number): Promise<KeyObject> {
  switch (type) {
    case "rsa": case "ssh-rsa": {
      const size = bits === 0 ? 4096 : bits;
      if (size < MIN_RSA) throw internalError(`refusing to generate weak ${type} key: ${size} bits < ${MIN_RSA} bits`);
      if (size > MAX_RSA) throw badRequest(`refusing to generate an rsa key above ${MAX_RSA} bits`);
      return generateKey("rsa", size);
    }
    case "ec": {
      const size = bits === 0 ? 256 : bits;
      if (size !== 256 && size !== 384 && size !== 521) throw internalError(`unknown ECDSA key pair algorithm and bits: ${type} / ${size}`);
      return generateKey("ec", size);
    }
    case "ecdsa-sha2-nistp256": return generateKey("ec", 256);
    case "ecdsa-sha2-nistp384": return generateKey("ec", 384);
    case "ecdsa-sha2-nistp521": return generateKey("ec", 521);
    case "ed25519": case "ssh-ed25519": return generateKey("ed25519", 256);
    default: throw internalError(`unknown ssh key pair algorithm: ${type}`);
  }
}

/** Names `allowed_user_key_lengths` may use for a type of key. The first one is shown to people. */
function roleNames(type: string): readonly string[] {
  if (type.includes("ssh-rsa")) return ["rsa", "ssh-rsa"];
  if (type.includes("ed25519")) return ["ed25519", "ssh-ed25519"];
  return ["ecdsa", "ec", type];
}

/** Types whose size is part of the name, so that the number in the role doesn't matter. */
const FIXED_SIZE = new Set(["ssh-ed25519", "ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"]);

function checkKey(role: CaRole, key: SshPublicKey): void {
  const allowed = role.allowed_user_key_lengths;
  if (Object.keys(allowed).length === 0) return;
  const refuse = (why: string): Error => badRequest(`public_key failed to meet the key requirements: ${why}`);
  const known = roleNames(key.type);
  const names = known.filter((name) => Object.hasOwn(allowed, name));
  if (names.length === 0) throw refuse(`key of type ${known[0]} is not allowed`);
  if (names.some((name) => FIXED_SIZE.has(name) || allowed[name]?.includes(key.bits))) return;
  throw refuse(`key is of an invalid size: ${key.bits}`);
}

/** Names in `allowed_user_key_lengths` that count for a wished key type. "ec" is in none of them, so a role with sizes refuses it, as Vault does. */
const NEW_KEY_NAMES: Readonly<Record<string, readonly string[]>> = { rsa: ["rsa", "ssh-rsa"], ed25519: ["ed25519", "ssh-ed25519"], ecdsa: ["ecdsa", "ec"] };

/** Checks the wish for a new key against the sizes of the role. */
function checkNewKey(role: CaRole, type: string, bits: number): void {
  const allowed = role.allowed_user_key_lengths;
  if (Object.keys(allowed).length === 0) return;
  const names = (Object.hasOwn(NEW_KEY_NAMES, type) ? NEW_KEY_NAMES[type]! : []).filter((name) => Object.hasOwn(allowed, name));
  if (names.length === 0) throw badRequest("provided key_type value not in allowed_user_key_types");
  if (!names.some((name) => allowed[name]?.includes(bits))) throw badRequest("provided key_bits value not in list of role's allowed_user_key_types");
}

export interface Authority {
  readonly privateKey: KeyObject;
  readonly publicKey: string;
}

const SKIPPED = "default_extension templating enabled with at least one extension requiring identity templating. However, this request lacked identity entity information, causing one or more extensions to be skipped from the generated certificate.";

/** Everything that decides what goes into a certificate for one request. */
class Signing {
  readonly #role: CaRole;
  readonly #name: string;
  readonly #request: Request;
  readonly #data: FieldData;
  readonly #config: BackendConfig;
  readonly warnings: string[] = [];

  constructor(role: CaRole, request: Request, data: FieldData, config: BackendConfig) {
    this.#role = role;
    this.#name = data.string("role");
    this.#request = request;
    this.#data = data;
    this.#config = config;
  }

  /** Fills in a template from the identity of the caller. Without an identity the text stays as it is. */
  #fill(text: string, templated: boolean): string {
    return templated && this.#request.entityId ? fillIdentity(text, this.#config.system.templateIdentity(this.#request.entityId)) : text;
  }

  keyId(key: SshPublicKey): string {
    const wanted = this.#data.string("key_id");
    if (wanted !== "") {
      if (!this.#role.allow_user_key_ids) throw badRequest("setting key_id is not allowed by role");
      return wanted;
    }
    const format = this.#role.key_id_format || "vault-{{token_display_name}}-{{public_key_hash}}";
    const values: Record<string, string> = { token_display_name: this.#request.displayName, role_name: this.#name, public_key_hash: sha256Hex(key.blob) };
    return format.replace(/\{\{(token_display_name|role_name|public_key_hash)\}\}/g, (_all, name: string) => values[name]!);
  }

  certType(): "user" | "host" {
    const type = this.#data.string("cert_type");
    if (type !== "user" && type !== "host") throw badRequest("cert_type must be either 'user' or 'host'");
    if (type === "user" ? !this.#role.allow_user_certificates : !this.#role.allow_host_certificates) throw badRequest(`cert_type '${type}' is not allowed by role`);
    return type;
  }

  principals(type: "user" | "host"): string[] {
    const role = this.#role;
    let names = [...new Set(splitList(this.#data.string("valid_principals")))].sort();
    if (type === "user") {
      const user = this.#defaultUser();
      if (names.length === 0 && user !== "") names = [user];
    }
    if (names.length === 0) {
      if (role.allow_empty_principals) return [];
      throw badRequest("empty valid principals not allowed by role");
    }
    const text = type === "user" ? role.allowed_users : role.allowed_domains;
    if (splitList(text).length === 0) throw badRequest("role is not configured to allow any principals");
    if (text === "*") return names;
    const templated = type === "user" ? role.allowed_users_template : role.allowed_domains_template;
    const allowed = splitList(this.#allowedText(text, templated));
    const good = (name: string): boolean => type === "user"
      ? allowed.includes(name)
      : allowed.some((domain) => (role.allow_bare_domains && name === domain) || (role.allow_subdomains && name.endsWith(`.${domain}`)));
    for (const name of names) if (!good(name)) throw badRequest(`${name} is not a valid value for valid_principals`);
    return names;
  }

  #defaultUser(): string {
    try {
      return this.#fill(this.#role.default_user, this.#role.default_user_template);
    } catch (error) {
      throw internalError(errorMessage(error));
    }
  }

  #allowedText(text: string, templated: boolean): string {
    try {
      return this.#fill(text, templated);
    } catch (error) {
      throw badRequest(errorMessage(error));
    }
  }

  /** Lifetime in seconds. The longest one of the role counts even when it is above that of the mount. */
  ttl(): number {
    const { system } = this.#config;
    const max = this.#role.max_ttl || system.maxTtl();
    if (!this.#data.has("ttl")) return Math.min(this.#role.ttl || system.defaultTtl(), max);
    const wanted = this.#data.number("ttl") || system.defaultTtl();
    if (wanted > max) throw badRequest(`ttl is larger than maximum allowed ${max}`);
    return wanted;
  }

  criticalOptions(): Record<string, string> {
    const wanted = optionMap(this.#data.map("critical_options"));
    if (Object.keys(wanted).length === 0) return this.#role.default_critical_options;
    if (this.#role.allowed_critical_options !== "") {
      const allowed = this.#role.allowed_critical_options.split(",");
      const bad = Object.keys(wanted).filter((name) => !allowed.includes(name));
      if (bad.length > 0) throw badRequest(`critical options not on allowed list: [${bad.join(" ")}]`);
    }
    return wanted;
  }

  extensions(): Record<string, string> {
    const role = this.#role;
    const wanted = optionMap(this.#data.map("extensions"));
    if (Object.keys(wanted).length === 0) {
      const anonymous = role.default_extensions_template && !this.#request.entityId;
      const known = Object.entries(role.default_extensions).filter(([, value]) => !anonymous || !isTemplate(value));
      if (known.length < Object.keys(role.default_extensions).length) this.warnings.push(SKIPPED);
      return Object.fromEntries(known.map(([name, value]) => [name, this.#allowedText(value, role.default_extensions_template)]));
    }
    if (role.allowed_extensions !== "*") {
      const allowed = role.allowed_extensions.split(",");
      const bad = Object.keys(wanted).filter((name) => !allowed.includes(name));
      if (bad.length > 0) throw badRequest(`extensions [${bad.join(" ")}] are not on allowed list`);
    }
    return wanted;
  }
}

/** Signs a key by the rules of the role and answers with the certificate. */
export function signKey(key: SshPublicKey, role: CaRole, request: Request, data: FieldData, config: BackendConfig, authority: () => Promise<Authority | undefined>): Promise<Response> {
  const signing = new Signing(role, request, data, config);
  const keyId = signing.keyId(key);
  const type = signing.certType();
  const principals = signing.principals(type);
  const ttl = signing.ttl();
  const criticalOptions = signing.criticalOptions();
  const extensions = signing.extensions();
  return authority().then((ca) => {
    if (!ca) throw internalError("failed to read CA private key");
    const now = Math.floor(Date.now() / 1000);
    const algorithm = role.algorithm_signer === "default" ? undefined : role.algorithm_signer;
    const signerType = parsePublicKey(publicBlob(ca.privateKey)).type;
    if (algorithm && signerType !== "ssh-rsa") throw internalError(`failed to generate signed SSH key: failed to restrict signer algorithm: ssh: algorithm ${quote(algorithm)} is not supported for key type ${quote(signerType)}`);
    const serial = randomBytes(8).readBigUInt64BE();
    let certificate: Buffer;
    try {
      certificate = encodeCertificate({ key, serial, type, keyId, principals, validAfter: now - role.not_before_duration, validBefore: now + ttl, criticalOptions, extensions }, ca.privateKey, algorithm);
    } catch (error) {
      throw internalError(errorMessage(error));
    }
    return { data: { serial_number: serial.toString(16), signed_key: publicKeyLine(certificate) }, ...(signing.warnings.length > 0 ? { warnings: signing.warnings } : {}) };
  });
}

export async function sign(role: CaRole, request: Request, data: FieldData, config: BackendConfig, authority: () => Promise<Authority | undefined>): Promise<Response> {
  const text = data.string("public_key");
  if (text === "") throw badRequest("missing public_key");
  let key: SshPublicKey;
  try {
    key = parsePublicKeyLine(text);
  } catch (error) {
    throw badRequest(`failed to parse public_key as SSH key: ${errorMessage(error)}`);
  }
  checkKey(role, key);
  return signKey(key, role, request, data, config, authority);
}

export async function issue(role: CaRole, request: Request, data: FieldData, config: BackendConfig, authority: () => Promise<Authority | undefined>): Promise<Response> {
  checkNewKey(role, data.string("key_type"), data.number("key_bits"));
  const privateKey = await newKey(data.string("key_type"), data.number("key_bits"));
  const key = parsePublicKey(publicBlob(privateKey));
  const response = await signKey(key, role, request, data, config, authority);
  const type = privateKey.asymmetricKeyType!;
  return { ...response, data: { ...response.data, private_key: privateKeyText(privateKey), private_key_type: type } };
}
