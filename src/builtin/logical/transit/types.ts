import { errorMessage, LogicalError, badRequest, internalError } from "../../../util/errors.ts";
import { decodeBase64 } from "../../../util/base64.ts";

export type KeyKind = "aead" | "ecdsa" | "ed25519" | "rsa" | "hmac";

export interface KeyType {
  readonly name: string;
  readonly kind: KeyKind;
  /** Number that stands for the type in a backup. */
  readonly id: number;
  readonly usages: readonly string[];
  /** Node's name of the cipher and the length of its key. */
  readonly cipher?: "aes-128-gcm" | "aes-256-gcm" | "chacha20-poly1305";
  readonly keyBytes?: number;
  /** Text of a failed decryption. */
  readonly refusal?: string;
  readonly curve?: "prime256v1" | "secp384r1" | "secp521r1";
  /** Name of the key in answers that show public keys. */
  readonly label?: string;
  readonly bits?: number;
}

const aead = (name: string, id: number, cipher: NonNullable<KeyType["cipher"]>, keyBytes: number, refusal = "cipher"): KeyType =>
  ({ name, kind: "aead", id, usages: ["aead-encryption"], cipher, keyBytes, refusal: `${refusal}: message authentication failed` });
const ecdsa = (name: string, id: number, curve: NonNullable<KeyType["curve"]>, label: string): KeyType => ({ name, kind: "ecdsa", id, usages: ["digital-signature"], curve, label });
const rsa = (bits: number, id: number): KeyType => ({ name: `rsa-${bits}`, kind: "rsa", id, usages: ["asymmetric-encryption", "digital-signature"], bits, label: `rsa-${bits}` });

const ALL: readonly KeyType[] = [
  aead("aes128-gcm96", 8, "aes-128-gcm", 16), aead("aes256-gcm96", 0, "aes-256-gcm", 32), aead("chacha20-poly1305", 5, "chacha20-poly1305", 32, "chacha20poly1305"),
  { name: "ed25519", kind: "ed25519", id: 2, usages: ["digital-signature"], label: "ed25519" },
  ecdsa("ecdsa-p256", 1, "prime256v1", "P-256"), ecdsa("ecdsa-p384", 6, "secp384r1", "P-384"), ecdsa("ecdsa-p521", 7, "secp521r1", "P-521"),
  rsa(2048, 3), rsa(3072, 9), rsa(4096, 4),
  { name: "hmac", kind: "hmac", id: 11, usages: ["message-authentication"] },
];

const BY_NAME = new Map(ALL.map((type) => [type.name, type]));
const BY_ID = new Map(ALL.map((type) => [type.id, type]));

export const keyType = (name: string): KeyType | undefined => BY_NAME.get(name);
export const keyTypeById = (id: number): KeyType | undefined => BY_ID.get(id);

/** Types that only the paid editions offer. */
export const PAID_TYPES: ReadonlySet<string> = new Set(["aes128-cbc", "aes256-cbc", "aes128-cmac", "aes192-cmac", "aes256-cmac", "ml-dsa", "slh-dsa", "hybrid"]);
const PARAMETER_SETS: Readonly<Record<string, RegExp>> = { "ml-dsa": /^(?:44|65|87)$/, "slh-dsa": /^slh-dsa-(?:sha2|shake)-(?:128|192|256)[sf]$/ };
const HYBRID_PARTNERS: ReadonlySet<string> = new Set(["ecdsa-p256", "ecdsa-p384", "ecdsa-p521", "ed25519"]);

/** What a request says about a key of a paid type. */
export interface PaidSettings { readonly parameterSet: string; readonly quantumSafe: string; readonly partner: string; readonly keySize: number }

/** Why a key of this type can't be made here: mistakes in the request first, the type last. */
export function paidTypeProblem(name: string, { parameterSet, quantumSafe, partner, keySize }: PaidSettings): string {
  const setProblem = (type: string): string | undefined => (PARAMETER_SETS[type] && !PARAMETER_SETS[type].test(parameterSet) ? `invalid parameter set ${parameterSet} for key type ${type}` : undefined);
  if (name === "hybrid") {
    const why = quantumSafe !== "ml-dsa" ? `invalid PQC key type: ${quantumSafe}` : !HYBRID_PARTNERS.has(partner) ? `invalid key type for hybrid key: ${partner}` : setProblem(quantumSafe);
    if (why) return `invalid config for hybrid key: ${why}`;
  }
  return setProblem(name) ?? (keySize !== 0 ? `key_size is not valid for algorithm ${name}` : `key type ${name} is only available in enterprise versions of Vault`);
}

export const canEncrypt = (type: KeyType): boolean => type.kind === "aead" || type.kind === "rsa";
export const canSign = (type: KeyType): boolean => type.kind === "ecdsa" || type.kind === "ed25519" || type.kind === "rsa";
export const canDerive = (type: KeyType): boolean => type.kind === "aead" || type.kind === "ed25519";

/** Hashes a caller may name, with the name Node knows them by. */
export const TRANSIT_HASHES: ReadonlyMap<string, string> = new Map([
  ["sha1", "sha1"], ["sha2-224", "sha224"], ["sha2-256", "sha256"], ["sha2-384", "sha384"], ["sha2-512", "sha512"],
  ["sha3-224", "sha3-224"], ["sha3-256", "sha3-256"], ["sha3-384", "sha3-384"], ["sha3-512", "sha3-512"],
]);

/** How a failed item counts for the status of a batch. A `quiet` one leaves it at 200. */
export type Severity = "caller" | "server" | "quiet";

/** What went wrong with one operation. A batch shows the bare text, a single request gets the usual answer for the severity. */
export class Problem extends Error {
  override readonly name = "Problem";
  readonly severity: Severity;

  constructor(message: string, severity: Severity = "caller") {
    super(message);
    this.severity = severity;
  }

  toAnswer(prefix = ""): LogicalError {
    return this.severity === "server" ? internalError(prefix + this.message) : badRequest(prefix + this.message);
  }
}

/** Runs the work of a single request and turns a problem into its answer. */
export async function answering<T>(work: () => Promise<T> | T, prefix = ""): Promise<T> {
  try {
    return await work();
  } catch (error) {
    throw error instanceof Problem ? error.toAnswer(prefix) : error;
  }
}

export function decoded(text: string, prefix = "", severity: Severity = "caller"): Buffer {
  try {
    return decodeBase64(text);
  } catch (error) {
    throw new Problem(prefix + errorMessage(error), severity);
  }
}

export const NO_KEY = "encryption key not found";
export const NO_CONTEXT = "missing 'context' for key derivation; the key was created using a derived key, which means additional, per-request information must be included in order to perform operations with the key";
export const TOO_OLD = "ciphertext or signature version is disallowed by policy (too old)";

let lastPause = 0;

/** Lets other requests run when a long batch has kept the process busy for a while. */
export async function breathe(): Promise<void> {
  const now = performance.now();
  if (now - lastPause < 15) return;
  await new Promise<void>((resolve) => { setImmediate(resolve); });
  lastPause = performance.now();
}
