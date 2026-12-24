import { Area, Collection, Setting } from "./area.ts";
import { fromBase64, toBase64, type Bytes } from "./bytes.ts";
import type { VaultConnection } from "./connection.ts";
import { VaultError, invalidArgument, isVaultError } from "./errors.ts";
import { wrapForImport } from "./key-wrap.ts";
import type { CallOptions, Duration, VaultResponse, WithRaw } from "./types.ts";
import { checkName, fromWire, isPlainObject } from "./wire.ts";

/** Kinds of keys. */
export type TransitKeyType =
  | "aes128-gcm96" | "aes256-gcm96" | "chacha20-poly1305" | "aes128-cbc" | "aes256-cbc" | "aes128-cmac" | "aes192-cmac" | "aes256-cmac"
  | "ecdsa-p256" | "ecdsa-p384" | "ecdsa-p521" | "ed25519" | "rsa-2048" | "rsa-3072" | "rsa-4096" | "hmac" | "ml-dsa" | "slh-dsa" | "hybrid" | "managed_key" | (string & {});

/** Hash functions of the engine. */
export type HashAlgorithm = "sha1" | "sha2-224" | "sha2-256" | "sha2-384" | "sha2-512" | "sha3-224" | "sha3-256" | "sha3-384" | "sha3-512" | "none" | (string & {});

/** A named key with its versions. The secret part stays in the server. */
export interface TransitKey {
  readonly name: string;
  readonly type: TransitKeyType;
  readonly latestVersion: number;
  readonly minAvailableVersion: number;
  readonly minDecryptionVersion: number;
  readonly minEncryptionVersion: number;
  /** By version: the creation time in Unix seconds, or for key pairs their public half. */
  readonly keys: Readonly<Record<string, number | TransitPublicKey>>;
  readonly derived: boolean;
  readonly convergentEncryption?: boolean;
  readonly convergentEncryptionVersion?: number;
  readonly kdf?: string;
  readonly exportable: boolean;
  readonly allowPlaintextBackup: boolean;
  readonly deletionAllowed: boolean;
  /** Seconds between automatic rotations. 0 means none. */
  readonly autoRotatePeriod: number;
  readonly importedKey: boolean;
  readonly importedKeyAllowRotation?: boolean;
  readonly keySize?: number;
  readonly parameterSet?: string;
  readonly hybridKeyTypeEc?: string;
  readonly hybridKeyTypePqc?: string;
  readonly keyUsages?: readonly string[];
  readonly latestVersionType?: string;
  readonly supportsEncryption: boolean;
  readonly supportsDecryption: boolean;
  readonly supportsDerivation: boolean;
  readonly supportsSigning: boolean;
  /** OpenBao: true for a key that waits for its deletion. */
  readonly softDeleted?: boolean;
}

/** The public part of one version. */
export interface TransitPublicKey {
  readonly name: string;
  readonly creationTime: string;
  readonly publicKey: string;
  readonly certificateChain?: string;
  readonly hybridPublicKey?: string;
}

/** Kind and rights of a new key. */
export interface TransitKeySettings {
  /** "aes256-gcm96" by default. */
  readonly type?: TransitKeyType;
  /** Derives a key per `context`, which every call then has to give. */
  readonly derived?: boolean;
  /** The same text gives the same ciphertext. Needs `derived`. */
  readonly convergentEncryption?: boolean;
  readonly exportable?: boolean;
  readonly allowPlaintextBackup?: boolean;
  readonly autoRotatePeriod?: Duration;
  /** Bytes of an "hmac" key, 32 to 512. */
  readonly keySize?: number;
  /** For ML-DSA and SLH-DSA keys, such as "44", "65" or "87". */
  readonly parameterSet?: string;
  readonly hybridKeyTypeEc?: string;
  readonly hybridKeyTypePqc?: string;
  readonly managedKeyName?: string;
  readonly managedKeyId?: string;
}

/** Limits that can change later. */
export interface TransitKeyConfig {
  /** Older versions decrypt nothing any more. */
  readonly minDecryptionVersion?: number;
  /** 0 means the newest version. */
  readonly minEncryptionVersion?: number;
  readonly deletionAllowed?: boolean;
  /** Once on, it stays on. */
  readonly exportable?: boolean;
  /** Once on, it stays on. */
  readonly allowPlaintextBackup?: boolean;
  readonly autoRotatePeriod?: Duration;
}

/** Context and version for one call. */
export interface TransitOptions extends CallOptions {
  /** For derived keys: the context that picks the key. */
  readonly context?: Bytes | undefined;
  /** An older version of the key. The newest one by default. */
  readonly keyVersion?: number | undefined;
}

/** How to encrypt. */
export interface EncryptOptions extends TransitOptions {
  /** Data that the ciphertext is bound to. Decryption needs the same. */
  readonly associatedData?: Bytes | undefined;
  /** For keys that work with one: the nonce. Never use one twice. */
  readonly nonce?: Uint8Array | undefined;
  /** For RSA keys: "oaep" or "pkcs1v15". */
  readonly paddingScheme?: "oaep" | "pkcs1v15" | undefined;
}

/** How to decrypt. Use the same context and associated data as before. */
export type DecryptOptions = Omit<EncryptOptions, "keyVersion">;

/** How to hash and sign. */
export interface SignOptions extends TransitOptions {
  /** Hash for ECDSA and RSA keys. "sha2-256" by default. */
  readonly hashAlgorithm?: HashAlgorithm | undefined;
  /** The input is a hash already. */
  readonly prehashed?: boolean | undefined;
  /** For RSA keys. "pss" by default. */
  readonly signatureAlgorithm?: "pss" | "pkcs1v15" | (string & {}) | undefined;
  /** Form of ECDSA signatures. "jws" fits JSON Web Tokens. */
  readonly marshalingAlgorithm?: "asn1" | "jws" | undefined;
  /** For PSS: "auto", "hash" or a number of bytes. */
  readonly saltLength?: string | number | undefined;
}

/** Encrypted text such as "vault:v1:…", with the version of its key. */
export interface Ciphertext {
  /** Text such as "vault:v1:…". */
  readonly ciphertext: string;
  readonly keyVersion: number;
}

/** A signature such as "vault:v1:…", with the version of its key. */
export interface Signature {
  /** Text such as "vault:v1:…". */
  readonly signature: string;
  readonly keyVersion: number;
  /** For derived Ed25519 keys: the public key of this context, in base64. */
  readonly publicKey?: string;
}

/** One entry of a batch: a result, or the reason why this entry failed. */
export type BatchResult<T> = (T & { readonly error?: undefined }) | { readonly error: string };

/** The keys of the transit engine. */
export class TransitKeys extends Collection<TransitKey, TransitKeySettings> {
  /** @internal */
  constructor(vault: VaultConnection, mount: string) {
    super(vault, mount, "keys");
  }

  /** Changes the rules of an existing key. */
  configure(name: string, config: TransitKeyConfig, options?: CallOptions): Promise<void> {
    return this.tell("POST", `${this.path(name)}/config`, config, options, true);
  }

  /** Adds a new version, which encrypts and signs from now on. Returns the changed key. */
  rotate(name: string, options?: CallOptions): Promise<WithRaw<TransitKey>> {
    return this.call<TransitKey>("POST", `${this.path(name)}/rotate`, {}, options);
  }

  /** Removes versions below this one for good. */
  trim(name: string, minAvailableVersion: number, options?: CallOptions): Promise<void> {
    return this.tell("POST", `${this.path(name)}/trim`, { minAvailableVersion }, options, true);
  }

  /** The key itself, by version, for exportable keys. */
  async export(name: string, kind: "encryption-key" | "signing-key" | "hmac-key" | "public-key" | "certificate-chain", options?: CallOptions & { /** One version, or "latest". All by default. */ readonly version?: number | "latest" }): Promise<Record<string, string>> {
    const version = options?.version === undefined ? "" : `/${options.version}`;
    const answer = await this.call<{ keys: Record<string, string> }>("GET", `export/${kind}/${checkName(name)}${version}`, undefined, options);
    return answer.keys;
  }

  /** All versions as one text, which `restore` takes. The key must allow it. */
  async backup(name: string, options?: CallOptions): Promise<string> {
    return (await this.call<{ backup: string }>("GET", `backup/${checkName(name)}`, undefined, options)).backup;
  }

  /** Brings a backup back, under its old name or a new one. */
  restore(backup: string, options?: CallOptions & { readonly name?: string; /** Replaces an existing key. */ readonly force?: boolean }): Promise<void> {
    return this.tell("POST", options?.name === undefined ? "restore" : `restore/${checkName(options.name)}`, { backup, force: options?.force }, options);
  }

  /**
   * Brings your own key: raw bytes for symmetric keys, PKCS #8 in DER for private ones. The key leaves this process encrypted for the server only.
   *
   * @example
   * ```ts
   * await vault.transit().keys.import("orders", crypto.getRandomValues(new Uint8Array(32)), { type: "aes256-gcm96" });
   * ```
   */
  async import(name: string, key: Uint8Array, settings: Omit<TransitKeySettings, "convergentEncryption" | "managedKeyId" | "managedKeyName"> & { readonly type: TransitKeyType; /** Lets the server rotate it later. */ readonly allowRotation?: boolean }, options?: CallOptions): Promise<void> {
    await this.tell("POST", `${this.path(name)}/import`, { ...settings, ciphertext: await this.#wrap(key, options), hashFunction: "SHA256" }, options);
  }

  /** Adds your own key as the next version of an imported key. */
  async importVersion(name: string, key: Uint8Array, options?: CallOptions): Promise<void> {
    await this.tell("POST", `${this.path(name)}/import_version`, { ciphertext: await this.#wrap(key, options), hashFunction: "SHA256" }, options);
  }

  async #wrap(key: Uint8Array, options: CallOptions | undefined): Promise<string> {
    const { publicKey } = await this.call<{ publicKey: string }>("GET", "wrapping_key", undefined, options);
    return wrapForImport(key, publicKey, "SHA-256");
  }

  /** A certificate request for the key pair, in PEM. */
  async createCsr(name: string, options?: CallOptions & { readonly version?: number; /** A request to take the subject from, in PEM. */ readonly template?: string }): Promise<string> {
    return (await this.call<{ csr: string }>("POST", `${this.path(name)}/csr`, { version: options?.version, csr: options?.template }, options, { idempotent: true })).csr;
  }

  /** Stores the certificates that belong to a version of the key pair. */
  setCertificateChain(name: string, certificateChain: string, options?: CallOptions & { readonly version?: number }): Promise<void> {
    return this.tell("POST", `${this.path(name)}/set-certificate`, { certificateChain, version: options?.version }, options, true);
  }
}

/**
 * Encryption, signatures and random bytes as a service. Get it with `vault.transit()`.
 * Text goes in as UTF-8 and bytes as they are; the client takes care of base64.
 *
 * @example
 * ```ts
 * const transit = vault.transit();
 * await transit.keys.write("orders", { type: "aes256-gcm96" });
 * const { ciphertext } = await transit.encrypt("orders", "card 4111");
 * const text = await transit.decryptText("orders", ciphertext);
 * ```
 */
export class Transit extends Area {
  readonly keys: TransitKeys;
  /** Settings for all keys. */
  readonly keyDefaults: Setting<{ readonly disableUpsert: boolean }>;
  /** Number of keys to keep in memory. 0 means all. */
  readonly cache: Setting<{ readonly size: number }>;

  constructor(vault: VaultConnection, mount = "transit") {
    super(vault, mount);
    this.keys = new TransitKeys(vault, mount);
    this.keyDefaults = new Setting(vault, mount, "config/keys");
    this.cache = new Setting(vault, mount, "cache-config");
  }

  #use<T>(what: string, key: string, body: object, options: CallOptions | undefined, idempotent = true): Promise<WithRaw<T>> {
    return this.call<T>("POST", `${what}/${checkName(key)}`, body, options, { idempotent });
  }

  async encrypt(key: string, plaintext: Bytes, options: EncryptOptions = {}): Promise<WithRaw<Ciphertext>> {
    return this.#use<Ciphertext>("encrypt", key, { plaintext: toBase64(plaintext), ...encryptFields(options) }, options);
  }

  /** The bytes behind a ciphertext. */
  async decrypt(key: string, ciphertext: string, options: DecryptOptions = {}): Promise<Uint8Array> {
    return fromBase64((await this.#use<{ plaintext: string }>("decrypt", key, { ciphertext, ...encryptFields(options) }, options)).plaintext);
  }

  /** The text behind a ciphertext. */
  async decryptText(key: string, ciphertext: string, options: DecryptOptions = {}): Promise<string> {
    return new TextDecoder().decode(await this.decrypt(key, ciphertext, options));
  }

  /**
   * Encrypts many texts in one call. Results come in the same order, and one bad entry does not stop the others.
   *
   * @example
   * ```ts
   * const results = await vault.transit().encryptBatch("orders", [{ plaintext: "a" }, { plaintext: "b" }]);
   * for (const result of results) console.log(result.error ?? result.ciphertext);
   * ```
   */
  encryptBatch(key: string, items: readonly (Omit<EncryptOptions, keyof CallOptions> & { readonly plaintext: Bytes })[], options?: CallOptions): Promise<BatchResult<Ciphertext>[]> {
    return this.#batch<Ciphertext>("encrypt", key, items.map((item) => ({ plaintext: toBase64(item.plaintext), ...encryptFields(item) })), {}, options);
  }

  /** Decrypts many texts in one call. */
  async decryptBatch(key: string, items: readonly (Omit<DecryptOptions, keyof CallOptions> & { readonly ciphertext: string })[], options?: CallOptions): Promise<BatchResult<{ readonly plaintext: Uint8Array }>[]> {
    const results = await this.#batch<{ plaintext: string }>("decrypt", key, items.map((item) => ({ ciphertext: item.ciphertext, ...encryptFields(item) })), {}, options);
    return results.map((result) => (result.error === undefined ? { plaintext: fromBase64(result.plaintext) } : { error: result.error }));
  }

  /** Encrypts a ciphertext again with the newest version of the key. The text stays inside the server. */
  rewrap(key: string, ciphertext: string, options: TransitOptions & { readonly nonce?: Uint8Array } = {}): Promise<WithRaw<Ciphertext>> {
    return this.#use<Ciphertext>("rewrap", key, { ciphertext, ...encryptFields(options) }, options);
  }

  /** `rewrap` for many ciphertexts in one call. */
  rewrapBatch(key: string, items: readonly (Omit<TransitOptions, keyof CallOptions> & { readonly ciphertext: string })[], options?: CallOptions): Promise<BatchResult<Ciphertext>[]> {
    return this.#batch<Ciphertext>("rewrap", key, items.map((item) => ({ ciphertext: item.ciphertext, ...encryptFields(item) })), {}, options);
  }

  /** Makes a fresh key for your own encryption, with its ciphertext to store next to your data. */
  async createDataKey(key: string, options: TransitOptions & { /** 128, 256 or 512. 256 by default. */ readonly bits?: 128 | 256 | 512 } = {}): Promise<Ciphertext & { readonly plaintext: Uint8Array }> {
    const made = await this.call<Ciphertext & { plaintext: string }>("POST", `datakey/plaintext/${checkName(key)}`, { bits: options.bits, ...contextFields(options) }, options, { idempotent: true });
    return typedKey(made, { plaintext: fromBase64(made.plaintext) });
  }

  /** Like `createDataKey`, and gives only the ciphertext. */
  createWrappedDataKey(key: string, options: TransitOptions & { readonly bits?: 128 | 256 | 512 } = {}): Promise<WithRaw<Ciphertext>> {
    return this.call<Ciphertext>("POST", `datakey/wrapped/${checkName(key)}`, { bits: options.bits, ...contextFields(options) }, options, { idempotent: true });
  }

  sign(key: string, input: Bytes, options: SignOptions = {}): Promise<WithRaw<Signature>> {
    return this.#use<Signature>("sign", key, { input: toBase64(input), ...signFields(options), ...contextFields(options) }, options);
  }

  /** Signs many inputs in one call. */
  signBatch(key: string, items: readonly { readonly input: Bytes; readonly context?: Bytes }[], options: SignOptions = {}): Promise<BatchResult<Signature>[]> {
    return this.#batch<Signature>("sign", key, items.map((item) => ({ input: toBase64(item.input), ...contextFields(item) })), { ...signFields(options), keyVersion: options.keyVersion }, options);
  }

  /** True when the signature fits the input. */
  async verify(key: string, input: Bytes, signature: string, options: Omit<SignOptions, "keyVersion"> = {}): Promise<boolean> {
    return (await this.#use<{ valid: boolean }>("verify", key, { input: toBase64(input), signature, ...signFields(options), ...contextFields(options) }, options)).valid;
  }

  /** Checks many signatures in one call. */
  verifyBatch(key: string, items: readonly { readonly input: Bytes; readonly signature: string; readonly context?: Bytes }[], options: Omit<SignOptions, "keyVersion"> = {}): Promise<{ readonly valid: boolean; readonly error?: string }[]> {
    return this.#batch<{ valid: boolean }>("verify", key, items.map((item) => ({ input: toBase64(item.input), signature: item.signature, ...contextFields(item) })), signFields(options), options) as Promise<{ valid: boolean; error?: string }[]>;
  }

  /** A keyed hash, as text such as "vault:v1:…". */
  async hmac(key: string, input: Bytes, options: CallOptions & { readonly algorithm?: HashAlgorithm; readonly keyVersion?: number } = {}): Promise<string> {
    return (await this.#use<{ hmac: string }>("hmac", key, { input: toBase64(input), algorithm: options.algorithm, keyVersion: options.keyVersion }, options)).hmac;
  }

  async verifyHmac(key: string, input: Bytes, hmac: string, options: CallOptions & { readonly algorithm?: HashAlgorithm } = {}): Promise<boolean> {
    return (await this.#use<{ valid: boolean }>("verify", key, { input: toBase64(input), hmac, hashAlgorithm: options.algorithm }, options)).valid;
  }

  /** A plain hash in hex. */
  async hash(input: Bytes, options: CallOptions & { readonly algorithm?: HashAlgorithm } = {}): Promise<string> {
    return (await this.call<{ sum: string }>("POST", "hash", { input: toBase64(input), algorithm: options.algorithm }, options, { idempotent: true })).sum;
  }

  /** Random bytes. */
  async random(bytes = 32, options: CallOptions & { /** Where they come from. "platform" by default. */ readonly source?: "platform" | "seal" | "all" } = {}): Promise<Uint8Array> {
    if (!Number.isInteger(bytes) || bytes < 1) throw invalidArgument("The number of bytes is a whole number from 1.");
    return fromBase64((await this.call<{ randomBytes: string }>("POST", options.source === undefined ? "random" : `random/${options.source}`, { bytes }, options, { idempotent: true })).randomBytes);
  }

  async #batch<T>(what: string, key: string, items: readonly object[], body: object, options: CallOptions | undefined): Promise<BatchResult<T>[]> {
    if (items.length === 0) return [];
    let data: unknown;
    try {
      const answer: VaultResponse = await this.send("POST", `${what}/${checkName(key)}`, { ...body, batchInput: items }, options, { idempotent: true });
      data = answer.data;
    } catch (error) {
      // With one bad entry the whole call says 400, and the results are still there.
      if (!isVaultError(error, "BAD_REQUEST") || !isPlainObject(error.raw)) throw error;
      data = error.raw["data"];
      if (!isPlainObject(data)) throw error;
    }
    const results = isPlainObject(data) ? data["batch_results"] : undefined;
    if (!Array.isArray(results) || results.length !== items.length) throw new VaultError("INVALID_RESPONSE", `${this.at(what)}/${key}: the server sent ${Array.isArray(results) ? results.length : "no"} results for ${items.length} entries`);
    return results.map((result) => fromWire<BatchResult<T>>(result));
  }
}

function contextFields(options: { readonly context?: Bytes | undefined; readonly keyVersion?: number | undefined }): object {
  return { context: options.context === undefined ? undefined : toBase64(options.context), keyVersion: options.keyVersion };
}

function encryptFields(options: Omit<EncryptOptions, keyof CallOptions>): object {
  return {
    ...contextFields(options), associatedData: options.associatedData === undefined ? undefined : toBase64(options.associatedData),
    nonce: options.nonce === undefined ? undefined : toBase64(options.nonce), paddingScheme: options.paddingScheme,
  };
}

function signFields(options: Omit<SignOptions, keyof CallOptions>): object {
  const { hashAlgorithm, prehashed, signatureAlgorithm, marshalingAlgorithm, saltLength } = options;
  return { hashAlgorithm, prehashed, signatureAlgorithm, marshalingAlgorithm, saltLength: saltLength === undefined ? undefined : String(saltLength) };
}

function typedKey<T extends object, U extends object>(made: WithRaw<T>, own: U): WithRaw<Omit<T, keyof U> & U> {
  return Object.defineProperty({ ...made, ...own }, "raw", { value: made.raw, enumerable: false }) as unknown as WithRaw<Omit<T, keyof U> & U>;
}
