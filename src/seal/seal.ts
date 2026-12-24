import { randomBytes } from "node:crypto";
import { createCipheriv, createDecipheriv, hkdfSync } from "node:crypto";
import type { PhysicalStorage, StorageOp } from "../storage/physical.ts";
import { badRequest } from "../util/errors.ts";
import { combineShares, splitSecret } from "./shamir.ts";
import { uuid } from "../util/random.ts";

const CONFIG_PATH = "core/seal-config";
const RECOVERY_CONFIG_PATH = "core/recovery-config";
const ROOT_KEY_PATH = "core/root-key";
const RECOVERY_KEY_PATH = "core/recovery-key";
const JOIN_KEY_PATH = "core/join-key";

export interface SealConfig {
  type: string;
  secret_shares: number;
  secret_threshold: number;
  nonce?: string;
}

/** A key kept outside this server that unseals it without people. */
export interface AutoSeal {
  readonly type: string;
  encrypt(plain: Uint8Array): Promise<Buffer>;
  decrypt(box: Uint8Array): Promise<Buffer>;
  /** Called when the server ends. */
  close?(): void;
}

/** A key for one purpose, made from another key. It says nothing about the key it came from. */
export function deriveKey(secret: Uint8Array, purpose: string): Buffer {
  return Buffer.from(hkdfSync("sha256", secret, "", `vault-typescript ${purpose}`, 32));
}

export function wrap(key: Uint8Array, plain: Uint8Array): Buffer {
  const nonce = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  return Buffer.concat([nonce, cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
}

export function unwrap(key: Uint8Array, box: Uint8Array): Buffer {
  const data = Buffer.from(box);
  const decipher = createDecipheriv("aes-256-gcm", key, data.subarray(0, 12));
  decipher.setAuthTag(data.subarray(data.length - 16));
  return Buffer.concat([decipher.update(data.subarray(12, data.length - 16)), decipher.final()]);
}

const invalidSeal = (why: string): never => {
  throw badRequest(`invalid seal configuration: ${why}`);
};

export function checkShares(shares: number, threshold: number, fail: (why: string) => never = invalidSeal): void {
  if (!Number.isInteger(shares) || !Number.isInteger(threshold)) fail("shares and threshold must be whole numbers");
  if (shares < 1) fail("shares must be at least one");
  if (threshold < 1) fail("threshold must be at least one");
  if (shares > 1 && threshold === 1) fail("threshold must be greater than one for multiple shares");
  if (shares > 255) fail("shares must be less than 256");
  if (threshold > 255) fail("threshold must be less than 256");
  if (threshold > shares) fail("threshold cannot be larger than shares");
}

/** Makes a key and cuts it in shares. A single share is the key itself. */
export function makeShares(shares: number, threshold: number): { key: Buffer; shares: Buffer[] } {
  const key = randomBytes(32);
  return { key, shares: shares === 1 ? [Buffer.from(key)] : splitSecret(key, shares, threshold) };
}

/** Collects key shares until there are enough. */
export class ShareCollector {
  readonly nonce = uuid();
  readonly #parts: Buffer[] = [];

  get progress(): number {
    return this.#parts.length;
  }

  /** Adds a share and returns the whole key once the threshold is reached. */
  add(part: Buffer, threshold: number): Buffer | undefined {
    if (!this.#parts.some((p) => p.equals(part))) this.#parts.push(part);
    if (this.#parts.length < threshold) return undefined;
    const parts = this.#parts.splice(0);
    try {
      return parts.length === 1 ? Buffer.from(parts[0]!) : combineShares(parts);
    } finally {
      for (const p of parts) p.fill(0);
    }
  }

  reset(): void {
    for (const part of this.#parts.splice(0)) part.fill(0);
  }
}

/** Protects the root key, either with shares held by people or with a key held by another system. */
export class SealManager {
  readonly #physical: PhysicalStorage;
  readonly auto: AutoSeal | undefined;

  constructor(physical: PhysicalStorage, auto: AutoSeal | undefined) {
    this.#physical = physical;
    this.auto = auto;
  }

  get type(): string {
    return this.auto?.type ?? "shamir";
  }

  async #json<T>(path: string): Promise<T | undefined> {
    const data = await this.#physical.get(path);
    return data && (JSON.parse(Buffer.from(data).toString()) as T);
  }

  config(): Promise<SealConfig | undefined> {
    return this.#json<SealConfig>(CONFIG_PATH);
  }

  recoveryConfig(): Promise<SealConfig | undefined> {
    return this.#json<SealConfig>(RECOVERY_CONFIG_PATH);
  }

  /** The configuration whose shares people hold: recovery keys with an automatic seal, else unseal keys. */
  async operatorConfig(): Promise<SealConfig | undefined> {
    return this.auto ? this.recoveryConfig() : this.config();
  }

  /** Changes to store so that the given key opens the root key. */
  shamirOps(rootKey: Uint8Array, unsealKey: Uint8Array, config: SealConfig): StorageOp[] {
    return [
      { key: ROOT_KEY_PATH, value: wrap(unsealKey, rootKey) },
      { key: CONFIG_PATH, value: Buffer.from(JSON.stringify(config)) },
      // Lets the active server prove itself to new servers, and them to it, without knowing the unseal key.
      { key: JOIN_KEY_PATH, value: wrap(deriveKey(rootKey, "join key box"), deriveKey(unsealKey, "join")) },
    ];
  }

  /** Encrypts something so that only a server with the unseal key or the same automatic seal can read it. */
  async sealForJoin(plain: Uint8Array, rootKey: Uint8Array): Promise<Buffer> {
    if (this.auto) return this.auto.encrypt(plain);
    const box = await this.#physical.get(JOIN_KEY_PATH);
    if (!box) throw new Error("Vault is not initialized");
    return wrap(unwrap(deriveKey(rootKey, "join key box"), box), plain);
  }

  /** The other side of `sealForJoin`. */
  async openForJoin(box: Uint8Array, unsealKey: Uint8Array | undefined): Promise<Buffer> {
    if (this.auto) return this.auto.decrypt(box);
    if (!unsealKey) throw new Error("an unseal key is needed to join");
    return unwrap(deriveKey(unsealKey, "join"), box);
  }

  async autoOps(rootKey: Uint8Array, recovery?: { key: Uint8Array; config: SealConfig }): Promise<StorageOp[]> {
    const auto = this.auto!;
    return [
      { key: ROOT_KEY_PATH, value: await auto.encrypt(rootKey) },
      { key: CONFIG_PATH, value: Buffer.from(JSON.stringify({ type: auto.type, secret_shares: 1, secret_threshold: 1 } satisfies SealConfig)) },
      ...(recovery ? await this.recoveryOps(recovery.key, recovery.config) : []),
    ];
  }

  async recoveryOps(key: Uint8Array, config: SealConfig): Promise<StorageOp[]> {
    return [
      { key: RECOVERY_KEY_PATH, value: await this.auto!.encrypt(key) },
      { key: RECOVERY_CONFIG_PATH, value: Buffer.from(JSON.stringify(config)) },
    ];
  }

  async openWithKey(unsealKey: Uint8Array): Promise<Buffer> {
    const box = await this.#physical.get(ROOT_KEY_PATH);
    if (!box) throw new Error("Vault is not initialized");
    if (unsealKey.length !== 32) throw badRequest(`invalid key: failed to setup unseal key: crypto/aes: invalid key size ${unsealKey.length}`);
    try {
      return unwrap(unsealKey, box);
    } catch {
      throw badRequest("invalid key: failed to decrypt keys from storage: message authentication failed");
    }
  }

  async openWithAuto(): Promise<Buffer> {
    const box = await this.#physical.get(ROOT_KEY_PATH);
    if (!box) throw new Error("Vault is not initialized");
    return this.auto!.decrypt(box);
  }

  /** True when the key is the one the people together hold. */
  async verifyOperatorKey(key: Uint8Array): Promise<void> {
    if (!this.auto) {
      (await this.openWithKey(key)).fill(0);
      return;
    }
    const box = await this.#physical.get(RECOVERY_KEY_PATH);
    if (!box) throw badRequest("no recovery key is configured");
    const recovery = await this.auto.decrypt(box);
    if (!recovery.equals(key)) throw badRequest("recovery key does not match submitted values");
  }

  async write(ops: StorageOp[]): Promise<void> {
    await this.#physical.commit(ops);
  }
}
