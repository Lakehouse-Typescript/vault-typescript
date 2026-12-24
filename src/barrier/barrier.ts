import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { compareNames } from "../storage/memory.ts";
import type { ListOptions, PhysicalStorage, StorageOp } from "../storage/physical.ts";
import { nowRfc3339 } from "../util/duration.ts";
import { LogicalError } from "../util/errors.ts";
import { LruCache } from "../util/lru.ts";
import { Mutex } from "../util/sync.ts";
import type { Storage } from "../logical/storage.ts";

const KEYRING_PATH = "core/keyring";
const ROOT_KEY_PATH = "core/root";
/** 1 format byte, 4 bytes of term, 12 bytes of nonce. */
const HEADER = 17;
const TAG = 16;
const FORMAT = 1;

export interface BarrierKey {
  term: number;
  key: string;
  installTime: string;
  /** Encryptions counted so far; saved now and then, so it is a lower bound after a crash. */
  encryptions: number;
}

export interface RotationConfig {
  enabled: boolean;
  /** Nanoseconds. */
  interval: number;
  max_operations: number;
}

interface Keyring {
  keys: BarrierKey[];
  rotation: RotationConfig;
}

export class SealedError extends Error {
  constructor() {
    super("Vault is sealed");
    this.name = "SealedError";
  }
}

/** AES-256-GCM would allow more messages per key; this leaves room below the birthday bound of random nonces. */
export const MAX_OPERATIONS = 3_865_470_566;

function encryptWith(key: Uint8Array, term: number, path: string, plain: Uint8Array): Buffer {
  const nonce = randomBytes(12);
  const out = Buffer.allocUnsafe(HEADER + plain.length + TAG);
  out[0] = FORMAT;
  out.writeUInt32BE(term, 1);
  nonce.copy(out, 5);
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  // The path is part of what is signed, so nobody with access to the disk can move a value to another path.
  cipher.setAAD(Buffer.concat([out.subarray(0, 5), Buffer.from(path)]));
  cipher.update(plain).copy(out, HEADER);
  cipher.final();
  cipher.getAuthTag().copy(out, HEADER + plain.length);
  return out;
}

function decryptWith(key: Uint8Array, path: string, box: Uint8Array): Buffer {
  const data = Buffer.from(box.buffer, box.byteOffset, box.byteLength);
  const decipher = createDecipheriv("aes-256-gcm", key, data.subarray(5, HEADER));
  decipher.setAAD(Buffer.concat([data.subarray(0, 5), Buffer.from(path)]));
  decipher.setAuthTag(data.subarray(data.length - TAG));
  const plain = decipher.update(data.subarray(HEADER, data.length - TAG));
  decipher.final();
  return plain;
}

/** Encrypts everything on its way to the disk. Holds the keys in memory while the server is unsealed. */
export class Barrier {
  readonly physical: PhysicalStorage;
  #keyring: Keyring | undefined;
  #keys = new Map<number, Buffer>();
  #active: BarrierKey | undefined;
  #rootKey: Buffer | undefined;
  /** Views stop to work once this server is no longer active, even if it becomes active again later. */
  #phase = { over: false };
  readonly #cache: LruCache<string, Buffer>;
  /** Changes of the keyring go one after the other: two rotations at once would make two keys of the same term, and lose one. */
  readonly #changes = new Mutex();
  /** Keys being written right now; a read that started before must not fill the cache with the old value. */
  #generation = 0;

  constructor(physical: PhysicalStorage, cacheSize = 32_768) {
    this.physical = physical;
    this.#cache = new LruCache(cacheSize);
  }

  get sealed(): boolean {
    return this.#keyring === undefined;
  }

  async initialized(): Promise<boolean> {
    return (await this.physical.get(KEYRING_PATH)) !== undefined;
  }

  /** Creates the first key. The root key protects the keyring and is itself protected by the seal. */
  async initialize(rootKey: Uint8Array): Promise<void> {
    if (await this.initialized()) throw new Error("Vault is already initialized");
    const keyring: Keyring = {
      keys: [{ term: 1, key: randomBytes(32).toString("base64"), installTime: nowRfc3339(), encryptions: 0 }],
      rotation: { enabled: true, interval: 0, max_operations: MAX_OPERATIONS },
    };
    await this.physical.commit([{ key: KEYRING_PATH, value: encryptWith(rootKey, 0, KEYRING_PATH, Buffer.from(JSON.stringify(keyring))) }]);
  }

  async unseal(rootKey: Uint8Array): Promise<void> {
    const box = await this.physical.get(KEYRING_PATH);
    if (!box) throw new Error("Vault is not initialized");
    let plain: Buffer;
    try {
      plain = decryptWith(rootKey, KEYRING_PATH, box);
    } catch {
      throw new Error("invalid key");
    }
    this.#rootKey = Buffer.from(rootKey);
    this.#load(JSON.parse(plain.toString()) as Keyring);
  }

  #load(keyring: Keyring): void {
    this.#keyring = keyring;
    this.#keys = new Map(keyring.keys.map((k) => [k.term, Buffer.from(k.key, "base64")]));
    this.#active = keyring.keys[keyring.keys.length - 1];
  }

  seal(): void {
    for (const key of this.#keys.values()) key.fill(0);
    this.#rootKey?.fill(0);
    this.#keys.clear();
    this.#keyring = this.#active = this.#rootKey = undefined;
    this.#cache.clear();
    this.#generation++;
  }

  /** Drops cached values, after another node changed the storage under us. */
  purgeCache(): void {
    this.#cache.clear();
    this.#generation++;
  }

  /** Ends the life of all views handed out so far. */
  endPhase(): void {
    this.#phase.over = true;
    this.#phase = { over: false };
  }

  /** Reads the keyring again, after the active node rotated it. */
  async reloadKeyring(): Promise<void> {
    if (this.#rootKey) await this.unseal(this.#rootKey);
  }

  get rootKey(): Buffer {
    if (!this.#rootKey) throw new SealedError();
    return this.#rootKey;
  }

  verifyRootKey(key: Uint8Array): boolean {
    return this.rootKey.equals(key);
  }

  async #saveKeyring(rootKey = this.rootKey, extra: StorageOp[] = []): Promise<void> {
    if (!this.#keyring) throw new SealedError();
    const box = encryptWith(rootKey, 0, KEYRING_PATH, Buffer.from(JSON.stringify(this.#keyring)));
    await this.physical.commit([{ key: KEYRING_PATH, value: box }, ...extra]);
  }

  /** Swaps the root key together with whatever the seal needs to find it again. */
  changeRootKey(newKey: Uint8Array, extra: StorageOp[]): Promise<void> {
    return this.#changes.run(async () => {
      await this.#saveKeyring(Buffer.from(newKey), extra);
      this.#rootKey = Buffer.from(newKey);
    });
  }

  get activeKey(): BarrierKey {
    if (!this.#active) throw new SealedError();
    return this.#active;
  }

  get rotation(): RotationConfig {
    if (!this.#keyring) throw new SealedError();
    return this.#keyring.rotation;
  }

  setRotation(config: RotationConfig): Promise<void> {
    return this.#changes.run(async () => {
      if (!this.#keyring) throw new SealedError();
      this.#keyring.rotation = config;
      await this.#saveKeyring();
    });
  }

  /** Adds a new key for all future writes. Old keys stay for reading. */
  rotate(): Promise<number> {
    return this.#changes.run(() => this.#rotate());
  }

  async #rotate(): Promise<number> {
    if (!this.#keyring) throw new SealedError();
    const next: BarrierKey = { term: this.activeKey.term + 1, key: randomBytes(32).toString("base64"), installTime: nowRfc3339(), encryptions: 0 };
    const keyring: Keyring = { ...this.#keyring, keys: [...this.#keyring.keys, next] };
    const previous = this.#keyring;
    this.#keyring = keyring;
    try {
      await this.#saveKeyring();
    } catch (error) {
      this.#keyring = previous;
      throw error;
    }
    this.#load(keyring);
    return next.term;
  }

  /** Saves the usage counter and rotates when the limits are reached. Returns true after a rotation. */
  maintain(): Promise<boolean> {
    return this.#changes.run(async () => {
      const { enabled, interval, max_operations } = this.rotation;
      const active = this.activeKey;
      const age = Date.now() - Date.parse(active.installTime);
      if (enabled && (active.encryptions >= max_operations || (interval > 0 && age * 1e6 >= interval))) {
        await this.#rotate();
        return true;
      }
      if (active.encryptions > 0) await this.#saveKeyring();
      return false;
    });
  }

  encrypt(path: string, plain: Uint8Array): Buffer {
    const active = this.activeKey;
    active.encryptions++;
    return encryptWith(this.#keys.get(active.term)!, active.term, path, plain);
  }

  decrypt(path: string, box: Uint8Array): Buffer {
    if (this.sealed) throw new SealedError();
    if (box.length < HEADER + TAG || box[0] !== FORMAT) throw new Error("decryption failed: unknown format");
    const term = Buffer.from(box.buffer, box.byteOffset, 5).readUInt32BE(1);
    const key = this.#keys.get(term);
    if (!key) throw new Error(`decryption failed: no key for term ${term}`);
    return decryptWith(key, path, box);
  }

  async get(key: string): Promise<Buffer | undefined> {
    if (this.sealed) throw new SealedError();
    const cached = this.#cache.get(key);
    if (cached) return cached;
    const generation = this.#generation;
    const box = await this.physical.get(key);
    if (!box) return undefined;
    const plain = this.decrypt(key, box);
    if (generation === this.#generation) this.#cache.set(key, plain);
    return plain;
  }

  async commit(ops: readonly StorageOp[]): Promise<void> {
    if (this.sealed) throw new SealedError();
    if (ops.length === 0) return;
    const sealed = ops.map((op) => ({ key: op.key, value: op.value && this.encrypt(op.key, op.value) }));
    const forget = (): void => {
      this.#generation++;
      for (const op of ops) this.#cache.delete(op.key);
    };
    forget();
    try {
      await this.physical.commit(sealed);
    } finally {
      forget();
    }
  }

  list(prefix: string, options?: ListOptions): Promise<string[]> {
    if (this.sealed) throw new SealedError();
    return this.physical.list(prefix, options);
  }

  /** A part of the storage that can't see anything outside its prefix. */
  view(prefix: string): Storage {
    return new BarrierView(this, prefix, this.#phase);
  }
}

abstract class BaseView implements Storage {
  abstract get(key: string): Promise<Buffer | undefined>;
  abstract list(prefix: string, options?: ListOptions): Promise<string[]>;
  abstract write(ops: readonly StorageOp[]): Promise<void>;
  abstract transaction<T>(work: (tx: Storage) => Promise<T>): Promise<T>;
  abstract view(prefix: string): Storage;

  put(key: string, value: Uint8Array | string): Promise<void> {
    return this.write([{ key, value: typeof value === "string" ? Buffer.from(value) : value }]);
  }

  delete(key: string): Promise<void> {
    return this.write([{ key, value: undefined }]);
  }

  async getJson<T>(key: string): Promise<T | undefined> {
    const data = await this.get(key);
    return data === undefined ? undefined : (JSON.parse(data.toString()) as T);
  }

  putJson(key: string, value: unknown): Promise<void> {
    return this.put(key, JSON.stringify(value));
  }

  async listAll(prefix = ""): Promise<string[]> {
    const found: string[] = [];
    const visit = async (folder: string): Promise<void> => {
      for (const name of await this.list(folder)) {
        if (name.endsWith("/")) await visit(folder + name);
        else found.push(folder + name);
      }
    };
    await visit(prefix);
    return found;
  }

  async deleteAll(prefix = ""): Promise<void> {
    const keys = await this.listAll(prefix);
    for (let i = 0; i < keys.length; i += 500) {
      await this.write(keys.slice(i, i + 500).map((key) => ({ key, value: undefined })));
    }
  }
}

class BarrierView extends BaseView {
  readonly #barrier: Barrier;
  readonly #prefix: string;
  readonly #phase: { readonly over: boolean };

  constructor(barrier: Barrier, prefix: string, phase: { readonly over: boolean }) {
    super();
    this.#barrier = barrier;
    this.#prefix = prefix;
    this.#phase = phase;
  }

  #path(key: string): string {
    // Mounts share one key space, so a ".." must never get through to it.
    if (key.split("/").includes("..")) throw new Error("path cannot contain parent references");
    if (this.#phase.over) throw new LogicalError(503, "this server is no longer active");
    return this.#prefix + key;
  }

  get(key: string): Promise<Buffer | undefined> {
    return this.#barrier.get(this.#path(key));
  }

  list(prefix: string, options?: ListOptions): Promise<string[]> {
    return this.#barrier.list(this.#path(prefix), options);
  }

  write(ops: readonly StorageOp[]): Promise<void> {
    return this.#barrier.commit(ops.map((op) => ({ key: this.#path(op.key), value: op.value })));
  }

  view(prefix: string): Storage {
    return new BarrierView(this.#barrier, this.#path(prefix), this.#phase);
  }

  async transaction<T>(work: (tx: Storage) => Promise<T>): Promise<T> {
    const changes = new Map<string, Uint8Array | undefined>();
    const result = await work(new BufferedView(this, "", changes));
    await this.write([...changes].map(([key, value]) => ({ key, value })));
    return result;
  }
}

/** Collects writes in memory and shows them to later reads of the same transaction. */
class BufferedView extends BaseView {
  readonly #base: BaseView;
  readonly #prefix: string;
  readonly #changes: Map<string, Uint8Array | undefined>;

  constructor(base: BaseView, prefix: string, changes: Map<string, Uint8Array | undefined>) {
    super();
    this.#base = base;
    this.#prefix = prefix;
    this.#changes = changes;
  }

  async get(key: string): Promise<Buffer | undefined> {
    const path = this.#prefix + key;
    if (this.#changes.has(path)) {
      const value = this.#changes.get(path);
      return value && Buffer.from(value);
    }
    return this.#base.get(path);
  }

  async list(prefix: string, options?: ListOptions): Promise<string[]> {
    const full = this.#prefix + prefix;
    if (![...this.#changes.keys()].some((key) => key.startsWith(full))) return this.#base.list(full, options);
    const names = new Set<string>();
    for (const name of await this.#base.list(full)) {
      if (!name.endsWith("/") ? !this.#changes.has(full + name) : (await this.#folderLives(full + name))) names.add(name);
    }
    for (const [key, value] of this.#changes) {
      if (!value || !key.startsWith(full)) continue;
      const rest = key.slice(full.length);
      const slash = rest.indexOf("/");
      names.add(slash < 0 ? rest : rest.slice(0, slash + 1));
    }
    let result = [...names].sort(compareNames);
    if (options?.after) result = result.filter((name) => name > options.after!);
    return options?.limit && options.limit > 0 ? result.slice(0, options.limit) : result;
  }

  async #folderLives(folder: string): Promise<boolean> {
    if (![...this.#changes].some(([key, value]) => !value && key.startsWith(folder))) return true;
    return (await this.#base.listAll(folder)).some((key) => !this.#changes.has(key));
  }

  async write(ops: readonly StorageOp[]): Promise<void> {
    for (const op of ops) this.#changes.set(this.#prefix + op.key, op.value);
  }

  view(prefix: string): Storage {
    return new BufferedView(this.#base, this.#prefix + prefix, this.#changes);
  }

  transaction<T>(work: (tx: Storage) => Promise<T>): Promise<T> {
    return work(this);
  }
}

export { KEYRING_PATH, ROOT_KEY_PATH };
