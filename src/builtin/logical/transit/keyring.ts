import { createPrivateKey, createPublicKey, type KeyObject } from "node:crypto";
import type { Storage } from "../../../logical/storage.ts";
import type { ListOptions, StorageOp } from "../../../storage/physical.ts";
import { LruCache } from "../../../util/lru.ts";
import { KeyedMutex } from "../../../util/sync.ts";
import { ed25519Private, ed25519Public } from "./material.ts";
import { NO_KEY, Problem, TOO_OLD, keyType, type KeyType } from "./types.ts";

export interface BackupNote {
  readonly time: string;
  readonly version: number;
}

/** A named key without its secrets. */
export interface KeyRecord {
  /** New for every key that is made or restored, so that versions of an older key with this name never mix in. */
  readonly id: string;
  readonly name: string;
  readonly type: string;
  readonly derived: boolean;
  /** 0 without convergent encryption, -1 when each version tells how, otherwise the way for all versions. */
  readonly convergent: number;
  readonly exportable: boolean;
  readonly plaintext_backup: boolean;
  readonly deletion_allowed: boolean;
  readonly imported: boolean;
  readonly imported_rotation: boolean;
  readonly min_decryption: number;
  readonly min_encryption: number;
  readonly min_available: number;
  readonly latest: number;
  /** Seconds, 0 for never. */
  readonly auto_rotate: number;
  readonly key_size?: number;
  readonly backup_info?: BackupNote;
  readonly restore_info?: BackupNote;
}

/** One version as it is stored. Bytes are base64. */
export interface StoredVersion {
  /** Raw bytes for symmetric keys, seed and public key for ed25519, PKCS #8 for the others. Absent when only the public part is known. */
  readonly key?: string;
  /** Subject public key info. Absent for symmetric keys. */
  readonly public?: string;
  readonly hmac: string;
  readonly time: string;
  /** Unix seconds. */
  readonly created: number;
  readonly convergent?: number;
  /** Certificates from the leaf up. */
  readonly chain?: readonly string[];
}

export type VersionChanges = ReadonlyMap<number, StoredVersion | undefined>;

/** A version with its keys ready for use. */
export class KeyVersion {
  readonly number: number;
  readonly stored: StoredVersion;
  readonly #type: KeyType;
  #secret: Buffer | undefined;
  #hmac: Buffer | undefined;
  #private: KeyObject | undefined;
  #public: KeyObject | undefined;

  constructor(number: number, stored: StoredVersion, type: KeyType) {
    this.number = number;
    this.stored = stored;
    this.#type = type;
  }

  get hasPrivate(): boolean {
    return this.stored.key !== undefined;
  }

  get secret(): Buffer {
    return (this.#secret ??= Buffer.from(this.stored.key ?? "", "base64"));
  }

  get hmacKey(): Buffer {
    return (this.#hmac ??= Buffer.from(this.stored.hmac, "base64"));
  }

  get privateKey(): KeyObject {
    return (this.#private ??= this.#type.kind === "ed25519" ? ed25519Private(this.secret.subarray(0, 32)) : createPrivateKey({ key: this.secret, format: "der", type: "pkcs8" }));
  }

  get publicKey(): KeyObject {
    return (this.#public ??= this.#type.kind === "ed25519" ? ed25519Public(Buffer.from(this.stored.public ?? "", "base64")) : createPublicKey({ key: Buffer.from(this.stored.public ?? "", "base64"), format: "der", type: "spki" }));
  }
}

const VERSIONS_IN_MEMORY = 1000;
const KEYS_IN_MEMORY = 10_000;

/** A key as it was at one moment. A change makes a new object, so an operation in progress never sees half of it. */
export class TransitKey {
  readonly record: KeyRecord;
  readonly type: KeyType;
  readonly #storage: Storage;
  readonly #versions: LruCache<number, KeyVersion>;
  /** Reads in progress, so that many first requests at once share one. */
  readonly #loading = new Map<number, Promise<KeyVersion | undefined>>();

  constructor(record: KeyRecord, storage: Storage, versions = new LruCache<number, KeyVersion>(VERSIONS_IN_MEMORY)) {
    const type = keyType(record.type);
    if (!type) throw new Error(`the key ${record.name} has the unknown type ${record.type}`);
    this.record = record;
    this.type = type;
    this.#storage = storage;
    this.#versions = versions;
  }

  async version(number: number): Promise<KeyVersion | undefined> {
    const known = this.#versions.get(number) ?? this.#loading.get(number);
    if (known) return known;
    const loading = this.#load(number).finally(() => this.#loading.delete(number));
    this.#loading.set(number, loading);
    return loading;
  }

  async #load(number: number): Promise<KeyVersion | undefined> {
    const stored = await this.#storage.getJson<StoredVersion>(versionPath(this.record.id, number));
    if (!stored) return undefined;
    const version = new KeyVersion(number, stored, this.type);
    this.#versions.set(number, version);
    return version;
  }

  /** The versions that exist between two numbers, both included. */
  async versions(from: number, to: number): Promise<KeyVersion[]> {
    const out: KeyVersion[] = [];
    for (let start = from; start <= to; start += 64) {
      const numbers = Array.from({ length: Math.min(64, to - start + 1) }, (_, i) => start + i);
      for (const version of await Promise.all(numbers.map((number) => this.version(number)))) if (version) out.push(version);
    }
    return out;
  }

  /** The version to encrypt or sign with. Zero asks for the latest. */
  async forWriting(requested: number, use: "encryption" | "signing"): Promise<KeyVersion> {
    const { latest, min_encryption } = this.record;
    const severity = use === "signing" ? "server" : "caller";
    if (requested < 0) throw new Problem(`requested version for ${use} is negative`, severity);
    if (requested > latest) throw new Problem(`requested version for ${use} is higher than the latest key version`, severity);
    if (requested !== 0 && requested < min_encryption) throw new Problem(`requested version for ${use} is less than the minimum encryption key version`, severity);
    return this.#existing(requested || latest);
  }

  /** The version that something was encrypted or signed with. */
  async forReading(number: number, what: "ciphertext" | "signature"): Promise<KeyVersion> {
    if (number > this.record.latest) throw new Problem(`invalid ${what}: version is too new`);
    if (number < this.record.min_decryption) throw new Problem(TOO_OLD);
    return this.#existing(number);
  }

  async #existing(number: number): Promise<KeyVersion> {
    const version = await this.version(number);
    if (!version) throw new Problem(NO_KEY);
    return version;
  }

  changed(record: KeyRecord, versions: VersionChanges): TransitKey {
    const kept = new LruCache<number, KeyVersion>(VERSIONS_IN_MEMORY);
    if (record.id === this.record.id) {
      for (let number = Math.max(1, record.latest - VERSIONS_IN_MEMORY); number <= record.latest; number++) {
        const known = versions.has(number) ? undefined : this.#versions.get(number);
        if (known) kept.set(number, known);
      }
    }
    return new TransitKey(record, this.#storage, kept);
  }
}

const policyPath = (name: string): string => `policy/${name}`;
const versionPath = (id: string, number: number): string => `version/${id}/${number}`;

export type Save = (record: KeyRecord, versions?: VersionChanges) => Promise<TransitKey>;

/** All keys of a mount. Keys in use stay decrypted in memory; changes go through one lock per name. */
export class Keyring {
  readonly #storage: Storage;
  readonly #locks = new KeyedMutex();
  #cache = new LruCache<string, TransitKey>(KEYS_IN_MEMORY);
  /** Names of the keys that rotate on their own, with the time in milliseconds of the next rotation. */
  #due: Map<string, number> | undefined;

  constructor(storage: Storage) {
    this.#storage = storage;
  }

  /** Zero stands for no limit; beyond the built-in one, keys are read from storage again when needed. */
  resize(size: number): void {
    this.#cache = new LruCache(size > 0 ? Math.min(size, KEYS_IN_MEMORY) : KEYS_IN_MEMORY);
  }

  clear(): void {
    this.#cache.clear();
    this.#due = undefined;
  }

  list(options: ListOptions): Promise<string[]> {
    return this.#storage.list("policy/", options);
  }

  async find(name: string): Promise<TransitKey | undefined> {
    // A read takes the lock too: without it, an old copy could replace the one a change just stored.
    return this.#cache.get(name) ?? this.#locks.run(name, () => this.#load(name));
  }

  async need(name: string, text = NO_KEY): Promise<TransitKey> {
    const key = await this.find(name);
    if (!key) throw new Problem(text);
    return key;
  }

  async #load(name: string): Promise<TransitKey | undefined> {
    const known = this.#cache.get(name);
    if (known) return known;
    const record = await this.#storage.getJson<KeyRecord>(policyPath(name));
    if (!record) return undefined;
    const key = new TransitKey(record, this.#storage);
    this.#cache.set(name, key);
    return key;
  }

  /** Runs a change of one key while no other change of it runs. */
  change<T>(name: string, work: (current: TransitKey | undefined, save: Save) => Promise<T>): Promise<T> {
    return this.#locks.run(name, async () => {
      const current = await this.#load(name);
      return work(current, (record, versions = new Map()) => this.#save(current, record, versions));
    });
  }

  async #save(current: TransitKey | undefined, record: KeyRecord, versions: VersionChanges): Promise<TransitKey> {
    const ops: StorageOp[] = [{ key: policyPath(record.name), value: Buffer.from(JSON.stringify(record)) }];
    for (const [number, stored] of versions) ops.push({ key: versionPath(record.id, number), value: stored && Buffer.from(JSON.stringify(stored)) });
    if (current && current.record.id !== record.id) ops.push(...removals(current.record));
    await this.#commit(record.name, ops);
    const key = current ? current.changed(record, versions) : new TransitKey(record, this.#storage);
    this.#cache.set(record.name, key);
    await this.plan(record.name, key);
    return key;
  }

  /** Deletes a key and all its versions. Runs inside `change`. */
  async remove(key: TransitKey): Promise<void> {
    await this.#commit(key.record.name, [{ key: policyPath(key.record.name), value: undefined }, ...removals(key.record)]);
    this.#due?.delete(key.record.name);
  }

  async #commit(name: string, ops: readonly StorageOp[]): Promise<void> {
    // Forget first: after a failed write nobody knows which state was stored.
    this.#cache.delete(name);
    await this.#storage.write(ops);
  }

  /** Notes when a key rotates next. Returns whether that moment has passed. */
  async plan(name: string, key: TransitKey | undefined): Promise<boolean> {
    if (!this.#due) return false;
    const at = key && (await dueTime(key));
    if (at === undefined) this.#due.delete(name);
    else this.#due.set(name, at);
    return at !== undefined && at <= Date.now();
  }

  /** Names of the keys whose rotation is due. The first call reads every key once. */
  async due(now = Date.now()): Promise<string[]> {
    if (!this.#due) {
      this.#due = new Map();
      for (let after: string | undefined; ;) {
        const names = await this.list({ limit: 500, after });
        for (const name of names) {
          const record = await this.#storage.getJson<KeyRecord>(policyPath(name));
          if (record && record.auto_rotate > 0 && !this.#due.has(name)) await this.plan(name, new TransitKey(record, this.#storage));
        }
        if (names.length < 500) break;
        after = names.at(-1);
      }
    }
    return [...this.#due].filter(([, at]) => at <= now).map(([name]) => name);
  }
}

async function dueTime(key: TransitKey): Promise<number | undefined> {
  const { auto_rotate, latest, imported, imported_rotation } = key.record;
  if (auto_rotate <= 0 || (imported && !imported_rotation)) return undefined;
  const newest = await key.version(latest);
  return newest && (newest.stored.created + auto_rotate) * 1000;
}

function removals(record: KeyRecord): StorageOp[] {
  const ops: StorageOp[] = [];
  for (let number = Math.max(1, record.min_available); number <= record.latest; number++) ops.push({ key: versionPath(record.id, number), value: undefined });
  return ops;
}
