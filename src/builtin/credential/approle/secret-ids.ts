import type { Storage } from "../../../logical/storage.ts";
import { ZERO_TIME, formatTimeNs, nowNs, parseTimeNs } from "../../../util/duration.ts";
import { hmacSha256Hex, uuid } from "../../../util/random.ts";
import { KeyedMutex } from "../../../util/sync.ts";
import { addressAllowed } from "../common.ts";
import type { Role } from "./roles.ts";
import { quote } from "../../../util/quote.ts";

/** A secret ID as it is stored. The secret itself is never kept, only its keyed hash. */
export interface SecretId {
  accessor: string;
  numUses: number;
  /** Seconds. */
  ttl: number;
  creationTime: string;
  /** Empty when it never ends. */
  expirationTime: string;
  lastUpdatedTime: string;
  metadata: Record<string, string>;
  cidrList: string[];
  tokenBoundCidrs: string[];
}

/** Points from an accessor to a secret ID. */
interface AccessorEntry {
  role: string;
  hash: string;
}

export interface NewSecretId {
  readonly numUses: number;
  readonly ttl: number;
  readonly metadata: Record<string, string>;
  readonly cidrList: string[];
  readonly tokenBoundCidrs: string[];
}

const SECRETS = "secret-id/";
const ACCESSORS = "accessor/";
const BATCH = 100;

function* batches<T>(items: readonly T[]): Generator<T[]> {
  for (let at = 0; at < items.length; at += BATCH) yield items.slice(at, at + BATCH);
}

function isExpired(entry: SecretId): boolean {
  return entry.expirationTime !== "" && parseTimeNs(entry.expirationTime)! <= nowNs();
}

/** Stores and counts secret IDs. */
export class SecretIds {
  readonly #storage: Storage;
  readonly #locks = new KeyedMutex();

  constructor(storage: Storage) {
    this.#storage = storage;
  }

  #hash(role: Role, secretId: string): string {
    return hmacSha256Hex(role.hmacKey, secretId);
  }

  #key(roleUid: string, hash: string): string {
    return `${SECRETS}${roleUid}/${hash}`;
  }

  #drop(roleUid: string, hash: string, entry: SecretId): Promise<void> {
    return this.#storage.write([{ key: this.#key(roleUid, hash), value: undefined }, { key: `${ACCESSORS}${entry.accessor}`, value: undefined }]);
  }

  /** Returns undefined when the role has this secret ID already. */
  async create(role: Role, secretId: string, wanted: NewSecretId): Promise<SecretId | undefined> {
    const hash = this.#hash(role, secretId);
    const key = this.#key(role.uid, hash);
    return this.#locks.run(key, async () => {
      if (await this.#storage.get(key)) return undefined;
      const now = nowNs();
      const entry: SecretId = {
        ...wanted, accessor: uuid(), creationTime: formatTimeNs(now), lastUpdatedTime: formatTimeNs(now), expirationTime: wanted.ttl > 0 ? formatTimeNs(now + BigInt(wanted.ttl) * 1_000_000_000n) : "",
      };
      const pointer: AccessorEntry = { role: role.uid, hash };
      await this.#storage.write([{ key, value: Buffer.from(JSON.stringify(entry)) }, { key: `${ACCESSORS}${entry.accessor}`, value: Buffer.from(JSON.stringify(pointer)) }]);
      return entry;
    });
  }

  find(role: Role, secretId: string): Promise<SecretId | undefined> {
    return this.#storage.getJson<SecretId>(this.#key(role.uid, this.#hash(role, secretId)));
  }

  /** Looks up an accessor. `foreign` means that it belongs to another role. */
  async byAccessor(role: Role, accessor: string): Promise<{ foreign: boolean; hash: string; entry?: SecretId } | undefined> {
    const pointer = accessor.includes("/") ? undefined : await this.#storage.getJson<AccessorEntry>(`${ACCESSORS}${accessor}`);
    if (!pointer) return undefined;
    if (pointer.role !== role.uid) return { foreign: true, hash: pointer.hash };
    const entry = await this.#storage.getJson<SecretId>(this.#key(role.uid, pointer.hash));
    return entry && { foreign: false, hash: pointer.hash, entry };
  }

  /**
   * Checks a secret ID for a login and takes one use off. The use is stored before the caller goes on, so that a
   * crash or a parallel login can't use it twice.
   */
  async use(role: Role, secretId: string): Promise<SecretId | undefined> {
    const hash = this.#hash(role, secretId);
    const key = this.#key(role.uid, hash);
    const seen = await this.#storage.getJson<SecretId>(key);
    if (!seen || isExpired(seen)) return undefined;
    if (seen.numUses === 0) return seen;
    return this.#locks.run(key, async () => {
      const entry = await this.#storage.getJson<SecretId>(key);
      if (!entry || isExpired(entry)) return undefined;
      if (entry.numUses === 1) await this.#drop(role.uid, hash, entry);
      else await this.#storage.putJson(key, { ...entry, numUses: entry.numUses - 1, lastUpdatedTime: formatTimeNs(nowNs()) });
      return entry;
    });
  }

  destroy(role: Role, secretId: string): Promise<void> {
    return this.destroyHash(role, this.#hash(role, secretId));
  }

  destroyHash(role: Role, hash: string): Promise<void> {
    const key = this.#key(role.uid, hash);
    return this.#locks.run(key, async () => {
      const entry = await this.#storage.getJson<SecretId>(key);
      if (entry) await this.#drop(role.uid, hash, entry);
    });
  }

  async accessors(role: Role): Promise<string[]> {
    const out: string[] = [];
    for (const part of batches(await this.#storage.list(`${SECRETS}${role.uid}/`))) {
      for (const entry of await Promise.all(part.map((hash) => this.#storage.getJson<SecretId>(this.#key(role.uid, hash))))) if (entry) out.push(entry.accessor);
    }
    return out.sort();
  }

  /** Removes every secret ID of a role that is gone. */
  async destroyAll(roleUid: string): Promise<number> {
    const hashes = await this.#storage.list(`${SECRETS}${roleUid}/`);
    for (const part of batches(hashes)) {
      const entries = await Promise.all(part.map((hash) => this.#storage.getJson<SecretId>(this.#key(roleUid, hash))));
      await this.#storage.write([
        ...part.map((hash) => ({ key: this.#key(roleUid, hash), value: undefined })),
        ...entries.flatMap((entry) => (entry ? [{ key: `${ACCESSORS}${entry.accessor}`, value: undefined }] : [])),
      ]);
    }
    return hashes.length;
  }

  /** Removes what is out of date and what lost its role or its secret ID. */
  async tidy(liveRoles: () => Promise<ReadonlySet<string>>, signal: AbortSignal): Promise<number> {
    let dropped = 0;
    const folders = await this.#storage.list(SECRETS);
    // Asked for after the folders: a role is always there before its first secret ID.
    const roleUids = await liveRoles();
    for (const folder of folders) {
      const uid = folder.replace(/\/$/, "");
      if (!roleUids.has(uid)) {
        dropped += await this.destroyAll(uid);
        continue;
      }
      for (const hash of await this.#storage.list(`${SECRETS}${uid}/`)) {
        if (signal.aborted) return dropped;
        const key = this.#key(uid, hash);
        const entry = await this.#storage.getJson<SecretId>(key);
        if (!entry || !isExpired(entry)) continue;
        await this.#locks.run(key, () => this.#drop(uid, hash, entry));
        dropped++;
      }
    }
    for (const accessor of await this.#storage.list(ACCESSORS)) {
      if (signal.aborted) return dropped;
      const pointer = await this.#storage.getJson<AccessorEntry>(`${ACCESSORS}${accessor}`);
      if (!pointer) continue;
      const key = this.#key(pointer.role, pointer.hash);
      await this.#locks.run(key, async () => {
        if (await this.#storage.get(key)) return;
        await this.#storage.delete(`${ACCESSORS}${accessor}`);
        dropped++;
      });
    }
    return dropped;
  }
}

/** Why an address may not use a secret ID, or undefined when it may. */
export function addressProblem(address: string, role: Role, entry: SecretId | undefined): string | undefined {
  if (entry && !addressAllowed(address, entry.cidrList)) return `source address ${quote(address)} unauthorized through CIDR restrictions on the secret ID`;
  return addressAllowed(address, role.secretIdBoundCidrs ?? []) ? undefined : `source address ${quote(address)} unauthorized by CIDR restrictions on the role`;
}

export function showSecretId(entry: SecretId): Record<string, unknown> {
  return {
    cidr_list: entry.cidrList, creation_time: entry.creationTime, expiration_time: entry.expirationTime || ZERO_TIME, last_updated_time: entry.lastUpdatedTime, metadata: entry.metadata,
    secret_id_accessor: entry.accessor, secret_id_num_uses: entry.numUses, secret_id_ttl: entry.ttl, token_bound_cidrs: entry.tokenBoundCidrs,
  };
}
