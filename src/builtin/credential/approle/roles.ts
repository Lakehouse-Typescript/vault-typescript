import { isIP } from "node:net";
import { encodeIp } from "../../../crypto/x509.ts";
import type { Storage } from "../../../logical/storage.ts";
import { internalError } from "../../../util/errors.ts";
import { sha256Hex } from "../../../util/random.ts";
import { KeyedMutex } from "../../../util/sync.ts";
import type { TokenParams } from "../../token-fields.ts";

export interface Role {
  name: string;
  /** Folder of the secret IDs. A role that is made again under the same name gets a new one. */
  uid: string;
  hmacKey: string;
  roleId: string;
  bindSecretId: boolean;
  /** null until it is set for the first time. */
  secretIdBoundCidrs: string[] | null;
  secretIdNumUses: number;
  secretIdTtl: number;
  localSecretIds: boolean;
  params: TokenParams;
  aliasMetadata: Record<string, string>;
  legacy: string[];
}

/** Stores roles together with an index from role ID to name. */
export class Roles {
  readonly #storage: Storage;
  readonly #locks = new KeyedMutex();

  constructor(storage: Storage) {
    this.#storage = storage;
  }

  /** Runs changes of one role one after the other. */
  locked<T>(name: string, work: () => Promise<T>): Promise<T> {
    return this.#locks.run(`role/${name}`, work);
  }

  get(name: string): Promise<Role | undefined> {
    return this.#storage.getJson<Role>(`role/${name}`);
  }

  async byRoleId(roleId: string): Promise<Role | undefined> {
    const name = (await this.#storage.get(this.#index(roleId)))?.toString();
    const role = name === undefined ? undefined : await this.get(name);
    return role?.roleId === roleId ? role : undefined;
  }

  #index(roleId: string): string {
    return `role-id/${sha256Hex(roleId)}`;
  }

  names(options?: Parameters<Storage["list"]>[1]): Promise<string[]> {
    return this.#storage.list("role/", options);
  }

  /** Stores a role. The caller holds its lock. `before` is the role ID it had until now. */
  async save(role: Role, before: string | undefined): Promise<void> {
    if (!role.bindSecretId && !role.secretIdBoundCidrs?.length && role.params.token_bound_cidrs.length === 0) throw internalError("at least one constraint should be enabled on the role");
    const value = Buffer.from(JSON.stringify(role));
    if (before === role.roleId) {
      await this.#storage.put(`role/${role.name}`, value);
      return;
    }
    await this.#locks.run(this.#index(role.roleId), async () => {
      const holder = await this.byRoleId(role.roleId);
      if (holder && holder.name !== role.name) throw internalError("role_id already in use");
      await this.#storage.write([
        { key: `role/${role.name}`, value }, { key: this.#index(role.roleId), value: Buffer.from(role.name) },
        ...(before === undefined ? [] : [{ key: this.#index(before), value: undefined }]),
      ]);
    });
  }

  delete(role: Role): Promise<void> {
    return this.#storage.write([{ key: `role/${role.name}`, value: undefined }, { key: this.#index(role.roleId), value: undefined }]);
  }
}

/** The first entry that is not a network in CIDR form. */
export function badCidr(list: readonly string[]): string | undefined {
  return list.find((item) => {
    const [address = "", bits, more] = item.split("/");
    const family = isIP(address);
    return family === 0 || more !== undefined || bits === undefined || !/^\d{1,3}$/.test(bits) || Number(bits) > (family === 6 ? 128 : 32);
  });
}

function networkBits(cidr: string): { family: number; bits: string } {
  const [address = "", length = ""] = cidr.split("/");
  const family = isIP(address);
  return { family, bits: [...encodeIp(address)].map((b) => b.toString(2).padStart(8, "0")).join("").slice(0, Number(length)) };
}

/** Whether every network of `inner` lies inside one of `outer`. */
export function isSubset(outer: readonly string[], inner: readonly string[]): boolean {
  const wide = outer.map((cidr) => networkBits(cidr.includes("/") ? cidr : `${cidr}/${isIP(cidr) === 6 ? 128 : 32}`));
  return inner.every((cidr) => {
    const { family, bits } = networkBits(cidr);
    return wide.some((w) => w.family === family && bits.startsWith(w.bits));
  });
}
