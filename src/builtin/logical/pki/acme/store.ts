/** What the ACME server keeps: accounts, orders, authorizations and the keys that bind accounts to clients of the mount. */
import type { BackendConfig } from "../../../../core/types.ts";
import type { StorageOp } from "../../../../storage/physical.ts";
import type { Jwk } from "../../../../crypto/jwt.ts";
import { errorMessage } from "../../../../util/errors.ts";
import { KeyedMutex } from "../../../../util/sync.ts";

export interface EabKey {
  id: string;
  key_type: "hs";
  /** Base64url, without the prefix that clients see. */
  key: string;
  /** Prefix of the directory it is good for, such as "roles/web/". */
  directory: string;
  created_on: string;
}

export interface Account {
  id: string;
  directory: string;
  jwk: Jwk;
  thumbprint: string;
  status: "valid" | "deactivated" | "revoked";
  contact: string[];
  created: string;
  revoked_at: string;
  eab: { id: string; key_type: string; directory: string; created: string } | null;
}

export interface Identifier {
  type: "dns" | "ip";
  value: string;
}

export interface Order {
  id: string;
  account: string;
  status: "pending" | "ready" | "processing" | "valid" | "invalid";
  identifiers: Identifier[];
  authorizations: string[];
  /** RFC 3339, like all times here. */
  expires: string;
  serial: string;
  certificate_expires: string;
  /** Issuer the certificate came from. */
  issuer: string;
}

export type ChallengeType = "http-01" | "dns-01" | "tls-alpn-01";

export interface Challenge {
  type: ChallengeType;
  status: "pending" | "processing" | "valid" | "invalid";
  token: string;
  validated: string;
  error: { status: number; subproblems: []; detail: string; type: string } | null;
}

export interface Authorization {
  id: string;
  account: string;
  identifier: Identifier;
  wildcard: boolean;
  status: "pending" | "valid" | "invalid" | "deactivated";
  expires: string;
  challenges: Challenge[];
}

/** A challenge the server still has to look at. */
export interface PendingChallenge {
  authorization: string;
  account: string;
  type: ChallengeType;
  thumbprint: string;
  attempts: number;
}

export interface TidyCounts { orders: number; accountsRevoked: number; accountsDeleted: number; accounts: number }

const ID = /^[\da-f]{8}-[\da-f]{4}-[\da-f]{4}-[\da-f]{4}-[\da-f]{12}$/;
export const isId = (text: string): boolean => ID.test(text);

export class AcmeStore {
  readonly #config: BackendConfig;
  /** One lock for each account, order or authorization that changes. */
  readonly locks = new KeyedMutex();

  constructor(config: BackendConfig) {
    this.#config = config;
  }

  async #get<T>(key: string, ...ids: string[]): Promise<T | undefined> {
    return ids.every(isId) ? this.#config.storage.getJson<T>(key) : undefined;
  }

  // Accounts

  account(id: string): Promise<Account | undefined> {
    return this.#get(`acme/accounts/${id}`, id);
  }

  async accountByKey(directory: string, thumbprint: string): Promise<Account | undefined> {
    const found = await this.#config.storage.getJson<{ id: string }>(thumbprintKey(directory, thumbprint));
    return found && this.account(found.id);
  }

  /** Stores a new account and uses up the key it was bound with. */
  async createAccount(account: Account, eab: EabKey | undefined): Promise<void> {
    await this.#config.storage.write([
      op(`acme/accounts/${account.id}`, account), op(thumbprintKey(account.directory, account.thumbprint), { id: account.id }), ...(eab ? [{ key: `acme/eab/${eab.id}`, value: undefined }] : []),
    ]);
  }

  saveAccount(account: Account): Promise<void> {
    return this.#config.storage.putJson(`acme/accounts/${account.id}`, account);
  }

  accountIds(): Promise<string[]> {
    return this.#config.storage.list("acme/accounts/");
  }

  // Orders

  order(account: string, id: string): Promise<Order | undefined> {
    return this.#get(`acme/orders/${account}/${id}`, account, id);
  }

  orderIds(account: string): Promise<string[]> {
    return this.#config.storage.list(`acme/orders/${account}/`);
  }

  async createOrder(order: Order, authorizations: readonly Authorization[]): Promise<void> {
    await this.#config.storage.write([op(`acme/orders/${order.account}/${order.id}`, order), ...authorizations.map((one) => op(`acme/authorizations/${one.id}`, one))]);
  }

  /** Stores an order and, once it has one, its certificate. */
  async saveOrder(order: Order, certificate?: StorageOp): Promise<void> {
    await this.#config.storage.write([
      op(`acme/orders/${order.account}/${order.id}`, order), ...(certificate ? [certificate, op(`acme/certificates/${order.serial}`, { account: order.account, order: order.id })] : []),
    ]);
  }

  ownerOf(serial: string): Promise<{ account: string; order: string } | undefined> {
    return this.#config.storage.getJson(`acme/certificates/${serial}`);
  }

  // Authorizations

  authorization(id: string): Promise<Authorization | undefined> {
    return this.#get(`acme/authorizations/${id}`, id);
  }

  /** Stores an authorization and, in the same step, what is left to do for it. */
  async saveAuthorization(authorization: Authorization, pending?: PendingChallenge | null): Promise<void> {
    const key = `acme/pending/${authorization.id}`;
    await this.#config.storage.write([op(`acme/authorizations/${authorization.id}`, authorization), ...(pending === undefined ? [] : pending === null ? [{ key, value: undefined }] : [op(key, pending)])]);
  }

  async pendingChallenges(): Promise<PendingChallenge[]> {
    const { storage } = this.#config;
    const names = await storage.list("acme/pending/");
    return (await Promise.all(names.map((name) => storage.getJson<PendingChallenge>(`acme/pending/${name}`)))).filter((one) => one !== undefined);
  }

  // Keys for new accounts

  eab(id: string): Promise<EabKey | undefined> {
    return this.#get(`acme/eab/${id}`, id);
  }

  saveEab(key: EabKey): Promise<void> {
    return this.#config.storage.putJson(`acme/eab/${key.id}`, key);
  }

  async deleteEab(id: string): Promise<void> {
    await this.#config.storage.delete(`acme/eab/${id}`);
  }

  eabIds(options: { after?: string; limit?: number } = {}): Promise<string[]> {
    return this.#config.storage.list("acme/eab/", options);
  }

  // Clean-up

  /** Removes orders that ended, and accounts that have had none for long: they are revoked first and deleted later. */
  async tidy(buffer: number, accountBuffer: number, counts: TidyCounts, stop: AbortSignal): Promise<void> {
    const old = (time: string, seconds: number): boolean => time !== "" && Date.parse(time) + seconds * 1000 < Date.now();
    for (const id of await this.accountIds()) {
      if (stop.aborted) return;
      try {
        await this.locks.run(id, async () => {
          const account = await this.account(id);
          if (!account) return;
          counts.accounts++;
          let left = 0;
          for (const orderId of await this.orderIds(id)) {
            const order = await this.order(id, orderId);
            if (order && !(old(order.expires, buffer) && (order.certificate_expires === "" || old(order.certificate_expires, buffer)))) left++;
            else if (order) {
              await this.#deleteOrder(order);
              counts.orders++;
            }
          }
          if (left > 0 || !old(account.created, accountBuffer)) return;
          if (account.status === "valid") {
            await this.saveAccount({ ...account, status: "revoked", revoked_at: new Date().toISOString() });
            counts.accountsRevoked++;
          } else if (account.revoked_at === "" || old(account.revoked_at, accountBuffer)) {
            await this.#config.storage.write([{ key: `acme/accounts/${id}`, value: undefined }, { key: thumbprintKey(account.directory, account.thumbprint), value: undefined }]);
            counts.accountsDeleted++;
          }
        });
      } catch (error) {
        this.#config.logger.warn("cleaning up an ACME account failed", { account: id, error: errorMessage(error) });
      }
    }
  }

  async #deleteOrder(order: Order): Promise<void> {
    await this.#config.storage.write([
      { key: `acme/orders/${order.account}/${order.id}`, value: undefined }, ...order.authorizations.flatMap((id) => [{ key: `acme/authorizations/${id}`, value: undefined }, { key: `acme/pending/${id}`, value: undefined }]),
      ...(order.serial === "" ? [] : [{ key: `acme/certificates/${order.serial}`, value: undefined }]),
    ]);
  }
}

const op = (key: string, value: unknown): StorageOp => ({ key, value: Buffer.from(JSON.stringify(value)) });
const thumbprintKey = (directory: string, thumbprint: string): string => `acme/thumbprints/${encodeURIComponent(directory) || "-"}/${thumbprint}`;
