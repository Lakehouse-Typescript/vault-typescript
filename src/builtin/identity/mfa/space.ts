import type { NamespaceRecord } from "../../../core/types.ts";
import type { TotpAlgorithm } from "../../../crypto/totp.ts";
import type { Storage } from "../../../logical/storage.ts";
import { Mutex } from "../../../util/sync.ts";
import { Table } from "../table.ts";

interface MethodBase {
  readonly id: string;
  /** May be empty. */
  readonly name: string;
  readonly namespaceId: string;
}

export interface TotpMethod extends MethodBase {
  readonly type: "totp";
  readonly issuer: string;
  /** Seconds. */
  readonly period: number;
  /** Bytes. */
  readonly keySize: number;
  /** Pixels. Zero makes no picture. */
  readonly qrSize: number;
  readonly algorithm: TotpAlgorithm;
  readonly digits: number;
  readonly skew: number;
  readonly maxAttempts: number;
}

export interface DuoMethod extends MethodBase {
  readonly type: "duo";
  readonly usernameFormat: string;
  readonly secretKey: string;
  readonly integrationKey: string;
  readonly apiHostname: string;
  readonly pushInfo: string;
  readonly usePasscode: boolean;
}

export interface OktaMethod extends MethodBase {
  readonly type: "okta";
  readonly usernameFormat: string;
  readonly orgName: string;
  readonly apiToken: string;
  /** Either this or `production` says where the API is. */
  readonly baseUrl?: string;
  readonly production?: boolean;
  readonly primaryEmail: boolean;
}

export interface PingMethod extends MethodBase {
  readonly type: "pingid";
  readonly usernameFormat: string;
  /** In base64, as in the settings file. */
  readonly key: string;
  readonly useSignature: boolean;
  readonly token: string;
  readonly idpUrl: string;
  readonly orgAlias: string;
  readonly adminUrl: string;
  readonly authenticatorUrl: string;
}

export type MfaMethod = TotpMethod | DuoMethod | OktaMethod | PingMethod;
export type MfaType = MfaMethod["type"];
export const MFA_TYPES: readonly MfaType[] = ["totp", "duo", "okta", "pingid"];

/** Says which logins need a second factor. Any one of the methods will do. */
export interface Enforcement {
  readonly id: string;
  readonly name: string;
  readonly namespaceId: string;
  readonly methodIds: readonly string[];
  readonly accessors: readonly string[];
  readonly types: readonly string[];
  readonly groupIds: readonly string[];
  readonly entityIds: readonly string[];
}

export interface MfaSpace {
  readonly namespace: NamespaceRecord;
  readonly methods: Table<MfaMethod>;
  readonly enforcements: Table<Enforcement>;
}

/** Methods and enforcements of all namespaces. Both also count in the namespaces below their own. */
export class MfaRegistry {
  readonly #spaces = new Map<string, MfaSpace>();
  /** Changes run one after the other, so that no enforcement loses a method. */
  readonly lock = new Mutex();

  open(namespace: NamespaceRecord, storage: Storage): MfaSpace {
    const space: MfaSpace = { namespace, methods: new Table<MfaMethod>(storage.view("mfa/method/"), [], (method) => method.id), enforcements: new Table<Enforcement>(storage.view("mfa/enforcement/")) };
    this.#spaces.set(namespace.id, space);
    return space;
  }

  async load(namespaceId: string): Promise<void> {
    const space = this.#spaces.get(namespaceId);
    await space?.methods.load();
    await space?.enforcements.load();
  }

  unload(namespaceId?: string): void {
    if (namespaceId === undefined) this.#spaces.clear();
    else this.#spaces.delete(namespaceId);
  }

  /** The namespace itself and those above it. */
  *#inReach(path: string): Generator<MfaSpace> {
    for (const space of this.#spaces.values()) if (path.startsWith(space.namespace.path)) yield space;
  }

  method(namespace: NamespaceRecord, id: string): MfaMethod | undefined {
    for (const space of this.#inReach(namespace.path)) {
      const found = space.methods.get(id);
      if (found) return found;
    }
    return undefined;
  }

  enforcements(namespace: NamespaceRecord): Enforcement[] {
    return [...this.#inReach(namespace.path)].flatMap((space) => space.enforcements.all());
  }

  /** An enforcement anywhere that needs a method. */
  userOf(methodId: string): Enforcement | undefined {
    for (const space of this.#spaces.values()) {
      const found = space.enforcements.find(({ methodIds }) => methodIds.includes(methodId));
      if (found) return found;
    }
    return undefined;
  }

  /** Path of the namespace a method belongs to. */
  pathOf(record: { readonly namespaceId: string }): string {
    return this.#spaces.get(record.namespaceId)?.namespace.path ?? "";
  }
}
