import type { Jwk, JwtAlgorithm } from "../../../crypto/jwt.ts";
import type { Storage } from "../../../logical/storage.ts";
import { Mutex } from "../../../util/sync.ts";
import { Table } from "../table.ts";

export interface KeyPair {
  readonly kid: string;
  readonly algorithm: JwtAlgorithm;
  /** With the private part. */
  readonly jwk: Jwk;
}

export interface RetiredKey {
  readonly kid: string;
  readonly algorithm: JwtAlgorithm;
  /** Public part only. */
  readonly jwk: Jwk;
  /** Milliseconds since 1970. */
  readonly expires: number;
}

/** A named signing key. Times are seconds unless said otherwise. */
export interface NamedKey {
  readonly name: string;
  readonly algorithm: JwtAlgorithm;
  readonly rotationPeriod: number;
  readonly verificationTtl: number;
  readonly allowedClientIds: readonly string[];
  /** Milliseconds since 1970. */
  readonly nextRotation: number;
  readonly signing?: KeyPair;
  /** Published ahead of its use, so that clients have it by the time it signs. */
  readonly next?: KeyPair;
  readonly retired: readonly RetiredKey[];
}

export interface Role {
  readonly name: string;
  readonly key: string;
  readonly ttl: number;
  readonly template: string;
  readonly clientId: string;
}

export interface Scope {
  readonly name: string;
  readonly description: string;
  readonly template: string;
}

export interface Assignment {
  readonly name: string;
  readonly entityIds: readonly string[];
  readonly groupIds: readonly string[];
}

export interface Client {
  readonly name: string;
  readonly key: string;
  readonly redirectUris: readonly string[];
  readonly assignments: readonly string[];
  readonly idTokenTtl: number;
  readonly accessTokenTtl: number;
  readonly type: "confidential" | "public";
  readonly clientId: string;
  readonly clientSecret: string;
}

export interface Provider {
  readonly name: string;
  readonly issuer: string;
  readonly allowedClientIds: readonly string[];
  readonly scopes: readonly string[];
}

const DAY = 86_400;
export const DEFAULT_KEY = "default";
export const DEFAULT_PROVIDER = "default";
export const ALLOW_ALL = "allow_all";

/** Everything about identity tokens in one namespace. */
export class OidcSpace {
  readonly #storage: Storage;
  readonly keys: Table<NamedKey>;
  readonly roles: Table<Role>;
  readonly scopes: Table<Scope>;
  readonly assignments: Table<Assignment>;
  readonly clients: Table<Client>;
  readonly providers: Table<Provider>;
  /** Changes run one after the other, so that references between records stay whole. */
  readonly lock = new Mutex();
  issuer = "";

  constructor(storage: Storage) {
    this.#storage = storage.view("oidc/");
    const at = (folder: string): Storage => this.#storage.view(`${folder}/`);
    this.keys = new Table<NamedKey>(at("key"), [{ name: DEFAULT_KEY, algorithm: "RS256", rotationPeriod: DAY, verificationTtl: DAY, allowedClientIds: ["*"], nextRotation: 0, retired: [] }]);
    this.roles = new Table(at("role"));
    this.scopes = new Table(at("scope"));
    this.assignments = new Table<Assignment>(at("assignment"), [{ name: ALLOW_ALL, entityIds: ["*"], groupIds: ["*"] }]);
    this.clients = new Table(at("client"));
    this.providers = new Table<Provider>(at("provider"), [{ name: DEFAULT_PROVIDER, issuer: "", allowedClientIds: ["*"], scopes: [] }]);
  }

  async load(): Promise<void> {
    this.issuer = (await this.#storage.getJson<{ issuer: string }>("config"))?.issuer ?? "";
    for (const table of [this.keys, this.roles, this.scopes, this.assignments, this.clients, this.providers]) await table.load();
  }

  async setIssuer(issuer: string): Promise<void> {
    await this.#storage.put("config", JSON.stringify({ issuer }));
    this.issuer = issuer;
  }

  clientById(clientId: string): Client | undefined {
    return clientId === "" ? undefined : this.clients.find((client) => client.clientId === clientId);
  }
}
