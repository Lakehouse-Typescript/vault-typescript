import { Auth } from "./auth/index.ts";
import { VaultConnection, type ClientOptions } from "./connection.ts";
import { Cubbyhole } from "./cubbyhole.ts";
import { Database } from "./database.ts";
import { envOptions, type Environment } from "./env.ts";
import { Identity } from "./identity.ts";
import { Kv, KvV1 } from "./kv.ts";
import { LeaseHandle, SecretWatcher, type KeepOptions, type WatchOptions } from "./lease.ts";
import { Login } from "./login.ts";
import { Pki } from "./pki.ts";
import { Ssh } from "./ssh.ts";
import { Sys } from "./sys/index.ts";
import { Totp } from "./totp.ts";
import { Transit } from "./transit.ts";
import type { Lease } from "./types.ts";

/**
 * A client for Vault and compatible servers. It works in Node, browsers, Deno, Bun and workers.
 *
 * Engines that can be mounted anywhere are functions that take their path: `vault.kv("secret")`, `vault.pki("pki_int")`.
 * Fixed parts of the server are fields: `vault.sys`, `vault.identity`, `vault.auth`.
 *
 * @example
 * ```ts
 * import { VaultClient } from "vault-typescript";
 *
 * await using vault = new VaultClient({ address: "https://vault.example.com:8200" });
 * await vault.login.approle({ roleId: "…", secretId: "…" });
 *
 * await vault.kv("secret").write("app", { color: "blue" });
 * const secret = await vault.kv("secret").read<{ color: string }>("app");
 * console.log(secret?.data.color);
 * ```
 */
export class VaultClient extends VaultConnection {
  /** Logs in and keeps the login good. */
  readonly login: Login;
  /** Tokens and the settings of login methods. */
  readonly auth: Auth;
  /** The server itself: init, mounts, policies, leases, cluster. */
  readonly sys: Sys;
  /** Entities, groups, second factors and identity tokens. */
  readonly identity: Identity;
  /** The private store of the current token. */
  readonly cubbyhole: Cubbyhole;

  constructor(options: ClientOptions) {
    super(options);
    this.login = new Login(this);
    this.auth = new Auth(this);
    this.sys = new Sys(this);
    this.identity = new Identity(this);
    this.cubbyhole = new Cubbyhole(this);
  }

  /**
   * A client with the settings of the usual variables: `VAULT_ADDR`, `VAULT_TOKEN`, `VAULT_NAMESPACE`, `VAULT_CACERT`, `VAULT_CLIENT_CERT` and so on.
   * `options` go first.
   *
   * @example
   * ```ts
   * const vault = VaultClient.fromEnv();
   * const team = VaultClient.fromEnv({ namespace: "team-a" });
   * ```
   */
  static fromEnv(options: Partial<ClientOptions> = {}, env?: Environment): VaultClient {
    return new VaultClient(envOptions(options, env));
  }

  /** The key/value engine with versions. Mounted at "secret" by default. */
  kv(mount?: string): Kv {
    return new Kv(this, mount);
  }

  /** The plain key/value engine without versions. Mounted at "kv" by default. */
  kvV1(mount?: string): KvV1 {
    return new KvV1(this, mount);
  }

  /** Encryption and signatures as a service. Mounted at "transit" by default. */
  transit(mount?: string): Transit {
    return new Transit(this, mount);
  }

  /** Certificates. Mounted at "pki" by default. */
  pki(mount?: string): Pki {
    return new Pki(this, mount);
  }

  /** Signed SSH keys and one-time passwords. Mounted at "ssh" by default. */
  ssh(mount?: string): Ssh {
    return new Ssh(this, mount);
  }

  /** Codes for authenticator apps. Mounted at "totp" by default. */
  totp(mount?: string): Totp {
    return new Totp(this, mount);
  }

  /** Database users on demand. Mounted at "database" by default. */
  database(mount?: string): Database {
    return new Database(this, mount);
  }

  /** Renews a lease in time, as long as the server allows. */
  keepLease(lease: Lease, options?: KeepOptions): LeaseHandle {
    return new LeaseHandle(this, lease, options);
  }

  /**
   * Reads a secret and keeps it fresh: renews its lease, and calls your function again when it needs a new one.
   *
   * @example
   * ```ts
   * await using config = await vault.watchSecret(() => vault.kv().readOrThrow<{ color: string }>("app"), { interval: 30_000 });
   * for await (const secret of config) console.log(secret.data.color);
   * ```
   */
  async watchSecret<T>(read: (signal: AbortSignal) => Promise<T>, options: WatchOptions = {}): Promise<SecretWatcher<T>> {
    const startedAt = Date.now();
    const first = await read(options.signal ?? new AbortController().signal);
    return new SecretWatcher(this, first, startedAt, read, options);
  }
}
