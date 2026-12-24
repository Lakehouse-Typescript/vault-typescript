import { Area, DetailedCollection, joined, leased } from "./area.ts";
import type { VaultConnection } from "./connection.ts";
import { isVaultError } from "./errors.ts";
import type { CallOptions, Duration, Lease, WithRaw } from "./types.ts";
import { checkName } from "./wire.ts";

type Text = string | readonly string[];

/** Which keys or passwords a role gives. */
export interface SshRoleSettings {
  /** "ca" signs keys, "otp" gives one-time passwords. */
  readonly keyType: "ca" | "otp";
  readonly defaultUser?: string;
  /** For one-time passwords: networks that the role may reach. */
  readonly cidrList?: Text;
  readonly excludeCidrList?: Text;
  readonly port?: number;
  /** Users that a certificate or password may name. "*" allows all. */
  readonly allowedUsers?: Text;
  readonly allowedUsersTemplate?: boolean;
  readonly defaultUserTemplate?: boolean;
  /** Hosts that a host certificate may name. */
  readonly allowedDomains?: Text;
  readonly allowedDomainsTemplate?: boolean;
  readonly allowBareDomains?: boolean;
  readonly allowSubdomains?: boolean;
  readonly allowUserCertificates?: boolean;
  readonly allowHostCertificates?: boolean;
  readonly allowUserKeyIds?: boolean;
  readonly allowEmptyPrincipals?: boolean;
  readonly keyIdFormat?: string;
  readonly allowedCriticalOptions?: Text;
  readonly allowedExtensions?: Text;
  readonly defaultCriticalOptions?: Readonly<Record<string, string>>;
  readonly defaultExtensions?: Readonly<Record<string, string>>;
  readonly defaultExtensionsTemplate?: boolean;
  /** Key lengths by type, such as `{ rsa: [3072, 4096] }`. */
  readonly allowedUserKeyLengths?: Readonly<Record<string, number | readonly number[]>>;
  readonly algorithmSigner?: "default" | "ssh-rsa" | "rsa-sha2-256" | "rsa-sha2-512" | (string & {});
  readonly notBeforeDuration?: Duration;
  readonly ttl?: Duration;
  readonly maxTtl?: Duration;
  /** OpenBao: name or id of the authority that signs. */
  readonly issuerRef?: string;
}

/** A stored role. Its fields depend on `keyType`. */
export interface SshRole {
  readonly keyType: "ca" | "otp";
  readonly defaultUser?: string;
  readonly cidrList?: string;
  readonly excludeCidrList?: string;
  readonly port?: number;
  readonly allowedUsers?: string;
  readonly allowedUsersTemplate?: boolean;
  readonly defaultUserTemplate?: boolean;
  readonly allowedDomains?: string;
  readonly allowedDomainsTemplate?: boolean;
  readonly allowBareDomains?: boolean;
  readonly allowSubdomains?: boolean;
  readonly allowUserCertificates?: boolean;
  readonly allowHostCertificates?: boolean;
  readonly allowUserKeyIds?: boolean;
  readonly allowEmptyPrincipals?: boolean;
  readonly keyIdFormat?: string;
  readonly allowedCriticalOptions?: string;
  readonly allowedExtensions?: string;
  readonly defaultCriticalOptions?: Readonly<Record<string, string>>;
  readonly defaultExtensions?: Readonly<Record<string, string>>;
  readonly defaultExtensionsTemplate?: boolean;
  readonly allowedUserKeyLengths?: Readonly<Record<string, readonly number[]>>;
  readonly algorithmSigner?: string;
  /** Seconds. */
  readonly notBeforeDuration?: number;
  /** Seconds. */
  readonly ttl?: number;
  /** Seconds. */
  readonly maxTtl?: number;
  /** OpenBao: name or id of the authority that signs. */
  readonly issuerRef?: string;
}

/** What a signed key allows. */
export interface SshSignOptions extends CallOptions {
  /** "user" by default. */
  readonly certType?: "user" | "host" | undefined;
  /** Users or hosts that the certificate is good for. */
  readonly validPrincipals?: Text | undefined;
  readonly ttl?: Duration | undefined;
  readonly keyId?: string | undefined;
  readonly criticalOptions?: Readonly<Record<string, string>> | undefined;
  readonly extensions?: Readonly<Record<string, string>> | undefined;
}

/** A signed public key. */
export interface SshCertificate {
  readonly serialNumber: string;
  /** The certificate, ready for a file such as "id_ed25519-cert.pub". */
  readonly signedKey: string;
}

/** A new key pair with its signed public key. */
export interface SshKeyPair extends SshCertificate {
  readonly privateKey: string;
  readonly privateKeyType: string;
}

/** A one-time password for one login. */
export interface SshOtp {
  readonly key: string;
  readonly keyType: string;
  readonly username: string;
  readonly ip: string;
  readonly port: number;
  readonly lease: Lease;
}

/** The key pair that signs certificates. */
export class SshAuthority extends Area {
  /** Creates the key pair, or stores yours. Returns the public key. */
  async write(settings: { /** Makes a new pair. On by default. */ readonly generateSigningKey?: boolean; readonly keyType?: string; readonly keyBits?: number; readonly privateKey?: string; readonly publicKey?: string } = {}, options?: CallOptions): Promise<string | undefined> {
    return (await this.call<{ publicKey?: string }>("POST", "config/ca", settings, options)).publicKey;
  }

  /** The public key for `TrustedUserCAKeys` of your servers, or undefined before the first `write`. */
  async readPublicKey(options?: CallOptions): Promise<string | undefined> {
    try {
      return (await this.find<{ publicKey: string }>("config/ca", options))?.publicKey;
    } catch (error) {
      if (isVaultError(error, "BAD_REQUEST") && error.errors.some((text) => /configured yet|no default issuer/.test(text))) return undefined;
      throw error;
    }
  }

  delete(options?: CallOptions): Promise<void> {
    return this.tell("DELETE", "config/ca", undefined, options);
  }
}

/**
 * Signed SSH keys and one-time passwords. Get it with `vault.ssh()`.
 *
 * @example
 * ```ts
 * const ssh = vault.ssh();
 * await ssh.ca.write();
 * await ssh.roles.write("admin", { keyType: "ca", allowUserCertificates: true, allowedUsers: ["ubuntu"], defaultUser: "ubuntu" });
 * const { signedKey } = await ssh.sign("admin", "ssh-ed25519 AAAA…", { validPrincipals: ["ubuntu"], ttl: "30m" });
 * ```
 */
export class Ssh extends Area {
  readonly ca: SshAuthority;
  readonly roles: DetailedCollection<SshRole, SshRoleSettings, { readonly keyType: string }>;

  constructor(vault: VaultConnection, mount = "ssh") {
    super(vault, mount);
    this.ca = new SshAuthority(vault, mount);
    this.roles = new DetailedCollection(vault, mount, "roles", (role) => joined(role, "cidrList", "excludeCidrList", "allowedUsers", "allowedDomains", "allowedCriticalOptions", "allowedExtensions"));
  }

  /** Signs a public key. */
  sign(role: string, publicKey: string, options: SshSignOptions = {}): Promise<WithRaw<SshCertificate>> {
    return this.call<SshCertificate>("POST", `sign/${checkName(role)}`, { publicKey, ...signFields(options) }, options, { idempotent: true });
  }

  /** Makes a key pair and signs it. */
  issue(role: string, options: SshSignOptions & { readonly keyType?: "rsa" | "ed25519" | "ec"; readonly keyBits?: number } = {}): Promise<WithRaw<SshKeyPair>> {
    return this.call<SshKeyPair>("POST", `issue/${checkName(role)}`, { keyType: options.keyType, keyBits: options.keyBits, ...signFields(options) }, options, { idempotent: true });
  }

  /** Makes a one-time password for a server. */
  async createOtp(role: string, target: { readonly ip: string; readonly username?: string }, options?: CallOptions): Promise<WithRaw<SshOtp>> {
    const answer = await this.send("POST", `creds/${checkName(role)}`, target, options);
    return leased<SshOtp>(answer);
  }

  /** Checks a one-time password on the server that got it. It is used up afterwards. */
  verifyOtp(otp: string, options?: CallOptions): Promise<WithRaw<{ readonly ip: string; readonly username: string; readonly roleName: string }>> {
    return this.call("POST", "verify", { otp }, options);
  }

  /** The roles that work for an address. */
  async lookup(ip: string, options?: CallOptions): Promise<string[]> {
    return (await this.call<{ roles: string[] | null }>("POST", "lookup", { ip }, options, { idempotent: true })).roles ?? [];
  }

  /** Lets some roles give passwords for every address. */
  async writeZeroAddressRoles(roles: readonly string[], options?: CallOptions): Promise<void> {
    await this.tell("POST", "config/zeroaddress", { roles }, options, true);
  }

  async readZeroAddressRoles(options?: CallOptions): Promise<string[]> {
    return (await this.find<{ roles: string[] }>("config/zeroaddress", options))?.roles ?? [];
  }
}

function signFields(options: SshSignOptions): object {
  const { certType, validPrincipals, ttl, keyId, criticalOptions, extensions } = options;
  return joined({ certType, validPrincipals, ttl, keyId, criticalOptions, extensions }, "validPrincipals");
}
