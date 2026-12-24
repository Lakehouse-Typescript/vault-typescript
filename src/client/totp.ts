import { Area, Collection, typed } from "./area.ts";
import type { VaultConnection } from "./connection.ts";
import type { CallOptions, Duration, WithRaw } from "./types.ts";
import { checkName } from "./wire.ts";

/** A stored key without its secret. */
export interface TotpKey {
  readonly accountName: string;
  readonly algorithm: string;
  readonly digits: number;
  readonly issuer: string;
  /** Seconds that a code lasts. */
  readonly period: number;
}

/** A new key, or one that you bring as `url` or `key`. */
export interface TotpKeySettings {
  /** Makes a new key. Without it, give `url` or `key`. */
  readonly generate?: boolean;
  /** Returns the key once after `generate`. On by default. */
  readonly exported?: boolean;
  /** Bytes of a new key. */
  readonly keySize?: number;
  /** An address such as "otpauth://totp/…" from another service. */
  readonly url?: string;
  /** A key from another service, in base32. */
  readonly key?: string;
  readonly issuer?: string;
  readonly accountName?: string;
  readonly period?: Duration;
  readonly algorithm?: "SHA1" | "SHA256" | "SHA512";
  readonly digits?: 6 | 8;
  /** Periods before and after now that still count. */
  readonly skew?: 0 | 1;
  /** Pixels of the QR code. 0 leaves it out. */
  readonly qrSize?: number;
}

/** What an authenticator app needs. */
export interface TotpEnrolment {
  /** The QR code as PNG in base64. */
  readonly barcode?: string;
  readonly url?: string;
}

/**
 * One-time codes, as authenticator apps make them. Get it with `vault.totp()`.
 *
 * @example
 * ```ts
 * const totp = vault.totp();
 * const { url } = await totp.createKey("ada", { generate: true, issuer: "Shop", accountName: "ada@example.com" });
 * const valid = await totp.validate("ada", "123456");
 * ```
 */
export class Totp extends Area {
  readonly keys: Collection<TotpKey, TotpKeySettings>;

  constructor(vault: VaultConnection, mount = "totp") {
    super(vault, mount);
    this.keys = new Collection(vault, mount, "keys");
  }

  /** Creates a key and returns what an authenticator app needs. For keys of other services the result is empty. */
  async createKey(name: string, settings: TotpKeySettings, options?: CallOptions): Promise<WithRaw<TotpEnrolment>> {
    const answer = await this.send("POST", `keys/${checkName(name)}`, settings, options);
    return typed(answer.data ?? {}, answer.raw);
  }

  /** The code of this moment. */
  async createCode(name: string, options?: CallOptions): Promise<string> {
    return (await this.call<{ code: string }>("GET", `code/${checkName(name)}`, undefined, options)).code;
  }

  /** True when the code is right. A code counts once. */
  async validate(name: string, code: string, options?: CallOptions): Promise<boolean> {
    return (await this.call<{ valid: boolean }>("POST", `code/${checkName(name)}`, { code }, options)).valid;
  }
}
