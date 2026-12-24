import { Area } from "../area.ts";
import { VaultError } from "../errors.ts";
import type { AuthInfo, CallOptions, Duration, QueryValues } from "../types.ts";

/** Settings of the tokens that a role gives out. Every login method takes them. */
export interface TokenSettings {
  readonly tokenPolicies?: readonly string[];
  /** Leaves the policy "default" out. */
  readonly tokenNoDefaultPolicy?: boolean;
  readonly tokenTtl?: Duration;
  /** Renewals end here. */
  readonly tokenMaxTtl?: Duration;
  /** A hard end, for periodic tokens too. */
  readonly tokenExplicitMaxTtl?: Duration;
  /** Makes tokens that live on as long as somebody renews them within this time. */
  readonly tokenPeriod?: Duration;
  /** Calls that a token is good for. 0 means no limit. */
  readonly tokenNumUses?: number;
  /** Networks that may use the token. */
  readonly tokenBoundCidrs?: readonly string[];
  readonly tokenType?: "default" | "default-service" | "default-batch" | "service" | "batch";
  /** Notes for the alias of whoever logs in. */
  readonly aliasMetadata?: Readonly<Record<string, string>>;
  /** OpenBao: ties tokens to the address of the login. */
  readonly tokenStrictlyBindIp?: boolean;
}

/** The token settings of a stored role. Durations are seconds. */
export interface TokenFields {
  readonly tokenPolicies: readonly string[];
  readonly tokenNoDefaultPolicy: boolean;
  readonly tokenTtl: number;
  readonly tokenMaxTtl: number;
  readonly tokenExplicitMaxTtl: number;
  readonly tokenPeriod: number;
  readonly tokenNumUses: number;
  readonly tokenBoundCidrs: readonly string[];
  readonly tokenType: string;
  readonly aliasMetadata?: Readonly<Record<string, string>>;
  /** OpenBao: true when tokens work only from the address of the login. */
  readonly tokenStrictlyBindIp?: boolean;
}

/** The base of every login method. */
export abstract class LoginArea extends Area {
  /** Logs in without the token of the client, and returns what the server gives. */
  protected async enter(path: string, body: object, options: CallOptions | undefined, query?: QueryValues): Promise<AuthInfo> {
    const own = { ...options, token: options?.token ?? null };
    // Every login makes a new token, so a lost answer is no reason to send it again.
    const answer = query ? await this.send("GET", path, undefined, own, { query, idempotent: false }) : await this.send("POST", path, body, own);
    if (!answer.auth) throw new VaultError("INVALID_RESPONSE", `${this.at(path)}: the server gave no token`, { status: answer.status });
    return answer.auth;
  }
}
