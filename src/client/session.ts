import { authInfo, type TokenSource, type VaultConnection } from "./connection.ts";
import { Emitter } from "./emitter.ts";
import { VaultError, isVaultError } from "./errors.ts";
import { CLOSING, Keeper, type Span } from "./keeper.ts";
import type { AuthInfo, CallOptions, MfaRequirement } from "./types.ts";
import { isPlainObject } from "./wire.ts";

/** How a login is kept, and where its method is mounted. */
export interface LoginOptions extends CallOptions {
  /** Path of the login method, when it is not mounted under its usual name. */
  readonly mount?: string | undefined;
  /** Renews the token in time, and logs in again when it cannot live longer. On by default. */
  readonly keepAlive?: boolean | undefined;
  /** Revokes the token when the client or the session closes. On by default. */
  readonly revokeOnClose?: boolean | undefined;
  /** Gives the codes for a second factor, by the id of the method: `{ [id]: ["123456"] }`. */
  readonly mfa?: ((requirement: MfaRequirement) => Readonly<Record<string, readonly string[]>> | Promise<Readonly<Record<string, readonly string[]>>>) | undefined;
}

/** Events of a `TokenSession`. */
export interface SessionEvents extends Record<string, unknown> {
  /** The token got more time. */
  renewed: AuthInfo;
  /** A new login brought a new token. */
  login: AuthInfo;
  /** A renewal or login failed. The session tries again on its own. */
  failed: unknown;
  /** The token has ended, and there is no new one yet. */
  expired: undefined;
}

/**
 * A login that stays good. The client uses its token, the session renews it in time and logs in again when needed.
 *
 * @example
 * ```ts
 * const session = await vault.login.userpass({ username: "ada", password: "…" });
 * session.on("failed", (error) => console.warn("no new token yet", error));
 * console.log(session.info.policies, session.expiresAt);
 * await session.close(); // revokes the token
 * ```
 */
export class TokenSession extends Emitter<SessionEvents> implements AsyncDisposable {
  readonly #vault: VaultConnection;
  readonly #login: ((signal: AbortSignal | undefined) => Promise<AuthInfo>) | undefined;
  readonly #revoke: boolean;
  readonly #release: () => void;
  readonly #keeper: Keeper | undefined;
  #info: AuthInfo;
  #closing: Promise<void> | undefined;

  /** @internal */
  constructor(vault: VaultConnection, first: AuthInfo, startedAt: number, login: ((signal: AbortSignal | undefined) => Promise<AuthInfo>) | undefined, options: { readonly keepAlive: boolean; readonly revokeOnClose: boolean }) {
    super();
    this.#vault = vault;
    this.#info = first;
    this.#login = login;
    this.#revoke = options.revokeOnClose;
    if (options.keepAlive) {
      this.#keeper = new Keeper(spanOf(first), startedAt, {
        renew: async (signal) => {
          const info = await this.#ask("auth/token/renew-self", signal);
          this.#info = info;
          this.emit("renewed", info);
          return spanOf(info);
        },
        replace: login && (async (signal) => {
          const info = await login(signal);
          this.#info = info;
          vault.tokenChanged();
          this.emit("login", info);
          return spanOf(info);
        }),
        failed: (error) => this.emit("failed", error),
        expired: () => this.emit("expired", undefined),
      });
    }
    this.#release = vault.own(this, true);
  }

  /** What the last login or renewal said. */
  get info(): AuthInfo {
    return this.#info;
  }

  /** The current token. */
  get token(): string {
    return this.#info.clientToken;
  }

  /** When the token ends without another renewal, or undefined when it never ends. */
  get expiresAt(): Date | undefined {
    const at = this.#keeper?.expiresAt;
    return at === undefined ? undefined : new Date(at);
  }

  /** Gives the token to the client. A refused or old token leads to a new login first. @internal */
  readonly source: TokenSource = async ({ rejected }) => {
    const keeper = this.#keeper;
    if (keeper && this.#login && !keeper.stopped && (rejected === this.token || (keeper.expiresAt ?? Infinity) <= Date.now())) await keeper.now("replace");
    return this.token;
  };

  /** Renews the token now. */
  async renew(): Promise<AuthInfo> {
    if (this.#keeper) await this.#keeper.now("renew");
    else this.#info = await this.#ask("auth/token/renew-self", undefined);
    return this.#info;
  }

  async #ask(path: string, signal: AbortSignal | undefined): Promise<AuthInfo> {
    const answer = await this.#vault.request("POST", path, { token: this.token, signal, idempotent: true, body: {} });
    if (!answer.auth) throw new VaultError("INVALID_RESPONSE", `${path}: the server gave no token`, { status: answer.status });
    return answer.auth;
  }

  /** Stops the renewal and revokes the token. A failed revocation arrives as the event `failed`, and the token ends in its own time. */
  close(): Promise<void> {
    return this.#closing ??= this.#close();
  }

  async #close(): Promise<void> {
    this.#keeper?.stop();
    this.#release();
    if (!this.#revoke) return;
    try {
      await this.#vault.request("POST", "auth/token/revoke-self", { token: this.token, ...CLOSING });
    } catch (error) {
      // An ended token needs no revocation.
      if (!isVaultError(error, "PERMISSION_DENIED", "INVALID_TOKEN")) this.emit("failed", error);
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }

  toJSON(): object {
    return { accessor: this.#info.accessor, policies: this.#info.policies, expiresAt: this.expiresAt };
  }
}

function spanOf(info: AuthInfo): Span {
  return { duration: info.leaseDuration, renewable: info.renewable };
}

/** Logs in, asks for a second factor when needed, and makes the client use the session. */
export async function startSession(vault: VaultConnection, enter: (options: CallOptions) => Promise<AuthInfo>, options: LoginOptions, canRepeat = true): Promise<TokenSession> {
  const { mount: _mount, keepAlive = true, revokeOnClose = true, mfa, signal: firstSignal, ...call } = options;
  const login = async (signal: AbortSignal | undefined): Promise<AuthInfo> => {
    const info = await enter({ ...call, signal });
    if (!info.mfaRequirement || info.clientToken !== "") return info;
    if (!mfa) throw new VaultError("MFA_REQUIRED", "This login needs a second factor. Give a function as option `mfa`.", { raw: info.mfaRequirement });
    const answer = await vault.request("POST", "sys/mfa/validate", { ...call, signal, token: null, body: { mfa_request_id: info.mfaRequirement.mfaRequestId, mfa_payload: await mfa(info.mfaRequirement) } });
    if (!isPlainObject(answer.raw["auth"])) throw new VaultError("INVALID_RESPONSE", "sys/mfa/validate: the server gave no token");
    return authInfo(answer.raw["auth"]);
  };
  const startedAt = Date.now();
  const session = new TokenSession(vault, await login(firstSignal), startedAt, canRepeat ? login : undefined, { keepAlive, revokeOnClose });
  vault.setToken(session.source);
  return session;
}
