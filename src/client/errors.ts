/**
 * What went wrong, as a string you can switch on.
 *
 * Answers of the server: `BAD_REQUEST`, `CAS_MISMATCH` (the secret changed in between), `PERMISSION_DENIED`, `INVALID_TOKEN` (unknown or expired),
 * `NOT_FOUND`, `UNKNOWN_ROUTE` (nothing is mounted there), `UNSUPPORTED_OPERATION`, `PRECONDITION_FAILED`, `TOO_LARGE`, `RATE_LIMITED`,
 * `SEALED`, `NOT_INITIALIZED`, `UNAVAILABLE` (502, 503, 504) and `SERVER_ERROR`.
 *
 * Seen by the client: `TIMEOUT`, `ABORTED` (your signal), `NETWORK`, `REDIRECT_REFUSED`, `MFA_REQUIRED`, `INVALID_RESPONSE` (not JSON),
 * `INVALID_DATA` (your schema refused the secret) and `INVALID_ARGUMENT`.
 */
export type VaultErrorCode =
  | "BAD_REQUEST" | "CAS_MISMATCH" | "PERMISSION_DENIED" | "INVALID_TOKEN" | "NOT_FOUND" | "UNKNOWN_ROUTE" | "UNSUPPORTED_OPERATION" | "PRECONDITION_FAILED"
  | "TOO_LARGE" | "RATE_LIMITED" | "SEALED" | "NOT_INITIALIZED" | "UNAVAILABLE" | "SERVER_ERROR"
  | "TIMEOUT" | "ABORTED" | "NETWORK" | "REDIRECT_REFUSED" | "MFA_REQUIRED" | "INVALID_RESPONSE" | "INVALID_DATA" | "INVALID_ARGUMENT";

/** What an error can carry besides its code and message. */
export interface VaultErrorDetails {
  readonly status?: number | undefined;
  readonly errors?: readonly string[] | undefined;
  readonly requestId?: string | undefined;
  readonly retryAfter?: number | undefined;
  readonly method?: string | undefined;
  readonly path?: string | undefined;
  readonly raw?: unknown;
  readonly cause?: unknown;
}

/**
 * The one error class of this client. `code` says what happened, and no message ever holds a token.
 *
 * @example
 * ```ts
 * try {
 *   await vault.kv().write("app", { color: "blue" }, { cas: 3 });
 * } catch (error) {
 *   if (isVaultError(error, "CAS_MISMATCH")) console.log("somebody else was faster");
 *   else throw error;
 * }
 * ```
 */
export class VaultError extends Error {
  override readonly name = "VaultError";
  readonly code: VaultErrorCode;
  /** HTTP status of the answer, when there was one. */
  readonly status: number | undefined;
  /** The error texts of the server, unchanged. */
  readonly errors: readonly string[];
  /** Id of the request, as the audit log of the server has it. */
  readonly requestId: string | undefined;
  /** Seconds to wait before the next try, when the server gave a number. */
  readonly retryAfter: number | undefined;
  readonly method: string | undefined;
  /** Path of the call without its query. */
  readonly path: string | undefined;
  /** The parsed answer, when the server sent more than error texts. Hidden from logs. */
  declare readonly raw: unknown;

  constructor(code: VaultErrorCode, message: string, details: VaultErrorDetails = {}) {
    super(message, details.cause === undefined ? undefined : { cause: details.cause });
    this.code = code;
    this.status = details.status;
    this.errors = details.errors ?? [];
    this.requestId = details.requestId;
    this.retryAfter = details.retryAfter;
    this.method = details.method;
    this.path = details.path;
    Object.defineProperty(this, "raw", { value: details.raw, enumerable: false });
  }
}

/** True for errors of this client, also across two copies of the package. With `codes` it also checks the code. */
export function isVaultError<C extends VaultErrorCode = VaultErrorCode>(error: unknown, ...codes: readonly C[]): error is VaultError & { readonly code: C } {
  if (!(error instanceof Error) || error.name !== "VaultError" || !("code" in error)) return false;
  return codes.length === 0 || (codes as readonly unknown[]).includes(error.code);
}

/** The errors of an answer without the "2 errors occurred" frame. */
export function plainTexts(errors: readonly string[]): string[] {
  return errors.flatMap((text) => /^\d+ errors? occurred:\n/.test(text) ? text.split("\n\t* ").slice(1).map((line) => line.trim()) : [text.trim()]).filter((text) => text !== "");
}

/** The code that fits a status and its error texts. */
export function codeOf(status: number, errors: readonly string[]): VaultErrorCode {
  const says = (part: string): boolean => errors.some((text) => text.toLowerCase().includes(part));
  switch (status) {
    case 400: return says("check-and-set parameter did not match") ? "CAS_MISMATCH" : says("vault is sealed") ? "SEALED" : says("not initialized") ? "NOT_INITIALIZED" : "BAD_REQUEST";
    case 401: case 403: return says("invalid token") || says("bad token") ? "INVALID_TOKEN" : "PERMISSION_DENIED";
    case 404: return says("no handler for route") ? "UNKNOWN_ROUTE" : says("enterprise-only") ? "UNSUPPORTED_OPERATION" : "NOT_FOUND";
    case 405: return "UNSUPPORTED_OPERATION";
    case 412: return "PRECONDITION_FAILED";
    case 413: return "TOO_LARGE";
    case 429: return "RATE_LIMITED";
    case 502: case 504: return "UNAVAILABLE";
    case 503: return says("is sealed") ? "SEALED" : says("not initialized") ? "NOT_INITIALIZED" : "UNAVAILABLE";
    default: return status >= 500 ? "SERVER_ERROR" : "BAD_REQUEST";
  }
}

/** For wrong arguments, before anything goes to the server. */
export function invalidArgument(message: string): VaultError {
  return new VaultError("INVALID_ARGUMENT", message);
}
