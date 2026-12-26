/** Seconds as a number, or a text such as "90s", "15m", "1h30m" or "7d". */
export type Duration = string | number;

/** Settings that every call takes as its last argument. */
export interface CallOptions {
  /** Stops the call. It then rejects with the code `ABORTED`. */
  readonly signal?: AbortSignal | undefined;
  /** Milliseconds for the call, repeats included. Stops when a response stream opens. */
  readonly timeout?: number | undefined;
  /** How many times a failed call may be repeated. */
  readonly retries?: number | undefined;
  /** Another token for this call, or `null` for none. */
  readonly token?: string | null | undefined;
  /** Another namespace for this call. An empty text means the root namespace. */
  readonly namespace?: string | undefined;
  /** Further headers, such as `X-Vault-MFA`. */
  readonly headers?: Readonly<Record<string, string>> | undefined;
}

/** A lease that keeps a secret alive. */
export interface Lease {
  readonly id: string;
  /** Seconds that the lease has left when the answer was made. */
  readonly duration: number;
  readonly renewable: boolean;
}

/** What a login or a new token brings. */
export interface AuthInfo {
  readonly clientToken: string;
  readonly accessor: string;
  readonly policies: readonly string[];
  readonly tokenPolicies: readonly string[];
  readonly identityPolicies?: readonly string[];
  readonly metadata: Readonly<Record<string, string>> | null;
  /** Seconds the token lives. 0 means that it never expires. */
  readonly leaseDuration: number;
  readonly renewable: boolean;
  readonly entityId: string;
  readonly tokenType: "service" | "batch" | (string & {});
  readonly orphan: boolean;
  /** Calls the token is good for. 0 means no limit. */
  readonly numUses: number;
  readonly mfaRequirement?: MfaRequirement | null;
}

/** What a login still needs before it gives a token. */
export interface MfaRequirement {
  readonly mfaRequestId: string;
  /** Each entry needs one of its methods. */
  readonly mfaConstraints: Readonly<Record<string, { readonly any: readonly MfaMethodInfo[] }>>;
}

/** A second factor that can serve a login. */
export interface MfaMethodInfo {
  readonly type: string;
  readonly id: string;
  readonly usesPasscode: boolean;
  readonly name?: string;
}

/** A single-use token that holds an answer of the server. */
export interface WrappedToken {
  readonly token: string;
  readonly accessor: string;
  /** Seconds until the wrapped answer is gone. */
  readonly ttl: number;
  readonly creationTime: string;
  /** The path that made the answer. Check it before you trust a wrapped token. */
  readonly creationPath: string;
  /** Accessor of the token inside, when the answer holds one. */
  readonly wrappedAccessor?: string;
}

/** The JSON answer exactly as the server sent it. */
export type RawAnswer = Readonly<Record<string, unknown>>;

/** A typed result. `raw` holds the whole answer of the server with its own field names, and stays out of logs and JSON. */
export type WithRaw<T> = T & { readonly raw: RawAnswer };

/** One answer of `vault.request()`. */
export interface VaultResponse<T = unknown> {
  readonly status: number;
  /** Names in lower case. */
  readonly headers: Readonly<Record<string, string>>;
  /** The `data` of the answer with the field names of the server. Answers without `data`, such as health, come whole. */
  readonly data: T;
  readonly requestId: string | undefined;
  readonly warnings: readonly string[];
  readonly lease: Lease | undefined;
  readonly auth: AuthInfo | undefined;
  readonly wrapInfo: WrappedToken | undefined;
  readonly raw: RawAnswer;
}

/** Names and values after the question mark. Undefined ones are left out. */
export interface QueryValues {
  readonly [name: string]: string | number | boolean | undefined;
}

/** HTTP methods, and LIST and SCAN of the server. */
export type RequestMethod = "GET" | "LIST" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "SCAN";

/** Call options with query, body and the form of the answer. */
export interface RequestOptions extends CallOptions {
  readonly query?: QueryValues | undefined;
  /** A plain object goes out as JSON with the field names of the server. Text, bytes, files and streams go out as they are. */
  readonly body?: object | string | undefined;
  /** How to read the answer. "json" by default. */
  readonly as?: "json" | "text" | "bytes" | "stream" | undefined;
  /** True when doing the call twice has the same effect as once, so that it may be repeated after a lost connection. GET, LIST and DELETE count as such. */
  readonly idempotent?: boolean | undefined;
}
