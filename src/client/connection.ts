import { EndpointPool, mayFollow, type Endpoint, type TransportFactory } from "./endpoints.ts";
import { VaultError, codeOf, invalidArgument, isVaultError, plainTexts } from "./errors.ts";
import { judge, retryAfterSeconds, type Verdict } from "./retry.ts";
import { CallScope } from "./scope.ts";
import { backoff, sleep, unless } from "./timers.ts";
import { fetchTransport, isServerRuntime, streamOf, untilEnd, wasNeverSent, type Transport, type TransportAnswer } from "./transport.ts";
import type { AuthInfo, CallOptions, Duration, MfaRequirement, RawAnswer, RequestMethod, RequestOptions, VaultResponse, WrappedToken } from "./types.ts";
import { encodePath, fromWire, headerValue, isPlainObject, parse, stringify, supportsBigints } from "./wire.ts";

/**
 * Gives the token for each call, for example from a file that Vault Agent keeps fresh.
 * When the server refuses a token as invalid, the source runs once more with `rejected`, and a new token repeats the call.
 */
export type TokenSource = (call: { readonly rejected: string | undefined; readonly signal: AbortSignal }) => string | undefined | Promise<string | undefined>;

/** Settings of a new client. Only `address` is needed. */
export interface ClientOptions {
  /** Address of the server, such as "https://vault.example.com:8200", or several addresses of one cluster. */
  readonly address: string | URL | readonly (string | URL)[];
  /** A token, or a function that gives one for each call. */
  readonly token?: string | TokenSource | undefined;
  readonly namespace?: string | undefined;
  /** Milliseconds for a whole call, repeats included. 60 000 by default. */
  readonly timeout?: number | undefined;
  /** With several addresses: milliseconds for one address before a read moves to the next. 10 000 by default. */
  readonly attemptTimeout?: number | undefined;
  /** How many times a failed call is repeated where that is safe. 3 by default. */
  readonly retries?: number | undefined;
  /** Shortest and longest wait between repeats in milliseconds. 250 and 5 000 by default. */
  readonly retryDelay?: { readonly min?: number; readonly max?: number } | undefined;
  /** Hosts that a redirect may lead to with your token, such as "vault-2.example.com" or "*.vault.example.com". Hosts in `address` always count. */
  readonly redirectHosts?: readonly string[] | undefined;
  /** Sends the storage state of the last write along, so that a standby answers with your own writes. On by default. */
  readonly readYourWrites?: boolean | undefined;
  /** Returns whole numbers beyond 2^53 as `bigint` instead of rounding them. */
  readonly bigints?: boolean | undefined;
  /** Headers for every call. */
  readonly headers?: Readonly<Record<string, string>> | undefined;
  /** How calls travel. `fetch` by default; `nodeTransport` from "vault-typescript/node" adds client certificates, own authorities, sockets and proxies. */
  readonly transport?: Transport | TransportFactory | undefined;
  /** Functions that see every call, for logs and metrics. Tokens and bodies never reach them. */
  readonly hooks?: ClientHooks | undefined;
}

/** Functions that see every call. They get no tokens and no bodies. */
export interface ClientHooks {
  onRequest?(event: { readonly method: string; readonly path: string; readonly address: string; readonly attempt: number }): void;
  onResponse?(event: { readonly method: string; readonly path: string; readonly address: string; readonly attempt: number; readonly status: number; readonly durationMs: number }): void;
  onRetry?(event: { readonly method: string; readonly path: string; readonly attempt: number; readonly waitMs: number; readonly error: VaultError }): void;
  /** Hints of the server, such as ignored fields. */
  onWarning?(event: { readonly method: string; readonly path: string; readonly warning: string }): void;
}

/** What `with()` can change. */
export interface ScopeOptions {
  readonly token?: string | TokenSource | null | undefined;
  readonly namespace?: string | undefined;
  readonly headers?: Readonly<Record<string, string>> | undefined;
  readonly timeout?: number | undefined;
  readonly retries?: number | undefined;
}

interface Shared {
  readonly pool: EndpointPool;
  readonly attemptTimeout: number;
  readonly delay: { readonly min: number; readonly max: number };
  readonly redirectHosts: readonly string[];
  readonly bigints: boolean;
  readonly readYourWrites: boolean;
  readonly hooks: ClientHooks;
  /** The storage state after the last write. Only the server knows what it means. */
  index: string | undefined;
  /** Time from which a denied call may ask again whether its token lives. */
  askAgain: number;
}

interface Scope {
  readonly tokens: Tokens;
  readonly namespace: string | undefined;
  readonly headers: Readonly<Record<string, string>>;
  readonly timeout: number;
  readonly retries: number;
  readonly wrapTtl: Duration | undefined;
}

/** The token that a client and its copies share. */
interface Tokens {
  source: string | TokenSource | undefined;
  readonly changed: Set<() => void>;
}

/** Prepared once, sent as often as needed. */
interface Call {
  readonly method: string;
  /** For messages, without the query. */
  readonly name: string;
  readonly path: string;
  readonly headers: Record<string, string>;
  readonly body: string | Uint8Array | AsyncIterable<Uint8Array> | undefined;
  readonly as: NonNullable<RequestOptions["as"]>;
  readonly idempotent: boolean;
  readonly retries: number;
}

interface Answer {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly content: string | Uint8Array | ReadableStream<Uint8Array>;
}

/** Thrown inside `wrap()` as soon as the wrapped answer is there. */
class Wrapped {
  readonly info: WrappedToken;
  constructor(info: WrappedToken) { this.info = info; }
}

const REDIRECTS = 5;
const CHECK_MS = 3_000;
const seeds = new WeakMap<object, { shared: Shared; scope: Scope; parent: VaultConnection }>();

/**
 * The connection under every area of the client: addresses, token, namespace, repeats and redirects.
 * `VaultClient` adds all areas to it. For small bundles, use it with single areas, such as `new Kv(connection, "secret")`.
 */
export class VaultConnection implements AsyncDisposable {
  readonly #shared: Shared;
  readonly #scope: Scope;
  /** Parts that end with this client, true for those that must end last. */
  readonly #owned = new Map<{ close(): Promise<void> }, boolean>();
  readonly #parent: VaultConnection | undefined;

  constructor(options: ClientOptions) {
    const seed = seeds.get(options);
    this.#parent = seed?.parent;
    if (seed) {
      this.#shared = seed.shared;
      this.#scope = seed.scope;
      return;
    }
    const addresses = (Array.isArray(options.address) ? options.address as readonly (string | URL)[] : [options.address as string | URL]).map(cleanAddress);
    if (options.bigints && !supportsBigints()) throw invalidArgument("This runtime cannot read large numbers exactly. Leave `bigints` off here.");
    this.#shared = {
      pool: new EndpointPool(addresses, options.transport ?? ((address) => fetchTransport({ address }))),
      attemptTimeout: options.attemptTimeout ?? 10_000, delay: { min: options.retryDelay?.min ?? 250, max: options.retryDelay?.max ?? 5_000 },
      redirectHosts: options.redirectHosts ?? [], bigints: options.bigints ?? false, readYourWrites: options.readYourWrites ?? true, hooks: options.hooks ?? {}, index: undefined, askAgain: 0,
    };
    this.#scope = { tokens: { source: options.token, changed: new Set() }, namespace: options.namespace, headers: options.headers ?? {}, timeout: options.timeout ?? 60_000, retries: options.retries ?? 3, wrapTtl: undefined };
  }

  /** The addresses this client uses. */
  get addresses(): readonly string[] {
    return this.#shared.pool.addresses;
  }

  get namespace(): string | undefined {
    return this.#scope.namespace;
  }

  /** @internal One deadline for a call, even when it takes several requests. */
  callScope(options?: CallOptions): CallScope {
    return new CallScope(options?.signal, options?.timeout ?? this.#scope.timeout);
  }

  /**
   * A client with other settings on the same connections. It keeps the login of this one unless you give a token.
   *
   * @example
   * ```ts
   * const team = vault.with({ namespace: "team-a" });
   * await team.kv().list();
   * ```
   */
  with(options: ScopeOptions): this {
    const scope = this.#scope;
    return this.#derive({
      tokens: options.token === undefined ? scope.tokens : { source: options.token ?? undefined, changed: new Set() },
      namespace: options.namespace ?? scope.namespace, headers: { ...scope.headers, ...options.headers },
      timeout: options.timeout ?? scope.timeout, retries: options.retries ?? scope.retries, wrapTtl: scope.wrapTtl,
    });
  }

  #derive(scope: Scope): this {
    const seed = {} as ClientOptions;
    seeds.set(seed, { shared: this.#shared, scope, parent: this });
    return new (this.constructor as new (options: ClientOptions) => this)(seed);
  }

  /** Replaces the token of this client and of all clients made from it with `with()`. */
  setToken(token: string | TokenSource | undefined): void {
    this.#scope.tokens.source = token;
    this.tokenChanged();
  }

  /** @internal Tells watchers that secrets of the old token will end with it. */
  tokenChanged(): void {
    for (const listener of [...this.#scope.tokens.changed]) listener();
  }

  /** @internal */
  onTokenChange(listener: () => void): () => void {
    this.#scope.tokens.changed.add(listener);
    return () => { this.#scope.tokens.changed.delete(listener); };
  }

  /** The token that the next call would use. */
  async currentToken(options: Pick<CallOptions, "signal"> = {}): Promise<string | undefined> {
    return this.#token(undefined, undefined, options.signal ?? new AbortController().signal);
  }

  /** @internal Something that ends together with this client and the one it came from. Tokens end last, because leases need them. */
  own(part: { close(): Promise<void> }, last = false): () => void {
    this.#owned.set(part, last);
    const parent = this.#parent?.own(part, last);
    return () => {
      this.#owned.delete(part);
      parent?.();
    };
  }

  /** Ends the sessions and watchers of this client, and closes its connections. It never fails. */
  async close(): Promise<void> {
    const parts = [...this.#owned];
    for (const wanted of [false, true]) await Promise.allSettled(parts.filter(([, last]) => last === wanted).map(([part]) => part.close()));
    if (!this.#parent) await this.#shared.pool.close();
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }

  toJSON(): object {
    return { addresses: this.addresses, namespace: this.namespace };
  }

  /**
   * Stores the answer of a call in a single-use token. The receiver opens it with `vault.sys.wrapping.unwrap(token)`.
   *
   * @example
   * ```ts
   * const wrapped = await vault.wrap("5m", (v) => v.auth.approle().generateSecretId("app"));
   * console.log(wrapped.token);
   * ```
   */
  async wrap(ttl: Duration, call: (vault: this) => Promise<unknown>): Promise<WrappedToken> {
    try {
      await call(this.#derive({ ...this.#scope, wrapTtl: ttl }));
    } catch (thrown) {
      if (thrown instanceof Wrapped) return thrown.info;
      throw thrown;
    }
    throw new VaultError("INVALID_RESPONSE", "The call gave nothing to wrap.");
  }

  /**
   * Sends any call, for engines and endpoints without own methods. Field names stay as the server has them.
   *
   * @example
   * ```ts
   * const { data } = await vault.request<{ keys: string[] }>("LIST", "aws/roles");
   * await vault.request("POST", "aws/config/root", { body: { access_key: "…", secret_key: "…" } });
   * ```
   */
  request(method: RequestMethod, path: string, options: RequestOptions & { readonly as: "text" }): Promise<VaultResponse<string>>;
  request(method: RequestMethod, path: string, options: RequestOptions & { readonly as: "bytes" }): Promise<VaultResponse<Uint8Array>>;
  request(method: RequestMethod, path: string, options: RequestOptions & { readonly as: "stream" }): Promise<VaultResponse<ReadableStream<Uint8Array>>>;
  request<T = unknown>(method: RequestMethod, path: string, options?: RequestOptions): Promise<VaultResponse<T>>;
  async request(method: RequestMethod, path: string, options: RequestOptions = {}): Promise<VaultResponse> {
    const scope = this.callScope(options);
    let call: Call | undefined;
    let streaming = false;
    try {
      call = this.#prepare(method, path, options);
      const answer = await this.#send(call, options.token, scope);
      streaming = answer.content instanceof ReadableStream;
      return this.#understand(call, answer);
    } catch (error) {
      if (!call || isVaultError(error) || error instanceof Wrapped || !scope.stopped) throw error;
      throw stopped(call, scope, error);
    } finally {
      if (!streaming) scope.close();
    }
  }

  // ---- Before sending -------------------------------------------------------------------------------------------

  #prepare(method: RequestMethod, path: string, options: RequestOptions): Call {
    const query = new URLSearchParams();
    for (const [name, value] of Object.entries(options.query ?? {})) if (value !== undefined) query.set(name, String(value));
    // Browsers and proxies know GET better than LIST.
    if (method === "LIST" || method === "SCAN") query.set(method.toLowerCase(), "true");
    const name = path.replace(/^\/+(?:v1\/)?/, "");
    const listing = method === "LIST" || method === "SCAN";
    const headers: Record<string, string> = { ...this.#scope.headers, ...options.headers };
    const namespace = options.namespace ?? this.#scope.namespace;
    if (namespace) headers["X-Vault-Namespace"] = headerValue(namespace, "namespace");
    if (this.#scope.wrapTtl !== undefined) headers["X-Vault-Wrap-TTL"] = headerValue(String(this.#scope.wrapTtl), "time to live");
    if (isServerRuntime()) headers["X-Vault-Request"] = "true";
    let body: Call["body"];
    if (options.body !== undefined) {
      const given = options.body;
      const type = Object.keys(headers).some((header) => header.toLowerCase() === "content-type");
      const parts = typeof given === "string" || given instanceof Uint8Array ? given : streamOf(given);
      if (parts !== undefined) {
        body = parts;
        if (!type) headers["Content-Type"] = typeof given === "string" ? "application/json" : "application/octet-stream";
      } else {
        body = stringify(given);
        if (!type) headers["Content-Type"] = method === "PATCH" ? "application/merge-patch+json" : "application/json";
      }
    }
    const search = query.size > 0 ? `?${query}` : "";
    const target = encodePath(name) + (listing && name !== "" && !name.endsWith("/") ? "/" : "");
    return {
      method: listing ? "GET" : method, name, path: `/v1/${target}${search}`, headers, body, as: options.as ?? "json",
      idempotent: options.idempotent ?? ["GET", "LIST", "SCAN", "HEAD", "DELETE"].includes(method), retries: options.retries ?? this.#scope.retries,
    };
  }

  async #token(own: string | null | undefined, rejected: string | undefined, signal: AbortSignal): Promise<string | undefined> {
    const source = own === undefined ? this.#scope.tokens.source : own ?? undefined;
    const token = typeof source === "function" ? await unless(signal, source({ rejected, signal })) : source;
    return token ? headerValue(token.trim(), "token") : undefined;
  }

  // ---- Sending --------------------------------------------------------------------------------------------------

  async #send(call: Call, own: string | null | undefined, scope: CallScope): Promise<Answer> {
    const { pool, delay } = this.#shared;
    const tried = new Set<Endpoint>();
    scope.remaining();
    let token = await this.#token(own, undefined, scope.signal);
    let redirect: { first: Endpoint; endpoint: Endpoint; path: string } | undefined;
    let redirects = 0;
    let round = 0;
    let renewed = false;
    for (let attempt = 1; ; attempt++) {
      scope.remaining();
      const endpoint = redirect?.endpoint ?? pool.pick(tried)!;
      const result = await this.#try(call, endpoint, redirect?.path ?? call.path, token, scope, attempt, !redirect && pool.size > 1 && pool.pick(new Set([...tried, endpoint])) !== undefined);
      if ("answer" in result) {
        const { answer } = result;
        if (!isRedirect(answer.status)) {
          if (!redirect) pool.good(endpoint);
          return answer;
        }
        if (++redirects > REDIRECTS) throw refused(call, answer.status, "the redirects do not end");
        redirect = { first: redirect?.first ?? endpoint, ...await this.#redirect(call, answer, endpoint, redirect?.path ?? call.path, scope) };
        continue;
      }
      const { error, verdict } = result;
      const mayRenew = !renewed && token !== undefined && own === undefined && typeof this.#scope.tokens.source === "function" && !isStream(call.body);
      if (mayRenew && (error.code === "INVALID_TOKEN" || (error.code === "PERMISSION_DENIED" && await this.#hasEnded(call, endpoint, token, scope)))) {
        renewed = true;
        const next = await this.#token(undefined, token, scope.signal);
        if (next !== undefined && next !== token) {
          token = next;
          continue;
        }
      }
      if (verdict === "stop") throw error;
      if (verdict !== "wait") {
        pool.bad(endpoint);
        // The address that sent the call there would only do so again.
        tried.add(endpoint).add(redirect?.first ?? endpoint);
        redirect = undefined;
        if (pool.pick(tried)) {
          this.#hook("onRetry", { method: call.method, path: call.name, attempt, waitMs: 0, error });
          continue;
        }
      }
      if (verdict === "elsewhere" || round >= call.retries) throw error;
      tried.clear();
      redirects = 0;
      round++;
      const wait = error.retryAfter === undefined ? backoff(round, delay.min, delay.max) : error.retryAfter * 1000;
      if (wait >= scope.left) throw error;
      this.#hook("onRetry", { method: call.method, path: call.name, attempt, waitMs: Math.round(wait), error });
      await sleep(wait, scope.signal);
    }
  }

  /** One try on one address. Reads the answer too, so that a connection lost halfway counts as a failure. */
  async #try(call: Call, endpoint: Endpoint, path: string, token: string | undefined, scope: CallScope, attempt: number, moreAddresses: boolean): Promise<{ answer: Answer } | Failure> {
    const { pool, attemptTimeout } = this.#shared;
    // A write that hangs cannot move on, so the address shows first that it is alive.
    if ((!call.idempotent || isStream(call.body)) && pool.needsCheck(endpoint)) {
      const problem = await this.#check(call, endpoint, scope);
      if (problem) return problem;
    }
    const limit = new CallScope(scope.signal, call.idempotent && moreAddresses ? attemptTimeout : Infinity);
    const headers = { ...call.headers, ...(token ? { "X-Vault-Token": token } : {}), ...(this.#shared.index ? { "X-Vault-Index": this.#shared.index } : {}) };
    const event = { method: call.method, path: call.name, address: endpoint.address, attempt };
    const start = Date.now();
    this.#hook("onRequest", event);
    let streaming = false;
    try {
      const sent = await endpoint.transport.send({ method: call.method, path, headers, body: call.body, signal: limit.signal });
      this.#hook("onResponse", { ...event, status: sent.status, durationMs: Date.now() - start });
      const index = sent.headers["x-vault-index"];
      if (index && this.#shared.readYourWrites) this.#shared.index = index;
      if (sent.status >= 400) return this.#refusal(call, sent.status, sent.headers, await readText(sent));
      if (call.as === "stream" && !isRedirect(sent.status)) {
        // Once the caller has the stream we cannot switch addresses. Keep only cancellation.
        const explain = (error: unknown): VaultError => scope.stopped ? stopped(call, scope, error) : new VaultError("NETWORK", `${call.method} ${call.name}: the connection broke in the middle of the answer${detail(error)}`, { method: call.method, path: call.name, cause: error });
        const content = untilEnd(sent.body ?? new Blob([]).stream(), () => {
          limit.close();
          scope.close();
        }, explain);
        limit.unlimited();
        scope.unlimited();
        streaming = true;
        return { answer: { status: sent.status, headers: sent.headers, content } };
      }
      const content = call.as === "bytes" ? await readBytes(sent) : await readText(sent);
      return { answer: { status: sent.status, headers: sent.headers, content } };
    } catch (error) {
      if (scope.stopped || isVaultError(error)) throw error;
      const neverSent = wasNeverSent(error);
      const reason = limit.stopped ? `no answer from ${endpoint.address} within ${attemptTimeout} ms` : `${neverSent ? "no connection to" : "the connection broke to"} ${endpoint.address}${detail(error)}`;
      const failure = new VaultError(limit.stopped ? "TIMEOUT" : "NETWORK", `${call.method} ${call.name}: ${reason}${neverSent || call.idempotent ? "" : ". The call may have happened"}`, { method: call.method, path: call.name, cause: error });
      return { error: failure, verdict: isStream(call.body) ? "stop" : judge({ status: undefined, errors: [], neverSent, idempotent: call.idempotent }) };
    } finally {
      if (!streaming) limit.close();
    }
  }

  /** OpenBao says "permission denied" for an ended token too, so the token has to show that it lives. One question in ten seconds is enough. */
  async #hasEnded(call: Call, endpoint: Endpoint, token: string | undefined, scope: CallScope): Promise<boolean> {
    if (Date.now() < this.#shared.askAgain) return false;
    this.#shared.askAgain = Date.now() + 10_000;
    const { "X-Vault-Namespace": namespace, "X-Vault-Request": request } = call.headers;
    const headers = { "X-Vault-Token": token!, ...(namespace && { "X-Vault-Namespace": namespace }), ...(request && { "X-Vault-Request": request }) };
    const limit = new CallScope(scope.signal, CHECK_MS);
    try {
      const sent = await endpoint.transport.send({ method: "GET", path: "/v1/auth/token/lookup-self", headers, signal: limit.signal });
      await sent.body?.cancel();
      return sent.status === 403;
    } catch {
      return false;
    } finally {
      limit.close();
    }
  }

  async #check(call: Call, endpoint: Endpoint, scope: CallScope): Promise<Failure | undefined> {
    const limit = new CallScope(scope.signal, Math.min(CHECK_MS, this.#shared.attemptTimeout));
    try {
      const sent = await endpoint.transport.send({ method: "GET", path: "/v1/sys/health?standbyok=true&perfstandbyok=true", headers: isServerRuntime() ? { "X-Vault-Request": "true" } : {}, signal: limit.signal });
      await sent.body?.cancel();
      if (sent.status !== 501 && sent.status !== 503) {
        endpoint.lastGood = Date.now();
        return undefined;
      }
      const code = sent.status === 503 ? "SEALED" : "NOT_INITIALIZED";
      return { error: new VaultError(code, `${call.method} ${call.name}: ${endpoint.address} is ${sent.status === 503 ? "sealed" : "not initialized"}`, { method: call.method, path: call.name, status: sent.status }), verdict: "elsewhere" };
    } catch (error) {
      if (scope.stopped) throw error;
      return { error: new VaultError("NETWORK", `${call.method} ${call.name}: ${endpoint.address} does not answer${detail(error)}`, { method: call.method, path: call.name, cause: error }), verdict: "hop" };
    } finally {
      limit.close();
    }
  }

  async #redirect(call: Call, answer: Answer, from: Endpoint, path: string, scope: CallScope): Promise<{ endpoint: Endpoint; path: string }> {
    const { pool, redirectHosts } = this.#shared;
    if (isStream(call.body)) throw refused(call, answer.status, "a stream cannot be sent twice. Use the address of the active node");
    if (answer.status !== 0 && answer.status !== 307 && answer.status !== 308 && call.method !== "GET" && call.method !== "HEAD") throw refused(call, answer.status, "it would turn the call into a GET");
    // Browsers hide where a redirect leads, and the server names its active node on request.
    const location = answer.status === 0 ? await this.#activeNode(call, from, scope) + path : answer.headers["location"];
    if (!location) throw refused(call, answer.status, "it names no address");
    const base = new URL(from.address.startsWith("unix:") ? "http://localhost" : from.address);
    let target: URL;
    try {
      target = new URL(location, base.origin + path);
    } catch (cause) {
      throw refused(call, answer.status, "it names no address", cause);
    }
    if (!mayFollow(target, base, pool.addresses, redirectHosts)) throw refused(call, answer.status, `your token goes to known hosts only. Add "${target.host}" to redirectHosts if it belongs to your cluster`);
    // An address may have a path of its own, which its transport adds again.
    const prefix = base.pathname.replace(/\/+$/, "");
    const inside = target.origin === base.origin && target.pathname.startsWith(`${prefix}/`);
    const endpoint = inside ? from : pool.at(target.origin);
    if (!endpoint) throw refused(call, answer.status, "the transport has one fixed address. Give a function as transport: (address) => nodeTransport({ address })");
    return { endpoint, path: (inside ? target.pathname.slice(prefix.length) : target.pathname) + target.search };
  }

  async #activeNode(call: Call, from: Endpoint, scope: CallScope): Promise<string> {
    const sent = await from.transport.send({ method: "GET", path: "/v1/sys/leader", headers: {}, signal: scope.signal });
    const leader = sent.status === 200 ? (parse(await readText(sent), false) as { leader_address?: string }).leader_address : undefined;
    if (!leader) throw refused(call, 0, "the browser hides its target, and the server names no active node");
    return leader.replace(/\/+$/, "");
  }

  // ---- Reading answers ------------------------------------------------------------------------------------------

  #refusal(call: Call, status: number, headers: Readonly<Record<string, string>>, text: string): Failure {
    let raw: unknown;
    try {
      raw = parse(text, this.#shared.bigints);
    } catch { /* Not every proxy answers with JSON. */ }
    const errors = isPlainObject(raw) && Array.isArray(raw["errors"]) ? raw["errors"].map((item) => (typeof item === "string" ? item : JSON.stringify(item))) : [];
    const said = plainTexts(errors).join("; ") || (status === 404 ? "not found" : "the server gave no reason");
    const requestId = isPlainObject(raw) && typeof raw["request_id"] === "string" ? raw["request_id"] : undefined;
    const error = new VaultError(codeOf(status, errors), `${call.method} ${call.name}: ${said} (${status})`, { status, errors, requestId, retryAfter: retryAfterSeconds(headers["retry-after"]), method: call.method, path: call.name, raw });
    return { error, verdict: isStream(call.body) ? "stop" : judge({ status, errors, neverSent: false, idempotent: call.idempotent }) };
  }

  #understand(call: Call, answer: Answer): VaultResponse {
    const { status, headers, content } = answer;
    let raw: Record<string, unknown> = {};
    let data: unknown = content;
    if (call.as === "json" && content !== "") {
      let body: unknown;
      try {
        body = parse(content as string, this.#shared.bigints);
      } catch (cause) {
        throw new VaultError("INVALID_RESPONSE", `${call.method} ${call.name}: the answer is not JSON. Does the address lead to a Vault server?`, { status, method: call.method, path: call.name, cause });
      }
      raw = isPlainObject(body) ? body : {};
      data = isPlainObject(body) && "data" in body ? body["data"] : body;
    } else if (call.as === "json") {
      data = undefined;
    }
    const warnings = Array.isArray(raw["warnings"]) ? raw["warnings"].map(String) : [];
    for (const warning of warnings) this.#hook("onWarning", { method: call.method, path: call.name, warning });
    const wrapInfo = isPlainObject(raw["wrap_info"]) ? fromWire<WrappedToken>(raw["wrap_info"]) : undefined;
    if (wrapInfo && this.#scope.wrapTtl !== undefined) throw new Wrapped(wrapInfo);
    const leaseId = raw["lease_id"];
    return {
      status, headers, data, warnings, wrapInfo, raw: raw as RawAnswer,
      requestId: typeof raw["request_id"] === "string" && raw["request_id"] !== "" ? raw["request_id"] : undefined,
      lease: typeof leaseId === "string" && leaseId !== "" ? { id: leaseId, duration: Number(raw["lease_duration"]), renewable: raw["renewable"] === true } : undefined,
      auth: isPlainObject(raw["auth"]) ? authInfo(raw["auth"]) : undefined,
    };
  }

  #hook<E extends keyof ClientHooks>(name: E, event: Parameters<NonNullable<ClientHooks[E]>>[0]): void {
    try {
      (this.#shared.hooks[name] as ((event: unknown) => void) | undefined)?.call(this.#shared.hooks, event);
    } catch (error) {
      console.error(error);
    }
  }
}

interface Failure {
  readonly error: VaultError;
  readonly verdict: Verdict;
}

function cleanAddress(address: string | URL): string {
  const text = String(address ?? "").trim();
  let url: URL;
  try {
    url = new URL(text);
  } catch (cause) {
    throw new VaultError("INVALID_ARGUMENT", `"${text}" is not an address. Write it like "https://vault.example.com:8200".`, { cause });
  }
  if (url.username || url.password) throw invalidArgument("The address holds a name or a password. Use a token or a login instead.");
  if (!["http:", "https:", "unix:"].includes(url.protocol)) throw invalidArgument(`An address starts with http:// or https://, "${text}" does not.`);
  return text.replace(/\/+$/, "");
}

function isStream(body: Call["body"]): boolean {
  return body !== undefined && typeof body !== "string" && !(body instanceof Uint8Array);
}

async function readText(answer: TransportAnswer): Promise<string> {
  return answer.body ? new Response(answer.body as ReadableStream<Uint8Array<ArrayBuffer>>).text() : "";
}

async function readBytes(answer: TransportAnswer): Promise<Uint8Array> {
  return answer.body ? new Uint8Array(await new Response(answer.body as ReadableStream<Uint8Array<ArrayBuffer>>).arrayBuffer()) : new Uint8Array();
}

/** A status that sends the call elsewhere. Browsers say 0, because they hide redirects. */
function isRedirect(status: number): boolean {
  return status === 0 || (status >= 300 && status < 400 && status !== 304);
}

/** The code of a network error, which names the reason in a word. */
function detail(error: unknown): string {
  for (let at = error, depth = 0; at instanceof Error && depth < 5; at = at.cause, depth++) {
    const { code } = at as { code?: unknown };
    if (typeof code === "string" && /^[A-Za-z0-9_]+$/.test(code)) return ` (${code})`;
  }
  return "";
}

function refused(call: Call, status: number, reason: string, cause?: unknown): VaultError {
  return new VaultError("REDIRECT_REFUSED", `${call.method} ${call.name}: the server sent a redirect, but ${reason}`, { status, method: call.method, path: call.name, cause });
}

function stopped(call: Call, scope: CallScope, cause: unknown): VaultError {
  const note = call.idempotent ? "" : ". The call may have happened";
  return scope.stopped === "timeout"
    ? new VaultError("TIMEOUT", `${call.method} ${call.name}: no answer in time${note}`, { method: call.method, path: call.name, cause })
    : new VaultError("ABORTED", `${call.method} ${call.name}: stopped by its signal${note}`, { method: call.method, path: call.name, cause: scope.signal.reason ?? cause });
}

/** The `auth` part of an answer. */
export function authInfo(wire: Record<string, unknown>): AuthInfo {
  const info = fromWire<AuthInfo>(wire);
  const requirement = wire["mfa_requirement"];
  if (!isPlainObject(requirement)) return info;
  // The names of the constraints come from the user.
  const constraints: Record<string, unknown> = {};
  for (const [name, value] of Object.entries((requirement["mfa_constraints"] ?? {}) as object)) constraints[name] = fromWire(value);
  return { ...info, mfaRequirement: { mfaRequestId: String(requirement["mfa_request_id"]), mfaConstraints: constraints as MfaRequirement["mfaConstraints"] } };
}
