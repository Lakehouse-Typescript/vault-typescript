import type { ServerResponse } from "node:http";
import type { Http2ServerResponse } from "node:http2";
import { hostname } from "node:os";
import type { TLSSocket } from "node:tls";
import { DEFAULT_CORS_HEADERS, envelope, type Core, type ForwardedAnswer, type ForwardedCall } from "../core/core.ts";
import { Operator, checkKinds, decodeShare } from "../core/operator.ts";
import type { CoreResponse, IncomingRequest } from "../core/types.ts";
import type { Connection, RawResponse } from "../logical/types.ts";
import { readDuration } from "../util/duration.ts";
import { LogicalError, badRequest, errorMessage, multiError } from "../util/errors.ts";
import { DEFAULT_JSON_LIMITS, type JsonLimits } from "../util/json-guard.ts";
import { uuid } from "../util/random.ts";
import { BUILD_DATE, VAULT_VERSION } from "../version.ts";
import { MAX_REQUEST_SIZE, parseBody, parseQuery, readBody, type HttpRequest } from "./body.ts";
import { methodOf } from "./methods.ts";
import { ForwardedHeaders, plainAddress, type ForwardedOptions } from "./forwarded.ts";
import { quote } from "../util/quote.ts";

export type HttpResponse = ServerResponse | Http2ServerResponse;

/** Settings that can differ from listener to listener. */
export interface ApiOptions {
  maxRequestSize?: number | undefined;
  /** Seconds. Zero means no limit. */
  maxRequestDuration?: number | undefined;
  jsonLimits?: Partial<JsonLimits> | undefined;
  /** Longest token in bytes. Below zero means no limit. */
  maxTokenHeaderSize?: number | undefined;
  /** Namespace that clients of this listener see as the root. */
  chrootNamespace?: string | undefined;
  forwarded?: ForwardedOptions | undefined;
  unauthenticatedMetrics?: boolean | undefined;
  unauthenticatedInFlight?: boolean | undefined;
  redactAddresses?: boolean | undefined;
  redactClusterName?: boolean | undefined;
  redactVersion?: boolean | undefined;
  disableUnauthedRekey?: boolean | undefined;
  /** By status such as "default", "4xx" or "404". */
  customResponseHeaders?: Record<string, Record<string, string[]>> | undefined;
  hostnameHeader?: boolean | undefined;
  raftNodeIdHeader?: string | undefined;
  /** Kind of storage shown in the seal status. */
  storageType: string;
}

const OPERATIONS: Record<string, IncomingRequest["operation"]> = { GET: "read", POST: "update", PUT: "update", DELETE: "delete", LIST: "list", SCAN: "scan", PATCH: "patch", HEAD: "header" };
const HSTS = "max-age=31536000; includeSubDomains";
const NOT_FORWARDED = new Set(["connection", "keep-alive", "transfer-encoding", "upgrade", "te", "trailer", "proxy-connection", "host", "content-length", "http2-settings"]);
/** Uploads that are too big to hold in memory. */
const STREAMED = /^sys\/storage\/raft\/snapshot(?:-force)?$/;

/** Marks requests that came through another server and holds what that one knows about the client. */
const PASSED_ON = Symbol("passed on");
/** Endpoints that only make sense on the server they were sent to. */
const LEADER_ONLY = /^sys\/(?:rekey|rekey-recovery-key|rotate\/(?:root|recovery)|generate-root)(?:\/|$)/;

interface Call {
  readonly request: HttpRequest;
  readonly response: HttpResponse;
  readonly id: string;
  readonly path: string;
  readonly query: string;
}

interface Answer {
  status: number;
  body?: string | Uint8Array | AsyncIterable<Uint8Array> | undefined;
  contentType?: string | undefined;
  headers?: Record<string, string | string[]> | undefined;
}

type Fixed = (call: Call, body: Record<string, unknown>) => Promise<Record<string, unknown> | undefined> | Record<string, unknown> | undefined;

/** Speaks the HTTP side of the API for one listener. */
export class HttpApi {
  readonly #core: Core;
  readonly #operator: Operator;
  readonly #options: ApiOptions;
  readonly #limits: JsonLimits;
  readonly #forwarded: ForwardedHeaders | undefined;
  readonly #fixed: Record<string, Partial<Record<string, Fixed>>>;

  constructor(core: Core, operator: Operator, options: ApiOptions) {
    this.#core = core;
    this.#operator = operator;
    this.#options = options;
    this.#limits = { ...DEFAULT_JSON_LIMITS, ...options.jsonLimits };
    this.#forwarded = options.forwarded ? new ForwardedHeaders(options.forwarded) : undefined;
    this.#fixed = this.#operatorRoutes();
  }

  /** Entry point for the listener. Never throws. */
  async handle(request: HttpRequest, response: HttpResponse): Promise<void> {
    const start = performance.now();
    const id = uuid();
    let answer: Answer;
    try {
      answer = await this.#route(request, response, id);
    } catch (error) {
      answer = this.#failure(error, request.url ?? "");
    } finally {
      this.#core.inFlight.delete(id);
    }
    try {
      await this.#send(request, response, answer);
    } catch (error) {
      this.#core.log.debug("an answer could not be sent", { error: errorMessage(error) });
      response.destroy();
    }
    this.#core.metrics.time("core.handle_request", start);
    this.#core.metrics.count("core.response_status_code", { code: String(answer.status), type: `${Math.floor(answer.status / 100)}xx` });
  }

  #failure(error: unknown, path: string): Answer {
    if (error instanceof LogicalError) {
      // The spelled-out form is for those who are known to the server. Everybody else gets a short one.
      if (error.data === null) return json(error.status, { request_id: uuid(), lease_id: "", renewable: false, lease_duration: 0, data: null, wrap_info: null, warnings: error.warnings ?? null, auth: null, mount_type: "" });
      const retry = error.data?.["retryAfter"];
      return { ...json(error.status, { errors: error.errors, ...(error.data?.["data"] !== undefined ? { data: error.data["data"] } : {}), ...(error.warnings?.length ? { warnings: error.warnings } : {}) }), ...(retry !== undefined ? { headers: { "Retry-After": String(retry) } } : {}) };
    }
    if (error instanceof Error && error.name === "NotLeaderError") return json(503, { errors: [error.message] });
    this.#core.log.error("request failed", { path: path.split("?")[0], error: errorMessage(error), ...(error instanceof Error && error.stack ? { stack: error.stack } : {}) });
    return json(500, { errors: [multiError("internal error")] });
  }

  async #route(request: HttpRequest, response: HttpResponse, id: string): Promise<Answer> {
    const target = request.url ?? "/";
    const mark = target.indexOf("?");
    const rawPath = mark < 0 ? target : target.slice(0, mark);
    const query = mark < 0 ? "" : target.slice(mark + 1);
    let decoded: string;
    try {
      decoded = decodeURIComponent(rawPath.replace(/^https?:\/\/[^/]+/, "") || "/");
    } catch {
      return { status: 400 };
    }
    if (decoded.includes("\0")) return { status: 400 };
    const clean = cleanPath(decoded);
    if (clean !== decoded) return redirect(encodePath(clean) + (query ? `?${query}` : ""));
    if (decoded === "/v1" || (decoded === "/v1/sys" && !new URLSearchParams(query).has("help"))) return redirect(`${decoded}/${query ? `?${query}` : ""}`);
    if (decoded === "/ui" || decoded.startsWith("/ui/")) return { status: 404, contentType: "text/plain; charset=utf-8", body: "This server is used through its API and the command line.\n" };
    if (!decoded.startsWith("/v1/")) return redirect("/ui/");
    const path = decoded.slice(4);
    const call: Call = { request, response, id, path, query };

    const cors = this.#cors(request, response);
    if (cors) return cors;

    const fixed = Object.hasOwn(this.#fixed, path) ? this.#fixed[path] : undefined;
    if (fixed && LEADER_ONLY.test(path) && !this.#core.sealed && !this.#core.active) return this.#forward(call);
    if (fixed) {
      const method = request.method === "PUT" ? "POST" : request.method === "HEAD" && path === "sys/health" ? "GET" : (request.method ?? "GET");
      const run = fixed[method] ?? fixed["*"];
      if (!run) return json(405, { errors: [] });
      const body = method === "POST" || method === "DELETE" ? parseBody(await readBody(request, this.#options.maxRequestSize ?? MAX_REQUEST_SIZE), String(request.headers["content-type"] ?? ""), this.#limits) : {};
      const status = { value: 200 };
      const result = await run.call(status, call, body);
      return result === undefined ? { status: 204 } : json(status.value, result);
    }
    if ((path === "sys/seal" || path === "sys/step-down") && !/^(?:PUT|POST|OPTIONS)$/.test(request.method ?? "")) return json(405, { errors: [] });
    return this.#logical(call);
  }

  /** Handles a request that a standby passed on. Never throws. */
  async serveForwarded(forwarded: ForwardedCall): Promise<ForwardedAnswer> {
    const { method, url, headers, body, remoteAddress, remotePort, peerCertificates } = forwarded;
    const request = {
      method, url, headers, httpVersion: "1.1", socket: { remoteAddress, remotePort }, [PASSED_ON]: { remoteAddress, remotePort, protocol: "HTTP/1.1", peerCertificates } satisfies Connection,
      [Symbol.asyncIterator]: () => body[Symbol.asyncIterator](),
    } as unknown as HttpRequest;
    const extra: Record<string, string | string[]> = {};
    const response = { setHeader: (name: string, value: string | string[]) => { extra[name] = value; } } as unknown as HttpResponse;
    let answer: Answer;
    try {
      answer = await this.#route(request, response, forwarded.id);
    } catch (error) {
      answer = this.#failure(error, url);
    } finally {
      this.#core.inFlight.delete(forwarded.id);
    }
    return { ...answer, headers: { ...extra, ...answer.headers }, body: typeof answer.body === "string" ? Buffer.from(answer.body) : answer.body };
  }

  /** Answers browsers on other origins. Returns something only when the request ends here. */
  #cors(request: HttpRequest, response: HttpResponse): Answer | undefined {
    const { cors } = this.#core;
    const origin = request.headers["origin"];
    if (typeof origin !== "string" || !cors.enabled) return undefined;
    if (!cors.allowed_origins.includes("*") && !cors.allowed_origins.includes(origin)) return json(403, { errors: ["origin not allowed"] });
    response.setHeader("Access-Control-Allow-Origin", origin);
    response.setHeader("Vary", "Origin");
    if (request.method !== "OPTIONS") return undefined;
    const wanted = request.headers["access-control-request-method"];
    if (typeof wanted !== "string") return undefined;
    if (!Object.hasOwn(OPERATIONS, wanted)) return json(405, { errors: ["method not allowed"] });
    response.setHeader("Access-Control-Allow-Methods", "DELETE, GET, OPTIONS, POST, PUT, LIST, PATCH, SCAN");
    response.setHeader("Access-Control-Allow-Headers", [...DEFAULT_CORS_HEADERS, ...cors.allowed_headers].join(","));
    response.setHeader("Access-Control-Max-Age", "300");
    return { status: 204 };
  }

  #connection(request: HttpRequest): Connection {
    const passedOn = (request as { [PASSED_ON]?: Connection })[PASSED_ON];
    if (passedOn) return passedOn;
    const socket = request.socket as TLSSocket;
    const remote = { address: plainAddress(socket.remoteAddress ?? ""), port: socket.remotePort ?? 0 };
    const client: { address: string; port: number; certificates?: Uint8Array[] } = this.#forwarded?.resolve(request, remote) ?? remote;
    const secure = typeof socket.getPeerX509Certificate === "function";
    return {
      remoteAddress: client.address, remotePort: client.port, protocol: `HTTP/${request.httpVersion}`, tls: secure ? socket : undefined,
      peerCertificates: client.certificates ?? (secure ? peerChain(socket) : undefined),
    };
  }

  /** The namespace a client asks for, below the one its listener is limited to. */
  #namespaceOf(request: HttpRequest): string {
    return [this.#options.chrootNamespace, one(request.headers["x-vault-namespace"])].map((part) => part?.replace(/^\/+|\/+$/g, "")).filter(Boolean).join("/");
  }

  async #logical(call: Call): Promise<Answer> {
    const { request, path, query, id } = call;
    const core = this.#core;
    const method = methodOf(request);
    let operation = OPERATIONS[method];
    if (!operation) return json(405, { errors: [] });
    const { headers } = request;
    const fields = parseQuery(query);
    if (operation === "read") {
      if (fields["help"] !== undefined) operation = "help";
      for (const name of ["list", "scan"] as const) {
        const wanted = fields[name];
        if (typeof wanted !== "string" || wanted === "") continue;
        if (!/^(?:1|t|T|TRUE|true|True|0|f|F|FALSE|false|False)$/.test(wanted)) return json(400, { errors: [] });
        if (/^[1tT]/.test(wanted)) operation = name;
        delete fields[name];
      }
    }
    const tokenLimit = this.#options.maxTokenHeaderSize || 8192;
    if (tokenLimit > 0 && tokenOf(request).length > tokenLimit) return json(431, { errors: [`authentication token exceeds maximum allowed header size of ${tokenLimit} bytes`] });
    const namespace = this.#namespaceOf(request);
    const target: IncomingRequest = {
      id, operation, path, namespace, token: tokenOf(request), data: {}, headers: headers as IncomingRequest["headers"], connection: this.#connection(request), wrapTtl: wrapTtl(one(headers["x-vault-wrap-ttl"])),
      wrapFormat: one(headers["x-vault-wrap-format"]),
    };

    const kind = operation === "update" ? "recover" : "read";
    const snapshot = headers[`x-vault-${kind}-snapshot-id`] ?? fields[`${kind}_snapshot_id`];
    if (snapshot && !core.sealed) throw badRequest("unable to lock snapshot: loaded snapshots not supported");
    if (core.sealed) {
      if (operation === "update" && (path === "sys/seal" || path === "sys/step-down")) return { status: 204 };
      throw new LogicalError(503, "Vault is sealed");
    }
    if (!core.active) return this.#forward(call);

    if (operation === "update" || operation === "patch") {
      const type = one(headers["content-type"]) ?? "";
      if (STREAMED.test(path)) target.bodyStream = request as AsyncIterable<Uint8Array>;
      else {
        const body = await readBody(request, this.#options.maxRequestSize ?? MAX_REQUEST_SIZE);
        if (core.takesBinary(target)) target.rawBody = body;
        else {
          if (operation === "patch") {
            const media = type.split(";")[0]!.trim();
            if (media !== "application/merge-patch+json") return json(415, { errors: [`PATCH requires Content-Type of application/merge-patch+json, provided ${media}`] });
          }
          target.data = parseBody(body, type, this.#limits);
        }
      }
      if (query !== "") target.query = fields;
    } else target.data = fields;

    core.inFlight.set(id, {
      started: Date.now(), client_remote_address: `${target.connection!.remoteAddress}:${target.connection!.remotePort}`, request_path: `/v1/${path}`, request_method: method, client_id: "",
    });
    const quota = await core.quota(target);
    const extra: Record<string, string> = {};
    if (quota.quota && core.quotas.config.enable_rate_limit_response_headers) {
      extra["X-Ratelimit-Limit"] = String(quota.limit ?? 0);
      extra["X-Ratelimit-Remaining"] = String(quota.remaining ?? 0);
      extra["X-Ratelimit-Reset"] = String(quota.reset ?? 0);
    }
    if (!quota.allowed) {
      if (quota.retryAfter !== undefined) extra["Retry-After"] = String(quota.retryAfter);
      if (core.quotas.config.enable_rate_limit_audit_logging) core.log.info("request refused by a rate limit", { path, quota: quota.quota!.name });
      return { ...json(429, { errors: [`request path ${quote(path)}: rate limit quota exceeded`] }), headers: extra };
    }
    if (path === "sys/metrics" && this.#options.unauthenticatedMetrics || path === "sys/in-flight-req" && this.#options.unauthenticatedInFlight) target.trusted = true;

    if (Object.keys(extra).length === 0) return await this.#work(target);
    const answer = await this.#work(target).catch((error: unknown) => {
      if (error instanceof Error && error.name === "NotLeaderError") throw error;
      return this.#failure(error, path);
    });
    return { ...answer, headers: { ...answer.headers, ...extra } };
  }

  async #work(target: IncomingRequest): Promise<Answer> {
    const { operation } = target;
    const work = this.#core.handle(target);
    const seconds = this.#options.maxRequestDuration ?? 90;
    const result = target.bodyStream || seconds <= 0 ? await work : await withDeadline(work, seconds);
    // What was read is only good if nobody else could have changed it in the meantime.
    if (operation !== "update" && operation !== "patch" && operation !== "delete") await this.#core.options.ha?.confirm?.();
    const answer = this.#answer(result, target);
    await result.response?.afterwards?.();
    return answer;
  }

  #answer(result: CoreResponse, request: IncomingRequest): Answer {
    const { response, wrapInfo, auth } = result;
    const headers = response?.headers;
    if (wrapInfo) {
      return json(200, { request_id: "", lease_id: "", renewable: false, lease_duration: 0, data: null, wrap_info: wrapInfo, warnings: null, auth: null, mount_type: "" });
    }
    if (response?.raw) return rawAnswer(response.raw, headers);
    if (!response && !auth) return { status: 204, headers };
    if (response?.status === 204 || (response?.status === 202 && !response.data && !response.warnings)) return { status: response.status, headers };
    if (response?.status === 404 && !response.data && !response.warnings) return { status: 404, headers };
    const body = envelope(result, request.id);
    if (response?.status === 404) body["mount_type"] = "";
    return { ...json(response?.status ?? 200, body), headers };
  }

  async #forward(call: Call): Promise<Answer> {
    const { request } = call;
    const ha = this.#core.options.ha;
    if (PASSED_ON in request) throw new LogicalError(503, "this server is not active");
    if (call.path === "sys/seal" && request.method !== "GET") throw new LogicalError(500, "vault cannot seal when in standby mode; please restart instead");
    const leader = ha?.leader();
    if (ha?.forward && one(request.headers["x-vault-no-request-forwarding"]) === undefined && leader?.clusterAddress && !STREAMED.test(call.path)) {
      const headers: Record<string, string | string[]> = {};
      for (const [name, value] of Object.entries(request.headers)) if (value !== undefined && !name.startsWith(":") && !NOT_FORWARDED.has(name)) headers[name] = value;
      // The active server gets the whole name, as it knows nothing about this listener.
      const namespace = this.#namespaceOf(request);
      if (namespace) headers["x-vault-namespace"] = namespace;
      const connection = this.#connection(request);
      // The limit belongs to this listener too.
      const body = await readBody(request, this.#options.maxRequestSize ?? MAX_REQUEST_SIZE);
      try {
        return await ha.forward({
          id: call.id, method: methodOf(request), url: request.url ?? "/", headers, body: oneChunk(body),
          remoteAddress: connection.remoteAddress, remotePort: connection.remotePort, peerCertificates: connection.peerCertificates,
        });
      } catch (error) {
        // The client may have more luck on its own.
        this.#core.log.debug("a request could not be passed on", { error: errorMessage(error) });
      }
    }
    if (!leader?.address) return json(500, { errors: ["local node not active but active cluster node not found"] });
    return { status: 307, headers: { Location: new URL(request.url ?? "/", leader.address).href } };
  }

  // ---- Endpoints that work without the core ------------------------------------------------------------------

  #operatorRoutes(): Record<string, Partial<Record<string, Fixed>>> {
    const core = this.#core;
    const operator = this.#operator;
    const { storageType } = this.#options;
    const version = this.#options.redactVersion ? "" : VAULT_VERSION;
    const buildDate = this.#options.redactVersion ? "" : BUILD_DATE;
    const hideName = (body: Record<string, unknown>): Record<string, unknown> => {
      if (this.#options.redactClusterName) delete body["cluster_name"];
      return body;
    };
    const sealStatus = async (): Promise<Record<string, unknown>> => hideName(await operator.sealStatus(storageType, buildDate, version));
    const needsAwake = (): void => {
      if (core.sealed) throw new LogicalError(503, "Vault is sealed");
    };
    /** Rekeying and new root tokens need a token too, unless the operator turned that off. */
    const guarded = (family: string, run: Fixed): Fixed => async function guardedCall(this: unknown, call, body) {
      needsAwake();
      const open = core.options.unauthenticatedAccess?.includes(family);
      if (!open) {
        const request: IncomingRequest = {
          id: call.id, operation: call.request.method === "GET" ? "read" : call.request.method === "DELETE" ? "delete" : "update", path: call.path, namespace: one(call.request.headers["x-vault-namespace"]) ?? "",
          token: tokenOf(call.request), data: {}, headers: call.request.headers as IncomingRequest["headers"], connection: api.#connection(call.request),
        };
        await core.authorize(request, request.operation, true);
      }
      return run.call(this, call, body);
    };
    /** Other methods get the answers of ordinary paths, which includes the question for a token. */
    const others = (family: string): Fixed => {
      const refuse = guarded(family, ({ request }) => {
        const method = methodOf(request);
        throw method === "LIST" || method === "SCAN" ? new LogicalError(404, multiError("unsupported path")) : new LogicalError(405, multiError("unsupported operation"));
      });
      return function other(this: { value: number }, call, body) {
        const media = String(call.request.headers["content-type"] ?? "").split(";")[0]!.trim();
        if (call.request.method === "PATCH" && media !== "application/merge-patch+json") throw new LogicalError(415, `PATCH requires Content-Type of application/merge-patch+json, provided ${media}`);
        return refuse.call(this, call, body);
      };
    };
    const api = this;
    /** The paths under sys/rotate/ do the same as their older forms and answer the way engines do. */
    const inData = (routes: Record<string, Partial<Record<string, Fixed>>>): Record<string, Partial<Record<string, Fixed>>> => Object.fromEntries(Object.entries(routes).map(([path, methods]) => [
      path, Object.fromEntries(Object.entries(methods).map(([method, run]) => [method, async function (this: { value: number }, ...args: Parameters<Fixed>) {
        const data = await run!.apply(this, args);
        return data === undefined ? undefined : { request_id: args[0].id, lease_id: "", renewable: false, lease_duration: 0, data, wrap_info: null, warnings: null, auth: null };
      } as Fixed])),
    ]));
    const rekeyRoutes = (base: string, recovery: boolean): Record<string, Partial<Record<string, Fixed>>> => ({
      [`${base}/init`]: {
        GET: guarded("rekey", () => operator.rekeyStatus(recovery)), POST: guarded("rekey", (_c, body) => operator.rekeyStart(recovery, body)),
        DELETE: guarded("rekey", (_c, body) => { operator.rekeyCancel(recovery, body["nonce"]); return undefined; }),
        "*": others("rekey"),
      },
      [`${base}/update`]: { POST: guarded("rekey", (_c, body) => operator.rekeyUpdate(recovery, body)), "*": others("rekey") },
      [`${base}/verify`]: {
        GET: guarded("rekey", () => operator.verifyStatus(recovery)), POST: guarded("rekey", (_c, body) => operator.verifyUpdate(recovery, body)), DELETE: guarded("rekey", () => operator.verifyRestart(recovery)),
        "*": others("rekey"),
      },
    });
    const backupRoutes = (recovery: boolean): Partial<Record<string, Fixed>> => ({
      GET: guarded("backup", () => operator.backup(recovery)), DELETE: guarded("backup", async () => { await operator.dropBackup(recovery); return undefined; }), "*": others("backup"),
    });
    const rootRoutes = {
      GET: guarded("generate-root", () => operator.rootStatus()), POST: guarded("generate-root", (_c, body) => operator.rootStart(body)),
      DELETE: guarded("generate-root", () => { operator.rootCancel(); return undefined; }),
      "*": others("generate-root"),
    };
    return {
      "sys/init": {
        GET: async () => ({ initialized: await core.initialized() }),
        POST: (_c, body) => operator.init(body),
      },
      "sys/seal-status": { GET: sealStatus },
      "sys/storage/raft/join": {
        POST: (_c, body) => {
          if (!core.options.ha?.joinCluster) throw new LogicalError(500, "raft backend not in use");
          return core.options.ha.joinCluster(body);
        },
      },
      "sys/seal-backend-status": { GET: () => ({ healthy: true, backends: [{ name: core.seal.type, configured: true, disabled: false, healthy: true }], fully_wrapped: true }) },
      "sys/health": {
        async GET(this: { value: number }, { query }) {
          const { state, body } = await operator.health(version);
          const params = new URLSearchParams(query);
          const code = (name: string, fallback: number): number => {
            const text = params.get(name);
            if (text === null) return fallback;
            if (!/^[1-5]\d\d$/.test(text)) throw new LogicalError(400, []);
            return Number(text);
          };
          const flag = params.get("standbyok");
          if (flag !== null && !/^(?:|1|0|t|f|true|false)$/i.test(flag)) throw new LogicalError(400, []);
          const standbyOk = flag !== null && !/^(?:0|f|false)$/i.test(flag);
          const codes = { removed: code("removedcode", 530), active: code("activecode", 200), standby: code("standbycode", standbyOk ? code("activecode", 200) : 429), sealed: code("sealedcode", 503), uninitialized: code("uninitcode", 501) };
          this.value = codes[state];
          return hideName(body);
        },
      },
      "sys/leader": {
        GET: () => {
          const leader = core.options.ha?.leader();
          const enabled = core.options.ha !== undefined;
          if (enabled && core.sealed) throw new LogicalError(503, "Vault is sealed");
          const hide = this.#options.redactAddresses;
          return {
            ha_enabled: enabled, is_self: leader?.isSelf ?? false, active_time: leader?.isSelf && core.activeTime ? core.activeTime : "0001-01-01T00:00:00Z", leader_address: hide ? "" : (leader?.address ?? ""),
            leader_cluster_address: hide ? "" : (leader?.clusterAddress ?? ""), performance_standby: false, performance_standby_last_remote_wal: 0, ...core.options.ha?.progress?.(),
          };
        },
      },
      "sys/unseal": {
        POST: async (_c, body) => {
          checkKinds(body, { key: "string", reset: "boolean", migrate: "boolean" });
          if (body["reset"] === true) {
            if (!core.sealed) throw badRequest("vault is unsealed");
            core.resetUnseal();
          } else {
            if (!body["key"]) throw badRequest("'key' must be specified in request body as JSON, or 'reset' set to true");
            const share = decodeShare(body["key"]);
            if (body["migrate"] === true) throw new LogicalError(500, "can't perform a seal migration, no migration seal found");
            await core.submitShare(share);
          }
          return sealStatus();
        },
      },
      ...rekeyRoutes("sys/rekey", false), ...rekeyRoutes("sys/rekey-recovery-key", true), ...inData({
        ...rekeyRoutes("sys/rotate/root", false), ...rekeyRoutes("sys/rotate/recovery", true),
        "sys/rotate/root/backup": backupRoutes(false), "sys/rotate/recovery/backup": backupRoutes(true),
      }),
      "sys/rekey/backup": backupRoutes(false), "sys/rekey/recovery-key-backup": backupRoutes(true),
      "sys/generate-root": rootRoutes, "sys/generate-root/attempt": rootRoutes,
      "sys/generate-root/update": { POST: guarded("generate-root", (_c, body) => operator.rootUpdate(body)), "*": others("generate-root") },
    };
  }

  // ---- Answers -----------------------------------------------------------------------------------------------

  async #send(request: HttpRequest, response: HttpResponse, answer: Answer): Promise<void> {
    if (response.destroyed || response.writableEnded) return;
    const { status, body } = answer;
    const set = (name: string, value: string | string[]): void => {
      response.setHeader(name, value);
    };
    set("Cache-Control", "no-store");
    set("Strict-Transport-Security", HSTS);
    if (body !== undefined || status === 204) set("Content-Type", answer.contentType ?? "application/json");
    if (this.#options.hostnameHeader) set("X-Vault-Hostname", hostname());
    if (this.#options.raftNodeIdHeader) set("X-Vault-Raft-Node-ID", this.#options.raftNodeIdHeader);
    const custom = this.#options.customResponseHeaders;
    if (custom) for (const group of ["default", `${Math.floor(status / 100)}xx`, String(status)]) for (const [name, values] of Object.entries(custom[group] ?? {})) set(name, values.join(";"));
    for (const [name, value] of Object.entries(answer.headers ?? {})) set(name, value);
    response.statusCode = status;
    // A body nobody read would block the connection for the next request.
    if (!request.readableEnded && !request.destroyed) {
      if (status === 413 && request.httpVersionMajor < 2) set("Connection", "close");
      request.resume();
    }
    if (body === undefined || request.method === "HEAD" || typeof body === "string" || body instanceof Uint8Array) {
      // Node sends a short text together with the headers in one piece. Bytes would go out as a second one.
      const bytes = body as string | Uint8Array | undefined;
      if (bytes !== undefined && status !== 204 && status !== 304) set("Content-Length", String(Buffer.byteLength(bytes)));
      await new Promise<void>((resolve) => {
        response.once("close", resolve);
        const end = response.end.bind(response) as (chunk?: string | Uint8Array, done?: () => void) => void;
        if (bytes !== undefined && request.method !== "HEAD") end(bytes, resolve);
        else (response.end as (done: () => void) => void)(resolve);
      });
      return;
    }
    const gone = new Promise<"gone">((resolve) => response.once("close", () => resolve("gone")));
    const parts = body[Symbol.asyncIterator]();
    try {
      for (;;) {
        const next = await Promise.race([parts.next(), gone]);
        if (next === "gone") return;
        if (next.done) break;
        if (next.value.length === 0) {
          if (!response.headersSent) (response as ServerResponse).flushHeaders?.();
          continue;
        }
        if (!(response.write as (chunk: Uint8Array) => boolean).call(response, next.value)) await Promise.race([new Promise((resolve) => response.once("drain", resolve)), gone]);
      }
    } finally {
      void parts.return?.();
    }
    await new Promise<void>((resolve) => (response.end as (done: () => void) => void).call(response, resolve));
  }
}

function json(status: number, body: unknown): Answer {
  return { status, body: `${JSON.stringify(body)}\n`, contentType: "application/json" };
}

function rawAnswer(raw: RawResponse, headers: Record<string, string | string[]> | undefined): Answer {
  return { status: raw.status, body: raw.body, contentType: raw.contentType, headers };
}

function redirect(to: string): Answer {
  return { status: 307, headers: { Location: to }, contentType: "text/html; charset=utf-8", body: `<a href="${to.replace(/[&<>"]/g, (c) => `&#${c.charCodeAt(0)};`)}">Temporary Redirect</a>.\n\n` };
}

async function* oneChunk(body: Uint8Array): AsyncGenerator<Uint8Array> {
  if (body.length > 0) yield body;
}

/** Removes "//", "." and "..", and keeps a slash at the end. */
function cleanPath(path: string): string {
  if (!/\/\/|\/\.{1,2}(?:\/|$)/.test(path)) return path.startsWith("/") ? path : `/${path}`;
  const out: string[] = [];
  for (const part of path.split("/")) {
    if (part === "" || part === ".") continue;
    if (part === "..") out.pop();
    else out.push(part);
  }
  const end = /\/(?:\.{1,2})?$/.test(path) && out.length > 0 ? "/" : "";
  return `/${out.join("/")}${end}`;
}

function encodePath(path: string): string {
  return path.split("/").map((part) => encodeURIComponent(part).replace(/%(?:3A|40|24|2C|3B|3D|2B|26)/g, decodeURIComponent)).join("/");
}

function one(value: string | string[] | undefined): string | undefined {
  return Array.isArray(value) ? value[0] : value;
}

export function tokenOf(request: HttpRequest): string {
  const direct = one(request.headers["x-vault-token"]);
  if (direct) return direct;
  const bearer = /^Bearer +(.+)$/i.exec(one(request.headers["authorization"]) ?? "");
  return bearer ? bearer[1]!.trim() : "";
}

function wrapTtl(text: string | undefined): number | undefined {
  if (text === undefined || text === "") return undefined;
  const ns = readDuration(text);
  if (typeof ns === "string") throw badRequest(`error parsing X-Vault-Wrap-TTL header: ${ns}`);
  if (ns < 0n) throw badRequest("error parsing X-Vault-Wrap-TTL header: requested wrap ttl cannot be negative");
  // Less than a second becomes one: who asks for a wrapped answer never gets an open one.
  return ns > 0n ? Math.max(1, Number(ns / 1_000_000_000n)) : 0;
}

const peerChains = new WeakMap<TLSSocket, Uint8Array[]>();
/** What clients sent along with their certificate, by its fingerprint. A resumed TLS session knows only the certificate itself. */
const sentAlong = new Map<string, Uint8Array[]>();
const MAX_SENT_ALONG = 2000;

/** Certificates of the client, its own first. Nothing here has been checked. */
function peerChain(socket: TLSSocket): Uint8Array[] | undefined {
  const known = peerChains.get(socket);
  if (known) return known;
  const leaf = socket.getPeerCertificate(true);
  if (!leaf?.raw) return undefined;
  const chain: Uint8Array[] = [];
  let current: typeof leaf | undefined = leaf;
  while (current?.raw && chain.length < 10) {
    chain.push(current.raw);
    const issuer: typeof leaf | undefined = current.issuerCertificate;
    if (!issuer?.raw || issuer.fingerprint256 === current.fingerprint256) break;
    current = issuer;
  }
  if (chain.length === 1 && socket.isSessionReused()) chain.push(...(sentAlong.get(leaf.fingerprint256) ?? []));
  else if (chain.length > 1) {
    sentAlong.delete(leaf.fingerprint256);
    if (sentAlong.size >= MAX_SENT_ALONG) sentAlong.delete(sentAlong.keys().next().value!);
    sentAlong.set(leaf.fingerprint256, chain.slice(1));
  }
  peerChains.set(socket, chain);
  return chain;
}

async function withDeadline<T>(work: Promise<T>, seconds: number): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const late = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => reject(new LogicalError(503, "the request took too long and was given up")), seconds * 1000);
  });
  work.catch(() => undefined);
  try {
    return await Promise.race([work, late]);
  } finally {
    clearTimeout(timer);
  }
}
