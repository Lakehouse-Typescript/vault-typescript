import type { Transport, TransportAnswer } from "../client/transport.ts";
import { isObject, parseJson } from "../util/json.ts";
import { readDuration } from "../util/duration.ts";
import { Exit, Fail, reason } from "./fail.ts";
import { parseBool, type Flags } from "./flags.ts";
import { durationText, quote, toJson } from "./values.ts";

export type Fields = Record<string, unknown>;

/** The usual answer of the server. */
export interface Secret extends Fields {
  data?: Fields | null;
  warnings?: string[] | null;
  auth?: Fields | null;
  wrap_info?: Fields | null;
}

export interface Reply {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: ReadableStream<Uint8Array> | null;
  text(): Promise<string>;
}

export type Query = Readonly<Record<string, string | readonly string[]>>;

export interface Call {
  readonly query?: Query | undefined;
  /** Sent as JSON. */
  readonly json?: unknown;
  readonly body?: AsyncIterable<Uint8Array> | undefined;
  readonly headers?: Readonly<Record<string, string>> | undefined;
  /** Another token than the one of the client. "" sends none. */
  readonly token?: string | undefined;
  /** Another wrapping time than the one of the client. "" asks for none. */
  readonly wrapTtl?: string | undefined;
  /** Sends the call also when only a curl command or a policy is wanted. */
  readonly always?: boolean | undefined;
  readonly signal?: AbortSignal | undefined;
  /** No time limit, for answers that do not end. */
  readonly endless?: boolean | undefined;
}

/** The server said no. */
export class ApiError extends Error {
  readonly status: number;
  readonly errors: readonly string[];
  /** What the answer holds besides the errors. */
  readonly secret: Secret | undefined;
  constructor(method: string, url: string, status: number, text: string) {
    const parsed = tryJson(text);
    const errors = isObject(parsed) && Array.isArray(parsed["errors"]) ? parsed["errors"].map(String) : undefined;
    const detail = isObject(parsed) ? `Errors:\n\n${(errors ?? []).map((error) => `* ${error}`).join("")}` : `Raw Message:\n\n${text}`;
    super(`Error making API request.\n\nURL: ${method} ${url}\nCode: ${status}. ${detail}`);
    this.name = "ApiError";
    this.status = status;
    this.errors = errors ?? [];
    this.secret = isObject(parsed) ? (parsed as Secret) : undefined;
  }
}

function tryJson(text: string): unknown {
  try {
    return parseJson(text);
  } catch {
    return undefined;
  }
}

/** Percent-encodes a path the way the server and its messages show it. */
export function encodePath(path: string): string {
  return path.toWellFormed().replace(/[^A-Za-z0-9\-_.~$&+,/:;=@]+/g, (part) => encodeURIComponent(part).replace(/[!'()*]/g, (char) => `%${char.charCodeAt(0).toString(16).toUpperCase()}`));
}

function encodeQuery(query: Query): string {
  const encode = (text: string): string => encodePath(text).replace(/[$&+,/:;=@]/g, (char) => `%${char.charCodeAt(0).toString(16).toUpperCase()}`).replaceAll("%20", "+");
  return Object.keys(query).sort().flatMap((name) => [query[name]!].flat().map((value) => `${encode(name)}=${encode(value as string)}`)).join("&");
}

/** A path as messages show it: without spaces and slashes at the ends. */
export function cleanPath(path: string): string {
  return path.trim().replace(/^\/+|\/+$/g, "");
}

/** Resolves "." and ".." and drops empty parts. */
function resolvePath(path: string): string {
  const parts: string[] = [];
  for (const part of path.split("/")) {
    if (part === "..") parts.pop();
    else if (part !== "" && part !== ".") parts.push(part);
  }
  return parts.join("/");
}

/** Paths that need the capability "sudo". `*` stands for one part, `**` for the rest. */
const SUDO = [
  "auth/token/accessors", "auth/token/revoke-orphan", "identity/entity/merge", "pki/root", "pki/root/sign-self-issued", "sys/audit", "sys/audit/**", "sys/auth/*", "sys/auth/*/tune", "sys/config/auditing/request-headers",
  "sys/config/auditing/request-headers/*", "sys/config/cors", "sys/config/ui/headers", "sys/config/ui/headers/*", "sys/internal/inspect/router/*", "sys/internal/counters/activity/export", "sys/leases", "sys/leases/lookup", "sys/leases/lookup/**",
  "sys/leases/revoke-force/**", "sys/leases/revoke-prefix/**", "sys/plugins/catalog/*", "sys/plugins/catalog/*/*", "sys/plugins/runtimes/catalog", "sys/plugins/runtimes/catalog/*/*", "sys/raw", "sys/raw/**", "sys/remount", "sys/revoke-force/**",
  "sys/revoke-prefix/**", "sys/rotate", "sys/seal", "sys/step-down", "sys/storage/raft/snapshot-auto/config", "sys/storage/raft/snapshot-auto/config/*",
].map((path) => new RegExp(`^${path.replaceAll("**", "\0").replaceAll("*", "[^/]+").replaceAll("\0", ".+")}$`));

const CAPABILITIES: Record<string, string[]> = { GET: ["read"], PUT: ["create", "update"], POST: ["create", "update"], PATCH: ["patch"], DELETE: ["delete"] };

const TITLE = (method: string): string => method[0]! + method.slice(1).toLowerCase();

interface TlsFiles { ca?: string[] | undefined; caFile?: string | undefined; caPath?: string | undefined; cert?: string | undefined; certFile?: string | undefined; key?: string | undefined; keyFile?: string | undefined; serverName?: string | undefined; skipVerify: boolean }

export interface ClientSettings {
  readonly flags: Flags;
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly token: string;
  readonly out: (text: string) => void;
  readonly program: string;
}

/** Text after "open": what went wrong with a file, in the words people know from other tools. */
export function fileProblem(action: string, file: string, error: unknown): string {
  const code = (error as NodeJS.ErrnoException).code ?? "";
  const known: Record<string, string> = { ENOENT: "no such file or directory", EACCES: "permission denied", EISDIR: "is a directory", ENOTDIR: "not a directory", EEXIST: "file exists", EROFS: "read-only file system", ENOSPC: "no space left on device", EPERM: "operation not permitted" };
  if (code === "EISDIR" && action === "open") return `read ${file}: ${known[code]}`;
  return `${action} ${file}: ${known[code] ?? reason(error)}`;
}

/** Talks to the server for a command. */
export class CliClient {
  readonly #settings: ClientSettings;
  readonly #headers: Record<string, string> = {};
  readonly #tls: TlsFiles;
  readonly #retries: number;
  readonly #timeoutMs: number;
  readonly #redirects: boolean;
  #transports = new Map<string, Transport>();
  /** Address without a slash at the end. */
  readonly address: string;
  readonly namespace: string;
  token: string;
  wrapTtl: string;

  private constructor(settings: ClientSettings, tls: TlsFiles) {
    const { flags, env } = settings;
    this.#settings = settings;
    this.#tls = tls;
    this.token = settings.token;
    const badEnv = (text: string): never => { throw new Fail(`failed to read environment: ${text}`, 2); };
    const timeout = env["VAULT_CLIENT_TIMEOUT"];
    const timeoutNs = timeout ? readDuration(timeout) : 60_000_000_000n;
    this.#timeoutMs = typeof timeoutNs === "string" ? badEnv('could not parse "VAULT_CLIENT_TIMEOUT"') : Number(timeoutNs / 1_000_000n);
    const retries = env["VAULT_MAX_RETRIES"];
    if (retries && !/^\d+$/.test(retries)) badEnv(`strconv.ParseUint: parsing ${quote(retries)}: invalid syntax`);
    this.#retries = Number(retries || 0);
    if (env["VAULT_RATE_LIMIT"] && !/^\d+(?:\.\d+)?(?::\d+)?$/.test(env["VAULT_RATE_LIMIT"])) badEnv("VAULT_RATE_LIMIT was provided but incorrectly formatted");
    for (const name of ["VAULT_SKIP_VERIFY", "VAULT_DISABLE_REDIRECTS", "VAULT_SRV_LOOKUP"]) if (env[name] && parseBool(env[name]) === undefined) badEnv(`could not parse ${name}`);
    this.#redirects = !flags.bool("disable-redirects") && !parseBool(env["VAULT_DISABLE_REDIRECTS"] ?? "");

    this.address = checkAddress(flags.string("agent-address") || flags.string("address"));
    this.namespace = cleanNamespace(flags.string("namespace"));
    if (this.namespace !== "") this.#headers["X-Vault-Namespace"] = this.namespace;
    if (flags.list("mfa").length > 0) this.#headers["X-Vault-MFA"] = flags.list("mfa").join(", ");
    if (flags.bool("policy-override")) this.#headers["X-Vault-Policy-Override"] = "true";
    for (const [name, value] of Object.entries(flags.pairs("header"))) {
      const shown = canonicalHeader(name);
      if (shown.startsWith("X-Vault-")) throw new Fail(`failed to setup Headers[${shown}]: Header starting by 'X-Vault-' are for internal usage only`, 2);
      this.#headers[shown] = value;
    }
    const wrap = flags.duration("wrap-ttl");
    this.wrapTtl = wrap === undefined ? env["VAULT_WRAP_TTL"] ?? "" : wrap === 0n ? "" : durationText(wrap);
  }

  static async create(settings: ClientSettings): Promise<CliClient> {
    const { flags, env } = settings;
    const skip = env["VAULT_SKIP_VERIFY"];
    if (skip && parseBool(skip) === undefined) throw new Fail("failed to read environment: could not parse VAULT_SKIP_VERIFY", 2);
    const tls: TlsFiles = { skipVerify: flags.given("tls-skip-verify") ? flags.bool("tls-skip-verify") : parseBool(skip ?? "") ?? false, serverName: flags.string("tls-server-name") || undefined };
    const names = { caFile: flags.string("ca-cert"), caPath: flags.string("ca-path"), certFile: flags.string("client-cert"), keyFile: flags.string("client-key") };
    if (Object.values(names).some((name) => name !== "") || env["VAULT_CACERT_BYTES"]) await readTls(tls, names, env["VAULT_CACERT_BYTES"]);
    return new CliClient(settings, tls);
  }

  async #transport(address: string): Promise<Transport> {
    const known = this.#transports.get(address);
    if (known) return known;
    const { nodeTransport } = await import("../client/node-transport.ts");
    const { env } = this.#settings;
    const proxy = env["VAULT_PROXY_ADDR"] || env["VAULT_HTTP_PROXY"];
    const { ca, cert, key, serverName, skipVerify } = this.#tls;
    const made = nodeTransport({ address, ca, cert, key, serverName, skipVerify, ...(proxy ? { proxy } : {}), connectTimeout: 30_000, keepAlive: true });
    this.#transports.set(address, made);
    return made;
  }

  async close(): Promise<void> {
    for (const transport of this.#transports.values()) await transport.close?.();
    this.#transports.clear();
  }

  /** Sends one call. Every status from 400 on becomes an `ApiError`. */
  async call(method: string, path: string, call: Call = {}): Promise<Reply> {
    const query = call.query ? encodeQuery(call.query) : "";
    const target = `/v1/${encodePath(resolvePath(path))}`.replace(/\/$/, "") + (query === "" ? "" : `?${query}`);
    const wrapTtl = call.wrapTtl ?? this.wrapTtl;
    const token = call.token ?? this.token;
    const headers: Record<string, string> = {
      ...this.#headers, "X-Vault-Request": "true", ...(token === "" ? {} : { "X-Vault-Token": token }), ...(wrapTtl === "" ? {} : { "X-Vault-Wrap-Ttl": wrapTtl }),
      ...(method === "PATCH" ? { "Content-Type": "application/merge-patch+json" } : {}), ...call.headers,
    };
    const body = call.json !== undefined ? toJson(call.json) : call.body;
    if (!call.always) this.#explain(method, path, target, headers, body, call.query);
    const url = `${this.address.startsWith("unix:") ? "http://localhost" : this.address}${target}`;
    if (/[^\x20-\x7e]/.test(token)) throw new Error("configured Vault token contains non-printable characters and cannot be used");
    let answer: TransportAnswer;
    for (let round = 0; ; round++) {
      const last = round >= this.#retries || typeof body === "object";
      try {
        answer = await this.#send(method, target, url, headers, body, call);
      } catch (error) {
        if (last) throw error;
        await delay(1000 + Math.random() * 500);
        continue;
      }
      if (last || !(answer.status === 412 || (answer.status >= 500 && answer.status !== 501))) break;
      await answer.body?.cancel();
      await delay(1000 + Math.random() * 500);
    }
    const reply = toReply(answer);
    if (reply.status >= 400) throw new ApiError(method, url, reply.status, await reply.text());
    return reply;
  }

  async #send(method: string, target: string, url: string, headers: Record<string, string>, body: string | AsyncIterable<Uint8Array> | undefined, call: Call): Promise<TransportAnswer> {
    const limit = call.endless || this.#timeoutMs === 0 ? undefined : AbortSignal.timeout(this.#timeoutMs);
    const signal = limit && call.signal ? AbortSignal.any([limit, call.signal]) : limit ?? call.signal;
    try {
      if (/^https?:\/\/(?:\/|$)/.test(this.address)) throw new Error("http: no Host in request URL");
      if (!/^(?:https?|unix):/.test(this.address)) throw new Error(`unsupported protocol scheme ${quote(/^([a-z][\w+.-]*):/i.exec(this.address)?.[1] ?? "")}`);
      const answer = await (await this.#transport(this.address)).send({ method, path: target, headers, body, signal });
      const location = answer.headers["location"];
      if (![301, 302, 307, 308].includes(answer.status) || !location || !this.#redirects) return answer;
      const next = new URL(location, this.address.startsWith("unix:") ? "http://localhost" : `${this.address}/`);
      if (this.address.startsWith("https:") && next.protocol !== "https:") throw new Fail("redirect would cause protocol downgrade", 2);
      if (typeof body === "object") throw new Fail(`the server sends this request on to ${next.origin}, use that address`, 2);
      await answer.body?.cancel();
      return await (await this.#transport(next.origin)).send({ method, path: next.pathname + next.search, headers, body, signal });
    } catch (error) {
      if (error instanceof Fail) throw error;
      throw new Error(`${TITLE(method)} "${url}": ${networkProblem(error, this.address, limit?.aborted ?? false)}`, { cause: error });
    }
  }

  /** Prints the request as a curl command or as a policy when a flag asks for it, and ends the command. */
  #explain(method: string, path: string, target: string, headers: Record<string, string>, body: unknown, query: Query | undefined): void {
    const { flags, out, program } = this.#settings;
    if (flags.bool("output-curl-string")) {
      const quoted = (text: string): string => `'${text.replaceAll("'", `'"'"'`)}'`;
      const tls = this.#tls;
      const parts = [
        "curl", ...(tls.skipVerify ? ["--insecure"] : []), ...(method === "GET" ? [] : [`-X ${method}`]), ...(tls.caFile ? [`--cacert ${quoted(tls.caFile)}`] : []), ...(tls.caPath ? [`--capath ${quoted(tls.caPath)}`] : []),
        ...(tls.certFile ? [`--cert ${quoted(tls.certFile)}`] : []), ...(tls.keyFile ? [`--key ${quoted(tls.keyFile)}`] : []),
        ...Object.keys(headers).sort().map((name) => `-H "${name}: ${name === "X-Vault-Token" ? `$(${program} print token)` : headers[name]!.replace(/["\\$`]/g, "\\$&")}"`),
        ...(typeof body === "string" ? [`-d ${quoted(body)}`] : []), `${this.address}${target}`,
      ];
      out(`${parts.join(" ")}\n`);
      throw new Exit(0);
    }
    if (flags.bool("output-policy")) {
      const clean = resolvePath(path);
      const wanted = [...(query?.["list"] === "true" ? ["list"] : CAPABILITIES[method] ?? []), ...(SUDO.some((pattern) => pattern.test(clean)) ? ["sudo"] : [])];
      out(`path ${quote(clean)} {\n  capabilities = [${wanted.map(quote).join(", ")}]\n}\n`);
      throw new Exit(0);
    }
  }

  /** Sends a call and reads the answer as JSON. Undefined stands for an answer without content. */
  async json(method: string, path: string, call: Call = {}): Promise<Secret | undefined> {
    const text = await (await this.call(method, path, call)).text();
    if (text.trim() === "") return undefined;
    return parseReply(text);
  }

  /** Reads a path. A path that does not exist gives undefined, unless the server has something to say about it. */
  async read(path: string, query?: Query, call: Call = {}): Promise<Secret | undefined> {
    try {
      return await this.json("GET", path, { ...call, query });
    } catch (error) {
      if (!(error instanceof ApiError) || error.status !== 404) throw error;
      const { secret } = error;
      return secret && ((secret.warnings?.length ?? 0) > 0 || Object.keys(secret.data ?? {}).length > 0) ? secret : undefined;
    }
  }

  list(path: string, query: Query = {}): Promise<Secret | undefined> {
    return this.read(path, { ...query, list: "true" });
  }
}

export function parseReply(text: string): Secret {
  let value: unknown;
  try {
    value = parseJson(text);
  } catch {
    const at = text.trimStart()[0];
    throw new Error(at === undefined ? "EOF" : `invalid character '${at}' looking for beginning of value`);
  }
  if (!isObject(value)) throw new Error("the answer of the server is no JSON object");
  return value as Secret;
}

function toReply(answer: TransportAnswer): Reply {
  return { status: answer.status, headers: answer.headers, body: answer.body, text: async () => (answer.body ? await new Response(answer.body).text() : "") };
}

export function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function canonicalHeader(name: string): string {
  return name.trim().toLowerCase().replace(/(^|-)([a-z])/g, (_, dash: string, letter: string) => dash + letter.toUpperCase());
}

export function cleanNamespace(name: string): string {
  const clean = name.trim().replace(/^\/+|\/+$/g, "");
  return clean === "" ? "" : `${clean}/`;
}

function checkAddress(address: string): string {
  const refuse = (text: string): never => { throw new Fail(`failed to create client: parse ${quote(address)}: ${text}`, 2); };
  if (address.startsWith("unix://")) return address;
  const rest = /^[a-z][a-z\d+.-]*:\/\/(.*)$/is.exec(address)?.[1];
  if (rest === undefined) {
    if (/^[^/]*:/.test(address)) refuse("first path segment in URL cannot contain colon");
    return address.replace(/\/+$/, "");
  }
  const host = /^[^/?#]*/.exec(rest)![0].replace(/^.*@/, "");
  const bad = /[\s"<>\\^`{|}]/.exec(host);
  if (bad) refuse(`invalid character ${quote(bad[0])} in host name`);
  const port = /:([^:\]]*)$/.exec(host)?.[1];
  if (port && !/^\d+$/.test(port)) refuse(`invalid port ${quote(`:${port}`)} after host`);
  if (host === "" || !/^https?:/i.test(address)) return address.replace(/[?#].*$/, "").replace(/(?<=[^:/])\/+$/, "");
  const url = new URL(address);
  return `${url.protocol}//${host}${url.pathname.replace(/\/+$/, "")}`;
}

async function readTls(tls: TlsFiles, names: { caFile: string; caPath: string; certFile: string; keyFile: string }, caText: string | undefined): Promise<void> {
  const { readFileSync, readdirSync } = await import("node:fs");
  const { join } = await import("node:path");
  const refuse = (text: string): never => { throw new Fail(`failed to setup TLS config: ${text}`, 2); };
  const read = (file: string, before = ""): string => {
    try {
      return readFileSync(file, "utf8");
    } catch (error) {
      return refuse(before + fileProblem("open", file, error));
    }
  };
  const holdsCertificate = (text: string): boolean => text.includes("-----BEGIN CERTIFICATE-----");
  if (names.caFile !== "") {
    const text = read(names.caFile, "Error loading CA File: ");
    if (!holdsCertificate(text)) refuse(`Error loading CA File: Couldn't parse PEM in: ${names.caFile}`);
    tls.ca = [text];
    tls.caFile = names.caFile;
  } else if (caText) {
    if (!holdsCertificate(caText)) refuse("Error appending CA: Couldn't parse PEM");
    tls.ca = [caText];
  } else if (names.caPath !== "") {
    let entries: string[] = [];
    try {
      entries = readdirSync(names.caPath, { withFileTypes: true, recursive: true }).filter((entry) => !entry.isDirectory()).map((entry) => join(entry.parentPath, entry.name)).sort();
    } catch (error) {
      refuse(fileProblem("lstat", names.caPath, error));
    }
    tls.ca = entries.map((file) => {
      const text = read(file, "Error loading CA Path: ");
      return holdsCertificate(text) ? text : refuse(`Error loading CA Path: Couldn't parse PEM in: ${file}`);
    });
    tls.caPath = names.caPath;
  }
  if ((names.certFile === "") !== (names.keyFile === "")) refuse("both client cert and client key must be provided");
  if (names.certFile !== "") Object.assign(tls, { cert: read(names.certFile), key: read(names.keyFile), certFile: names.certFile, keyFile: names.keyFile });
}

/** What went wrong on the way to the server. */
function networkProblem(error: unknown, address: string, late: boolean): string {
  if (late) return "context deadline exceeded";
  const problem = error as NodeJS.ErrnoException & { address?: string; port?: number; hostname?: string; errors?: unknown[]; library?: string; cert?: { subjectaltname?: string } };
  if (problem.errors?.length) return networkProblem(problem.errors[0], address, false);
  const code = problem.code ?? "";
  const socket = address.startsWith("unix:") ? decodeURIComponent(address.slice(7)) : "";
  const where = socket !== "" ? `unix ${socket}` : `tcp ${problem.address?.includes(":") ? `[${problem.address}]` : problem.address}:${problem.port}`;
  const TEXTS: Record<string, string> = {
    ECONNREFUSED: `dial ${where}: connect: connection refused`, ENOENT: `dial ${where}: connect: no such file or directory`, EACCES: `dial ${where}: connect: permission denied`, ENETUNREACH: `dial ${where}: connect: network is unreachable`,
    EHOSTUNREACH: `dial ${where}: connect: no route to host`, ETIMEDOUT: `dial ${where}: i/o timeout`, ERR_CONNECT_TIMEOUT: "dial tcp: i/o timeout", EAFNOSUPPORT: `dial ${where}: socket: address family not supported by protocol`,
    EADDRNOTAVAIL: `dial ${where}: connect: cannot assign requested address`, ENOTFOUND: `dial tcp: lookup ${problem.hostname}: no such host`, EAI_AGAIN: `dial tcp: lookup ${problem.hostname}: Temporary failure in name resolution`, ECONNRESET: "EOF", HPE_INVALID_CONSTANT: "malformed HTTP response",
    EPROTO: "http: server gave HTTP response to HTTPS client", ERR_SSL_WRONG_VERSION_NUMBER: "http: server gave HTTP response to HTTPS client", ERR_SSL_PACKET_LENGTH_TOO_LONG: "http: server gave HTTP response to HTTPS client",
    CERT_HAS_EXPIRED: "tls: failed to verify certificate: x509: certificate has expired or is not yet valid", CERT_NOT_YET_VALID: "tls: failed to verify certificate: x509: certificate has expired or is not yet valid",
  };
  if (TEXTS[code]) return TEXTS[code];
  if (["DEPTH_ZERO_SELF_SIGNED_CERT", "SELF_SIGNED_CERT_IN_CHAIN", "UNABLE_TO_GET_ISSUER_CERT", "UNABLE_TO_GET_ISSUER_CERT_LOCALLY", "UNABLE_TO_VERIFY_LEAF_SIGNATURE"].includes(code)) return "tls: failed to verify certificate: x509: certificate signed by unknown authority";
  if (code === "ERR_TLS_CERT_ALTNAME_INVALID") {
    const { host } = problem as { host?: string };
    const names = [...(problem.cert?.subjectaltname ?? "").matchAll(/DNS:([^,]+)/g)].map((match) => match[1]);
    return `tls: failed to verify certificate: x509: certificate is valid for ${names.join(", ") || "other names"}, not ${host ?? new URL(address).hostname}`;
  }
  return reason(error);
}
