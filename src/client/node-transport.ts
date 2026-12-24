import type { Agent, IncomingMessage, RequestOptions } from "node:http";
import type { Socket } from "node:net";
import type { ConnectionOptions } from "node:tls";
import type { Transport, TransportAnswer, TransportCall } from "./transport.ts";

/** Loads a module of Node without an import, so that bundles for the browser stay clean. */
function builtin<T>(name: string): T {
  const load = (globalThis as { process?: { getBuiltinModule?: (name: string) => unknown } }).process?.getBuiltinModule;
  const found = load?.(name);
  if (!found) throw new TypeError(`nodeTransport needs the module ${name}. Use fetchTransport in this runtime.`);
  return found as T;
}
const http = (): typeof import("node:http") => builtin("node:http");
const https = (): typeof import("node:https") => builtin("node:https");
const net = (): typeof import("node:net") => builtin("node:net");
const tls = (): typeof import("node:tls") => builtin("node:tls");
const fs = (): typeof import("node:fs") => builtin("node:fs");
const path = (): typeof import("node:path") => builtin("node:path");

/** Address, trust, client certificate and proxy of a connection. */
export interface NodeTransportOptions {
  /** Address of the server: "https://host:8200", "http://host:8200" or "unix:///run/vault.sock". */
  readonly address: string | URL;
  /** PEM text of the authorities to trust instead of the usual ones. */
  readonly ca?: string | readonly string[] | undefined;
  /** A PEM file with authorities to trust. */
  readonly caFile?: string | undefined;
  /** A directory with PEM files of authorities to trust. */
  readonly caPath?: string | undefined;
  /** PEM text of the client certificate, with its chain. */
  readonly cert?: string | undefined;
  readonly certFile?: string | undefined;
  /** PEM text of the key that belongs to the client certificate. */
  readonly key?: string | undefined;
  readonly keyFile?: string | undefined;
  readonly passphrase?: string | undefined;
  /** Name to expect in the certificate of the server, when it differs from the address. */
  readonly serverName?: string | undefined;
  /** Accepts any certificate. For tests only. */
  readonly skipVerify?: boolean | undefined;
  /** Address of an HTTP proxy, or `false` for none. Without it `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` decide. */
  readonly proxy?: string | false | undefined;
  /** Keeps connections open for the next call. On by default. */
  readonly keepAlive?: boolean | undefined;
  /** Most connections at the same time. No limit by default. */
  readonly maxSockets?: number | undefined;
  /** Milliseconds for a new connection, the TLS handshake included. 10 000 by default. */
  readonly connectTimeout?: number | undefined;
}

/**
 * A transport on top of `node:http` and `node:https`, with own authorities, client certificates, Unix sockets and proxies.
 *
 * @example
 * ```ts
 * import { VaultClient } from "vault-typescript";
 * import { nodeTransport } from "vault-typescript/node";
 *
 * const vault = new VaultClient({
 *   address: "https://vault.example.com:8200",
 *   transport: (address) => nodeTransport({ address, caFile: "/etc/vault/ca.pem" }),
 * });
 * ```
 */
export function nodeTransport(options: NodeTransportOptions): Transport {
  const target = new URL(String(options.address));
  const unix = target.protocol === "unix:";
  if (!unix && target.protocol !== "http:" && target.protocol !== "https:") throw new TypeError(`An address starts with http://, https:// or unix://, "${String(options.address)}" does not.`);
  const socketPath = unix ? decodeURIComponent(target.host + target.pathname) : undefined;
  const secure = target.protocol === "https:";
  const host = target.hostname.replace(/^\[|\]$/g, "");
  const port = Number(target.port || (secure ? 443 : 80));
  const prefix = unix ? "" : target.pathname.replace(/\/+$/, "");
  const trust = secure ? tlsOptions(options, host) : {};
  const proxy = unix ? undefined : proxyFor(target, options.proxy);
  const connectTimeout = options.connectTimeout ?? 10_000;
  const agent = makeAgent({ secure, trust, proxy, connectTimeout, keepAlive: options.keepAlive ?? true, maxSockets: options.maxSockets });
  // A plain call through a proxy names the whole address.
  const front = proxy && !secure ? `http://${target.host}` : "";
  const proxyHeaders = proxy && !secure ? proxyAuth(proxy) : {};
  const where: RequestOptions = unix ? { socketPath: socketPath!, headers: { Host: "localhost" } } : { host, port };

  return {
    send: (call) => send(call, { ...where, ...trust, agent, method: call.method, path: front + prefix + call.path, headers: { Host: unix ? "localhost" : target.host, ...proxyHeaders, ...call.headers } }, secure),
    async close() { agent.destroy(); },
  };
}

function send(call: TransportCall, options: RequestOptions, secure: boolean): Promise<TransportAnswer> {
  const { promise, resolve, reject } = Promise.withResolvers<TransportAnswer>();
  call.signal?.throwIfAborted();
  const request = secure ? https().request(options) : http().request(options);
  let answer: IncomingMessage | undefined;
  const abort = (): void => {
    const reason = call.signal!.reason instanceof Error ? call.signal!.reason : new Error(String(call.signal!.reason));
    request.destroy(reason);
    answer?.destroy(reason);
  };
  call.signal?.addEventListener("abort", abort, { once: true });
  request.on("close", () => call.signal?.removeEventListener("abort", abort));
  request.on("error", reject);
  request.on("response", (response) => {
    answer = response;
    const headers: Record<string, string> = {};
    for (const [name, value] of Object.entries(response.headers)) headers[name] = Array.isArray(value) ? value.join(", ") : value ?? "";
    const status = response.statusCode ?? 0;
    if (call.method === "HEAD" || status === 204 || status === 304) {
      response.resume();
      resolve({ status, headers, body: null });
    } else {
      resolve({ status, headers, body: bodyOf(response) });
    }
  });
  if (call.body === undefined) {
    // Methods other than GET say that nothing follows.
    if (call.method !== "GET" && call.method !== "HEAD") request.setHeader("Content-Length", "0");
    request.end();
  } else if (typeof call.body === "string" || call.body instanceof Uint8Array) {
    request.setHeader("Content-Length", String(typeof call.body === "string" ? Buffer.byteLength(call.body) : call.body.length));
    request.end(call.body);
  } else {
    pump(call.body, request).catch((error: unknown) => {
      request.destroy(error as Error);
      reject(error);
    });
  }
  return promise;
}

async function pump(parts: AsyncIterable<Uint8Array>, request: import("node:http").ClientRequest): Promise<void> {
  for await (const part of parts) {
    if (request.destroyed) return;
    if (!request.write(part)) {
      const { promise, resolve } = Promise.withResolvers<void>();
      request.once("drain", resolve);
      request.once("close", resolve);
      await promise;
      request.off("drain", resolve);
      request.off("close", resolve);
    }
  }
  request.end();
}

function bodyOf(response: IncomingMessage): ReadableStream<Uint8Array> {
  let open = true;
  return new ReadableStream<Uint8Array>({
    start(controller) {
      const fail = (error: Error): void => {
        if (open) controller.error(error);
        open = false;
      };
      response.pause();
      response.on("data", (part: Buffer) => {
        if (!open) return;
        controller.enqueue(new Uint8Array(part.buffer, part.byteOffset, part.byteLength));
        if ((controller.desiredSize ?? 0) <= 0) response.pause();
      });
      response.on("end", () => {
        if (open) controller.close();
        open = false;
      });
      response.on("error", fail);
      response.on("close", () => fail(new Error("the connection closed before the answer was complete")));
    },
    pull() { response.resume(); },
    cancel() {
      open = false;
      response.destroy();
    },
  });
}

// ---- TLS --------------------------------------------------------------------------------------------------------

function tlsOptions(options: NodeTransportOptions, host: string): ConnectionOptions {
  const read = (file: string): string => fs().readFileSync(file, "utf8");
  const ca = [...(options.ca === undefined ? [] : [options.ca].flat() as string[])];
  if (options.caFile) ca.push(read(options.caFile));
  if (options.caPath) ca.push(...pemFiles(options.caPath));
  const cert = options.cert ?? (options.certFile ? read(options.certFile) : undefined);
  const key = options.key ?? (options.keyFile ? read(options.keyFile) : undefined);
  if ((cert === undefined) !== (key === undefined)) throw new TypeError("A client certificate needs both the certificate and its key.");
  const name = options.serverName ?? host;
  return {
    ...(ca.length > 0 ? { ca } : {}),
    ...(cert !== undefined && key !== undefined ? { cert, key } : {}),
    ...(options.passphrase === undefined ? {} : { passphrase: options.passphrase }),
    // An IP address is no server name, the check of the certificate still covers it.
    servername: net().isIP(name) ? "" : name,
    ...(options.serverName && net().isIP(host) ? { checkServerIdentity: (_: string, peer: import("node:tls").PeerCertificate) => tls().checkServerIdentity(name, peer) } : {}),
    ...(options.skipVerify ? { rejectUnauthorized: false } : {}),
  };
}

function pemFiles(directory: string): string[] {
  const found = fs().readdirSync(directory, { withFileTypes: true }).filter((entry) => !entry.isDirectory()).map((entry) => fs().readFileSync(path().join(directory, entry.name), "utf8")).filter((text) => text.includes("-----BEGIN CERTIFICATE-----"));
  if (found.length === 0) throw new TypeError(`${directory} holds no certificates.`);
  return found;
}

// ---- Connections ------------------------------------------------------------------------------------------------

interface AgentSettings {
  secure: boolean;
  trust: ConnectionOptions;
  proxy: URL | undefined;
  connectTimeout: number;
  keepAlive: boolean;
  maxSockets: number | undefined;
}

type Opened = (error: Error | null, socket?: Socket) => void;

function makeAgent(settings: AgentSettings): Agent {
  const { secure, proxy } = settings;
  // Idle connections close well before a server drops them, so that a write never meets a dead one.
  const shared = { keepAlive: settings.keepAlive, timeout: 30_000, scheduling: "lifo" as const, ...(settings.maxSockets ? { maxSockets: settings.maxSockets } : {}) };
  const agent = secure ? new (https().Agent)({ ...shared, ...settings.trust }) : new (http().Agent)(shared);
  const direct = agent.createConnection.bind(agent) as (options: object, opened: Opened) => Socket | undefined;
  const open = !proxy ? direct : secure ? (options: object, opened: Opened) => tunnel(proxy, options as ConnectionOptions, opened) : () => toProxy(proxy);
  const connect = (options: object, opened: Opened): Socket | undefined => {
    let done = false;
    let socket: Socket | undefined;
    const finish: Opened = (error, ready) => {
      if (done) return ready && error === null ? void ready.destroy() : undefined;
      done = true;
      clearTimeout(timer);
      opened(error, ready);
    };
    const timer = setTimeout(() => {
      const late = Object.assign(new Error(`no connection within ${settings.connectTimeout} ms`), { code: "ERR_CONNECT_TIMEOUT" });
      if (socket) socket.destroy(late);
      else finish(late);
    }, settings.connectTimeout);
    timer.unref();
    socket = open(options, finish);
    if (!socket) return undefined;
    socket.once(secure ? "secureConnect" : "connect", () => clearTimeout(timer));
    socket.once("close", () => clearTimeout(timer));
    done = true;
    return socket;
  };
  Object.assign(agent, { createConnection: connect });
  return agent;
}

function toProxy(proxy: URL): Socket {
  const host = proxy.hostname.replace(/^\[|\]$/g, "");
  if (proxy.protocol === "https:") return tls().connect({ host, port: Number(proxy.port || 443), servername: net().isIP(host) ? "" : host });
  return net().connect({ host, port: Number(proxy.port || 80) });
}

function proxyAuth(proxy: URL): Record<string, string> {
  if (!proxy.username) return {};
  return { "Proxy-Authorization": `Basic ${Buffer.from(`${decodeURIComponent(proxy.username)}:${decodeURIComponent(proxy.password)}`).toString("base64")}` };
}

/** Asks the proxy for a way to the server and speaks TLS through it. */
function tunnel(proxy: URL, options: ConnectionOptions, opened: Opened): undefined {
  const host = String(options.host);
  const target = `${host.includes(":") ? `[${host}]` : host}:${options.port}`;
  const fail = (reason: string, cause?: unknown): void => opened(Object.assign(new Error(`proxy ${proxy.host}: ${reason}`, { cause }), { code: "ERR_PROXY_CONNECT" }));
  const request = http().request({ method: "CONNECT", path: target, headers: { Host: target, ...proxyAuth(proxy) }, createConnection: () => toProxy(proxy) });
  request.on("error", (error) => fail(error.message, error));
  request.on("connect", (response, socket) => {
    if (response.statusCode !== 200) {
      socket.destroy();
      return fail(`answered ${response.statusCode} to CONNECT`);
    }
    const plain: ConnectionOptions = { ...options, socket };
    delete plain.host;
    delete plain.port;
    delete plain.path;
    const inner = tls().connect(plain);
    const early = (error: Error): void => opened(error);
    inner.once("error", early);
    inner.once("secureConnect", () => {
      inner.off("error", early);
      opened(null, inner);
    });
  });
  request.end();
  return undefined;
}

// ---- Proxy variables --------------------------------------------------------------------------------------------

function proxyFor(target: URL, wanted: string | false | undefined): URL | undefined {
  if (wanted === false) return undefined;
  if (wanted) return proxyUrl(wanted);
  const env = process.env;
  const secure = target.protocol === "https:";
  // A server sets HTTP_PROXY from a request header in CGI programs, so it does not count there.
  const value = secure ? env["HTTPS_PROXY"] || env["https_proxy"] : env["http_proxy"] || (env["REQUEST_METHOD"] ? undefined : env["HTTP_PROXY"]);
  if (!value || bypassesProxy(target, env["NO_PROXY"] || env["no_proxy"] || "")) return undefined;
  return proxyUrl(value);
}

function proxyUrl(value: string): URL {
  const url = new URL(value.includes("://") ? value : `http://${value}`);
  if (url.protocol !== "http:" && url.protocol !== "https:") throw new TypeError(`A proxy starts with http:// or https://, not ${url.protocol}//.`);
  return url;
}

/** Says whether a target goes past the proxy: this machine always, and what `NO_PROXY` lists. */
export function bypassesProxy(target: URL, noProxy: string): boolean {
  const host = target.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  const { isIP, BlockList } = net();
  const family = isIP(host);
  if (host === "localhost" || (family === 4 && host.startsWith("127.")) || host === "::1") return true;
  const port = target.port || (target.protocol === "https:" ? "443" : "80");
  return noProxy.toLowerCase().split(",").map((entry) => entry.trim()).some((entry) => {
    if (entry === "") return false;
    if (entry === "*") return true;
    const range = /^([0-9a-f.:]+)\/(\d+)$/.exec(entry);
    if (range) {
      const kind = isIP(range[1]!);
      if (kind === 0 || kind !== family || Number(range[2]) > (kind === 4 ? 32 : 128)) return false;
      const block = new BlockList();
      block.addSubnet(range[1]!, Number(range[2]), kind === 4 ? "ipv4" : "ipv6");
      return block.check(host, kind === 4 ? "ipv4" : "ipv6");
    }
    const split = isIP(entry) ? null : /^\[?([^\]]*?)\]?:(\d+)$/.exec(entry);
    if (split && split[2] !== port) return false;
    const name = (split ? split[1]! : entry).replace(/^\*(?=\.)/, "");
    if (name.startsWith(".")) return host.endsWith(name);
    return host === name || (family === 0 && host.endsWith(`.${name}`));
  });
}
