import { X509Certificate, createPrivateKey } from "node:crypto";
import { lstatSync, rmSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { createServer, type Server } from "node:http";
import { createSecureServer, type Http2SecureServer, type Http2Session } from "node:http2";
import { connect, type AddressInfo, type Socket } from "node:net";
import type { SecureContextOptions, SecureVersion, TlsOptions } from "node:tls";
import type { Logger } from "../util/logger.ts";
import { errorMessage } from "../util/errors.ts";
import type { HttpApi } from "./api.ts";
import { acceptListMethod } from "./methods.ts";
import { quote } from "../util/quote.ts";

export interface TlsFiles {
  certFile: string;
  keyFile: string;
  passphrase?: string | undefined;
  clientCaFile?: string | undefined;
  /** Refuse connections without a certificate signed by `clientCaFile`. */
  requireClientCert?: boolean | undefined;
  /** Never ask clients for a certificate. */
  disableClientCerts?: boolean | undefined;
  minVersion?: SecureVersion | undefined;
  maxVersion?: SecureVersion | undefined;
  cipherSuites?: string | undefined;
}

export interface ListenerOptions {
  /** "host:port" for TCP, or a path that starts with "/" or "unix:" for a socket file. */
  address: string;
  tls?: TlsFiles | undefined;
  /** Seconds. */
  readHeaderTimeout?: number | undefined;
  readTimeout?: number | undefined;
  idleTimeout?: number | undefined;
}

/** Splits "host:port", also for IPv6 in brackets. */
export function splitAddress(address: string, fallbackPort = 8200): { host: string; port: number } {
  const match = /^(?:\[(.+)\]|([^:]*)|([^[\]]*:[^[\]]*:[^[\]]*))(?::(\d+))?$/.exec(address);
  if (!match) throw new Error(`${quote(address)} is not a valid address`);
  return { host: match[1] ?? match[2] ?? match[3] ?? "", port: match[4] === undefined ? fallbackPort : Number(match[4]) };
}

/** A server that was killed leaves its socket file behind. It goes away unless somebody still answers there. */
async function removeLeftover(file: string): Promise<void> {
  if (!lstatSync(file, { throwIfNoEntry: false })?.isSocket()) return;
  const used = await new Promise<boolean>((resolve) => {
    const probe = connect(file, () => resolve(true));
    probe.once("error", (error: NodeJS.ErrnoException) => resolve(error.code !== "ECONNREFUSED"));
    probe.once("close", () => resolve(true));
    probe.setTimeout(1000, () => probe.destroy());
    probe.once("connect", () => probe.destroy());
  });
  if (!used) rmSync(file, { force: true });
}

/** One address the API is served on. */
export class Listener {
  readonly #options: ListenerOptions;
  readonly #api: HttpApi;
  readonly #log: Logger;
  #server: Server | Http2SecureServer | undefined;
  readonly #sockets = new Set<Socket>();
  readonly #sessions = new Set<Http2Session>();

  constructor(options: ListenerOptions, api: HttpApi, log: Logger) {
    this.#options = options;
    this.#api = api;
    this.#log = log;
  }

  async #tls(files: TlsFiles): Promise<SecureContextOptions & TlsOptions> {
    const read = async (file: string): Promise<Buffer> => {
      try {
        return await readFile(file);
      } catch (error) {
        throw new Error(`Error initializing listener of type tcp: error loading TLS cert: open ${file}: ${(error as NodeJS.ErrnoException).code === "ENOENT" ? "no such file or directory" : errorMessage(error)}`);
      }
    };
    const [cert, key, ca] = await Promise.all([read(files.certFile), read(files.keyFile), files.clientCaFile ? read(files.clientCaFile) : undefined]);
    try {
      // Fails early and with a clear reason when the files don't fit.
      if (!new X509Certificate(cert).checkPrivateKey(createPrivateKey({ key, ...(files.passphrase ? { passphrase: files.passphrase } : {}) }))) throw new Error("private key does not match public key");
    } catch (error) {
      throw new Error(`Error initializing listener of type tcp: error loading TLS cert ${files.certFile}: ${errorMessage(error)}`);
    }
    return {
      cert, key, ...(files.passphrase ? { passphrase: files.passphrase } : {}), ...(ca ? { ca } : {}), minVersion: files.minVersion ?? "TLSv1.2", ...(files.maxVersion ? { maxVersion: files.maxVersion } : {}),
      ...(files.cipherSuites ? { ciphers: files.cipherSuites } : {}), requestCert: !files.disableClientCerts, rejectUnauthorized: files.requireClientCert ?? false,
    };
  }

  async listen(): Promise<{ address: string; url: string }> {
    const { tls, address } = this.#options;
    const work = (request: Parameters<HttpApi["handle"]>[0], response: Parameters<HttpApi["handle"]>[1]): void => {
      // A client that keeps its connection busy must not hold up the end of the server.
      if (request.httpVersionMajor === 1) response.once("finish", () => { if (!this.#server) request.socket.end(); });
      void this.#api.handle(request, response);
    };
    const headerTimeout = (this.#options.readHeaderTimeout ?? 10) * 1000;
    // Node looks for connections that are over their time only this often.
    const connectionsCheckingInterval = 5000;
    const server = tls
      ? createSecureServer({ ...(await this.#tls(tls)), allowHTTP1: true, handshakeTimeout: headerTimeout, settings: { maxConcurrentStreams: 1000 } }, work)
      : createServer({ noDelay: true, connectionsCheckingInterval, keepAliveTimeout: (this.#options.idleTimeout ?? 300) * 1000, headersTimeout: headerTimeout, requestTimeout: (this.#options.readTimeout ?? 0) * 1000, maxHeaderSize: 65_536 }, work);
    this.#server = server;
    server.on("connection", (socket: Socket) => {
      socket.setNoDelay(true);
      if (!tls) acceptListMethod(socket);
      this.#sockets.add(socket);
      socket.once("close", () => this.#sockets.delete(socket));
    });
    if (tls) {
      const secure = server as Http2SecureServer & { connectionsCheckingInterval: number; headersTimeout: number; requestTimeout: number };
      secure.connectionsCheckingInterval = connectionsCheckingInterval;
      secure.headersTimeout = headerTimeout;
      secure.requestTimeout = (this.#options.readTimeout ?? 0) * 1000;
      secure.on("session", (session) => {
        this.#sessions.add(session);
        session.once("close", () => this.#sessions.delete(session));
        session.on("error", () => undefined);
      });
      secure.on("secureConnection", (socket) => {
        socket.setNoDelay(true);
        if (socket.alpnProtocol !== "h2") acceptListMethod(socket);
      });
      secure.on("tlsClientError", (error: Error, socket: { remoteAddress?: string }) => this.#log.debug("TLS handshake error", { remote: socket.remoteAddress, error: error.message }));
      secure.setTimeout((this.#options.idleTimeout ?? 300) * 1000);
    }
    server.on("clientError", (error: Error & { code?: string }, socket: Socket) => {
      if (!socket.writable || error.code === "ECONNRESET") {
        socket.destroy();
        return;
      }
      socket.end("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    });
    const socketFile = address.startsWith("unix:") ? address.slice(5).replace(/^\/\//, "") : address.startsWith("/") ? address : undefined;
    if (socketFile) await removeLeftover(socketFile);
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      const ready = (): void => {
        server.off("error", reject);
        server.on("error", (error: Error) => this.#log.error("listener failed", { error: error.message }));
        resolve();
      };
      if (socketFile) server.listen(socketFile, ready);
      else {
        const { host, port } = splitAddress(address);
        if (host === "") server.listen(port, ready);
        else server.listen(port, host, ready);
      }
    });
    const bound = server.address() as AddressInfo | string;
    if (typeof bound === "string") return { address: bound, url: `unix://${bound}` };
    const host = bound.family === "IPv6" ? `[${bound.address}]` : bound.address;
    return { address: `${host}:${bound.port}`, url: `${tls ? "https" : "http"}://${host}:${bound.port}` };
  }

  /** Reads the certificate files again, for renewed certificates. */
  async reload(): Promise<void> {
    if (!this.#options.tls || !this.#server) return;
    try {
      const { cert, key, ca, passphrase } = await this.#tls(this.#options.tls);
      (this.#server as Http2SecureServer).setSecureContext({ cert, key, ...(ca ? { ca } : {}), ...(passphrase ? { passphrase } : {}) } as SecureContextOptions);
    } catch (error) {
      this.#log.error("the certificate could not be read again, the old one stays", { error: errorMessage(error) });
    }
  }

  /** Stops to accept requests, waits a little for those that run and closes the rest. */
  async close(graceMs = 3000): Promise<void> {
    const server = this.#server;
    if (!server) return;
    this.#server = undefined;
    const closed = new Promise<void>((resolve) => server.close(() => resolve()));
    if ("closeIdleConnections" in server) server.closeIdleConnections();
    for (const session of this.#sessions) session.close();
    let timer: NodeJS.Timeout | undefined;
    await Promise.race([closed, new Promise<void>((resolve) => { timer = setTimeout(resolve, graceMs); })]);
    clearTimeout(timer);
    for (const session of this.#sessions) session.destroy();
    for (const socket of this.#sockets) socket.destroy();
    await closed;
  }
}
