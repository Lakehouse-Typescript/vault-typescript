import { connect as netConnect, type Socket } from "node:net";
import { connect as tlsConnect, type ConnectionOptions, type TLSSocket } from "node:tls";
import { errorMessage } from "../../../util/errors.ts";

/** The connection to a database is gone or never came up. The outcome of a running statement is unknown then. */
export class ConnectionError extends Error {
  override readonly name = "ConnectionError";
}

/** Most bytes that may wait to be read. Answers of a database that we care about are small. */
const MAX_WAITING = 32 * 1024 * 1024;

/** A socket that is read in pieces of known size. Only one read runs at a time. */
export class ByteStream {
  #socket: Socket;
  #chunks: Buffer[] = [];
  #length = 0;
  #failure: Error | undefined;
  #waiting: { ready: () => boolean; resolve: () => void; reject: (error: Error) => void } | undefined;
  /** Longest wait for the next answer in milliseconds. */
  timeout: number;

  constructor(socket: Socket, timeoutMs: number) {
    this.#socket = socket;
    this.timeout = timeoutMs;
    this.#listen();
  }

  #listen(): void {
    const socket = this.#socket;
    socket.on("data", (chunk: Buffer) => {
      this.#chunks.push(chunk);
      this.#length += chunk.length;
      if (this.#length > MAX_WAITING) this.destroy(new ConnectionError("the answer of the database is too large"));
      this.#wake();
    });
    socket.on("error", (error) => this.#fail(new ConnectionError(errorMessage(error))));
    socket.on("close", () => this.#fail(new ConnectionError("connection closed by the database")));
    socket.on("end", () => this.#fail(new ConnectionError("unexpected EOF")));
  }

  #fail(error: Error): void {
    this.#failure ??= error;
    this.#wake();
  }

  #wake(): void {
    const waiting = this.#waiting;
    if (!waiting) return;
    if (waiting.ready()) waiting.resolve();
    else if (this.#failure) waiting.reject(this.#failure);
  }

  get broken(): boolean {
    return this.#failure !== undefined || this.#socket.destroyed;
  }

  get secure(): boolean {
    return "encrypted" in this.#socket;
  }

  get tls(): TLSSocket | undefined {
    return this.secure ? (this.#socket as TLSSocket) : undefined;
  }

  /** Bytes that arrived and nobody has read yet. */
  get waiting(): number {
    return this.#length;
  }

  async #until(ready: () => boolean): Promise<void> {
    if (ready()) return;
    if (this.#failure) throw this.#failure;
    if (this.#waiting) throw new Error("two reads at the same time");
    const timer = setTimeout(() => this.destroy(new ConnectionError("i/o timeout")), this.timeout);
    try {
      await new Promise<void>((resolve, reject) => { this.#waiting = { ready, resolve, reject }; });
    } finally {
      clearTimeout(timer);
      this.#waiting = undefined;
    }
  }

  async read(length: number): Promise<Buffer> {
    if (length > MAX_WAITING) {
      this.destroy();
      throw new ConnectionError("the answer of the database is too large");
    }
    if (length === 0) return Buffer.alloc(0);
    await this.#until(() => this.#length >= length);
    return this.#take(length);
  }

  #take(length: number): Buffer {
    const first = this.#chunks[0]!;
    this.#length -= length;
    if (first.length > length) {
      this.#chunks[0] = first.subarray(length);
      return first.subarray(0, length);
    }
    if (first.length === length) {
      this.#chunks.shift();
      return first;
    }
    const all = Buffer.concat(this.#chunks);
    this.#chunks = all.length > length ? [all.subarray(length)] : [];
    return all.subarray(0, length);
  }

  /** Reads a line that ends in CR LF, without the ending. */
  async readLine(): Promise<string> {
    let end = -1;
    let seen = 0;
    await this.#until(() => {
      if (this.#length === seen) return end >= 0;
      seen = this.#length;
      if (this.#chunks.length > 1) this.#chunks = [Buffer.concat(this.#chunks)];
      end = this.#chunks[0]?.indexOf("\r\n") ?? -1;
      return end >= 0;
    });
    return this.#take(end + 2).subarray(0, end).toString("utf8");
  }

  write(data: Uint8Array): void {
    if (this.#failure) throw this.#failure;
    this.#socket.write(data);
  }

  /** Goes on with TLS on the same connection. */
  async secureWith(options: ConnectionOptions): Promise<void> {
    // Anything that came before the handshake could have been slipped in by a third party.
    if (this.#length > 0) {
      this.destroy();
      throw new ConnectionError("received unencrypted data after the request for TLS");
    }
    const plain = this.#socket;
    plain.removeAllListeners("data").removeAllListeners("error").removeAllListeners("close").removeAllListeners("end");
    this.#socket = await handshake(tlsConnect({ ...options, socket: plain }), this.timeout);
    this.#listen();
  }

  /** Keeps the process from waiting for idle connections. */
  hold(busy: boolean): void {
    if (busy) this.#socket.ref();
    else this.#socket.unref();
  }

  /** Sends what is left and hangs up. */
  end(last?: Uint8Array): void {
    this.#failure ??= new ConnectionError("connection is closed");
    if (last) this.#socket.end(last);
    else this.#socket.end();
    const socket = this.#socket;
    setTimeout(() => socket.destroy(), 1000).unref();
  }

  destroy(error?: Error): void {
    this.#fail(error ?? new ConnectionError("connection is closed"));
    this.#socket.destroy();
  }
}

function handshake(socket: TLSSocket, timeoutMs: number): Promise<TLSSocket> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => fail(new Error("i/o timeout")), timeoutMs);
    const fail = (error: Error): void => {
      clearTimeout(timer);
      socket.destroy();
      reject(new ConnectionError(`tls error: ${tlsProblem(error)}`));
    };
    const closed = (): void => fail(new Error("connection closed during the handshake"));
    socket.once("error", fail);
    socket.once("close", closed);
    socket.once("secureConnect", () => {
      clearTimeout(timer);
      socket.off("error", fail).off("close", closed);
      resolve(socket);
    });
  });
}

function tlsProblem(error: NodeJS.ErrnoException): string {
  switch (error.code) {
    case "SELF_SIGNED_CERT_IN_CHAIN": case "DEPTH_ZERO_SELF_SIGNED_CERT": case "UNABLE_TO_VERIFY_LEAF_SIGNATURE": case "UNABLE_TO_GET_ISSUER_CERT": case "UNABLE_TO_GET_ISSUER_CERT_LOCALLY":
      return "tls: failed to verify certificate: x509: certificate signed by unknown authority";
    case "CERT_HAS_EXPIRED": return "tls: failed to verify certificate: x509: certificate has expired or is not yet valid";
    case "ERR_TLS_CERT_ALTNAME_INVALID": return `tls: failed to verify certificate: x509: certificate is not valid for the name of the server`;
    default: return error.message;
  }
}

export interface Address {
  readonly host: string;
  readonly port: number;
}

/** Opens a TCP connection, or one to a Unix socket when the host is a path. Errors read like those of a dial in Go. */
export function dial(address: Address | { readonly path: string }, timeoutMs: number): Promise<Socket> {
  return new Promise((resolve, reject) => {
    const target = "path" in address ? address.path : address.host.includes(":") ? `[${address.host}]:${address.port}` : `${address.host}:${address.port}`;
    const socket = "path" in address ? netConnect({ path: address.path }) : netConnect({ host: address.host, port: address.port, keepAlive: true, noDelay: true });
    const timer = setTimeout(() => fail(Object.assign(new Error("i/o timeout"), { code: "ETIMEDOUT" })), timeoutMs);
    const fail = (error: Error): void => {
      clearTimeout(timer);
      socket.destroy();
      reject(new ConnectionError(`dial ${"path" in address ? "unix" : "tcp"}${dialProblem(error as NodeJS.ErrnoException, target, "host" in address ? address.host : "")}`));
    };
    socket.once("error", fail);
    socket.once("connect", () => {
      clearTimeout(timer);
      socket.off("error", fail);
      resolve(socket);
    });
  });
}

function dialProblem(error: NodeJS.ErrnoException, target: string, host: string): string {
  // Several addresses of one name were tried. The first problem says enough.
  const cause = error instanceof AggregateError && error.errors.length > 0 ? (error.errors[0] as NodeJS.ErrnoException) : error;
  switch (cause.code) {
    case "ECONNREFUSED": return ` ${target}: connect: connection refused`;
    case "ENOENT": return ` ${target}: connect: no such file or directory`;
    case "EHOSTUNREACH": return ` ${target}: connect: no route to host`;
    case "ENETUNREACH": return ` ${target}: connect: network is unreachable`;
    case "ETIMEDOUT": return ` ${target}: i/o timeout`;
    case "ENOTFOUND": return `: lookup ${host}: no such host`;
    case "EAI_AGAIN": return `: lookup ${host}: temporary failure in name resolution`;
    default: return ` ${target}: ${cause.message}`;
  }
}
