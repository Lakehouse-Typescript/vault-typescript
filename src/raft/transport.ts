import { connect, constants, createSecureServer, type ClientHttp2Session, type ClientHttp2Stream, type Http2SecureServer, type ServerHttp2Stream } from "node:http2";
import { X509Certificate } from "node:crypto";
import type { Socket } from "node:net";
import type { PeerCertificate, TLSSocket } from "node:tls";
import { splitAddress } from "../http/listener.ts";
import { errorMessage } from "../util/errors.ts";
import type { Logger } from "../util/logger.ts";
import { serverIdOf, type ServerIdentity } from "./identity.ts";
import type { Member, Message, MessageKind, RaftTransport } from "./node.ts";
import { quote } from "../util/quote.ts";

type Header = Record<string, unknown>;
export type Kind = MessageKind | "forward" | "stage" | "moved";

export interface Incoming {
  /** Id of the server that sent this, proven by its certificate. */
  readonly from: string;
  readonly kind: Kind;
  readonly header: Header;
  readonly body: AsyncIterable<Uint8Array>;
}

export interface Outgoing {
  readonly header: Header;
  readonly body?: Uint8Array | AsyncIterable<Uint8Array> | undefined;
}

const WINDOW = 16 * 1024 * 1024;
const SETTINGS = { initialWindowSize: WINDOW, maxFrameSize: 1024 * 1024, maxConcurrentStreams: 4096, enablePush: false };
const MAX_HEADER = 1024 * 1024;

/** Kinds with their own connection, so that a big transfer never delays a heartbeat. */
function lane(kind: Kind): string {
  return kind === "append" || kind === "forward" || kind === "snapshot" || kind === "stage" ? kind : "control";
}

function packHeader(header: Header): Buffer {
  const text = Buffer.from(JSON.stringify(header));
  const size = Buffer.allocUnsafe(4);
  size.writeUInt32BE(text.length);
  return Buffer.concat([size, text]);
}

/** Splits a stream into its header and the rest. */
async function unpack(stream: AsyncIterable<Uint8Array>): Promise<{ header: Header; body: AsyncIterable<Uint8Array> }> {
  const parts = stream[Symbol.asyncIterator]();
  let start = Buffer.alloc(0) as Buffer;
  const more = async (size: number): Promise<void> => {
    while (start.length < size) {
      const next = await parts.next();
      if (next.done) throw new Error("the message ended too early");
      start = Buffer.concat([start, next.value]);
    }
  };
  await more(4);
  const size = start.readUInt32BE(0);
  if (size > MAX_HEADER) throw new Error("the header of the message is too big");
  await more(4 + size);
  const header = JSON.parse(start.toString("utf8", 4, 4 + size)) as Header;
  const rest = start.subarray(4 + size);
  const body: AsyncIterable<Uint8Array> = {
    async *[Symbol.asyncIterator]() {
      try {
        if (rest.length > 0) yield rest;
        for (;;) {
          const next = await parts.next();
          if (next.done) return;
          yield next.value;
        }
      } finally {
        await parts.return?.();
      }
    },
  };
  return { header, body };
}

async function send(stream: ClientHttp2Stream | ServerHttp2Stream, message: Outgoing): Promise<void> {
  const head = packHeader(message.header);
  const { body } = message;
  if (body === undefined || body instanceof Uint8Array) {
    stream.end(body ? Buffer.concat([head, body]) : head);
    return;
  }
  stream.write(head);
  for await (const chunk of body) {
    if (stream.destroyed || stream.closed) return;
    if (!stream.write(chunk)) {
      await new Promise<void>((resolve) => {
        const done = (): void => {
          stream.off("drain", done);
          stream.off("close", done);
          resolve();
        };
        stream.on("drain", done);
        stream.on("close", done);
      });
    }
  }
  stream.end();
}

export async function collect(body: AsyncIterable<Uint8Array>): Promise<Buffer> {
  const parts: Uint8Array[] = [];
  for await (const part of body) parts.push(part);
  return parts.length === 1 ? Buffer.from(parts[0]!.buffer, parts[0]!.byteOffset, parts[0]!.byteLength) : Buffer.concat(parts);
}

/** Receives what other servers of the cluster send. */
export class ClusterListener {
  readonly #servers: Http2SecureServer[] = [];
  readonly #sockets = new Set<Socket>();
  readonly #logger: Logger;
  readonly #receive: (message: Incoming) => Promise<Outgoing>;

  constructor(logger: Logger, receive: (message: Incoming) => Promise<Outgoing>) {
    this.#logger = logger;
    this.#receive = receive;
  }

  async listen(addresses: readonly string[], identity: ServerIdentity): Promise<void> {
    for (const address of addresses) {
      const server = createSecureServer({ ...identity, requestCert: true, rejectUnauthorized: true, minVersion: "TLSv1.3", settings: SETTINGS, ALPNProtocols: ["h2"] });
      server.on("connection", (socket: Socket) => {
        this.#sockets.add(socket);
        socket.once("close", () => this.#sockets.delete(socket));
      });
      server.on("session", (session) => {
        if (!session.destroyed) session.setLocalWindowSize(WINDOW * 2);
        session.on("error", (error: Error) => this.#logger.debug("cluster connection failed", { error: error.message }));
      });
      server.on("secureConnection", (socket) => socket.setNoDelay(true));
      server.on("tlsClientError", (error: Error, socket: { remoteAddress?: string }) => this.#logger.debug("a stranger tried to connect to the cluster port", { remote: socket.remoteAddress, error: error.message }));
      server.on("stream", (stream, headers) => void this.#serve(stream as ServerHttp2Stream, String(headers[":path"] ?? "")));
      const { host, port } = splitAddress(address, 8201);
      await new Promise<void>((resolve, reject) => {
        server.once("error", reject);
        const ready = (): void => {
          server.off("error", reject);
          server.on("error", (error: Error) => this.#logger.error("cluster listener failed", { error: error.message }));
          resolve();
        };
        if (host === "") server.listen(port, ready);
        else server.listen(port, host, ready);
      });
      this.#servers.push(server);
    }
  }

  async #serve(stream: ServerHttp2Stream, path: string): Promise<void> {
    stream.on("error", () => undefined);
    try {
      const socket = stream.session?.socket as TLSSocket | undefined;
      const certificate = socket?.getPeerX509Certificate();
      if (!socket?.authorized || !certificate) throw new Error("no certificate of this cluster");
      const { header, body } = await unpack(stream);
      const answer = await this.#receive({ from: serverIdOf(certificate), kind: path.slice(1) as Kind, header, body });
      if (stream.destroyed || stream.closed) return;
      stream.respond({ ":status": 200 });
      await send(stream, answer);
    } catch (error) {
      // A stream is closed first and destroyed a little later.
      if (stream.destroyed || stream.closed) return;
      if (stream.headersSent) stream.close(constants.NGHTTP2_INTERNAL_ERROR);
      else {
        stream.respond({ ":status": 500 });
        stream.end(errorMessage(error));
      }
    }
    // Whatever was not read must not block the connection.
    stream.resume();
  }

  async close(): Promise<void> {
    const closed = this.#servers.splice(0).map((server) => new Promise<void>((resolve) => server.close(() => resolve())));
    // Sockets rather than sessions, because a connection may still be in its handshake.
    for (const socket of this.#sockets) socket.destroy();
    await Promise.all(closed);
  }
}

/** Sends messages to other servers over connections that both sides prove with certificates. */
export class ClusterClient implements RaftTransport {
  readonly #identity: ServerIdentity;
  readonly #sessions = new Map<string, ClientHttp2Session>();
  #closed = false;

  constructor(identity: ServerIdentity) {
    this.#identity = identity;
  }

  #session(to: Member, kind: Kind): ClientHttp2Session {
    if (this.#closed) throw new Error("the cluster connection is closed");
    const key = `${lane(kind)} ${to.id} ${to.address}`;
    const known = this.#sessions.get(key);
    if (known && !known.closed && !known.destroyed) return known;
    const { ca, cert, key: privateKey } = this.#identity;
    const session = connect(`https://${to.address}`, {
      ca, cert, key: privateKey, minVersion: "TLSv1.3", settings: SETTINGS, ALPNProtocols: ["h2"],
      // The address may be anything; the id in the certificate is what counts.
      checkServerIdentity: (_host: string, found: PeerCertificate) => {
        const id = serverIdOf(new X509Certificate(found.raw));
        return id === to.id ? undefined : new Error(`${to.address} belongs to server ${quote(id)}, not to ${quote(to.id)}`);
      },
    });
    this.#sessions.set(key, session);
    session.on("connect", (_session, socket) => {
      // This can come after the connection was given up.
      if (session.destroyed) return;
      (socket as TLSSocket).setNoDelay(true);
      session.setLocalWindowSize(WINDOW * 2);
    });
    // The requests on the connection report what went wrong.
    session.on("error", () => undefined);
    session.once("close", () => {
      if (this.#sessions.get(key) === session) this.#sessions.delete(key);
    });
    return session;
  }

  /** Sends a message and gives back the answer with its body. Without a time limit, only the connection decides. */
  async request(to: Member, kind: Kind, message: Outgoing, timeoutMs: number, signal?: AbortSignal): Promise<{ header: Header; body: AsyncIterable<Uint8Array> }> {
    signal?.throwIfAborted();
    const session = this.#session(to, kind);
    const stream = session.request({ ":method": "POST", ":path": `/${kind}` }, { endStream: false });
    const answer = Promise.withResolvers<number>();
    const abort = (): void => {
      stream.close(constants.NGHTTP2_CANCEL);
      answer.reject(new Error("the message was given up"));
    };
    let timer: NodeJS.Timeout | undefined;
    if (timeoutMs > 0) {
      timer = setTimeout(() => {
        answer.reject(new Error(`no answer from ${to.id} within ${timeoutMs} ms`));
        // A connection that stopped answering is replaced instead of waiting for the system to notice.
        session.destroy();
      }, timeoutMs);
    }
    signal?.addEventListener("abort", abort, { once: true });
    stream.on("error", (error: Error) => answer.reject(error));
    stream.once("close", () => answer.reject(new Error(`the connection to ${to.id} was closed`)));
    stream.once("response", (headers) => answer.resolve(Number(headers[":status"])));
    const sending = send(stream, message).catch((error: unknown) => {
      stream.close(constants.NGHTTP2_CANCEL);
      answer.reject(error);
    });
    try {
      const status = await answer.promise;
      if (status !== 200) throw new Error((await collect(stream as AsyncIterable<Uint8Array>)).toString() || `status ${status}`);
      return await unpack(stream as AsyncIterable<Uint8Array>);
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener("abort", abort);
      void sending;
    }
  }

  async call(to: Member, kind: Kind, message: Message, timeoutMs: number, signal?: AbortSignal): Promise<Header> {
    const { header, body } = await this.request(to, kind, message, timeoutMs, signal);
    for await (const _ of body);
    return header;
  }

  close(): void {
    this.#closed = true;
    for (const session of this.#sessions.values()) session.destroy();
  }
}
