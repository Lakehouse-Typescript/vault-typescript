import { connect as connectTcp, isIP, type Socket } from "node:net";
import { connect as connectTls, type ConnectionOptions, type SecureVersion } from "node:tls";
import { TAG, boolean, children, enumerated, expect, explicit, implicit, inside, integer, octetString, readInteger, readNode, sequence, setOf, tlv, type Asn1Node } from "../crypto/asn1.ts";
import { compileFilter } from "./ldap-filter.ts";
import { quote } from "./quote.ts";

export interface LdapTls {
  /** PEM. The certificates of the system are used without it. */
  readonly ca?: string | undefined;
  readonly cert?: string | undefined;
  readonly key?: string | undefined;
  readonly minVersion: SecureVersion;
  readonly maxVersion: SecureVersion;
  readonly insecure: boolean;
}

export interface LdapOptions {
  /** `ldap://host:port` or `ldaps://host:port`. */
  readonly url: string;
  readonly startTls: boolean;
  readonly tls: LdapTls;
  /** Milliseconds. */
  readonly connectTimeout: number;
  readonly requestTimeout: number;
}

export type LdapScope = "base" | "one" | "sub";
export type LdapDeref = "never" | "searching" | "finding" | "always";

export interface LdapSearch {
  readonly base: string;
  readonly scope: LdapScope;
  readonly filter: string;
  readonly attributes?: readonly string[];
  readonly deref?: LdapDeref;
  /** Entries per page. Zero asks for everything at once. */
  readonly pageSize?: number;
}

export interface LdapEntry {
  readonly dn: string;
  /** Names in lower case. */
  readonly attributes: ReadonlyMap<string, readonly Buffer[]>;
}

export const LDAP = { sizeLimitExceeded: 4, noSuchObject: 32, invalidCredentials: 49, network: 200 } as const;

/** An answer other than success, or a connection that failed (code 200). */
export class LdapError extends Error {
  override readonly name = "LdapError";
  readonly code: number;

  constructor(code: number, message: string) {
    super(message);
    this.code = code;
  }
}

const SCOPES = { base: 0, one: 1, sub: 2 } as const;
const DEREF = { never: 0, searching: 1, finding: 2, always: 3 } as const;
const OP = { bindRequest: 0x60, bindResponse: 0x61, unbind: 0x42, search: 0x63, entry: 0x64, searchDone: 0x65, modify: 0x66, modifyDone: 0x67, reference: 0x73, extended: 0x77, extendedDone: 0x78 } as const;
const START_TLS = "1.3.6.1.4.1.1466.20037";
const PAGED_RESULTS = "1.2.840.113556.1.4.319";
const MAX_MESSAGE = 16 * 1024 * 1024;
/** Limits of one search, so that a hostile directory cannot fill the memory. */
const MAX_ENTRIES = 100_000;
const MAX_BYTES = 64 * 1024 * 1024;

const RESULTS: Readonly<Record<number, string>> = {
  1: "Operations Error", 2: "Protocol Error", 3: "Time Limit Exceeded", 4: "Size Limit Exceeded", 7: "Auth Method Not Supported", 8: "Strong Auth Required", 10: "Referral", 11: "Admin Limit Exceeded",
  12: "Unavailable Critical Extension", 13: "Confidentiality Required", 16: "No Such Attribute", 17: "Undefined Attribute Type", 19: "Constraint Violation", 21: "Invalid Attribute Syntax", 32: "No Such Object",
  34: "Invalid DN Syntax", 48: "Inappropriate Authentication", 49: "Invalid Credentials", 50: "Insufficient Access Rights", 51: "Busy", 52: "Unavailable", 53: "Unwilling To Perform", 65: "Object Class Violation", 80: "Other",
};

const networkError = (text: string): LdapError => new LdapError(LDAP.network, text);

interface Pending {
  readonly id: number;
  /** Takes one answer. Returns true with the last one. */
  readonly take: (operation: Asn1Node, controls: Asn1Node | undefined) => boolean;
  readonly resolve: () => void;
  readonly reject: (error: Error) => void;
}

/** One connection to a directory. Requests run one after the other. */
export class LdapClient {
  readonly #timeout: number;
  #socket: Socket;
  #chunks: Buffer[] = [];
  #size = 0;
  /** Bytes the next message needs before it is worth a look. */
  #needed = 2;
  #nextId = 1;
  #pending: Pending | undefined;
  #closed: Error | undefined;
  readonly #listeners = {
    data: (chunk: Buffer): void => this.#receive(chunk),
    error: (error: Error): void => this.#fail(networkError(error.message)),
    close: (): void => this.#fail(networkError("the directory closed the connection")),
  };

  private constructor(socket: Socket, timeout: number) {
    this.#socket = socket;
    this.#timeout = timeout;
    this.#listen();
  }

  static async connect(options: LdapOptions): Promise<LdapClient> {
    const { host, port, secure } = parseLdapUrl(options.url);
    const tls = tlsOptions(host, options.tls);
    const socket = await opened(secure ? connectTls({ ...tls, port }) : connectTcp({ host, port }), secure ? "secureConnect" : "connect", options.connectTimeout);
    const client = new LdapClient(socket, options.requestTimeout);
    if (secure || !options.startTls) return client;
    try {
      await client.#startTls(tls, options.connectTimeout);
      return client;
    } catch (error) {
      client.close();
      throw error;
    }
  }

  /** Logs in with a name and a password. Both empty means anonymous. */
  async bind(dn: string, password: string): Promise<void> {
    // A name without a password is an anonymous bind that servers answer with success (RFC 4513, 5.1.2).
    if (dn !== "" && password === "") throw new LdapError(LDAP.invalidCredentials, "empty password");
    await this.#simple(tlv(OP.bindRequest, integer(3), text(dn), implicit(0, Buffer.from(password))), OP.bindResponse);
  }

  async modifyReplace(dn: string, attribute: string, values: readonly Buffer[]): Promise<void> {
    const change = sequence(enumerated(2), sequence(text(attribute), setOf(...values.map(octetString))));
    await this.#simple(tlv(OP.modify, text(dn), sequence(change)), OP.modifyDone);
  }

  async search(search: LdapSearch): Promise<LdapEntry[]> {
    const request = tlv(OP.search,
      text(search.base), enumerated(SCOPES[search.scope]), enumerated(DEREF[search.deref ?? "never"]), integer(0), integer(0), boolean(false),
      compileFilter(search.filter), sequence(...(search.attributes ?? []).map(text)));
    const entries: LdapEntry[] = [];
    let bytes = 0;
    let cookie: Buffer | undefined = Buffer.alloc(0);
    while (cookie) {
      let next: Buffer | undefined;
      const paged = search.pageSize && search.pageSize > 0 ? explicit(0, pagedResults(search.pageSize, cookie)) : undefined;
      await this.#request(request, paged, (operation, controls) => {
        if (operation.tag === OP.reference) return false;
        if (operation.tag === OP.entry) {
          bytes += operation.raw.length;
          if (entries.length >= MAX_ENTRIES || bytes > MAX_BYTES) throw networkError("the directory sent too many entries");
          entries.push(readEntry(operation));
          return false;
        }
        checkResult(operation, OP.searchDone);
        if (paged) next = readCookie(controls);
        return true;
      });
      cookie = next;
    }
    return entries;
  }

  /** Says goodbye and closes the connection. */
  close(): void {
    if (this.#closed) return;
    this.#closed = networkError("connection is closed");
    const goodbye = sequence(integer(this.#nextId++), Buffer.from([OP.unbind, 0]));
    this.#socket.end(goodbye);
    this.#socket.setTimeout(1000, () => this.#socket.destroy());
    this.#socket.resume();
  }

  // ---- Protocol -------------------------------------------------------------------------------------------------

  async #startTls(options: ConnectionOptions, timeout: number): Promise<void> {
    await this.#simple(tlv(OP.extended, implicit(0, Buffer.from(START_TLS))), OP.extendedDone);
    // Whatever came in the clear after the answer was not sent by the server we are about to verify.
    if (this.#size > 0) throw networkError("unexpected data before TLS");
    const plain = this.#socket;
    for (const [event, listener] of Object.entries(this.#listeners)) plain.off(event, listener);
    this.#socket = await opened(connectTls({ ...options, socket: plain }), "secureConnect", timeout);
    this.#listen();
  }

  #simple(operation: Buffer, answer: number): Promise<void> {
    return this.#request(operation, undefined, (node) => {
      checkResult(node, answer);
      return true;
    });
  }

  #request(operation: Buffer, controls: Buffer | undefined, take: Pending["take"]): Promise<void> {
    if (this.#closed) return Promise.reject(this.#closed);
    if (this.#pending) return Promise.reject(new Error("another request is still running"));
    const id = this.#nextId++;
    return new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => this.#fail(networkError("the directory did not answer in time")), this.#timeout);
      const done = <T>(next: (value: T) => void) => (value: T): void => {
        clearTimeout(timer);
        this.#pending = undefined;
        next(value);
      };
      this.#pending = { id, take, resolve: () => done(resolve)(undefined), reject: done(reject) };
      this.#socket.write(sequence(integer(id), operation, ...(controls ? [controls] : [])));
    });
  }

  #listen(): void {
    this.#socket.setNoDelay(true);
    for (const [event, listener] of Object.entries(this.#listeners)) this.#socket.on(event, listener);
  }

  #fail(error: Error): void {
    this.#closed ??= error;
    this.#socket.destroy();
    this.#chunks = [];
    this.#pending?.reject(error);
  }

  #receive(chunk: Buffer): void {
    if (this.#closed) return;
    this.#chunks.push(chunk);
    this.#size += chunk.length;
    if (this.#size < this.#needed) return;
    try {
      let rest: Buffer = Buffer.concat(this.#chunks, this.#size);
      for (let found = readNode(rest); found; found = readNode(rest)) {
        this.#message(found.node);
        rest = rest.subarray(found.end);
      }
      this.#chunks = rest.length > 0 ? [rest] : [];
      this.#size = rest.length;
      this.#needed = messageLength(rest);
    } catch (error) {
      this.#fail(error instanceof LdapError ? error : networkError(`invalid answer: ${error instanceof Error ? error.message : "unknown"}`));
    }
  }

  #message(node: Asn1Node): void {
    const [id, operation, controls] = inside(node, TAG.sequence);
    const pending = this.#pending;
    const number = Number(readInteger(expect(id, TAG.integer)));
    // Number 0 is a notice from the server, in practice that it hangs up.
    if (!operation || number === 0) throw networkError("the directory ended the connection");
    if (!pending || pending.id !== number) return;
    try {
      if (pending.take(operation, controls)) pending.resolve();
    } catch (error) {
      if (error instanceof LdapError && error.code !== LDAP.network) pending.reject(error);
      else throw error;
    }
  }
}

const text = (value: string): Buffer => octetString(Buffer.from(value));

/** Length of the message at the start of the bytes, as far as they tell. */
function messageLength(data: Buffer): number {
  if (data.length < 2) return 2;
  const count = data[1]! & 0x7f;
  if (data[1]! < 0x80) return 2 + data[1]!;
  if (count > 6) throw networkError("the directory sent a message that is too large");
  if (data.length < 2 + count) return 2 + count;
  const length = 2 + count + data.readUIntBE(2, count);
  if (length > MAX_MESSAGE) throw networkError("the directory sent a message that is too large");
  return length;
}

function checkResult(operation: Asn1Node, tag: number): void {
  const [code, , message] = inside(operation, tag);
  const number = Number(readInteger(expect(code, TAG.enumerated)));
  if (number === 0) return;
  const detail = message?.content.toString("utf8").replace(/\0/g, "").slice(0, 500);
  throw new LdapError(number, `${RESULTS[number] ?? "Unknown Error"} (${number})${detail ? `: ${detail}` : ""}`);
}

function readEntry(operation: Asn1Node): LdapEntry {
  const [dn, list] = children(operation);
  const attributes = new Map<string, readonly Buffer[]>();
  for (const attribute of inside(list, TAG.sequence)) {
    const [name, values] = inside(attribute, TAG.sequence);
    // Copies, so that a kept value does not hold on to the whole message.
    attributes.set(expect(name, TAG.octetString).content.toString().toLowerCase(), inside(values, TAG.set).map((value) => Buffer.from(value.content)));
  }
  return { dn: expect(dn, TAG.octetString).content.toString(), attributes };
}

/** The control that asks for one page (RFC 2696). */
function pagedResults(size: number, cookie: Buffer): Buffer {
  return sequence(text(PAGED_RESULTS), octetString(sequence(integer(size), octetString(cookie))));
}

/** The cookie for the next page, or undefined after the last one. */
function readCookie(controls: Asn1Node | undefined): Buffer | undefined {
  if (!controls) return undefined;
  for (const control of children(controls)) {
    const parts = inside(control, TAG.sequence);
    if (parts[0]?.content.toString() !== PAGED_RESULTS) continue;
    const value = readNode(expect(parts.at(-1), TAG.octetString).content)?.node;
    const cookie = Buffer.from(expect(inside(value, TAG.sequence)[1], TAG.octetString).content);
    return cookie.length > 0 ? cookie : undefined;
  }
  return undefined;
}

export function parseLdapUrl(url: string): { host: string; port: number; secure: boolean } {
  const match = /^(ldaps?):\/\/(\[[0-9a-f:.]+\]|[^:/?#[\]\s]*)(?::(\d{1,5}))?(?:[/?#]|$)/i.exec(url);
  if (!match) throw networkError(`invalid LDAP url ${quote(url)}`);
  const secure = match[1]!.toLowerCase() === "ldaps";
  const port = match[3] === undefined ? (secure ? 636 : 389) : Number(match[3]);
  if (port < 1 || port > 65_535) throw networkError(`invalid port in LDAP url ${quote(url)}`);
  return { host: (match[2] ?? "").replace(/^\[|\]$/g, "") || "localhost", port, secure };
}

function tlsOptions(host: string, tls: LdapTls): ConnectionOptions {
  return {
    host, minVersion: tls.minVersion, maxVersion: tls.maxVersion, rejectUnauthorized: !tls.insecure,
    ...(isIP(host) ? {} : { servername: host }),
    ...(tls.ca ? { ca: tls.ca } : {}),
    ...(tls.cert && tls.key ? { cert: tls.cert, key: tls.key } : {}),
  };
}

/** Waits until a socket is ready. */
function opened<T extends Socket>(socket: T, event: string, timeout: number): Promise<T> {
  // Late errors of a socket nobody waits for any more must not end the process.
  socket.on("error", () => undefined);
  return new Promise<T>((resolve, reject) => {
    const failed = (error: Error): void => finish(error);
    const closed = (): void => finish(new Error("the directory closed the connection"));
    const ready = (): void => finish();
    const finish = (error?: Error): void => {
      clearTimeout(timer);
      socket.off(event, ready).off("error", failed).off("close", closed);
      if (!error) return resolve(socket);
      socket.destroy();
      reject(networkError(error.message));
    };
    const timer = setTimeout(() => finish(new Error("connection timed out")), timeout);
    socket.once(event, ready).once("error", failed).once("close", closed);
  });
}
