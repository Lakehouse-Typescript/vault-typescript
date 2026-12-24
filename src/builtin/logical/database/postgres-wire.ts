import { createHash, createHmac, pbkdf2, randomBytes } from "node:crypto";
import { isIP } from "node:net";
import type { ConnectionOptions } from "node:tls";
import { promisify } from "node:util";
import { errorMessage } from "../../../util/errors.ts";
import { safeEqual } from "../../../util/random.ts";
import { StatementError } from "./driver.ts";
import type { PostgresHost, PostgresTarget } from "./postgres-dsn.ts";
import type { Poolable } from "./pool.ts";
import { ByteStream, ConnectionError, dial } from "./stream.ts";

/** The frontend side of the PostgreSQL protocol, version 3.0. */

const PROTOCOL = 196_608;
const SSL_REQUEST = 80_877_103;
/** Longest wait for any answer. */
const ANSWER_MS = 60_000;
const MAX_MESSAGE = 16 * 1024 * 1024;
const MAX_ROWS = 100_000;
/** Work a server may ask for in SCRAM. Real ones use 4096 to a few hundred thousand rounds. */
const MAX_ROUNDS = 2_000_000;

const derive = promisify(pbkdf2);

export class PostgresError extends StatementError {
  override readonly name = "PostgresError";
  readonly code: string;

  constructor(severity: string, text: string, code: string) {
    super(`${severity}: ${text} (SQLSTATE ${code})`);
    this.code = code;
  }
}

const cString = (text: string): Buffer => {
  if (text.includes("\0")) throw new StatementError("text for PostgreSQL must not hold a zero byte");
  return Buffer.from(`${text}\0`);
};

function message(type: string, ...parts: Uint8Array[]): Buffer {
  const body = Buffer.concat(parts);
  const head = Buffer.alloc(type.length + 4);
  head.write(type, "latin1");
  head.writeUInt32BE(body.length + 4, type.length);
  return Buffer.concat([head, body]);
}

const int16 = (value: number): Buffer => {
  const out = Buffer.alloc(2);
  out.writeUInt16BE(value);
  return out;
};

const int32 = (value: number): Buffer => {
  const out = Buffer.alloc(4);
  out.writeInt32BE(value);
  return out;
};

/** The step at which a login failed, in the words of the usual client library. */
class LoginError extends ConnectionError {
  readonly code: string;

  constructor(stage: string, error: unknown) {
    super(`${stage}: ${error instanceof PostgresError ? error.message : errorMessage(error)}`);
    this.code = error instanceof PostgresError ? error.code : "";
  }
}

/** Problems that no other host or TLS mode can solve: wrong password, no such database, no right to connect. */
const FINAL_CODES = new Set(["28P01", "3D000", "42501"]);

/** Connects to the first host that lets us in. */
export async function connectPostgres(target: PostgresTarget): Promise<PostgresClient> {
  const problems: string[] = [];
  const attributes = target.sessionAttributes === "prefer-standby" ? (["standby", "any"] as const) : [target.sessionAttributes];
  for (const wanted of attributes) {
    for (const host of target.hosts) {
      for (const tls of target.tls) {
        try {
          return await login(target, host, tls, wanted);
        } catch (error) {
          problems.push(`${host.name} (${"path" in host.address ? host.address.path : isIP(host.address.host) ? host.address.host : await lookupText(host.address.host)}): ${errorMessage(error)}`);
          if (error instanceof LoginError && FINAL_CODES.has(error.code)) throw failed(target, problems);
        }
      }
    }
  }
  throw failed(target, problems);
}

async function lookupText(host: string): Promise<string> {
  const { lookup } = await import("node:dns/promises");
  return lookup(host).then((found) => found.address, () => host);
}

function failed(target: PostgresTarget, problems: readonly string[]): ConnectionError {
  const list = problems.length === 1 ? ` ${problems[0]}` : problems.map((problem) => `\n\t${problem}`).join("");
  return new ConnectionError(`failed to connect to \`user=${target.user} database=${target.database}\`:${list}`);
}

async function login(target: PostgresTarget, host: PostgresHost, tls: ConnectionOptions | undefined, wanted: string): Promise<PostgresClient> {
  let stream: ByteStream;
  try {
    stream = new ByteStream(await dial(host.address, target.connectTimeout), target.connectTimeout);
  } catch (error) {
    throw new LoginError("dial error", error);
  }
  try {
    if (tls && !("path" in host.address)) await startTls(stream, tls, host.address.host);
    const client = new PostgresClient(stream);
    await client.start(target);
    if (wanted !== "any" && !(await fits(client, wanted))) throw new LoginError("server error", new Error(`the server is not ${wanted}`));
    stream.timeout = ANSWER_MS;
    return client;
  } catch (error) {
    stream.destroy();
    throw error;
  }
}

async function startTls(stream: ByteStream, options: ConnectionOptions, host: string): Promise<void> {
  stream.write(message("", int32(SSL_REQUEST)));
  const answer = (await stream.read(1)).toString("latin1");
  if (answer !== "S") throw new LoginError("tls error", new Error("server refused TLS connection"));
  await stream.secureWith({ ...options, ALPNProtocols: ["postgresql"], ...(isIP(host) ? { host } : { servername: host }) });
}

async function fits(client: PostgresClient, wanted: string): Promise<boolean> {
  if (wanted === "read-write" || wanted === "read-only") return ((await client.query("SHOW transaction_read_only"))[0]?.[0] === "on") === (wanted === "read-only");
  return ((await client.query("SELECT pg_is_in_recovery()"))[0]?.[0] === "t") === (wanted === "standby");
}

export class PostgresClient implements Poolable {
  readonly #stream: ByteStream;
  #ready = false;
  /** "I" idle, "T" in a transaction, "E" in a failed one. */
  #status = "I";

  constructor(stream: ByteStream) {
    this.#stream = stream;
  }

  get usable(): boolean {
    return this.#ready && this.#status === "I" && !this.#stream.broken;
  }

  hold(busy: boolean): void {
    this.#stream.hold(busy);
  }

  close(): void {
    if (this.#stream.broken) this.#stream.destroy();
    else this.#stream.end(message("X"));
  }

  async #read(): Promise<{ type: string; body: Buffer }> {
    for (;;) {
      const head = await this.#stream.read(5);
      const length = head.readUInt32BE(1) - 4;
      if (length < 0 || length > MAX_MESSAGE) {
        this.#stream.destroy();
        throw new ConnectionError("received an invalid message from the server");
      }
      const type = String.fromCharCode(head[0]!);
      const body = await this.#stream.read(length);
      // Notices, changed parameters and notifications may come at any time.
      if (type !== "N" && type !== "S" && type !== "A") return { type, body };
    }
  }

  async start(target: PostgresTarget): Promise<void> {
    const options: Record<string, string> = { user: target.user, database: target.database, client_encoding: "UTF8", ...target.options };
    this.#stream.write(message("", int32(PROTOCOL), ...Object.entries(options).flatMap(([key, value]) => [cString(key), cString(value)]), Buffer.from([0])));
    let scram: Scram | undefined;
    for (;;) {
      const { type, body } = await this.#read();
      if (type === "E") throw new LoginError(scram && !scram.done ? "failed SASL auth" : "server error", parseError(body));
      if (type === "Z") {
        this.#ready = true;
        return;
      }
      if (type === "K" || type === "v") continue;
      if (type !== "R") throw new LoginError("server error", new Error("unexpected message during the login"));
      const kind = body.readUInt32BE(0);
      if (kind === 0) {
        if (scram && !scram.done) throw new LoginError("failed SASL auth", new Error("the server did not prove that it knows the password"));
      } else if (kind === 3) this.#stream.write(message("p", cString(target.password)));
      else if (kind === 5) this.#stream.write(message("p", cString(md5Answer(target.user, target.password, body.subarray(4, 8)))));
      else if (kind === 10) {
        scram = new Scram(target.password);
        if (!body.subarray(4).toString("latin1").split("\0").includes("SCRAM-SHA-256")) throw new LoginError("failed SASL auth", new Error("server does not support SCRAM-SHA-256"));
        const first = Buffer.from(scram.first());
        this.#stream.write(message("p", cString("SCRAM-SHA-256"), int32(first.length), first));
      } else if (kind === 11 && scram) this.#stream.write(message("p", Buffer.from(await scram.answer(body.subarray(4).toString()))));
      else if (kind === 12 && scram) scram.finish(body.subarray(4).toString());
      else throw new LoginError("server error", new Error(`the server asks for an unsupported way to log in (${kind})`));
    }
  }

  ping(): Promise<void> {
    return this.execute("-- ping");
  }

  /** Runs SQL text and drops the rows. */
  async execute(sql: string): Promise<void> {
    this.#stream.write(message("Q", cString(sql)));
    await this.#collect(false);
  }

  /** Runs one statement with values for $1, $2, … and returns the rows as text. */
  async query(sql: string, values: readonly string[] = []): Promise<(string | null)[][]> {
    const texts = values.map((value) => Buffer.from(value));
    this.#stream.write(Buffer.concat([
      message("P", cString(""), cString(sql), int16(0)),
      message("B", cString(""), cString(""), int16(0), int16(texts.length), ...texts.flatMap((text) => [int32(text.length), text]), int16(0)),
      message("E", cString(""), int32(0)),
      message("S"),
    ]));
    return this.#collect(true);
  }

  /** Runs work in a transaction. */
  async transaction(work: () => Promise<void>): Promise<void> {
    await this.execute("BEGIN");
    try {
      await work();
    } catch (error) {
      if (!this.#stream.broken) await this.execute("ROLLBACK").catch(() => this.#stream.destroy());
      throw error;
    }
    await this.execute("COMMIT");
  }

  /** Reads answers up to the point where the server is ready for the next statement. */
  async #collect(keep: boolean): Promise<(string | null)[][]> {
    const rows: (string | null)[][] = [];
    let problem: PostgresError | undefined;
    for (;;) {
      const { type, body } = await this.#read();
      if (type === "Z") {
        this.#status = String.fromCharCode(body[0]!);
        if (problem) throw problem;
        return rows;
      }
      if (type === "E") problem ??= parseError(body);
      else if (type === "D" && keep) {
        if (rows.length >= MAX_ROWS) throw this.#tooMuch();
        rows.push(parseRow(body));
      } else if (type === "G" || type === "W") this.#stream.write(message("f", cString("COPY needs data that is not there")));
    }
  }

  #tooMuch(): ConnectionError {
    this.#stream.destroy();
    return new ConnectionError("the answer of the database is too large");
  }
}

function parseRow(body: Buffer): (string | null)[] {
  let at = 2;
  return Array.from({ length: body.readUInt16BE(0) }, () => {
    const length = body.readInt32BE(at);
    at += 4;
    if (length < 0) return null;
    at += length;
    return body.toString("utf8", at - length, at);
  });
}

function parseError(body: Buffer): PostgresError {
  const fields: Record<string, string> = {};
  for (const part of body.toString("utf8").split("\0")) if (part) fields[part[0]!] = part.slice(1);
  return new PostgresError(fields["S"] ?? "ERROR", fields["M"] ?? "unknown error", fields["C"] ?? "XX000");
}

const md5 = (...parts: (string | Uint8Array)[]): string => parts.reduce((hash, part) => hash.update(part), createHash("md5")).digest("hex");

function md5Answer(user: string, password: string, salt: Uint8Array): string {
  return `md5${md5(md5(password, user), salt)}`;
}

const hmac = (key: Uint8Array, text: string): Buffer => createHmac("sha256", key).update(text).digest();
const sha256 = (data: Uint8Array): Buffer => createHash("sha256").update(data).digest();

/** RFC 4013 leaves plain text alone. What it forbids, PostgreSQL uses as it is. */
function prepared(password: string): string {
  const mapped = password.replace(/[\u00a0\u1680\u2000-\u200b\u202f\u205f\u3000]/g, " ").replace(/[\u00ad\u034f\u1806\u180b-\u180d\u200c\u200d\u2060\ufe00-\ufe0f\ufeff]/g, "").normalize("NFKC");
  return mapped === "" || /[\u0000-\u001f\u007f-\u009f\ue000-\uf8ff\ufff9-\uffff]/.test(mapped) ? password : mapped;
}

/** The client side of SCRAM-SHA-256 (RFC 5802 and 7677). */
class Scram {
  readonly #password: string;
  readonly #nonce = randomBytes(18).toString("base64");
  #serverSignature: Buffer | undefined;
  done = false;

  constructor(password: string) {
    this.#password = password;
  }

  #bare(): string {
    return `n=,r=${this.#nonce}`;
  }

  first(): string {
    return `n,,${this.#bare()}`;
  }

  async answer(serverFirst: string): Promise<string> {
    const match = /^r=([^,]+),s=([^,]+),i=(\d{1,9})(?:,|$)/.exec(serverFirst);
    if (!match || !match[1]!.startsWith(this.#nonce) || match[1]!.length === this.#nonce.length) throw new LoginError("failed SASL auth", new Error("invalid SCRAM message from the server"));
    const rounds = Number(match[3]);
    if (rounds < 1 || rounds > MAX_ROUNDS) throw new LoginError("failed SASL auth", new Error("unreasonable number of SCRAM rounds"));
    const salted = await derive(prepared(this.#password), Buffer.from(match[2]!, "base64"), rounds, 32, "sha256");
    const clientKey = hmac(salted, "Client Key");
    const final = `c=${Buffer.from("n,,").toString("base64")},r=${match[1]}`;
    const text = `${this.#bare()},${serverFirst},${final}`;
    const signature = hmac(sha256(clientKey), text);
    const proof = Buffer.from(clientKey.map((byte, i) => byte ^ signature[i]!));
    this.#serverSignature = hmac(hmac(salted, "Server Key"), text);
    return `${final},p=${proof.toString("base64")}`;
  }

  finish(serverFinal: string): void {
    const match = /^v=([^,]+)/.exec(serverFinal);
    if (!match || !this.#serverSignature || !safeEqual(Buffer.from(match[1]!, "base64"), this.#serverSignature)) throw new LoginError("failed SASL auth", new Error("invalid SCRAM signature of the server"));
    this.done = true;
  }
}

/** A password in the form PostgreSQL stores it, so that the server never sees the plain one. */
export async function scramVerifier(password: string): Promise<string> {
  const rounds = 4096;
  const salt = randomBytes(16);
  const salted = await derive(prepared(password), salt, rounds, 32, "sha256");
  return `SCRAM-SHA-256$${rounds}:${salt.toString("base64")}$${sha256(hmac(salted, "Client Key")).toString("base64")}:${hmac(salted, "Server Key").toString("base64")}`;
}
