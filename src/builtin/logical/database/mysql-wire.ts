import { constants, createHash, createPublicKey, publicEncrypt } from "node:crypto";
import { StatementError } from "./driver.ts";
import { signWithPassword } from "./ed25519.ts";
import type { MysqlTarget } from "./mysql-dsn.ts";
import type { Poolable } from "./pool.ts";
import { ByteStream, ConnectionError, dial } from "./stream.ts";
import { quote } from "../../../util/quote.ts";

/** The client side of the MySQL protocol, as MySQL 5.7 and 8 and MariaDB speak it. */

const Capability = {
  LongPassword: 0x1, LongFlag: 0x4, ConnectWithDb: 0x8, Protocol41: 0x200, Ssl: 0x800, Transactions: 0x2000, SecureConnection: 0x8000,
  MultiResults: 0x20000, PluginAuth: 0x80000, PluginAuthLenenc: 0x200000,
};

const UTF8MB4 = 45;
const MAX_PACKET = 0xffffff;
const MORE_RESULTS = 0x8;

export class MysqlError extends StatementError {
  override readonly name = "MysqlError";
  readonly code: number;

  constructor(code: number, state: string, text: string) {
    super(`Error ${code}${state ? ` (${state})` : ""}: ${text}`);
    this.code = code;
  }
}

export async function connectMysql(target: MysqlTarget): Promise<MysqlClient> {
  const stream = new ByteStream(await dial(target.address, target.connectTimeout), target.connectTimeout);
  try {
    const client = new MysqlClient(stream);
    await client.login(target);
    stream.timeout = target.answerTimeout;
    for (const statement of target.session) await client.execute(statement);
    return client;
  } catch (error) {
    stream.destroy();
    throw error;
  }
}

interface Greeting {
  readonly capabilities: number;
  readonly seed: Buffer;
  readonly plugin: string;
}

export class MysqlClient implements Poolable {
  readonly #stream: ByteStream;
  #sequence = 0;
  #ready = false;

  constructor(stream: ByteStream) {
    this.#stream = stream;
  }

  get usable(): boolean {
    return this.#ready && !this.#stream.broken;
  }

  hold(busy: boolean): void {
    this.#stream.hold(busy);
  }

  close(): void {
    if (this.#stream.broken) this.#stream.destroy();
    else this.#stream.end(Buffer.from([1, 0, 0, 0, 1]));
  }

  // ---- Packets ----

  async #read(): Promise<Buffer> {
    const parts: Buffer[] = [];
    for (;;) {
      const head = await this.#stream.read(4);
      const length = head.readUIntLE(0, 3);
      if (head[3] !== this.#sequence) {
        this.#stream.destroy();
        throw new ConnectionError("commands out of sync. You can't run this command now");
      }
      this.#sequence = (this.#sequence + 1) & 0xff;
      parts.push(await this.#stream.read(length));
      if (length < MAX_PACKET) return parts.length === 1 ? parts[0]! : Buffer.concat(parts);
      if (parts.length > 4) {
        this.#stream.destroy();
        throw new ConnectionError("the answer of the database is too large");
      }
    }
  }

  #write(body: Uint8Array): void {
    if (body.length >= MAX_PACKET) throw new StatementError("the statement is too large");
    const head = Buffer.alloc(4);
    head.writeUIntLE(body.length, 0, 3);
    head[3] = this.#sequence;
    this.#sequence = (this.#sequence + 1) & 0xff;
    this.#stream.write(Buffer.concat([head, body]));
  }

  // ---- Login ----

  async login(target: MysqlTarget): Promise<void> {
    const greeting = parseGreeting(await this.#read());
    let capabilities = Capability.LongPassword | Capability.LongFlag | Capability.Protocol41 | Capability.Transactions | Capability.SecureConnection | Capability.MultiResults | Capability.PluginAuth | Capability.PluginAuthLenenc;
    capabilities &= greeting.capabilities | Capability.LongPassword;
    if (target.database) capabilities |= Capability.ConnectWithDb;
    if (target.tls) {
      if (greeting.capabilities & Capability.Ssl) {
        capabilities |= Capability.Ssl;
        this.#write(loginHead(capabilities));
        await this.#stream.secureWith(target.tls);
      } else if (!target.tlsOptional) throw new ConnectionError("TLS requested but server does not support TLS");
    }
    let plugin = greeting.plugin || "mysql_native_password";
    let seed = greeting.seed;
    const answer = this.#answer(plugin, seed, target) ?? Buffer.alloc(0);
    this.#write(Buffer.concat([
      loginHead(capabilities), text0(target.user), capabilities & Capability.PluginAuthLenenc ? lengthEncoded(answer) : Buffer.concat([Buffer.from([answer.length]), answer]),
      ...(target.database ? [text0(target.database)] : []), ...(capabilities & Capability.PluginAuth ? [text0(plugin)] : []),
    ]));
    for (;;) {
      const packet = await this.#read();
      if (packet[0] === 0x00) break;
      if (packet[0] === 0xff) throw parseError(packet);
      if (packet[0] === 0xfe) {
        // The account wants another way to log in than the server offered at first.
        const end = packet.indexOf(0, 1);
        if (packet.length === 1 || end < 0) throw new ConnectionError("this authentication plugin is not supported");
        plugin = packet.toString("latin1", 1, end);
        seed = trimSeed(packet.subarray(end + 1));
        const next = this.#answer(plugin, seed, target);
        if (!next) throw new ConnectionError(`the way to log in ${quote(plugin.slice(0, 60))} is not supported`);
        this.#write(next);
      } else if (packet[0] === 0x01) await this.#moreData(plugin, seed, packet.subarray(1), target);
      else throw new ConnectionError("malformed packet");
    }
    this.#ready = true;
  }

  /** The first answer of a login method, or undefined when we don't know it. */
  #answer(plugin: string, seed: Buffer, target: MysqlTarget): Buffer | undefined {
    const password = Buffer.from(target.password);
    switch (plugin) {
      case "mysql_native_password":
        if (!target.allowNative) throw new ConnectionError("this user requires mysql native password authentication");
        return password.length === 0 ? Buffer.alloc(0) : scramble("sha1", password, seed.subarray(0, 20));
      case "caching_sha2_password": return password.length === 0 ? Buffer.alloc(0) : scramble("sha256", password, seed.subarray(0, 20));
      case "client_ed25519": return signWithPassword(password, seed.subarray(0, 32));
      case "sha256_password":
        if (password.length === 0) return Buffer.from([0]);
        return this.#stream.secure ? text0(target.password) : Buffer.from([1]);
      case "mysql_clear_password":
        if (!target.allowCleartext) throw new ConnectionError("this user requires clear text authentication. If you still want to use it, please add 'allowCleartextPasswords=1' to your DSN");
        return text0(target.password);
      default: return undefined;
    }
  }

  async #moreData(plugin: string, seed: Buffer, data: Buffer, target: MysqlTarget): Promise<void> {
    if (plugin === "caching_sha2_password") {
      if (data[0] === 3) return;
      if (data[0] !== 4) throw new ConnectionError("malformed packet");
      if (this.#stream.secure || "path" in target.address) return this.#write(text0(target.password));
      // Without TLS the password travels under the RSA key of the server.
      this.#write(Buffer.from([2]));
      const answer = await this.#read();
      if (answer[0] === 0xff) throw parseError(answer);
      this.#write(encryptPassword(target.password, seed, answer.subarray(1)));
      return;
    }
    if (plugin === "sha256_password") return this.#write(encryptPassword(target.password, seed, data));
    throw new ConnectionError("malformed packet");
  }

  // ---- Commands ----

  async ping(): Promise<void> {
    this.#sequence = 0;
    this.#write(Buffer.from([0x0e]));
    const packet = await this.#read();
    if (packet[0] === 0xff) throw parseError(packet);
  }

  /** Runs a statement and drops the rows. */
  async execute(sql: string): Promise<void> {
    if (!this.usable) throw new ConnectionError("invalid connection");
    this.#ready = false;
    this.#sequence = 0;
    this.#write(Buffer.concat([Buffer.from([3]), Buffer.from(sql)]));
    let problem: MysqlError | undefined;
    for (let more = true; more;) {
      const packet = await this.#read();
      if (packet[0] === 0xff) {
        problem = parseError(packet);
        break;
      }
      if (packet[0] === 0x00) more = (okStatus(packet) & MORE_RESULTS) !== 0;
      else if (packet[0] === 0xfb) this.#write(Buffer.alloc(0)); // LOAD DATA LOCAL: we never send files.
      else more = await this.#skipRows();
    }
    this.#ready = true;
    if (problem) throw problem;
  }

  /** Reads past columns and rows. Tells whether another result follows. */
  async #skipRows(): Promise<boolean> {
    for (let ends = 0; ;) {
      const packet = await this.#read();
      if (packet[0] === 0xff) {
        this.#ready = true;
        throw parseError(packet);
      }
      if (packet[0] === 0xfe && packet.length < 9 && ++ends === 2) return ((packet.length >= 5 ? packet.readUInt16LE(3) : 0) & MORE_RESULTS) !== 0;
    }
  }

  async transaction(work: () => Promise<void>): Promise<void> {
    await this.execute("START TRANSACTION");
    try {
      await work();
    } catch (error) {
      if (!this.#stream.broken) await this.execute("ROLLBACK").catch(() => this.#stream.destroy());
      throw error;
    }
    await this.execute("COMMIT");
  }
}

const text0 = (text: string): Buffer => {
  if (text.includes("\0")) throw new StatementError("text for MySQL must not hold a zero byte");
  return Buffer.from(`${text}\0`);
};

function lengthEncoded(data: Buffer): Buffer {
  if (data.length < 251) return Buffer.concat([Buffer.from([data.length]), data]);
  const head = Buffer.alloc(3);
  head[0] = 0xfc;
  head.writeUInt16LE(data.length, 1);
  return Buffer.concat([head, data]);
}

function loginHead(capabilities: number): Buffer {
  const out = Buffer.alloc(32);
  out.writeUInt32LE(capabilities >>> 0, 0);
  out.writeUInt32LE(MAX_PACKET, 4);
  out[8] = UTF8MB4;
  return out;
}

/** The seed is followed by a zero byte. */
const trimSeed = (seed: Buffer): Buffer => seed.at(-1) === 0 ? seed.subarray(0, -1) : seed;

function parseGreeting(packet: Buffer): Greeting {
  if (packet[0] === 0xff) throw parseError(packet);
  if (packet[0] !== 10) throw new ConnectionError(`unsupported protocol version ${packet[0]}. Version 10 or higher is required`);
  const version = packet.indexOf(0, 1);
  if (version < 0 || packet.length < version + 16) throw new ConnectionError("malformed packet");
  let at = version + 5;
  const first = packet.subarray(at, at + 8);
  at += 9;
  let capabilities = packet.readUInt16LE(at);
  at += 2;
  if (packet.length < at + 16) return { capabilities, seed: first, plugin: "" };
  capabilities = (capabilities | (packet.readUInt16LE(at + 3) << 16)) >>> 0;
  if (!(capabilities & Capability.Protocol41)) throw new ConnectionError("the server is too old");
  const length = packet[at + 5]!;
  at += 16;
  const second = packet.subarray(at, at + Math.max(13, length - 8));
  at += second.length;
  const end = packet.indexOf(0, at);
  return { capabilities, seed: Buffer.concat([first, trimSeed(second)]), plugin: packet.toString("latin1", at, end < 0 ? undefined : end) };
}

function parseError(packet: Buffer): MysqlError {
  const code = packet.length >= 3 ? packet.readUInt16LE(1) : 0;
  const state = packet[3] === 0x23 ? packet.toString("latin1", 4, 9) : "";
  return new MysqlError(code, state, packet.toString("utf8", state ? 9 : 3));
}

/** Status flags of an OK packet, which come after two numbers of variable length. */
function okStatus(packet: Buffer): number {
  let at = 1;
  for (let i = 0; i < 2; i++) at += packet[at]! < 251 ? 1 : packet[at] === 0xfc ? 3 : packet[at] === 0xfd ? 4 : 9;
  return packet.length >= at + 2 ? packet.readUInt16LE(at) : 0;
}

/** hash(password) XOR hash(seed with hash(hash(password))). The two methods mix the seed in at different ends. */
function scramble(algorithm: "sha1" | "sha256", password: Buffer, seed: Buffer): Buffer {
  const hash = (...parts: Buffer[]): Buffer => parts.reduce((h, part) => h.update(part), createHash(algorithm)).digest();
  const once = hash(password);
  const twice = hash(once);
  const mask = algorithm === "sha1" ? hash(seed, twice) : hash(twice, seed);
  return Buffer.from(once.map((byte, i) => byte ^ mask[i]!));
}

function encryptPassword(password: string, seed: Buffer, pem: Buffer): Buffer {
  const text = text0(password);
  const mixed = Buffer.from(text.map((byte, i) => byte ^ seed[i % seed.length]!));
  let key;
  try {
    key = createPublicKey(pem.toString("latin1"));
  } catch {
    throw new ConnectionError("no pem data found in the server's public key");
  }
  return publicEncrypt({ key, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha1" }, mixed);
}
