import assert from "node:assert/strict";
import { constants, createHash, createHmac, generateKeyPairSync, pbkdf2Sync, privateDecrypt, randomBytes } from "node:crypto";
import type { Socket } from "node:net";
import { describe, test } from "node:test";
import { mysqlDriver } from "../src/builtin/logical/database/mysql.ts";
import { Pool, poolLimits, type Poolable } from "../src/builtin/logical/database/pool.ts";
import { postgresDriver } from "../src/builtin/logical/database/postgres.ts";
import { redisDriver } from "../src/builtin/logical/database/redis.ts";
import { listen } from "./database-kit.ts";

/** Reads a socket in pieces of a known size. */
class Reader {
  #data = Buffer.alloc(0);
  #wake: (() => void) | undefined;
  #ended = false;

  constructor(socket: Socket) {
    socket.on("data", (chunk: Buffer) => {
      this.#data = Buffer.concat([this.#data, chunk]);
      this.#wake?.();
    });
    socket.on("close", () => {
      this.#ended = true;
      this.#wake?.();
    });
  }

  async read(length: number): Promise<Buffer> {
    while (this.#data.length < length) {
      if (this.#ended) throw new Error("closed");
      await new Promise<void>((resolve) => { this.#wake = resolve; });
    }
    const out = this.#data.subarray(0, length);
    this.#data = this.#data.subarray(length);
    return out;
  }
}

const quietly = (work: Promise<void>): void => { work.catch(() => undefined); };

// ---- PostgreSQL ----

const pgMessage = (type: string, ...parts: (string | Buffer)[]): Buffer => {
  const body = Buffer.concat(parts.map((part) => typeof part === "string" ? Buffer.from(part) : part));
  const head = Buffer.alloc(5);
  head.write(type);
  head.writeUInt32BE(body.length + 4, 1);
  return Buffer.concat([head, body]);
};
const pgAuth = (kind: number, ...parts: (string | Buffer)[]): Buffer => {
  const code = Buffer.alloc(4);
  code.writeUInt32BE(kind);
  return pgMessage("R", code, ...parts);
};
const pgError = (code: string, text: string): Buffer => pgMessage("E", `SERROR\0C${code}\0M${text}\0\0`);
const hmac = (key: Buffer, text: string): Buffer => createHmac("sha256", key).update(text).digest();

/** Knows one password. With `liar` it lets everybody in without proving that it knows the password. */
async function servePostgres(socket: Socket, password: string, queries: string[], liar = false): Promise<void> {
  const reader = new Reader(socket);
  const packet = async (): Promise<string> => {
    const head = await reader.read(5);
    return (await reader.read(head.readUInt32BE(1) - 4)).toString();
  };
  await reader.read((await reader.read(4)).readUInt32BE(0) - 4);
  socket.write(pgAuth(10, "SCRAM-SHA-256\0\0"));
  const first = /n=[^,]*,r=[^,]+$/.exec(await packet())![0];
  const salt = randomBytes(16);
  const challenge = `r=${/r=(.+)$/.exec(first)![1]}${randomBytes(9).toString("base64")},s=${salt.toString("base64")},i=4096`;
  socket.write(pgAuth(11, challenge));
  const [, bare, proof] = /^(.*),p=(.*)$/.exec(await packet())!;
  const salted = pbkdf2Sync(password, salt, 4096, 32, "sha256");
  const all = `${first},${challenge},${bare}`;
  const key = hmac(salted, "Client Key");
  const signature = hmac(createHash("sha256").update(key).digest(), all);
  const good = Buffer.from(key.map((byte, i) => byte ^ signature[i]!)).toString("base64") === proof;
  if (!good && !liar) {
    socket.end(pgError("28P01", 'password authentication failed for user "ann"'));
    return;
  }
  const signed = liar ? randomBytes(32) : hmac(hmac(salted, "Server Key"), all);
  socket.write(Buffer.concat([pgAuth(12, `v=${signed.toString("base64")}`), pgAuth(0), pgMessage("S", "server_version\x0016\0"), pgMessage("Z", "I")]));
  for (;;) {
    const query = (await packet()).replace(/\0$/, "");
    queries.push(query);
    const failed = query.includes("NONSENSE");
    socket.write(Buffer.concat([failed ? pgError("42601", 'syntax error at or near "NONSENSE"') : pgMessage("C", "OK\0"), pgMessage("Z", failed ? "E" : "I")]));
  }
}

describe("PostgreSQL client", () => {
  const open = (port: number, password: string): ReturnType<typeof postgresDriver.open> => postgresDriver.open({ connection_url: `postgresql://{{username}}:{{password}}@127.0.0.1:${port}/db?sslmode=disable`, username: "ann", password });

  test("logs in, keeps statements in one transaction and rolls back after an error", async () => {
    const queries: string[] = [];
    const { port, close } = await listen((socket) => { quietly(servePostgres(socket, "pä ss", queries)); });
    const database = open(port, "pä ss");
    await database.verify();
    const user = { displayName: "tok'en", roleName: "r", rollback: [], password: "pw", expiration: new Date(0) };
    const name = await database.newUser({ ...user, statements: ["CREATE ROLE \"{{name}}\" PASSWORD '{{password}}'; GRANT x TO \"{{name}}\""] });
    assert.match(name, /^v-[\w-]+-r-[A-Za-z0-9]{20}-\d+$/);
    const made = queries.map((query) => query.trim()).filter((query) => !query.startsWith("--"));
    assert.match(made[0]!, /^BEGIN/i);
    assert.equal(made[1], `CREATE ROLE "${name}" PASSWORD 'pw'`);
    assert.match(made.at(-1)!, /^COMMIT/i);
    queries.length = 0;
    await assert.rejects(database.newUser({ ...user, statements: ["SELECT 1", "NONSENSE", "SELECT 2"] }), /syntax error at or near "NONSENSE" \(SQLSTATE 42601\)/);
    assert.ok(queries.some((query) => /^ROLLBACK/i.test(query.trim())));
    assert.ok(!queries.includes("SELECT 2"));
    database.close();
    await close();
  });

  test("a wrong password, and a server that doesn't know the password", async () => {
    const honest = await listen((socket) => { quietly(servePostgres(socket, "right", [])); });
    await assert.rejects(open(honest.port, "wrong").verify(), (error: Error) => /password authentication failed/.test(error.message) && !error.message.includes("wrong"));
    await honest.close();
    const liar = await listen((socket) => { quietly(servePostgres(socket, "right", [], true)); });
    await assert.rejects(open(liar.port, "right").verify(), /invalid SCRAM signature/);
    await liar.close();
  });
});

// ---- MySQL ----

const keys = generateKeyPairSync("rsa", { modulusLength: 2048 });
const sha256 = (...parts: Uint8Array[]): Buffer => createHash("sha256").update(Buffer.concat(parts)).digest();
const xor = (data: Uint8Array, mask: Uint8Array): Buffer => Buffer.from(data.map((byte, i) => byte ^ mask[i % mask.length]!));

/** Speaks caching_sha2_password. The first login takes the long way, later ones the short one. */
async function serveMysql(socket: Socket, password: string, cache: { filled: boolean; full: number }): Promise<void> {
  const reader = new Reader(socket);
  let sequence = 0;
  const send = (...parts: Uint8Array[]): void => {
    const body = Buffer.concat(parts);
    const head = Buffer.alloc(4);
    head.writeUIntLE(body.length, 0, 3);
    head[3] = sequence++;
    socket.write(Buffer.concat([head, body]));
  };
  const receive = async (): Promise<Buffer> => {
    const head = await reader.read(4);
    sequence = head[3]! + 1;
    return reader.read(head.readUIntLE(0, 3));
  };
  const seed = Buffer.from(randomBytes(20).map((byte) => 33 + (byte % 90)));
  const flags = 0x1 | 0x4 | 0x8 | 0x200 | 0x2000 | 0x8000 | 0x20000 | 0x80000 | 0x200000;
  const [low, high] = [Buffer.alloc(2), Buffer.alloc(2)];
  low.writeUInt16LE(flags & 0xffff);
  high.writeUInt16LE(flags >>> 16);
  send(Buffer.from("\x0a8.0.46\0"), Buffer.alloc(4), seed.subarray(0, 8), Buffer.from([0]), low, Buffer.from([45, 2, 0]), high, Buffer.from([21]), Buffer.alloc(10), seed.subarray(8), Buffer.from("\0caching_sha2_password\0"));
  const denied = (): void => { send(Buffer.from([0xff, 0x15, 0x04]), Buffer.from("#28000Access denied for user 'ann'@'localhost' (using password: YES)")); };
  const ok = Buffer.from([0, 0, 0, 2, 0, 0, 0]);
  const answer = await receive();
  const hashed = sha256(Buffer.from(password));
  const wanted = xor(hashed, sha256(sha256(hashed), seed));
  if (cache.filled && answer.includes(wanted)) send(Buffer.from([1, 3]));
  else {
    cache.full++;
    send(Buffer.from([1, 4]));
    assert.deepEqual([...(await receive())], [2]);
    send(Buffer.from([1]), Buffer.from(keys.publicKey.export({ type: "spki", format: "pem" })));
    const plain = xor(privateDecrypt({ key: keys.privateKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha1" }, await receive()), seed);
    if (plain.toString() !== `${password}\0`) {
      denied();
      return;
    }
    cache.filled = true;
  }
  send(ok);
  for (;;) {
    await receive();
    send(ok);
  }
}

describe("MySQL client", () => {
  test("logs in with caching_sha2_password the long and the short way", async () => {
    const cache = { filled: false, full: 0 };
    const { port, close } = await listen((socket) => { quietly(serveMysql(socket, "pä ss", cache)); });
    const open = (password: string): ReturnType<typeof mysqlDriver.open> => mysqlDriver.open({ connection_url: `{{username}}:{{password}}@tcp(127.0.0.1:${port})/`, username: "ann", password });
    for (const full of [1, 1]) {
      const database = open("pä ss");
      await database.verify();
      database.close();
      assert.equal(cache.full, full);
    }
    await assert.rejects(open("wrong").verify(), /Error 1045 \(28000\): Access denied/);
    await close();
  });
});

// ---- All of them ----

describe("hostile servers", () => {
  test("garbage, huge lengths and silence at the end of a connection are errors, not crashes", async () => {
    const answers = [Buffer.from("HTTP/1.1 400 Bad Request\r\n\r\n"), Buffer.alloc(64, 0xff), Buffer.from("*999999999\r\n"), Buffer.from("$999999999\r\n"), Buffer.from(`${"*1\r\n".repeat(100)}`), Buffer.from([0x52, 0x7f, 0xff, 0xff, 0xff]), Buffer.from([0xff, 0xff, 0xff, 0]), Buffer.alloc(0)];
    for (const answer of answers) {
      const { port, close } = await listen((socket) => { socket.once("data", () => undefined); socket.end(answer); });
      const databases = [
        postgresDriver.open({ connection_url: `postgresql://{{username}}:{{password}}@127.0.0.1:${port}/db?sslmode=disable`, username: "a", password: "b" }),
        mysqlDriver.open({ connection_url: `{{username}}:{{password}}@tcp(127.0.0.1:${port})/`, username: "a", password: "b" }),
        redisDriver.open({ host: "127.0.0.1", port, username: "a", password: "b" }),
      ];
      for (const database of databases) {
        await assert.rejects(database.verify(), Error);
        database.close();
      }
      await close();
    }
  });
});

class FakeConnection implements Poolable {
  usable = true;
  closed = false;
  alive = true;

  async ping(): Promise<void> {
    if (!this.alive) throw new Error("gone");
  }

  hold(): void {}

  close(): void {
    this.closed = true;
  }
}

describe("pool", () => {
  const make = (maxOpen: number, maxIdle = 0, lifetime = 0): { pool: Pool<FakeConnection>; made: FakeConnection[] } => {
    const made: FakeConnection[] = [];
    const pool = new Pool(async () => {
      const connection = new FakeConnection();
      made.push(connection);
      return connection;
    }, poolLimits(maxOpen, maxIdle, lifetime));
    return { pool, made };
  };

  test("no more connections than allowed, and they are used again", async () => {
    const { pool, made } = make(2);
    let [now, most] = [0, 0];
    await Promise.all(Array.from({ length: 20 }, () => pool.use(async () => {
      most = Math.max(most, ++now);
      await new Promise((resolve) => { setTimeout(resolve, 2); });
      now--;
    })));
    assert.equal(most, 2);
    assert.equal(made.length, 2);
  });

  test("dead, broken and old connections are replaced", async () => {
    const { pool, made } = make(1, 0, 40);
    await pool.use(async () => undefined);
    made[0]!.alive = false;
    await pool.use(async (connection) => { connection.usable = false; });
    assert.ok(made[0]!.closed);
    assert.ok(made[1]!.closed);
    await pool.use(async () => undefined);
    await new Promise((resolve) => { setTimeout(resolve, 50); });
    await pool.use(async (connection) => { assert.equal(connection, made[3]); });
  });

  test("closing ends idle connections now and busy ones when their work is done", async () => {
    const { pool, made } = make(1);
    const busy = pool.use(async () => {
      pool.close();
      assert.ok(!made[0]!.closed);
      return "done";
    });
    const waiting = pool.use(async () => "never");
    await assert.rejects(waiting, /database is closed/);
    assert.equal(await busy, "done");
    assert.ok(made[0]!.closed);
    await assert.rejects(pool.use(async () => undefined), /database is closed/);
  });

  test("a failure gives the place back", async () => {
    const { pool } = make(1);
    for (let i = 0; i < 3; i++) await assert.rejects(pool.use(async () => { throw new Error("no"); }), /no/);
    assert.equal(await pool.use(async () => 5), 5);
  });
});
