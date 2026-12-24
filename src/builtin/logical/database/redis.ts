import { isIP } from "node:net";
import type { ConnectionOptions } from "node:tls";
import { errorMessage } from "../../../util/errors.ts";
import { jsonError } from "../../../util/json-problem.ts";
import { base62 } from "../../../util/random.ts";
import { Settings, StatementError, type Database, type Details, type Driver, type NewUser } from "./driver.ts";
import { Pool, poolLimits, type Poolable } from "./pool.ts";
import { checkCertificates } from "./postgres-dsn.ts";
import { plainName } from "./statements.ts";
import { ByteStream, ConnectionError, dial } from "./stream.ts";
import { quote } from "../../../util/quote.ts";

/** Users of Redis 6 and later and of Valkey, made with ACL commands. */

const CONNECT_MS = 15_000;
const ANSWER_MS = 60_000;
const MAX_ITEMS = 100_000;
const MAX_BULK = 16 * 1024 * 1024;
const DEFAULT_RULES = ["~*", "+@read"];

type Reply = string | number | null | Reply[];

export const redisDriver: Driver = {
  open: (details: Details): Database => {
    const settings = new Settings(details);
    const [host, port] = [settings.text("host"), settings.int("port")];
    const [username, password] = [settings.text("username"), settings.text("password")];
    const [tls, insecure, ca] = [settings.bool("tls"), settings.bool("insecure_tls"), settings.text("ca_cert")];
    settings.check();
    if (host === "") throw new Error("host cannot be empty");
    if (port === 0) throw new Error("port cannot be empty");
    if (username === "") throw new Error("username cannot be empty");
    if (password === "") throw new Error("password cannot be empty");
    if (tls && ca === "" && !insecure) throw new Error("ca_cert cannot be empty");
    const connect = async (): Promise<RedisClient> => {
      if (port < 0 || port > 65_535) throw new ConnectionError(`dial tcp: address ${port}: invalid port`);
      const options: ConnectionOptions | undefined = tls ? { ...(ca ? { ca } : {}), rejectUnauthorized: !insecure, ...(isIP(host) ? { host } : { servername: host }) } : undefined;
      if (ca) checkRoot(ca);
      return connectRedis(host, port, username, password, options);
    };
    return new Redis(new Pool(connect, poolLimits(0, 0, 0)));
  },
};

function checkRoot(ca: string): void {
  try {
    checkCertificates(ca);
  } catch {
    throw new Error("failed to parse root certificate");
  }
}

async function connectRedis(host: string, port: number, username: string, password: string, tls: ConnectionOptions | undefined): Promise<RedisClient> {
  const socket = await dial({ host, port }, CONNECT_MS).catch((error: unknown) => {
    throw new LoginError(errorMessage(error));
  });
  const stream = new ByteStream(socket, CONNECT_MS);
  try {
    if (tls) await stream.secureWith(tls);
    const client = new RedisClient(stream);
    await client.command("AUTH", username, password);
    stream.timeout = ANSWER_MS;
    return client;
  } catch (error) {
    stream.destroy();
    throw new LoginError(errorMessage(error));
  }
}

/** There is no connection to run a command on. */
class LoginError extends ConnectionError {}

const noConnection = (what: string) => (error: unknown): never => {
  throw error instanceof LoginError ? new ConnectionError(`${what}: ${error.message}`) : error;
};

class RedisClient implements Poolable {
  readonly #stream: ByteStream;

  constructor(stream: ByteStream) {
    this.#stream = stream;
  }

  get usable(): boolean {
    return !this.#stream.broken;
  }

  hold(busy: boolean): void {
    this.#stream.hold(busy);
  }

  close(): void {
    this.#stream.end();
  }

  /** A refusal for lack of rights is an answer as well. */
  async ping(): Promise<void> {
    await this.command("PING").catch((error: unknown) => {
      if (!(error instanceof StatementError)) throw error;
    });
  }

  /** Sends every word as it is, so nothing in it can become a command of its own. */
  async command(...words: readonly string[]): Promise<Reply> {
    const parts = words.map((word) => {
      const bytes = Buffer.from(word);
      return Buffer.concat([Buffer.from(`$${bytes.length}\r\n`), bytes, Buffer.from("\r\n")]);
    });
    this.#stream.write(Buffer.concat([Buffer.from(`*${words.length}\r\n`), ...parts]));
    const reply = await this.#read(0);
    if (reply instanceof StatementError) throw reply;
    return reply;
  }

  async #read(depth: number): Promise<Reply | StatementError> {
    const line = await this.#stream.readLine();
    const rest = line.slice(1);
    switch (line[0]) {
      case "+": return rest;
      case "-": return new StatementError(`response returned from Conn: ${rest}`);
      case ":": return Number(rest);
      case "$": {
        const length = this.#size(rest, MAX_BULK);
        if (length < 0) return null;
        return (await this.#stream.read(length + 2)).toString("utf8", 0, length);
      }
      case "*": {
        const length = this.#size(rest, MAX_ITEMS);
        if (length < 0) return null;
        if (depth > 8) throw this.#broken();
        const items: Reply[] = [];
        for (let i = 0; i < length; i++) {
          const item = await this.#read(depth + 1);
          items.push(item instanceof StatementError ? item.message : item);
        }
        return items;
      }
      default: throw this.#broken();
    }
  }

  #size(text: string, most: number): number {
    const size = Number(text);
    if (!Number.isInteger(size) || size > most) throw this.#broken();
    return size;
  }

  #broken(): ConnectionError {
    this.#stream.destroy();
    return new ConnectionError("received an answer that is not from a Redis server");
  }
}

class Redis implements Database {
  readonly #pool: Pool<RedisClient>;

  constructor(pool: Pool<RedisClient>) {
    this.#pool = pool;
  }

  async verify(): Promise<void> {
    try {
      await this.#pool.use((client) => client.ping());
    } catch (error) {
      throw new Error(`error verifying connection: ${errorMessage(error)}`);
    }
  }

  async newUser(user: NewUser): Promise<string> {
    const rules = rulesOf(user.statements);
    const part = (text: string): string => plainName(text).replace(/\s/g, "-");
    const name = `V_${part(user.displayName)}_${part(user.roleName)}_${base62(20)}_${Math.floor(Date.now() / 1000)}`.toUpperCase();
    await this.#pool.use((client) => client.command("ACL", "SETUSER", name, "ON", `>${user.password}`, ...rules)).catch(noConnection("failed to get connection"));
    return name;
  }

  /** Users of Redis don't end by themselves, so there is nothing to renew. */
  async renewUser(): Promise<void> {}

  async setPassword(username: string, password: string): Promise<void> {
    await this.#pool.use(async (client) => {
      try {
        // SETUSER would make a new user when there is none.
        if ((await client.command("ACL", "GETUSER", username)) === null) throw new StatementError(`user ${quote(username)} does not exist`);
        await client.command("ACL", "SETUSER", username, "RESETPASS", `>${password}`);
      } catch (error) {
        if (error instanceof StatementError) throw new StatementError(`reset of passwords for user ${username} failed in changeUserPassword: ${error.message}`);
        throw error;
      }
    });
  }

  async deleteUser(username: string): Promise<void> {
    await this.#pool.use((client) => client.command("ACL", "DELUSER", username)).catch(noConnection("failed to make connection"));
  }

  close(): void {
    this.#pool.close();
  }
}

/** The first statement holds a JSON list of ACL rules. */
function rulesOf(statements: readonly string[]): readonly string[] {
  const text = statements[0];
  if (text === undefined) return DEFAULT_RULES;
  let rules: unknown;
  try {
    rules = JSON.parse(text);
  } catch {
    throw new StatementError(`error unmarshalling REDIS rules in the creation statement JSON: ${jsonError(text)}`);
  }
  if (!Array.isArray(rules) || !rules.every((rule) => typeof rule === "string")) throw new StatementError("error unmarshalling REDIS rules in the creation statement JSON: expected a list of strings");
  return rules;
}
