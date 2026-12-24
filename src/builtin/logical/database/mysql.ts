import { errorMessage } from "../../../util/errors.ts";
import { Settings, StatementError, UsernameMaker, type Database, type Details, type Driver, type NewUser } from "./driver.ts";
import { checkMysqlTls, parseMysqlDsn } from "./mysql-dsn.ts";
import { MysqlError, connectMysql, type MysqlClient } from "./mysql-wire.ts";
import { Pool, poolLimits } from "./pool.ts";
import { expirationText, fill, parseStatements, splitSql, type Dialect } from "./statements.ts";
import { quote } from "../../../util/quote.ts";

const DIALECT: Dialect = { dollarQuotes: false, backslashes: true, mysql: true };
const USERNAMES = '{{ printf "v-%s-%s-%s-%s" (.DisplayName | truncate 10) (.RoleName | truncate 10) (random 20) (unix_time) | truncate 32 }}';
/** Servers before MySQL 5.7 allow 16 characters. */
const SHORT_USERNAMES = '{{ printf "v-%s-%s" (.RoleName | truncate 4) (random 20) | truncate 16 }}';
const DEFAULT_ROTATE = ["ALTER USER '{{name}}'@'%' IDENTIFIED BY '{{password}}'"];
const DEFAULT_REVOKE = ["REVOKE ALL PRIVILEGES, GRANT OPTION FROM '{{name}}'@'%'", "DROP USER '{{name}}'@'%'"];

const parse = (statements: readonly string[]): string[] => parseStatements(statements, (sql) => splitSql(sql, DIALECT));
const literal = (text: string): string => text.replaceAll("\\", "\\\\").replaceAll("'", "''");

export const mysqlDriver = driver(USERNAMES);
export const mysqlLegacyDriver = driver(SHORT_USERNAMES);

function driver(standardNames: string): Driver {
  return {
    open: (details: Details): Database => {
      const settings = new Settings(details);
      const url = settings.text("connection_url");
      const credentials = { username: settings.text("username"), password: settings.text("password") };
      const limits = { open: settings.int("max_open_connections"), idle: settings.int("max_idle_connections") };
      const files = { ca: settings.text("tls_ca"), certificateKey: settings.text("tls_certificate_key"), serverName: settings.text("tls_server_name"), skipVerify: settings.bool("tls_skip_verify") };
      const template = settings.text("username_template");
      const authType = settings.text("auth_type");
      settings.bool("disable_escaping");
      settings.check();
      if (url === "") throw new Error("connection_url cannot be empty");
      if (authType !== "") throw new Error(`invalid auth_type ${quote(authType)} provided`);
      const pool = poolLimits(limits.open, limits.idle, settings.duration("max_connection_lifetime"));
      checkMysqlTls(files);
      const usernames = new UsernameMaker(template, standardNames);
      return new Mysql(new Pool(async () => connectMysql(parseMysqlDsn(url, credentials, files)), pool), () => parseMysqlDsn(url, credentials, files), usernames);
    },
  };
}

class Mysql implements Database {
  readonly #pool: Pool<MysqlClient>;
  readonly #checkUrl: () => unknown;
  readonly #usernames: UsernameMaker;

  constructor(pool: Pool<MysqlClient>, checkUrl: () => unknown, usernames: UsernameMaker) {
    this.#pool = pool;
    this.#checkUrl = checkUrl;
    this.#usernames = usernames;
  }

  async verify(): Promise<void> {
    try {
      this.#checkUrl();
    } catch (error) {
      throw new Error(`error verifying - connection: ${errorMessage(error)}`);
    }
    try {
      await this.#pool.use((client) => client.ping());
    } catch (error) {
      throw new Error(`error verifying - ping: ${errorMessage(error)}`);
    }
  }

  #run(statements: readonly string[], values: Readonly<Record<string, string>>): Promise<void> {
    return this.#pool.use((client) => client.transaction(async () => {
      for (const statement of statements) await client.execute(fill(statement, values));
    }));
  }

  async newUser(user: NewUser): Promise<string> {
    if (user.statements.length === 0) throw new StatementError("empty creation statements");
    const name = this.#usernames.make(user.displayName, user.roleName);
    const values = { name, username: name, password: user.password, expiration: expirationText(user.expiration) };
    try {
      await this.#run(parse(user.statements), values);
    } catch (error) {
      // CREATE USER can't be rolled back, so a user may be left over when a later statement failed.
      if (error instanceof StatementError) await this.#undo(name, parse(user.rollback));
      throw error;
    }
    return name;
  }

  async #undo(name: string, statements: readonly string[]): Promise<void> {
    const values = { name, username: name };
    await this.#run(statements.length > 0 ? statements : ["DROP USER IF EXISTS '{{name}}'@'%'"], values).catch(() => undefined);
  }

  /** Users of MySQL don't end by themselves, so there is nothing to renew. */
  async renewUser(): Promise<void> {}

  async setPassword(username: string, password: string, statements: readonly string[]): Promise<void> {
    const own = parse(statements);
    if (own.length > 0) await this.#run(own, { name: username, username, password }).catch(changeFailed);
    else await this.#run(DEFAULT_ROTATE, { name: literal(username), password: literal(password) }).catch(changeFailed);
  }

  async deleteUser(username: string, statements: readonly string[]): Promise<void> {
    const own = parse(statements);
    if (own.length > 0) return this.#run(own, { name: username, username });
    const values = { name: literal(username) };
    await this.#pool.use(async (client) => {
      const [revoke, drop] = DEFAULT_REVOKE.map((statement) => fill(statement, values)) as [string, string];
      // The server says that nothing can be revoked when the user is gone. Then dropping fails as well, and that is fine.
      const gone = await client.execute(revoke).then(() => false, missing);
      await client.execute(drop).catch((error: unknown) => {
        if (!gone || !missing(error)) throw error;
      });
    });
  }

  close(): void {
    this.#pool.close();
  }
}

/** Codes for "no such user": can't revoke, no such grant, no matching user, operation on a user failed. */
const NO_USER = new Set([1269, 1141, 1133, 1396]);

function missing(error: unknown): boolean {
  if (error instanceof MysqlError && NO_USER.has(error.code)) return true;
  throw error;
}

function changeFailed(error: unknown): never {
  if (error instanceof StatementError) throw new StatementError(`failed to change password: ${error.message}`);
  throw error;
}
