import { errorMessage } from "../../../util/errors.ts";
import { Settings, StatementError, UsernameMaker, type Database, type Details, type Driver, type NewUser } from "./driver.ts";
import { Pool, poolLimits } from "./pool.ts";
import { parsePostgresUrl } from "./postgres-dsn.ts";
import { connectPostgres, scramVerifier, type PostgresClient } from "./postgres-wire.ts";
import { expirationText, fill, parseStatements, splitSql, type Dialect } from "./statements.ts";
import { ConnectionError } from "./stream.ts";
import { quote } from "../../../util/quote.ts";

const DIALECT: Dialect = { dollarQuotes: true, backslashes: false, mysql: false };
const USERNAMES = '{{ printf "v-%s-%s-%s-%s" (.DisplayName | truncate 8) (.RoleName | truncate 8) (random 20) (unix_time) | truncate 63 }}';
const DEFAULT_RENEW = `ALTER ROLE "{{name}}" VALID UNTIL '{{expiration}}'`;
const DEFAULT_ROTATE = `ALTER ROLE "{{name}}" WITH PASSWORD '{{password}}'`;

const parse = (statements: readonly string[]): string[] => parseStatements(statements, (sql) => splitSql(sql, DIALECT));
const identifier = (name: string): string => `"${name.replaceAll('"', '""')}"`;
const literal = (text: string): string => text.replaceAll("'", "''");

export const postgresDriver: Driver = {
  open: (details: Details): Database => {
    const settings = new Settings(details);
    const url = settings.text("connection_url");
    const username = settings.text("username");
    const password = settings.text("password");
    const selfManaged = settings.bool("self_managed");
    const raw = settings.bool("disable_escaping");
    const limits = { open: settings.int("max_open_connections"), idle: settings.int("max_idle_connections") };
    const files = { ca: settings.text("tls_ca"), certificate: settings.text("tls_certificate"), privateKey: settings.text("private_key") };
    const authentication = settings.text("password_authentication");
    const template = settings.text("username_template");
    const authType = settings.text("auth_type");
    settings.check();
    if (url === "") throw new Error("connection_url cannot be empty");
    if (/\{\{(?:username|password)\}\}/.test(url) && username === "" && password === "" && !selfManaged) throw new Error("must either provide username/password or set self-managed to 'true'");
    if (selfManaged) throw new Error(username !== "" || password !== "" ? "cannot use both self-managed and vault-managed workflows" : "self-managed connections are not supported");
    if (authType !== "") throw new Error(`invalid auth_type ${quote(authType)} provided`);
    const pool = poolLimits(limits.open, limits.idle, settings.duration("max_connection_lifetime"));
    if (!["", "password", "scram-sha-256"].includes(authentication)) throw new Error(`'${authentication}' is not a valid password authentication type`);
    const usernames = new UsernameMaker(template, USERNAMES);
    if (files.ca || files.certificate || files.privateKey) parsePostgresUrl("host=x sslmode=verify-full", { username, password }, false, files);
    return new Postgres(new Pool(async () => connectPostgres(parsePostgresUrl(url, { username, password }, raw, files)), pool), usernames, authentication === "scram-sha-256");
  },
};

class Postgres implements Database {
  readonly #pool: Pool<PostgresClient>;
  readonly #usernames: UsernameMaker;
  readonly #scram: boolean;

  constructor(pool: Pool<PostgresClient>, usernames: UsernameMaker, scram: boolean) {
    this.#pool = pool;
    this.#usernames = usernames;
    this.#scram = scram;
  }

  async verify(): Promise<void> {
    try {
      await this.#pool.use((client) => client.ping());
    } catch (error) {
      throw new Error(`error verifying connection: ping failed: ${errorMessage(error)}`);
    }
  }

  #passwordText(password: string): Promise<string> | string {
    return this.#scram ? scramVerifier(password) : password;
  }

  #run(statements: readonly string[], values: Readonly<Record<string, string>>): Promise<void> {
    return this.#pool.use((client) => client.transaction(async () => {
      for (const statement of statements) await client.execute(fill(statement, values));
    }));
  }

  async newUser(user: NewUser): Promise<string> {
    if (user.statements.length === 0) throw new StatementError("empty creation statements");
    const name = this.#usernames.make(user.displayName, user.roleName);
    const values = { name, username: name, password: await this.#passwordText(user.password), expiration: expirationText(user.expiration) };
    await this.#run(parse(user.statements), values).catch(startFailed("unable to start transaction")).catch(queryFailed);
    return name;
  }

  async renewUser(username: string, statements: readonly string[], expiration: Date): Promise<void> {
    const own = parse(statements);
    const values = { name: username, username, expiration: expirationText(expiration) };
    await (own.length > 0 ? this.#run(own, values) : this.#run([DEFAULT_RENEW], { ...values, name: username.replaceAll('"', '""') }));
  }

  async setPassword(username: string, password: string, statements: readonly string[]): Promise<void> {
    const own = parse(statements);
    const text = await this.#passwordText(password);
    const done = own.length > 0 ? this.#run(own, { name: username, username, password: text }) : this.#run([DEFAULT_ROTATE], { name: username.replaceAll('"', '""'), password: literal(text) });
    await done.catch(startFailed("user does not appear to exist")).catch(queryFailed);
  }

  async deleteUser(username: string, statements: readonly string[]): Promise<void> {
    const own = parse(statements);
    if (own.length > 0) await this.#run(own, { name: username, username });
    else await this.#pool.use((client) => dropRole(client, username));
  }

  close(): void {
    this.#pool.close();
  }
}

/** Says what could not begin when there was no connection. */
const startFailed = (what: string) => (error: unknown): never => {
  if (error instanceof ConnectionError && error.message.startsWith("failed to connect")) throw new ConnectionError(`${what}: ${error.message}`);
  throw error;
};

function queryFailed(error: unknown): never {
  if (error instanceof StatementError) throw new StatementError(`failed to execute query: ${error.message}`);
  throw error;
}

/** Schemas in which a role was given rights to the schema itself or to something in it. */
const SCHEMAS = `SELECT DISTINCT g.nspname FROM (
  SELECT n.nspname, a.grantee FROM pg_namespace n, aclexplode(n.nspacl) a
  UNION ALL SELECT n.nspname, a.grantee FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace, aclexplode(c.relacl) a
  UNION ALL SELECT n.nspname, a.grantee FROM pg_attribute t JOIN pg_class c ON c.oid = t.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace, aclexplode(t.attacl) a
  UNION ALL SELECT n.nspname, a.grantee FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace, aclexplode(p.proacl) a
) g JOIN pg_roles r ON r.oid = g.grantee WHERE r.rolname = $1`;

/** Takes away the usual rights of a role, which would keep it from being dropped, and drops it. */
async function dropRole(client: PostgresClient, username: string): Promise<void> {
  if ((await client.query("SELECT 1 FROM pg_roles WHERE rolname = $1", [username])).length === 0) return;
  const role = identifier(username);
  const schemas = await client.query(SCHEMAS, [username]).then((rows) => rows.map((row) => row[0]!), ignoreStatement(["public"]));
  for (const schema of schemas.map(identifier)) {
    for (const kind of ["TABLES", "SEQUENCES", "FUNCTIONS"]) await client.execute(`REVOKE ALL PRIVILEGES ON ALL ${kind} IN SCHEMA ${schema} FROM ${role}`).catch(ignoreStatement(undefined));
    await client.execute(`REVOKE ALL PRIVILEGES ON SCHEMA ${schema} FROM ${role}`).catch(ignoreStatement(undefined));
  }
  const database = (await client.query("SELECT current_database()"))[0]?.[0];
  if (database) await client.execute(`REVOKE ALL PRIVILEGES ON DATABASE ${identifier(database)} FROM ${role}`).catch(ignoreStatement(undefined));
  await client.execute(`DROP ROLE IF EXISTS ${role}`);
}

/** Goes on after an error of the database itself. Whether it mattered shows when the role is dropped. */
const ignoreStatement = <T>(instead: T) => (error: unknown): T => {
  if (error instanceof StatementError) return instead;
  throw error;
};
