import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { roleAllowed, redact } from "../src/builtin/logical/database/connections.ts";
import { readCredentials } from "../src/builtin/logical/database/credentials.ts";
import { parseSchedule } from "../src/builtin/logical/database/cron.ts";
import { parseMysqlDsn, type MysqlTls } from "../src/builtin/logical/database/mysql-dsn.ts";
import { parsePostgresUrl, type TlsFiles } from "../src/builtin/logical/database/postgres-dsn.ts";
import { decoded, expirationText, fill, parseStatements, plainName, splitSql, type Dialect } from "../src/builtin/logical/database/statements.ts";
import { UsernameTemplate, goTime } from "../src/builtin/logical/database/template.ts";

describe("templates for user names", () => {
  const render = (text: string): string => new UsernameTemplate(text).render({ DisplayName: "token-Ann", RoleName: "my-role" });

  test("the default of PostgreSQL keeps names short", () => {
    const name = render('{{ printf "v-%s-%s-%s-%s" (.DisplayName | truncate 8) (.RoleName | truncate 8) (random 20) (unix_time) | truncate 63 }}');
    assert.match(name, /^v-token-An-my-role-[A-Za-z0-9]{20}-\d{10}$/);
  });

  test("functions, conditions and white space", () => {
    const cases: Record<string, string> = {
      '{{ .RoleName | uppercase | replace "-" "_" }}': "MY_ROLE",
      'a {{- "b" -}} c{{/* nothing */}}': "abc",
      '{{ if eq .RoleName "x" }}1{{ else if .DisplayName }}2{{ else }}3{{ end }}': "2",
      '{{ "abc" | sha256 | truncate 6 }}': "ba7816",
      '{{ "abcdefghijkl" | truncate_sha256 10 | len }}': "10",
      '{{ printf "%05d|%-3s|%q|%x" 42 "a" "q" "hi" }}': '00042|a  |"q"|6869',
      '{{ base64 "a" }}{{ `raw` }}': "YQ==raw",
    };
    for (const [text, want] of Object.entries(cases)) assert.equal(render(text), want, text);
  });

  test("broken templates are refused with a reason", () => {
    for (const [text, problem] of [["{{", /unclosed action/], ['{{ "a }}', /unterminated quoted string/], ["{{ nofunc }}", /function "nofunc" not defined/], ["{{ if .RoleName }}", /unexpected EOF/], ["{{ end }}", /unexpected/]] as const) assert.throws(() => new UsernameTemplate(text), problem, text);
    assert.throws(() => render("{{ .Nothing }}"), /can't evaluate field Nothing/);
    assert.throws(() => render('{{ truncate 0 "a" }}'), /max length must be > 0 but was 0/);
  });

  test("hostile templates end soon", () => {
    const start = Date.now();
    for (const text of ["{{(".repeat(50_000), `{{${"(".repeat(5000)}}}`, "{{if .RoleName}}".repeat(2000), `{{ random 999999999 }}`, `{{ "${"a".repeat(3000)}"${' | replace "a" "aaaaaaaaaaaaaaaa"'.repeat(12)} }}`]) assert.throws(() => render(text), text.slice(0, 20));
    assert.ok(Date.now() - start < 2000);
  });

  test("a template tells which fields it uses without a limit", () => {
    assert.deepEqual(new UsernameTemplate("{{ .DisplayName }}{{ .RoleName | truncate 5 }}").unbounded(), ["DisplayName"]);
    assert.deepEqual(new UsernameTemplate("{{ .DisplayName | uppercase | truncate 5 }}").unbounded(), []);
  });

  test("times are written in the layout of the example date", () => {
    const time = new Date(Date.UTC(2026, 1, 3, 4, 5, 6, 78));
    assert.equal(goTime(time, "2006-01-02T15:04:05Z07:00"), "2026-02-03T04:05:06Z");
    assert.equal(goTime(time, "Mon Jan _2 03:04PM 06"), "Tue Feb  3 04:05AM 26");
  });
});

describe("schedules", () => {
  const next = (schedule: string, after: string): string => {
    const time = parseSchedule(schedule).next(Date.parse(after));
    return time === undefined ? "never" : new Date(time).toISOString().slice(0, 16);
  };

  test("the next time is found in UTC", () => {
    assert.equal(next("0 0 * * SAT", "2026-12-23T20:00:00Z"), "2026-12-26T00:00");
    assert.equal(next("*/15 9-17 * * MON-FRI", "2026-12-25T17:45:00Z"), "2026-12-28T09:00");
    assert.equal(next("30 2 29 2 *", "2026-01-01T00:00:00Z"), "2028-02-29T02:30");
    assert.equal(next("5 4 1,15 JAN,jul *", "2026-01-15T04:05:00Z"), "2026-07-01T04:05");
    // With both days given, either one is enough.
    assert.equal(next("0 0 13 * FRI", "2026-12-23T00:00:00Z"), "2026-12-25T00:00");
    assert.equal(next("0 0 31 2 *", "2026-12-23T00:00:00Z"), "never");
  });

  test("anything else is refused", () => {
    for (const text of ["", "* * * *", "* * * * * *", "@daily", "60 * * * *", "* 24 * * *", "* * 0 * *", "* * * 13 *", "5-1 * * * *", "*/0 * * * *", "a * * * *", "1,,2 * * * *"]) assert.throws(() => parseSchedule(text), Error, text);
  });
});

describe("statements", () => {
  const postgres: Dialect = { dollarQuotes: true, backslashes: false, mysql: false };

  test("a semicolon ends a statement, but not inside of quotes and comments", () => {
    assert.deepEqual(splitSql("SELECT 1; SELECT ';' ;; -- a;b\n SELECT $x$ a;b $x$; /* c;d */ SELECT \"e;f\"", postgres).map((s) => s.replace(/\s+/g, " ").trim()).filter((s) => s !== ""),
      ["SELECT 1", "SELECT ';'", "-- a;b SELECT $x$ a;b $x$", '/* c;d */ SELECT "e;f"']);
  });

  test("lists in JSON and Base64 are read as well", () => {
    const split = (sql: string): string[] => sql.split(";").map((s) => s.trim()).filter((s) => s !== "");
    assert.deepEqual(parseStatements(['["SELECT 1","SELECT 2; SELECT 3"]'], split), ["SELECT 1", "SELECT 2; SELECT 3"]);
    assert.equal(decoded(Buffer.from("SELECT 1").toString("base64")), "SELECT 1");
    assert.equal(decoded("SELECT 1"), "SELECT 1");
    assert.deepEqual(parseStatements([" ; "], split), []);
  });

  test("only known names are filled in, and only once", () => {
    assert.equal(fill("{{name}} {{ password }} {{other}}", { name: "{{password}}", password: "x" }).startsWith("{{password}} "), true);
    assert.equal(fill("{{other}}", { name: "a" }), "{{other}}");
  });

  test("names of callers can't break out of quotes", () => {
    assert.doesNotMatch(plainName(`o'b"r\\i;en\u0000\n`), /['"\\;\u0000\n]/);
  });

  test("times are written for SQL", () => {
    assert.equal(expirationText(new Date(Date.UTC(2026, 0, 2, 3, 4, 5, 999))), "2026-01-02 03:04:05+0000");
  });
});

describe("connection strings", () => {
  const noFiles: TlsFiles = { ca: "", certificate: "", privateKey: "" };
  const noTls: MysqlTls = { ca: "", certificateKey: "", serverName: "", skipVerify: false };
  const login = { username: "ann", password: "p@ss/w:rd %41{{username}}" };

  test("PostgreSQL URLs take a password with any characters", () => {
    const target = parsePostgresUrl("postgresql://{{username}}:{{password}}@db1:5433,db2/shop?sslmode=disable&application_name=x%20y", login, false, noFiles);
    assert.equal(target.user, login.username);
    assert.equal(target.password, login.password);
    assert.equal(target.database, "shop");
    assert.equal(target.hosts.length >= 2, true);
  });

  test("so do pairs of names and values", () => {
    const target = parsePostgresUrl("host=db port=1 user={{username}} password='{{password}}' dbname=shop sslmode=disable", { username: "ann", password: "simple" }, false, noFiles);
    assert.deepEqual([target.user, target.password, target.database], ["ann", "simple", "shop"]);
  });

  test("and those of MySQL", () => {
    const target = parseMysqlDsn("{{username}}:{{password}}@tcp(db:3307)/shop?timeout=5s", login, noTls);
    assert.deepEqual([target.user, target.password, target.database], [login.username, login.password, "shop"]);
    assert.deepEqual(target.address, { host: "db", port: 3307 });
    assert.throws(() => parseMysqlDsn("{{username}}:{{password}}@tcp(db:3307)", login, noTls), /missing the slash/);
    assert.throws(() => parseMysqlDsn("a:b@tcp(db)/?timeout=soon", login, noTls));
  });
});

describe("rules of a connection", () => {
  test("stars stand for any text", () => {
    const allowed = ["exact", "web-*", "*-ro", "a*b*c"];
    for (const good of ["exact", "web-", "web-1", "x-ro", "abc", "a-b-b-c"]) assert.ok(roleAllowed(allowed, good), good);
    for (const bad of ["Exact", "exact1", "we", "ro", "ac", "acb", "ab"]) assert.ok(!roleAllowed(allowed, bad), bad);
    assert.ok(!roleAllowed([], "x"));
    assert.ok(!roleAllowed(["aa*aa"], "aaa"));
  });

  test("secrets are taken out of messages", () => {
    assert.equal(redact("near 'geheim' and geheim", { password: "geheim", empty: "", number: 5 }), "near '[password]' and [password]");
  });

  test("kinds of credentials", () => {
    assert.deepEqual(readCredentials("password", {}), { type: "password", config: {} });
    assert.deepEqual(readCredentials("rsa_private_key", {}).config, { format: "pkcs8", key_bits: 2048 });
    assert.throws(() => readCredentials("rsa_private_key", { key_bits: "1024" }), /invalid key_bits: 1024/);
    assert.throws(() => readCredentials("other", {}), /invalid credential_type "other"/);
  });
});
