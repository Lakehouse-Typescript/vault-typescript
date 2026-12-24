import assert from "node:assert/strict";
import { mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage } from "node:http";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { after, before, describe, test, type TestContext } from "node:test";
import type { Io } from "../src/cli/io.ts";
import { run } from "../src/cli/main.ts";
import { startServer, type VaultServer } from "../src/server/index.ts";
import { freePorts, temporary, until } from "./helpers.ts";

interface Ran {
  readonly code: number;
  readonly out: string;
  readonly err: string;
}

/** Runs command lines the way a shell does, with a home of their own. */
class Shell {
  readonly env: Record<string, string>;
  readonly home: string;
  constructor(home: string, address: string, token = "root") {
    this.home = home;
    this.env = { HOME: home, VAULT_ADDR: address, ...(token ? { VAULT_TOKEN: token } : {}) };
  }

  async run(args: readonly string[], input = "", env: Record<string, string> = {}): Promise<Ran> {
    const [out, err]: [string[], string[]] = [[], []];
    let stdin = input;
    const io: Io = {
      env: { ...this.env, ...env }, stdinIsTty: false, stdoutIsTty: false, stderrIsTty: false,
      out: (data) => void out.push(Buffer.from(data as string).toString()), err: (text) => void err.push(text),
      readStdin: async () => {
        const all = Buffer.from(stdin);
        stdin = "";
        return all;
      },
      readHidden: async () => { throw new Error("file descriptor 0 is not a terminal"); }, readLine: async () => "",
    };
    const code = await run(args, io, "vault");
    return { code, out: out.join(""), err: err.join("") };
  }

  /** Runs a command that has to work and gives its output. */
  async ok(...args: string[]): Promise<string> {
    const { code, out, err } = await this.run(args);
    assert.equal(code, 0, `${args.join(" ")}: ${err}`);
    return out;
  }

  /** Like `ok`, for a command that starts with the given words. The tests look into answers of every shape. */
  async json(words: string, ...args: string[]): Promise<any> {
    return JSON.parse(await this.ok(...words.split(" "), "-format=json", ...args));
  }
}

describe("commands with a server", () => {
  let server: VaultServer;
  before(async () => {
    server = await startServer({ dev: { listenAddress: "127.0.0.1:0", rootToken: "root" } });
  });
  after(() => server.close());
  const shell = (t: TestContext, token?: string): Shell => new Shell(temporary(t), server.url, token);

  test("read, write, list and delete", async (t) => {
    const sh = shell(t);
    writeFileSync(join(sh.home, "value"), "from a file");
    assert.equal(await sh.ok("write", "cubbyhole/a", "x=1", `y=@${join(sh.home, "value")}`), "Success! Data written to: cubbyhole/a\n");
    assert.equal(await sh.ok("read", "cubbyhole/a"), "Key    Value\n---    -----\nx      1\ny      from a file\n");
    assert.equal(await sh.ok("read", "-field=y", "cubbyhole/a"), "from a file");
    assert.equal(await sh.ok("list", "cubbyhole"), "Keys\n----\na\n");
    assert.deepEqual((await sh.json("read", "cubbyhole/a")).data, { x: "1", y: "from a file" });
    assert.equal((await sh.run(["write", "cubbyhole/b", "-"], '{"n":{"m":[1,2]}}')).code, 0);
    assert.match(await sh.ok("read", "-format=yaml", "cubbyhole/b"), /^data:\n  "n":\n    m:\n    - 1\n    - 2\n/);
    assert.equal(await sh.ok("delete", "cubbyhole/a"), "Success! Data deleted (if it existed) at: cubbyhole/a\n");
    assert.deepEqual(await sh.run(["read", "cubbyhole/a"]), { code: 2, out: "", err: "No value found at cubbyhole/a\n" });
  });

  test("wrong use gives 1, a refusal gives 2", async (t) => {
    const sh = shell(t);
    assert.deepEqual(await sh.run(["read"]), { code: 1, out: "", err: "Not enough arguments (expected 1, got 0)\n" });
    assert.deepEqual(await sh.run(["read", "-nope", "a"]), { code: 1, out: "", err: "flag provided but not defined: -nope\n" });
    const refused = await sh.run(["read", "secret/data/a"], "", { VAULT_TOKEN: "bad" });
    assert.equal(refused.code, 2);
    assert.match(refused.err, /^Error reading secret\/data\/a: Error making API request\.\n\nURL: GET http.*\nCode: 403\. Errors:\n\n/);
    assert.equal((await sh.run(["nope"])).code, 127);
    assert.match((await sh.run(["read", "cubbyhole/none", "-format=json"])).err, /No value found at cubbyhole\/none/);
  });

  test("versions of kv", async (t) => {
    const sh = shell(t);
    await sh.ok("kv", "put", "-mount=secret", "app", "a=1", "b=2");
    await sh.ok("kv", "patch", "secret/app", "b=3");
    assert.equal(await sh.ok("kv", "get", "-field=b", "secret/app"), "3");
    assert.match(await sh.ok("kv", "get", "-mount=secret", "app"), /^= Secret Path =\nsecret\/data\/app\n\n======= Metadata =======\n[^]*\n== Data ==\nKey    Value\n---    -----\na      1\nb      3\n$/);
    assert.equal((await sh.json("kv get", "-version=1", "secret/app")).data.data.b, "2");
    const conflict = await sh.run(["kv", "put", "-cas=1", "secret/app", "a=2"]);
    assert.equal(conflict.code, 2);
    assert.match(conflict.err, /check-and-set parameter did not match the current version/);
    await sh.ok("kv", "rollback", "-version=1", "secret/app");
    assert.equal(await sh.ok("kv", "get", "-field=b", "secret/app"), "2");
    await sh.ok("kv", "delete", "-versions=3", "secret/app");
    assert.doesNotMatch(await sh.ok("kv", "get", "secret/app"), /== Data ==/);
    await sh.ok("kv", "undelete", "-versions=3", "secret/app");
    await sh.ok("kv", "destroy", "-versions=1", "secret/app");
    const { versions } = (await sh.json("kv metadata get", "-mount=secret", "app")).data;
    assert.deepEqual([versions["1"].destroyed, versions["3"].deletion_time], [true, ""]);
    assert.equal(await sh.ok("kv", "list", "secret"), "Keys\n----\napp\n");
    await sh.ok("kv", "metadata", "delete", "secret/app");
  });

  test("sign in with a password and with a token, kept in the token file", async (t) => {
    const root = shell(t);
    await root.ok("auth", "enable", "userpass");
    await root.ok("write", "auth/userpass/users/sally", "password=pw");
    const sh = shell(t, "");
    assert.match((await sh.run(["token", "lookup"])).err, /permission denied/);
    assert.match(await sh.ok("login", "-method=userpass", "username=sally", "password=pw"), /^Success! You are now authenticated/);
    const file = join(sh.home, ".vault-token");
    assert.match(readFileSync(file, "utf8"), /^hvs\./);
    if (process.platform !== "win32") assert.equal(statSync(file).mode & 0o777, 0o600);
    assert.equal(await sh.ok("print", "token"), `${readFileSync(file, "utf8")}\n`);
    assert.equal((await sh.json("token lookup")).data.meta.username, "sally");
    const wrong = await sh.run(["login", "-method=userpass", "username=sally", "password=no"]);
    assert.equal(wrong.code, 2);
    assert.doesNotMatch(wrong.err, /=no|"no"/);
    await sh.ok("login", "root");
    assert.equal(readFileSync(file, "utf8"), "root");
    writeFileSync(file, "other");
    assert.match((await sh.run(["login", "-no-store", "-method=userpass", "username=sally", "password=pw"])).err, /The token was not stored in token helper/);
    assert.equal(readFileSync(file, "utf8"), "other");
  });

  test("policies and tokens", async (t) => {
    const sh = shell(t);
    const file = join(sh.home, "p.hcl");
    writeFileSync(file, 'path "secret/*" {\ncapabilities=["read"]\n}');
    await sh.ok("policy", "fmt", file);
    assert.match(readFileSync(file, "utf8"), /^path "secret\/\*" \{\n  capabilities = \["read"\]\n\}\n?$/);
    await sh.ok("policy", "write", "reader", file);
    assert.match(await sh.ok("policy", "list"), /^default\nreader\nroot\n$/);
    const token = (await sh.json("token create", "-policy=reader", "-ttl=1h")).auth.client_token as string;
    assert.equal(await sh.ok("token", "capabilities", token, "secret/a"), "read\n");
    await sh.ok("token", "revoke", token);
    assert.equal((await sh.run(["token", "lookup", token])).code, 2);
  });

  test("wrapped answers open once", async (t) => {
    const sh = shell(t);
    await sh.ok("write", "cubbyhole/w", "a=1");
    const token = await sh.ok("read", "-wrap-ttl=60", "-field=wrapping_token", "cubbyhole/w");
    assert.equal(await sh.ok("unwrap", "-field=a", token), "1");
    assert.equal((await sh.run(["unwrap", token])).code, 2);
  });

  test("own keys for transit", async (t) => {
    const sh = shell(t);
    await sh.ok("secrets", "enable", "transit");
    const key = Buffer.alloc(32, 9).toString("base64");
    assert.match(await sh.ok("transit", "import", "transit/keys/own", key, "allow_rotation=true"), /Submitting wrapped key\.\nSuccess!\n$/);
    await sh.ok("transit", "import-version", "transit/keys/own", key);
    assert.equal((await sh.json("read", "transit/keys/own")).data.latest_version, 2);
  });

  test("authorities below authorities, and advice about them", async (t) => {
    const sh = shell(t);
    for (const mount of ["root", "int"]) await sh.ok("secrets", "enable", `-path=${mount}`, "pki");
    await sh.ok("write", "-field=issuer_id", "root/root/generate/internal", "common_name=Root", "issuer_name=top", "key_type=ec", "ttl=700h");
    await sh.ok("pki", "issue", "-issuer_name=low", "root/issuer/top", "int/", "common_name=Low", "key_type=ec", "ttl=500h");
    const match = JSON.parse(await sh.ok("pki", "verify-sign", "-format=json", "root/issuer/top", "int/issuer/low"));
    assert.deepEqual(match, { key_id_match: true, path_match: true, signature_match: true, subject_match: true, trust_match: true });
    const health = await sh.run(["pki", "health-check", "-format=json", "int"]);
    assert.equal(health.code, 4);
    assert.equal(JSON.parse(health.out).ca_validity_period[0].status, "critical");
  });

  test("the server is told apart from a sealed one", async (t) => {
    const sh = shell(t);
    assert.match(await sh.ok("status"), /^Key +Value\n--- +-----\nSeal Type +shamir\nInitialized +true\nSealed +false\n/);
    assert.equal((await sh.run(["status"], "", { VAULT_ADDR: "http://127.0.0.1:1" })).code, 1);
    await sh.ok("operator", "seal");
    await until("a sealed server", async () => (await sh.run(["status"])).code === 2);
  });
});

describe("requests", () => {
  /** A server that keeps what it is asked and always gives the same answer, except below the paths in `refusals`. */
  async function record(t: TestContext, answer: unknown = { data: { a: 1 } }, refusals: Record<string, string> = {}): Promise<{ sh: Shell; seen: { line: string; headers: IncomingMessage["headers"]; body: string }[] }> {
    const seen: { line: string; headers: IncomingMessage["headers"]; body: string }[] = [];
    const server = createServer(async (request, response) => {
      const parts: Buffer[] = [];
      for await (const part of request) parts.push(part as Buffer);
      seen.push({ line: `${request.method} ${request.url}`, headers: request.headers, body: Buffer.concat(parts).toString() });
      const refusal = refusals[request.url ?? ""];
      response.writeHead(refusal === undefined ? 200 : 503, { "content-type": "application/json" }).end(JSON.stringify(refusal === undefined ? answer : { errors: [refusal] }));
    });
    await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
    t.after(() => {
      server.closeAllConnections();
      server.close();
    });
    return { sh: new Shell(temporary(t), `http://127.0.0.1:${(server.address() as AddressInfo).port}`, "t0k"), seen };
  }

  test("flags and variables end up in headers", async (t) => {
    const { sh, seen } = await record(t);
    await sh.run(["read", "-ns=a/b", "-header=X-Own=1", "-mfa=m:123", "x/y", "q=1", "q=2"], "", { VAULT_WRAP_TTL: "5m" });
    const [{ line, headers }] = seen as [(typeof seen)[0]];
    assert.equal(line, "GET /v1/x/y?q=1&q=2");
    assert.deepEqual(["token", "namespace", "mfa", "wrap-ttl", "request"].map((name) => headers[`x-vault-${name}`]), ["t0k", "a/b/", "m:123", "5m0s", "true"]);
    assert.equal(headers["x-own"], "1");
    const reserved = await sh.run(["read", "-header=X-Vault-Own=1", "x"]);
    assert.equal(reserved.code, 2);
  });

  test("a curl command or a policy instead of the request, without the token", async (t) => {
    const { sh, seen } = await record(t);
    const curl = await sh.run(["write", "-output-curl-string", "x/y", "a=it's"]);
    assert.equal(curl.code, 0);
    assert.match(curl.out, /^curl -X PUT /);
    assert.match(curl.out, /\$\(vault print token\)/);
    assert.doesNotMatch(curl.out, /t0k/);
    assert.match((await sh.run(["list", "-output-policy", "x/y"])).out, /^path "x\/y" \{\n  capabilities = \["list"\]\n\}\n$/);
    assert.equal(seen.length, 0);
  });

  test("long warnings and big numbers stay readable", async (t) => {
    const { sh } = await record(t, { data: { big: 1 }, warnings: ["w ".repeat(50).trim()] });
    const { out, err } = await sh.run(["read", "x"]);
    assert.equal(out, "Key    Value\n---    -----\nbig    1\n");
    assert.match(err, /^WARNING! The following warnings were returned from Vault:\n\n  \* w w/);
    assert.ok(err.split("\n").every((line) => line.length <= 78));
  });

  test("signing in through the browser accepts only the answer that belongs to it", async (t) => {
    const { sh, seen } = await record(t, { data: { auth_url: "https://provider.example/authorize?state=st_1&nonce=n" }, auth: { client_token: "hvs.browser", policies: ["default"], token_policies: ["default"], lease_duration: 60 } });
    const port = await freePorts();
    const login = sh.run(["login", "-method=oidc", "-token-only", "skip_browser=true", `port=${port}`, "role=dev"]);
    const come = (query: string): Promise<number | undefined> => fetch(`http://localhost:${port}/oidc/callback?${query}`).then(async (answer) => (await answer.text(), answer.status), () => undefined);
    assert.equal(await until("the listener", () => come("state=other&code=evil")), 400);
    assert.equal(await come("state=st_1&code=good"), 200);
    assert.deepEqual([(await login).code, (await login).out], [0, "hvs.browser"]);
    assert.deepEqual(JSON.parse(seen[0]!.body).redirect_uri, `http://localhost:${port}/oidc/callback`);
    assert.equal(seen.filter(({ line }) => line.includes("code=evil")).length, 0);
    assert.ok(seen.some(({ line }) => /^GET .*\/oidc\/callback\?.*code=good/.test(line)));
  });

  test("the state of a sealed server that does not know its cluster yet", async (t) => {
    const state = { type: "awskms", initialized: true, sealed: true, t: 1, n: 1, progress: 0, nonce: "", version: "1", build_date: "d", migration: false, recovery_seal: true, recovery_seal_type: "shamir", storage_type: "raft" };
    const sealed = await record(t, state, { "/v1/sys/leader": "Vault is sealed" });
    const { code, out } = await sealed.sh.run(["status"]);
    assert.equal(code, 2);
    assert.match(out, /\nSeal Type +awskms\nRecovery Seal Type +shamir\n[^]*\nUnseal Progress +0\/1\n[^]*\nHA Enabled +true\n$/);
    const broken = await record(t, { ...state, sealed: false }, { "/v1/sys/leader": "no" });
    assert.equal((await broken.sh.run(["status"])).code, 1);
  });

  test("another token helper", async (t) => {
    const { sh, seen } = await record(t);
    if (process.platform === "win32") return;
    mkdirSync(join(sh.home, "bin"));
    const helper = join(sh.home, "bin", "helper");
    writeFileSync(helper, '#!/bin/sh\n[ "$1" = get ] && printf from-helper\n', { mode: 0o700 });
    writeFileSync(join(sh.home, ".vault"), `token_helper = "${helper}"\n`);
    await sh.run(["read", "x"], "", { VAULT_TOKEN: "" });
    assert.equal(seen[0]?.headers["x-vault-token"], "from-helper");
  });
});

describe("help", () => {
  test("every command loads and explains itself", async (t) => {
    const sh = new Shell(temporary(t), "http://127.0.0.1:1");
    const walk = async (path: string[]): Promise<number> => {
      const { code, out, err } = await sh.run([...path, "-h"]);
      assert.deepEqual([code, err], [0, ""], path.join(" "));
      assert.ok(out.startsWith(`Usage: vault ${path.join(" ")}`), path.join(" "));
      assert.ok(!/\{vault\}|undefined/.test(out), path.join(" "));
      assert.ok(out.split("\n").every((line) => line.length <= 110), path.join(" "));
      const list = /\n(?:Subcommands|Common commands):\n([^]*)$/.exec(out)?.[1];
      if (list === undefined) return 1;
      const names = [...list.matchAll(/^ {4}([a-z][a-z-]*) {2,}/gm)].map((match) => match[1]!);
      let count = 0;
      for (const name of names) count += await walk([...path, name]);
      return count;
    };
    assert.ok((await walk([])) > 100);
  });
});
