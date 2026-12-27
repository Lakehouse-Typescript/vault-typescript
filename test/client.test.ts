import assert from "node:assert/strict";
import { getEventListeners } from "node:events";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { inspect } from "node:util";
import { VaultClient, VaultConnection, VaultError, fetchTransport, isVaultError, type ClientOptions, type VaultErrorCode } from "../src/client/index.ts";
import { untilEnd } from "../src/client/transport.ts";
import { FakeTransport, bodyText, brokenConnection, refusedConnection, serve, type FakeAnswer } from "./client-support.ts";

const TOKEN = "hvs.very-secret-token";
const OK: FakeAnswer = { body: { request_id: "r1", data: { keys: ["a"] } } };

function client(answer: (path: string, number: number, address: string) => FakeAnswer | Promise<FakeAnswer>, options: Partial<ClientOptions> = {}): { vault: VaultClient; fakes: Map<string, FakeTransport>; calls: string[] } {
  const fakes = new Map<string, FakeTransport>();
  const calls: string[] = [];
  const vault = new VaultClient({
    address: "http://a.test:8200", token: TOKEN, retryDelay: { min: 1, max: 4 },
    transport: (address) => {
      const fake = new FakeTransport((call) => {
        calls.push(`${new URL(address).hostname[0]} ${call.method} ${call.path}`);
        return answer(call.path, calls.length, address);
      });
      fakes.set(address, fake);
      return fake;
    },
    ...options,
  });
  return { vault, fakes, calls };
}

const code = (wanted: VaultErrorCode, text?: RegExp) => (error: unknown): boolean => {
  assert.ok(isVaultError(error), String(error));
  assert.equal(error.code, wanted, error.message);
  if (text) assert.match(error.message, text);
  assert.ok(!`${error.message} ${JSON.stringify(error)} ${error.stack}`.includes(TOKEN));
  return true;
};

describe("calls", () => {
  it("sends token, namespace, headers and query", async () => {
    const { vault, fakes } = client(() => OK, { namespace: "team", headers: { "X-Own": "1" } });
    const answer = await vault.request("LIST", "/v1/secret/metadata/a b", { query: { limit: 5, after: undefined } });
    const [call] = fakes.get("http://a.test:8200")!.calls;
    assert.equal(call!.method, "GET");
    assert.equal(call!.path, "/v1/secret/metadata/a%20b/?limit=5&list=true");
    assert.deepEqual({ ...call!.headers }, { "X-Own": "1", "X-Vault-Namespace": "team", "X-Vault-Request": "true", "X-Vault-Token": TOKEN });
    assert.deepEqual([answer.requestId, answer.data], ["r1", { keys: ["a"] }]);
    await vault.request("GET", "x", { token: null, namespace: "", headers: { "x-own": "2" } });
    assert.equal(fakes.get("http://a.test:8200")!.calls[1]!.headers["X-Vault-Token"], undefined);
    assert.equal(fakes.get("http://a.test:8200")!.calls[1]!.headers["X-Vault-Namespace"], undefined);
  });

  it("refuses paths, headers and addresses that would do something else", async () => {
    const { vault, calls } = client(() => OK);
    await assert.rejects(vault.request("GET", "secret/../sys/seal"), code("INVALID_ARGUMENT"));
    await assert.rejects(vault.kv().read("a/../../b"), code("INVALID_ARGUMENT"));
    await assert.rejects(vault.with({ namespace: "a\r\nX-Evil: 1" }).kv().read("a"), code("INVALID_ARGUMENT"));
    const bad = new VaultClient({ address: "http://a.test", token: `${TOKEN}\nx`, transport: new FakeTransport(() => OK) });
    await assert.rejects(bad.kv().read("a"), code("INVALID_ARGUMENT"));
    assert.throws(() => new VaultClient({ address: "vault.example.com" }), code("INVALID_ARGUMENT"));
    assert.throws(() => new VaultClient({ address: [] }), code("INVALID_ARGUMENT"));
    assert.throws(() => new VaultClient({ address: "http://user:pass@a.test" }), code("INVALID_ARGUMENT"));
    assert.throws(() => vault.kv(""), code("INVALID_ARGUMENT"));
    assert.throws(() => vault.transit().keys.read("a/b"), code("INVALID_ARGUMENT"));
    assert.deepEqual(calls, []);
  });

  it("names errors", async () => {
    const cases: [number, string[], VaultErrorCode][] = [
      [400, ["bad"], "BAD_REQUEST"], [403, ["permission denied"], "PERMISSION_DENIED"], [403, ["2 errors occurred:\n\t* permission denied\n\t* invalid token\n\n"], "INVALID_TOKEN"],
      [404, [], "NOT_FOUND"], [404, ['no handler for route "x/". route entry not found.'], "UNKNOWN_ROUTE"], [405, [], "UNSUPPORTED_OPERATION"], [413, [], "TOO_LARGE"],
      [400, ["check-and-set parameter did not match the current version"], "CAS_MISMATCH"], [500, ["oh"], "SERVER_ERROR"], [503, ["Vault is sealed"], "SEALED"],
    ];
    for (const [status, errors, wanted] of cases) {
      const { vault } = client(() => ({ status, body: { errors, request_id: "q" } }));
      await assert.rejects(vault.request("POST", "x", { body: {} }), (error) => {
        code(wanted)(error);
        assert.deepEqual([(error as VaultError).status, (error as VaultError).errors, (error as VaultError).requestId, (error as VaultError).path], [status, errors, "q", "x"]);
        return true;
      });
    }
    await assert.rejects(client(() => ({ body: "<html>" })).vault.request("GET", "x"), code("INVALID_RESPONSE"));
    await assert.rejects(client(() => ({ status: 502, body: "<html>" })).vault.request("GET", "x", { retries: 0 }), code("UNAVAILABLE"));
  });

  it("gives hidden raw answers", async () => {
    const { vault } = client(() => ({ body: { data: { type: "aes256-gcm96", new_field: { some_part: 1 }, keys: { 1: 5 } }, mount_type: "transit" } }));
    const key = (await vault.transit().keys.read("a"))!;
    assert.deepEqual(Object.keys(key), ["type", "newField", "keys"]);
    assert.deepEqual((key as unknown as { newField: unknown }).newField, { somePart: 1 });
    assert.equal(key.raw["mount_type"], "transit");
    assert.ok(!JSON.stringify(key).includes("mount_type"));
  });

  it("keeps big numbers when asked", async () => {
    const text = '{"data":{"data":{"id":9007199254740993,"small":5,"part":1.5},"metadata":{"version":1}}}';
    const { vault, fakes } = client(() => ({ body: text }), { bigints: true });
    const secret = await vault.kv().readOrThrow<{ id: bigint; small: number }>("a");
    assert.deepEqual(secret.data, { id: 9007199254740993n, small: 5, part: 1.5 });
    await vault.kv().write("a", secret.data);
    assert.equal(fakes.get("http://a.test:8200")!.calls[1]!.body, '{"data":{"id":9007199254740993,"small":5,"part":1.5}}');
    assert.equal((await client(() => ({ body: text })).vault.kv().readOrThrow<{ id: number }>("a")).data.id, 9007199254740992);
  });

  it("shows hooks every call without secrets", async () => {
    const seen: unknown[] = [];
    const { vault } = client((_, n) => n === 1 ? { status: 503, body: { errors: ["busy"] } } : { body: { data: {}, warnings: ["hm"] } }, {
      hooks: { onRequest: (e) => { seen.push(["request", e.attempt]); }, onResponse: (e) => { seen.push(["response", e.status]); }, onRetry: (e) => { seen.push(["retry", e.error.code]); }, onWarning: (e) => { seen.push(["warning", e.warning]); } },
    });
    await vault.request("GET", "x");
    assert.deepEqual(seen, [["request", 1], ["response", 503], ["retry", "UNAVAILABLE"], ["request", 2], ["response", 200], ["warning", "hm"]]);
  });
});

describe("repeats", () => {
  it("repeats reads after a lost connection or a busy server", async () => {
    for (const problem of [() => { throw brokenConnection(); }, () => { throw refusedConnection(); }, () => ({ status: 502 }), () => ({ status: 429, headers: { "retry-after": "0" } }), () => ({ status: 412 })]) {
      const { vault, calls } = client((_, n) => n < 3 ? problem() : OK);
      await vault.request("GET", "x");
      assert.equal(calls.length, 3);
    }
  });

  it("never repeats a write that may have happened", async () => {
    for (const problem of [() => { throw brokenConnection(); }, () => ({ status: 502 }), () => ({ status: 504 }), () => ({ status: 500 })]) {
      const { vault, calls } = client(() => problem());
      await assert.rejects(vault.auth.token.create(), (error) => isVaultError(error));
      assert.equal(calls.length, 1);
    }
    const { vault, calls } = client((_, n) => { if (n < 3) throw refusedConnection(); return { body: { auth: { client_token: "t" } } }; });
    assert.equal((await vault.auth.token.create()).clientToken, "t");
    assert.equal(calls.length, 3);
    await assert.rejects(client(() => { throw brokenConnection(); }).vault.request("POST", "x"), code("NETWORK", /may have happened/));
  });

  it("gives up in the end, and stops at once for lasting problems", async () => {
    const busy = client(() => ({ status: 503, body: { errors: ["busy"] } }));
    await assert.rejects(busy.vault.request("GET", "x"), code("UNAVAILABLE"));
    assert.equal(busy.calls.length, 4);
    for (const answer of [{ status: 503, body: { errors: ["Vault is sealed"] } }, { status: 403, body: { errors: ["permission denied"] } }, { status: 500 }]) {
      const { vault, calls } = client(() => answer);
      await assert.rejects(vault.request("GET", "x"), (error) => isVaultError(error));
      assert.equal(calls.length, 1);
    }
  });

  it("follows Retry-After, but not beyond the time limit", async () => {
    const { vault, calls } = client((_, n) => n === 1 ? { status: 429, headers: { "retry-after": "0.05" } } : OK);
    const start = Date.now();
    await vault.request("POST", "x");
    assert.ok(Date.now() - start >= 45);
    assert.equal(calls.length, 2);
    await assert.rejects(client(() => ({ status: 429, headers: { "retry-after": "60" } })).vault.request("GET", "x", { timeout: 500 }), (error) => code("RATE_LIMITED")(error) && (error as VaultError).retryAfter === 60);
  });

  it("ends by time limit and by signal", async () => {
    const hanging = (): Promise<never> => new Promise(() => undefined);
    const hold = setInterval(() => undefined, 1000);
    const { vault } = client(hanging);
    await assert.rejects(vault.request("GET", "x", { timeout: 20 }), code("TIMEOUT"));
    await assert.rejects(vault.request("POST", "x", { timeout: 20 }), code("TIMEOUT", /may have happened/));
    const reason = new Error("enough");
    const controller = new AbortController();
    setTimeout(() => controller.abort(reason), 10);
    await assert.rejects(vault.kv().read("x", { signal: controller.signal }), (error) => code("ABORTED")(error) && (error as VaultError).cause === reason);
    await assert.rejects(vault.kv().read("x", { signal: AbortSignal.abort() }), code("ABORTED"));
    const slowToken = client(() => OK, { token: hanging });
    await assert.rejects(slowToken.vault.request("GET", "x", { timeout: 20 }), code("TIMEOUT"));
    clearInterval(hold);
  });

  it("asks a token source again when the server refuses the token", async () => {
    const asked: (string | undefined)[] = [];
    const tokens = ["old", "new"];
    const { vault, fakes } = client((_, n) => n === 1 ? { status: 403, body: { errors: ["permission denied", "invalid token"] } } : OK, { token: ({ rejected }) => { asked.push(rejected); return tokens[asked.length - 1]; } });
    await vault.request("POST", "x");
    assert.deepEqual(asked, [undefined, "old"]);
    assert.deepEqual(fakes.get("http://a.test:8200")!.calls.map((call) => call.headers["X-Vault-Token"]), ["old", "new"]);
    // OpenBao says "permission denied" for an ended token too. The token itself shows whether it lives.
    for (const lives of [true, false]) {
      const denied = { status: 403, body: { errors: ["permission denied"] } };
      const bao = client((path, n) => path === "/v1/auth/token/lookup-self" ? lives ? OK : denied : n < 3 ? denied : OK, { token: ({ rejected }) => rejected === undefined ? "old" : "new" });
      if (lives) await assert.rejects(bao.vault.request("POST", "x"), code("PERMISSION_DENIED"));
      else await bao.vault.request("POST", "x");
      await bao.vault.request("GET", "y").catch(() => undefined);
      assert.deepEqual(bao.calls, ["a POST /v1/x", "a GET /v1/auth/token/lookup-self", ...(lives ? [] : ["a POST /v1/x"]), "a GET /v1/y"]);
    }
    const plain = client(() => ({ status: 403, body: { errors: ["invalid token"] } }));
    await assert.rejects(plain.vault.request("GET", "x"), code("INVALID_TOKEN"));
    assert.equal(plain.calls.length, 1);
  });
});

describe("several addresses", () => {
  const address = ["http://a.test:8200", "http://b.test:8200"];

  it("moves on from a dead address and stays with the good one", async () => {
    const { vault, calls } = client((_, __, at) => { if (at.includes("a.")) throw refusedConnection(); return OK; }, { address });
    await vault.request("GET", "x");
    await vault.request("GET", "y");
    assert.deepEqual(calls, ["a GET /v1/x", "b GET /v1/x", "b GET /v1/y"]);
  });

  it("leaves a hanging address, also for writes", async () => {
    const hold = setInterval(() => undefined, 1000);
    const { vault, calls } = client((_, __, at) => at.includes("a.") ? new Promise(() => undefined) : OK, { address, attemptTimeout: 20 });
    await vault.request("GET", "x");
    const other = client((_, __, at) => at.includes("a.") ? new Promise(() => undefined) : OK, { address, attemptTimeout: 20 });
    await other.vault.request("POST", "x");
    clearInterval(hold);
    assert.deepEqual(calls, ["a GET /v1/x", "b GET /v1/x"]);
    const health = "/v1/sys/health?standbyok=true&perfstandbyok=true";
    assert.deepEqual(other.calls, [`a GET ${health}`, `b GET ${health}`, "b POST /v1/x"]);
  });

  it("skips sealed nodes, and says so when all are sealed", async () => {
    const sealed = { status: 503, body: { errors: ["Vault is sealed"] } };
    const { vault, calls } = client((_, __, at) => at.includes("a.") ? sealed : OK, { address });
    await vault.request("GET", "x");
    assert.deepEqual(calls, ["a GET /v1/x", "b GET /v1/x"]);
    const all = client(() => sealed, { address });
    await assert.rejects(all.vault.request("GET", "x"), code("SEALED"));
    assert.equal(all.calls.length, 2);
  });

  it("stops both timers at the start of a snapshot and keeps the caller's signal", async (t) => {
    t.mock.timers.enable({ apis: ["setTimeout", "Date"] });
    const { vault, fakes, calls } = client(() => ({ body: "snapshot" }), { address, timeout: 100, attemptTimeout: 10 });
    const controller = new AbortController();
    const stream = await vault.sys.raft.snapshot({ signal: controller.signal });
    const transport = fakes.get(address[0]!)!;
    t.mock.timers.tick(200);
    assert.equal(transport.calls[0]!.signal!.aborted, false);
    assert.equal(await new Response(stream as ReadableStream<Uint8Array<ArrayBuffer>>).text(), "snapshot");
    assert.equal(getEventListeners(controller.signal, "abort").length, 0);
    assert.equal(calls.length, 1);

    const next = await vault.sys.raft.snapshot({ signal: controller.signal });
    const reason = new Error("stop streaming");
    controller.abort(reason);
    assert.equal(transport.calls[1]!.signal!.reason, reason);
    await next.cancel();
  });
});

describe("redirects", () => {
  const to = (location: string, status = 307): FakeAnswer => ({ status, headers: { location } });

  it("takes the token to known hosts only", async () => {
    const { vault, calls, fakes } = client((_, __, at) => at.includes("a.") ? to("http://b.test:8200/v1/x?a=1") : OK, { address: ["http://a.test:8200", "http://b.test:8200"] });
    await vault.request("PUT", "x", { body: { a: 1 }, idempotent: true });
    assert.deepEqual(calls, ["a PUT /v1/x", "b PUT /v1/x?a=1"]);
    assert.deepEqual([fakes.get("http://b.test:8200")!.calls[0]!.headers["X-Vault-Token"], fakes.get("http://b.test:8200")!.calls[0]!.body], [TOKEN, '{"a":1}']);
    const evil = client(() => to("http://evil.test/v1/x"));
    await assert.rejects(evil.vault.request("GET", "x"), code("REDIRECT_REFUSED", /evil\.test/));
    assert.equal(evil.calls.length, 1);
    const allowed = client((_, __, at) => at.includes("a.") ? to("http://node2.vault.test:8200/v1/x") : OK, { redirectHosts: ["*.vault.test:8200"] });
    await allowed.vault.request("GET", "x");
    assert.equal(allowed.calls.length, 2);
    await assert.rejects(client(() => to("http://vault.test:8200/v1/x"), { redirectHosts: ["*.vault.test"] }).vault.request("GET", "x"), code("REDIRECT_REFUSED"));
    await assert.rejects(client(() => to("http://a.test:8200/v1/x"), { address: "https://a.test:8200" }).vault.request("GET", "x"), code("REDIRECT_REFUSED"));
  });

  it("ends loops and keeps writes writes", async () => {
    await assert.rejects(client(() => to("/v1/x")).vault.request("GET", "x"), code("REDIRECT_REFUSED", /do not end/));
    await assert.rejects(client(() => to("/v1/y", 302)).vault.request("POST", "x"), code("REDIRECT_REFUSED"));
  });

  it("knows the path of an address", async () => {
    const { vault, fakes } = client((path) => path === "/v1/x" ? to("http://a.test:8200/vault/v1/y") : OK, { address: "http://a.test:8200/vault/" });
    await vault.request("GET", "x");
    assert.deepEqual(fakes.get("http://a.test:8200/vault")!.paths, ["GET /v1/x", "GET /v1/y"]);
  });

  it("asks for the active node where the browser hides the redirect", async () => {
    const { vault, calls } = client((path, _, at) => path === "/v1/sys/leader" ? { body: { leader_address: "http://b.test:8200" } } : at.includes("a.") ? { status: 0 } : OK, { redirectHosts: ["b.test"] });
    await vault.request("GET", "x");
    assert.deepEqual(calls, ["a GET /v1/x", "a GET /v1/sys/leader", "b GET /v1/x"]);
  });
});

describe("helpers", () => {
  it("sends the index of the last write along", async () => {
    const { vault, fakes } = client((_, n) => ({ headers: { ...(n === 1 && { "x-vault-index": "opaque" }) }, body: {} }));
    await vault.request("POST", "x");
    await vault.with({ namespace: "n" }).request("GET", "x");
    assert.equal(fakes.get("http://a.test:8200")!.calls[1]!.headers["X-Vault-Index"], "opaque");
  });

  it("wraps an answer", async () => {
    const { vault, fakes } = client(() => ({ body: { data: null, wrap_info: { token: "w", ttl: 60, creation_path: "auth/approle/role/a/secret-id", creation_time: "", accessor: "" } } }));
    const wrapped = await vault.wrap("1m", (v) => v.auth.approle().generateSecretId("a"));
    assert.deepEqual([wrapped.token, wrapped.creationPath], ["w", "auth/approle/role/a/secret-id"]);
    assert.equal(fakes.get("http://a.test:8200")!.calls[0]!.headers["X-Vault-Wrap-TTL"], "1m");
    await assert.rejects(client(() => ({ status: 204 })).vault.wrap(60, (v) => v.sys.stepDown()), code("INVALID_RESPONSE"));
    await assert.rejects(client(() => ({ status: 403 })).vault.wrap(60, (v) => v.kv().read("a")), code("PERMISSION_DENIED"));
  });

  it("walks through pages", async () => {
    const names = ["a", "b", "c", "d", "e"];
    const { vault, calls } = client((path) => {
      const query = new URL(path, "http://x").searchParams;
      const from = names.indexOf(query.get("after") ?? "") + 1;
      const keys = names.slice(from, from + Number(query.get("limit")));
      return keys.length === 0 ? { status: 404, body: { errors: [] } } : { body: { data: { keys } } };
    });
    const found: string[] = [];
    for await (const name of vault.kv().entries("", { pageSize: 2 })) found.push(name);
    assert.deepEqual(found, names);
    assert.equal(calls.length, 3);
    for await (const name of vault.kv().entries("", { pageSize: 2 })) if (name === "a") break;
    assert.equal(calls.length, 4);
  });

  it("stops if a server ignores the cursor or restarts pagination", async () => {
    for (const pages of [[["a", "b"]], [["a", "b"], ["c", "d"]]]) {
      const { vault, calls } = client((_path, n) => {
        assert.ok(n <= pages.length + 1);
        return { body: { data: { keys: pages[(n - 1) % pages.length] } } };
      });
      const found: string[] = [];
      for await (const name of vault.kv().entries("", { pageSize: 2 })) found.push(name);
      assert.deepEqual(found, pages.flat());
      assert.equal(calls.length, pages.length + 1);
    }
  });

  it("changes a secret again when somebody else was faster", async () => {
    let version = 1;
    const { vault, fakes } = client((_path, n) => {
      if (n === 2) version = 2;
      if (fakes.get("http://a.test:8200")!.calls.at(-1)!.method === "GET") return { body: { data: { data: { n: version }, metadata: { version } } } };
      const { options } = JSON.parse(String(fakes.get("http://a.test:8200")!.calls.at(-1)!.body)) as { options: { cas: number } };
      return options.cas === version ? { body: { data: { version: version + 1 } } } : { status: 400, body: { errors: ["check-and-set parameter did not match the current version"] } };
    });
    const done = await vault.kv().update<{ n: number }>("a", (now) => ({ n: now!.n * 10 }));
    assert.equal(done.version, 3);
    assert.deepEqual(JSON.parse(String(fakes.get("http://a.test:8200")!.calls.at(-1)!.body)), { data: { n: 20 }, options: { cas: 2 } });
  });

  it("counts the read and a pending change against the same update deadline", async (t) => {
    t.mock.timers.enable({ apis: ["setTimeout", "Date"] });
    const { vault, calls } = client(() => {
      t.mock.timers.tick(60);
      return { status: 404 };
    });
    const started = Promise.withResolvers<void>();
    const change = Promise.withResolvers<{ n: number }>();
    const pending = vault.with({ timeout: 100 }).kv().update("a", () => {
      started.resolve();
      return change.promise;
    });
    await started.promise;
    t.mock.timers.tick(40);
    await assert.rejects(pending, code("TIMEOUT"));
    change.resolve({ n: 1 });
    await new Promise((resolve) => setImmediate(resolve));
    assert.deepEqual(calls, ["a GET /v1/secret/data/a"]);
  });

  it("checks the deadline after synchronous changes and serialization", async (t) => {
    t.mock.timers.enable({ apis: ["Date"] });
    const { vault, calls } = client(() => ({ status: 404 }));
    const slow = () => {
      t.mock.timers.tick(51);
      return { n: 1 };
    };
    await assert.rejects(vault.kv().update("a", slow, { timeout: 50 }), code("TIMEOUT"));
    await assert.rejects(vault.kv().update("a", () => ({ toJSON: slow }), { timeout: 50 }), code("TIMEOUT"));
    assert.deepEqual(calls, ["a GET /v1/secret/data/a", "a GET /v1/secret/data/a"]);
  });

  it("observes a change that cancels the update and then rejects", async () => {
    const controller = new AbortController();
    const reason = new Error("stop changing");
    const { vault, calls } = client(() => ({ status: 404 }));
    await assert.rejects(vault.kv().update("a", async () => {
      controller.abort(reason);
      throw new Error("change failed");
    }, { signal: controller.signal }), (error) => isVaultError(error, "ABORTED") && error.cause === reason);
    assert.equal(calls.length, 1);
  });

  it("uses only the remaining update time for a write that may have happened", async (t) => {
    t.mock.timers.enable({ apis: ["setTimeout", "Date"] });
    const writing = Promise.withResolvers<void>();
    const { vault, calls } = client((_, n) => {
      if (n === 1) return { status: 404 };
      writing.resolve();
      return new Promise(() => undefined);
    }, { timeout: 100 });
    const pending = vault.kv().update("a", () => {
      t.mock.timers.tick(80);
      return { n: 1 };
    });
    await writing.promise;
    t.mock.timers.tick(20);
    await assert.rejects(pending, code("TIMEOUT", /may have happened/));
    assert.deepEqual(calls, ["a GET /v1/secret/data/a", "a POST /v1/secret/data/a"]);
  });

  it("stops the wait after a version conflict on abort or timeout", async (t) => {
    t.mock.timers.enable({ apis: ["setTimeout", "Date"] });
    for (const abort of [true, false]) {
      const controller = new AbortController();
      const reason = new Error("stop retrying");
      const { vault, calls } = client((_, n) => n === 1 ? { status: 404 } : { status: 400, body: { errors: ["check-and-set parameter did not match"] } });
      const pending = vault.kv().update("a", () => ({ n: 1 }), { timeout: 4, signal: controller.signal });
      await new Promise((resolve) => setImmediate(resolve));
      assert.equal(calls.length, 2);
      if (abort) controller.abort(reason);
      else t.mock.timers.tick(4);
      await assert.rejects(pending, (error) => abort ? code("ABORTED")(error) && (error as VaultError).cause === reason : code("TIMEOUT")(error));
      t.mock.timers.tick(500);
      assert.equal(calls.length, 2);
      assert.equal(getEventListeners(controller.signal, "abort").length, 0);
    }
  });

  it("does not replay a change callback that throws its own CAS error", async () => {
    const { vault, calls } = client(() => ({ status: 404 }));
    const conflict = new VaultError("CAS_MISMATCH", "a different update failed");
    await assert.rejects(vault.kv().update("a", () => {
      if (calls.length === 1) throw conflict;
      return { n: 1 };
    }), (error) => error === conflict);
    assert.equal(calls.length, 1);
  });

  it("checks secrets with a schema", async () => {
    const { vault } = client(() => ({ body: { data: { data: { port: "x-ray" }, metadata: { version: 1 } } } }));
    const schema = {
      "~standard": {
        version: 1 as const, vendor: "test", types: undefined as { input: unknown; output: { port: number } } | undefined,
        validate: (value: unknown) => {
          const { port } = value as { port: unknown };
          return typeof port === "number" ? { value: { port } } : { issues: [{ message: `Expected a number, got ${String(port)}`, path: ["port"] }] };
        },
      },
    };
    await assert.rejects(vault.kv().read("a", { schema }), (error) => code("INVALID_DATA", /port/)(error) && !`${(error as Error).message}${JSON.stringify(error)}${inspect(error)}`.includes("x-ray"));
    const port: Promise<number> | undefined = client(() => ({ body: { data: { data: { port: 1 }, metadata: { version: 1 } } } })).vault.kv().readOrThrow("a", { schema }).then((secret) => secret.data.port);
    assert.equal(await port, 1);
  });

  it("closes its transports, and no copy does", async () => {
    const { vault, fakes } = client(() => OK);
    await vault.with({ namespace: "a" }).close();
    assert.equal(fakes.get("http://a.test:8200")!.closed, false);
    await vault[Symbol.asyncDispose]();
    assert.equal(fakes.get("http://a.test:8200")!.closed, true);
    assert.equal(JSON.stringify(vault).includes(TOKEN), false);
  });
});

describe("fetch transport", () => {
  it("releases a pending stream once when the reader cancels", async () => {
    const started = Promise.withResolvers<void>();
    const reason = new Error("done reading");
    const source = new ReadableStream<Uint8Array>({
      pull() { started.resolve(); },
      cancel(why) { assert.equal(why, reason); },
    }, { highWaterMark: 0 });
    let closed = 0;
    const reader = untilEnd(source, () => { closed++; }).getReader();
    const pending = reader.read();
    await started.promise;
    await reader.cancel(reason);
    assert.equal((await pending).done, true);
    assert.equal(source.locked, false);
    assert.equal(closed, 1);
  });

  it("talks to a server, with streams both ways", async () => {
    const seen: string[] = [];
    const server = await serve(async (request, response) => {
      seen.push(`${request.method} ${request.url} ${request.headers["content-type"] ?? "-"}`);
      if (request.url === "/base/v1/moved") return response.writeHead(307, { location: "/base/v1/end" }).end();
      if (request.url!.startsWith("/base/v1/sys/storage/raft/snapshot") && request.method === "GET") return response.end(Buffer.alloc(300_000, 7));
      const text = await bodyText(request);
      response.setHeader("content-type", "application/json");
      response.end(JSON.stringify({ data: { size: text.length } }));
    });
    const vault = new VaultClient({ address: `${server.address}/base`, transport: (address) => fetchTransport({ address }) });
    assert.deepEqual((await vault.request("GET", "moved")).data, { size: 0 });
    assert.deepEqual((await vault.request("PATCH", "x", { body: { a: 1 } })).data, { size: 7 });
    let size = 0;
    for await (const part of await vault.sys.raft.snapshot()) size += part.length;
    assert.equal(size, 300_000);
    await vault.sys.raft.restore(new Blob(["x".repeat(100)]));
    assert.deepEqual(seen, ["GET /base/v1/moved -", "GET /base/v1/end -", "PATCH /base/v1/x application/merge-patch+json", "GET /base/v1/sys/storage/raft/snapshot -", "POST /base/v1/sys/storage/raft/snapshot application/octet-stream"]);
    await server[Symbol.asyncDispose]();
    const gone = await serve(() => undefined);
    await gone[Symbol.asyncDispose]();
    await assert.rejects(new VaultClient({ address: gone.address }).request("POST", "x", { retries: 0 }), code("NETWORK", /no connection to \S+ \(ECONNREFUSED\)$/));
  });
});

describe("package", () => {
  const source = resolve(import.meta.dirname, "../src/client");

  it("has no static path from the main entry to modules of Node", () => {
    const seen = new Set<string>();
    const visit = (file: string): void => {
      if (seen.has(file)) return;
      seen.add(file);
      const text = readFileSync(file, "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
      for (const [, name] of text.matchAll(/^(?:import|export) (?!type)[^;]*?from "([^"]+)";/gm)) {
        assert.ok(name!.startsWith("."), `${file} imports ${name}`);
        visit(join(dirname(file), name!));
      }
    };
    visit(join(source, "index.ts"));
    assert.ok(seen.size > 30);
    assert.ok(!seen.has(join(source, "node-transport.ts")));
  });

  it("works with single areas on a bare connection", async () => {
    const { Kv } = await import("../src/client/kv.ts");
    const connection = new VaultConnection({ address: "http://a.test", transport: new FakeTransport(() => ({ status: 404, body: { errors: [] } })) });
    assert.equal(await new Kv(connection).read("a"), undefined);
  });

  it("has a comment with an example on the classes that people meet first", () => {
    for (const name of ["client", "kv", "transit", "pki", "ssh", "totp", "database", "identity", "login", "lease", "session", "errors", "node-transport", "transport", "auth/index", "sys/index"]) {
      assert.match(readFileSync(join(source, `${name}.ts`), "utf8"), /@example/, name);
    }
    assert.ok(readdirSync(source).length > 25);
  });
});

describe("monitor", () => {
  it("cancels a pending log read even when the transport ignores the signal", async () => {
    const started = Promise.withResolvers<void>();
    const controller = new AbortController();
    const reason = new Error("stop waiting");
    let canceled: unknown;
    const body = new ReadableStream<Uint8Array>({
      pull() { started.resolve(); },
      cancel(why) { canceled = why; return new Promise<void>(() => {}); },
    }, { highWaterMark: 0 });
    const vault = new VaultClient({
      address: "http://a.test:8200",
      transport: { async send() { return { status: 200, headers: {}, body }; } },
    });
    const pending = vault.sys.monitor({ signal: controller.signal }).next();
    await started.promise;
    controller.abort(reason);
    await assert.rejects(pending, (error) => error === reason);
    assert.equal(canceled, reason);
    assert.equal(body.locked, false);
    assert.equal(getEventListeners(controller.signal, "abort").length, 0);
  });

  it("keeps the final partial line and strips CRLF separators", async () => {
    const { vault } = client(() => ({ body: "one\r\ntwo\n\nthree" }));
    const lines: string[] = [];
    for await (const line of vault.sys.monitor()) lines.push(line);
    assert.deepEqual(lines, ["one", "two", "", "three"]);
  });

  it("stops between buffered log records on abort", async () => {
    const { vault } = client(() => ({ body: "one\ntwo\n" }));
    const controller = new AbortController();
    const stream = vault.sys.monitor({ signal: controller.signal });
    assert.equal((await stream.next()).value, "one");
    controller.abort(new Error("stop reading"));
    await assert.rejects(stream.next(), /stop reading/);
  });
});
