import assert from "node:assert/strict";
import { createPublicKey } from "node:crypto";
import { test, type TestContext } from "node:test";
import { PendingLogins } from "../src/builtin/credential/jwt/states.ts";
import { callRemote } from "../src/builtin/credential/remote.ts";
import { uuid } from "../src/util/random.ts";
import { FakeProvider, type Person } from "./compat/auth-jwt-provider.ts";
import { LoginKit, type Answer } from "./login-kit.ts";

const BACK = "http://localhost:8250/oidc/callback";
const SECRET = "hush-hush-hush";

interface Setup {
  kit: LoginKit;
  provider: FakeProvider;
  login: (jwt: string) => Promise<Answer>;
  /** Starts a login in the browser and lets a person sign in at the provider. */
  begin: (person?: Person, data?: Record<string, unknown>) => Promise<{ code: string; state: string; nonce: string }>;
  finish: (query: Record<string, unknown>) => Promise<Answer>;
}

async function setup(t: TestContext, oidc: Record<string, unknown> = {}): Promise<Setup> {
  const provider = await new FakeProvider().listen();
  provider.clientSecret = SECRET;
  t.after(() => provider.close());
  const kit = await LoginKit.start(t, { jwt: "jwt", oidc: "oidc" });
  await kit.write("auth/jwt/config", { jwks_url: `${provider.url}/keys` });
  await kit.write("auth/jwt/role/r", { role_type: "jwt", user_claim: "sub", bound_audiences: "client" });
  await kit.write("auth/oidc/config", { oidc_discovery_url: provider.url, oidc_client_id: "client", oidc_client_secret: SECRET, ...oidc });
  await kit.write("auth/oidc/role/r", { user_claim: "sub", allowed_redirect_uris: [BACK, "http://v/v1/auth/oidc/oidc/callback"] });
  provider.seen = [];
  return {
    kit, provider, login: (jwt) => kit.login("jwt/login", { role: "r", jwt }),
    begin: async (person = { claims: {} }, data = {}) => {
      const { auth_url: address } = (await kit.login("oidc/oidc/auth_url", { role: "r", redirect_uri: BACK, ...data })).data;
      const { code, state, query } = provider.authorize(address, person);
      return { code, state, nonce: query.get("nonce")! };
    },
    finish: (query) => kit.call("read", "auth/oidc/oidc/callback", query, { token: "" }),
  };
}

const good = (answers: readonly Answer[]): number => answers.filter((answer) => answer.auth).length;
const times = <T>(count: number, make: (i: number) => T): T[] => Array.from({ length: count }, (_, i) => make(i));

test("keys are fetched once for many logins, and again when a new key shows up", async (t) => {
  const { provider, login } = await setup(t);
  provider.published = ["rs1"];
  assert.equal(good(await Promise.all(times(20, () => login(provider.token(provider.claims()))))), 20);
  assert.equal(provider.hits("/keys"), 1);
  provider.published = ["rs1", "es256"];
  assert.equal(good(await Promise.all(times(20, () => login(provider.token(provider.claims(), { key: "es256" }))))), 20);
  assert.equal(provider.hits("/keys"), 2);
});

test("made up tokens can't make the server flood the provider or lock out others", async (t) => {
  const { provider, login } = await setup(t);
  const right = provider.token(provider.claims());
  assert.ok((await login(right)).auth);
  const start = Date.now();
  const bad = times(300, (i) => login(provider.token(provider.claims(), { key: "rs2", kid: `k${i}` })));
  for (let i = 0; i < 20; i++) assert.ok((await login(right)).auth);
  assert.equal(good(await Promise.all(bad)), 0);
  for (let i = 0; i < 11; i++) assert.equal((await login(provider.token(provider.claims(), { key: "rs2" }))).status, 400);
  assert.ok(provider.hits("/keys") <= 12 + (Date.now() - start) / 1000, `${provider.hits("/keys")} fetches`);
  assert.ok((await login(right)).auth);
});

test("known keys stay in use while the key server is down, also after they got old", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
  const { provider, login } = await setup(t);
  assert.ok((await login(provider.token(provider.claims()))).auth);
  provider.override.set("/keys", { status: 500, body: "down" });
  t.mock.timers.tick(2 * 60 * 60_000);
  assert.ok((await login(provider.token(provider.claims()))).auth);
  assert.equal((await login(provider.token(provider.claims(), { key: "rs2" }))).status, 400);
  provider.override.clear();
  provider.published = ["rs2"];
  assert.ok((await login(provider.token(provider.claims(), { key: "rs2" }))).auth);
  assert.equal((await login(provider.token(provider.claims()))).status, 400);
});

test("a state is good for one callback, even when many come at once", async (t) => {
  const { begin, finish } = await setup(t);
  const { code, state } = await begin();
  assert.equal(good(await Promise.all(times(10, () => finish({ code, state })))), 1);
  assert.match((await finish({ code, state })).errors[0]!, /Expired or missing OAuth state/);
});

test("a login in the browser ends after ten minutes", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
  const { begin, finish } = await setup(t);
  const [first, second] = [await begin(), await begin()];
  t.mock.timers.tick(9 * 60_000);
  assert.ok((await finish(first)).auth);
  t.mock.timers.tick(61_000);
  assert.match((await finish(second)).errors[0]!, /Expired or missing OAuth state/);
});

test("codes and tokens of one login are no good for another", async (t) => {
  const { kit, provider, begin, finish } = await setup(t);
  const [mine, theirs] = [await begin(), await begin({ claims: { sub: "victim" } })];
  assert.match((await finish({ state: mine.state, code: theirs.code })).errors[0]!, /invalid_grant/);
  assert.match((await finish({ state: theirs.state, code: mine.code })).errors[0]!, /invalid_grant/);

  await kit.write("auth/oidc/config", { oidc_discovery_url: provider.url, oidc_client_id: "client", oidc_client_secret: SECRET, oidc_response_mode: "form_post", oidc_response_types: "id_token" });
  const redirect_uri = "http://v/v1/auth/oidc/oidc/callback";
  const start = async (): Promise<{ state: string; nonce: string }> => begin(undefined, { redirect_uri });
  const [a, b, c] = [await start(), await start(), await start()];
  const post = (state: string, idToken: string): Promise<Answer> => kit.login("oidc/oidc/callback", { state, id_token: idToken });
  await post(a.state, provider.idToken({ claims: {} }, b.nonce));
  assert.match((await finish({ state: a.state })).errors[0]!, /invalid nonce/);
  await post(b.state, provider.idToken({ claims: {} }, b.nonce));
  assert.equal(good(await Promise.all(times(5, () => finish({ state: b.state })))), 1);
  // What is too long for a token is not kept.
  await post(c.state, "x".repeat(100_000));
  assert.match((await finish({ state: c.state })).errors[0]!, /No code or id_token received/);
});

test("logins that nobody finishes don't fill the memory", () => {
  const pending = new PendingLogins();
  const one = { role: "r", redirectUri: `http://x/${"y".repeat(100_000)}`, nonce: "n", verifier: "v", clientNonce: "" };
  const states = times(2000, () => pending.add(one));
  assert.ok(pending.count < 400);
  assert.equal(pending.take(states[0]!), undefined);
  assert.equal(pending.take(states.at(-1)!), one);
  for (const state of states) pending.take(state);
  assert.equal(pending.count, 0);
});

test("a slow provider holds up nobody else, and its answers have a limit", async (t) => {
  const { provider, login, begin, finish } = await setup(t);
  const [slow, huge, loop] = [await begin(), await begin(), await begin()];
  provider.override.set("/token", { status: 200, body: "{}", delayMs: 700 });
  const waiting = finish(slow);
  const start = Date.now();
  assert.ok((await login(provider.token(provider.claims()))).auth);
  assert.ok(Date.now() - start < 600);
  assert.equal((await waiting).status, 400);
  provider.override.set("/token", { status: 200, body: `{"x":"${"x".repeat(5_000_000)}"}` });
  assert.ok((await finish(huge)).errors[0]!.length < 1000);
  provider.override.set("/token", { status: 200, body: "[".repeat(100_000) });
  assert.equal((await finish(loop)).status, 400);
  provider.override.set("/slow", { status: 200, body: "{}", delayMs: 5000 });
  await assert.rejects(callRemote(`${provider.url}/slow`, { timeoutMs: 100 }), /^RemoteError: Get "http/);
});

test("hostile tokens are refused quickly", async (t) => {
  const { provider, login } = await setup(t);
  const part = (value: string): string => Buffer.from(value).toString("base64url");
  const [head, body, end] = provider.token(provider.claims()).split(".") as [string, string, string];
  const hostile = [
    ".".repeat(500_000), "a".repeat(500_000), `${head}.${part("[".repeat(100_000))}.${end}`, `${part("{".repeat(100_000))}.${body}.${end}`, `${part('{"alg":"none"}')}.${body}.`, `${part('{"alg":"HS256"}')}.${body}.${end}`,
    `${head}.${body}.${end.slice(4)}`, `${head}.${part('{"sub":"admin","aud":"client"}')}.${end}`, `${part('{"alg":"RS256","crit":["x"],"x":1}')}.${body}.${end}`, `${part('{"__proto__":{"alg":"RS256"}}')}.${body}.${end}`, "\u0000.\u0000.\u0000",
  ];
  const start = Date.now();
  for (const jwt of hostile) assert.equal((await login(jwt)).status, 400, jwt.slice(0, 60));
  assert.ok(Date.now() - start < 3000);
});

test("a public key can't be used as a shared secret", async (t) => {
  const { kit, provider, login } = await setup(t);
  const pem = createPublicKey(provider.keys["rs1"]!).export({ type: "spki", format: "pem" }) as string;
  await kit.write("auth/jwt/config", { jwt_validation_pubkeys: pem });
  const { createHmac } = await import("node:crypto");
  const content = [{ alg: "HS256" }, provider.claims()].map((value) => Buffer.from(JSON.stringify(value)).toString("base64url")).join(".");
  for (const key of [pem, pem.trim()]) assert.equal((await login(`${content}.${createHmac("sha256", key).update(content).digest("base64url")}`)).status, 400);
  assert.ok((await login(provider.token(provider.claims()))).auth);
});

test("a configuration is stored as a whole or not at all", async (t) => {
  const { kit, provider, login } = await setup(t);
  const right = provider.token(provider.claims());
  const key = /\/config$/;
  kit.disk.fail = { when: "before", key };
  assert.equal((await kit.call("update", "auth/jwt/config", { jwks_url: `${provider.url}/keys`, bound_issuer: "other" })).status, 500);
  assert.ok((await login(right)).auth);
  await kit.crash();
  assert.ok((await login(right)).auth);
  kit.disk.fail = { when: "after", key };
  assert.equal((await kit.call("update", "auth/jwt/config", { jwks_url: `${provider.url}/keys`, bound_issuer: "other" })).status, 500);
  await kit.crash();
  assert.equal((await login(right)).status, 400);
});

test("changes of one role at the same time all count", async (t) => {
  const { kit } = await setup(t);
  const changes = { bound_subject: "s", groups_claim: "g", token_ttl: 60, token_max_ttl: 120, max_age: 5, oidc_scopes: ["a"], token_policies: ["p"], bound_audiences: ["x"] };
  await Promise.all(Object.entries(changes).map(([name, value]) => kit.write("auth/jwt/role/r", { role_type: "jwt", [name]: value })));
  const { data } = await kit.read("auth/jwt/role/r");
  for (const [name, value] of Object.entries(changes)) assert.deepEqual(data[name], value, name);
});

test("the log and the answers keep secrets to themselves", async (t) => {
  const { kit, provider, login, begin, finish } = await setup(t);
  await kit.write("auth/oidc/role/r", { user_claim: "sub", allowed_redirect_uris: BACK, verbose_oidc_logging: true });
  const jwt = provider.token(provider.claims());
  await login(jwt);
  await login(provider.token(provider.claims(), { key: "rs2" }));
  const answers = [await finish(await begin()), await finish(await begin({ claims: {}, tokenAnswer: { status: 500, body: "no" } })), await kit.read("auth/oidc/config")];
  provider.close();
  answers.push(await finish(await begin()));
  const all = kit.log.join("\n") + JSON.stringify(answers.map(({ data, errors }) => ({ data, errors })));
  for (const secret of [SECRET, jwt, jwt.split(".")[2]!]) assert.ok(!all.includes(secret));
});

// ---- Wrapped answers whose token is a JWT ---------------------------------------------------------------------------

async function wrap(kit: LoginKit): Promise<{ jwt: string; inner: string }> {
  const { wrapInfo } = await kit.core.handle({ id: uuid(), operation: "read", path: "sys/policies/acl/default", namespace: "", token: "root", data: {}, headers: {}, connection: undefined, wrapTtl: 300, wrapFormat: "jwt" });
  const jwt = wrapInfo!.token;
  return { jwt, inner: (JSON.parse(Buffer.from(jwt.split(".")[1]!, "base64url").toString()) as { jti: string }).jti };
}

test("of many who unwrap a JWT only one gets the content", async (t) => {
  const { kit } = await setup(t);
  const { jwt, inner } = await wrap(kit);
  const answers = await Promise.all(times(16, (i) => kit.call("update", "sys/wrapping/unwrap", { token: i % 2 ? jwt : inner })));
  assert.equal(answers.filter((answer) => answer.status === 200).length, 1);
});

test("the key of wrapped tokens outlives a restart, and only its signature counts", async (t) => {
  const { kit } = await setup(t);
  const [first, second] = [await wrap(kit), await wrap(kit)];
  await kit.crash();
  assert.equal((await kit.call("update", "sys/wrapping/lookup", { token: first.jwt })).status, 200);
  assert.equal((await kit.call("update", "sys/wrapping/unwrap", { token: first.jwt })).status, 200);
  const [head, body, end] = second.jwt.split(".") as [string, string, string];
  const other = await setup(t);
  const strange = await wrap(other.kit);
  for (const token of [`${head}.${body}.${end.slice(0, -8)}AAAAAAAA`, `${head}.${body}.`, `${head}.${body}.${strange.jwt.split(".")[2]}`, strange.jwt, `${Buffer.from('{"alg":"none"}').toString("base64url")}.${body}.`]) {
    assert.notEqual((await kit.call("update", "sys/wrapping/unwrap", { token })).status, 200);
  }
  assert.equal((await kit.call("update", "sys/wrapping/unwrap", { token: second.jwt })).status, 200);
});
