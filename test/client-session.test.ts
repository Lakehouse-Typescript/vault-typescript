import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, it, mock } from "node:test";
import { VaultClient, isVaultError, type AuthInfo } from "../src/client/index.ts";
import { FakeTransport, type FakeAnswer } from "./client-support.ts";

/** Lets every promise that can go on do so. */
async function settle(): Promise<void> {
  for (let i = 0; i < 30; i++) await new Promise((resolve) => setImmediate(resolve));
}

async function pass(seconds: number): Promise<void> {
  for (let i = 0; i < seconds * 10; i++) {
    mock.timers.tick(100);
    if (i % 5 === 0) await settle();
  }
  await settle();
}

interface Server {
  readonly vault: VaultClient;
  readonly calls: string[];
  /** Answers in place of the usual ones, by path. */
  readonly special: Map<string, () => FakeAnswer>;
  valid: string;
}

/** A small server with logins, leases and one secret. */
function server(ttl = 60, maxRenewals = 2): Server {
  let logins = 0;
  let leases = 0;
  let left = maxRenewals;
  const auth = (token: string, duration = ttl): FakeAnswer => ({ body: { auth: { client_token: token, accessor: `acc-${token}`, policies: ["default"], token_policies: ["default"], metadata: null, lease_duration: duration, renewable: true, entity_id: "", token_type: "service", orphan: true, num_uses: 0 } } });
  const state: Server = {
    calls: [], special: new Map(), valid: "",
    vault: new VaultClient({
      address: "http://a.test", retries: 0, transport: new FakeTransport((call) => {
        const path = call.path.replace("/v1/", "");
        const token = call.headers["X-Vault-Token"];
        state.calls.push(path);
        const special = state.special.get(path);
        if (special) return special();
        if (path.startsWith("auth/approle/login")) {
          left = maxRenewals;
          state.valid = `t${++logins}`;
          return auth(state.valid);
        }
        if (token !== state.valid) return { status: 403, body: { errors: ["permission denied", "invalid token"] } };
        if (path === "auth/token/renew-self") return auth(token!, left-- > 0 ? ttl : ttl / 4);
        if (path === "auth/token/revoke-self") { state.valid = ""; return { status: 204 }; }
        if (path === "database/creds/app") return { body: { lease_id: `database/creds/app/${++leases}`, lease_duration: ttl, renewable: true, data: { username: `u${leases}`, password: "p" } } };
        if (path === "sys/leases/renew") return left-- > 0 ? { body: { lease_id: (JSON.parse(String(call.body)) as { lease_id: string }).lease_id, lease_duration: ttl, renewable: true } } : { status: 400, body: { errors: ["past the max TTL, cannot renew"] } };
        if (path === "sys/leases/revoke") { state.calls.push(`revoked ${(JSON.parse(String(call.body)) as { lease_id: string }).lease_id}`); return { status: 204 }; }
        return { body: { data: { data: { n: 1 }, metadata: { version: 1 } } } };
      }),
    }),
  };
  return state;
}

const credentials = { roleId: "r", secretId: "s" };

beforeEach(() => mock.timers.enable({ apis: ["setTimeout", "Date"], now: Date.parse("2026-01-01") }));
afterEach(() => mock.timers.reset());

describe("sessions", () => {
  it("renews in time, and logs in again near the longest life", async () => {
    const state = server();
    const session = await state.vault.login.approle(credentials);
    const events: string[] = [];
    session.on("renewed", (info) => events.push(`renewed ${info.leaseDuration}`));
    session.on("login", (info) => events.push(`login ${info.clientToken}`));
    session.on("failed", () => events.push("failed"));
    await pass(35);
    assert.deepEqual(events, []);
    await pass(8);
    assert.deepEqual(events, ["renewed 60"]);
    await pass(95);
    assert.deepEqual(events, ["renewed 60", "renewed 60", "renewed 15", "login t2"]);
    assert.equal(await state.vault.currentToken(), "t2");
    assert.equal(session.token, "t2");
    await session.close();
    assert.equal(state.valid, "");
    const count = state.calls.length;
    await pass(200);
    assert.equal(state.calls.length, count);
    await assert.rejects(session.renew(), (error) => isVaultError(error, "ABORTED"));
  });

  it("logs in once when the server refuses the token of many calls", async () => {
    const state = server();
    await state.vault.login.approle(credentials);
    state.valid = "someone else";
    const secrets = await Promise.all(Array.from({ length: 5 }, () => state.vault.kv().readOrThrow("a")));
    assert.equal(secrets.length, 5);
    assert.equal(state.calls.filter((path) => path === "auth/approle/login").length, 2);
  });

  it("reads changing credentials for each login, and keeps trying", async () => {
    const state = server();
    const given: string[] = [];
    const session = await state.vault.login.approle(async () => { given.push(`s${given.length}`); return { roleId: "r", secretId: given.at(-1)! }; });
    const events: string[] = [];
    session.on("failed", (error) => events.push(isVaultError(error) ? error.code : "?"));
    session.on("expired", () => events.push("expired"));
    session.on("login", () => events.push("login"));
    state.special.set("auth/token/renew-self", () => ({ status: 403, body: { errors: ["permission denied"] } }));
    state.special.set("auth/approle/login", () => ({ status: 500, body: { errors: ["down"] } }));
    await pass(70);
    assert.ok(events.includes("expired"));
    assert.equal(events.filter((event) => event === "expired").length, 1);
    assert.ok(events.filter((event) => event === "SERVER_ERROR").length > 2);
    state.special.clear();
    await pass(35);
    assert.equal(events.at(-1), "login");
    assert.ok(given.length > 3);
    assert.equal((await state.vault.kv().read<{ n: number }>("a"))?.data.n, 1);
    await state.vault.close();
  });

  it("asks for the second factor", async () => {
    const state = server();
    state.special.set("auth/approle/login", () => ({ body: { auth: { client_token: "", accessor: "", policies: null, mfa_requirement: { mfa_request_id: "q", mfa_constraints: { My_Rule: { any: [{ type: "totp", id: "m", uses_passcode: true }] } } } } } }));
    state.special.set("sys/mfa/validate", () => { state.valid = "after"; return { body: { auth: { client_token: "after", accessor: "x", policies: ["default"], lease_duration: 0, renewable: false } } }; });
    await assert.rejects(state.vault.login.approle(credentials), (error) => isVaultError(error, "MFA_REQUIRED"));
    const session = await state.vault.login.approle(credentials, { mfa: ({ mfaConstraints }) => ({ [mfaConstraints["My_Rule"]!.any[0]!.id]: ["123456"] }) });
    assert.equal(session.token, "after");
    assert.equal(session.expiresAt, undefined);
  });

  it("keeps a given token, and leaves it alive at the end", async () => {
    const state = server();
    state.valid = "mine";
    state.special.set("auth/token/lookup-self", () => ({ body: { data: { accessor: "a", policies: ["root"], ttl: 60, renewable: true, type: "service", meta: { some_key: "x" } } } }));
    const session = await state.vault.login.token("mine");
    assert.deepEqual(session.info.metadata, { some_key: "x" });
    await pass(45);
    assert.equal(state.calls.at(-1), "auth/token/renew-self");
    await state.vault.close();
    assert.equal(state.valid, "mine");
  });

  it("runs own logins", async () => {
    const state = server();
    const enter = async (): Promise<AuthInfo | undefined> => (await state.vault.request("POST", "auth/approle/login", { token: null, body: {} })).auth;
    const session = await state.vault.login.custom(enter, { keepAlive: false, revokeOnClose: false });
    await pass(100);
    assert.deepEqual(state.calls, ["auth/approle/login"]);
    await session.renew();
    await state.vault.close();
    assert.equal(state.valid, "t1");
    await assert.rejects(state.vault.login.custom(async () => undefined), (error) => isVaultError(error, "INVALID_RESPONSE"));
  });
});

describe("leases", () => {
  it("keeps one lease until the server refuses", async () => {
    const state = server();
    await state.vault.login.approle(credentials, { keepAlive: false });
    const user = await state.vault.database().createCredentials("app");
    const lease = state.vault.keepLease(user.lease);
    const events: string[] = [];
    lease.on("renewed", () => events.push("renewed"));
    lease.on("failed", () => events.push("failed"));
    lease.on("expired", () => events.push("expired"));
    await pass(130);
    assert.deepEqual(events, ["renewed", "renewed", "failed"]);
    await pass(60);
    assert.deepEqual(events, ["renewed", "renewed", "failed", "expired"]);
    await lease.close();
    assert.ok(!state.calls.some((call) => call.startsWith("revoked")));
    const other = state.vault.keepLease(user.lease);
    await other.close();
    assert.equal(state.calls.at(-1), "revoked database/creds/app/1");
    assert.throws(() => state.vault.keepLease({ id: "", duration: 0, renewable: false }), (error) => isVaultError(error, "INVALID_ARGUMENT"));
  });

  it("brings new users before the old ones end, and ends them all", async () => {
    const state = server();
    await state.vault.login.approle(credentials, { keepAlive: false });
    const watched = await state.vault.watchSecret(() => state.vault.database().createCredentials("app"));
    const seen: string[] = [];
    void (async () => { for await (const user of watched) seen.push(user.username); seen.push("end"); })();
    await pass(130);
    assert.deepEqual(seen, ["u1", "u2"]);
    assert.equal(watched.value.username, "u2");
    assert.ok(watched.expiresAt!.getTime() > Date.now());
    // A new login ends all leases of the old token.
    state.vault.setToken("t1");
    await settle();
    assert.equal(watched.value.username, "u3");
    await state.vault.close();
    await settle();
    assert.equal(seen.at(-1), "end");
    assert.ok(state.calls.includes("revoked database/creds/app/3"));
    assert.equal(state.calls.at(-1), "auth/token/revoke-self");
  });

  it("closes without the right to end leases", async () => {
    const state = server();
    await state.vault.login.approle(credentials, { keepAlive: false });
    state.special.set("sys/leases/revoke", () => ({ status: 403, body: { errors: ["permission denied"] } }));
    const watched = await state.vault.watchSecret(() => state.vault.database().createCredentials("app"));
    const errors: unknown[] = [];
    watched.on("failed", (error) => errors.push(error));
    await watched.close();
    assert.ok(errors.length === 1 && isVaultError(errors[0], "PERMISSION_DENIED"));
  });

  it("looks at other secrets from time to time", async () => {
    const state = server();
    state.vault.setToken(state.valid = "x");
    let n = 1;
    let down = false;
    state.special.set("secret/data/a", () => down ? { status: 500 } : { body: { data: { data: { n }, metadata: { version: n } } } });
    const watched = await state.vault.watchSecret(() => state.vault.kv().readOrThrow<{ n: number }>("a"), { interval: 10_000 });
    const events: (number | string)[] = [];
    watched.on("change", (secret) => events.push(secret.data.n));
    watched.on("failed", () => events.push("failed"));
    await pass(25);
    assert.deepEqual(events, []);
    assert.equal(state.calls.length, 3);
    n = 2;
    await pass(10);
    assert.deepEqual(events, [2]);
    down = true;
    await pass(12);
    assert.ok((events as unknown[]).includes("failed"));
    assert.equal(watched.value.data.n, 2);
    down = false;
    n = 3;
    assert.equal((await watched.refresh()).data.n, 3);
    await watched.close();
    const count = state.calls.length;
    await pass(30);
    assert.equal(state.calls.length, count);
  });

  it("replaces certificates before they end", async () => {
    const state = server();
    state.vault.setToken(state.valid = "x");
    let serial = 0;
    state.special.set("pki/issue/web", () => ({ body: { data: { certificate: "c", serial_number: String(++serial), expiration: Math.floor(Date.now() / 1000) + 100 } } }));
    const watched = await state.vault.watchSecret(() => state.vault.pki().issue("web", { commonName: "a" }));
    await pass(75);
    assert.equal(watched.value.serialNumber, "2");
    await watched.close();
  });
});
