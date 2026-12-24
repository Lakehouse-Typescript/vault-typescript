import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { createServer, type IncomingMessage } from "node:http";
import { test, type TestContext } from "node:test";
import { askDuo, askOkta, askPing, type RemoteOptions } from "../src/builtin/identity/mfa/remote.ts";
import type { DuoMethod, OktaMethod, PingMethod } from "../src/builtin/identity/mfa/space.ts";
import { callRemote } from "../src/builtin/credential/remote.ts";
import { decodeBase32, encodeBase32, totpCode, type TotpKey } from "../src/crypto/totp.ts";
import { uuid } from "../src/util/random.ts";
import { LoginKit, type Answer } from "./login-kit.ts";

interface Setup {
  kit: LoginKit;
  method: string;
  entity: string;
  /** Codes of the user's device, for now or for a neighbouring moment. */
  code: (steps?: number) => string;
}

async function setup(t: TestContext, options: Record<string, unknown> = {}): Promise<Setup> {
  const kit = await LoginKit.start(t, { up: "userpass" });
  await kit.write("auth/up/users/joe", { password: "pw" });
  const entity = (await kit.login("up/login/joe", { password: "pw" })).auth!.entityId!;
  const method = (await kit.write("identity/mfa/method/totp", { issuer: "test", method_name: "app", period: 3600, ...options })).data.method_id as string;
  const { url } = (await kit.write("identity/mfa/method/totp/admin-generate", { entity_id: entity, method_id: method })).data;
  await kit.write("identity/mfa/login-enforcement/all", { mfa_method_ids: [method], auth_method_types: ["userpass"] });
  const query = new URL(url).searchParams;
  const key: TotpKey = { secret: encodeBase32(decodeBase32(query.get("secret")!)), algorithm: "SHA1", digits: 6, period: 3600, skew: 1 };
  return { kit, method, entity, code: (steps = 0) => totpCode(key, Date.now() + steps * 3_600_000) };
}

const begin = async (kit: LoginKit): Promise<string> => (await kit.login("up/login/joe", { password: "pw" })).auth!.mfaRequirement!.mfa_request_id;
const finish = (kit: LoginKit, id: string, method: string, code: string): Promise<Answer> => kit.call("update", "sys/mfa/validate", { mfa_request_id: id, mfa_payload: { [method]: [code] } }, { token: "" });

test("a login waits for its second factor and then gets one token", async (t) => {
  const { kit, method, code } = await setup(t);
  const first = await kit.login("up/login/joe", { password: "pw" });
  assert.equal(first.auth!.clientToken, undefined);
  assert.equal(first.auth!.entityId, undefined);
  assert.equal(first.auth!.mfaRequirement!.mfa_constraints["all"]!.any![0]!.id, method);
  const id = first.auth!.mfaRequirement!.mfa_request_id;
  const answers = await Promise.all(Array.from({ length: 8 }, () => finish(kit, id, method, code())));
  assert.equal(answers.filter((a) => a.auth?.clientToken).length, 1);
  assert.deepEqual((await finish(kit, id, method, code())).errors, ["invalid request ID"]);
});

test("a code works for one login only, also when two logins use it at once", async (t) => {
  const { kit, method, code } = await setup(t);
  const ids = [await begin(kit), await begin(kit), await begin(kit)];
  const answers = await Promise.all(ids.map((id) => finish(kit, id, method, code())));
  assert.equal(answers.filter((a) => a.auth?.clientToken).length, 1);
  assert.equal(answers.filter((a) => a.status === 403).length, 2);
  assert.ok((await finish(kit, await begin(kit), method, code(1))).auth?.clientToken, "the next code still works");
});

test("wrong codes run into the limit, and the right one does not help then", async (t) => {
  const { kit, method, code } = await setup(t, { max_validation_attempts: 3 });
  const id = await begin(kit);
  const wrong = code() === "000000" ? "000001" : "000000";
  const texts = await Promise.all(Array.from({ length: 6 }, () => finish(kit, id, method, wrong)));
  assert.equal(texts.filter((a) => a.errors[0]!.includes("failed to validate TOTP passcode")).length, 3);
  assert.match((await finish(kit, id, method, code())).errors[0]!, /maximum TOTP validation attempts 4 exceeded the allowed attempts 3/);
});

test("the header finishes a login in one step and tells nothing about its failure", async (t) => {
  const { kit, method, code } = await setup(t);
  const login = (header: string): Promise<{ auth: { clientToken?: string } | undefined }> => kit.core.handle({
    id: uuid(), operation: "update", path: "auth/up/login/joe", namespace: "", token: "", data: { password: "pw" }, headers: { "x-vault-mfa": header }, connection: undefined,
  });
  await assert.rejects(login(`${method}:000000`), { status: 403, errors: ["permission denied"] });
  assert.ok((await login(`other:1, app:${code()}`)).auth?.clientToken);
  await assert.rejects(login(`__proto__:${code(1)}`), { status: 403 });
  await assert.rejects(login(":1"), { status: 400 });
});

test("secrets of second factors survive a restart, waiting logins do not", async (t) => {
  const { kit, method, code, entity } = await setup(t);
  const id = await begin(kit);
  await kit.crash();
  assert.deepEqual((await finish(kit, id, method, code())).errors, ["invalid request ID"]);
  assert.ok((await finish(kit, await begin(kit), method, code())).auth?.clientToken);
  await kit.write("identity/mfa/method/totp/admin-destroy", { entity_id: entity, method_id: method });
  assert.match((await finish(kit, await begin(kit), method, code(1))).errors[0]!, /not present in entity/);
  assert.ok(!kit.log.join("\n").includes(code()), "no code in the log");
});

test("a picture of a code has a largest size", async (t) => {
  const { kit } = await setup(t);
  const make = async (qr_size: number): Promise<number> => (await kit.call("update", "identity/mfa/method/totp", { issuer: "x", qr_size })).status;
  assert.deepEqual([await make(8192), await make(8193), await make(2 ** 31)], [200, 400, 400]);
});

test("hostile payloads are refused", async (t) => {
  const { kit, method } = await setup(t);
  const id = await begin(kit);
  const send = (payload: unknown): Promise<Answer> => kit.call("update", "sys/mfa/validate", { mfa_request_id: id, mfa_payload: payload }, { token: "" });
  for (const payload of [{}, { constructor: ["1"] }, { [method]: "123456" }, { [method]: [{}] }, { [method]: [null] }, { [method]: Array(5_000).fill("1") }, { [method]: ["1".repeat(1_000_000)] }, JSON.parse('{"__proto__":["1"]}')]) {
    const { status, auth } = await send(payload);
    assert.ok((status === 400 || status === 403) && !auth, JSON.stringify(payload).slice(0, 60));
  }
});

// ---- Services --------------------------------------------------------------------------------------------------

interface Seen {
  readonly verb: string;
  readonly url: URL;
  readonly headers: IncomingMessage["headers"];
  readonly body: string;
}

/** A local server in place of the service. Calls to any host end there. */
async function fake(t: TestContext, answer: (seen: Seen) => unknown): Promise<{ options: RemoteOptions; seen: Seen[] }> {
  const seen: Seen[] = [];
  const server = createServer((request, response) => {
    let body = "";
    request.on("data", (part) => (body += part)).on("end", () => {
      const call: Seen = { verb: request.method!, url: new URL(request.url!, "http://service"), headers: request.headers, body };
      seen.push(call);
      const out = answer(call);
      if (out === undefined) response.statusCode = 404;
      response.end(typeof out === "string" ? out : JSON.stringify(out ?? {}));
    });
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  t.after(() => server.close());
  const { port } = server.address() as { port: number };
  return { seen, options: { call: (url, call) => callRemote(url.replace(/^https:\/\/[^/]+/, `http://127.0.0.1:${port}`), call), pause: 5, patience: 200 } };
}

const JOE = { username: "joe", passcode: "", address: "10.0.0.1" };

test("Duo: calls are signed and a push message is waited for", async (t) => {
  const method = { type: "duo", id: "1", namespaceId: "root", name: "", usernameFormat: "", integrationKey: "IKEY", secretKey: "SKEY", apiHostname: "api-1.Duo.example", pushInfo: "from=login%20page", usePasscode: false } satisfies DuoMethod;
  let state = "waiting";
  let known = "auth";
  const { options, seen } = await fake(t, ({ verb, url, headers, body }) => {
    const signed = [headers["date"], verb, "api-1.duo.example", url.pathname, verb === "GET" ? url.search.slice(1) : body].join("\n");
    const expected = `Basic ${Buffer.from(`IKEY:${createHmac("sha1", "SKEY").update(signed).digest("hex")}`).toString("base64")}`;
    if (headers["authorization"] !== expected) return { stat: "FAIL", message: "Invalid signature in request credentials" };
    const response = { "/auth/v2/check": { time: 1 }, "/auth/v2/preauth": { result: known, status_msg: "Account is active" }, "/auth/v2/auth": body.includes("async") ? { txid: "t 1" } : { result: body.includes("passcode=123456") ? "allow" : "deny", status_msg: "Incorrect passcode" }, "/auth/v2/auth_status": { result: state, status_msg: `Login ${state}` } }[url.pathname];
    if (url.pathname === "/auth/v2/auth_status" && state === "waiting" && seen.length > 5) state = "allow";
    return { stat: "OK", response };
  });
  await askDuo(method, JOE, options);
  assert.equal(seen.at(-1)!.url.searchParams.get("txid"), "t 1");
  assert.equal(new URLSearchParams(seen[2]!.body).get("pushinfo"), method.pushInfo);
  state = "deny";
  await assert.rejects(askDuo(method, JOE, options), /Login deny/);
  state = "never";
  await assert.rejects(askDuo(method, JOE, options), /in time/);
  await askDuo(method, { ...JOE, passcode: "123456" }, options);
  await assert.rejects(askDuo(method, { ...JOE, passcode: "1" }, options), /Incorrect passcode/);
  known = "deny";
  await assert.rejects(askDuo(method, JOE, options), /Account is active/);
  known = "enroll";
  await assert.rejects(askDuo(method, JOE, options));
  known = "allow";
  await askDuo(method, JOE, options);
  await assert.rejects(askDuo({ ...method, secretKey: "other" }, JOE, options), /Invalid signature/);
});

test("Okta: the push message decides, and names can't change the filter", async (t) => {
  const method = { type: "okta", id: "1", namespaceId: "root", name: "", usernameFormat: "", orgName: "org", apiToken: "TOKEN", baseUrl: "okta.example", production: true, primaryEmail: false } satisfies OktaMethod;
  let result = "SUCCESS";
  const { options, seen } = await fake(t, ({ verb, url }) => new Map<string, unknown>(Object.entries({
    "GET /api/v1/users": [{ id: "u/1" }], "GET /api/v1/users/u%2F1/factors": [{ id: "x", factorType: "sms" }, { id: "f", factorType: "push" }],
    "POST /api/v1/users/u%2F1/factors/f/verify": { factorResult: "WAITING", _links: { poll: { href: "https://evil.example/transactions/t" } } }, "GET /api/v1/users/u%2F1/factors/f/transactions/t": { factorResult: result },
  })).get(`${verb} ${url.pathname}`));
  await askOkta(method, { ...JOE, username: 'joe" or "a" eq "a' }, options);
  assert.equal(seen[0]!.url.searchParams.get("filter"), 'profile.login eq "joe\\" or \\"a\\" eq \\"a"');
  assert.ok(seen.every((call) => call.headers["authorization"] === "SSWS TOKEN"));
  for (const [answer, text] of [["REJECTED", /explicitly rejected/], ["WAITING", /canceled/], ["ODD", /unknown status code/]] as const) {
    result = answer;
    await assert.rejects(askOkta(method, JOE, options), text);
  }
});

test("PingID: only answers signed with the shared key count", async (t) => {
  const key = Buffer.from("0123456789abcdef0123456789abcdef");
  const method = { type: "pingid", id: "1", namespaceId: "root", name: "", usernameFormat: "", key: key.toString("base64"), useSignature: true, token: "TOKEN", idpUrl: "https://idp.example/pingid", orgAlias: "org", adminUrl: "", authenticatorUrl: "" } satisfies PingMethod;
  const sign = (claims: unknown, header: Record<string, unknown> = {}, secret = key): string => {
    const text = [{ alg: "HS256", org_alias: "org", token: "TOKEN", ...header }, claims].map((part) => Buffer.from(JSON.stringify(part)).toString("base64url")).join(".");
    return `${text}.${createHmac("sha256", secret).update(text).digest("base64url")}`;
  };
  const good = { responseBody: { errorId: 200 } };
  let answer = sign(good);
  const { options, seen } = await fake(t, () => answer);
  await askPing(method, JOE, options);
  const [head, claims, signature] = seen[0]!.body.split(".") as [string, string, string];
  assert.equal(createHmac("sha256", key).update(`${head}.${claims}`).digest("base64url"), signature);
  assert.equal(JSON.parse(Buffer.from(claims, "base64url").toString()).reqBody.userName, "joe");
  for (const [text, problem] of [
    [sign(good, {}, Buffer.from("other")), /signature is invalid/], [sign(good, { alg: "none" }), /unexpected signing method "none"/], [sign(good, { token: "x" }), /invalid token/], [sign(good, { org_alias: "x" }), /invalid org_alias/],
    [sign({ responseBody: { errorId: 1, errorMsg: "no such user" } }), /no such user/], [sign({ responseBody: { errorId: "200" } }), /./], [sign({ ...good, exp: 1 }), /expired/], [sign({}), /./], ["", /segments/], ["a.b.c", /./],
  ] as const) {
    answer = text;
    await assert.rejects(askPing(method, JOE, options), problem);
  }
});
