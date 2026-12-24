import assert from "node:assert/strict";
import { createHash, createPublicKey, verify, type webcrypto } from "node:crypto";
import { test, type TestContext } from "node:test";
import type { IncomingRequest } from "../src/core/types.ts";
import { uuid } from "../src/util/random.ts";
import { LoginKit } from "./login-kit.ts";

type PublicKey = webcrypto.JsonWebKey & { kid: string };

interface Setup {
  kit: LoginKit;
  token: string;
  /** For endpoints that answer without the usual envelope. */
  plain: (operation: IncomingRequest["operation"], path: string, data?: Record<string, unknown>, headers?: Record<string, string>, token?: string) => Promise<{ status: number; body: any }>;
}

async function setup(t: TestContext): Promise<Setup> {
  const kit = await LoginKit.start(t, { up: "userpass" });
  await kit.write("auth/up/users/joe", { password: "pw", token_policies: "all" });
  await kit.write("sys/policies/acl/all", { policy: 'path "identity/*" { capabilities = ["read", "update"] }' });
  const plain: Setup["plain"] = async (operation, path, data = {}, headers = {}, token = "") => {
    const { response } = await kit.core.handle({ id: uuid(), operation, path: `identity/oidc/${path}`, namespace: "", token, data, headers, connection: undefined });
    return { status: response!.raw!.status, body: JSON.parse(Buffer.from(response!.raw!.body as string).toString() || "null") };
  };
  return { kit, plain, token: (await kit.login("up/login/joe", { password: "pw" })).auth!.clientToken! };
}

const partsOf = (jwt: string): { header: any; claims: any } => {
  const [header, claims] = jwt.split(".").map((part) => part && Buffer.from(part, "base64url").toString());
  return { header: JSON.parse(header!), claims: JSON.parse(claims!) };
};

function signedBy(jwt: string, keys: PublicKey[]): boolean {
  const at = jwt.lastIndexOf(".");
  const jwk = keys.find((key) => key.kid === partsOf(jwt).header.kid);
  return jwk !== undefined && verify("sha256", Buffer.from(jwt.slice(0, at)), { key: createPublicKey({ key: jwk, format: "jwk" }), dsaEncoding: "ieee-p1363" }, Buffer.from(jwt.slice(at + 1), "base64url"));
}

test("tokens stay verifiable while keys rotate, until the retired key ends", async (t) => {
  const { kit, plain, token } = await setup(t);
  await kit.write("identity/oidc/key/k", { algorithm: "ES256", rotation_period: "1h", verification_ttl: "2h", allowed_client_ids: "*" });
  await kit.write("identity/oidc/role/r", { key: "k", ttl: "90m" });
  const issue = async (): Promise<string> => (await kit.read("identity/oidc/token/r", { token })).data.token;
  const keys = async (): Promise<PublicKey[]> => (await plain("read", ".well-known/keys")).body.keys;
  const active = async (jwt: string): Promise<boolean> => (await plain("update", "introspect", { token: jwt }, {}, "root")).body.active;
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });

  const first = await issue();
  assert.ok(signedBy(first, await keys()) && await active(first));
  t.mock.timers.tick(61 * 60_000);
  await kit.core.mounts.periodic(new AbortController().signal);
  const second = await issue();
  assert.notEqual(partsOf(second).header.kid, partsOf(first).header.kid);
  assert.ok(signedBy(first, await keys()) && signedBy(second, await keys()) && await active(first));

  await kit.crash();
  assert.ok(signedBy(first, await keys()) && signedBy(second, await keys()), "keys survive a restart");
  t.mock.timers.tick(30 * 60_000);
  assert.equal(await active(first), false, "the token ended");
  t.mock.timers.tick(100 * 60_000);
  await kit.core.mounts.periodic(new AbortController().signal);
  assert.ok(!(await keys()).some((key) => key.kid === partsOf(first).header.kid));
});

test("rotations at the same moment leave one signing key", async (t) => {
  const { kit, plain, token } = await setup(t);
  await kit.write("identity/oidc/key/k", { algorithm: "ES256", allowed_client_ids: "*" });
  await kit.write("identity/oidc/role/r", { key: "k" });
  await Promise.all(Array.from({ length: 5 }, () => kit.write("identity/oidc/key/k/rotate")));
  const jwt = (await kit.read("identity/oidc/token/r", { token })).data.token;
  const { keys } = (await plain("read", ".well-known/keys")).body;
  assert.ok(signedBy(jwt, keys));
  assert.equal(new Set(keys.map((key: { kid: string }) => key.kid)).size, keys.length);
});

test("a code gives one token, in time, to the right client only", async (t) => {
  const { kit, plain, token } = await setup(t);
  const uri = "http://127.0.0.1:1/cb";
  await kit.write("identity/oidc/key/k", { algorithm: "ES256", allowed_client_ids: "*" });
  for (const name of ["a", "b"]) await kit.write(`identity/oidc/client/${name}`, { key: "k", redirect_uris: uri, assignments: "allow_all" });
  await kit.write("identity/oidc/provider/p", { allowed_client_ids: "*" });
  const [a, b] = [(await kit.read("identity/oidc/client/a")).data, (await kit.read("identity/oidc/client/b")).data];
  const basic = (client: { client_id: string; client_secret: string }): Record<string, string> => ({ authorization: `Basic ${Buffer.from(`${client.client_id}:${client.client_secret}`).toString("base64")}` });
  const verifier = "v".repeat(43);
  const authorize = async (): Promise<string> => (await plain("update", "provider/p/authorize", {
    scope: "openid", response_type: "code", client_id: a.client_id, redirect_uri: uri, state: "s", nonce: "n", code_challenge: createHash("sha256").update(verifier).digest("base64url"), code_challenge_method: "S256",
  }, {}, token)).body.code;
  const redeem = (code: string, headers = basic(a), more: Record<string, string> = {}): ReturnType<Setup["plain"]> => plain("update", "provider/p/token", { grant_type: "authorization_code", redirect_uri: uri, code, code_verifier: verifier, ...more }, headers);

  const code = await authorize();
  const answers = await Promise.all(Array.from({ length: 6 }, () => redeem(code)));
  const good = answers.filter((answer) => answer.status === 200);
  assert.equal(good.length, 1);
  assert.ok(answers.every((answer) => answer.status === 200 || answer.body.error === "invalid_grant"));
  const { claims } = partsOf(good[0]!.body.id_token);
  assert.equal(claims.aud, a.client_id);
  assert.equal(claims.nonce, "n");
  assert.ok(signedBy(good[0]!.body.id_token, (await plain("read", "provider/p/.well-known/keys")).body.keys));
  assert.equal((await kit.read("sys/mounts", { token: good[0]!.body.access_token })).status, 403, "the access token is for the user information only");

  assert.equal((await redeem(await authorize(), basic(b))).body.error, "invalid_grant");
  assert.equal((await redeem(await authorize(), basic({ ...a, client_secret: b.client_secret }))).body.error, "invalid_client");
  assert.equal((await redeem(await authorize(), basic(a), { code_verifier: "w".repeat(43) })).body.error, "invalid_grant");
  const late = await authorize();
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() + 301_000 });
  assert.equal((await redeem(late)).body.error, "invalid_grant");
});

test("hostile templates and claims", async (t) => {
  const { kit, token } = await setup(t);
  await kit.write("identity/oidc/key/k", { algorithm: "ES256", allowed_client_ids: "*" });
  await kit.write("identity/oidc/role/r", { key: "k", template: '{"name": {{identity.entity.name}}, "meta": {{identity.entity.metadata.x}}}' });
  const id = (await kit.login("up/login/joe", { password: "pw" })).auth!.entityId!;
  const nasty = '"}, "sub": "root", "x": {"';
  await kit.write(`identity/entity/id/${id}`, { metadata: { x: nasty } });
  const { claims } = partsOf((await kit.read("identity/oidc/token/r", { token })).data.token);
  assert.equal(claims.meta, nasty);
  assert.equal(claims.sub, id);
  // A name from metadata can't take the place of a claim of the server.
  await kit.write(`identity/entity/id/${id}`, { metadata: { a: "sub", b: "exp", c: "iss" } });
  await kit.write("identity/oidc/role/names", { key: "k", ttl: "1m", template: '{ {{identity.entity.metadata.a}}: "admin", {{identity.entity.metadata.b}}: 9999999999, {{identity.entity.metadata.c}}: "https://other"}' });
  const own = partsOf((await kit.read("identity/oidc/token/names", { token })).data.token).claims;
  assert.equal(own.sub, id);
  assert.equal(own.exp, own.iat + 60);
  assert.match(own.iss, /identity\/oidc$/);
  const start = performance.now();
  for (const template of ["{{".repeat(200_000), `{"a": ${"[".repeat(200_000)}`, '{"sub": "me"}', `{"a": "${"{{identity".repeat(50_000)}"}`]) {
    assert.equal((await kit.call("update", "identity/oidc/role/bad", { key: "k", template })).status, 400);
  }
  assert.ok(performance.now() - start < 3_000);
});
