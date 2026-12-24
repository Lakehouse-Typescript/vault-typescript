// Compares logins with signed tokens and with a browser, both against the provider in auth-jwt-provider.ts.
// Usage: node test/compat/auth-jwt-live.ts <reference-url> <our-url> <port>
// The servers run on this machine, with the root token "root". Mounts below auth/live-* are replaced.
import { createPublicKey } from "node:crypto";
import { publicJwk, signJose } from "../../src/crypto/jwt.ts";
import type { Answer } from "./compare.ts";
import { FakeProvider, type Person, type TokenOptions } from "./auth-jwt-provider.ts";
import { Both, caller, sides, type Call } from "./live.ts";

type Claims = Record<string, unknown>;

const { reference, ours, port } = sides();
const p = await new FakeProvider().listen(port);
const seen = (): unknown => p.seen.splice(0).map(({ method, path, headers, body }) => ({ method, path, body, authorization: headers["authorization"] ?? "", type: headers["content-type"] ?? "", accept: headers["accept"] ?? "" }));
const both = new Both(reference, ours, seen);
const JWT = "auth/live-jwt";
const OIDC = "auth/live-oidc";
const BACK = "http://localhost:8250/oidc/callback";
const PAIRS = "the real server fetches the key sets of jwks_pairs twice, and in a new order every time";
const now = Math.floor(Date.now() / 1000);
const pem = (name: string): string => createPublicKey(p.keys[name]!).export({ type: "spki", format: "pem" }) as string;
const provider = (more: Claims = {}): Claims => ({ oidc_discovery_url: p.url, oidc_client_id: "client", oidc_client_secret: "hush", ...more });

async function mount(path: string, type: string): Promise<void> {
  await both.send("DELETE", `sys/${path}`);
  await both.send("POST", `sys/${path}`, { type });
}

async function config(body: Claims, path = JWT): Promise<void> {
  await both.send("POST", `${path}/config`, body);
}

async function role(body: Claims, path = JWT): Promise<void> {
  await both.send("DELETE", `${path}/role/r`);
  await both.send("POST", `${path}/role/r`, { user_claim: "sub", ...(path === JWT ? { role_type: "jwt" } : { role_type: "oidc", allowed_redirect_uris: BACK }), ...body });
}

const login = (label: string, jwt: unknown, name: unknown = "r"): Promise<[Answer, Answer]> => both.send("POST", `${JWT}/login`, { role: name, jwt }, { token: "" }, label);
const signed = (claims: Claims, options: TokenOptions = {}): Promise<[Answer, Answer]> => login(JSON.stringify([claims, options]).slice(0, 200), p.token(p.claims(claims), options));
/** Signs exactly these claims, without the usual ones. */
const bare = (claims: Claims, options: TokenOptions = {}): Promise<[Answer, Answer]> => login(`only ${JSON.stringify(claims)}`, p.token({ sub: "ann", aud: "client", ...claims }, options));
/** Signs a text, also one that is no JSON. */
const text = (payload: string, header = '{"alg":"RS256"}', after = ""): Promise<[Answer, Answer]> => {
  const content = `${Buffer.from(header).toString("base64url")}.${Buffer.from(payload).toString("base64url")}`;
  return login(`${header} ${payload.slice(0, 100)}`, `${content}.${signJose(content, p.keys["rs1"]!, "RS256").toString("base64url")}${after}`);
};

/** From the start of a login to the way back from the provider. */
function flow(label: string, person: Person, change: { query?: Record<string, string>; start?: Claims } = {}): Promise<[Answer, Answer]> {
  return both.run(`flow ${label}`, async (call) => {
    const started = await start(call, change.start);
    if (typeof started === "object" && "status" in started) return started;
    const grant = p.authorize(started, person);
    return back(call, { code: grant.code, state: grant.state, ...change.query });
  });
}

async function start(call: Call, more: Claims = {}): Promise<string | Answer> {
  const answer = await call("POST", `${OIDC}/oidc/auth_url`, { role: "r", redirect_uri: BACK, ...more }, { token: "" });
  return (answer.body as { data?: { auth_url?: string } } | null)?.data?.auth_url || answer;
}

const back = (call: Call, query: Record<string, string>): Promise<Answer> => call("GET", `${OIDC}/oidc/callback?${new URLSearchParams(query)}`, undefined, { token: "" });

// ---- Settings -------------------------------------------------------------------------------------------------------

async function settings(): Promise<void> {
  await mount(JWT, "jwt");
  const keys = `${p.url}/keys`;
  const bodies: Claims[] = [
    {}, { oidc_discovery_url: p.url }, { oidc_discovery_url: `${p.url}/`, oidc_client_id: "client" }, { oidc_discovery_url: p.url, oidc_client_id: "client" }, { oidc_discovery_url: p.url, oidc_client_secret: "x" }, provider(),
    { default_role: "bar" }, { jwks_url: keys }, { jwks_url: keys, jwks_ca_pem: "xx" }, { jwks_url: keys, bound_issuer: "x", oidc_client_id: "a", oidc_client_secret: "x" }, { jwks_url: `${p.url}/none` }, { jwks_url: `${p.url}/.well-known/openid-configuration` },
    { oidc_discovery_url: p.url, oidc_discovery_ca_pem: "xx" }, { oidc_discovery_url: `${p.url}/abc` }, { jwks_pairs: [{ jwks_url: keys }] }, { jwks_pairs: [{ jwks_url: keys }], bound_issuer: "x" }, { jwks_pairs: [{ jwks_url: keys }], jwks_ca_pem: "x" },
    { jwks_pairs: [{ jwks_url: keys }], jwks_url: keys }, { jwks_pairs: [{ jwks_url: keys }, { jwks_url: keys, jwks_ca_pem: "" }] }, { jwks_pairs: [{ jwks_url: keys }, { jwks_url: `${p.url}/none` }] }, { jwks_pairs: [{ jwks_url: keys, foo: 1 }] },
    { jwks_pairs: JSON.stringify([{ jwks_url: keys }]) }, { jwks_pairs: [JSON.stringify({ jwks_url: keys })] }, { jwks_pairs: [{ jwks_url: 5 }] }, { jwks_url: keys, unsupported_critical_cert_extensions: ["1.2.3", "x"] }, { jwks_url: keys, unsupported_critical_cert_extensions: ["1.2.3"] },
    { jwks_url: keys, foo: 1 }, { jwks_url: keys, namespace_in_state: false }, { jwks_url: keys }, { jwks_url: keys, provider_config: "x" }, { jwks_url: ["a"] }, { jwks_url: keys, namespace_in_state: "x" },
    { jwt_validation_pubkeys: [pem("rs1")] }, { jwt_validation_pubkeys: `${pem("rs1")},${pem("es256")}`, default_role: "FOO", provider_config: { a: 1 }, oidc_response_mode: "form_post", bound_issuer: p.url }, { jwt_validation_pubkeys: "x" },
    { oidc_discovery_url: p.url, jwt_supported_algs: ["RS256", "HS256"] }, { oidc_discovery_url: p.url, jwt_supported_algs: "none" }, { oidc_discovery_url: p.url, jwt_supported_algs: "ES256, RS256,EdDSA" },
    ...["query", "form_post", "x", ""].flatMap((mode) => [undefined, "code", "id_token", ["code", "id_token"], "x", "token"].map((types) => provider({ oidc_response_mode: mode, oidc_response_types: types }))),
    ...[{ provider: "nope" }, { provider: "azure" }, { provider: "azure", x: 1 }, { provider: "azure", fetch_groups: "maybe" }, { provider: "azure", fetch_groups: true }, { provider: "gsuite" }, { provider: "gsuite", gsuite_service_account: "/nope" }, { provider: "gsuite", gsuite_service_account: "{}", gsuite_admin_impersonate: "a@b" },
      { provider: "secureauth", x: 2 }, { provider: "ibmisam" }, { provider: 5 }, { providr: 5 }, {}].map((provider_config) => ({ oidc_discovery_url: p.url, provider_config })),
  ];
  for (const body of bodies) {
    both.settle = "jwks_pairs" in body ? 100 : 0;
    if ("jwks_pairs" in body) both.accept(PAIRS);
    await config(body);
    await both.send("GET", `${JWT}/config`);
  }
  for (const discovery of [{ issuer: "http://other" }, { issuer: undefined }, { jwks_uri: "" }, { token_endpoint: 5 }]) {
    p.discovery = discovery;
    await config({ oidc_discovery_url: p.url });
  }
  p.discovery = {};
  for (const answer of [{ status: 200, body: "nojson" }, { status: 500, body: "oops" }, { status: 404, body: "{}" }]) {
    p.override.set("/.well-known/openid-configuration", answer);
    await config({ oidc_discovery_url: p.url });
  }
  p.override.clear();
}

// ---- Logins with a token --------------------------------------------------------------------------------------------

async function tokens(): Promise<void> {
  await config({ jwt_validation_pubkeys: ["rs1", "es256", "ed", "es384", "es512"].map(pem) });
  await role({ bound_audiences: "client" });
  const good = p.token(p.claims());
  for (const body of [{ jwt: good }, { role: "r" }, { role: "nope", jwt: "x" }, { role: "nope" }, { role: ["a"], jwt: 1 }, { role: "r", jwt: 1 }, { role: "R", jwt: good }, {}]) await both.send("POST", `${JWT}/login`, body, { token: "" });
  for (const jwt of ["abc", "a.b.c", "..", "eyJhbGciOiJSUzI1NiJ9.e30", `${good}.x`, ` ${good}\n`, `Bearer ${good}`, good.replace(/.....$/, "AAAAA"), good.replace(/\..*\./, ".."), `${good.replace(/[^.]*$/, "")}`]) await login(`garbage ${jwt.slice(-20)}`, jwt);
  for (const key of Object.keys(p.keys)) await signed({}, { key });
  for (const alg of ["PS256", "RS512", "PS512"] as const) await signed({}, { alg });
  const b = (value: unknown): string => Buffer.from(typeof value === "string" ? value : JSON.stringify(value)).toString("base64url");
  for (const header of [{ alg: "none" }, { alg: "None" }, { alg: "HS256" }, { typ: "JWT" }, { alg: 5 }]) for (const end of ["", "AAAA"]) await login(`${JSON.stringify(header)} ${end}`, `${b(header)}.${b(p.claims())}.${end}`);
  for (const payload of ["hello", [1], 5]) await login(`payload ${JSON.stringify(payload)}`, `${b({ alg: "RS256" })}.${b(payload)}.AAAA`);
  for (const claims of [
    { aud: undefined }, { aud: "other" }, { aud: ["other", "client"] }, { aud: ["other", "x"] }, { aud: 5 }, { aud: "" }, { aud: [] }, { iss: "zz" }, { iss: 5 }, { sub: 5 }, { sub: undefined }, { sub: "" }, { sub: null }, { jti: 5 },
    { sub: "a b/c@d é" }, { sub: "a".repeat(600) }, { sub: "a\u0000b" }, { x: JSON.parse("[".repeat(200) + "]".repeat(200)) as unknown },
  ]) await signed(claims);
  for (const claims of [
    {}, { exp: now + 100 }, { iat: now }, { iat: now - 1000 }, { nbf: now }, { nbf: now - 100_000 }, { exp: now - 45 }, { exp: now - 75 }, { exp: now - 300, iat: now - 1000 }, { exp: now - 300, nbf: now - 1000 }, { exp: now + 1000, nbf: now + 45 }, { exp: now + 1000, nbf: now + 100 },
    { exp: now + 1000, iat: now + 45 }, { exp: now + 1000, iat: now + 100 }, { exp: String(now + 100) }, { exp: now + 100.5 }, { exp: -5 }, { exp: 0, iat: 0, nbf: 0 }, { iat: -5 }, { exp: 5 },
  ]) await bare(claims);
  const headers: Claims[] = [{ crit: ["foo"], foo: 1 }, { crit: ["exp"], exp: 1 }, { b64: false, crit: ["b64"] }, { typ: "foo" }, { jwk: { kty: "x" } }, { kid: 5 }];
  for (const header of headers) await signed({}, { header });
  await signed({}, { key: "rs2", header: { jwk: publicJwk(p.keys["rs2"]!) } });
  const plain = `{"sub":"a","aud":"client","exp":${now + 900},"iat":${now}}`;
  for (const payload of ['"hello"', "[1]", "null", '{"a":', "", `${plain} x`, plain.replace('"a"', '"a","sub":"b"'), plain.replace('"sub"', '"SUB":"b","sub"')]) await text(payload);
  for (const header of ["[1]", "{", "null", '{"alg":"none","alg":"RS256"}']) await text(plain, header);
  await text(plain, undefined, "=");
}

async function claims(): Promise<void> {
  await config({ jwt_validation_pubkeys: [pem("rs1")], bound_issuer: "good", default_role: "r" });
  await role({ bound_audiences: "client,client2" });
  await both.send("POST", `${JWT}/login`, { jwt: p.token(p.claims({ iss: "good" })) }, { token: "" }, "default role");
  for (const iss of ["good", "bad", undefined]) await signed({ iss });
  await config({ jwt_validation_pubkeys: [pem("rs1"), pem("es256")], jwt_supported_algs: ["ES256"] });
  for (const key of ["rs1", "es256"]) await signed({}, { key });
  await config({ jwt_validation_pubkeys: [pem("rs1")] });
  await role({ bound_subject: "ann" });
  for (const more of [{}, { aud: undefined }, { aud: undefined, sub: "bob" }]) await signed(more);
  await role({ bound_audiences: "client", user_claim: "email" });
  for (const email of [undefined, 5, ["a"], true, "", "e@x"]) await signed({ email });
  for (const [user_claim, user_claim_json_pointer] of [["/a/b", false], ["/a/b", true], ["/a/1", true], ["email", true]] as const) {
    await role({ bound_audiences: "client", user_claim, user_claim_json_pointer });
    for (const more of [{ a: { b: "x" } }, { "/a/b": "lit" }, { a: ["x", "y"] }, { email: "z" }, {}]) await signed(more);
  }
  await role({ bound_audiences: "client", groups_claim: "groups" });
  for (const groups of [undefined, "a", ["a", "b", "a"], [], ["", "a"], ["a", 5], 5, null, { a: 1 }, "a,b"]) await signed({ groups });
  await role({ bound_audiences: "client", groups_claim: "/x/groups" });
  for (const more of [{ x: { groups: ["a"] } }, { x: {} }, { "/x/groups": ["a"] }]) await signed(more);
  await role({ bound_audiences: "client", claim_mappings: { m: "m", "/a/b": "ab" } });
  for (const m of [undefined, 5, 1.5, 1234567890123, 1e21, 1e20, 0.000001, 1e-7, true, false, "a", ["a"], [], {}, null, "", "a".repeat(600), "a".repeat(5000)]) await signed({ m, a: { b: "c" } });
  await limits();
  await leeways();
}

/** The claims a role asks for. Every line: what the role says, how it compares, and claims to try. */
async function limits(): Promise<void> {
  const cases: [unknown, string, ...Claims[]][] = [
    [{ a: "x" }, "string", {}, { a: "x" }, { a: "y" }, { a: ["x", "y"] }, { a: ["y"] }, { a: [] }, { a: 5 }, { a: null }, { a: "X" }, { a: { b: 1 } }, { a: "" }],
    [{ a: ["x", "z"] }, "string", { a: "x" }, { a: "z" }, { a: "y" }, { a: ["q", "z"] }, { a: ["q"] }], [{ a: 5 }, "string", { a: 5 }, { a: "5" }, { a: [5] }, { a: 6 }], [{ a: "5" }, "string", { a: 5 }, { a: "5" }], [{ a: true }, "string", { a: true }, { a: "true" }, { a: false }],
    [{ a: 1.5 }, "string", { a: 1.5 }, { a: 2 }], [{ a: null }, "string", { a: null }, { a: "x" }, {}], [{ a: { b: 1 } }, "string", { a: { b: 1 } }, { a: 1 }], [{ a: [] }, "string", { a: "x" }, { a: [] }], [{ a: "" }, "string", { a: "" }, { a: "x" }], [{ a: ["x", 5] }, "string", { a: 5 }, { a: "x" }],
    [{ "/a/b": "x" }, "string", { a: { b: "x" } }, { "/a/b": "x" }, { a: {} }, { a: 1 }], [{ a: "x", b: "y" }, "string", { a: "x" }, { b: "y" }, { a: "x", b: "y" }], [{ a: "x*" }, "glob", { a: "xyz" }, { a: "ax" }, { a: ["b", "xx"] }, { a: 5 }, {}, { a: ["b", 5] }, { a: "x*" }, { a: "x" }],
    [{ a: "*x*y*" }, "glob", { a: "1x2y3" }, { a: "yx" }, { a: "xy" }], [{ a: "*" }, "glob", { a: "" }, { a: "q" }, { a: 5 }, { a: [] }], [{ a: ["a*", "b"] }, "glob", { a: "b" }, { a: "abc" }, { a: "bb" }], [{ a: "a?c" }, "glob", { a: "abc" }, { a: "a?c" }], [{ a: "a*" }, "string", { a: "abc" }, { a: "a*" }],
  ];
  for (const [bound_claims, bound_claims_type, ...tries] of cases) {
    await role({ bound_audiences: "client", bound_claims, bound_claims_type });
    for (const more of tries) await signed(more);
  }
  for (const token_bound_cidrs of ["10.0.0.0/8", "127.0.0.0/8"]) {
    await role({ token_bound_cidrs });
    for (const more of [{ aud: undefined }, {}]) await signed(more);
    await login("garbage from elsewhere", "x");
  }
}

async function leeways(): Promise<void> {
  const tries = [{ exp: now - 10 }, { exp: now + 200 }, { exp: now + 1500 }, { exp: now - 900 }, { exp: now - 1100 }, { iat: now - 10 }, { iat: now - 130 }, { iat: now - 250 }, { iat: now - 900 }, { iat: now - 1100 }, { nbf: now - 10 }, { nbf: now - 900 }, { exp: now + 400, nbf: now + 20 }, { exp: now + 400, nbf: now + 900 }, { exp: now + 400, iat: now + 20 }];
  const roles = [{}, { clock_skew_leeway: -1, expiration_leeway: -1, not_before_leeway: -1 }, { clock_skew_leeway: 1000, expiration_leeway: -1, not_before_leeway: -1 }, { clock_skew_leeway: -1, expiration_leeway: 1000, not_before_leeway: 1000 }, { clock_skew_leeway: -300, expiration_leeway: -300, not_before_leeway: -300 }];
  for (const body of roles) {
    await role({ bound_audiences: "client", ...body });
    for (const more of tries) await bare(more);
  }
}

/** Tokens with two things wrong show which check comes first. */
async function order(): Promise<void> {
  await config({ jwt_validation_pubkeys: [pem("rs1"), pem("es256")], bound_issuer: "good", jwt_supported_algs: ["ES256"] });
  await role({ bound_audiences: "client", bound_subject: "ann", bound_claims: { a: "x" }, user_claim: "email", groups_claim: "g", claim_mappings: { m: "m" } });
  const good = { iss: "good", a: "x", email: "e", g: ["g"], m: "m" };
  const wrong: Claims[] = [{ iss: "x" }, { exp: now - 1000 }, { nbf: now + 1000 }, { iat: now + 2000 }, { sub: "bob" }, { aud: "y" }, { a: "y" }, { email: undefined }, { g: undefined }, { m: 5 }];
  for (const key of ["es256", "rs1"]) {
    await signed(good, { key });
    for (const [i, first] of wrong.entries()) for (const second of wrong.slice(i)) await signed({ ...good, ...first, ...second }, { key });
  }
}

/** The key set changes while the server runs. */
async function keySets(): Promise<void> {
  await role({ bound_audiences: "client" });
  p.override.set("/keys2", { status: 200, body: JSON.stringify({ keys: [publicJwk(p.keys["rs2"]!, { kid: "k2" })] }) });
  const all = p.published;
  for (const body of [{ jwks_url: `${p.url}/keys` }, { oidc_discovery_url: p.url }]) {
    p.published = ["rs1"];
    await config(body);
    for (const more of [{}, {}, { iss: "zz" }]) await signed(more);
    for (const options of [{ key: "rs2" }, { key: "rs2", kid: "rs1" }, { key: "rs2", kid: null }, { kid: null }, { kid: "zzz" }]) await signed({}, options);
    p.published = ["rs1", "es256"];
    for (const key of ["es256", "rs1"]) await signed({}, { key });
    p.published = ["es256"];
    await signed({});
    await login("garbage", "x.y.z");
    for (const answer of [{ status: 500, body: "oops" }, { status: 200, body: "oops" }, { status: 200, body: "{}" }]) {
      p.override.set("/keys", answer);
      for (const key of ["rs2", "es256"]) await signed({}, { key });
    }
    p.override.delete("/keys");
  }
  p.published = ["rs1"];
  both.settle = 100;
  both.accept(PAIRS);
  await config({ jwks_pairs: [{ jwks_url: `${p.url}/keys` }, { jwks_url: `${p.url}/keys2` }] });
  for (const options of [{}, { key: "rs2", kid: "k2" }]) await both.accept(PAIRS).send("POST", `${JWT}/login`, { role: "r", jwt: p.token(p.claims(), options) }, { token: "" });
  both.settle = 0;
  p.published = all;
  p.override.clear();
}

async function session(): Promise<void> {
  await config({ jwt_validation_pubkeys: [pem("rs1")] });
  await role({ bound_audiences: "client", policies: "default,dev", ttl: 100, max_ttl: 1000, alias_metadata: { q: "1" }, claim_mappings: { sub: "s" } });
  const token = new Map<Call, string>();
  await both.run("login", async (call) => {
    const answer = await call("POST", `${JWT}/login`, { role: "r", jwt: p.token(p.claims()) }, { token: "" });
    const { auth } = answer.body as { auth: { client_token: string; entity_id: string } };
    token.set(call, auth.client_token);
    return { status: 200, body: [answer.body, (await call("GET", "auth/token/lookup-self", undefined, { token: auth.client_token })).body, (await call("GET", `identity/entity/id/${auth.entity_id}`)).body] };
  });
  const renew = (body: Claims): Promise<[Answer, Answer]> => both.run(`renew after ${JSON.stringify(body)}`, async (call) => {
    await call("POST", `${JWT}/role/r`, { role_type: "jwt", user_claim: "sub", bound_audiences: "client", ...body });
    return call("POST", "auth/token/renew-self", body["ttl"] ? { increment: "1h" } : {}, { token: token.get(call)! });
  });
  for (const body of [{}, { ttl: 200 }, { max_ttl: 150 }, { policies: "zz", max_ttl: 0 }, { token_no_default_policy: true }, { token_no_default_policy: false, bound_audiences: "x" }, { period: 77 }]) await renew(body);
  await both.send("DELETE", `${JWT}/role/r`);
  await both.run("renew without a role", (call) => call("POST", "auth/token/renew-self", {}, { token: token.get(call)! }));
}

// ---- Logins with a browser ------------------------------------------------------------------------------------------

const person = (claims: Claims = {}, more: Partial<Person> = {}): Person => ({ claims, ...more });
const begin = (body: Claims): Promise<[Answer, Answer]> => both.send("POST", `${OIDC}/oidc/auth_url`, { role: "r", redirect_uri: BACK, ...body }, { token: "" });

async function browser(): Promise<void> {
  await mount(OIDC, "oidc");
  await begin({});
  await config(provider(), OIDC);
  await role({}, OIDC);
  for (const body of [{}, { role: undefined }, { role: "nope" }, { redirect_uri: undefined }, { redirect_uri: "" }, { redirect_uri: "http://x" }, { redirect_uri: `${BACK}/` }, { redirect_uri: "http://localhost:9999/oidc/callback" }, { redirect_uri: "://" }, { client_nonce: "abc" }, { redirect_uri: ["a"] }]) await begin(body);
  await both.run("replay", async (call) => {
    const grant = p.authorize((await start(call)) as string, person());
    const query = { code: grant.code, state: grant.state };
    return { status: 200, body: [await back(call, query), await back(call, query)] as unknown as Answer["body"] };
  });
  for (const query of [{ code: "x", state: "nope" }, { code: "x" }, {}, { state: "" }]) await both.run(`callback ${JSON.stringify(query)}`, (call) => back(call, query as Record<string, string>));
  await flow("wrong code", person(), { query: { code: "bad" } });
  await flow("no code", person(), { query: { code: "" } });
  await flow("error", person(), { query: { error: "access_denied", error_description: "no way" } });
  for (const [asked, given] of [["abc", ""], ["abc", "abd"], ["abc", "abc"], ["", "abc"]] as const) await flow(`client nonce ${asked} ${given}`, person(), { start: asked ? { client_nonce: asked } : {}, query: given ? { client_nonce: given } : {} });
  const changes: ((call: Call) => Promise<Answer>)[] = [(call) => call("DELETE", `${OIDC}/role/r`), (call) => call("POST", `${OIDC}/config`, provider({ oidc_client_secret: "other" }))];
  for (const [i, change] of changes.entries()) {
    await both.run(`change ${i} during a login`, async (call) => {
      const grant = p.authorize((await start(call)) as string, person());
      await change(call);
      return back(call, { code: grant.code, state: grant.state });
    });
    await role({}, OIDC);
  }
  await flow("wrong secret", person());
  await config(provider(), OIDC);
  for (const answer of [{ status: 500, body: "boom" }, { status: 400, body: '{"error":"invalid_grant","error_description":"desc"}' }, { status: 200, body: "boom" }, { status: 200, body: "{}" }, { status: 200, body: '{"access_token":"x"}' }]) await flow(`token answer ${answer.status} ${answer.body}`, person({}, { tokenAnswer: answer }));
  await flow("no ID token", person({}, { noIdToken: true }));
  await flow("no access token", person({}, { noAccessToken: true }));
  for (const atHash of ["right", "wrong"] as const) await flow(`at_hash ${atHash}`, person({}, { atHash }));
  for (const signWith of ["es256", "rs2"]) await flow(`signed with ${signWith}`, person({}, { signWith }));
}

async function idTokens(): Promise<void> {
  await role({}, OIDC);
  const source = { endpoint: "http://x/y", access_token: "t" };
  const odd: Claims[] = [
    { nonce: "zz" }, { nonce: undefined }, { nonce: null }, { nonce: 5 }, { aud: "zz" }, { aud: ["client", "b"] }, { aud: ["client", "b"], azp: "client" }, { aud: ["client", "b"], azp: "b" }, { azp: "b" }, { azp: 5 }, { azp: "" }, { azp: null }, { aud: "zz", azp: "client" }, { aud: "zz", azp: "b" }, { aud: [] }, { aud: "" }, { aud: 5 }, { aud: null }, { aud: ["a", 5] },
    { iss: "zz" }, { iss: null }, { iss: 5 }, { sub: undefined }, { sub: "" }, { sub: 5 }, { sub: null }, { exp: 1000 }, { exp: now - 5 }, { exp: undefined }, { exp: null }, { exp: "x" }, { exp: 0 }, { iat: undefined }, { iat: "x" }, { iat: null }, { iat: 0 }, { iat: now + 1000 }, { iat: now + 40 }, { nbf: now + 1000 }, { nbf: now + 200 }, { nbf: "x" }, { nbf: 0 },
    { at_hash: 5 }, { at_hash: "" }, { at_hash: null }, { auth_time: "5" }, { SUB: "x" }, { _claim_names: { a: "s" }, _claim_sources: { s: source } }, { _claim_names: { a: "s" } }, { _claim_sources: { s: source } }, { _claim_names: "x" }, { _claim_names: { a: 1 } }, { _claim_names: { a: "" } }, { _claim_names: null }, { _claim_sources: "x" }, { _claim_sources: { s: 3 } }, { _claim_sources: { s: { endpoint: 1 } } },
  ];
  for (const more of odd) await flow(JSON.stringify(more), person(more));
  await role({ max_age: 300, bound_audiences: "other" }, OIDC);
  const good = { aud: ["other", "client"], azp: "client", auth_time: now };
  const wrong: Claims[] = [{ iss: "zz" }, { exp: 5 }, { nbf: now + 5000 }, { nonce: "x" }, { iat: now + 5000 }, { aud: "zz" }, { azp: "zz" }, { sub: "" }, { auth_time: 5 }, { at_hash: "zz" }, { _claim_names: { a: "b" } }];
  for (const [i, first] of wrong.entries()) {
    for (const second of wrong.slice(i + 1)) await flow(JSON.stringify([first, second]), person({ ...good, ...first, ...second }));
    await flow(`${JSON.stringify(first)} and a wrong key`, person({ ...good, ...first }, { signWith: "rs2" }));
  }
  await role({ max_age: 300 }, OIDC);
  for (const auth_time of [undefined, now, now - 1000, now + 1000, "x", 0, null]) await flow(`auth_time ${auth_time}`, person({ auth_time }));
}

async function userInfo(): Promise<void> {
  await config(provider(), OIDC);
  const names = ["iss", "email", "aud", "nonce", "jti", "azp", "at_hash", "acr", "x"];
  await role({ claim_mappings: Object.fromEntries(names.map((name) => [name, `m_${name}`])) }, OIDC);
  const answers: Claims[] = [
    {}, { sub: "other" }, { sub: undefined }, { iss: p.url }, { iss: "zz" }, { iss: null }, { iss: 5 }, { iss: "" }, { aud: "zz" }, { aud: ["client"] }, { nonce: "n" }, { jti: "j" }, { azp: "zz" }, { at_hash: "a" }, { acr: "2" }, { exp: 5 }, { x: null }, { email: null }, { email: 5 }, { x: { y: 1 } }, { profile: 5 }, { profile: null },
    { email_verified: 5 }, { email_verified: "true" }, { email_verified: "x" }, { email_verified: null }, { email_verified: true }, { name: 5 }, { SUB: "zz" }, { Email: 5 },
  ];
  for (const more of answers) await flow(`user info ${JSON.stringify(more)}`, person({ email: "id", acr: "1", x: "idx", jti: "idj" }, { userinfo: { sub: "ann", email: "e", ...more } }));
  const fixed = [
    { status: 200, body: "zz" }, { status: 200, body: "[]" }, { status: 200, body: '{"sub":"ann","email":"text"}', type: "text/plain" }, { status: 200, body: p.token({ sub: "ann", email: "signed", iss: p.url, aud: "client" }), type: "application/jwt" },
    { status: 200, body: p.token({ sub: "ann", email: "signed" }, { key: "rs2" }), type: "application/jwt" }, { status: 201, body: '{"sub":"ann","email":"new"}' }, { status: 302, body: "" }, { status: 500, body: "" },
  ];
  for (const answer of fixed) {
    p.override.set("/userinfo", answer);
    await flow(`user info answer ${answer.status} ${answer.body.slice(0, 40)}`, person({}, { userinfo: {} }));
  }
  p.override.clear();
  p.discovery = { userinfo_endpoint: undefined };
  await config(provider(), OIDC);
  await flow("no user info", person({ email: "z" }));
  p.discovery = {};
  await config(provider(), OIDC);
}

async function roles(): Promise<void> {
  const cases: [Claims, ...Person[]][] = [
    [{ bound_audiences: "other" }, person()], [{ bound_audiences: "client" }, person()], [{ bound_audiences: "zzz" }, person({ aud: ["client", "zzz"], azp: "client" })], [{ bound_subject: "bob" }, person()],
    [{ bound_claims: { a: "x" } }, person(), person({ a: "x" }), person({}, { userinfo: { sub: "ann", a: "x" } })], [{ user_claim: "email" }, person()], [{ token_bound_cidrs: "10.0.0.0/8" }, person()], [{ oidc_scopes: "openid,profile" }, person()], [{ oidc_scopes: "profile,email" }, person()],
    [{ expiration_leeway: 1000, clock_skew_leeway: 1000 }, person({ exp: now - 500 })], [{ policies: "dev", ttl: "5m", verbose_oidc_logging: true }, person()], [{ groups_claim: "groups" }, person({ groups: ["a"] }), person({ groups: ["b"] }, { userinfo: { sub: "ann", groups: ["a"] } }), person()],
  ];
  for (const [body, ...people] of cases) {
    await role(body, OIDC);
    await begin({});
    for (const [i, one] of people.entries()) await flow(`${JSON.stringify(body)} ${i}`, one);
  }
  await role({}, OIDC);
  for (const [body, signWith] of [[{ jwt_supported_algs: ["ES256"] }, "es256"], [{ jwt_supported_algs: ["ES256"] }, "rs1"], [{ bound_issuer: "zzz" }, "rs1"], [{ default_role: "r" }, "rs1"]] as const) {
    await config(provider(body), OIDC);
    await begin({ role: undefined });
    await flow(JSON.stringify([body, signWith]), person({}, { signWith }));
  }
  await both.send("POST", `${OIDC}/role/j`, { user_claim: "sub", role_type: "jwt", bound_audiences: "client" });
  await begin({ role: "j" });
  for (const name of ["r", "j"]) await both.send("POST", `${OIDC}/login`, { role: name, jwt: p.token(p.claims()) }, { token: "" }, name);
  await config({ jwks_url: `${p.url}/keys` }, OIDC);
  await begin({});
  [p.clientId, p.clientSecret] = ["cl ient&?/", "s:e%c r&t"];
  await config(provider({ oidc_client_id: p.clientId, oidc_client_secret: p.clientSecret }), OIDC);
  await flow("client with signs", person());
  [p.clientId, p.clientSecret] = ["client", "hush"];
  await config(provider(), OIDC);
  const allowed = [`${BACK}?namespace=foo`, "https://v.example.com/ui/vault/auth/oidc/oidc/callback", "http://127.0.0.1/cb", "http://127.0.0.1:7777/cb", "http://[::1]/cb", "http://localhost/x", "myapp://cb"];
  await role({ allowed_redirect_uris: allowed }, OIDC);
  const tried = [...allowed, `${BACK}?namespace=bar`, "https://V.example.com/ui/vault/auth/oidc/oidc/callback", "http://127.0.0.1:55555/cb", "http://127.0.0.1:55555/cbx", "https://127.0.0.1:55555/cb", "http://[::1]:44/cb", "http://localhost:4444/x", "http://127.0.0.1:55555/cb?a=b"];
  for (const redirect_uri of tried) await begin({ redirect_uri });
}

/** The provider sends its answer by form, and the client picks it up afterwards. */
async function forms(): Promise<void> {
  const own = (call: Call): string => `${call.url}/v1/${OIDC}/oidc/callback`;
  const elsewhere = `${reference}/ui/${OIDC}/oidc/callback`;
  await role({ allowed_redirect_uris: [own(caller(reference)), own(caller(ours)), elsewhere] }, OIDC);
  const post = async (call: Call, form: Record<string, string>): Promise<Answer> => {
    const { status, body } = await call("POST", `${OIDC}/oidc/callback`, new URLSearchParams(form).toString(), { token: "", headers: { "Content-Type": "application/x-www-form-urlencoded" } });
    // The pages look different on purpose.
    return { status, body: typeof body === "string" ? "a page" : body };
  };
  const attempts: Record<string, (code: string, idToken: string) => Record<string, string>> = {
    both: (code, id_token) => ({ code, id_token }), code: (code) => ({ code }), token: (_code, id_token) => ({ id_token }), "wrong token": (code) => ({ code, id_token: "x" }), nothing: () => ({}), "code with signs": () => ({ code: `a"b'<c>\\&` }),
  };
  for (const types of [["id_token", "code"], ["id_token"], ["code"]]) {
    await config(provider({ oidc_response_mode: "form_post", oidc_response_types: types }), OIDC);
    for (const [name, form] of Object.entries(attempts)) {
      for (const query of [{}, { code: "no_code" }]) {
        await both.run(`form ${types} ${name} ${JSON.stringify(query)}`, async (call) => {
          const grant = p.authorize((await start(call, { redirect_uri: own(call) })) as string, person());
          const { state, code } = grant;
          const fields = form(code, p.idToken(person(), grant.query.get("nonce")));
          const answers = [await post(call, { state, ...fields }), await back(call, { state, ...("code" in fields ? { code: fields["code"]! } : {}), ...query }), await back(call, { state, code })];
          return { status: 200, body: answers as unknown as Answer["body"] };
        });
      }
    }
    await both.run(`form ${types}, nothing posted`, async (call) => {
      const { state } = p.authorize((await start(call, { redirect_uri: own(call) })) as string, person());
      return back(call, { state, code: "no_code" });
    });
  }
  await both.run("form for another page", async (call) => {
    const { state, code } = p.authorize((await start(call, { redirect_uri: elsewhere })) as string, person());
    return post(call, { state, code });
  });
  for (const form of [{ code: "x" }, { code: "x", state: "nope" }]) await both.run(`form ${JSON.stringify(form)}`, (call) => post(call, form as Record<string, string>));
}

/** The reference server as the provider: a person signs in there and then at each of the two servers. */
async function realIssuer(): Promise<void> {
  const issuer = caller(reference);
  const data = async (method: string, path: string, body?: unknown): Promise<Record<string, unknown>> => ((await issuer(method, path, body)).body as { data?: Record<string, unknown> } | null)?.data ?? {};
  await issuer("POST", "sys/auth/live-people", { type: "userpass" });
  await issuer("POST", "auth/live-people/users/ann", { password: "secret-of-ann" });
  await issuer("POST", "identity/oidc/key/live", { allowed_client_ids: "*" });
  await issuer("POST", "identity/oidc/scope/live", { template: '{"nick": {{identity.entity.name}}, "teams": ["red", "blue"]}' });
  await issuer("POST", "identity/oidc/client/live", { key: "live", redirect_uris: BACK, assignments: "allow_all" });
  const client = await data("GET", "identity/oidc/client/live");
  await issuer("POST", "identity/oidc/provider/live", { allowed_client_ids: client["client_id"], scopes_supported: "live", issuer: reference });
  const signIn = (await issuer("POST", "auth/live-people/login/ann", { password: "secret-of-ann" }, { token: "" })).body as { auth: { client_token: string } };
  await config({ oidc_discovery_url: `${reference}/v1/identity/oidc/provider/live`, oidc_client_id: client["client_id"], oidc_client_secret: client["client_secret"] }, OIDC);
  for (const body of [{ oidc_scopes: "live", claim_mappings: { nick: "nick", iss: "iss" }, groups_claim: "teams", bound_claims: { teams: "red" } }, { oidc_scopes: "live", bound_claims: { teams: "green" } }, { claim_mappings: { nick: "nick" } }]) {
    await role(body, OIDC);
    const [first, second] = await both.run(`real issuer ${JSON.stringify(body)}`, async (call) => {
      const { search } = new URL((await start(call)) as string);
      const answer = (await issuer("GET", `identity/oidc/provider/live/authorize${search}`, undefined, { token: signIn.auth.client_token })).body as { code: string; state: string };
      return back(call, { code: answer.code, state: answer.state });
    });
    if (process.env["SHOW"]) console.log(JSON.stringify([first, second]));
  }
}

await settings();
await tokens();
await claims();
await order();
await keySets();
await session();
await browser();
await idTokens();
await userInfo();
await roles();
await forms();
await realIssuer();
p.close();
both.report("auth-jwt-live");
