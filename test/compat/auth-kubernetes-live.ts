// Compares logins of service accounts, with the stand-in for the Kubernetes API in auth-kubernetes-api.ts behind both servers.
// Usage: node test/compat/auth-kubernetes-live.ts <reference-url> <our-url> <port>
// The servers run on this machine, outside of Kubernetes, with the root token "root". The mount auth/live-kubernetes is replaced.
import { createPublicKey, generateKeyPairSync, type KeyObject } from "node:crypto";
import { signJwt, type JwtAlgorithm } from "../../src/crypto/jwt.ts";
import { FakeKubernetes, type ReviewStatus } from "./auth-kubernetes-api.ts";
import { DOCUMENTS, JSON_VALUES, VALUES } from "./auth-kubernetes-selectors.ts";
import type { Answer } from "./compare.ts";
import { Both, sides, type Call } from "./live.ts";

type Claims = Record<string, unknown>;

const { reference, ours, port } = sides();
const k = await new FakeKubernetes().listen(port);
const both = new Both(reference, ours, () => k.asked.splice(0).map(({ method, path, authorization, body, headers }) => ({ method, path, authorization, body, type: headers["content-type"] ?? "", accept: headers["accept"] ?? "" })));
const M = "auth/live-kubernetes";
const TR = "/apis/authentication.k8s.io/v1/tokenreviews";
const now = Math.floor(Date.now() / 1000);
const rsa = (): KeyObject => generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
const keys = { own: rsa(), other: rsa(), ec: generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey, ed: generateKeyPairSync("ed25519").privateKey };
const pem = (key: KeyObject): string => createPublicKey(key).export({ type: "spki", format: "pem" }) as string;
const FORBIDDEN = JSON.stringify({ kind: "Status", apiVersion: "v1", status: "Failure", message: "this is forbidden", reason: "Forbidden", code: 403 });

/** Claims of the tokens that pods get today, and of those from secrets. */
const bound = (name = "app", namespace = "default"): Claims => ({ iss: "https://kubernetes.default.svc.cluster.local", "kubernetes.io": { namespace, pod: { name: "p", uid: "u" }, serviceaccount: { name, uid: "11111111-aaaa" } }, sub: `system:serviceaccount:${namespace}:${name}` });
const legacy = (name = "app", namespace = "default"): Claims => ({
  iss: "kubernetes/serviceaccount", "kubernetes.io/serviceaccount/namespace": namespace, "kubernetes.io/serviceaccount/secret.name": `${name}-token-x`,
  "kubernetes.io/serviceaccount/service-account.name": name, "kubernetes.io/serviceaccount/service-account.uid": "11111111-aaaa", sub: `system:serviceaccount:${namespace}:${name}`,
});
const fresh = { exp: now + 3600, iat: now, nbf: now };
const sign = (claims: Claims, key = keys.own, alg: JwtAlgorithm = "RS256"): string => signJwt(claims, key, alg);

const config = (body: Claims = {}): Promise<[Answer, Answer]> => both.send("POST", `${M}/config`, { kubernetes_host: k.url, disable_local_ca_jwt: true, ...body });
const login = (label: string, jwt: unknown, role: unknown = "r"): Promise<[Answer, Answer]> => both.send("POST", `${M}/login`, { role, jwt }, { token: "" }, label);
const signed = (claims: Claims): Promise<[Answer, Answer]> => login(JSON.stringify(claims), sign(claims));

async function role(body: Claims = {}): Promise<void> {
  await both.send("DELETE", `${M}/role/r`);
  await both.send("POST", `${M}/role/r`, { bound_service_account_names: "app", bound_service_account_namespaces: "default", ...body });
}

async function withReview(status: ReviewStatus, steps: () => Promise<unknown>): Promise<void> {
  const usual = k.review;
  k.review = () => status;
  await steps();
  k.review = usual;
}

// ---- Settings and roles ---------------------------------------------------------------------------------------------

async function settings(): Promise<void> {
  await both.send("DELETE", `sys/${M}`);
  await both.send("POST", `sys/${M}`, { type: "kubernetes" });
  await login("before the configuration", sign(bound()));
  await role();
  await login("before the configuration, with a role", sign(bound()));
  const host = { kubernetes_host: k.url };
  const bodies: Claims[] = [
    host, {}, { ...host, token_reviewer_jwt: "zzz" }, { ...host, token_reviewer_jwt: sign(legacy()) }, { kubernetes_host: "foo" }, { kubernetes_host: "foo:443" }, { kubernetes_host: "" }, { kubernetes_host: "https://foo/bar/" }, { ...host, kubernetes_ca_cert: "xx" }, { ...host, pem_keys: "xx" },
    { ...host, pem_keys: pem(keys.own) }, { ...host, pem_keys: [pem(keys.own), pem(keys.ec)] }, { ...host, issuer: "foo", disable_iss_validation: false, disable_local_ca_jwt: true }, host, { issuer: "foo" }, { ...host, use_annotations_as_alias_metadata: true }, { ...host, foo: 1 }, { kubernetes_host: [1] },
    { ...host, disable_iss_validation: "x" }, { kubernetes_host: "https://foo", kubernetes_ca_cert: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n" },
  ];
  const wrong: Claims[] = [{ kubernetes_host: "" }, { kubernetes_ca_cert: "x" }, { pem_keys: "x" }, { disable_iss_validation: "x" }, { disable_local_ca_jwt: false }];
  for (const body of [...bodies, ...wrong.flatMap((a) => wrong.map((b) => ({ ...host, disable_local_ca_jwt: true, ...a, ...b })))]) {
    await both.send("POST", `${M}/config`, body);
    await both.send("GET", `${M}/config`);
  }
}

// ---- Tokens ---------------------------------------------------------------------------------------------------------

async function tokens(): Promise<void> {
  await config();
  await role();
  for (const form of [bound, legacy]) for (const [name, namespace] of [["app", "default"], ["bob", "default"], ["app", "kube"], ["bob", "kube"]]) await signed({ ...form(name, namespace), ...fresh });
  for (const [jwt, name] of [[undefined, "r"], ["", "r"], ["xx", "r"], ["a.b.c", "r"], [5, "r"], [["a"], "r"], [sign(bound()), "nope"], [sign(bound()), "R"], ["x", undefined], [` ${sign(bound())} `, "r"]] as const) await login(`${String(jwt).slice(-10)} ${name}`, jwt, name);
  const own = bound();
  const odd: Claims[] = [
    { "kubernetes.io": 5 }, { "kubernetes.io": [] }, { "kubernetes.io": true }, { "kubernetes.io": null }, { "kubernetes.io": "x" }, { "kubernetes.io": {} }, { "kubernetes.io": { namespace: "default", serviceaccount: 5 } }, { "kubernetes.io": { namespace: 5, serviceaccount: { name: "app", uid: "1" } } },
    { "kubernetes.io": { namespace: "default", serviceaccount: { name: "app" } } }, { "kubernetes.io": { namespace: "default", serviceaccount: { name: null, uid: null } } }, { "kubernetes.io": { namespace: "default", serviceaccount: { name: "app", uid: "1", x: 5 }, y: 6, pod: 5, node: [], secret: 5 } },
    { "kubernetes.io/serviceaccount/namespace": 5 }, { "kubernetes.io/serviceaccount/secret.name": "s" }, { "kubernetes.io/serviceaccount/namespace": "kube" }, { sub: 5 }, { sub: "zz" }, { exp: 1.5 }, { exp: "x" }, { iss: 5 }, { jti: 5 }, { jti: "x" }, { aud: [] }, { aud: ["a", "b"] }, { aud: null }, { aud: 5 }, { aud: [5] }, { aud: "x" }, { AUD: "x" },
    { exp: now - 75 }, { exp: now - 45 }, { nbf: now + 75 }, { nbf: now + 45 }, { iat: now + 75, exp: now + 90 }, { iat: now - 130 }, { iat: now - 250 }, { nbf: now - 250 }, { exp: now + 300 }, { exp: 0, iat: 0, nbf: 0 }, { exp: null },
  ];
  for (const more of odd) await signed({ ...own, ...more });
  const nested: Claims[] = [{}, { namespace: "x" }, { namespace: "default" }, { serviceaccount: {} }, { serviceaccount: null }, { serviceaccount: { name: "app" } }, { serviceaccount: { uid: "1" } }, { pod: { name: "p" } }];
  for (const object of nested) await signed({ ...legacy(), "kubernetes.io": object });
  for (const name of ["service-account.uid", "service-account.name", "namespace"]) await signed({ ...legacy(), [`kubernetes.io/serviceaccount/${name}`]: undefined });
  const b = (value: unknown): string => Buffer.from(typeof value === "string" ? value : JSON.stringify(value)).toString("base64url");
  for (const [header, payload] of [[{ alg: "HS256" }, own], [{ alg: "none" }, own], ["zz", own], [{ alg: "RS256" }, "zz"], [{ alg: "RS256" }, { sub: "x" }]]) await login(`made up ${JSON.stringify(header)}`, `${b(header)}.${b(payload)}.AAAA`);
}

async function audiences(): Promise<void> {
  for (const audience of ["", "a"]) {
    await role({ audience });
    for (const answered of [undefined, [], ["a"], ["b"], ["a", "b"], ["B", "a "]]) {
      await withReview({ authenticated: true, user: { username: "system:serviceaccount:default:app", uid: "11111111-aaaa" }, ...(answered ? { audiences: answered } : {}) }, async () => {
        for (const aud of [undefined, "a", ["a"], ["a", "c"], ["q"]]) await signed({ ...bound(), aud });
      });
    }
  }
  await role({ audience: "a" });
  await signed(legacy());
}

/** The keys and the issuer are checked here, before the API is asked. */
async function ownChecks(): Promise<void> {
  await role({ audience: "x" });
  const claims = { ...bound(), ...fresh, aud: ["x"] };
  await config({ pem_keys: [pem(keys.own), pem(keys.ec)] });
  for (const alg of ["RS256", "RS512", "PS256"] as const) await login(alg, sign(claims, keys.own, alg));
  await login("elliptic", sign(claims, keys.ec, "ES256"));
  await login("other key", sign(claims, keys.other));
  await login("garbage", "x.y.z");
  for (const more of [{ exp: now - 1000 }, { exp: now - 30 }, { nbf: now + 1000 }, { iat: now + 1000 }]) await signed({ ...claims, ...more });
  await config({ pem_keys: pem(keys.ed) });
  await login("ed25519", sign(claims, keys.ed, "EdDSA"));
  for (const more of [{}, { issuer: "x" }, { issuer: "x", pem_keys: pem(keys.own) }]) {
    await config({ disable_iss_validation: false, ...more });
    for (const iss of ["zz", "", undefined, "x", "kubernetes/serviceaccount", "https://kubernetes.default.svc.cluster.local", "https://kubernetes.default.svc"]) for (const form of [bound, legacy]) await signed({ ...form(), aud: ["x"], ...fresh, iss });
  }
  // Two things wrong at once show which check comes first.
  const wrong: Claims[] = [{ iss: "zz" }, { exp: 5 }, { aud: ["q"] }, { "kubernetes.io": { namespace: "default", serviceaccount: { name: "zz", uid: "1" } } }, { "kubernetes.io": { namespace: "default", serviceaccount: { name: "app" } } }];
  await config({ disable_iss_validation: false, issuer: "https://kubernetes.default.svc.cluster.local" });
  for (const [i, first] of wrong.entries()) for (const second of wrong.slice(i)) await signed({ ...claims, ...first, ...second });
}

// ---- The API --------------------------------------------------------------------------------------------------------

async function reviews(): Promise<void> {
  await config({ token_reviewer_jwt: "reviewer" });
  await role();
  const user = { username: "system:serviceaccount:default:app", uid: "11111111-aaaa" };
  const statuses: ReviewStatus[] = [
    {}, { authenticated: false }, { authenticated: false, error: "nope" }, { authenticated: true }, { authenticated: true, error: "odd", user }, { authenticated: true, user }, { authenticated: true, user: { ...user, groups: ["x"] } },
    ...["system:serviceaccount:default:bob", "system:serviceaccount:kube:app", "admin", "x:y:default:app", "system:serviceaccount:default:App", "system:serviceaccount:default:app:x", "system:serviceaccounts:default:app", "system:serviceaccount:default", ""].map((username) => ({ authenticated: true, user: { ...user, username } })),
    { authenticated: true, user: { ...user, uid: "22" } }, { authenticated: true, user: { ...user, uid: "" } }, { authenticated: true, user: { username: user.username } }, { authenticated: true, user: { uid: user.uid } },
  ];
  for (const status of statuses) await withReview(status, () => login(`review ${JSON.stringify(status)}`, sign(bound())));
  const answers = [[200, "{}"], [201, "nojson"], [401, "{}"], [401, '{"kind":"Status","message":"Unauthorized","reason":"Unauthorized","code":401}'], [403, FORBIDDEN], [500, "oops"], [503, "oops"], [404, "nope"], [429, "slow"], [302, ""]] as const;
  for (const [status, body] of answers) {
    k.override.set(TR, { status, body });
    await login(`answer ${status} ${body}`, sign(bound()));
  }
  k.override.set(TR, { status: 200, body: "", cut: true });
  await login("cut connection", sign(bound()));
  k.override.clear();
  for (const kubernetes_host of [`http://127.0.0.1:${port + 1}`, k.url.replace("http://", ""), `${k.url}/base`, `${k.url}/base/`, "ftp://127.0.0.1"]) {
    await config({ kubernetes_host });
    await login(kubernetes_host, sign(bound()));
  }
  await config();
}

async function names(): Promise<void> {
  const cases: [Claims, ...[string, string][]][] = [
    [{ bound_service_account_names: "a*", bound_service_account_namespaces: "def*" }, ["app", "default"], ["bob", "default"], ["app", "kube"]], [{ bound_service_account_names: "*", bound_service_account_namespaces: "x" }, ["app", "default"], ["app", "x"]],
    [{ bound_service_account_namespaces: "*" }, ["app", "zz"], ["App", "zz"]], [{ bound_service_account_names: "App", bound_service_account_namespaces: "*" }, ["app", "zz"]], [{ bound_service_account_names: "*", bound_service_account_namespaces: "*" }, ["x", "y"]],
    [{ bound_service_account_names: "b,app,*c*" }, ["app", "default"], ["xcx", "default"]], [{ token_bound_cidrs: "10.0.0.0/8" }, ["app", "default"]], [{ token_bound_cidrs: "127.0.0.0/8" }, ["app", "default"]],
  ];
  for (const [body, ...accounts] of cases) {
    await role(body);
    for (const [name, namespace] of accounts) await signed(bound(name, namespace));
  }
}

async function sessions(): Promise<void> {
  for (const alias_name_source of ["serviceaccount_name", "serviceaccount_uid"]) {
    await role({ alias_name_source, policies: "dev", ttl: 60, alias_metadata: { z: "1" } });
    const token = new Map<Call, string>();
    await both.run(`login by ${alias_name_source}`, async (call) => {
      const answer = await call("POST", `${M}/login`, { role: "r", jwt: sign(bound()) }, { token: "" });
      const { auth } = answer.body as { auth: { client_token: string; entity_id: string } };
      token.set(call, auth.client_token);
      return { status: 200, body: [answer.body, (await call("GET", "auth/token/lookup-self", undefined, { token: auth.client_token })).body, (await call("GET", `identity/entity/id/${auth.entity_id}`)).body] };
    });
    for (const body of [{}, { ttl: 50, policies: "zz", bound_service_account_names: "q" }, { period: 33 }]) {
      await both.send("POST", `${M}/role/r`, body);
      await both.run(`renew after ${JSON.stringify(body)}`, (call) => call("POST", "auth/token/renew-self", {}, { token: token.get(call)! }));
    }
    await both.send("DELETE", `${M}/role/r`);
    await both.run("renew without a role", (call) => call("POST", "auth/token/renew-self", {}, { token: token.get(call)! }));
  }
  await config({ use_annotations_as_alias_metadata: true, token_reviewer_jwt: "rev" });
  const prefix = "vault.hashicorp.com/alias-metadata-";
  const variants: (Record<string, string> | null | undefined)[] = [undefined, null, {}, { [`${prefix}foo`]: "bar", other: "x" }, { [`${prefix}service_account_name`]: "evil" }, { [prefix]: "empty" }];
  for (const annotations of variants) {
    k.accounts = annotations === undefined ? {} : { "default/app": annotations };
    for (const more of [{}, { alias_metadata: { q: "w" } }]) {
      await role(more);
      await both.run(`annotations ${JSON.stringify([annotations, more])}`, async (call) => {
        const answer = await call("POST", `${M}/login`, { role: "r", jwt: sign(bound()) }, { token: "" });
        const entity = (answer.body as { auth?: { entity_id: string } }).auth?.entity_id;
        return entity ? { status: 200, body: [answer.body, (await call("GET", `identity/entity/id/${entity}`)).body] } : answer;
      });
    }
  }
}

// ---- Namespace selectors --------------------------------------------------------------------------------------------

/** Selectors that are read in another way, all of them odd. */
const KNOWN: [RegExp, string][] = [
  [/\\ud83d|\\ud800|\\\/!"|!!map a/, "rare YAML forms are read by the standard"], [/\\[e_NL0]/, "control characters look different in the message"], [/^--- \{/, "a selector may start on the line of the document mark"],
  [/^\{.*"MatchLabels"/, "the same field in two spellings: the first counts"],
];

async function selector(text: string, namespace = "default", more: Claims = {}): Promise<void> {
  const accept = (): void => {
    const reason = KNOWN.find(([form]) => form.test(text))?.[1];
    if (reason) both.accept(reason);
  };
  await both.send("DELETE", `${M}/role/r`);
  accept();
  await both.send("POST", `${M}/role/r`, { bound_service_account_names: "app", bound_service_account_namespace_selector: text, ...more });
  accept();
  await login(`${JSON.stringify(text)} in ${namespace}`, sign(bound("app", namespace)));
}

async function selectors(): Promise<void> {
  await config({ token_reviewer_jwt: "rev" });
  k.namespaces = { default: { v: "a", w: "b" }, prod: { v: "q" }, none: null };
  for (const text of [...VALUES.map((value) => `matchLabels:\n  v: ${value}`), ...JSON_VALUES.map((value) => `{"matchLabels":{"v":${value}}}`), ...DOCUMENTS]) await selector(text);
  const plain = '{"matchLabels":{"v":"a"}}';
  for (const namespace of ["prod", "none", "gone", "a b"]) await selector(plain, namespace);
  await selector(plain, "zz", { bound_service_account_namespaces: "zz" });
  await selector(plain, "default", { bound_service_account_namespaces: "zz" });
  await selector(plain, "prod", { bound_service_account_names: "zz" });
  for (const answer of [{ status: 500, body: "oops" }, { status: 200, body: "oops" }, { status: 403, body: FORBIDDEN }]) {
    k.override.set("/api/v1/namespaces/default", answer);
    await selector(plain);
  }
  k.override.set("/api/v1/namespaces/default", { status: 200, body: "", cut: true });
  both.accept("the real server asks a second time after a cut connection");
  await login("cut connection", sign(bound()));
  k.override.clear();
}

await settings();
await tokens();
await audiences();
await ownChecks();
await reviews();
await names();
await sessions();
await selectors();
k.close();
both.report("auth-kubernetes-live");
