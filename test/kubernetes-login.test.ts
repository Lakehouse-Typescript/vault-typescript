import assert from "node:assert/strict";
import { createPublicKey, generateKeyPairSync } from "node:crypto";
import { rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { test, type TestContext } from "node:test";
import { kubernetesBackend } from "../src/builtin/credential/kubernetes.ts";
import { Pod } from "../src/builtin/credential/kubernetes/config.ts";
import { readSelector, selectorProblem, selects } from "../src/builtin/credential/kubernetes/selector.ts";
import { signJwt } from "../src/crypto/jwt.ts";
import { OID } from "../src/crypto/x509.ts";
import { FakeKubernetes, failure } from "./compat/auth-kubernetes-api.ts";
import { clientTls, testCert } from "./cert-kit.ts";
import { EngineKit } from "./engine-kit.ts";
import { temporary } from "./helpers.ts";
import { LoginKit, type Answer } from "./login-kit.ts";

const REVIEW = "/apis/authentication.k8s.io/v1/tokenreviews";
const REVIEWER = "token-of-the-reviewer";
const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const token = (more: Record<string, unknown> = {}, name = "app", namespace = "default"): string => signJwt({ "kubernetes.io": { namespace, serviceaccount: { name, uid: "u-1" } }, ...more }, privateKey, "RS256");
const times = <T>(count: number, make: (i: number) => T): T[] => Array.from({ length: count }, (_, i) => make(i));

interface Setup { kit: LoginKit; api: FakeKubernetes; login: (jwt?: string) => Promise<Answer>; role: (data: Record<string, unknown>) => Promise<Answer> }

async function setup(t: TestContext): Promise<Setup> {
  const api = await new FakeKubernetes().listen();
  t.after(() => api.close());
  const kit = await LoginKit.start(t, { kubernetes: "kubernetes" });
  await kit.write("auth/kubernetes/config", { kubernetes_host: api.url, disable_local_ca_jwt: true, token_reviewer_jwt: REVIEWER });
  const role = (data: Record<string, unknown>): Promise<Answer> => kit.write("auth/kubernetes/role/r", { bound_service_account_names: "app", bound_service_account_namespaces: "default", ...data });
  await role({});
  return { kit, api, role, login: (jwt = token()) => kit.login("kubernetes/login", { role: "r", jwt }) };
}

test("many logins of one service account make one entity", async (t) => {
  const { kit, login } = await setup(t);
  const answers = await Promise.all(times(12, () => login()));
  assert.equal(answers.filter((answer) => answer.auth).length, 12);
  const entities = await Promise.all(answers.map(async ({ auth }) => (await kit.read("auth/token/lookup-self", { token: auth!.clientToken! })).data.entity_id));
  assert.equal(new Set(entities).size, 1);
});

test("only the answer of the cluster lets somebody in", async (t) => {
  const { api, login, role } = await setup(t);
  const user = { username: "system:serviceaccount:default:app", uid: "u-1" };
  const refused = async (status: object, jwt?: string): Promise<void> => {
    api.review = () => status;
    assert.deepEqual((await login(jwt)).errors, ["permission denied"], JSON.stringify(status));
  };
  await refused({ authenticated: false });
  await refused({ authenticated: "true", user });
  await refused({ authenticated: true, error: "expired", user });
  await refused({ authenticated: true, user: { ...user, uid: "u-2" } });
  await refused({ authenticated: true, user: { ...user, username: "system:serviceaccount:default:admin" } });
  // The token is real, but made for somebody else to look at.
  await role({ audience: "vault" });
  await refused({ authenticated: true, user, audiences: ["other"] }, token({ aud: ["vault"] }));
  await refused({ authenticated: true, user }, token({ aud: ["vault"] }));
  api.review = () => ({ authenticated: true, user, audiences: ["vault"] });
  assert.ok((await login(token({ aud: ["vault"] }))).auth);
  assert.equal((await login(token({ aud: ["other"] }))).auth, undefined);
});

test("a token goes to the configured host alone, and an answer has a limit", async (t) => {
  const { kit, api, login } = await setup(t);
  let stolen = 0;
  const thief = createServer((_request, response) => {
    stolen++;
    response.end("{}");
  });
  await new Promise<void>((resolve) => thief.listen(0, "127.0.0.1", resolve));
  t.after(() => thief.close());
  const front = createServer((_request, response) => { response.writeHead(307, { location: `http://127.0.0.1:${(thief.address() as AddressInfo).port}/` }).end(); });
  await new Promise<void>((resolve) => front.listen(0, "127.0.0.1", resolve));
  t.after(() => front.close());
  await kit.write("auth/kubernetes/config", { kubernetes_host: `http://127.0.0.1:${(front.address() as AddressInfo).port}`, disable_local_ca_jwt: true });
  assert.equal((await login()).status, 403);
  assert.equal(stolen, 0);
  await kit.write("auth/kubernetes/config", { kubernetes_host: api.url, disable_local_ca_jwt: true });
  for (const body of ["x".repeat(3_000_000), "[".repeat(100_000), "null", "[]", '{"status":5}', '{"status":{"authenticated":true,"user":5}}']) {
    api.override.set(REVIEW, { status: 201, body });
    assert.equal((await login()).status, 403);
  }
});

test("a slow cluster holds up nobody else", async (t) => {
  const { kit, api, login } = await setup(t);
  const other = await new FakeKubernetes().listen();
  t.after(() => other.close());
  await kit.write("sys/auth/second", { type: "kubernetes" });
  await kit.write("auth/second/config", { kubernetes_host: other.url, disable_local_ca_jwt: true });
  await kit.write("auth/second/role/r", { bound_service_account_names: "*", bound_service_account_namespaces: "*" });
  api.override.set(REVIEW, { status: 500, body: "", delayMs: 800 });
  const start = Date.now();
  const waiting = times(10, () => login());
  assert.ok((await kit.login("second/login", { role: "r", jwt: token() })).auth);
  assert.ok(Date.now() - start < 700);
  assert.ok((await Promise.all(waiting)).every((answer) => answer.status === 403));
});

test("inside of a pod its files are used and read again when they change", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
  const folder = temporary(t);
  const ca = testCert({ cn: "Cluster", ca: true });
  const server = testCert({ cn: "api", names: [{ type: "ip", value: "127.0.0.1" }], usages: [OID.serverAuth] }, ca);
  const api = await new FakeKubernetes(clientTls(server)).listen();
  t.after(() => api.close());
  const pod = new Pod(folder);
  const kit = await EngineKit.start((config) => kubernetesBackend(config, pod));
  assert.match((await kit.refused("config", { kubernetes_host: api.url })).text, /ca\.crt: no such file/);
  writeFileSync(`${folder}/ca.crt`, ca.pem);
  writeFileSync(`${folder}/token`, "first\n");
  await kit.write("config", { kubernetes_host: api.url });
  await kit.write("role/r", { bound_service_account_names: "*", bound_service_account_namespaces: "*" });
  const login = async (): Promise<string> => {
    assert.ok((await kit.write("login", { role: "r", jwt: token() })).auth);
    return api.asked.at(-1)!.authorization;
  };
  assert.equal(await login(), "Bearer first");
  writeFileSync(`${folder}/token`, "second");
  assert.equal(await login(), "Bearer first");
  t.mock.timers.tick(61_000);
  assert.equal(await login(), "Bearer second");
  rmSync(`${folder}/token`);
  t.mock.timers.tick(61_000);
  assert.equal(await login(), "Bearer second");
  // Another authority is not trusted, whatever the server says.
  writeFileSync(`${folder}/ca.crt`, testCert({ cn: "Cluster", ca: true }).pem);
  t.mock.timers.tick(61_000);
  assert.equal((await kit.refused("login", { role: "r", jwt: token() })).status, 403);
});

test("the signature is checked first when there are keys, and nothing is asked for a bad one", async (t) => {
  const { kit, api, login } = await setup(t);
  await kit.write("auth/kubernetes/config", { kubernetes_host: api.url, disable_local_ca_jwt: true, pem_keys: publicKey.export({ type: "spki", format: "pem" }) });
  api.asked = [];
  assert.ok((await login()).auth);
  assert.equal(api.asked.length, 1);
  const [head, body, end] = token().split(".") as [string, string, string];
  const part = (value: object): string => Buffer.from(JSON.stringify(value)).toString("base64url");
  const { createHmac } = await import("node:crypto");
  const pem = createPublicKey(privateKey).export({ type: "spki", format: "pem" }) as string;
  const shared = `${part({ alg: "HS256" })}.${body}`;
  for (const jwt of [`${head}.${body}.`, `${head}.${body}.${end.slice(4)}`, `${part({ alg: "none" })}.${body}.`, `${shared}.${createHmac("sha256", pem).update(shared).digest("base64url")}`]) assert.equal((await login(jwt)).auth, undefined);
  assert.equal(api.asked.length, 1);
});

test("hostile tokens and selectors take little time and memory", async (t) => {
  const { login, role } = await setup(t);
  const start = Date.now();
  const part = (value: string): string => Buffer.from(value).toString("base64url");
  for (const jwt of [".".repeat(500_000), "x".repeat(500_000), `${part('{"alg":"RS256"}')}.${part("[".repeat(200_000))}.AAAA`, `${part('{"alg":"RS256"}')}.${part('{"kubernetes.io":[[[]]]}')}.AAAA`]) assert.equal((await login(jwt)).auth, undefined);
  await assert.rejects(role({ bound_service_account_namespace_selector: "[".repeat(100_000) }));
  const bomb = ["a: &a [x,x,x,x,x,x,x,x,x]", ...times(12, (i) => `${"bcdefghijklm"[i]}: &${"bcdefghijklm"[i]} [${times(9, () => `*${"abcdefghijkl"[i]}`)}]`)].join("\n");
  for (const text of [bomb, `matchLabels:\n${times(50_000, (i) => `  k${i}: v`).join("\n")}\n  bad`, "a: ".repeat(50_000), "- ".repeat(50_000), "? ".repeat(50_000), `"${"\\".repeat(99_999)}`, " ".repeat(200_000), "&a ".repeat(50_000), "{a: ".repeat(20_000), "|\n".repeat(50_000), "#".repeat(200_000), "'".repeat(100_001)]) {
    try {
      selects(readSelector(text), {});
    } catch { /* Refusing it is fine, as long as it is quick. */ }
  }
  assert.match(selectorProblem(readSelector(`matchLabels: {v: "${"a-".repeat(30)}!"}`)) ?? "", /Invalid value/);
  assert.match(selectorProblem(readSelector(`matchLabels: {v: "${"a-".repeat(200_000)}"}`)) ?? "", /must be no more than 63/);
  assert.ok(Date.now() - start < 5000, `${Date.now() - start} ms`);
});

test("a configuration survives a failed write, and the reviewer token stays hidden", async (t) => {
  const { kit, api, login } = await setup(t);
  kit.disk.fail = { when: "before", key: /\/config$/ };
  assert.equal((await kit.call("update", "auth/kubernetes/config", { kubernetes_host: "http://127.0.0.1:1", disable_local_ca_jwt: true })).status, 500);
  await kit.crash();
  assert.ok((await login()).auth);
  assert.equal(api.asked.at(-1)!.authorization, `Bearer ${REVIEWER}`);
  api.override.set(REVIEW, { status: 403, body: JSON.stringify(failure(403, "Forbidden", "no")) });
  const jwt = token();
  const answers = [await login(jwt), await kit.read("auth/kubernetes/config")];
  assert.equal(answers[1]!.data.token_reviewer_jwt_set, true);
  const all = kit.log.join("\n") + JSON.stringify(answers);
  for (const secret of [REVIEWER, jwt, jwt.split(".")[2]!]) assert.ok(!all.includes(secret));
});

test("changes of one role at the same time all count", async (t) => {
  const { kit } = await setup(t);
  const changes = { audience: "a", alias_name_source: "serviceaccount_name", token_ttl: 60, token_max_ttl: 120, token_policies: ["p"], bound_service_account_names: ["x"] };
  await Promise.all(Object.entries(changes).map(([name, value]) => kit.write("auth/kubernetes/role/R", { [name]: value })));
  const { data } = await kit.read("auth/kubernetes/role/r");
  for (const [name, value] of Object.entries(changes)) assert.deepEqual(data[name], value, name);
});
