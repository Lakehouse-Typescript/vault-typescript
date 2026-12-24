import assert from "node:assert/strict";
import { createHash, randomBytes, X509Certificate } from "node:crypto";
import { createServer } from "node:http";
import { once } from "node:events";
import { after, before, describe, test } from "node:test";
import { Barrier } from "../src/barrier/barrier.ts";
import type { AcmeConfig } from "../src/builtin/logical/pki/acme/config.ts";
import { Nonces } from "../src/builtin/logical/pki/acme/nonces.ts";
import { ChallengeRunner } from "../src/builtin/logical/pki/acme/runner.ts";
import { AcmeStore } from "../src/builtin/logical/pki/acme/store.ts";
import { challengePorts, mayAsk } from "../src/builtin/logical/pki/acme/validate.ts";
import type { BackendConfig } from "../src/core/types.ts";
import { startServer, type VaultServer } from "../src/server/index.ts";
import { MemoryStorage } from "../src/storage/memory.ts";
import { uuid } from "../src/util/random.ts";
import { Logger } from "../src/util/logger.ts";
import { AcmeClient, alpnCertificate, alpnServer, answerOf, ChallengeServer, DnsServer, type AcmeAnswer } from "./acme-client.ts";
import { testCsr } from "./csr.ts";
import { api, until } from "./helpers.ts";

type Body = Record<string, any>;
const bodyOf = (answer: AcmeAnswer): Body => answer.body as Body;
const problemOf = (answer: AcmeAnswer): string => `${answer.status} ${String(bodyOf(answer)["type"]).replace("urn:ietf:params:acme:error:", "")}`;

test("numbers for requests are good once, for an hour and only where they were made", () => {
  const [mine, other] = [new Nonces(), new Nonces()];
  const nonce = mine.create();
  assert.equal(other.use(nonce), false);
  assert.equal(mine.use(`${nonce.slice(0, -1)}${nonce.endsWith("A") ? "B" : "A"}`), false);
  assert.equal(mine.use(nonce), true);
  assert.equal(mine.use(nonce), false);
  for (const text of ["", "x", "A".repeat(48), `${mine.create()}=`]) assert.equal(mine.use(text), false);
});

test("strangers can't send the server to itself", () => {
  const none = { challenge_permitted_ip_ranges: null, challenge_excluded_ip_ranges: null };
  for (const address of ["127.0.0.1", "127.9.9.9", "0.0.0.0", "169.254.169.254", "224.0.0.1", "255.255.255.255", "::1", "::", "fe80::1", "ff02::1", "::ffff:127.0.0.1", "::ffff:7f00:1", "::ffff:a9fe:a9fe"]) assert.equal(mayAsk(address, none), false, address);
  for (const address of ["10.0.0.1", "192.0.2.1", "2001:db8::1", "::ffff:10.0.0.1"]) assert.equal(mayAsk(address, none), true, address);
  const some = { challenge_permitted_ip_ranges: ["10.0.0.0/8", "127.0.0.1"], challenge_excluded_ip_ranges: ["10.1.0.0/16"] };
  assert.deepEqual(["10.0.0.1", "127.0.0.1", "::ffff:10.0.0.1", "10.1.0.1", "::ffff:10.1.0.1", "127.0.0.2", "192.0.2.1"].map((address) => mayAsk(address, some)), [true, true, true, false, false, false, false]);
});

test("a challenge that was open when the server stopped is taken up again", async (t) => {
  const usual = challengePorts.http;
  const responder = new ChallengeServer();
  challengePorts.http = await responder.listen(0, "127.0.0.1");
  t.after(() => { challengePorts.http = usual; responder.close(); });
  const barrier = new Barrier(new MemoryStorage(), 1);
  const rootKey = randomBytes(32);
  await barrier.initialize(rootKey);
  await barrier.unseal(rootKey);
  const config = { storage: barrier.view("pki/"), logger: new Logger("test", { write: () => undefined }) } as unknown as BackendConfig;
  const settings = async (): Promise<AcmeConfig> => ({ challenge_permitted_ip_ranges: ["127.0.0.1"], challenge_excluded_ip_ranges: null, dns_resolver: "" } as unknown as AcmeConfig);
  const store = new AcmeStore(config);
  const expires = new Date(Date.now() + 60_000).toISOString();
  const [account, id] = [uuid(), uuid()];
  await store.createOrder({ id: uuid(), account, status: "pending", identifiers: [{ type: "ip", value: "127.0.0.1" }], authorizations: [id], expires, serial: "", certificate_expires: "", issuer: "" }, [
    { id, account, identifier: { type: "ip", value: "127.0.0.1" }, wildcard: false, status: "pending", expires, challenges: [{ type: "http-01", status: "pending", token: "token", validated: "", error: null }] },
  ]);
  const first = new ChallengeRunner(config, store, settings);
  await first.accept(id, "http-01", account, "print");
  first.close();
  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.equal((await new AcmeStore(config).authorization(id))!.status, "pending");
  responder.tokens.set("token", "token.print");
  const second = new ChallengeRunner(config, new AcmeStore(config), settings);
  t.after(() => second.close());
  await second.resume();
  await until("the proof", async () => (await store.authorization(id))!.status === "valid", 5000);
  assert.deepEqual(await new AcmeStore(config).pendingChallenges(), []);
});

describe("an ACME server", () => {
  const dns = new DnsServer();
  const http = new ChallengeServer();
  const alpn = new Map<string, { key: string; cert: string }>();
  const usual = { ...challengePorts };
  let server: VaultServer;
  let tls: Awaited<ReturnType<typeof alpnServer>>;
  let resolver = "";
  let mounts = 0;

  before(async () => {
    server = await startServer({ dev: { listenAddress: "127.0.0.1:0", rootToken: "root" } });
    resolver = `127.0.0.1:${await dns.listen(0)}`;
    challengePorts.http = await http.listen(0, "127.0.0.1");
    tls = await alpnServer(alpn, 0, "127.0.0.1");
    challengePorts.tls = (tls.address() as { port: number }).port;
  });
  after(async () => {
    Object.assign(challengePorts, usual);
    dns.close();
    http.close();
    tls.close();
    await server.close();
  });

  const admin = async (path: string, body?: unknown, method = "POST"): Promise<Body> => {
    const answer = await api(server.url, method, path, { token: "root", body });
    assert.ok(answer.status < 300, `${path}: ${JSON.stringify(answer.body)}`);
    return answer.body?.data ?? {};
  };

  async function mountPki(config: Body = {}): Promise<{ mount: string; base: string }> {
    const mount = `acme${++mounts}`;
    await admin(`sys/mounts/${mount}`, { type: "pki", config: { max_lease_ttl: "8760h", allowed_response_headers: ["Replay-Nonce", "Link", "Location"] } });
    await admin(`${mount}/config/cluster`, { path: `${server.url}/v1/${mount}` });
    await admin(`${mount}/root/generate/internal`, { common_name: "Root", ttl: "8000h", key_type: "ec" });
    await admin(`${mount}/config/acme`, { enabled: true, dns_resolver: resolver, challenge_permitted_ip_ranges: ["127.0.0.0/8"], ...config });
    return { mount, base: `${server.url}/v1/${mount}/acme` };
  }

  async function client(base: string, type: "ec" | "rsa" | "ed25519" = "ec"): Promise<AcmeClient> {
    const one = new AcmeClient(base, type);
    assert.equal((await one.register()).status, 201);
    return one;
  }

  interface Ordered { url: string; finalize: string; authorization: string; challenge(type: string): Body }

  async function order(c: AcmeClient, name: string): Promise<Ordered> {
    const answer = await c.post("new-order", { identifiers: [{ type: "dns", value: name }] });
    assert.equal(answer.status, 201, answer.text);
    const authorization = bodyOf(answer)["authorizations"][0] as string;
    const challenges = bodyOf(await c.post(authorization))["challenges"] as Body[];
    return { url: answer.headers.get("location")!, finalize: bodyOf(answer)["finalize"], authorization, challenge: (type) => challenges.find((one) => one["type"] === type)! };
  }

  /** Proves the name of an order over HTTP and waits until the order is ready. */
  async function ready(c: AcmeClient, name: string): Promise<Ordered> {
    dns.a.set(name, "127.0.0.1");
    const made = await order(c, name);
    const challenge = made.challenge("http-01");
    http.tokens.set(challenge["token"], c.keyAuthorization(challenge["token"]));
    await c.post(challenge["url"], {});
    assert.equal(bodyOf(await c.poll(made.url))["status"], "ready");
    return made;
  }

  const csrFor = (name: string): { csr: string } => ({ csr: testCsr({ subject: [["CN", name]], names: [{ type: "dns", value: name }] }).toString("base64url") });

  for (const [type, kind] of [["http-01", "ec"], ["dns-01", "rsa"], ["tls-alpn-01", "ed25519"]] as const) {
    test(`gives a certificate for a proof by ${type}`, async () => {
      const { mount, base } = await mountPki();
      const c = await client(base, kind);
      const name = `${type}.example.com`;
      dns.a.set(name, "127.0.0.1");
      const made = await order(c, name);
      const challenge = made.challenge(type);
      const proof = c.keyAuthorization(challenge["token"]);
      http.tokens.set(challenge["token"], proof);
      alpn.set(name, alpnCertificate(name, proof));
      dns.txt.set(`_acme-challenge.${name}`, ["something else", createHash("sha256").update(proof).digest("base64url")]);
      await c.post(challenge["url"], {});
      assert.equal(bodyOf(await c.poll(made.url))["status"], "ready");
      const done = await c.post(made.finalize, csrFor(name));
      assert.equal(bodyOf(done)["status"], "valid", done.text);
      const chain = await c.post(bodyOf(done)["certificate"]);
      assert.equal(chain.headers.get("content-type"), "application/pem-certificate-chain");
      const [leaf, root] = chain.text.split(/(?<=-----END CERTIFICATE-----\n)/).map((pem) => new X509Certificate(pem)) as [X509Certificate, X509Certificate];
      assert.equal(leaf.checkHost(name), name);
      assert.ok(leaf.checkIssued(root) && leaf.verify(root.publicKey));

      const other = await client(base);
      assert.equal(problemOf(await other.post("revoke-cert", { certificate: leaf.raw.toString("base64url") })), "400 malformed");
      assert.equal((await c.post("revoke-cert", { certificate: leaf.raw.toString("base64url"), reason: 1 })).status, 200);
      assert.equal(problemOf(await c.post("revoke-cert", { certificate: leaf.raw.toString("base64url") })), "400 alreadyRevoked");
      assert.ok((await admin(`${mount}/cert/${leaf.serialNumber.toLowerCase().replace(/..(?=.)/g, "$&:")}`, undefined, "GET"))["revocation_time"] > 0);
    });
  }

  test("takes every request once", async () => {
    const { base } = await mountPki();
    const c = await client(base);
    const nonce = await c.freshNonce();
    const answers = await Promise.all(Array.from({ length: 8 }, () => c.post(c.kid, undefined, { nonce })));
    assert.deepEqual(answers.map(problemOf).sort(), ["200 undefined", ...Array<string>(7).fill("400 badNonce")]);
    // A failed request comes with the number for the next try.
    assert.ok(answers.every((one) => one.headers.has("replay-nonce")));
  });

  test("makes one certificate for an order and one account for a key, however often it is asked", async () => {
    const { mount, base } = await mountPki();
    const key = new AcmeClient(base);
    const same = await Promise.all(Array.from({ length: 6 }, () => new AcmeClient(base, "ec", key.key).register()));
    assert.equal(new Set(same.map((one) => one.headers.get("location"))).size, 1);
    assert.equal(same.filter((one) => one.status === 201).length, 1);
    const c = await client(base);
    const made = await ready(c, "once.example.com");
    const answers = await Promise.all(Array.from({ length: 6 }, async () => c.post(made.finalize, csrFor("once.example.com"), { nonce: await c.freshNonce() })));
    assert.deepEqual(answers.map(problemOf).sort(), ["200 undefined", ...Array<string>(5).fill("403 orderNotReady")]);
    const list = await api(server.url, "LIST", `${mount}/certs`, { token: "root" });
    assert.equal(list.body.data.keys.length, 2);
  });

  test("keeps the orders of accounts apart", async () => {
    const { base } = await mountPki();
    const [a, b] = [await client(base), await client(base)];
    const made = await ready(a, "mine.example.com");
    for (const [path, payload] of [[made.url, undefined], [made.authorization, undefined], [made.authorization, { status: "deactivated" }], [made.challenge("dns-01")["url"], {}], [made.finalize, csrFor("mine.example.com")]] as const) {
      const answer = await b.post(path, payload);
      assert.ok(answer.status >= 400, `${path}: ${answer.text}`);
    }
    // The account is the one that signed, whatever the path says.
    assert.equal(bodyOf(await b.post(a.kid, { status: "deactivated" }))["orders"], `${b.kid}/orders`);
    assert.equal(bodyOf(await a.post(made.finalize, csrFor("mine.example.com")))["status"], "valid");
  });

  test("signs only what was proven", async () => {
    const { base } = await mountPki();
    const c = await client(base);
    const made = await ready(c, "proven.example.com");
    for (const spec of [
      { names: [{ type: "dns", value: "other.example.com" }] }, { subject: [["CN", "other.example.com"]], names: [{ type: "dns", value: "proven.example.com" }] },
      { names: [{ type: "dns", value: "proven.example.com" }, { type: "ip", value: "10.0.0.1" }] }, { names: [{ type: "dns", value: "proven.example.com" }, { type: "email", value: "a@example.com" }] },
      { names: [{ type: "dns", value: "proven.example.com" }], key: c.key }, {},
    ] as const) assert.equal(problemOf(await c.post(made.finalize, { csr: testCsr(spec as unknown as Parameters<typeof testCsr>[0]).toString("base64url") })), "400 badCSR");
    const csr = testCsr({ names: [{ type: "dns", value: "proven.example.com" }] });
    csr[csr.length - 1]! ^= 1;
    assert.equal(problemOf(await c.post(made.finalize, { csr: csr.toString("base64url") })), "400 badCSR");
  });

  test("does not take a wrong proof, a proof for another account or a way around the ports", async (t) => {
    const { base } = await mountPki();
    const [c, other] = [await client(base), await client(base)];
    dns.a.set("wrong.example.com", "127.0.0.1");
    const attempt = async (type: string, prepare: (token: string) => void): Promise<string> => {
      const made = await order(c, "wrong.example.com");
      const challenge = made.challenge(type);
      prepare(challenge["token"]);
      await c.post(challenge["url"], {});
      for (let i = 0; i < 100; i++) {
        const now = bodyOf(await c.post(challenge["url"]));
        if (now["error"]) {
          assert.equal(bodyOf(await c.post(made.url))["status"], "pending");
          return now["error"].detail;
        }
        await new Promise((resolve) => setTimeout(resolve, 20));
      }
      throw new Error("the challenge has no error");
    };
    assert.match(await attempt("http-01", () => undefined), /status 404/);
    assert.match(await attempt("http-01", (token) => http.tokens.set(token, other.keyAuthorization(token))), /did not match/);
    assert.match(await attempt("tls-alpn-01", (token) => alpn.set("wrong.example.com", alpnCertificate("wrong.example.com", other.keyAuthorization(token)))), /wrong key authorization/);
    assert.match(await attempt("tls-alpn-01", (token) => alpn.set("wrong.example.com", alpnCertificate("other.example.com", c.keyAuthorization(token)))), /only for this domain/);

    let asked = 0;
    const inner = createServer((_request, response) => { asked++; response.end(); });
    inner.listen(0, "127.0.0.1");
    await once(inner, "listening");
    t.after(() => inner.close());
    const redirecting = (to: string): (() => void) => () => {
      http.server.removeAllListeners("request");
      http.server.on("request", (_request, response) => { response.writeHead(302, { Location: to }).end(); });
    };
    const listeners = http.server.listeners("request") as (() => void)[];
    t.after(() => { http.server.removeAllListeners("request"); for (const one of listeners) http.server.on("request", one); });
    assert.match(await attempt("http-01", redirecting(`http://127.0.0.1:${(inner.address() as { port: number }).port}/`)), /refused to follow/);
    assert.match(await attempt("http-01", redirecting("file:///etc/passwd")), /refused to follow/);
    assert.match(await attempt("http-01", redirecting("http://169.254.169.254/latest")), /disallowed ip range/);
    assert.match(await attempt("http-01", redirecting("/again")), /too many redirects/);
    assert.equal(asked, 0);
  });

  test("uses a key for one new account and only in its directory", async () => {
    const { mount, base } = await mountPki({ eab_policy: "new-account-required" });
    assert.equal(problemOf(await new AcmeClient(base).register()), "401 externalAccountRequired");
    const eab = await admin(`${mount}/acme/new-eab`);
    const clients = Array.from({ length: 5 }, () => new AcmeClient(base));
    const answers = await Promise.all(clients.map((one) => one.register({ externalAccountBinding: one.binding(eab["id"], eab["key"]) })));
    assert.deepEqual(answers.map(problemOf).sort(), ["201 undefined", ...Array<string>(4).fill("401 unauthorized")]);
    const next = await admin(`${mount}/acme/new-eab`);
    const [one, two] = [new AcmeClient(base), new AcmeClient(base)];
    assert.equal(problemOf(await one.register({ externalAccountBinding: two.binding(next["id"], next["key"]) })), "400 malformed");
    assert.equal(problemOf(await one.register({ externalAccountBinding: one.binding(next["id"], randomBytes(32).toString("base64url")) })), "500 serverInternal");
    assert.equal((await one.register({ externalAccountBinding: one.binding(next["id"], next["key"]) })).status, 201);
  });

  test("answers broken requests with a problem", async () => {
    const { base } = await mountPki();
    const c = await client(base);
    const deep = `${"[".repeat(100_000)}${"]".repeat(100_000)}`;
    const raw = (body: unknown): Promise<AcmeAnswer> => c.post("new-order", undefined, { raw: JSON.stringify(body) });
    const part = (value: unknown): string => Buffer.from(typeof value === "string" ? value : JSON.stringify(value)).toString("base64url");
    const answers = [
      await raw({}), await raw({ protected: 5, payload: [], signature: null }), await raw({ protected: part(deep), payload: "", signature: "" }), await raw({ protected: part("{}"), payload: "", signature: "" }),
      await raw({ protected: part({ alg: "ES256", jwk: { kty: "EC", crv: "P-256", x: "AA", y: "AA" } }), payload: "", signature: "" }), await raw({ protected: part({ alg: "RS256", jwk: { kty: "RSA", n: "AQAB", e: "AQAB" } }), payload: "", signature: "" }),
      await raw({ protected: part({ alg: "ES256", kid: `${base}/account/../../x` }), payload: "", signature: "" }), await c.post("new-order", undefined, { payload: part(deep) }), await c.post("new-order", { identifiers: [{ type: "dns", value: "a.".repeat(50_000) }] }),
      await c.post("new-order", { identifiers: "x" }), await c.post("new-order", { identifiers: [null] }), await c.post("new-order", { identifiers: [{ type: "__proto__", value: "x" }] }), await c.post("new-order", {}, { header: { alg: "none" }, signature: "" }),
      await c.post("new-order", {}, { header: { alg: "HS256" } }), await c.post("new-order", {}, { signature: "" }), await c.post("revoke-cert", { certificate: "AAAA" }),
    ];
    for (const [i, answer] of answers.entries()) {
      assert.ok(answer.status >= 400 && answer.status <= 500, `${i}: ${answer.text}`);
      assert.match(String(bodyOf(answer)["type"]), /^urn:ietf:params:acme:error:/, `${i}: ${answer.text}`);
      assert.doesNotMatch(answer.text, /node:|\.ts\b/);
    }
  });

  test("is not there until it is turned on", async () => {
    const { mount, base } = await mountPki();
    const c = await client(base);
    await admin(`${mount}/config/acme`, { enabled: false });
    for (const path of ["directory", "new-nonce"]) assert.equal((await answerOf(await fetch(`${base}/${path}`))).status, 404);
    assert.equal((await c.post("new-order", { identifiers: [] }, { nonce: "x" })).status, 404);
  });
});
