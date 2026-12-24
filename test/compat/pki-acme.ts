// Runs one ACME conversation against a server and prints every answer without the values that change.
// Usage: node test/compat/pki-acme.ts <url> [other-url]   With two servers it prints only what differs.
// The real server always asks ports 80 and 443, so the responders listen on 127.0.0.22 there; DNS answers on port 22090.
import { createHash, generateKeyPairSync } from "node:crypto";
import { createCertificate, encodeName, extension } from "../../src/crypto/x509.ts";
import { AcmeClient, alpnCertificate, alpnServer, answerOf, ChallengeServer, DnsServer, type AcmeAnswer } from "../acme-client.ts";
import { testCsr } from "../csr.ts";
import { describe } from "./pki-describe.ts";

const ADDRESS = "127.0.0.22";
const DNS_PORT = 22090;

type Log = (step: string, answer: AcmeAnswer) => AcmeAnswer;

function tidy(value: unknown): unknown {
  if (typeof value === "string") {
    const found = describe(value);
    if (found !== undefined) return found;
    return value
      .replace(/https?:\/\/127\.0\.0\.1:\d+/g, "<server>")
      .replace(/\b[\da-f]{8}-[\da-f]{4}-[\da-f]{4}-[\da-f]{4}-[\da-f]{12}\b/g, "<uuid>")
      .replace(/\b\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z| \+0000 UTC(?: m=\S+)?)/g, "<time>")
      .replace(/127\.0\.0\.1:\d+->/g, "<client>->")
      .replace(/go-jose\/go-jose: /, "")
      .replace(/^[\w-]{22}$|^[\w-]{43}$|\bvault-[\w-]{30,}/, "<token>");
  }
  // Orders come in the order of their random ids.
  if (Array.isArray(value)) return value.map(tidy).sort((a, b) => (JSON.stringify(a) < JSON.stringify(b) ? -1 : 1));
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, v]) => [k, k === "revocation_time" ? typeof v : k === "externalAccountBinding" ? "<binding>" : tidy(v)]));
  return value;
}

export async function acmeScenario(server: string, print: (line: string) => void): Promise<void> {
  const api = async (method: string, path: string, body?: unknown): Promise<{ data: Record<string, unknown> } & Record<string, unknown>> => {
    const response = await fetch(`${server}/v1/${path}`, { method, headers: { "X-Vault-Token": "root", ...(method === "PATCH" ? { "Content-Type": "application/merge-patch+json" } : {}) }, body: body === undefined ? null : JSON.stringify(body) });
    const text = await response.text();
    return (text === "" ? { data: {} } : JSON.parse(text)) as { data: Record<string, unknown> };
  };
  const show = (value: unknown): string => JSON.stringify(tidy(value));
  const log: Log = (step, answer) => {
    const h = answer.headers;
    // The real server gives no new number with an error and no content type without a body.
    const headers = [...(answer.body === "" ? [] : ["content-type"]), "location", "link", "cache-control", "retry-after"].map((name) => `${name}=${h.get(name) ?? "-"}`).join(" ");
    print(`## ${step}\n${answer.status} ${String(tidy(headers))}${answer.status < 400 ? ` nonce=${h.has("replay-nonce")}` : ""}\n${show(answer.body)}`);
    return answer;
  };
  const admin = async (step: string, method: string, path: string, body?: unknown): Promise<Record<string, unknown>> => {
    const answer = await api(method, path, body);
    print(`## ${step}\n${show({ data: answer.data, errors: answer["errors"], warnings: answer["warnings"] })}`);
    return answer.data;
  };

  const dns = new DnsServer();
  const http = new ChallengeServer();
  const alpn = new Map<string, { key: string; cert: string }>();
  await dns.listen(DNS_PORT);
  await http.listen(80, ADDRESS);
  const tls = await alpnServer(alpn, 443, ADDRESS);
  const mount = "acme-scenario";
  const root = `${server}/v1/${mount}`;
  try {
    await api("POST", `sys/mounts/${mount}`, { type: "pki", config: { max_lease_ttl: "87600h", allowed_response_headers: ["Replay-Nonce", "Link", "Location"] } });
    await api("POST", `${mount}/config/cluster`, { path: root });
    await api("POST", `${mount}/root/generate/internal`, { common_name: "Root", ttl: "8000h", key_type: "ec", issuer_name: "root" });
    await api("POST", `${mount}/roles/r`, { key_type: "ec", allowed_domains: "example.com", allow_subdomains: true, ttl: "1h", ext_key_usage: "EmailProtection" });
    await api("POST", `${mount}/roles/ns`, { key_type: "ec", allow_any_name: true, no_store: true });
    await api("POST", `${mount}/config/acme`, { enabled: true, dns_resolver: `127.0.0.1:${DNS_PORT}` });
    const allowLoopback = (): Promise<unknown> => admin("allow the responders", "POST", `${mount}/config/acme`, { challenge_permitted_ip_ranges: ["127.0.0.0/8"] });
    const get = async (path: string, method = "GET"): Promise<AcmeAnswer> => answerOf(await fetch(`${root}/${path}`, { method }));

    log("directory", await get("acme/directory"));
    log("directory issuer", await get("issuer/root/acme/directory"));
    log("directory role", await get("roles/r/acme/directory"));
    log("directory issuer role", await get("issuer/root/roles/r/acme/directory"));
    log("directory of unknown role", await get("roles/nope/acme/directory"));
    log("directory of unknown issuer", await get("issuer/nope/acme/directory"));
    log("directory of no_store role", await get("roles/ns/acme/directory"));
    log("nonce GET", await get("acme/new-nonce"));
    log("nonce HEAD", await get("acme/new-nonce", "HEAD"));
    log("GET of account", await get("acme/new-account"));

    const c = new AcmeClient(`${root}/acme`);
    log("bad body", await answerOf(await fetch(`${root}/acme/new-account`, { method: "POST", body: "{}" })));
    log("not JSON", await c.post("new-account", {}, { raw: "foo" }));
    log("missing signature", await c.post("new-account", {}, { raw: JSON.stringify({ protected: "", payload: "" }) }));
    log("bad protected", await c.post("new-account", {}, { raw: JSON.stringify({ protected: "!", payload: "", signature: "" }) }));
    log("bad payload JSON", await c.post("new-account", undefined, { payload: Buffer.from("foo").toString("base64url") }));
    log("empty payload", await c.post("new-account"));
    log("list payload", await c.post("new-account", []));
    log("wrong nonce", await c.post("new-account", {}, { nonce: "foo" }));
    log("nonce missing", await c.post("new-account", {}, { header: { nonce: undefined } }));
    log("url missing", await c.post("new-account", {}, { header: { url: undefined } }));
    log("wrong url", await c.post("new-account", {}, { header: { url: "http://foo" } }));
    log("url wrong type", await c.post("new-account", {}, { header: { url: 5 } }));
    log("alg none", await c.post("new-account", {}, { header: { alg: "none" } }));
    log("alg HS256", await c.post("new-account", {}, { header: { alg: "HS256" } }));
    log("alg missing", await c.post("new-account", {}, { header: { alg: undefined } }));
    log("alg wrong", await c.post("new-account", {}, { header: { alg: "ES384" } }));
    log("wrong signature", await c.post("new-account", {}, { signature: Buffer.alloc(64, 1).toString("base64url") }));
    log("jwk and kid", await c.post("new-account", {}, { header: { kid: "x" } }));
    log("neither", await c.post("new-account", {}, { header: { jwk: undefined } }));
    log("bad jwk", await c.post("new-account", {}, { header: { jwk: { kty: "foo" } } }));
    log("private jwk", await c.post("new-account", {}, { header: { jwk: c.key.export({ format: "jwk" }) } }));
    log("crit header", await c.post("new-account", {}, { header: { crit: ["foo"], foo: 1 } }));
    log("text/plain", await c.post("new-account", { onlyReturnExisting: true }, { contentType: "text/plain" }));
    log("only existing", await c.post("new-account", { onlyReturnExisting: true }));
    log("only existing wrong type", await c.post("new-account", { onlyReturnExisting: "foo" }));
    log("contact wrong type", await c.post("new-account", { contact: "foo" }));
    log("contact bad entry", await c.post("new-account", { contact: [5] }));
    log("contact not mail", await c.post("new-account", { contact: ["foo"] }));
    log("contact tel", await c.post("new-account", { contact: ["tel:123"] }));
    log("contact bad mail", await c.post("new-account", { contact: ["mailto:foo"] }));
    log("status wrong", await c.post("new-account", { status: "foo" }));
    log("kid on new account", await c.post("new-account", {}, { header: { jwk: undefined, kid: `${root}/acme/account/foo` } }));
    log("terms no", await c.post("new-account", { termsOfServiceAgreed: false, contact: ["mailto:a@example.com"] }, { useJwk: true }));
    log("create", await c.register({ termsOfServiceAgreed: true, contact: ["mailto:a@example.com"] }));
    log("create again", await c.register({ termsOfServiceAgreed: true, contact: ["mailto:b@example.com"] }));
    log("only existing, exists", await c.post("new-account", { onlyReturnExisting: true }, { useJwk: true }));
    log("replayed nonce", await (async () => { const nonce = await c.freshNonce(); await c.post(c.kid, undefined, { nonce }); return c.post(c.kid, undefined, { nonce }); })());
    log("account read", await c.post(c.kid));
    log("account read with {}", await c.post(c.kid, {}));
    log("account contact", await c.post(c.kid, { contact: ["mailto:c@example.com"] }));
    log("account contact empty", await c.post(c.kid, { contact: [] }));
    log("account bad status", await c.post(c.kid, { status: "foo" }));
    log("account status valid", await c.post(c.kid, { status: "valid" }));
    log("account status revoked", await c.post(c.kid, { status: "revoked" }));
    log("account of someone else", await c.post(`${root}/acme/account/00000000-0000-0000-0000-000000000000`));
    log("unknown kid", await c.post(c.kid, undefined, { header: { kid: `${root}/acme/account/00000000-0000-0000-0000-000000000000` } }));
    log("kid not a URL", await c.post(c.kid, undefined, { header: { kid: "foo" } }));
    log("jwk where kid is needed", await c.post("new-order", { identifiers: [{ type: "dns", value: "a.example.com" }] }, { useJwk: true }));
    log("kid of other directory", await (async () => { const o = new AcmeClient(`${root}/roles/r/acme`, "ec", c.key); o.kid = c.kid; return o.post("new-order", { identifiers: [{ type: "dns", value: "a.example.com" }] }); })());

    log("order without identifiers", await c.post("new-order", {}));
    log("order empty identifiers", await c.post("new-order", { identifiers: [] }));
    log("order identifiers wrong type", await c.post("new-order", { identifiers: "foo" }));
    log("order identifier wrong type", await c.post("new-order", { identifiers: ["foo"] }));
    log("order identifier without type", await c.post("new-order", { identifiers: [{ value: "a.b" }] }));
    log("order identifier without value", await c.post("new-order", { identifiers: [{ type: "dns" }] }));
    log("order type foo", await c.post("new-order", { identifiers: [{ type: "foo", value: "a.b" }] }));
    log("order empty value", await c.post("new-order", { identifiers: [{ type: "dns", value: "" }] }));
    log("order bad name", await c.post("new-order", { identifiers: [{ type: "dns", value: "a b" }] }));
    log("order underscore", await c.post("new-order", { identifiers: [{ type: "dns", value: "a_b.example.com" }] }));
    log("order unicode", await c.post("new-order", { identifiers: [{ type: "dns", value: "bücher.example.com" }] }));
    log("order inner wildcard", await c.post("new-order", { identifiers: [{ type: "dns", value: "a.*.example.com" }] }));
    log("order partial wildcard", await c.post("new-order", { identifiers: [{ type: "dns", value: "a*.example.com" }] }));
    log("order only wildcard", await c.post("new-order", { identifiers: [{ type: "dns", value: "*" }] }));
    log("order dot", await c.post("new-order", { identifiers: [{ type: "dns", value: "a.example.com." }] }));
    log("order upper", await c.post("new-order", { identifiers: [{ type: "dns", value: "A.example.com" }] }));
    log("order ip as dns", await c.post("new-order", { identifiers: [{ type: "dns", value: "1.2.3.4" }] }));
    log("order ip", await c.post("new-order", { identifiers: [{ type: "ip", value: "127.0.0.22" }] }));
    log("order ipv6", await c.post("new-order", { identifiers: [{ type: "ip", value: "::0001" }] }));
    log("order bad ip", await c.post("new-order", { identifiers: [{ type: "ip", value: "foo" }] }));
    log("order duplicate", await c.post("new-order", { identifiers: [{ type: "dns", value: "a.example.com" }, { type: "dns", value: "a.example.com" }] }));
    log("order bad notBefore", await c.post("new-order", { identifiers: [{ type: "dns", value: "a.example.com" }], notBefore: "foo" }));
    log("order bad notAfter", await c.post("new-order", { identifiers: [{ type: "dns", value: "a.example.com" }], notAfter: "foo" }));
    log("order past notAfter", await c.post("new-order", { identifiers: [{ type: "dns", value: "a.example.com" }], notAfter: "2020-01-01T00:00:00Z" }));
    log("order swapped dates", await c.post("new-order", { identifiers: [{ type: "dns", value: "a.example.com" }], notBefore: "2039-01-01T00:00:00Z", notAfter: "2038-01-01T00:00:00Z" }));
    log("order far notAfter", await c.post("new-order", { identifiers: [{ type: "dns", value: "a.example.com" }], notAfter: "2038-01-01T00:00:00Z" }));
    log("order far notBefore", await c.post("new-order", { identifiers: [{ type: "dns", value: "a.example.com" }], notBefore: "2027-06-01T00:00:00Z" }));

    const type = (answer: AcmeAnswer): { status: string; authorizations: string[]; finalize: string; certificate?: string } => answer.body as never;
    interface Challenge { type: string; url: string; token: string; status: string }
    const wildcard = log("order wildcard", await c.post("new-order", { identifiers: [{ type: "dns", value: "*.wild.example.com" }, { type: "dns", value: "a.example.com" }] }));
    for (const url of type(wildcard).authorizations) log("authorization of wildcard order", await c.post(url));
    log("orders list", await c.post("orders"));
    const order = async (step: string, client: AcmeClient, name: string): Promise<{ url: string; finalize: string; challenges: Challenge[]; authorization: string }> => {
      const answer = log(`${step}: order`, await client.post("new-order", { identifiers: [{ type: name.includes("127.") ? "ip" : "dns", value: name }] }));
      if (answer.status >= 300) return { url: "", finalize: "", challenges: [], authorization: "" };
      const authorization = type(answer).authorizations[0]!;
      const auth = log(`${step}: authorization`, await client.post(authorization));
      return { url: answer.headers.get("location") ?? "", finalize: type(answer).finalize, challenges: (auth.body as { challenges: Challenge[] }).challenges, authorization };
    };
    const names = (list: string[]): { type: "dns"; value: string }[] => list.map((value) => ({ type: "dns", value }));

    // Loopback addresses are refused until they are allowed.
    dns.a.set("a.example.com", ADDRESS);
    const zero = await order("refused address", c, "a.example.com");
    log("refused address: start", await c.post(zero.challenges[0]!.url, {}));
    await new Promise((resolve) => setTimeout(resolve, 400));
    log("refused address: later", await c.post(zero.authorization));
    await allowLoopback();

    // HTTP, all the way.
    const one = await order("http", c, "a.example.com");
    const http01 = one.challenges.find((x) => x.type === "http-01")!;
    log("http: finalize too early", await c.post(one.finalize, { csr: testCsr({ names: names(["a.example.com"]) }).toString("base64url") }));
    log("http: certificate too early", await c.post(`${one.url}/cert`));
    log("http: read challenge", await c.post(http01.url));
    log("http: challenge of other type", await c.post(http01.url.replace("http-01", "foo-01"), {}));
    log("http: challenge of unknown authorization", await c.post(http01.url.replace(/[\da-f-]{36}/, "00000000-0000-0000-0000-000000000000"), {}));
    http.tokens.set(http01.token, c.keyAuthorization(http01.token));
    log("http: start challenge", await c.post(http01.url, {}));
    log("http: authorization done", await c.poll(one.authorization));
    log("http: start challenge again", await c.post(http01.url, {}));
    print(`hosts ${http.hosts.join(",")} asked ${[...new Set(dns.asked)].join(",")}`);
    log("http: order ready", await c.post(one.url));
    log("finalize without csr", await c.post(one.finalize, {}));
    log("finalize bad csr", await c.post(one.finalize, { csr: "foo" }));
    log("finalize csr not base64", await c.post(one.finalize, { csr: "?" }));
    log("finalize csr wrong type", await c.post(one.finalize, { csr: 5 }));
    log("finalize csr other name", await c.post(one.finalize, { csr: testCsr({ names: names(["b.example.com"]) }).toString("base64url") }));
    log("finalize csr more names", await c.post(one.finalize, { csr: testCsr({ names: names(["a.example.com", "b.example.com"]) }).toString("base64url") }));
    log("finalize csr no names", await c.post(one.finalize, { csr: testCsr({}).toString("base64url") }));
    log("finalize csr other cn", await c.post(one.finalize, { csr: testCsr({ subject: [["CN", "b.example.com"]], names: names(["a.example.com"]) }).toString("base64url") }));
    log("finalize csr with mail", await c.post(one.finalize, { csr: testCsr({ names: [...names(["a.example.com"]), { type: "email", value: "a@example.com" }] }).toString("base64url") }));
    log("finalize csr with ip", await c.post(one.finalize, { csr: testCsr({ names: [...names(["a.example.com"]), { type: "ip", value: "1.2.3.4" }] }).toString("base64url") }));
    log("finalize csr with ca", await c.post(one.finalize, { csr: testCsr({ names: names(["a.example.com"]), extensions: [extension.basicConstraints(true)] }).toString("base64url") }));
    log("finalize csr with account key", await c.post(one.finalize, { csr: testCsr({ names: names(["a.example.com"]), key: c.key }).toString("base64url") }));
    const certKey = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
    const done = log("finalize", await c.post(one.finalize, { csr: testCsr({ subject: [["CN", "a.example.com"], ["O", "Org"]], names: names(["a.example.com"]), key: certKey }).toString("base64url") }));
    log("finalize again", await c.post(one.finalize, { csr: testCsr({ names: names(["a.example.com"]) }).toString("base64url") }));
    log("order valid", await c.post(one.url));
    const chain = log("certificate", await c.post(type(done).certificate ?? `${one.url}/cert`));
    log("certificate by GET", await get(`${one.url.slice(root.length + 1)}/cert`));

    // Someone else.
    const d = new AcmeClient(`${root}/acme`, "rsa");
    log("rsa account", await d.register({}));
    log("other account reads order", await d.post(one.url));
    log("other account reads authorization", await d.post(one.authorization));
    log("other account reads certificate", await d.post(`${one.url}/cert`));
    log("other account reads account", await d.post(c.kid));

    // Revocation.
    const der = Buffer.from(chain.text.match(/-----BEGIN CERTIFICATE-----([^-]+)/)?.[1] ?? "", "base64").toString("base64url");
    log("revoke by other account", await d.post("revoke-cert", { certificate: der }));
    log("revoke without certificate", await c.post("revoke-cert", {}));
    log("revoke bad certificate", await c.post("revoke-cert", { certificate: "foo" }));
    log("revoke bad reason", await c.post("revoke-cert", { certificate: der, reason: 77 }));
    log("revoke reason 7", await c.post("revoke-cert", { certificate: der, reason: 7 }));
    log("revoke wrong reason type", await c.post("revoke-cert", { certificate: der, reason: "foo" }));
    log("revoke", await c.post("revoke-cert", { certificate: der, reason: 1 }));
    log("revoke again", await c.post("revoke-cert", { certificate: der, reason: 1 }));
    log("revoke foreign", await c.post("revoke-cert", { certificate: createCertificate({ serial: Buffer.from([5]), issuer: encodeName([["2.5.4.3", "x"]]), subject: encodeName([["2.5.4.3", "x"]]), notBefore: new Date(), notAfter: new Date(Date.now() + 1e7), publicKey: certKey, extensions: [] }, certKey).toString("base64url") }));

    // DNS, wildcard, with dates.
    const two = await order("dns", c, "*.w.example.com");
    const dns01 = two.challenges.find((x) => x.type === "dns-01");
    if (dns01) {
      dns.txt.set("_acme-challenge.w.example.com", ["other", createHash("sha256").update(c.keyAuthorization(dns01.token)).digest("base64url")]);
      log("dns: start", await c.post(dns01.url, {}));
      log("dns: done", await c.poll(two.authorization));
      const last = log("dns: finalize", await c.post(two.finalize, { csr: testCsr({ names: names(["*.w.example.com"]), key: certKey }).toString("base64url") }));
      const text = log("dns: certificate", await c.post(type(last).certificate ?? "none")).text;
      const cert = Buffer.from(text.match(/-----BEGIN CERTIFICATE-----([^-]+)/)?.[1] ?? "", "base64").toString("base64url");
      const byKey = new AcmeClient(`${root}/acme`, "ec", certKey);
      log("revoke by certificate key", await byKey.post("revoke-cert", { certificate: cert }, { useJwk: true }));
      const stranger = new AcmeClient(`${root}/acme`);
      log("revoke by strange key", await stranger.post("revoke-cert", { certificate: cert }, { useJwk: true }));
    }

    // TLS.
    dns.a.set("t.example.com", ADDRESS);
    const three = await order("tls", c, "t.example.com");
    const tls01 = three.challenges.find((x) => x.type === "tls-alpn-01");
    if (tls01) {
      alpn.set("t.example.com", alpnCertificate("t.example.com", c.keyAuthorization(tls01.token)));
      log("tls: start", await c.post(tls01.url, {}));
      log("tls: done", await c.poll(three.authorization));
    }

    // IP address.
    const four = await order("ip", c, ADDRESS);
    const ip01 = four.challenges.find((x) => x.type === "http-01")!;
    http.tokens.set(ip01.token, `${c.keyAuthorization(ip01.token)}\n `);
    log("ip: start", await c.post(ip01.url, {}));
    log("ip: done", await c.poll(four.authorization));
    log("ip: finalize", await c.post(four.finalize, { csr: testCsr({ names: [{ type: "ip", value: ADDRESS }] }).toString("base64url") }));
    log("ip: certificate", await c.post(`${four.url}/cert`));

    // Role directory.
    const r = new AcmeClient(`${root}/roles/r/acme`);
    log("role: account", await r.register({}));
    log("role: refused name", await r.post("new-order", { identifiers: names(["a.other.com"]) }));
    dns.a.set("x.example.com", ADDRESS);
    const five = await order("role", r, "x.example.com");
    const role01 = five.challenges.find((x) => x.type === "http-01")!;
    http.tokens.set(role01.token, r.keyAuthorization(role01.token));
    log("role: start", await r.post(role01.url, {}));
    log("role: done", await r.poll(five.authorization));
    log("role: rsa csr", await r.post(five.finalize, { csr: testCsr({ names: names(["x.example.com"]), key: generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey }).toString("base64url") }));
    log("role: finalize", await r.post(five.finalize, { csr: testCsr({ names: names(["x.example.com"]), subject: [["O", "Org"]] }).toString("base64url") }));
    log("role: certificate", await r.post(`${five.url}/cert`));
    await admin("role: with its own key usages", "POST", `${mount}/config/acme`, { allow_role_ext_key_usage: true });

    // Failing challenges.
    dns.a.set("bad.example.com", ADDRESS);
    const six = await order("bad", c, "bad.example.com");
    http.tokens.set(six.challenges.find((x) => x.type === "http-01")!.token, "wrong");
    log("bad: start", await c.post(six.challenges.find((x) => x.type === "http-01")!.url, {}));
    await new Promise((resolve) => setTimeout(resolve, 500));
    log("bad: later", await c.post(six.authorization));
    log("bad: start dns", await c.post(six.challenges.find((x) => x.type === "dns-01")!.url, {}));
    log("bad: deactivate", await c.post(six.authorization, { status: "deactivated" }));
    log("bad: deactivate again", await c.post(six.authorization, { status: "deactivated" }));
    log("bad: authorization status foo", await c.post(six.authorization, { status: "foo" }));
    log("bad: order", await c.post(six.url));
    log("orders at the end", await c.post("orders"));

    // External account binding.
    await admin("policy", "POST", `${mount}/config/acme`, { eab_policy: "always-required" });
    log("directory with binding", await get("acme/directory"));
    log("old account without binding", await c.post("new-order", { identifiers: names(["a.example.com"]) }));
    log("old account read", await c.post(c.kid));
    const e = new AcmeClient(`${root}/acme`);
    log("no binding", await e.register({}));
    const eab = (await admin("new eab", "POST", `${mount}/acme/new-eab`, {})) as { id: string; key: string };
    const secret = eab.key.replace(/^vault-eab-\d-/, "");
    const bind = (step: string, binding: unknown): Promise<void> => e.post("new-account", { externalAccountBinding: binding }, { useJwk: true }).then((answer) => void log(`binding ${step}`, answer));
    await bind("wrong type", "foo");
    await bind("empty", {});
    await bind("unknown id", e.binding("00000000-0000-0000-0000-000000000000", eab.key));
    await bind("bad id", e.binding("foo", eab.key));
    await bind("wrong key", e.binding(eab.id, Buffer.alloc(32).toString("base64url")));
    await bind("key without prefix", e.binding(eab.id, secret));
    await bind("wrong url", e.binding(eab.id, eab.key, { url: "http://foo" }));
    await bind("wrong jwk", e.binding(eab.id, eab.key, { jwk: c.jwk }));
    await bind("wrong alg", e.binding(eab.id, eab.key, { alg: "HS512" }));
    await bind("nonce", e.binding(eab.id, eab.key, { nonce: "foo" }));
    const roleEab = (await admin("new eab for role", "POST", `${mount}/roles/r/acme/new-eab`, {})) as { id: string; key: string };
    await bind("other directory", e.binding(roleEab.id, roleEab.key));
    await bind("good", e.binding(eab.id, eab.key));
    const f = new AcmeClient(`${root}/acme`);
    log("binding used again", await f.register({ externalAccountBinding: f.binding(eab.id, eab.key) }));
    e.kid = (await e.post("new-account", { onlyReturnExisting: true }, { useJwk: true })).headers.get("location") ?? "";
    log("bound account orders", await e.post("new-order", { identifiers: names(["a.example.com"]) }));
    log("bound account reads", await e.post(e.kid));

    // Management.
    const id = c.kid.split("/").pop()!;
    const list = await api("GET", `${mount}/acme/mgmt/account/keyid?list=true`);
    print(`## management list\n${(list.data["keys"] as string[]).length}`);
    await admin("management read", "GET", `${mount}/acme/mgmt/account/keyid/${id}`);
    await admin("management read bound", "GET", `${mount}/acme/mgmt/account/keyid/${e.kid.split("/").pop()!}`);
    await admin("management bad status", "POST", `${mount}/acme/mgmt/account/keyid/${id}`, { status: "deactivated" });
    await admin("management revoke", "POST", `${mount}/acme/mgmt/account/keyid/${id}`, { status: "revoked" });
    await admin("policy off", "POST", `${mount}/config/acme`, { eab_policy: "not-required" });
    log("revoked account orders", await c.post("new-order", { identifiers: names(["a.example.com"]) }));
    log("revoked account reads", await c.post(c.kid));
    log("revoked account registers", await c.post("new-account", {}, { useJwk: true }));
    await admin("management valid", "POST", `${mount}/acme/mgmt/account/keyid/${id}`, { status: "valid" });
    log("account back", await c.post(c.kid));
    log("deactivate", await c.post(c.kid, { status: "deactivated" }));
    log("deactivated reads", await c.post(c.kid));
    log("deactivated registers", await c.post("new-account", {}, { useJwk: true }));
    await admin("management of deactivated", "POST", `${mount}/acme/mgmt/account/keyid/${id}`, { status: "valid" });
    await admin("management read deactivated", "GET", `${mount}/acme/mgmt/account/keyid/${id}`);
    await admin("off", "POST", `${mount}/config/acme`, { enabled: false });
    log("directory while off", await get("acme/directory"));
    log("nonce while off", await get("acme/new-nonce"));
    log("account while off", await d.post(d.kid, undefined, { nonce: "foo" }));
  } finally {
    await api("DELETE", `sys/mounts/${mount}`);
    dns.close();
    http.close();
    tls.close();
  }




}

if (import.meta.main) {
  const [first, second] = process.argv.slice(2);
  const run = async (url: string): Promise<string[]> => {
    const lines: string[] = [];
    await acmeScenario(url, (line) => lines.push(line)).catch((error: unknown) => lines.push(String(error instanceof Error ? error.stack : error)));
    return lines;
  };
  const a = await run(first!);
  if (!second) console.log(a.join("\n"));
  else {
    const b = await run(second);
    let different = 0;
    for (let i = 0; i < Math.max(a.length, b.length); i++) if (a[i] !== b[i]) { different++; console.log(`reference ${a[i]}\nours      ${b[i]}\n`); }
    console.log(`${a.length} answers, ${different} different`);
    process.exitCode = different ? 1 : 0;
  }
}
