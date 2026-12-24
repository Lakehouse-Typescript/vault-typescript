import assert from "node:assert/strict";
import { constants, sign } from "node:crypto";
import { createServer } from "node:http";
import { connect as connectH2 } from "node:http2";
import { request as httpsRequest } from "node:https";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { bitString, children, oid, parseDer, sequence } from "../src/crypto/asn1.ts";
import { createOcspResponse, ocspFailure, parseOcspRequest } from "../src/crypto/ocsp.ts";
import { OID, parseCertificate } from "../src/crypto/x509.ts";
import { Operator } from "../src/core/operator.ts";
import { HttpApi } from "../src/http/api.ts";
import { Listener } from "../src/http/listener.ts";
import { clientTls, embedCertificates, nameConstraints, testCert, testCrl, textExtension, type TestCert, type TestCertSpec } from "./cert-kit.ts";
import { temporary } from "./helpers.ts";
import { listenOn } from "./ldap-server.ts";
import { LoginKit, type Answer } from "./login-kit.ts";

const HOUR = 3_600_000;
const NO_MATCH = /^failed to match all constraints/;

const ca = testCert({ cn: "Root", ca: true });
const middle = testCert({ cn: "Middle", ca: true }, ca);

type Present = (cert: TestCert, name?: string) => Promise<Answer>;

async function started(t: TestContext, role: Record<string, unknown> = {}): Promise<{ kit: LoginKit; login: Present; role: (data: Record<string, unknown>) => Promise<Answer> }> {
  const kit = await LoginKit.start(t, { cert: "cert" });
  await kit.write("auth/cert/certs/web", { certificate: ca.pem, token_policies: "p", ...role });
  return { kit, login: (cert, name = "") => kit.login("cert/login", { name }, { certs: present(cert) }), role: (data) => kit.write("auth/cert/certs/web", data) };
}

const present = (cert: TestCert): Uint8Array[] => [cert, ...cert.chain].map((one) => one.der);
const problem = (answer: Answer): string => answer.errors[0] ?? "";

test("certificates below a trusted authority log in and say who they are", async (t) => {
  const { kit, login } = await started(t);
  const cert = testCert({ cn: "machine" }, middle);
  const { auth } = await login(cert);
  assert.equal(auth?.alias?.name, "machine");
  assert.deepEqual([auth?.metadata?.["cert_name"], auth?.metadata?.["serial_number"]], ["web", BigInt(`0x${parseCertificate(cert.der).serial.toString("hex")}`).toString()]);
  assert.equal((await kit.read("auth/token/lookup-self", { token: auth!.clientToken! })).data.display_name, "cert-web");
  assert.match(problem(await kit.login("cert/login")), /tls connection required/);
  assert.match(problem(await kit.login("cert/login", {}, { certs: [cert.der] })), NO_MATCH);
  assert.match(problem(await kit.login("cert/login", {}, { certs: [Buffer.from("junk"), ca.der] })), /malformed/);
  assert.match(problem(await login(cert, "other")), NO_MATCH);
});

test("forged, misused and limited chains are refused", async (t) => {
  const { login } = await started(t);
  const impostor = testCert({ cn: "Root", ca: true });
  const limited = testCert({ cn: "Limited", ca: true, depth: 0, extensions: [nameConstraints(["example.com"], ["bad.example.com"])] }, ca);
  const leaf = testCert({ cn: "leaf" }, ca);
  const dns = (value: string): TestCertSpec => ({ cn: "x", names: [{ type: "dns", value }] });
  const refused: [string, TestCert, RegExp][] = [
    ["another key under the same name", testCert({ cn: "x" }, impostor), NO_MATCH], ["self-signed", testCert({ cn: "x" }), NO_MATCH], ["issued by an end certificate", testCert({ cn: "x" }, leaf), NO_MATCH],
    ["for servers", testCert({ cn: "x", usages: [OID.serverAuth] }, ca), /incompatible key usage/], ["below an authority for servers", testCert({ cn: "x" }, testCert({ cn: "S", ca: true, usages: [OID.serverAuth] }, ca)), /incompatible key usage/],
    ["expired", testCert({ cn: "x", to: new Date(Date.now() - 1000) }, ca), /expired/], ["not yet valid", testCert({ cn: "x", from: new Date(Date.now() + HOUR) }, ca), /not yet valid/],
    ["below an expired authority", testCert({ cn: "x" }, testCert({ cn: "Old", ca: true, to: new Date(Date.now() - 1000) }, ca)), /expired/], ["too deep", testCert(dns("a.example.com"), testCert({ cn: "Deeper", ca: true }, limited)), /path length/],
    ["with an unknown critical extension", testCert({ cn: "x", extensions: [{ ...textExtension("1.2.3.4", "x"), critical: true }] }, ca), /critical extension/],
    ["a name outside", testCert(dns("example.org"), limited), /not permitted/], ["a look-alike name", testCert(dns("notexample.com"), limited), /not permitted/], ["an excluded name", testCert(dns("a.BAD.example.com"), limited), /excluded/],
    ["a wildcard over an excluded name", testCert(dns("*.example.com"), limited), /excluded/],
  ];
  for (const [what, cert, reason] of refused) {
    const answer = await login(cert);
    assert.equal(answer.auth, undefined, what);
    assert.match(problem(answer), reason, what);
  }
  assert.ok((await login(testCert(dns("a.example.com"), limited))).auth);
});

test("signatures with SHA-1 prove nothing", async (t) => {
  const { login } = await started(t);
  const [good, root] = [testCert({ cn: "x" }, ca), testCert({ cn: "Root", ca: true, type: "rsa" })];
  const again = (name: string, params: Buffer[], sign: (body: Buffer) => Buffer, issuer = ca): TestCert => {
    const parts = children(parseDer(parseCertificate(testCert({ cn: "x", key: good.key }, issuer).der).body)).map((part) => part.raw);
    const algorithm = sequence(oid(name), ...params);
    parts[2] = algorithm;
    const body = sequence(...parts);
    return { ...good, der: sequence(body, algorithm, bitString(sign(body))) };
  };
  assert.ok((await login(again("1.2.840.10045.4.3.2", [], (body) => sign("sha256", body, ca.key)))).auth, "the same way with SHA-256");
  assert.match(problem(await login(again("1.2.840.10045.4.1", [], (body) => sign("sha1", body, ca.key)))), NO_MATCH);
  const { login: withRsa } = await started(t, { certificate: root.pem });
  assert.ok((await withRsa(testCert({ cn: "x" }, root))).auth);
  const pss = again(OID.rsaPss, [sequence()], (body) => sign("sha1", body, { key: root.key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 20 }), root);
  assert.match(problem(await withRsa(pss)), NO_MATCH);
  assert.match(problem(await withRsa(again("1.2.840.113549.1.1.5", [Buffer.from("0500", "hex")], (body) => sign("sha1", body, root.key), root))), NO_MATCH);
});

test("a crowd of certificates that name each other does not keep the server busy", async (t) => {
  const { kit } = await started(t);
  const crowd = Array.from({ length: 9 }, () => testCert({ cn: "Root", ca: true, key: ca.key }, ca));
  const stranger = testCert({ cn: "Root" }, testCert({ cn: "Root", ca: true, key: crowd[0]!.key }, crowd[0]!));
  const from = performance.now();
  await kit.login("cert/login", {}, { certs: [stranger.der, ...crowd.map((one) => one.der)] });
  assert.ok(performance.now() - from < 500);
});

test("an entry with a certificate that is no authority lets in only this one", async (t) => {
  const one = testCert({ cn: "one" }, ca);
  const { kit, login } = await started(t, { certificate: one.pem });
  assert.ok((await login(one)).auth);
  assert.match(problem(await login(testCert({ cn: "one", key: one.key }, ca))), NO_MATCH);
  assert.match(problem(await login(testCert({ cn: "two" }, one))), NO_MATCH);
  await kit.write("auth/cert/certs/all", { certificate: ca.pem, token_policies: "all" });
  assert.equal((await login(one)).auth?.metadata?.["cert_name"], "web");
  assert.equal((await login(testCert({ cn: "two" }, ca))).auth?.metadata?.["cert_name"], "all");
  assert.equal((await kit.call("update", "auth/cert/certs/bad", { certificate: testCert({ cn: "s", usages: [OID.serverAuth] }).pem })).status, 400);
});

test("renewals need the key of the login, unless the binding is off", async (t) => {
  const { kit, login, role } = await started(t);
  const cert = testCert({ cn: "machine" }, ca);
  const token = (await login(cert)).auth!.clientToken!;
  const renew = (certs?: Uint8Array[]): Promise<Answer> => kit.call("update", "auth/token/renew-self", {}, { token, ...(certs ? { certs } : {}) });
  assert.equal((await renew(present(cert))).status, 200);
  assert.equal((await renew(present(testCert({ cn: "machine", key: cert.key }, ca)))).status, 200);
  assert.match(problem(await renew(present(testCert({ cn: "machine" }, ca)))), /identity/);
  assert.equal((await renew()).status, 400);
  // Without identifiers of the keys two clients look alike in the metadata.
  const bare = (await login(testCert({ cn: "bare", bare: true }, ca))).auth!.clientToken!;
  assert.match(problem(await kit.call("update", "auth/token/renew-self", {}, { token: bare, certs: present(testCert({ cn: "bare", bare: true }, ca)) })), /identity/);
  await kit.write("auth/cert/config", { disable_binding: true });
  assert.equal((await renew()).status, 200);
  await role({ token_policies: "other" });
  assert.match(problem(await renew()), /policies have changed/);
});

test("revocation lists count at once and after a restart", async (t) => {
  const { kit, login } = await started(t);
  const [good, bad] = [testCert({ cn: "good" }, ca), testCert({ cn: "bad" }, ca)];
  await kit.write("auth/cert/crls/list", { crl: testCrl(ca, [bad]) });
  assert.match(problem(await login(bad)), NO_MATCH);
  assert.ok((await login(good)).auth);
  await kit.crash();
  assert.match(problem(await login(bad)), NO_MATCH);
  await kit.write("auth/cert/crls/list", { crl: testCrl(ca, [middle]) });
  assert.ok((await login(bad)).auth);
  assert.match(problem(await login(testCert({ cn: "x" }, middle))), NO_MATCH);
  assert.equal((await kit.call("update", "auth/cert/crls/list", { crl: "junk" })).status, 400);
  assert.match(problem(await login(testCert({ cn: "x" }, middle))), NO_MATCH);
});

test("a fetched list is fetched again when it runs out, and stays when that fails", async (t) => {
  const start = Date.now();
  t.mock.timers.enable({ apis: ["Date"], now: start });
  const [first, second] = [testCert({ cn: "first" }, ca), testCert({ cn: "second" }, ca)];
  let body: string | undefined = testCrl(ca, [first], new Date(start + HOUR));
  let calls = 0;
  const server = createServer((_request, response) => { calls++; response.statusCode = body ? 200 : 500; response.end(body); });
  const port = await listenOn(server, 0);
  t.after(() => { server.close(); server.closeAllConnections(); });
  const { kit, login } = await started(t);
  await kit.write("auth/cert/crls/list", { url: `http://127.0.0.1:${port}/list` });
  const periodic = (): Promise<void> => kit.core.mounts.route("root", "auth/cert/login")!.router.backend.periodic!();
  await periodic();
  assert.equal(calls, 1);
  t.mock.timers.tick(HOUR + 1000);
  body = undefined;
  await periodic();
  assert.match(problem(await login(first)), NO_MATCH);
  body = testCrl(ca, [second], new Date(start + 5 * HOUR));
  await periodic();
  assert.ok((await login(first)).auth);
  assert.match(problem(await login(second)), NO_MATCH);
  assert.equal(calls, 3);
});

interface Responder { mode: string; calls: number; readonly url: string }

async function responder(t: TestContext): Promise<Responder> {
  const helper = testCert({ cn: "Responder", usages: [OID.ocspSigning] }, ca);
  const stranger = testCert({ cn: "Root", ca: true });
  const unfit = testCert({ cn: "No responder" }, ca);
  const server = createServer((request, response) => {
    state.calls++;
    if (state.mode === "down") { request.socket.destroy(); return; }
    if (state.mode === "later") { response.end(ocspFailure(3)); return; }
    if (state.mode === "junk") { response.end("<html>"); return; }
    const asked = parseOcspRequest(Buffer.from(decodeURIComponent(request.url!.slice(1)), "base64"));
    const about = state.mode === "other" ? parseOcspRequest(Buffer.from(before ?? "", "base64")) : asked;
    before = decodeURIComponent(request.url!.slice(1));
    const signer = { forged: stranger, helper, unfit }[state.mode] ?? ca;
    const now = Date.now();
    const answer = createOcspResponse({
      certId: about.certId, responder: parseCertificate(signer.der).subjectDer, producedAt: new Date(now), thisUpdate: new Date(now - 60_000), nextUpdate: state.mode === "old" ? new Date(now - 1000) : new Date(now + HOUR),
      status: state.mode === "revoked" ? { state: "revoked", time: new Date(now), reason: 1 } : { state: state.mode === "unknown" ? "unknown" : "good" },
    }, signer.key);
    response.end(signer === ca ? answer : embedCertificates(answer, [signer]));
  });
  let before: string | undefined;
  const port = await listenOn(server, 0);
  t.after(() => { server.close(); server.closeAllConnections(); });
  const state: Responder = { mode: "good", calls: 0, url: `http://127.0.0.1:${port}` };
  return state;
}

test("OCSP: only an honest and fresh good answer opens the door", async (t) => {
  const ocsp = await responder(t);
  const { login, role } = await started(t, { ocsp_enabled: true, ocsp_max_retries: 0, ocsp_servers_override: ocsp.url });
  const next = (mode: string): Promise<Answer> => { ocsp.mode = mode; return login(testCert({ cn: mode }, ca)); };
  for (const mode of ["good", "helper"]) assert.ok((await next(mode)).auth, mode);
  for (const mode of ["revoked", "unknown", "forged", "unfit", "old", "later", "junk", "down", "other"]) assert.match(problem(await next(mode)), NO_MATCH, mode);
  await role({ ocsp_fail_open: true });
  for (const mode of ["unknown", "later", "down"]) assert.ok((await next(mode)).auth, mode);
  assert.match(problem(await next("revoked")), NO_MATCH);
  await role({ ocsp_fail_open: false, ocsp_this_update_max_age: 30 });
  assert.match(problem(await next("good")), /max_age/);
  await role({ ocsp_this_update_max_age: 0, ocsp_query_all_servers: true, ocsp_servers_override: `${ocsp.url},http://127.0.0.1:1` });
  assert.match(problem(await next("good")), /ocsp_query_all_servers/);
  await role({ ocsp_query_all_servers: false });
  assert.ok((await next("good")).auth);
  // A role that names one certificate and its issuer asks about it as well.
  for (const mode of ["revoked", "forged", "good"]) {
    const pinned = testCert({ cn: mode }, ca);
    await role({ certificate: `${pinned.pem}\n${ca.pem}`, ocsp_servers_override: ocsp.url });
    ocsp.mode = mode;
    assert.equal((await login(pinned)).auth !== undefined, mode === "good", mode);
  }
});

test("OCSP answers are kept while they are in force, parallel logins ask once", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
  const ocsp = await responder(t);
  const { login } = await started(t, { ocsp_enabled: true, ocsp_max_retries: 0, ocsp_servers_override: ocsp.url });
  const cert = testCert({ cn: "x" }, ca);
  assert.ok((await Promise.all(Array.from({ length: 10 }, () => login(cert)))).every((answer) => answer.auth));
  assert.equal(ocsp.calls, 1);
  ocsp.mode = "revoked";
  t.mock.timers.tick(HOUR - 1000);
  assert.ok((await login(cert)).auth);
  t.mock.timers.tick(2000);
  assert.match(problem(await login(cert)), NO_MATCH);
});

test("over TLS, with HTTP/1.1, HTTP/2 and a resumed session", async (t) => {
  const { kit } = await started(t);
  const directory = temporary(t);
  const server = testCert({ cn: "localhost", usages: [OID.serverAuth], names: [{ type: "ip", value: "127.0.0.1" }] });
  const files = { certFile: join(directory, "cert.pem"), keyFile: join(directory, "key.pem") };
  writeFileSync(files.certFile, server.pem);
  writeFileSync(files.keyFile, server.keyPem);
  const port = 25_800 + Math.floor(Math.random() * 100);
  const listener = new Listener({ address: `127.0.0.1:${port}`, tls: files }, new HttpApi(kit.core, new Operator(kit.core), { storageType: "inmem" }), kit.core.log);
  await listener.listen();
  t.after(() => listener.close(0));
  const client = clientTls(testCert({ cn: "machine" }, middle));

  let session: Buffer | undefined;
  const http1 = (credentials: { cert?: string; key?: string }): Promise<{ status: number; reused: boolean }> => new Promise((resolve, reject) => {
    const request = httpsRequest({ host: "127.0.0.1", port, method: "POST", path: "/v1/auth/cert/login", ca: server.pem, agent: false, ...credentials, ...(session ? { session } : {}) }, (response) => {
      const { reused } = tls;
      response.resume().on("end", () => resolve({ status: response.statusCode!, reused }));
    });
    const tls = { reused: false };
    request.on("socket", (socket) => {
      const secure = socket as import("node:tls").TLSSocket;
      secure.on("session", (ticket) => { session = ticket; }).on("secureConnect", () => { tls.reused = secure.isSessionReused(); });
    }).on("error", reject).end("{}");
  });
  assert.deepEqual(await http1({}), { status: 400, reused: false });
  session = undefined;
  assert.deepEqual(await http1(client), { status: 200, reused: false });
  assert.deepEqual(await http1(client), { status: 200, reused: true });

  const http2 = connectH2(`https://127.0.0.1:${port}`, { ca: server.pem, ...client });
  t.after(() => http2.close());
  const stream = http2.request({ ":method": "POST", ":path": "/v1/auth/cert/login" });
  const status = await new Promise((resolve, reject) => { stream.on("response", (headers) => resolve(headers[":status"])).on("error", reject).resume().end("{}"); });
  assert.equal(status, 200);
});
