import assert from "node:assert/strict";
import { createServer, type Socket } from "node:net";
import { TLSSocket } from "node:tls";
import { test, type TestContext } from "node:test";
import { enumerated, integer, octetString, sequence, tlv } from "../src/crypto/asn1.ts";
import { OID } from "../src/crypto/x509.ts";
import { LDAP, LdapClient, LdapError, parseLdapUrl, type LdapOptions } from "../src/util/ldap-client.ts";
import { FilterError, compileFilter, escapeDn, escapeFilter, parseDn } from "../src/util/ldap-filter.ts";
import { testCert } from "./cert-kit.ts";
import { listenOn, startDirectory, type TestDirectory, type TestEntry } from "./ldap-server.ts";

const PEOPLE: TestEntry[] = Array.from({ length: 25 }, (_, i) => ({ dn: `cn=p${i},dc=x`, password: `pw${i}`, attributes: { cn: [`p${i}`], kind: [i % 2 ? "odd" : "even"], note: ["a*b(c)\\"] } }));

async function directory(t: TestContext, tls?: { key: string; cert: string }): Promise<TestDirectory> {
  const found = await startDirectory(0, structuredClone(PEOPLE), tls);
  t.after(() => found.close());
  return found;
}

const options = (port: number, more: Partial<LdapOptions> = {}): LdapOptions => ({
  url: `ldap://127.0.0.1:${port}`, startTls: false, tls: { minVersion: "TLSv1.2", maxVersion: "TLSv1.3", insecure: false }, connectTimeout: 1000, requestTimeout: 1000, ...more,
});

async function connected(t: TestContext, settings: LdapOptions): Promise<LdapClient> {
  const client = await LdapClient.connect(settings);
  t.after(() => client.close());
  return client;
}

const failure = (code: number, text?: RegExp) => (error: unknown): boolean => error instanceof LdapError && error.code === code && (text?.test(error.message) ?? true);

test("filters are compiled, bad ones are refused", () => {
  assert.equal(compileFilter("(&(cn=a*b)(!(sn=x)))").toString("hex"), "a019a40c0402636e3006800161820162a209a3070402736e040178");
  assert.equal(compileFilter("(cn=*)").toString("hex"), "8702636e");
  for (const bad of ["", "(", "()", "((((", "cn=a", "(cn=a", "(cn=a))", "(cn=(a))", "(cn=\\zz)", "(&", `${"(!".repeat(500)}(a=b)${")".repeat(500)}`]) assert.throws(() => compileFilter(bad), FilterError, bad);
});

test("names from users cannot change a filter or a distinguished name", () => {
  for (const hostile of ["*", "a)(uid=*", "a\\", "\0", "ü*", "x)(|(cn=*", "a,ou=admins", " a ", "#a", 'a"b<c>;d=e+f']) {
    assert.doesNotMatch(escapeFilter(hostile), /[()*\0]|\\(?![0-9a-f]{2})/);
    assert.ok(compileFilter(`(cn=${escapeFilter(hostile)})`).includes(Buffer.from(hostile)));
    assert.deepEqual(parseDn(`cn=${escapeDn(hostile)},dc=x`), [{ type: "cn", value: hostile }, { type: "dc", value: "x" }], hostile);
  }
  assert.equal(parseDn("no name"), undefined);
});

test("addresses of directories", () => {
  assert.deepEqual(parseLdapUrl("ldaps://dir.example.com"), { host: "dir.example.com", port: 636, secure: true });
  assert.deepEqual(parseLdapUrl("ldap://[::1]:1389/"), { host: "::1", port: 1389, secure: false });
  for (const bad of ["http://x", "ldap://x:0", "ldap://x:70000", "ldap://a b", ""]) assert.throws(() => parseLdapUrl(bad), LdapError, bad);
});

test("binds, searches with pages and changes a password", async (t) => {
  const server = await directory(t);
  const client = await connected(t, options(server.port));
  await client.bind("cn=p1,dc=x", "pw1");
  await assert.rejects(client.bind("cn=p1,dc=x", "wrong"), failure(LDAP.invalidCredentials));
  await assert.rejects(client.bind("cn=p1,dc=x", ""), failure(LDAP.invalidCredentials));
  const odd = await client.search({ base: "dc=x", scope: "sub", filter: "(kind=odd)", attributes: ["cn"], pageSize: 5 });
  assert.equal(odd.length, 12);
  assert.equal(server.log.filter((line) => line.startsWith("search")).length, 3);
  assert.equal(odd[0]!.attributes.get("cn")![0]!.toString(), "p1");
  assert.equal((await client.search({ base: "dc=x", scope: "sub", filter: `(note=${escapeFilter("a*b(c)\\")})` })).length, 25);
  await client.modifyReplace("cn=p1,dc=x", "userPassword", [Buffer.from("new")]);
  await client.bind("cn=p1,dc=x", "new");
});

test("TLS from the start or later, with the certificate checked", async (t) => {
  const ca = testCert({ cn: "Directory CA", ca: true });
  const good = testCert({ cn: "directory", usages: [OID.serverAuth], names: [{ type: "ip", value: "127.0.0.1" }] }, ca);
  const elsewhere = testCert({ cn: "directory", usages: [OID.serverAuth], names: [{ type: "ip", value: "127.0.0.2" }] }, ca);
  const tls = { ...options(0).tls, ca: ca.pem };
  const server = await directory(t, { key: good.keyPem, cert: good.pem });
  const client = await connected(t, options(server.port, { startTls: true, tls }));
  await client.bind("cn=p2,dc=x", "pw2");
  await assert.rejects(LdapClient.connect(options(server.port, { startTls: true })), failure(LDAP.network, /certificate/));
  const wrong = await directory(t, { key: elsewhere.keyPem, cert: elsewhere.pem });
  await assert.rejects(LdapClient.connect(options(wrong.port, { startTls: true, tls })), failure(LDAP.network, /IP|altnames/));
  await (await connected(t, options(wrong.port, { startTls: true, tls: { ...tls, insecure: true } }))).bind("cn=p2,dc=x", "pw2");
  // A server that does not know StartTLS must not get the password in the clear.
  const plain = await directory(t);
  await assert.rejects(LdapClient.connect(options(plain.port, { startTls: true, tls })), LdapError);
  assert.deepEqual(plain.log, []);
});

test("what somebody slips in before TLS starts does not count", async (t) => {
  const cert = testCert({ cn: "directory", usages: [OID.serverAuth], names: [{ type: "ip", value: "127.0.0.1" }] });
  const server = await directory(t, { key: cert.keyPem, cert: cert.pem });
  server.intercept = (socket, tag) => {
    if (tag !== 0x77) return false;
    socket.removeAllListeners("data");
    // The answer to StartTLS and, in the same packet, the answer to a bind that was never sent.
    socket.write(Buffer.concat([reply(1, 0x78, 0), reply(2, 0x61, 0)]));
    new TLSSocket(socket, { isServer: true, key: cert.keyPem, cert: cert.pem }).on("error", () => undefined).resume();
    return true;
  };
  const login = async (): Promise<void> => {
    const client = await connected(t, options(server.port, { startTls: true, requestTimeout: 200, tls: { ...options(0).tls, ca: cert.pem } }));
    await client.bind("cn=p1,dc=x", "wrong");
  };
  await assert.rejects(login(), failure(LDAP.network));
});

const reply = (id: number, tag: number, code: number): Buffer => sequence(integer(id), tlv(tag, enumerated(code), octetString(Buffer.alloc(0)), octetString(Buffer.alloc(0))));

test("silent, broken and greedy servers end in an error, not in waiting or a full memory", async (t) => {
  const server = await directory(t);
  const attempt = async (answer: (socket: Socket) => void): Promise<void> => {
    server.intercept = (socket) => { answer(socket); return true; };
    const client = await connected(t, options(server.port, { requestTimeout: 300 }));
    await assert.rejects(client.bind("cn=p1,dc=x", "pw1"), failure(LDAP.network));
    await assert.rejects(client.bind("cn=p1,dc=x", "pw1"), failure(LDAP.network), "a broken connection stays broken");
  };
  await attempt(() => undefined);
  await attempt((socket) => socket.destroy());
  await attempt((socket) => socket.write("HTTP/1.1 200 OK\r\n\r\n"));
  await attempt((socket) => socket.write(Buffer.from("3084ffffffff", "hex")));
  await attempt((socket) => socket.write(Buffer.from("30050201010a00", "hex")));
  await attempt((socket) => socket.write(reply(7, 0x61, 0)));
  await assert.rejects(LdapClient.connect(options(1)), failure(LDAP.network));
});

test("a server that never finishes the TLS handshake is given up", async (t) => {
  const sockets = new Set<Socket>();
  const server = createServer((socket) => { sockets.add(socket); });
  const port = await listenOn(server, 0);
  t.after(() => { for (const socket of sockets) socket.destroy(); server.close(); });
  const from = Date.now();
  await assert.rejects(LdapClient.connect(options(port, { url: `ldaps://127.0.0.1:${port}`, connectTimeout: 200 })), failure(LDAP.network));
  assert.ok(Date.now() - from < 2000);
});
