// Compares logins with client certificates. Starts the real server and ours, both with TLS, plus a plain listener that trusts a proxy header.
// Usage: node test/compat/auth-cert.ts <vault-binary> <port> <file...> (uses ten ports from <port> on). SHOW=1 prints every answer.
// Lines as in compare.ts, and: CERT name|none (client certificate of the next requests) | PROXY on|off (use the plain listener) | OCSP mode (how the responder behaves)
// $pem.name, $der.name (base64), $crl.name and $ocsp stand for the certificates and lists below.
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer as createHttpServer, request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CREDENTIAL, LOGICAL } from "../../src/builtin/registry.ts";
import { createIdentity } from "../../src/builtin/identity/index.ts";
import { cubbyholeBackend } from "../../src/builtin/logical/cubbyhole.ts";
import { systemBackend } from "../../src/builtin/system/index.ts";
import { tokenBackend } from "../../src/builtin/token.ts";
import { Core } from "../../src/core/core.ts";
import { Operator } from "../../src/core/operator.ts";
import { createOcspResponse, ocspFailure, parseOcspRequest } from "../../src/crypto/ocsp.ts";
import { OID, extension, parseCertificate } from "../../src/crypto/x509.ts";
import { HttpApi } from "../../src/http/api.ts";
import { Listener } from "../../src/http/listener.ts";
import { MemoryStorage } from "../../src/storage/memory.ts";
import { clientTls, embedCertificates, nameConstraints, numberExtension, testCert, testCrl, textExtension, type TestCert } from "../cert-kit.ts";
import { differences, normalize, type Answer } from "./compare.ts";

type Json = Answer["body"];

const [binary = "", portText = "", ...files] = process.argv.slice(2);
if (files.length === 0) throw new Error("usage: auth-cert.ts <vault-binary> <port> <file...>");
const port = Number(portText);
const PORTS = { reference: port, referenceProxy: port + 2, ours: port + 4, oursProxy: port + 5, ocsp: port + 6 };
const HOUR = 3_600_000;
const ocspUrl = `http://127.0.0.1:${PORTS.ocsp}`;

/** Certificates below authorities with limits, good ones and bad ones. */
function limitedCerts(ca: TestCert): Record<string, TestCert> {
  const named = testCert({ cn: "Names", ca: true, extensions: [nameConstraints(["example.com", "@example.com", "ip:0a000000ff000000", "uri:.example.com"], ["bad.example.com"])] }, ca);
  const shallow = testCert({ cn: "Shallow", ca: true, depth: 0 }, ca);
  const deep = testCert({ cn: "Deep", ca: true }, shallow);
  const web = testCert({ cn: "Server Only", ca: true, usages: [OID.serverAuth] }, ca);
  const dns = (cn: string, ...values: string[]): TestCert => testCert({ cn, names: values.map((value) => ({ type: "dns", value })) }, named);
  return {
    ncgood: dns("ncgood", "a.example.com", "example.com"), ncother: dns("ncother", "a.example.com", "example.org"), ncbad: dns("ncbad", "x.bad.example.com"), nccn: testCert({ cn: "other.org" }, named),
    ncmail: testCert({ cn: "ncmail", names: [{ type: "email", value: "a@example.org" }] }, named), ncmailok: testCert({ cn: "ncmailok", names: [{ type: "email", value: "a@example.com" }] }, named),
    ncip: testCert({ cn: "ncip", names: [{ type: "ip", value: "11.0.0.1" }] }, named), ncipok: testCert({ cn: "ncipok", names: [{ type: "ip", value: "10.1.2.3" }] }, named),
    ncuri: testCert({ cn: "ncuri", names: [{ type: "uri", value: "https://example.org/x" }] }, named), ncuriok: testCert({ cn: "ncuriok", names: [{ type: "uri", value: "https://a.example.com/x" }] }, named),
    shallowok: testCert({ cn: "shallowok" }, shallow), toodeep: testCert({ cn: "toodeep" }, deep), viaserver: testCert({ cn: "viaserver" }, web), onlyserver: web, named, shallow,
    crit: testCert({ cn: "crit", extensions: [{ ...textExtension("1.2.3.99", "x"), critical: true }] }, ca), notca: testCert({ cn: "notca" }, testCert({ cn: "Plain Issuer" }, ca)),
    expint: testCert({ cn: "expint" }, testCert({ cn: "Old Intermediate", ca: true, from: new Date(Date.now() - 48 * HOUR), to: new Date(Date.now() - HOUR) }, ca)),
  };
}

function makeCerts(): Record<string, TestCert> {
  const ca = testCert({ cn: "Root One", ca: true });
  const ca2 = testCert({ cn: "Root Two", ca: true });
  const int = testCert({ cn: "Intermediate", ca: true }, ca);
  const names = [{ type: "dns", value: "web.example.com" }, { type: "dns", value: "alt.example.com" }, { type: "email", value: "a@example.com" }, { type: "uri", value: "spiffe://example/x" }, { type: "ip", value: "127.0.0.1" }] as const;
  const subject = [[OID.organization, "Acme"], [OID.organizationalUnit, "Eng"], [OID.organizationalUnit, "Ops"]] as const;
  const extensions = [textExtension("2.1.1.1", "value one"), textExtension("2.1.1.2", "second"), numberExtension("1.2.3.45", 7)];
  const web = testCert({ cn: "web.example.com", subject, names, extensions }, ca);
  const plain = testCert({ cn: "plain" }, ca);
  const aia = extension.authorityInfoAccess([ocspUrl], []);
  return {
    ca, ca2, int, web, plain,
    webagain: testCert({ cn: "web.example.com", subject, names, extensions, key: web.key }, ca),
    webnewkey: testCert({ cn: "web.example.com", subject, names, extensions }, ca),
    viaint: testCert({ cn: "viaint" }, int), other: testCert({ cn: "plain" }, ca2), rsa: testCert({ cn: "rsa", type: "rsa" }, ca),
    noeku: testCert({ cn: "noeku", usages: [] }, ca), server: testCert({ cn: "server", usages: [OID.serverAuth] }, ca), any: testCert({ cn: "any", usages: ["2.5.29.37.0"] }, ca),
    expired: testCert({ cn: "expired", from: new Date(Date.now() - 48 * HOUR), to: new Date(Date.now() - HOUR) }, ca), future: testCert({ cn: "future", from: new Date(Date.now() + HOUR) }, ca),
    self: testCert({ cn: "self" }), self2: testCert({ cn: "self2" }), selfexp: testCert({ cn: "selfexp", from: new Date(Date.now() - 48 * HOUR), to: new Date(Date.now() - HOUR) }), nocn: testCert({ names: [{ type: "dns", value: "nocn.example.com" }] }, ca),
    ...limitedCerts(ca), responder: testCert({ cn: "Responder", usages: [OID.ocspSigning] }, ca), responder2: testCert({ cn: "Responder Two", usages: [OID.ocspSigning] }, ca2), responder3: testCert({ cn: "No Responder" }, ca),
    twocn: testCert({ subject: [[OID.commonName, "first"], [OID.commonName, "second"]] }, ca), bare: testCert({ cn: "bare", bare: true }, ca), badcrit: testCert({ cn: "badcrit", extensions: [{ ...textExtension("1.2.3.99", "x"), critical: true }] }, ca2),
    aia: testCert({ cn: "aia", extensions: [aia] }, ca), aia2: testCert({ cn: "aia2", extensions: [aia] }, ca),
  };
}

let failed = false;
const certs = makeCerts();
const crls: Record<string, string> = { web: testCrl(certs["ca"]!, [certs["web"]!]), none: testCrl(certs["ca"]!, []), int: testCrl(certs["ca"]!, [certs["int"]!]), old: testCrl(certs["ca"]!, [certs["plain"]!], new Date(Date.now() - 500)), foreign: testCrl(certs["ca2"]!, [certs["plain"]!]) };
let ocspMode = "good";

/** Answers for the root, except in the modes that do something wrong. */
const responder = createHttpServer((request, response) => {
  const list = /^\/crl\/?(\w*)$/.exec(request.url ?? "");
  if (list) { response.statusCode = list[1] === "missing" ? 404 : 200; response.end(crls[list[1] || "web"] ?? "no list"); return; }
  const parts: Buffer[] = [];
  request.on("data", (part: Buffer) => parts.push(part)).on("end", () => {
    if (ocspMode === "down") { request.socket.destroy(); return; }
    if (ocspMode === "error") { response.statusCode = 500; response.end("no"); return; }
    response.setHeader("Content-Type", "application/ocsp-response");
    if (ocspMode === "trylater") { response.end(ocspFailure(3)); return; }
    const body = request.method === "GET" ? Buffer.from(decodeURIComponent((request.url ?? "").slice(1)), "base64") : Buffer.concat(parts);
    const signer = certs[ocspMode === "forged" ? "ca2" : ocspMode.startsWith("responder") ? ocspMode : "ca"]!;
    const now = Date.now();
    const old = ocspMode === "old";
    const answer = createOcspResponse({
      certId: parseOcspRequest(body).certId, responder: parseCertificate(signer.der).subjectDer, producedAt: new Date(now), thisUpdate: new Date(now - (old ? 48 : 0.01) * HOUR), nextUpdate: ocspMode === "nonext" ? undefined : new Date(now + (old ? -24 : 1) * HOUR),
      status: ocspMode === "revoked" ? { state: "revoked", time: new Date(now - HOUR), reason: 1 } : { state: ocspMode === "unknown" ? "unknown" : "good" },
    }, signer.key);
    response.end(ocspMode.startsWith("responder") ? embedCertificates(answer, [signer]) : answer);
  });
});

const dir = mkdtempSync(join(tmpdir(), "auth-cert-"));
const proxy = { header: "X-Client-Cert", decoders: "BASE64" };
writeFileSync(join(dir, "extra.hcl"), `listener "tcp" {
  address = "127.0.0.1:${PORTS.referenceProxy}"
  tls_disable = true
  x_forwarded_for_authorized_addrs = "127.0.0.1"
  x_forwarded_for_client_cert_header = "${proxy.header}"
  x_forwarded_for_client_cert_header_decoders = "${proxy.decoders}"
}
`);
const serverCert = testCert({ cn: "localhost", usages: [OID.serverAuth], names: [{ type: "ip", value: "127.0.0.1" }] });
writeFileSync(join(dir, "server.pem"), serverCert.pem);
writeFileSync(join(dir, "server.key"), serverCert.keyPem);

async function startOurs(): Promise<Listener[]> {
  const core = new Core({ physical: new MemoryStorage(), logical: LOGICAL, credential: CREDENTIAL, databasePlugins: [], internal: { system: systemBackend, token: tokenBackend, cubbyhole: cubbyholeBackend }, identity: createIdentity });
  const { keys, rootToken } = await core.initialize({ shares: 1, threshold: 1 });
  await core.submitShare(keys[0]!);
  await core.replaceRootToken("root", rootToken);
  const operator = new Operator(core);
  const forwarded = { authorizedAddrs: ["127.0.0.1"], hopSkips: 0, rejectNotPresent: true, rejectNotAuthorized: true, clientCertHeader: proxy.header, clientCertDecoders: [proxy.decoders] };
  const listeners = [
    new Listener({ address: `127.0.0.1:${PORTS.ours}`, tls: { certFile: join(dir, "server.pem"), keyFile: join(dir, "server.key") } }, new HttpApi(core, operator, { storageType: "inmem" }), core.log),
    new Listener({ address: `127.0.0.1:${PORTS.oursProxy}` }, new HttpApi(core, operator, { storageType: "inmem", forwarded }), core.log),
  ];
  for (const listener of listeners) await listener.listen();
  return listeners;
}

interface Side { readonly name: string; readonly port: number; readonly proxyPort: number; token: string; readonly headers: Record<string, string>; readonly saved: Record<string, Json>; last: Json }

function send(side: Side, method: string, path: string, body: string, cert: TestCert | undefined, viaProxy: boolean): Promise<Answer> {
  return new Promise((resolve, reject) => {
    const options = {
      host: "127.0.0.1", port: viaProxy ? side.proxyPort : side.port, method, path: `/v1/${path}`, agent: false as const, timeout: 60_000,
      headers: { ...(side.token ? { "X-Vault-Token": side.token } : {}), ...side.headers, ...(body ? { "Content-Length": Buffer.byteLength(body) } : {}) },
    };
    const request = viaProxy ? httpRequest(options) : httpsRequest({ ...options, rejectUnauthorized: false, ...(cert ? clientTls(cert) : {}) });
    request.on("error", reject).on("response", (response) => {
      const parts: Buffer[] = [];
      response.on("data", (part: Buffer) => parts.push(part)).on("end", () => {
        const text = Buffer.concat(parts).toString();
        let parsed: Json = text;
        try { parsed = text === "" ? null : (JSON.parse(text) as Json); } catch { /* Kept as text. */ }
        resolve({ status: response.statusCode ?? 0, body: parsed });
      }).on("error", reject);
    });
    request.end(body);
  });
}

function fill(line: string, side: Side): string {
  return line.replace(/\$(\w+)((?:\.[\w-]+)*)/g, (whole, name: string, rest: string) => {
    const path = rest.split(".").slice(1);
    if (name === "pem") return path.map((one) => certs[one]!.pem).join("").replaceAll("\n", "\\n");
    if (name === "der") return certs[path[0]!]!.der.toString("base64");
    if (name === "pem64") return Buffer.from(certs[path[0]!]!.pem).toString("base64");
    if (name === "crl") return crls[path[0]!]!.replaceAll("\n", "\\n");
    if (name === "ocsp") return ocspUrl;
    if (!(name in side.saved)) return whole;
    let value: Json | undefined = side.saved[name];
    for (const part of path) value = value && typeof value === "object" ? (Array.isArray(value) ? value[Number(part)] : value[part]) : undefined;
    return typeof value === "string" ? value : JSON.stringify(value ?? null);
  });
}

/** Hides what depends on the certificates of this run. */
function tidy(value: Json): Json {
  let text = JSON.stringify(value);
  for (const [name, cert] of Object.entries(certs)) {
    const parsed = parseCertificate(cert.der);
    const find = (id: string): Buffer => parsed.extensions.find((e) => e.oid === id)?.value ?? Buffer.from(`  ${name} has none`);
    const forms = { der: cert.der.toString("base64"), pem: JSON.stringify(cert.pem).slice(1, -1), serial: BigInt(`0x${parsed.serial.toString("hex")}`).toString(), key: find(OID.subjectKeyId).subarray(2).toString("hex").replace(/..(?=.)/g, "$&:") };
    for (const [form, content] of Object.entries(forms)) text = text.replaceAll(content, `<${form} ${name}>`);
  }
  // Said when a second has gone by since the login.
  text = text.replace(/"warnings":\["TTL of \\"768h\\" exceeded the effective max_ttl of \\"767h59m5\ds\\"; TTL value is capped accordingly"\]/, '"warnings":null');
  return normalize(JSON.parse(text) as Json);
}

async function run(file: string, sides: readonly [Side, Side]): Promise<void> {
  let [requests, different, expected, viaProxy] = [0, 0, "", false];
  let cert: TestCert | undefined;
  for (const [index, raw] of readFileSync(file, "utf8").split("\n").entries()) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#")) continue;
    const [word = "", ...others] = line.split(" ");
    const rest = others.join(" ");
    if (word === "DIFF") { expected = rest; continue; }
    if (word === "WAIT") { await new Promise((resolve) => setTimeout(resolve, Number(rest))); continue; }
    if (word === "CERT") { cert = rest === "none" ? undefined : certs[rest]!; continue; }
    if (word === "PROXY") { viaProxy = rest === "on"; continue; }
    if (word === "OCSP") { ocspMode = rest; continue; }
    if (word === "TOKEN") { for (const side of sides) side.token = rest === "none" ? "" : fill(rest, side); continue; }
    if (word === "HDR") { for (const side of sides) { const [name = "", ...value] = rest.split(" "); if (value.length > 0) side.headers[name] = fill(value.join(" "), side); else delete side.headers[name]; } continue; }
    if (word === "SAVE") { for (const side of sides) side.saved[rest] = side.last; continue; }
    const [path = "", ...body] = others;
    requests++;
    const answers = [];
    for (const side of sides) {
      const answer = await send(side, word, fill(path, side), fill(body.join(" "), side), cert, viaProxy).catch((error: unknown): Answer => ({ status: 0, body: String(error) }));
      side.last = answer.body;
      answers.push({ status: answer.status, body: tidy(answer.body) });
    }
    const [a, b] = answers as [Answer, Answer];
    const found = [...(a.status === b.status ? [] : [`status: reference ${a.status}, ours ${b.status}`]), ...differences(a.body, b.body)];
    if (process.env["SHOW"]) console.log(`> ${line}\n${a.status} ${JSON.stringify(a.body)}`);
    if (found.length > 0 && expected === "") {
      different++;
      if (!process.env["SHOW"]) console.log(`> ${index + 1}: ${line}\n${found.map((one) => `    ${one}`).join("\n")}`);
    }
    expected = "";
  }
  failed ||= different > 0;
  console.log(`${file}: ${requests} requests, ${different} different`);
}

const reference = spawn(binary, ["server", "-dev", "-dev-tls", `-dev-tls-cert-dir=${dir}`, "-dev-root-token-id=root", `-dev-listen-address=127.0.0.1:${PORTS.reference}`, `-config=${join(dir, "extra.hcl")}`], { env: { ...process.env, HOME: dir, TMPDIR: dir, VAULT_ADDR: "" }, stdio: "ignore" });
process.on("exit", () => reference.kill());
let listeners: Listener[] = [];
try {
  await new Promise<void>((resolve) => { responder.listen(PORTS.ocsp, "127.0.0.1", resolve); });
  listeners = await startOurs();
  const side = (name: string, at: number, proxyPort: number): Side => ({ name, port: at, proxyPort, token: "root", headers: { "X-Forwarded-For": "127.0.0.1" }, saved: {}, last: null });
  const sides = [side("reference", PORTS.reference, PORTS.referenceProxy), side("ours", PORTS.ours, PORTS.oursProxy)] as const;
  for (let tries = 0; tries < 100; tries++) {
    const ready = await send(sides[0], "GET", "sys/mounts/secret", "", undefined, false).then((answer) => answer.status === 200, () => false);
    if (ready) break;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  for (const file of files) await run(file, sides);
} finally {
  reference.kill();
  responder.close();
  responder.closeAllConnections();
  await Promise.all(listeners.map((listener) => listener.close()));
  rmSync(dir, { recursive: true, force: true });
}
// Timers of the server would keep the process alive.
process.exit(failed ? 1 : 0);
