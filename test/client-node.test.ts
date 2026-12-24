import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer as createHttp, type IncomingMessage, type RequestListener, type Server } from "node:http";
import { createServer as createHttps } from "node:https";
import { connect, createServer as createNet, type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";
import type { TLSSocket } from "node:tls";
import { VaultClient, isVaultError, type VaultErrorCode } from "../src/client/index.ts";
import { bypassesProxy, nodeTransport, type NodeTransportOptions } from "../src/client/node-transport.ts";
import { wasNeverSent } from "../src/client/transport.ts";
import { createDevCertificates } from "../src/server/dev-tls.ts";

const open: { close(done: () => void): unknown }[] = [];
let directory = "";
let files: ReturnType<typeof createDevCertificates>;

before(() => {
  directory = mkdtempSync(join(tmpdir(), "vault-client-"));
  files = createDevCertificates(join(directory, "tls"), ["vault.test"]);
});
after(() => {
  rmSync(directory, { recursive: true, force: true });
  for (const server of open) {
    (server as Partial<Server>).closeAllConnections?.();
    server.close(() => undefined);
  }
});

const code = (wanted: VaultErrorCode, text = /./) => (error: unknown): boolean => {
  assert.ok(isVaultError(error), String(error));
  assert.equal(error.code, wanted, error.message);
  assert.match(error.message, text);
  return true;
};

async function listen<T extends { listen(...args: never[]): unknown; close(done: () => void): unknown }>(server: T, where: number | string = 0): Promise<string> {
  await new Promise<void>((resolve) => (server.listen as (...args: unknown[]) => void)(...(typeof where === "string" ? [where] : [where, "127.0.0.1"]), resolve));
  open.push(server);
  const at = (server as unknown as { address(): AddressInfo | string }).address();
  return typeof at === "string" ? `unix://${at}` : `127.0.0.1:${at.port}`;
}

/** Answers with the size of the body and what the server knows about the caller. */
const echo: RequestListener = async (request: IncomingMessage, response) => {
  let size = 0;
  for await (const part of request) size += (part as Buffer).length;
  const peer = (request.socket as Partial<TLSSocket>).getPeerCertificate?.();
  response.end(JSON.stringify({ data: { size, url: request.url, host: request.headers.host, port: request.socket.remotePort, peer: peer?.subject?.CN, length: request.headers["content-length"] ?? null } }));
};
type Echo = { size: number; url: string; host: string; port: number; peer?: string; length: string | null };

function client(address: string, options: Partial<NodeTransportOptions> = {}): VaultClient {
  return new VaultClient({ address, retries: 0, transport: (at) => nodeTransport({ proxy: false, ...options, address: at }) });
}

describe("TLS", () => {
  it("trusts what you say, and shows a client certificate", async () => {
    const at = await listen(createHttps({ cert: readFileSync(files.certFile), key: readFileSync(files.keyFile), ca: readFileSync(files.caFile), requestCert: true, rejectUnauthorized: false }, echo));
    const { caFile, certFile, keyFile } = files;
    await assert.rejects(client(`https://${at}`).request("GET", "x"), code("NETWORK", /CERT|VERIFY|ISSUER/));
    const plain = await client(`https://${at}`, { caFile }).request<Echo>("GET", "x");
    assert.equal(plain.data.peer, undefined);
    assert.equal((await client(`https://${at}`, { caFile, certFile, keyFile }).request<Echo>("GET", "x")).data.peer, "localhost");
    await client(`https://${at}`, { ca: readFileSync(caFile, "utf8") }).request("GET", "x");
    await client(`https://${at}`, { skipVerify: true }).request("GET", "x");
    const authorities = join(directory, "authorities");
    mkdirSync(authorities);
    assert.throws(() => nodeTransport({ address: `https://${at}`, caPath: authorities }), /holds no certificates/);
    writeFileSync(join(authorities, "one.pem"), readFileSync(caFile));
    await client(`https://${at}`, { caPath: authorities }).request("GET", "x");
    await client(`https://${at}`, { caFile, serverName: "vault.test" }).request("GET", "x");
    await assert.rejects(client(`https://${at}`, { caFile, serverName: "other.test" }).request("GET", "x"), code("NETWORK", /ALTNAME/));
    assert.throws(() => nodeTransport({ address: `https://${at}`, certFile }), /both/);
  });

  it("reads the usual variables", async () => {
    const at = await listen(createHttps({ cert: readFileSync(files.certFile), key: readFileSync(files.keyFile), ca: readFileSync(files.caFile), requestCert: true }, (request, response) => {
      response.end(JSON.stringify({ data: { token: request.headers["x-vault-token"], namespace: request.headers["x-vault-namespace"], peer: (request.socket as TLSSocket).getPeerCertificate().subject.CN } }));
    }));
    const env = { VAULT_ADDR: `https://${at}`, VAULT_CACERT: files.caFile, VAULT_CLIENT_CERT: files.certFile, VAULT_CLIENT_KEY: files.keyFile, VAULT_TOKEN: "t", BAO_NAMESPACE: "team", VAULT_CLIENT_TIMEOUT: "5s", VAULT_MAX_RETRIES: "0" };
    const vault = VaultClient.fromEnv({}, env);
    assert.deepEqual((await vault.request("GET", "x")).data, { token: "t", namespace: "team", peer: "localhost" });
    await vault.close();
    assert.throws(() => VaultClient.fromEnv({}, {}), code("INVALID_ARGUMENT", /VAULT_ADDR/));
    assert.throws(() => VaultClient.fromEnv({}, { ...env, VAULT_SKIP_VERIFY: "maybe" }), code("INVALID_ARGUMENT", /VAULT_SKIP_VERIFY/));
    assert.throws(() => VaultClient.fromEnv({}, { ...env, VAULT_CLIENT_TIMEOUT: "soon" }), code("INVALID_ARGUMENT", /VAULT_CLIENT_TIMEOUT/));
    await assert.rejects(VaultClient.fromEnv({}, { ...env, VAULT_CACERT: "/nowhere.pem" }).request("GET", "x"), code("INVALID_ARGUMENT", /nowhere\.pem/));
    assert.deepEqual(VaultClient.fromEnv({ address: "http://b.test" }, env).addresses, ["http://b.test"]);
  });
});

describe("connections", () => {
  it("uses Unix sockets", async () => {
    const address = await listen(createHttp(echo), join(directory, "vault.sock"));
    const vault = client(address);
    const { data } = await vault.request<Echo>("PUT", "a b", { body: "{}" });
    assert.deepEqual([data.size, data.url, data.host], [2, "/v1/a%20b", "localhost"]);
    await vault.close();
    await assert.rejects(client(`unix://${directory}/none.sock`).request("POST", "x"), code("NETWORK", /no connection.*ENOENT/));
  });

  it("reuses connections and streams both ways", async () => {
    const at = await listen(createHttp((request, response) => request.url === "/v1/big" ? response.end(Buffer.alloc(3_000_000, 1)) : echo(request, response)));
    const vault = client(`http://${at}/`);
    const first = await vault.request<Echo>("GET", "x");
    assert.equal((await vault.request<Echo>("DELETE", "y")).data.port, first.data.port);
    async function* parts(): AsyncGenerator<Uint8Array> { for (let i = 0; i < 40; i++) yield new Uint8Array(50_000); }
    assert.equal((await vault.request<Echo>("POST", "x", { body: parts() })).data.size, 2_000_000);
    let size = 0;
    for await (const part of (await vault.request("GET", "big", { as: "stream" })).data) size += part.length;
    assert.equal(size, 3_000_000);
    assert.equal((await vault.request("GET", "big", { as: "bytes" })).data.length, 3_000_000);
    // Leaving a stream early ends its connection only.
    for await (const part of (await vault.request("GET", "big", { as: "stream" })).data) { assert.ok(part); break; }
    await vault.request("GET", "x");
    async function* broken(): AsyncGenerator<Uint8Array> { yield new Uint8Array(5); throw new Error("disk is gone"); }
    await assert.rejects(vault.request("POST", "x", { body: broken() }), (error) => code("NETWORK")(error) && (error as Error & { cause: Error }).cause.message === "disk is gone");
    await vault.close();
  });

  it("tells a refused connection from a broken one", async () => {
    const at = await listen(createNet((socket) => { socket.once("data", () => socket.destroy()); }));
    const cut = await nodeTransport({ address: `http://${at}` }).send({ method: "GET", path: "/", headers: {} }).catch((error: unknown) => error);
    assert.equal(wasNeverSent(cut), false);
    const halfway = await listen(createNet((socket) => { socket.once("data", () => { socket.write("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{\"da"); setTimeout(() => socket.destroy(), 10); }); }));
    await assert.rejects(client(`http://${halfway}`).request("GET", "x"), code("NETWORK"));
    const { data } = await client(`http://${halfway}`).request("GET", "x", { as: "stream" });
    await assert.rejects(new Response(data as ReadableStream<Uint8Array<ArrayBuffer>>).text(), code("NETWORK", /middle of the answer/));
    const silent = await listen(createNet((socket) => { socket.on("error", () => undefined); }));
    const late = await nodeTransport({ address: `https://${silent}`, connectTimeout: 30, proxy: false }).send({ method: "GET", path: "/", headers: {} }).catch((error: unknown) => error);
    assert.equal(wasNeverSent(late), true, String(late));
    const controller = new AbortController();
    setTimeout(() => controller.abort(), 20);
    await assert.rejects(client(`http://${silent}`).request("GET", "x", { signal: controller.signal }), code("ABORTED"));
  });
});

describe("proxies", () => {
  it("goes through a proxy, with TLS from end to end", async () => {
    const seen: string[] = [];
    const proxy = createHttp((request, response) => {
      seen.push(`${request.method} ${request.url} ${request.headers["proxy-authorization"]}`);
      response.end('{"data":"by proxy"}');
    });
    proxy.on("connect", (request, socket, head) => {
      seen.push(`CONNECT ${request.url} ${request.headers["proxy-authorization"]}`);
      if (request.url!.startsWith("no.test")) return socket.end("HTTP/1.1 403 Forbidden\r\n\r\n");
      const [host, port] = request.url!.split(":");
      const other = connect(Number(port), host, () => {
        socket.write("HTTP/1.1 200 OK\r\n\r\n");
        other.write(head);
        socket.pipe(other).pipe(socket);
      });
      for (const end of [socket, other]) end.on("error", () => { socket.destroy(); other.destroy(); });
    });
    const through = `http://user:p%40ss@${await listen(proxy)}`;
    const basic = `Basic ${Buffer.from("user:p@ss").toString("base64")}`;
    const at = await listen(createHttps({ cert: readFileSync(files.certFile), key: readFileSync(files.keyFile) }, echo));
    const vault = client(`https://${at}`, { caFile: files.caFile, proxy: through });
    assert.equal((await vault.request<Echo>("POST", "x", { body: { a: 1 } })).data.size, 7);
    await vault.request("GET", "y");
    await vault.close();
    assert.deepEqual(seen, [`CONNECT ${at} ${basic}`]);
    assert.equal((await client("http://vault.test:8200", { proxy: through }).request("GET", "x")).data, "by proxy");
    assert.equal(seen[1], `GET http://vault.test:8200/v1/x ${basic}`);
    await assert.rejects(client("https://no.test", { proxy: through }).request("POST", "x"), code("NETWORK", /no connection.*ERR_PROXY_CONNECT/));
  });

  it("knows what goes past the proxy", () => {
    const past = (address: string, list: string): boolean => bypassesProxy(new URL(address), list);
    const cases: [string, string, boolean][] = [
      ["https://localhost:8200", "", true], ["https://127.0.0.5", "", true], ["https://[::1]", "", true], ["https://vault.test", "", false], ["https://vault.test", "*", true],
      ["https://a.vault.test", "vault.test", true], ["https://vault.test", "vault.test", true], ["https://evilvault.test", "vault.test", false], ["https://vault.test", ".vault.test", false],
      ["https://a.vault.test", ".vault.test", true], ["https://a.vault.test", "*.vault.test", true], ["https://vault.test:8200", "vault.test:8200", true], ["https://vault.test", "vault.test:8200", false],
      ["https://10.1.2.3", "10.0.0.0/8", true], ["https://11.1.2.3", "10.0.0.0/8, 11.1.2.3", true], ["https://[fd00::1]", "fd00::/8", true], ["https://[fd00::1]:8200", "[fd00::1]:8200", true], ["https://1.2.3.4", "2.3.4", false],
    ];
    for (const [address, list, wanted] of cases) assert.equal(past(address, list), wanted, `${address} and "${list}"`);
  });
});
