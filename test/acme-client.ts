// A small ACME client (RFC 8555) with the servers that its challenges need: DNS, HTTP and TLS.
import { createHash, createHmac, createPublicKey, generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { createSocket, type Socket } from "node:dgram";
import { once } from "node:events";
import { createServer, type Server } from "node:http";
import { createSecureContext, createServer as createTlsServer, type Server as TlsServer } from "node:tls";
import { octetString } from "../src/crypto/asn1.ts";
import { certificatePem, createCertificate, encodeName, extension } from "../src/crypto/x509.ts";

export interface AcmeAnswer { readonly status: number; readonly headers: Headers; readonly body: unknown; readonly text: string }
export interface SendOptions { header?: Record<string, unknown>; payload?: string; signature?: string; useJwk?: boolean; contentType?: string; raw?: string; nonce?: string }

const b64 = (value: string | Uint8Array): string => Buffer.from(value).toString("base64url");

export class AcmeClient {
  readonly base: string;
  readonly key: KeyObject;
  readonly alg: string;
  readonly jwk: Record<string, unknown>;
  kid = "";
  nonce = "";

  constructor(base: string, type: "ec" | "rsa" | "ed25519" = "ec", key?: KeyObject) {
    this.base = base;
    this.key = key ?? (type === "ec" ? generateKeyPairSync("ec", { namedCurve: "P-256" }) : type === "rsa" ? generateKeyPairSync("rsa", { modulusLength: 2048 }) : generateKeyPairSync("ed25519")).privateKey;
    this.alg = type === "ec" ? "ES256" : type === "rsa" ? "RS256" : "EdDSA";
    const jwk = createPublicKey(this.key).export({ format: "jwk" });
    this.jwk = Object.fromEntries(Object.entries(jwk).sort(([a], [b]) => (a < b ? -1 : 1)));
  }

  thumbprint(): string {
    return createHash("sha256").update(JSON.stringify(this.jwk)).digest("base64url");
  }

  keyAuthorization(token: string): string {
    return `${token}.${this.thumbprint()}`;
  }

  signature(signed: string): string {
    return b64(this.alg === "EdDSA" ? sign(null, Buffer.from(signed), this.key) : sign("sha256", Buffer.from(signed), { key: this.key, dsaEncoding: "ieee-p1363" }));
  }

  async freshNonce(): Promise<string> {
    const answer = await fetch(`${this.base}/new-nonce`, { method: "HEAD" });
    return answer.headers.get("replay-nonce") ?? "";
  }

  /** Sends a signed request. `payload` undefined means POST-as-GET. */
  async post(path: string, payload?: unknown, options: SendOptions = {}): Promise<AcmeAnswer> {
    const url = path.startsWith("http") ? path : `${this.base}/${path}`;
    const nonce = options.nonce ?? (this.nonce || (await this.freshNonce()));
    this.nonce = "";
    const header = { alg: this.alg, nonce, url, ...(options.useJwk || !this.kid ? { jwk: this.jwk } : { kid: this.kid }), ...options.header };
    const head = b64(JSON.stringify(Object.fromEntries(Object.entries(header).filter(([, v]) => v !== undefined))));
    const body = options.payload ?? (payload === undefined ? "" : b64(JSON.stringify(payload)));
    const content = options.raw ?? JSON.stringify({ protected: head, payload: body, signature: options.signature ?? this.signature(`${head}.${body}`) });
    const response = await fetch(url, { method: "POST", headers: { "Content-Type": options.contentType ?? "application/jose+json" }, body: content });
    this.nonce = response.headers.get("replay-nonce") ?? "";
    return answerOf(response);
  }

  async register(payload: Record<string, unknown> = { termsOfServiceAgreed: true }, options: SendOptions = {}): Promise<AcmeAnswer> {
    const answer = await this.post("new-account", payload, { useJwk: true, ...options });
    if (answer.status < 300) this.kid = answer.headers.get("location") ?? "";
    return answer;
  }

  /** The external account binding for a key id and its base64url secret. */
  binding(id: string, secret: string, change: { url?: string; jwk?: unknown; alg?: string; nonce?: string } = {}): Record<string, string> {
    const head = b64(JSON.stringify({ alg: change.alg ?? "HS256", kid: id, url: change.url ?? `${this.base}/new-account`, ...(change.nonce ? { nonce: change.nonce } : {}) }));
    const payload = b64(JSON.stringify(change.jwk ?? this.jwk));
    return { protected: head, payload, signature: createHmac("sha256", Buffer.from(secret, "base64url")).update(`${head}.${payload}`).digest("base64url") };
  }

  /** Asks again until the state is no longer one of the waiting ones. */
  async poll(url: string, waiting: readonly string[] = ["pending", "processing"], tries = 40): Promise<AcmeAnswer> {
    for (let i = 0; ; i++) {
      const answer = await this.post(url);
      const status = (answer.body as { status?: string } | null)?.status ?? "";
      if (!waiting.includes(status) || i >= tries) return answer;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }
}

export async function answerOf(response: Response): Promise<AcmeAnswer> {
  const text = await response.text();
  let body: unknown = text;
  try {
    body = JSON.parse(text);
  } catch { /* Kept as text. */ }
  return { status: response.status, headers: response.headers, body, text };
}

/** Answers A and TXT questions from a table; everything else gets NXDOMAIN. */
export class DnsServer {
  readonly txt = new Map<string, string[]>();
  readonly a = new Map<string, string>();
  readonly asked: string[] = [];
  readonly #socket: Socket = createSocket("udp4");

  async listen(port: number): Promise<number> {
    this.#socket.on("message", (message, from) => this.#socket.send(this.#answer(message), from.port, from.address));
    this.#socket.bind(port, "127.0.0.1");
    await once(this.#socket, "listening");
    return this.#socket.address().port;
  }

  close(): void {
    this.#socket.close();
  }

  #answer(query: Buffer): Buffer {
    const labels: string[] = [];
    let at = 12;
    while (query[at]) {
      labels.push(query.toString("latin1", at + 1, at + 1 + query[at]!));
      at += query[at]! + 1;
    }
    const name = labels.join(".").toLowerCase();
    const type = query.readUInt16BE(at + 1);
    this.asked.push(`${name} ${type}`);
    const values = type === 16 ? (this.txt.get(name) ?? []).map((text) => Buffer.concat([Buffer.from([text.length]), Buffer.from(text)])) : type === 1 && this.a.has(name) ? [Buffer.from(this.a.get(name)!.split(".").map(Number))] : [];
    const known = this.txt.has(name) || this.a.has(name);
    const head = Buffer.from(query.subarray(0, 12));
    head.writeUInt16BE(0x8180 | (known ? 0 : 3), 2);
    head.writeUInt16BE(1, 4);
    head.writeUInt16BE(values.length, 6);
    head.writeUInt32BE(0, 8);
    const records = values.map((data) => {
      const record = Buffer.from([0xc0, 12, 0, type, 0, 1, 0, 0, 0, 0, 0, 0]);
      record.writeUInt16BE(data.length, 10);
      return Buffer.concat([record, data]);
    });
    return Buffer.concat([head, query.subarray(12, at + 5), ...records]);
  }
}

/** Serves key authorizations below /.well-known/acme-challenge/. */
export class ChallengeServer {
  readonly tokens = new Map<string, string>();
  readonly hosts: string[] = [];
  readonly server: Server = createServer((request, response) => {
    this.hosts.push(request.headers.host ?? "");
    const found = this.tokens.get((request.url ?? "").replace("/.well-known/acme-challenge/", ""));
    response.statusCode = found === undefined ? 404 : 200;
    response.end(found ?? "nothing here");
  });

  async listen(port: number, host: string): Promise<number> {
    this.server.listen(port, host);
    await once(this.server, "listening");
    const address = this.server.address();
    return typeof address === "object" && address ? address.port : port;
  }

  close(): void {
    this.server.close();
    this.server.closeAllConnections();
  }
}

/** A TLS server that answers acme-tls/1 with a certificate for the key authorization. */
export async function alpnServer(certificates: Map<string, { key: string; cert: string }>, port: number, host: string): Promise<TlsServer> {
  const server = createTlsServer({
    ALPNProtocols: ["acme-tls/1"],
    SNICallback: (name, done) => {
      const found = certificates.get(name);
      if (found) done(null, createSecureContext(found));
      else done(new Error("unknown name"));
    },
  }, (socket) => socket.end());
  server.on("tlsClientError", () => undefined);
  server.listen(port, host);
  await once(server, "listening");
  return server;
}

export function alpnCertificate(name: string, authorization: string): { key: string; cert: string } {
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const subject = encodeName([]);
  const hash = octetString(createHash("sha256").update(authorization).digest());
  const der = createCertificate({
    serial: Buffer.from([1]), issuer: subject, subject, notBefore: new Date(Date.now() - 60_000), notAfter: new Date(Date.now() + 3600_000), publicKey: privateKey,
    extensions: [extension.subjectAltName([{ type: "dns", value: name }], true), { oid: "1.3.6.1.5.5.7.1.31", critical: true, value: hash }],
  }, privateKey);
  return { key: privateKey.export({ type: "pkcs8", format: "pem" }) as string, cert: certificatePem(der) };
}
