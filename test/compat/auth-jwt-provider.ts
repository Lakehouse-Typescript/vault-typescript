// A small OpenID provider for tests. Everything it does wrong is switched on by the test.
import { createHash, generateKeyPairSync, randomBytes, type KeyObject } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { createServer as createSecureServer } from "node:https";
import type { AddressInfo } from "node:net";
import { publicJwk, signJwt, type JwtAlgorithm } from "../../src/crypto/jwt.ts";

export interface Person {
  readonly claims: Record<string, unknown>;
  /** Claims of the user info endpoint. Without them it answers 404. */
  readonly userinfo?: Record<string, unknown> | undefined;
  /** Leaves the ID token out of the token answer. */
  readonly noIdToken?: boolean;
  readonly noAccessToken?: boolean;
  /** Replaces the whole token answer. */
  readonly tokenAnswer?: { status: number; body: string };
  readonly signWith?: string;
  /** Adds the at_hash claim, right or wrong. */
  readonly atHash?: "right" | "wrong";
}

interface Grant { person: Person; nonce: string | null; challenge: string | null; redirect: string | null; clientId: string | null }
export interface Seen { method: string; path: string; headers: Record<string, string>; body: string }

export interface TokenOptions { key?: string; alg?: JwtAlgorithm; kid?: string | null; header?: Record<string, unknown> }

const ALG: Record<string, JwtAlgorithm> = { rs1: "RS256", rs2: "RS256", es256: "ES256", es384: "ES384", es512: "ES512", ed: "EdDSA" };

export class FakeProvider {
  readonly #server: Server;
  readonly keys: Record<string, KeyObject>;
  /** Names of the keys in the key set. */
  published = ["rs1", "es256", "es384", "es512", "ed"];
  seen: Seen[] = [];
  readonly #grants = new Map<string, Grant>();
  readonly #access = new Map<string, Person>();
  /** Fields that replace those of the discovery document. */
  discovery: Record<string, unknown> = {};
  /** Answers by path, instead of the usual ones. */
  override = new Map<string, { status: number; body: string; type?: string; delayMs?: number }>();
  clientId = "client";
  clientSecret = "hush";
  #url = "";

  constructor(tls?: { key: string; cert: string }) {
    const rsa = (): KeyObject => generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
    const ec = (namedCurve: string): KeyObject => generateKeyPairSync("ec", { namedCurve }).privateKey;
    this.keys = { rs1: rsa(), rs2: rsa(), es256: ec("P-256"), es384: ec("P-384"), es512: ec("P-521"), ed: generateKeyPairSync("ed25519").privateKey };
    const answer = (request: IncomingMessage, response: ServerResponse): void => {
      this.#answer(request, response).catch((error: unknown) => {
        response.statusCode = 500;
        response.end(String(error));
      });
    };
    this.#server = tls ? createSecureServer(tls, answer) : createServer(answer);
  }

  async listen(port = 0): Promise<this> {
    await new Promise<void>((resolve) => this.#server.listen(port, "127.0.0.1", resolve));
    this.#url = `${"setSecureContext" in this.#server ? "https" : "http"}://127.0.0.1:${(this.#server.address() as AddressInfo).port}`;
    return this;
  }

  close(): void {
    this.#server.closeAllConnections();
    this.#server.close();
  }

  get url(): string {
    return this.#url;
  }

  hits(path: string): number {
    return this.seen.filter((s) => s.path === path).length;
  }

  /** Signs claims as this provider. */
  token(claims: Record<string, unknown>, options: TokenOptions = {}): string {
    const name = options.key ?? "rs1";
    const kid = options.kid === null ? {} : { kid: options.kid ?? name };
    return signJwt(claims, this.keys[name]!, options.alg ?? ALG[name]!, { ...kid, ...options.header });
  }

  /** Claims of a normal ID token, fresh for an hour. */
  claims(more: Record<string, unknown> = {}): Record<string, unknown> {
    const now = Math.floor(Date.now() / 1000);
    return { iss: this.#url, sub: "ann", aud: this.clientId, iat: now, nbf: now, exp: now + 3600, ...more };
  }

  /** What happens in the browser: the person signs in and comes back with a code and the state. */
  authorize(authUrl: string, person: Person): { code: string; state: string; query: URLSearchParams } {
    const query = new URL(authUrl).searchParams;
    const code = randomBytes(12).toString("hex");
    this.#grants.set(code, { person, nonce: query.get("nonce"), challenge: query.get("code_challenge"), redirect: query.get("redirect_uri"), clientId: query.get("client_id") });
    return { code, state: query.get("state") ?? "", query };
  }

  idToken(person: Person, nonce: string | null, accessToken = ""): string {
    const half = createHash("sha256").update(accessToken).digest().subarray(0, 16).toString("base64url");
    const at = person.atHash === "right" ? { at_hash: half } : person.atHash === "wrong" ? { at_hash: "AAAA" } : {};
    return this.token({ ...this.claims(), ...(nonce ? { nonce } : {}), ...at, ...person.claims }, { key: person.signWith ?? "rs1" });
  }

  async #answer(request: IncomingMessage, response: ServerResponse): Promise<void> {
    const parts: Buffer[] = [];
    for await (const part of request) parts.push(part as Buffer);
    const body = Buffer.concat(parts).toString();
    const path = new URL(request.url ?? "/", "http://x").pathname;
    this.seen.push({ method: request.method ?? "", path, headers: request.headers as Record<string, string>, body });
    const send = (status: number, value: unknown, type = "application/json"): void => {
      response.writeHead(status, { "content-type": type });
      response.end(typeof value === "string" ? value : JSON.stringify(value));
    };
    const fixed = this.override.get(path);
    if (fixed) {
      if (fixed.delayMs) await new Promise((resolve) => setTimeout(resolve, fixed.delayMs));
      return send(fixed.status, fixed.body, fixed.type);
    }
    if (path === "/.well-known/openid-configuration") {
      return send(200, {
        issuer: this.#url, authorization_endpoint: `${this.#url}/authorize`, token_endpoint: `${this.#url}/token`, jwks_uri: `${this.#url}/keys`, userinfo_endpoint: `${this.#url}/userinfo`,
        id_token_signing_alg_values_supported: ["RS256", "ES256"], response_types_supported: ["code"], subject_types_supported: ["public"], ...this.discovery,
      });
    }
    if (path === "/keys") return send(200, { keys: this.published.map((name) => publicJwk(this.keys[name]!, { kid: name, use: "sig", alg: ALG[name]! })) });
    if (path === "/token") return this.#exchange(request, new URLSearchParams(body), send);
    if (path === "/userinfo") {
      const person = this.#access.get((request.headers.authorization ?? "").replace(/^Bearer /, ""));
      return person?.userinfo ? send(200, person.userinfo) : send(404, { error: "no user info" });
    }
    send(404, { error: "not found" });
  }

  #exchange(request: IncomingMessage, form: URLSearchParams, send: (status: number, value: unknown) => void): void {
    const basic = /^Basic (.+)$/.exec(request.headers.authorization ?? "")?.[1];
    const [id, secret] = basic ? Buffer.from(basic, "base64").toString().split(":").map(decodeURIComponent) : [form.get("client_id"), form.get("client_secret")];
    if (id !== this.clientId || (secret ?? "") !== this.clientSecret) return send(401, { error: "invalid_client" });
    const code = form.get("code") ?? "";
    const grant = this.#grants.get(code);
    const verifier = createHash("sha256").update(form.get("code_verifier") ?? "").digest("base64url");
    if (!grant || form.get("grant_type") !== "authorization_code" || form.get("redirect_uri") !== grant.redirect || (grant.challenge && grant.challenge !== verifier)) return send(400, { error: "invalid_grant" });
    // Clients may ask again with their secret in another place, so only a good answer uses the code up.
    if (grant.person.tokenAnswer) return send(grant.person.tokenAnswer.status, grant.person.tokenAnswer.body);
    if (!grant.person.noAccessToken) this.#grants.delete(code);
    const accessToken = randomBytes(12).toString("hex");
    this.#access.set(accessToken, grant.person);
    send(200, {
      ...(grant.person.noAccessToken ? {} : { access_token: accessToken }), token_type: "Bearer", expires_in: 3600,
      ...(grant.person.noIdToken ? {} : { id_token: this.idToken(grant.person, grant.nonce, accessToken) }),
    });
  }
}
