import { createHash } from "node:crypto";
import type { TokenEntry } from "../../../core/types.ts";
import type { JwtAlgorithm } from "../../../crypto/jwt.ts";
import { named, type FieldData, type FieldSpec, type PathSpec } from "../../../logical/framework.ts";
import type { Request, Response } from "../../../logical/types.ts";
import { notFound } from "../../../util/errors.ts";
import { base62, safeEqual } from "../../../util/random.ts";
import type { EntityRecord } from "../store.ts";
import { issuerUrl, plainJson, type OidcContext } from "./common.ts";
import { SIGNING_ALGORITHMS, publicKeys, sign, usableKey } from "./keys.ts";
import { ALLOW_ALL, type Client, type Provider } from "./space.ts";
import { claimsOf } from "./template.ts";
import { quote } from "../../../util/quote.ts";

const NAME: FieldSpec = { type: "string", description: "Name of the provider." };
const AUTHORIZE_FIELDS: Record<string, FieldSpec> = {
  name: NAME,
  client_id: { type: "string", description: "Id of the client." },
  scope: { type: "string", description: 'Scopes with spaces between them. "openid" has to be one of them.' },
  redirect_uri: { type: "string", description: "Where the answer goes." },
  response_type: { type: "string", description: 'Only "code" is supported.' },
  state: { type: "string", description: "Comes back unchanged with the answer." },
  nonce: { type: "string", description: "Comes back unchanged in the id token." },
  max_age: { type: "int", description: "Most seconds since the user signed in." },
  code_challenge: { type: "string", description: "Challenge made from the code verifier (RFC 7636)." },
  code_challenge_method: { type: "string", default: "plain", description: 'How the challenge was made: "plain" or "S256".' },
  request: { type: "any", description: "Not supported." },
  request_uri: { type: "any", description: "Not supported." },
};
const TOKEN_FIELDS: Record<string, FieldSpec> = {
  name: NAME,
  code: { type: "string", description: "Code from the authorization endpoint." },
  grant_type: { type: "string", description: 'Only "authorization_code" is supported.' },
  redirect_uri: { type: "string", description: "The address used in the authorization request." },
  client_id: { type: "string", description: "Id of the client." },
  client_secret: { type: "string", description: "Secret of a confidential client." },
  code_verifier: { type: "string", description: "Verifier the code challenge was made from." },
};

const CODE_LIFETIME = 300_000;
/** Codes nobody picks up must not fill the memory. */
const MAX_CODES = 50_000;

interface Grant {
  readonly provider: string;
  readonly clientId: string;
  readonly entityId: string;
  readonly redirectUri: string;
  readonly nonce: string;
  readonly scopes: readonly string[];
  /** Seconds. Only set when the client asked for a recent login. */
  readonly authTime: number | undefined;
  readonly challenge: string;
  readonly method: string;
  readonly expires: number;
}

/** An answer in the error format of OAuth. */
class FlowError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(code: string, description: string, status = 400) {
    super(description);
    this.code = code;
    this.status = status;
  }
}

const LOOPBACK = /^(https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\]))(?::\d+)?(?=[/?#]|$)/;

/** Programs on the user's own machine may listen on any port (RFC 8252). Everything else has to match exactly. */
function redirectAllowed(allowed: readonly string[], wanted: string): boolean {
  if (allowed.includes(wanted)) return true;
  return LOOPBACK.test(wanted) && allowed.some((uri) => LOOPBACK.test(uri) && uri.replace(LOOPBACK, "$1") === wanted.replace(LOOPBACK, "$1"));
}

/** Left half of a hash, as the id token carries it for codes and access tokens. */
function halfHash(algorithm: JwtAlgorithm, text: string): string {
  const digest = createHash(algorithm === "EdDSA" ? "sha512" : `sha${algorithm.slice(2)}`).update(text).digest();
  return digest.subarray(0, digest.length / 2).toString("base64url");
}

export class OidcFlow {
  readonly #ctx: OidcContext;
  /** In the order they were made, so the oldest come first. */
  readonly #grants = new Map<string, Grant>();

  constructor(ctx: OidcContext) {
    this.#ctx = ctx;
  }

  paths(): PathSpec[] {
    const at = (rest: string): string => `oidc/provider/${named("name")}/${rest}`;
    const authorize = (r: Request, d: FieldData): Promise<Response> => this.#authorize(r, d);
    const userinfo = (r: Request, d: FieldData): Promise<Response> => this.#userinfo(r, d);
    return [
      { pattern: at("\\.well-known/openid-configuration"), summary: "Discovery document of a provider.", fields: { name: NAME }, operations: { read: (_r, d) => this.#discovery(d.string("name")) } },
      { pattern: at("\\.well-known/keys"), summary: "Public keys of a provider.", fields: { name: NAME }, operations: { read: (_r, d) => this.#keys(d.string("name")) } },
      { pattern: at("authorize"), summary: "Gives a signed in user a code for a client.", fields: AUTHORIZE_FIELDS, takesArbitraryInput: true, operations: { read: authorize, update: authorize } },
      { pattern: at("token"), summary: "Trades a code for tokens.", fields: TOKEN_FIELDS, takesArbitraryInput: true, operations: { update: (r, d) => this.#token(r, d) } },
      { pattern: at("userinfo"), summary: "Claims about the user of an access token.", fields: { name: NAME }, takesArbitraryInput: true, operations: { read: userinfo, update: userinfo } },
    ];
  }

  #provider(name: string): Provider {
    const provider = this.#ctx.space.providers.get(name);
    if (!provider) throw new FlowError("invalid_request", "provider not found");
    return provider;
  }

  #discovery(name: string): Response {
    const provider = this.#ctx.space.providers.get(name);
    if (!provider) throw notFound();
    const issuer = issuerUrl(this.#ctx, provider.issuer, `/provider/${name}`);
    return plainJson(200, {
      issuer, jwks_uri: `${issuer}/.well-known/keys`, authorization_endpoint: `${issuer.slice(0, issuer.indexOf("/v1/"))}/ui/vault/${this.#ctx.namespace.path}identity/oidc/provider/${name}/authorize`,
      token_endpoint: `${issuer}/token`, userinfo_endpoint: `${issuer}/userinfo`, request_parameter_supported: false, request_uri_parameter_supported: false,
      id_token_signing_alg_values_supported: SIGNING_ALGORITHMS, response_types_supported: ["code"], scopes_supported: [...provider.scopes, "openid"], claims_supported: [],
      subject_types_supported: ["public"], grant_types_supported: ["authorization_code"], token_endpoint_auth_methods_supported: ["none", "client_secret_basic", "client_secret_post"],
      code_challenge_methods_supported: ["plain", "S256"],
    }, { "Cache-Control": "max-age=3600" });
  }

  #keys(name: string): Response {
    const { space } = this.#ctx;
    const provider = space.providers.get(name);
    if (!provider) throw notFound();
    const used = new Set(space.clients.all().filter((client) => allows(provider.allowedClientIds, client.clientId)).map((client) => client.key));
    return plainJson(200, { keys: space.keys.all().filter((key) => used.has(key.name)).flatMap(publicKeys) });
  }

  async #authorize(request: Request, d: FieldData): Promise<Response> {
    const state = d.string("state");
    try {
      return plainJson(200, { code: await this.#makeCode(request, d), state });
    } catch (error) {
      if (!(error instanceof FlowError)) throw error;
      return plainJson(error.status, { error: error.code, error_description: error.message, state: error.code.startsWith("request_") ? "" : state });
    }
  }

  async #makeCode(request: Request, d: FieldData): Promise<string> {
    const { space, store, core } = this.#ctx;
    const clientId = d.string("client_id");
    if (!clientId) throw new FlowError("invalid_client_id", "client_id parameter is required");
    const client = space.clientById(clientId);
    if (!client) throw new FlowError("invalid_client_id", "client with client_id not found");
    const redirectUri = d.string("redirect_uri");
    if (!redirectUri) throw new FlowError("invalid_request", "redirect_uri parameter is required");
    if (!redirectAllowed(client.redirectUris, redirectUri)) throw new FlowError("invalid_redirect_uri", "redirect_uri is not allowed for the client");
    const provider = this.#provider(d.string("name"));
    if (!allows(provider.allowedClientIds, clientId)) throw new FlowError("unauthorized_client", "client is not authorized to use the provider");
    if (d.string("request")) throw new FlowError("request_not_supported", "request parameter is not supported");
    if (d.string("request_uri")) throw new FlowError("request_uri_not_supported", "request_uri parameter is not supported");
    const scopes = d.string("scope").split(" ").filter((scope) => scope !== "");
    if (!scopes.includes("openid")) throw new FlowError("invalid_request", 'scope parameter must contain the "openid" value');
    if (!d.string("response_type")) throw new FlowError("invalid_request", "response_type parameter is required");
    if (d.string("response_type") !== "code") throw new FlowError("unsupported_response_type", "unsupported response_type value");
    const entity = request.entityId ? store.resolve(request.entityId) : undefined;
    if (!entity) throw new FlowError("access_denied", "identity entity must be associated with the request");
    if (!this.#assigned(client, entity)) throw new FlowError("access_denied", "identity entity not authorized by client assignment");

    const challenge = d.string("code_challenge");
    const method = d.string("code_challenge_method") || "plain";
    if (d.has("code_challenge")) {
      if (method !== "plain" && method !== "S256") throw new FlowError("invalid_request", "invalid code_challenge_method");
      if (challenge.length < 43 || challenge.length > 128) throw new FlowError("invalid_request", "invalid code_challenge");
    } else if (client.type === "public") throw new FlowError("invalid_request", "PKCE is required for public clients");
    let authTime: number | undefined;
    if (d.has("max_age")) {
      const maxAge = d.number("max_age");
      if (maxAge < 1) throw new FlowError("invalid_request", "max_age must be greater than zero");
      const login = await core.tokens.lookup(request.clientToken ?? "");
      if (!login) throw new FlowError("access_denied", "identity entity must be associated with the request");
      authTime = Math.floor(login.creationTime / 1000);
      if (Date.now() / 1000 - authTime > maxAge) throw new FlowError("max_age_violation", "active re-authentication is required by max_age");
    }
    return this.#keep({
      provider: provider.name, clientId, entityId: entity.id, redirectUri, nonce: d.string("nonce"), scopes: [...new Set(scopes)].filter((scope) => provider.scopes.includes(scope)),
      authTime, challenge, method, expires: Date.now() + CODE_LIFETIME,
    });
  }

  #keep(grant: Grant): string {
    const now = Date.now();
    for (const [code, { expires }] of this.#grants) {
      if (expires > now && this.#grants.size < MAX_CODES) break;
      this.#grants.delete(code);
    }
    const code = base62(32);
    this.#grants.set(code, grant);
    return code;
  }

  /** Codes work once, whatever comes of it. */
  #take(code: string): Grant | undefined {
    const grant = this.#grants.get(code);
    this.#grants.delete(code);
    return grant && grant.expires > Date.now() ? grant : undefined;
  }

  #assigned(client: Client, entity: EntityRecord): boolean {
    if (client.assignments.includes(ALLOW_ALL)) return true;
    const { space, store } = this.#ctx;
    const { direct, inherited } = store.membership(entity.id);
    const groups = new Set([...direct, ...inherited].map((group) => group.id));
    return client.assignments.some((name) => {
      const row = space.assignments.get(name);
      return row !== undefined && (allows(row.entityIds, entity.id) || row.groupIds.some((id) => groups.has(id)));
    });
  }

  async #token(request: Request, d: FieldData): Promise<Response> {
    const headers = { Pragma: "no-cache", "Cache-Control": "no-store" };
    try {
      return plainJson(200, await this.#exchange(request, d), headers);
    } catch (error) {
      if (!(error instanceof FlowError)) throw error;
      return plainJson(error.status, { error: error.code, error_description: error.message }, { ...headers, ...(error.status === 401 ? { "WWW-Authenticate": "Basic" } : {}) });
    }
  }

  async #exchange(request: Request, d: FieldData): Promise<Record<string, unknown>> {
    const { space, store, core } = this.#ctx;
    const provider = this.#provider(d.string("name"));
    const client = this.#authenticate(request, d);
    if (!allows(provider.allowedClientIds, client.clientId)) throw new FlowError("invalid_client", "client is not authorized to use the provider", 401);
    const key = await space.lock.run(() => usableKey(space, client.key));
    if (!key?.signing || !allows(key.allowedClientIds, client.clientId)) throw new FlowError("invalid_client", "client is not authorized to use the key", 401);
    const grantType = d.string("grant_type");
    if (!grantType) throw new FlowError("invalid_request", "grant_type parameter is required");
    if (grantType !== "authorization_code") throw new FlowError("unsupported_grant_type", "unsupported grant_type value");
    const code = d.string("code");
    if (!code) throw new FlowError("invalid_request", "code parameter is required");
    const grant = this.#take(code);
    if (!grant) throw new FlowError("invalid_grant", "authorization grant is invalid or expired");
    if (grant.clientId !== client.clientId) throw new FlowError("invalid_grant", "authorization code was not issued to the client");
    if (grant.provider !== provider.name) throw new FlowError("invalid_grant", "authorization code was not issued by the provider");
    if (!d.string("redirect_uri")) throw new FlowError("invalid_request", "redirect_uri parameter is required");
    if (d.string("redirect_uri") !== grant.redirectUri) throw new FlowError("invalid_grant", "redirect_uri does not match the redirect_uri used in the authorization request");
    const entity = store.resolve(grant.entityId);
    if (!entity) throw new FlowError("invalid_request", "identity entity associated with the request not found");
    if (entity.disabled || !this.#assigned(client, entity)) throw new FlowError("invalid_request", "identity entity not authorized by client assignment");
    checkVerifier(grant, d.string("code_verifier"));

    const claims = this.#claims(grant.scopes, entity);
    const path = `oidc/provider/${provider.name}`;
    const { token } = await core.tokens.create({
      policies: [], path: `${path}/token`, meta: { oidc_token_type: "access token" }, internalMeta: { client_id: client.clientId, scopes: grant.scopes.join(" ") }, displayName: "",
      ttl: client.accessTokenTtl, type: "batch", entityId: entity.id, namespace: this.#ctx.namespace, noIdentityPolicies: true,
      inlinePolicy: `path "identity/${path}/userinfo" {\n  capabilities = ["read", "update"]\n}`,
    });
    const now = Math.floor(Date.now() / 1000);
    const idToken = sign(key.signing, {
      ...claims, aud: client.clientId, exp: now + client.idTokenTtl, iat: now, iss: issuerUrl(this.#ctx, provider.issuer, `/${path.slice(5)}`), namespace: this.#ctx.namespace.id, sub: entity.id,
      ...(grant.nonce ? { nonce: grant.nonce } : {}), ...(grant.authTime ? { auth_time: grant.authTime } : {}),
      at_hash: halfHash(key.signing.algorithm, token), c_hash: halfHash(key.signing.algorithm, code),
    });
    return { access_token: token, expires_in: client.accessTokenTtl, id_token: idToken, token_type: "Bearer" };
  }

  /** The client proves itself by header or in the body. The header wins. */
  #authenticate(request: Request, d: FieldData): Client {
    const header = request.headers["authorization"];
    const basic = /^Basic +([A-Za-z0-9+/]+={0,2})$/i.exec(String(Array.isArray(header) ? header[0] : (header ?? "")));
    const pair = basic ? Buffer.from(basic[1]!, "base64").toString() : "";
    const colon = pair.indexOf(":");
    const [id, secret] = colon >= 0 ? [pair.slice(0, colon), pair.slice(colon + 1)] : [d.string("client_id"), d.string("client_secret")];
    if (!id) throw new FlowError("invalid_request", "client_id parameter is required");
    const client = this.#ctx.space.clientById(id);
    if (!client || (client.type === "confidential" && !safeEqual(client.clientSecret, secret))) throw new FlowError("invalid_client", "client failed to authenticate", 401);
    return client;
  }

  /** Claims of the scopes a client was given. Two scopes with the same claim can't both be right. */
  #claims(scopes: readonly string[], entity: EntityRecord): Record<string, unknown> {
    const { space, core } = this.#ctx;
    const identity = core.identity.template(entity.id);
    const all: Record<string, unknown> = {};
    const owners = new Map<string, string>();
    for (const name of scopes) {
      for (const [claim, value] of Object.entries(claimsOf(space.scopes.get(name)?.template ?? "", identity))) {
        const owner = owners.get(claim);
        if (owner !== undefined) throw new FlowError("invalid_request", `found scopes with conflicting top-level claim: claim ${quote(claim)} in scopes ${quote(owner)}, ${quote(name)}`);
        owners.set(claim, name);
        all[claim] = value;
      }
    }
    return all;
  }

  async #userinfo(request: Request, d: FieldData): Promise<Response> {
    try {
      return plainJson(200, await this.#describeUser(request, d));
    } catch (error) {
      if (!(error instanceof FlowError)) throw error;
      return bearerError(error);
    }
  }

  async #describeUser(request: Request, d: FieldData): Promise<Record<string, unknown>> {
    const { space, store, core } = this.#ctx;
    const provider = this.#provider(d.string("name"));
    const header = request.headers["authorization"];
    const sent = /^Bearer +(.+)$/i.exec(String(Array.isArray(header) ? header[0] : (header ?? "")))?.[1];
    if (sent === undefined || request.headers["x-vault-token"] !== undefined) throw new FlowError("invalid_token", "access token must be sent as a Bearer token", 401);
    const entry: TokenEntry | undefined = await core.tokens.lookup(sent);
    const clientId = entry?.internalMeta?.["client_id"];
    if (!clientId) throw new FlowError("invalid_token", "access token is malformed or invalid", 401);
    const client = space.clientById(clientId);
    if (!client) throw new FlowError("access_denied", "client not found", 403);
    if (!allows(provider.allowedClientIds, clientId)) throw new FlowError("access_denied", "client is not authorized to use the provider", 403);
    const entity = store.resolve(request.entityId);
    if (!entity) throw new FlowError("access_denied", "identity entity must be associated with the request", 403);
    if (!this.#assigned(client, entity)) throw new FlowError("access_denied", "identity entity not authorized by client assignment", 403);
    const scopes = (entry.internalMeta?.["scopes"] ?? "").split(" ").filter((scope) => provider.scopes.includes(scope));
    return { ...this.#claims(scopes, entity), sub: entity.id };
  }
}

const allows = (list: readonly string[], id: string): boolean => list.includes("*") || list.includes(id);

function checkVerifier(grant: Grant, verifier: string): void {
  if (grant.challenge === "") {
    if (verifier !== "") throw new FlowError("invalid_request", "unexpected code_verifier for token exchange");
    return;
  }
  if (verifier === "") throw new FlowError("invalid_request", "expected code_verifier for token exchange");
  const made = grant.method === "S256" ? createHash("sha256").update(verifier).digest("base64url") : verifier;
  if (!safeEqual(made, grant.challenge)) throw new FlowError("invalid_grant", "invalid code_verifier for token exchange");
}

function bearerError(error: FlowError): Response {
  return plainJson(error.status, { error: error.code, error_description: error.message }, { "WWW-Authenticate": `Bearer error=${JSON.stringify(error.code)},error_description=${JSON.stringify(error.message)}` });
}

/** What a caller without a good access token hears from the userinfo endpoint. */
export function deniedUserinfo(path: string): Response | undefined {
  return /^oidc\/provider\/[^/]+\/userinfo$/.test(path) ? bearerError(new FlowError("invalid_token", "permission denied", 401)) : undefined;
}
