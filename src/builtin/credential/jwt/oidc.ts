import { createHash } from "node:crypto";
import { JwtError, jsonKind, jwsClaims, parseJws, type Jws } from "../../../crypto/jwt.ts";
import { goText } from "../../../logical/framework.ts";
import { errorMessage } from "../../../util/errors.ts";
import { isObject, plainNumber } from "../../../util/json.ts";
import { base62, safeEqual } from "../../../util/random.ts";
import { callRemote, type RemoteAnswer } from "../remote.ts";
import { jsonError } from "../../../util/json-problem.ts";
import type { Claims } from "./claims.ts";
import { discover, type Discovery, type JwtConfig } from "./config.ts";
import { KeysError, RemoteKeys } from "./keys.ts";
import { queryEscape, queryString } from "./redirects.ts";
import { quote } from "../../../util/quote.ts";

/** The provider did not vouch for the user. The message says why. */
export class ExchangeError extends Error {
  override readonly name = "ExchangeError";
}

export interface Challenge {
  readonly redirectUri: string;
  readonly nonce: string;
  readonly verifier: string;
}

/** What one login asks of the provider on top of the settings of the mount. */
export interface Demands {
  readonly scopes: readonly string[];
  readonly maxAge: number;
  readonly audiences: readonly string[];
}

export interface Tokens {
  readonly claims: Claims;
  readonly accessToken: string;
}

export const newChallenge = (redirectUri: string): Challenge => ({ redirectUri, nonce: `n_${base62(20)}`, verifier: base62(43) });

/** The client for one provider, with what is known about it. */
export class OidcClient {
  readonly #config: JwtConfig;
  #discovery: Promise<Discovery> | undefined;
  #keys: RemoteKeys | undefined;
  /** Whether the provider takes the client secret as a form field and not as a password. */
  #secretInForm = false;

  constructor(config: JwtConfig) {
    this.#config = config;
  }

  /** The provider in its own words. Asked for once, and again after a failure. */
  provider(): Promise<Discovery> {
    this.#discovery ??= discover(this.#config).catch((error: unknown) => {
      this.#discovery = undefined;
      throw error;
    });
    return this.#discovery;
  }

  get implicit(): boolean {
    return this.#config.oidc_response_types.includes("id_token");
  }

  get byForm(): boolean {
    return this.#config.oidc_response_mode === "form_post";
  }

  async authUrl(challenge: Challenge, state: string, demands: Demands): Promise<string> {
    const { authorization_endpoint: endpoint } = await this.provider();
    const query = queryString({
      client_id: this.#config.oidc_client_id, nonce: challenge.nonce, redirect_uri: challenge.redirectUri, scope: ["openid", ...demands.scopes.filter((scope) => scope !== "openid")].join(" "), state,
      ...(demands.maxAge > 0 ? { max_age: String(demands.maxAge) } : {}),
      ...(this.implicit ? { response_mode: "form_post", response_type: "id_token" } : { response_type: "code", code_challenge: createHash("sha256").update(challenge.verifier).digest("base64url"), code_challenge_method: "S256" }),
    });
    return `${endpoint}${endpoint.includes("?") ? "&" : "?"}${query}`;
  }

  /** Trades the code for tokens and checks them. */
  async exchange(code: string, challenge: Challenge, demands: Demands): Promise<Tokens> {
    const { token_endpoint: endpoint } = await this.provider();
    const answer = await this.#askForTokens(endpoint, code, challenge);
    const idToken = answer["id_token"];
    if (typeof idToken !== "string" || idToken === "") throw new ExchangeError("id_token is missing from auth code exchange: id_token is missing");
    const accessToken = String(answer["access_token"]);
    const { claims, token } = await this.#verify(idToken, challenge, demands).catch((error: unknown) => { throw error instanceof ExchangeError ? new ExchangeError(`id_token failed verification: Provider.VerifyIDToken: ${error.message}`) : error; });
    if (typeof claims["at_hash"] === "string" && !fitsHash(accessToken, claims["at_hash"], token.alg)) throw new ExchangeError("access_token failed verification: VerifyAccessToken: verifyHashClaim: access_token hash does not match value in id_token");
    return { claims, accessToken };
  }

  /** Checks an ID token that came through the browser. */
  async verifyIdToken(idToken: string, challenge: Challenge, demands: Demands): Promise<Claims> {
    return (await this.#verify(idToken, challenge, demands)).claims;
  }

  async #askForTokens(endpoint: string, code: string, challenge: Challenge): Promise<Record<string, unknown>> {
    const { oidc_client_id: id, oidc_client_secret: secret, oidc_discovery_ca_pem: ca } = this.#config;
    const fields = { code, code_verifier: challenge.verifier, grant_type: "authorization_code", redirect_uri: challenge.redirectUri };
    const ask = async (inForm: boolean): Promise<Record<string, unknown>> => {
      const headers = { "Content-Type": "application/x-www-form-urlencoded", ...(inForm ? {} : { Authorization: `Basic ${Buffer.from(`${queryEscape(id)}:${queryEscape(secret)}`).toString("base64")}` }) };
      const body = queryString(inForm ? { ...fields, client_id: id, client_secret: secret } : fields);
      const tokens = readTokenAnswer(await callRemote(endpoint, { method: "POST", headers, body, ca: ca || undefined }));
      this.#secretInForm = inForm;
      return tokens;
    };
    const first = this.#secretInForm;
    try {
      return await ask(first).catch(() => ask(!first));
    } catch (error) {
      throw new ExchangeError(`unable to exchange auth code with provider: ${errorMessage(error)}`);
    }
  }

  async #verify(idToken: string, challenge: Challenge, demands: Demands): Promise<{ claims: Claims; token: Jws }> {
    const algorithms = this.#config.jwt_supported_algs.length > 0 ? this.#config.jwt_supported_algs : ["RS256"];
    const fail = (why: string): ExchangeError => new ExchangeError(why);
    let token: Jws;
    try {
      token = parseJws(idToken, algorithms);
    } catch (error) {
      if (!(error instanceof JwtError)) throw error;
      throw fail(`invalid id_token: oidc: malformed jwt: ${error.message}${error.message.startsWith("unexpected signature algorithm") ? ": unsupported signing algorithm" : ""}`);
    }
    const claims = jwsClaims(token);
    if (!claims) throw fail("invalid id_token: oidc: failed to unmarshal claims");
    checkTypes(claims);
    checkSourceTypes(claims);
    await this.#checkSignature(token);
    checkSources(claims);
    this.#checkStanding(claims);
    this.#checkPurpose(claims, challenge, demands);
    return { claims, token };
  }

  /** Issuer and lifetime. The end of a token is the end: clocks that differ don't count. */
  #checkStanding(claims: Claims): void {
    const now = Date.now() / 1000;
    const exp = secondsOf(claims["exp"]);
    const nbf = secondsOf(claims["nbf"]);
    const { oidc_discovery_url: issuer } = this.#config;
    if (claims["iss"] !== issuer) throw new ExchangeError(`invalid id_token: oidc: id token issued by a different provider, expected ${quote(issuer)} got ${quote(String(claims["iss"] ?? ""))}: invalid issuer`);
    if (exp === undefined || exp < now) throw new ExchangeError(`invalid id_token: oidc: token is expired (Token Expiry: ${goTime(exp)}): token is expired`);
    if (nbf !== undefined && now + NBF_LEEWAY < nbf) throw new ExchangeError(`invalid id_token: oidc: current time ${goTime(now)} before the nbf (not before) time: ${goTime(nbf)}: invalid not before`);
  }

  async #checkSignature(token: Jws): Promise<void> {
    const { jwks_uri: url } = await this.provider();
    this.#keys ??= new RemoteKeys(url, this.#config.oidc_discovery_ca_pem);
    const good = await this.#keys.verify(token).catch((error: unknown) => {
      throw error instanceof KeysError ? new ExchangeError(`invalid id_token: failed to verify signature: fetching keys ${error.message}: invalid signature`) : error;
    });
    if (!good) throw new ExchangeError("invalid id_token: failed to verify signature: failed to verify id token signature: invalid signature");
  }

  /** The token has to be made for this login, this client and this user. */
  #checkPurpose(claims: Claims, challenge: Challenge, { audiences, maxAge }: Demands): void {
    const id = this.#config.oidc_client_id;
    const aud = audienceOf(claims);
    const { azp, sub, nonce } = claims;
    const iat = secondsOf(claims["iat"]);
    const now = Date.now() / 1000;
    const fail = (why: string): ExchangeError => new ExchangeError(`invalid id_token${why}`);
    if (typeof nonce !== "string" || !safeEqual(nonce, challenge.nonce)) throw fail(" nonce: invalid nonce");
    if (iat !== undefined && iat > now + SKEW) throw fail(` current time ${goTime(now)} before the iat (issued at) time ${goTime(iat)}: invalid issued at (iat)`);
    if (aud.length === 0) throw fail(": aud: missing required claim");
    if (sub === undefined || sub === null || sub === "") throw fail(": sub: missing required claim");
    if (audiences.length > 0 && !aud.some((item) => audiences.includes(item))) throw fail(" audiences: verifyAudiences: invalid id_token audiences: invalid audience");
    const party = typeof azp === "string" ? azp : `%!s(${typeof azp === "number" ? `float64=${azp}` : goText(azp ?? null)})`;
    const reason = `authorized party (${party}) is not equal client_id (${id}): invalid authorized party (azp)`;
    if (azp !== undefined && azp !== id) throw fail(`: ${reason}`);
    if (aud.length > 1 && azp !== id) throw fail(`: multiple audiences and ${reason}`);
    if (aud.length === 1 && aud[0] !== id && azp !== id) throw fail(`: one audience (${aud[0]}) which is not the client_id (${id}) and ${reason}`);
    if (maxAge > 0) checkAge(claims, maxAge, now);
  }

  /** Asks the provider for more claims of the user. Undefined when it has no such service. */
  async userInfo(accessToken: string, { iss, sub }: Claims): Promise<Claims | undefined> {
    const { userinfo_endpoint: endpoint } = await this.provider();
    if (endpoint === "" || accessToken === "") return undefined;
    const answer = await callRemote(endpoint, { headers: { Authorization: `Bearer ${accessToken}` }, ca: this.#config.oidc_discovery_ca_pem || undefined });
    if (answer.status !== 200) throw new Error(`the provider answered ${answer.statusText}`);
    const info = answer.contentType.startsWith("application/jwt") ? await this.#signedInfo(answer.text) : (JSON.parse(answer.text) as unknown);
    if (!isObject(info) || info["sub"] !== sub || ((info["iss"] ?? "") !== "" && info["iss"] !== iss)) throw new Error("the answer is about somebody else");
    checkInfo(info);
    return info;
  }

  async #signedInfo(text: string): Promise<unknown> {
    const token = parseJws(text);
    await this.#checkSignature(token);
    return jwsClaims(token);
  }
}

/** Seconds the clock of the provider may be ahead or behind, for the start of a token and for the rest. */
const NBF_LEEWAY = 300;
const SKEW = 60;
const INFO_FIELDS = ["sub", "email", "profile", "email_verified"];

/** The claims every client knows have to have the right type, or the whole answer does not count. */
function checkInfo(info: Claims): void {
  const wrong = Object.keys(info).find((name) => INFO_FIELDS.includes(name.toLowerCase()) && !INFO_FIELDS.includes(name)) ?? ["email", "profile"].find((name) => typeof (info[name] ?? "") !== "string");
  if (wrong !== undefined) throw new Error(`the claim ${wrong} can't be used`);
  if ("email_verified" in info && ![true, false, "true", "false"].includes(info["email_verified"] as boolean)) throw new Error("the claim email_verified can't be used");
}

const audienceOf = (claims: Claims): string[] => (Array.isArray(claims["aud"]) ? (claims["aud"] as string[]) : [claims["aud"] as string | null | undefined].flatMap((item) => (item === undefined ? [] : [item ?? ""])));

function checkTypes(claims: Claims): void {
  const fail = (value: unknown, target: string): ExchangeError => {
    const shown = target.includes("json.Number") && typeof value === "string" ? ` ${quote(value)}` : "";
    return new ExchangeError(`invalid id_token: oidc: failed to unmarshal claims: json: cannot unmarshal ${jsonKind(value)}${shown} into ${target}`);
  };
  for (const name of ["iss", "sub", "nonce", "at_hash"]) if (typeof (claims[name] ?? "") !== "string") throw fail(claims[name], `Go struct field idToken.${name} of type string`);
  const aud = claims["aud"] ?? "";
  if (typeof aud !== "string" && !Array.isArray(aud)) throw fail(aud, "Go value of type []string");
  const odd = Array.isArray(aud) ? aud.findIndex((item) => typeof item !== "string") : -1;
  if (odd >= 0) throw fail((aud as unknown[])[odd], `.${odd} of type string`);
  for (const name of ["exp", "iat", "nbf"]) {
    if (claims[name] === null) throw new ExchangeError('invalid id_token: oidc: failed to unmarshal claims: strconv.ParseFloat: parsing "": invalid syntax');
    if (typeof (plainNumber(claims[name]) ?? 0) !== "number") throw fail(claims[name], `Go value of type json.Number: invalid syntax`);
  }
}

/** Claims can be kept elsewhere. Then these two say where. */
function checkSourceTypes(claims: Claims): void {
  const { _claim_names: names, _claim_sources: sources } = claims;
  const wrong = (value: unknown, field: string, type: string): ExchangeError =>
    new ExchangeError(`invalid id_token: oidc: failed to unmarshal claims: json: cannot unmarshal ${jsonKind(value)} into Go struct field idToken.${field} of type ${type}`);
  if (!isObject(names ?? {})) throw wrong(names, "_claim_names", "map[string]string");
  if (!isObject(sources ?? {})) throw wrong(sources, "_claim_sources", "map[string]oidc.claimSource");
  for (const [name, value] of Object.entries((names ?? {}) as Claims)) if (typeof (value ?? "") !== "string") throw wrong(value, `_claim_names.${name}`, "string");
  for (const [name, source] of Object.entries((sources ?? {}) as Claims)) {
    if (!isObject(source ?? {})) throw wrong(source, `_claim_sources.${name}`, "oidc.claimSource");
    for (const [key, value] of Object.entries((source ?? {}) as Claims)) {
      if (["endpoint", "access_token"].includes(key.toLowerCase()) && typeof (value ?? "") !== "string") throw wrong(value, `_claim_sources.${name}.${key}`, "string");
    }
  }
}

/** Every claim that is kept elsewhere has to lead to a source. */
function checkSources({ _claim_names: names, _claim_sources: sources }: Claims): void {
  const known = (sources ?? {}) as Claims;
  const wanted = Object.values((names ?? {}) as Claims) as (string | null)[];
  if (wanted.some((name) => !name)) throw new ExchangeError("invalid id_token: oidc: failed to obtain source from claim name");
  if (wanted.some((name) => !Object.hasOwn(known, name!))) throw new ExchangeError("invalid id_token: oidc: source does not exist");
}

const secondsOf = (value: unknown): number | undefined => {
  const plain = plainNumber(value);
  // Dates that are too far away to be true don't count as such.
  return typeof plain === "number" && Math.abs(plain) < 1e15 ? plain : undefined;
};

function checkAge(claims: Claims, maxAge: number, now: number): void {
  const authTime = secondsOf(claims["auth_time"]);
  if (authTime === undefined) throw new ExchangeError("missing auth_time claim when max age was requested: missing required claim");
  if (authTime + maxAge + SKEW < now) throw new ExchangeError(`auth_time (${goTime(authTime)}) is beyond max age (${maxAge} / ${goTime(now - maxAge)}): expired auth_time`);
}

/** Point in time as other servers write it in their messages. */
function goTime(seconds: number | undefined): string {
  if (seconds === undefined) return "0001-01-01 00:00:00 +0000 UTC";
  const date = new Date(seconds * 1000);
  return Number.isNaN(date.getTime()) ? String(seconds) : `${date.toISOString().slice(0, 19).replace("T", " ")} +0000 UTC`;
}

/** The hash in an ID token covers the left half of the digest of the access token. */
function fitsHash(accessToken: string, hash: unknown, alg: string): boolean {
  // Providers don't agree on the digest that goes with this algorithm.
  if (alg === "EdDSA") return true;
  const digest = createHash(`sha${alg.slice(2)}`).update(accessToken).digest();
  return typeof hash === "string" && safeEqual(hash.replace(/=+$/, ""), digest.subarray(0, digest.length / 2).toString("base64url"));
}

function readTokenAnswer({ status, statusText, contentType, text }: RemoteAnswer): Record<string, unknown> {
  let content: unknown;
  let problem = "";
  if (/^(?:application\/x-www-form-urlencoded|text\/plain)/.test(contentType)) content = Object.fromEntries(new URLSearchParams(text));
  else {
    try {
      content = JSON.parse(text);
    } catch {
      problem = jsonError(text);
    }
  }
  const answer = isObject(content) ? content : {};
  if (typeof answer["error"] === "string" && answer["error"] !== "") {
    const description = typeof answer["error_description"] === "string" && answer["error_description"] !== "" ? ` ${quote(answer["error_description"])}` : "";
    throw new ExchangeError(`oauth2: ${quote(answer["error"])}${description}`);
  }
  if (status < 200 || status > 299) throw new ExchangeError(`oauth2: cannot fetch token: ${statusText}\nResponse: ${text.slice(0, 2000)}`);
  if (problem !== "") throw new ExchangeError(`oauth2: cannot parse json: ${problem}`);
  if (typeof answer["access_token"] !== "string" || answer["access_token"] === "") throw new ExchangeError("oauth2: server response missing access_token: access_token is missing");
  return answer;
}

