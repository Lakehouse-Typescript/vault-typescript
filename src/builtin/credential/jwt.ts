import { createHash } from "node:crypto";
import type { BackendConfig } from "../../core/types.ts";
import { listResponse, named, type Backend, type FieldData, type FieldSpec } from "../../logical/framework.ts";
import type { Auth, LeasedAuth, Request, Response } from "../../logical/types.ts";
import { LogicalError, badRequest, errorMessage, notFound } from "../../util/errors.ts";
import { safeEqual } from "../../util/random.ts";
import { KeyedMutex } from "../../util/sync.ts";
import { applyTokenParams } from "../token-fields.ts";
import { PAGE_FIELDS, pageOf } from "../token.ts";
import { checkTokenAddress, hasEntries } from "./common.ts";
import { checkBoundClaims, checkRegistered, groupNames, mapClaims, readRegistered, refused, userName, type Claims } from "./jwt/claims.ts";
import { CONFIG_FIELDS, kindOfConfig, readConfig, showConfig, type JwtConfig } from "./jwt/config.ts";
import { ExchangeError, OidcClient, newChallenge, type Demands, type Tokens } from "./jwt/oidc.ts";
import { donePage, errorPage } from "./jwt/page.ts";
import { completeClaims, groupsOf } from "./jwt/providers.ts";
import { redirectAllowed, splitNamespace } from "./jwt/redirects.ts";
import { ROLE_FIELDS, VERBOSE_WARNING, readRole, showRole, type JwtRole } from "./jwt/roles.ts";
import { PendingLogins, type Pending } from "./jwt/states.ts";
import { SourceError, newVerifier, type Verifier } from "./jwt/validator.ts";
import { quote } from "../../util/quote.ts";

/** The configuration with everything that is kept in memory for it. */
interface Active {
  readonly text: string;
  readonly config: JwtConfig;
  readonly verify: Verifier;
  readonly client: OidcClient;
}

const FAILED = "Vault login failed.";
const NO_STATE = "Expired or missing OAuth state.";
const ROLE: FieldSpec = { type: "lowercase-string", description: "Role to log in with. The default role of the mount when left out." };
const CLIENT_NONCE: FieldSpec = { type: "string", description: "Value that ties the start of a login to its end. Kept by the client." };
const LOGIN_FIELDS: Record<string, FieldSpec> = {
  role: ROLE, jwt: { type: "string", description: "The signed token." },
  distributed_claim_access_token: { type: "string", description: "Token for asking the provider for claims that did not fit into the signed token." },
};
const CALLBACK_FIELDS: Record<string, FieldSpec> = {
  state: { type: "string", description: "State of the login." }, code: { type: "string", description: "Code from the provider." }, id_token: { type: "string", description: "ID token from the provider." },
  client_nonce: CLIENT_NONCE,
};

/** Longest code or token a browser may leave here. */
const MAX_HANDOVER = 64 * 1024;

const hashNonce = (nonce: string): string => (nonce === "" ? "" : createHash("sha256").update(nonce).digest("base64"));

export async function jwtBackend({ storage, logger, record, system }: BackendConfig): Promise<Backend> {
  const locks = new KeyedMutex();
  const pending = new PendingLogins();
  const roleKey = (name: string): string => `role/${name}`;
  let active: Active | undefined;

  const load = async (): Promise<Active | undefined> => {
    const text = (await storage.get("config"))?.toString();
    if (text === undefined) return undefined;
    if (active?.text !== text) {
      const config = JSON.parse(text) as JwtConfig;
      active = { text, config, verify: newVerifier(config), client: new OidcClient(config) };
    }
    return active;
  };

  const writeConfig = async (data: FieldData): Promise<void> => {
    // The new keys are tried before anything is locked: the other side may take its time.
    const config = await readConfig(data);
    await locks.run("config", async () => {
      const before = data.has("namespace_in_state") ? undefined : await storage.getJson<JwtConfig>("config");
      if (before) config.namespace_in_state = before.namespace_in_state;
      await storage.putJson("config", config);
      active = undefined;
    });
  };

  const writeRole = async (data: FieldData): Promise<Response | undefined> => {
    const key = roleKey(data.string("name"));
    return locks.run(key, async () => {
      const role = readRole(data, await storage.getJson<JwtRole>(key), system.maxTtl());
      await storage.putJson(key, role);
      return role.verbose_oidc_logging ? { warnings: [VERBOSE_WARNING] } : undefined;
    });
  };

  const findRole = async (data: FieldData, config: JwtConfig): Promise<{ name: string; role: JwtRole }> => {
    const name = data.string("role") || config.default_role;
    if (name === "") throw badRequest("missing role");
    const role = await storage.getJson<JwtRole>(roleKey(name));
    if (!role) throw badRequest(`role ${quote(name)} could not be found`);
    return { name, role };
  };

  /** Turns the claims of a user who is known by now into a login. */
  const authOf = async (config: JwtConfig, name: string, role: JwtRole, received: Claims, accessToken: string): Promise<Auth> => {
    const user = userName(received, role.user_claim, role.user_claim_json_pointer);
    const outside = <T>(work: Promise<T>): Promise<T> => work.catch((error: unknown) => { throw error instanceof LogicalError ? error : badRequest(errorMessage(error)); });
    const visitor = { claims: received, userName: user, accessToken };
    const claims = await outside(completeClaims(config.provider_config, visitor));
    const metadata = { ...mapClaims(claims, role.claim_mappings ?? {}), role: name };
    const groups = role.groups_claim === "" ? [] : groupNames(await outside(groupsOf(config.provider_config, role.groups_claim, { ...visitor, claims })), role.groups_claim);
    checkBoundClaims(role.bound_claims ?? {}, role.bound_claims_type, claims);
    if (user === "") throw new LogicalError(500, "missing name in alias");
    return applyTokenParams(role.params, {
      displayName: user, metadata, internalData: { role: name }, renewable: true,
      alias: { name: user, metadata, ...(hasEntries(role.alias_metadata) ? { customMetadata: role.alias_metadata } : {}) }, groupAliases: groups.map((group) => ({ name: group })),
    });
  };

  const login = async (request: Request, data: FieldData): Promise<Response> => {
    const state = await load();
    if (!state) throw badRequest("could not load configuration");
    const { name, role } = await findRole(data, state.config);
    if (role.role_type === "oidc") throw badRequest("role with oidc role_type is not allowed");
    const token = data.string("jwt");
    if (token === "") throw badRequest("missing token");
    checkTokenAddress(request.connection?.remoteAddress, role.params.token_bound_cidrs);
    try {
      const { alg, claims } = await state.verify(token);
      const registered = readRegistered(claims);
      const audiences = role.bound_audiences ?? [];
      checkRegistered(registered, alg, {
        algorithms: state.config.jwt_supported_algs, issuer: state.config.bound_issuer, subject: role.bound_subject, audiences,
        expirationLeeway: role.expiration_leeway, notBeforeLeeway: role.not_before_leeway, clockSkew: role.clock_skew_leeway,
      });
      if (audiences.length === 0 && registered.aud.some((aud) => aud !== "")) throw badRequest("audience claim found in JWT but no audiences bound to the role");
      return { auth: await authOf(state.config, name, role, claims, data.string("distributed_claim_access_token")).catch((error: unknown) => { throw refused(error); }) };
    } catch (error) {
      if (error instanceof SourceError) throw badRequest(`error configuring token validator: ${error.message}`);
      throw refused(error, "error validating token: ");
    }
  };

  // ---- Logins through a browser -----------------------------------------------------------------------------------

  /** Pages of the web interface can't take a form, so the provider sends it to the API next to them. */
  const formTarget = (uri: string, request: Request): string => uri.replace("/ui/vault/auth/", `/v1/${request.namespace.path}auth/`);

  const authUrl = async (request: Request, data: FieldData): Promise<Response> => {
    const state = await load();
    if (!state) throw badRequest("could not load configuration");
    const { config, client } = state;
    if (kindOfConfig(config) !== "oidc-flow") throw badRequest("OIDC login is not configured for this mount");
    const { name, role } = await findRole(data, config);
    const sent = data.string("redirect_uri");
    if (sent === "") throw badRequest("missing redirect_uri");
    const { uri, namespace } = config.namespace_in_state ? splitNamespace(sent) : { uri: sent, namespace: "" };
    if (!redirectAllowed(uri, role.allowed_redirect_uris ?? [])) {
      logger.warn("a login asked for a redirect address that the role does not allow", { role: name, redirect_uri: uri.slice(0, 500) });
      return { data: { auth_url: "" } };
    }
    const challenge = newChallenge(client.byForm ? formTarget(uri, request) : uri);
    try {
      await client.provider();
    } catch (error) {
      logger.warn("the OIDC provider did not answer", { error: errorMessage(error) });
      return { data: { auth_url: "" } };
    }
    const id = pending.add({ ...challenge, role: name, clientNonce: hashNonce(data.string("client_nonce")) });
    return { data: { auth_url: await client.authUrl(challenge, namespace === "" ? id : `${id},ns=${namespace}`, demandsOf(role)) } };
  };

  const demandsOf = (role: JwtRole): Demands => ({ scopes: role.oidc_scopes ?? [], maxAge: role.max_age, audiences: role.bound_audiences ?? [] });

  /** The provider sends its answer by form. It stays here until the client asks for its login. */
  const receiveForm = async (request: Request, data: FieldData): Promise<Response> => {
    if (!(await load())) throw badRequest(`${FAILED} Could not load configuration.`);
    const sent = data.string("state");
    const state = request.namespace.path === "" ? sent : sent.split(",ns=")[0]!;
    const code = data.string("code");
    const idToken = data.string("id_token");
    const found = code.length + idToken.length <= MAX_HANDOVER ? pending.receive(state, code, idToken) : undefined;
    if (!found) return errorPage(FAILED, NO_STATE);
    const path = /^[a-z]+:\/\/[^/]*([^?]*)/i.exec(found.redirectUri)?.[1];
    const mount = record.path.slice(0, -1);
    if (path !== `/v1/${request.namespace.path}auth/${mount}/oidc/callback`) return errorPage(FAILED, "Invalid redirect path.");
    return donePage(mount, state);
  };

  const obtainTokens = async (client: OidcClient, id: string, login: Pending, role: JwtRole, sentCode: string): Promise<Tokens> => {
    const code = sentCode === "no_code" ? (login.code ?? "") : sentCode;
    const demands = demandsOf(role);
    if (code === "") return { claims: await client.verifyIdToken(login.idToken!, login, demands), accessToken: "" };
    if (client.implicit) throw new ExchangeError(`request (${id}) should not be using the implicit flow: invalid OIDC flow`);
    return client.exchange(code, login, demands);
  };

  /** Claims of the user info service go over those of the ID token. */
  const withUserInfo = async (client: OidcClient, { claims, accessToken }: Tokens): Promise<Claims> => {
    const { nonce: _used, ...own } = claims;
    const info = await client.userInfo(accessToken, claims).catch((error: unknown) => {
      logger.warn("could not use the user info of the OIDC provider", { error: errorMessage(error) });
      return undefined;
    });
    return { ...own, ...info };
  };

  const callback = async (request: Request, data: FieldData): Promise<Response> => {
    const state = await load();
    if (!state) throw badRequest(`${FAILED} Could not load configuration`);
    const { config, client } = state;
    const id = data.string("state");
    const login = pending.take(id);
    if (!login) throw badRequest(`${FAILED} ${NO_STATE}`);
    if (login.clientNonce !== "" && !safeEqual(hashNonce(data.string("client_nonce")), login.clientNonce)) throw badRequest("invalid client_nonce");
    const role = await storage.getJson<JwtRole>(roleKey(login.role));
    if (!role) throw badRequest(`${FAILED} Role could not be found`);
    checkTokenAddress(request.connection?.remoteAddress, role.params.token_bound_cidrs);
    const code = data.string("code");
    if ((code === "" || (code === "no_code" && !login.code)) && !login.idToken) throw badRequest(`${FAILED} No code or id_token received.`);
    let tokens: Tokens;
    try {
      tokens = await obtainTokens(client, id, login, role, code);
    } catch (error) {
      if (!(error instanceof ExchangeError)) throw badRequest(`${FAILED} ${errorMessage(error)}`);
      throw badRequest(`${FAILED} Error exchanging oidc code: ${quote(`Provider.Exchange: ${error.message}`)}.`);
    }
    if (role.bound_subject !== "" && tokens.claims["sub"] !== role.bound_subject) throw new LogicalError(500, "sub claim does not match bound subject");
    const claims = await withUserInfo(client, tokens);
    if (role.verbose_oidc_logging) logger.debug("claims from the OIDC provider", { role: login.role, claims: JSON.stringify(claims) });
    return { auth: await authOf(config, login.role, role, claims, tokens.accessToken).catch((error: unknown) => { throw refused(error); }) };
  };

  // ---- Paths ------------------------------------------------------------------------------------------------------

  const renewAuth = async (_request: Request, auth: LeasedAuth): Promise<Response> => {
    const name = String(auth.internalData["role"] ?? auth.metadata?.["role"] ?? "");
    const role = await storage.getJson<JwtRole>(roleKey(name));
    if (!role) throw new Error(`role ${name} does not exist during renewal`);
    const { token_ttl: ttl, token_max_ttl: maxTtl, token_period: period } = role.params;
    return { auth: { ttl, maxTtl, period } };
  };

  return {
    help: "Login with signed tokens (JWT) of others, or through a browser with an OpenID Connect provider.",
    special: { unauthenticated: ["login", "oidc/auth_url", "oidc/callback"] },
    renewAuth,
    paths: [
      {
        pattern: "login", fields: LOGIN_FIELDS, summary: "Log in with a signed token.",
        operations: { update: login, "alias-lookahead": async () => undefined },
      },
      {
        pattern: "role", fields: PAGE_FIELDS, summary: "Names of the roles.",
        operations: { list: async (_request, data) => listResponse(await storage.list("role/", pageOf(data))) },
      },
      {
        pattern: `role/${named("name")}`, fields: ROLE_FIELDS, summary: "Rules that tokens have to meet, and what the login gets.",
        exists: async (_request, data) => (await storage.get(roleKey(data.string("name")))) !== undefined,
        operations: {
          read: async (_request, data) => {
            const role = await storage.getJson<JwtRole>(roleKey(data.string("name")));
            if (!role) throw notFound();
            return { data: showRole(role) };
          },
          create: (_request, data) => writeRole(data), update: (_request, data) => writeRole(data),
          delete: (_request, data) => locks.run(roleKey(data.string("name")), () => storage.delete(roleKey(data.string("name")))),
        },
      },
      {
        pattern: "config", fields: CONFIG_FIELDS, summary: "Where the keys come from and how the provider is used.",
        operations: {
          read: async () => {
            const state = await load();
            if (!state) throw notFound();
            return { data: showConfig(state.config) };
          },
          update: (_request, data) => writeConfig(data),
        },
      },
      {
        pattern: "oidc/auth_url", summary: "Start a login through a browser.",
        fields: { role: ROLE, redirect_uri: { type: "string", description: "Address the provider sends the browser back to." }, client_nonce: CLIENT_NONCE },
        operations: { update: authUrl },
      },
      { pattern: "oidc/callback", fields: CALLBACK_FIELDS, summary: "Finish a login through a browser.", operations: { read: callback, update: receiveForm } },
    ],
  };
}
