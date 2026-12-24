import { isDeepStrictEqual } from "node:util";
import type { FieldData, FieldSpec } from "../../../logical/framework.ts";
import { goText } from "../../../logical/framework.ts";
import { JWT_ALGORITHMS } from "../../../crypto/jwt.ts";
import { badRequest } from "../../../util/errors.ts";
import { isObject } from "../../../util/json.ts";
import { certificatesOf } from "../remote.ts";
import { fetchJson, publicKeys } from "./keys.ts";
import { checkProvider } from "./providers.ts";
import { quote } from "../../../util/quote.ts";

export interface JwksPair { readonly jwks_url: string; readonly jwks_ca_pem: string }

export interface JwtConfig {
  bound_issuer: string;
  default_role: string;
  jwks_ca_pem: string;
  /** As they were sent, for the read endpoint. */
  jwks_pairs: unknown[];
  jwks_url: string;
  jwt_supported_algs: string[];
  jwt_validation_pubkeys: string[];
  namespace_in_state: boolean;
  oidc_client_id: string;
  oidc_client_secret: string;
  oidc_discovery_ca_pem: string;
  oidc_discovery_url: string;
  oidc_response_mode: string;
  oidc_response_types: string[];
  provider_config: Record<string, unknown>;
  unsupported_critical_cert_extensions: string[];
}

export const CONFIG_FIELDS = {
  oidc_discovery_url: { type: "string", description: "Address of the OIDC provider, without the '.well-known' part." },
  oidc_discovery_ca_pem: { type: "string", description: "Certificates to trust for calls to the provider, in PEM." },
  oidc_client_id: { type: "string", description: "Client ID of the server at the provider." },
  oidc_client_secret: { type: "string", description: "Client secret of the server at the provider." },
  oidc_response_mode: { type: "string", description: "How the provider hands over the result: 'query' or 'form_post'." },
  oidc_response_types: { type: "comma-string-list", description: "What the provider hands over: 'code' (default) or 'id_token'." },
  jwks_url: { type: "string", description: "Address of a key set for checking signatures." },
  jwks_ca_pem: { type: "string", description: "Certificates to trust for the key set, in PEM." },
  jwks_pairs: { type: "list", description: "Several key sets, as objects with 'jwks_url' and 'jwks_ca_pem'." },
  default_role: { type: "lowercase-string", description: "Role for logins that name none." },
  jwt_validation_pubkeys: { type: "comma-string-list", description: "Public keys in PEM for checking signatures without asking anybody." },
  jwt_supported_algs: { type: "comma-string-list", description: "Signature algorithms to accept." },
  bound_issuer: { type: "string", description: "Value the 'iss' claim has to have." },
  provider_config: { type: "map", description: "Settings for providers that need special treatment." },
  namespace_in_state: { type: "bool", description: "Carry the namespace in the state of the login instead of the redirect address." },
  unsupported_critical_cert_extensions: { type: "comma-string-list", description: "Critical certificate extensions to accept without understanding them, by OID." },
} as const satisfies Record<string, FieldSpec>;

export type ConfigKind = "keys" | "jwks" | "pairs" | "oidc-discovery" | "oidc-flow";

export function kindOfConfig(config: JwtConfig): ConfigKind {
  if (config.jwt_validation_pubkeys.length > 0) return "keys";
  if (config.jwks_url !== "") return "jwks";
  if (config.jwks_pairs.length > 0) return "pairs";
  return config.oidc_client_id === "" ? "oidc-discovery" : "oidc-flow";
}

/** Address of the discovery document of a provider. */
export const discoveryUrl = (issuer: string): string => `${issuer.replace(/\/$/, "")}/.well-known/openid-configuration`;

export function jwksPairs(raw: readonly unknown[]): JwksPair[] {
  return raw.map((item) => {
    if (!isObject(item)) throw badRequest("invalid jwks_pairs: jwks_pairs must be provided as a list of json objects with the fields jwks_url and jwks_ca_pem");
    const text = (name: string): string => (item[name] === undefined || item[name] === null ? "" : goText(item[name]));
    return { jwks_url: text("jwks_url"), jwks_ca_pem: text("jwks_ca_pem") };
  });
}

/** Reads a new configuration. Nothing of an old one stays. */
export async function readConfig(data: FieldData): Promise<JwtConfig> {
  const config: JwtConfig = {
    bound_issuer: data.string("bound_issuer"), default_role: data.string("default_role"), jwks_ca_pem: data.string("jwks_ca_pem"), jwks_pairs: isDeepStrictEqual(data.raw["jwks_pairs"], {}) ? [] : (data.any("jwks_pairs") as unknown[]), jwks_url: data.string("jwks_url"),
    jwt_supported_algs: data.list("jwt_supported_algs"), jwt_validation_pubkeys: data.list("jwt_validation_pubkeys"), namespace_in_state: data.has("namespace_in_state") ? data.bool("namespace_in_state") : true,
    oidc_client_id: data.string("oidc_client_id"), oidc_client_secret: data.string("oidc_client_secret"), oidc_discovery_ca_pem: data.string("oidc_discovery_ca_pem"), oidc_discovery_url: data.string("oidc_discovery_url"),
    oidc_response_mode: data.string("oidc_response_mode"), oidc_response_types: data.list("oidc_response_types"), provider_config: data.map("provider_config"), unsupported_critical_cert_extensions: data.list("unsupported_critical_cert_extensions"),
  };
  const sources = [config.jwt_validation_pubkeys.length > 0, config.jwks_url !== "", config.jwks_pairs.length > 0, config.oidc_discovery_url !== ""].filter(Boolean).length;
  if (sources !== 1) throw badRequest("exactly one of 'jwt_validation_pubkeys', 'jwks_url', 'jwks_pairs' or 'oidc_discovery_url' must be set");
  if ((config.oidc_client_id === "") !== (config.oidc_client_secret === "")) throw badRequest("both 'oidc_client_id' and 'oidc_client_secret' must be set for OIDC");
  await checkSource(config);
  checkResponse(config);
  for (const name of config.jwt_supported_algs) if (!(JWT_ALGORITHMS as readonly string[]).includes(name)) throw badRequest(`invalid jwt_supported_algs: unsupported signing algorithm ${quote(name)}`);
  await checkProvider(config.provider_config);
  return config;
}

/** Tries the place the keys come from, so that a typing error shows up now and not at the first login. */
async function checkSource(config: JwtConfig): Promise<void> {
  if (config.oidc_client_id !== "" && config.oidc_discovery_url === "") throw badRequest("'oidc_discovery_url' must be set for OIDC");
  if (config.jwt_validation_pubkeys.length > 0) {
    for (const pem of config.jwt_validation_pubkeys) if (publicKeys(pem).length === 0) throw badRequest("error parsing public key: data does not contain any valid public keys");
  } else if (config.jwks_url !== "") await tryKeySet(config.jwks_url, config.jwks_ca_pem);
  else if (config.jwks_pairs.length > 0) {
    if (config.bound_issuer !== "") throw badRequest("Bound issuer is not supported for use with 'jwks_pairs'");
    if (config.jwks_ca_pem !== "") throw badRequest("CA PEMs must be provided as part of the 'jwks_pairs' when using multiple JWKS URLs");
    for (const { jwks_url, jwks_ca_pem } of jwksPairs(config.jwks_pairs)) {
      if (jwks_url === "") throw badRequest("error checking jwks_ca_pem");
      await tryKeySet(jwks_url, jwks_ca_pem);
    }
  } else {
    const problem = badRequest("error checking oidc discovery URL");
    if (config.oidc_discovery_ca_pem !== "" && certificatesOf(config.oidc_discovery_ca_pem) === 0) throw problem;
    await discover(config).catch(() => { throw problem; });
  }
}

async function tryKeySet(url: string, ca: string): Promise<void> {
  if (ca !== "" && certificatesOf(ca) === 0) throw badRequest("error checking jwks_ca_pem");
  await fetchJson(url, ca).catch(() => { throw badRequest(`error checking jwks URL ${url}`); });
}

function checkResponse({ oidc_response_types: types, oidc_response_mode: mode }: JwtConfig): void {
  if (types.some((type) => type !== "code" && type !== "id_token")) throw badRequest(`invalid response_types [${types.join(" ")}]. 'code' and 'id_token' are allowed`);
  if (!["", "query", "form_post"].includes(mode)) throw badRequest(`invalid response_mode: ${quote(mode)}`);
  if (types.includes("id_token") && mode !== "form_post") throw badRequest("query response_mode may not be used with an id_token response_type");
}

/** What a provider says about itself. */
export interface Discovery {
  readonly issuer: string;
  readonly authorization_endpoint: string;
  readonly token_endpoint: string;
  readonly userinfo_endpoint: string;
  readonly jwks_uri: string;
}

export async function discover({ oidc_discovery_url: url, oidc_discovery_ca_pem: ca }: Pick<JwtConfig, "oidc_discovery_url" | "oidc_discovery_ca_pem">): Promise<Discovery> {
  const document = await fetchJson(discoveryUrl(url), ca);
  if (!isObject(document)) throw new Error("the discovery document is no JSON object");
  const text = (name: string): string => (typeof document[name] === "string" ? document[name] : "");
  if (text("issuer") !== url) throw new Error(`oidc: issuer did not match the issuer returned by provider, expected ${quote(url)} got ${quote(text("issuer"))}`);
  return { issuer: url, authorization_endpoint: text("authorization_endpoint"), token_endpoint: text("token_endpoint"), userinfo_endpoint: text("userinfo_endpoint"), jwks_uri: text("jwks_uri") };
}

export function showConfig(config: JwtConfig): Record<string, unknown> {
  const { oidc_client_secret: _hidden, ...shown } = config;
  return shown;
}
