import { createHash } from "node:crypto";
import type { BackendConfig } from "../../core/types.ts";
import { isCa, isSignedBy, parseCertificate, type ParsedCertificate } from "../../crypto/x509.ts";
import { listResponse, named, type Backend, type FieldData, type FieldSpec, type PathSpec } from "../../logical/framework.ts";
import type { Request, Response } from "../../logical/types.ts";
import { LogicalError, badRequest, multiError, notFound } from "../../util/errors.ts";
import { KeyedMutex } from "../../util/sync.ts";
import { applyTokenParams, checkRenewal } from "../token-fields.ts";
import { PAGE_FIELDS, pageOf } from "../token.ts";
import { buildChains } from "./cert/chain.ts";
import { RevocationLists } from "./cert/crls.ts";
import { OcspClient, type OcspResult } from "./cert/ocsp.ts";
import { ROLE_FIELDS, certificatesOf, changeRole, clientMetadata, commonName, describeClient, extensionMetadata, newRole, satisfies, showRole, type Client, type Role } from "./cert/roles.ts";
import { checkTokenAddress, hasEntries } from "./common.ts";

interface Config {
  disable_binding: boolean;
  enable_identity_alias_metadata: boolean;
  enable_metadata_on_failures: boolean;
  ocsp_cache_size: number;
  role_cache_size: number;
}

interface NamedRole { readonly name: string; readonly role: Role }
/** A role whose rules a certificate meets, with the ways that lead from the certificate to one the role trusts. */
interface Match extends NamedRole { readonly chains: readonly (readonly ParsedCertificate[])[] }

const ROLES = "cert/";
const NO_CONFIG: Config = { disable_binding: false, enable_identity_alias_metadata: false, enable_metadata_on_failures: false, ocsp_cache_size: 0, role_cache_size: 0 };
const DEFAULT_OCSP_CACHE = 100;
const MAX_CACHE = 100_000;
const NO_MATCH = "failed to match all constraints for this login certificate";

const CONFIG_FIELDS: Record<string, FieldSpec> = {
  disable_binding: { type: "bool", default: false, description: "Renew tokens without the certificate they were made for." },
  enable_identity_alias_metadata: { type: "bool", default: false, description: "Keep the metadata of a login with the entity alias too." },
  enable_metadata_on_failures: { type: "bool", default: false, description: "Say in the answer to a refused login which certificate was sent." },
  ocsp_cache_size: { type: "int", default: DEFAULT_OCSP_CACHE, description: "How many answers of OCSP responders to remember." },
  role_cache_size: { type: "int", default: 200, description: "Kept for clients that set it. Entries are always read fresh." },
};

const CRL_FIELDS: Record<string, FieldSpec> = {
  name: { type: "lowercase-string", description: "Name of the list." },
  crl: { type: "string", description: "PEM of a list of revoked certificates." },
  url: { type: "string", description: "Address of such a list. The server gets a new one whenever the old one runs out." },
};

function changeConfig(config: Config, data: FieldData): void {
  for (const field of ["disable_binding", "enable_identity_alias_metadata", "enable_metadata_on_failures"] as const) if (data.has(field)) config[field] = data.bool(field);
  if (data.has("ocsp_cache_size")) {
    config.ocsp_cache_size = data.number("ocsp_cache_size");
    if (config.ocsp_cache_size < 2 || config.ocsp_cache_size > MAX_CACHE) throw badRequest(`invalid ocsp cache size, must be >= 2 and <= ${MAX_CACHE}`);
  }
  if (data.has("role_cache_size")) {
    config.role_cache_size = data.number("role_cache_size");
    if (config.role_cache_size < -1 || config.role_cache_size > MAX_CACHE) throw badRequest(`invalid role cache size, must be <= ${MAX_CACHE} or -1 to disable role caching`);
  }
}

function lifeWarnings({ params }: Role, limits: Request["mountTtl"]): string[] {
  const above = `is greater than current mount/system default of ${limits.default} seconds`;
  return [
    ...(params.token_ttl > limits.default ? [`Given ttl of ${params.token_ttl} seconds ${above}`] : []),
    ...(params.token_max_ttl > limits.max ? [`Given max_ttl of ${params.token_max_ttl} seconds ${above}`] : []),
    ...(params.token_period > limits.max ? [`Given period of ${params.token_period} seconds is greater than the backend's maximum TTL of ${limits.max} seconds`] : []),
  ];
}

/** Certificates of the caller, taken from the TLS connection or from a proxy that is trusted. */
function peerOf(request: Request, before = ""): { client: Client; others: ParsedCertificate[] } {
  const { tls, peerCertificates } = request.connection ?? {};
  const [leaf, ...others] = peerCertificates ?? [];
  if (!leaf) throw badRequest(before + (tls ? "client certificate must be supplied" : "tls connection required"));
  const read = (der: Uint8Array): ParsedCertificate[] => {
    try {
      return [parseCertificate(der)];
    } catch {
      return [];
    }
  };
  try {
    const client = describeClient(parseCertificate(leaf));
    clientMetadata(client);
    return { client, others: others.flatMap(read) };
  } catch {
    throw badRequest("the client certificate is malformed");
  }
}

/** The same key makes the same client, so that a new certificate for the same key can go on with a token. */
const keyHash = ({ certificate }: Client): string => createHash("sha256").update(certificate.publicKeyDer).digest("base64");

/** Login with a client certificate. */
export function certBackend(backend: BackendConfig): Backend {
  const { storage } = backend;
  const locks = new KeyedMutex();
  const lists = new RevocationLists(storage, backend.logger);
  const ocsp = new OcspClient();

  const loadConfig = async (): Promise<Config> => ({ ...NO_CONFIG, ...(await storage.getJson<Partial<Config>>("config")) });
  const loadRole = (name: string): Promise<Role | undefined> => storage.getJson<Role>(ROLES + name);

  const writeRole = (request: Request, data: FieldData): Promise<Response | undefined> => locks.run(data.string("name"), async () => {
    const name = data.string("name");
    const role = (await loadRole(name)) ?? newRole();
    changeRole(role, name, data);
    await storage.putJson(ROLES + name, role);
    const warnings = lifeWarnings(role, request.mountTtl);
    return warnings.length > 0 ? { warnings } : undefined;
  });

  /** The role with this name, or all of them. */
  const candidates = async (name: string): Promise<NamedRole[]> => {
    const names = name === "" ? await storage.list(ROLES) : [name];
    const roles = await Promise.all(names.map(async (one) => ({ name: one, role: await loadRole(one) })));
    return roles.filter((one): one is NamedRole => one.role !== undefined);
  };

  /** Roles that trust a certificate and whose rules it meets. Those that name this very certificate come first. */
  const findMatches = async (client: Client, others: readonly ParsedCertificate[], name: string): Promise<Match[]> => {
    const pinned: NamedRole[] = [];
    const authorities: { entry: NamedRole; trusted: readonly ParsedCertificate[] }[] = [];
    const roots = new Map<string, ParsedCertificate>();
    for (const entry of await candidates(name)) {
      const [first, ...rest] = certificatesOf(entry.role.certificate);
      if (!first) continue;
      for (const root of [first, ...rest]) roots.set(root.der.toString("latin1"), root);
      if (isCa(first)) authorities.push({ entry, trusted: [first, ...rest] });
      else if (first.der.equals(client.certificate.der)) pinned.push(entry);
    }
    const { chains, problem } = buildChains(client.certificate, others, [...roots.values()]);
    if (chains.length === 0 && problem !== undefined) throw new LogicalError(500, `failed to verify client's certificate: ${problem}`);
    const direct = chains.filter((chain) => chain.length === 1);
    return [
      ...pinned.map((entry): Match => ({ ...entry, chains: direct })),
      ...authorities.map(({ entry, trusted }): Match => ({ ...entry, chains: chains.filter((chain) => trusted.some((one) => one.der.equals(chain.at(-1)!.der))) })),
    ].filter((match) => match.chains.length > 0 && satisfies(match.role, client));
  };

  /** Asks the responders about every certificate of a chain but the trusted one. */
  const askResponders = async (role: Role, chain: readonly ParsedCertificate[]): Promise<OcspResult> => {
    const settings = {
      servers: role.lists.ocsp_servers_override ?? [], trusted: certificatesOf(role.ocsp_ca_certificates), maxRetries: role.ocsp_max_retries, queryAll: role.ocsp_query_all_servers, maxAge: role.ocsp_this_update_max_age,
    };
    // A role that names the client certificate itself may name its issuer as well.
    const issuer = chain.length === 1 ? certificatesOf(role.certificate).find((one) => !one.der.equals(chain[0]!.der) && isSignedBy(chain[0]!, one)) : undefined;
    const asked = issuer ? [...chain, issuer] : chain;
    const results = await Promise.all(asked.slice(0, -1).map((certificate, i) => ocsp.check(certificate, asked[i + 1]!, settings)));
    if (results.some((result) => result.state === "revoked")) return { state: "revoked", problems: [] };
    const problems = results.flatMap((result) => result.problems);
    return { state: problems.length > 0 && !role.ocsp_fail_open ? "unknown" : "good", problems };
  };

  /** Finds the role a certificate may use, or refuses it. */
  const verify = async (request: Request, name: string): Promise<{ client: Client; match: NamedRole; config: Config }> => {
    const config = await loadConfig();
    const { client, others } = peerOf(request, config.enable_metadata_on_failures ? "no client certificate found\n" : "");
    ocsp.resize(config.ocsp_cache_size || DEFAULT_OCSP_CACHE);
    const problems: string[] = [];
    for (const match of await findMatches(client, others, name)) {
      for (const chain of match.chains) {
        if (await lists.revoked(chain)) continue;
        const result: OcspResult = match.role.ocsp_enabled ? await askResponders(match.role, chain) : { state: "good", problems: [] };
        if (result.state === "good") return { client, match, config };
        problems.push(...result.problems);
      }
    }
    const text = problems.length === 0 ? NO_MATCH : `${NO_MATCH}; additionally got errors during verification: ${multiError(...problems)}`;
    throw new LogicalError(400, text, { invalidCredentials: true, ...(config.enable_metadata_on_failures ? { data: clientMetadata(client) } : {}) });
  };

  const login = async (request: Request, data: FieldData): Promise<Response> => {
    const { client, match: { name, role }, config } = await verify(request, data.string("name"));
    checkTokenAddress(request.connection?.remoteAddress, role.params.token_bound_cidrs);
    if (commonName(client) === "") throw new LogicalError(500, "missing name in alias");
    const metadata = { cert_name: name, ...clientMetadata(client), ...extensionMetadata(role, client) };
    return {
      auth: applyTokenParams(role.params, {
        displayName: role.display_name, metadata, renewable: true, internalData: { key: keyHash(client) },
        alias: { name: commonName(client), ...(config.enable_identity_alias_metadata ? { metadata } : {}), ...(hasEntries(role.aliasMetadata) ? { customMetadata: role.aliasMetadata } : {}) },
      }),
    };
  };

  const paths: PathSpec[] = [
    {
      pattern: "config", fields: CONFIG_FIELDS, summary: "Settings for all logins with certificates.",
      operations: {
        read: async () => ({ data: { ...(await loadConfig()) } }),
        update: (_request, data) => locks.run("/config", async () => {
          const config = await loadConfig();
          changeConfig(config, data);
          await storage.putJson("config", config);
        }),
      },
    },
    { pattern: "certs/?", summary: "Names of all entries.", fields: PAGE_FIELDS, operations: { list: async (_request, data) => listResponse(await storage.list(ROLES, pageOf(data))) } },
    {
      pattern: `certs/${named("name")}`, summary: "Certificates that may log in.", fields: ROLE_FIELDS,
      operations: {
        read: async (_request, data) => {
          const role = await loadRole(data.string("name"));
          if (!role) throw notFound();
          return { data: showRole(role) };
        },
        update: (request, data) => writeRole(request, data),
        delete: (_request, data) => locks.run(data.string("name"), () => storage.delete(ROLES + data.string("name"))),
      },
    },
    { pattern: "crls/?", summary: "Names of all lists of revoked certificates.", fields: PAGE_FIELDS, operations: { list: async (_request, data) => listResponse(await storage.list("crls/", pageOf(data))) } },
    {
      pattern: `crls/${named("name")}`, summary: "Lists of revoked certificates. They count for all entries.", fields: CRL_FIELDS,
      operations: {
        read: async (_request, data) => ({ data: await lists.read(data.string("name")) }),
        update: (_request, data) => lists.write(data.string("name"), data.has("crl") ? data.string("crl") : undefined, data.has("url") ? data.string("url") : undefined),
        delete: (_request, data) => lists.delete(data.string("name")),
      },
    },
    {
      pattern: "login", summary: "Log in with the certificate of the TLS connection.", fields: { name: { type: "lowercase-string", description: "Entry to use. Without it the first one that fits is used." } },
      operations: {
        update: login,
        "alias-lookahead": (request) => ({ auth: { alias: { name: commonName(peerOf(request).client) } } }),
        "resolve-role": async (request, data) => {
          const { client, others } = peerOf(request);
          const [match] = await findMatches(client, others, data.string("name"));
          return match && { data: { role: match.name } };
        },
      },
    },
  ];

  return {
    help: "Logs machines and people in with a TLS client certificate.",
    paths,
    special: { unauthenticated: ["login"] },
    periodic: () => lists.refresh(),
    renewAuth: async (request, leased) => {
      const name = leased.metadata?.["cert_name"] ?? "";
      if ((await loadConfig()).disable_binding !== true) {
        const { client } = await verify(request, name).catch((error: unknown) => {
          throw error instanceof LogicalError && error.status === 400 ? new LogicalError(400, error.errors, { ...error.data, asIs: true }) : error;
        });
        if (leased.internalData["key"] !== keyHash(client) || leased.metadata?.["authority_key_id"] !== clientMetadata(client)["authority_key_id"]) {
          throw new LogicalError(500, "client identity during renewal not matching client identity used during login");
        }
      }
      const role = await loadRole(name);
      if (!role) return { status: 204 };
      checkRenewal(leased.tokenPolicies, role.params.token_policies);
      return { auth: { ttl: role.params.token_ttl, maxTtl: role.params.token_max_ttl, period: role.params.token_period } };
    },
  };
}
