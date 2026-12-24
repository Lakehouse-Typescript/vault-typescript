import type { BackendConfig } from "../../core/types.ts";
import { listResponse, named, type Backend, type FieldData, type FieldSpec } from "../../logical/framework.ts";
import type { LeasedAuth, Request, Response } from "../../logical/types.ts";
import { LogicalError, badRequest, errorMessage, notFound } from "../../util/errors.ts";
import { globMatch } from "../../util/glob.ts";
import { KeyedMutex } from "../../util/sync.ts";
import { applyTokenParams } from "../token-fields.ts";
import { checkTokenAddress, hasEntries } from "./common.ts";
import { ApiError, KubernetesApi, shown } from "./kubernetes/api.ts";
import { CONFIG_FIELDS, Pod, readConfig, showConfig, type KubernetesConfig } from "./kubernetes/config.ts";
import { ROLE_FIELDS, roleWarnings, readRole, showRole, type KubernetesRole } from "./kubernetes/roles.ts";
import { readSelector, selectorProblem, selects } from "./kubernetes/selector.ts";
import { readToken, type ServiceAccount } from "./kubernetes/token.ts";
import { RemoteError } from "./remote.ts";
import { quote } from "../../util/quote.ts";

const LOGIN_FIELDS: Record<string, FieldSpec> = {
  role: { type: "string", description: "Role to log in with." },
  jwt: { type: "string", description: "The token of the service account." },
};

const matches = (patterns: readonly string[], text: string): boolean => patterns.some((pattern) => pattern === "*" || globMatch(pattern, text));

export async function kubernetesBackend({ storage, logger, system }: BackendConfig, pod = new Pod()): Promise<Backend> {
  const locks = new KeyedMutex();
  const roleKey = (name: string): string => `role/${name.toLowerCase()}`;
  const findRole = (name: string): Promise<KubernetesRole | undefined> => storage.getJson<KubernetesRole>(roleKey(name));

  const writeRole = async (data: FieldData): Promise<Response | undefined> => {
    const name = data.string("name");
    return locks.run(roleKey(name), async () => {
      const role = readRole(data, await findRole(name), system.maxTtl());
      await storage.putJson(roleKey(name), role);
      const warnings = roleWarnings(name, role, system.maxTtl());
      return warnings.length > 0 ? { warnings } : undefined;
    });
  };

  /** Whether a namespace is in the list or has the right labels. */
  const checkNamespace = async (role: KubernetesRole, namespace: string, api: KubernetesApi): Promise<void> => {
    if (matches(role.bound_service_account_namespaces ?? [], namespace)) return;
    const refuse = (why = ""): LogicalError => new LogicalError(403, `namespace not authorized${why && ` err=${why}`}`);
    if (role.bound_service_account_namespace_selector === "") throw refuse();
    const selector = readSelector(role.bound_service_account_namespace_selector);
    const problem = selectorProblem(selector);
    if (problem !== undefined) throw refuse(problem);
    let labels;
    try {
      labels = await api.namespaceLabels(namespace);
    } catch (error) {
      if (error instanceof ApiError || error instanceof RemoteError) throw refuse(error.message);
      throw error;
    }
    if (!selects(selector, labels)) throw refuse();
  };

  /** The API has the last word: it knows whether the token is real and its account still there. */
  const confirm = async (account: ServiceAccount, token: string, role: KubernetesRole, api: KubernetesApi): Promise<void> => {
    let why = "the token belongs to somebody else";
    try {
      const { username, uid } = await api.review(token, role.audience === "" ? account.audiences : [role.audience]);
      if (username === `system:serviceaccount:${account.namespace}:${account.name}` && uid === account.uid) return;
    } catch (error) {
      why = errorMessage(error);
    }
    logger.warn("a service account could not log in", { namespace: account.namespace, name: account.name, reason: why });
    throw new LogicalError(403, "permission denied");
  };

  const login = async (request: Request, data: FieldData): Promise<Response> => {
    const name = data.string("role");
    if (name === "") throw badRequest("missing role");
    const token = data.string("jwt");
    if (token === "") throw badRequest("missing jwt");
    const role = await findRole(name);
    if (!role) throw badRequest(`invalid role name ${quote(name)}`);
    checkTokenAddress(request.connection?.remoteAddress, role.params.token_bound_cidrs);
    const config = await storage.getJson<KubernetesConfig>("config");
    if (!config) throw new LogicalError(500, "could not load backend configuration");
    const api = new KubernetesApi(config, pod);
    const account = readToken(token, config, role);
    if (!matches(role.bound_service_account_names, account.name)) throw new LogicalError(403, "service account name not authorized");
    await checkNamespace(role, account.namespace, api);
    if (account.uid === "") throw new LogicalError(500, "could not parse UID from claims");
    await confirm(account, token, role, api);
    const about = { service_account_name: account.name, service_account_namespace: account.namespace, service_account_secret_name: account.secretName, service_account_uid: account.uid };
    const annotated = config.use_annotations_as_alias_metadata ? await annotations(account, token, api, Object.keys(about)) : {};
    return {
      auth: applyTokenParams(role.params, {
        displayName: `${account.namespace}-${account.name}`, metadata: { ...about, role: name }, internalData: { role: name }, renewable: true,
        alias: {
          name: role.alias_name_source === "serviceaccount_name" ? `${account.namespace}/${account.name}` : account.uid, metadata: { ...annotated, ...about },
          ...(hasEntries(role.alias_metadata) ? { customMetadata: role.alias_metadata } : {}),
        },
      }),
    };
  };

  const annotations = async (account: ServiceAccount, token: string, api: KubernetesApi, reserved: readonly string[]): Promise<Record<string, string>> => {
    const found = await api.aliasMetadata(account.namespace, account.name, token).catch((error: unknown) => { throw shown(error); });
    const taken = reserved.filter((key) => Object.hasOwn(found, key));
    if (taken.length > 0) throw badRequest(`entity alias metadata keys for only internal use found from the client token's associated service account annotations: keys=[${taken.map((key) => JSON.stringify(key)).join(" ")}]`);
    return found;
  };

  const renewAuth = async (_request: Request, auth: LeasedAuth): Promise<Response> => {
    const name = String(auth.internalData["role"] ?? "");
    const role = await findRole(name);
    if (!role) throw new Error(`role ${name} does not exist during renewal`);
    const { token_ttl: ttl, token_max_ttl: maxTtl, token_period: period } = role.params;
    return { auth: { ttl, maxTtl, period } };
  };

  return {
    help: "Login for service accounts of a Kubernetes cluster. The cluster checks their tokens.",
    special: { unauthenticated: ["login"] },
    renewAuth,
    paths: [
      { pattern: "login", fields: LOGIN_FIELDS, summary: "Log in with the token of a service account.", operations: { update: login, "alias-lookahead": async () => undefined } },
      { pattern: "role", summary: "Names of the roles.", operations: { list: async () => listResponse(await storage.list("role/")) } },
      {
        pattern: `role/${named("name")}`, fields: ROLE_FIELDS, summary: "Service accounts that may log in, and what the login gets.",
        exists: async (_request, data) => (await findRole(data.string("name"))) !== undefined,
        operations: {
          read: async (_request, data) => {
            const role = await findRole(data.string("name"));
            if (!role) throw notFound();
            return { data: showRole(role) };
          },
          create: (_request, data) => writeRole(data), update: (_request, data) => writeRole(data),
          delete: (_request, data) => locks.run(roleKey(data.string("name")), () => storage.delete(roleKey(data.string("name")))),
        },
      },
      {
        pattern: "config", fields: CONFIG_FIELDS, summary: "The cluster and how to talk to it.",
        operations: {
          read: async () => {
            const config = await storage.getJson<KubernetesConfig>("config");
            if (!config) throw notFound();
            return { data: showConfig(config) };
          },
          update: async (_request, data) => storage.putJson("config", await readConfig(data, pod)),
        },
      },
    ],
  };
}
