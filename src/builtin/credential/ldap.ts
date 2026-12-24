import type { BackendConfig } from "../../core/types.ts";
import { FieldData, listResponse, type Backend, type FieldSpec, type PathSpec } from "../../logical/framework.ts";
import type { Auth, Request, Response } from "../../logical/types.ts";
import { LogicalError, badRequest, internalError, notFound } from "../../util/errors.ts";
import { LDAP, LdapError } from "../../util/ldap-client.ts";
import { Mutex } from "../../util/sync.ts";
import { applyTokenParams, checkRenewal, parsePolicies } from "../token-fields.ts";
import { checkTokenAddress, hasEntries } from "./common.ts";
import { CONFIG_FIELDS, configWarnings, readConfig, showConfig, type LdapConfig } from "./ldap/config.ts";
import { bindService, changePassword, connectForRotation, directoryLogin } from "./ldap/directory.ts";

/** What is kept here about a user or a group of the directory. */
interface Mapping {
  policies: string[];
  /** More groups for a user. Not there for groups. */
  groups?: string[];
}

const CONFIG = "config";
const USERNAME: FieldSpec = { type: "string", description: "Name of the user." };
const POLICIES: FieldSpec = { type: "comma-string-list", description: "Policies for tokens of these users." };

/** The ldap login method: a directory checks the passwords and knows the groups. */
export function ldapBackend(backend: BackendConfig): Backend {
  const { storage, logger, system } = backend;
  const lock = new Mutex();
  const defaults = new FieldData({}, CONFIG_FIELDS);

  const loadConfig = async (): Promise<LdapConfig> => (await storage.getJson<LdapConfig>(CONFIG)) ?? readConfig(defaults, undefined, defaults);
  const fold = (config: LdapConfig, name: string): string => (config.case_sensitive_names ? name : name.toLowerCase());
  const mapping = (kind: "user" | "group", name: string): Promise<Mapping | undefined> => storage.getJson<Mapping>(`${kind}/${name}`);

  const writeConfig = (data: FieldData): Promise<Response | undefined> => lock.run(async () => {
    const config = readConfig(data, await storage.getJson<LdapConfig>(CONFIG), defaults);
    await storage.putJson(CONFIG, config);
    return configWarnings(config).length > 0 ? { warnings: configWarnings(config) } : undefined;
  });

  /**
   * Gives the service account a new password. The new one is stored next to the old one before the directory hears
   * of it, so that a crash at any point leaves the right one here.
   */
  const rotate = (): Promise<void> => lock.run(async () => {
    const config = await loadConfig();
    checkRotatable(config);
    const client = await connectForRotation(config, logger);
    try {
      if ((await orFail(bindService(client, config))) === "next") config.bindpass = config.next_bindpass!;
      const password = await system.generatePassword(config.password_policy);
      await storage.putJson(CONFIG, { ...config, next_bindpass: password });
      try {
        await changePassword(client, config, password);
      } catch (error) {
        // Without an answer nobody knows which password counts, so both stay.
        if (error instanceof LdapError && error.code !== LDAP.network) await storage.putJson(CONFIG, withoutNext(config));
        throw error;
      }
      await storage.putJson(CONFIG, withoutNext({ ...config, bindpass: password }));
      logger.info("rotated the password of the LDAP service account on request");
    } catch (error) {
      if (error instanceof LdapError) throw internalError(`failed to rotate the password: ${error.message}`);
      throw error;
    } finally {
      client.close();
    }
  });

  /** Ends a rotation that broke off, once the new password has proved to be the right one. */
  const settleRotation = (password: string | undefined): Promise<void> => lock.run(async () => {
    const config = await loadConfig();
    if (password !== undefined && config.next_bindpass === password) await storage.putJson(CONFIG, withoutNext({ ...config, bindpass: password }));
  });

  /** Checks a password and works out what the token gets. */
  const authenticate = async (username: string, password: string): Promise<Auth> => {
    const config = await loadConfig();
    if (password === "") throw new LogicalError(500, "password cannot be of zero length when passwordless binds are being denied");
    const { effectiveUsername, mappedName, groups: found, rotated } = await directoryLogin(config, logger, username, password);
    if (rotated) await settleRotation(config.next_bindpass);
    const user = await mapping("user", fold(config, mappedName));
    const groups = [...new Set([...found, ...(user?.groups ?? [])].map((name) => fold(config, name)))];
    const mapped = await Promise.all(groups.map((name) => mapping("group", name)));
    const auth = applyTokenParams(config.token, {
      displayName: username, metadata: { username }, renewable: true, internalData: { password },
      alias: {
        name: effectiveUsername, metadata: { effectiveUsername, name: username, rawUsername: username },
        ...(hasEntries(config.alias_metadata) ? { customMetadata: config.alias_metadata } : {}),
      },
      groupAliases: groups.map((name) => ({ name })),
    });
    auth.policies = parsePolicies([...(auth.policies ?? []), ...(user?.policies ?? []), ...mapped.flatMap((group) => group?.policies ?? [])]);
    return auth;
  };

  const login = async (request: Request, data: FieldData): Promise<Response> => {
    const auth = await authenticate(data.string("username"), data.string("password"));
    checkTokenAddress(request.connection?.remoteAddress, auth.boundCidrs ?? []);
    return { auth, data: {} };
  };

  /** All names of one kind, those with slashes after the others. */
  const listNames = async (folder: string): Promise<string[]> => {
    const entries = await storage.list(folder);
    const deeper = await Promise.all(entries.filter((entry) => entry.endsWith("/")).map(async (entry) => (await listNames(folder + entry)).map((name) => entry + name)));
    return [...entries.filter((entry) => !entry.endsWith("/")), ...deeper.flat()];
  };

  const mappingPaths = (kind: "user" | "group", summary: string): PathSpec[] => [
    { pattern: `${kind}s/?`, summary, operations: { list: async () => listResponse(await listNames(`${kind}/`)) } },
    {
      pattern: `${kind}s/(?<name>.+)`, summary,
      fields: {
        name: { type: "string", description: `Name of the ${kind}.` }, policies: POLICIES,
        ...(kind === "user" ? { groups: { type: "comma-string-list", description: "Groups of the user next to those in the directory." } as const } : {}),
      },
      operations: {
        read: async (_request, data) => {
          const found = await mapping(kind, fold(await loadConfig(), data.string("name")));
          if (!found) throw notFound();
          return { data: { policies: found.policies, ...(kind === "user" ? { groups: (found.groups ?? []).join(",") } : {}) } };
        },
        update: async (_request, data) => {
          const config = await loadConfig();
          const name = fold(config, data.string("name"));
          const value: Mapping = { policies: parsePolicies(data.list("policies")) };
          if (kind === "user") value.groups = [...new Set(data.list("groups").filter((group) => group !== "").map((group) => fold(config, group)))].sort();
          await storage.putJson(`${kind}/${name}`, value);
        },
        delete: async (_request, data) => storage.delete(`${kind}/${fold(await loadConfig(), data.string("name"))}`),
      },
    },
  ];

  const paths: PathSpec[] = [
    {
      pattern: "config", fields: CONFIG_FIELDS, summary: "How to reach the directory and where to look in it.",
      operations: { 
        read: async () => {
          const config = await loadConfig();
          return { data: showConfig(config), warnings: configWarnings(config) };
        },
        update: (_request, data) => writeConfig(data),
      },
    },
    { pattern: "config/rotate-root", summary: "Give the account in 'binddn' a new password that only this server knows.", operations: { update: rotate } },
    ...mappingPaths("user", "Policies and groups for users of the directory."),
    ...mappingPaths("group", "Policies for groups of the directory."),
    {
      pattern: "login/(?<username>.+)", fields: { username: USERNAME, password: { type: "string", description: "Password of the user." } }, summary: "Log in with a name and a password of the directory.",
      operations: {
        update: login,
        "alias-lookahead": async (_request, data) => ({ auth: { alias: { name: fold(await loadConfig(), data.string("username")) } } }),
      },
    },
  ];

  return {
    help: "Logs people in with their name and password in an LDAP directory.",
    paths,
    special: { unauthenticated: ["login/*"] },
    // Asking the directory again shuts out people who have left it or have lost a group.
    renewAuth: async (_request, leased) => {
      const auth = await authenticate(leased.metadata?.["username"] ?? "", String(leased.internalData["password"] ?? ""));
      checkRenewal(leased.tokenPolicies, auth.policies ?? []);
      return { auth };
    },
  };
}

function withoutNext(config: LdapConfig): LdapConfig {
  const { next_bindpass: _, ...rest } = config;
  return rest;
}

function checkRotatable(config: LdapConfig): void {
  if (!config.binddn || !config.bindpass) throw badRequest("auth is not using authenticated search, no root to rotate");
  if (config.schema !== "openldap" && config.schema !== "ad") throw badRequest(`unsupported schema type for password rotation: ${config.schema}`);
  // Active Directory takes passwords over encrypted connections only.
  const plain = (config.rotation_url || config.url).split(",").some((url) => !url.trim().toLowerCase().startsWith("ldaps://"));
  if (config.schema === "ad" && plain && !config.starttls) throw badRequest("AD password rotation with ldap:// requires starttls=true for encrypted connection");
}

async function orFail<T>(work: Promise<T>): Promise<T> {
  try {
    return await work;
  } catch (error) {
    if (error instanceof LdapError) throw internalError(`cannot log in with 'binddn': ${error.message}`);
    throw error;
  }
}
