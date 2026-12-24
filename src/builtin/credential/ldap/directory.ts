import { LogicalError, errorMessage, internalError } from "../../../util/errors.ts";
import type { Logger } from "../../../util/logger.ts";
import { LDAP, LdapClient, LdapError, type LdapEntry } from "../../../util/ldap-client.ts";
import { escapeDn, escapeFilter, parseDn } from "../../../util/ldap-filter.ts";
import { connectOptions, dereference, fillFilter, groupFilter, userFilter, type LdapConfig } from "./config.ts";

/** What the directory says about somebody who gave the right password. */
export interface DirectoryLogin {
  /** Name for the entity alias. */
  readonly effectiveUsername: string;
  /** Name that the policies of the user are kept under. */
  readonly mappedName: string;
  readonly groups: string[];
  /** The service account logged in with the password of a rotation that broke off. */
  readonly rotated: boolean;
}

const ANY = "(objectClass=*)";
/** Asks for names only (RFC 4511, 4.5.1.8). */
const NO_ATTRIBUTES = ["1.1"];

const badCredentials = (known = true): LogicalError => new LogicalError(400, "invalid credentials", known ? { invalidCredentials: true } : undefined);
const usesServiceAccount = (config: LdapConfig): boolean => config.binddn !== "" && config.bindpass !== "";

/** Connects to the first server that answers. */
async function connect(config: LdapConfig, urls: string, logger: Logger): Promise<LdapClient> {
  for (const url of urls.split(",").map((part) => part.trim())) {
    try {
      return await LdapClient.connect(connectOptions(config, url));
    } catch (error) {
      if (!(error instanceof LdapError)) throw error;
      logger.warn("cannot connect to an LDAP server", { url, error: error.message });
    }
  }
  // Anyone may try to log in, so addresses and reasons go to the log only.
  throw internalError("failed to connect to the LDAP server");
}

/** Turns an answer of the directory that rules a login out into a refusal. Lost connections stay errors of the server. */
async function orRefuse<T>(work: Promise<T>, logger: Logger, step: string, counts = true): Promise<T> {
  try {
    return await work;
  } catch (error) {
    if (!(error instanceof LdapError)) throw error;
    if (error.code === LDAP.network) {
      logger.warn("lost the connection to an LDAP server", { step, error: error.message });
      throw internalError("failed to reach the LDAP server");
    }
    if (error.code !== LDAP.invalidCredentials || !counts) logger.warn("the LDAP server refused a request", { step, error: error.message });
    throw badCredentials(counts);
  }
}

/** Logs the service account in. After a rotation that broke off, either of two passwords can be the right one. */
export async function bindService(client: LdapClient, config: LdapConfig): Promise<"current" | "next"> {
  try {
    await client.bind(config.binddn, config.bindpass);
    return "current";
  } catch (error) {
    if (config.next_bindpass === undefined || !(error instanceof LdapError) || error.code !== LDAP.invalidCredentials) throw error;
    await client.bind(config.binddn, config.next_bindpass);
    return "next";
  }
}

/** One login: the connection, the settings and who it is about. */
class Session {
  readonly #client: LdapClient;
  readonly #config: LdapConfig;
  readonly #logger: Logger;
  readonly #username: string;
  #rotated = false;

  constructor(client: LdapClient, config: LdapConfig, logger: Logger, username: string) {
    this.#client = client;
    this.#config = config;
    this.#logger = logger;
    this.#username = username;
  }

  async login(password: string): Promise<DirectoryLogin> {
    const config = this.#config;
    const service = usesServiceAccount(config);
    if (service) await this.#bindService();
    const searched = service || config.discoverdn;
    const name = searched ? await this.#findUser(service) : this.#bindName();
    await orRefuse(this.#client.bind(name, password), this.#logger, "user bind");
    if (service) await this.#bindService();
    const dn = config.upndomain ? await this.#findUpn() : name;
    const effectiveUsername = await this.#effectiveUsername(dn, searched);
    if (config.anonymous_group_search) await orRefuse(this.#client.bind("", ""), this.#logger, "anonymous bind", false);
    const groups = config.use_token_groups ? await this.#tokenGroups(dn) : await this.#searchGroups(dn);
    return { effectiveUsername, mappedName: config.username_as_alias && searched ? effectiveUsername : this.#username, groups: [...new Set(groups)], rotated: this.#rotated };
  }

  /** A wrong password here is a mistake in the settings, not of the user. */
  async #bindService(): Promise<void> {
    this.#rotated = (await orRefuse(bindService(this.#client, this.#config), this.#logger, "service bind", false)) === "next";
  }

  #search(base: string, scope: "base" | "sub", filter: string, attributes: readonly string[]): Promise<LdapEntry[]> {
    return this.#client.search({ base, scope, filter, attributes, deref: dereference(this.#config), pageSize: scope === "sub" ? this.#config.max_page_size : 0 });
  }

  get #upn(): string {
    return `${this.#username}@${this.#config.upndomain}`;
  }

  /** The name to log in with when no search comes first. */
  #bindName(): string {
    const { upndomain, userattr, userdn } = this.#config;
    if (upndomain) return this.#upn;
    return `${userattr || "cn"}=${escapeDn(this.#username)}${userdn ? `,${userdn}` : ""}`;
  }

  /** Finds the one entry that belongs to the name. */
  async #findUser(service: boolean): Promise<string> {
    if (!service) await orRefuse(this.#client.bind("", ""), this.#logger, "anonymous bind", false);
    const { upndomain, userattr } = this.#config;
    const values = { UserAttr: upndomain ? "userPrincipalName" : userattr || "cn", Username: escapeFilter(upndomain ? this.#upn : this.#username) };
    return this.#one(this.#fill(userFilter(this.#config), values), "user search");
  }

  /** Finds the entry behind a name of the form name@domain, which directories take for a login but not for a search. */
  #findUpn(): Promise<string> {
    const filter = `(userPrincipalName=${escapeFilter(this.#upn)})`;
    return this.#one(this.#config.enable_samaccountname_login ? `(|${filter}(sAMAccountName=${escapeFilter(this.#username)}))` : filter, "search by principal name");
  }

  async #one(filter: string, step: string): Promise<string> {
    // More than one match would let one person in as another.
    const found = await orRefuse(this.#compiled(this.#search(this.#config.userdn, "sub", filter, NO_ATTRIBUTES)), this.#logger, step);
    if (found.length !== 1) throw badCredentials();
    return found[0]!.dn;
  }

  #fill(template: string, values: Readonly<Record<string, string>>): string {
    try {
      return fillFilter(template, values);
    } catch (error) {
      this.#logger.warn("an LDAP filter cannot be used", { error: errorMessage(error) });
      throw badCredentials(false);
    }
  }

  /** A filter that does not compile is a mistake in the settings. */
  async #compiled<T>(work: Promise<T>): Promise<T> {
    try {
      return await work;
    } catch (error) {
      if (!(error instanceof Error) || error.name !== "FilterError") throw error;
      this.#logger.warn("an LDAP filter cannot be used", { error: error.message });
      throw badCredentials(false);
    }
  }

  /**
   * The name for the entity alias. Directories see through case, spaces and wide letters, so after a search the spelling
   * of the directory counts. With the typed one, a person could come back as somebody new.
   */
  async #effectiveUsername(dn: string, searched: boolean): Promise<string> {
    const { username_as_alias, case_sensitive_names, userattr } = this.#config;
    const attribute = (userattr || "cn").toLowerCase();
    if (username_as_alias) {
      const inDn = searched ? parseDn(dn)?.find(({ type }) => type.toLowerCase() === attribute)?.value : undefined;
      const name = inDn ?? (searched ? await this.#attribute(dn, attribute) : undefined) ?? this.#username;
      return case_sensitive_names ? name : name.toLowerCase();
    }
    const value = await this.#attribute(dn, userattr || "cn");
    if (!value) throw internalError("missing entity alias attribute value");
    return value;
  }

  async #attribute(dn: string, attribute: string): Promise<string | undefined> {
    const [entry] = await orRefuse(this.#search(dn, "base", ANY, [attribute]), this.#logger, "user entry", false);
    return entry?.attributes.get(attribute.toLowerCase())?.[0]?.toString() || undefined;
  }

  // ---- Groups ---------------------------------------------------------------------------------------------------

  async #searchGroups(dn: string): Promise<string[]> {
    const { groupdn, groupattr } = this.#config;
    if (!groupdn) return [];
    const attribute = groupattr || "cn";
    const values = { UserDN: escapeFilter(dn), Username: escapeFilter(this.#username) };
    const entries = await this.#groupSearch(async () => this.#search(groupdn, "sub", fillFilter(groupFilter(this.#config), values), [attribute]));
    return entries.flatMap((entry) => {
      const names = entry.attributes.get(attribute.toLowerCase());
      return names && names.length > 0 ? names.map((name) => this.#groupName(name.toString())) : [this.#groupName(entry.dn)];
    });
  }

  /** All groups with the nested ones, as Active Directory works them out. */
  async #tokenGroups(dn: string): Promise<string[]> {
    const [user] = await this.#groupSearch(() => this.#search(dn, "base", ANY, ["tokenGroups"]));
    const groups: string[] = [];
    for (const id of user?.attributes.get("tokengroups") ?? []) {
      const sid = sidText(id);
      if (!sid) continue;
      const [group] = await this.#groupSearch(() => this.#search(`<SID=${sid}>`, "base", ANY, NO_ATTRIBUTES), true);
      if (group) groups.push(this.#groupName(group.dn));
    }
    return groups;
  }

  /** A place that does not exist holds no groups. Everything else that goes wrong ends the login. */
  async #groupSearch(search: () => Promise<LdapEntry[]>, lenient = false): Promise<LdapEntry[]> {
    try {
      return await search();
    } catch (error) {
      if (error instanceof LdapError && (error.code === LDAP.noSuchObject || (lenient && error.code !== LDAP.network))) return [];
      this.#logger.warn("cannot read the groups of a user", { error: errorMessage(error) });
      throw internalError("unable to get user groups from the LDAP server");
    }
  }

  /** The common name when the value is a distinguished name, the whole value otherwise. */
  #groupName(value: string): string {
    const old = this.#config.use_pre111_group_cn_behavior;
    return parseDn(value)?.find(({ type }) => type === "CN" || (!old && type.toLowerCase() === "cn"))?.value ?? value;
  }
}

/** S-1-5-21-... for the binary form of a security identifier. */
export function sidText(id: Buffer): string | undefined {
  const count = id[1] ?? 0;
  if (id.length < 8 || id.length !== 8 + count * 4) return undefined;
  const parts = Array.from({ length: count }, (_, index) => id.readUInt32LE(8 + index * 4));
  return ["S", id[0], id.readUIntBE(2, 6), ...parts].join("-");
}

/** Checks a password with the directory and asks it who that is. */
export async function directoryLogin(config: LdapConfig, logger: Logger, username: string, password: string): Promise<DirectoryLogin> {
  const client = await connect(config, config.url, logger);
  try {
    return await new Session(client, config, logger, username).login(password);
  } finally {
    client.close();
  }
}

/** Connects for a rotation. The caller closes the connection. */
export async function connectForRotation(config: LdapConfig, logger: Logger): Promise<LdapClient> {
  return connect(config, config.rotation_url || config.url, logger);
}

/** Sets the password of the service account in the directory. */
export async function changePassword(client: LdapClient, config: LdapConfig, password: string): Promise<void> {
  if (config.schema === "ad") await client.modifyReplace(config.binddn, "unicodePwd", [Buffer.from(`"${password}"`, "utf16le")]);
  else await client.modifyReplace(config.binddn, "userPassword", [Buffer.from(password)]);
}
