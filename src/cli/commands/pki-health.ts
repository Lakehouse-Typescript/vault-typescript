import { readFile } from "node:fs/promises";
import type { ParsedCertificate } from "../../crypto/x509.ts";
import { readDuration } from "../../util/duration.ts";
import { isObject } from "../../util/json.ts";
import { commandFlags, FORMAT_FLAG, outputFlags, type Command, type Context } from "../command.ts";
import { Fail, reason } from "../fail.ts";
import { flag } from "../flags.ts";
import { ApiError, fileProblem, type CliClient, type Fields } from "../http.ts";
import { jsonProblem } from "../input.ts";
import { printStructured } from "../output.ts";
import { headed } from "../table.ts";
import { ordered, toJson, toText, type Ordered } from "../values.ts";

/** What a check can say. The place in the list is its number, and from 2 on also the exit code. */
const LEVELS = ["not_applicable", "ok", "informational", "warning", "critical", "invalid_version", "insufficient_permissions"] as const;
type Level = (typeof LEVELS)[number];

interface Finding {
  readonly level: Level;
  readonly endpoint: string;
  readonly message: string;
}

const DEFAULTS: Readonly<Record<string, Fields>> = {
  allow_acme_headers: {}, allow_if_modified_since: {}, audit_visibility: { ignored_parameters: [] },
  ca_validity_period: { intermediate_expiry_critical: "30d", intermediate_expiry_informational: "180d", intermediate_expiry_warning: "60d", root_expiry_critical: "180d", root_expiry_informational: "730d", root_expiry_warning: "365d" },
  crl_validity_period: { crl_expiry_pct_critical: "95", delta_crl_expiry_pct_critical: "95" }, enable_acme_issuance: {},
  enable_auto_tidy: { interval_duration_critical: "7d", interval_duration_warning: "2d", pause_duration_critical: "1s", pause_duration_warning: "200ms" }, hardware_backed_root: { enabled: false }, role_allows_glob_wildcards: {}, role_allows_localhost: {},
  role_no_store_false: { allowed_roles: [] }, role_use_csr_values: { allowed_roles: [] }, root_issued_leaves: { certs_to_fetch: 100 }, tidy_last_run: { last_run_critical: "7d", last_run_warning: "2d" }, too_many_certs: { count_critical: 250000, count_warning: 50000 },
};
const LARGEST: Readonly<Record<string, number>> = { certs_to_fetch: 100_000 };

/** The settings of one check. */
class Settings {
  readonly #name: string;
  readonly #values: Fields;
  constructor(name: string, values: Fields) {
    [this.#name, this.#values] = [name, values];
  }

  /** Milliseconds. */
  async time(field: string): Promise<number> {
    const value = this.#values[field];
    const ns = typeof value === "number" ? BigInt(Math.trunc(value)) * 1_000_000_000n : typeof value === "string" ? readDuration(value) : "";
    if (typeof ns === "string") throw new Fail(`Failed to build health check configuration: error saving merged config for ${this.#name}: failed to parse parameter (${field}=${toText(value)}): could not parse duration from input`, 1);
    return Number(ns / 1_000_000n);
  }

  count(field: string): number {
    const value = Number(this.#values[field]);
    const largest = LARGEST[field] ?? Number.MAX_SAFE_INTEGER;
    if (Number.isInteger(value) && value >= 1 && value <= largest) return value;
    throw new Fail(`Failed to build health check configuration: error saving merged config for ${this.#name}: error parsing ${this.#name}.${field}: error parsing int value; out of range [1 to ${largest}]: ${toText(this.#values[field])}`, 1);
  }

  names(field: string): string[] {
    const value = this.#values[field];
    return Array.isArray(value) ? value.map(toText) : typeof value === "string" ? value.split(",") : [];
  }
}

const NO_ISSUERS = new Fail("Failed to run health check: failed to fetch resources ca_validity_period: this mount lacks any configured issuers, limiting health check usefulness", 1);

/** Something read from the server. */
interface Answer {
  readonly data: Fields | undefined;
  readonly denied: boolean;
}

interface Issuer {
  readonly id: string;
  readonly certificate: ParsedCertificate;
  readonly root: boolean;
}

/** Reads what the checks need, everything at most once. */
class Mount {
  readonly path: string;
  readonly #client: CliClient;
  readonly #known = new Map<string, Promise<Answer>>();
  constructor(client: CliClient, path: string) {
    [this.#client, this.path] = [client, path];
  }

  read(path: string, list = false): Promise<Answer> {
    const known = this.#known.get(path);
    if (known) return known;
    const reading = this.#read(path, list);
    this.#known.set(path, reading);
    return reading;
  }

  async #read(path: string, list: boolean): Promise<Answer> {
    try {
      const secret = await (list ? this.#client.list(path) : this.#client.read(path));
      return { data: secret?.data ?? undefined, denied: false };
    } catch (error) {
      // An issuer without a key has no CRL, which the server tells with status 500.
      if (!(error instanceof ApiError) || (error.status >= 500 && !path.includes("/crl"))) throw error;
      return { data: undefined, denied: error.status === 403 };
    }
  }

  async names(what: string): Promise<{ names: string[]; denied: boolean }> {
    const { data, denied } = await this.read(`${this.path}/${what}`, true);
    return { names: ((data?.["keys"] ?? []) as unknown[]).map(toText), denied };
  }

  async issuers(): Promise<Issuer[]> {
    let ids: string[];
    try {
      const secret = await this.#client.json("GET", `${this.path}/issuers`, { query: { list: "true" } });
      ids = ((secret?.data?.["keys"] ?? []) as unknown[]).map(toText);
    } catch (error) {
      if (error instanceof ApiError && error.status === 404 && error.errors.length === 0) throw NO_ISSUERS;
      throw new Fail(`Failed to run health check: failed to fetch resources ca_validity_period: Error making API request: was a bad mount given?\n\nOperation: list\nPath: /${this.path}/issuers\nOriginal Error:\n${reason(error)}`, 1);
    }
    if (ids.length === 0) throw NO_ISSUERS;
    const { parsePem } = await import("../../crypto/asn1.ts");
    const { parseCertificate } = await import("../../crypto/x509.ts");
    const issuers: Issuer[] = [];
    for (const id of ids.sort()) {
      const { data } = await this.read(`${this.path}/issuer/${id}/json`);
      const [block] = parsePem(toText(data?.["certificate"] ?? ""));
      if (!block) continue;
      const certificate = parseCertificate(block.der);
      issuers.push({ id, certificate, root: certificate.issuerDer.equals(certificate.subjectDer) });
    }
    return issuers;
  }
}

interface Look {
  readonly mount: Mount;
  readonly settings: Settings;
  readonly issuers: readonly Issuer[];
}

type Check = (look: Look) => Promise<Finding[]>;

const day = (date: Date): string => date.toISOString().slice(0, 10);
const denied = (endpoint: string, what: string): Finding[] => [{ level: "insufficient_permissions", endpoint, message: `This token may not read ${what}, so this check cannot tell anything.` }];

/** Compares a number with the limits of a check. */
function rank(value: number, limits: { readonly warning: number; readonly critical: number; readonly informational?: number }): Level {
  if (value >= limits.critical) return "critical";
  if (value >= limits.warning) return "warning";
  return limits.informational !== undefined && value >= limits.informational ? "informational" : "ok";
}

const caValidity: Check = async ({ mount, settings, issuers }) => {
  const findings: Finding[] = [];
  const limits = async (kind: string): Promise<[Level, number][]> => [["critical", await settings.time(`${kind}_expiry_critical`)], ["warning", await settings.time(`${kind}_expiry_warning`)], ["informational", await settings.time(`${kind}_expiry_informational`)]];
  const [root, intermediate] = [await limits("root"), await limits("intermediate")];
  for (const { id, certificate, root: isRoot } of issuers) {
    const left = certificate.notAfter.getTime() - Date.now();
    const found = (isRoot ? root : intermediate).find(([, limit]) => left < limit);
    const endpoint = `/${mount.path}/issuer/${id}`;
    if (!found) findings.push({ level: "ok", endpoint, message: `Issuer's validity (${day(certificate.notAfter)}) is OK` });
    else findings.push({ level: found[0], endpoint, message: left < 0 ? `This issuer has expired at ${day(certificate.notAfter)}.` : `This issuer is valid until ${day(certificate.notAfter)}, less than the ${Math.round(found[1] / 86_400_000)} days that should be left. Replace it by one with a new key.` });
  }
  return findings;
};

async function readCrl(pem: string): Promise<{ from: Date; until: Date }> {
  const { children, inside, parseDer, parsePem, readTime, TAG } = await import("../../crypto/asn1.ts");
  const [block] = parsePem(pem);
  if (!block) throw new Error("no CRL found");
  const [body] = inside(parseDer(block.der), TAG.sequence);
  const times = children(body!).filter((node) => node.tag === TAG.utcTime || node.tag === TAG.generalizedTime);
  return { from: readTime(times[0]!), until: readTime(times[1] ?? times[0]!) };
}

const crlValidity: Check = async ({ mount, settings, issuers }) => {
  const config = await mount.read(`${mount.path}/config/crl`);
  const findings: Finding[] = config.denied ? [{ level: "insufficient_permissions", endpoint: `/${mount.path}/config/crl`, message: "This token may not read the settings for CRLs, so this check does not know whether they are turned off." }] : [];
  for (const [kind, title, field] of [["crl", "CRL's", "crl_expiry_pct_critical"], ["crl/delta", "Delta CRL's", "delta_crl_expiry_pct_critical"]] as const) {
    const limit = settings.count(field);
    for (const { id } of issuers) {
      const endpoint = `/${mount.path}/issuer/${id}/${kind}`;
      const pem = toText((await mount.read(endpoint.slice(1))).data?.["crl"] ?? "");
      if (pem === "") continue;
      const { from, until } = await readCrl(pem);
      const used = (100 * (Date.now() - from.getTime())) / Math.max(1, until.getTime() - from.getTime());
      if (used < limit) findings.push({ level: "ok", endpoint, message: `${title} validity (${day(from)} to ${day(until)}) is OK.` });
      else findings.push({ level: config.data?.["disable"] === true ? "informational" : "critical", endpoint, message: `${title} validity ends at ${until.toISOString()}. ${Math.round(used)} percent of the time is over, more than ${limit} percent. Turn auto_rebuild on or rotate it.` });
    }
  }
  return findings;
};

const hardwareRoot: Check = async ({ mount, issuers }) => {
  const findings: Finding[] = [];
  for (const { id } of issuers.filter((issuer) => issuer.root)) {
    const endpoint = `/${mount.path}/issuer/${id}`;
    const issuer = await mount.read(endpoint.slice(1));
    if (issuer.denied) findings.push(...denied(endpoint, "this issuer"));
    const keyId = toText(issuer.data?.["key_id"] ?? "");
    if (keyId === "") continue;
    const key = await mount.read(`${mount.path}/key/${keyId}`);
    if (key.denied) findings.push(...denied(`/${mount.path}/key/${keyId}`, "this key"));
    else if (key.data?.["managed_key_id"]) findings.push({ level: "ok", endpoint, message: "The key of this root is in another system." });
    else findings.push({ level: "informational", endpoint, message: "The key of this root is kept by the server. A key in a hardware module is safer for a root that lives long." });
  }
  return findings;
};

const rootLeaves: Check = async ({ mount, settings, issuers }) => {
  const endpoint = `/${mount.path}/certs`;
  const { names, denied: refused } = await mount.names("certs");
  if (refused) return denied(endpoint, "the list of certificates");
  const roots = issuers.filter((issuer) => issuer.root);
  if (roots.length === 0) return [{ level: "not_applicable", endpoint, message: "This mount has no root." }];
  const { parsePem } = await import("../../crypto/asn1.ts");
  const { isCa, isSignedBy, parseCertificate } = await import("../../crypto/x509.ts");
  const found = new Map<string, string>();
  for (const serial of names.slice(0, settings.count("certs_to_fetch"))) {
    const [block] = parsePem(toText((await mount.read(`${mount.path}/cert/${serial}`)).data?.["certificate"] ?? ""));
    if (!block) continue;
    const certificate = parseCertificate(block.der);
    if (isCa(certificate)) continue;
    for (const { id, certificate: root } of roots) if (!found.has(id) && isSignedBy(certificate, root)) found.set(id, serial);
  }
  if (found.size === 0) return [{ level: "ok", endpoint, message: "The roots of this mount have signed no certificates of servers or users directly." }];
  return [...found].map(([id, serial]) => ({ level: "warning", endpoint: `/${mount.path}/issuer/${id}`, message: `This root has signed certificates of servers or users directly, such as ${serial}. That makes it hard to replace. Use an authority below it.` }));
};

/** A check that looks at every role. */
function roleCheck(good: string, judge: (role: Fields, look: Look, name: string) => Promise<Omit<Finding, "endpoint"> | undefined>): Check {
  return async (look) => {
    const { mount } = look;
    const { names, denied: refused } = await mount.names("roles");
    if (refused) return denied(`/${mount.path}/roles`, "the list of roles");
    const findings: Finding[] = [];
    for (const name of names) {
      const endpoint = `/${mount.path}/roles/${name}`;
      const role = await mount.read(endpoint.slice(1));
      if (role.denied) findings.push(...denied(endpoint, "this role"));
      const found = role.data && (await judge(role.data, look, name));
      if (found) findings.push({ ...found, endpoint });
    }
    return findings.length === 0 && names.length > 0 ? [{ level: "ok", endpoint: `/${mount.path}/roles`, message: good }] : findings;
  };
}

const domains = (role: Fields): unknown[] => (Array.isArray(role["allowed_domains"]) ? role["allowed_domains"] : []);

const localhost = roleCheck("No role allows localhost by accident.", async (role) =>
  role["allow_localhost"] === true && domains(role).length > 0 ? { level: "warning", message: `This role is for ${toText(domains(role))} and allows localhost too. Set allow_localhost=false if that is not wanted.` } : undefined);

const globs = roleCheck("No role allows patterns together with wildcard certificates.", async (role) =>
  role["allow_glob_domains"] === true && role["allow_wildcard_certificates"] === true && domains(role).some((domain) => toText(domain).includes("*"))
    ? { level: "warning", message: `This role allows patterns (${toText(domains(role))}) and wildcard certificates together. A pattern can stand for wildcards of deeper domains. Allow one of the two, or use two roles.` } : undefined);

const noStore = roleCheck("All roles keep only the certificates they have to.", async (role, { mount, settings }, name) => {
  if (role["no_store"] === true || settings.names("allowed_roles").includes(name)) return undefined;
  const rebuild = (await mount.read(`${mount.path}/config/crl`)).data?.["auto_rebuild"] === true;
  return rebuild
    ? { level: "informational", message: "This role keeps every certificate (no_store=false). Many of them fill the storage. Use short lifetimes." }
    : { level: "warning", message: "This role keeps every certificate (no_store=false), and each one that is revoked makes a new CRL. Turn auto_rebuild on for CRLs and use short lifetimes." };
});

const csrValues = roleCheck("No role takes all values from the request.", async (role, { settings }, name) =>
  role["use_csr_values"] === true && !settings.names("allowed_roles").includes(name) ? { level: "warning", message: "This role takes all values from the request and does not check them." } : undefined);

const REQUEST_FIELDS = [
  "csr", "certificate", "issuer_ref", "common_name", "alt_names", "other_sans", "ip_sans", "uri_sans", "user_ids", "ttl", "not_after", "serial_number", "key_type", "private_key_format", "managed_key_name", "managed_key_id", "ou", "organization", "country", "locality",
  "province", "street_address", "postal_code", "permitted_dns_domains", "policy_identifiers", "ext_key_usage_oids",
];
const ANSWER_FIELDS = ["certificate", "issuing_ca", "serial_number", "error", "ca_chain"];

async function tuning(mount: Mount): Promise<Answer & { endpoint: string }> {
  const endpoint = `/sys/mounts/${mount.path}/tune`;
  return { ...(await mount.read(endpoint.slice(1))), endpoint };
}

const auditVisibility: Check = async ({ mount, settings }) => {
  const { data, denied: refused, endpoint } = await tuning(mount);
  if (refused) return denied(endpoint, "the settings of this mount");
  const ignored = new Set(settings.names("ignored_parameters"));
  const findings: Finding[] = [];
  for (const [setting, fields] of [["audit_non_hmac_request_keys", REQUEST_FIELDS], ["audit_non_hmac_response_keys", ANSWER_FIELDS]] as const) {
    const shown = new Set(((data?.[setting] ?? []) as unknown[]).map(toText));
    for (const field of fields) if (!shown.has(field) && !ignored.has(field)) findings.push({ level: "informational", endpoint, message: `The audit log hides ${field}, which is no secret. Add it to ${setting} to see it there.` });
  }
  return findings.length > 0 ? findings : [{ level: "ok", endpoint, message: "The audit log shows all fields that are no secrets." }];
};

const listed = (data: Fields | undefined, name: string): Set<string> => new Set(((data?.[name] ?? []) as unknown[]).flatMap((header) => toText(header).split(",")).map((header) => header.trim().toLowerCase()));

const modifiedSince: Check = async ({ mount }) => {
  const { data, denied: refused, endpoint } = await tuning(mount);
  if (refused) return denied(endpoint, "the settings of this mount");
  if (listed(data, "passthrough_request_headers").has("if-modified-since") && listed(data, "allowed_response_headers").has("last-modified")) return [{ level: "ok", endpoint, message: "Clients can ask whether a CRL has changed." }];
  return [{ level: "informational", endpoint, message: "Allow the request header If-Modified-Since and the response header Last-Modified, so that clients load CRLs only when they have changed." }];
};

const autoTidy: Check = async ({ mount, settings }) => {
  const endpoint = `/${mount.path}/config/auto-tidy`;
  const { data, denied: refused } = await mount.read(endpoint.slice(1));
  if (refused) return denied(endpoint, "the settings for auto-tidy");
  if (data?.["enabled"] !== true) return [{ level: "informational", endpoint, message: "Auto-tidy is off. Turn it on, so that old certificates are removed from time to time." }];
  const findings: Finding[] = [];
  for (const field of ["interval_duration", "pause_duration"]) {
    const value = data[field];
    const ns = readDuration(toText(value));
    const ms = typeof ns === "string" ? 0 : Number(ns / 1_000_000n);
    const level = rank(ms, { warning: await settings.time(`${field}_warning`), critical: await settings.time(`${field}_critical`) });
    if (level !== "ok") findings.push({ level, endpoint, message: `The value ${toText(value)} of ${field} is long. Tidying happens too seldom or takes too long.` });
  }
  return findings.length > 0 ? findings : [{ level: "ok", endpoint, message: "Auto-tidy is on." }];
};

const lastTidy: Check = async ({ mount, settings }) => {
  const endpoint = `/${mount.path}/tidy-status`;
  const { data, denied: refused } = await mount.read(endpoint.slice(1));
  if (refused) return denied(endpoint, "the state of tidying");
  const [warning, critical] = [await settings.time("last_run_warning"), await settings.time("last_run_critical")];
  if (toText(data?.["state"]) === "Running") return [{ level: "ok", endpoint, message: "Tidying goes on right now." }];
  const finished = Date.parse(toText(data?.["time_finished"] ?? ""));
  if (Number.isNaN(finished)) return [{ level: "critical", endpoint, message: "This mount was never tidied. Old certificates make it slow. Turn auto-tidy on." }];
  const level = rank(Date.now() - finished, { warning, critical });
  return [{ level, endpoint, message: level === "ok" ? "This mount was tidied not long ago." : `This mount was last tidied at ${day(new Date(finished))}. Check the settings of auto-tidy.` }];
};

const manyCerts: Check = async ({ mount, settings }) => {
  const endpoint = `/${mount.path}/certs`;
  const { names, denied: refused } = await mount.names("certs");
  if (refused) return denied(endpoint, "the list of certificates");
  const level = rank(names.length, { warning: settings.count("count_warning"), critical: settings.count("count_critical") });
  return [{ level, endpoint, message: level === "ok" ? "This mount has an OK number of stored certificates." : `This mount keeps ${names.length} certificates. That makes it slow. Tidy it, and use no_store=true for roles with short lifetimes.` }];
};

const acme: Check = async ({ mount, issuers }) => {
  const endpoint = `/${mount.path}/config/acme`;
  const config = await mount.read(endpoint.slice(1));
  const cluster = await mount.read(`${mount.path}/config/cluster`);
  if (config.denied) return denied(endpoint, "the settings for ACME");
  if (config.data?.["enabled"] !== true) {
    if (issuers.every((issuer) => issuer.root)) return [{ level: "not_applicable", endpoint, message: "This mount has only roots, which need no ACME." }];
    return [{ level: "informational", endpoint, message: "ACME is off. With ACME servers can renew their certificates on their own." }];
  }
  const path = toText(cluster.data?.["path"] ?? "");
  const where = `/${mount.path}/config/cluster`;
  if (path === "") return [{ level: "warning", endpoint: where, message: "ACME is on, but needs the setting path here to work." }];
  try {
    const answer = await fetch(`${path}/acme/directory`, { signal: AbortSignal.timeout(5000) });
    await answer.body?.cancel();
    if (answer.status !== 200) return [{ level: "warning", endpoint: where, message: `ACME is on, but ${path}/acme/directory answers with status ${answer.status}.` }];
  } catch (error) {
    return [{ level: "warning", endpoint: where, message: `ACME is on, but ${path}/acme/directory cannot be reached: ${reason((error as Error).cause ?? error)}` }];
  }
  return [{ level: "ok", endpoint, message: "ACME is on and works." }];
};

const acmeHeaders: Check = async ({ mount }) => {
  const endpoint = `/${mount.path}/config/acme`;
  const config = await mount.read(endpoint.slice(1));
  if (config.denied) return denied(endpoint, "the settings for ACME");
  if (config.data?.["enabled"] !== true) return [{ level: "not_applicable", endpoint, message: "ACME is off and needs no headers." }];
  const tune = await tuning(mount);
  if (tune.denied) return denied(tune.endpoint, "the settings of this mount");
  const allowed = listed(tune.data, "allowed_response_headers");
  const missing = ["Replay-Nonce", "Link", "Location"].filter((header) => !allowed.has(header.toLowerCase()));
  if (missing.length > 0) return [{ level: "warning", endpoint: tune.endpoint, message: `ACME needs the response headers ${missing.join(", ")}. Add them to allowed_response_headers.` }];
  return [{ level: "ok", endpoint: tune.endpoint, message: "All headers for ACME are allowed." }];
};

const CHECKS: readonly (readonly [string, Check])[] = [
  ["ca_validity_period", caValidity], ["crl_validity_period", crlValidity], ["hardware_backed_root", hardwareRoot], ["root_issued_leaves", rootLeaves], ["role_allows_localhost", localhost], ["role_allows_glob_wildcards", globs], ["role_no_store_false", noStore],
  ["role_use_csr_values", csrValues], ["audit_visibility", auditVisibility], ["allow_if_modified_since", modifiedSince], ["enable_auto_tidy", autoTidy], ["tidy_last_run", lastTidy], ["too_many_certs", manyCerts], ["enable_acme_issuance", acme],
  ["allow_acme_headers", acmeHeaders],
];

async function readConfig(path: string): Promise<Record<string, Fields>> {
  if (path === "") return {};
  const text = await readFile(path, "utf8").catch((error: unknown) => {
    throw new Fail(`Failed to read configuration file ${path}: ${fileProblem("open", path, error)}`, 1);
  });
  try {
    const value: unknown = JSON.parse(text);
    if (!isObject(value)) throw new Error("the file has to hold an object");
    return value as Record<string, Fields>;
  } catch (error) {
    throw new Fail(`Failed to parse configuration file ${path}: ${error instanceof SyntaxError ? jsonProblem(text) : reason(error)}`, 1);
  }
}

const LIMITS: Record<string, number> = { default: 2, informational: 2, warning: 3, critical: 4, permission: 5 };

function shown(findings: readonly Finding[]): Ordered[] {
  return findings.map(({ level, endpoint, message }) => ordered({ status_code: LEVELS.indexOf(level), status: level, endpoint, message }));
}

export const healthCheck: Command = {
  synopsis: "Check a mount for problems", usage: "[options] MOUNT",
  about: "Looks at a mount of the pki engine and tells what is wrong or could be better. Not every advice fits every mount.\n\n    $ {vault} pki health-check pki/\n\nA file with settings can turn checks off and change their limits. -list shows all of them:\n\n    $ {vault} pki health-check -health-config=checks.json pki/\n\nExit codes:\n\n  0  all is well\n  1  wrong use of the command\n  2  there is advice\n  3  there are warnings\n  4  something is critical\n  5  the server does not fit this command\n  6  the token may not see all that is needed",
  flags: [outputFlags(FORMAT_FLAG), commandFlags(
    flag("default-disabled", "bool", "Run only the checks that the file turns on."), flag("health-config", "string", "JSON file with settings for the checks."), flag("list", "bool", "Show all checks with their settings and run none."),
    flag("return-indicator", "string", "The least level that gives an exit code other than 0: informational, warning, critical or permission.", { initial: "default" }),
  )],
  async run(context) {
    const { args, flags } = context;
    if (args.length === 0 && !flags.bool("list")) throw new Fail("Not enough arguments (expected mount path, got nothing)", 1);
    if (args.length > 1) throw new Fail(`Too many arguments (expected only mount path, got ${args.length} arguments)`, 1);
    if (flags.bool("list")) {
      if (context.format === "yaml") throw new Fail("YAML output format is not supported by the --list command", 1);
      if (context.format === "json") return printStructured(context, DEFAULTS);
      return context.print(`Default health check config:\n${toJson(DEFAULTS, true)}`);
    }
    const limit = LIMITS[flags.string("return-indicator")];
    if (limit === undefined) throw new Fail(`Invalid flag -return-indicator=${flags.string("return-indicator")}; known options are default, informational, warning, critical, and permission`, 1);
    const config = await readConfig(flags.string("health-config"));
    const results = await runChecks(context, args[0]!.replace(/^\/+|\/+$/g, ""), config);
    await printResults(context, results);
    const worst = Math.max(0, ...[...results.values()].flat().map((finding) => LEVELS.indexOf(finding.level)));
    return worst >= limit ? worst : 0;
  },
};

async function runChecks(context: Context, path: string, config: Record<string, Fields>): Promise<Map<string, Finding[]>> {
  const results = new Map<string, Finding[]>();
  const wanted = CHECKS.filter(([name]) => (config[name]?.["enabled"] ?? (DEFAULTS[name]!["enabled"] !== false && !context.flags.bool("default-disabled"))) === true);
  if (wanted.length === 0) return results;
  const all = wanted.map(([name, check]) => ({ name, check, settings: new Settings(name, { ...DEFAULTS[name], ...config[name] }) }));
  // Wrong settings are told before anything is asked.
  for (const { name, settings } of all) {
    for (const field of Object.keys(DEFAULTS[name]!)) {
      if (/^count|certs_to|_pct_/.test(field)) settings.count(field);
      else if (/duration|expiry|last_run/.test(field)) await settings.time(field);
    }
  }
  const mount = new Mount(await context.client(), path);
  const issuers = await mount.issuers();
  for (const { name, check, settings } of all) results.set(name, await context.attempt(`Failed to run health check ${name}`, check({ mount, settings, issuers }), 1));
  return results;
}

async function printResults(context: Context, results: ReadonlyMap<string, readonly Finding[]>): Promise<void> {
  if (context.format !== "table") {
    await printStructured(context, Object.fromEntries([...results].map(([name, findings]) => [name, shown(findings)])));
    if (context.format === "yaml") context.print("");
    return;
  }
  for (const [name, findings] of results) context.print(`${name}\n${"-".repeat(name.length)}\n${headed(["status", "endpoint", "message"], findings.map(({ level, endpoint, message }) => [level, endpoint, message]))}\n\n`);
}
