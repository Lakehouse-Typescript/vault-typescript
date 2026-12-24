import { readFileSync } from "node:fs";
import { createPrivateKey, X509Certificate } from "node:crypto";
import type { ConnectionOptions } from "node:tls";
import { errorMessage } from "../../../util/errors.ts";
import { readUnits } from "../../../util/duration.ts";
import { fill } from "./statements.ts";
import type { Address } from "./stream.ts";
import { quote } from "../../../util/quote.ts";

/** Where and how to connect, from a URL or a list of `key=value` pairs as libpq knows them. */
export interface PostgresTarget {
  readonly user: string;
  readonly password: string;
  readonly database: string;
  readonly hosts: readonly PostgresHost[];
  /** Ways to talk to a host, tried in order. Undefined is without TLS. */
  readonly tls: readonly (ConnectionOptions | undefined)[];
  readonly sessionAttributes: SessionAttributes;
  readonly connectTimeout: number;
  /** Settings for the session, such as application_name or search_path. */
  readonly options: Readonly<Record<string, string>>;
}

export interface PostgresHost {
  /** As written, for messages. */
  readonly name: string;
  readonly address: Address | { readonly path: string };
}

const SESSION_ATTRIBUTES = ["any", "read-write", "read-only", "primary", "standby", "prefer-standby"] as const;
export type SessionAttributes = (typeof SESSION_ATTRIBUTES)[number];

/** Certificates given in the configuration instead of files. */
export interface TlsFiles {
  readonly ca: string;
  readonly certificate: string;
  readonly privateKey: string;
}

const DEFAULT_CONNECT_TIMEOUT = 15_000;

/** Keys that are about the connection and must not be sent to the server as settings. */
const LOCAL_KEYS = new Set([
  "host", "hostaddr", "port", "user", "password", "dbname", "database", "sslmode", "sslrootcert", "sslcert", "sslkey", "sslpassword", "sslsni", "sslnegotiation", "target_session_attrs", "connect_timeout",
  "krbspn", "krbsrvname", "service", "servicefile", "passfile", "channel_binding", "gssencmode", "sslcompression", "default_query_exec_mode", "statement_cache_capacity", "description_cache_capacity",
  "min_protocol_version", "max_protocol_version", "pool_max_conns", "keepalives", "keepalives_idle", "keepalives_interval", "keepalives_count", "load_balance_hosts", "fallback_application_name",
]);

/**
 * Reads a connection string. The placeholders for the username and the password are filled in after the text was
 * taken apart, so no character in them needs escaping. `raw` puts them in first, for operators who did the
 * escaping themselves.
 */
export function parsePostgresUrl(text: string, credentials: { username: string; password: string }, raw: boolean, files: TlsFiles): PostgresTarget {
  const values = { username: credentials.username, password: credentials.password };
  const source = raw ? fill(text, values) : text;
  const settings = /^postgres(?:ql)?:\/\//.test(source) ? fromUrl(source) : fromPairs(source);
  if (!raw) for (const [key, value] of Object.entries(settings)) settings[key] = fill(value, values);
  const user = settings["user"] ?? "";
  const hosts = hostList(settings);
  const attributes = settings["target_session_attrs"] ?? "any";
  if (!(SESSION_ATTRIBUTES as readonly string[]).includes(attributes)) throw new Error(`cannot parse connection string: unknown target_session_attrs value: ${attributes}`);
  return {
    user, password: settings["password"] ?? "", database: settings["dbname"] || settings["database"] || user, hosts,
    tls: tlsModes(settings, files), sessionAttributes: attributes as SessionAttributes, connectTimeout: connectTimeout(settings["connect_timeout"]),
    options: Object.fromEntries(Object.entries(settings).filter(([key]) => !LOCAL_KEYS.has(key))),
  };
}

function connectTimeout(text: string | undefined): number {
  if (text === undefined || text === "" || text === "0") return DEFAULT_CONNECT_TIMEOUT;
  if (/^\d{1,6}$/.test(text)) return Number(text) * 1000;
  const ns = readUnits(text);
  if (typeof ns === "string" || ns < 0n) throw new Error("cannot parse connection string: invalid connect_timeout");
  return Math.max(1, Number(ns / 1_000_000n));
}

const bad = (why: string): Error => new Error(`cannot parse connection string: ${why}`);

function unescape(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch {
    throw bad("invalid URL escape");
  }
}

function fromUrl(text: string): Record<string, string> {
  const body = text.slice(text.indexOf("://") + 3);
  const settings: Record<string, string> = {};
  const question = body.indexOf("?");
  const main = question < 0 ? body : body.slice(0, question);
  // A password may hold a slash by mistake, so the last "@" before the query ends the user part.
  const at = main.lastIndexOf("@");
  const rest = main.slice(at + 1);
  if (at >= 0) {
    const info = main.slice(0, at);
    const colon = info.indexOf(":");
    settings["user"] = unescape(colon < 0 ? info : info.slice(0, colon));
    if (colon >= 0) settings["password"] = unescape(info.slice(colon + 1));
  }
  const slash = rest.indexOf("/");
  const hosts = slash < 0 ? rest : rest.slice(0, slash);
  if (slash >= 0 && slash + 1 < rest.length) settings["dbname"] = unescape(rest.slice(slash + 1));
  if (hosts !== "") {
    const pairs = hosts.split(",").map((host) => {
      const match = /^(\[[^\]]*\]|[^:]*)(?::(\d*))?$/.exec(host);
      if (!match) throw bad(`invalid host ${quote(host)}`);
      return { host: unescape(match[1]!.replace(/^\[(.*)\]$/, "$1")), port: match[2] ?? "" };
    });
    settings["host"] = pairs.map((pair) => pair.host).join(",");
    settings["port"] = pairs.map((pair) => pair.port || "5432").join(",");
  }
  if (question >= 0) {
    for (const part of body.slice(question + 1).split("&")) {
      if (part === "") continue;
      const equals = part.indexOf("=");
      const key = unescape((equals < 0 ? part : part.slice(0, equals)).replaceAll("+", " "));
      settings[key === "database" ? "dbname" : key] = equals < 0 ? "" : unescape(part.slice(equals + 1).replaceAll("+", " "));
    }
  }
  return settings;
}

/** `host=a port=1 password='with space'`, with a backslash before quotes and backslashes. */
function fromPairs(text: string): Record<string, string> {
  const settings: Record<string, string> = {};
  let at = 0;
  while (at < text.length) {
    const key = /^\s*([^\s=]+)\s*=\s*/.exec(text.slice(at, at + 200));
    if (!key) {
      if (text.slice(at).trim() === "") break;
      throw bad("invalid keyword/value");
    }
    at += key[0].length;
    let value = "";
    const quoted = text[at] === "'";
    if (quoted) at++;
    for (; at < text.length && (quoted ? text[at] !== "'" : !/\s/.test(text[at]!)); at++) {
      if (text[at] === "\\" && at + 1 < text.length) at++;
      value += text[at]!;
    }
    if (quoted) {
      if (text[at] !== "'") throw bad("unterminated quoted string in connection info string");
      at++;
    }
    settings[key[1]!] = value;
  }
  return settings;
}

function hostList(settings: Record<string, string>): PostgresHost[] {
  const names = (settings["host"] || settings["hostaddr"] || "localhost").split(",");
  const ports = (settings["port"] || "5432").split(",");
  if (ports.length !== 1 && ports.length !== names.length) throw bad("the number of ports does not match the number of hosts");
  return names.map((name, i) => {
    const text = (ports[i] ?? ports[0]!) || "5432";
    const port = Number(text);
    if (!/^\d{1,5}$/.test(text) || port < 1 || port > 65_535) throw bad("invalid port");
    if (name.startsWith("/")) return { name: `${name}/.s.PGSQL.${port}`, address: { path: `${name}/.s.PGSQL.${port}` } };
    const host = name || "localhost";
    return { name: host.includes(":") ? `[${host}]:${port}` : `${host}:${port}`, address: { host, port } };
  });
}

function tlsModes(settings: Record<string, string>, files: TlsFiles): (ConnectionOptions | undefined)[] {
  const mode = settings["sslmode"] || "prefer";
  if (!["disable", "allow", "prefer", "require", "verify-ca", "verify-full"].includes(mode)) throw bad("failed to configure TLS: sslmode is invalid");
  if (mode === "disable") return [undefined];
  const options = tlsOptions(settings, files);
  // With an authority at hand, "require" checks the certificate too, as libpq does.
  const verify = mode === "verify-ca" || mode === "verify-full" || (mode === "require" && options.ca !== undefined);
  const secure: ConnectionOptions = {
    ...options, rejectUnauthorized: verify, ...(mode === "verify-full" ? {} : { checkServerIdentity: () => undefined }),
  };
  if (mode === "allow") return [undefined, secure];
  if (mode === "prefer") return [secure, undefined];
  return [secure];
}

function tlsOptions(settings: Record<string, string>, files: TlsFiles): ConnectionOptions {
  const ca = files.ca || fileOf(settings["sslrootcert"], "CA");
  const cert = files.certificate || fileOf(settings["sslcert"], "certificate");
  const key = files.privateKey || fileOf(settings["sslkey"], "private key");
  if ((cert === "") !== (key === "")) throw new Error('both "sslcert" and "sslkey" are required');
  if (ca) checkCertificates(ca);
  if (key) checkPair(cert, key, settings["sslpassword"]);
  return { ...(ca ? { ca } : {}), ...(cert ? { cert, key, ...(settings["sslpassword"] ? { passphrase: settings["sslpassword"] } : {}) } : {}) };
}

function fileOf(path: string | undefined, what: string): string {
  if (!path || path === "system") return "";
  try {
    return readFileSync(path, "utf8");
  } catch (error) {
    throw new Error(`unable to read ${what} file: ${(error as NodeJS.ErrnoException).code ?? "unknown problem"}`);
  }
}

export function checkCertificates(pem: string): void {
  try {
    new X509Certificate(pem);
  } catch {
    throw new Error("unable to add CA to cert pool");
  }
}

export function checkPair(certificate: string, key: string, passphrase?: string): void {
  try {
    const leaf = new X509Certificate(certificate);
    if (!leaf.checkPrivateKey(createPrivateKey(passphrase ? { key, passphrase } : key))) throw new Error("tls: private key does not match public key");
  } catch (error) {
    throw new Error(`unable to load cert: ${errorMessage(error).startsWith("tls:") ? errorMessage(error) : "tls: failed to find any PEM data in certificate or key input"}`);
  }
}
