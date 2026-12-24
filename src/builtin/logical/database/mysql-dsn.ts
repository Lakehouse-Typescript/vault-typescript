import { X509Certificate } from "node:crypto";
import { isIP } from "node:net";
import type { ConnectionOptions } from "node:tls";
import { readUnits } from "../../../util/duration.ts";
import { checkCertificates, checkPair } from "./postgres-dsn.ts";
import { fill } from "./statements.ts";
import type { Address } from "./stream.ts";
import { quote } from "../../../util/quote.ts";

/** A data source name in the form `user:password@tcp(host:3306)/database?param=value`. */
export interface MysqlTarget {
  readonly user: string;
  readonly password: string;
  readonly address: Address | { readonly path: string };
  readonly database: string;
  readonly tls: ConnectionOptions | undefined;
  /** Goes on without TLS when the server has none. */
  readonly tlsOptional: boolean;
  readonly connectTimeout: number;
  readonly answerTimeout: number;
  readonly allowCleartext: boolean;
  readonly allowNative: boolean;
  /** Statements for a new session, from parameters that are system variables. */
  readonly session: readonly string[];
}

export interface MysqlTls {
  readonly ca: string;
  readonly certificateKey: string;
  readonly serverName: string;
  readonly skipVerify: boolean;
}

const CONNECT_TIMEOUT = 15_000;
const ANSWER_TIMEOUT = 60_000;

/** Parameters of the driver that change nothing here, because rows are never handed on. */
const NO_EFFECT = new Set([
  "charset", "collation", "clientFoundRows", "columnsWithAlias", "interpolateParams", "loc", "maxAllowedPacket", "multiStatements", "parseTime", "timeTruncate", "rejectReadOnly", "serverPubKey",
  "allowAllFiles", "allowFallbackToPlaintext", "allowOldPasswords", "checkConnLiveness", "connectionAttributes", "compress", "writeTimeout",
]);

const invalid = (why: string): Error => new Error(`unable to parse connectionURL: ${why}`);

/** The placeholders are filled in after the text was taken apart, so any character may stand in a password. */
export function parseMysqlDsn(text: string, credentials: { username: string; password: string }, files: MysqlTls): MysqlTarget {
  const slash = text.lastIndexOf("/");
  if (slash < 0) throw invalid("invalid DSN: missing the slash separating the database name");
  const left = text.slice(0, slash);
  const at = left.lastIndexOf("@");
  const info = at < 0 ? "" : left.slice(0, at);
  const colon = info.indexOf(":");
  const values = { username: credentials.username, password: credentials.password };
  const place = left.slice(at + 1);
  const question = text.indexOf("?", slash);
  const network = /^([^(]*)(?:\((.*)\))?$/.exec(place);
  if (!network) throw invalid("invalid DSN: network address not terminated (missing closing brace)");
  if (network[2] === undefined && network[1]!.includes("(")) throw invalid("invalid DSN: did you forget to escape a param value?");
  const address = addressOf(network[1] || "tcp", fill(network[2] ?? "", values));
  const params = new Map((question < 0 ? "" : text.slice(question + 1)).split("&").filter((part) => part.includes("=")).map((part) => [part.slice(0, part.indexOf("=")), decode(part.slice(part.indexOf("=") + 1))]));
  const host = "host" in address ? address.host : "";
  const tls = tlsOf(params.get("tls"), files, host);
  return {
    user: fill(colon < 0 ? info : info.slice(0, colon), values), password: fill(colon < 0 ? "" : info.slice(colon + 1), values),
    address, database: decode(text.slice(slash + 1, question < 0 ? undefined : question)), tls: tls.options, tlsOptional: tls.optional,
    connectTimeout: timeout(params.get("timeout"), CONNECT_TIMEOUT), answerTimeout: timeout(params.get("readTimeout"), ANSWER_TIMEOUT),
    allowCleartext: params.get("allowCleartextPasswords") === "true", allowNative: params.get("allowNativePasswords") !== "false",
    session: [...params].filter(([name]) => !DRIVER_PARAMS.has(name) && !NO_EFFECT.has(name)).map(([name, value]) => {
      if (!/^[\w.@]+$/.test(name)) throw invalid("invalid DSN: bad parameter name");
      return `SET ${name} = ${value}`;
    }),
  };
}

const DRIVER_PARAMS = new Set(["tls", "timeout", "readTimeout", "allowCleartextPasswords", "allowNativePasswords"]);

function decode(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch {
    throw invalid("invalid URL escape");
  }
}

function timeout(text: string | undefined, standard: number): number {
  if (!text) return standard;
  const ns = readUnits(text);
  if (typeof ns === "string") throw invalid(ns);
  if (ns < 0n) throw invalid(`time: invalid duration ${quote(text)}`);
  return ns === 0n ? standard : Math.max(1, Number(ns / 1_000_000n));
}

function addressOf(network: string, text: string): Address | { path: string } {
  if (network === "unix") return { path: text || "/tmp/mysql.sock" };
  if (!/^tcp[46]?$/.test(network)) {
    if (text === "") throw invalid(`default addr for network '${network}' unknown`);
    throw invalid(`the network '${network}' is not supported`);
  }
  if (text === "") return { host: "127.0.0.1", port: 3306 };
  const match = /^(?:\[([^\]]+)\]|([^:]*))(?::(\d{1,5}))?$/.exec(text);
  const host = match?.[1] ?? match?.[2] ?? (isIP(text) === 6 ? text : undefined);
  const port = Number(match?.[3] ?? 3306);
  if (host === undefined || port < 1 || port > 65_535) throw invalid(`invalid address ${quote(text)}`);
  return { host: host || "127.0.0.1", port };
}

function tlsOf(mode: string | undefined, files: MysqlTls, host: string): { options: ConnectionOptions | undefined; optional: boolean } {
  const own = files.ca !== "" || files.certificateKey !== "" || files.serverName !== "" || files.skipVerify;
  const name = files.serverName || host;
  const server: ConnectionOptions = isIP(name) || name === "" ? { host: name } : { servername: name };
  if (own) {
    const pair = files.certificateKey ? { cert: files.certificateKey, key: files.certificateKey } : {};
    return { options: { ...server, ...(files.ca ? { ca: files.ca } : {}), ...pair, rejectUnauthorized: !files.skipVerify }, optional: false };
  }
  switch (mode?.toLowerCase()) {
    case undefined: case "": case "0": case "false": return { options: undefined, optional: false };
    case "1": case "true": return { options: { ...server, rejectUnauthorized: true }, optional: false };
    case "skip-verify": return { options: { ...server, rejectUnauthorized: false }, optional: false };
    case "preferred": return { options: { ...server, rejectUnauthorized: false }, optional: true };
    default: throw invalid(`invalid value / unknown config name: ${mode}`);
  }
}

/** Checks the certificates in the settings without connecting. */
export function checkMysqlTls(files: MysqlTls): void {
  try {
    if (files.ca) checkCertificates(files.ca);
  } catch {
    throw new Error("failed to append CA to client options");
  }
  if (files.certificateKey) checkPair(new X509Certificate(files.certificateKey).toString(), files.certificateKey);
}
