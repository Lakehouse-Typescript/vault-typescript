import { STATUS_CODES } from "node:http";
import { parsePem } from "../../crypto/asn1.ts";
import { FieldData } from "../../logical/framework.ts";
import { errorMessage } from "../../util/errors.ts";
import { httpCall, type HttpCall } from "../../util/http-client.ts";
import { quote } from "../../util/quote.ts";

/** Whether a field came along, even as null, which takes back what was set before. */
export const sent = (data: FieldData, name: string): boolean => data.has(name) || data.raw[name] === null;

/** What null stands for in the token settings of a role. Null does not change the durations, so they are not here. */
const CLEARED: Readonly<Record<string, unknown>> = { token_policies: [], policies: [], token_bound_cidrs: [], bound_cidrs: [], token_num_uses: 0, num_uses: 0, token_no_default_policy: false, token_type: "" };

/** The fields of a request in which null takes back a token setting. */
export function tokenSettings(data: FieldData): FieldData {
  const cleared = Object.entries(CLEARED).filter(([name]) => data.raw[name] === null);
  return cleared.length === 0 ? data : new FieldData({ ...data.raw, ...Object.fromEntries(cleared) }, data.specs);
}

/** An answer of another service with its body as text. */
export interface RemoteAnswer {
  readonly status: number;
  /** Such as "404 Not Found". */
  readonly statusText: string;
  readonly contentType: string;
  readonly text: string;
}

/** The service could not be reached or did not answer in time. */
export class RemoteError extends Error {
  override readonly name = "RemoteError";
}

const CODES: Record<string, string> = { ECONNREFUSED: "connection refused", EHOSTUNREACH: "no route to host", ENETUNREACH: "network is unreachable", ETIMEDOUT: "connection timed out" };

/** Words for a failed call that clients know from other implementations. */
function describe(url: URL, error: unknown): string {
  const { code, address, port } = error as { code?: string; address?: string; port?: number };
  if (code && CODES[code] && address) return `dial tcp ${address.includes(":") ? `[${address}]` : address}:${port}: connect: ${CODES[code]}`;
  if (code === "ENOTFOUND" || code === "EAI_AGAIN") return `dial tcp: lookup ${url.hostname}: no such host`;
  if (code === "ECONNRESET" || code === "HPE_INVALID_EOF_STATE") return "EOF";
  return errorMessage(error);
}

const schemeOf = (url: string): string => /^([a-z][a-z\d+.-]*):/i.exec(url)?.[1]?.toLowerCase() ?? "";

/** Why an address makes no sense whatever it is used for. */
export function addressProblem(url: string): string | undefined {
  if (/[\x00-\x1f\x7f]/.test(url)) return "net/url: invalid control character in URL";
  if (url.startsWith(":")) return "missing protocol scheme";
  const host = /^[a-z][a-z\d+.-]*:\/\/(?:[^/?#@]*@)?([^/?#]*)/i.exec(url)?.[1] ?? "";
  const odd = /[ "<>\\^`{|}]/.exec(host);
  if (odd) return `invalid character ${quote(odd[0])} in host name`;
  return schemeOf(url) === "" && /^[^/?#]*:/.test(url) ? "first path segment in URL cannot contain colon" : undefined;
}

/** Calls another service on behalf of a login. Every call ends after a while, whatever the other side does. */
export async function callRemote(url: string, call: HttpCall = {}): Promise<RemoteAnswer> {
  const { status, headers, body } = await callForBytes(url, { maxBytes: 1024 * 1024, ...call });
  return { status, statusText: `${status} ${STATUS_CODES[status] ?? ""}`.trim(), contentType: String(headers["content-type"] ?? ""), text: body.toString() };
}

/** The same for an answer that is not text. */
export async function callForBytes(url: string, call: HttpCall): ReturnType<typeof httpCall> {
  const fail = (why: string): RemoteError => {
    const method = call.method ?? "GET";
    return new RemoteError(`${method[0]}${method.slice(1).toLowerCase()} ${quote(url.replace(/^(https?:)\/*$/i, "$1").replace(/[^\x21-\x7e]/gu, encodeURIComponent))}: ${why}`);
  };
  const scheme = schemeOf(url);
  if (scheme !== "http" && scheme !== "https") throw fail(`unsupported protocol scheme ${quote(scheme)}`);
  if (!URL.canParse(url)) throw fail(/^https?:\/*$/i.test(url) ? "http: no Host in request URL" : "invalid URL");
  const target = new URL(url);
  try {
    return await httpCall(url, { timeoutMs: 30_000, redirects: 5, ...call });
  } catch (error) {
    throw fail(describe(target, error));
  }
}

/** Parts of a PEM text that are certificates. */
export function certificatesOf(pem: string): number {
  try {
    return parsePem(pem).filter((block) => block.label === "CERTIFICATE").length;
  } catch {
    return 0;
  }
}
