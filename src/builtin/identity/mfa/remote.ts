import { createHmac } from "node:crypto";
import { setTimeout as sleep } from "node:timers/promises";
import { isObject } from "../../../util/json.ts";
import { safeEqual } from "../../../util/random.ts";
import { callRemote, type RemoteAnswer } from "../../credential/remote.ts";
import { jsonError } from "../../../util/json-problem.ts";
import type { DuoMethod, OktaMethod, PingMethod } from "./space.ts";
import { quote } from "../../../util/quote.ts";

/** Services that ask the user on another device. Each function returns once the user agreed and throws otherwise. */

export interface RemoteLogin {
  /** Name of the user at the service. */
  readonly username: string;
  /** Empty when the user has to answer a push message instead. */
  readonly passcode: string;
  readonly address: string;
}

export interface RemoteOptions {
  readonly call: typeof callRemote;
  /** Milliseconds between two looks at a pending push message. */
  readonly pause: number;
  /** Milliseconds a user has to answer. */
  readonly patience: number;
}

export const REMOTE_DEFAULTS: RemoteOptions = { call: callRemote, pause: 1_000, patience: 90_000 };

function parse(answer: RemoteAnswer): unknown {
  try {
    return JSON.parse(answer.text);
  } catch {
    throw new Error(jsonError(answer.text));
  }
}

const fieldsOf = (value: unknown): Record<string, unknown> => (isObject(value) ? value : {});
const textOf = (value: unknown): string => (typeof value === "string" ? value : "");

// ---- Duo (Auth API, version 2) --------------------------------------------------------------------------------

/** Encodes like RFC 3986 asks for, which the signature depends on. */
const encode = (text: string): string => encodeURIComponent(text).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);

export async function askDuo(method: DuoMethod, login: RemoteLogin, options: RemoteOptions = REMOTE_DEFAULTS): Promise<void> {
  const host = method.apiHostname.toLowerCase();
  const ask = async (verb: "GET" | "POST", path: string, values: Record<string, string> = {}): Promise<Record<string, unknown>> => {
    const query = Object.keys(values).sort().map((name) => `${encode(name)}=${encode(values[name]!)}`).join("&");
    const date = new Date().toUTCString().replace("GMT", "+0000");
    const signature = createHmac("sha1", method.secretKey).update([date, verb, host, path, query].join("\n")).digest("hex");
    const headers = { Date: date, Authorization: `Basic ${Buffer.from(`${method.integrationKey}:${signature}`).toString("base64")}` };
    const answer = await options.call(`https://${method.apiHostname}${path}${verb === "GET" && query ? `?${query}` : ""}`, {
      method: verb, redirects: 0, timeoutMs: options.patience, headers: verb === "POST" ? { ...headers, "Content-Type": "application/x-www-form-urlencoded" } : headers, ...(verb === "POST" ? { body: query } : {}),
    });
    const body = fieldsOf(parse(answer));
    if (body["stat"] !== "OK") throw new Error(`duo: ${textOf(body["message"]) || answer.statusText}${body["message_detail"] ? ` (${textOf(body["message_detail"])})` : ""}`);
    return fieldsOf(body["response"]);
  };

  await ask("GET", "/auth/v2/check");
  const from: Record<string, string> = login.address ? { ipaddr: login.address } : {};
  const known = await ask("POST", "/auth/v2/preauth", { username: login.username, ...from });
  if (known["result"] === "allow") return;
  if (known["result"] !== "auth") throw new Error(`duo: ${textOf(known["status_msg"]) || "user can't log in"}`);

  const factor: Record<string, string> = login.passcode ? { factor: "passcode", passcode: login.passcode } : { factor: "push", device: "auto", async: "1", ...(method.pushInfo ? { pushinfo: method.pushInfo } : {}) };
  let state = await ask("POST", "/auth/v2/auth", { username: login.username, ...from, ...factor });
  const transaction = textOf(state["txid"]);
  const end = Date.now() + options.patience;
  while (state["result"] !== "allow") {
    if (state["result"] === "deny" || login.passcode || !transaction) throw new Error(`duo: ${textOf(state["status_msg"]) || "login was not approved"}`);
    if (Date.now() >= end) throw new Error("duo: nobody answered the push message in time");
    state = await ask("GET", "/auth/v2/auth_status", { txid: transaction });
    if (state["result"] === "waiting") await sleep(options.pause);
  }
}

// ---- Okta -----------------------------------------------------------------------------------------------------

export async function askOkta(method: OktaMethod, login: RemoteLogin, options: RemoteOptions = REMOTE_DEFAULTS): Promise<void> {
  const base = `https://${method.orgName}.${method.baseUrl ?? (method.production ? "okta.com" : "oktapreview.com")}/api/v1/users`;
  const ask = async (path: string, body?: string): Promise<unknown> => {
    const headers = { Accept: "application/json", Authorization: `SSWS ${method.apiToken}`, ...(body === undefined ? {} : { "Content-Type": "application/json" }) };
    const answer = await options.call(base + path, { method: body === undefined ? "GET" : "POST", redirects: 0, headers, body });
    if (answer.status < 200 || answer.status >= 300) throw new Error(answer.statusText);
    return parse(answer);
  };

  const filter = `profile.${method.primaryEmail ? "email" : "login"} eq "${login.username.replace(/["\\]/g, "\\$&")}"`;
  const users = await ask(`?${new URLSearchParams({ filter }).toString()}`);
  if (!Array.isArray(users) || users.length === 0) throw new Error("no users found for e-mail address");
  if (users.length > 1) throw new Error("more than one user found for e-mail address");
  const user = `/${encodeURIComponent(textOf(fieldsOf(users[0])["id"]))}`;
  const factors = await ask(`${user}/factors`);
  if (!Array.isArray(factors) || factors.length === 0) throw new Error("no MFA factors found for user");
  const push = factors.map(fieldsOf).find((factor) => factor["factorType"] === "push");
  if (!push) throw new Error("no push-type MFA factor found for user");

  const factor = `${user}/factors/${encodeURIComponent(textOf(push["id"]))}`;
  const started = fieldsOf(await ask(`${factor}/verify`, "{}"));
  if (started["factorResult"] !== "WAITING") throw new Error(`expected WAITING status for push status, got ${quote(textOf(started["factorResult"]))}`);
  const transaction = textOf(fieldsOf(fieldsOf(started["_links"])["poll"])["href"]).split("/").at(-1);
  if (!transaction) throw new Error("couldn't determine transaction id from url");
  for (const end = Date.now() + options.patience; ;) {
    const result = textOf(fieldsOf(await ask(`${factor}/transactions/${encodeURIComponent(transaction)}`))["factorResult"]);
    if (result === "SUCCESS") return;
    if (result === "REJECTED") throw new Error("push verification explicitly rejected");
    if (result === "TIMEOUT") throw new Error("push verification timed out");
    if (result !== "WAITING" && result !== "") throw new Error("unknown status code");
    if (Date.now() + options.pause >= end) throw new Error("push verification operation canceled");
    await sleep(options.pause);
  }
}

// ---- PingID ---------------------------------------------------------------------------------------------------

export async function askPing(method: PingMethod, login: RemoteLogin, options: RemoteOptions = REMOTE_DEFAULTS): Promise<void> {
  const wrong = /[^A-Za-z0-9+/=]/.exec(method.key);
  if (wrong) throw new Error(`failed decoding pingid signing key: illegal base64 data at input byte ${wrong.index}`);
  const key = Buffer.from(method.key, "base64");
  const part = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString("base64url");
  const signed = `${part({ alg: "HS256", org_alias: method.orgAlias, token: method.token })}.${part({
    reqHeader: { locale: "en", orgAlias: method.orgAlias, secretKey: method.token, timestamp: new Date().toISOString().replace("T", " ").slice(0, -1), version: "4.9" },
    reqBody: { authType: "CONFIRM", spAlias: "web", userName: login.username },
  })}`;
  const body = `${signed}.${createHmac("sha256", key).update(signed).digest("base64url")}`;
  // The service answers once the user did.
  const { text } = await options.call(`${method.idpUrl}/rest/4/authonline/do`, { method: "POST", redirects: 0, timeoutMs: options.patience, headers: { "Content-Type": "application/json" }, body });
  const { header, claims } = openPing(text.trim(), key);
  for (const [name, own] of [["token", method.token], ["org_alias", method.orgAlias]] as const) {
    if (typeof header[name] !== "string") throw new Error(`${quote(name)} header not found`);
    if (header[name] !== own) throw new Error(`invalid ${name} in ping response`);
  }
  const answer = fieldsOf(claims["responseBody"]);
  if (answer["errorId"] !== 200) throw new Error(textOf(answer["errorMsg"]) || "pingid did not approve the login");
}

/** Opens the signed answer. Nothing in it counts before the signature proved good. */
function openPing(token: string, key: Buffer): { header: Record<string, unknown>; claims: Record<string, unknown> } {
  const fail = (why: string): Error => new Error(`error parsing pingid response: ${why}`);
  const parts = token.split(".");
  if (parts.length !== 3) throw fail("token contains an invalid number of segments");
  const [header, claims] = parts.slice(0, 2).map((part) => {
    const text = Buffer.from(part, "base64url").toString();
    try {
      return fieldsOf(JSON.parse(text));
    } catch {
      throw fail(jsonError(text));
    }
  }) as [Record<string, unknown>, Record<string, unknown>];
  const bits = /^HS(256|384|512)$/.exec(textOf(header["alg"]))?.[1];
  if (!bits) throw fail(`unexpected signing method ${quote(textOf(header["alg"]))} from pingid response`);
  if (!safeEqual(createHmac(`sha${bits}`, key).update(`${parts[0]}.${parts[1]}`).digest("base64url"), parts[2]!)) throw fail("signature is invalid");
  const now = Date.now() / 1000;
  if (typeof claims["exp"] === "number" && now > claims["exp"]) throw fail("Token is expired");
  if (typeof claims["nbf"] === "number" && now < claims["nbf"]) throw fail("Token is not valid yet");
  return { header, claims };
}
