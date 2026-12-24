import { isIP } from "node:net";
import { decodeIp, encodeIp } from "../crypto/x509.ts";
import type { FieldData, FieldSpec } from "../logical/framework.ts";
import type { Auth, TokenType } from "../logical/types.ts";
import { badRequest } from "../util/errors.ts";
import { quote } from "../util/quote.ts";

/** Token settings that every login method role has in common. */
export interface TokenParams {
  token_bound_cidrs: string[];
  token_explicit_max_ttl: number;
  token_max_ttl: number;
  token_no_default_policy: boolean;
  token_num_uses: number;
  token_period: number;
  token_policies: string[];
  token_ttl: number;
  token_type: TokenType;
}

export const TOKEN_FIELDS: Readonly<Record<keyof TokenParams, FieldSpec>> = {
  token_bound_cidrs: { type: "comma-string-list", description: "IP addresses or networks from which the token may be used." },
  token_explicit_max_ttl: { type: "duration", description: "Hard limit for the life of the token, renewals included." },
  token_max_ttl: { type: "duration", description: "Longest life of the token, renewals included." },
  token_no_default_policy: { type: "bool", description: "Leave the 'default' policy out of the token." },
  token_num_uses: { type: "int", description: "How often the token may be used. 0 means without limit." },
  token_period: { type: "duration", description: "Makes a periodic token that lives for this long after every renewal." },
  token_policies: { type: "comma-string-list", description: "Policies of the token." },
  token_ttl: { type: "duration", description: "First life of the token." },
  token_type: { type: "string", default: "default-service", description: "Kind of token: service, batch, default-service or default-batch." },
};

export function emptyTokenParams(): TokenParams {
  return {
    token_bound_cidrs: [], token_explicit_max_ttl: 0, token_max_ttl: 0, token_no_default_policy: false, token_num_uses: 0, token_period: 0,
    token_policies: [], token_ttl: 0, token_type: "default",
  };
}

/** Checks a list of addresses and networks and brings it into the form clients get to see. */
export function parseCidrs(list: readonly string[]): string[] {
  return list.map((item) => {
    const [address, bits] = item.split("/") as [string, string | undefined];
    const family = isIP(address);
    const full = family === 6 ? 128 : 32;
    if (family === 0 || (bits !== undefined && !(/^\d+$/.test(bits) && Number(bits) <= full))) {
      throw badRequest(`error parsing address ${quote(item)}: Unable to convert ${quote(item)} to an IPv4 or IPv6 address, or a UNIX Socket`);
    }
    const plain = family === 6 ? decodeIp(encodeIp(address)) : address;
    return bits === undefined || Number(bits) === full ? plain : `${plain}/${Number(bits)}`;
  });
}

/** Lower case, trimmed, sorted, without repeats. */
export function parsePolicies(list: readonly string[]): string[] {
  const clean = [...new Set(list.map((p) => p.trim().toLowerCase()).filter((p) => p !== ""))].sort();
  return clean.includes("root") ? ["root"] : clean;
}

/** Takes the token settings out of a request. Fields that were not sent keep their value. */
export function readTokenParams(data: FieldData, into: TokenParams): void {
  if (data.has("token_bound_cidrs")) into.token_bound_cidrs = parseCidrs(data.list("token_bound_cidrs"));
  if (data.has("token_explicit_max_ttl")) into.token_explicit_max_ttl = data.number("token_explicit_max_ttl");
  if (data.has("token_max_ttl")) into.token_max_ttl = data.number("token_max_ttl");
  if (data.has("token_no_default_policy")) into.token_no_default_policy = data.bool("token_no_default_policy");
  if (data.has("token_num_uses")) into.token_num_uses = data.number("token_num_uses");
  if (data.has("token_period")) into.token_period = data.number("token_period");
  if (data.has("token_policies")) into.token_policies = parsePolicies(data.list("token_policies"));
  if (data.has("token_ttl")) into.token_ttl = data.number("token_ttl");
  if (data.has("token_type")) into.token_type = parseRoleTokenType(data.string("token_type"));
  if (into.token_num_uses < 0) throw badRequest("'token_num_uses' cannot be negative");
  if (into.token_type === "batch") {
    if (into.token_period !== 0) throw badRequest("'token_type' cannot be 'batch' or 'default_batch' when set to generate periodic tokens");
    if (into.token_num_uses !== 0) throw badRequest("'token_type' cannot be 'batch' or 'default_batch' when set to generate tokens with limited use count");
  }
  if (into.token_max_ttl > 0 && into.token_ttl > into.token_max_ttl) throw badRequest("'token_ttl' cannot be greater than 'token_max_ttl'");
}

/** A role picks one kind or leaves the choice to the mount. */
function parseRoleTokenType(type: string): TokenType {
  if (type.startsWith("default-")) throw badRequest(`invalid 'token_type' value ${quote(type)}`);
  return parseTokenType(type);
}

export function parseTokenType(type: string): TokenType {
  switch (type) {
    case "": case "default": return "default";
    case "service": case "batch": case "default-service": case "default-batch": return type;
    default: throw badRequest(`invalid 'token_type' value ${quote(type)}`);
  }
}

/** Old names of token settings that some methods still take, with the value they stand for. */
export function deprecatedTokenField(data: FieldData, old: string, current: keyof TokenParams, params: TokenParams, warnings: string[]): void {
  if (!data.has(old)) return;
  if (data.has(current)) {
    warnings.push(`Both '${current}' and deprecated '${old}' value supplied, ignoring the deprecated value`);
    return;
  }
  const target = params as unknown as Record<string, unknown>;
  target[current] = current === "token_policies" ? parsePolicies(data.list(old)) : current === "token_bound_cidrs" ? parseCidrs(data.list(old)) : data.any(old);
}

/** Fills the token part of a login answer. */
export function applyTokenParams(params: TokenParams, auth: Auth): Auth {
  auth.policies = [...params.token_policies];
  auth.boundCidrs = params.token_bound_cidrs;
  auth.explicitMaxTtl = params.token_explicit_max_ttl;
  auth.maxTtl = params.token_max_ttl;
  auth.noDefaultPolicy = params.token_no_default_policy;
  auth.numUses = params.token_num_uses;
  auth.period = params.token_period;
  auth.ttl = params.token_ttl;
  auth.tokenType = params.token_type;
  return auth;
}

/** Token settings in the order and form the read endpoints show them. */
export function showTokenParams(params: TokenParams): Record<string, unknown> {
  return { ...params };
}

/** The renewal rule most methods share: the role has to be there and its policies must not have changed. */
export function checkRenewal(before: readonly string[], now: readonly string[]): void {
  const a = parsePolicies(before.filter((p) => p !== "default"));
  const b = parsePolicies(now.filter((p) => p !== "default"));
  if (a.length !== b.length || a.some((p, i) => p !== b[i])) throw badRequest("policies have changed, not renewing");
}
