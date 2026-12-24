import { BlockList, isIP } from "node:net";
import type { FieldData, FieldSpec } from "../../logical/framework.ts";
import type { Response } from "../../logical/types.ts";
import { LogicalError } from "../../util/errors.ts";
import { parseCidrs, parsePolicies, type TokenParams } from "../token-fields.ts";

/** Old names of token settings and the setting each stands for. */
export type LegacyNames = Readonly<Record<string, keyof TokenParams>>;

export const ALIAS_METADATA: FieldSpec = { type: "kv-pairs", description: "Text to keep with the entity alias of the login." };

export const LEGACY_FIELDS = {
  policies: { type: "comma-string-list", deprecated: true, description: "Use 'token_policies' instead." },
  ttl: { type: "duration", deprecated: true, description: "Use 'token_ttl' instead." },
  max_ttl: { type: "duration", deprecated: true, description: "Use 'token_max_ttl' instead." },
  period: { type: "duration", deprecated: true, description: "Use 'token_period' instead." },
  bound_cidrs: { type: "comma-string-list", deprecated: true, description: "Use 'token_bound_cidrs' instead." },
} as const satisfies Record<string, FieldSpec>;

/**
 * Takes over values sent under an old name, unless the new name came along. Returns the old names in use: reads
 * show a setting under both names until somebody writes it by its new name alone.
 */
export function readLegacy(data: FieldData, names: LegacyNames, params: TokenParams, used: readonly string[]): string[] {
  const out = new Set(used);
  const target = params as unknown as Record<string, unknown>;
  for (const [old, current] of Object.entries(names)) {
    if (data.has(old)) out.add(old);
    else if (data.has(current)) out.delete(old);
    if (!data.has(old) || data.has(current)) continue;
    target[current] = current === "token_policies" ? parsePolicies(data.list(old)) : current === "token_bound_cidrs" ? parseCidrs(data.list(old)) : data.any(old);
  }
  return [...out].sort();
}

export function showLegacy(names: LegacyNames, params: TokenParams, used: readonly string[]): Record<string, unknown> {
  const pairs = used.filter((old) => names[old]).map((old) => [old, params[names[old]!]] as const);
  return Object.fromEntries(pairs.filter(([, value]) => value !== 0 && !(Array.isArray(value) && value.length === 0)));
}

const blockLists = new Map<string, BlockList>();

/** Whether an address lies in one of the networks. An empty list allows every address. */
export function addressAllowed(address: string | undefined, cidrs: readonly string[]): boolean {
  if (cidrs.length === 0) return true;
  const plain = (address ?? "").replace(/^::ffff:(?=\d+\.)/, "").replace(/%.*$/, "");
  if (isIP(plain) === 0) return false;
  const key = cidrs.join(",");
  let list = blockLists.get(key);
  if (!list) {
    list = new BlockList();
    for (const cidr of cidrs) {
      const [network = "", bits] = cidr.split("/");
      const family = isIP(network) === 6 ? "ipv6" : "ipv4";
      list.addSubnet(network, bits === undefined ? (family === "ipv6" ? 128 : 32) : Number(bits), family);
    }
    if (blockLists.size >= 1000) blockLists.clear();
    blockLists.set(key, list);
  }
  return list.check(plain, isIP(plain) === 6 ? "ipv6" : "ipv4");
}

/** Refuses a login from an address outside of the networks the token would be bound to. */
export function checkTokenAddress(address: string | undefined, cidrs: readonly string[]): void {
  if (!addressAllowed(address, cidrs)) throw new LogicalError(403, "permission denied");
}

export const hasEntries = (map: Readonly<Record<string, string>>): boolean => Object.keys(map).length > 0;

/** Answer of `renewAuth` that leaves the token as it is and sends 204. */
export const NOT_RENEWED: Response = { status: 204 };
