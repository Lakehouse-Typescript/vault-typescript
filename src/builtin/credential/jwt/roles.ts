import type { FieldData, FieldSpec } from "../../../logical/framework.ts";
import { goText } from "../../../logical/framework.ts";
import { badRequest } from "../../../util/errors.ts";
import { TOKEN_FIELDS, emptyTokenParams, readTokenParams, showTokenParams, type TokenParams } from "../../token-fields.ts";
import { formatDuration } from "../../../util/duration.ts";
import { sent, tokenSettings } from "../remote.ts";
import { ALIAS_METADATA, LEGACY_FIELDS, readLegacy, showLegacy, type LegacyNames } from "../common.ts";
import type { BoundClaimsType } from "./claims.ts";
import { quote } from "../../../util/quote.ts";

export type RoleType = "jwt" | "oidc";

/** Lists and maps are null until somebody sends them. */
export interface JwtRole {
  role_type: RoleType;
  allowed_redirect_uris: string[] | null;
  bound_audiences: string[] | null;
  bound_claims: Record<string, unknown> | null;
  bound_claims_type: BoundClaimsType;
  bound_subject: string;
  claim_mappings: Record<string, string> | null;
  clock_skew_leeway: number;
  expiration_leeway: number;
  groups_claim: string;
  max_age: number;
  not_before_leeway: number;
  oidc_scopes: string[] | null;
  user_claim: string;
  user_claim_json_pointer: boolean;
  verbose_oidc_logging: boolean;
  alias_metadata: Record<string, string>;
  params: TokenParams;
  legacy: string[];
}

const LEGACY: LegacyNames = { policies: "token_policies", ttl: "token_ttl", max_ttl: "token_max_ttl", period: "token_period", bound_cidrs: "token_bound_cidrs", num_uses: "token_num_uses" };

export const ROLE_FIELDS = {
  name: { type: "lowercase-string", description: "Name of the role." },
  role_type: { type: "string", description: "Kind of login: 'oidc' (default) or 'jwt'." },
  allowed_redirect_uris: { type: "comma-string-list", description: "Addresses the provider may send the browser back to." },
  bound_audiences: { type: "comma-string-list", description: "Audiences to accept. One of them has to be in the 'aud' claim." },
  bound_claims: { type: "map", description: "Claims a token has to have, with a value or a list of values each." },
  bound_claims_type: { type: "string", description: "How values of bound claims are compared: 'string' (default) or 'glob'." },
  bound_subject: { type: "string", description: "Value the 'sub' claim has to have." },
  claim_mappings: { type: "kv-pairs", description: "Claims to copy into the metadata of the token, as claim and metadata name." },
  clock_skew_leeway: { type: "signed-duration", description: "How far clocks may differ. 60 seconds when 0, none when negative." },
  expiration_leeway: { type: "signed-duration", description: "Life of a token without expiration. 150 seconds when 0, none when negative." },
  groups_claim: { type: "string", description: "Claim that lists the groups of the user." },
  max_age: { type: "duration", description: "Longest time since the user signed in at the provider." },
  not_before_leeway: { type: "signed-duration", description: "Time before the expiration at which a token without a start becomes valid. 150 seconds when 0, none when negative." },
  oidc_scopes: { type: "comma-string-list", description: "Scopes to ask for besides 'openid'." },
  user_claim: { type: "string", description: "Claim that names the user." },
  user_claim_json_pointer: { type: "bool", description: "Read 'user_claim' as a JSON pointer." },
  verbose_oidc_logging: { type: "bool", description: "Write received tokens to the debug log. For testing only." },
  alias_metadata: ALIAS_METADATA, ...LEGACY_FIELDS, num_uses: { type: "int", deprecated: true, description: "Use 'token_num_uses' instead." }, ...TOKEN_FIELDS,
} as const satisfies Record<string, FieldSpec>;

export const VERBOSE_WARNING = "verbose_oidc_logging has been enabled for this role. This is not recommended in production since sensitive information may be present in OIDC responses.";

function newRole(): JwtRole {
  return {
    role_type: "oidc", allowed_redirect_uris: null, bound_audiences: null, bound_claims: null, bound_claims_type: "string", bound_subject: "", claim_mappings: null, clock_skew_leeway: 0, expiration_leeway: 0, groups_claim: "",
    max_age: 0, not_before_leeway: 0, oidc_scopes: null, user_claim: "", user_claim_json_pointer: false, verbose_oidc_logging: false, alias_metadata: {}, params: emptyTokenParams(), legacy: [],
  };
}

/** Applies a write to a role. The kinds and the alias metadata go back to their defaults when they are not sent. */
export function readRole(data: FieldData, found: JwtRole | undefined, longest: number): JwtRole {
  const role = found ?? newRole();
  const type = data.string("role_type") || "oidc";
  if (type !== "oidc" && type !== "jwt") throw badRequest(`invalid 'role_type': ${type}`);
  role.role_type = type;
  const settings = tokenSettings(data);
  readTokenParams(settings, role.params);
  role.legacy = readLegacy(settings, LEGACY, role.params, role.legacy);
  const period = role.params.token_period;
  if (period > longest) throw badRequest(`'period' of '"${formatDuration(period)}"' is greater than the backend's maximum lease TTL of '"${formatDuration(longest)}"'`);
  for (const name of ["expiration_leeway", "not_before_leeway", "clock_skew_leeway", "max_age"] as const) if (data.has(name)) role[name] = data.number(name);
  for (const name of ["bound_audiences", "allowed_redirect_uris", "oidc_scopes"] as const) if (sent(data, name)) role[name] = data.list(name);
  for (const name of ["bound_subject", "groups_claim", "user_claim"] as const) if (sent(data, name)) role[name] = data.string(name);
  for (const name of ["user_claim_json_pointer", "verbose_oidc_logging"] as const) if (sent(data, name)) role[name] = data.bool(name);
  role.alias_metadata = data.pairs("alias_metadata");
  readBoundClaims(data, role);
  readMappings(data, role);
  checkRole(role);
  if (role.params.token_max_ttl > 0 && role.params.token_ttl > role.params.token_max_ttl) throw badRequest("ttl should not be greater than max ttl");
  return role;
}

function readBoundClaims(data: FieldData, role: JwtRole): void {
  const type = sent(data, "bound_claims_type") ? data.string("bound_claims_type") : "string";
  if (type !== "string" && type !== "glob") throw badRequest(`invalid 'bound_claims_type': ${type}`);
  role.bound_claims_type = type;
  if (sent(data, "bound_claims")) role.bound_claims = data.has("bound_claims") ? data.map("bound_claims") : null;
  if (type !== "glob") return;
  for (const value of Object.values(role.bound_claims ?? {})) {
    const wrong = (Array.isArray(value) ? value : [value]).find((item) => typeof item !== "string") as unknown;
    if (wrong !== undefined) throw badRequest(`claim is not a string: ${goText(wrong)}`);
  }
}

function readMappings(data: FieldData, role: JwtRole): void {
  if (!sent(data, "claim_mappings")) return;
  if (!data.has("claim_mappings")) {
    role.claim_mappings = null;
    return;
  }
  const mappings = data.pairs("claim_mappings");
  const targets = new Set<string>();
  for (const target of Object.values(mappings)) {
    if (target === "role") throw badRequest('metadata key "role" is reserved and may not be a mapping destination');
    if (targets.has(target)) throw badRequest(`multiple keys are mapped to metadata key ${quote(target)}`);
    targets.add(target);
  }
  role.claim_mappings = mappings;
}

function checkRole(role: JwtRole): void {
  if (role.user_claim === "") throw badRequest("a user claim must be defined on the role");
  if (role.role_type === "oidc") {
    if (!role.allowed_redirect_uris?.length) throw badRequest("'allowed_redirect_uris' must be set if 'role_type' is 'oidc' or unspecified.");
    return;
  }
  const bound = role.bound_audiences?.length || role.params.token_bound_cidrs.length || role.bound_subject !== "" || Object.keys(role.bound_claims ?? {}).length;
  if (!bound) throw badRequest("must have at least one bound constraint when creating/updating a role");
}

export function showRole(role: JwtRole): Record<string, unknown> {
  const { params, legacy, ...own } = role;
  return { ...own, ...showTokenParams(params), ...showLegacy(LEGACY, params, params.token_num_uses < 0 ? legacy.filter((name) => name !== "num_uses") : legacy) };
}
