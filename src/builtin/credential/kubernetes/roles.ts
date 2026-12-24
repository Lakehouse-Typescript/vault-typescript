import type { FieldData, FieldSpec } from "../../../logical/framework.ts";
import { formatDuration } from "../../../util/duration.ts";
import { badRequest } from "../../../util/errors.ts";
import { TOKEN_FIELDS, emptyTokenParams, readTokenParams, showTokenParams, type TokenParams } from "../../token-fields.ts";
import { ALIAS_METADATA, LEGACY_FIELDS, readLegacy, showLegacy, type LegacyNames } from "../common.ts";
import { sent, tokenSettings } from "../remote.ts";
import { readSelector } from "./selector.ts";

const SOURCES = ["serviceaccount_uid", "serviceaccount_name"] as const;
export type AliasSource = (typeof SOURCES)[number];

export interface KubernetesRole {
  bound_service_account_names: string[];
  bound_service_account_namespaces: string[] | null;
  bound_service_account_namespace_selector: string;
  audience: string;
  alias_name_source: AliasSource;
  alias_metadata: Record<string, string>;
  params: TokenParams;
  legacy: string[];
}

const LEGACY: LegacyNames = { policies: "token_policies", ttl: "token_ttl", max_ttl: "token_max_ttl", period: "token_period", bound_cidrs: "token_bound_cidrs", num_uses: "token_num_uses" };

export const ROLE_FIELDS = {
  name: { type: "string", description: "Name of the role." },
  bound_service_account_names: { type: "comma-string-list", description: "Service accounts that may log in. May contain '*'." },
  bound_service_account_namespaces: { type: "comma-string-list", description: "Namespaces of the service accounts. May contain '*'." },
  bound_service_account_namespace_selector: { type: "string", description: "Labels a namespace has to have when it is not in the list, as JSON or YAML with 'matchLabels'." },
  audience: { type: "string", description: "Audience the token has to be made for." },
  alias_name_source: { type: "string", default: SOURCES[0], description: "What to name the entity alias after: 'serviceaccount_uid' or 'serviceaccount_name'." },
  alias_metadata: ALIAS_METADATA, ...LEGACY_FIELDS, num_uses: { type: "int", deprecated: true, description: "Use 'token_num_uses' instead." }, ...TOKEN_FIELDS,
} as const satisfies Record<string, FieldSpec>;

const newRole = (): KubernetesRole => ({
  bound_service_account_names: [], bound_service_account_namespaces: null, bound_service_account_namespace_selector: "", audience: "", alias_name_source: SOURCES[0], alias_metadata: {}, params: emptyTokenParams(), legacy: [],
});

function checkStar(names: readonly string[]): void {
  if (names.length > 1 && names.includes("*")) throw badRequest('can not mix "*" with values');
}

/** Applies a write to a role. The selector and the alias metadata go away when they are not sent. */
export function readRole(data: FieldData, found: KubernetesRole | undefined, longest: number): KubernetesRole {
  const role = found ?? newRole();
  const settings = tokenSettings(data);
  readTokenParams(settings, role.params);
  role.legacy = readLegacy(settings, LEGACY, role.params, role.legacy);
  if (role.params.token_max_ttl > 0 && role.params.token_ttl > role.params.token_max_ttl) throw badRequest("token ttl should not be greater than token max ttl");
  if (role.params.token_period > longest) throw badRequest(`token period of '"${formatDuration(role.params.token_period)}"' is greater than the backend's maximum lease TTL of '"${formatDuration(longest)}"'`);
  if (sent(data, "bound_service_account_names")) role.bound_service_account_names = data.list("bound_service_account_names");
  if (role.bound_service_account_names.length === 0) throw badRequest('"bound_service_account_names" can not be empty');
  checkStar(role.bound_service_account_names);
  role.bound_service_account_namespace_selector = data.string("bound_service_account_namespace_selector");
  if (role.bound_service_account_namespace_selector !== "") readSelector(role.bound_service_account_namespace_selector);
  if (sent(data, "bound_service_account_namespaces")) role.bound_service_account_namespaces = data.list("bound_service_account_namespaces");
  const namespaces = role.bound_service_account_namespaces ?? [];
  if (namespaces.length === 0 && role.bound_service_account_namespace_selector === "") throw badRequest('"bound_service_account_namespaces" can not be empty if "bound_service_account_namespace_selector" is not set');
  checkStar(namespaces);
  if (sent(data, "audience")) role.audience = data.string("audience");
  if (sent(data, "alias_name_source")) {
    // A new role may leave the choice open.
    const source = SOURCES.find((name) => name === (data.string("alias_name_source") || (found ? "" : SOURCES[0])));
    if (!source) throw badRequest(`invalid alias_name_source, must be one of: ${SOURCES.join(", ")}`);
    role.alias_name_source = source;
  }
  role.alias_metadata = data.pairs("alias_metadata");
  return role;
}

export function showRole(role: KubernetesRole): Record<string, unknown> {
  const { params, legacy, audience, ...own } = role;
  return { ...own, ...(audience === "" ? {} : { audience }), ...showTokenParams(params), ...showLegacy(LEGACY, params, params.token_num_uses < 0 ? legacy.filter((name) => name !== "num_uses") : legacy) };
}

export function roleWarnings(name: string, role: KubernetesRole, longest: number): string[] {
  return [
    ...(role.params.token_max_ttl > longest ? ["max_ttl is greater than the system or backend mount's maximum TTL value; issued tokens' max TTL value will be truncated"] : []),
    ...(role.audience === "" ? [audienceWarning(name)] : []),
  ];
}

const audienceWarning = (name: string): string => `Role ${name} does not have an audience configured. While audiences are not required, consider specifying one if your use case would benefit from additional JWT claim verification.`;
