import type { Auth } from "../logical/types.ts";
import { LogicalError, badRequest } from "../util/errors.ts";
import type { CoreResponse } from "./types.ts";

/** Reads "method:passcode" headers. Several of them arrive as one with commas in between. */
export function parseMfaHeader(value: string | string[] | undefined): Record<string, string[]> {
  const out: Record<string, string[]> = Object.create(null) as Record<string, string[]>;
  const fail = (what: string): LogicalError => badRequest(`failed to parse X-Vault-MFA header: invalid data in header "X-Vault-MFA"; missing ${what}`);
  for (const item of (Array.isArray(value) ? value : [value ?? ""]).flatMap((text) => text.split(", "))) {
    if (item === "") continue;
    const at = item.indexOf(":");
    const name = at < 0 ? item : item.slice(0, at);
    if (name === "") throw fail("method name or ID");
    if (at === item.length - 1) throw fail("method value");
    (out[name] ??= []).push(...(at < 0 ? [] : [item.slice(at + 1)]));
  }
  return out;
}

/** The JSON every client knows. */
export function envelope(result: CoreResponse, requestId: string): Record<string, unknown> {
  const { response, auth } = result;
  const body: Record<string, unknown> = {
    request_id: response?.noRequestId ? "" : requestId, lease_id: result.leaseId, renewable: result.renewable, lease_duration: result.leaseDuration, data: response?.data ?? null, wrap_info: null,
    warnings: response?.warnings?.length ? response.warnings : null, auth: auth ? describe(auth) : null, mount_type: result.mountType,
  };
  if (result.flatten && response?.data) return { ...response.data, ...body };
  return body;
}

function describe(auth: Auth): Record<string, unknown> {
  return {
    client_token: auth.clientToken ?? "", accessor: auth.accessor ?? "", policies: auth.mfaRequirement ? null : (auth.policies ?? []), ...(auth.tokenPolicies?.length ? { token_policies: auth.tokenPolicies } : {}),
    ...(auth.identityPolicies?.length ? { identity_policies: auth.identityPolicies } : {}), metadata: auth.metadata ?? null, lease_duration: auth.ttl ?? 0, renewable: auth.renewable ?? false,
    entity_id: auth.entityId ?? "", token_type: auth.tokenType ?? "default", orphan: auth.orphan ?? false, mfa_requirement: auth.mfaRequirement ?? null, num_uses: auth.numUses ?? 0,
  };
}
