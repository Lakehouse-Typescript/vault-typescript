import type { FieldData } from "../../../logical/framework.ts";
import type { Response } from "../../../logical/types.ts";
import { badRequest } from "../../../util/errors.ts";
import type { IdentityContext } from "../shared.ts";
import type { OidcSpace } from "./space.ts";

export interface OidcContext extends IdentityContext {
  readonly space: OidcSpace;
}

export const ISSUER_WARNING = 'If "issuer" is set explicitly, all tokens must be validated against that address, including those issued by secondary clusters. Setting issuer to "" will restore the default behavior of using the cluster\'s api_addr as the issuer.';

/** Reads an issuer: scheme, host and port, nothing else. */
export function readIssuer(data: FieldData): string {
  const issuer = data.string("issuer");
  if (issuer !== "" && !(/^https?:\/\/[^/?#\s@]+$/i.test(issuer) && URL.canParse(issuer))) throw badRequest("invalid issuer, which must include only a scheme, host, and optional port (e.g. https://example.com:8200)");
  return issuer;
}

/** Base address of the server for tokens. An explicit issuer wins over the address of the active node. */
export function baseAddress(ctx: OidcContext, issuer: string): string {
  return issuer || (ctx.core.options.apiAddress ?? "");
}

export function issuerUrl(ctx: OidcContext, issuer: string, more = ""): string {
  return `${baseAddress(ctx, issuer)}/v1/${ctx.namespace.path}identity/oidc${more}`;
}

/** A plain JSON document without the usual envelope. */
export function plainJson(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return { raw: { status, contentType: "application/json", body: JSON.stringify(body) }, headers };
}
