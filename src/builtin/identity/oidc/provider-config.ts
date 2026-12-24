import { listResponse, named, type FieldData, type FieldSpec, type PathSpec } from "../../../logical/framework.ts";
import type { Response } from "../../../logical/types.ts";
import { badRequest, internalError, notFound } from "../../../util/errors.ts";
import { base62 } from "../../../util/random.ts";
import { LIST_FIELDS, page } from "../shared.ts";
import { ISSUER_WARNING, issuerUrl, readIssuer, type OidcContext } from "./common.ts";
import { usableKey } from "./keys.ts";
import { ALLOW_ALL, DEFAULT_KEY, DEFAULT_PROVIDER, type Client, type Provider } from "./space.ts";
import { claimsOf, readTemplate } from "./template.ts";
import { quote } from "../../../util/quote.ts";

const NAME: FieldSpec = { type: "string", description: "Name of the entry." };
const SCOPE_FIELDS: Record<string, FieldSpec> = {
  name: NAME,
  template: { type: "string", description: "Claims of the scope, as JSON with directives. May be in base64." },
  description: { type: "string", description: "What the scope is for." },
};
const ASSIGNMENT_FIELDS: Record<string, FieldSpec> = {
  name: NAME,
  entity_ids: { type: "comma-string-list", description: 'Entities that may sign in. "*" allows all.' },
  group_ids: { type: "comma-string-list", description: 'Groups whose members may sign in. "*" allows all.' },
};
const CLIENT_FIELDS: Record<string, FieldSpec> = {
  name: NAME,
  key: { type: "string", default: DEFAULT_KEY, description: "Key that signs the id tokens. Can't be changed later." },
  redirect_uris: { type: "comma-string-list", description: "Addresses the answer may be sent to." },
  assignments: { type: "comma-string-list", description: "Assignments that say who may sign in." },
  id_token_ttl: { type: "duration", default: "24h", description: "How long id tokens last." },
  access_token_ttl: { type: "duration", default: "24h", description: "How long access tokens last." },
  client_type: { type: "string", default: "confidential", description: 'Whether the client can keep a secret: "confidential" or "public".' },
};
const PROVIDER_FIELDS: Record<string, FieldSpec> = {
  name: NAME,
  issuer: { type: "string", description: "Address used in the iss claim. Without it, the API address of the server is used." },
  allowed_client_ids: { type: "comma-string-list", description: 'Clients that may use the provider. "*" allows all.' },
  scopes_supported: { type: "comma-string-list", description: "Scopes clients can ask for." },
};

const tidy = (values: readonly string[]): string[] => [...new Set(values.map((value) => value.trim()).filter((value) => value !== ""))].sort();

function refuseWhileUsed(kind: string, name: string, users: string, names: string[]): void {
  if (names.length > 0) throw badRequest(`unable to delete ${kind} ${quote(name)} because it is currently referenced by these ${users}: ${names.join(", ")}`);
}

export function providerConfigPaths(ctx: OidcContext): PathSpec[] {
  return [...scopePaths(ctx), ...assignmentPaths(ctx), ...clientPaths(ctx), ...providerPaths(ctx)];
}

function scopePaths({ space }: OidcContext): PathSpec[] {
  return [
    { pattern: "oidc/scope", summary: "Lists scopes.", fields: LIST_FIELDS, operations: { list: (_r, d) => listResponse(page(space.scopes.all(), (scope) => scope.name, d).map((scope) => scope.name)) } },
    {
      pattern: `oidc/scope/${named("name")}`, summary: "Reads, writes or deletes a scope.", fields: SCOPE_FIELDS, exists: (_r, d) => space.scopes.has(d.string("name")),
      operations: {
        read: (_r, d) => {
          const scope = space.scopes.get(d.string("name"));
          if (!scope) throw notFound();
          return { data: { description: scope.description, template: scope.template } };
        },
        update: (_r, d) => space.lock.run(async () => {
          const name = d.string("name");
          if (name === "openid") throw badRequest('the "openid" scope name is reserved');
          const known = space.scopes.get(name);
          await space.scopes.put({
            name, template: d.has("template") ? readTemplate(d.string("template")) : (known?.template ?? ""),
            description: d.has("description") ? d.string("description") : (known?.description ?? ""),
          });
        }),
        delete: (_r, d) => space.lock.run(async () => {
          const name = d.string("name");
          refuseWhileUsed("scope", name, "providers", space.providers.all().filter((provider) => provider.scopes.includes(name)).map((provider) => provider.name));
          await space.scopes.delete(name);
        }),
      },
    },
  ];
}

function assignmentPaths({ space }: OidcContext): PathSpec[] {
  return [
    { pattern: "oidc/assignment", summary: "Lists assignments.", fields: LIST_FIELDS, operations: { list: (_r, d) => listResponse(page(space.assignments.all(), (row) => row.name, d).map((row) => row.name)) } },
    {
      pattern: `oidc/assignment/${named("name")}`, summary: "Reads, writes or deletes an assignment.", fields: ASSIGNMENT_FIELDS, exists: (_r, d) => space.assignments.has(d.string("name")),
      operations: {
        read: (_r, d) => {
          const row = space.assignments.get(d.string("name"));
          if (!row) throw notFound();
          return { data: { entity_ids: row.entityIds, group_ids: row.groupIds } };
        },
        update: (_r, d) => space.lock.run(async () => {
          const name = d.string("name");
          if (name === ALLOW_ALL) throw badRequest(`modification of assignment ${quote(name)} not allowed`);
          const known = space.assignments.get(name);
          await space.assignments.put({
            name, entityIds: d.has("entity_ids") ? tidy(d.list("entity_ids")) : (known?.entityIds ?? []),
            groupIds: d.has("group_ids") ? tidy(d.list("group_ids")) : (known?.groupIds ?? []),
          });
        }),
        delete: (_r, d) => space.lock.run(async () => {
          const name = d.string("name");
          if (name === ALLOW_ALL) throw badRequest(`deletion of assignment ${quote(name)} not allowed`);
          refuseWhileUsed("assignment", name, "clients", space.clients.all().filter((client) => client.assignments.includes(name)).map((client) => client.name));
          await space.assignments.delete(name);
        }),
      },
    },
  ];
}

function describeClient(client: Client): Record<string, unknown> {
  return {
    access_token_ttl: client.accessTokenTtl, assignments: client.assignments, client_id: client.clientId, client_type: client.type,
    id_token_ttl: client.idTokenTtl, key: client.key, redirect_uris: client.redirectUris,
  };
}

function clientPaths({ space }: OidcContext): PathSpec[] {
  const save = async (d: FieldData): Promise<void> => {
    const name = d.string("name");
    const known = space.clients.get(name);
    const key = d.string("key");
    const type = d.string("client_type");
    const client: Client = {
      name, key: known?.key ?? key, type: known?.type ?? (type === "public" ? "public" : "confidential"), clientId: known?.clientId ?? base62(32),
      clientSecret: known?.clientSecret ?? (type === "confidential" ? `hvo_secret_${base62(64)}` : ""),
      redirectUris: d.has("redirect_uris") || !known ? tidy(d.list("redirect_uris")) : known.redirectUris,
      assignments: d.has("assignments") || !known ? tidy(d.list("assignments")) : known.assignments,
      idTokenTtl: d.has("id_token_ttl") || !known ? d.number("id_token_ttl") : known.idTokenTtl,
      accessTokenTtl: d.has("access_token_ttl") || !known ? d.number("access_token_ttl") : known.accessTokenTtl,
    };
    const missing = client.assignments.find((assignment) => !space.assignments.has(assignment));
    if (missing !== undefined) throw badRequest(`assignment ${quote(missing)} does not exist`);
    if (known && d.has("key") && key !== known.key) throw badRequest("key modification is not allowed");
    const signer = space.keys.get(client.key);
    if (!signer) throw badRequest(`key ${quote(client.key)} does not exist`);
    if (client.idTokenTtl > signer.verificationTtl) throw badRequest("a client's id_token_ttl cannot be greater than the verification_ttl of the key it references");
    if (known && d.has("client_type") && type !== known.type) throw badRequest("client_type modification is not allowed");
    if (type !== "confidential" && type !== "public") throw badRequest(`invalid client_type ${quote(type)}`);
    await usableKey(space, client.key);
    await space.clients.put(client);
  };
  return [
    {
      pattern: "oidc/client", summary: "Lists clients.", fields: LIST_FIELDS,
      operations: {
        list: (_r, d) => {
          const rows = page(space.clients.all(), (client) => client.name, d);
          return listResponse(rows.map((client) => client.name), Object.fromEntries(rows.map((client) => [client.name, describeClient(client)])));
        },
      },
    },
    {
      pattern: `oidc/client/${named("name")}`, summary: "Reads, writes or deletes a client.", fields: CLIENT_FIELDS, exists: (_r, d) => space.clients.has(d.string("name")),
      operations: {
        read: (_r, d) => {
          const client = space.clients.get(d.string("name"));
          if (!client) throw notFound();
          return { data: { ...describeClient(client), ...(client.type === "confidential" ? { client_secret: client.clientSecret } : {}) } };
        },
        update: (_r, d) => space.lock.run(() => save(d)),
        delete: (_r, d) => space.lock.run(() => space.clients.delete(d.string("name"))),
      },
    },
  ];
}

function providerPaths(ctx: OidcContext): PathSpec[] {
  const { space } = ctx;
  const describe = (provider: Provider): Record<string, unknown> => ({
    allowed_client_ids: provider.allowedClientIds, issuer: issuerUrl(ctx, provider.issuer, `/provider/${provider.name}`), scopes_supported: provider.scopes,
  });

  /** Scopes that claim the same thing work alone but not together, which is worth a warning. */
  const conflicts = (scopes: readonly string[]): string[] => {
    const seen = new Map<string, string>();
    const warnings: string[] = [];
    for (const name of scopes) {
      const template = space.scopes.get(name)?.template;
      if (template === undefined) throw badRequest(`scope ${quote(name)} does not exist`);
      if (template === "") throw internalError("unexpected end of JSON input");
      for (const claim of Object.keys(claimsOf(template)).sort()) {
        const other = seen.get(claim);
        if (other) warnings.push(`Found scope templates with conflicting top-level keys: conflict ${quote(claim)} in scopes ${quote(name)}, ${quote(other)}. This may result in an error if the scopes are requested in an OIDC Authentication Request.`);
        seen.set(claim, name);
      }
    }
    return warnings;
  };

  const save = async (d: FieldData): Promise<Response | undefined> => {
    const name = d.string("name");
    const known = space.providers.get(name);
    const warnings: string[] = [];
    const issuer = d.has("issuer") ? readIssuer(d) : (known?.issuer ?? "");
    if (d.has("issuer") && issuer) warnings.push(ISSUER_WARNING);
    const scopes = d.has("scopes_supported") ? tidy(d.list("scopes_supported")) : (known?.scopes ?? []);
    warnings.push(...conflicts(scopes));
    await space.providers.put({ name, issuer, scopes, allowedClientIds: d.has("allowed_client_ids") ? tidy(d.list("allowed_client_ids")) : (known?.allowedClientIds ?? []) });
    return warnings.length > 0 ? { warnings } : undefined;
  };

  return [
    {
      pattern: "oidc/provider", summary: "Lists providers.", fields: { ...LIST_FIELDS, allowed_client_id: { type: "string", query: true, description: "Only providers this client may use." } },
      operations: {
        list: (_r, d) => {
          const wanted = d.string("allowed_client_id");
          const rows = page(space.providers.all().filter(({ allowedClientIds }) => wanted === "" || allowedClientIds.includes("*") || allowedClientIds.includes(wanted)), (provider) => provider.name, d);
          return listResponse(rows.map((provider) => provider.name), Object.fromEntries(rows.map((provider) => [provider.name, describe(provider)])));
        },
      },
    },
    {
      pattern: `oidc/provider/${named("name")}`, summary: "Reads, writes or deletes a provider.", fields: PROVIDER_FIELDS, exists: (_r, d) => space.providers.has(d.string("name")),
      operations: {
        read: (_r, d) => {
          const provider = space.providers.get(d.string("name"));
          if (!provider) throw notFound();
          return { data: describe(provider) };
        },
        update: (_r, d) => space.lock.run(() => save(d)),
        delete: (_r, d) => space.lock.run(async () => {
          if (d.string("name") === DEFAULT_PROVIDER) throw badRequest(`deletion of OIDC provider ${quote(DEFAULT_PROVIDER)} not allowed`);
          await space.providers.delete(d.string("name"));
        }),
      },
    },
  ];
}
