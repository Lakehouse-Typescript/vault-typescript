import { keyFromJwk, verifyJose, type Jwk } from "../../../crypto/jwt.ts";
import { listResponse, named, type FieldData, type FieldSpec, type PathSpec } from "../../../logical/framework.ts";
import type { Request, Response } from "../../../logical/types.ts";
import { badRequest, notFound } from "../../../util/errors.ts";
import { isObject } from "../../../util/json.ts";
import { base62 } from "../../../util/random.ts";
import { LIST_FIELDS, page } from "../shared.ts";
import { ISSUER_WARNING, issuerUrl, plainJson, readIssuer, type OidcContext } from "./common.ts";
import { jsonProblem } from "../../../util/json-problem.ts";
import { SIGNING_ALGORITHMS, furnish, isSigningAlgorithm, publicKeys, roleKeys, rotate, sign, usableKey } from "./keys.ts";
import { DEFAULT_KEY, type NamedKey, type Role } from "./space.ts";
import { claimsOf, readTemplate } from "./template.ts";
import { quote } from "../../../util/quote.ts";

const NAME: FieldSpec = { type: "string", description: "Name of the entry." };
const KEY_FIELDS: Record<string, FieldSpec> = {
  name: NAME,
  rotation_period: { type: "duration", default: "24h", description: "How often a new key pair is made." },
  verification_ttl: { type: "duration", default: "24h", description: "How long the public half stays available after the key pair was replaced." },
  algorithm: { type: "string", default: "RS256", description: `Signing algorithm: ${SIGNING_ALGORITHMS.join(", ")}.` },
  allowed_client_ids: { type: "comma-string-list", description: 'Client ids of the roles that may sign with this key. "*" allows all.' },
};
const ROLE_FIELDS: Record<string, FieldSpec> = {
  name: NAME,
  key: { type: "string", description: "Key that signs the tokens. It has to exist." },
  template: { type: "string", description: "More claims for the tokens, as JSON with directives. May be in base64." },
  ttl: { type: "duration", default: "24h", description: "How long the tokens last." },
  client_id: { type: "string", description: "Audience of the tokens. Made up when left out." },
};
/** Clocks may be apart by this much, in seconds. */
const LEEWAY = 60;

export function tokenPaths(ctx: OidcContext): PathSpec[] {
  return [...configPaths(ctx), ...keyPaths(ctx), ...rolePaths(ctx), ...usePaths(ctx)];
}

function configPaths({ space }: OidcContext): PathSpec[] {
  return [{
    pattern: "oidc/config", summary: "Settings for identity tokens.", fields: { issuer: { type: "string", description: "Address used in the iss claim. Without it, the API address of the server is used." } },
    operations: {
      read: () => ({ data: { issuer: space.issuer } }),
      update: (_r, d) => space.lock.run(async () => {
        if (!d.has("issuer")) return undefined;
        const issuer = readIssuer(d);
        await space.setIssuer(issuer);
        return issuer ? { warnings: [ISSUER_WARNING] } : undefined;
      }),
    },
  }];
}

function keyPaths({ space }: OidcContext): PathSpec[] {
  const save = async (d: FieldData): Promise<void> => {
    const name = d.string("name");
    const known = space.keys.get(name);
    const pick = <T>(field: string, current: T | undefined, read: () => T): T => (current === undefined || d.has(field) ? read() : current);
    const rotationPeriod = pick("rotation_period", known?.rotationPeriod, () => d.number("rotation_period"));
    const verificationTtl = pick("verification_ttl", known?.verificationTtl, () => d.number("verification_ttl"));
    const algorithm = pick<string>("algorithm", known?.algorithm, () => d.string("algorithm"));
    if (rotationPeriod < 60) throw badRequest("rotation_period must be at least one minute");
    if (verificationTtl > 10 * rotationPeriod) throw badRequest("verification_ttl cannot be longer than 10x rotation_period");
    if (space.roles.find((role) => role.key === name && role.ttl > verificationTtl)) throw badRequest(`unable to update key ${quote(name)} because it is currently referenced by one or more roles with a token ttl greater than ${verificationTtl} seconds`);
    if (space.clients.find((client) => client.key === name && client.idTokenTtl > verificationTtl)) throw badRequest(`unable to update key ${quote(name)} because it is currently referenced by one or more clients with an id_token_ttl greater than ${verificationTtl} seconds`);
    if (!isSigningAlgorithm(algorithm)) throw badRequest(`unknown signing algorithm ${quote(algorithm)}`);
    const nextRotation = known && known.rotationPeriod === rotationPeriod ? known.nextRotation : Date.now() + rotationPeriod * 1000;
    const next: NamedKey = { ...(known ?? { retired: [] }), name, rotationPeriod, verificationTtl, algorithm, allowedClientIds: pick("allowed_client_ids", known?.allowedClientIds, () => d.list("allowed_client_ids")), nextRotation };
    await space.keys.put(await furnish(next));
  };

  const remove = async (name: string): Promise<void> => {
    if (name === DEFAULT_KEY) throw badRequest(`deletion of key ${quote(name)} not allowed`);
    const users = (what: string, rows: { name: string; key: string }[]): void => {
      const names = rows.filter((row) => row.key === name).map((row) => row.name);
      if (names.length > 0) throw badRequest(`unable to delete key ${quote(name)} because it is currently referenced by these ${what}: ${names.join(", ")}`);
    };
    users("roles", space.roles.all());
    users("clients", space.clients.all());
    await space.keys.delete(name);
  };

  return [
    {
      pattern: "oidc/key", summary: "Lists keys.", fields: LIST_FIELDS,
      operations: { list: (_r, d) => listResponse(page(space.keys.all(), (key) => key.name, d).map((key) => key.name)) },
    },
    {
      pattern: `oidc/key/${named("name")}`, summary: "Reads, writes or deletes a key.", fields: KEY_FIELDS, exists: (_r, d) => space.keys.has(d.string("name")),
      operations: {
        read: (_r, d) => {
          const key = space.keys.get(d.string("name"));
          if (!key) throw notFound();
          return { data: { algorithm: key.algorithm, allowed_client_ids: key.allowedClientIds, rotation_period: key.rotationPeriod, verification_ttl: key.verificationTtl } };
        },
        update: (_r, d) => space.lock.run(() => save(d)),
        delete: (_r, d) => space.lock.run(() => remove(d.string("name"))),
      },
    },
    {
      pattern: `oidc/key/${named("name")}/rotate`, summary: "Replaces the key pair of a key now.", fields: { name: NAME, verification_ttl: { type: "duration", description: "Overrides the setting of the key for the pair that is replaced." } },
      operations: {
        update: (_r, d) => space.lock.run(async () => {
          const key = space.keys.get(d.string("name"));
          if (!key) throw badRequest(`no named key found at ${quote(d.string("name"))}`);
          await space.keys.put(await rotate(key, d.has("verification_ttl") ? d.number("verification_ttl") : key.verificationTtl));
        }),
      },
    },
  ];
}

function rolePaths({ space }: OidcContext): PathSpec[] {
  const save = async (d: FieldData): Promise<void> => {
    const name = d.string("name");
    const known = space.roles.get(name);
    const keyName = d.has("key") ? d.string("key") : (known?.key ?? "");
    if (!keyName) throw badRequest("the key parameter is required");
    const template = d.has("template") ? readTemplate(d.string("template")) : (known?.template ?? "");
    const key = space.keys.get(keyName);
    if (!key) throw badRequest(`cannot find key ${quote(keyName)}`);
    const ttl = d.has("ttl") || !known ? d.number("ttl") : known.ttl;
    if (ttl > key.verificationTtl) throw badRequest("a role's token ttl cannot be longer than the verification_ttl of the key it references");
    const clientId = (d.has("client_id") ? d.string("client_id") : known?.clientId) || base62(26);
    await usableKey(space, keyName);
    await space.roles.put({ name, key: keyName, ttl, template, clientId });
  };
  return [
    {
      pattern: "oidc/role", summary: "Lists roles.", fields: LIST_FIELDS,
      operations: { list: (_r, d) => listResponse(page(space.roles.all(), (role) => role.name, d).map((role) => role.name)) },
    },
    {
      pattern: `oidc/role/${named("name")}`, summary: "Reads, writes or deletes a role.", fields: ROLE_FIELDS, exists: (_r, d) => space.roles.has(d.string("name")),
      operations: {
        read: (_r, d) => {
          const role = space.roles.get(d.string("name"));
          if (!role) throw notFound();
          return { data: { client_id: role.clientId, key: role.key, template: role.template, ttl: role.ttl } };
        },
        update: (_r, d) => space.lock.run(() => save(d)),
        delete: (_r, d) => space.lock.run(() => space.roles.delete(d.string("name"))),
      },
    },
  ];
}

function usePaths(ctx: OidcContext): PathSpec[] {
  const { core, space, store, namespace } = ctx;

  const issue = async (request: Request, role: Role): Promise<Response> => {
    const known = space.keys.get(role.key);
    const key = known?.signing ? known : await space.lock.run(() => usableKey(space, role.key));
    if (!key?.signing) throw badRequest(`key ${quote(role.key)} not found`);
    if (!key.allowedClientIds.includes("*") && !key.allowedClientIds.includes(role.clientId)) throw badRequest(`the key ${quote(key.name)} does not list the client ID of the role ${quote(role.name)} as an allowed client ID`);
    const entity = store.resolve(request.entityId);
    if (!entity) throw badRequest("no entity associated with the request's token");
    const now = Math.floor(Date.now() / 1000);
    // The template comes first: a name in it can come from metadata and must not replace who the token is for.
    const claims = { ...claimsOf(role.template, core.identity.template(entity.id)), aud: role.clientId, exp: now + role.ttl, iat: now, iss: issuerUrl(ctx, space.issuer), namespace: namespace.id, sub: entity.id };
    return { data: { client_id: role.clientId, token: sign(key.signing, claims), ttl: role.ttl } };
  };

  const wellKnown = (): Response => plainJson(200, {
    issuer: issuerUrl(ctx, space.issuer), jwks_uri: issuerUrl(ctx, space.issuer, "/.well-known/keys"), response_types_supported: ["id_token"],
    subject_types_supported: ["public"], id_token_signing_alg_values_supported: SIGNING_ALGORITHMS,
  }, { "Cache-Control": "max-age=3600" });
  const noChild = (_r: Request, d: FieldData): never => {
    throw badRequest(`invalid child issuer ${quote(d.string("child"))}`);
  };
  const childFields: Record<string, FieldSpec> = { child: { type: "string", description: "Name of the child issuer." } };

  return [
    {
      pattern: `oidc/token/${named("name")}`, summary: "Makes a signed identity token for the caller.", fields: { name: NAME },
      operations: {
        read: (r, d) => {
          const role = space.roles.get(d.string("name"));
          if (!role) throw badRequest(`role ${quote(d.string("name"))} not found`);
          return issue(r, role);
        },
      },
    },
    {
      pattern: "oidc/introspect", summary: "Says whether an identity token is good.",
      fields: { token: { type: "string", description: "Token to check." }, client_id: { type: "string", description: "Audience the token has to have." } },
      operations: {
        update: (_r, d) => {
          const problem = introspect(ctx, d.string("token"), d.string("client_id"));
          return plainJson(200, problem === undefined ? { active: true } : { active: false, error: problem });
        },
      },
    },
    { pattern: "oidc/\\.well-known/openid-configuration", summary: "Discovery document for identity tokens.", operations: { read: wellKnown } },
    { pattern: "oidc/\\.well-known/keys", summary: "Public keys for identity tokens.", operations: { read: () => plainJson(200, { keys: roleKeys(space).flatMap(publicKeys) }) } },
    { pattern: `oidc/(?<child>[^/]+)/\\.well-known/openid-configuration`, summary: "Discovery document of a child issuer.", fields: childFields, operations: { read: noChild } },
    { pattern: `oidc/(?<child>[^/]+)/\\.well-known/keys`, summary: "Public keys of a child issuer.", fields: childFields, operations: { read: noChild } },
  ];
}

/** What is wrong with an identity token, or undefined when it is good. */
function introspect(ctx: OidcContext, token: string, clientId: string): string | undefined {
  const parsed = parseToken(token);
  if (typeof parsed === "string") return `error parsing token: ${parsed}`;
  const keys: Jwk[] = roleKeys(ctx.space).flatMap(publicKeys);
  const good = keys.some((key) => key.alg === parsed.header["alg"] && (parsed.header["kid"] === undefined || key.kid === parsed.header["kid"]) && verifyJose(parsed.signed, parsed.signature, keyFromJwk(key), key.alg!));
  if (!good) return "unable to validate the token signature";
  const { claims } = parsed;
  const refuse = (why: string): string => `error validating claims: go-jose/go-jose/jwt: validation failed, ${why}`;
  const audience = Array.isArray(claims["aud"]) ? claims["aud"] : [claims["aud"]];
  const now = Date.now() / 1000;
  if (claims["iss"] !== issuerUrl(ctx, ctx.space.issuer)) return refuse("invalid issuer claim (iss)");
  if (clientId !== "" && !audience.includes(clientId)) return refuse("invalid audience claim (aud)");
  if (typeof claims["nbf"] === "number" && now + LEEWAY < claims["nbf"]) return refuse("token not valid yet (nbf)");
  if (typeof claims["exp"] === "number" && now - LEEWAY > claims["exp"]) return refuse("token is expired (exp)");
  const entity = ctx.store.resolve(String(claims["sub"]));
  if (!entity) return "entity was not found";
  return entity.disabled ? "entity is disabled" : undefined;
}

function parseToken(token: string): { header: Record<string, unknown>; claims: Record<string, unknown>; signed: string; signature: Buffer } | string {
  if (token === "") return "go-jose/go-jose: empty input";
  const parts = token.split(".");
  if (parts.length !== 3) return "go-jose/go-jose: compact JWS format must have three parts";
  const decoded: Buffer[] = [];
  for (const part of parts) {
    const bad = /[^\w-]/.exec(part);
    if (bad || part.length % 4 === 1) return `illegal base64 data at input byte ${bad ? bad.index : part.length - 1}`;
    decoded.push(Buffer.from(part, "base64url"));
  }
  const objects: Record<string, unknown>[] = [];
  for (const bytes of decoded.slice(0, 2)) {
    const text = bytes.toString();
    const value: unknown = text === "" || jsonProblem(text) ? undefined : JSON.parse(text);
    if (!isObject(value) && text !== "" && objects.length === 0) return "go-jose/go-jose: invalid protected header";
    objects.push(isObject(value) ? value : {});
  }
  const alg = typeof objects[0]!["alg"] === "string" ? objects[0]!["alg"] : "";
  if (!isSigningAlgorithm(alg)) return `unexpected signature algorithm ${quote(alg)}; expected [${SIGNING_ALGORITHMS.map((name) => JSON.stringify(name)).join(" ")}]`;
  return { header: objects[0]!, claims: objects[1]!, signed: `${parts[0]}.${parts[1]}`, signature: decoded[2]! };
}
