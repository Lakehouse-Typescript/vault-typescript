import { MAX_QR_SIZE, isTotpAlgorithm, generateTotpSecret, otpauthUrl, totpBarcode, type TotpKey } from "../../../crypto/totp.ts";
import { listResponse, type FieldData, type FieldSpec, type PathSpec } from "../../../logical/framework.ts";
import type { Request, Response } from "../../../logical/types.ts";
import { badRequest, errorMessage, internalError, notFound } from "../../../util/errors.ts";
import { uuid } from "../../../util/random.ts";
import { LIST_FIELDS, page, type IdentityContext } from "../shared.ts";
import type { EntityRecord, TotpSecret } from "../store.ts";
import { MFA_TYPES, type MfaMethod, type MfaRegistry, type MfaSpace, type MfaType, type TotpMethod } from "./space.ts";
import { quote } from "../../../util/quote.ts";

export interface MfaContext extends IdentityContext {
  readonly registry: MfaRegistry;
  readonly mfa: MfaSpace;
}

const UUID = "[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}";
const METHOD_ID: FieldSpec = { type: "string", description: "Id of the method." };
const METHOD_NAME: FieldSpec = { type: "string", description: "Name for the method, instead of its id." };
const ENTITY_ID: FieldSpec = { type: "string", description: "Id of the entity." };
const USERNAME_FORMAT: FieldSpec = { type: "string", description: 'How to make the name for the service, such as "{{identity.entity.name}}@example.com". Without it, the name of the entity is used.' };

const FIELDS: Record<MfaType, Record<string, FieldSpec>> = {
  totp: {
    issuer: { type: "string", description: "Name of the organization, as authenticator apps show it." },
    period: { type: "duration", default: 30, description: "How long a code lasts." },
    key_size: { type: "int", default: 20, description: "Bytes in the shared secret." },
    qr_size: { type: "int", default: 200, description: "Width of the QR code in pixels. 0 makes none." },
    algorithm: { type: "string", default: "SHA1", description: "SHA1, SHA256 or SHA512." },
    digits: { type: "int", default: 6, description: "Digits of a code: 6 or 8." },
    skew: { type: "int", default: 1, description: "Periods before and after the current one whose codes are fine too: 0 or 1." },
    max_validation_attempts: { type: "int", description: "Wrong codes in a row before the user has to wait." },
    enable_self_enrollment: { type: "bool", default: false, description: "Not available in this edition." },
  },
  duo: {
    username_format: USERNAME_FORMAT,
    secret_key: { type: "string", description: "Secret key for Duo." },
    integration_key: { type: "string", description: "Integration key for Duo." },
    api_hostname: { type: "string", description: "Host of the Duo API." },
    push_info: { type: "string", description: "More about the login, shown with the push message." },
    use_passcode: { type: "bool", description: "Tells clients to ask for a passcode." },
  },
  okta: {
    username_format: USERNAME_FORMAT,
    org_name: { type: "string", description: "Name of the organization at Okta." },
    api_token: { type: "string", description: "Token for the Okta API." },
    base_url: { type: "string", description: 'Domain of the Okta API. "okta.com" by default.' },
    primary_email: { type: "bool", description: "Looks users up by their main e-mail address instead of their login." },
    production: { type: "bool", description: "Old way to choose the domain. Use base_url." },
  },
  pingid: {
    username_format: USERNAME_FORMAT,
    settings_file_base64: { type: "string", description: "Settings file from PingID, in base64." },
  },
};

const DEFAULT_ATTEMPTS = 5;

function readTotp(data: FieldData, base: Base): MfaMethod {
  const [period, digits, keySize, skew, algorithm] = [data.number("period"), data.number("digits"), data.number("key_size"), data.number("skew"), data.string("algorithm")];
  if (period <= 0) throw badRequest("period must be greater than zero");
  if (!isTotpAlgorithm(algorithm)) throw badRequest("unrecognized algorithm");
  if (digits !== 6 && digits !== 8) throw badRequest("digits can only be 6 or 8");
  if (skew !== 0 && skew !== 1) throw badRequest("skew must be 0 or 1");
  if (keySize <= 0) throw badRequest("key_size must be greater than zero");
  if (keySize > 1024) throw badRequest("key_size is too large");
  const issuer = data.string("issuer");
  if (!issuer) throw badRequest("issuer must be set");
  const qrSize = data.number("qr_size");
  if (qrSize > MAX_QR_SIZE) throw badRequest(`qr_size must be at most ${MAX_QR_SIZE}`);
  const attempts = data.number("max_validation_attempts");
  if (attempts < 0) throw badRequest("max_validation_attempts must be greater than zero");
  if (data.bool("enable_self_enrollment")) throw badRequest("enable_self_enrollment is an enterprise only feature");
  return { ...base, type: "totp", issuer, period, digits, keySize, skew, algorithm, qrSize, maxAttempts: attempts || DEFAULT_ATTEMPTS };
}

function readDuo(data: FieldData, base: Base, usernameFormat: string): MfaMethod {
  const need = (name: string): string => {
    if (!data.string(name)) throw badRequest(`${name} is empty`);
    return data.string(name);
  };
  return {
    ...base, type: "duo", usernameFormat, secretKey: need("secret_key"), integrationKey: need("integration_key"), apiHostname: need("api_hostname"),
    pushInfo: data.string("push_info"), usePasscode: data.bool("use_passcode"),
  };
}

function readOkta(data: FieldData, base: Base, usernameFormat: string): MfaMethod {
  const need = (name: string): string => {
    if (!data.string(name)) throw badRequest(`${name} must be set`);
    return data.string(name);
  };
  const [orgName, apiToken, baseUrl] = [need("org_name"), need("api_token"), data.string("base_url")];
  const strange = /[\s"<>\\^`{|}]/.exec(baseUrl);
  if (strange) throw badRequest(`error parsing given base_url: parse ${quote(`https://${orgName},${baseUrl}`)}: invalid character ${quote(strange[0])} in host name`);
  const place = baseUrl ? { baseUrl } : data.has("base_url") ? { production: true } : data.has("production") ? { production: data.bool("production") } : { baseUrl: "okta.com" };
  return { ...base, type: "okta", usernameFormat, orgName, apiToken, primaryEmail: data.bool("primary_email"), ...place };
}

const PING_KEYS: Record<string, "key" | "token" | "idpUrl" | "orgAlias" | "adminUrl" | "authenticatorUrl"> = {
  use_base64_key: "key", token: "token", idp_url: "idpUrl", org_alias: "orgAlias", admin_url: "adminUrl", authenticator_url: "authenticatorUrl",
};

function readPing(data: FieldData, base: Base, usernameFormat: string): MfaMethod {
  const encoded = data.string("settings_file_base64");
  if (!encoded) throw badRequest("settings_file_base64 is empty");
  const wrong = /[^A-Za-z0-9+/=\r\n]/.exec(encoded);
  if (wrong) throw badRequest(`illegal base64 data at input byte ${wrong.index}`);
  const settings = { key: "", token: "", idpUrl: "", orgAlias: "", adminUrl: "", authenticatorUrl: "" };
  let useSignature = false;
  for (const raw of Buffer.from(encoded, "base64").toString().split("\n")) {
    const line = raw.endsWith("\r") ? raw.slice(0, -1) : raw;
    if (line === "" || line.startsWith("#")) continue;
    const at = line.indexOf("=");
    if (at < 0) throw badRequest(`pingid settings file contains a non-empty non-comment line that is not in key=value format: ${quote(line)}`);
    const [name, value] = [line.slice(0, at), line.slice(at + 1)];
    if (name === "use_signature") {
      if (!/^(?:1|0|t|f|true|false)$/i.test(value)) throw badRequest("error parsing use_signature value in pingid settings file");
      useSignature = /^(?:1|t|true)$/i.test(value);
    } else {
      const known = Object.hasOwn(PING_KEYS, name) ? PING_KEYS[name] : undefined;
      if (!known) throw badRequest(`unknown key ${quote(name)} in pingid settings file`);
      settings[known] = value;
    }
  }
  return { ...base, type: "pingid", usernameFormat, useSignature, ...settings };
}

type Base = Pick<MfaMethod, "id" | "name" | "namespaceId">;

/** Every write replaces the whole configuration. Only the name and the username format stay when they are left out. */
function readMethod(type: MfaType, data: FieldData, base: Base, known: MfaMethod | undefined): MfaMethod {
  const format = data.has("username_format") || !known || known.type === "totp" ? data.string("username_format") : known.usernameFormat;
  if (type === "totp") return readTotp(data, base);
  return type === "duo" ? readDuo(data, base, format) : type === "okta" ? readOkta(data, base, format) : readPing(data, base, format);
}

/** Settings without the secret ones. */
function describe(registry: MfaRegistry, method: MfaMethod): Record<string, unknown> {
  const base = { id: method.id, name: method.name, namespace_id: method.namespaceId, namespace_path: registry.pathOf(method), type: method.type };
  switch (method.type) {
    case "totp":
      return {
        ...base, algorithm: method.algorithm, digits: method.digits, issuer: method.issuer, key_size: method.keySize, max_validation_attempts: method.maxAttempts,
        period: method.period, qr_size: method.qrSize, skew: method.skew,
      };
    case "duo":
      return { ...base, api_hostname: method.apiHostname, mount_accessor: "", pushinfo: method.pushInfo, use_passcode: method.usePasscode, username_format: method.usernameFormat };
    case "okta":
      return {
        ...base, mount_accessor: "", org_name: method.orgName, username_format: method.usernameFormat,
        ...(method.baseUrl === undefined ? { production: method.production ?? false } : { base_url: method.baseUrl }),
      };
    case "pingid":
      return { ...base, admin_url: method.adminUrl, authenticator_url: method.authenticatorUrl, idp_url: method.idpUrl, org_alias: method.orgAlias, use_signature: method.useSignature };
  }
}

export function methodPaths(ctx: MfaContext): PathSpec[] {
  const { registry, mfa: { methods }, namespace } = ctx;
  const list = (data: FieldData, type?: MfaType): Response => {
    const rows = page(methods.all().filter((method) => type === undefined || method.type === type), (method) => method.id, data);
    return listResponse(rows.map((method) => method.id), Object.fromEntries(rows.map((method) => [method.id, describe(registry, method)])));
  };
  const byName = (name: string): MfaMethod | undefined => (name ? methods.find((method) => method.name === name) : undefined);

  const create = async (type: MfaType, data: FieldData): Promise<Response> => {
    const name = data.string("method_name");
    // A name that is taken means that method, whatever type it had.
    const known = byName(name);
    const method = readMethod(type, data, { id: known?.id ?? uuid(), name, namespaceId: namespace.id }, known);
    await methods.put(method);
    return { data: { method_id: method.id } };
  };
  const change = async (type: MfaType, data: FieldData): Promise<void> => {
    const known = methods.get(data.string("method_id"));
    const name = data.string("method_name") || (known?.name ?? "");
    const method = readMethod(type, data, { id: data.string("method_id"), name, namespaceId: namespace.id }, known);
    // The id is the server's to choose, so a write to an unknown one does nothing.
    if (!known) return;
    if (name !== known.name && byName(name)) throw internalError(`a login MFA method configuration with the method name ${name} already exists`);
    await methods.put(method);
  };
  const remove = async (type: MfaType, id: string): Promise<void> => {
    const known = methods.get(id);
    if (!known) return;
    const user = registry.userOf(id);
    if (user) throw internalError(`methodID is still used by an enforcement configuration with ID: ${user.id}`);
    if (known.type !== type) throw internalError("method type does not match the MFA config type");
    await methods.delete(id);
  };

  const ofType = (type: MfaType): PathSpec[] => [
    {
      pattern: `mfa/method/${type}`, summary: `Lists or creates methods of the type ${type}.`, fields: { ...LIST_FIELDS, method_name: METHOD_NAME, ...FIELDS[type] },
      operations: { list: (_r, d) => list(d, type), update: (_r, d) => registry.lock.run(() => create(type, d)) },
    },
    {
      pattern: `mfa/method/${type}/(?<method_id>${UUID})`, summary: `Reads, changes or deletes a method of the type ${type}.`, fields: { method_id: METHOD_ID, method_name: METHOD_NAME, ...FIELDS[type] },
      operations: {
        read: (_r, d) => {
          const method = methods.get(d.string("method_id"));
          if (!method) throw notFound();
          if (method.type !== type) throw badRequest(`failed to find the method ID under MFA type ${type}.`);
          return { data: describe(registry, method) };
        },
        update: (_r, d) => registry.lock.run(() => change(type, d)),
        delete: (_r, d) => registry.lock.run(() => remove(type, d.string("method_id"))),
      },
    },
  ];

  return [
    { pattern: "mfa/method", summary: "Lists methods of all types.", fields: LIST_FIELDS, operations: { list: (_r, d) => list(d) } },
    ...totpPaths(ctx),
    ...MFA_TYPES.flatMap(ofType),
    {
      pattern: `mfa/method/(?<method_id>${UUID})`, summary: "Reads a method of any type.", fields: { method_id: METHOD_ID },
      operations: {
        read: (_r, d) => {
          const method = methods.get(d.string("method_id"));
          if (!method) throw notFound();
          return { data: describe(registry, method) };
        },
      },
    },
  ];
}

export const keyOf = ({ secret, algorithm, digits, period, skew }: TotpSecret): TotpKey => ({ secret, algorithm: isTotpAlgorithm(algorithm) ? algorithm : "SHA1", digits, period, skew });

/** The shared secrets behind one-time codes. They are kept with the entity. */
function totpPaths(ctx: MfaContext): PathSpec[] {
  const { registry, store, namespace } = ctx;
  const methodOf = (id: string): MfaMethod => {
    const method = registry.method(namespace, id);
    if (!method) throw badRequest(`configuration for method ID ${quote(id)} does not exist`);
    return method;
  };
  const entityOf = (id: string): EntityRecord => {
    const entity = store.resolve(id);
    if (!entity || entity.namespaceId !== namespace.id) throw badRequest("invalid entity ID");
    return entity;
  };
  const make = (method: TotpMethod, entity: EntityRecord): { secret: TotpSecret; url: string; barcode: string } => {
    const { algorithm, digits, period, skew, issuer, keySize } = method;
    const secret: TotpSecret = { secret: generateTotpSecret(keySize), algorithm, digits, period, skew, issuer, account: entity.id, keySize };
    const url = otpauthUrl(keyOf(secret), issuer, entity.id);
    try {
      return { secret, url, barcode: method.qrSize === 0 ? "" : totpBarcode(url, method.qrSize) };
    } catch (error) {
      throw internalError(`failed to generate QR code image: ${errorMessage(error)}`);
    }
  };

  const generate = async (methodId: string, entityId: string): Promise<Response> => {
    if (!methodId) throw badRequest("missing method ID");
    if (!entityId) throw badRequest("missing entityID");
    const method = methodOf(methodId);
    entityOf(entityId);
    if (method.type !== "totp") throw badRequest(`generate not available for MFA type ${quote(method.type)}`);
    return store.lock.write(async (): Promise<Response> => {
      const entity = entityOf(entityId);
      if (entity.totp?.[method.id]) return { warnings: [`Entity already has a secret for MFA method ${quote(method.name)}`] };
      const { secret, url, barcode } = make(method, entity);
      await store.commit({ entities: [{ ...entity, totp: { ...entity.totp, [method.id]: secret } }] }, false);
      return { data: { barcode, url } };
    });
  };
  const destroy = async (methodId: string, entityId: string): Promise<void> => {
    if (!methodId) throw badRequest("missing method ID");
    if (!entityId) throw badRequest("missing entity ID");
    entityOf(entityId);
    const method = methodOf(methodId);
    if (method.type !== "totp") throw internalError("method ID does not match TOTP type");
    await store.lock.write(async () => {
      const entity = entityOf(entityId);
      if (!entity.totp?.[method.id]) return;
      const { [method.id]: _gone, ...totp } = entity.totp;
      await store.commit({ entities: [{ ...entity, totp }] }, false);
    });
  };

  return [
    {
      pattern: "mfa/method/totp/generate", summary: "Makes the caller a shared secret for one-time codes.", fields: { method_id: METHOD_ID },
      operations: { update: (r: Request, d) => generate(d.string("method_id"), r.entityId) },
    },
    {
      pattern: "mfa/method/totp/admin-generate", summary: "Makes an entity a shared secret for one-time codes.", fields: { method_id: METHOD_ID, entity_id: ENTITY_ID },
      operations: { update: (_r, d) => generate(d.string("method_id"), d.string("entity_id")) },
    },
    {
      pattern: "mfa/method/totp/admin-destroy", summary: "Takes the shared secret away from an entity.", fields: { method_id: METHOD_ID, entity_id: ENTITY_ID },
      operations: { update: (_r, d) => destroy(d.string("method_id"), d.string("entity_id")) },
    },
  ];
}
