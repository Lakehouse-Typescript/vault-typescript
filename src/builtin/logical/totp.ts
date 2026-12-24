import type { BackendConfig } from "../../core/types.ts";
import { MAX_QR_SIZE, generateTotpSecret, decodeBase32, isTotpAlgorithm, otpauthUrl, totpBarcode, totpCode, validateTotp, type TotpAlgorithm, type TotpKey } from "../../crypto/totp.ts";
import { listResponse, namedWithAt, type Backend, type FieldData, type FieldSpec } from "../../logical/framework.ts";
import type { Request, Response } from "../../logical/types.ts";
import { badRequest, errorMessage, internalError, notFound } from "../../util/errors.ts";
import { QrError } from "../../util/qr.ts";
import { PAGE_FIELDS, pageOf } from "../token.ts";

interface StoredKey extends TotpKey {
  readonly issuer: string;
  readonly account_name: string;
}

/** Codes that were accepted, with the time in milliseconds until which they have to be refused. */
type UsedCodes = Record<string, number>;

const MAX_KEY_SIZE = 65_536;

const KEY_FIELDS: Record<string, FieldSpec> = {
  name: { type: "string", description: "Name of the key." },
  generate: { type: "bool", default: false, description: "Makes a new secret. Otherwise the secret comes from 'url' or 'key'." },
  exported: { type: "bool", default: true, description: "Returns the address and the QR code of a new secret." },
  key_size: { type: "int", default: 20, description: "Bytes of a new secret." },
  key: { type: "string", description: "Shared secret in base32." },
  issuer: { type: "string", description: "Name of the organization." },
  account_name: { type: "string", description: "Name of the account." },
  period: { type: "duration", default: 30, description: "Time that a code lasts." },
  algorithm: { type: "string", default: "SHA1", description: "SHA1, SHA256 or SHA512." },
  digits: { type: "int", default: 6, description: "Length of a code, 6 or 8." },
  skew: { type: "int", default: 1, description: "Periods before and after the current one that are accepted, 0 or 1." },
  qr_size: { type: "int", default: 200, description: "Width of the QR code in pixels. Zero leaves it out." },
  url: { type: "string", description: "An otpauth:// address with all settings." },
};

/** Makes and checks one-time passwords. */
export async function totpBackend(config: BackendConfig): Promise<Backend> {
  const keys = config.storage.view("key/");
  const usedStorage = config.storage.view("used/");
  /** Accepted codes per key. Also stored, so that a restart does not let a code pass twice. */
  const used = new Map<string, UsedCodes>();

  const load = async (name: string): Promise<StoredKey> => {
    const key = await keys.getJson<StoredKey>(name);
    if (!key) throw badRequest(`unknown key: ${name}`);
    return key;
  };

  const write = async (_request: Request, data: FieldData): Promise<Response | undefined> => {
    const generate = data.bool("generate");
    const key = settings(data, generate);
    if (!generate) {
      await keys.putJson(data.string("name"), key);
      return undefined;
    }
    const answer: Record<string, unknown> = {};
    if (data.bool("exported")) {
      answer["url"] = otpauthUrl(key, key.issuer, key.account_name);
      const pixels = data.number("qr_size");
      try {
        if (pixels > 0) answer["barcode"] = totpBarcode(answer["url"] as string, pixels);
      } catch (error) {
        if (error instanceof QrError) throw internalError(`failed to generate QR code image: ${error.message}`);
        throw error;
      }
    }
    await keys.putJson(data.string("name"), key);
    return data.bool("exported") ? { data: answer } : undefined;
  };

  const validate = async (_request: Request, data: FieldData): Promise<Response> => {
    const name = data.string("name");
    const code = data.string("code").trim();
    if (data.string("code") === "") throw badRequest("the code value is required");
    const key = await load(name);
    const stored = used.get(name) ?? (await usedStorage.getJson<UsedCodes>(name)) ?? {};
    const now = Date.now();
    // From here to `used.set` nothing waits, so two requests with the same code can't both pass.
    const codes = Object.fromEntries(Object.entries({ ...stored, ...used.get(name) }).filter(([, until]) => until > now));
    if (Object.hasOwn(codes, code)) throw badRequest("code already used; wait until the next time period");
    if (validateTotp(key, code, now) === undefined) return { data: { valid: false } };
    codes[code] = now + key.period * (2 * key.skew + 1) * 1000;
    used.set(name, codes);
    await usedStorage.putJson(name, codes);
    return { data: { valid: true } };
  };

  return {
    help: "The TOTP engine makes and checks one-time passwords.",
    paths: [
      { pattern: "keys", summary: "Lists the keys.", fields: PAGE_FIELDS, operations: { list: async (_r, d) => listResponse(await keys.list("", pageOf(d))) } },
      {
        pattern: `keys/${namedWithAt("name")}`, summary: "Creates, reads and deletes a key.", fields: KEY_FIELDS,
        operations: {
          update: write,
          read: async (_r, d) => {
            const key = await keys.getJson<StoredKey>(d.string("name"));
            if (!key) throw notFound();
            return { data: { account_name: key.account_name, algorithm: key.algorithm, digits: key.digits, issuer: key.issuer, period: key.period } };
          },
          delete: async (_r, d) => {
            const name = d.string("name");
            await config.storage.write([{ key: `key/${name}`, value: undefined }, { key: `used/${name}`, value: undefined }]);
          },
        },
      },
      {
        pattern: `code/${namedWithAt("name")}`, summary: "Makes a code, or checks one.",
        fields: { name: { type: "string", description: "Name of the key." }, code: { type: "string", description: "Code to check." } },
        operations: { read: async (_r, d) => ({ data: { code: totpCode(await load(d.string("name"))) } }), update: validate },
      },
    ],
    async periodic() {
      const now = Date.now();
      for (const [name, codes] of used) {
        if (Object.values(codes).some((until) => until > now)) continue;
        used.delete(name);
        await usedStorage.delete(name);
      }
    },
  };
}

/** Takes the settings from the request, or from the address in it, and checks them. */
function settings(data: FieldData, generate: boolean): StoredKey {
  let secret = data.string("key");
  let issuer = data.string("issuer");
  let account = data.string("account_name");
  let algorithm = data.string("algorithm");
  let digits = data.number("digits");
  let period = data.number("period");
  const url = data.string("url");
  if (generate) {
    if (secret !== "") throw badRequest("a key should not be passed if generate is true");
    if (url !== "") throw badRequest("a url should not be passed if generate is true");
  } else if (url !== "") {
    const { path, query } = parseUrl(url);
    const label = path.startsWith("/") ? path.slice(1) : path;
    const colon = label.indexOf(":");
    account = label.slice(colon + 1);
    if (colon >= 0) issuer = label.slice(0, colon);
    issuer = query.get("issuer") || issuer;
    period = query.get("period") ? wholeNumber(query.get("period")!, "period") : period;
    digits = query.get("digits") ? wholeNumber(query.get("digits")!, "digits") : digits;
    algorithm = query.get("algorithm") || algorithm;
    secret = query.get("secret") ?? "";
  }
  const skew = data.number("skew");
  if (digits !== 6 && digits !== 8) throw badRequest("the digits value can only be 6 or 8");
  if (!isTotpAlgorithm(algorithm)) throw badRequest("the algorithm value is not valid");
  if (period <= 0) throw badRequest("the period value must be greater than zero");
  if (skew !== 0 && skew !== 1) throw badRequest("the skew value must be 0 or 1");
  const qrSize = data.number("qr_size");
  if (qrSize < 0) throw badRequest("the qr_size value must be greater than or equal to zero");
  if (qrSize > MAX_QR_SIZE) throw badRequest(`the qr_size value must be at most ${MAX_QR_SIZE}`);
  const keySize = data.number("key_size");
  if (keySize <= 0) throw badRequest("the key_size value must be greater than zero");
  if (keySize > MAX_KEY_SIZE) throw badRequest(`the key_size value must be at most ${MAX_KEY_SIZE}`);
  if (generate) {
    if (account === "") throw badRequest("the account_name value is required for generated keys");
    if (issuer === "") throw badRequest("the issuer value is required for generated keys");
    secret = generateTotpSecret(keySize);
  } else {
    if (secret === "") throw badRequest("the key value is required");
    try {
      decodeBase32(secret);
    } catch (error) {
      throw badRequest(`invalid key value: ${errorMessage(error)}`);
    }
  }
  return { secret, issuer, account_name: account, algorithm: algorithm satisfies TotpAlgorithm, digits, period, skew };
}

function wholeNumber(text: string, name: string): number {
  const value = /^[+-]?\d+$/.test(text) ? Number(text) : NaN;
  if (!(Math.abs(value) < 2 ** 63)) throw badRequest(`an error occurred while parsing ${name} value in url`);
  return value;
}

function unescape(text: string): string | undefined {
  if (/%(?![\da-fA-F]{2})/.test(text)) return undefined;
  return text.replace(/(?:%[\da-fA-F]{2})+/g, (run) => Buffer.from(run.replaceAll("%", ""), "hex").toString());
}

/** Splits an address into its decoded path and the first value of each query field. Pairs that can't be decoded are skipped. */
function parseUrl(url: string): { path: string; query: Map<string, string> } {
  const wrong = badRequest("an error occurred while parsing url string");
  const match = /^([^#]*?)(?:\?([^#]*))?(?:#(.*))?$/s.exec(url);
  if (!match || /[\x00-\x1f\x7f]/.test(url) || (match[3] !== undefined && unescape(match[3]) === undefined)) throw wrong;
  let place = match[1]!;
  const scheme = /^[A-Za-z][A-Za-z\d+\-.]*:/.exec(place);
  if (scheme) {
    place = place.slice(scheme[0].length);
    if (!place.startsWith("/")) place = "";
  } else if (/^[^/]*:/.test(place)) throw wrong;
  if (place.startsWith("//")) {
    const host = /^\/\/([^/]*)/.exec(place)![1]!;
    place = place.slice(host.length + 2);
    if (!/^(?:[^@]*@)?(?:\[[\da-fA-F:.%]*\]|[^\s:%[\]@\\^`{}|]*)(?::\d*)?$/.test(host)) throw wrong;
  }
  const path = unescape(place);
  if (path === undefined) throw wrong;
  const query = new Map<string, string>();
  for (const pair of (match[2] ?? "").split("&")) {
    if (pair === "" || pair.includes(";")) continue;
    const at = pair.indexOf("=");
    const [name, value] = [at < 0 ? pair : pair.slice(0, at), at < 0 ? "" : pair.slice(at + 1)].map((part) => unescape(part.replaceAll("+", " ")));
    if (name !== undefined && value !== undefined && !query.has(name)) query.set(name, value);
  }
  return { path, query };
}
