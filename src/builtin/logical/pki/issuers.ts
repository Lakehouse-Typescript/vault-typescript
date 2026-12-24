import { parsePem } from "../../../crypto/asn1.ts";
import { keyTypeOf, readPrivateKey } from "../../../crypto/pkcs.ts";
import { certificatePem, isCa, isSignedBy, parseCertificate, publicKeyDer, type ParsedCertificate } from "../../../crypto/x509.ts";
import { listResponse, type FieldData, type PathSpec, named } from "../../../logical/framework.ts";
import type { Response } from "../../../logical/types.ts";
import type { StorageOp } from "../../../storage/physical.ts";
import { formatTimeNs, nowNs } from "../../../util/duration.ts";
import { badRequest, errorMessage, internalError } from "../../../util/errors.ts";
import { PAGE_FIELDS } from "../../token.ts";
import type { Revocations } from "./crl.ts";
import { issuerField, type Fields } from "./fields.ts";
import { certOp } from "./generate.ts";
import { PASSED_A_PATH, page } from "./keys.ts";
import type { Certificates } from "./revoke.ts";
import type { Roles } from "./roles.ts";
import {
  ReferenceError, SIGNATURE_NAMES, USAGES, checkName, colonSerial, dashSerial, findIssuer, findKey, maySignCrls, newIssuerRecord, keyOf, importedKey, usageText,
  type CaState, type CaStore, type Issuer, type IssuerRecord, type KeyRecord, type LeafBehavior, type Usage,
} from "./state.ts";
import { AIA_WARNING, NO_URLS, changedUrls, hasUrls, type Urls } from "./urls.ts";
import { quote } from "../../../util/quote.ts";

const BEHAVIORS: readonly string[] = ["err", "truncate", "permit", "always_enforce_err"];

const ISSUER_FIELDS: Fields = {
  ...issuerField, issuer_name: { type: "string", description: "Name of the issuer." },
  leaf_not_after_behavior: { type: "string", description: "What happens to certificates that would outlive the issuer: err, truncate or permit.", default: "err" },
  manual_chain: { type: "comma-string-list", description: "Chain to give out instead of the computed one, this issuer first." },
  usage: { type: "comma-string-list", description: "What the issuer may be used for.", default: ["read-only", "issuing-certificates", "crl-signing", "ocsp-signing"] },
  revocation_signature_algorithm: { type: "string", description: "Signature algorithm for revocation lists and OCSP." },
  issuing_certificates: { type: "comma-string-list", description: "URLs of the certificate of this issuer." }, crl_distribution_points: { type: "comma-string-list", description: "URLs of the revocation list." },
  delta_crl_distribution_points: { type: "comma-string-list", description: "URLs of the delta revocation list." }, ocsp_servers: { type: "comma-string-list", description: "URLs of OCSP responders." },
  enable_aia_url_templating: { type: "bool", description: "Fills in {{cluster_path}}, {{cluster_aia_path}} and {{issuer_id}} in these URLs." },
};

/** What an answer about an issuer shows. */
export function issuerData(issuer: Issuer): Record<string, unknown> {
  const { record } = issuer;
  const urls = record.urls ?? NO_URLS;
  const list = (urls_: readonly string[]): readonly string[] | null => (record.urls && urls_.length === 0 ? null : urls_);
  return {
    ca_chain: issuer.chain.map((one) => one.pem), certificate: issuer.pem, crl_distribution_points: list(urls.crl_distribution_points), delta_crl_distribution_points: list(urls.delta_crl_distribution_points),
    enable_aia_url_templating: urls.enable_templating, issuer_id: record.id, issuer_name: record.name, issuing_certificates: list(urls.issuing_certificates), key_id: record.key_id, leaf_not_after_behavior: record.leaf_not_after_behavior,
    manual_chain: record.manual_chain, ocsp_servers: list(urls.ocsp_servers), revocation_signature_algorithm: record.revocation_signature_algorithm, revoked: record.revoked_at !== "", usage: usageText(record.usage),
    ...(record.revoked_at === "" ? {} : { revocation_time: Number(BigInt(record.revoked_at) / 1_000_000_000n), revocation_time_rfc3339: formatTimeNs(BigInt(record.revoked_at)) }),
  };
}

function usagesFrom(names: readonly string[]): Usage[] {
  const bad = names.filter((name) => name !== "" && !USAGES.includes(name.trim().toLowerCase() as Usage));
  if (bad.length > 0) throw badRequest(`Unable to parse specified usages: [${names.join(" ")}] - valid values are ${USAGES.join(",")}`);
  const wanted = new Set(names.map((name) => name.trim().toLowerCase()));
  return USAGES.filter((usage) => usage === "read-only" || wanted.has(usage));
}

const PSS_WARNING = "Issuer uses a PSS Revocation Signature Algorithm. This algorithm will be downgraded to PKCS#1v1.5 signature scheme on OCSP responses, due to limitations in the OCSP library.";

function signatureFrom(text: string, issuer: Issuer): string {
  if (text === "") return "";
  const plain = text.toLowerCase();
  const found = Object.entries(SIGNATURE_NAMES).find(([name]) => name.toLowerCase() === (plain === "pureed25519" ? "ed25519" : plain));
  if (!found) throw badRequest(`Unknown signature algorithm value: 0 - valid values are ${[...Object.keys(SIGNATURE_NAMES).map((name) => name.toLowerCase()), "pureed25519"].join(", ")}`);
  const type = keyTypeOf(issuer.certificate.publicKey);
  if (found[1].type !== type) throw internalError(`unable to use issuer of type ${{ rsa: "RSA", ec: "ECDSA", ed25519: "Ed25519", "ml-dsa": "ML-DSA" }[type ?? "rsa"]} to sign with ${found[1].label} key type`);
  return found[0];
}

type Save = Parameters<Parameters<CaStore["change"]>[0]>[1];

export class Issuers {
  readonly #ca: CaStore;
  readonly #urls: Urls;
  readonly #revocations: Revocations;
  readonly #roles: Roles;
  readonly #certificates: Certificates;
  readonly #changed: () => Promise<string[]>;

  constructor(parts: { ca: CaStore; urls: Urls; revocations: Revocations; roles: Roles; certificates: Certificates; changed: () => Promise<string[]> }) {
    this.#ca = parts.ca;
    this.#urls = parts.urls;
    this.#revocations = parts.revocations;
    this.#roles = parts.roles;
    this.#certificates = parts.certificates;
    this.#changed = parts.changed;
  }

  /** Changes the settings of an issuer. Fields that are not sent keep their value only with `keep`. */
  #update(data: FieldData, keep: boolean): Promise<Response> {
    return this.#ca.change(async (state, save) => {
      const issuer = findIssuer(state, data.string("issuer_ref"));
      const { record } = issuer;
      const use = (name: string): boolean => !keep || data.has(name);
      const name = use("issuer_name") ? data.string("issuer_name").trim() : record.name;
      checkName("issuer", name, state, record.id);
      const behavior = use("leaf_not_after_behavior") ? data.string("leaf_not_after_behavior") : record.leaf_not_after_behavior;
      if (!BEHAVIORS.includes(behavior)) throw badRequest("Unknown value for field `leaf_not_after_behavior`. Possible values are `err`, `truncate`, and `permit`.");
      const usage = use("usage") ? usagesFrom(data.list("usage")) : record.usage;
      if (record.revoked_at !== "" && usage.includes("issuing-certificates")) throw badRequest("This issuer was revoked; unable to modify its usage to include certificate signing again. Reissue this certificate (preferably with a new key) and modify that entry instead.");
      if (usage.includes("crl-signing") && !maySignCrls(issuer.certificate) && !record.usage.includes("crl-signing")) throw badRequest("the issuer's certificate lacks the CRL Signing key usage, so it can not have the usage crl-signing");
      const algorithm = use("revocation_signature_algorithm") ? signatureFrom(data.string("revocation_signature_algorithm"), issuer) : record.revocation_signature_algorithm;
      const urls = changedUrls(keep ? record.urls ?? NO_URLS : NO_URLS, data, "enable_aia_url_templating");
      const chain = use("manual_chain") ? chainFrom(data.list("manual_chain"), issuer, state) : record.manual_chain;
      const next: IssuerRecord = {
        ...record, name, leaf_not_after_behavior: behavior as LeafBehavior, usage, revocation_signature_algorithm: algorithm,
        urls: hasUrls(urls) ? urls : null, manual_chain: chain,
      };
      const changed = await save({ issuers: [next] });
      this.#revocations.forgetLists();
      const orphans = record.name !== "" && record.name !== name ? (await this.#roles.referring([record.name]))[0] ?? 0 : 0;
      const warnings = [
        ...(algorithm.endsWith("PSS") ? [PSS_WARNING] : []), ...(orphans > 0 ? [`${orphans} roles reference ${record.name}`] : []),
        ...await this.#urls.warnings(urls, (own) => `delta crl distribution points were set: ${own.delta_crl_distribution_points.join(", ")} but no base crl distribution point was set, consider setting base crl distribution point.`),
      ];
      return { data: issuerData(changed.issuers.get(record.id)!), ...(warnings.length > 0 ? { warnings } : {}) };
    });
  }

  #delete(reference: string): Promise<Response> {
    return this.#ca.change(async (state, save) => {
      let issuer: Issuer;
      try {
        issuer = findIssuer(state, reference);
      } catch {
        return { data: undefined, status: 200 };
      }
      const { id } = issuer.record;
      const wasDefault = state.defaultIssuer === id;
      await save({ removeIssuers: [id], ...(wasDefault ? { defaultIssuer: "" } : {}) });
      this.#revocations.forgetLists();
      await this.#revocations.publish();
      const [byName = 0, byId = 0, byDefault = 0] = await this.#roles.referring([issuer.record.name || id, id, "default"]);
      const warnings = [
        ...(byName > 0 ? [`${byName} roles reference ${issuer.record.name || id}`] : []), ...(byId > 0 ? [`${byId} roles reference ${id}`] : []),
        ...(wasDefault ? [`Deleted issuer ${id} (via issuer_ref ${reference}); this was configured as the default issuer. Operations without an explicit issuer will not work until a new default is configured.`] : []),
        ...(wasDefault && byDefault > 0 ? [`${byDefault} roles reference default`] : []),
      ];
      return { data: undefined, status: 200, ...(warnings.length > 0 ? { warnings } : {}) };
    });
  }

  #revoke(reference: string): Promise<Response> {
    return this.#ca.change(async (state, save) => {
      const issuer = findIssuer(state, reference);
      const { record, certificate } = issuer;
      if (record.revoked_at !== "") return { data: issuerData(issuer) };
      const selfSigned = isSignedBy(certificate, certificate);
      const parent = [...state.issuers.values()].find((one) => one !== issuer && !one.certificate.der.equals(certificate.der) && isSignedBy(certificate, one.certificate));
      // The certificate comes first: should the second write fail, then the issuer can still be revoked again.
      const signer = parent ?? (selfSigned && await this.#certificates.find(dashSerial(certificate.serial)) ? issuer : undefined);
      const { time } = signer ? await this.#revocations.record(certificate, signer, 0, nowNs()) : { time: nowNs() };
      const after = await save({ issuers: [{ ...record, revoked_at: String(time), usage: record.usage.filter((usage) => usage !== "issuing-certificates") }] });
      this.#revocations.forgetLists();
      // A revoked CA is news that can't wait for the next rebuild.
      await this.#revocations.publish();
      const warnings = [
        ...(selfSigned ? ["This issuer is a self-signed (potentially root) certificate. This means it may not be considered revoked if there is not an external, cross-signed variant of this certificate. This issuer's serial number will not appear on its own CRL."] : []),
        ...(parent ? [] : ["This issuer lacks another parent issuer within the mount. This means it will not appear on any other CRLs and may not be considered revoked by clients. Consider adding this issuer to its issuer's CRL as well if it is not self-signed."]),
        ...(state.defaultIssuer === record.id ? ["This issuer is currently configured as the default issuer for this mount; operations such as certificate issuance may not work until a new default issuer is selected."] : []),
      ];
      return { data: issuerData(after.issuers.get(record.id)!), ...(warnings.length > 0 ? { warnings } : {}) };
    });
  }

  /** Takes in CA certificates, and keys when the path allows it. */
  import(text: string, keysAllowed: boolean): Promise<Response> {
    return this.#ca.change(async (state, save) => {
      if (text === "") throw badRequest("'pem_bundle' and 'certificate' parameters were empty");
      if (text.length < 75) throw badRequest(`provided data for import was ${PASSED_A_PATH}`);
      const { certificates, keys } = readBundle(text);
      if (keys.length > 0 && !keysAllowed) throw badRequest("private keys found in the PEM bundle but not allowed by the path; use /issuers/import/bundle");
      const { data: result, warnings: unclear } = await importInto(state, save, certificates, keys);
      const isNew = result["imported_issuers"] !== null || result["imported_keys"] !== null;
      const now = await this.#ca.state();
      const lame = now.defaultIssuer !== "" && now.issuers.get(now.defaultIssuer)?.record.key_id === "";
      const warnings = [...(isNew ? await this.#changed() : []), ...unclear, ...(lame ? [`The default issuer ${NO_KEY}`] : []), ...((await this.#urls.missing()) ? [AIA_WARNING] : [])];
      return { data: result, ...(warnings.length > 0 ? { warnings } : {}) };
    });
  }

  paths(): PathSpec[] {
    const find = async (data: FieldData): Promise<Issuer> => findIssuer(await this.#ca.state(), data.string("issuer_ref"));
    const imports = (pattern: string, keysAllowed: boolean, summary: string, field = "pem_bundle"): PathSpec => ({
      pattern, summary, fields: { [field]: { type: "string", description: keysAllowed ? "Certificates and keys in PEM." : "Certificates in PEM." } }, operations: { update: (_r, data) => this.import(data.string(field), keysAllowed) },
    });
    return [
      {
        pattern: "issuers", summary: "Lists the issuers.", fields: PAGE_FIELDS,
        operations: {
          list: async (_r, data) => {
            const state = await this.#ca.state();
            const issuers = page([...state.issuers.values()], data, (issuer) => issuer.record.id);
            return listResponse(issuers.map((issuer) => issuer.record.id), Object.fromEntries(issuers.map(({ record, certificate }) => [
              record.id, { is_default: record.id === state.defaultIssuer, issuer_name: record.name, key_id: record.key_id, serial_number: colonSerial(certificate.serial) },
            ])));
          },
        },
      },
      imports("issuers/import/bundle", true, "Takes in CA certificates and their keys."),
      imports("issuers/import/cert", false, "Takes in CA certificates."),
      imports("config/ca", true, "Takes in CA certificates and their keys."),
      imports("intermediate/set-signed", false, "Takes in the certificate for a request that was made here.", "certificate"),
      {
        pattern: `issuer/${named("issuer_ref")}/revoke`, summary: "Marks an issuer as revoked.", fields: issuerField, operations: { update: (_r, data) => this.#revoke(data.string("issuer_ref")) },
      },
      {
        pattern: `issuer/${named("issuer_ref")}/json`, summary: "Shows the certificate and the chain of an issuer.", fields: issuerField,
        operations: {
          read: async (_r, data) => {
            const issuer = await find(data);
            return { data: { ca_chain: issuer.chain.map((one) => one.pem), certificate: issuer.pem, issuer_id: issuer.record.id, issuer_name: issuer.record.name } };
          },
        },
      },
      {
        pattern: `issuer/${named("issuer_ref")}/(?<form>der|pem)`, summary: "Gives out the certificate of an issuer as a file.", fields: { ...issuerField, form: { type: "string" } },
        operations: {
          read: async (_r, data) => {
            const issuer = await find(data);
            const pem = data.string("form") === "pem";
            return { raw: { status: 200, contentType: pem ? "application/pem-certificate-chain" : "application/pkix-cert", body: pem ? issuer.pem : issuer.certificate.der } };
          },
        },
      },
      {
        pattern: `issuer/${named("issuer_ref")}`, summary: "Manages an issuer.", fields: ISSUER_FIELDS,
        operations: { read: async (_r, data) => ({ data: issuerData(await find(data)) }), update: (_r, data) => this.#update(data, false), patch: (_r, data) => this.#update(data, true), delete: (_r, data) => this.#delete(data.string("issuer_ref")) },
      },
      {
        pattern: "config/issuers", summary: "Sets the default issuer.", fields: { default: { type: "string", description: "Name or id of the default issuer." }, default_follows_latest_issuer: { type: "bool", description: "Makes each new issuer the default one." } },
        operations: { read: async () => ({ data: defaultsOf(await this.#ca.state()) }), update: (_r, data) => this.#setDefault(data) },
      },
      { pattern: "root/replace", summary: "Makes another issuer the default one.", fields: { default: { type: "string", description: "Name or id of the new default issuer.", default: "next" } }, operations: { update: (_r, data) => this.#setDefault(data) } },
      {
        pattern: "config/keys", summary: "Sets the default key.", fields: { default: { type: "string", description: "Name or id of the default key." } },
        operations: {
          read: async () => ({ data: { default: (await this.#ca.state()).defaultKey } }),
          update: (_r, data) => this.#ca.change(async (state, save) => {
            const reference = data.string("default");
            if (reference === "" || reference === "default") throw badRequest("Invalid key specification; must be non-empty and can't be 'default'.");
            const { record } = resolved("issuer", () => findKey(state, reference));
            await save({ defaultKey: record.id });
            return { data: { default: record.id } };
          }),
        },
      },
      {
        pattern: "root", summary: "Deletes all issuers and keys.",
        operations: {
          delete: () => this.#ca.change(async (state, save) => {
            await save({ removeIssuers: [...state.issuers.keys()], removeKeys: [...state.keys.keys()], defaultIssuer: "", defaultKey: "" });
            this.#revocations.forgetLists();
            return { data: undefined, status: 200, warnings: ["DELETE /root deletes all keys and issuers; prefer the new DELETE /key/:key_ref and DELETE /issuer/:issuer_ref for finer granularity, unless removal of all keys and issuers is desired."] };
          }),
        },
      },
    ];
  }

  #setDefault(data: FieldData): Promise<Response> {
    return this.#ca.change(async (state, save) => {
      const reference = data.string("default");
      if (reference === "" || reference === "default") throw badRequest("Invalid issuer specification; must be non-empty and can't be 'default'.");
      const issuer = resolved("issuer", () => findIssuer(state, reference));
      const followLatest = data.has("default_follows_latest_issuer") ? data.bool("default_follows_latest_issuer") : state.followLatest;
      const next = await save({ defaultIssuer: issuer.record.id, followLatest });
      if (state.defaultIssuer !== issuer.record.id) {
        // The list of the default issuer also has what deleted issuers signed.
        this.#revocations.forgetLists();
        await this.#revocations.publish();
      }
      return { data: defaultsOf(next), ...(issuer.record.key_id === "" ? { warnings: [`This selected default issuer ${NO_KEY}`] } : {}) };
    });
  }
}

const NO_KEY = "has no key associated with it. Some operations like issuing certificates and signing CRLs will be unavailable with the requested default issuer until a key is imported or the default issuer is changed.";
const defaultsOf = (state: CaState): Record<string, unknown> => ({ default: state.defaultIssuer, default_follows_latest_issuer: state.followLatest });

function resolved<T>(kind: string, find: () => T): T {
  try {
    return find();
  } catch (error) {
    throw error instanceof ReferenceError ? badRequest(`Error resolving ${kind} reference: ${error.message}`) : error;
  }
}

function chainFrom(references: readonly string[], issuer: Issuer, state: CaState): string[] | null {
  const chain = references.filter((one) => one !== "").map((one) => findIssuer(state, one).record);
  if (chain.length === 0) return null;
  if (chain[0]!.id !== issuer.record.id) throw badRequest(`expected first cert in chain to be a self-reference, but was: ${references[0]}/${chain[0]!.id}`);
  return chain.map((record) => record.id);
}

interface Bundle {
  readonly certificates: ParsedCertificate[];
  readonly keys: KeyRecord[];
}

/** Reads the certificates and keys of a PEM text, each of them once. */
function readBundle(text: string): Bundle {
  const out: Bundle = { certificates: [], keys: [] };
  const blocks = parsePem(text);
  if (blocks.length === 0) throw badRequest("provided PEM block contained no data");
  for (const block of blocks) {
    const key = readPrivateKey(block);
    const type = key && keyTypeOf(key);
    if (key && type) {
      const record = importedKey(key, type);
      if (!out.keys.some((one) => one.private_key === record.private_key)) out.keys.push(record);
    } else if (block.label.endsWith("CERTIFICATE")) {
      const at = out.certificates.length;
      let parsed: ParsedCertificate;
      try {
        parsed = parseCertificate(block.der);
      } catch (error) {
        throw badRequest(`Error parsing issuer ${at}: unable to parse issuer: ${errorMessage(error)}`);
      }
      if (!isCa(parsed)) throw badRequest(`Error parsing issuer ${at}: Refusing to import non-CA certificate\n${certificatePem(parsed.der)}\n`);
      if (!out.certificates.some((one) => one.der.equals(parsed.der))) out.certificates.push(parsed);
    } else if (!block.label.endsWith("PARAMETERS")) throw badRequest(`unable to parse the PEM block of type ${quote(block.label)}`);
  }
  return out;
}

async function importInto(state: CaState, save: Save, certificates: readonly ParsedCertificate[], given: readonly KeyRecord[]): Promise<{ data: Record<string, unknown>; warnings: string[] }> {
  const known = [...state.keys.values()].map((key) => ({ id: key.record.id, publicDer: key.publicDer }));
  const [newKeys, oldKeys]: [KeyRecord[], string[]] = [[], []];
  for (const record of given) {
    const same = [...state.keys.values()].find((key) => key.record.private_key === record.private_key);
    if (same) oldKeys.push(same.record.id);
    else {
      newKeys.push(record);
      known.push({ id: record.id, publicDer: publicKeyDer(keyOf(record)) });
    }
  }
  const keyFor = (certificate: ParsedCertificate): string => known.find((key) => key.publicDer.equals(certificate.publicKeyDer))?.id ?? "";
  const [newIssuers, oldIssuers]: [IssuerRecord[], IssuerRecord[]] = [[], []];
  const more: StorageOp[] = [];
  for (const certificate of certificates) {
    const same = [...state.issuers.values()].find((issuer) => issuer.certificate.der.equals(certificate.der));
    if (same) oldIssuers.push({ ...same.record, key_id: same.record.key_id || keyFor(certificate) });
    else {
      newIssuers.push(newIssuerRecord(certificate, keyFor(certificate)));
      more.push(certOp(certificate.serial, certificate.der));
    }
  }
  // Issuers that were waiting for one of the new keys get it now.
  const matched = [...state.issuers.values()].filter((issuer) => issuer.record.key_id === "" && keyFor(issuer.certificate) !== "" && !oldIssuers.some((one) => one.id === issuer.record.id)).map((issuer) => ({ ...issuer.record, key_id: keyFor(issuer.certificate) }));
  const changedOld = oldIssuers.filter((one) => state.issuers.get(one.id)!.record.key_id !== one.key_id);
  const withKey = state.followLatest ? newIssuers.filter((one) => one.key_id !== "") : [];
  if (newKeys.length + newIssuers.length + matched.length + changedOld.length > 0) {
    await save({ keys: newKeys, issuers: [...newIssuers, ...matched, ...changedOld], more, ...(withKey.length === 1 ? { defaultIssuer: withKey[0]!.id } : {}) });
  }
  const orNull = (list: readonly string[]): readonly string[] | null => (list.length > 0 ? list : null);
  const data = {
    existing_issuers: orNull(oldIssuers.map((one) => one.id)), existing_keys: orNull(oldKeys), imported_issuers: orNull(newIssuers.map((one) => one.id)), imported_keys: orNull(newKeys.map((one) => one.id)),
    mapping: Object.fromEntries([...newIssuers, ...oldIssuers].map((one) => [one.id, one.key_id])),
  };
  return { data, warnings: withKey.length > 1 ? ["Default issuer left unchanged: could not select new issuer automatically as multiple imported issuers had key material in Vault."] : [] };
}
