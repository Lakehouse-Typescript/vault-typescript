import type { BackendConfig } from "../../../core/types.ts";
import { MlDsaKey } from "../../../crypto/ml-dsa.ts";
import { privateKeyDer, readPrivateKey, type KeyType } from "../../../crypto/pkcs.ts";
import { OID, certificatePem, findExtension, isSignedBy, keyId, parseCertificate, publicKeyDer, serialText, type AnyKey, type HashName, type ParsedCertificate, type SignOptions } from "../../../crypto/x509.ts";
import type { StorageOp } from "../../../storage/physical.ts";
import { badRequest, errorMessage, internalError, type LogicalError } from "../../../util/errors.ts";
import { uuid } from "../../../util/random.ts";
import { Mutex } from "../../../util/sync.ts";

export const USAGES = ["crl-signing", "issuing-certificates", "ocsp-signing", "read-only"] as const;
export type Usage = (typeof USAGES)[number];
export type LeafBehavior = "err" | "truncate" | "permit" | "always_enforce_err";

/** Addresses that go into certificates. An issuer without any of its own uses those of the mount. */
export interface AiaUrls {
  issuing_certificates: string[];
  crl_distribution_points: string[];
  delta_crl_distribution_points: string[];
  ocsp_servers: string[];
  enable_templating: boolean;
}

export interface IssuerRecord {
  id: string;
  name: string;
  /** Empty when the key is not known. */
  key_id: string;
  /** DER in base64. */
  certificate: string;
  /** Ids of a chain that was set by hand. */
  manual_chain: string[] | null;
  leaf_not_after_behavior: LeafBehavior;
  usage: Usage[];
  /** One of SIGNATURE_NAMES, or empty for the usual one of the key. */
  revocation_signature_algorithm: string;
  /** Nanoseconds since 1970 as text, or empty. */
  revoked_at: string;
  urls: AiaUrls | null;
}

export interface KeyRecord {
  id: string;
  name: string;
  type: KeyType;
  /** Size of an ML-DSA key. */
  parameter_set: string;
  /** PKCS #8 in base64. */
  private_key: string;
  /** The key was made elsewhere. */
  imported?: true;
}

export interface Key {
  readonly record: KeyRecord;
  readonly key: AnyKey;
  readonly publicDer: Buffer;
}

export interface Issuer {
  readonly record: IssuerRecord;
  readonly certificate: ParsedCertificate;
  readonly pem: string;
  /** Issuers from this one upwards. */
  readonly chain: readonly Issuer[];
  readonly key: Key | undefined;
}

/** Everything about CAs that requests need, kept in memory. */
export interface CaState {
  readonly issuers: ReadonlyMap<string, Issuer>;
  readonly keys: ReadonlyMap<string, Key>;
  readonly defaultIssuer: string;
  readonly defaultKey: string;
  readonly followLatest: boolean;
}

/** Changes to the CAs that are stored in one step. */
export interface CaChanges {
  issuers?: IssuerRecord[];
  keys?: KeyRecord[];
  removeIssuers?: string[];
  removeKeys?: string[];
  defaultIssuer?: string;
  defaultKey?: string;
  followLatest?: boolean;
  /** Stored in the same step. */
  more?: readonly StorageOp[];
}

/** Names of `revocation_signature_algorithm` with the keys they fit. */
export const SIGNATURE_NAMES: Readonly<Record<string, { type: KeyType; label: string; options: SignOptions }>> = {
  SHA256WithRSA: { type: "rsa", label: "SHA256-RSA", options: { hash: "sha256" } }, SHA384WithRSA: { type: "rsa", label: "SHA384-RSA", options: { hash: "sha384" } }, SHA512WithRSA: { type: "rsa", label: "SHA512-RSA", options: { hash: "sha512" } },
  SHA256WithRSAPSS: { type: "rsa", label: "SHA256-RSAPSS", options: { hash: "sha256", pss: true } }, SHA384WithRSAPSS: { type: "rsa", label: "SHA384-RSAPSS", options: { hash: "sha384", pss: true } },
  SHA512WithRSAPSS: { type: "rsa", label: "SHA512-RSAPSS", options: { hash: "sha512", pss: true } }, ECDSAWithSHA256: { type: "ec", label: "ECDSA-SHA256", options: { hash: "sha256" } },
  ECDSAWithSHA384: { type: "ec", label: "ECDSA-SHA384", options: { hash: "sha384" } }, ECDSAWithSHA512: { type: "ec", label: "ECDSA-SHA512", options: { hash: "sha512" } }, Ed25519: { type: "ed25519", label: "Ed25519", options: {} },
  MLDSA44: { type: "ml-dsa", label: "ML-DSA-44", options: {} }, MLDSA65: { type: "ml-dsa", label: "ML-DSA-65", options: {} }, MLDSA87: { type: "ml-dsa", label: "ML-DSA-87", options: {} },
};

const ID = /^[\da-f]{8}-[\da-f]{4}-[\da-f]{4}-[\da-f]{4}-[\da-f]{12}$/;

/** A reference that doesn't lead anywhere. Paths decide how to show it. */
export class ReferenceError extends Error {
  override readonly name = "ReferenceError";
}

/** The problem with an issuer that should sign: it is missing, or it can't do this. */
export function signerProblem(error: unknown): LogicalError {
  const missing = error instanceof ReferenceError && !error.message.startsWith("error while");
  return internalError(`${missing ? "could not fetch the CA certificate (was one set?)" : "error fetching CA certificate"}: ${errorMessage(error)}`);
}

export function newIssuerRecord(certificate: ParsedCertificate, keyIdText: string, name = ""): IssuerRecord {
  const usage = USAGES.filter((one) => one !== "crl-signing" || maySignCrls(certificate));
  return {
    id: uuid(), name, key_id: keyIdText, certificate: certificate.der.toString("base64"), manual_chain: null, leaf_not_after_behavior: "err", usage, revocation_signature_algorithm: "", revoked_at: "", urls: null,
  };
}

/** Whether the key usages of a CA certificate let it sign revocation lists. */
export function maySignCrls(certificate: ParsedCertificate): boolean {
  const usage = findExtension(certificate, OID.keyUsage);
  return usage !== undefined && ((usage.value[3] ?? 0) & 0x02) !== 0;
}

/** `parameterSet` is what the caller asked for. It is shown for keys of every type. */
export function newKeyRecord(key: AnyKey, type: KeyType, name = "", parameterSet: string = key instanceof MlDsaKey ? key.asymmetricKeyType : ""): KeyRecord {
  return { id: uuid(), name, type, parameter_set: parameterSet, private_key: privateKeyDer(key, true).der.toString("base64") };
}

export const importedKey = (key: AnyKey, type: KeyType, name = ""): KeyRecord => ({ ...newKeyRecord(key, type, name), imported: true });

export function keyOf(record: KeyRecord): AnyKey {
  const key = readPrivateKey({ label: "PRIVATE KEY", headers: {}, der: Buffer.from(record.private_key, "base64") });
  if (!key) throw new Error(`the stored key ${record.id} cannot be read`);
  return key;
}

/** The issuers and keys of a mount, their names and their defaults. */
export class CaStore {
  readonly #config: BackendConfig;
  readonly #lock = new Mutex();
  #state: CaState | undefined;
  #loading: Promise<CaState> | undefined;

  constructor(config: BackendConfig) {
    this.#config = config;
  }

  async state(): Promise<CaState> {
    return this.#state ?? (this.#loading ??= this.#load().finally(() => { this.#loading = undefined; }));
  }

  /**
   * Runs a change while no other change of issuers and keys is under way. `save` stores a set of changes in
   * one step and returns the state after it.
   */
  async change<T>(work: (state: CaState, save: (changes: CaChanges) => Promise<CaState>) => Promise<T>): Promise<T> {
    return this.#lock.run(async () => work(await this.state(), (changes) => this.#save(changes)));
  }

  async #load(): Promise<CaState> {
    const { storage } = this.#config;
    const read = async <T>(folder: string): Promise<T[]> => {
      const names = await storage.list(folder);
      return (await Promise.all(names.map((name) => storage.getJson<T>(`${folder}${name}`)))).filter((record) => record !== undefined);
    };
    const [issuers, keys, defaults] = await Promise.all([read<IssuerRecord>("issuers/"), read<KeyRecord>("keys/"), storage.getJson<Defaults>("config/defaults")]);
    this.#state = link(issuers, keys, defaults ?? NO_DEFAULTS, undefined);
    return this.#state;
  }

  async #save(changes: CaChanges): Promise<CaState> {
    const before = await this.state();
    const issuers = new Map([...before.issuers].map(([id, issuer]) => [id, issuer.record]));
    const keys = new Map([...before.keys].map(([id, key]) => [id, key.record]));
    const ops: StorageOp[] = [...(changes.more ?? [])];
    const put = (key: string, value: unknown): void => void ops.push({ key, value: Buffer.from(JSON.stringify(value)) });
    for (const record of changes.keys ?? []) { keys.set(record.id, record); put(`keys/${record.id}`, record); }
    for (const record of changes.issuers ?? []) { issuers.set(record.id, record); put(`issuers/${record.id}`, record); }
    for (const id of changes.removeKeys ?? []) { keys.delete(id); ops.push({ key: `keys/${id}`, value: undefined }); }
    for (const id of changes.removeIssuers ?? []) { issuers.delete(id); ops.push({ key: `issuers/${id}`, value: undefined }); }
    const defaults: Defaults = { issuer: changes.defaultIssuer ?? before.defaultIssuer, key: changes.defaultKey ?? before.defaultKey, follow_latest: changes.followLatest ?? before.followLatest };
    // Without a default the next key becomes it, and so does the next issuer that gets a key. One without a key could not serve.
    if (defaults.issuer === "") defaults.issuer = changes.issuers?.find((one) => one.key_id !== "" && !before.issuers.get(one.id)?.record.key_id)?.id ?? "";
    if (defaults.key === "") defaults.key = changes.keys?.find((one) => !before.keys.has(one.id))?.id ?? "";
    put("config/defaults", defaults);
    const next = link([...issuers.values()], [...keys.values()], defaults, before);
    for (const { id } of changes.issuers ?? []) if (!before.issuers.has(id)) checkRepeats(next, id);
    await this.#config.storage.write(ops);
    this.#state = next;
    return next;
  }
}

interface Defaults { issuer: string; key: string; follow_latest: boolean }
const NO_DEFAULTS: Defaults = { issuer: "", key: "", follow_latest: false };

/** How many issuers may share one subject and one key. Each stands in the chains of all others, so a loop of a script must not go on forever. */
const MAX_REPEATS = 6;

function checkRepeats({ issuers }: CaState, id: string): void {
  const added = issuers.get(id)!.certificate;
  const same = [...issuers.values()].filter(({ certificate }) => certificate.subjectDer.equals(added.subjectDer) && certificate.publicKeyDer.equals(added.publicKeyDer)).length;
  if (same > MAX_REPEATS) throw internalError(`error building issuer chains: excessively reissued certificate: ${same} entries`);
}

/** Builds the parsed view with the chains. Parsed parts of the view before are used again. */
function link(issuerRecords: readonly IssuerRecord[], keyRecords: readonly KeyRecord[], defaults: Defaults, before: CaState | undefined): CaState {
  const byId = <T extends { id: string }>(records: readonly T[]): T[] => [...records].sort((a, b) => (a.id < b.id ? -1 : 1));
  const keys = new Map(byId(keyRecords).map((record): [string, Key] => {
    const known = before?.keys.get(record.id);
    const key = known?.key ?? keyOf(record);
    return [record.id, { record, key, publicDer: known?.publicDer ?? publicKeyDer(key) }];
  }));
  const parsed = byId(issuerRecords).map((record) => {
    const known = before?.issuers.get(record.id);
    const certificate = known?.certificate ?? parseCertificate(Buffer.from(record.certificate, "base64"));
    return { record, certificate, pem: known?.pem ?? `${certificatePem(certificate.der)}\n`, key: keys.get(record.key_id), chain: [] as Issuer[] };
  });
  const issuers = new Map(parsed.map((issuer) => [issuer.record.id, issuer]));
  const bySubject = new Map<string, typeof parsed>();
  for (const issuer of parsed) {
    const name = issuer.certificate.subjectDer.toString("latin1");
    bySubject.set(name, [...(bySubject.get(name) ?? []), issuer]);
  }
  const signersOf = new Map(parsed.map((issuer) => [issuer, (bySubject.get(issuer.certificate.issuerDer.toString("latin1")) ?? []).filter((other) => isSignedBy(issuer.certificate, other.certificate))]));
  for (const issuer of parsed) {
    if (issuer.record.manual_chain) issuer.chain.push(...issuer.record.manual_chain.map((id) => issuers.get(id)).filter((one) => one !== undefined));
    else {
      // Upwards level by level, every issuer once.
      const seen = new Set([issuer]);
      for (const one of seen) for (const signer of signersOf.get(one) ?? []) seen.add(signer);
      issuer.chain.push(...seen);
    }
  }
  return { issuers, keys, defaultIssuer: defaults.issuer, defaultKey: defaults.key, followLatest: defaults.follow_latest };
}

export function findIssuer(state: CaState, reference: string): Issuer {
  if (reference === "default" || reference === "") {
    if (state.defaultIssuer === "") throw new ReferenceError("no default issuer currently configured");
    const found = state.issuers.get(state.defaultIssuer);
    if (found) return found;
  }
  const found = ID.test(reference) ? state.issuers.get(reference) : [...state.issuers.values()].find((issuer) => issuer.record.name === reference);
  if (!found) throw new ReferenceError(`unable to find PKI issuer for reference: ${reference}`);
  return found;
}

export function findKey(state: CaState, reference: string): Key {
  if (reference === "default" || reference === "") {
    if (state.defaultKey === "") throw new ReferenceError("no default key currently configured");
    const found = state.keys.get(state.defaultKey);
    if (found) return found;
  }
  const found = ID.test(reference) ? state.keys.get(reference) : [...state.keys.values()].find((key) => key.record.name === reference);
  if (!found) throw new ReferenceError(`unable to find PKI key for reference: ${reference}`);
  return found;
}

/** Whether a certificate carries the public key of this key. */
export function fits(key: Key, certificate: ParsedCertificate): boolean {
  return key.publicDer.equals(certificate.publicKeyDer);
}

const REFERENCE = /^\w(?:[\w.-]*\w)?$/;

/** Checks a new name for an issuer or a key. An empty one is fine. */
export function checkName(kind: "issuer" | "key", name: string, state: CaState, self = ""): void {
  if (name === "") return;
  if (name === "default") throw badRequest(`reserved keyword 'default' can not be used as ${kind} name`);
  if (!REFERENCE.test(name)) throw badRequest(`${kind} name contained invalid characters`);
  const taken = kind === "issuer" ? [...state.issuers.values()].map((i) => i.record) : [...state.keys.values()].map((k) => k.record);
  if (taken.some((record) => record.name === name && record.id !== self)) throw badRequest(`${kind} name already in use`);
}

/** An issuer whose key is here, for signing something. */
export type Signer = Issuer & { readonly key: Key };

export const noKeyFor = (record: IssuerRecord): string => `unable to fetch corresponding key for issuer ${record.id}; unable to use this issuer for signing`;

/** Finds an issuer and checks that it may be used in this way. */
export function signerFor(state: CaState, reference: string, usage: Usage): Signer {
  const issuer = findIssuer(state, reference);
  const { record, key } = issuer;
  if (!record.usage.includes(usage)) {
    throw new ReferenceError(`error while attempting to use issuer ${record.id}: requested usage ${usage} for issuer [id:${record.id} / name:${record.name}] but only had usage ${usageText(record.usage)}`);
  }
  if (!key) throw new ReferenceError(noKeyFor(record));
  return issuer as Signer;
}

export function usageText(usages: readonly Usage[]): string {
  return [...usages].sort().join(",");
}

/** How this issuer signs revocation lists. */
export function revocationSignature(issuer: Issuer): SignOptions {
  return SIGNATURE_NAMES[issuer.record.revocation_signature_algorithm]?.options ?? {};
}

/** How this issuer signs status answers. Many programs that ask can't read PSS, so it stays out of them. */
export function statusSignature(issuer: Issuer): SignOptions {
  return { ...revocationSignature(issuer), pss: false };
}

export function hashOfBits(bits: number): HashName | undefined {
  return bits === 256 ? "sha256" : bits === 384 ? "sha384" : bits === 512 ? "sha512" : undefined;
}

export const colonSerial = (serial: Uint8Array): string => serialText(serial, ":");
/** The form in storage keys. */
export const dashSerial = (serial: Uint8Array): string => serialText(serial, "-");

export function keyIdText(key: AnyKey): string {
  return serialText(keyId(key), ":");
}

/** Issuers with a key that nobody may use for revocation lists. */
export function crlWarnings(state: CaState): string[] {
  const groups = new Map<string, Issuer[]>();
  for (const issuer of state.issuers.values()) {
    if (!issuer.key) continue;
    const id = `${issuer.record.key_id} ${issuer.certificate.subjectDer.toString("base64")}`;
    groups.set(id, [...(groups.get(id) ?? []), issuer]);
  }
  return [...groups.values()].filter((group) => !group.some((issuer) => maySignCrls(issuer.certificate))).map((group, i) =>
    `Warning ${i + 1} during CRL rebuild: warning from local CRL rebuild: Issuer equivalency set with associated keys lacked an issuer with CRL Signing KeyUsage; refusing to rebuild CRL for this group of issuers: ${group.map((issuer) => issuer.record.id).join(",")}`);
}
