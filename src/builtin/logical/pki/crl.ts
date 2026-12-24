/**
 * What is revoked, and the lists that say so. All revoked certificates are kept in memory in the order of their
 * lists. A list is only signed when someone asks for it, so a revocation costs one write.
 */
import { createHash } from "node:crypto";
import type { BackendConfig } from "../../../core/types.ts";
import { createCrl, crlEntry, crlNumber, deltaOf, reasonExtensions } from "../../../crypto/crl.ts";
import { extension, keyId, subjectKeyId, type ParsedCertificate } from "../../../crypto/x509.ts";
import { parseTtl } from "../../../util/duration.ts";
import { internalError } from "../../../util/errors.ts";
import { KeyedMutex, Mutex } from "../../../util/sync.ts";
import { revocationSignature, dashSerial, type CaState, type CaStore, type Issuer, type Signer } from "./state.ts";

export interface CrlConfig {
  auto_rebuild: boolean; auto_rebuild_grace_period: string; cross_cluster_revocation: boolean; delta_rebuild_interval: string; disable: boolean; enable_delta: boolean; expiry: string; max_crl_entries: number;
  ocsp_disable: boolean; ocsp_expiry: string; unified_crl: boolean; unified_crl_on_existing_paths: boolean;
}

export const CRL_DEFAULTS: CrlConfig = {
  auto_rebuild: false, auto_rebuild_grace_period: "12h", cross_cluster_revocation: false, delta_rebuild_interval: "15m", disable: false, enable_delta: false, expiry: "72h", max_crl_entries: 100_000,
  ocsp_disable: false, ocsp_expiry: "12h", unified_crl: false, unified_crl_on_existing_paths: false,
};

/** Stored for each revoked certificate, below its serial number. */
export interface RevokedRecord {
  /** DER in base64. */
  certificate: string;
  issuer_id: string;
  /** Issuers with the same name and key share a list. Empty when the issuer is gone. */
  group: string;
  /** Nanoseconds since 1970 as text. */
  time: string;
  reason: number;
  /** Lists published up to now have lower numbers. */
  number: number;
}

export interface Revoked {
  readonly serial: Buffer;
  readonly issuerId: string;
  readonly group: string;
  readonly time: bigint;
  readonly reason: number;
  /** Position in the order of revocations. */
  readonly order: number;
  readonly entry: Buffer;
}

/** What the lists say at the moment. */
interface Published {
  readonly number: number;
  /** Revocations up to this one are on the full list. */
  readonly upTo: number;
  readonly at: Date;
  readonly deltaNumber: number;
  readonly deltaUpTo: number;
  readonly deltaAt: Date;
}

/** Issuers that can't be told apart by the certificates they sign. */
export function groupOf(certificate: ParsedCertificate): string {
  return createHash("sha256").update(certificate.subjectDer).update(certificate.publicKeyDer).digest("base64url");
}

/** An empty expiry stands for the usual one. */
const usable = (settings: CrlConfig): CrlConfig => (settings.expiry === "" ? { ...settings, expiry: CRL_DEFAULTS.expiry } : settings);

export class Revocations {
  readonly #config: BackendConfig;
  readonly #ca: CaStore;
  readonly #bySerial = new Map<string, Revoked>();
  /** Sorted by serial number. */
  readonly #groups = new Map<string, Revoked[]>();
  readonly #serials = new KeyedMutex();
  readonly #publishing = new Mutex();
  readonly #numbering = new Mutex();
  #loading: Promise<void> | undefined;
  #loaded = false;
  #settings: CrlConfig | undefined;
  #published: Published | undefined;
  #order = 0;
  /** Highest number that storage knows of. */
  #reserved = 0;
  readonly #lists = new Map<string, { published: Published; der: Buffer }>();

  constructor(config: BackendConfig, ca: CaStore) {
    this.#config = config;
    this.#ca = ca;
  }

  async settings(): Promise<CrlConfig> {
    return (this.#settings ??= usable({ ...CRL_DEFAULTS, ...(await this.#config.storage.getJson<CrlConfig>("config/crl")) }));
  }

  async configure(settings: CrlConfig): Promise<void> {
    const before = await this.settings();
    await this.#config.storage.putJson("config/crl", settings);
    this.#settings = usable(settings);
    if (settings.auto_rebuild || before.auto_rebuild || settings.disable !== before.disable) await this.publish();
    this.#lists.clear();
  }

  async #load(): Promise<void> {
    if (this.#loaded) return;
    await (this.#loading ??= this.#read().finally(() => { this.#loading = undefined; }));
  }

  async #read(): Promise<void> {
    const { storage } = this.#config;
    const names = await storage.list("revoked/");
    const records: [string, RevokedRecord][] = [];
    for (let i = 0; i < names.length; i += 256) {
      const part = names.slice(i, i + 256);
      const found = await Promise.all(part.map((name) => storage.getJson<RevokedRecord>(`revoked/${name}`)));
      for (const [j, record] of found.entries()) if (record) records.push([part[j]!, record]);
    }
    const stored = (await storage.getJson<{ number: number }>("crl-number"))?.number ?? 0;
    this.#reserved = records.reduce((most, [, record]) => Math.max(most, record.number), stored);
    for (const [name, record] of records.sort(([, a], [, b]) => (BigInt(a.time) < BigInt(b.time) ? -1 : 1))) this.#add(toRevoked(name, record, ++this.#order));
    this.#loaded = true;
  }

  #add(revoked: Revoked): void {
    this.#bySerial.set(dashSerial(revoked.serial), revoked);
    const list = this.#groups.get(revoked.group) ?? [];
    if (list.length === 0) this.#groups.set(revoked.group, list);
    let [low, high] = [0, list.length];
    while (low < high) {
      const middle = (low + high) >> 1;
      if (compareSerials(list[middle]!.serial, revoked.serial) < 0) low = middle + 1;
      else high = middle;
    }
    list.splice(low, 0, revoked);
  }

  /** Looks up a serial number written with dashes. */
  async find(serial: string): Promise<Revoked | undefined> {
    await this.#load();
    return this.#bySerial.get(serial);
  }

  /** Marks a certificate as revoked. Doing it again changes nothing. */
  async revoke(certificate: ParsedCertificate, issuer: Issuer | undefined, reason: number, time: bigint): Promise<Revoked> {
    const revoked = await this.record(certificate, issuer, reason, time);
    if (!(await this.settings()).auto_rebuild) await this.checkSize();
    return revoked;
  }

  /** The same without complaints about lists that got too long. */
  async record(certificate: ParsedCertificate, issuer: Issuer | undefined, reason: number, time: bigint): Promise<Revoked> {
    await this.#load();
    await this.#current();
    const name = dashSerial(certificate.serial);
    const { auto_rebuild: later } = await this.settings();
    return this.#serials.run(name, async () => {
      const known = this.#bySerial.get(name);
      if (known) return known;
      if (!later) this.#reserved += 2;
      const record: RevokedRecord = { certificate: certificate.der.toString("base64"), issuer_id: issuer && issuer.certificate !== certificate ? issuer.record.id : "", group: issuer ? groupOf(issuer.certificate) : "", time: String(time), reason, number: this.#reserved };
      await this.#config.storage.putJson(`revoked/${name}`, record);
      const added = toRevoked(name, record, ++this.#order);
      this.#add(added);
      if (!later) this.#step();
      return added;
    });
  }

  /** Puts everything on the lists. Numbers must be reserved before. */
  #step(): void {
    const number = (this.#published?.deltaNumber ?? 0) + 1;
    const at = new Date();
    this.#published = { number, upTo: this.#order, at, deltaNumber: number + 1, deltaUpTo: this.#order, deltaAt: at };
  }

  async #reserve(count: number): Promise<void> {
    this.#reserved += count;
    await this.#numbering.run(() => this.#config.storage.putJson("crl-number", { number: this.#reserved }));
  }

  /** Brings all lists up to date. */
  async publish(): Promise<void> {
    await this.#load();
    if (!this.#published) return void (await this.#current());
    await this.#reserve(2);
    this.#step();
  }

  /** Puts what is new since the last full list on the delta list. */
  async publishDelta(): Promise<void> {
    const before = await this.#current();
    await this.#reserve(1);
    this.#published = { ...(this.#published ?? before), deltaNumber: (this.#published ?? before).deltaNumber + 1, deltaUpTo: this.#order, deltaAt: new Date() };
  }

  /** The published state. After a start, and once a list ran out, there is a new one. */
  async #current(): Promise<Published> {
    await this.#load();
    const lifetime = parseTtl((await this.settings()).expiry) * 1000;
    const good = (state: Published | undefined): state is Published => state !== undefined && (lifetime <= 0 || Date.now() < state.at.getTime() + lifetime);
    if (good(this.#published)) return this.#published;
    return this.#publishing.run(async () => {
      if (good(this.#published)) return this.#published;
      const first = !this.#published;
      const from = this.#reserved;
      await this.#reserve(2);
      if (first) {
        const at = new Date();
        this.#published = { number: from + 1, upTo: this.#order, at, deltaNumber: from + 2, deltaUpTo: this.#order, deltaAt: at };
      } else this.#step();
      return this.#published!;
    });
  }

  /** Does what is due by the clock. */
  async periodic(): Promise<void> {
    const settings = await this.settings();
    if (!settings.auto_rebuild || settings.disable) return;
    const state = await this.#current();
    const now = Date.now();
    const due = state.at.getTime() + (parseTtl(settings.expiry) - parseTtl(settings.auto_rebuild_grace_period)) * 1000;
    if (now >= due) return this.publish();
    if (settings.enable_delta && this.#order > state.deltaUpTo && now >= state.deltaAt.getTime() + parseTtl(settings.delta_rebuild_interval) * 1000) await this.publishDelta();
  }

  /** Complains about lists with more entries than the settings allow. They are still handed out: a list that is too long beats one that hides a revocation. */
  async checkSize(): Promise<void> {
    const { max_crl_entries: most, disable } = await this.settings();
    if (most < 0 || disable) return;
    for (const list of this.#groups.values()) if (list.length > most) throw internalError(`error encountered during CRL building: error building CRLs: error building CRL: revocation list size (${list.length}) exceeds configured maximum (${most})`);
  }

  /** The list of an issuer in DER, or undefined when nobody can sign it. */
  async list(issuer: Issuer, delta = false): Promise<Buffer | undefined> {
    const state = await this.#ca.state();
    const signer = crlSigner(state, issuer);
    if (!signer) return undefined;
    const settings = await this.settings();
    const published = await this.#current();
    const cacheKey = `${delta ? "delta" : "full"} ${signer.record.id} ${signer.record.revocation_signature_algorithm}`;
    const cached = this.#lists.get(cacheKey);
    if (cached?.published === published) return cached.der;
    const all = settings.disable ? [] : this.#listed(state, signer);
    const entries = all.filter((one) => (delta ? one.order > published.upTo && one.order <= published.deltaUpTo : one.order <= published.upTo));
    const at = delta ? published.deltaAt : published.at;
    const der = createCrl({
      issuer: signer.certificate.subjectDer, thisUpdate: at, nextUpdate: new Date(at.getTime() + parseTtl(settings.expiry) * 1000), entries: entries.map((one) => one.entry),
      extensions: [extension.authorityKeyId(authorityId(signer)), crlNumber(delta ? published.deltaNumber : published.number), ...(delta ? [deltaOf(published.number)] : [])],
    }, signer.key.key, revocationSignature(signer));
    this.#lists.set(cacheKey, { published, der });
    return der;
  }

  /** What belongs on the lists of an issuer. The default issuer also lists what deleted issuers signed. */
  #listed(state: CaState, signer: Signer): Revoked[] {
    const issuers = [...state.issuers.values()].map((issuer) => ({ issuer, group: groupOf(issuer.certificate) }));
    const own = groupOf(signer.certificate);
    const known = new Set(issuers.map((one) => one.group));
    const orphans = issuers.some((one) => one.group === own && one.issuer.record.id === state.defaultIssuer) ? [...this.#groups].filter(([group]) => !known.has(group)).flatMap(([, list]) => list) : [];
    // Nobody would believe a CA that revokes itself.
    const itself = new Set(issuers.filter(({ issuer: { certificate }, group }) => group === own && certificate.issuerDer.equals(certificate.subjectDer)).map((one) => this.#bySerial.get(dashSerial(one.issuer.certificate.serial))));
    const mine = (this.#groups.get(own) ?? []).filter((one) => !itself.has(one));
    return orphans.length === 0 ? mine : [...mine, ...orphans].sort((a, b) => compareSerials(a.serial, b.serial));
  }

  async all(): Promise<readonly Revoked[]> {
    await this.#load();
    return [...this.#bySerial.values()];
  }

  /** Forgets revoked certificates and removes them from the store. The lists are published anew by the caller. */
  async forget(serials: readonly string[]): Promise<void> {
    await this.#load();
    const gone = new Set<Revoked>();
    for (let i = 0; i < serials.length; i += 256) {
      const part = serials.slice(i, i + 256);
      await this.#config.storage.write(part.flatMap((serial) => [`certs/${serial}`, `revoked/${serial}`]).map((key) => ({ key, value: undefined })));
      for (const serial of part) {
        const one = this.#bySerial.get(serial);
        if (one && this.#bySerial.delete(serial)) gone.add(one);
      }
    }
    for (const [group, list] of this.#groups) this.#groups.set(group, list.filter((one) => !gone.has(one)));
  }

  /** Drops signed lists after a change of the issuers. */
  forgetLists(): void {
    this.#lists.clear();
  }
}

export const authorityId = (signer: Signer): Buffer => subjectKeyId(signer.certificate) ?? keyId(signer.key.key);

/** The issuer itself or one with the same name and key that may sign lists. */
export function crlSigner(state: CaState, issuer: Issuer): Signer | undefined {
  const able = (one: Issuer): one is Signer => one.key !== undefined && one.record.usage.includes("crl-signing");
  if (able(issuer)) return issuer;
  const group = groupOf(issuer.certificate);
  return [...state.issuers.values()].find((one): one is Signer => able(one) && groupOf(one.certificate) === group);
}

export function compareSerials(a: Buffer, b: Buffer): number {
  return a.length - b.length || Buffer.compare(a, b);
}

function toRevoked(name: string, record: RevokedRecord, order: number): Revoked {
  const serial = Buffer.from(name.replaceAll("-", ""), "hex");
  const time = BigInt(record.time);
  return { serial, issuerId: record.issuer_id, group: record.group, time, reason: record.reason, order, entry: crlEntry(serial, new Date(Number(time / 1_000_000n)), reasonExtensions(record.reason)) };
}
