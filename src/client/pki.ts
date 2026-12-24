import { Area, Collection, DetailedCollection, Setting, absent, callOptions, joined, type PageOptions } from "./area.ts";
import type { VaultConnection } from "./connection.ts";
import type {
  PkiAcme, PkiAutoTidy, PkiCertificate, PkiCluster, PkiCrl, PkiCsr, PkiEab, PkiEabSummary, PkiImport, PkiIntermediateSettings, PkiIssuer, PkiIssuerSettings, PkiIssuerSummary, PkiKey, PkiKeySettings,
  PkiKeySummary, PkiNewKey, PkiRequest, PkiRole, PkiRoleSettings, PkiRoot, PkiRootSettings, PkiSignIntermediateSettings, PkiSigned, PkiStoredCertificate, PkiTidy, PkiTidyStatus, PkiUrls, PkiVerbatimRequest,
} from "./pki-types.ts";
import type { CallOptions, Duration, WithRaw } from "./types.ts";
import { checkName } from "./wire.ts";

const LISTS = ["altNames", "ipSans", "uriSans", "otherSans"];
const request = (settings: object): object => joined(settings, ...LISTS);

type Exported = "internal" | "exported" | "existing" | "kms";

/** Who signs a certificate. */
export interface PkiSigner extends CallOptions {
  /** Name or id of an issuer. The one of the role by default. */
  readonly issuer?: string | undefined;
}

/** The certificate authorities of a PKI mount. */
export class PkiIssuers extends DetailedCollection<PkiIssuer, PkiIssuerSettings, PkiIssuerSummary> {
  /** @internal */
  constructor(vault: VaultConnection, mount: string) {
    super(vault, mount, "issuers");
  }

  protected override path(ref: string): string {
    return `issuer/${checkName(ref)}`;
  }

  /** Changes the given fields and keeps the others, which `write` resets. */
  patch(ref: string, settings: PkiIssuerSettings, options?: CallOptions): Promise<void> {
    return this.tell("PATCH", this.path(ref), settings, options, true);
  }

  /** Marks an authority as revoked for good. It signs nothing any more. */
  revoke(ref: string, options?: CallOptions): Promise<WithRaw<PkiIssuer>> {
    return this.call<PkiIssuer>("POST", `${this.path(ref)}/revoke`, {}, options);
  }

  /** The revocation list of one authority, in PEM. */
  async readCrl(ref: string, options?: CallOptions & { /** Only the changes since the last full list. */ readonly delta?: boolean }): Promise<string> {
    return (await this.call<{ crl: string }>("GET", `${this.path(ref)}/crl${options?.delta ? "/delta" : ""}`, undefined, options)).crl;
  }

  /** Name or id of the authority that signs when nobody names one. */
  async readDefault(options?: CallOptions): Promise<string | undefined> {
    return (await this.find<{ default: string }>("config/issuers", options))?.default || undefined;
  }

  /** Picks the authority that signs when nobody names one. */
  writeDefault(ref: string, options?: CallOptions & { /** Makes every new authority the default. */ readonly followLatest?: boolean }): Promise<void> {
    return this.tell("POST", "config/issuers", { default: ref, defaultFollowsLatestIssuer: options?.followLatest }, options, true);
  }

  /** Brings authorities, and their keys if there are any, as PEM blocks in one text. */
  import(pemBundle: string, options?: CallOptions): Promise<WithRaw<PkiImport>> {
    return this.call<PkiImport>("POST", "issuers/import/bundle", { pemBundle }, options);
  }
}

/** The keys of a PKI mount. */
export class PkiKeys extends DetailedCollection<PkiKey, { readonly keyName?: string }, PkiKeySummary> {
  /** @internal */
  constructor(vault: VaultConnection, mount: string) {
    super(vault, mount, "keys");
  }

  protected override path(ref: string): string {
    return `key/${checkName(ref)}`;
  }

  /** Makes a key. "exported" returns it once, "internal" keeps it inside the server. */
  generate(type: "internal" | "exported" | "kms", settings: PkiKeySettings = {}, options?: CallOptions): Promise<WithRaw<PkiNewKey>> {
    return this.call<PkiNewKey>("POST", `keys/generate/${type}`, settings, options);
  }

  /** Brings your own key in PEM. */
  import(pemBundle: string, options?: CallOptions & { readonly keyName?: string }): Promise<WithRaw<PkiNewKey>> {
    return this.call<PkiNewKey>("POST", "keys/import", { pemBundle, keyName: options?.keyName }, options);
  }

  async readDefault(options?: CallOptions): Promise<string | undefined> {
    return (await this.find<{ default: string }>("config/keys", options))?.default || undefined;
  }

  writeDefault(ref: string, options?: CallOptions): Promise<void> {
    return this.tell("POST", "config/keys", { default: ref }, options, true);
  }
}

/** Settings of a PKI mount. */
export class PkiConfig {
  /** Addresses that certificates name for their issuer, revocation lists and OCSP. */
  readonly urls: Setting<PkiUrls>;
  /** Revocation lists and OCSP. */
  readonly crl: Setting<PkiCrl>;
  /** Address of this mount, as templates and ACME use it. */
  readonly cluster: Setting<PkiCluster>;
  readonly acme: Setting<PkiAcme, Omit<Partial<PkiAcme>, "maxTtl"> & { readonly maxTtl?: Duration }>;
  /** Cleaning on a schedule. */
  readonly autoTidy: Setting<PkiAutoTidy, PkiTidy & { readonly enabled?: boolean; readonly intervalDuration?: Duration }>;

  /** @internal */
  constructor(vault: VaultConnection, mount: string) {
    this.urls = new Setting(vault, mount, "config/urls");
    this.crl = new Setting(vault, mount, "config/crl");
    this.cluster = new Setting(vault, mount, "config/cluster");
    this.acme = new Setting(vault, mount, "config/acme");
    this.autoTidy = new Setting(vault, mount, "config/auto-tidy");
  }
}

/**
 * Certificates and certificate authorities. Get it with `vault.pki()`.
 *
 * @example
 * ```ts
 * const pki = vault.pki();
 * await pki.generateRoot("internal", { commonName: "Example Root", ttl: "87600h" });
 * await pki.roles.write("web", { allowedDomains: ["example.com"], allowSubdomains: true, maxTtl: "72h" });
 * const { certificate, privateKey } = await pki.issue("web", { commonName: "www.example.com", ttl: "24h" });
 * ```
 */
export class Pki extends Area {
  readonly roles: Collection<PkiRole, PkiRoleSettings>;
  readonly issuers: PkiIssuers;
  readonly keys: PkiKeys;
  readonly config: PkiConfig;

  constructor(vault: VaultConnection, mount = "pki") {
    super(vault, mount);
    this.roles = new Collection(vault, mount, "roles");
    this.issuers = new PkiIssuers(vault, mount);
    this.keys = new PkiKeys(vault, mount);
    this.config = new PkiConfig(vault, mount);
  }

  // ---- Certificates ---------------------------------------------------------------------------------------------

  /** Makes a key and a certificate for it. */
  issue(role: string, settings: PkiRequest, options?: PkiSigner): Promise<WithRaw<PkiCertificate>> {
    return this.call<PkiCertificate>("POST", `${from(options)}issue/${checkName(role)}`, request(settings), options);
  }

  /** Makes a certificate for a request (CSR) in PEM. */
  sign(role: string, csr: string, settings: PkiRequest = {}, options?: PkiSigner): Promise<WithRaw<PkiSigned>> {
    return this.call<PkiSigned>("POST", `${from(options)}sign/${checkName(role)}`, { ...request(settings), csr }, options);
  }

  /** Signs a request as it is, without the limits of a role. For operators. */
  signVerbatim(csr: string, settings: PkiVerbatimRequest = {}, options?: PkiSigner & { /** Takes defaults, such as the lifetime, from a role. */ readonly role?: string }): Promise<WithRaw<PkiSigned>> {
    return this.call<PkiSigned>("POST", `${from(options)}sign-verbatim${options?.role === undefined ? "" : `/${checkName(options.role)}`}`, { ...request(settings), csr }, options);
  }

  /** Revokes a certificate by its serial number, such as "3f:9a:…". */
  revoke(serialNumber: string, options?: CallOptions): Promise<WithRaw<{ readonly revocationTime: number; readonly revocationTimeRfc3339?: string; readonly state?: string }>> {
    return this.call("POST", "revoke", { serialNumber }, options, { idempotent: true });
  }

  /** Revokes a certificate that the server does not store, given in PEM. */
  revokeCertificate(certificate: string, options?: CallOptions & { /** Proves that the caller owns the certificate. */ readonly privateKey?: string }): Promise<WithRaw<{ readonly revocationTime: number; readonly revocationTimeRfc3339?: string; readonly state?: string }>> {
    const { privateKey } = options ?? {};
    return this.call("POST", privateKey === undefined ? "revoke" : "revoke-with-key", { certificate, privateKey }, options, { idempotent: true });
  }

  /** A stored certificate by its serial number. */
  readCertificate(serialNumber: string, options?: CallOptions): Promise<WithRaw<PkiStoredCertificate> | undefined> {
    return this.find<PkiStoredCertificate>(`cert/${checkName(serialNumber)}`, options);
  }

  /** Serial numbers of all stored certificates. */
  listCertificates(options?: CallOptions & { readonly revoked?: boolean }): Promise<string[]> {
    return this.names(options?.revoked ? "certs/revoked" : "certs", options);
  }

  /** Serial numbers of all stored certificates, page by page. */
  certificates(options?: PageOptions & { readonly revoked?: boolean }): AsyncIterable<string> {
    return this.pages(options?.revoked ? "certs/revoked" : "certs", options);
  }

  // ---- Authorities ----------------------------------------------------------------------------------------------

  /** Makes a root authority. "internal" keeps its key inside the server, "exported" returns it once. */
  generateRoot(type: Exported, settings: PkiRootSettings, options?: CallOptions): Promise<WithRaw<PkiRoot>> {
    return this.call<PkiRoot>("POST", `issuers/generate/root/${type}`, request(settings), options);
  }

  /** Makes a second root next to the current one. `replaceRoot` switches over. */
  rotateRoot(type: Exported, settings: PkiRootSettings, options?: CallOptions): Promise<WithRaw<PkiRoot>> {
    return this.call<PkiRoot>("POST", `root/rotate/${type}`, request(settings), options);
  }

  /** Makes another issuer the default, "next" after `rotateRoot`. */
  replaceRoot(issuer = "next", options?: CallOptions): Promise<void> {
    return this.tell("POST", "root/replace", { default: issuer }, options);
  }

  /** Deletes all authorities and keys of this mount. */
  deleteRoot(options?: CallOptions): Promise<void> {
    return this.tell("DELETE", "root", undefined, options);
  }

  /** Makes a key and a request for an authority that another one signs. `setSignedIntermediate` takes the result. */
  generateIntermediate(type: Exported, settings: PkiIntermediateSettings, options?: CallOptions): Promise<WithRaw<PkiCsr>> {
    return this.call<PkiCsr>("POST", `issuers/generate/intermediate/${type}`, request(settings), options);
  }

  /** Makes a request for an existing key, so that another authority can sign it too. */
  crossSign(settings: PkiIntermediateSettings, options?: CallOptions): Promise<WithRaw<PkiCsr>> {
    return this.call<PkiCsr>("POST", "intermediate/cross-sign", request(settings), options);
  }

  /** Signs the request of an intermediate authority. */
  signIntermediate(csr: string, settings: PkiSignIntermediateSettings = {}, options?: PkiSigner): Promise<WithRaw<PkiSigned>> {
    return this.call<PkiSigned>("POST", options?.issuer === undefined ? "root/sign-intermediate" : `${from(options)}sign-intermediate`, { ...request(settings), csr }, options);
  }

  /** Signs a self-signed certificate again with the key of this authority. */
  signSelfIssued(certificate: string, options?: PkiSigner & { readonly requireMatchingCertificateAlgorithms?: boolean }): Promise<WithRaw<{ readonly certificate: string; readonly issuingCa: string }>> {
    return this.call("POST", options?.issuer === undefined ? "root/sign-self-issued" : `${from(options)}sign-self-issued`, { certificate, requireMatchingCertificateAlgorithms: options?.requireMatchingCertificateAlgorithms }, options);
  }

  /** Stores the signed certificate of an intermediate authority, with its chain. */
  setSignedIntermediate(certificate: string, options?: CallOptions): Promise<WithRaw<PkiImport>> {
    return this.call<PkiImport>("POST", "intermediate/set-signed", { certificate }, options);
  }

  /** The certificate of the default authority, in PEM. */
  async readCa(options?: CallOptions): Promise<string | undefined> {
    return (await absent(this.vault.request("GET", this.at("ca/pem"), { ...callOptions(options), as: "text" })))?.data || undefined;
  }

  /** The certificates from the default authority up to its root, in PEM. */
  async readCaChain(options?: CallOptions): Promise<string | undefined> {
    return (await absent(this.vault.request("GET", this.at("ca_chain"), { ...callOptions(options), as: "text" })))?.data || undefined;
  }

  // ---- Revocation lists and cleaning ----------------------------------------------------------------------------

  /** The revocation list of the default authority, in PEM. */
  async readCrl(options?: CallOptions & { readonly delta?: boolean }): Promise<string | undefined> {
    return (await absent(this.vault.request("GET", this.at(options?.delta ? "crl/delta/pem" : "crl/pem"), { ...callOptions(options), as: "text" })))?.data || undefined;
  }

  /** Builds the revocation lists again now. */
  rotateCrl(options?: CallOptions & { readonly delta?: boolean }): Promise<void> {
    return this.tell("GET", options?.delta ? "crl/rotate-delta" : "crl/rotate", undefined, options);
  }

  /** Starts to remove expired certificates and lists. `readTidyStatus` shows how far it is. */
  tidy(what: PkiTidy, options?: CallOptions): Promise<void> {
    return this.tell("POST", "tidy", what, options, true);
  }

  async readTidyStatus(options?: CallOptions): Promise<WithRaw<PkiTidyStatus>> {
    return this.call<PkiTidyStatus>("GET", "tidy-status", undefined, options);
  }

  cancelTidy(options?: CallOptions): Promise<WithRaw<PkiTidyStatus>> {
    return this.call<PkiTidyStatus>("POST", "tidy-cancel", {}, options, { idempotent: true });
  }

  // ---- ACME -----------------------------------------------------------------------------------------------------

  /** Makes a key that binds one ACME account to this server. */
  createEab(options?: PkiSigner & { readonly role?: string }): Promise<WithRaw<PkiEab>> {
    const role = options?.role === undefined ? "" : `roles/${checkName(options.role)}/`;
    return this.call<PkiEab>("POST", `${from(options)}${role}acme/new-eab`, {}, options);
  }

  /** Unused ACME binding keys by id. */
  listEabs(options?: CallOptions): Promise<Record<string, PkiEabSummary>> {
    return this.details<PkiEabSummary>("eab", options);
  }

  deleteEab(id: string, options?: CallOptions): Promise<void> {
    return this.tell("DELETE", `eab/${checkName(id)}`, undefined, options);
  }
}

function from(options: PkiSigner | undefined): string {
  return options?.issuer === undefined ? "" : `issuer/${checkName(options.issuer)}/`;
}
