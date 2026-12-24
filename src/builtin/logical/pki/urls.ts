import type { BackendConfig } from "../../../core/types.ts";
import type { FieldData } from "../../../logical/framework.ts";
import { badRequest } from "../../../util/errors.ts";
import type { AiaUrls, Issuer } from "./state.ts";

export interface ClusterConfig { path: string; aia_path: string }

/** Addresses ready to be written into a certificate. */
export interface ResolvedUrls {
  readonly ocsp: readonly string[];
  readonly issuers: readonly string[];
  readonly crl: readonly string[];
  readonly delta: readonly string[];
}

export const NO_URLS: AiaUrls = { issuing_certificates: [], crl_distribution_points: [], delta_crl_distribution_points: [], ocsp_servers: [], enable_templating: false };
const LISTS = ["issuing_certificates", "crl_distribution_points", "delta_crl_distribution_points", "ocsp_servers"] as const;

export const NO_ADDRESSES: ResolvedUrls = { issuers: [], crl: [], delta: [], ocsp: [] };

export const AIA_WARNING = "This mount hasn't configured any authority information access (AIA) fields; this may make it harder for systems to find missing certificates in the chain or to validate revocation status of certificates. Consider updating /config/urls or the newly generated issuer with this information.";

/** An absolute address with a host. What comes after the host may still have template marks. */
function isUrl(text: string): boolean {
  // Certificates have room for ASCII only.
  if (!/^[\x20-\x7e]*$/.test(text)) return false;
  const match = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/([^/?#]+)([^?#]*)(?:\?[^#]*)?(#.*)?$/.exec(text);
  if (!match || /%(?![\da-fA-F]{2})/.test(`${match[2]}${match[3] ?? ""}`)) return false;
  return /^(?:[^@{}<>"\\^`| ]*@)?(?:\[[\da-fA-F:.]+\]|[^@:[\]{}<>"\\^`| %]+)(?::\d*)?$/.test(match[1]!);
}

export const isWebUrl = (text: string): boolean => isUrl(text) && !text.includes(" ");

function check(urls: AiaUrls): void {
  for (const name of LISTS) for (const url of urls[name]) if (url !== "" && !isUrl(url)) throw badRequest(`invalid URL found in Authority Information Access (AIA) parameter ${name}: ${url}`);
}

/** The addresses of a mount, their templates and the settings for them. */
export class Urls {
  readonly #config: BackendConfig;
  #known: { urls: AiaUrls; cluster: ClusterConfig } | undefined;

  constructor(config: BackendConfig) {
    this.#config = config;
  }

  forget(): void {
    this.#known = undefined;
  }

  async settings(): Promise<{ urls: AiaUrls; cluster: ClusterConfig }> {
    if (this.#known) return this.#known;
    const [urls, cluster] = await Promise.all([this.#config.storage.getJson<AiaUrls>("config/urls"), this.#config.storage.getJson<ClusterConfig>("config/cluster")]);
    this.#known = { urls: urls ?? NO_URLS, cluster: cluster ?? { path: "", aia_path: "" } };
    return this.#known;
  }

  async saveCluster(cluster: ClusterConfig): Promise<void> {
    await this.#config.storage.putJson("config/cluster", cluster);
    this.#known = undefined;
  }

  /** Changes the sent lists. Returns the result and what the caller should know. */
  async update(data: FieldData, inUse: boolean): Promise<{ urls: AiaUrls; warnings: string[] }> {
    const { urls: before } = await this.settings();
    const urls = changedUrls(before, data, "enable_templating");
    await this.#config.storage.putJson("config/urls", urls);
    this.#known = undefined;
    return { urls, warnings: await this.warnings(urls, (own) => `delta_crl_distribution_points were set: ${own.delta_crl_distribution_points.join(", ")} but not crl_distribution_points, consider setting crl_distribution_points`, inUse) };
  }

  /** Problems that only show when a certificate is made. */
  async warnings(urls: AiaUrls, deltaWarning: (urls: AiaUrls) => string, inUse = true): Promise<string[]> {
    const out: string[] = [];
    if (urls.delta_crl_distribution_points.length > 0 && urls.crl_distribution_points.length === 0) {
      out.push(deltaWarning(urls));
    }
    if (!urls.enable_templating || !inUse) return out;
    try {
      this.#fill(urls, "issuer-id", (await this.settings()).cluster);
    } catch (error) {
      out.push(`issuance may fail: ${(error as Error).message}\n\nConsider setting the cluster-local address if it is not already set.`);
    }
    return out;
  }

  /** Those of the issuer when it has any, else those of the mount. */
  async resolve(issuer: Issuer | undefined, issuerId: string): Promise<ResolvedUrls> {
    const { urls, cluster } = await this.settings();
    const chosen = issuer?.record.urls ?? urls;
    try {
      return this.#fill(chosen, issuerId, cluster);
    } catch (error) {
      throw new Error(`unable to fetch AIA URL information: ${(error as Error).message}`);
    }
  }

  #fill(urls: AiaUrls, issuerId: string, cluster: ClusterConfig): ResolvedUrls {
    const fill = (name: (typeof LISTS)[number]): string[] => urls[name].filter((url) => url !== "").map((url) => {
      if (!urls.enable_templating) return url;
      if (url.includes("{{cluster_path}}") && cluster.path === "") throw new Error("unable to template AIA URLs as we lack local cluster address information (path)");
      if (url.includes("{{cluster_aia_path}}") && cluster.aia_path === "") throw new Error("unable to template AIA URLs as we lack local cluster address information (aia_path)");
      const text = url.replaceAll("{{cluster_path}}", cluster.path).replaceAll("{{cluster_aia_path}}", cluster.aia_path).replaceAll("{{issuer_id}}", issuerId);
      if (!isUrl(text)) throw new Error(`error validating templated ${name}; invalid URI: ${text}`);
      return text;
    });
    return { issuers: fill("issuing_certificates"), crl: fill("crl_distribution_points"), delta: fill("delta_crl_distribution_points"), ocsp: fill("ocsp_servers") };
  }

  /** For a new root. The addresses can't tell its id as nobody knows it yet, so such a set is left out as a whole. */
  async forRoot(): Promise<ResolvedUrls | undefined> {
    const { urls, cluster } = await this.settings();
    if (urls.enable_templating && LISTS.some((name) => urls[name].some((url) => url.includes("{{issuer_id}}")))) return undefined;
    try {
      return this.#fill(urls, "", cluster);
    } catch (error) {
      throw new Error(`unable to parse AIA URL information: ${(error as Error).message}\nUsing templated AIA URL's {{issuer_id}} field when generating root certificates is not supported.`);
    }
  }

  async missing(): Promise<boolean> {
    const { urls } = await this.settings();
    return LISTS.every((name) => urls[name].length === 0);
  }
}

/** Takes over the sent lists. Without templates every address has to be a URL. */
export function changedUrls(before: AiaUrls, data: FieldData, templating: string): AiaUrls {
  const list = (name: (typeof LISTS)[number]): string[] => (data.has(name) ? data.list(name) : before[name]);
  const urls: AiaUrls = {
    issuing_certificates: list("issuing_certificates"), crl_distribution_points: list("crl_distribution_points"), delta_crl_distribution_points: list("delta_crl_distribution_points"), ocsp_servers: list("ocsp_servers"),
    enable_templating: data.has(templating) ? data.bool(templating) : before.enable_templating,
  };
  if (!urls.enable_templating) check(urls);
  return urls;
}

export function hasUrls(urls: AiaUrls): boolean {
  return urls.enable_templating || LISTS.some((name) => urls[name].length > 0);
}
