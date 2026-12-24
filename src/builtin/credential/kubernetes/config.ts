import { readFile } from "node:fs/promises";
import type { FieldData, FieldSpec } from "../../../logical/framework.ts";
import { badRequest } from "../../../util/errors.ts";
import { certificatesOf } from "../remote.ts";
import { publicKeys } from "../jwt/keys.ts";

export interface KubernetesConfig {
  readonly kubernetes_host: string;
  readonly kubernetes_ca_cert: string;
  readonly token_reviewer_jwt: string;
  readonly pem_keys: readonly string[];
  readonly issuer: string;
  readonly disable_iss_validation: boolean;
  readonly disable_local_ca_jwt: boolean;
  readonly use_annotations_as_alias_metadata: boolean;
}

export const CONFIG_FIELDS = {
  kubernetes_host: { type: "string", description: "Address of the Kubernetes API." },
  kubernetes_ca_cert: { type: "string", description: "PEM of the authorities to trust for the Kubernetes API." },
  token_reviewer_jwt: { type: "string", description: "Token of a service account that may review tokens. The token of the pod, or else the one that logs in, when left out." },
  pem_keys: { type: "comma-string-list", description: "Public keys or certificates, as PEM, to check the signature of tokens with." },
  issuer: { type: "string", deprecated: true, description: "Issuer the tokens have to come from." },
  disable_iss_validation: { type: "bool", deprecated: true, default: true, description: "Don't look at the issuer of tokens." },
  disable_local_ca_jwt: { type: "bool", default: false, description: "Don't use the authorities and the token of the pod this server runs in." },
  use_annotations_as_alias_metadata: { type: "bool", default: false, description: "Copy annotations of the service account that start with 'vault.hashicorp.com/alias-metadata-' to the entity alias." },
} as const satisfies Record<string, FieldSpec>;

const POD = "/var/run/secrets/kubernetes.io/serviceaccount";
const KEEP_MS = 60_000;

/** A file that Kubernetes puts into every pod and renews from time to time. */
class PodFile {
  readonly #path: string;
  #text = "";
  #read = 0;

  constructor(path: string) {
    this.#path = path;
  }

  /** The content, or nothing outside of a pod. What was read last stays in use for a minute, and when the file goes away. */
  async text(): Promise<string> {
    if (this.#text !== "" && Date.now() - this.#read < KEEP_MS) return this.#text;
    this.#text = (await readFile(this.#path, "utf8").catch(() => this.#text)).trim();
    this.#read = Date.now();
    return this.#text;
  }

  /** Reads the file now, or fails when it is not there. */
  async refresh(): Promise<void> {
    try {
      this.#text = (await readFile(this.#path, "utf8")).trim();
      this.#read = Date.now();
    } catch {
      throw badRequest(`open ${this.#path}: no such file or directory`);
    }
  }
}

/** Authorities and token of the pod this server runs in. */
export class Pod {
  readonly ca: PodFile;
  readonly token: PodFile;

  constructor(folder = POD) {
    this.ca = new PodFile(`${folder}/ca.crt`);
    this.token = new PodFile(`${folder}/token`);
  }
}

/** Reads a new configuration. Nothing of an old one stays. */
export async function readConfig(data: FieldData, pod: Pod): Promise<KubernetesConfig> {
  const config: KubernetesConfig = {
    kubernetes_host: data.string("kubernetes_host"), kubernetes_ca_cert: data.string("kubernetes_ca_cert"), token_reviewer_jwt: data.string("token_reviewer_jwt"), pem_keys: data.list("pem_keys"), issuer: data.string("issuer"),
    disable_iss_validation: data.bool("disable_iss_validation"), disable_local_ca_jwt: data.bool("disable_local_ca_jwt"), use_annotations_as_alias_metadata: data.bool("use_annotations_as_alias_metadata"),
  };
  if (config.kubernetes_host === "") throw badRequest("no host provided");
  if (config.kubernetes_ca_cert !== "" && certificatesOf(config.kubernetes_ca_cert) === 0) throw badRequest("The provided CA PEM data contains no valid certificates");
  for (const pem of config.pem_keys) if (signingKeys(pem).length === 0) throw badRequest("data does not contain any valid RSA or ECDSA public keys");
  if (!config.disable_local_ca_jwt && config.kubernetes_ca_cert === "") await pod.ca.refresh();
  return config;
}

export const signingKeys = (pem: string) => publicKeys(pem).filter((key) => key.asymmetricKeyType === "rsa" || key.asymmetricKeyType === "ec");

export function showConfig({ token_reviewer_jwt: reviewer, ...shown }: KubernetesConfig): Record<string, unknown> {
  return { ...shown, token_reviewer_jwt_set: reviewer !== "" };
}
