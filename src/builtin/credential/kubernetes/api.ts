import { LogicalError, errorMessage } from "../../../util/errors.ts";
import { checkJson } from "../../../util/json-guard.ts";
import { isObject, parseJson } from "../../../util/json.ts";
import { RemoteError, callRemote, type RemoteAnswer } from "../remote.ts";
import { jsonError } from "../../../util/json-problem.ts";
import type { KubernetesConfig, Pod } from "./config.ts";

/** The Kubernetes API gave no answer that is of use. */
export class ApiError extends Error {
  override readonly name = "ApiError";
}

type Json = Readonly<Record<string, unknown>>;

function readObject({ text }: RemoteAnswer): Json {
  let value: unknown;
  try {
    checkJson(text);
    value = parseJson(text);
  } catch {
    throw new ApiError(jsonError(text));
  }
  if (!isObject(value)) throw new ApiError("unexpected answer");
  return value;
}

const textOf = (object: unknown, name: string): string => (isObject(object) && typeof object[name] === "string" ? object[name] : "");
const mapOf = (object: Json, name: string): Json => {
  const { metadata } = object;
  return isObject(metadata) && isObject(metadata[name]) ? metadata[name] : {};
};

const ANNOTATION = "vault.hashicorp.com/alias-metadata-";

/** Who a token belongs to, according to the API. */
export interface Reviewed {
  readonly username: string;
  readonly uid: string;
}

/** The calls to the Kubernetes API that a login needs. */
export class KubernetesApi {
  readonly #config: KubernetesConfig;
  readonly #pod: Pod;

  constructor(config: KubernetesConfig, pod: Pod) {
    this.#config = config;
    this.#pod = pod;
  }

  /** Token that may ask about others. Empty when there is none. */
  async reviewer(): Promise<string> {
    if (this.#config.token_reviewer_jwt !== "") return this.#config.token_reviewer_jwt;
    return this.#config.disable_local_ca_jwt ? "" : this.#pod.token.text();
  }

  async #call(path: string, bearer: string, body?: Json): Promise<RemoteAnswer> {
    const { kubernetes_host: host, kubernetes_ca_cert: own, disable_local_ca_jwt: alone } = this.#config;
    const ca = own !== "" || alone ? own : await this.#pod.ca.text();
    const headers = { Accept: "application/json", Authorization: `Bearer ${bearer.trim()}`, "Content-Type": "application/json" };
    // The tokens in these calls are for this host alone, so a redirect is not followed.
    return callRemote(host.replace(/\/+$/, "") + path, { method: body ? "POST" : "GET", headers, redirects: 0, ca: ca || undefined, ...(body ? { body: JSON.stringify(body) } : {}) });
  }

  /** Has the API check a token. */
  async review(token: string, audiences: readonly string[]): Promise<Reviewed> {
    const spec = { token, ...(audiences.length > 0 ? { audiences } : {}) };
    const answer = await this.#call("/apis/authentication.k8s.io/v1/tokenreviews", (await this.reviewer()) || token, { metadata: {}, spec, status: { user: {} } });
    if (answer.status < 200 || answer.status > 299) throw new ApiError(`the token review failed: ${answer.statusText}`);
    const { status } = readObject(answer);
    if (!isObject(status)) throw new ApiError("the token review has no result");
    const problem = textOf(status, "error");
    if (problem !== "") throw new ApiError(`the token was refused: ${problem.slice(0, 500)}`);
    if (status["authenticated"] !== true) throw new ApiError("the token was refused");
    // An API server that knows nothing of audiences does not say for which one the token is good.
    const answered: unknown[] = Array.isArray(status["audiences"]) ? status["audiences"] : [];
    if (audiences.length > 0 && !audiences.some((audience) => answered.includes(audience))) throw new ApiError("the token is for another audience");
    return { username: textOf(status["user"], "username"), uid: textOf(status["user"], "uid") };
  }

  async #read(path: string, what: string, bearer: string): Promise<Json> {
    const answer = await this.#call(path, bearer);
    if (answer.status === 200) return readObject(answer);
    let failure: Json;
    try {
      failure = readObject(answer);
    } catch (error) {
      throw new ApiError(`failed to parse error status on ${what} retrieval failure err=${errorMessage(error)}`);
    }
    throw new ApiError(`failed to get ${what} (code ${answer.status} status ${textOf(failure, "message")})`);
  }

  async namespaceLabels(namespace: string): Promise<Json> {
    const reviewer = await this.reviewer();
    if (reviewer === "") throw new ApiError("namespace lookup failed: TokenReviewer JWT needs to be configured to use namespace selectors");
    return mapOf(await this.#read(`/api/v1/namespaces/${encodeURIComponent(namespace)}`, "namespace", reviewer), "labels");
  }

  /** Metadata that a service account brings along in its annotations. */
  async aliasMetadata(namespace: string, name: string, token: string): Promise<Record<string, string>> {
    const path = `/api/v1/namespaces/${encodeURIComponent(namespace)}/serviceaccounts/${encodeURIComponent(name)}`;
    const annotations = mapOf(await this.#read(path, "service account", (await this.reviewer()) || token), "annotations");
    return Object.fromEntries(Object.entries(annotations).flatMap(([key, value]) => (key.startsWith(ANNOTATION) && typeof value === "string" ? [[key.slice(ANNOTATION.length), value]] : [])));
  }
}

/** Errors of the API that a client may see. */
export const shown = (error: unknown): unknown => (error instanceof ApiError || error instanceof RemoteError ? new LogicalError(500, error.message) : error);
