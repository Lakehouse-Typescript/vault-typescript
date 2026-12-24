// A stand-in for the few parts of the Kubernetes API that the login method talks to.
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { createServer as createSecureServer } from "node:https";
import type { AddressInfo } from "node:net";

export interface ReviewStatus {
  authenticated?: boolean;
  user?: { username?: string; uid?: string; groups?: string[]; extra?: Record<string, string[]> };
  audiences?: string[];
  error?: string;
}
export interface Asked { method: string; path: string; authorization: string; headers: Record<string, string>; body: unknown }

export class FakeKubernetes {
  readonly #server: Server;
  #url = "";
  asked: Asked[] = [];
  /** Decides about a token. The default accepts every service account it can read from the token. */
  review: (token: string, audiences: string[] | undefined) => ReviewStatus = (token, audiences) => ({ ...accept(token), ...(audiences ? { audiences } : {}) });
  /** Labels by namespace. */
  namespaces: Record<string, Record<string, string> | null> = {};
  /** Annotations by "namespace/name". */
  accounts: Record<string, Record<string, string> | null> = {};
  /** Answers by path, instead of the usual ones. Each is used `times` times, or for ever. */
  override = new Map<string, { status: number; body: string; delayMs?: number; times?: number; cut?: boolean }>();

  constructor(tls?: { key: string; cert: string }) {
    const answer = (request: IncomingMessage, response: ServerResponse): void => {
      this.#answer(request, response).catch(() => request.destroy());
    };
    this.#server = tls ? createSecureServer(tls, answer) : createServer(answer);
  }

  async listen(port = 0): Promise<this> {
    await new Promise<void>((resolve) => this.#server.listen(port, "127.0.0.1", resolve));
    this.#url = `${"setSecureContext" in this.#server ? "https" : "http"}://127.0.0.1:${(this.#server.address() as AddressInfo).port}`;
    return this;
  }

  close(): void {
    this.#server.closeAllConnections();
    this.#server.close();
  }

  get url(): string {
    return this.#url;
  }

  async #answer(request: IncomingMessage, response: ServerResponse): Promise<void> {
    const parts: Buffer[] = [];
    for await (const part of request) parts.push(part as Buffer);
    const text = Buffer.concat(parts).toString();
    const path = request.url ?? "/";
    const body: unknown = text === "" ? null : JSON.parse(text);
    this.asked.push({ method: request.method ?? "", path, authorization: request.headers.authorization ?? "", headers: request.headers as Record<string, string>, body });
    const send = (status: number, value: unknown): void => {
      response.writeHead(status, { "content-type": "application/json" });
      response.end(typeof value === "string" ? value : JSON.stringify(value));
    };
    const fixed = this.override.get(path);
    if (fixed && fixed.times !== 0) {
      if (fixed.times !== undefined) fixed.times--;
      if (fixed.delayMs) await new Promise((resolve) => setTimeout(resolve, fixed.delayMs));
      if (fixed.cut) return void request.socket.destroy();
      return send(fixed.status, fixed.body);
    }
    if (path === "/apis/authentication.k8s.io/v1/tokenreviews" && request.method === "POST") {
      const spec = (body as { spec: { token: string; audiences?: string[] } }).spec;
      return send(201, { kind: "TokenReview", apiVersion: "authentication.k8s.io/v1", metadata: {}, spec, status: this.review(spec.token, spec.audiences) });
    }
    const account = /^\/api\/v1\/namespaces\/([^/]+)\/serviceaccounts\/([^/]+)$/.exec(path);
    if (account) {
      const annotations = this.accounts[`${account[1]}/${account[2]}`];
      return annotations === undefined ? send(404, failure(404, "NotFound", `serviceaccounts "${account[2]}" not found`)) : send(200, { kind: "ServiceAccount", apiVersion: "v1", metadata: { name: account[2], namespace: account[1], annotations } });
    }
    const namespace = /^\/api\/v1\/namespaces\/([^/]+)$/.exec(path);
    if (namespace) {
      const labels = this.namespaces[namespace[1]!];
      return labels === undefined ? send(404, failure(404, "NotFound", `namespaces "${namespace[1]}" not found`)) : send(200, { kind: "Namespace", apiVersion: "v1", metadata: { name: namespace[1], labels } });
    }
    send(404, failure(404, "NotFound", "the server could not find the requested resource"));
  }
}

export function failure(code: number, reason: string, message: string): Record<string, unknown> {
  return { kind: "Status", apiVersion: "v1", metadata: {}, status: "Failure", message, reason, code };
}

/** Reads the account out of a token the way a real API server would after checking it. */
export function accept(token: string): ReviewStatus {
  try {
    const claims = JSON.parse(Buffer.from(token.split(".")[1]!, "base64url").toString()) as Record<string, unknown>;
    const own = claims["kubernetes.io"] as { namespace: string; serviceaccount: { name: string; uid: string } } | undefined;
    const namespace = own?.namespace ?? (claims["kubernetes.io/serviceaccount/namespace"] as string);
    const name = own?.serviceaccount.name ?? (claims["kubernetes.io/serviceaccount/service-account.name"] as string);
    const uid = own?.serviceaccount.uid ?? (claims["kubernetes.io/serviceaccount/service-account.uid"] as string);
    return { authenticated: true, user: { username: `system:serviceaccount:${namespace}:${name}`, uid, groups: ["system:serviceaccounts", `system:serviceaccounts:${namespace}`, "system:authenticated"] } };
  } catch {
    return { authenticated: false, error: "invalid bearer token" };
  }
}
