import { request as plain, type IncomingMessage } from "node:http";
import { request as secure, type RequestOptions } from "node:https";

export interface HttpCall {
  readonly method?: string | undefined;
  readonly headers?: Readonly<Record<string, string>> | undefined;
  readonly body?: string | Uint8Array | undefined;
  /** PEM of the authorities to trust instead of the usual ones. */
  readonly ca?: string | readonly string[] | undefined;
  readonly cert?: string | undefined;
  readonly key?: string | undefined;
  readonly serverName?: string | undefined;
  readonly insecure?: boolean | undefined;
  readonly timeoutMs?: number | undefined;
  readonly maxBytes?: number | undefined;
  /** Redirects to follow. None by default. */
  readonly redirects?: number | undefined;
}

export interface HttpAnswer {
  readonly status: number;
  readonly headers: Readonly<Record<string, string | string[] | undefined>>;
  readonly body: Buffer;
}

/** Calls another service. The answer has a size limit and a time limit. */
export async function httpCall(url: string, call: HttpCall = {}): Promise<HttpAnswer> {
  const target = new URL(url);
  if (target.protocol !== "http:" && target.protocol !== "https:") throw new Error(`unsupported protocol ${target.protocol}`);
  const answer = await once(target, call);
  const location = answer.headers["location"];
  if (answer.status >= 300 && answer.status < 400 && typeof location === "string" && (call.redirects ?? 0) > 0) {
    const next = new URL(location, target);
    // Credentials stay with the host they were meant for.
    const headers = next.origin === target.origin ? call.headers : Object.fromEntries(Object.entries(call.headers ?? {}).filter(([name]) => !/^(?:authorization|cookie|x-vault-token)$/i.test(name)));
    // As browsers do it. Only 307 and 308 repeat a request with its content, which may hold secrets.
    const repeat = answer.status === 307 || answer.status === 308 || /^(?:GET|HEAD)$/.test(call.method ?? "GET");
    if (repeat) return httpCall(next.href, { ...call, headers, redirects: call.redirects! - 1 });
    const kept = Object.fromEntries(Object.entries(headers ?? {}).filter(([name]) => !/^content-/i.test(name)));
    return httpCall(next.href, { ...call, headers: kept, redirects: call.redirects! - 1, method: "GET", body: undefined });
  }
  return answer;
}

function once(target: URL, call: HttpCall): Promise<HttpAnswer> {
  const { promise, resolve, reject } = Promise.withResolvers<HttpAnswer>();
  const body = call.body === undefined ? undefined : Buffer.from(call.body as string);
  const options: RequestOptions = {
    method: call.method ?? "GET", headers: { ...call.headers, ...(body ? { "Content-Length": String(body.length) } : {}) }, agent: false,
    ...(target.protocol === "https:" ? {
      ...(call.ca && call.ca.length > 0 ? { ca: call.ca as string | string[] } : {}), ...(call.cert ? { cert: call.cert } : {}), ...(call.key ? { key: call.key } : {}),
      ...(call.serverName ? { servername: call.serverName } : {}), ...(call.insecure ? { rejectUnauthorized: false } : {}),
    } : {}),
  };
  const limit = call.maxBytes ?? 10 * 1024 * 1024;
  const receive = (response: IncomingMessage): void => {
    const parts: Buffer[] = [];
    let size = 0;
    response.on("data", (part: Buffer) => {
      size += part.length;
      if (size > limit) request.destroy(new Error(`answer of ${target.host} is larger than ${limit} bytes`));
      else parts.push(part);
    });
    response.on("end", () => resolve({ status: response.statusCode ?? 0, headers: response.headers, body: Buffer.concat(parts) }));
    response.on("error", reject);
  };
  const request = target.protocol === "https:" ? secure(target, options, receive) : plain(target, options, receive);
  const ms = call.timeoutMs ?? 30_000;
  const timer = setTimeout(() => request.destroy(new Error(`no answer from ${target.host} within ${ms} ms`)), ms);
  request.on("close", () => clearTimeout(timer));
  request.on("error", reject);
  request.end(body);
  return promise;
}
