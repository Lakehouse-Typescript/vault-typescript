import type { IncomingMessage } from "node:http";
import type { Http2ServerRequest } from "node:http2";
import { LogicalError, badRequest, errorMessage } from "../util/errors.ts";
import { checkJson, type JsonLimits } from "../util/json-guard.ts";
import { isObject, parseJson } from "../util/json.ts";

export type HttpRequest = IncomingMessage | Http2ServerRequest;

/** Bytes of one request, unless the listener says otherwise. */
export const MAX_REQUEST_SIZE = 33_554_432;

/** Reads a whole body, but never more than `limit` bytes. */
export async function readBody(request: HttpRequest, limit: number): Promise<Buffer> {
  const tooLarge = (): LogicalError => new LogicalError(413, "http: request body too large");
  if (limit > 0 && Number(request.headers["content-length"] ?? 0) > limit) throw tooLarge();
  const chunks: Buffer[] = [];
  let size = 0;
  try {
    for await (const chunk of request as AsyncIterable<Buffer>) {
      size += chunk.length;
      if (limit > 0 && size > limit) throw tooLarge();
      chunks.push(chunk);
    }
  } catch (error) {
    // Clients come and go, so this is no failure of the server.
    throw error instanceof LogicalError ? error : badRequest(`the body ended too early: ${errorMessage(error)}`);
  }
  return chunks.length === 1 ? chunks[0]! : Buffer.concat(chunks);
}

/** Turns a body into fields. Anything but a JSON object or a form is refused; no body means no fields. */
export function parseBody(body: Buffer, contentType: string, limits: JsonLimits): Record<string, unknown> {
  if (contentType.startsWith("application/x-www-form-urlencoded")) {
    // Some tools send JSON with the content type curl uses by default.
    const first = body.find((byte) => byte > 32);
    if (first !== 123) return parseForm(body.toString());
  }
  const text = body.toString();
  if (text.trim() === "") return {};
  let value: unknown;
  try {
    checkJson(text, limits);
    value = parseJson(text);
  } catch (error) {
    throw badRequest(`error parsing JSON: failed to parse JSON input: ${errorMessage(error)}`);
  }
  if (value === null) return {};
  if (!isObject(value)) throw badRequest(`error parsing JSON: a JSON object is needed, not ${Array.isArray(value) ? "an array" : `a ${typeof value === "object" ? "number" : typeof value}`}`);
  return value;
}

function parseForm(text: string): Record<string, unknown> {
  const fields = new Map<string, string | string[]>();
  for (const [key, value] of new URLSearchParams(text)) {
    const before = fields.get(key);
    if (before === undefined) fields.set(key, value);
    else if (typeof before === "string") fields.set(key, [before, value]);
    else before.push(value);
  }
  return Object.fromEntries(fields);
}

/** Query parameters as fields. A name that is given several times becomes a list. */
export function parseQuery(query: string): Record<string, unknown> {
  return query === "" ? {} : parseForm(query);
}
