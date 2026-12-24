import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import type { Transport, TransportAnswer, TransportCall } from "../src/client/transport.ts";

const SOURCE = join(import.meta.dirname, "../src/client");

const text = readdirSync(SOURCE, { recursive: true, encoding: "utf8" }).filter((name) => name.endsWith(".ts")).map((name) => readFileSync(join(SOURCE, name), "utf8")).join("\n");

/** Fields of an interface of the client: true for those that may be missing. */
function fieldsOf(name: string): Map<string, boolean> {
  const fields = new Map<string, boolean>();
  // The one type that is made of the settings.
  if (name === "PkiRole") return new Map([...fieldsOf("PkiRoleSettings").keys()].map((field) => [field, /type PkiNewerField = [^;]*;/.exec(text)![0].includes(`"${field}"`)]));
  const [, parents, body] = new RegExp(`^(?:export )?interface ${name}(?:<[^{]*?>)?(?: extends ([^{]+))? \\{\\n([\\s\\S]*?)^\\}`, "m").exec(text) ?? [];
  assert.ok(body, `no interface ${name}`);
  for (const [, partial, parent] of parents?.matchAll(/(Partial<)?\b(?!Partial)([A-Z]\w+)/g) ?? []) for (const [field, optional] of fieldsOf(parent!)) fields.set(field, optional || partial !== undefined);
  for (const [, field, optional] of body.matchAll(/^ {2}readonly (\w+)(\??):/gm)) fields.set(field!, optional === "?");
  return fields;
}

/** Checks that an answer has the fields its type promises, and no others. Other servers may send more with `VAULT_TEST_EXTRA=1`. */
export function shape<T extends object>(name: string, value: T | undefined, unknown: readonly string[] = []): T {
  assert.ok(value, `${name} is missing`);
  const fields = fieldsOf(name);
  const extra = Object.keys(value).filter((field) => !fields.has(field) && !unknown.includes(field) && process.env["VAULT_TEST_EXTRA"] === undefined);
  const missing = [...fields].filter(([field, optional]) => !optional && !(field in value)).map(([field]) => field);
  assert.deepEqual({ extra, missing }, { extra: [], missing: [] }, name);
  return value;
}

/** A transport that answers from a function, and remembers the calls. */
export class FakeTransport implements Transport {
  readonly calls: TransportCall[] = [];
  closed = false;
  readonly #answer: (call: TransportCall, number: number) => FakeAnswer | Promise<FakeAnswer>;

  constructor(answer: (call: TransportCall, number: number) => FakeAnswer | Promise<FakeAnswer>) {
    this.#answer = answer;
  }

  async send(call: TransportCall): Promise<TransportAnswer> {
    call.signal?.throwIfAborted();
    this.calls.push(call);
    const aborted = new Promise<never>((_, reject) => call.signal?.addEventListener("abort", () => reject(call.signal!.reason as Error), { once: true }));
    aborted.catch(() => undefined);
    const { status = 200, headers = {}, body } = await Promise.race([this.#answer(call, this.calls.length), aborted]);
    const text = body === undefined ? "" : typeof body === "string" ? body : JSON.stringify(body);
    return { status, headers, body: text === "" ? null : new Blob([text]).stream() };
  }

  async close(): Promise<void> { this.closed = true; }

  get paths(): string[] { return this.calls.map((call) => `${call.method} ${call.path}`); }
}

export interface FakeAnswer {
  readonly status?: number;
  readonly headers?: Record<string, string>;
  readonly body?: unknown;
}

export function refusedConnection(): Error {
  return new TypeError("fetch failed", { cause: Object.assign(new Error("connect ECONNREFUSED"), { code: "ECONNREFUSED" }) });
}

export function brokenConnection(): Error {
  return new TypeError("fetch failed", { cause: Object.assign(new Error("other side closed"), { code: "UND_ERR_SOCKET" }) });
}

/** A small HTTP server on a free port. */
export async function serve(handler: (request: IncomingMessage, response: ServerResponse) => void): Promise<{ readonly address: string; readonly server: Server } & AsyncDisposable> {
  const server = createServer(handler);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    address: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, server,
    async [Symbol.asyncDispose]() {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    },
  };
}

export async function bodyText(request: IncomingMessage): Promise<string> {
  let text = "";
  for await (const part of request) text += String(part);
  return text;
}
