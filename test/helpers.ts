import { createServer } from "node:net";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { TestContext } from "node:test";
import { httpCall } from "../src/util/http-client.ts";

// Test files run side by side, so each process looks in a range of its own.
let nextPort = 12_000 + (process.pid % 160) * 50;

/** A free port with a free one after it, for the traffic between servers. */
export async function freePorts(): Promise<number> {
  const listen = (port: number): Promise<{ port: number; close: () => Promise<void> } | undefined> => new Promise((resolve) => {
    const server = createServer();
    server.once("error", () => resolve(undefined));
    server.listen(port, "127.0.0.1", () => resolve({ port: (server.address() as { port: number }).port, close: () => new Promise((done) => server.close(() => done())) }));
  });
  for (;;) {
    // Below the range from which the system takes ports for outgoing connections.
    const port = nextPort;
    nextPort = nextPort >= 19_998 ? 12_000 : nextPort + 2;
    const first = await listen(port);
    if (!first) continue;
    const second = await listen(first.port + 1);
    await first.close();
    await second?.close();
    if (second) return first.port;
  }
}

/** A directory that disappears after the test. */
export function temporary(t: TestContext): string {
  const directory = mkdtempSync(join(tmpdir(), "vault-ts-test-"));
  t.after(() => rmSync(directory, { recursive: true, force: true, maxRetries: 5 }));
  return directory;
}

export interface Answer {
  readonly status: number;
  readonly headers: Record<string, string | string[] | undefined>;
  // The tests look into answers of every shape.
  readonly body: any;
}

export interface CallOptions {
  readonly token?: string | undefined;
  readonly headers?: Record<string, string> | undefined;
  readonly body?: unknown;
  readonly raw?: Uint8Array | undefined;
  readonly ca?: string | undefined;
  readonly timeoutMs?: number | undefined;
}

export async function api(url: string, method: string, path: string, options: CallOptions = {}): Promise<Answer> {
  const answer = await httpCall(`${url}/v1/${path}`, {
    method, redirects: 0, timeoutMs: options.timeoutMs ?? 15_000, ca: options.ca, maxBytes: 100_000_000,
    headers: { ...(options.token ? { "X-Vault-Token": options.token } : {}), ...options.headers }, body: options.raw ? Buffer.from(options.raw) : options.body === undefined ? undefined : JSON.stringify(options.body),
  });
  const text = answer.body.toString();
  return { status: answer.status, headers: answer.headers, body: options.raw || !/json/.test(String(answer.headers["content-type"])) ? answer.body : text === "" ? undefined : JSON.parse(text) };
}

export async function until<T>(what: string, check: () => Promise<T | undefined | false> | T | undefined | false, ms = 20_000): Promise<T> {
  const end = Date.now() + ms;
  for (;;) {
    let last: unknown;
    try {
      const value = await check();
      if (value) return value;
    } catch (error) {
      last = error;
    }
    if (Date.now() > end) throw new Error(`waited too long for ${what}${last ? `: ${String(last)}` : ""}`);
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}
