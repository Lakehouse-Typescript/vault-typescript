/** One HTTP call as the client and the command line make it. */
export interface TransportCall {
  readonly method: string;
  /** Everything after the address, such as "/v1/secret/data/app?version=2". */
  readonly path: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly body?: Uint8Array | string | AsyncIterable<Uint8Array> | undefined;
  readonly signal?: AbortSignal | undefined;
}

/** Status and headers of an answer, with the body as a stream. */
export interface TransportAnswer {
  readonly status: number;
  /** Names in lower case. */
  readonly headers: Readonly<Record<string, string>>;
  readonly body: ReadableStream<Uint8Array> | null;
}

/** Sends calls to a server. `fetchTransport` works everywhere, `nodeTransport` adds client certificates and sockets. */
export interface Transport {
  /**
   * Sends one call and resolves as soon as the status and headers are there.
   * Redirects come back as they are, and the caller decides about them. A failed connection rejects with the error of the runtime.
   */
  send(call: TransportCall): Promise<TransportAnswer>;
  close?(): Promise<void>;
}

/** Address and settings of a transport on `fetch`. */
export interface FetchTransportOptions {
  /** Address of the server, such as "https://vault.example.com:8200". A path in it goes in front of every call. */
  readonly address: string | URL;
  /** Your own fetch, for example one with extra logging. The global one by default. */
  readonly fetch?: ((input: string, init: RequestInit) => Promise<Response>) | undefined;
  /** Sends streams piece by piece. On by default in Node, Bun and Deno; browsers collect the stream first. */
  readonly streamUploads?: boolean | undefined;
  /** Further settings for every fetch, such as `credentials` or `dispatcher`. */
  readonly init?: RequestInit | undefined;
}

/**
 * A transport on top of `fetch`. It works in Node, browsers, Deno, Bun and workers.
 *
 * @example
 * ```ts
 * const vault = new VaultClient({
 *   address: "https://vault.example.com:8200",
 *   transport: (address) => fetchTransport({ address, init: { credentials: "omit" } }),
 * });
 * ```
 */
export function fetchTransport(options: FetchTransportOptions): Transport {
  const base = baseOf(options.address);
  const streams = options.streamUploads ?? isServerRuntime();
  return {
    async send(call) {
      const init: RequestInit & { duplex?: "half" } = { ...options.init, method: call.method, headers: { ...call.headers }, redirect: "manual", signal: call.signal ?? null };
      if (call.body !== undefined) {
        if (typeof call.body === "string") init.body = call.body;
        else if (call.body instanceof Uint8Array) init.body = call.body as Uint8Array<ArrayBuffer>;
        else if (!streams) init.body = (await collect(call.body)) as Uint8Array<ArrayBuffer>;
        else {
          init.body = toStream(call.body);
          init.duplex = "half";
        }
      }
      const answer = await (options.fetch ?? fetch)(base + call.path, init);
      const headers: Record<string, string> = {};
      answer.headers.forEach((value, name) => { headers[name.toLowerCase()] = value; });
      return { status: answer.status, headers, body: answer.body };
    },
  };
}

/** Address without a slash at the end. */
function baseOf(address: string | URL): string {
  const text = String(address);
  let url: URL;
  try {
    url = new URL(text);
  } catch (cause) {
    throw new TypeError(`"${text}" is not an address. Write it like "https://vault.example.com:8200".`, { cause });
  }
  if (url.protocol === "unix:") throw new TypeError("Unix sockets use nodeTransport from \"vault-typescript/node\".");
  if (url.protocol !== "http:" && url.protocol !== "https:") throw new TypeError(`An address starts with http:// or https://, "${text}" does not.`);
  return url.origin + url.pathname.replace(/\/+$/, "");
}

/** True in Node, Bun and Deno. Browsers and most workers follow the rules of CORS instead. */
export function isServerRuntime(): boolean {
  const { process, Deno } = globalThis as { process?: { versions?: Record<string, string> }; Deno?: unknown };
  return Boolean(process?.versions?.["node"]) || Deno !== undefined;
}

/** Reads a whole stream into one array. */
export async function collect(parts: AsyncIterable<Uint8Array>): Promise<Uint8Array> {
  const all: Uint8Array[] = [];
  let size = 0;
  for await (const part of parts) {
    all.push(part);
    size += part.length;
  }
  const whole = new Uint8Array(size);
  let at = 0;
  for (const part of all) {
    whole.set(part, at);
    at += part.length;
  }
  return whole;
}

/** The parts of a stream or a file, or undefined for other objects. */
export function streamOf(source: object): AsyncIterable<Uint8Array> | undefined {
  if (source instanceof Blob) return streamOf(source.stream());
  // Not every browser can iterate its streams.
  if (source instanceof ReadableStream) return readParts(source as ReadableStream<Uint8Array>);
  return Symbol.asyncIterator in source ? source as AsyncIterable<Uint8Array> : undefined;
}

async function* readParts(stream: ReadableStream<Uint8Array>): AsyncGenerator<Uint8Array> {
  const reader = stream.getReader();
  let ended = false;
  try {
    for (;;) {
      const next = await reader.read();
      if (next.done) {
        ended = true;
        return;
      }
      yield next.value;
    }
  } finally {
    if (!ended) void reader.cancel().catch(() => undefined);
    reader.releaseLock();
  }
}

/** The same stream, with a function that runs once when it is over, and one that explains its errors. */
export function untilEnd(stream: ReadableStream<Uint8Array>, over: () => void, explain = (error: unknown): unknown => error): ReadableStream<Uint8Array> {
  const reader = stream.getReader();
  let finished = false;
  const finish = (): void => {
    finished = true;
    reader.releaseLock();
    over();
  };
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        const next = await reader.read();
        // Cancellation also resolves an outstanding read.
        if (finished) return;
        if (!next.done) return controller.enqueue(next.value);
        controller.close();
      } catch (error) {
        if (finished) return;
        controller.error(explain(error));
      }
      finish();
    },
    cancel(reason) {
      const pending = reader.cancel(reason);
      finish();
      return pending;
    },
  }, { highWaterMark: 0 });
}

function toStream(parts: AsyncIterable<Uint8Array>): ReadableStream<Uint8Array<ArrayBuffer>> {
  const iterator = parts[Symbol.asyncIterator]();
  return new ReadableStream({
    async pull(controller) {
      const next = await iterator.next();
      if (next.done) controller.close();
      else controller.enqueue(next.value as Uint8Array<ArrayBuffer>);
    },
    async cancel() { await iterator.return?.(); },
  });
}

const NEVER_SENT = new Set([
  "ECONNREFUSED", "ENOTFOUND", "EAI_AGAIN", "EHOSTUNREACH", "ENETUNREACH", "ENOENT", "UND_ERR_CONNECT_TIMEOUT", "ERR_CONNECT_TIMEOUT", "ERR_PROXY_CONNECT",
  // The names Bun gives them.
  "ConnectionRefused", "FailedToOpenSocket",
]);

/**
 * True when a failed `send` never reached the server, such as a refused connection.
 * Repeating such a call is safe for every method.
 */
export function wasNeverSent(error: unknown): boolean {
  for (let at = error, depth = 0; at instanceof Error && depth < 5; at = at.cause, depth++) {
    if (NEVER_SENT.has(String((at as { code?: unknown }).code))) return true;
    if (at instanceof AggregateError && at.errors.length > 0 && at.errors.every(wasNeverSent)) return true;
    // Deno names the reason in the text only.
    if (at instanceof TypeError && /connection refused|dns error|failed to lookup/i.test(at.message)) return true;
  }
  return false;
}
