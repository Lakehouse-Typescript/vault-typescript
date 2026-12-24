// Runs the same steps against two servers that both talk to a stand-in of some outside service.
// Compares the answers and what the stand-in was asked.
import { differences, normalize, type Answer } from "./compare.ts";

type Json = Answer["body"];
export interface CallOptions { readonly token?: string; readonly headers?: Record<string, string> }
export interface Call {
  (method: string, path: string, body?: unknown, options?: CallOptions): Promise<Answer>;
  /** Address of the server. */
  readonly url: string;
}

/** Values that are new for every request, on top of those that compare.ts knows. */
const RULES: [RegExp, string][] = [
  [/\b(st|n)_[0-9A-Za-z]{20}\b/g, "$1_<random>"],
  [/\bcode_challenge=[\w-]{43}/g, "code_challenge=<random>"],
  [/\bcode_verifier=\w{43}/g, "code_verifier=<random>"],
  [/\bcode=[\da-f]{24}\b/g, "code=<random>"],
  [/\bBearer [\da-f]{24}\b/g, "Bearer <random>"],
  [/\bhttps?%3A%2F%2F127\.0\.0\.1%3A\d+/g, "<server>"],
  // Readings of the clock since the start of the real server.
  [/ m=[+-][\d.]+/g, ""],
  // The real server names these in a new order every time.
  [/expected \[(?:"?[A-Z][A-Za-z0-9]*"? ?){10}\]/g, "expected [<all algorithms>]"],
];

function hide(value: Json): Json {
  if (typeof value === "string") return RULES.reduce((text, [from, to]) => text.replace(from, to), value);
  if (Array.isArray(value)) return value.map(hide);
  return value && typeof value === "object" ? Object.fromEntries(Object.entries(value).map(([key, item]) => [key, hide(item)])) : value;
}

export function caller(url: string, count: () => void = () => undefined): Call {
  const call = async (method: string, path: string, body?: unknown, { token = "root", headers = {} }: CallOptions = {}): Promise<Answer> => {
    count();
    const response = await fetch(`${url}/v1/${path}`, {
      method, redirect: "manual", headers: { ...(token ? { "X-Vault-Token": token } : {}), ...(method === "PATCH" ? { "Content-Type": "application/merge-patch+json" } : {}), ...headers },
      body: body === undefined ? null : typeof body === "string" ? body : JSON.stringify(body),
    });
    const text = await response.text();
    try {
      return { status: response.status, body: text === "" ? null : (JSON.parse(text) as Json) };
    } catch {
      return { status: response.status, body: text };
    }
  };
  return Object.assign(call, { url });
}

export class Both {
  requests = 0;
  different = 0;
  /** Milliseconds to wait for questions that a server asks in the background. */
  settle = 0;
  readonly accepted = new Map<string, number>();
  #reason = "";
  readonly #calls: readonly [Call, Call];
  readonly #seen: () => unknown;

  /** `seen` hands over what the stand-in was asked since the last time. */
  constructor(reference: string, ours: string, seen: () => unknown = () => null) {
    this.#calls = [caller(reference, () => { this.requests++; }), caller(ours)];
    this.#seen = seen;
  }

  /** The next step may differ. Prints nothing, but counts. */
  accept(reason: string): this {
    this.#reason = reason;
    return this;
  }

  /** Runs the steps on one server after the other and compares what they return. */
  async run(label: string, steps: (call: Call) => Promise<Answer>): Promise<[Answer, Answer]> {
    const answers: Answer[] = [];
    const seen: Json[] = [];
    for (const call of this.#calls) {
      this.#seen();
      answers.push(await steps(call));
      if (this.settle > 0) await new Promise((resolve) => setTimeout(resolve, this.settle));
      seen.push(this.#seen() as Json);
    }
    const [a, b] = answers as [Answer, Answer];
    const tidy = (value: Json): Json => normalize(hide(value));
    const found = [...(a.status === b.status ? [] : [`status: reference ${a.status}, ours ${b.status}`]), ...differences(tidy(a.body), tidy(b.body)), ...differences(tidy(seen[0]!), tidy(seen[1]!), "asked")];
    const reason = this.#reason;
    this.#reason = "";
    if (found.length > 0 && reason !== "") this.accepted.set(reason, (this.accepted.get(reason) ?? 0) + 1);
    else if (found.length > 0) {
      this.different++;
      console.log(`> ${label}\n${found.map((line) => `    ${line}`).join("\n")}`);
    } else if (process.env["SHOW"]) console.log(`ok ${label}: ${a.status} ${JSON.stringify(a.body)?.slice(0, 300)}`);
    return [a, b];
  }

  send(method: string, path: string, body?: unknown, options?: CallOptions, label = ""): Promise<[Answer, Answer]> {
    return this.run(`${method} ${path} ${label || (JSON.stringify(body)?.slice(0, 200) ?? "")}`, (call) => call(method, path, body, options));
  }

  report(name: string): void {
    for (const [reason, times] of this.accepted) console.log(`accepted ${times} times: ${reason}`);
    console.log(`${name}: ${this.requests} requests, ${this.different} different`);
    process.exitCode = this.different > 0 ? 1 : 0;
  }
}

/** Addresses of the two servers and the first of ten free ports, from the command line. */
export function sides(): { reference: string; ours: string; port: number } {
  const [reference, ours, port] = process.argv.slice(2);
  if (!reference || !ours || !port) throw new Error("usage: <reference-url> <our-url> <port>");
  return { reference, ours, port: Number(port) };
}
