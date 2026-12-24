import type { Transport } from "./transport.ts";
import { invalidArgument } from "./errors.ts";

/** A failed address rests this long before it is the first choice again. */
const REST_MS = 10_000;
/** An address that answered this recently needs no check before a write. */
const FRESH_MS = 5_000;

/** One address with its transport and its health. */
export interface Endpoint {
  readonly address: string;
  readonly transport: Transport;
  downUntil: number;
  lastGood: number;
}

/** Makes a transport for an address. */
export type TransportFactory = (address: string) => Transport;

/** The addresses of one cluster. Calls stay with the one that works. */
export class EndpointPool {
  readonly #endpoints: Endpoint[];
  readonly #others = new Map<string, Endpoint>();
  readonly #make: TransportFactory | undefined;
  #current = 0;

  constructor(addresses: readonly string[], transport: Transport | TransportFactory) {
    if (addresses.length === 0) throw invalidArgument("The client needs at least one address.");
    if (typeof transport !== "function" && addresses.length > 1) throw invalidArgument("Several addresses need a function as transport: (address) => nodeTransport({ address }).");
    this.#make = typeof transport === "function" ? transport : undefined;
    this.#endpoints = addresses.map((address) => endpoint(address, typeof transport === "function" ? transport(address) : transport));
  }

  get addresses(): readonly string[] {
    return this.#endpoints.map((one) => one.address);
  }

  get size(): number {
    return this.#endpoints.length;
  }

  /** The best address that is not in `tried`: the current one, then the next ones, resting ones last. */
  pick(tried: ReadonlySet<Endpoint>, now = Date.now()): Endpoint | undefined {
    const order = this.#endpoints.map((_, i) => this.#endpoints[(this.#current + i) % this.#endpoints.length]!).filter((one) => !tried.has(one));
    return order.find((one) => one.downUntil <= now) ?? order.sort((a, b) => a.downUntil - b.downUntil)[0];
  }

  good(one: Endpoint): void {
    one.downUntil = 0;
    one.lastGood = Date.now();
    const index = this.#endpoints.indexOf(one);
    if (index >= 0) this.#current = index;
  }

  bad(one: Endpoint): void {
    one.downUntil = Date.now() + REST_MS;
    one.lastGood = 0;
  }

  /** True when a write should first ask the address whether it is alive. */
  needsCheck(one: Endpoint): boolean {
    return this.#endpoints.length > 1 && Date.now() - one.lastGood > FRESH_MS;
  }

  /** The endpoint for a redirect, or undefined when the transport is fixed to one address. */
  at(origin: string): Endpoint | undefined {
    const known = this.#endpoints.find((one) => new URL(one.address).origin === origin && new URL(one.address).pathname === "/") ?? this.#others.get(origin);
    if (known || !this.#make) return known;
    const made = endpoint(origin, this.#make(origin));
    this.#others.set(origin, made);
    return made;
  }

  async close(): Promise<void> {
    await Promise.all([...this.#endpoints, ...this.#others.values()].map((one) => one.transport.close?.()));
  }
}

function endpoint(address: string, transport: Transport): Endpoint {
  return { address, transport, downUntil: 0, lastGood: 0 };
}

/** Decides whether a redirect may take the token along: the known addresses, their hosts on other ports, and what the user lists. */
export function mayFollow(target: URL, from: URL, addresses: readonly string[], allowed: readonly string[]): boolean {
  if (target.protocol !== "https:" && target.protocol !== "http:") return false;
  // The token never leaves TLS.
  if (from.protocol === "https:" && target.protocol !== "https:") return false;
  if (target.hostname === from.hostname || addresses.some((address) => new URL(address).hostname === target.hostname)) return true;
  return allowed.some((entry) => {
    const [name, port] = splitPort(entry.toLowerCase());
    if (port !== undefined && port !== (target.port || (target.protocol === "https:" ? "443" : "80"))) return false;
    return name.startsWith("*.") ? target.hostname.endsWith(name.slice(1)) : target.hostname === name;
  });
}

function splitPort(entry: string): [name: string, port: string | undefined] {
  const match = /^(\[[^\]]+\]|[^:]+)(?::(\d+))?$/.exec(entry);
  return match ? [match[1]!, match[2]] : [entry, undefined];
}
