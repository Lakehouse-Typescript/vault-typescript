import type { ClientOptions } from "./connection.ts";
import { VaultError, invalidArgument } from "./errors.ts";
import type { NodeTransportOptions } from "./node-transport.ts";
import { fetchTransport, isServerRuntime, type Transport } from "./transport.ts";

/** Names and values, such as `process.env`. */
export type Environment = Readonly<Record<string, string | undefined>>;

/** Client settings from the usual variables. OpenBao names (`BAO_ADDR`) count too. */
export function envOptions(own: Partial<ClientOptions>, env: Environment = processEnv()): ClientOptions {
  const read = (name: string): string | undefined => env[`VAULT_${name}`] || env[`BAO_${name}`] || undefined;
  const address = own.address ?? read("AGENT_ADDR") ?? read("ADDR");
  if (address === undefined) throw invalidArgument("VAULT_ADDR is not set. Set it, or give `address`.");
  const timeout = read("CLIENT_TIMEOUT");
  const retries = read("MAX_RETRIES");
  const files: Omit<NodeTransportOptions, "address"> = {
    ca: read("CACERT_BYTES"), caFile: read("CACERT"), caPath: read("CAPATH"), certFile: read("CLIENT_CERT"), keyFile: read("CLIENT_KEY"), serverName: read("TLS_SERVER_NAME"),
    skipVerify: flag("VAULT_SKIP_VERIFY", read("SKIP_VERIFY")), proxy: read("PROXY_ADDR") ?? read("HTTP_PROXY"),
  };
  return {
    token: read("TOKEN"), namespace: read("NAMESPACE"),
    ...(timeout === undefined ? {} : { timeout: milliseconds("VAULT_CLIENT_TIMEOUT", timeout) }), ...(retries === undefined ? {} : { retries: whole("VAULT_MAX_RETRIES", retries) }),
    transport: (address) => (isServerRuntime() ? lateTransport(address, files) : fetchTransport({ address })),
    ...own, address,
  };
}

function processEnv(): Environment {
  return (globalThis as { process?: { env?: Environment } }).process?.env ?? {};
}

/** The transport for Node, loaded at the first call. Bundles for browsers keep it in a piece of its own. */
function lateTransport(address: string, options: Omit<NodeTransportOptions, "address">): Transport {
  let loaded: Promise<Transport> | undefined;
  const load = (): Promise<Transport> => loaded ??= import("./node-transport.ts").then(({ nodeTransport }) => {
    try {
      return nodeTransport({ ...options, address });
    } catch (cause) {
      throw new VaultError("INVALID_ARGUMENT", `The connection settings of the environment do not work: ${(cause as Error).message}`, { cause });
    }
  });
  return {
    send: async (call) => (await load()).send(call),
    close: async () => (await loaded?.catch(() => undefined))?.close?.(),
  };
}

function flag(name: string, value: string | undefined): boolean {
  if (value === undefined || /^(?:0|f|false)$/i.test(value)) return false;
  if (/^(?:1|t|true)$/i.test(value)) return true;
  throw invalidArgument(`${name} is "true" or "false", not "${value}".`);
}

function whole(name: string, value: string): number {
  if (!/^\d+$/.test(value)) throw invalidArgument(`${name} is a whole number, not "${value}".`);
  return Number(value);
}

/** Seconds, or a text such as "90s" or "1m30s". */
function milliseconds(name: string, value: string): number {
  if (/^\d+$/.test(value)) return Number(value) * 1000;
  const units: Record<string, number> = { ms: 1, s: 1000, m: 60_000, h: 3_600_000 };
  const parts = [...value.matchAll(/(\d+(?:\.\d+)?)(ms|s|m|h)/g)];
  if (parts.length === 0 || parts.map((part) => part[0]).join("") !== value) throw invalidArgument(`${name} is a number of seconds or a time such as "90s", not "${value}".`);
  return parts.reduce((sum, part) => sum + Number(part[1]) * units[part[2]!]!, 0);
}
