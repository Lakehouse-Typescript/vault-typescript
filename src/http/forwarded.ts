import { BlockList, isIPv4, isIPv6 } from "node:net";
import { X509Certificate } from "node:crypto";
import type { HttpRequest } from "./body.ts";
import { LogicalError, errorMessage } from "../util/errors.ts";
import { quote } from "../util/quote.ts";

/** Trust in a proxy in front of the server. */
export interface ForwardedOptions {
  authorizedAddrs: readonly string[];
  hopSkips: number;
  rejectNotPresent: boolean;
  rejectNotAuthorized: boolean;
  clientCertHeader?: string | undefined;
  /** "BASE64", "DER" and "URL", applied in this order. */
  clientCertDecoders: readonly string[];
}

export function cidrList(ranges: readonly string[]): BlockList {
  const list = new BlockList();
  for (const range of ranges) {
    const [address = "", bits] = range.trim().split("/");
    const family = isIPv4(address) ? "ipv4" : isIPv6(address) ? "ipv6" : undefined;
    if (!family) throw new Error(`${quote(range)} is not an address or a CIDR block`);
    list.addSubnet(address, bits === undefined ? (family === "ipv4" ? 32 : 128) : Number(bits), family);
  }
  return list;
}

export function plainAddress(address: string): string {
  return address.startsWith("::ffff:") && isIPv4(address.slice(7)) ? address.slice(7) : address;
}

function splitHostPort(text: string): { address: string; port: number | undefined } {
  const bracket = /^\[(.+)\](?::(\d+))?$/.exec(text);
  if (bracket) return { address: bracket[1]!, port: bracket[2] ? Number(bracket[2]) : undefined };
  const v4 = /^([\d.]+):(\d+)$/.exec(text);
  return v4 ? { address: v4[1]!, port: Number(v4[2]) } : { address: text, port: undefined };
}

/** Finds the real client behind a trusted proxy. */
export class ForwardedHeaders {
  readonly #options: ForwardedOptions;
  readonly #trusted: BlockList;

  constructor(options: ForwardedOptions) {
    this.#options = options;
    this.#trusted = cidrList(options.authorizedAddrs);
  }

  resolve(request: HttpRequest, remote: { address: string; port: number }): { address: string; port: number; certificates?: Uint8Array[] } {
    const { hopSkips, rejectNotPresent, rejectNotAuthorized, clientCertHeader, clientCertDecoders } = this.#options;
    // Both kinds of requests join repeated headers with a comma.
    const headers = request.headers as Record<string, string | string[] | undefined>;
    const values = [headers["x-forwarded-for"] ?? []].flat().flatMap((line) => line.split(",")).map((v) => v.trim()).filter((v) => v !== "");
    const refuse = (why: string): never => {
      throw new LogicalError(400, why);
    };
    if (values.length === 0) {
      if (rejectNotPresent) refuse("missing x-forwarded-for header and configured to reject when not present");
      return remote;
    }
    if (!this.#trusted.check(remote.address, isIPv4(remote.address) ? "ipv4" : "ipv6")) {
      if (rejectNotAuthorized) refuse("client address not authorized for x-forwarded-for and configured to reject connection");
      return remote;
    }
    const index = values.length - 1 - hopSkips;
    if (index < 0) refuse(`malformed x-forwarded-for configuration or request, hops to skip (${hopSkips}) would skip before earliest chain link (chain length ${values.length})`);
    const client = splitHostPort(values[index]!);
    if (!isIPv4(client.address) && !isIPv6(client.address)) refuse("malformed x-forwarded-for address");
    let certificates: Uint8Array[] | undefined;
    const header = clientCertHeader && [headers[clientCertHeader.toLowerCase()] ?? []].flat()[0];
    if (header) {
      try {
        certificates = [decodeCertificate(header, clientCertDecoders)];
      } catch (error) {
        refuse(`failed to parse the client certificate: ${errorMessage(error)}`);
      }
    }
    return { address: client.address, port: client.port ?? remote.port, ...(certificates ? { certificates } : {}) };
  }
}

function decodeCertificate(header: string, decoders: readonly string[]): Uint8Array {
  let value: Buffer = Buffer.from(header);
  for (const decoder of decoders) {
    switch (decoder.trim().toUpperCase()) {
      case "URL": value = Buffer.from(decodeURIComponent(value.toString())); break;
      case "BASE64": value = Buffer.from(value.toString(), "base64"); break;
      case "DER": value = Buffer.from(new X509Certificate(value).raw); break;
      default: throw new Error(`unknown decoder ${quote(decoder)}`);
    }
  }
  return new X509Certificate(value).raw;
}
