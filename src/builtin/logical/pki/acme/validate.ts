/** Looks whether a client controls the name it wants a certificate for: RFC 8555, section 8, and RFC 8737. */
import { createHash } from "node:crypto";
import { lookup, Resolver } from "node:dns/promises";
import { request as httpRequest, type IncomingMessage } from "node:http";
import { request as httpsRequest } from "node:https";
import { BlockList, isIP } from "node:net";
import { connect, type PeerCertificate } from "node:tls";
import { octetString } from "../../../../crypto/asn1.ts";
import { altNames, parseCertificate } from "../../../../crypto/x509.ts";
import { errorMessage } from "../../../../util/errors.ts";
import { safeEqual } from "../../../../util/random.ts";
import type { AcmeConfig } from "./config.ts";
import { AcmeError, refuseWith } from "./errors.ts";
import type { ChallengeType, Identifier } from "./store.ts";

/** Ports that names are asked on. Fixed by the standard and only changed by tests. */
export const challengePorts = { http: 80, tls: 443 };

const TIMEOUT_MS = 10_000;
const MOST_REDIRECTS = 10;
const ACME_IDENTIFIER = "1.3.6.1.5.5.7.1.31";
const PROTOCOL = "acme-tls/1";

export interface Proof {
  readonly identifier: Identifier;
  readonly token: string;
  readonly thumbprint: string;
}

/** Resolves when the proof is there, otherwise throws an AcmeError that says what is wrong. */
export async function validate(type: ChallengeType, proof: Proof, config: AcmeConfig): Promise<void> {
  if (type === "http-01") return validateHttp(proof, config);
  if (type === "dns-01") return validateDns(proof, config);
  return validateTls(proof, config);
}

const authorizationOf = (proof: Proof): string => `${proof.token}.${proof.thumbprint}`;

// ---- Addresses --------------------------------------------------------------------------------------------------

/** Places a server must not be sent to by strangers: itself, its links and groups of hosts. */
const NEVER = listOf(["127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "0.0.0.0/8", "255.255.255.255/32", "::1/128", "::/128", "fe80::/10", "ff00::/8"]);

export function listOf(ranges: readonly string[]): BlockList {
  const list = new BlockList();
  for (const range of ranges) {
    const [address = "", bits] = range.split("/");
    const family = isIP(address) === 6 ? "ipv6" : "ipv4";
    list.addSubnet(address, bits === undefined ? (family === "ipv6" ? 128 : 32) : Number(bits), family);
  }
  return list;
}

export function mayAsk(address: string, config: Pick<AcmeConfig, "challenge_permitted_ip_ranges" | "challenge_excluded_ip_ranges">): boolean {
  const plain = address.replace(/^::ffff:(?=\d+\.\d+\.\d+\.\d+$)/i, "");
  const inside = (list: BlockList): boolean => list.check(plain, isIP(plain) === 6 ? "ipv6" : "ipv4");
  if (inside(listOf(config.challenge_excluded_ip_ranges ?? []))) return false;
  const permitted = config.challenge_permitted_ip_ranges ?? [];
  return permitted.length > 0 ? inside(listOf(permitted)) : !inside(NEVER);
}

function resolverFor(config: AcmeConfig): Resolver | undefined {
  if (config.dns_resolver === "") return undefined;
  const resolver = new Resolver({ timeout: 3000, tries: 2 });
  resolver.setServers([config.dns_resolver]);
  return resolver;
}

/** Addresses of a host that may be asked. */
async function addressesOf(host: string, config: AcmeConfig, what: string): Promise<string[]> {
  const bare = host.replace(/^\[|\]$/g, "");
  let found: string[];
  if (isIP(bare) !== 0) found = [bare];
  else {
    const resolver = resolverFor(config);
    try {
      if (resolver) {
        const answers = await Promise.allSettled([resolver.resolve4(bare), resolver.resolve6(bare)]);
        found = answers.flatMap((answer) => (answer.status === "fulfilled" ? answer.value : []));
        if (found.length === 0) throw (answers[0] as PromiseRejectedResult).reason;
      } else found = (await lookup(bare, { all: true })).map((one) => one.address);
    } catch (error) {
      throw refuseWith("connection", `${what}: failed to look up ${bare}: ${errorMessage(error)}`);
    }
  }
  const allowed = found.filter((address) => mayAsk(address, config));
  if (allowed.length === 0) throw refuseWith("rejectedIdentifier", `${what}: validation target resolved to a disallowed ip range`);
  return allowed;
}

/** Tries one address after the other until one answers. */
async function firstOf<T>(addresses: readonly string[], ask: (address: string) => Promise<T>): Promise<T> {
  let problem: unknown;
  for (const address of addresses.slice(0, 4)) {
    try {
      return await ask(address);
    } catch (error) {
      problem = error;
    }
  }
  throw problem;
}

// ---- http-01 ----------------------------------------------------------------------------------------------------

async function validateHttp(proof: Proof, config: AcmeConfig): Promise<void> {
  const wanted = authorizationOf(proof);
  const host = isIP(proof.identifier.value) === 6 ? `[${proof.identifier.value}]` : proof.identifier.value;
  let url = new URL(`http://${host}/.well-known/acme-challenge/${proof.token}`);
  for (let i = 0; i <= MOST_REDIRECTS; i++) {
    const target = url;
    const addresses = await addressesOf(target.hostname, config, "http-01");
    let answer: { status: number; location: string | undefined; body: Buffer };
    try {
      answer = await firstOf(addresses, (address) => fetchFrom(target, address, wanted.length + 1024));
    } catch (error) {
      throw refuseWith("connection", `http-01: failed to fetch path ${target.href}: ${errorMessage(error)}`);
    }
    if (answer.status >= 300 && answer.status < 400 && answer.location !== undefined) {
      const next = URL.canParse(answer.location, target) ? new URL(answer.location, target) : undefined;
      const port = next?.port ?? "";
      if (!next || (next.protocol !== "http:" && next.protocol !== "https:") || (port !== "" && port !== "80" && port !== "443")) throw refuseWith("incorrectResponse", "http-01: refused to follow a redirect");
      url = next;
      continue;
    }
    if (answer.status !== 200) throw refuseWith("incorrectResponse", `http-01: received status ${answer.status}`);
    const got = answer.body.toString().trim();
    if (got.length < wanted.length) throw refuseWith("malformed", `http-01: response too small: received ${got.length} < ${wanted.length} bytes`);
    if (!safeEqual(got, wanted)) throw refuseWith("incorrectResponse", "http-01: response did not match the key authorization");
    return;
  }
  throw refuseWith("incorrectResponse", "http-01: too many redirects");
}

/** Asks exactly this address, whatever the name leads to by now. */
function fetchFrom(url: URL, address: string, mostBytes: number): Promise<{ status: number; location: string | undefined; body: Buffer }> {
  const secure = url.protocol === "https:";
  const servername = url.hostname.replace(/^\[|\]$/g, "");
  return new Promise((resolve, reject) => {
    const signal = AbortSignal.timeout(TIMEOUT_MS);
    const options = { host: address, port: secure ? challengePorts.tls : challengePorts.http, path: `${url.pathname}${url.search}`, headers: { host: url.hostname, connection: "close" }, signal, agent: false } as const;
    const read = (response: IncomingMessage): void => {
      const parts: Buffer[] = [];
      let size = 0;
      const done = (): void => {
        resolve({ status: response.statusCode ?? 0, location: response.headers.location, body: Buffer.concat(parts) });
        response.destroy();
      };
      response.on("data", (part: Buffer) => {
        parts.push(part);
        size += part.length;
        if (size >= mostBytes) done();
      });
      response.on("end", done);
      response.on("error", reject);
    };
    // The certificate doesn't matter: the client may be on its way to the first one.
    const call = secure ? httpsRequest({ ...options, rejectUnauthorized: false, ...(isIP(servername) === 0 ? { servername } : {}) }, read) : httpRequest(options, read);
    call.on("error", reject);
    call.end();
  });
}

// ---- dns-01 -----------------------------------------------------------------------------------------------------

async function validateDns(proof: Proof, config: AcmeConfig): Promise<void> {
  const name = `_acme-challenge.${proof.identifier.value}`;
  const wanted = createHash("sha256").update(authorizationOf(proof)).digest("base64url");
  let records: string[][];
  try {
    records = await (resolverFor(config) ?? new Resolver({ timeout: 3000, tries: 2 })).resolveTxt(name);
  } catch (error) {
    throw refuseWith("dns", `dns-01: failed to lookup TXT records for domain (${name}): ${errorMessage(error)}`);
  }
  if (!records.some((parts) => safeEqual(parts.join(""), wanted))) throw refuseWith("incorrectResponse", `dns-01: challenge failed against ${records.length} records`);
}

// ---- tls-alpn-01 ------------------------------------------------------------------------------------------------

async function validateTls(proof: Proof, config: AcmeConfig): Promise<void> {
  const domain = proof.identifier.value;
  const addresses = await addressesOf(domain, config, "tls-alpn-01");
  const { der, protocol } = await firstOf(addresses, (address) => shownCertificate(domain, address)).catch((error: unknown) => {
    throw refuseWith("connection", `tls-alpn-01: failed to connect to ${domain}: ${errorMessage(error)}`);
  });
  const fail = (why: string): AcmeError => refuseWith("incorrectResponse", `tls-alpn-01: ${why}`);
  if (protocol !== PROTOCOL) throw fail(`the server did not agree on the protocol ${PROTOCOL}`);
  let certificate;
  try {
    certificate = parseCertificate(der);
  } catch {
    throw fail("the server sent a malformed certificate");
  }
  const names = altNames(certificate);
  if (names.length !== 1 || names[0]!.type !== "dns" || names[0]!.value.toLowerCase() !== domain) throw fail("the certificate is not only for this domain");
  const found = certificate.extensions.filter((one) => one.oid === ACME_IDENTIFIER);
  if (found.length !== 1 || !found[0]!.critical) throw fail("the certificate lacks the critical extension for the key authorization");
  if (!safeEqual(found[0]!.value, octetString(createHash("sha256").update(authorizationOf(proof)).digest()))) throw fail("the certificate has the wrong key authorization");
}

function shownCertificate(servername: string, host: string): Promise<{ der: Buffer; protocol: string | false }> {
  return new Promise((resolve, reject) => {
    const socket = connect({ host, port: challengePorts.tls, servername, ALPNProtocols: [PROTOCOL], rejectUnauthorized: false, minVersion: "TLSv1.2" });
    const timer = setTimeout(() => socket.destroy(new Error("timed out")), TIMEOUT_MS);
    socket.on("error", reject);
    socket.on("close", () => clearTimeout(timer));
    socket.on("secureConnect", () => {
      const { raw } = socket.getPeerCertificate(false) as Partial<PeerCertificate>;
      if (raw) resolve({ der: raw, protocol: socket.alpnProtocol ?? false });
      else reject(new Error("the server showed no certificate"));
      socket.destroy();
    });
  });
}
