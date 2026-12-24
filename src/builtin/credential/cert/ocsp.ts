import { createHash } from "node:crypto";
import { TAG, children, expect, integer, inside, nullValue, octetString, oid, parseDer, readBitString, readInteger, readOid, readTime, sequence, type Asn1Node } from "../../../crypto/asn1.ts";
import { OCSP_STATUS, asksAbout, readCertId } from "../../../crypto/ocsp.ts";
import { OID, decodeExtensions, findExtension, isSignedBy, parseCertificate, serialText, signedWithSha1, verifyDer, type ParsedCertificate } from "../../../crypto/x509.ts";
import { errorMessage, multiError } from "../../../util/errors.ts";
import { httpCall } from "../../../util/http-client.ts";

/** Asks OCSP responders whether a certificate was revoked, RFC 6960. */
export interface OcspSettings {
  /** Asked in place of the responders named in the certificate. */
  readonly servers: readonly string[];
  /** Certificates of responders that are trusted next to those the issuer has authorized. */
  readonly trusted: readonly ParsedCertificate[];
  readonly maxRetries: number;
  readonly queryAll: boolean;
  /** Seconds. Zero means that the answer may have any age as long as it is in force. */
  readonly maxAge: number;
}

export interface OcspResult {
  readonly state: "good" | "revoked" | "unknown";
  readonly problems: readonly string[];
}

interface Verdict { readonly state: "good" | "revoked" | "unknown"; readonly thisUpdate: number; readonly nextUpdate: number | undefined }

const BASIC_RESPONSE = "1.3.6.1.5.5.7.48.1.1";
const REASONS: Readonly<Record<number, string>> = { 1: "malformed request", 2: "internal error", 3: "try later", 5: "signature required", 6: "unauthorized" };
const REQUEST_MS = 10_000;
/** Time for all attempts with one responder. */
const SERVER_MS = 25_000;
const MAX_ANSWER = 1024 * 1024;
const MAX_SERVERS = 10;
/** Clocks of responders may be a little ahead. */
const CLOCK_SKEW_MS = 5 * 60_000;

const digest = (name: string, data: Uint8Array): Buffer => createHash(name).update(data).digest();

export class OcspClient {
  readonly #known = new Map<string, Verdict>();
  readonly #running = new Map<string, Promise<Verdict>>();
  #size = 100;

  /** Number of answers to keep. A new size starts with an empty memory. */
  resize(size: number): void {
    if (size !== this.#size) this.#known.clear();
    this.#size = size;
  }

  async check(certificate: ParsedCertificate, issuer: ParsedCertificate, settings: OcspSettings): Promise<OcspResult> {
    const servers = (settings.servers.length > 0 ? settings.servers : responders(certificate)).slice(0, MAX_SERVERS);
    if (servers.length === 0) return { state: "unknown", problems: [`no OCSP responder URL: certificate with serial number ${serialText(certificate.serial)}`] };
    const asked = servers.map((server) => this.#ask(server, certificate, issuer, settings));
    if (settings.queryAll) return this.#all(asked, certificate);
    const problems: string[] = [];
    const usable = (verdict: Verdict): boolean => {
      if (verdict.state === "unknown") problems.push(unknownStatus(certificate));
      return verdict.state !== "unknown";
    };
    const first = await firstOf(asked, usable, (error) => problems.push(errorMessage(error)));
    return first ? { state: first.state, problems: [] } : { state: "unknown", problems };
  }

  async #all(asked: readonly Promise<Verdict>[], certificate: ParsedCertificate): Promise<OcspResult> {
    const answers = await Promise.allSettled(asked);
    if (answers.some((answer) => answer.status === "fulfilled" && answer.value.state === "revoked")) return { state: "revoked", problems: [] };
    const problems = answers.flatMap((answer) => (answer.status === "rejected" ? [errorMessage(answer.reason)] : answer.value.state === "unknown" ? [unknownStatus(certificate)] : []));
    if (problems.length === 0) return { state: "good", problems };
    return { state: "unknown", problems: [`encountered an error on a server, ignoring good response status as ocsp_query_all_servers is set to true: ${multiError(...problems)}`] };
  }

  /** What one responder says. An answer that is still in force is not asked for again. */
  async #ask(server: string, certificate: ParsedCertificate, issuer: ParsedCertificate, settings: OcspSettings): Promise<Verdict> {
    // An answer counts only for those who would have believed it.
    const trust = digest("sha256", Buffer.concat(settings.trusted.map((one) => digest("sha256", one.der)))).toString("hex");
    const key = [server, digest("sha256", issuer.der).toString("hex"), certificate.serial.toString("hex"), trust].join(" ");
    const known = this.#known.get(key);
    if (known && inForce(known, settings.maxAge)) return known;
    let running = this.#running.get(key);
    if (!running) {
      running = fetchVerdict(server, certificate, issuer, settings).then((verdict) => {
        this.#keep(key, verdict);
        return verdict;
      }).finally(() => this.#running.delete(key));
      this.#running.set(key, running);
    }
    const verdict = await running;
    if (!inForce(verdict, settings.maxAge)) throw new Error("the answer of the OCSP responder is not in force or older than ocsp_this_update_max_age");
    return verdict;
  }

  #keep(key: string, verdict: Verdict): void {
    this.#known.delete(key);
    // Without a next update there may be news at any time.
    if (verdict.nextUpdate === undefined || verdict.state === "unknown") return;
    if (this.#known.size >= this.#size) this.#known.delete(this.#known.keys().next().value!);
    this.#known.set(key, verdict);
  }
}

const unknownStatus = (certificate: ParsedCertificate): string => `unknown OCSP status for cert with serial number ${serialText(certificate.serial)}`;

function inForce(verdict: Verdict, maxAge: number): boolean {
  const now = Date.now();
  return verdict.thisUpdate <= now + CLOCK_SKEW_MS && (verdict.nextUpdate === undefined || verdict.nextUpdate >= now) && (maxAge === 0 || verdict.thisUpdate >= now - maxAge * 1000);
}

/** The first result that is wanted, without waiting for the others. */
function firstOf<T>(work: readonly Promise<T>[], wanted: (value: T) => boolean, failed: (error: unknown) => void): Promise<T | undefined> {
  return new Promise((resolve) => {
    let left = work.length;
    const done = (): void => { if (--left === 0) resolve(undefined); };
    for (const one of work) {
      one.then((value) => { if (wanted(value)) resolve(value); }, failed).finally(done);
    }
  });
}

/** Addresses of the responders named in a certificate. */
function responders(certificate: ParsedCertificate): string[] {
  const found = findExtension(certificate, OID.authorityInfoAccess);
  return (found ? children(parseDer(found.value)) : []).flatMap((access) => {
    const [method, place] = children(access);
    return method && place?.tag === 0x86 && readOid(method) === OID.ocsp ? [place.content.toString("latin1")] : [];
  });
}

export function ocspRequest(certificate: ParsedCertificate, issuer: ParsedCertificate): Buffer {
  const keyBits = readBitString(children(parseDer(issuer.publicKeyDer))[1]!);
  const certId = sequence(sequence(oid(OID.sha1), nullValue()), octetString(digest("sha1", issuer.subjectDer)), octetString(digest("sha1", keyBits)), integer(certificate.serial));
  return sequence(sequence(sequence(sequence(certId))));
}

async function fetchVerdict(server: string, certificate: ParsedCertificate, issuer: ParsedCertificate, settings: OcspSettings): Promise<Verdict> {
  const request = ocspRequest(certificate, issuer);
  const url = `${server.replace(/\/$/, "")}/${encodeURIComponent(request.toString("base64"))}`;
  const until = Date.now() + SERVER_MS;
  const problems: string[] = [];
  // Some responders know only one of the two ways to ask. RFC 5019 wants the short one for what fits into 255 bytes.
  for (const method of url.length - server.length <= 255 ? ["GET", "POST"] : ["POST"]) {
    let answer: Buffer;
    try {
      answer = await fetchAnswer(method === "GET" ? url : server, method, request, settings.maxRetries, until);
    } catch (error) {
      problems.push(`error doing ${method} request: ${errorMessage(error)}`);
      continue;
    }
    const body = readStatus(answer);
    if (typeof body === "string") problems.push(`error parsing ${method} OCSP response: ${body}`);
    else return readVerdict(body, certificate, issuer, settings.trusted);
  }
  throw new Error(problems.join("; "));
}

async function fetchAnswer(url: string, method: string, request: Buffer, maxRetries: number, until: number): Promise<Buffer> {
  for (let attempt = 0; ; attempt++) {
    let problem: string;
    try {
      const answer = await httpCall(url, {
        method, timeoutMs: Math.max(1, Math.min(REQUEST_MS, until - Date.now())), maxBytes: MAX_ANSWER, headers: { Accept: "application/ocsp-response", ...(method === "POST" ? { "Content-Type": "application/ocsp-request" } : {}) },
        ...(method === "POST" ? { body: request } : {}),
      });
      if (answer.status === 200) return answer.body;
      problem = `unexpected status ${answer.status}`;
      if (answer.status < 500 && answer.status !== 429) throw new Error(problem);
    } catch (error) {
      problem = errorMessage(error);
      if (/^(?:unsupported protocol|Invalid URL|unexpected status)/.test(problem)) throw error;
    }
    const pause = Math.min(100 * 2 ** attempt, 3000);
    if (attempt >= maxRetries || Date.now() + pause >= until) throw new Error(`giving up after ${attempt + 1} attempt(s): ${problem}`);
    await new Promise((resolve) => setTimeout(resolve, pause));
  }
}

/** The signed part of an answer, or why there is none. */
function readStatus(der: Buffer): Asn1Node[] | string {
  try {
    const [status, bytes] = inside(parseDer(der), TAG.sequence);
    const code = expect(status, TAG.enumerated).content[0] ?? 0;
    if (code !== OCSP_STATUS.successful) return `error from server: ${REASONS[code] ?? `status ${code}`}`;
    const [type, body] = inside(children(expect(bytes, 0xa0))[0], TAG.sequence);
    if (readOid(expect(type, TAG.oid)) !== BASIC_RESPONSE) return "unknown type of answer";
    return inside(parseDer(expect(body, TAG.octetString).content), TAG.sequence);
  } catch {
    return "malformed answer";
  }
}

/** Checks who signed an answer and takes out what it says about the certificate. */
export function readVerdict(basic: readonly Asn1Node[], certificate: ParsedCertificate, issuer: ParsedCertificate, trusted: readonly ParsedCertificate[]): Verdict {
  const [body, algorithm, signature, enclosed] = basic;
  const content = expect(body, TAG.sequence);
  const signedBy = (signer: ParsedCertificate): boolean => verifyDer(content.raw, expect(algorithm, TAG.sequence), readBitString(expect(signature, TAG.bitString)), signer.publicKey);
  const others = enclosed?.tag === 0xa0 ? children(children(enclosed)[0]!).slice(0, 10).map((one) => parseCertificate(one.raw)) : [];
  if (!signedBy(issuer) && ![...others, ...trusted].some((one) => mayAnswer(one, issuer, trusted) && signedBy(one))) throw new Error("the answer of the OCSP responder is not signed by the issuer of the certificate or by a responder it has authorized");
  const single = findAnswer(content, certificate, issuer);
  const [, status, thisUpdate, ...more] = single;
  const next = more.find((part) => part.tag === 0xa0);
  const extensions = more.find((part) => part.tag === 0xa1);
  if (extensions && decodeExtensions(children(extensions)[0]!).some((extension) => extension.critical)) throw new Error("the answer of the OCSP responder has an unknown critical extension");
  const kind = (status?.tag ?? 2) & 0x1f;
  return { state: kind === 0 ? "good" : kind === 1 ? "revoked" : "unknown", thisUpdate: readTime(expect(thisUpdate, TAG.generalizedTime)).getTime(), nextUpdate: next && readTime(children(next)[0]!).getTime() };
}

/** A responder needs a certificate for this purpose, from the issuer or named by the operator. */
function mayAnswer(responder: ParsedCertificate, issuer: ParsedCertificate, trusted: readonly ParsedCertificate[]): boolean {
  const usage = findExtension(responder, OID.extKeyUsage);
  const now = new Date();
  return usage !== undefined && children(parseDer(usage.value)).map(readOid).includes(OID.ocspSigning) && now >= responder.notBefore && now <= responder.notAfter
    && (trusted.some((one) => one.der.equals(responder.der)) || (!signedWithSha1(responder) && isSignedBy(responder, issuer)));
}

function findAnswer(content: Asn1Node, certificate: ParsedCertificate, issuer: ParsedCertificate): Asn1Node[] {
  const parts = children(content);
  if (parts[0]?.tag === 0xa0) {
    if (readInteger(children(parts[0])[0]!) !== 0n) throw new Error("the OCSP responder uses an unknown version");
    parts.shift();
  }
  for (const single of children(expect(parts[2], TAG.sequence))) {
    const fields = inside(single, TAG.sequence);
    const question = readCertId(expect(fields[0], TAG.sequence));
    if (question.serial.equals(certificate.serial) && asksAbout(question, issuer.subjectDer, issuer.publicKeyDer)) return fields;
  }
  throw new Error("the answer of the OCSP responder is about another certificate");
}
