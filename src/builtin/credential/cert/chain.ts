import { TAG, children, parseDer, readBitString, readInteger, readOid } from "../../../crypto/asn1.ts";
import { KEY_USAGES, OID, findExtension, isCa, isSignedBy, signedWithSha1, type KeyUsage, type ParsedCertificate } from "../../../crypto/x509.ts";
import { nameProblem } from "./name-constraints.ts";

/** Chains from a client certificate to certificates that are trusted, RFC 5280 section 6. */
export interface Chains {
  /** The client certificate first, the trusted one last. */
  readonly chains: readonly (readonly ParsedCertificate[])[];
  /** Why a chain that leads to a trusted certificate cannot be used. */
  readonly problem?: string | undefined;
}

const ANY_USAGE = "2.5.29.37.0";
/** A client could send certificates that name each other in many ways. */
const MAX_SIGNATURES = 64;
const MAX_CHAINS = 16;
const UNDERSTOOD = new Set<string>([OID.basicConstraints, OID.keyUsage, OID.extKeyUsage, OID.subjectAltName, OID.nameConstraints, OID.subjectKeyId, OID.authorityKeyId, OID.certificatePolicies]);

/** Key usages of an end certificate allow logins as a client when there are none, or the right one is there. */
export function allowsClientAuth(certificate: ParsedCertificate): boolean {
  const found = findExtension(certificate, OID.extKeyUsage);
  return !found || children(parseDer(found.value)).map(readOid).some((usage) => usage === OID.clientAuth || usage === ANY_USAGE);
}

export function buildChains(leaf: ParsedCertificate, others: readonly ParsedCertificate[], roots: readonly ParsedCertificate[], now = new Date()): Chains {
  const chains: ParsedCertificate[][] = [];
  let problem: string | undefined;
  let signatures = 0;
  const same = (a: ParsedCertificate) => (b: ParsedCertificate): boolean => a.der.equals(b.der);

  const finish = (chain: ParsedCertificate[]): void => {
    const found = attempt(() => chainProblem(chain, now), "x509: malformed certificate");
    if (found === undefined) chains.push(chain);
    else problem ??= found;
  };
  const extend = (path: readonly ParsedCertificate[]): void => {
    const last = path.at(-1)!;
    const tryIssuer = (issuer: ParsedCertificate, trusted: boolean): void => {
      if (signatures >= MAX_SIGNATURES || chains.length >= MAX_CHAINS || !issuer.subjectDer.equals(last.issuerDer) || path.some(same(issuer))) return;
      signatures++;
      if (!attempt(() => maySign(issuer) && !signedWithSha1(last) && isSignedBy(last, issuer), false)) return;
      if (trusted) finish([...path, issuer]);
      else extend([...path, issuer]);
    };
    for (const root of roots) tryIssuer(root, true);
    for (const other of others) if (!roots.some(same(other))) tryIssuer(other, false);
  };

  const own = ownProblem(leaf, now);
  if (own !== undefined) return { chains, problem: own };
  if (roots.some(same(leaf))) finish([leaf]);
  extend([leaf]);
  return { chains, problem };
}

/** Certificates from a client may hold anything. */
function attempt<T>(work: () => T, otherwise: T): T {
  try {
    return work();
  } catch {
    return otherwise;
  }
}

function maySign(issuer: ParsedCertificate): boolean {
  const usage = findExtension(issuer, OID.keyUsage);
  return isCa(issuer) && (!usage || hasUsage(usage.value, "CertSign"));
}

function hasUsage(value: Buffer, usage: KeyUsage): boolean {
  const bit = KEY_USAGES.indexOf(usage);
  return ((readBitString(parseDer(value))[bit >> 3] ?? 0) & (0x80 >> (bit & 7))) !== 0;
}

/** What is wrong with a certificate whoever has signed it. */
function ownProblem(certificate: ParsedCertificate, now: Date): string | undefined {
  const time = (date: Date): string => date.toISOString().replace(/\.\d+Z$/, "Z");
  const clock = `x509: certificate has expired or is not yet valid: current time ${time(now)} is`;
  if (now > certificate.notAfter) return `${clock} after ${time(certificate.notAfter)}`;
  if (now < certificate.notBefore) return `${clock} before ${time(certificate.notBefore)}`;
  return certificate.extensions.some((extension) => extension.critical && !UNDERSTOOD.has(extension.oid)) ? "x509: unhandled critical extension" : undefined;
}

/** What is wrong with a chain whose signatures are right. */
function chainProblem(chain: readonly ParsedCertificate[], now: Date): string | undefined {
  for (const certificate of chain) {
    const own = ownProblem(certificate, now);
    if (own !== undefined) return own;
  }
  // Certificates that an authority issued to itself, for a change of its key, do not count for the length.
  let below = 0;
  for (const [index, issuer] of chain.entries()) {
    if (index === 0) continue;
    const limit = pathLimit(issuer);
    if (limit !== undefined && below > limit) return "x509: too many intermediates for path length constraint";
    if (!issuer.subjectDer.equals(issuer.issuerDer)) below++;
    const wrong = nameProblem(issuer, chain.slice(0, index));
    if (wrong !== undefined) return wrong;
  }
  return chain.every(allowsClientAuth) ? undefined : "x509: certificate specifies an incompatible key usage";
}

function pathLimit(issuer: ParsedCertificate): number | undefined {
  const found = findExtension(issuer, OID.basicConstraints);
  const limit = found && children(parseDer(found.value)).find((part) => part.tag === TAG.integer);
  return limit && Number(readInteger(limit));
}
