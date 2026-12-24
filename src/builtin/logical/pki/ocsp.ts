/** Answers whether a certificate is still good, RFC 6960. */
import { OCSP_STATUS, asksAbout, createOcspResponse, ocspFailure, parseOcspRequest, type OcspQuestion, type OcspStatus } from "../../../crypto/ocsp.ts";
import { rest, type PathSpec } from "../../../logical/framework.ts";
import type { Response } from "../../../logical/types.ts";
import { parseTtl } from "../../../util/duration.ts";
import type { Revocations } from "./crl.ts";
import { dashSerial, findIssuer, statusSignature, type CaState, type CaStore, type Issuer, type Signer } from "./state.ts";

/** Longest request that is looked at. */
const MOST_BYTES = 2048;

const answer = (status: number, body: Buffer): Response => ({ raw: { status, contentType: "application/ocsp-response", body } });
const MALFORMED = (): Response => answer(400, ocspFailure(OCSP_STATUS.malformedRequest));
const UNAUTHORIZED = (): Response => answer(401, ocspFailure(OCSP_STATUS.unauthorized));

export function ocspPaths(ca: CaStore, revocations: Revocations): PathSpec[] {
  return [
    { pattern: "ocsp", summary: "Answers OCSP requests.", operations: { update: (request) => respond(ca, revocations, request.rawBody ?? Buffer.alloc(0)) } },
    {
      pattern: `ocsp/${rest("req")}`, summary: "Answers OCSP requests in the path.", fields: { req: { type: "string", description: "The request in base64." } },
      operations: { read: (_r, data) => respond(ca, revocations, fromPath(data.string("req"))) },
    },
  ];
}

function fromPath(text: string): Buffer {
  let plain = text;
  try {
    if (text.includes("%")) plain = decodeURIComponent(text);
  } catch { /* It is no base64 then either. */ }
  return /^[A-Za-z0-9+/]+={0,2}$/.test(plain) ? Buffer.from(plain, "base64") : Buffer.alloc(0);
}

async function respond(ca: CaStore, revocations: Revocations, body: Buffer): Promise<Response> {
  const settings = await revocations.settings();
  if (settings.ocsp_disable) return UNAUTHORIZED();
  if (body.length === 0 || body.length > MOST_BYTES) return MALFORMED();
  let question: OcspQuestion;
  try {
    question = parseOcspRequest(body);
  } catch {
    return MALFORMED();
  }
  const state = await ca.state();
  const revoked = await revocations.find(dashSerial(question.serial));
  const asked = [...state.issuers.values()].filter((issuer) => asksAbout(question, issuer.certificate.subjectDer, issuer.certificate.publicKeyDer));
  const signer = asked.length > 0 ? asked.find(maySign) : fallback(state);
  if (!signer) return UNAUTHORIZED();
  const status: OcspStatus = asked.length === 0 ? { state: "unknown" } : revoked && asked.some((issuer) => issuer.record.id === revoked.issuerId || issuer.certificate.publicKeyDer.equals(signer.certificate.publicKeyDer))
    ? { state: "revoked", time: new Date(Number(revoked.time / 1_000_000n)), reason: revoked.reason } : { state: "good" };
  const now = new Date();
  const lifetime = parseTtl(settings.ocsp_expiry) * 1000;
  return answer(200, createOcspResponse({
    certId: question.certId, status, responder: signer.certificate.subjectDer, producedAt: new Date(now.getTime() - (now.getTime() % 60_000)), thisUpdate: now, nextUpdate: lifetime > 0 ? new Date(now.getTime() + lifetime) : undefined,
  }, signer.key.key, statusSignature(signer)));
}

const maySign = (issuer: Issuer): issuer is Signer => issuer.key !== undefined && issuer.record.usage.includes("ocsp-signing");

/** Signs for issuers that nobody here knows. */
function fallback(state: CaState): Signer | undefined {
  if (state.defaultIssuer === "") return undefined;
  const issuer = findIssuer(state, "default");
  return maySign(issuer) ? issuer : undefined;
}
