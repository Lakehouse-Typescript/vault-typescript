import type { Response } from "../../../../logical/types.ts";
import { LogicalError, errorMessage } from "../../../../util/errors.ts";

/** Kinds of problems by RFC 8555, section 6.7, with their status and the text clients see. */
const TYPES = {
  accountDoesNotExist: [400, "The request specified an account that does not exist"],
  alreadyRevoked: [400, "The request specified a certificate to be revoked that has already been revoked"],
  badCSR: [400, "The CSR is unacceptable"],
  badNonce: [400, "The client sent an unacceptable anti-replay nonce"],
  badRevocationReason: [400, "The revocation reason provided is not allowed by the server"],
  connection: [400, "The server could not connect to validation target"],
  dns: [400, "There was a problem with a DNS query during identifier validation"],
  externalAccountRequired: [401, "The request must include a value for the 'externalAccountBinding' field"],
  incorrectResponse: [400, "Response received didn't match the challenge's requirements"],
  malformed: [400, "The request message was malformed"],
  orderNotReady: [403, "The request attempted to finalize an order that is not ready to be finalized"],
  rateLimited: [429, "The request exceeds a rate limit"],
  rejectedIdentifier: [400, "The server will not issue certificates for the identifier"],
  serverInternal: [500, "The server experienced an internal error"],
  tls: [400, "The server received a TLS error during validation"],
  unauthorized: [401, "The client lacks sufficient authorization"],
  unsupportedIdentifier: [400, "An identifier is of an unsupported type"],
} as const satisfies Record<string, readonly [number, string]>;

export type AcmeErrorType = keyof typeof TYPES;

export class AcmeError extends Error {
  readonly type: AcmeErrorType;
  readonly status: number;

  constructor(type: AcmeErrorType, message: string) {
    super(message);
    this.type = type;
    this.status = TYPES[type][0];
  }
}

/** An error whose text starts with what went wrong and ends with its kind. */
export const refuse = (type: AcmeErrorType, detail: string): AcmeError => new AcmeError(type, `${detail}: ${TYPES[type][1]}`);
/** The other order: first the kind, then what went wrong. */
export const refuseWith = (type: AcmeErrorType, detail = ""): AcmeError => new AcmeError(type, detail === "" ? TYPES[type][1] : `${TYPES[type][1]}: ${detail}`);

/** The answer for a problem, RFC 7807. */
export function problem(error: unknown): Response {
  const known = error instanceof AcmeError ? error : new AcmeError(error instanceof LogicalError && error.status < 500 ? "malformed" : "serverInternal", errorMessage(error));
  return { raw: { status: known.status, contentType: "application/problem+json", body: JSON.stringify(problemBody(known)) } };
}

export const problemBody = (error: AcmeError): { detail: string; type: string } => ({ detail: error.message, type: `urn:ietf:params:acme:error:${error.type}` });
