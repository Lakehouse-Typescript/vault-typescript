/** Certificate authorities: issues, signs and revokes certificates, over the API and over ACME. */
import type { BackendConfig } from "../../core/types.ts";
import { optional, type Backend, type FieldData, type Handler, type PathSpec, named } from "../../logical/framework.ts";
import type { Operation, Request, Response } from "../../logical/types.ts";
import { errorMessage, internalError } from "../../util/errors.ts";
import { AcmeServer } from "./pki/acme/server.ts";
import { AcmeStore } from "./pki/acme/store.ts";
import { configPaths } from "./pki/config.ts";
import { Revocations } from "./pki/crl.ts";
import { INTERMEDIATE_FIELDS, ISSUE_FIELDS, ROOT_FIELDS, SIGN_FIELDS, SIGN_INTERMEDIATE_FIELDS, VERBATIM_FIELDS, issuerField, type Fields } from "./pki/fields.ts";
import { Generator } from "./pki/generate.ts";
import { Issuance, LEASE_TYPE } from "./pki/issue.ts";
import { Issuers } from "./pki/issuers.ts";
import { keyPaths } from "./pki/keys.ts";
import { listPaths } from "./pki/lists.ts";
import { ocspPaths } from "./pki/ocsp.ts";
import { Certificates } from "./pki/revoke.ts";
import { Roles } from "./pki/roles.ts";
import { CaStore, ReferenceError, crlWarnings } from "./pki/state.ts";
import { Tidy } from "./pki/tidy.ts";
import { Urls } from "./pki/urls.ts";

const roleField: Fields = { role: { type: "string", description: "Name of the role." } };

export function pkiBackend(config: BackendConfig): Backend {
  const ca = new CaStore(config);
  const urls = new Urls(config);
  const revocations = new Revocations(config, ca);
  const changed = async (): Promise<string[]> => {
    revocations.forgetLists();
    await revocations.publish();
    return crlWarnings(await ca.state());
  };
  const generator = new Generator(config, ca, urls, changed);
  const roles = new Roles(config, ca);
  const issuance = new Issuance(config, ca, urls, roles);
  const certificates = new Certificates(config, ca, revocations);
  const issuers = new Issuers({ ca, urls, revocations, roles, certificates, changed });
  const acmeStore = new AcmeStore(config);
  const acme = new AcmeServer({ config, ca, urls, roles, issuance, certificates, store: acmeStore });
  const tidy = new Tidy(config, ca, revocations, acmeStore);

  const paths: PathSpec[] = [
    ...configPaths(ca, urls, revocations), ...tidy.paths(), ...caPaths(generator), ...issuePaths(issuance), ...roles.paths(), ...listPaths(ca), ...certificates.paths(), ...issuers.paths(), ...keyPaths(ca), ...ocspPaths(ca, revocations), ...acme.paths(),
  ];
  return {
    help: "Runs certificate authorities. Roles say which certificates may be issued, and certificates can be revoked again.", paths: paths.map(withPlainErrors),
    special: {
      unauthenticated: [
        "cert/*", "ca", "ca/pem", "ca_chain", "crl", "crl/pem", "crl/delta", "crl/delta/pem", "issuer/+/crl", "issuer/+/crl/der", "issuer/+/crl/pem", "issuer/+/crl/delta", "issuer/+/crl/delta/der", "issuer/+/crl/delta/pem", "issuer/+/pem",
        "issuer/+/der", "issuer/+/json", "issuer/+/unified-crl", "issuer/+/unified-crl/*", "issuers/", "ocsp", "ocsp/*", "unified-crl", "unified-crl/*", "unified-ocsp", "unified-ocsp/*", ...acme.openPaths(),
      ],
      sudo: ["root", "root/sign-self-issued", "keys/+/export"], binary: ["ocsp", "ocsp/*"],
    },
    secrets: {
      [LEASE_TYPE]: {
        revoke: async (_request, secret) => {
          const der = await certificates.find(String(secret.internalData["serial_number"]));
          if (der) await certificates.revoke(der, 0);
        },
      },
    },
    periodic: async () => {
      await revocations.periodic();
      await tidy.periodic();
      await acme.periodic();
    },
    close: () => {
      tidy.close();
      acme.close();
    },
  };
}

/** A reference that leads nowhere is an error of the server for clients, for reasons of their history. */
function withPlainErrors(path: PathSpec): PathSpec {
  const wrap = (handler: Handler): Handler => async (request: Request, data: FieldData): Promise<Response | undefined | void> => {
    try {
      return await handler(request, data);
    } catch (error) {
      throw error instanceof ReferenceError ? internalError(errorMessage(error)) : error;
    }
  };
  return { ...path, operations: Object.fromEntries(Object.entries(path.operations).map(([name, handler]) => [name, wrap(handler)])) as Partial<Record<Operation, Handler>> };
}

function caPaths(generator: Generator): PathSpec[] {
  const exported: Fields = { exported: { type: "string", description: "internal keeps the key here, exported shows it once, existing takes one that is here." } };
  const root = (pattern: string, issuerName?: string): PathSpec => ({
    pattern, summary: "Makes a self-signed CA certificate.", fields: { ...ROOT_FIELDS, ...exported },
    operations: { update: (_r, data) => generator.root(data, data.string("exported"), issuerName === undefined ? {} : { issuerName }) },
  });
  const intermediate = (pattern: string, source?: string): PathSpec => ({
    pattern, summary: "Makes a request for a CA certificate that another CA signs.", fields: { ...INTERMEDIATE_FIELDS, ...exported },
    operations: { update: (_r, data) => generator.intermediate(data, source ?? data.string("exported")) },
  });
  const signIntermediate = (pattern: string): PathSpec => ({
    pattern, summary: "Signs the request for a CA certificate.", fields: { ...issuerField, ...SIGN_INTERMEDIATE_FIELDS }, operations: { update: (_r, data) => generator.signIntermediate(data) },
  });
  const selfIssued = (pattern: string): PathSpec => ({
    pattern, summary: "Signs the certificate of another root CA.",
    fields: { ...issuerField, certificate: { type: "string", description: "The certificate in PEM." }, require_matching_certificate_algorithms: { type: "bool", description: "Refuses keys of another type than that of the CA." } },
    operations: { update: (_r, data) => generator.signSelfIssued(data) },
  });
  return [
    root(`root/generate/${named("exported")}`), root(`root/rotate/${named("exported")}`, "next"), root(`issuers/generate/root/${named("exported")}`), intermediate(`intermediate/generate/${named("exported")}`),
    intermediate(`issuers/generate/intermediate/${named("exported")}`), intermediate("intermediate/cross-sign", "existing"), signIntermediate("root/sign-intermediate"), signIntermediate(`issuer/${named("issuer_ref")}/sign-intermediate`),
    selfIssued("root/sign-self-issued"), selfIssued(`issuer/${named("issuer_ref")}/sign-self-issued`),
  ];
}

function issuePaths(issuance: Issuance): PathSpec[] {
  const both = (action: string, fields: Fields, summary: string, run: (request: Request, data: FieldData, issuer: string) => Promise<Response>, role = `/${named("role")}`): PathSpec[] => [
    { pattern: `${action}${role}`, summary, fields: { ...fields, ...roleField, issuer_ref: issuerField["issuer_ref"]! }, operations: { update: (request, data) => run(request, data, "") } },
    { pattern: `issuer/${named("issuer_ref")}/${action}${role}`, summary, fields: { ...fields, ...roleField, ...issuerField }, operations: { update: (request, data) => run(request, data, data.string("issuer_ref")) } },
  ];
  // With a role, the role decides on the issuer. The paths below name it in the open, for policies.
  return [
    ...both("issue", ISSUE_FIELDS, "Makes a key and a certificate for it.", (request, data, issuer) => issuance.issue(request, data, issuer)), ...both("sign", SIGN_FIELDS, "Signs a certificate request by the rules of a role.", (request, data, issuer) => issuance.sign(request, data, issuer)),
    ...both("sign-verbatim", VERBATIM_FIELDS, "Signs a certificate request as it is.", (_r, data, issuer) => issuance.signVerbatim(data, issuer), optional("role")),
  ];
}
