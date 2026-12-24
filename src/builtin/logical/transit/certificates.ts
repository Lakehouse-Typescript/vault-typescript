import { encodeName, isCa, parseCertificate, publicKeyDer, type AnyKey, type ParsedCertificate } from "../../../crypto/x509.ts";
import { parsePem, toPem } from "../../../crypto/asn1.ts";
import { createRequest, parseRequest, requestPem, type RequestSpec } from "../../../crypto/pkcs.ts";
import { named, type FieldData, type FieldSpec, type PathSpec } from "../../../logical/framework.ts";
import type { Request, Response } from "../../../logical/types.ts";
import { badRequest, errorMessage, internalError } from "../../../util/errors.ts";
import type { Keyring, KeyVersion, TransitKey } from "./keyring.ts";
import { canSign } from "./types.ts";

const FIELDS: Record<string, FieldSpec> = { name: { type: "string", description: "Name of the key." }, version: { type: "int", description: "Version of the key. The latest when left out." } };

function template(pem: string): RequestSpec {
  const block = parsePem(pem)[0];
  if (!block) throw badRequest("could not decode PEM certificate request");
  try {
    const { subjectDer, extensions } = parseRequest(block.der);
    return { subject: subjectDer, extensions };
  } catch (error) {
    throw badRequest(`the certificate request can't be read: ${errorMessage(error)}`);
  }
}

function readChain(pem: string): ParsedCertificate[] {
  if (pem !== "" && !pem.includes("-----BEGIN ")) throw badRequest("could not decode PEM block in certificate chain");
  const blocks = parsePem(pem).filter((block) => block.label === "CERTIFICATE");
  if (blocks.length === 0) throw badRequest("provided certificate chain did not contain any valid PEM certificate");
  try {
    return blocks.map((block) => parseCertificate(block.der));
  } catch (error) {
    throw badRequest(`failed to parse a certificate of the chain: ${errorMessage(error)}`);
  }
}

const ALGORITHMS: Readonly<Record<string, string>> = { rsa: "RSA", ec: "ECDSA", ed25519: "Ed25519" };
const KINDS: Readonly<Record<string, string>> = { rsa: "rsa", ec: "ecdsa", ed25519: "ed25519" };

function checkLeaf(leaf: ParsedCertificate, key: TransitKey, version: KeyVersion | undefined): void {
  if (isCa(leaf)) throw badRequest("failed to persist certificate chain: certificate in the first position is not a leaf certificate");
  const fail = (text: string) => badRequest(`failed to persist certificate chain: ${text}`);
  if (!version) throw fail("could not validate key match between leaf certificate key and key version in transit: no such key version");
  let publicKey: AnyKey;
  try {
    publicKey = leaf.publicKey;
  } catch {
    throw fail("the public key of the leaf certificate can't be read");
  }
  const algorithm = publicKey.asymmetricKeyType ?? "";
  if (KINDS[algorithm] !== key.type.kind) throw fail(`could not validate key match between leaf certificate key and key version in transit: provided leaf certificate public key algorithm '${ALGORITHMS[algorithm] ?? algorithm}' does not match the transit key type '${key.type.name}'`);
  if (!publicKeyDer(publicKey).equals(publicKeyDer(version.publicKey))) throw internalError("failed to persist certificate chain: leaf certificate public key does not match the key version selected");
}

/** Certificate requests for a key, and the certificates that come back. */
export function certificatePaths(keys: Keyring): PathSpec[] {
  const usable = (name: string, key: TransitKey | undefined, quoted: boolean): TransitKey => {
    if (!key) throw badRequest(`key with provided name '${name}' not found`);
    if (!canSign(key.type)) throw badRequest(`key type ${quoted ? `'${key.type.name}'` : key.type.name} does not support signing`);
    return key;
  };
  const versionOf = async (key: TransitKey, data: FieldData): Promise<KeyVersion | undefined> => {
    const wanted = data.has("version") ? data.number("version") : key.record.latest;
    return wanted >= key.record.min_decryption && wanted <= key.record.latest ? key.version(wanted) : undefined;
  };

  const request = async (_request: Request, data: FieldData): Promise<Response> => {
    const name = data.string("name");
    const key = usable(name, await keys.find(name), true);
    if (key.record.derived) throw badRequest("operation not supported on keys with derivation enabled");
    const spec = data.string("csr") === "" ? { subject: encodeName([]), extensions: [] } : template(data.string("csr"));
    const version = await versionOf(key, data);
    if (!version) throw badRequest("could not create the csr: no such key version");
    if (!version.hasPrivate) throw badRequest("could not create the csr: private key not imported for key version selected");
    return { data: { csr: `${requestPem(createRequest(spec, version.privateKey))}\n`, name, type: key.type.name } };
  };

  const setCertificate = async (_request: Request, data: FieldData): Promise<Response> => {
    const name = data.string("name");
    const chain = await keys.change(name, async (current, save) => {
      const key = usable(name, current, false);
      const certificates = readChain(data.string("certificate_chain"));
      const version = await versionOf(key, data);
      checkLeaf(certificates[0]!, key, version);
      const stored = certificates.map((certificate) => certificate.der.toString("base64"));
      await save(key.record, new Map([[version!.number, { ...version!.stored, chain: stored }]]));
      return { text: certificates.map((certificate) => `${toPem("CERTIFICATE", certificate.der)}\n`).join(""), type: key.type.name };
    });
    return { data: { "certificate-chain": chain.text, name, type: chain.type } };
  };

  return [
    {
      pattern: `keys/${named("name")}/csr`, summary: "Makes a certificate request signed by a key.",
      fields: { ...FIELDS, csr: { type: "string", description: "A request in PEM form whose name and extensions are taken over." } }, operations: { update: request },
    },
    {
      pattern: `keys/${named("name")}/set-certificate`, summary: "Keeps the certificates of a key next to it.",
      fields: { ...FIELDS, certificate_chain: { type: "string", description: "Certificates in PEM form, from the one of this key up." } }, operations: { update: setCertificate },
    },
  ];
}
