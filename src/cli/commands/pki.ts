import type { ParsedCertificate } from "../../crypto/x509.ts";
import { commandFlags, entries, FORMAT_FLAG, outputFlags, type Command, type CommandGroup, type Context } from "../command.ts";
import { Fail, reason } from "../fail.ts";
import { flag } from "../flags.ts";
import type { CliClient, Fields, Secret } from "../http.ts";
import { readPairs } from "../input.ts";
import { printSecret, printStructured } from "../output.ts";
import { headed } from "../table.ts";
import { durationText, sortedKeys, toText } from "../values.ts";

const trimmed = (path: string): string => path.replace(/^\/+|\/+$/g, "");

/** An issuer with its certificate. A path that holds none is an error. */
async function readIssuer(client: CliClient, path: string): Promise<Fields> {
  const secret = await client.read(path);
  if (!secret?.data?.["certificate"]) throw new Error("nil response received, certificate field unavailable");
  return secret.data;
}

const CREATE_FLAGS = commandFlags(flag("issuer_name", "string", "Name for the new issuer."), flag("type", "string", "\"internal\" makes a new key on the server, \"existing\" uses one that is there, \"kms\" one in another system.", { initial: "internal" }));

/** Lets one mount make a key and a request, another one sign it, and puts the result back into the first. */
async function createIntermediate(context: Context, client: CliClient, parent: string, childMount: string, data: Fields): Promise<void> {
  if (!/^.+\/issuer\/[^/]+$/.test(parent)) throw new Fail(`Parent Issuer ${parent} is Not a PKI Issuer Path of the format /mount/issuer/issuer-ref`, 1);
  const name = context.flags.string("issuer_name");
  const above = await context.attempt(`Unable to access parent issuer ${parent}`, readIssuer(client, parent), 1);
  const request = await client.json("PUT", `${childMount}/intermediate/generate/${context.flags.string("type")}`, { json: data }).catch((error: unknown) => {
    const missing = /no handler for route/.test(reason(error));
    throw new Fail(missing ? `Given Intermediate Mount ${childMount} Does Not Exist: ${reason(error)}` : `Failled to Generate Intermediate CSR on ${childMount}: ${reason(error)}`, 1);
  });
  const csr = toText(request?.data?.["csr"] ?? "");
  const keyId = toText(request?.data?.["key_id"] ?? "");
  const undo = keyId === "" ? "" : `\n\nThe mount ${childMount} keeps the new key ${keyId}. Remove it with:\n\n    $ ${context.program} delete ${childMount}/key/${keyId}`;
  const signed = await client.json("PUT", `${parent}/sign-intermediate`, { json: { ...data, csr } }).catch((error: unknown) => {
    throw new Fail(`Error signing the request of ${childMount}: ${reason(error)}\n\nTo go on by hand, save this request as request.csr, have it signed, and import the result at ${childMount}/issuers/import/cert:\n\n${csr}\n\n    $ ${context.program} write ${parent}/sign-intermediate csr=@request.csr ...${undo}`, 1);
  });
  const certificate = toText(signed?.data?.["certificate"] ?? "");
  const saved = async (error: unknown): Promise<never> => {
    throw new Fail(`Error importing the certificate into ${childMount}: ${reason(error)}\n\nTo go on by hand, save it as chain.pem:\n\n${certificate}\n\n    $ ${context.program} write ${childMount}/issuers/import/cert pem_bundle=@chain.pem${undo}`, 1);
  };
  const id = await importCertificate(client, childMount, certificate).catch(saved);
  if (name !== "") await client.json("PATCH", `${childMount}/issuer/${id}`, { json: { issuer_name: name } }).catch(saved);
  const aboveId = await importCertificate(client, childMount, toText(above["certificate"])).catch(saved);
  const aboveName = toText(above["issuer_name"] ?? "");
  if (aboveName !== "" && aboveId !== "") await client.json("PATCH", `${childMount}/issuer/${aboveId}`, { json: { issuer_name: aboveName } }).catch((error: unknown) => context.warn(`The issuer above could not be named ${aboveName} in ${childMount}: ${reason(error)}`));
  const chain = ((signed?.data?.["ca_chain"] ?? []) as unknown[]).map((pem) => toText(pem).trim());
  if (chain.length > 2) await importCertificate(client, childMount, chain.join("\n")).catch(saved);
  const created = await context.attempt(`Unable to read the new issuer ${childMount}/issuer/${id}`, client.read(`${childMount}/issuer/${id}`), 1);
  if (created) await printSecret(context, created);
}

/** Imports a certificate and returns the id of its issuer. */
async function importCertificate(client: CliClient, mount: string, pem: string): Promise<string> {
  const answer = await client.json("PUT", `${mount}/issuers/import/cert`, { json: { pem_bundle: pem.trim() } });
  const data = answer?.data ?? {};
  const [id] = [...((data["imported_issuers"] ?? []) as string[]), ...((data["existing_issuers"] ?? []) as string[]), ...Object.keys((data["mapping"] ?? {}) as Fields)];
  return id ?? "";
}

const issue: Command = {
  synopsis: "Make a certificate authority below another one", usage: "[options] PARENT CHILD_MOUNT [K=V...]",
  about: "Makes a certificate authority in one mount that is signed by an issuer in another mount. The options are the ones of\n\"intermediate/generate\" and \"sign-intermediate\". At least one is needed.\n\n    $ {vault} pki issue -issuer_name=example pki_root/issuer/default pki_int/ common_name=example.com",
  flags: [outputFlags(FORMAT_FLAG), CREATE_FLAGS],
  async run(context) {
    if (context.args.length < 3) throw new Fail("Not enough arguments expected parent issuer and child-mount location and some key_value argument", 1);
    const [parent = "", mount = "", ...rest] = context.args;
    const data = (await readPairs(rest, context.io)) ?? {};
    await createIntermediate(context, await context.client(), trimmed(parent), trimmed(mount), data);
  },
};

/** The options that would make a certificate like this one. */
async function describeCertificate(certificate: ParsedCertificate): Promise<Fields> {
  const { altNames, findExtension, namePart, OID, signatureName } = await import("../../crypto/x509.ts");
  const { children, parseDer, readInteger, TAG } = await import("../../crypto/asn1.ts");
  const parts = (id: string): string[] | null => {
    const values = certificate.subject.filter(([oid]) => oid === id).map(([, value]) => value);
    return values.length > 0 ? values : null;
  };
  const names = altNames(certificate);
  const texts = (kinds: readonly string[]): string => names.filter((name) => kinds.includes(name.type)).map((name) => String((name as { value: unknown }).value)).join(",");
  const common = namePart(certificate.subject, OID.commonName);
  const hosts = texts(["dns", "email"]);
  const basic = findExtension(certificate, OID.basicConstraints);
  const length = basic ? children(parseDer(basic.value)).find((node) => node.tag === TAG.integer) : undefined;
  const constraints = findExtension(certificate, OID.nameConstraints);
  const permitted = constraints ? children(parseDer(constraints.value)).filter((node) => node.tag === 0xa0).flatMap((node) => children(node).flatMap((tree) => children(tree).filter((name) => name.tag === 0x82).map((name) => name.content.toString("latin1")))) : [];
  const type = certificate.publicKey.asymmetricKeyType;
  const details = certificate.publicKey.asymmetricKeyDetails;
  const curves: Record<string, number> = { secp224r1: 224, prime256v1: 256, secp384r1: 384, secp521r1: 521 };
  return {
    alt_names: hosts, common_name: common, country: parts(OID.country), locality: parts(OID.locality), organization: parts(OID.organization), ou: parts(OID.organizationalUnit), postal_code: parts(OID.postalCode), province: parts(OID.province),
    street_address: parts(OID.streetAddress), exclude_cn_from_sans: common !== "" && !hosts.split(",").includes(common), ip_sans: texts(["ip"]),
    key_bits: type === "rsa" ? details?.modulusLength ?? 0 : type === "ec" ? curves[details?.namedCurve ?? ""] ?? 0 : 0, key_type: type === "rsa-pss" ? "rsa" : type, max_path_length: length ? Number(readInteger(length)) : -1,
    permitted_dns_domains: permitted.join(","), serial_number: namePart(certificate.subject, OID.serialNumber), signature_bits: Number(/SHA-?(\d+)/i.exec(signatureName(certificate.signatureAlgorithm))?.[1] ?? 0), ttl: durationText(BigInt(certificate.notAfter.getTime() - certificate.notBefore.getTime()) * 1_000_000n), uri_sans: texts(["uri"]),
    use_pss: /PSS/.test(signatureName(certificate.signatureAlgorithm)),
  };
}

async function parsePemCertificate(pem: unknown): Promise<ParsedCertificate> {
  const { parsePem } = await import("../../crypto/asn1.ts");
  const { parseCertificate } = await import("../../crypto/x509.ts");
  const [block] = parsePem(toText(pem));
  if (!block) throw new Error("no certificate found");
  return parseCertificate(block.der);
}

const reissue: Command = {
  synopsis: "Make a certificate authority like an existing one", usage: "[options] PARENT TEMPLATE CHILD_MOUNT [K=V...]",
  about: "Works like \"{vault} pki issue\" and takes the options from an issuer that exists. Options that are given win.\n\n    $ {vault} pki reissue pki_root/issuer/default pki_int/issuer/old pki_int/ ttl=8760h", flags: [outputFlags(FORMAT_FLAG), CREATE_FLAGS],
  async run(context) {
    if (context.args.length < 3) throw new Fail("Not enough arguments: expected parent issuer and child-mount location and some key_value argument", 1);
    const [parent = "", template = "", mount = "", ...rest] = context.args;
    const data = (await readPairs(rest, context.io)) ?? {};
    const client = await context.client();
    const model = await context.attempt(`Error fetching template certificate ${trimmed(template)} `, readIssuer(client, trimmed(template)), 1);
    const like = await context.attempt(`Error parsing template certificate ${trimmed(template)}`, parsePemCertificate(model["certificate"]).then(describeCertificate), 1);
    await createIntermediate(context, client, trimmed(parent), trimmed(mount), { ...like, ...data });
  },
};

interface Match {
  readonly signature_match: boolean;
  readonly path_match: boolean;
  readonly key_id_match: boolean;
  readonly subject_match: boolean;
  readonly trust_match: boolean;
}

/** Whether a chain of signatures leads from the certificate to the trusted one. */
function isTrusted(certificate: ParsedCertificate, trusted: ParsedCertificate, chain: readonly ParsedCertificate[], isSignedBy: (a: ParsedCertificate, b: ParsedCertificate) => boolean): boolean {
  const open = [certificate];
  const seen = new Set([certificate.der.toString("base64")]);
  for (let next = open.pop(); next; next = open.pop()) {
    if (next.der.equals(trusted.der) || isSignedBy(next, trusted)) return true;
    for (const other of chain) {
      const id = other.der.toString("base64");
      if (seen.has(id) || !isSignedBy(next, other)) continue;
      seen.add(id);
      open.push(other);
    }
  }
  return false;
}

async function compare(issuer: Fields, issued: Fields): Promise<Match> {
  const { authorityKeyId, isSignedBy, subjectKeyId } = await import("../../crypto/x509.ts");
  const above = await parsePemCertificate(issuer["certificate"]);
  const below = await parsePemCertificate(issued["certificate"]);
  const chain = await Promise.all(((issued["ca_chain"] ?? []) as unknown[]).map(parsePemCertificate));
  const [subjectId, authorityId] = [subjectKeyId(above), authorityKeyId(below)];
  return {
    key_id_match: subjectId !== undefined && authorityId !== undefined && subjectId.equals(authorityId), path_match: chain.some((certificate) => certificate.der.equals(above.der)), signature_match: isSignedBy(below, above),
    subject_match: above.subjectDer.equals(below.issuerDer), trust_match: isTrusted(below, above, chain, isSignedBy),
  };
}

const verifySign: Command = {
  synopsis: "Check whether one issuer has signed another", usage: "[options] POSSIBLE_ISSUER POSSIBLE_ISSUED",
  about: "Compares two certificates and tells:\n\n  signature_match  the key of the first one has signed the second one\n  path_match       the first one is in the chain of the second one\n  key_id_match     the key ids fit\n  subject_match    the names fit\n  trust_match      whoever trusts the first one can trust the second one\n\n    $ {vault} pki verify-sign pki_root/issuer/root pki_int/issuer/example",
  flags: [outputFlags(FORMAT_FLAG)],
  async run(context) {
    const { args } = context;
    if (args.length < 2) throw new Fail(args.length === 0 ? "Not enough arguments (expected potential issuer and issued, got nothing)" : "Not enough arguments (expected both potential issuer and issued, got only one)", 1);
    if (args.length > 2) throw new Fail(`Too many arguments (expected only potential issuer and issued, got ${args.length} arguments)`, 1);
    const [issuer, issued] = [trimmed(args[0]!), trimmed(args[1]!)];
    const client = await context.client();
    const above = await context.attempt(`Failed to read issuer: ${issuer}`, readIssuer(client, issuer), 1);
    const below = await context.attempt(`Failed to run verification: error: unable to fetch issuer ${issued}`, readIssuer(client, issued), 1);
    const match = await context.attempt("Failed to run verification", compare(above, below), 1);
    if (context.format !== "table") return printAll(context, match);
    context.print(`issuer:${issuer}\nissued:${issued}\n\n${headed(["field", "value"], Object.entries(match).map(([name, value]) => [name, String(value)]))}\n\n`);
  },
};

/** These commands end yaml with an empty line. */
async function printAll(context: Context, value: unknown): Promise<void> {
  await printStructured(context, value);
  if (context.format === "yaml") context.print("");
}

async function listIssuers(client: CliClient, mount: string, useNames: boolean): Promise<string[]> {
  let secret: Secret | undefined;
  try {
    secret = await client.list(`${mount}/issuers`);
  } catch {
    return [];
  }
  const ids = ((secret?.data?.["keys"] ?? []) as unknown[]).map(toText);
  if (!useNames) return ids.map((id) => `${mount}/issuer/${id}`);
  const names: string[] = [];
  for (const id of ids) {
    const name = toText((await client.read(`${mount}/issuer/${id}`))?.data?.["issuer_name"] ?? "");
    names.push(`${mount}/issuer/${name || id}`);
  }
  return names;
}

const listIntermediates: Command = {
  synopsis: "Find the authorities that an issuer has signed", usage: "[options] PARENT [CHILD...]",
  about: "Compares an issuer with others and tells which ones it has signed. Without CHILD all issuers are looked at that the token\ncan reach. A CHILD is an issuer or a whole mount.\n\n    $ {vault} pki list-intermediates pki_root/issuer/root\n\nThe flags say what has to fit.",
  flags: [outputFlags(FORMAT_FLAG), commandFlags(
    flag("direct_sign", "bool", "The key of PARENT has signed the certificate.", { initial: "true" }), flag("indirect_sign", "bool", "Whoever trusts PARENT can trust the certificate.", { initial: "true" }), flag("key_id_match", "bool", "The key ids fit.", { initial: "true" }),
    flag("path_match", "bool", "PARENT is in the chain of the certificate."), flag("subject_match", "bool", "The names fit.", { initial: "true" }), flag("use_names", "bool", "Show names instead of ids."),
  )],
  async run(context) {
    const [parent, ...children] = context.args.map(trimmed);
    if (parent === undefined) throw new Fail("Not enough arguments (expected potential parent, got nothing)", 1);
    const { flags } = context;
    const client = await context.client();
    const mounts: string[] = [];
    const paths: string[] = [];
    if (children.length === 0) {
      const all = await context.attempt("Failed to Read List of Mounts With Potential Issuers", client.json("GET", "sys/mounts"), 1);
      for (const [path, mount] of Object.entries((all?.data ?? {}) as Record<string, Fields>)) if (mount["type"] === "pki") mounts.push(trimmed(path));
    }
    for (const child of children) (child.includes("/issuer/") ? paths : mounts).push(child);
    for (const mount of mounts.sort()) paths.push(...(await context.attempt(`Failed to read the issuers of ${mount}`, listIssuers(client, mount, flags.bool("use_names")), 1)));
    const above = await context.attempt(`Failed to read parent issuer on path ${parent}`, readIssuer(client, parent), 1);
    const wanted: (keyof Match)[] = ([["direct_sign", "signature_match"], ["indirect_sign", "trust_match"], ["key_id_match", "key_id_match"], ["path_match", "path_match"], ["subject_match", "subject_match"]] as const).filter(([name]) => flags.bool(name)).map(([, field]) => field);
    const found: Record<string, boolean> = {};
    for (const path of new Set(paths)) {
      const below = await context.attempt(`Failed to run verification on path ${path}: error: unable to fetch issuer ${path}`, readIssuer(client, path), 1);
      const match = await context.attempt(`Failed to run verification on path ${path}`, compare(above, below), 1);
      found[path] = wanted.every((field) => match[field]);
    }
    if (context.format !== "table") return printAll(context, found);
    context.print(`${headed(["intermediate", "match?"], sortedKeys(found).map((path) => [path, String(found[path])]))}\n\n`);
  },
};

export const pki: CommandGroup = {
  synopsis: "Work with certificate authorities", about: "Commands for the pki engine.\n\nCheck a mount:\n\n    $ {vault} pki health-check pki/\n\nMake an authority below another one:\n\n    $ {vault} pki issue pki_root/issuer/default pki_int/ common_name=example.com",
  commands: {
    "health-check": { synopsis: "Check a mount for problems", load: async () => (await import("./pki-health.ts")).healthCheck }, ...entries({ issue, "list-intermediates": listIntermediates, reissue, "verify-sign": verifySign }),
  },
};
