// Turns certificates, requests, lists and keys into short text without their random parts, so that two servers can be compared.
import { createPrivateKey } from "node:crypto";
import { TAG, children, inside, parseDer, readInteger, readNode, readOid, readTime, type Asn1Node } from "../../src/crypto/asn1.ts";
import { MlDsaKey } from "../../src/crypto/ml-dsa.ts";
import { OID, authorityKeyId, decodeExtensions, decodeGeneralNames, decodeName, keyId, parseCertificate, readPublicKey, type AnyKey, type Extension, type GeneralName, type NamePart } from "../../src/crypto/x509.ts";

const NAMES = Object.fromEntries(Object.entries(OID).map(([name, id]) => [id, name]));
const SHOWN: [RegExp, string][] = [[/\b[\da-f]{8}-[\da-f]{4}-[\da-f]{4}-[\da-f]{4}-[\da-f]{12}\b/g, "<uuid>"], [/https?:\/\/127\.0\.0\.1:\d+/g, "<server>"]];
const clean = (text: string): string => SHOWN.reduce((out, [from, to]) => out.replace(from, to), text);

const nameText = (name: readonly NamePart[]): string => name.map(([type, value]) => `${NAMES[type] ?? type}=${value}`).join(", ");
/** The kinds of string matter to picky clients. */
const nameKinds = (node: Asn1Node): string => children(node).map((group) => children(group).map((pair) => children(pair)[1]!.tag.toString(16)).join("+")).join(",");

function keyText(key: AnyKey): string {
  const details = key.asymmetricKeyDetails;
  return `${key.asymmetricKeyType} ${details?.modulusLength ?? details?.namedCurve ?? ""}`.trim();
}

function publicText(der: Uint8Array): string {
  try {
    return keyText(readPublicKey(Buffer.from(der)));
  } catch {
    return `key ${readOid(children(children(parseDer(der))[0]!)[0]!)}`;
  }
}

function algorithm(node: Asn1Node): string {
  const [id, ...params] = children(node);
  return `${readOid(id!)}${params.map((p) => ` ${p.raw.toString("hex")}`).join("")}`;
}

/** The other server writes other names in random order. */
function sortedOthers(names: GeneralName[]): GeneralName[] {
  const others = names.filter((name) => name.type === "other").map((name) => JSON.stringify(name)).sort();
  return names.map((name) => (name.type === "other" ? JSON.parse(others.shift()!) as GeneralName : name));
}

function extensionText(e: Extension, publicKey?: AnyKey): string {
  let value = e.value.toString("hex");
  if (e.oid === OID.subjectKeyId && publicKey) value = parseDer(e.value).content.equals(keyId(publicKey)) ? "sha1 of the key" : `${parseDer(e.value).content.length} other bytes`;
  else if (e.oid === OID.subjectKeyId) value = `${parseDer(e.value).content.length} bytes`;
  else if (e.oid === OID.authorityKeyId) value = `${authorityKeyId({ extensions: [e] })?.length} bytes of ${parseDer(e.value).content.length}`;
  else if (e.oid === OID.subjectAltName) value = clean(JSON.stringify(sortedOthers(decodeGeneralNames(children(parseDer(e.value))))));
  else if (e.oid === OID.authorityInfoAccess) value = clean(JSON.stringify(children(parseDer(e.value)).map((x) => [NAMES[readOid(children(x)[0]!)], decodeGeneralNames([children(x)[1]!])])));
  else if (e.oid === OID.crlDistributionPoints || e.oid === "2.5.29.46") value = clean(JSON.stringify(children(parseDer(e.value)).map((x) => decodeGeneralNames(children(children(children(x)[0]!)[0]!)))));
  return `${NAMES[e.oid] ?? e.oid}${e.critical ? " critical" : ""}: ${value}`;
}

/** Whole minutes. Times that are cut to seconds may be off by one second. */
const minutes = (ms: number): number => Math.floor((ms + 10_000) / 60_000);

function certificateText(der: Uint8Array): unknown {
  const c = parseCertificate(der);
  const body = children(children(parseDer(der))[0]!);
  let key: AnyKey | undefined;
  try {
    key = c.publicKey;
  } catch { /* A kind of key this Node version doesn't know. */ }
  return {
    certificate: `v${c.version}`, serial: `${Math.max(c.serial.length, c.serial.length > 17 ? 20 : 0)} bytes`, subject: `${nameText(c.subject)} [${nameKinds(body[5]!)}]`, issuer: `${nameText(c.issuer)}`, minutes: minutes(c.notAfter.getTime() - c.notBefore.getTime()),
    starts: Math.round((c.notBefore.getTime() - Date.now()) / 20_000), timeKinds: children(body[4]!).map((t) => t.tag.toString(16)).join(","), key: publicText(c.publicKeyDer), signature: algorithm(c.signatureAlgorithm),
    extensions: c.extensions.map((e) => extensionText(e, key)),
  };
}

function listText(der: Uint8Array): unknown {
  const [body, signature] = inside(parseDer(der), TAG.sequence);
  const parts = inside(body, TAG.sequence);
  let at = 0;
  const version = parts[0]!.tag === TAG.integer ? Number(readInteger(parts[at++]!)) + 1 : 1;
  at++;
  const issuer = decodeName(parts[at++]!);
  const from = readTime(parts[at++]!);
  const next = parts[at]?.tag === TAG.utcTime || parts[at]?.tag === TAG.generalizedTime ? readTime(parts[at++]!) : undefined;
  const entries = parts[at]?.tag === TAG.sequence ? children(parts[at++]!) : undefined;
  const extensions = parts[at]?.tag === 0xa0 ? decodeExtensions(children(parts[at]!)[0]!) : [];
  return {
    crl: `v${version}`, issuer: nameText(issuer), age: Math.round((Date.now() - from.getTime()) / 100_000), minutes: next ? minutes(next.getTime() - from.getTime()) : "none", signature: algorithm(signature!),
    // Entries stand in the order of their random serial numbers. The numbers of lists rise in other steps on each server.
    entries: entries ? entries.map((entry) => children(entry).slice(2).flatMap((x) => decodeExtensions(x).map((e) => extensionText(e))).join()).sort() : "none",
    extensions: extensions.map((e) => (e.oid === "2.5.29.20" ? "crlNumber" : e.oid === "2.5.29.27" ? `deltaCrl${e.critical ? " critical" : ""}` : extensionText(e))),
  };
}

function requestText(der: Uint8Array): unknown {
  const [body, signature] = inside(parseDer(der), TAG.sequence);
  const [version, subject, key, attributes] = inside(body, TAG.sequence);
  return {
    request: `v${Number(readInteger(version!)) + 1}`, subject: `${nameText(decodeName(subject!))} [${nameKinds(subject!)}]`, key: publicText(key!.raw), signature: algorithm(signature!),
    attributes: attributes ? children(attributes).map((a) => {
      const [id, values] = children(a);
      return readOid(id!) === OID.extensionRequest ? children(values!).flatMap((v) => decodeExtensions(v).map((e) => extensionText(e))) : `${readOid(id!)}: ${values!.content.toString("hex")}`;
    }) : "none",
  };
}

/** Every object identifier in the bytes, in order, looking into octet strings too. */
export function identifiers(data: Buffer, depth = 0): string[] {
  const out: string[] = [];
  let at = 0;
  try {
    while (at < data.length) {
      const found = readNode(data, at);
      if (!found) return out;
      at = found.end;
      if (found.node.tag === TAG.oid) out.push(readOid(found.node));
      else if (depth < 14 && ((found.node.tag & 0x20) !== 0 || found.node.tag === TAG.octetString)) out.push(...identifiers(found.node.content, depth + 1));
    }
  } catch { /* Not DER after all. */ }
  return out;
}

const READERS: [string, (der: Uint8Array) => unknown][] = [
  ["CERTIFICATE", certificateText], ["X509 CRL", listText], ["CERTIFICATE REQUEST", requestText],
  ["PRIVATE KEY", (der) => `pkcs8 ${keyText(MlDsaKey.fromPkcs8(der) ?? createPrivateKey({ key: Buffer.from(der), format: "der", type: "pkcs8" }))}`],
  ["RSA PRIVATE KEY", (der) => `pkcs1 ${keyText(createPrivateKey({ key: Buffer.from(der), format: "der", type: "pkcs1" }))}`],
  ["EC PRIVATE KEY", (der) => `sec1 ${keyText(createPrivateKey({ key: Buffer.from(der), format: "der", type: "sec1" }))}`],
  ["PUBLIC KEY", publicText],
];

export function describeDer(der: Uint8Array, label?: string): unknown {
  for (const [name, read] of READERS) {
    if (label !== undefined && label !== name) continue;
    try {
      return read(der);
    } catch { /* Try the next kind. */ }
  }
  return label ? `unreadable ${label}` : `der with ${identifiers(Buffer.from(der)).join(" ")}`;
}

/** Text with its PEM blocks taken apart, or undefined when there is nothing to describe. */
export function describe(text: string): unknown {
  if (text.includes("-----BEGIN ")) {
    const parts: unknown[] = [];
    let at = 0;
    for (const match of text.matchAll(/-----BEGIN ([^-]+)-----\n([A-Za-z0-9+/=\n]*)\n-----END \1-----/g)) {
      if (match.index > at) parts.push(text.slice(at, match.index));
      parts.push({ [match[1]!]: describeDer(Buffer.from(match[2]!, "base64"), match[1]!), lines: Math.max(...match[2]!.split("\n").map((l) => l.length)) });
      at = match.index + match[0].length;
    }
    if (at < text.length) parts.push(text.slice(at));
    return parts;
  }
  if (/^M[A-Za-z0-9+/]{80,}={0,2}$/.test(text)) return { base64: describeDer(Buffer.from(text, "base64")) };
  if (/^\/u3\+7Q[A-Za-z0-9+/]+=*$/.test(text)) return "java key store";
  if (/^(?:[\da-f]{2}[:-]){15,19}[\da-f]{2}$/.test(text)) return "<serial>";
  return undefined;
}
