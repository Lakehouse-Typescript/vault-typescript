import { isIP } from "node:net";
import { children, parseDer, type Asn1Node } from "../../../crypto/asn1.ts";
import { OID, altNames, encodeIp, findExtension, type GeneralName, type ParsedCertificate } from "../../../crypto/x509.ts";
import { quote } from "../../../util/quote.ts";

/** Limits an authority puts on the names of certificates below it, RFC 5280 section 4.2.1.10. */

type Kind = "dns" | "email" | "uri" | "ip";
interface Limit { readonly kind: Kind; readonly value: Buffer }

const KINDS: Readonly<Record<number, Kind>> = { 1: "email", 2: "dns", 6: "uri", 7: "ip" };
const TITLES: Readonly<Record<Kind, string>> = { dns: "DNS name", email: "email address", uri: "URI", ip: "IP address" };
const FORBIDDEN = "x509: a root or intermediate certificate is not authorized to sign for this name:";

/** Why the names of certificates below an authority are not allowed. */
export function nameProblem(authority: ParsedCertificate, below: readonly ParsedCertificate[]): string | undefined {
  const found = findExtension(authority, OID.nameConstraints);
  if (!found) return undefined;
  const parts = children(parseDer(found.value));
  const permitted = readLimits(parts.find((part) => part.tag === 0xa0));
  const excluded = readLimits(parts.find((part) => part.tag === 0xa1));
  // Limits for other kinds of names, such as whole subjects, are not checked here. Nobody may think they were.
  if (!permitted || !excluded) return "x509: unhandled critical extension";
  for (const certificate of below) {
    for (const name of altNames(certificate)) {
      if (!isLimited(name)) continue;
      const title = `${FORBIDDEN} ${TITLES[name.type]} ${quote(name.value)}`;
      const same = (limit: Limit): boolean => limit.kind === name.type;
      const hit = excluded.filter(same).find((limit) => matches(name, limit.value, true));
      if (hit) return `${title} is excluded by constraint ${quote(hit.kind === "ip" ? hit.value.toString("hex") : hit.value.toString("latin1"))}`;
      const allowed = permitted.filter(same);
      if (allowed.length > 0 && !allowed.some((limit) => matches(name, limit.value, false))) return `${title} is not permitted by any constraint`;
    }
  }
  return undefined;
}

type LimitedName = Extract<GeneralName, { readonly value: string }> & { readonly type: Kind };

function isLimited(name: GeneralName): name is LimitedName {
  return name.type === "dns" || name.type === "email" || name.type === "uri" || name.type === "ip";
}

function readLimits(list: Asn1Node | undefined): Limit[] | undefined {
  const out: Limit[] = [];
  for (const tree of list ? children(list) : []) {
    const base = children(tree)[0];
    const kind = base && KINDS[base.tag & 0x1f];
    if (!kind) return undefined;
    out.push({ kind, value: base.content });
  }
  return out;
}

function matches(name: LimitedName, limit: Buffer, excluding: boolean): boolean {
  if (name.type === "ip") return inNetwork(encodeIp(name.value), limit);
  const text = limit.toString("latin1").toLowerCase();
  if (name.type === "dns") return hostMatches(name.value.toLowerCase(), text, true) || (excluding && name.value.startsWith("*.") && text.endsWith(name.value.slice(1).toLowerCase()));
  if (name.type === "uri") {
    const host = hostOf(name.value);
    // Without a host name there is nothing to compare, which must not open a way around the limit.
    return host === undefined ? excluding : hostMatches(host, text, false);
  }
  const at = name.value.lastIndexOf("@");
  if (!text.includes("@")) return hostMatches(name.value.slice(at + 1).toLowerCase(), text, false);
  return name.value.slice(0, at) === limit.toString("latin1").slice(0, text.lastIndexOf("@")) && name.value.slice(at + 1).toLowerCase() === text.slice(text.lastIndexOf("@") + 1);
}

/** ".example.com" stands for the names below. For DNS names "example.com" does too, next to itself. */
function hostMatches(host: string, limit: string, below: boolean): boolean {
  if (limit === "") return true;
  if (limit.startsWith(".")) return host.endsWith(limit) && host.length > limit.length;
  return host === limit || (below && host.endsWith(`.${limit}`));
}

function hostOf(uri: string): string | undefined {
  try {
    const host = new URL(uri).hostname.toLowerCase();
    return host === "" || host.startsWith("[") || isIP(host) !== 0 ? undefined : host;
  } catch {
    return undefined;
  }
}

function inNetwork(address: Buffer, limit: Buffer): boolean {
  const size = limit.length / 2;
  return address.length === size && address.every((byte, i) => (byte & limit[size + i]!) === (limit[i]! & limit[size + i]!));
}
