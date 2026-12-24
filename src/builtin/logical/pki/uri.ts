/** Addresses as names in certificates: which ones are good, and the one form they get there. */

import { isIPv6 } from "node:net";
import { quote } from "../../../util/quote.ts";

const ALNUM = /^[A-Za-z0-9]$/;
/** What each part may hold as it is, next to letters, digits and "-_.~". */
const PLAIN = { path: "$&+,/:;=@", fragment: "$&+,/:;=?@!()*", login: "$&+,;=", host: "!$&'()*+,;=:[]<>\"" } as const;
type Part = keyof typeof PLAIN;

const isPlain = (char: string, part: Part): boolean => ALNUM.test(char) || "-_.~".includes(char) || PLAIN[part].includes(char);

/** One character per byte, so that texts of any kind can be taken apart. */
const bytes = (text: string): string => Buffer.from(text).toString("latin1");
const hex = (char: string): string => `%${char.charCodeAt(0).toString(16).toUpperCase().padStart(2, "0")}`;
const escape = (text: string, part: Part): string => text.replace(/[^]/g, (char) => (isPlain(char, part) ? char : hex(char)));

function unescape(text: string): string {
  const bad = /%(?![\da-fA-F]{2}).{0,2}/s.exec(text);
  if (bad) throw new Error(`invalid URL escape "${bad[0]}"`);
  return text.replace(/%(..)/g, (_all, digits: string) => String.fromCharCode(parseInt(digits, 16)));
}

/** The part as it was sent when that is a proper form of it, and a new one otherwise. */
function kept(text: string, part: "path" | "fragment"): string {
  const meant = unescape(text);
  return [...text].every((char) => "!'()*[]%".includes(char) || isPlain(char, part)) || text === "*" ? text : escape(meant, part);
}

function readHost(text: string): string {
  const zone = text.startsWith("[") ? text.indexOf("%25") : -1;
  const end = text.startsWith("[") ? text.lastIndexOf("]") + 1 : text.includes(":") ? text.lastIndexOf(":") : text.length;
  if (text.startsWith("[") ? !isIPv6(text.slice(1, zone < 0 ? end - 1 : zone)) : /[[\]]|:.*:/.test(text)) throw new Error("invalid host");
  if (!/^(?::\d*)?$/.test(text.slice(end))) throw new Error(`invalid port "${text.slice(end)}" after host`);
  const name = zone < 0 ? text : text.slice(0, zone);
  // Outside of a zone, only characters beyond ASCII may be written with their numbers.
  const wrong = /%(?![89a-fA-F][\da-fA-F]).{0,2}/s.exec(name);
  if (wrong) throw new Error(`invalid URL escape "${wrong[0]}"`);
  const bad = [...name.replaceAll(/%../g, "")].find((char) => char < "\x80" && !isPlain(char, "host"));
  if (bad !== undefined) throw new Error(`invalid character "${bad}" in host name`);
  const inZone = zone < 0 ? null : /%(?!25)(?=[89a-fA-F]).{2}/.exec(text.slice(zone));
  if (inZone) throw new Error(`invalid URL escape "${inZone[0]}"`);
  return zone < 0 ? unescape(text) : `${unescape(name)}%${unescape(text.slice(zone + 3))}`;
}

function readLogin(text: string): string {
  if ([...text].some((char) => !ALNUM.test(char) && !"-._:~!$&'()*+,;=%@".includes(char))) throw new Error("net/url: invalid userinfo");
  const colon = text.indexOf(":");
  const [user, password] = colon < 0 ? [text] : [text.slice(0, colon), text.slice(colon + 1)];
  return `${escape(unescape(user), "login")}${password === undefined ? "" : `:${escape(unescape(password), "login")}`}@`;
}

interface Address { readonly host: string; readonly text: string }

function readAddress(given: string): Address {
  const all = bytes(given);
  if (/[\x00-\x1f\x7f]/.test(all)) throw new Error("net/url: invalid control character in URL");
  const [, body, fragment] = /^([^#]*)(?:#([^]*))?$/.exec(all)!;
  const end = fragment ? `#${kept(fragment, "fragment")}` : "";
  if (body === "*") return { host: "", text: `*${end}` };
  if (body!.startsWith(":")) throw new Error("missing protocol scheme");
  const scheme = /^([A-Za-z][A-Za-z0-9+.-]*):/.exec(body!)?.[1]?.toLowerCase();
  const [, rest, query = ""] = /^([^?]*)(\?[^]*)?$/.exec(scheme === undefined ? body! : body!.slice(scheme.length + 1))!;
  const before = scheme === undefined ? "" : `${scheme}:`;
  if (!rest!.startsWith("/")) {
    if (scheme !== undefined) return { host: "", text: `${before}${rest}${query}${end}` };
    if (rest!.split("/")[0]!.includes(":")) throw new Error("first path segment in URL cannot contain colon");
  }
  const named = rest!.startsWith("//") && (scheme !== undefined || !rest!.startsWith("///")) ? /^\/\/([^/]*)([^]*)$/.exec(rest!)! : undefined;
  if (!named) return { host: "", text: `${before}${kept(rest!, "path")}${query}${end}` };
  const [, authority = "", path = ""] = named;
  const at = authority.lastIndexOf("@");
  const host = readHost(authority.slice(at + 1));
  const login = at < 0 ? "" : readLogin(authority.slice(0, at));
  return { host, text: `${before}${host + path + login === "" ? "" : "//"}${login}${escape(host, "host")}${kept(path, "path")}${query}${end}` };
}

/** The form an address gets in a certificate, or undefined when it is none. */
export function readUri(text: string): string | undefined {
  try {
    return Buffer.from(readAddress(text).text, "latin1").toString();
  } catch {
    return undefined;
  }
}

/** Whether a text is a domain or an address of a machine, as far as those who check certificates care. */
export const isDomain = (text: string): boolean => text.split(".").every((label) => /^[!-~]+$/.test(label));

/** Why nobody could read an address in its final form out of a certificate. */
export function uriParseProblem(uri: string): string | undefined {
  const refuse = (why: string): string => `cannot parse URI ${quote(uri)}: ${why}`;
  try {
    const { host } = readAddress(uri);
    return host === "" || isDomain(host) ? undefined : refuse("invalid domain");
  } catch (error) {
    return refuse(`parse ${quote(uri)}: ${(error as Error).message}`);
  }
}
