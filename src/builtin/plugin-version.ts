import { badRequest } from "../util/errors.ts";
import { quote } from "../util/quote.ts";

/** A version with all its parts: "1.2" becomes "v1.2.0". With `strict`, a name behind the numbers needs its hyphen: "1.2-a", not "1.2a". */
export function fullVersion(text: string, strict = false): string {
  const refuse = (why: string): Error => badRequest(`version ${quote(text)} is not a valid semantic version: ${why}`);
  const match = /^v?(\d+(?:\.\d+)*)(-\d[\da-zA-Z~-]*(?:\.[\da-zA-Z~-]+)*|-?[a-zA-Z~-][\da-zA-Z~-]*(?:\.[\da-zA-Z~-]+)*)?(\+[\da-zA-Z~-]+(?:\.[\da-zA-Z~-]+)*)?$/.exec(text);
  if (!match || (strict && /^[^-]/.test(match[2] ?? ""))) throw refuse(`malformed version: ${text}`);
  const parts = match[1]!.split(".").map((part) => {
    if (BigInt(part) >= 2n ** 63n) throw refuse(`error parsing version: strconv.ParseInt: parsing ${quote(part)}: value out of range`);
    return String(BigInt(part));
  });
  while (parts.length < 3) parts.push("0");
  return `v${parts.join(".")}${(match[2] ?? "").replace(/^-?(?=.)/, "-")}${match[3] ?? ""}`;
}
