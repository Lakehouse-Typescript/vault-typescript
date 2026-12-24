/** Whether the names in a certificate can be written, and read again by those who check it. */
import { isIP } from "node:net";
import type { GeneralName } from "../../../crypto/x509.ts";
import { internalError } from "../../../util/errors.ts";
import { quote } from "../../../util/quote.ts";
import type { Constraints } from "./certificate.ts";
import { isDomain, uriParseProblem } from "./uri.ts";

/** A limit for names: subject to it are all names of that kind below this one. */
export interface Limit { readonly type: "dns" | "email" | "uri" | "ip"; readonly value: string; readonly der: Buffer }

const DOT_ATOM = /^(?:[\w!#$%&'*+\-/=?^`{|}~]|\\[^])+(?:\.(?:[\w!#$%&'*+\-/=?^`{|}~]|\\[^])+)*$/;
const QUOTED = /^"(?:[\x01-\x08\x0b\x0c\x0e-\x1f !#-[\]-\x7f]|\\[\x01-\x09\x0b\x0c\x0e-\x7f])*"$/;

/** A limit may start with a dot, and then stands for what is below the domain only. */
const isBelow = (domain: string): boolean => domain === "" || (domain !== "." && isDomain(domain.replace(/^\./, "")));

function limitProblem({ type, value }: Limit): string | undefined {
  switch (type) {
    case "dns": return isBelow(value) ? undefined : `failed to parse dnsName constraint ${quote(value)}`;
    case "email": {
      const at = value.lastIndexOf("@");
      const [mailbox, domain] = [value.slice(0, at), value.slice(at + 1)];
      const good = at < 0 ? isBelow(value) : (DOT_ATOM.test(mailbox) || QUOTED.test(mailbox)) && (domain === "" || isDomain(domain));
      return good ? undefined : `failed to parse rfc822Name constraint ${quote(value)}`;
    }
    case "uri":
      if (isIP(value) !== 0) return `failed to parse URI constraint ${quote(value)}: cannot be IP address`;
      return isBelow(value) ? undefined : `failed to parse URI constraint ${quote(value)}`;
    default: return undefined;
  }
}

/** Says why no one could read these names. All are written before the first one is read. */
function encodingProblem(names: readonly GeneralName[], constraints?: Constraints): string | undefined {
  const limits = [...(constraints?.permitted ?? []), ...(constraints?.excluded ?? [])];
  const texts = [...names.flatMap((name) => (name.type === "dns" || name.type === "email" || name.type === "uri" ? [name.value] : [])), ...limits.flatMap((limit) => (limit.type === "ip" ? [] : [limit.value]))];
  const foreign = texts.find((text) => /[^\x00-\x7f]/.test(text));
  if (foreign !== undefined) return `unable to create certificate: x509: ${quote(foreign)} cannot be encoded as an IA5String`;
  const problem = names.flatMap((name) => (name.type === "uri" ? [uriParseProblem(name.value)] : [])).concat(limits.map(limitProblem)).find((one) => one !== undefined);
  return problem === undefined ? undefined : `unable to parse created certificate: x509: ${problem}`;
}

export function checkEncodable(names: readonly GeneralName[], constraints?: Constraints, prefix = ""): void {
  const problem = encodingProblem(names, constraints);
  if (problem !== undefined) throw internalError(prefix + problem);
}
