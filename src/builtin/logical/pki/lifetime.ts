/** How long a certificate lasts, from what was asked for and what is allowed. */
import type { FieldData } from "../../../logical/framework.ts";
import { formatDuration } from "../../../util/duration.ts";
import { badRequest } from "../../../util/errors.ts";
import { parseNotAfter, type Validity } from "./certificate.ts";
import { quote } from "../../../util/quote.ts";

const SECOND = 1_000_000_000n;

export interface Limits {
  /** Used when the request names nothing. */
  readonly ttl: number;
  readonly maxTtl: number;
  /** End date fixed by a role. */
  readonly notAfter?: string;
  readonly notBeforeSeconds: number;
  /** For authorities: an end date may lie behind the longest TTL of the mount. */
  readonly anyEnd?: boolean;
}

export interface Lifetime {
  readonly validity: Validity;
  readonly warnings: string[];
}

/** Hours, minutes and seconds with a fraction, as in "17547h54m57.26s". */
function exactDuration(ns: bigint): string {
  const fraction = (ns % SECOND).toString().padStart(9, "0").replace(/0+$/, "");
  const whole = formatDuration(Number(ns / SECOND));
  return fraction === "" ? whole : whole.replace(/s$/, `.${fraction}s`);
}

export function lifetimeOf(data: FieldData, limits: Limits): Lifetime {
  const ttl = data.number("ttl");
  const asked = data.string("not_after");
  if (ttl > 0 && (asked !== "" || limits.notAfter)) throw badRequest("Either ttl or not_after should be provided. Both should not be provided in the same request.");
  const now = BigInt(Date.now()) * 1_000_000n;
  const notBefore = now - BigInt(limits.notBeforeSeconds) * SECOND;
  const latest = now + BigInt(limits.maxTtl) * SECOND;
  const max = `permitted maxTTL ${quote(formatDuration(limits.maxTtl))}, so maxTTL is being used`;
  const fixed = limits.notAfter || asked;
  if (fixed !== "") {
    const notAfter = parseNotAfter(fixed);
    if (limits.anyEnd || notAfter <= latest) return { validity: { notBefore, notAfter }, warnings: [] };
    return { validity: { notBefore, notAfter: latest }, warnings: [`not_after ${quote(fixed)} results in a lifetime ${quote(exactDuration(notAfter - now))} which is longer than ${max}`] };
  }
  const seconds = ttl > 0 ? ttl : limits.ttl;
  if (seconds <= limits.maxTtl) return { validity: { notBefore, notAfter: now + BigInt(seconds) * SECOND }, warnings: [] };
  return { validity: { notBefore, notAfter: latest }, warnings: [`TTL ${quote(formatDuration(seconds))} is longer than ${max}`] };
}
